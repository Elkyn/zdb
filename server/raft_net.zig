const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const archive = @import("archive/mod.zig");
const cluster_crypto = @import("cluster_crypto.zig");

const SecureChannel = cluster_crypto.SecureChannel;

const model = zdb_core.model;
const io_mod = zdb_core.io;
const partition = zdb_core.partition;
const security = zdb_core.security;
const consensus = zdb_core.consensus;

const NodeId = io_mod.NodeId;
const NetworkIO = io_mod.NetworkIO;
const NetworkError = io_mod.NetworkError;
const NetMessage = io_mod.NetMessage;
const Rng = io_mod.Rng;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const AuthContext = security.AuthContext;
const MutateOutcome = partition.MutateOutcome;
const RaftNode = consensus.RaftNode;
const RaftCommand = consensus.RaftCommand;
const Role = consensus.Role;

const max_tcp_raft_frame: usize = 32 * 1024 * 1024;

pub const PeerSpec = struct {
    id: NodeId,
    endpoint: []u8,

    pub fn deinit(self: PeerSpec, allocator: Allocator) void {
        allocator.free(self.endpoint);
    }
};

/// Parses a node identifier string into a deterministic non-zero `NodeId`.
/// Supports `"1"`, `"node-1"`, `"core-2"`, `"zdb-core-0"` (0-based -> +1 if trailing 0), etc.
pub fn parseNodeId(raw: []const u8) NodeId {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return 1;
    if (std.fmt.parseInt(u32, trimmed, 10)) |n| {
        return if (n == 0) 1 else n;
    } else |_| {}

    // Extract trailing digits (e.g. "core-2" -> 2, "zdb-core-0" -> 1)
    var digit_start = trimmed.len;
    while (digit_start > 0 and std.ascii.isDigit(trimmed[digit_start - 1])) {
        digit_start -= 1;
    }
    if (digit_start < trimmed.len) {
        if (std.fmt.parseInt(u32, trimmed[digit_start..], 10)) |n| {
            return if (n == 0) 1 else n;
        } else |_| {}
    }

    // Deterministic FNV-1a fallback
    const h = model.fnv1a64(trimmed);
    const id: u32 = @truncate(h);
    return if (id == 0) 1 else id;
}

/// Parses `--peers` entries. Supports:
/// - Explicit id prefix: `"1@10.0.0.1:7656"`, `"core-2@10.0.0.2:7656"`
/// - Plain endpoint: `"10.0.0.1:7656"` (assigned `1..N` in list order)
pub fn parsePeerSpecs(allocator: Allocator, raw_peers: []const []const u8) Allocator.Error![]PeerSpec {
    var out: std.ArrayList(PeerSpec) = .empty;
    errdefer {
        for (out.items) |p| p.deinit(allocator);
        out.deinit(allocator);
    }

    for (raw_peers, 0..) |item, idx| {
        const trimmed = std.mem.trim(u8, item, " \t\r\n");
        if (trimmed.len == 0) continue;

        if (std.mem.findScalar(u8, trimmed, '@') orelse std.mem.findScalar(u8, trimmed, '=')) |sep_pos| {
            const id_str = trimmed[0..sep_pos];
            const ep_str = trimmed[sep_pos + 1 ..];
            if (ep_str.len == 0) continue;
            try out.append(allocator, .{
                .id = parseNodeId(id_str),
                .endpoint = try allocator.dupe(u8, ep_str),
            });
        } else {
            try out.append(allocator, .{
                .id = @intCast(idx + 1),
                .endpoint = try allocator.dupe(u8, trimmed),
            });
        }
    }
    return out.toOwnedSlice(allocator);
}

const ConnSlot = struct {
    thread: std.Thread,
    done: std.atomic.Value(bool) = .init(false),
};

const OutPeerConn = struct {
    stream: std.Io.net.Stream,
    channel: SecureChannel,
};

/// Real multi-machine TCP `NetworkIO` transport for `zdb-server --mode=core`.
/// Binds one TCP listener on `--raft-listen` and connects lazily to peer `host:port` endpoints.
/// When `--cluster-secret` is set, enforces `ZDB-ENC1` (X25519 + HMAC-SHA256 + ChaCha20-Poly1305 AEAD).
/// Wire frame: `[from_node: u32 LE][payload_len: u32 LE][payload]`.
pub const PeerTcpRaftNetwork = struct {
    allocator: Allocator,
    io: std.Io,
    clock: io_mod.Clock,
    self_id: NodeId,
    cluster_secret: []u8,
    server: std.Io.net.Server,
    bound_port: u16,
    stop_requested: std.atomic.Value(bool) = .init(false),

    peer_endpoints: std.AutoHashMapUnmanaged(NodeId, []u8) = .empty,

    queue_mutex: std.Io.Mutex = .init,
    inbound: std.ArrayList(NetMessage) = .empty,

    out_mutex: std.Io.Mutex = .init,
    out_streams: std.AutoHashMapUnmanaged(NodeId, OutPeerConn) = .empty,
    peer_retry_after_ns: std.AutoHashMapUnmanaged(NodeId, i64) = .empty,

    accept_thread: ?std.Thread = null,
    threads_mutex: std.Io.Mutex = .init,
    conn_threads: std.ArrayList(*ConnSlot) = .empty,

    pub fn init(
        allocator: Allocator,
        io: std.Io,
        clock: io_mod.Clock,
        self_id: NodeId,
        raft_listen: []const u8,
        peers: []const PeerSpec,
        cluster_secret: []const u8,
    ) !*PeerTcpRaftNetwork {
        const addr = try archive.local_object_store.parseListenAddress(raft_listen);
        var srv = try addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
        errdefer srv.deinit(io);

        const secret_dup = try allocator.dupe(u8, cluster_secret);
        errdefer allocator.free(secret_dup);

        const self = try allocator.create(PeerTcpRaftNetwork);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .clock = clock,
            .self_id = self_id,
            .cluster_secret = secret_dup,
            .server = srv,
            .bound_port = srv.socket.address.getPort(),
        };
        errdefer self.destroy();

        for (peers) |p| {
            if (p.id == self_id) continue;
            const ep_dup = try allocator.dupe(u8, p.endpoint);
            errdefer allocator.free(ep_dup);
            if (self.peer_endpoints.fetchRemove(p.id)) |old| {
                allocator.free(old.value);
            }
            try self.peer_endpoints.put(allocator, p.id, ep_dup);
        }

        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    pub fn destroy(self: *PeerTcpRaftNetwork) void {
        self.stop_requested.store(true, .release);

        self.out_mutex.lockUncancelable(self.io);
        var sit = self.out_streams.valueIterator();
        while (sit.next()) |oc| {
            oc.stream.shutdown(self.io, .both) catch {};
            oc.stream.close(self.io);
        }
        self.out_streams.deinit(self.allocator);
        self.peer_retry_after_ns.deinit(self.allocator);
        self.out_mutex.unlock(self.io);

        if (self.accept_thread) |t| t.join();

        self.threads_mutex.lockUncancelable(self.io);
        const slots = self.conn_threads.toOwnedSlice(self.allocator) catch &.{};
        self.threads_mutex.unlock(self.io);
        for (slots) |slot| {
            slot.thread.join();
            self.allocator.destroy(slot);
        }
        if (slots.len > 0) self.allocator.free(slots);

        self.queue_mutex.lockUncancelable(self.io);
        for (self.inbound.items) |m| m.deinit(self.allocator);
        self.inbound.deinit(self.allocator);
        self.queue_mutex.unlock(self.io);

        var pit = self.peer_endpoints.valueIterator();
        while (pit.next()) |ep| self.allocator.free(ep.*);
        self.peer_endpoints.deinit(self.allocator);

        self.allocator.free(self.cluster_secret);
        self.server.deinit(self.io);
        self.allocator.destroy(self);
    }

    pub fn networkIO(self: *PeerTcpRaftNetwork) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendImpl,
                .pollRecv = pollRecvImpl,
                .tick = tickImpl,
            },
        };
    }

    fn reapFinishedThreads(self: *PeerTcpRaftNetwork) void {
        self.threads_mutex.lockUncancelable(self.io);
        defer self.threads_mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.conn_threads.items.len) {
            const slot = self.conn_threads.items[i];
            if (slot.done.load(.acquire)) {
                slot.thread.join();
                self.allocator.destroy(slot);
                _ = self.conn_threads.swapRemove(i);
            } else {
                i += 1;
            }
        }
    }

    fn acceptLoop(self: *PeerTcpRaftNetwork) void {
        var fds = [_]std.posix.pollfd{.{
            .fd = self.server.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        while (!self.stop_requested.load(.acquire)) {
            self.reapFinishedThreads();
            const ready = std.posix.poll(&fds, 25) catch break;
            if (ready == 0) continue;
            if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;

            const stream = self.server.accept(self.io) catch continue;
            const slot = self.allocator.create(ConnSlot) catch {
                stream.close(self.io);
                continue;
            };
            slot.* = .{ .thread = undefined };
            slot.thread = std.Thread.spawn(.{}, readerLoop, .{ self, stream, slot }) catch {
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            self.threads_mutex.lockUncancelable(self.io);
            self.conn_threads.append(self.allocator, slot) catch {
                slot.thread.detach();
            };
            self.threads_mutex.unlock(self.io);
        }
    }

    fn readerLoop(self: *PeerTcpRaftNetwork, stream: std.Io.net.Stream, slot: *ConnSlot) void {
        defer slot.done.store(true, .release);
        defer stream.close(self.io);

        var ch = SecureChannel.handshakeResponder(stream, self.io, &self.stop_requested, self.cluster_secret) catch return;

        while (!self.stop_requested.load(.acquire)) {
            if (ch.enabled) {
                const plain = ch.recvRecord(self.allocator, stream, self.io, &self.stop_requested, max_tcp_raft_frame + 8) catch break;
                defer self.allocator.free(plain);
                if (plain.len < 8) break;
                const from_id = std.mem.readInt(u32, plain[0..4], .little);
                const len = std.mem.readInt(u32, plain[4..8], .little);
                if (len > max_tcp_raft_frame or 8 + len != plain.len) break;
                const payload = self.allocator.dupe(u8, plain[8 .. 8 + len]) catch break;
                self.queue_mutex.lockUncancelable(self.io);
                self.inbound.append(self.allocator, .{
                    .from = from_id,
                    .to = self.self_id,
                    .payload = payload,
                }) catch {
                    self.allocator.free(payload);
                    self.queue_mutex.unlock(self.io);
                    break;
                };
                self.queue_mutex.unlock(self.io);
            } else {
                var hdr: [8]u8 = undefined;
                readExactPoll(stream, self.io, &self.stop_requested, &hdr) catch break;
                const from_id = std.mem.readInt(u32, hdr[0..4], .little);
                const len = std.mem.readInt(u32, hdr[4..8], .little);
                if (len > max_tcp_raft_frame) break;
                const payload = self.allocator.alloc(u8, len) catch break;
                readExactPoll(stream, self.io, &self.stop_requested, payload) catch {
                    self.allocator.free(payload);
                    break;
                };
                self.queue_mutex.lockUncancelable(self.io);
                self.inbound.append(self.allocator, .{
                    .from = from_id,
                    .to = self.self_id,
                    .payload = payload,
                }) catch {
                    self.allocator.free(payload);
                    self.queue_mutex.unlock(self.io);
                    break;
                };
                self.queue_mutex.unlock(self.io);
            }
        }
    }

    fn sendImpl(ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        const self: *PeerTcpRaftNetwork = @ptrCast(@alignCast(ptr));
        if (self.stop_requested.load(.acquire)) return;
        const ep = self.peer_endpoints.get(to) orelse return error.InvalidNode;

        var hdr: [8]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], from, .little);
        std.mem.writeInt(u32, hdr[4..8], @intCast(payload.len), .little);

        self.out_mutex.lockUncancelable(self.io);
        defer self.out_mutex.unlock(self.io);

        const now_ns = self.clock.nowNs();
        const backoff_ns: i64 = 200 * std.time.ns_per_ms;

        // Best-effort Raft RPC delivery: a dead/unreachable peer must never abort
        // broadcasts (`RequestVote`/`AppendEntries`) to surviving peers.
        for (0..2) |_| {
            const conn_ptr = self.out_streams.getPtr(to) orelse blk: {
                if (self.peer_retry_after_ns.get(to)) |retry_after| {
                    if (now_ns < retry_after) return;
                }
                const addr = archive.local_object_store.resolveConnectAddress(self.io, ep) catch {
                    self.peer_retry_after_ns.put(self.allocator, to, now_ns + backoff_ns) catch {};
                    return;
                };
                const s = addr.connect(self.io, .{ .mode = .stream, .protocol = .tcp }) catch {
                    self.peer_retry_after_ns.put(self.allocator, to, now_ns + backoff_ns) catch {};
                    return;
                };
                const ch = SecureChannel.handshakeInitiator(s, self.io, self.cluster_secret) catch {
                    s.close(self.io);
                    self.peer_retry_after_ns.put(self.allocator, to, now_ns + backoff_ns) catch {};
                    return;
                };
                _ = self.peer_retry_after_ns.remove(to);
                self.out_streams.put(self.allocator, to, .{ .stream = s, .channel = ch }) catch {
                    s.close(self.io);
                    return error.OutOfMemory;
                };
                break :blk self.out_streams.getPtr(to).?;
            };

            const send_ok = blk_send: {
                if (conn_ptr.channel.enabled) {
                    const plain = self.allocator.alloc(u8, 8 + payload.len) catch return error.OutOfMemory;
                    defer self.allocator.free(plain);
                    @memcpy(plain[0..8], &hdr);
                    if (payload.len > 0) @memcpy(plain[8..], payload);
                    conn_ptr.channel.sendRecord(self.allocator, conn_ptr.stream, self.io, plain) catch break :blk_send false;
                    break :blk_send true;
                } else {
                    var wbuf: [4096]u8 = undefined;
                    var w = conn_ptr.stream.writer(self.io, &wbuf);
                    writeFrame(&w.interface, &hdr, payload) catch break :blk_send false;
                    break :blk_send true;
                }
            };
            if (send_ok) return;
            if (self.out_streams.fetchRemove(to)) |kv| {
                kv.value.stream.close(self.io);
            }
        }
        self.peer_retry_after_ns.put(self.allocator, to, now_ns + backoff_ns) catch {};
        return;
    }

    fn writeFrame(w: anytype, hdr: []const u8, payload: []const u8) !void {
        try w.writeAll(hdr);
        if (payload.len > 0) try w.writeAll(payload);
        try w.flush();
    }

    fn pollRecvImpl(ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *PeerTcpRaftNetwork = @ptrCast(@alignCast(ptr));
        if (node != self.self_id) return null;
        self.queue_mutex.lockUncancelable(self.io);
        defer self.queue_mutex.unlock(self.io);
        if (self.inbound.items.len == 0) return null;
        const msg = self.inbound.orderedRemove(0);
        const dup = allocator.dupe(u8, msg.payload) catch {
            self.allocator.free(msg.payload);
            return error.OutOfMemory;
        };
        self.allocator.free(msg.payload);
        return .{
            .from = msg.from,
            .to = msg.to,
            .payload = dup,
        };
    }

    fn tickImpl(_: *anyopaque) void {}
};

fn readExactPoll(
    stream: std.Io.net.Stream,
    io: std.Io,
    stop: *const std.atomic.Value(bool),
    buf: []u8,
) !void {
    var filled: usize = 0;
    while (filled < buf.len) {
        if (stop.load(.acquire)) return error.ConnectionClosed;
        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&fds, 25) catch return error.InputOutput;
        if (ready == 0) continue;
        if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0 and
            (fds[0].revents & std.posix.POLL.IN) == 0)
        {
            return error.ConnectionClosed;
        }
        var iov = [_][]u8{buf[filled..]};
        const n = stream.read(io, &iov) catch return error.ConnectionClosed;
        if (n == 0) return error.UnexpectedEof;
        filled += n;
    }
}

pub const RaftStatus = struct {
    node_id: NodeId,
    role: Role,
    term: u64,
    leader_id: ?NodeId,
    commit_index: u64,
    applied_index: u64,
    raft_port: u16,
};

pub const ProposeWaitResult = union(enum) {
    committed: MutateOutcome,
    not_leader: ?NodeId,
    timeout,
};

pub const AdminProposeWaitResult = union(enum) {
    applied,
    not_leader: ?NodeId,
    timeout,
};

pub const ApplyNotifyCallback = struct {
    ptr: *anyopaque,
    onApply: *const fn (ptr: *anyopaque) void,
};

/// Live Raft consensus runner attached to `ServerRuntime` in `--mode=core` when `--peers` is configured.
pub const CoreRaftEngine = struct {
    allocator: Allocator,
    io: std.Io,
    engine_mutex: *std.Io.Mutex,
    node_id: NodeId,
    all_ids: []NodeId,
    net: *PeerTcpRaftNetwork,
    rng: Rng,
    raft: RaftNode,
    stop_requested: std.atomic.Value(bool) = .init(false),
    tick_thread: ?std.Thread = null,
    cb_mutex: std.Io.Mutex = .init,
    on_apply_cb: ?ApplyNotifyCallback = null,
    on_core_deltas_cb: ?ApplyNotifyCallback = null,

    pub fn start(
        allocator: Allocator,
        io: std.Io,
        engine_mutex: *std.Io.Mutex,
        node_id_str: []const u8,
        raft_listen: []const u8,
        raw_peers: []const []const u8,
        cluster_secret: []const u8,
        clock: io_mod.Clock,
        pe: *partition.PartitionEngine,
        rls: *security.RlsEngine,
        ms: *security.MembershipStore,
        tracker: *security.SecurityVersionTracker,
    ) !*CoreRaftEngine {
        const self_id = parseNodeId(node_id_str);
        const peer_specs = try parsePeerSpecs(allocator, raw_peers);
        defer {
            for (peer_specs) |p| p.deinit(allocator);
            allocator.free(peer_specs);
        }

        // Build deduplicated sorted list of all cluster NodeIds (always includes self_id)
        var id_list: std.ArrayList(NodeId) = .empty;
        errdefer id_list.deinit(allocator);
        try id_list.append(allocator, self_id);
        for (peer_specs) |p| {
            var dup = false;
            for (id_list.items) |existing| {
                if (existing == p.id) {
                    dup = true;
                    break;
                }
            }
            if (!dup) try id_list.append(allocator, p.id);
        }
        std.mem.sort(NodeId, id_list.items, {}, std.sort.asc(NodeId));
        const all_ids = try id_list.toOwnedSlice(allocator);
        errdefer allocator.free(all_ids);

        const net = try PeerTcpRaftNetwork.init(allocator, io, clock, self_id, raft_listen, peer_specs, cluster_secret);
        errdefer net.destroy();

        const self = try allocator.create(CoreRaftEngine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .engine_mutex = engine_mutex,
            .node_id = self_id,
            .all_ids = all_ids,
            .net = net,
            .rng = Rng.init(0x5A4442_52414654 ^ (@as(u64, self_id) *% 0x9E3779B97F4A7C15)),
            .raft = undefined,
        };

        self.raft = try RaftNode.init(
            allocator,
            self_id,
            self.all_ids,
            .{
                .election_timeout_min_ns = 150 * std.time.ns_per_ms,
                .election_timeout_max_ns = 300 * std.time.ns_per_ms,
                .heartbeat_interval_ns = 40 * std.time.ns_per_ms,
                .sync_writes = true,
            },
            clock,
            &self.rng,
            net.networkIO(),
            pe,
            rls,
            ms,
            tracker,
            null,
        );
        errdefer self.raft.deinit();

        self.tick_thread = try std.Thread.spawn(.{}, tickLoop, .{self});
        return self;
    }

    pub fn setOnApplyCallback(self: *CoreRaftEngine, cb: ?ApplyNotifyCallback) void {
        self.cb_mutex.lockUncancelable(self.io);
        self.on_apply_cb = cb;
        self.cb_mutex.unlock(self.io);
    }

    pub fn setOnCoreDeltasCallback(self: *CoreRaftEngine, cb: ?ApplyNotifyCallback) void {
        self.cb_mutex.lockUncancelable(self.io);
        self.on_core_deltas_cb = cb;
        self.cb_mutex.unlock(self.io);
    }

    pub fn destroy(self: *CoreRaftEngine) void {
        self.stop_requested.store(true, .release);
        if (self.tick_thread) |t| t.join();
        self.raft.deinit();
        self.net.destroy();
        self.allocator.free(self.all_ids);
        self.allocator.destroy(self);
    }

    pub fn status(self: *CoreRaftEngine) RaftStatus {
        self.engine_mutex.lockUncancelable(self.io);
        defer self.engine_mutex.unlock(self.io);
        return .{
            .node_id = self.node_id,
            .role = self.raft.role,
            .term = self.raft.currentTerm(),
            .leader_id = self.raft.leader_id,
            .commit_index = self.raft.commit_index,
            .applied_index = self.raft.applied_index,
            .raft_port = self.net.bound_port,
        };
    }

    pub fn proposeAndAwaitMutation(
        self: *CoreRaftEngine,
        env: MutationEnvelope,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        return self.proposeAndAwaitCommand(.{ .mutate = .{ .env = env, .auth = auth } }, timeout_ms);
    }

    pub fn proposeAndAwaitCommand(
        self: *CoreRaftEngine,
        cmd: RaftCommand,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        self.engine_mutex.lockUncancelable(self.io);
        const submit = self.raft.proposeCommand(cmd) catch |err| {
            self.engine_mutex.unlock(self.io);
            return err;
        };
        const prop = switch (submit) {
            .not_leader => |nl| {
                self.engine_mutex.unlock(self.io);
                return .{ .not_leader = nl.leader_hint };
            },
            .proposed => |p| p,
        };
        self.engine_mutex.unlock(self.io);

        const max_iters: usize = @max(@as(usize, 1), @as(usize, @intCast(timeout_ms / 2)));
        for (0..max_iters) |_| {
            if (self.stop_requested.load(.acquire)) return .{ .not_leader = null };

            self.engine_mutex.lockUncancelable(self.io);
            self.raft.step() catch {};
            const polled = self.raft.pollProposal(prop.index, prop.term);
            self.engine_mutex.unlock(self.io);

            switch (polled) {
                .committed => |outcome| return .{ .committed = outcome },
                .not_leader => |nl| return .{ .not_leader = nl.leader_hint },
                .pending => {
                    _ = std.posix.poll(&.{}, 2) catch {};
                },
            }
        }
        return .timeout;
    }

    pub fn proposeAndAwaitAdminCommand(
        self: *CoreRaftEngine,
        cmd: RaftCommand,
        timeout_ms: u64,
    ) anyerror!AdminProposeWaitResult {
        self.engine_mutex.lockUncancelable(self.io);
        const submit = self.raft.proposeCommand(cmd) catch |err| {
            self.engine_mutex.unlock(self.io);
            return err;
        };
        const prop = switch (submit) {
            .not_leader => |nl| {
                self.engine_mutex.unlock(self.io);
                return .{ .not_leader = nl.leader_hint };
            },
            .proposed => |p| p,
        };
        self.engine_mutex.unlock(self.io);

        const max_iters: usize = @max(@as(usize, 1), @as(usize, @intCast(timeout_ms / 2)));
        for (0..max_iters) |_| {
            if (self.stop_requested.load(.acquire)) return .{ .not_leader = null };

            self.engine_mutex.lockUncancelable(self.io);
            self.raft.step() catch {};
            const applied_idx = self.raft.applied_index;
            const role = self.raft.role;
            const cur_term = self.raft.currentTerm();
            const leader_hint = self.raft.leader_id;
            const term_at = self.raft.log.termAt(prop.index);
            self.engine_mutex.unlock(self.io);

            if (applied_idx >= prop.index) {
                if (term_at == null or term_at.? == prop.term) {
                    return .applied;
                }
                return .{ .not_leader = leader_hint };
            }
            if (role != .leader or cur_term != prop.term) {
                return .{ .not_leader = leader_hint };
            }
            _ = std.posix.poll(&.{}, 2) catch {};
        }
        return .timeout;
    }

    fn tickLoop(self: *CoreRaftEngine) void {
        var last_applied: u64 = 0;
        while (!self.stop_requested.load(.acquire)) {
            self.engine_mutex.lockUncancelable(self.io);
            self.raft.step() catch {};
            const now_applied = self.raft.applied_index;
            self.engine_mutex.unlock(self.io);

            if (now_applied > last_applied) {
                last_applied = now_applied;
                self.cb_mutex.lockUncancelable(self.io);
                const cb1 = self.on_apply_cb;
                const cb2 = self.on_core_deltas_cb;
                self.cb_mutex.unlock(self.io);

                if (cb1) |c| c.onApply(c.ptr);
                if (cb2) |c| c.onApply(c.ptr);
            }

            _ = std.posix.poll(&.{}, 5) catch {};
        }
    }
};
