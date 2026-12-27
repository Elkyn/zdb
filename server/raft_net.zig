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
const MutationEnvelope = model.MutationEnvelope;
const AuthContext = security.AuthContext;
const MutateOutcome = partition.MutateOutcome;
const RaftNode = consensus.RaftNode;
const RaftCommand = consensus.RaftCommand;
const Role = consensus.Role;

const max_tcp_raft_frame: usize = 32 * 1024 * 1024;
const tcp_raft_hdr_len: usize = 12; // [group_id: u32 LE][from_node: u32 LE][payload_len: u32 LE]
const max_inbound_frames_per_group: usize = 512;
const max_inbound_bytes_per_group: usize = 16 * 1024 * 1024;
const max_inbound_total_bytes: usize = 64 * 1024 * 1024;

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

    var digit_start = trimmed.len;
    while (digit_start > 0 and std.ascii.isDigit(trimmed[digit_start - 1])) {
        digit_start -= 1;
    }
    if (digit_start < trimmed.len) {
        if (std.fmt.parseInt(u32, trimmed[digit_start..], 10)) |n| {
            return if (n == 0) 1 else n;
        } else |_| {}
    }

    const h = model.fnv1a64(trimmed);
    const id: u32 = @truncate(h);
    return if (id == 0) 1 else id;
}

/// Parses `--peers` entries. Supports:
/// - Explicit id prefix: `"1@10.0.0.1:7656"`, `"core-2@10.0.0.2:7656"`, `"node1=10.0.0.1:7656"`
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

const OutboundFrame = struct {
    group_id: u32,
    from: NodeId,
    to: NodeId,
    payload: []u8,
};

const max_outbound_queue_frames: usize = 4096;

/// Real multi-machine TCP `NetworkIO` transport for `zdb-server --mode=core`.
/// Supports multiplexing 1..N Multi-Raft groups over a single TCP listener (`--raft-listen`)
/// and shared peer connections, with optional `ZDB-ENC1` AEAD encryption & zero-downtime key rotation.
/// Wire frame: `[group_id: u32 LE][from_node: u32 LE][payload_len: u32 LE][payload]`.
pub const PeerTcpRaftNetwork = struct {
    allocator: Allocator,
    io: std.Io,
    clock: io_mod.Clock,
    self_id: NodeId,
    num_groups: u32 = 1,
    cluster_secret: []u8,
    cluster_secret_prev: []u8,
    server: std.Io.net.Server,
    bound_port: u16,
    stop_requested: std.atomic.Value(bool) = .init(false),

    peer_endpoints: std.AutoHashMapUnmanaged(NodeId, []u8) = .empty,
    allowed_peer_ids: []NodeId = &.{},

    queue_mutex: std.Io.Mutex = .init,
    inbound_by_group: std.AutoHashMapUnmanaged(u32, std.ArrayList(NetMessage)) = .empty,
    inbound_bytes_by_group: std.AutoHashMapUnmanaged(u32, usize) = .empty,
    inbound_total_bytes: usize = 0,

    out_queue_mutex: std.Io.Mutex = .init,
    out_queue_cond: std.Io.Condition = .init,
    out_queue: std.ArrayList(OutboundFrame) = .empty,
    sender_thread: ?std.Thread = null,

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
        cluster_secret_prev: []const u8,
        num_groups: u32,
    ) !*PeerTcpRaftNetwork {
        try cluster_crypto.validateClusterSecretForAddress(raft_listen, cluster_secret);
        const addr = try archive.local_object_store.parseListenAddress(raft_listen);
        var srv = try addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
        errdefer srv.deinit(io);

        const secret_dup = try allocator.dupe(u8, cluster_secret);
        errdefer allocator.free(secret_dup);
        const prev_dup = try allocator.dupe(u8, cluster_secret_prev);
        errdefer allocator.free(prev_dup);

        const self = try allocator.create(PeerTcpRaftNetwork);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .clock = clock,
            .self_id = self_id,
            .num_groups = if (num_groups == 0) 1 else num_groups,
            .cluster_secret = secret_dup,
            .cluster_secret_prev = prev_dup,
            .server = srv,
            .bound_port = srv.socket.address.getPort(),
        };
        errdefer self.destroy();

        var allow_list: std.ArrayList(NodeId) = .empty;
        errdefer allow_list.deinit(allocator);
        for (peers) |p| {
            if (p.id == self_id) continue;
            const ep_dup = try allocator.dupe(u8, p.endpoint);
            errdefer allocator.free(ep_dup);
            if (self.peer_endpoints.fetchRemove(p.id)) |old| {
                allocator.free(old.value);
            } else {
                try allow_list.append(allocator, p.id);
            }
            try self.peer_endpoints.put(allocator, p.id, ep_dup);
        }
        self.allowed_peer_ids = try allow_list.toOwnedSlice(allocator);

        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        self.sender_thread = try std.Thread.spawn(.{}, senderLoop, .{self});
        return self;
    }

    pub fn destroy(self: *PeerTcpRaftNetwork) void {
        self.stop_requested.store(true, .release);

        self.out_queue_mutex.lockUncancelable(self.io);
        self.out_queue_cond.broadcast(self.io);
        self.out_queue_mutex.unlock(self.io);

        self.out_mutex.lockUncancelable(self.io);
        var sit = self.out_streams.valueIterator();
        while (sit.next()) |oc| {
            oc.stream.shutdown(self.io, .both) catch {};
        }
        self.out_mutex.unlock(self.io);

        if (self.sender_thread) |t| t.join();
        if (self.accept_thread) |t| t.join();

        self.out_queue_mutex.lockUncancelable(self.io);
        for (self.out_queue.items) |f| self.allocator.free(f.payload);
        self.out_queue.deinit(self.allocator);
        self.out_queue_mutex.unlock(self.io);

        self.out_mutex.lockUncancelable(self.io);
        var sit2 = self.out_streams.valueIterator();
        while (sit2.next()) |oc| {
            oc.channel.deinit();
            oc.stream.close(self.io);
        }
        self.out_streams.deinit(self.allocator);
        self.peer_retry_after_ns.deinit(self.allocator);
        self.out_mutex.unlock(self.io);

        self.threads_mutex.lockUncancelable(self.io);
        const slots = self.conn_threads.toOwnedSlice(self.allocator) catch &.{};
        self.threads_mutex.unlock(self.io);
        for (slots) |slot| {
            slot.thread.join();
            self.allocator.destroy(slot);
        }
        if (slots.len > 0) self.allocator.free(slots);

        self.queue_mutex.lockUncancelable(self.io);
        var git = self.inbound_by_group.valueIterator();
        while (git.next()) |list| {
            for (list.items) |m| m.deinit(self.allocator);
            list.deinit(self.allocator);
        }
        self.inbound_by_group.deinit(self.allocator);
        self.inbound_bytes_by_group.deinit(self.allocator);
        self.inbound_total_bytes = 0;
        self.queue_mutex.unlock(self.io);

        var pit = self.peer_endpoints.valueIterator();
        while (pit.next()) |ep| self.allocator.free(ep.*);
        self.peer_endpoints.deinit(self.allocator);
        if (self.allowed_peer_ids.len > 0) self.allocator.free(self.allowed_peer_ids);

        self.allocator.free(self.cluster_secret);
        self.allocator.free(self.cluster_secret_prev);
        self.server.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn enqueueInbound(self: *PeerTcpRaftNetwork, group_id: u32, from_id: NodeId, payload: []u8) bool {
        if (group_id >= self.num_groups) {
            self.allocator.free(payload);
            return false;
        }
        if (!self.peer_endpoints.contains(from_id)) {
            self.allocator.free(payload);
            return false;
        }

        self.queue_mutex.lockUncancelable(self.io);
        defer self.queue_mutex.unlock(self.io);

        const gbytes = self.inbound_bytes_by_group.get(group_id) orelse 0;
        if (payload.len > max_inbound_bytes_per_group or
            gbytes > max_inbound_bytes_per_group - payload.len or
            payload.len > max_inbound_total_bytes or
            self.inbound_total_bytes > max_inbound_total_bytes - payload.len)
        {
            self.allocator.free(payload);
            return false;
        }

        const gop = self.inbound_by_group.getOrPut(self.allocator, group_id) catch {
            self.allocator.free(payload);
            return false;
        };
        if (!gop.found_existing) {
            gop.value_ptr.* = .empty;
        }
        if (gop.value_ptr.items.len >= max_inbound_frames_per_group) {
            self.allocator.free(payload);
            return false;
        }
        gop.value_ptr.append(self.allocator, .{
            .from = from_id,
            .to = self.self_id,
            .payload = payload,
        }) catch {
            self.allocator.free(payload);
            return false;
        };
        self.inbound_bytes_by_group.put(self.allocator, group_id, gbytes + payload.len) catch {};
        self.inbound_total_bytes += payload.len;
        return true;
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
            self.threads_mutex.lockUncancelable(self.io);
            const active_raft_conns = self.conn_threads.items.len;
            self.threads_mutex.unlock(self.io);
            if (active_raft_conns >= 256) {
                stream.close(self.io);
                continue;
            }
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

        var ch = SecureChannel.handshakeResponderForRole(
            stream,
            self.io,
            &self.stop_requested,
            self.cluster_secret,
            self.cluster_secret_prev,
            .raft_peer,
            self.self_id,
            self.allowed_peer_ids,
        ) catch return;
        defer ch.deinit();

        while (!self.stop_requested.load(.acquire)) {
            if (ch.enabled) {
                const plain = ch.recvRecord(self.allocator, stream, self.io, &self.stop_requested, max_tcp_raft_frame + tcp_raft_hdr_len) catch break;
                defer self.allocator.free(plain);
                if (plain.len < tcp_raft_hdr_len) break;
                const group_id = std.mem.readInt(u32, plain[0..4], .little);
                const from_id = std.mem.readInt(u32, plain[4..8], .little);
                const len = std.mem.readInt(u32, plain[8..12], .little);
                if (group_id >= self.num_groups) break;
                if (from_id != ch.peer_node_id or !self.peer_endpoints.contains(from_id)) break;
                if (len > max_tcp_raft_frame or tcp_raft_hdr_len + len != plain.len) break;
                const payload = self.allocator.dupe(u8, plain[tcp_raft_hdr_len .. tcp_raft_hdr_len + len]) catch break;
                if (!self.enqueueInbound(group_id, from_id, payload)) break;
            } else {
                var hdr: [tcp_raft_hdr_len]u8 = undefined;
                readExactPoll(stream, self.io, &self.stop_requested, &hdr) catch break;
                const group_id = std.mem.readInt(u32, hdr[0..4], .little);
                const from_id = std.mem.readInt(u32, hdr[4..8], .little);
                const len = std.mem.readInt(u32, hdr[8..12], .little);
                if (group_id >= self.num_groups) break;
                if (!self.peer_endpoints.contains(from_id)) break;
                if (len > max_tcp_raft_frame) break;
                const payload = self.allocator.alloc(u8, len) catch break;
                readExactPoll(stream, self.io, &self.stop_requested, payload) catch {
                    self.allocator.free(payload);
                    break;
                };
                if (!self.enqueueInbound(group_id, from_id, payload)) break;
            }
        }
    }

    /// Non-blocking outbound enqueue so `RaftNode.step()` never performs blocking TCP I/O
    /// while `engine_mutex` is held. A dedicated `senderLoop` thread drains frames to peers.
    fn sendForGroup(self: *PeerTcpRaftNetwork, group_id: u32, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        if (self.stop_requested.load(.acquire)) return;
        if (!self.peer_endpoints.contains(to)) return error.InvalidNode;

        const dup = self.allocator.dupe(u8, payload) catch return error.OutOfMemory;
        self.out_queue_mutex.lockUncancelable(self.io);
        if (self.out_queue.items.len >= max_outbound_queue_frames) {
            const oldest = self.out_queue.orderedRemove(0);
            self.allocator.free(oldest.payload);
        }
        self.out_queue.append(self.allocator, .{
            .group_id = group_id,
            .from = from,
            .to = to,
            .payload = dup,
        }) catch {
            self.out_queue_mutex.unlock(self.io);
            self.allocator.free(dup);
            return error.OutOfMemory;
        };
        self.out_queue_cond.signal(self.io);
        self.out_queue_mutex.unlock(self.io);
    }

    fn senderLoop(self: *PeerTcpRaftNetwork) void {
        var batch: std.ArrayList(OutboundFrame) = .empty;
        defer {
            for (batch.items) |f| self.allocator.free(f.payload);
            batch.deinit(self.allocator);
        }

        while (true) {
            self.out_queue_mutex.lockUncancelable(self.io);
            while (self.out_queue.items.len == 0 and !self.stop_requested.load(.acquire)) {
                self.out_queue_cond.waitUncancelable(self.io, &self.out_queue_mutex);
            }
            if (self.stop_requested.load(.acquire)) {
                self.out_queue_mutex.unlock(self.io);
                return;
            }
            std.mem.swap(std.ArrayList(OutboundFrame), &batch, &self.out_queue);
            self.out_queue_mutex.unlock(self.io);

            for (batch.items) |f| {
                if (!self.stop_requested.load(.acquire)) {
                    self.sendFrameBlocking(f.group_id, f.from, f.to, f.payload);
                }
                self.allocator.free(f.payload);
            }
            batch.clearRetainingCapacity();
        }
    }

    fn sendFrameBlocking(self: *PeerTcpRaftNetwork, group_id: u32, from: NodeId, to: NodeId, payload: []const u8) void {
        if (self.stop_requested.load(.acquire)) return;
        const ep = self.peer_endpoints.get(to) orelse return;

        var hdr: [tcp_raft_hdr_len]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], group_id, .little);
        std.mem.writeInt(u32, hdr[4..8], from, .little);
        std.mem.writeInt(u32, hdr[8..12], @intCast(payload.len), .little);

        self.out_mutex.lockUncancelable(self.io);
        defer self.out_mutex.unlock(self.io);

        const now_ns = self.clock.nowNs();
        const backoff_ns: i64 = 200 * std.time.ns_per_ms;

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
                // Bound blocking TCP send/handshake I/O so a single blackhole peer cannot wedge
                // `senderLoop` and starve heartbeats to healthy peers or block `destroy()`.
                const tv = std.posix.timeval{ .sec = 2, .usec = 0 };
                std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
                std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
                const ch = SecureChannel.handshakeInitiatorForRole(s, self.io, self.cluster_secret, .raft_peer, self.self_id) catch {
                    s.close(self.io);
                    self.peer_retry_after_ns.put(self.allocator, to, now_ns + backoff_ns) catch {};
                    return;
                };
                _ = self.peer_retry_after_ns.remove(to);
                self.out_streams.put(self.allocator, to, .{ .stream = s, .channel = ch }) catch {
                    var ch_mut = ch;
                    ch_mut.deinit();
                    s.close(self.io);
                    return;
                };
                break :blk self.out_streams.getPtr(to).?;
            };

            const send_ok = blk_send: {
                if (conn_ptr.channel.enabled) {
                    const plain = self.allocator.alloc(u8, tcp_raft_hdr_len + payload.len) catch return;
                    defer self.allocator.free(plain);
                    @memcpy(plain[0..tcp_raft_hdr_len], &hdr);
                    if (payload.len > 0) @memcpy(plain[tcp_raft_hdr_len..], payload);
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
                var oc = kv.value;
                oc.channel.deinit();
                oc.stream.close(self.io);
            }
        }
        self.peer_retry_after_ns.put(self.allocator, to, now_ns + backoff_ns) catch {};
    }

    fn writeFrame(w: anytype, hdr: []const u8, payload: []const u8) !void {
        try w.writeAll(hdr);
        if (payload.len > 0) try w.writeAll(payload);
        try w.flush();
    }

    fn pollRecvForGroup(self: *PeerTcpRaftNetwork, group_id: u32, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        if (node != self.self_id) return null;
        self.queue_mutex.lockUncancelable(self.io);
        defer self.queue_mutex.unlock(self.io);
        const list = self.inbound_by_group.getPtr(group_id) orelse return null;
        if (list.items.len == 0) return null;
        const msg = list.orderedRemove(0);
        if (self.inbound_bytes_by_group.getPtr(group_id)) |gb| {
            gb.* -|= msg.payload.len;
        }
        self.inbound_total_bytes -|= msg.payload.len;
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
};

const GroupNetworkAdapter = struct {
    net: *PeerTcpRaftNetwork,
    group_id: u32,

    fn networkIO(self: *GroupNetworkAdapter) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendImpl,
                .pollRecv = pollRecvImpl,
                .tick = tickImpl,
            },
        };
    }

    fn sendImpl(ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        const self: *GroupNetworkAdapter = @ptrCast(@alignCast(ptr));
        return self.net.sendForGroup(self.group_id, from, to, payload);
    }

    fn pollRecvImpl(ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *GroupNetworkAdapter = @ptrCast(@alignCast(ptr));
        return self.net.pollRecvForGroup(self.group_id, node, allocator);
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
    group_id: u32 = 0,
    node_id: NodeId,
    role: Role,
    term: u64,
    leader_id: ?NodeId,
    commit_index: u64,
    applied_index: u64,
    snapshot_index: u64 = 0,
    snapshots_installed: u64 = 0,
    snapshot_chunks_sent: u64 = 0,
    snapshot_chunks_received: u64 = 0,
    raft_port: u16,
    healthy: bool = true,
    consecutive_step_errors: u32 = 0,
};

pub const ReadBarrierResult = union(enum) {
    ready,
    not_leader: ?NodeId,
    timeout,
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

const RaftGroupSlot = struct {
    group_id: u32,
    group_name: []u8,
    adapter: *GroupNetworkAdapter,
    rng: Rng,
    raft: RaftNode,
    last_applied: u64 = 0,
    consecutive_step_errors: u32 = 0,
    last_step_err: ?[]const u8 = null,
};

/// Live Multi-Raft consensus runner attached to `ServerRuntime` in `--mode=core` when `--peers` is configured.
/// Supports `1..N` independent Raft groups (`--raft-groups=N`) multiplexed over a single TCP listener:
/// - Group 0 handles cluster-wide metadata/catalog (RLS, memberships, indexes, boundaries) and single-group workloads.
/// - When `N > 1`, data mutations are deterministically sharded across groups `0..N-1` by `partition_id`
///   with staggered election timeouts so leaders naturally distribute across Core nodes for horizontal write scaling.
pub const CoreRaftEngine = struct {
    allocator: Allocator,
    io: std.Io,
    engine_mutex: *std.Io.Mutex,
    node_id: NodeId,
    all_ids: []NodeId,
    net: *PeerTcpRaftNetwork,
    groups: []RaftGroupSlot,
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
        cluster_secret_prev: []const u8,
        num_groups_raw: u32,
        clock: io_mod.Clock,
        pe: *partition.PartitionEngine,
        rls: *security.RlsEngine,
        ms: *security.MembershipStore,
        tracker: *security.SecurityVersionTracker,
        boundaries_mut: ?*model.BoundaryRegistry,
    ) !*CoreRaftEngine {
        const self_id = parseNodeId(node_id_str);
        const num_groups: u32 = if (num_groups_raw == 0) 1 else num_groups_raw;

        const peer_specs = try parsePeerSpecs(allocator, raw_peers);
        defer {
            for (peer_specs) |p| p.deinit(allocator);
            allocator.free(peer_specs);
        }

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

        // Find our index in sorted all_ids for multi-group initial leader distribution
        var self_rank: usize = 0;
        for (all_ids, 0..) |nid, idx| {
            if (nid == self_id) {
                self_rank = idx;
                break;
            }
        }

        const net = try PeerTcpRaftNetwork.init(
            allocator,
            io,
            clock,
            self_id,
            raft_listen,
            peer_specs,
            cluster_secret,
            cluster_secret_prev,
            num_groups,
        );
        errdefer net.destroy();

        const groups = try allocator.alloc(RaftGroupSlot, num_groups);
        errdefer allocator.free(groups);

        var init_groups: usize = 0;
        errdefer {
            for (groups[0..init_groups]) |*gs| {
                gs.raft.deinit();
                allocator.destroy(gs.adapter);
                allocator.free(gs.group_name);
            }
        }

        for (0..num_groups) |gi| {
            const gid: u32 = @intCast(gi);
            const gname = if (num_groups == 1)
                try allocator.dupe(u8, "__raft__")
            else
                try std.fmt.allocPrint(allocator, "__raft_g{d}__", .{gid});
            errdefer allocator.free(gname);

            const adapter = try allocator.create(GroupNetworkAdapter);
            errdefer allocator.destroy(adapter);
            adapter.* = .{ .net = net, .group_id = gid };

            const prefer_self = (num_groups > 1) and ((gid % @as(u32, @intCast(@max(all_ids.len, 1)))) == @as(u32, @intCast(self_rank)));
            const min_timeout_ms: i64 = if (prefer_self) 110 else if (num_groups > 1) 240 else 150;
            const max_timeout_ms: i64 = if (prefer_self) 160 else if (num_groups > 1) 360 else 300;

            groups[gi] = .{
                .group_id = gid,
                .group_name = gname,
                .adapter = adapter,
                .rng = Rng.init(0x5A4442_52414654 ^ (@as(u64, self_id) *% 0x9E3779B97F4A7C15) ^ (@as(u64, gid) *% 0xBF58476D1CE4E5B9)),
                .raft = undefined,
            };
            groups[gi].raft = try RaftNode.init(
                allocator,
                self_id,
                all_ids,
                .{
                    .group_id = gname,
                    .shard_group_index = gid,
                    .shard_group_count = num_groups,
                    .election_timeout_min_ns = min_timeout_ms * std.time.ns_per_ms,
                    .election_timeout_max_ns = max_timeout_ms * std.time.ns_per_ms,
                    .heartbeat_interval_ns = 40 * std.time.ns_per_ms,
                    .snapshot_chunk_bytes = consensus.raft_snapshot.default_snapshot_chunk_bytes,
                    .max_inbound_snapshot_bytes = 0, // Streamed snapshots via staging temp file (no 64 MiB hard cap)
                    .sync_writes = true,
                },
                clock,
                &groups[gi].rng,
                adapter.networkIO(),
                pe,
                rls,
                ms,
                tracker,
                null,
            );
            groups[gi].raft.boundaries_mut = boundaries_mut;
            groups[gi].last_applied = groups[gi].raft.applied_index;
            init_groups += 1;
        }

        const self = try allocator.create(CoreRaftEngine);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .engine_mutex = engine_mutex,
            .node_id = self_id,
            .all_ids = all_ids,
            .net = net,
            .groups = groups,
        };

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
        for (self.groups) |*gs| {
            gs.raft.deinit();
            self.allocator.destroy(gs.adapter);
            self.allocator.free(gs.group_name);
        }
        self.allocator.free(self.groups);
        self.net.destroy();
        self.allocator.free(self.all_ids);
        self.allocator.destroy(self);
    }

    pub fn groupCount(self: *const CoreRaftEngine) u32 {
        return @intCast(self.groups.len);
    }

    /// Configures the chunk size used for streamed `InstallSnapshot` transfers across all groups
    /// (default `4 MiB`, configurable e.g. `64 KiB` for tests).
    pub fn setSnapshotChunkBytes(self: *CoreRaftEngine, chunk_bytes: usize) void {
        self.engine_mutex.lockUncancelable(self.io);
        defer self.engine_mutex.unlock(self.io);
        const eff = @max(@as(usize, 1024), chunk_bytes);
        for (self.groups) |*gs| {
            gs.raft.config.snapshot_chunk_bytes = eff;
        }
    }

    pub fn groupForPartition(self: *const CoreRaftEngine, partition_id: []const u8) u32 {
        if (self.groups.len <= 1) return 0;
        if (std.mem.startsWith(u8, partition_id, "__")) return 0;
        return @intCast(model.fnv1a64(partition_id) % self.groups.len);
    }

    pub fn status(self: *CoreRaftEngine) RaftStatus {
        return self.groupStatus(0);
    }

    pub fn groupStatus(self: *CoreRaftEngine, group_id: u32) RaftStatus {
        self.engine_mutex.lockUncancelable(self.io);
        defer self.engine_mutex.unlock(self.io);
        const idx: usize = if (group_id < self.groups.len) group_id else 0;
        const r = &self.groups[idx].raft;
        return .{
            .group_id = self.groups[idx].group_id,
            .node_id = self.node_id,
            .role = r.role,
            .term = r.currentTerm(),
            .leader_id = r.leader_id,
            .commit_index = r.commit_index,
            .applied_index = r.applied_index,
            .snapshot_index = r.log.snapshotIndex(),
            .snapshots_installed = r.snapshots_installed,
            .snapshot_chunks_sent = r.snapshot_chunks_sent,
            .snapshot_chunks_received = r.snapshot_chunks_received,
            .raft_port = self.net.bound_port,
            .healthy = self.groups[idx].consecutive_step_errors < 3,
            .consecutive_step_errors = self.groups[idx].consecutive_step_errors,
        };
    }

    pub fn allGroupStatusesAlloc(self: *CoreRaftEngine, allocator: Allocator) Allocator.Error![]RaftStatus {
        self.engine_mutex.lockUncancelable(self.io);
        defer self.engine_mutex.unlock(self.io);
        const out = try allocator.alloc(RaftStatus, self.groups.len);
        for (self.groups, 0..) |*gs, i| {
            out[i] = .{
                .group_id = gs.group_id,
                .node_id = self.node_id,
                .role = gs.raft.role,
                .term = gs.raft.currentTerm(),
                .leader_id = gs.raft.leader_id,
                .commit_index = gs.raft.commit_index,
                .applied_index = gs.raft.applied_index,
                .snapshot_index = gs.raft.log.snapshotIndex(),
                .snapshots_installed = gs.raft.snapshots_installed,
                .snapshot_chunks_sent = gs.raft.snapshot_chunks_sent,
                .snapshot_chunks_received = gs.raft.snapshot_chunks_received,
                .raft_port = self.net.bound_port,
                .healthy = gs.consecutive_step_errors < 3,
                .consecutive_step_errors = gs.consecutive_step_errors,
            };
        }
        return out;
    }

    fn isCatalogFreshLocked(self: *CoreRaftEngine) bool {
        if (self.groups.len <= 1) return true;
        const g0 = &self.groups[0].raft;
        if (g0.applied_index < g0.commit_index) return false;
        if (g0.role == .leader) {
            return true;
        }
        if (g0.leader_id == null) return false;
        const now_ns = self.net.clock.nowNs();
        if (g0.last_leader_contact_ns == 0) return false;
        if (now_ns - g0.last_leader_contact_ns > g0.config.election_timeout_max_ns) return false;
        if (g0.applied_index < g0.leader_commit_observed) return false;
        if (g0.pe.currentSecurityVersion() < g0.leader_security_version_observed) return false;
        return true;
    }

    /// Executes a linearizable Raft `ReadIndex` barrier on `group_id` (leader quorum heartbeat +
    /// waiting until `applied_index >= read_index` in the same term).
    /// In Multi-Raft mode (`groups.len > 1`), data-group reads (`group_id > 0`) also verify
    /// Group 0 security catalog freshness so a partitioned node cannot serve stale RLS/membership state.
    pub fn awaitLinearizableRead(self: *CoreRaftEngine, group_id: u32, timeout_ms: u64) anyerror!ReadBarrierResult {
        const gidx: usize = if (group_id < self.groups.len) group_id else 0;

        // If Multi-Raft and this node is also Group 0 leader, linearize Group 0 first.
        if (self.groups.len > 1 and gidx > 0) {
            self.engine_mutex.lockUncancelable(self.io);
            const g0_is_leader = self.groups[0].raft.role == .leader;
            const g0_fresh = if (g0_is_leader) true else self.isCatalogFreshLocked();
            self.engine_mutex.unlock(self.io);

            if (g0_is_leader) {
                const g0_res = try self.awaitLinearizableRead(0, timeout_ms);
                switch (g0_res) {
                    .ready => {},
                    else => return g0_res,
                }
            } else if (!g0_fresh) {
                return .timeout;
            }
        }

        self.engine_mutex.lockUncancelable(self.io);
        const start_res = self.groups[gidx].raft.startReadIndex() catch |err| {
            self.engine_mutex.unlock(self.io);
            return err;
        };
        const rid = switch (start_res) {
            .not_leader => |nl| {
                self.engine_mutex.unlock(self.io);
                return .{ .not_leader = nl.leader_hint };
            },
            .started => |s| s.request_id,
        };
        self.engine_mutex.unlock(self.io);

        const max_iters: usize = @max(@as(usize, 1), @as(usize, @intCast(timeout_ms / 2)));
        for (0..max_iters) |_| {
            if (self.stop_requested.load(.acquire)) return .{ .not_leader = null };

            self.engine_mutex.lockUncancelable(self.io);
            self.groups[gidx].raft.step() catch |err| {
                self.groups[gidx].consecutive_step_errors +|= 1;
                self.groups[gidx].last_step_err = @errorName(err);
            };
            const polled = self.groups[gidx].raft.pollReadIndex(rid);
            const catalog_ok = if (self.groups.len > 1 and gidx > 0) self.isCatalogFreshLocked() else true;
            self.engine_mutex.unlock(self.io);

            switch (polled) {
                .ready => {
                    if (!catalog_ok) return .timeout;
                    return .ready;
                },
                .not_leader => |nl| return .{ .not_leader = nl.leader_hint },
                .pending => {
                    _ = std.posix.poll(&.{}, 2) catch {};
                },
            }
        }
        return .timeout;
    }

    /// Compacts Raft log up to `applied_index` for `group_id` (forcing `InstallSnapshot` for lagging followers).
    pub fn compactGroupLog(self: *CoreRaftEngine, group_id: u32) anyerror!u64 {
        self.engine_mutex.lockUncancelable(self.io);
        defer self.engine_mutex.unlock(self.io);
        const idx: usize = if (group_id < self.groups.len) group_id else 0;
        const r = &self.groups[idx].raft;
        if (r.applied_index > r.log.snapshotIndex()) {
            try r.compactLog(r.applied_index);
        }
        return r.log.snapshotIndex();
    }

    pub fn proposeAndAwaitMutation(
        self: *CoreRaftEngine,
        env: MutationEnvelope,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        return self.proposeAndAwaitCommandOnGroup(0, .{ .mutate = .{ .env = env, .auth = auth } }, timeout_ms);
    }

    pub fn proposeAndAwaitMutationForGroup(
        self: *CoreRaftEngine,
        group_id: u32,
        env: MutationEnvelope,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        return self.proposeAndAwaitCommandOnGroup(group_id, .{ .mutate = .{ .env = env, .auth = auth } }, timeout_ms);
    }

    pub fn proposeAndAwaitCommand(
        self: *CoreRaftEngine,
        cmd: RaftCommand,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        return self.proposeAndAwaitCommandOnGroup(0, cmd, timeout_ms);
    }

    pub fn proposeAndAwaitCommandOnGroup(
        self: *CoreRaftEngine,
        group_id: u32,
        cmd: RaftCommand,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        const gidx: usize = if (group_id < self.groups.len) group_id else 0;

        self.engine_mutex.lockUncancelable(self.io);
        const submit = self.groups[gidx].raft.proposeCommand(cmd) catch |err| {
            self.engine_mutex.unlock(self.io);
            if (err == error.PermissionDenied) {
                return .{ .committed = .{ .err = .permission_denied } };
            }
            if (err == error.NotFound) {
                return .{ .committed = .{ .err = .not_found } };
            }
            if (err == error.RecordTooLarge) {
                return .{ .committed = .{ .err = .record_too_large } };
            }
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
            self.groups[gidx].raft.step() catch {};
            const polled = self.groups[gidx].raft.pollProposal(prop.index, prop.term);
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
        const gidx: usize = 0;

        self.engine_mutex.lockUncancelable(self.io);
        const submit = self.groups[gidx].raft.proposeCommand(cmd) catch |err| {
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
            const r = &self.groups[gidx].raft;
            r.step() catch {};
            const applied_idx = r.applied_index;
            const role = r.role;
            const cur_term = r.currentTerm();
            const leader_hint = r.leader_id;
            const term_at = r.log.termAt(prop.index);
            const snap_idx = r.log.snapshotIndex();
            const applied_err: ?model.ErrorCode = if (r.applied_results.get(prop.index)) |slot|
                (if (slot.term == prop.term and slot.outcome == .err) slot.outcome.err else null)
            else
                null;
            self.engine_mutex.unlock(self.io);

            if (applied_idx >= prop.index) {
                if (applied_err) |ec| {
                    return switch (ec) {
                        .not_found => error.IndexNotFound,
                        else => error.InvalidArgument,
                    };
                }
                if (term_at) |t| {
                    if (t == prop.term) return .applied;
                    return .{ .not_leader = leader_hint };
                }
                // If log was compacted past `prop.index`, only report `.applied` if we remained
                // leader in the exact same term; otherwise the index may have been replaced by a snapshot!
                if (role == .leader and cur_term == prop.term and snap_idx >= prop.index) {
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
        while (!self.stop_requested.load(.acquire)) {
            var any_applied = false;
            self.engine_mutex.lockUncancelable(self.io);
            for (self.groups) |*gs| {
                if (gs.raft.step()) |_| {
                    gs.consecutive_step_errors = 0;
                    gs.last_step_err = null;
                } else |err| {
                    gs.consecutive_step_errors +|= 1;
                    gs.last_step_err = @errorName(err);
                    std.debug.print("zdb-raft group={d} step error: {s}\n", .{ gs.group_id, @errorName(err) });
                }
                if (gs.raft.applied_index > gs.last_applied) {
                    gs.last_applied = gs.raft.applied_index;
                    any_applied = true;
                }
            }
            self.engine_mutex.unlock(self.io);

            if (any_applied) {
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
