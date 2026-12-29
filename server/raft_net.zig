const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const archive = @import("archive/mod.zig");
const net_util = @import("net_util.zig");
const cluster_crypto = @import("cluster_crypto.zig");
const logger = @import("logger.zig");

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

const max_peer_outbound_frames: usize = 1024;

const PeerSender = struct {
    net: *PeerTcpRaftNetwork,
    peer_id: NodeId,
    endpoint: []const u8,
    queue_mutex: std.Io.Mutex = .init,
    queue_cond: std.Io.Condition = .init,
    queue: std.ArrayList(OutboundFrame) = .empty,
    queue_head: usize = 0,
    conn_mutex: std.Io.Mutex = .init,
    conn: ?OutPeerConn = null,
    retry_after_ns: i64 = 0,
    thread: ?std.Thread = null,

    fn queueLen(self: *const PeerSender) usize {
        return self.queue.items.len - self.queue_head;
    }

    fn dropOldestLocked(self: *PeerSender, allocator: Allocator) void {
        if (self.queue_head >= self.queue.items.len) return;
        const oldest = self.queue.items[self.queue_head];
        self.queue_head += 1;
        allocator.free(oldest.payload);
        if (self.queue_head >= self.queue.items.len) {
            self.queue.clearRetainingCapacity();
            self.queue_head = 0;
        } else if (self.queue_head >= 64 and self.queue_head * 2 >= self.queue.items.len) {
            const rem = self.queue.items.len - self.queue_head;
            std.mem.copyForwards(OutboundFrame, self.queue.items[0..rem], self.queue.items[self.queue_head..]);
            self.queue.items.len = rem;
            self.queue_head = 0;
        }
    }
};

/// Real multi-machine TCP `NetworkIO` transport for `zdb-server --mode=core`.
/// Supports multiplexing 1..N Multi-Raft groups over a single TCP listener (`--raft-listen`)
/// and isolated per-peer outbound sender threads (so a blackholed peer can never stall
/// healthy quorum peers), with optional `ZDB-ENC2` AEAD encryption & zero-downtime key rotation.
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
    on_inbound_wake_ptr: ?*anyopaque = null,
    on_inbound_wake_fn: ?*const fn (ptr: *anyopaque) void = null,

    peer_senders: std.AutoHashMapUnmanaged(NodeId, *PeerSender) = .empty,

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
        const addr = try net_util.parseListenAddress(raft_listen);
        var srv = try addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
        errdefer srv.deinit(io);

        const secret_dup = try allocator.dupe(u8, cluster_secret);
        errdefer {
            if (secret_dup.len > 0) std.crypto.secureZero(u8, secret_dup);
            allocator.free(secret_dup);
        }
        const prev_dup = try allocator.dupe(u8, cluster_secret_prev);
        errdefer {
            if (prev_dup.len > 0) std.crypto.secureZero(u8, prev_dup);
            allocator.free(prev_dup);
        }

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

        var ep_it = self.peer_endpoints.iterator();
        while (ep_it.next()) |entry| {
            const ps = try allocator.create(PeerSender);
            errdefer allocator.destroy(ps);
            ps.* = .{
                .net = self,
                .peer_id = entry.key_ptr.*,
                .endpoint = entry.value_ptr.*,
            };
            try self.peer_senders.put(allocator, entry.key_ptr.*, ps);
            ps.thread = try std.Thread.spawn(.{}, peerSenderLoop, .{ps});
        }

        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
        return self;
    }

    pub fn destroy(self: *PeerTcpRaftNetwork) void {
        self.stop_requested.store(true, .release);

        var ps_it1 = self.peer_senders.valueIterator();
        while (ps_it1.next()) |ps_ptr| {
            const ps = ps_ptr.*;
            ps.queue_mutex.lockUncancelable(self.io);
            ps.queue_cond.broadcast(self.io);
            ps.queue_mutex.unlock(self.io);

            ps.conn_mutex.lockUncancelable(self.io);
            if (ps.conn) |*oc| {
                oc.stream.shutdown(self.io, .both) catch {};
            }
            ps.conn_mutex.unlock(self.io);
        }

        var ps_it2 = self.peer_senders.valueIterator();
        while (ps_it2.next()) |ps_ptr| {
            const ps = ps_ptr.*;
            if (ps.thread) |t| t.join();
            ps.queue_mutex.lockUncancelable(self.io);
            for (ps.queue.items[ps.queue_head..]) |f| self.allocator.free(f.payload);
            ps.queue.deinit(self.allocator);
            ps.queue_head = 0;
            ps.queue_mutex.unlock(self.io);
            if (ps.conn) |*oc| {
                oc.channel.deinit();
                oc.stream.close(self.io);
                ps.conn = null;
            }
            self.allocator.destroy(ps);
        }
        self.peer_senders.deinit(self.allocator);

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

        if (self.cluster_secret.len > 0) std.crypto.secureZero(u8, self.cluster_secret);
        self.allocator.free(self.cluster_secret);
        if (self.cluster_secret_prev.len > 0) std.crypto.secureZero(u8, self.cluster_secret_prev);
        self.allocator.free(self.cluster_secret_prev);
        self.server.deinit(self.io);
        self.allocator.destroy(self);
    }

    pub fn setInboundWakeCallback(
        self: *PeerTcpRaftNetwork,
        ptr: ?*anyopaque,
        cb: ?*const fn (ptr: *anyopaque) void,
    ) void {
        self.queue_mutex.lockUncancelable(self.io);
        self.on_inbound_wake_ptr = ptr;
        self.on_inbound_wake_fn = cb;
        self.queue_mutex.unlock(self.io);
    }

    pub fn hasInboundForGroup(self: *PeerTcpRaftNetwork, group_id: u32) bool {
        self.queue_mutex.lockUncancelable(self.io);
        defer self.queue_mutex.unlock(self.io);
        const list = self.inbound_by_group.getPtr(group_id) orelse return false;
        return list.items.len > 0;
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

        var wake_ptr: ?*anyopaque = null;
        var wake_fn: ?*const fn (ptr: *anyopaque) void = null;
        {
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
            wake_ptr = self.on_inbound_wake_ptr;
            wake_fn = self.on_inbound_wake_fn;
        }

        if (wake_fn) |f| {
            if (wake_ptr) |p| f(p);
        }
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

    fn enableRaftTcpNoDelay(fd: std.posix.fd_t) void {
        const one: c_int = 1;
        std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
        if (builtin.os.tag == .linux) {
            // Abort blackholed TCP connections (e.g. iptables DROP / VPC partition) in 1.5s
            // instead of Linux's default ~15 minute TCP retransmission timeout.
            const TCP_USER_TIMEOUT: u32 = 18;
            const user_timeout_ms: c_uint = 1500;
            std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, TCP_USER_TIMEOUT, std.mem.asBytes(&user_timeout_ms)) catch {};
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
            enableRaftTcpNoDelay(stream.socket.handle);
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
            self.threads_mutex.lockUncancelable(self.io);
            if (self.conn_threads.items.len >= 256) {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            }
            self.conn_threads.ensureUnusedCapacity(self.allocator, 1) catch {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            slot.thread = std.Thread.spawn(.{}, readerLoop, .{ self, stream, slot }) catch {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            self.conn_threads.appendAssumeCapacity(slot);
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

    /// Non-blocking per-peer outbound enqueue so `RaftNode.step()` never performs blocking TCP I/O
    /// while `engine_mutex` is held, and a blackholed peer can NEVER stall healthy peers.
    fn sendForGroup(self: *PeerTcpRaftNetwork, group_id: u32, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        if (self.stop_requested.load(.acquire)) return;
        const ps = self.peer_senders.get(to) orelse return error.InvalidNode;

        const dup = self.allocator.dupe(u8, payload) catch return error.OutOfMemory;
        ps.queue_mutex.lockUncancelable(self.io);
        if (ps.queueLen() >= max_peer_outbound_frames) {
            ps.dropOldestLocked(self.allocator);
        }
        ps.queue.append(self.allocator, .{
            .group_id = group_id,
            .from = from,
            .to = to,
            .payload = dup,
        }) catch {
            ps.queue_mutex.unlock(self.io);
            self.allocator.free(dup);
            return error.OutOfMemory;
        };
        ps.queue_cond.signal(self.io);
        ps.queue_mutex.unlock(self.io);
    }

    fn peerSenderLoop(ps: *PeerSender) void {
        const self = ps.net;
        var batch: std.ArrayList(OutboundFrame) = .empty;
        var batch_head: usize = 0;
        defer {
            for (batch.items[batch_head..]) |f| self.allocator.free(f.payload);
            batch.deinit(self.allocator);
        }

        while (true) {
            ps.queue_mutex.lockUncancelable(self.io);
            while (ps.queueLen() == 0 and !self.stop_requested.load(.acquire)) {
                ps.queue_cond.waitUncancelable(self.io, &ps.queue_mutex);
            }
            if (self.stop_requested.load(.acquire)) {
                ps.queue_mutex.unlock(self.io);
                return;
            }
            std.mem.swap(std.ArrayList(OutboundFrame), &batch, &ps.queue);
            batch_head = ps.queue_head;
            ps.queue_head = 0;
            ps.queue_mutex.unlock(self.io);

            for (batch.items[batch_head..]) |f| {
                if (!self.stop_requested.load(.acquire)) {
                    sendFrameToPeer(ps, f.group_id, f.from, f.payload);
                }
                self.allocator.free(f.payload);
            }
            batch.clearRetainingCapacity();
            batch_head = 0;
        }
    }

    fn closePeerConn(ps: *PeerSender) void {
        const self = ps.net;
        ps.conn_mutex.lockUncancelable(self.io);
        const old = ps.conn;
        ps.conn = null;
        ps.conn_mutex.unlock(self.io);
        if (old) |oc_val| {
            var oc = oc_val;
            oc.channel.deinit();
            oc.stream.close(self.io);
        }
    }

    fn sendFrameToPeer(ps: *PeerSender, group_id: u32, from: NodeId, payload: []const u8) void {
        const self = ps.net;
        if (self.stop_requested.load(.acquire)) return;

        var hdr: [tcp_raft_hdr_len]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], group_id, .little);
        std.mem.writeInt(u32, hdr[4..8], from, .little);
        std.mem.writeInt(u32, hdr[8..12], @intCast(payload.len), .little);

        const now_ns = self.clock.nowNs();
        const backoff_ns: i64 = 200 * std.time.ns_per_ms;

        for (0..2) |_| {
            if (ps.conn == null) {
                if (now_ns < ps.retry_after_ns) return;
                const addr = archive.local_object_store.resolveConnectAddress(self.io, ps.endpoint) catch {
                    ps.retry_after_ns = self.clock.nowNs() + backoff_ns;
                    return;
                };
                const s = net_util.connectTcpWithTimeout(addr, 400) catch {
                    ps.retry_after_ns = self.clock.nowNs() + backoff_ns;
                    return;
                };
                enableRaftTcpNoDelay(s.socket.handle);
                const tv = std.posix.timeval{ .sec = 1, .usec = 0 };
                std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
                std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
                var ch = SecureChannel.handshakeInitiatorForRole(s, self.io, self.cluster_secret, .raft_peer, self.self_id) catch {
                    s.close(self.io);
                    ps.retry_after_ns = self.clock.nowNs() + backoff_ns;
                    return;
                };
                if (ch.enabled and ps.peer_id != 0 and ch.peer_node_id != ps.peer_id) {
                    ch.deinit();
                    s.close(self.io);
                    ps.retry_after_ns = self.clock.nowNs() + backoff_ns;
                    return;
                }
                ps.retry_after_ns = 0;
                ps.conn_mutex.lockUncancelable(self.io);
                ps.conn = .{ .stream = s, .channel = ch };
                ps.conn_mutex.unlock(self.io);
            }

            const conn_ptr = &(ps.conn.?);
            const send_ok = blk_send: {
                if (conn_ptr.channel.enabled) {
                    const total = tcp_raft_hdr_len + payload.len;
                    var stack_buf: [4096]u8 = undefined;
                    const heap_buf: ?[]u8 = if (total > stack_buf.len) (self.allocator.alloc(u8, total) catch return) else null;
                    defer if (heap_buf) |hb| self.allocator.free(hb);
                    const buf: []u8 = heap_buf orelse stack_buf[0..total];
                    @memcpy(buf[0..tcp_raft_hdr_len], &hdr);
                    if (payload.len > 0) @memcpy(buf[tcp_raft_hdr_len..], payload);
                    conn_ptr.channel.sendRecordInPlace(conn_ptr.stream, self.io, buf) catch break :blk_send false;
                    break :blk_send true;
                } else {
                    var wbuf: [4096]u8 = undefined;
                    var w = conn_ptr.stream.writer(self.io, &wbuf);
                    writeFrame(&w.interface, &hdr, payload) catch break :blk_send false;
                    break :blk_send true;
                }
            };
            if (send_ok) return;
            closePeerConn(ps);
        }
        ps.retry_after_ns = self.clock.nowNs() + backoff_ns;
    }

    fn writeFrame(w: anytype, hdr: []const u8, payload: []const u8) !void {
        try w.writeAll(hdr);
        if (payload.len > 0) try w.writeAll(payload);
        try w.flush();
    }

    fn enqueueOutboundBatch(self: *PeerTcpRaftNetwork, frames: *std.ArrayList(OutboundFrame)) void {
        if (frames.items.len == 0) return;
        if (self.stop_requested.load(.acquire)) {
            for (frames.items) |f| self.allocator.free(f.payload);
            frames.clearRetainingCapacity();
            return;
        }
        for (frames.items) |f| {
            const ps = self.peer_senders.get(f.to) orelse {
                self.allocator.free(f.payload);
                continue;
            };
            ps.queue_mutex.lockUncancelable(self.io);
            if (ps.queueLen() >= max_peer_outbound_frames) {
                ps.dropOldestLocked(self.allocator);
            }
            ps.queue.append(self.allocator, f) catch {
                self.allocator.free(f.payload);
            };
            ps.queue_cond.signal(self.io);
            ps.queue_mutex.unlock(self.io);
        }
        frames.clearRetainingCapacity();
    }

    fn drainInboundForGroup(self: *PeerTcpRaftNetwork, group_id: u32, dst: *std.ArrayList(NetMessage)) void {
        self.queue_mutex.lockUncancelable(self.io);
        defer self.queue_mutex.unlock(self.io);
        const list = self.inbound_by_group.getPtr(group_id) orelse return;
        if (list.items.len == 0) return;
        dst.appendSlice(self.allocator, list.items) catch return;
        if (self.inbound_bytes_by_group.getPtr(group_id)) |gb| {
            for (list.items) |m| {
                gb.* -|= m.payload.len;
                self.inbound_total_bytes -|= m.payload.len;
            }
        } else {
            for (list.items) |m| {
                self.inbound_total_bytes -|= m.payload.len;
            }
        }
        list.clearRetainingCapacity();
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
    staged_inbound: std.ArrayList(NetMessage) = .empty,
    staged_inbound_head: usize = 0,
    staged_outbound: std.ArrayList(OutboundFrame) = .empty,
    defer_outbound: bool = false,

    fn deinit(self: *GroupNetworkAdapter, allocator: Allocator) void {
        for (self.staged_inbound.items[self.staged_inbound_head..]) |m| {
            m.deinit(allocator);
        }
        self.staged_inbound.deinit(allocator);
        for (self.staged_outbound.items) |f| {
            allocator.free(f.payload);
        }
        self.staged_outbound.deinit(allocator);
    }

    fn hasStagedInbound(self: *const GroupNetworkAdapter) bool {
        return self.staged_inbound_head < self.staged_inbound.items.len;
    }

    /// Drains inbound frames from the shared network queue into this group's local buffer
    /// BEFORE `engine_mutex` is acquired so inbound network locks never contend with LSM/apply.
    fn drainInboundFromNet(self: *GroupNetworkAdapter) void {
        if (self.staged_inbound_head >= self.staged_inbound.items.len) {
            self.staged_inbound.clearRetainingCapacity();
            self.staged_inbound_head = 0;
        }
        self.net.drainInboundForGroup(self.group_id, &self.staged_inbound);
    }

    /// Flushes staged outbound Raft RPC frames to the async TCP sender OUTSIDE `engine_mutex`.
    fn flushOutbound(self: *GroupNetworkAdapter) void {
        if (self.staged_outbound.items.len == 0) return;
        self.net.enqueueOutboundBatch(&self.staged_outbound);
    }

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
        if (self.defer_outbound) {
            if (self.net.stop_requested.load(.acquire)) return;
            if (!self.net.peer_endpoints.contains(to)) return error.InvalidNode;
            const dup = self.net.allocator.dupe(u8, payload) catch return error.OutOfMemory;
            self.staged_outbound.append(self.net.allocator, .{
                .group_id = self.group_id,
                .from = from,
                .to = to,
                .payload = dup,
            }) catch {
                self.net.allocator.free(dup);
                return error.OutOfMemory;
            };
            return;
        }
        return self.net.sendForGroup(self.group_id, from, to, payload);
    }

    fn pollRecvImpl(ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *GroupNetworkAdapter = @ptrCast(@alignCast(ptr));
        if (node != self.net.self_id) return null;
        if (self.staged_inbound_head < self.staged_inbound.items.len) {
            const msg = self.staged_inbound.items[self.staged_inbound_head];
            self.staged_inbound_head += 1;
            if (self.staged_inbound_head >= self.staged_inbound.items.len) {
                self.staged_inbound.clearRetainingCapacity();
                self.staged_inbound_head = 0;
            }
            const dup = allocator.dupe(u8, msg.payload) catch {
                self.net.allocator.free(msg.payload);
                return error.OutOfMemory;
            };
            self.net.allocator.free(msg.payload);
            return .{
                .from = msg.from,
                .to = msg.to,
                .payload = dup,
            };
        }
        if (self.defer_outbound) return null;
        return self.net.pollRecvForGroup(self.group_id, node, allocator);
    }

    fn tickImpl(_: *anyopaque) void {}
};

const readExactPoll = net_util.readExactPoll;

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

const max_raft_propose_batch: usize = 64;

const ProposeWaiter = struct {
    cmd: RaftCommand,
    done: bool = false,
    result: consensus.BatchProposalOutcome = .{ .not_leader = .{ .leader_hint = null } },
    cond: std.Io.Condition = .init,
    next: ?*ProposeWaiter = null,
};

const RaftGroupSlot = struct {
    group_id: u32,
    group_name: []u8,
    adapter: *GroupNetworkAdapter,
    rng: Rng,
    raft: RaftNode,
    mutex: std.Io.Mutex = .init,
    commit_cond: std.Io.Condition = .init,
    batch_mutex: std.Io.Mutex = .init,
    batch_head: ?*ProposeWaiter = null,
    batch_tail: ?*ProposeWaiter = null,
    batch_leader_active: bool = false,
    last_applied: u64 = 0,
    consecutive_step_errors: u32 = 0,
    last_step_err: ?[]const u8 = null,
    last_schema_lag_log_ns: i64 = 0,
};

/// Live Multi-Raft consensus runner attached to `ServerRuntime` in `--mode=core` when `--peers` is configured.
/// Supports `1..N` independent Raft groups (`--raft-groups=N`) multiplexed over a single TCP listener:
/// - Group 0 handles cluster-wide metadata/catalog (RLS, memberships, indexes, boundaries) and single-group workloads.
/// - When `N > 1`, data mutations are deterministically sharded across groups `0..N-1` by `partition_id`
///   with staggered election timeouts so leaders naturally distribute across Core nodes for horizontal write scaling.
///
/// Locking architecture:
/// - `groups_map_mutex` is a tiny leaf lock ONLY for looking up `*RaftGroupSlot` pointers.
/// - Each `RaftGroupSlot` owns an independent `mutex` and `commit_cond`, so status inspection,
///   idle tick checks, inbound network draining, outbound TCP flushing, and condition waits on
///   one group never contend on `engine_mutex` or stall other groups' slots.
/// - Shared `engine_mutex` is acquired strictly inside `gs.mutex` ONLY when a group has pending
///   work (shared LSM/apply or proposal append), with inbound frames pre-drained before lock
///   acquisition and outbound Raft RPC packets flushed to TCP outside `engine_mutex`.
pub const CoreRaftEngine = struct {
    allocator: Allocator,
    io: std.Io,
    engine_mutex: *std.Io.Mutex,
    engine_rwlock: ?*std.Io.RwLock = null,
    node_id: NodeId,
    all_ids: []NodeId,
    net: *PeerTcpRaftNetwork,
    groups_map_mutex: std.Io.Mutex = .init,
    groups: []RaftGroupSlot,
    stop_requested: std.atomic.Value(bool) = .init(false),
    tick_wake_mutex: std.Io.Mutex = .init,
    tick_wake_cond: std.Io.Condition = .init,
    tick_wake_pending: bool = false,
    tick_thread: ?std.Thread = null,
    cb_mutex: std.Io.Mutex = .init,
    on_apply_cb: ?ApplyNotifyCallback = null,
    on_core_deltas_cb: ?ApplyNotifyCallback = null,

    inline fn lockEngineExclusive(self: *CoreRaftEngine) void {
        self.engine_mutex.lockUncancelable(self.io);
        if (self.engine_rwlock) |rw| rw.lockUncancelable(self.io);
    }

    inline fn unlockEngineExclusive(self: *CoreRaftEngine) void {
        if (self.engine_rwlock) |rw| rw.unlock(self.io);
        self.engine_mutex.unlock(self.io);
    }

    pub fn start(
        allocator: Allocator,
        io: std.Io,
        engine_mutex: *std.Io.Mutex,
        engine_rwlock: ?*std.Io.RwLock,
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
                gs.adapter.deinit(allocator);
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
            .engine_rwlock = engine_rwlock,
            .node_id = self_id,
            .all_ids = all_ids,
            .net = net,
            .groups = groups,
        };

        self.net.setInboundWakeCallback(self, onNetInboundWake);
        errdefer self.net.setInboundWakeCallback(null, null);

        self.tick_thread = try std.Thread.spawn(.{}, tickLoop, .{self});
        return self;
    }

    fn onNetInboundWake(ptr: *anyopaque) void {
        const self: *CoreRaftEngine = @ptrCast(@alignCast(ptr));
        self.wakeTickLoop();
    }

    fn wakeTickLoop(self: *CoreRaftEngine) void {
        self.tick_wake_mutex.lockUncancelable(self.io);
        self.tick_wake_pending = true;
        self.tick_wake_cond.signal(self.io);
        self.tick_wake_mutex.unlock(self.io);
    }

    fn getGroupSlot(self: *CoreRaftEngine, group_id: u32) *RaftGroupSlot {
        self.groups_map_mutex.lockUncancelable(self.io);
        defer self.groups_map_mutex.unlock(self.io);
        const idx: usize = if (group_id < self.groups.len) group_id else 0;
        return &self.groups[idx];
    }

    fn anyPeerNeedsSnapshotLocked(r: *const RaftNode) bool {
        if (r.role != .leader) return false;
        const snap_idx = r.log.snapshotIndex();
        if (snap_idx == 0) return false;
        for (r.peers) |peer| {
            const next_idx = r.next_index.get(peer) orelse (r.log.lastIndex() + 1);
            if (next_idx <= snap_idx) return true;
        }
        return false;
    }

    fn countConfirmedReadsLocked(r: *const RaftNode) usize {
        var c: usize = 0;
        for (r.pending_reads.items) |pr| {
            if (pr.quorum_confirmed) c += 1;
        }
        return c;
    }

    fn fireApplyCallbacks(self: *CoreRaftEngine) void {
        self.cb_mutex.lockUncancelable(self.io);
        const cb1 = self.on_apply_cb;
        const cb2 = self.on_core_deltas_cb;
        self.cb_mutex.unlock(self.io);

        if (cb1) |c| c.onApply(c.ptr);
        if (cb2) |c| c.onApply(c.ptr);
    }

    fn hasInboundLocked(self: *CoreRaftEngine, gs: *const RaftGroupSlot) bool {
        return gs.adapter.hasStagedInbound() or self.net.hasInboundForGroup(gs.group_id);
    }

    /// Returns `true` iff `gs` has consensus or state-machine work due right now (inbound RPCs,
    /// unapplied committed entries, leader uncommitted entries or pending ReadIndex requests,
    /// elapsed heartbeat/election/snapshot timers, or auto-compaction).
    /// Called under `gs.mutex` WITHOUT `engine_mutex` so idle groups never contend on `engine_mutex`.
    fn hasPendingWorkLocked(self: *CoreRaftEngine, gs: *const RaftGroupSlot) bool {
        if (self.hasInboundLocked(gs)) return true;
        const r = &gs.raft;
        if (r.commit_index > r.applied_index) return true;
        if (r.role == .leader and (r.pending_reads.items.len > 0 or r.log.lastIndex() > r.commit_index)) {
            return true;
        }
        const now = self.net.clock.nowNs();
        switch (r.role) {
            .leader => {
                if (r.peers.len > 0 and (now - r.last_heartbeat_sent_ns) >= r.config.heartbeat_interval_ns) {
                    return true;
                }
            },
            .follower, .candidate => {
                if (now >= r.election_deadline_ns) return true;
            },
        }
        if (r.inbound_snap) |*isnap| {
            if (r.config.inbound_snapshot_timeout_ns > 0 and
                now - isnap.last_chunk_ns > r.config.inbound_snapshot_timeout_ns)
            {
                return true;
            }
        }
        if (r.autoCompactTargetIndex() != null) {
            return true;
        }
        return false;
    }

    /// Runs a single Raft `step()` on `gs` while `gs.mutex` is held by the caller.
    /// Completely skips `engine_mutex` when `hasPendingWorkLocked(gs)` is false.
    /// When work is due, drains inbound RPCs before acquiring `engine_mutex`, holds `engine_mutex`
    /// only around `gs.raft.step()` (LSM/apply), flushes outbound Raft RPCs to TCP outside
    /// `engine_mutex`, and broadcasts `gs.commit_cond` on any state change.
    /// Returns `true` if `applied_index` advanced past `gs.last_applied`.
    fn stepGroupLocked(self: *CoreRaftEngine, gs: *RaftGroupSlot) bool {
        if (!self.hasPendingWorkLocked(gs)) return false;

        const prev_applied = gs.raft.applied_index;
        const prev_commit = gs.raft.commit_index;
        const prev_role = gs.raft.role;
        const prev_term = gs.raft.currentTerm();
        const had_pending_reads = gs.raft.pending_reads.items.len > 0;
        const prev_confirmed_reads = if (had_pending_reads) countConfirmedReadsLocked(&gs.raft) else 0;

        gs.adapter.drainInboundFromNet();
        gs.adapter.defer_outbound = true;
        self.lockEngineExclusive();
        const step_res = gs.raft.step();
        self.unlockEngineExclusive();
        gs.adapter.defer_outbound = false;
        gs.adapter.flushOutbound();

        if (step_res) |_| {
            gs.consecutive_step_errors = 0;
            gs.last_step_err = null;
            gs.last_schema_lag_log_ns = 0;
        } else |err| {
            gs.consecutive_step_errors +|= 1;
            gs.last_step_err = @errorName(err);
            // Throttle retryable `SchemaVersionLagging` logs to at most once per second per group.
            const should_log = if (err == error.SchemaVersionLagging) blk: {
                const now = self.net.clock.nowNs();
                if (gs.last_schema_lag_log_ns == 0 or (now - gs.last_schema_lag_log_ns) >= std.time.ns_per_s) {
                    gs.last_schema_lag_log_ns = now;
                    break :blk true;
                }
                break :blk false;
            } else true;
            if (should_log) {
                logger.err(self.io, "raft", "raft group step failed", &.{
                    logger.Field.uint("group_id", gs.group_id),
                    logger.Field.uint("term", gs.raft.currentTerm()),
                    logger.Field.uint("applied_index", gs.raft.applied_index),
                    logger.Field.uint("consecutive_errors", gs.consecutive_step_errors),
                    logger.Field.str("error", @errorName(err)),
                });
            }
        }

        var applied_advanced = false;
        if (gs.raft.applied_index > gs.last_applied) {
            gs.last_applied = gs.raft.applied_index;
            applied_advanced = true;
        }

        const cur_confirmed_reads = if (had_pending_reads) countConfirmedReadsLocked(&gs.raft) else 0;
        const state_changed = applied_advanced or
            gs.raft.applied_index != prev_applied or
            gs.raft.commit_index != prev_commit or
            gs.raft.role != prev_role or
            gs.raft.currentTerm() != prev_term or
            (had_pending_reads and (cur_confirmed_reads != prev_confirmed_reads or gs.raft.pending_reads.items.len == 0));

        if (state_changed) {
            gs.commit_cond.broadcast(self.io);
        }
        return applied_advanced;
    }

    fn pollProposalLocked(self: *CoreRaftEngine, gs: *RaftGroupSlot, index: u64, term: u64) consensus.ProposalPollResult {
        // Fast path: result is cached in `applied_results` or entry has not yet been applied,
        // so `pollProposal` never touches shared `PartitionEngine` / `BoundaryRegistry`.
        const may_lookup_receipt = (index <= gs.raft.applied_index) and !gs.raft.applied_results.contains(index);
        if (may_lookup_receipt) {
            self.lockEngineExclusive();
            defer self.unlockEngineExclusive();
            return gs.raft.pollProposal(index, term);
        }
        return gs.raft.pollProposal(index, term);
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
        self.wakeTickLoop();

        const gcount = self.groupCount();
        for (0..gcount) |gi| {
            const gs = self.getGroupSlot(@intCast(gi));
            gs.batch_mutex.lockUncancelable(self.io);
            var cur = gs.batch_head;
            while (cur) |w| {
                const nxt = w.next;
                w.next = null;
                w.result = .{ .not_leader = .{ .leader_hint = null } };
                w.done = true;
                w.cond.signal(self.io);
                cur = nxt;
            }
            gs.batch_head = null;
            gs.batch_tail = null;
            gs.batch_mutex.unlock(self.io);

            gs.mutex.lockUncancelable(self.io);
            gs.commit_cond.broadcast(self.io);
            gs.mutex.unlock(self.io);
        }

        if (self.tick_thread) |t| t.join();
        // Detach wakeup hook and tear down network threads BEFORE destroying `self`
        // so no inbound reader thread can invoke `onNetInboundWake` after free.
        self.net.setInboundWakeCallback(null, null);
        self.net.destroy();

        for (self.groups) |*gs| {
            gs.raft.deinit();
            gs.adapter.deinit(self.allocator);
            self.allocator.destroy(gs.adapter);
            self.allocator.free(gs.group_name);
        }
        self.allocator.free(self.groups);
        self.allocator.free(self.all_ids);
        self.allocator.destroy(self);
    }

    pub fn groupCount(self: *CoreRaftEngine) u32 {
        self.groups_map_mutex.lockUncancelable(self.io);
        defer self.groups_map_mutex.unlock(self.io);
        return @intCast(self.groups.len);
    }

    /// Configures the chunk size used for streamed `InstallSnapshot` transfers across all groups
    /// (default `4 MiB`, configurable e.g. `64 KiB` for tests).
    pub fn setSnapshotChunkBytes(self: *CoreRaftEngine, chunk_bytes: usize) void {
        const eff = @max(@as(usize, 1024), chunk_bytes);
        const gcount = self.groupCount();
        for (0..gcount) |gi| {
            const gs = self.getGroupSlot(@intCast(gi));
            gs.mutex.lockUncancelable(self.io);
            gs.raft.config.snapshot_chunk_bytes = eff;
            gs.mutex.unlock(self.io);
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
        const gs = self.getGroupSlot(group_id);
        gs.mutex.lockUncancelable(self.io);
        defer gs.mutex.unlock(self.io);
        const r = &gs.raft;
        return .{
            .group_id = gs.group_id,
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
            .healthy = gs.consecutive_step_errors < 3,
            .consecutive_step_errors = gs.consecutive_step_errors,
        };
    }

    pub fn allGroupStatusesAlloc(self: *CoreRaftEngine, allocator: Allocator) Allocator.Error![]RaftStatus {
        const gcount = self.groupCount();
        const out = try allocator.alloc(RaftStatus, gcount);
        for (0..gcount) |i| {
            out[i] = self.groupStatus(@intCast(i));
        }
        return out;
    }

    fn isCatalogFreshLocked(self: *CoreRaftEngine, g0_slot: *const RaftGroupSlot) bool {
        const g0 = &g0_slot.raft;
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

    fn isCatalogFresh(self: *CoreRaftEngine) bool {
        if (self.groupCount() <= 1) return true;
        const g0_slot = self.getGroupSlot(0);
        g0_slot.mutex.lockUncancelable(self.io);
        defer g0_slot.mutex.unlock(self.io);
        return self.isCatalogFreshLocked(g0_slot);
    }

    /// Executes a linearizable Raft `ReadIndex` barrier on `group_id` (leader quorum heartbeat +
    /// waiting until `applied_index >= read_index` in the same term).
    /// Uses per-group mutex + `commit_cond.waitTimeout` for microsecond wakeups with zero busy-polling.
    /// In Multi-Raft mode (`groups.len > 1`), data-group reads (`group_id > 0`) also verify
    /// Group 0 security catalog freshness so a partitioned node cannot serve stale RLS/membership state.
    pub fn awaitLinearizableRead(self: *CoreRaftEngine, group_id: u32, timeout_ms: u64) anyerror!ReadBarrierResult {
        const gcount = self.groupCount();
        const gidx: u32 = if (group_id < gcount) group_id else 0;

        // If Multi-Raft and this node is also Group 0 leader, linearize Group 0 first
        // (never nesting Group 0 and Group N mutexes).
        if (gcount > 1 and gidx > 0) {
            const g0_slot = self.getGroupSlot(0);
            g0_slot.mutex.lockUncancelable(self.io);
            const g0_is_leader = g0_slot.raft.role == .leader;
            const g0_fresh = if (g0_is_leader) true else self.isCatalogFreshLocked(g0_slot);
            g0_slot.mutex.unlock(self.io);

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

        const gs = self.getGroupSlot(gidx);
        const deadline_ns = self.net.clock.nowNs() + @as(i64, @intCast(timeout_ms)) * std.time.ns_per_ms;
        var applied_locally = false;
        defer if (applied_locally) self.fireApplyCallbacks();

        const result: ReadBarrierResult = blk_wait: {
            gs.mutex.lockUncancelable(self.io);
            defer gs.mutex.unlock(self.io);

            if (gs.raft.role != .leader) break :blk_wait .{ .not_leader = gs.raft.leader_id };

            const need_eng = anyPeerNeedsSnapshotLocked(&gs.raft);
            gs.adapter.defer_outbound = true;
            if (need_eng) self.lockEngineExclusive();
            const start_res = gs.raft.startReadIndex();
            if (need_eng) self.unlockEngineExclusive();
            gs.adapter.defer_outbound = false;
            gs.adapter.flushOutbound();

            const rid = switch (try start_res) {
                .not_leader => |nl| break :blk_wait .{ .not_leader = nl.leader_hint },
                .started => |s| s.request_id,
            };

            if (gs.raft.peers.len == 0 or gs.raft.commit_index > gs.raft.applied_index or self.hasInboundLocked(gs)) {
                if (self.stepGroupLocked(gs)) applied_locally = true;
            }

            while (true) {
                if (self.stop_requested.load(.acquire)) break :blk_wait .{ .not_leader = null };

                const polled = gs.raft.pollReadIndex(rid);
                switch (polled) {
                    .ready => break :blk_wait .ready,
                    .not_leader => |nl| break :blk_wait .{ .not_leader = nl.leader_hint },
                    .pending => {},
                }

                if (self.hasInboundLocked(gs)) {
                    if (self.stepGroupLocked(gs)) applied_locally = true;
                    continue;
                }

                const now_ns = self.net.clock.nowNs();
                if (now_ns >= deadline_ns) break :blk_wait .timeout;
                const rem_ns = deadline_ns - now_ns;
                const wait_ns: i96 = @min(@as(i96, rem_ns), @as(i96, 50 * std.time.ns_per_ms));
                gs.commit_cond.waitTimeout(self.io, &gs.mutex, .{
                    .duration = .{
                        .raw = std.Io.Duration.fromNanoseconds(wait_ns),
                        .clock = .awake,
                    },
                }) catch {};
            }
        };

        if (result == .ready and gcount > 1 and gidx > 0) {
            if (!self.isCatalogFresh()) return .timeout;
        }
        return result;
    }

    /// Compacts Raft log up to `applied_index` for `group_id` (forcing `InstallSnapshot` for lagging followers).
    pub fn compactGroupLog(self: *CoreRaftEngine, group_id: u32) anyerror!u64 {
        const gs = self.getGroupSlot(group_id);
        gs.mutex.lockUncancelable(self.io);
        defer gs.mutex.unlock(self.io);
        const r = &gs.raft;
        if (r.applied_index > r.log.snapshotIndex()) {
            self.lockEngineExclusive();
            defer self.unlockEngineExclusive();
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

    /// Leader-Follower Proposal Batcher for `gs`: coalesces concurrent client writes on the
    /// same Raft group into ONE `RaftNode.proposeCommandBatch` (`1 fsync` + `1 AppendEntries`
    /// RPC for up to 64 concurrent proposals) and pipelines subsequent batches while earlier
    /// batches await quorum replication over the VPC.
    fn submitCommandBatched(self: *CoreRaftEngine, gs: *RaftGroupSlot, cmd: RaftCommand) consensus.BatchProposalOutcome {
        var waiter = ProposeWaiter{ .cmd = cmd };

        gs.batch_mutex.lockUncancelable(self.io);
        if (self.stop_requested.load(.acquire)) {
            gs.batch_mutex.unlock(self.io);
            return .{ .not_leader = .{ .leader_hint = null } };
        }
        if (gs.batch_tail) |tail| {
            tail.next = &waiter;
            gs.batch_tail = &waiter;
        } else {
            gs.batch_head = &waiter;
            gs.batch_tail = &waiter;
        }

        while (!waiter.done and gs.batch_leader_active) {
            waiter.cond.waitUncancelable(self.io, &gs.batch_mutex);
        }
        if (waiter.done) {
            const res = waiter.result;
            gs.batch_mutex.unlock(self.io);
            return res;
        }

        // Become batch leader and drain up to `max_raft_propose_batch` queued proposals.
        gs.batch_leader_active = true;
        var batch_waiters: [max_raft_propose_batch]*ProposeWaiter = undefined;
        var batch_cmds: [max_raft_propose_batch]RaftCommand = undefined;
        var batch_out: [max_raft_propose_batch]consensus.BatchProposalOutcome = undefined;
        var count: usize = 0;
        while (count < max_raft_propose_batch) {
            const head = gs.batch_head orelse break;
            gs.batch_head = head.next;
            if (gs.batch_head == null) gs.batch_tail = null;
            head.next = null;
            batch_waiters[count] = head;
            batch_cmds[count] = head.cmd;
            count += 1;
        }
        gs.batch_mutex.unlock(self.io);

        // Execute batched Raft log append + outbound AppendEntries OUTSIDE `batch_mutex`
        // so arriving clients can queue immediately into the next pipelined batch!
        var batch_err: ?anyerror = null;
        if (count > 0) {
            gs.mutex.lockUncancelable(self.io);
            if (gs.raft.role != .leader) {
                const hint = gs.raft.leader_id;
                gs.mutex.unlock(self.io);
                for (0..count) |i| batch_out[i] = .{ .not_leader = .{ .leader_hint = hint } };
            } else {
                gs.adapter.defer_outbound = true;
                self.lockEngineExclusive();
                gs.raft.proposeCommandBatch(batch_cmds[0..count], batch_out[0..count]) catch |err| {
                    batch_err = err;
                };
                self.unlockEngineExclusive();
                gs.adapter.defer_outbound = false;
                gs.adapter.flushOutbound();
                gs.mutex.unlock(self.io);
            }
        }

        gs.batch_mutex.lockUncancelable(self.io);
        for (0..count) |i| {
            const w = batch_waiters[i];
            w.result = if (batch_err) |e| .{ .err = e } else batch_out[i];
            w.done = true;
            if (w != &waiter) {
                w.cond.signal(self.io);
            }
        }
        gs.batch_leader_active = false;
        if (gs.batch_head) |next_head| {
            next_head.cond.signal(self.io);
        }
        // Handle rare edge case where `&waiter` wasn't inside the first 64 popped items
        while (!waiter.done) {
            if (!gs.batch_leader_active) {
                // Re-enter leadership if nobody else took over
                gs.batch_mutex.unlock(self.io);
                return self.submitCommandBatchedWaitRemaining(gs, &waiter);
            }
            waiter.cond.waitUncancelable(self.io, &gs.batch_mutex);
        }
        const my_res = waiter.result;
        gs.batch_mutex.unlock(self.io);
        return my_res;
    }

    fn submitCommandBatchedWaitRemaining(self: *CoreRaftEngine, gs: *RaftGroupSlot, waiter: *ProposeWaiter) consensus.BatchProposalOutcome {
        gs.batch_mutex.lockUncancelable(self.io);
        while (!waiter.done) {
            if (!gs.batch_leader_active) {
                gs.batch_leader_active = true;
                var batch_waiters: [max_raft_propose_batch]*ProposeWaiter = undefined;
                var batch_cmds: [max_raft_propose_batch]RaftCommand = undefined;
                var batch_out: [max_raft_propose_batch]consensus.BatchProposalOutcome = undefined;
                var count: usize = 0;
                while (count < max_raft_propose_batch) {
                    const head = gs.batch_head orelse break;
                    gs.batch_head = head.next;
                    if (gs.batch_head == null) gs.batch_tail = null;
                    head.next = null;
                    batch_waiters[count] = head;
                    batch_cmds[count] = head.cmd;
                    count += 1;
                }
                gs.batch_mutex.unlock(self.io);

                var batch_err: ?anyerror = null;
                if (count > 0) {
                    gs.mutex.lockUncancelable(self.io);
                    if (gs.raft.role != .leader) {
                        const hint = gs.raft.leader_id;
                        gs.mutex.unlock(self.io);
                        for (0..count) |i| batch_out[i] = .{ .not_leader = .{ .leader_hint = hint } };
                    } else {
                        gs.adapter.defer_outbound = true;
                        self.lockEngineExclusive();
                        gs.raft.proposeCommandBatch(batch_cmds[0..count], batch_out[0..count]) catch |err| {
                            batch_err = err;
                        };
                        self.unlockEngineExclusive();
                        gs.adapter.defer_outbound = false;
                        gs.adapter.flushOutbound();
                        gs.mutex.unlock(self.io);
                    }
                }

                gs.batch_mutex.lockUncancelable(self.io);
                for (0..count) |i| {
                    const w = batch_waiters[i];
                    w.result = if (batch_err) |e| .{ .err = e } else batch_out[i];
                    w.done = true;
                    if (w != waiter) w.cond.signal(self.io);
                }
                gs.batch_leader_active = false;
                if (gs.batch_head) |nh| nh.cond.signal(self.io);
                continue;
            }
            waiter.cond.waitUncancelable(self.io, &gs.batch_mutex);
        }
        const res = waiter.result;
        gs.batch_mutex.unlock(self.io);
        return res;
    }

    pub fn proposeAndAwaitCommandOnGroup(
        self: *CoreRaftEngine,
        group_id: u32,
        cmd: RaftCommand,
        timeout_ms: u64,
    ) anyerror!ProposeWaitResult {
        const gs = self.getGroupSlot(group_id);
        const deadline_ns = self.net.clock.nowNs() + @as(i64, @intCast(timeout_ms)) * std.time.ns_per_ms;
        var applied_locally = false;
        defer if (applied_locally) self.fireApplyCallbacks();

        const submit = self.submitCommandBatched(gs, cmd);
        const prop = switch (submit) {
            .not_leader => |nl| return .{ .not_leader = nl.leader_hint },
            .err => |err| {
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
            },
            .proposed => |p| p,
        };

        gs.mutex.lockUncancelable(self.io);
        defer gs.mutex.unlock(self.io);

        if (gs.raft.peers.len == 0 or gs.raft.commit_index > gs.raft.applied_index or self.hasInboundLocked(gs)) {
            if (self.stepGroupLocked(gs)) applied_locally = true;
        }

        while (true) {
            if (self.stop_requested.load(.acquire)) return .{ .not_leader = null };

            const polled = self.pollProposalLocked(gs, prop.index, prop.term);
            switch (polled) {
                .committed => |outcome| return .{ .committed = outcome },
                .not_leader => |nl| return .{ .not_leader = nl.leader_hint },
                .pending => {},
            }

            if (self.hasInboundLocked(gs)) {
                if (self.stepGroupLocked(gs)) applied_locally = true;
                continue;
            }

            const now_ns = self.net.clock.nowNs();
            if (now_ns >= deadline_ns) return .timeout;
            const rem_ns = deadline_ns - now_ns;
            const wait_ns: i96 = @min(@as(i96, rem_ns), @as(i96, 50 * std.time.ns_per_ms));
            gs.commit_cond.waitTimeout(self.io, &gs.mutex, .{
                .duration = .{
                    .raw = std.Io.Duration.fromNanoseconds(wait_ns),
                    .clock = .awake,
                },
            }) catch {};
        }
    }

    pub fn proposeAndAwaitAdminCommand(
        self: *CoreRaftEngine,
        cmd: RaftCommand,
        timeout_ms: u64,
    ) anyerror!AdminProposeWaitResult {
        const gs = self.getGroupSlot(0);
        const deadline_ns = self.net.clock.nowNs() + @as(i64, @intCast(timeout_ms)) * std.time.ns_per_ms;
        var applied_locally = false;
        defer if (applied_locally) self.fireApplyCallbacks();

        gs.mutex.lockUncancelable(self.io);
        defer gs.mutex.unlock(self.io);

        if (gs.raft.role != .leader) return .{ .not_leader = gs.raft.leader_id };

        gs.adapter.defer_outbound = true;
        self.lockEngineExclusive();
        const submit_res = gs.raft.proposeCommand(cmd);
        self.unlockEngineExclusive();
        gs.adapter.defer_outbound = false;
        gs.adapter.flushOutbound();

        const submit = try submit_res;
        const prop = switch (submit) {
            .not_leader => |nl| return .{ .not_leader = nl.leader_hint },
            .proposed => |p| p,
        };

        if (gs.raft.peers.len == 0 or gs.raft.commit_index > gs.raft.applied_index or self.hasInboundLocked(gs)) {
            if (self.stepGroupLocked(gs)) applied_locally = true;
        }

        while (true) {
            if (self.stop_requested.load(.acquire)) return .{ .not_leader = null };

            const r = &gs.raft;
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

            if (self.hasInboundLocked(gs)) {
                if (self.stepGroupLocked(gs)) applied_locally = true;
                continue;
            }

            const now_ns = self.net.clock.nowNs();
            if (now_ns >= deadline_ns) return .timeout;
            const rem_ns = deadline_ns - now_ns;
            const wait_ns: i96 = @min(@as(i96, rem_ns), @as(i96, 50 * std.time.ns_per_ms));
            gs.commit_cond.waitTimeout(self.io, &gs.mutex, .{
                .duration = .{
                    .raw = std.Io.Duration.fromNanoseconds(wait_ns),
                    .clock = .awake,
                },
            }) catch {};
        }
    }

    fn tickLoop(self: *CoreRaftEngine) void {
        while (!self.stop_requested.load(.acquire)) {
            var any_applied = false;
            var skipped_busy = false;
            const gcount = self.groupCount();

            for (0..gcount) |gi| {
                const gs = self.getGroupSlot(@intCast(gi));
                // Per-group `gs.mutex` protects Raft state and network staging; non-blocking tryLock
                // avoids stalling other groups' slots, while `stepGroupLocked` skips idle groups
                // completely and acquires shared `engine_mutex` only briefly around `gs.raft.step()`
                // for shared LSM/apply, flushing outbound TCP frames outside `engine_mutex`.
                if (!gs.mutex.tryLock()) {
                    skipped_busy = true;
                    continue;
                }
                const applied = self.stepGroupLocked(gs);
                gs.mutex.unlock(self.io);
                if (applied) any_applied = true;
            }

            if (any_applied) {
                self.fireApplyCallbacks();
            }

            self.tick_wake_mutex.lockUncancelable(self.io);
            if (!self.tick_wake_pending and !self.stop_requested.load(.acquire)) {
                const wait_ms: i64 = if (skipped_busy) 1 else 5;
                self.tick_wake_cond.waitTimeout(self.io, &self.tick_wake_mutex, .{
                    .duration = .{
                        .raw = std.Io.Duration.fromMilliseconds(wait_ms),
                        .clock = .awake,
                    },
                }) catch {};
            }
            self.tick_wake_pending = false;
            self.tick_wake_mutex.unlock(self.io);
        }
    }
};

test "per-group lock independence keeps Group 1 ticking and committing while Group 0 mutex is held" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix_io = io_mod.PosixStorageIO.init(alloc, io, tmp.dir);
    defer posix_io.deinit();
    var real_clock = io_mod.RealClock.init(io);
    const clk = real_clock.clock();

    var lsm = try zdb_core.storage.LsmEngine.open(alloc, posix_io.storageIO(), clk, ".", .{
        .enable_group_commit = false,
        .background_compaction = false,
    });
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(alloc, 4);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(alloc);
    defer rls.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var ms = security.MembershipStore.init(alloc, &tracker);
    defer ms.deinit();

    var pe = try partition.PartitionEngine.init(
        alloc,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        ms.lookup(),
        &tracker,
        .{},
        clk,
    );
    defer pe.deinit();

    var engine_mutex: std.Io.Mutex = .init;
    const engine = try CoreRaftEngine.start(
        alloc,
        io,
        &engine_mutex,
        null,
        "1",
        "127.0.0.1:0",
        &.{}, // single-node 2-group Multi-Raft
        "",
        "",
        2,
        clk,
        &pe,
        &rls,
        &ms,
        &tracker,
        &boundaries,
    );
    defer engine.destroy();

    // Hold Group 0's per-group mutex to simulate Group 0 being stalled on snapshot install / heavy apply.
    const g0 = engine.getGroupSlot(0);
    g0.mutex.lockUncancelable(io);
    defer g0.mutex.unlock(io);

    // While Group 0 is completely blocked, Group 1 MUST still elect itself leader via tickLoop
    // and serve groupStatus(1) without blocking on Group 0!
    var g1_leader = false;
    for (0..80) |_| {
        const st1 = engine.groupStatus(1);
        if (st1.role == .leader) {
            g1_leader = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expect(g1_leader);

    // Propose & commit a mutation on Group 1 while Group 0's mutex is STILL held!
    const p = try model.Path.parse("/orgs/acme/users/u1");
    const fields = [_]model.Field{
        .{ .key = "name", .value = .{ .string = "hello-g1" } },
    };
    const env = MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = p,
        .payload = .{ .object = &fields },
    };
    const prop_res = try engine.proposeAndAwaitMutationForGroup(1, env, null, 2000);
    switch (prop_res) {
        .committed => |out| {
            defer out.deinit(alloc);
            try testing.expect(out == .ok);
        },
        else => return error.TestUnexpectedResult,
    }

    // Linearizable ReadIndex on Group 1 (with Group 0 locked) would check catalog freshness;
    // verify direct Group 1 applied_index advanced cleanly while Group 0 remained untouched.
    const st1_after = engine.groupStatus(1);
    try testing.expect(st1_after.applied_index >= 2);
}

test "condition variable wakeup delivers fast commit and ReadIndex completion" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix_io = io_mod.PosixStorageIO.init(alloc, io, tmp.dir);
    defer posix_io.deinit();
    var real_clock = io_mod.RealClock.init(io);
    const clk = real_clock.clock();

    var lsm = try zdb_core.storage.LsmEngine.open(alloc, posix_io.storageIO(), clk, ".", .{
        .enable_group_commit = false,
        .background_compaction = false,
    });
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(alloc, 4);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(alloc);
    defer rls.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var ms = security.MembershipStore.init(alloc, &tracker);
    defer ms.deinit();

    var pe = try partition.PartitionEngine.init(
        alloc,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        ms.lookup(),
        &tracker,
        .{},
        clk,
    );
    defer pe.deinit();

    var engine_mutex: std.Io.Mutex = .init;
    const engine = try CoreRaftEngine.start(
        alloc,
        io,
        &engine_mutex,
        null,
        "1",
        "127.0.0.1:0",
        &.{},
        "",
        "",
        1,
        clk,
        &pe,
        &rls,
        &ms,
        &tracker,
        &boundaries,
    );
    defer engine.destroy();

    // Wait for single-node leader election
    var elected = false;
    for (0..80) |_| {
        if (engine.status().role == .leader) {
            elected = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expect(elected);

    // Measure direct condition-variable wakeup latency when commit_cond is signaled
    const g0 = engine.getGroupSlot(0);
    const WakeCtx = struct {
        io: std.Io,
        slot: *RaftGroupSlot,
        signaled_ns: std.atomic.Value(i64) = .init(0),
        ready: std.atomic.Value(bool) = .init(false),
        fn run(ctx: *@This(), c: io_mod.Clock) void {
            while (!ctx.ready.load(.acquire)) {
                std.atomic.spinLoopHint();
            }
            ctx.slot.mutex.lockUncancelable(ctx.io);
            ctx.signaled_ns.store(c.nowNs(), .release);
            ctx.slot.commit_cond.broadcast(ctx.io);
            ctx.slot.mutex.unlock(ctx.io);
        }
    };
    var wctx = WakeCtx{ .io = io, .slot = g0 };
    const wake_thread = try std.Thread.spawn(.{}, WakeCtx.run, .{ &wctx, clk });
    g0.mutex.lockUncancelable(io);
    wctx.ready.store(true, .release);
    g0.commit_cond.waitTimeout(io, &g0.mutex, .{
        .duration = .{
            .raw = std.Io.Duration.fromMilliseconds(500),
            .clock = .awake,
        },
    }) catch {};
    const woken_ns = clk.nowNs();
    g0.mutex.unlock(io);
    wake_thread.join();

    const sig_ns = wctx.signaled_ns.load(.acquire);
    try testing.expect(sig_ns > 0);
    // Wakeup latency must be well under 50ms (typically tens of microseconds, never a 2ms poll loop).
    try testing.expect(woken_ns - sig_ns < 50 * std.time.ns_per_ms);

    // Verify ReadIndex barrier and proposal complete cleanly through the condition-variable path
    const rb = try engine.awaitLinearizableRead(0, 2000);
    try testing.expectEqual(ReadBarrierResult.ready, rb);

    const p = try model.Path.parse("/orgs/acme/users/fast");
    const fields = [_]model.Field{
        .{ .key = "name", .value = .{ .string = "ok" } },
    };
    const env = MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m-fast",
        .op = .set,
        .path = p,
        .payload = .{ .object = &fields },
    };
    const pr = try engine.proposeAndAwaitMutation(env, null, 2000);
    switch (pr) {
        .committed => |out| {
            defer out.deinit(alloc);
            try testing.expect(out == .ok);
        },
        else => return error.TestUnexpectedResult,
    }

    // Verify idle group skips `engine_mutex` completely (holding `engine_mutex`
    // does NOT stall `tickLoop` or `groupStatus` when the group has no pending work).
    engine_mutex.lockUncancelable(io);
    io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
    const idle_st = engine.status();
    try testing.expectEqual(Role.leader, idle_st.role);
    g0.mutex.lockUncancelable(io);
    try testing.expect(!engine.hasPendingWorkLocked(g0));
    try testing.expect(!engine.stepGroupLocked(g0));
    g0.mutex.unlock(io);
    engine_mutex.unlock(io);
}

test "idle group with 15,000 applied entries returns hasPendingWorkLocked == false and throttles SchemaVersionLagging logs" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var real_clock = io_mod.RealClock.init(io);
    const clk = real_clock.clock();

    var rng = io_mod.Rng.init(6501);
    var sim_io = io_mod.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try zdb_core.storage.LsmEngine.open(alloc, sim_io.storageIO(), clk, "raft_net_g5_idle", .{
        .enable_group_commit = false,
        .background_compaction = false,
    });
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(alloc);
    defer rls.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var ms = security.MembershipStore.init(alloc, &tracker);
    defer ms.deinit();

    var pe = try partition.PartitionEngine.init(
        alloc,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        ms.lookup(),
        &tracker,
        .{},
        clk,
    );
    defer pe.deinit();

    var engine_mutex: std.Io.Mutex = .init;
    const engine = try CoreRaftEngine.start(
        alloc,
        io,
        &engine_mutex,
        null,
        "1",
        "127.0.0.1:0",
        &.{},
        "",
        "",
        1,
        clk,
        &pe,
        &rls,
        &ms,
        &tracker,
        &boundaries,
    );
    defer engine.destroy();

    var elected = false;
    for (0..80) |_| {
        if (engine.status().role == .leader) {
            elected = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expect(elected);

    const g0 = engine.getGroupSlot(0);
    g0.mutex.lockUncancelable(io);
    const orig_snap = g0.raft.log.hard_state.snapshot_index;
    const orig_applied = g0.raft.applied_index;
    const orig_commit = g0.raft.commit_index;

    // Simulate an idle group with 15,000 applied entries, snapshot_index=5,000,
    // retain_log_entries=10,000, auto_compact_threshold=256.
    // Profitable compaction requires applied_index > 5,000 + 10,000 + 256 = 15,256!
    try testing.expectEqual(@as(u64, 10_000), g0.raft.config.retain_log_entries);
    try testing.expectEqual(@as(u64, 256), g0.raft.config.auto_compact_threshold);

    g0.raft.log.hard_state.snapshot_index = 5_000;
    g0.raft.applied_index = 15_000;
    g0.raft.commit_index = 15_000;
    try testing.expect(!engine.hasPendingWorkLocked(g0));

    // Exact boundary (15,256 == 5,000 + 10,000 + 256) is STILL idle
    g0.raft.applied_index = 15_256;
    g0.raft.commit_index = 15_256;
    try testing.expect(!engine.hasPendingWorkLocked(g0));

    // Crossing the threshold (15,257 > 15,256) triggers profitable compaction work
    g0.raft.applied_index = 15_257;
    g0.raft.commit_index = 15_257;
    try testing.expect(engine.hasPendingWorkLocked(g0));

    // Restore original indices before unlocking
    g0.raft.log.hard_state.snapshot_index = orig_snap;
    g0.raft.applied_index = orig_applied;
    g0.raft.commit_index = orig_commit;
    g0.mutex.unlock(io);

    // Verify retryable SchemaVersionLagging logging is throttled (at most once per second)
    const doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "title", .value = .{ .string = "lagging" } },
    });
    defer doc.deinit(alloc);

    g0.mutex.lockUncancelable(io);
    engine_mutex.lockUncancelable(io);
    const sub = try g0.raft.proposeCommand(.{ .mutate = .{
        .env = .{
            .client_id = "c1",
            .mutation_id = "m-lag-throttle",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/lag1"),
            .payload = doc,
        },
        .min_schema_version = 1,
    } });
    engine_mutex.unlock(io);
    try testing.expect(sub == .proposed);

    _ = engine.stepGroupLocked(g0);
    const first_log_ns = g0.last_schema_lag_log_ns;
    try testing.expect(first_log_ns > 0);
    try testing.expectEqual(@as(u32, 1), g0.consecutive_step_errors);

    // Immediate second retry within <1s MUST keep first_log_ns unchanged (log suppressed!)
    _ = engine.stepGroupLocked(g0);
    try testing.expectEqual(first_log_ns, g0.last_schema_lag_log_ns);
    try testing.expectEqual(@as(u32, 2), g0.consecutive_step_errors);

    // Advance schema_version to 1 so the group cleanly applies and resets throttle state
    engine_mutex.lockUncancelable(io);
    try pe.putSchemaRule(.{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{.{ .name = "title", .field_type = .string, .required = true }},
    });
    engine_mutex.unlock(io);

    _ = engine.stepGroupLocked(g0);
    try testing.expectEqual(@as(u32, 0), g0.consecutive_step_errors);
    try testing.expectEqual(@as(i64, 0), g0.last_schema_lag_log_ns);
    g0.mutex.unlock(io);
}
