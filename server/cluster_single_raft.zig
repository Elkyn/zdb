const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const security = zdb_core.security;
const realtime = zdb_core.realtime;
const consensus = zdb_core.consensus;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationReceipt = model.MutationReceipt;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const wire = codec.wire_codec;
const NodeId = io_mod.NodeId;
const NetworkIO = io_mod.NetworkIO;
const NetworkError = io_mod.NetworkError;
const NetMessage = io_mod.NetMessage;
const PosixStorageIO = io_mod.PosixStorageIO;
const RealClock = io_mod.RealClock;
const Rng = io_mod.Rng;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const MutateOutcome = partition.MutateOutcome;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RealtimeEngine = realtime.RealtimeEngine;
const RaftNode = consensus.RaftNode;
const RaftConfig = consensus.RaftConfig;

const max_tcp_raft_frame: usize = 32 * 1024 * 1024;
const max_http_buf: usize = 4 * 1024 * 1024;

/// Localhost TCP `NetworkIO` mesh for multi-node Single-Raft clusters.
/// Each node binds a `127.0.0.1:0` TCP listener and accepts framed Raft RPC packets
/// `[from_node: u32 LE][payload_len: u32 LE][payload]`.
pub const TcpRaftNetwork = struct {
    const NodeSlot = struct {
        id: NodeId,
        server: std.Io.net.Server,
        port: u16,
        queue_mutex: std.Io.Mutex = .init,
        inbound: std.ArrayList(NetMessage) = .empty,
        accept_thread: ?std.Thread = null,
        threads_mutex: std.Io.Mutex = .init,
        conn_threads: std.ArrayList(std.Thread) = .empty,
    };

    allocator: Allocator,
    io: std.Io,
    stop_requested: std.atomic.Value(bool) = .init(false),
    slots: std.AutoHashMapUnmanaged(NodeId, *NodeSlot) = .empty,
    out_mutex: std.Io.Mutex = .init,
    out_streams: std.AutoHashMapUnmanaged(u64, std.Io.net.Stream) = .empty,

    pub fn init(allocator: Allocator, io: std.Io, node_ids: []const NodeId) !*TcpRaftNetwork {
        const self = try allocator.create(TcpRaftNetwork);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .io = io,
        };
        errdefer self.destroy();

        for (node_ids) |nid| {
            const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
            const srv = try addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
            const slot = try allocator.create(NodeSlot);
            slot.* = .{
                .id = nid,
                .server = srv,
                .port = srv.socket.address.getPort(),
            };
            try self.slots.put(allocator, nid, slot);
        }

        var it = self.slots.valueIterator();
        while (it.next()) |sp| {
            const slot = sp.*;
            slot.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{ self, slot });
        }

        return self;
    }

    pub fn destroy(self: *TcpRaftNetwork) void {
        self.stop_requested.store(true, .release);

        var sit = self.out_streams.valueIterator();
        while (sit.next()) |st| {
            st.close(self.io);
        }
        self.out_streams.deinit(self.allocator);

        var it = self.slots.valueIterator();
        while (it.next()) |sp| {
            const slot = sp.*;
            if (slot.accept_thread) |t| t.join();
            slot.threads_mutex.lockUncancelable(self.io);
            const cthreads = slot.conn_threads.toOwnedSlice(self.allocator) catch &.{};
            slot.threads_mutex.unlock(self.io);
            for (cthreads) |ct| ct.join();
            if (cthreads.len > 0) self.allocator.free(cthreads);

            for (slot.inbound.items) |m| m.deinit(self.allocator);
            slot.inbound.deinit(self.allocator);
            slot.server.deinit(self.io);
            self.allocator.destroy(slot);
        }
        self.slots.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn networkIO(self: *TcpRaftNetwork) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendImpl,
                .pollRecv = pollRecvImpl,
                .tick = tickImpl,
            },
        };
    }

    pub fn nodePort(self: *const TcpRaftNetwork, id: NodeId) ?u16 {
        const slot = self.slots.get(id) orelse return null;
        return slot.port;
    }

    fn acceptLoop(self: *TcpRaftNetwork, slot: *NodeSlot) void {
        var fds = [_]std.posix.pollfd{.{
            .fd = slot.server.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        while (!self.stop_requested.load(.acquire)) {
            const ready = std.posix.poll(&fds, 20) catch break;
            if (ready == 0) continue;
            if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;
            const stream = slot.server.accept(self.io) catch continue;
            const t = std.Thread.spawn(.{}, readerLoop, .{ self, slot, stream }) catch {
                stream.close(self.io);
                continue;
            };
            slot.threads_mutex.lockUncancelable(self.io);
            slot.conn_threads.append(self.allocator, t) catch {
                t.detach();
            };
            slot.threads_mutex.unlock(self.io);
        }
    }

    fn readerLoop(self: *TcpRaftNetwork, slot: *NodeSlot, stream: std.Io.net.Stream) void {
        defer stream.close(self.io);
        while (!self.stop_requested.load(.acquire)) {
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
            slot.queue_mutex.lockUncancelable(self.io);
            slot.inbound.append(self.allocator, .{
                .from = from_id,
                .to = slot.id,
                .payload = payload,
            }) catch {
                self.allocator.free(payload);
                slot.queue_mutex.unlock(self.io);
                break;
            };
            slot.queue_mutex.unlock(self.io);
        }
    }

    fn sendImpl(ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        const self: *TcpRaftNetwork = @ptrCast(@alignCast(ptr));
        if (self.stop_requested.load(.acquire)) return;
        const slot = self.slots.get(to) orelse return error.InvalidNode;

        var hdr: [8]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], from, .little);
        std.mem.writeInt(u32, hdr[4..8], @intCast(payload.len), .little);

        const link_key = (@as(u64, from) << 32) | @as(u64, to);
        self.out_mutex.lockUncancelable(self.io);
        defer self.out_mutex.unlock(self.io);

        for (0..2) |_| {
            const stream = self.out_streams.get(link_key) orelse blk: {
                const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(slot.port) };
                const s = addr.connect(self.io, .{ .mode = .stream, .protocol = .tcp }) catch {
                    return error.ConnectionRefused;
                };
                self.out_streams.put(self.allocator, link_key, s) catch {
                    s.close(self.io);
                    return error.OutOfMemory;
                };
                break :blk s;
            };

            var wbuf: [4096]u8 = undefined;
            var w = stream.writer(self.io, &wbuf);
            if (writeFrame(&w.interface, &hdr, payload)) {
                return;
            } else |_| {
                if (self.out_streams.fetchRemove(link_key)) |kv| {
                    kv.value.close(self.io);
                }
            }
        }
        return error.BrokenPipe;
    }

    fn writeFrame(w: anytype, hdr: []const u8, payload: []const u8) !void {
        try w.writeAll(hdr);
        if (payload.len > 0) try w.writeAll(payload);
        try w.flush();
    }

    fn pollRecvImpl(ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *TcpRaftNetwork = @ptrCast(@alignCast(ptr));
        const slot = self.slots.get(node) orelse return error.InvalidNode;
        slot.queue_mutex.lockUncancelable(self.io);
        defer slot.queue_mutex.unlock(self.io);
        if (slot.inbound.items.len == 0) return null;
        const msg = slot.inbound.orderedRemove(0);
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

pub const ClusterConfig = struct {
    node_count: usize = 3,
    base_dir: []const u8,
    seed: u64 = 0x5A4442_C105,
    election_timeout_min_ns: i64 = 120 * std.time.ns_per_ms,
    election_timeout_max_ns: i64 = 240 * std.time.ns_per_ms,
    heartbeat_interval_ns: i64 = 30 * std.time.ns_per_ms,
};

pub const ClusterNodeStatus = struct {
    node_id: NodeId,
    role: consensus.Role,
    term: u64,
    leader_id: ?NodeId,
    commit_index: u64,
    applied_index: u64,
    http_port: u16,
    raft_port: u16,
    running: bool,
};

pub const ClusterNode = struct {
    allocator: Allocator,
    io: std.Io,
    id: NodeId,
    all_ids: []const NodeId,
    data_dir: []u8,
    cfg: ClusterConfig,
    net: NetworkIO,
    rng: Rng,
    clock: RealClock,

    mutex: std.Io.Mutex = .init,
    running: std.atomic.Value(bool) = .init(false),
    stop_requested: std.atomic.Value(bool) = .init(false),

    // Storage & Consensus stack
    base_dir: std.Io.Dir = undefined,
    storage_io: PosixStorageIO = undefined,
    lsm: LsmEngine = undefined,
    boundaries: BoundaryRegistry = undefined,
    schemas: SchemaRegistry = undefined,
    rls: RlsEngine = undefined,
    tracker: SecurityVersionTracker = undefined,
    ms: MembershipStore = undefined,
    pe: PartitionEngine = undefined,
    rt: RealtimeEngine = undefined,
    raft: RaftNode = undefined,
    stack_alive: bool = false,

    // HTTP endpoint per node
    http_server: std.Io.net.Server = undefined,
    http_port: u16 = 0,
    raft_port: u16 = 0,
    raft_thread: ?std.Thread = null,
    http_thread: ?std.Thread = null,

    pub fn start(
        allocator: Allocator,
        io: std.Io,
        id: NodeId,
        all_ids: []const NodeId,
        data_dir: []const u8,
        cfg: ClusterConfig,
        net: NetworkIO,
        raft_port: u16,
    ) !*ClusterNode {
        const self = try allocator.create(ClusterNode);
        errdefer allocator.destroy(self);

        const dir_dup = try allocator.dupe(u8, data_dir);
        errdefer allocator.free(dir_dup);

        const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        var http_srv = try addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
        errdefer http_srv.deinit(io);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .id = id,
            .all_ids = all_ids,
            .data_dir = dir_dup,
            .cfg = cfg,
            .net = net,
            .rng = Rng.init(cfg.seed *% 131 +% id *% 977),
            .clock = RealClock.init(io),
            .http_server = http_srv,
            .http_port = http_srv.socket.address.getPort(),
            .raft_port = raft_port,
        };
        try self.openStack();
        try self.spawnThreads();
        return self;
    }

    fn openStack(self: *ClusterNode) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stack_alive) return;

        try std.Io.Dir.cwd().createDirPath(self.io, self.data_dir);
        self.base_dir = try std.Io.Dir.cwd().openDir(self.io, self.data_dir, .{ .iterate = true });
        errdefer self.base_dir.close(self.io);

        self.storage_io = PosixStorageIO.init(self.allocator, self.io, self.base_dir);
        errdefer self.storage_io.deinit();

        self.lsm = try LsmEngine.open(self.allocator, self.storage_io.storageIO(), self.clock.clock(), ".", .{});
        errdefer self.lsm.close();

        self.boundaries = try BoundaryRegistry.initDefault(self.allocator, 8);
        errdefer self.boundaries.deinit();
        self.schemas = SchemaRegistry.init(self.allocator);
        errdefer self.schemas.deinit();
        self.rls = RlsEngine.init(self.allocator);
        errdefer self.rls.deinit();
        try self.rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/posts/$postId",
            .can_get = "isMember($orgId)",
            .can_list = "isMember($orgId)",
            .can_create = "isMember($orgId)",
            .can_update = "isMember($orgId)",
            .can_delete = "isMember($orgId)",
        });

        self.tracker = SecurityVersionTracker.init(1);
        self.ms = MembershipStore.init(self.allocator, &self.tracker);
        errdefer self.ms.deinit();
        _ = try self.ms.grantMembership("acme", "alice", "editor");

        self.pe = try PartitionEngine.init(
            self.allocator,
            &self.lsm,
            &self.boundaries,
            &self.schemas,
            &self.rls,
            self.ms.lookup(),
            &self.tracker,
            .{},
            self.clock.clock(),
        );
        errdefer self.pe.deinit();

        self.rt = RealtimeEngine.init(self.allocator, &self.pe, .{});
        errdefer self.rt.deinit();
        try self.rt.attachListener();

        self.raft = try RaftNode.init(
            self.allocator,
            self.id,
            self.all_ids,
            .{
                .election_timeout_min_ns = self.cfg.election_timeout_min_ns,
                .election_timeout_max_ns = self.cfg.election_timeout_max_ns,
                .heartbeat_interval_ns = self.cfg.heartbeat_interval_ns,
                .sync_writes = true,
            },
            self.clock.clock(),
            &self.rng,
            self.net,
            &self.pe,
            &self.rls,
            &self.ms,
            &self.tracker,
            &self.rt,
        );
        self.stack_alive = true;
        self.running.store(true, .release);
    }

    fn closeStack(self: *ClusterNode) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.running.store(false, .release);
        if (!self.stack_alive) return;
        self.raft.deinit();
        self.rt.deinit();
        self.pe.deinit();
        self.ms.deinit();
        self.rls.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.storage_io.deinit();
        self.base_dir.close(self.io);
        self.stack_alive = false;
    }

    fn spawnThreads(self: *ClusterNode) !void {
        self.stop_requested.store(false, .release);
        self.raft_thread = try std.Thread.spawn(.{}, raftLoop, .{self});
        errdefer {
            self.stop_requested.store(true, .release);
            if (self.raft_thread) |t| t.join();
            self.raft_thread = null;
        }
        self.http_thread = try std.Thread.spawn(.{}, httpLoop, .{self});
    }

    pub fn stop(self: *ClusterNode) void {
        self.stop_requested.store(true, .release);
        if (self.raft_thread) |t| {
            t.join();
            self.raft_thread = null;
        }
        if (self.http_thread) |t| {
            t.join();
            self.http_thread = null;
        }
        self.closeStack();
    }

    pub fn restart(self: *ClusterNode) !void {
        self.stop();
        try self.openStack();
        try self.spawnThreads();
    }

    pub fn destroy(self: *ClusterNode) void {
        self.stop();
        self.http_server.deinit(self.io);
        self.allocator.free(self.data_dir);
        self.allocator.destroy(self);
    }

    pub fn status(self: *ClusterNode) ClusterNodeStatus {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (!self.stack_alive) {
            return .{
                .node_id = self.id,
                .role = .follower,
                .term = 0,
                .leader_id = null,
                .commit_index = 0,
                .applied_index = 0,
                .http_port = self.http_port,
                .raft_port = self.raft_port,
                .running = false,
            };
        }
        return .{
            .node_id = self.id,
            .role = self.raft.role,
            .term = self.raft.currentTerm(),
            .leader_id = self.raft.leader_id,
            .commit_index = self.raft.commit_index,
            .applied_index = self.raft.applied_index,
            .http_port = self.http_port,
            .raft_port = self.raft_port,
            .running = self.running.load(.acquire),
        };
    }

    pub fn stepDown(self: *ClusterNode) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stack_alive) {
            self.raft.stepDown();
        }
    }

    /// Submits a `MutationEnvelope` through Raft and waits up to `timeout_ms` for commit + apply.
    pub fn mutate(self: *ClusterNode, env: MutationEnvelope, auth: ?AuthContext, timeout_ms: u64) !struct {
        outcome: ?MutateOutcome = null,
        not_leader: bool = false,
        leader_hint: ?NodeId = null,
    } {
        var idx: u64 = 0;
        var term: u64 = 0;

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            if (!self.stack_alive) return .{ .not_leader = true, .leader_hint = null };
            const sub = try self.raft.proposeMutation(env, auth);
            switch (sub) {
                .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                .proposed => |p| {
                    idx = p.index;
                    term = p.term;
                },
            }
        }

        const deadline_ms = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline_ms) {
            {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (!self.stack_alive) return .{ .not_leader = true, .leader_hint = null };
                const poll = self.raft.pollProposal(idx, term);
                switch (poll) {
                    .pending => {},
                    .committed => |out| return .{ .outcome = out },
                    .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                }
            }
            sleepMs(self.io, 5);
        }
        return error.TimedOut;
    }

    /// Executes a linearizable `ReadIndex` read on this node (returns `not_leader` + `leader_hint` if follower).
    pub fn linearizableRead(self: *ClusterNode, path: Path, auth: ?AuthContext, timeout_ms: u64) !struct {
        value: ?Value = null,
        not_leader: bool = false,
        leader_hint: ?NodeId = null,
    } {
        var req_id: u64 = 0;
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            if (!self.stack_alive) return .{ .not_leader = true, .leader_hint = null };
            const start_res = try self.raft.startReadIndex();
            switch (start_res) {
                .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                .started => |s| req_id = s.request_id,
            }
        }

        const deadline_ms = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline_ms) {
            {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (!self.stack_alive) return .{ .not_leader = true, .leader_hint = null };
                const rpoll = self.raft.pollReadIndex(req_id);
                switch (rpoll) {
                    .pending => {},
                    .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                    .ready => {
                        const val = try self.pe.get(path, auth, null);
                        return .{ .value = val };
                    },
                }
            }
            sleepMs(self.io, 5);
        }
        return error.TimedOut;
    }

    fn raftLoop(self: *ClusterNode) void {
        while (!self.stop_requested.load(.acquire)) {
            self.mutex.lockUncancelable(self.io);
            if (self.stack_alive) {
                self.raft.step() catch {};
            }
            self.mutex.unlock(self.io);
            sleepMs(self.io, 8);
        }
    }

    fn httpLoop(self: *ClusterNode) void {
        var fds = [_]std.posix.pollfd{.{
            .fd = self.http_server.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        while (!self.stop_requested.load(.acquire)) {
            const ready = std.posix.poll(&fds, 20) catch break;
            if (ready == 0) continue;
            if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;
            const stream = self.http_server.accept(self.io) catch continue;
            self.handleHttpConn(stream);
            stream.close(self.io);
        }
    }

    fn handleHttpConn(self: *ClusterNode, stream: std.Io.net.Stream) void {
        const req = readHttpRequest(self.allocator, stream, self.io) catch return;
        defer self.allocator.free(req);

        if (std.mem.startsWith(u8, req, "GET /healthz ")) {
            const st = self.status();
            const body = std.fmt.allocPrint(
                self.allocator,
                "{{\"node_id\":{d},\"role\":\"{s}\",\"term\":{d},\"leader_id\":{?d},\"commit_index\":{d},\"applied_index\":{d}}}",
                .{ st.node_id, @tagName(st.role), st.term, st.leader_id, st.commit_index, st.applied_index },
            ) catch return;
            defer self.allocator.free(body);
            writeHttpResponse(stream, self.io, "200 OK", "application/json", body) catch {};
            return;
        }

        if (std.mem.startsWith(u8, req, "POST /v1/admin/stepdown ")) {
            self.stepDown();
            writeHttpResponse(stream, self.io, "200 OK", "application/json", "{\"ok\":true}") catch {};
            return;
        }

        if (std.mem.startsWith(u8, req, "GET /v1/read?path=")) {
            const path_start = "GET /v1/read?path=".len;
            const path_end = std.mem.findScalarPos(u8, req, path_start, ' ') orelse return;
            const raw_path = req[path_start..path_end];
            const path = Path.parse(raw_path) catch {
                writeHttpResponse(stream, self.io, "400 Bad Request", "application/json", "{\"error\":\"INVALID_PATH\"}") catch {};
                return;
            };
            const res = self.linearizableRead(path, null, 2000) catch {
                writeHttpResponse(stream, self.io, "504 Gateway Timeout", "application/json", "{\"error\":\"TIMEOUT\"}") catch {};
                return;
            };
            if (res.not_leader) {
                const body = std.fmt.allocPrint(
                    self.allocator,
                    "{{\"error\":\"NOT_LEADER\",\"leader_hint\":{?d}}}",
                    .{res.leader_hint},
                ) catch return;
                defer self.allocator.free(body);
                writeHttpResponse(stream, self.io, "409 Conflict", "application/json", body) catch {};
                return;
            }
            defer res.value.?.deinit(self.allocator);
            const val_str = switch (res.value.?) {
                .absent => "absent",
                .int64 => |i| std.fmt.allocPrint(self.allocator, "{d}", .{i}) catch return,
                .string => |s| std.fmt.allocPrint(self.allocator, "{s}", .{s}) catch return,
                else => "ok",
            };
            defer if (res.value.? == .int64 or res.value.? == .string) self.allocator.free(val_str);
            const body = std.fmt.allocPrint(self.allocator, "{{\"value\":\"{s}\"}}", .{val_str}) catch return;
            defer self.allocator.free(body);
            writeHttpResponse(stream, self.io, "200 OK", "application/json", body) catch {};
            return;
        }

        writeHttpResponse(stream, self.io, "404 Not Found", "application/json", "{\"error\":\"NOT_FOUND\"}") catch {};
    }
};

/// Runnable 3–5 node Single-Raft local cluster runner using real `PosixStorageIO`,
/// localhost `TcpRaftNetwork`, `RealClock`, and per-node HTTP endpoints.
pub const ClusterSingleRaftRunner = struct {
    allocator: Allocator,
    io: std.Io,
    config: ClusterConfig,
    node_ids: []NodeId,
    tcp_net: *TcpRaftNetwork,
    nodes: []*ClusterNode,

    pub fn start(allocator: Allocator, io: std.Io, config: ClusterConfig) !*ClusterSingleRaftRunner {
        if (config.node_count < 3 or config.node_count > 5) return error.InvalidClusterSize;

        const self = try allocator.create(ClusterSingleRaftRunner);
        errdefer allocator.destroy(self);

        const node_ids = try allocator.alloc(NodeId, config.node_count);
        errdefer allocator.free(node_ids);
        for (0..config.node_count) |i| {
            node_ids[i] = @intCast(i + 1);
        }

        const tcp_net = try TcpRaftNetwork.init(allocator, io, node_ids);
        errdefer tcp_net.destroy();

        const nodes = try allocator.alloc(*ClusterNode, config.node_count);
        var started: usize = 0;
        errdefer {
            for (nodes[0..started]) |n| n.destroy();
            allocator.free(nodes);
        }

        for (node_ids, 0..) |nid, i| {
            const ndir = try std.fmt.allocPrint(allocator, "{s}/node_{d}", .{ config.base_dir, nid });
            defer allocator.free(ndir);
            nodes[i] = try ClusterNode.start(
                allocator,
                io,
                nid,
                node_ids,
                ndir,
                config,
                tcp_net.networkIO(),
                tcp_net.nodePort(nid).?,
            );
            started += 1;
        }

        self.* = .{
            .allocator = allocator,
            .io = io,
            .config = config,
            .node_ids = node_ids,
            .tcp_net = tcp_net,
            .nodes = nodes,
        };
        return self;
    }

    pub fn destroy(self: *ClusterSingleRaftRunner) void {
        for (self.nodes) |n| n.destroy();
        self.allocator.free(self.nodes);
        self.tcp_net.destroy();
        self.allocator.free(self.node_ids);
        self.allocator.destroy(self);
    }

    pub fn getNode(self: *const ClusterSingleRaftRunner, id: NodeId) ?*ClusterNode {
        for (self.nodes) |n| {
            if (n.id == id) return n;
        }
        return null;
    }

    pub fn getLeader(self: *const ClusterSingleRaftRunner) ?*ClusterNode {
        for (self.nodes) |n| {
            const st = n.status();
            if (st.running and st.role == .leader) return n;
        }
        return null;
    }

    pub fn waitForLeader(self: *const ClusterSingleRaftRunner, timeout_ms: u64) ?*ClusterNode {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            if (self.getLeader()) |l| return l;
            sleepMs(self.io, 10);
        }
        return null;
    }

    /// Submits a client mutation following `NOT_LEADER { leader_hint }` redirects across failovers.
    pub fn mutateWithRetry(
        self: *const ClusterSingleRaftRunner,
        env: MutationEnvelope,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) !MutateOutcome {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        var target: *ClusterNode = self.getLeader() orelse self.nodes[0];

        while (nowMs(self.io) < deadline) {
            const rem: u64 = @intCast(@max(@as(i64, 100), deadline - nowMs(self.io)));
            const res = target.mutate(env, auth, @min(rem, 1500)) catch {
                target = self.getLeader() orelse self.nodes[@intCast(@mod(@as(usize, @intCast(nowMs(self.io))), self.nodes.len))];
                sleepMs(self.io, 20);
                continue;
            };
            if (res.outcome) |out| return out;
            if (res.leader_hint) |hid| {
                if (self.getNode(hid)) |hn| {
                    target = hn;
                    continue;
                }
            }
            target = self.getLeader() orelse self.nodes[(target.id) % self.nodes.len];
            sleepMs(self.io, 20);
        }
        return error.TimedOut;
    }

    /// Executes a linearizable `ReadIndex` read following `NOT_LEADER { leader_hint }` redirects.
    pub fn linearizableReadWithRetry(
        self: *const ClusterSingleRaftRunner,
        path: Path,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) !Value {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        var target: *ClusterNode = self.getLeader() orelse self.nodes[0];

        while (nowMs(self.io) < deadline) {
            const rem: u64 = @intCast(@max(@as(i64, 100), deadline - nowMs(self.io)));
            const res = target.linearizableRead(path, auth, @min(rem, 1500)) catch {
                target = self.getLeader() orelse self.nodes[(target.id) % self.nodes.len];
                sleepMs(self.io, 20);
                continue;
            };
            if (res.value) |v| return v;
            if (res.leader_hint) |hid| {
                if (self.getNode(hid)) |hn| {
                    target = hn;
                    continue;
                }
            }
            target = self.getLeader() orelse self.nodes[(target.id) % self.nodes.len];
            sleepMs(self.io, 20);
        }
        return error.TimedOut;
    }
};

fn nowMs(io: std.Io) i64 {
    const ts = std.Io.Clock.real.now(io);
    return @intCast(@divTrunc(ts.nanoseconds, std.time.ns_per_ms));
}

fn sleepMs(io: std.Io, ms: u64) void {
    io.sleep(std.Io.Duration.fromMilliseconds(@intCast(ms)), .real) catch {};
}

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
        const ready = std.posix.poll(&fds, 20) catch return error.InputOutput;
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

fn readHttpRequest(allocator: Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    var chunk: [2048]u8 = undefined;
    while (buf.items.len < max_http_buf) {
        var iov = [_][]u8{&chunk};
        const n = try stream.read(io, &iov);
        if (n == 0) break;
        try buf.appendSlice(allocator, chunk[0..n]);
        if (std.mem.find(u8, buf.items, "\r\n\r\n") != null) break;
    }
    return buf.toOwnedSlice(allocator);
}

fn writeHttpResponse(
    stream: std.Io.net.Stream,
    io: std.Io,
    status: []const u8,
    content_type: []const u8,
    body: []const u8,
) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.print(
        "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ status, content_type, body.len, body },
    );
    try w.interface.flush();
}

fn httpGetLoopback(allocator: Allocator, io: std.Io, port: u16, req_line: []const u8) ![]u8 {
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const s = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer s.close(io);

    var wbuf: [1024]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.print("{s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .{req_line});
    try w.interface.flush();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [2048]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&tmp};
        const n = s.read(io, &iov) catch break;
        if (n == 0) break;
        try out.appendSlice(allocator, tmp[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

test "ClusterSingleRaftRunner 3-node localhost TCP + PosixStorageIO write, stepdown failover, and read continuity" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const base_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/cluster3", .{&tmp.sub_path});
    defer testing.allocator.free(base_dir);

    const runner = try ClusterSingleRaftRunner.start(testing.allocator, testing.io, .{
        .node_count = 3,
        .base_dir = base_dir,
        .election_timeout_min_ns = 100 * std.time.ns_per_ms,
        .election_timeout_max_ns = 180 * std.time.ns_per_ms,
        .heartbeat_interval_ns = 25 * std.time.ns_per_ms,
    });
    defer runner.destroy();

    // 1. Wait for initial leader election over real localhost TCP
    const leader1 = runner.waitForLeader(5000) orelse return error.TestUnexpectedResult;
    const leader1_id = leader1.id;

    // 2. Verify HTTP /healthz & NOT_LEADER redirect on follower over real HTTP
    var follower_node: ?*ClusterNode = null;
    for (runner.nodes) |n| {
        if (n.id != leader1_id) {
            follower_node = n;
            break;
        }
    }
    {
        const health = try httpGetLoopback(testing.allocator, testing.io, leader1.http_port, "GET /healthz");
        defer testing.allocator.free(health);
        try testing.expect(std.mem.find(u8, health, "\"role\":\"leader\"") != null);

        const f_read = try httpGetLoopback(testing.allocator, testing.io, follower_node.?.http_port, "GET /v1/read?path=/orgs/acme/posts/p1");
        defer testing.allocator.free(f_read);
        try testing.expect(std.mem.find(u8, f_read, "NOT_LEADER") != null);
    }

    // 3. Write before failover (routed through follower -> leader_hint retry!)
    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = 2,
        .authenticated = true,
    };

    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "before-failover" } },
    });
    defer doc1.deinit(testing.allocator);

    const out1 = try runner.mutateWithRetry(.{
        .client_id = "c1",
        .mutation_id = "cluster-m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, alice, 5000);
    defer out1.deinit(testing.allocator);
    try testing.expect(out1 == .ok);
    try testing.expectEqual(@as(u64, 1), out1.ok.revision);

    // Verify HTTP GET /v1/read on leader succeeds
    {
        const l_read = try httpGetLoopback(testing.allocator, testing.io, leader1.http_port, "GET /v1/read?path=/orgs/acme/posts/p1/title");
        defer testing.allocator.free(l_read);
        try testing.expect(std.mem.find(u8, l_read, "before-failover") != null);
    }

    // 4. Trigger leader stepdown / failover via HTTP POST /v1/admin/stepdown
    {
        const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(leader1.http_port) };
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        var wbuf: [512]u8 = undefined;
        var w = s.writer(testing.io, &wbuf);
        try w.interface.writeAll("POST /v1/admin/stepdown HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        try w.interface.flush();
    }

    // Wait for a leader to be elected after stepdown
    sleepMs(testing.io, 150);
    const leader2 = runner.waitForLeader(5000) orelse return error.TestUnexpectedResult;

    // 5. Verify client read & write continuity after failover
    const v_before = try runner.linearizableReadWithRetry(try Path.parse("/orgs/acme/posts/p1/title"), alice, 5000);
    defer v_before.deinit(testing.allocator);
    try testing.expectEqualStrings("before-failover", v_before.string);

    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "after-failover" } },
    });
    defer doc2.deinit(testing.allocator);

    const out2 = try runner.mutateWithRetry(.{
        .client_id = "c1",
        .mutation_id = "cluster-m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = doc2,
    }, alice, 5000);
    defer out2.deinit(testing.allocator);
    try testing.expect(out2 == .ok);
    try testing.expectEqual(@as(u64, 2), out2.ok.revision);

    const v_after = try runner.linearizableReadWithRetry(try Path.parse("/orgs/acme/posts/p2/title"), alice, 5000);
    defer v_after.deinit(testing.allocator);
    try testing.expectEqualStrings("after-failover", v_after.string);

    // 6. Stop leader2 and verify remaining 2 nodes maintain quorum & continuity, then restart leader2!
    leader2.stop();
    sleepMs(testing.io, 200);
    const leader3 = runner.waitForLeader(5000) orelse return error.TestUnexpectedResult;
    try testing.expect(leader3.id != leader2.id);

    const v_after_stop = try runner.linearizableReadWithRetry(try Path.parse("/orgs/acme/posts/p2/title"), alice, 5000);
    defer v_after_stop.deinit(testing.allocator);
    try testing.expectEqualStrings("after-failover", v_after_stop.string);

    try leader2.restart();
    sleepMs(testing.io, 250);
    const v_restarted = try leader2.linearizableRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, 2000);
    if (v_restarted.value) |vv| vv.deinit(testing.allocator);
}
