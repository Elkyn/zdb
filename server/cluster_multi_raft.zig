const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;
const consensus = zdb_core.consensus;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const NodeId = io_mod.NodeId;
const NetworkIO = io_mod.NetworkIO;
const NetworkError = io_mod.NetworkError;
const NetMessage = io_mod.NetMessage;
const StorageIO = io_mod.StorageIO;
const StorageError = io_mod.StorageError;
const FileHandle = io_mod.FileHandle;
const OpenFlags = io_mod.OpenFlags;
const PosixStorageIO = io_mod.PosixStorageIO;
const RealClock = io_mod.RealClock;
const Rng = io_mod.Rng;
const MutateOutcome = partition.MutateOutcome;
const GlobalIndexManager = partition.GlobalIndexManager;
const PartitionSource = partition.PartitionSource;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MultiRaftNode = consensus.MultiRaftNode;
const GroupConfig = consensus.GroupConfig;
const RaftGroupHost = consensus.RaftGroupHost;
const PartitionRouter = consensus.PartitionRouter;
const PartitionMigrator = consensus.PartitionMigrator;
const ChildRouteSpec = consensus.ChildRouteSpec;
const MigrationOutcome = consensus.MigrationOutcome;
const SplitOutcome = consensus.SplitOutcome;
const ScatterGatherExecutor = query.ScatterGatherExecutor;
const ScatterGatherOutcome = query.ScatterGatherOutcome;
const PartitionTarget = query.PartitionTarget;
const QueryAst = query.QueryAst;
const CostBudget = query.CostBudget;

const max_tcp_frame: usize = 32 * 1024 * 1024;
const max_http_buf: usize = 4 * 1024 * 1024;

/// Thread-safe POSIX `StorageIO` backing concurrent per-group Multi-Raft execution.
/// Holds `files_mutex` ONLY for handle-table lookup/insert/remove; actual OS file I/O
/// (`pread`, `pwrite`, `fsync`, `rename`, `mkdirAll`) runs completely lock-free in parallel across groups.
const ConcurrentPosixStorageIO = struct {
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    files_mutex: std.Io.Mutex = .init,
    next_handle: FileHandle = 1,
    files: std.AutoHashMapUnmanaged(FileHandle, std.Io.File) = .empty,

    fn init(allocator: Allocator, io: std.Io, base_dir: std.Io.Dir) ConcurrentPosixStorageIO {
        return .{
            .allocator = allocator,
            .io = io,
            .base_dir = base_dir,
        };
    }

    fn deinit(self: *ConcurrentPosixStorageIO) void {
        self.files_mutex.lockUncancelable(self.io);
        defer self.files_mutex.unlock(self.io);
        var it = self.files.valueIterator();
        while (it.next()) |f| {
            f.close(self.io);
        }
        self.files.deinit(self.allocator);
    }

    fn storageIO(self: *ConcurrentPosixStorageIO) StorageIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .open = openImpl,
                .close = closeImpl,
                .pread = preadImpl,
                .pwrite = pwriteImpl,
                .fsync = fsyncImpl,
                .truncate = truncateImpl,
                .fileSize = fileSizeImpl,
                .rename = renameImpl,
                .remove = removeImpl,
                .listDir = listDirImpl,
                .mkdirAll = mkdirAllImpl,
                .syncDir = syncDirImpl,
            },
        };
    }

    fn mapError(err: anyerror) StorageError {
        return switch (err) {
            error.FileNotFound => error.FileNotFound,
            error.PathAlreadyExists => error.PathAlreadyExists,
            error.AccessDenied, error.PermissionDenied => error.AccessDenied,
            error.NoSpaceLeft, error.DiskQuota => error.NoSpaceLeft,
            error.OutOfMemory => error.OutOfMemory,
            else => error.InputOutput,
        };
    }

    fn getFile(self: *ConcurrentPosixStorageIO, handle: FileHandle) StorageError!std.Io.File {
        self.files_mutex.lockUncancelable(self.io);
        defer self.files_mutex.unlock(self.io);
        return self.files.get(handle) orelse error.InvalidHandle;
    }

    fn openImpl(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = if (flags.create)
            self.base_dir.createFile(self.io, path, .{
                .read = flags.read,
                .truncate = flags.truncate,
                .exclusive = flags.exclusive,
            }) catch |err| return mapError(err)
        else blk: {
            const mode: std.Io.Dir.OpenFileOptions.Mode = if (flags.read and flags.write)
                .read_write
            else if (flags.write)
                .write_only
            else
                .read_only;
            const f = self.base_dir.openFile(self.io, path, .{
                .mode = mode,
                .allow_directory = false,
            }) catch |err| return mapError(err);
            if (flags.truncate and flags.write) {
                f.setLength(self.io, 0) catch |err| {
                    f.close(self.io);
                    return mapError(err);
                };
            }
            break :blk f;
        };

        self.files_mutex.lockUncancelable(self.io);
        defer self.files_mutex.unlock(self.io);
        const h = self.next_handle;
        self.next_handle += 1;
        self.files.put(self.allocator, h, file) catch {
            file.close(self.io);
            return error.OutOfMemory;
        };
        return h;
    }

    fn closeImpl(ptr: *anyopaque, handle: FileHandle) void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const removed = blk: {
            self.files_mutex.lockUncancelable(self.io);
            defer self.files_mutex.unlock(self.io);
            break :blk self.files.fetchRemove(handle);
        };
        if (removed) |kv| {
            kv.value.close(self.io);
        }
    }

    fn preadImpl(ptr: *anyopaque, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = try self.getFile(handle);
        return file.readPositional(self.io, &.{buf}, offset) catch |err| mapError(err);
    }

    fn pwriteImpl(ptr: *anyopaque, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = try self.getFile(handle);
        return file.writePositional(self.io, &.{data}, offset) catch |err| mapError(err);
    }

    fn fsyncFd(fd: std.posix.fd_t) StorageError!void {
        if (builtin.os.tag == .macos) {
            const F_FULLFSYNC: c_int = 51;
            const rc = std.posix.system.fcntl(fd, F_FULLFSYNC, @as(usize, 0));
            switch (std.posix.errno(rc)) {
                .SUCCESS => return,
                .OPNOTSUPP, .NOSYS, .INVAL, .NOTTY => {},
                .NOSPC => return error.NoSpaceLeft,
                .ACCES, .PERM => return error.AccessDenied,
                else => return error.InputOutput,
            }
        }
        const rc = std.posix.system.fsync(fd);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return,
            .NOSPC => return error.NoSpaceLeft,
            .ACCES, .PERM => return error.AccessDenied,
            else => return error.InputOutput,
        }
    }

    fn fsyncImpl(ptr: *anyopaque, handle: FileHandle) StorageError!void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = try self.getFile(handle);
        try fsyncFd(file.handle);
    }

    fn truncateImpl(ptr: *anyopaque, handle: FileHandle, new_len: u64) StorageError!void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = try self.getFile(handle);
        file.setLength(self.io, new_len) catch |err| return mapError(err);
    }

    fn fileSizeImpl(ptr: *anyopaque, handle: FileHandle) StorageError!u64 {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = try self.getFile(handle);
        return file.length(self.io) catch |err| return mapError(err);
    }

    fn syncDirImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        // On Linux, `openDir(..., .{})` uses `O_PATH` which fails `fsync(fd)` with `EBADF`.
        // Opening with `.iterate = true` uses `O_RDONLY | O_DIRECTORY` so `fsync` succeeds on Linux & macOS.
        const target = if (path.len == 0) "." else path;
        var dir = self.base_dir.openDir(self.io, target, .{ .iterate = true }) catch |err| return mapError(err);
        defer dir.close(self.io);
        return fsyncFd(dir.handle);
    }

    fn renameImpl(ptr: *anyopaque, old_path: []const u8, new_path: []const u8) StorageError!void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        self.base_dir.rename(old_path, self.base_dir, new_path, self.io) catch |err| return mapError(err);
        const parent = std.fs.path.dirname(new_path) orelse ".";
        try syncDirImpl(ptr, parent);
    }

    fn removeImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        self.base_dir.deleteFile(self.io, path) catch |err| return mapError(err);
    }

    fn listDirImpl(ptr: *anyopaque, path: []const u8, allocator: Allocator) StorageError![][]u8 {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        const is_root = path.len == 0 or std.mem.eql(u8, path, ".");
        var dir = if (is_root)
            self.base_dir
        else
            self.base_dir.openDir(self.io, path, .{ .iterate = true }) catch |err| return mapError(err);
        defer if (!is_root) dir.close(self.io);

        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |item| allocator.free(item);
            out.deinit(allocator);
        }
        var it = dir.iterate();
        while (it.next(self.io) catch |err| return mapError(err)) |entry| {
            try out.append(allocator, try allocator.dupe(u8, entry.name));
        }
        return out.toOwnedSlice(allocator);
    }

    fn mkdirAllImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *ConcurrentPosixStorageIO = @ptrCast(@alignCast(ptr));
        if (path.len == 0 or std.mem.eql(u8, path, ".")) return;
        self.base_dir.createDirPath(self.io, path) catch |err| return mapError(err);
    }
};

/// Localhost TCP `NetworkIO` mesh for Multi-Raft cluster nodes.
pub const TcpMultiRaftNetwork = struct {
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

    pub fn init(allocator: Allocator, io: std.Io, node_ids: []const NodeId) !*TcpMultiRaftNetwork {
        const self = try allocator.create(TcpMultiRaftNetwork);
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

    pub fn destroy(self: *TcpMultiRaftNetwork) void {
        self.stop_requested.store(true, .release);

        var sit = self.out_streams.valueIterator();
        while (sit.next()) |st| st.close(self.io);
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

    pub fn networkIO(self: *TcpMultiRaftNetwork) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendImpl,
                .pollRecv = pollRecvImpl,
                .tick = tickImpl,
            },
        };
    }

    pub fn nodePort(self: *const TcpMultiRaftNetwork, id: NodeId) ?u16 {
        const slot = self.slots.get(id) orelse return null;
        return slot.port;
    }

    fn acceptLoop(self: *TcpMultiRaftNetwork, slot: *NodeSlot) void {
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
            slot.conn_threads.append(self.allocator, t) catch t.detach();
            slot.threads_mutex.unlock(self.io);
        }
    }

    fn readerLoop(self: *TcpMultiRaftNetwork, slot: *NodeSlot, stream: std.Io.net.Stream) void {
        defer stream.close(self.io);
        while (!self.stop_requested.load(.acquire)) {
            var hdr: [8]u8 = undefined;
            readExactPoll(stream, self.io, &self.stop_requested, &hdr) catch break;
            const from_id = std.mem.readInt(u32, hdr[0..4], .little);
            const len = std.mem.readInt(u32, hdr[4..8], .little);
            if (len > max_tcp_frame) break;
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
        const self: *TcpMultiRaftNetwork = @ptrCast(@alignCast(ptr));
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
        const self: *TcpMultiRaftNetwork = @ptrCast(@alignCast(ptr));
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

pub const ClusterMultiRaftConfig = struct {
    node_count: usize = 3,
    base_dir: []const u8,
    bucket_count: u32 = 4,
    seed: u64 = 0x5A4442_C500,
    election_timeout_min_ns: i64 = 100 * std.time.ns_per_ms,
    election_timeout_max_ns: i64 = 200 * std.time.ns_per_ms,
    heartbeat_interval_ns: i64 = 25 * std.time.ns_per_ms,
};

pub const GroupStatus = struct {
    group_id: []const u8,
    node_id: NodeId,
    role: consensus.Role,
    term: u64,
    leader_id: ?NodeId,
    commit_index: u64,
    applied_index: u64,
};

pub const MultiRaftServerNode = struct {
    allocator: Allocator,
    io: std.Io,
    id: NodeId,
    data_dir: []u8,
    cfg: ClusterMultiRaftConfig,
    net: NetworkIO,
    rng: Rng,
    clock: RealClock,

    stop_requested: std.atomic.Value(bool) = .init(false),
    stack_alive: std.atomic.Value(bool) = .init(false),

    base_dir: std.Io.Dir = undefined,
    storage_io: ConcurrentPosixStorageIO = undefined,
    multi_raft: MultiRaftNode = undefined,

    http_server: std.Io.net.Server = undefined,
    http_port: u16 = 0,
    raft_port: u16 = 0,
    raft_thread: ?std.Thread = null,
    http_thread: ?std.Thread = null,

    pub fn start(
        allocator: Allocator,
        io: std.Io,
        id: NodeId,
        data_dir: []const u8,
        cfg: ClusterMultiRaftConfig,
        net: NetworkIO,
        raft_port: u16,
        boundaries: *const BoundaryRegistry,
        schemas: *const SchemaRegistry,
        rls: *const RlsEngine,
    ) !*MultiRaftServerNode {
        const self = try allocator.create(MultiRaftServerNode);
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
            .data_dir = dir_dup,
            .cfg = cfg,
            .net = net,
            .rng = Rng.init(cfg.seed *% 131 +% id *% 977),
            .clock = RealClock.init(io),
            .http_server = http_srv,
            .http_port = http_srv.socket.address.getPort(),
            .raft_port = raft_port,
        };

        try std.Io.Dir.cwd().createDirPath(io, self.data_dir);
        self.base_dir = try std.Io.Dir.cwd().openDir(io, self.data_dir, .{ .iterate = true });
        errdefer self.base_dir.close(io);

        self.storage_io = ConcurrentPosixStorageIO.init(allocator, io, self.base_dir);
        errdefer self.storage_io.deinit();

        self.multi_raft = MultiRaftNode.init(
            allocator,
            id,
            self.storage_io.storageIO(),
            net,
            self.clock.clock(),
            &self.rng,
            boundaries,
            schemas,
            rls,
        );
        self.multi_raft.setIo(io);
        self.stack_alive.store(true, .release);

        self.raft_thread = try std.Thread.spawn(.{}, raftLoop, .{self});
        errdefer {
            self.stop_requested.store(true, .release);
            if (self.raft_thread) |t| t.join();
            self.raft_thread = null;
        }
        self.http_thread = try std.Thread.spawn(.{}, httpLoop, .{self});
        return self;
    }

    pub fn stop(self: *MultiRaftServerNode) void {
        self.stop_requested.store(true, .release);
        if (self.raft_thread) |t| {
            t.join();
            self.raft_thread = null;
        }
        if (self.http_thread) |t| {
            t.join();
            self.http_thread = null;
        }
        if (self.stack_alive.swap(false, .acq_rel)) {
            self.multi_raft.deinit();
            self.storage_io.deinit();
            self.base_dir.close(self.io);
        }
    }

    pub fn destroy(self: *MultiRaftServerNode) void {
        self.stop();
        self.http_server.deinit(self.io);
        self.allocator.free(self.data_dir);
        self.allocator.destroy(self);
    }

    pub fn addGroup(self: *MultiRaftServerNode, gcfg: GroupConfig) !void {
        if (!self.stack_alive.load(.acquire)) return error.InvalidNode;
        _ = try self.multi_raft.addGroupConcurrent(self.io, gcfg);
    }

    pub fn removeGroup(self: *MultiRaftServerNode, group_id: []const u8) void {
        if (!self.stack_alive.load(.acquire)) return;
        self.multi_raft.removeGroupConcurrent(self.io, group_id);
    }

    /// Acquires a retained `*RaftGroupHost` handle under brief `map_mutex`.
    /// Caller MUST call `grp.release()` when done. Never holds `map_mutex` on return.
    pub fn acquireGroup(self: *MultiRaftServerNode, group_id: []const u8) ?*RaftGroupHost {
        if (!self.stack_alive.load(.acquire)) return null;
        return self.multi_raft.acquireGroup(self.io, group_id);
    }

    pub fn groupStatus(self: *MultiRaftServerNode, group_id: []const u8) ?GroupStatus {
        const grp = self.acquireGroup(group_id) orelse return null;
        defer grp.release();
        grp.lock(self.io);
        defer grp.unlock(self.io);
        return .{
            .group_id = group_id,
            .node_id = self.id,
            .role = grp.raft.role,
            .term = grp.raft.currentTerm(),
            .leader_id = grp.raft.leader_id,
            .commit_index = grp.raft.commit_index,
            .applied_index = grp.raft.applied_index,
        };
    }

    pub fn mutateGroup(
        self: *MultiRaftServerNode,
        group_id: []const u8,
        env: MutationEnvelope,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) !struct {
        outcome: ?MutateOutcome = null,
        not_leader: bool = false,
        leader_hint: ?NodeId = null,
        moved_to: ?[]const u8 = null,
        split_to: ?[2][]const u8 = null,
    } {
        if (!self.stack_alive.load(.acquire)) return .{ .not_leader = true };
        const grp = self.acquireGroup(group_id) orelse {
            self.multi_raft.map_mutex.lockUncancelable(self.io);
            defer self.multi_raft.map_mutex.unlock(self.io);
            if (self.multi_raft.moved_groups.get(group_id)) |m| {
                return .{ .moved_to = m };
            }
            if (self.multi_raft.split_groups.get(group_id)) |sp| {
                return .{ .split_to = .{ sp[0], sp[1] } };
            }
            return .{ .not_leader = true };
        };
        defer grp.release();

        var idx: u64 = 0;
        var term: u64 = 0;
        {
            grp.lock(self.io);
            defer grp.unlock(self.io);
            const sub = try grp.raft.proposeMutation(env, auth);
            switch (sub) {
                .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                .proposed => |p| {
                    idx = p.index;
                    term = p.term;
                },
            }
        }

        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            {
                grp.lock(self.io);
                defer grp.unlock(self.io);
                const poll = grp.raft.pollProposal(idx, term);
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

    pub fn linearizableReadGroup(
        self: *MultiRaftServerNode,
        group_id: []const u8,
        path: Path,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) !struct {
        value: ?Value = null,
        not_leader: bool = false,
        leader_hint: ?NodeId = null,
    } {
        const grp = self.acquireGroup(group_id) orelse return .{ .not_leader = true };
        defer grp.release();

        var req_id: u64 = 0;
        {
            grp.lock(self.io);
            defer grp.unlock(self.io);
            const s = try grp.raft.startReadIndex();
            switch (s) {
                .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                .started => |st| req_id = st.request_id,
            }
        }

        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            {
                grp.lock(self.io);
                defer grp.unlock(self.io);
                const rp = grp.raft.pollReadIndex(req_id);
                switch (rp) {
                    .pending => {},
                    .not_leader => |nl| return .{ .not_leader = true, .leader_hint = nl.leader_hint },
                    .ready => return .{ .value = try grp.pe.get(path, auth, null) },
                }
            }
            sleepMs(self.io, 5);
        }
        return error.TimedOut;
    }

    fn raftLoop(self: *MultiRaftServerNode) void {
        while (!self.stop_requested.load(.acquire)) {
            if (self.stack_alive.load(.acquire)) {
                self.multi_raft.stepConcurrent(self.io) catch {};
            }
            sleepMs(self.io, 6);
        }
    }

    fn httpLoop(self: *MultiRaftServerNode) void {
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

    fn handleHttpConn(self: *MultiRaftServerNode, stream: std.Io.net.Stream) void {
        const req = readHttpRequest(self.allocator, stream, self.io) catch return;
        defer self.allocator.free(req);

        if (std.mem.startsWith(u8, req, "GET /healthz ")) {
            const gcount = if (self.stack_alive.load(.acquire)) self.multi_raft.groupCountConcurrent(self.io) else 0;
            const body = std.fmt.allocPrint(
                self.allocator,
                "{{\"node_id\":{d},\"groups\":{d},\"http_port\":{d},\"raft_port\":{d}}}",
                .{ self.id, gcount, self.http_port, self.raft_port },
            ) catch return;
            defer self.allocator.free(body);
            writeHttpResponse(stream, self.io, "200 OK", "application/json", body) catch {};
            return;
        }

        writeHttpResponse(stream, self.io, "404 Not Found", "application/json", "{\"error\":\"NOT_FOUND\"}") catch {};
    }
};

/// Multi-node, multi-partition local `ClusterMultiRaftRunner` over localhost TCP + `PosixStorageIO`,
/// dynamic `PartitionRouter` + Gateway redirect handling, live split/migration, scatter-gather,
/// and async `GlobalIndexManager`.
pub const ClusterMultiRaftRunner = struct {
    allocator: Allocator,
    io: std.Io,
    config: ClusterMultiRaftConfig,
    node_ids: []NodeId,
    tcp_net: *TcpMultiRaftNetwork,
    nodes: []*MultiRaftServerNode,

    boundaries: BoundaryRegistry,
    schemas: SchemaRegistry,
    rls: RlsEngine,
    router_mutex: std.Io.Mutex = .init,
    router: PartitionRouter,
    global_index: GlobalIndexManager,

    pub fn start(allocator: Allocator, io: std.Io, config: ClusterMultiRaftConfig) !*ClusterMultiRaftRunner {
        if (config.node_count < 3 or config.node_count > 5) return error.InvalidClusterSize;

        const self = try allocator.create(ClusterMultiRaftRunner);
        errdefer allocator.destroy(self);

        const node_ids = try allocator.alloc(NodeId, config.node_count);
        errdefer allocator.free(node_ids);
        for (0..config.node_count) |i| node_ids[i] = @intCast(i + 1);

        var boundaries = try BoundaryRegistry.initDefault(allocator, config.bucket_count);
        errdefer boundaries.deinit();
        var schemas = SchemaRegistry.init(allocator);
        errdefer schemas.deinit();
        var rls = RlsEngine.init(allocator);
        errdefer rls.deinit();
        var router = PartitionRouter.init(allocator);
        errdefer router.deinit();
        var gi = GlobalIndexManager.init(allocator);
        errdefer gi.deinit();

        self.* = .{
            .allocator = allocator,
            .io = io,
            .config = config,
            .node_ids = node_ids,
            .tcp_net = undefined,
            .nodes = undefined,
            .boundaries = boundaries,
            .schemas = schemas,
            .rls = rls,
            .router = router,
            .global_index = gi,
        };

        self.tcp_net = try TcpMultiRaftNetwork.init(allocator, io, node_ids);
        errdefer self.tcp_net.destroy();

        self.nodes = try allocator.alloc(*MultiRaftServerNode, config.node_count);
        var started: usize = 0;
        errdefer {
            for (self.nodes[0..started]) |n| n.destroy();
            allocator.free(self.nodes);
        }

        for (node_ids, 0..) |nid, i| {
            const ndir = try std.fmt.allocPrint(allocator, "{s}/node_{d}", .{ config.base_dir, nid });
            defer allocator.free(ndir);
            self.nodes[i] = try MultiRaftServerNode.start(
                allocator,
                io,
                nid,
                ndir,
                config,
                self.tcp_net.networkIO(),
                self.tcp_net.nodePort(nid).?,
                &self.boundaries,
                &self.schemas,
                &self.rls,
            );
            started += 1;
        }

        return self;
    }

    pub fn destroy(self: *ClusterMultiRaftRunner) void {
        for (self.nodes) |n| n.destroy();
        self.allocator.free(self.nodes);
        self.tcp_net.destroy();
        self.allocator.free(self.node_ids);
        self.global_index.deinit();
        self.router.deinit();
        self.rls.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.allocator.destroy(self);
    }

    pub fn getNode(self: *const ClusterMultiRaftRunner, id: NodeId) ?*MultiRaftServerNode {
        for (self.nodes) |n| {
            if (n.id == id) return n;
        }
        return null;
    }

    pub fn createPartitionGroup(
        self: *ClusterMultiRaftRunner,
        partition_id: []const u8,
        storage_partition_id: []const u8,
        group_id: []const u8,
        replica_nodes: []const NodeId,
    ) !void {
        for (replica_nodes) |nid| {
            const n = self.getNode(nid) orelse return error.InvalidNode;
            try n.addGroup(.{
                .group_id = group_id,
                .partition_id = partition_id,
                .storage_partition_id = storage_partition_id,
                .replica_nodes = replica_nodes,
                .raft_config = .{
                    .election_timeout_min_ns = self.config.election_timeout_min_ns,
                    .election_timeout_max_ns = self.config.election_timeout_max_ns,
                    .heartbeat_interval_ns = self.config.heartbeat_interval_ns,
                    .auto_compact_threshold = 0,
                },
            });
        }
        try self.router.upsertRoute(.{
            .partition_id = partition_id,
            .group_id = group_id,
            .leader_node_id = if (replica_nodes.len > 0) replica_nodes[0] else null,
            .replica_nodes = replica_nodes,
            .state = .active,
        });
    }

    pub fn getGroupLeader(self: *const ClusterMultiRaftRunner, group_id: []const u8) ?*MultiRaftServerNode {
        for (self.nodes) |n| {
            if (n.groupStatus(group_id)) |st| {
                if (st.role == .leader) return n;
            }
        }
        return null;
    }

    pub fn waitForGroupLeader(self: *ClusterMultiRaftRunner, group_id: []const u8, timeout_ms: u64) ?*MultiRaftServerNode {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            if (self.getGroupLeader(group_id)) |l| return l;
            sleepMs(self.io, 10);
        }
        return null;
    }

    pub fn waitForAllLeaders(self: *ClusterMultiRaftRunner, timeout_ms: u64) bool {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            var all_ok = true;
            var it = self.router.routes.valueIterator();
            while (it.next()) |rp| {
                const r = rp.*;
                if (r.state == .splitting and r.split_children != null) continue;
                if (self.getGroupLeader(r.group_id)) |l| {
                    r.leader_node_id = l.id;
                } else {
                    all_ok = false;
                }
            }
            if (all_ok) return true;
            sleepMs(self.io, 10);
        }
        return false;
    }

    /// Gateway-routed mutation with automatic `NOT_LEADER`, `PARTITION_MOVED`, `PARTITION_SPLIT` redirects
    /// and strict single-partition TX boundary enforcement (`CROSS_PARTITION_TX_NOT_SUPPORTED`).
    pub fn mutateWithGateway(
        self: *ClusterMultiRaftRunner,
        env: MutationEnvelope,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) !MutateOutcome {
        env.validateEnvelope() catch return .{ .err = .invalid_argument };

        if (env.op == .tx) {
            const tx = env.tx.?;
            var first_gid: ?[]const u8 = null;
            defer if (first_gid) |g| self.allocator.free(g);
            self.router_mutex.lockUncancelable(self.io);
            defer self.router_mutex.unlock(self.io);
            for (tx.ops) |op| {
                const rr = self.router.resolvePath(self.allocator, &self.boundaries, op.path) catch return .{ .err = .invalid_path };
                defer rr.deinit(self.allocator);
                if (!std.mem.eql(u8, rr.storage_partition_id, tx.partition_id)) {
                    return .{ .err = .cross_partition_tx_not_supported };
                }
                if (first_gid == null) {
                    first_gid = try self.allocator.dupe(u8, rr.group_id);
                } else if (!std.mem.eql(u8, first_gid.?, rr.group_id)) {
                    return .{ .err = .cross_partition_tx_not_supported };
                }
            }
        }

        const target_path = if (env.op == .tx) env.tx.?.ops[0].path else env.path;
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));

        while (nowMs(self.io) < deadline) {
            const rr = blk: {
                self.router_mutex.lockUncancelable(self.io);
                defer self.router_mutex.unlock(self.io);
                break :blk try self.router.resolvePath(self.allocator, &self.boundaries, target_path);
            };
            defer rr.deinit(self.allocator);

            const nid = rr.leader_node_id orelse (if (rr.replica_nodes.len > 0) rr.replica_nodes[0] else return error.NoLeaderAvailable);
            const node = self.getNode(nid) orelse {
                self.router_mutex.lockUncancelable(self.io);
                const sig = self.router.handleNotLeader(rr.partition_id, null) catch |err| {
                    self.router_mutex.unlock(self.io);
                    return err;
                };
                self.router_mutex.unlock(self.io);
                sig.deinit(self.allocator);
                sleepMs(self.io, 15);
                continue;
            };

            const res = node.mutateGroup(rr.group_id, env, auth, 1500) catch {
                self.router_mutex.lockUncancelable(self.io);
                const sig = self.router.handleNotLeader(rr.partition_id, null) catch |err| {
                    self.router_mutex.unlock(self.io);
                    return err;
                };
                self.router_mutex.unlock(self.io);
                sig.deinit(self.allocator);
                sleepMs(self.io, 15);
                continue;
            };
            if (res.outcome) |out| return out;
            self.router_mutex.lockUncancelable(self.io);
            const sig = self.router.handleNotLeader(rr.partition_id, res.leader_hint) catch |err| {
                self.router_mutex.unlock(self.io);
                return err;
            };
            self.router_mutex.unlock(self.io);
            sig.deinit(self.allocator);
            sleepMs(self.io, 15);
        }
        return error.TimedOut;
    }

    /// Gateway-routed linearizable read (`ReadIndex`) with automatic `NOT_LEADER` redirects.
    pub fn linearizableReadWithGateway(
        self: *ClusterMultiRaftRunner,
        path: Path,
        auth: ?AuthContext,
        timeout_ms: u64,
    ) !Value {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            const rr = blk: {
                self.router_mutex.lockUncancelable(self.io);
                defer self.router_mutex.unlock(self.io);
                break :blk try self.router.resolvePath(self.allocator, &self.boundaries, path);
            };
            defer rr.deinit(self.allocator);
            const nid = rr.leader_node_id orelse (if (rr.replica_nodes.len > 0) rr.replica_nodes[0] else return error.NoLeaderAvailable);
            const node = self.getNode(nid) orelse {
                self.router_mutex.lockUncancelable(self.io);
                const sig = self.router.handleNotLeader(rr.partition_id, null) catch |err| {
                    self.router_mutex.unlock(self.io);
                    return err;
                };
                self.router_mutex.unlock(self.io);
                sig.deinit(self.allocator);
                sleepMs(self.io, 15);
                continue;
            };
            const res = node.linearizableReadGroup(rr.group_id, path, auth, 1500) catch {
                self.router_mutex.lockUncancelable(self.io);
                const sig = self.router.handleNotLeader(rr.partition_id, null) catch |err| {
                    self.router_mutex.unlock(self.io);
                    return err;
                };
                self.router_mutex.unlock(self.io);
                sig.deinit(self.allocator);
                sleepMs(self.io, 15);
                continue;
            };
            if (res.value) |v| return v;
            self.router_mutex.lockUncancelable(self.io);
            const sig = self.router.handleNotLeader(rr.partition_id, res.leader_hint) catch |err| {
                self.router_mutex.unlock(self.io);
                return err;
            };
            self.router_mutex.unlock(self.io);
            sig.deinit(self.allocator);
            sleepMs(self.io, 15);
        }
        return error.TimedOut;
    }

    pub fn migratePartition(
        self: *ClusterMultiRaftRunner,
        partition_id: []const u8,
        target_group_id: []const u8,
        target_replicas: []const NodeId,
        purge_source: bool,
    ) !MigrationOutcome {
        const old_route = self.router.getRoute(partition_id) orelse return error.RouteNotFound;
        const old_gid = try self.allocator.dupe(u8, old_route.group_id);
        defer self.allocator.free(old_gid);
        const old_reps = try self.allocator.dupe(NodeId, old_route.replica_nodes);
        defer self.allocator.free(old_reps);

        const src_leader_node = self.waitForGroupLeader(old_gid, 3000) orelse return error.NoLeaderAvailable;
        const src_grp = src_leader_node.acquireGroup(old_gid) orelse return error.GroupNotFound;
        defer src_grp.release();
        const spid = blk: {
            src_grp.lock(self.io);
            defer src_grp.unlock(self.io);
            break :blk try self.allocator.dupe(u8, src_grp.storage_partition_id);
        };
        defer self.allocator.free(spid);

        for (target_replicas) |nid| {
            const n = self.getNode(nid) orelse return error.InvalidNode;
            try n.addGroup(.{
                .group_id = target_group_id,
                .partition_id = partition_id,
                .storage_partition_id = spid,
                .replica_nodes = target_replicas,
                .raft_config = .{
                    .election_timeout_min_ns = self.config.election_timeout_min_ns,
                    .election_timeout_max_ns = self.config.election_timeout_max_ns,
                    .heartbeat_interval_ns = self.config.heartbeat_interval_ns,
                    .auto_compact_threshold = 0,
                },
            });
        }
        const dst_leader_node = self.waitForGroupLeader(target_group_id, 4000) orelse return error.NoLeaderAvailable;
        const dst_grp = dst_leader_node.acquireGroup(target_group_id) orelse return error.GroupNotFound;
        defer dst_grp.release();

        // Acquire all participating group locks in deterministic pointer order (never holding map_mutex).
        var lock_set: std.ArrayList(*RaftGroupHost) = .empty;
        defer lock_set.deinit(self.allocator);
        var follower_grps: std.ArrayList(*RaftGroupHost) = .empty;
        defer {
            for (follower_grps.items) |fg| fg.release();
            follower_grps.deinit(self.allocator);
        }
        try lock_set.append(self.allocator, src_grp);
        try lock_set.append(self.allocator, dst_grp);
        for (target_replicas) |nid| {
            if (nid == dst_leader_node.id) continue;
            const fn_node = self.getNode(nid) orelse continue;
            if (fn_node.acquireGroup(target_group_id)) |fgrp| {
                try follower_grps.append(self.allocator, fgrp);
                try lock_set.append(self.allocator, fgrp);
            }
        }

        const locked = lockGroupsOrdered(self.io, lock_set.items);
        var out: MigrationOutcome = undefined;
        {
            defer unlockGroupsOrdered(self.io, locked);
            out = try PartitionMigrator.migratePartition(
                self.allocator,
                &self.router,
                &src_grp.pe,
                &dst_grp.pe,
                spid,
                target_group_id,
                dst_leader_node.id,
                target_replicas,
                null,
                purge_source,
                true,
            );
            errdefer out.deinit(self.allocator);

            const snap = try PartitionMigrator.capturePartitionSnapshot(self.allocator, &dst_grp.pe, spid);
            defer snap.deinit(self.allocator);
            for (follower_grps.items) |fgrp| {
                try PartitionMigrator.installPartitionSnapshot(self.allocator, &fgrp.pe, spid, &snap, true);
            }
        }

        // Remove source groups AFTER releasing all per-group locks (preserving strict lock hierarchy).
        if (purge_source) {
            for (old_reps) |nid| {
                const on = self.getNode(nid) orelse continue;
                on.removeGroup(old_gid);
            }
        }
        return out;
    }

    pub fn splitPartition(
        self: *ClusterMultiRaftRunner,
        parent_partition_id: []const u8,
        child_a: ChildRouteSpec,
        child_b: ChildRouteSpec,
        split_key: ?[]const u8,
        purge_source: bool,
    ) !SplitOutcome {
        const old_route = self.router.getRoute(parent_partition_id) orelse return error.RouteNotFound;
        const old_gid = try self.allocator.dupe(u8, old_route.group_id);
        defer self.allocator.free(old_gid);
        const old_reps = try self.allocator.dupe(NodeId, old_route.replica_nodes);
        defer self.allocator.free(old_reps);

        const src_node = self.waitForGroupLeader(old_gid, 3000) orelse return error.NoLeaderAvailable;
        const src_grp = src_node.acquireGroup(old_gid) orelse return error.GroupNotFound;
        defer src_grp.release();
        const spid = blk: {
            src_grp.lock(self.io);
            defer src_grp.unlock(self.io);
            break :blk try self.allocator.dupe(u8, src_grp.storage_partition_id);
        };
        defer self.allocator.free(spid);

        for (child_a.replica_nodes) |nid| {
            const n = self.getNode(nid) orelse return error.InvalidNode;
            try n.addGroup(.{
                .group_id = child_a.group_id,
                .partition_id = child_a.partition_id,
                .storage_partition_id = spid,
                .replica_nodes = child_a.replica_nodes,
                .raft_config = .{
                    .election_timeout_min_ns = self.config.election_timeout_min_ns,
                    .election_timeout_max_ns = self.config.election_timeout_max_ns,
                    .heartbeat_interval_ns = self.config.heartbeat_interval_ns,
                    .auto_compact_threshold = 0,
                },
            });
        }
        for (child_b.replica_nodes) |nid| {
            const n = self.getNode(nid) orelse return error.InvalidNode;
            try n.addGroup(.{
                .group_id = child_b.group_id,
                .partition_id = child_b.partition_id,
                .storage_partition_id = spid,
                .replica_nodes = child_b.replica_nodes,
                .raft_config = .{
                    .election_timeout_min_ns = self.config.election_timeout_min_ns,
                    .election_timeout_max_ns = self.config.election_timeout_max_ns,
                    .heartbeat_interval_ns = self.config.heartbeat_interval_ns,
                    .auto_compact_threshold = 0,
                },
            });
        }

        const la_node = self.waitForGroupLeader(child_a.group_id, 4000) orelse return error.NoLeaderAvailable;
        const lb_node = self.waitForGroupLeader(child_b.group_id, 4000) orelse return error.NoLeaderAvailable;
        const grp_a = la_node.acquireGroup(child_a.group_id) orelse return error.GroupNotFound;
        defer grp_a.release();
        const grp_b = lb_node.acquireGroup(child_b.group_id) orelse return error.GroupNotFound;
        defer grp_b.release();

        var lock_set: std.ArrayList(*RaftGroupHost) = .empty;
        defer lock_set.deinit(self.allocator);
        var followers_a: std.ArrayList(*RaftGroupHost) = .empty;
        defer {
            for (followers_a.items) |fg| fg.release();
            followers_a.deinit(self.allocator);
        }
        var followers_b: std.ArrayList(*RaftGroupHost) = .empty;
        defer {
            for (followers_b.items) |fg| fg.release();
            followers_b.deinit(self.allocator);
        }

        try lock_set.append(self.allocator, src_grp);
        try lock_set.append(self.allocator, grp_a);
        try lock_set.append(self.allocator, grp_b);

        for (child_a.replica_nodes) |nid| {
            if (nid == la_node.id) continue;
            if (self.getNode(nid)) |fn_node| {
                if (fn_node.acquireGroup(child_a.group_id)) |fg| {
                    try followers_a.append(self.allocator, fg);
                    try lock_set.append(self.allocator, fg);
                }
            }
        }
        for (child_b.replica_nodes) |nid| {
            if (nid == lb_node.id) continue;
            if (self.getNode(nid)) |fn_node| {
                if (fn_node.acquireGroup(child_b.group_id)) |fg| {
                    try followers_b.append(self.allocator, fg);
                    try lock_set.append(self.allocator, fg);
                }
            }
        }

        var sa = child_a;
        sa.leader_node_id = la_node.id;
        var sb = child_b;
        sb.leader_node_id = lb_node.id;

        const locked = lockGroupsOrdered(self.io, lock_set.items);
        var out: SplitOutcome = undefined;
        {
            defer unlockGroupsOrdered(self.io, locked);
            out = try PartitionMigrator.splitPartition(
                self.allocator,
                &self.router,
                &src_grp.pe,
                &grp_a.pe,
                &grp_b.pe,
                spid,
                .{ sa, sb },
                .{ spid, spid },
                split_key,
                null,
                purge_source,
                true,
            );
            errdefer out.deinit(self.allocator);

            const snap_a = try PartitionMigrator.capturePartitionSnapshot(self.allocator, &grp_a.pe, spid);
            defer snap_a.deinit(self.allocator);
            for (followers_a.items) |fg| {
                try PartitionMigrator.installPartitionSnapshot(self.allocator, &fg.pe, spid, &snap_a, true);
            }

            const snap_b = try PartitionMigrator.capturePartitionSnapshot(self.allocator, &grp_b.pe, spid);
            defer snap_b.deinit(self.allocator);
            for (followers_b.items) |fg| {
                try PartitionMigrator.installPartitionSnapshot(self.allocator, &fg.pe, spid, &snap_b, true);
            }
        }

        if (purge_source) {
            for (old_reps) |nid| {
                if (self.getNode(nid)) |on| on.removeGroup(old_gid);
            }
        }
        return out;
    }

    pub fn scatterGather(
        self: *ClusterMultiRaftRunner,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) !ScatterGatherOutcome {
        const resolved = blk: {
            self.router_mutex.lockUncancelable(self.io);
            defer self.router_mutex.unlock(self.io);
            break :blk try self.router.resolveCollectionPartitions(self.allocator, &self.boundaries, ast.collection_path);
        };
        defer {
            for (resolved) |r| r.deinit(self.allocator);
            self.allocator.free(resolved);
        }

        var held_groups: std.ArrayList(*RaftGroupHost) = .empty;
        defer {
            for (held_groups.items) |g| g.release();
            held_groups.deinit(self.allocator);
        }
        var lock_set: std.ArrayList(*RaftGroupHost) = .empty;
        defer lock_set.deinit(self.allocator);
        var targets: std.ArrayList(PartitionTarget) = .empty;
        defer targets.deinit(self.allocator);

        for (resolved) |r| {
            const grp = self.acquireGroupLeaderWait(r.group_id, 3000) orelse return error.NoLeaderAvailable;
            try held_groups.append(self.allocator, grp);
            try lock_set.append(self.allocator, grp);
            try targets.append(self.allocator, .{
                .partition_id = r.partition_id,
                .storage_partition_id = r.storage_partition_id,
                .engine = &grp.pe,
            });
        }

        const locked = lockGroupsOrdered(self.io, lock_set.items);
        defer unlockGroupsOrdered(self.io, locked);
        return ScatterGatherExecutor.executeTargets(self.allocator, targets.items, ast, auth, budget);
    }

    pub fn acquireGroupLeader(self: *const ClusterMultiRaftRunner, group_id: []const u8) ?*RaftGroupHost {
        for (self.nodes) |n| {
            const grp = n.acquireGroup(group_id) orelse continue;
            grp.lock(self.io);
            const is_l = grp.raft.isLeader();
            grp.unlock(self.io);
            if (is_l) return grp;
            grp.release();
        }
        return null;
    }

    pub fn acquireGroupLeaderWait(self: *const ClusterMultiRaftRunner, group_id: []const u8, timeout_ms: u64) ?*RaftGroupHost {
        const deadline = nowMs(self.io) + @as(i64, @intCast(timeout_ms));
        while (nowMs(self.io) < deadline) {
            if (self.acquireGroupLeader(group_id)) |grp| return grp;
            sleepMs(self.io, 10);
        }
        return self.acquireGroupLeader(group_id);
    }
};

/// Sorts group handles by address, deduplicates, and locks them in strictly ascending pointer order.
/// Guarantees deadlock-free multi-group acquisition while never holding `map_mutex`.
fn lockGroupsOrdered(io: std.Io, groups: []*RaftGroupHost) []*RaftGroupHost {
    if (groups.len == 0) return groups[0..0];
    std.mem.sort(*RaftGroupHost, groups, {}, struct {
        fn lessThan(_: void, a: *RaftGroupHost, b: *RaftGroupHost) bool {
            return @intFromPtr(a) < @intFromPtr(b);
        }
    }.lessThan);
    var unique_len: usize = 0;
    for (groups) |g| {
        if (unique_len == 0 or groups[unique_len - 1] != g) {
            groups[unique_len] = g;
            unique_len += 1;
        }
    }
    const unique = groups[0..unique_len];
    for (unique) |g| g.lock(io);
    return unique;
}

fn unlockGroupsOrdered(io: std.Io, groups: []*RaftGroupHost) void {
    var i: usize = groups.len;
    while (i > 0) {
        i -= 1;
        groups[i].unlock(io);
    }
}

fn nowMs(io: std.Io) i64 {
    const ts = std.Io.Clock.Timestamp.now(io, .awake);
    return @intCast(@divTrunc(ts.raw.nanoseconds, std.time.ns_per_ms));
}

fn sleepMs(io: std.Io, ms: u64) void {
    io.sleep(std.Io.Duration.fromMilliseconds(@intCast(ms)), .awake) catch {};
}

fn readExactPoll(
    stream: std.Io.net.Stream,
    io: std.Io,
    stop: *const std.atomic.Value(bool),
    buf: []u8,
) !void {
    var pos: usize = 0;
    var fds = [_]std.posix.pollfd{.{
        .fd = stream.socket.handle,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    while (pos < buf.len) {
        if (stop.load(.acquire)) return error.Stopped;
        const ready = std.posix.poll(&fds, 20) catch return error.EndOfStream;
        if (ready == 0) continue;
        if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0 and
            (fds[0].revents & std.posix.POLL.IN) == 0)
        {
            return error.EndOfStream;
        }
        var iov = [_][]u8{buf[pos..]};
        const n = stream.read(io, &iov) catch return error.EndOfStream;
        if (n == 0) return error.EndOfStream;
        pos += n;
    }
}

fn readHttpRequest(allocator: Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    var tmp: [1024]u8 = undefined;
    while (buf.items.len < max_http_buf) {
        var iov = [_][]u8{&tmp};
        const n = stream.read(io, &iov) catch break;
        if (n == 0) break;
        try buf.appendSlice(allocator, tmp[0..n]);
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
        "HTTP/1.1 {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, content_type, body.len },
    );
    if (body.len > 0) try w.interface.writeAll(body);
    try w.interface.flush();
}

test "ClusterMultiRaftRunner 3-node localhost TCP + PosixStorageIO, Gateway routing, live migration/split, scatter-gather, and GlobalIndex" {
    const testing = std.testing;
    const tmp_dir = ".zig-cache/tmp_multi_raft_smoke";
    std.Io.Dir.cwd().deleteTree(testing.io, tmp_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(testing.io, tmp_dir) catch {};

    const runner = try ClusterMultiRaftRunner.start(testing.allocator, testing.io, .{
        .node_count = 3,
        .base_dir = tmp_dir,
        .bucket_count = 4,
    });
    defer runner.destroy();

    try runner.schemas.addIndex(.{
        .id = 1,
        .name = "msg_score_desc",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    try runner.global_index.addGlobalAggregation(.{
        .id = 1,
        .name = "msg_score_sum",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .sum,
        .field = "score",
    });

    const reps = [_]NodeId{ 1, 2, 3 };
    try runner.createPartitionGroup("acme", "acme", "grp_acme", &reps);
    try runner.createPartitionGroup("beta", "beta", "grp_beta", &reps);
    for (0..4) |b| {
        const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
        defer testing.allocator.free(pid);
        const gid = try std.fmt.allocPrint(testing.allocator, "grp_acme_b{d}", .{b});
        defer testing.allocator.free(gid);
        try runner.createPartitionGroup(pid, pid, gid, &reps);
    }

    try testing.expect(runner.waitForAllLeaders(6000));

    // Verify localhost HTTP /healthz
    {
        const port = runner.nodes[0].http_port;
        const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
        const stream = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer stream.close(testing.io);
        var wbuf: [1024]u8 = undefined;
        var w = stream.writer(testing.io, &wbuf);
        try w.interface.writeAll("GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        try w.interface.flush();
        const resp = try readHttpRequest(testing.allocator, stream, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "\"groups\":6") != null);
    }

    // Force stale leader in router to exercise Gateway NOT_LEADER redirect over TCP
    const acme_leader = runner.router.getRoute("acme").?.leader_node_id.?;
    const wrong_leader: NodeId = (acme_leader % 3) + 1;
    (try runner.router.handleNotLeader("acme", wrong_leader)).deinit(testing.allocator);

    const post_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 77 } },
    });
    defer post_doc.deinit(testing.allocator);
    const m_post = try runner.mutateWithGateway(.{
        .client_id = "gw-c1",
        .mutation_id = "post-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = post_doc,
    }, null, 4000);
    defer m_post.deinit(testing.allocator);
    try testing.expect(m_post == .ok);

    // Cross-partition TX rejected
    const xtx = try runner.mutateWithGateway(.{
        .client_id = "gw-c1",
        .mutation_id = "tx-x",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p1/score"), .payload = .{ .int64 = 1 } },
                .{ .op = .set, .path = try Path.parse("/orgs/beta/posts/p2/score"), .payload = .{ .int64 = 2 } },
            },
        },
    }, null, 2000);
    defer xtx.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cross_partition_tx_not_supported, xtx.err);

    // Bucketed writes across acme#b0..b3
    for (1..7) |i| {
        const path_s = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/messages/msg_{d}", .{i});
        defer testing.allocator.free(path_s);
        const mid = try std.fmt.allocPrint(testing.allocator, "mm-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
        });
        defer doc.deinit(testing.allocator);
        const mr = try runner.mutateWithGateway(.{
            .client_id = "gw-c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = doc,
        }, null, 4000);
        defer mr.deinit(testing.allocator);
        try testing.expect(mr == .ok);
    }

    // Live migration & live split over real PosixStorageIO + TCP
    const mig = try runner.migratePartition("acme", "grp_acme_v2", &reps, true);
    defer mig.deinit(testing.allocator);
    try testing.expect(mig.signal == .partition_moved);

    const sp = try runner.splitPartition(
        "acme",
        .{ .partition_id = "acme#s0", .group_id = "grp_acme_s0", .replica_nodes = &reps },
        .{ .partition_id = "acme#s1", .group_id = "grp_acme_s1", .replica_nodes = &reps },
        null,
        true,
    );
    defer sp.deinit(testing.allocator);
    try testing.expect(sp.signal == .partition_split);

    // Linearizable read after migration + split
    const v = try runner.linearizableReadWithGateway(try Path.parse("/orgs/acme/posts/p1/score"), null, 4000);
    defer v.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 77), v.int64);

    // Scatter-gather across 4 buckets
    const sg = try runner.scatterGather(.{
        .collection_path = try Path.parse("/orgs/acme/messages"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 3,
    }, null, .{ .max_partitions = 4 });
    defer sg.deinit(testing.allocator);
    try testing.expect(sg == .ok);
    try testing.expectEqual(@as(usize, 4), sg.ok.explain.partitions_scanned);
    try testing.expectEqual(@as(usize, 3), sg.ok.items.len);
    try testing.expectEqual(@as(i64, 60), sg.ok.items[0].payload.getField("score").int64);
    try testing.expectEqual(@as(i64, 50), sg.ok.items[1].payload.getField("score").int64);
    try testing.expectEqual(@as(i64, 40), sg.ok.items[2].payload.getField("score").int64);

    // Async GlobalIndex catch-up (acquiring only the 4 target per-group locks in pointer order)
    {
        var held: [4]*RaftGroupHost = undefined;
        var held_count: usize = 0;
        defer for (held[0..held_count]) |g| g.release();
        var sources: [4]PartitionSource = undefined;
        for (0..4) |b| {
            const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
            defer testing.allocator.free(pid);
            const r = runner.router.getRoute(pid).?;
            const grp = runner.acquireGroupLeaderWait(r.group_id, 3000).?;
            held[b] = grp;
            held_count += 1;
            sources[b] = .{ .partition_id = grp.partition_id, .storage_partition_id = grp.storage_partition_id, .engine = &grp.pe };
        }
        var lock_arr = held;
        const locked = lockGroupsOrdered(testing.io, &lock_arr);
        defer unlockGroupsOrdered(testing.io, locked);
        _ = try runner.global_index.stepAll(&sources, 100);
        try testing.expectEqual(@as(u64, 0), runner.global_index.totalLagRevisions());
        try testing.expectEqual(@as(i64, 210), runner.global_index.readAggregate(1, null).sum_int);
    }
}

test "Multi-Raft per-group locking: holding one group's lock does not block concurrent proposals, reads, or ticks on other groups" {
    const testing = std.testing;
    const tmp_dir = ".zig-cache/tmp_multi_raft_per_group_locks";
    std.Io.Dir.cwd().deleteTree(testing.io, tmp_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(testing.io, tmp_dir) catch {};

    const runner = try ClusterMultiRaftRunner.start(testing.allocator, testing.io, .{
        .node_count = 3,
        .base_dir = tmp_dir,
        .bucket_count = 4,
    });
    defer runner.destroy();

    const reps = [_]NodeId{ 1, 2, 3 };
    try runner.createPartitionGroup("orgA", "orgA", "grp_orgA", &reps);
    try runner.createPartitionGroup("orgB", "orgB", "grp_orgB", &reps);
    try runner.createPartitionGroup("orgC", "orgC", "grp_orgC", &reps);
    try runner.createPartitionGroup("orgD", "orgD", "grp_orgD", &reps);

    try testing.expect(runner.waitForAllLeaders(6000));

    // 1. Hold Group A's per-group mutex across ALL 3 replicas on the main thread (simulating a stalled group).
    //    Concurrent worker threads targeting orgB, orgC, orgD MUST still commit all mutations and reads
    //    without blocking or deadlocking!
    var stalled_a: [3]*RaftGroupHost = undefined;
    for (runner.nodes, 0..) |n, i| {
        stalled_a[i] = n.acquireGroup("grp_orgA").?;
    }
    defer for (stalled_a) |g| g.release();

    const WorkerCtx = struct {
        runner: *ClusterMultiRaftRunner,
        org: []const u8,
        group_id: []const u8,
        writes_ok: std.atomic.Value(usize) = .init(0),
        reads_ok: std.atomic.Value(usize) = .init(0),
        failed: std.atomic.Value(bool) = .init(false),

        fn run(ctx: *@This()) void {
            const alloc = std.testing.allocator;
            for (0..6) |i| {
                const pstr = std.fmt.allocPrint(alloc, "/orgs/{s}/posts/item_{d}", .{ ctx.org, i }) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                defer alloc.free(pstr);
                const mid = std.fmt.allocPrint(alloc, "{s}-m-{d}", .{ ctx.org, i }) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                defer alloc.free(mid);
                const doc = model.buildCanonicalObject(alloc, &.{
                    .{ .key = "v", .value = .{ .int64 = @intCast(i + 1) } },
                }) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                defer doc.deinit(alloc);

                const p = Path.parse(pstr) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                const res = ctx.runner.mutateWithGateway(.{
                    .client_id = ctx.org,
                    .mutation_id = mid,
                    .op = .set,
                    .path = p,
                    .payload = doc,
                }, null, 4000) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                defer res.deinit(alloc);
                if (res != .ok) {
                    ctx.failed.store(true, .release);
                    return;
                }
                _ = ctx.writes_ok.fetchAdd(1, .acq_rel);

                // Exercise groupStatus + linearizableRead concurrently while orgA is locked
                const leader_node = ctx.runner.getGroupLeader(ctx.group_id) orelse {
                    ctx.failed.store(true, .release);
                    return;
                };
                _ = leader_node.groupStatus(ctx.group_id);

                const vpath_str = std.fmt.allocPrint(alloc, "/orgs/{s}/posts/item_{d}/v", .{ ctx.org, i }) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                defer alloc.free(vpath_str);
                const vp = Path.parse(vpath_str) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                const got = ctx.runner.linearizableReadWithGateway(vp, null, 4000) catch {
                    ctx.failed.store(true, .release);
                    return;
                };
                defer got.deinit(alloc);
                if (got != .int64 or got.int64 != @as(i64, @intCast(i + 1))) {
                    ctx.failed.store(true, .release);
                    return;
                }
                _ = ctx.reads_ok.fetchAdd(1, .acq_rel);
            }
        }
    };

    var workers = [_]WorkerCtx{
        .{ .runner = runner, .org = "orgB", .group_id = "grp_orgB" },
        .{ .runner = runner, .org = "orgC", .group_id = "grp_orgC" },
        .{ .runner = runner, .org = "orgD", .group_id = "grp_orgD" },
    };

    // Lock all 3 replicas of grp_orgA BEFORE spawning workers and keep them locked until ALL workers finish!
    var lock_a = stalled_a;
    const locked_a = lockGroupsOrdered(testing.io, &lock_a);
    {
        defer unlockGroupsOrdered(testing.io, locked_a);

        var threads: [3]std.Thread = undefined;
        for (&workers, 0..) |*w, i| {
            threads[i] = try std.Thread.spawn(.{}, WorkerCtx.run, .{w});
        }
        for (threads) |t| t.join();
    }

    for (&workers) |*w| {
        try testing.expect(!w.failed.load(.acquire));
        try testing.expectEqual(@as(usize, 6), w.writes_ok.load(.acquire));
        try testing.expectEqual(@as(usize, 6), w.reads_ok.load(.acquire));
    }

    // After releasing grp_orgA's locks, grp_orgA resumes immediately and commits mutations cleanly!
    const doc_a = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 99 } },
    });
    defer doc_a.deinit(testing.allocator);
    const res_a = try runner.mutateWithGateway(.{
        .client_id = "orgA",
        .mutation_id = "a-after-unlock",
        .op = .set,
        .path = try Path.parse("/orgs/orgA/posts/p1"),
        .payload = doc_a,
    }, null, 4000);
    defer res_a.deinit(testing.allocator);
    try testing.expect(res_a == .ok);
}
