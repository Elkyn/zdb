const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const realtime = @import("../realtime/mod.zig");
const raft_mod = @import("raft.zig");
const raft_log = @import("raft_log.zig");
const raft_snapshot = @import("raft_snapshot.zig");
const router_mod = @import("partition_router.zig");
const migrator_mod = @import("partition_migrator.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const MutationEnvelope = model.MutationEnvelope;
const Clock = io_mod.Clock;
const SimClock = io_mod.SimClock;
const Rng = io_mod.Rng;
const StorageIO = io_mod.StorageIO;
const NetworkIO = io_mod.NetworkIO;
const NetworkError = io_mod.NetworkError;
const NodeId = io_mod.NodeId;
const NetMessage = io_mod.NetMessage;
const LsmEngine = storage.LsmEngine;
const LsmConfig = storage.LsmConfig;
const PartitionEngine = partition.PartitionEngine;
const MutateOutcome = partition.MutateOutcome;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RealtimeEngine = realtime.RealtimeEngine;
const RaftNode = raft_mod.RaftNode;
const RaftConfig = raft_mod.RaftConfig;
const RaftCommand = raft_mod.RaftCommand;
const ProposalSubmitResult = raft_mod.ProposalSubmitResult;
const ProposalPollResult = raft_mod.ProposalPollResult;
const ReadIndexStartResult = raft_mod.ReadIndexStartResult;
const ReadIndexPollResult = raft_mod.ReadIndexPollResult;
const FollowerReadOptions = raft_mod.FollowerReadOptions;
const FollowerReadOutcome = raft_mod.FollowerReadOutcome;
const PartitionRouter = router_mod.PartitionRouter;
const ChildRouteSpec = router_mod.ChildRouteSpec;
const RouteRefreshSignal = router_mod.RouteRefreshSignal;
const RouteEpoch = router_mod.RouteEpoch;
const PartitionMigrator = migrator_mod.PartitionMigrator;
const FenceHook = migrator_mod.FenceHook;
const ReplicateHook = migrator_mod.ReplicateHook;
const MigrationOutcome = migrator_mod.MigrationOutcome;
const SplitOutcome = migrator_mod.SplitOutcome;
const wire = codec.wire_codec;

pub const mux_magic: u32 = 0x5A4D5246; // "ZMRF"

pub const GroupMutex = if (builtin.os.tag == .freestanding)
    struct {
        pub const init: @This() = .{};
        pub fn tryLock(_: *@This()) bool {
            return true;
        }
        pub fn lockUncancelable(_: *@This(), _: std.Io) void {}
        pub fn unlock(_: *@This(), _: std.Io) void {}
    }
else
    std.Io.Mutex;

pub const RedirectHint = union(enum) {
    none,
    moved_to: []u8,
    split_to: [2][]u8,

    pub fn deinit(self: RedirectHint, allocator: Allocator) void {
        switch (self) {
            .none => {},
            .moved_to => |m| allocator.free(m),
            .split_to => |sp| {
                allocator.free(sp[0]);
                allocator.free(sp[1]);
            },
        }
    }
};

pub const MultiRaftError = error{
    GroupAlreadyExists,
    GroupNotFound,
    RouteNotFound,
    NoLeaderAvailable,
    TimedOut,
    CrossPartitionTxNotSupported,
    OutOfMemory,
};

pub const MuxPacket = struct {
    group_id: []const u8,
    payload: []const u8,
};

pub fn encodeMuxPacket(allocator: Allocator, group_id: []const u8, payload: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try wire.writeU32Le(&buf, allocator, mux_magic);
    try wire.writeU16Le(&buf, allocator, @intCast(group_id.len));
    try buf.appendSlice(allocator, group_id);
    try buf.appendSlice(allocator, payload);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeMuxPacket(bytes: []const u8) error{ InvalidEncoding, UnexpectedEof }!MuxPacket {
    if (bytes.len < 6) return error.UnexpectedEof;
    const magic = std.mem.readInt(u32, bytes[0..4], .little);
    if (magic != mux_magic) return error.InvalidEncoding;
    const glen = std.mem.readInt(u16, bytes[4..6], .little);
    if (6 + @as(usize, glen) > bytes.len) return error.UnexpectedEof;
    return .{
        .group_id = bytes[6 .. 6 + glen],
        .payload = bytes[6 + glen ..],
    };
}

pub const GroupConfig = struct {
    group_id: []const u8,
    partition_id: []const u8,
    storage_partition_id: []const u8,
    replica_nodes: []const NodeId,
    raft_config: RaftConfig = .{ .auto_compact_threshold = 0 },
    lsm_config: LsmConfig = .{ .max_memtable_bytes = 64 * 1024 },
};

const GroupNetworkAdapter = struct {
    parent_net: NetworkIO,
    group_id: []const u8,
    allocator: Allocator,
    io: ?std.Io = null,
    inbox_mutex: GroupMutex = .init,
    inbox: std.ArrayList(NetMessage) = .empty,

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

    fn deinit(self: *GroupNetworkAdapter) void {
        for (self.inbox.items) |m| m.deinit(self.allocator);
        self.inbox.deinit(self.allocator);
    }

    fn enqueueInbound(self: *GroupNetworkAdapter, msg: NetMessage) Allocator.Error!void {
        if (self.io) |io| self.inbox_mutex.lockUncancelable(io);
        defer if (self.io) |io| self.inbox_mutex.unlock(io);
        try self.inbox.append(self.allocator, msg);
    }

    fn sendImpl(ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        const self: *GroupNetworkAdapter = @ptrCast(@alignCast(ptr));
        const framed = encodeMuxPacket(self.allocator, self.group_id, payload) catch return error.OutOfMemory;
        defer self.allocator.free(framed);
        try self.parent_net.send(from, to, framed);
    }

    fn pollRecvImpl(ptr: *anyopaque, _: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *GroupNetworkAdapter = @ptrCast(@alignCast(ptr));
        const msg = blk: {
            if (self.io) |io| self.inbox_mutex.lockUncancelable(io);
            defer if (self.io) |io| self.inbox_mutex.unlock(io);
            if (self.inbox.items.len == 0) return null;
            break :blk self.inbox.orderedRemove(0);
        };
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

/// Single Raft partition group hosted inside a `MultiRaftNode`.
/// Owns its own per-group `mutex` and `rng` so ticks, proposals, RPC handling, and apply
/// execute independently across groups without a global node-wide serialization lock.
pub const RaftGroupHost = struct {
    allocator: Allocator,
    group_id: []u8,
    partition_id: []u8,
    storage_partition_id: []u8,
    replica_nodes: []NodeId,
    lsm_dir: []u8,

    mutex: GroupMutex = .init,
    ref_count: std.atomic.Value(u32) = .init(1),
    rng: Rng,

    lsm: LsmEngine,
    tracker: SecurityVersionTracker,
    ms: MembershipStore,
    pe: PartitionEngine,
    rt: RealtimeEngine,
    adapter: GroupNetworkAdapter,
    raft: RaftNode = undefined,
    active: bool = true,
    write_fenced: bool = false,

    pub fn create(
        allocator: Allocator,
        node_id: NodeId,
        cfg: GroupConfig,
        storage_io: StorageIO,
        parent_net: NetworkIO,
        clock: Clock,
        rng: *Rng,
        boundaries: *const BoundaryRegistry,
        schemas: *const SchemaRegistry,
        rls: *const RlsEngine,
    ) anyerror!*RaftGroupHost {
        const self = try allocator.create(RaftGroupHost);
        errdefer allocator.destroy(self);

        const gid = try allocator.dupe(u8, cfg.group_id);
        errdefer allocator.free(gid);
        const pid = try allocator.dupe(u8, cfg.partition_id);
        errdefer allocator.free(pid);
        const spid = try allocator.dupe(u8, cfg.storage_partition_id);
        errdefer allocator.free(spid);
        const reps = try allocator.dupe(NodeId, cfg.replica_nodes);
        errdefer allocator.free(reps);
        const lsm_dir = try sanitizeGroupDir(allocator, gid);
        errdefer allocator.free(lsm_dir);

        const group_seed = rng.nextU64();

        self.* = .{
            .allocator = allocator,
            .group_id = gid,
            .partition_id = pid,
            .storage_partition_id = spid,
            .replica_nodes = reps,
            .lsm_dir = lsm_dir,
            .rng = Rng.init(group_seed),
            .lsm = try LsmEngine.open(allocator, storage_io, clock, lsm_dir, cfg.lsm_config),
            .tracker = SecurityVersionTracker.init(1),
            .ms = undefined,
            .pe = undefined,
            .rt = undefined,
            .adapter = .{
                .parent_net = parent_net,
                .group_id = gid,
                .allocator = allocator,
            },
        };
        errdefer {
            self.adapter.deinit();
            self.lsm.close();
        }

        self.ms = MembershipStore.init(allocator, &self.tracker);
        errdefer self.ms.deinit();

        self.pe = try PartitionEngine.init(
            allocator,
            &self.lsm,
            boundaries,
            schemas,
            rls,
            self.ms.lookup(),
            &self.tracker,
            .{},
            clock,
        );
        errdefer self.pe.deinit();

        self.rt = RealtimeEngine.init(allocator, &self.pe, .{});
        errdefer self.rt.deinit();
        try self.rt.attachListener();

        var rcfg = cfg.raft_config;
        rcfg.group_id = gid;

        self.raft = try RaftNode.init(
            allocator,
            node_id,
            reps,
            rcfg,
            clock,
            &self.rng,
            self.adapter.networkIO(),
            &self.pe,
            @constCast(rls),
            &self.ms,
            &self.tracker,
            &self.rt,
        );

        return self;
    }

    pub fn setIo(self: *RaftGroupHost, io: std.Io) void {
        self.adapter.io = io;
    }

    pub fn tryLock(self: *RaftGroupHost) bool {
        return self.mutex.tryLock();
    }

    pub fn lock(self: *RaftGroupHost, io: std.Io) void {
        self.mutex.lockUncancelable(io);
    }

    pub fn unlock(self: *RaftGroupHost, io: std.Io) void {
        self.mutex.unlock(io);
    }

    pub fn retain(self: *RaftGroupHost) void {
        _ = self.ref_count.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *RaftGroupHost) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            self.destroy();
        }
    }

    pub fn destroy(self: *RaftGroupHost) void {
        self.raft.deinit();
        self.rt.deinit();
        self.pe.deinit();
        self.ms.deinit();
        self.adapter.deinit();
        self.lsm.close();
        self.allocator.free(self.lsm_dir);
        self.allocator.free(self.replica_nodes);
        self.allocator.free(self.storage_partition_id);
        self.allocator.free(self.partition_id);
        self.allocator.free(self.group_id);
        self.allocator.destroy(self);
    }
};

fn sanitizeGroupDir(allocator: Allocator, group_id: []const u8) Allocator.Error![]u8 {
    var out = try allocator.alloc(u8, 4 + group_id.len);
    @memcpy(out[0..4], "grp_");
    for (group_id, 0..) |c, i| {
        out[4 + i] = switch (c) {
            'a'...'z', 'A'...'Z', '0'...'9', '_', '-' => c,
            else => '_',
        };
    }
    return out;
}

/// Physical node hosting multiple independent Raft partition groups sharing `StorageIO`,
/// `NetworkIO` (multiplexed by `group_id`), `Clock`, and `Rng`.
pub const MultiRaftNode = struct {
    allocator: Allocator,
    node_id: NodeId,
    storage_io: StorageIO,
    network: NetworkIO,
    clock: Clock,
    rng: *Rng,
    boundaries: *const BoundaryRegistry,
    schemas: *const SchemaRegistry,
    rls: *const RlsEngine,

    /// Tiny map lock protecting `groups`, `group_order`, and redirect hints.
    /// Lock ordering rule: NEVER acquire `map_mutex` while holding any `RaftGroupHost.mutex`,
    /// and NEVER acquire any `RaftGroupHost.mutex` while holding `map_mutex`.
    map_mutex: GroupMutex = .init,
    io: ?std.Io = null,

    groups: std.StringHashMapUnmanaged(*RaftGroupHost) = .empty,
    group_order: std.ArrayList([]const u8) = .empty,

    // Partition status hints for moved/split rejections on stale requests
    moved_groups: std.StringHashMapUnmanaged([]u8) = .empty,
    split_groups: std.StringHashMapUnmanaged([2][]u8) = .empty,
    split_meta: std.StringHashMapUnmanaged(SplitMeta) = .empty,

    pub const SplitMeta = struct {
        child_pids: [2][]u8,
        child_gids: [2][]u8,
        split_key: ?[]u8,

        fn deinit(self: SplitMeta, allocator: Allocator) void {
            allocator.free(self.child_pids[0]);
            allocator.free(self.child_pids[1]);
            allocator.free(self.child_gids[0]);
            allocator.free(self.child_gids[1]);
            if (self.split_key) |k| allocator.free(k);
        }
    };

    pub fn init(
        allocator: Allocator,
        node_id: NodeId,
        storage_io: StorageIO,
        network: NetworkIO,
        clock: Clock,
        rng: *Rng,
        boundaries: *const BoundaryRegistry,
        schemas: *const SchemaRegistry,
        rls: *const RlsEngine,
    ) MultiRaftNode {
        return .{
            .allocator = allocator,
            .node_id = node_id,
            .storage_io = storage_io,
            .network = network,
            .clock = clock,
            .rng = rng,
            .boundaries = boundaries,
            .schemas = schemas,
            .rls = rls,
        };
    }

    pub fn setIo(self: *MultiRaftNode, io: std.Io) void {
        self.io = io;
        var it = self.groups.valueIterator();
        while (it.next()) |gp| {
            gp.*.setIo(io);
        }
    }

    pub fn deinit(self: *MultiRaftNode) void {
        for (self.group_order.items) |gid| {
            if (self.groups.fetchRemove(gid)) |kv| {
                kv.value.release();
            }
        }
        self.group_order.deinit(self.allocator);
        self.groups.deinit(self.allocator);

        var mit = self.moved_groups.iterator();
        while (mit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.moved_groups.deinit(self.allocator);

        var sit = self.split_groups.iterator();
        while (sit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr[0]);
            self.allocator.free(e.value_ptr[1]);
        }
        self.split_groups.deinit(self.allocator);

        var smit = self.split_meta.iterator();
        while (smit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.split_meta.deinit(self.allocator);
    }

    pub fn addGroup(self: *MultiRaftNode, cfg: GroupConfig) anyerror!*RaftGroupHost {
        if (self.groups.contains(cfg.group_id)) return error.GroupAlreadyExists;
        const host = try RaftGroupHost.create(
            self.allocator,
            self.node_id,
            cfg,
            self.storage_io,
            self.network,
            self.clock,
            self.rng,
            self.boundaries,
            self.schemas,
            self.rls,
        );
        errdefer host.destroy();
        if (self.io) |io| host.setIo(io);

        try self.groups.put(self.allocator, host.group_id, host);
        errdefer _ = self.groups.remove(host.group_id);
        try self.group_order.append(self.allocator, host.group_id);
        return host;
    }

    /// Concurrency-safe group registration holding `map_mutex` only for map checks/insertion
    /// (group LSM/Raft initialization runs outside `map_mutex`).
    pub fn addGroupConcurrent(self: *MultiRaftNode, io: std.Io, cfg: GroupConfig) anyerror!*RaftGroupHost {
        var seed: u64 = 0;
        {
            self.map_mutex.lockUncancelable(io);
            defer self.map_mutex.unlock(io);
            if (self.groups.contains(cfg.group_id)) return error.GroupAlreadyExists;
            seed = self.rng.nextU64();
        }

        var local_rng = Rng.init(seed);
        const host = try RaftGroupHost.create(
            self.allocator,
            self.node_id,
            cfg,
            self.storage_io,
            self.network,
            self.clock,
            &local_rng,
            self.boundaries,
            self.schemas,
            self.rls,
        );
        errdefer host.destroy();
        host.setIo(io);

        self.map_mutex.lockUncancelable(io);
        defer self.map_mutex.unlock(io);
        if (self.groups.contains(cfg.group_id)) return error.GroupAlreadyExists;
        try self.groups.put(self.allocator, host.group_id, host);
        errdefer _ = self.groups.remove(host.group_id);
        try self.group_order.append(self.allocator, host.group_id);
        return host;
    }

    pub fn removeGroup(self: *MultiRaftNode, group_id: []const u8) void {
        if (self.groups.fetchRemove(group_id)) |kv| {
            for (self.group_order.items, 0..) |gid, i| {
                if (std.mem.eql(u8, gid, group_id)) {
                    _ = self.group_order.orderedRemove(i);
                    break;
                }
            }
            kv.value.release();
        }
    }

    /// Concurrency-safe group removal: unlinks under brief `map_mutex`, then releases outside `map_mutex`.
    pub fn removeGroupConcurrent(self: *MultiRaftNode, io: std.Io, group_id: []const u8) void {
        const removed: ?*RaftGroupHost = blk: {
            self.map_mutex.lockUncancelable(io);
            defer self.map_mutex.unlock(io);
            if (self.groups.fetchRemove(group_id)) |kv| {
                for (self.group_order.items, 0..) |gid, i| {
                    if (std.mem.eql(u8, gid, group_id)) {
                        _ = self.group_order.orderedRemove(i);
                        break;
                    }
                }
                break :blk kv.value;
            }
            break :blk null;
        };
        if (removed) |host| {
            host.release();
        }
    }

    pub fn getGroup(self: *const MultiRaftNode, group_id: []const u8) ?*RaftGroupHost {
        return self.groups.get(group_id);
    }

    /// Looks up `group_id` under brief `map_mutex` and returns a retained `*RaftGroupHost`.
    /// Caller MUST call `grp.release()` when done. Never holds `map_mutex` on return.
    pub fn acquireGroup(self: *MultiRaftNode, io: std.Io, group_id: []const u8) ?*RaftGroupHost {
        self.map_mutex.lockUncancelable(io);
        defer self.map_mutex.unlock(io);
        const grp = self.groups.get(group_id) orelse return null;
        grp.retain();
        return grp;
    }

    pub fn groupCountConcurrent(self: *MultiRaftNode, io: std.Io) usize {
        self.map_mutex.lockUncancelable(io);
        defer self.map_mutex.unlock(io);
        return self.groups.count();
    }

    pub fn lookupRedirectHintAlloc(self: *MultiRaftNode, io: std.Io, allocator: Allocator, group_id: []const u8) Allocator.Error!RedirectHint {
        self.map_mutex.lockUncancelable(io);
        defer self.map_mutex.unlock(io);
        if (self.moved_groups.get(group_id)) |m| {
            return .{ .moved_to = try allocator.dupe(u8, m) };
        }
        if (self.split_groups.get(group_id)) |sp| {
            const a = try allocator.dupe(u8, sp[0]);
            errdefer allocator.free(a);
            const b = try allocator.dupe(u8, sp[1]);
            return .{ .split_to = .{ a, b } };
        }
        return .none;
    }

    /// Returns a retained snapshot of all currently hosted groups under brief `map_mutex`.
    /// Caller MUST `release()` each element and free the returned slice.
    pub fn snapshotGroupsAlloc(self: *MultiRaftNode, io: std.Io, allocator: Allocator) Allocator.Error![]*RaftGroupHost {
        self.map_mutex.lockUncancelable(io);
        defer self.map_mutex.unlock(io);
        var out: std.ArrayList(*RaftGroupHost) = .empty;
        errdefer {
            for (out.items) |g| g.release();
            out.deinit(allocator);
        }
        try out.ensureTotalCapacity(allocator, self.group_order.items.len);
        for (self.group_order.items) |gid| {
            if (self.groups.get(gid)) |grp| {
                grp.retain();
                out.appendAssumeCapacity(grp);
            }
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn markGroupMoved(self: *MultiRaftNode, old_group_id: []const u8, new_group_id: []const u8) Allocator.Error!void {
        const k = try self.allocator.dupe(u8, old_group_id);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, new_group_id);
        if (self.moved_groups.fetchRemove(old_group_id)) |old| {
            self.allocator.free(old.key);
            self.allocator.free(old.value);
        }
        try self.moved_groups.put(self.allocator, k, v);
    }

    pub fn markGroupSplit(self: *MultiRaftNode, old_group_id: []const u8, child_a: []const u8, child_b: []const u8) Allocator.Error!void {
        const k = try self.allocator.dupe(u8, old_group_id);
        errdefer self.allocator.free(k);
        const a = try self.allocator.dupe(u8, child_a);
        errdefer self.allocator.free(a);
        const b = try self.allocator.dupe(u8, child_b);
        if (self.split_groups.fetchRemove(old_group_id)) |old| {
            self.allocator.free(old.key);
            self.allocator.free(old.value[0]);
            self.allocator.free(old.value[1]);
        }
        try self.split_groups.put(self.allocator, k, .{ a, b });
    }

    pub fn markGroupSplitWithMeta(
        self: *MultiRaftNode,
        old_group_id: []const u8,
        child_a_pid: []const u8,
        child_a_gid: []const u8,
        child_b_pid: []const u8,
        child_b_gid: []const u8,
        split_key: ?[]const u8,
    ) Allocator.Error!void {
        try self.markGroupSplit(old_group_id, child_a_gid, child_b_gid);
        const k = try self.allocator.dupe(u8, old_group_id);
        errdefer self.allocator.free(k);
        const pa = try self.allocator.dupe(u8, child_a_pid);
        errdefer self.allocator.free(pa);
        const pb = try self.allocator.dupe(u8, child_b_pid);
        errdefer self.allocator.free(pb);
        const ga = try self.allocator.dupe(u8, child_a_gid);
        errdefer self.allocator.free(ga);
        const gb = try self.allocator.dupe(u8, child_b_gid);
        errdefer self.allocator.free(gb);
        const sk = if (split_key) |s| try self.allocator.dupe(u8, s) else null;
        errdefer if (sk) |s| self.allocator.free(s);

        if (self.split_meta.fetchRemove(old_group_id)) |old| {
            self.allocator.free(old.key);
            old.value.deinit(self.allocator);
        }
        try self.split_meta.put(self.allocator, k, .{
            .child_pids = .{ pa, pb },
            .child_gids = .{ ga, gb },
            .split_key = sk,
        });
    }

    /// Polls multiplexed inbound RPCs for this physical node and steps all hosted Raft groups
    /// (single-threaded / deterministic DST path).
    pub fn step(self: *MultiRaftNode) anyerror!void {
        while (try self.network.pollRecv(self.node_id, self.allocator)) |raw_msg| {
            defer raw_msg.deinit(self.allocator);
            const pkt = decodeMuxPacket(raw_msg.payload) catch continue;
            if (self.groups.get(pkt.group_id)) |grp| {
                const dup = try self.allocator.dupe(u8, pkt.payload);
                errdefer self.allocator.free(dup);
                try grp.adapter.enqueueInbound(.{
                    .from = raw_msg.from,
                    .to = raw_msg.to,
                    .payload = dup,
                });
            }
        }

        // Snapshot order in case a callback modifies groups, though typically static during step
        for (self.group_order.items) |gid| {
            if (self.groups.get(gid)) |grp| {
                if (grp.active) {
                    try grp.raft.step();
                }
            }
        }
    }

    /// Concurrency-safe inbound RPC demux: holds `map_mutex` only to resolve & retain target group,
    /// and delivers packets into each group's leaf `inbox_mutex` without acquiring `grp.mutex`.
    pub fn dispatchInboundConcurrent(self: *MultiRaftNode, io: std.Io) anyerror!void {
        while (try self.network.pollRecv(self.node_id, self.allocator)) |raw_msg| {
            defer raw_msg.deinit(self.allocator);
            const pkt = decodeMuxPacket(raw_msg.payload) catch continue;
            const grp = self.acquireGroup(io, pkt.group_id) orelse continue;
            defer grp.release();
            const dup = try self.allocator.dupe(u8, pkt.payload);
            errdefer self.allocator.free(dup);
            try grp.adapter.enqueueInbound(.{
                .from = raw_msg.from,
                .to = raw_msg.to,
                .payload = dup,
            });
        }
    }

    /// Steps a single Raft group under ONLY its own per-group mutex (zero map lock held).
    pub fn stepGroup(io: std.Io, grp: *RaftGroupHost) anyerror!void {
        grp.lock(io);
        defer grp.unlock(io);
        if (grp.active) {
            try grp.raft.step();
        }
    }

    /// Concurrency-safe multi-group tick: dispatches inbound RPCs, takes a brief snapshot of group
    /// pointers under `map_mutex`, then ticks each available group independently under its own `grp.mutex`
    /// using non-blocking `tryLock()` so a busy/slow group can never stall ticks on other groups.
    pub fn stepConcurrent(self: *MultiRaftNode, io: std.Io) anyerror!void {
        try self.dispatchInboundConcurrent(io);
        const hosts = try self.snapshotGroupsAlloc(io, self.allocator);
        defer {
            for (hosts) |h| h.release();
            self.allocator.free(hosts);
        }
        for (hosts) |grp| {
            if (!grp.tryLock()) continue;
            defer grp.unlock(io);
            if (grp.active) {
                grp.raft.step() catch {};
            }
        }
    }
};

pub const RoutedMutationStatus = union(enum) {
    committed: MutateOutcome,
    not_leader: ?NodeId,
    partition_moved: []const u8,
    partition_split: [2][]const u8,
    group_not_found,

    pub fn deinit(self: RoutedMutationStatus, allocator: Allocator) void {
        switch (self) {
            .committed => |o| o.deinit(allocator),
            else => {},
        }
    }
};

/// Multi-node, multi-partition Raft cluster coordinator driving `PartitionRouter`,
/// `PartitionMigrator`, `MultiRaftNode`s, leader-redirect retries, and cross-partition TX rejection.
pub const MultiRaftCluster = struct {
    allocator: Allocator,
    clock: *SimClock,
    network: NetworkIO,
    boundaries: *BoundaryRegistry,
    schemas: *SchemaRegistry,
    rls: *RlsEngine,
    router: PartitionRouter,

    nodes: std.AutoHashMapUnmanaged(NodeId, *MultiRaftNode) = .empty,
    node_order: std.ArrayList(NodeId) = .empty,
    group_storage_pids: std.StringHashMapUnmanaged([]u8) = .empty,

    // Observability counters
    step_ms: i64 = 5,
    leader_redirects: u64 = 0,
    moved_retries: u64 = 0,
    split_retries: u64 = 0,

    pub fn init(
        allocator: Allocator,
        clock: *SimClock,
        network: NetworkIO,
        boundaries: *BoundaryRegistry,
        schemas: *SchemaRegistry,
        rls: *RlsEngine,
    ) MultiRaftCluster {
        return .{
            .allocator = allocator,
            .clock = clock,
            .network = network,
            .boundaries = boundaries,
            .schemas = schemas,
            .rls = rls,
            .router = PartitionRouter.init(allocator),
        };
    }

    pub fn deinit(self: *MultiRaftCluster) void {
        for (self.node_order.items) |nid| {
            if (self.nodes.fetchRemove(nid)) |kv| {
                kv.value.deinit();
                self.allocator.destroy(kv.value);
            }
        }
        self.node_order.deinit(self.allocator);
        self.nodes.deinit(self.allocator);
        var gsp_it = self.group_storage_pids.iterator();
        while (gsp_it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.group_storage_pids.deinit(self.allocator);
        self.router.deinit();
    }

    pub fn addNode(self: *MultiRaftCluster, node_id: NodeId, storage_io: StorageIO, rng: *Rng) anyerror!*MultiRaftNode {
        const ptr = try self.allocator.create(MultiRaftNode);
        errdefer self.allocator.destroy(ptr);
        ptr.* = MultiRaftNode.init(
            self.allocator,
            node_id,
            storage_io,
            self.network,
            self.clock.clock(),
            rng,
            self.boundaries,
            self.schemas,
            self.rls,
        );
        try self.nodes.put(self.allocator, node_id, ptr);
        try self.node_order.append(self.allocator, node_id);
        return ptr;
    }

    /// Simulates abrupt crash of `node_id` by tearing down its in-memory Multi-Raft runtime
    /// (caller should then invoke `sim_storage.crash()` before `reopenNode`).
    pub fn crashNode(self: *MultiRaftCluster, node_id: NodeId) void {
        if (self.nodes.fetchRemove(node_id)) |kv| {
            for (self.node_order.items, 0..) |nid, i| {
                if (nid == node_id) {
                    _ = self.node_order.orderedRemove(i);
                    break;
                }
            }
            kv.value.deinit();
            self.allocator.destroy(kv.value);
        }
    }

    /// Restarts `node_id` from durable storage, reopening all active Raft groups whose replica set includes `node_id`.
    pub fn reopenNode(
        self: *MultiRaftCluster,
        node_id: NodeId,
        storage_io: StorageIO,
        rng: *Rng,
        raft_cfg: RaftConfig,
    ) anyerror!*MultiRaftNode {
        if (self.nodes.contains(node_id)) return error.InvalidNode;
        const node = try self.addNode(node_id, storage_io, rng);
        errdefer self.crashNode(node_id);

        var it = self.router.routes.valueIterator();
        while (it.next()) |rp| {
            const r = rp.*;
            if (r.state == .splitting and r.split_children != null) continue;
            var is_rep = false;
            for (r.replica_nodes) |rn| {
                if (rn == node_id) {
                    is_rep = true;
                    break;
                }
            }
            if (!is_rep) continue;

            const spid = self.group_storage_pids.get(r.group_id) orelse r.partition_id;
            var gcfg = raft_cfg;
            gcfg.group_id = r.group_id;
            _ = try node.addGroup(.{
                .group_id = r.group_id,
                .partition_id = r.partition_id,
                .storage_partition_id = spid,
                .replica_nodes = r.replica_nodes,
                .raft_config = gcfg,
            });
        }
        return node;
    }

    fn recordGroupStoragePid(self: *MultiRaftCluster, group_id: []const u8, storage_partition_id: []const u8) Allocator.Error!void {
        const k = try self.allocator.dupe(u8, group_id);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, storage_partition_id);
        if (self.group_storage_pids.fetchRemove(group_id)) |old| {
            self.allocator.free(old.key);
            self.allocator.free(old.value);
        }
        try self.group_storage_pids.put(self.allocator, k, v);
    }

    pub fn getNode(self: *const MultiRaftCluster, node_id: NodeId) ?*MultiRaftNode {
        return self.nodes.get(node_id);
    }

    pub fn createPartitionGroup(
        self: *MultiRaftCluster,
        partition_id: []const u8,
        storage_partition_id: []const u8,
        group_id: []const u8,
        replica_nodes: []const NodeId,
        raft_cfg: RaftConfig,
    ) anyerror!void {
        try self.recordGroupStoragePid(group_id, storage_partition_id);
        for (replica_nodes) |nid| {
            const node = self.nodes.get(nid) orelse return error.InvalidNode;
            _ = try node.addGroup(.{
                .group_id = group_id,
                .partition_id = partition_id,
                .storage_partition_id = storage_partition_id,
                .replica_nodes = replica_nodes,
                .raft_config = raft_cfg,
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

    pub fn stepTicks(self: *MultiRaftCluster, ticks: usize, step_ms: i64) anyerror!void {
        for (0..ticks) |_| {
            self.clock.advanceMs(step_ms);
            for (self.node_order.items) |nid| {
                if (self.nodes.get(nid)) |node| {
                    try node.step();
                }
            }
        }
    }

    pub fn findGroupLeader(self: *const MultiRaftCluster, group_id: []const u8) ?*RaftGroupHost {
        for (self.node_order.items) |nid| {
            const node = self.nodes.get(nid) orelse continue;
            const grp = node.getGroup(group_id) orelse continue;
            if (grp.active and grp.raft.isLeader()) return grp;
        }
        return null;
    }

    pub fn waitForGroupLeader(self: *MultiRaftCluster, group_id: []const u8, max_ticks: usize, step_ms: i64) anyerror!?NodeId {
        for (0..max_ticks) |_| {
            if (self.findGroupLeader(group_id)) |grp| {
                if (self.findPartitionForGroup(group_id)) |pid| {
                    if (self.router.getRoute(pid)) |r| {
                        if (r.leader_node_id != grp.raft.node_id) {
                            const sig = try self.router.handleNotLeader(pid, grp.raft.node_id);
                            sig.deinit(self.allocator);
                        }
                    }
                }
                return grp.raft.node_id;
            }
            try self.stepTicks(1, step_ms);
        }
        return null;
    }

    pub fn waitForAllLeaders(self: *MultiRaftCluster, max_ticks: usize, step_ms: i64) anyerror!bool {
        for (0..max_ticks) |_| {
            var all_ready = true;
            var it = self.router.routes.valueIterator();
            while (it.next()) |rp| {
                const r = rp.*;
                if (r.state == .splitting and r.split_children != null) continue;
                if (self.findGroupLeader(r.group_id)) |grp| {
                    if (r.leader_node_id != grp.raft.node_id) {
                        r.leader_node_id = grp.raft.node_id;
                    }
                } else {
                    all_ready = false;
                }
            }
            if (all_ready) return true;
            try self.stepTicks(1, step_ms);
        }
        return false;
    }

    fn findPartitionForGroup(self: *const MultiRaftCluster, group_id: []const u8) ?[]const u8 {
        var it = self.router.routes.valueIterator();
        while (it.next()) |rp| {
            const r = rp.*;
            if (r.state == .splitting and r.split_children != null) continue;
            if (std.mem.eql(u8, r.group_id, group_id)) return r.partition_id;
        }
        return null;
    }

    /// Grants membership across all replicas of a partition group (via Raft command on leader).
    pub fn grantMembership(
        self: *MultiRaftCluster,
        partition_id: []const u8,
        org_id: []const u8,
        uid: []const u8,
        role: []const u8,
    ) anyerror!void {
        const route = self.router.getRoute(partition_id) orelse return error.RouteNotFound;
        const leader = self.findGroupLeader(route.group_id) orelse return error.NoLeaderAvailable;
        const sub = try leader.raft.proposeCommand(.{ .grant_membership = .{
            .partition_id = partition_id,
            .org_id = org_id,
            .uid = uid,
            .role = role,
        } });
        if (sub == .not_leader) return error.NoLeaderAvailable;
        try self.stepTicks(20, 5);
    }

    /// Registers an index across all replicas of a partition group (via Raft command on leader).
    pub fn addGroupIndex(self: *MultiRaftCluster, partition_id: []const u8, def: model.IndexDef) anyerror!void {
        const route = self.router.getRoute(partition_id) orelse return error.RouteNotFound;
        const leader = self.findGroupLeader(route.group_id) orelse return error.NoLeaderAvailable;
        const sub = try leader.raft.proposeCommand(.{ .add_index = def });
        if (sub == .not_leader) return error.NoLeaderAvailable;
        try self.stepTicks(20, 5);
    }

    /// Routes a `MutationEnvelope` through `PartitionRouter`, enforcing single-partition TX boundaries
    /// (`CROSS_PARTITION_TX_NOT_SUPPORTED`) and automatically retrying `NOT_LEADER`, `PARTITION_MOVED`,
    /// and `PARTITION_SPLIT` redirects.
    pub fn mutate(
        self: *MultiRaftCluster,
        env: MutationEnvelope,
        auth: ?AuthContext,
        max_retries: usize,
    ) anyerror!MutateOutcome {
        env.validateEnvelope() catch return .{ .err = .invalid_argument };

        if (env.op == .tx) {
            const tx = env.tx.?;
            if (try self.isCrossPartitionTx(tx)) {
                return .{ .err = .cross_partition_tx_not_supported };
            }
        }

        const target_path: Path = if (env.op == .tx) blk: {
            const tx = env.tx.?;
            if (tx.ops.len > 0) break :blk tx.ops[0].path;
            if (tx.read_set.len > 0) break :blk tx.read_set[0].path;
            return .{ .err = .invalid_argument };
        } else env.path;

        var attempt: usize = 0;
        while (attempt <= max_retries) : (attempt += 1) {
            const rr = self.router.resolvePath(self.allocator, self.boundaries, target_path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.NoMatchingBoundary => return .{ .err = .invalid_path },
                else => return err,
            };
            defer rr.deinit(self.allocator);

            const target_nid = rr.leader_node_id orelse (if (rr.replica_nodes.len > 0) rr.replica_nodes[0] else return error.NoLeaderAvailable);
            const node = self.nodes.get(target_nid) orelse {
                const sig = try self.router.handleNotLeader(rr.partition_id, null);
                sig.deinit(self.allocator);
                self.leader_redirects += 1;
                try self.stepTicks(3, self.step_ms);
                continue;
            };

            const grp = node.getGroup(rr.group_id) orelse {
                try self.refreshStaleRoute(rr.partition_id, node, rr.group_id);
                try self.stepTicks(3, self.step_ms);
                continue;
            };

            if (grp.write_fenced) {
                try self.refreshStaleRoute(rr.partition_id, node, rr.group_id);
                try self.stepTicks(3, self.step_ms);
                continue;
            }

            const sub = try grp.raft.proposeMutation(env, auth);
            switch (sub) {
                .not_leader => |nl| {
                    const sig = try self.router.handleNotLeader(rr.partition_id, nl.leader_hint);
                    sig.deinit(self.allocator);
                    self.leader_redirects += 1;
                    try self.stepTicks(5, self.step_ms);
                    continue;
                },
                .proposed => |p| {
                    var wait_i: usize = 0;
                    while (wait_i < 80) : (wait_i += 1) {
                        try self.stepTicks(1, self.step_ms);
                        const poll = grp.raft.pollProposal(p.index, p.term);
                        switch (poll) {
                            .pending => {},
                            .committed => |outcome| return outcome,
                            .not_leader => |nl| {
                                const sig = try self.router.handleNotLeader(rr.partition_id, nl.leader_hint);
                                sig.deinit(self.allocator);
                                self.leader_redirects += 1;
                                break;
                            },
                        }
                    }
                },
            }
        }

        return error.TimedOut;
    }

    /// Executes a linearizable `ReadIndex` read routed through `PartitionRouter` with leader redirects.
    pub fn linearizableRead(
        self: *MultiRaftCluster,
        path: Path,
        auth: ?AuthContext,
        max_retries: usize,
    ) anyerror!Value {
        var attempt: usize = 0;
        while (attempt <= max_retries) : (attempt += 1) {
            const rr = try self.router.resolvePath(self.allocator, self.boundaries, path);
            defer rr.deinit(self.allocator);

            const target_nid = rr.leader_node_id orelse (if (rr.replica_nodes.len > 0) rr.replica_nodes[0] else return error.NoLeaderAvailable);
            const node = self.nodes.get(target_nid) orelse {
                const sig = try self.router.handleNotLeader(rr.partition_id, null);
                sig.deinit(self.allocator);
                try self.stepTicks(5, 5);
                continue;
            };
            const grp = node.getGroup(rr.group_id) orelse {
                try self.refreshStaleRoute(rr.partition_id, node, rr.group_id);
                try self.stepTicks(3, self.step_ms);
                continue;
            };

            const ri = try grp.raft.startReadIndex();
            switch (ri) {
                .not_leader => |nl| {
                    const sig = try self.router.handleNotLeader(rr.partition_id, nl.leader_hint);
                    sig.deinit(self.allocator);
                    self.leader_redirects += 1;
                    try self.stepTicks(5, 5);
                    continue;
                },
                .started => |s| {
                    var w: usize = 0;
                    while (w < 60) : (w += 1) {
                        try self.stepTicks(1, self.step_ms);
                        const rpoll = grp.raft.pollReadIndex(s.request_id);
                        switch (rpoll) {
                            .pending => {},
                            .not_leader => |nl| {
                                const sig = try self.router.handleNotLeader(rr.partition_id, nl.leader_hint);
                                sig.deinit(self.allocator);
                                self.leader_redirects += 1;
                                break;
                            },
                            .ready => {
                                return grp.pe.get(path, auth, null);
                            },
                        }
                    }
                },
            }
        }
        return error.TimedOut;
    }

    /// Executes a `followerRead` on `node_id` for `path`, falling back to leader `ReadIndex` when stale.
    pub fn followerReadWithFallback(
        self: *MultiRaftCluster,
        node_id: NodeId,
        path: Path,
        auth: ?AuthContext,
        opts: FollowerReadOptions,
    ) anyerror!Value {
        const rr = try self.router.resolvePath(self.allocator, self.boundaries, path);
        defer rr.deinit(self.allocator);

        if (self.nodes.get(node_id)) |node| {
            if (node.getGroup(rr.group_id)) |grp| {
                const fr = try grp.raft.followerRead(path, auth, opts);
                switch (fr) {
                    .ok => |r| return r.value,
                    .permission_denied => return error.PermissionDenied,
                    .fallback_read_index => {},
                }
            }
        }
        return self.linearizableRead(path, auth, 8);
    }

    fn refreshStaleRoute(
        self: *MultiRaftCluster,
        partition_id: []const u8,
        node: *const MultiRaftNode,
        stale_group_id: []const u8,
    ) anyerror!void {
        if (node.moved_groups.get(stale_group_id)) |new_gid| {
            self.moved_retries += 1;
            const info = try self.discoverGroupPlacement(new_gid);
            defer self.allocator.free(info.replicas);
            if (info.replicas.len > 0) {
                const sig = try self.router.handlePartitionMoved(
                    partition_id,
                    new_gid,
                    info.leader,
                    info.replicas,
                    null,
                );
                sig.deinit(self.allocator);
                return;
            }
        }
        if (node.split_meta.get(stale_group_id)) |sm| {
            self.split_retries += 1;
            const info_a = try self.discoverChildPlacement(node, sm.child_pids[0], sm.child_gids[0]);
            defer self.allocator.free(info_a.replicas);
            const info_b = try self.discoverChildPlacement(node, sm.child_pids[1], sm.child_gids[1]);
            defer self.allocator.free(info_b.replicas);
            if (info_a.replicas.len > 0 and info_b.replicas.len > 0) {
                const sig = try self.router.handlePartitionSplit(
                    partition_id,
                    .{
                        .{
                            .partition_id = sm.child_pids[0],
                            .group_id = info_a.group_id,
                            .leader_node_id = info_a.leader,
                            .replica_nodes = info_a.replicas,
                        },
                        .{
                            .partition_id = sm.child_pids[1],
                            .group_id = info_b.group_id,
                            .leader_node_id = info_b.leader,
                            .replica_nodes = info_b.replicas,
                        },
                    },
                    sm.split_key,
                    null,
                );
                sig.deinit(self.allocator);
                return;
            }
        } else if (node.split_groups.get(stale_group_id)) |_| {
            self.split_retries += 1;
        }
        const sig = try self.router.handleNotLeader(partition_id, null);
        sig.deinit(self.allocator);
        self.leader_redirects += 1;
    }

    fn discoverChildPlacement(
        self: *const MultiRaftCluster,
        node: *const MultiRaftNode,
        child_pid: []const u8,
        initial_gid: []const u8,
    ) Allocator.Error!struct { group_id: []const u8, leader: ?NodeId, replicas: []NodeId } {
        var cur_gid = initial_gid;
        var hops: usize = 0;
        while (hops < 32) : (hops += 1) {
            const p = try self.discoverGroupPlacement(cur_gid);
            if (p.replicas.len > 0) {
                return .{ .group_id = cur_gid, .leader = p.leader, .replicas = p.replicas };
            }
            self.allocator.free(p.replicas);
            if (node.moved_groups.get(cur_gid)) |next_gid| {
                cur_gid = next_gid;
                continue;
            }
            break;
        }
        if (self.router.getRoute(child_pid)) |existing| {
            return .{
                .group_id = existing.group_id,
                .leader = existing.leader_node_id,
                .replicas = try self.allocator.dupe(NodeId, existing.replica_nodes),
            };
        }
        return .{ .group_id = initial_gid, .leader = null, .replicas = try self.allocator.alloc(NodeId, 0) };
    }

    fn discoverGroupPlacement(
        self: *const MultiRaftCluster,
        group_id: []const u8,
    ) Allocator.Error!struct { leader: ?NodeId, replicas: []NodeId } {
        var reps: std.ArrayList(NodeId) = .empty;
        errdefer reps.deinit(self.allocator);
        var leader: ?NodeId = null;
        for (self.node_order.items) |nid| {
            const n = self.nodes.get(nid) orelse continue;
            if (n.getGroup(group_id)) |grp| {
                try reps.append(self.allocator, nid);
                if (grp.active and grp.raft.isLeader()) {
                    leader = nid;
                }
            }
        }
        return .{ .leader = leader, .replicas = try reps.toOwnedSlice(self.allocator) };
    }

    /// Fences source writes and drains already-accepted log entries until applied on `src_leader`.
    fn quiesceSourceGroup(self: *MultiRaftCluster, src_leader: *RaftGroupHost) anyerror!void {
        src_leader.write_fenced = true;
        const target_idx = src_leader.raft.log.lastIndex();
        var ticks: usize = 0;
        while (src_leader.raft.applied_index < target_idx and ticks < 100) : (ticks += 1) {
            try self.stepTicks(1, self.step_ms);
        }
    }

    /// Replicates & commits the target group's state (`0x01..0x05`, `MembershipStore`, `security_version`)
    /// across its Raft quorum via `InstallSnapshotReq`/`InstallSnapshotResp` RPCs over `NetworkIO`.
    fn replicateGroupViaInstallSnapshot(
        self: *MultiRaftCluster,
        src_ms: *const MembershipStore,
        target_group_id: []const u8,
        target_replicas: []const NodeId,
    ) anyerror!void {
        const dst_leader = self.findGroupLeader(target_group_id) orelse return error.NoLeaderAvailable;

        // Sync MembershipStore & IndexDefs onto dst_leader before snapshot capture
        try self.syncMembershipToHost(src_ms, dst_leader);
        try self.syncDynamicIndexesToFollowers(&dst_leader.pe, target_group_id, target_replicas);

        // Advance leader log + compact up to snap_idx so Raft `InstallSnapshot` replicates 0x01..0x05
        const snap_entry = try dst_leader.raft.log.appendEntry(dst_leader.raft.currentTerm(), .noop, &.{});
        const snap_idx = snap_entry.index;
        dst_leader.raft.commit_index = snap_idx;
        dst_leader.raft.applied_index = snap_idx;
        try dst_leader.raft.log.setAppliedIndex(snap_idx);
        try dst_leader.raft.compactLog(snap_idx);

        for (dst_leader.raft.peers) |peer| {
            try dst_leader.raft.next_index.put(dst_leader.raft.allocator, peer, 1);
            try dst_leader.raft.match_index.put(dst_leader.raft.allocator, peer, 0);
        }

        // Drive Raft InstallSnapshot RPCs until quorum (and reachable followers) install the snapshot
        var quorum_reached_tick: ?usize = null;
        var tick: usize = 0;
        while (tick < 250) : (tick += 1) {
            if (dst_leader.raft.role != .leader) {
                return error.NoLeaderAvailable;
            }
            if (tick % 3 == 0) {
                dst_leader.raft.last_heartbeat_sent_ns = 0;
            }
            try self.stepTicks(1, self.step_ms);

            var synced: usize = 1; // dst_leader itself
            for (target_replicas) |nid| {
                if (nid == dst_leader.raft.node_id) continue;
                if (self.nodes.get(nid)) |fnode| {
                    if (fnode.getGroup(target_group_id)) |fgrp| {
                        if (fgrp.raft.applied_index >= snap_idx and fgrp.raft.log.snapshotIndex() >= snap_idx) {
                            synced += 1;
                        }
                    }
                }
            }

            if (synced >= target_replicas.len) break;
            if (synced >= dst_leader.raft.quorum()) {
                if (quorum_reached_tick == null) {
                    quorum_reached_tick = tick;
                } else if (tick - quorum_reached_tick.? >= 15) {
                    break;
                }
            }
        }

        // Verify at least quorum synced
        var final_synced: usize = 1;
        for (target_replicas) |nid| {
            if (nid == dst_leader.raft.node_id) continue;
            if (self.nodes.get(nid)) |fnode| {
                if (fnode.getGroup(target_group_id)) |fgrp| {
                    if (fgrp.raft.applied_index >= snap_idx) final_synced += 1;
                }
            }
        }
        if (final_synced < dst_leader.raft.quorum()) {
            return error.NoLeaderAvailable;
        }
    }

    fn syncMembershipToHost(
        self: *MultiRaftCluster,
        src_ms: *const MembershipStore,
        host: *RaftGroupHost,
    ) Allocator.Error!void {
        var mit = host.ms.entries.valueIterator();
        while (mit.next()) |entry| {
            host.ms.allocator.free(entry.key.org_id);
            host.ms.allocator.free(entry.key.uid);
            host.ms.allocator.free(entry.role);
        }
        host.ms.entries.clearRetainingCapacity();

        var smit = src_ms.entries.valueIterator();
        while (smit.next()) |entry| {
            _ = try host.ms.grantMembership(entry.key.org_id, entry.key.uid, entry.role);
        }
        const drained = try host.ms.drainEvents(self.allocator);
        for (drained) |ev| ev.deinit(self.allocator);
        self.allocator.free(drained);
        host.tracker.setVersion(src_ms.tracker.currentVersion());
    }

    fn syncDynamicIndexesToFollowers(
        self: *MultiRaftCluster,
        leader_pe: *const PartitionEngine,
        group_id: []const u8,
        replicas: []const NodeId,
    ) anyerror!void {
        const defs = try leader_pe.index_mgr.listIndexesAlloc(self.allocator);
        defer self.allocator.free(defs);
        for (replicas) |nid| {
            const node = self.nodes.get(nid) orelse continue;
            const grp = node.getGroup(group_id) orelse continue;
            if (&grp.pe == leader_pe) continue;
            for (defs) |def| {
                grp.pe.index_mgr.addIndex(def) catch |err| switch (err) {
                    error.DuplicateIndexId => try grp.pe.index_mgr.setIndexState(def.id, def.state),
                    else => return err,
                };
            }
        }
    }

    /// Live-migrates `partition_id` from its current Raft group to a newly created `target_group_id`
    /// hosted on `target_replicas`, fencing source writes before final delta catch-up, replicating
    /// `0x01..0x05` across the target Raft quorum via `InstallSnapshot`, and emitting `PARTITION_MOVED`.
    pub fn migratePartitionGroup(
        self: *MultiRaftCluster,
        partition_id: []const u8,
        target_group_id: []const u8,
        target_replicas: []const NodeId,
        existing_cursor: ?wire.Cursor,
        purge_source: bool,
    ) anyerror!MigrationOutcome {
        const old_route = (self.router.getRoute(partition_id) orelse return error.RouteNotFound);
        const old_gid = try self.allocator.dupe(u8, old_route.group_id);
        defer self.allocator.free(old_gid);
        const old_reps = try self.allocator.dupe(NodeId, old_route.replica_nodes);
        defer self.allocator.free(old_reps);

        const src_leader = self.findGroupLeader(old_gid) orelse
            blk: {
                _ = try self.waitForGroupLeader(old_gid, 120, self.step_ms);
                break :blk self.findGroupLeader(old_gid) orelse return error.NoLeaderAvailable;
            };

        var target_rcfg = src_leader.raft.config;
        target_rcfg.group_id = target_group_id;

        try self.recordGroupStoragePid(target_group_id, src_leader.storage_partition_id);

        // Spin up target Raft group on target_replicas
        for (target_replicas) |nid| {
            const node = self.nodes.get(nid) orelse return error.InvalidNode;
            _ = try node.addGroup(.{
                .group_id = target_group_id,
                .partition_id = partition_id,
                .storage_partition_id = src_leader.storage_partition_id,
                .replica_nodes = target_replicas,
                .raft_config = target_rcfg,
            });
        }
        _ = (try self.waitForGroupLeader(target_group_id, 200, self.step_ms)) orelse return error.NoLeaderAvailable;
        const dst_leader = self.findGroupLeader(target_group_id) orelse return error.NoLeaderAvailable;

        const MigCtx = struct {
            cluster: *MultiRaftCluster,
            src_leader: *RaftGroupHost,
            target_group_id: []const u8,
            target_replicas: []const NodeId,

            fn quiesce(ptr: *anyopaque) anyerror!void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                try ctx.cluster.quiesceSourceGroup(ctx.src_leader);
            }

            fn unfence(ptr: *anyopaque) void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                ctx.src_leader.write_fenced = false;
            }

            fn replicate(ptr: *anyopaque) anyerror!void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                try ctx.cluster.replicateGroupViaInstallSnapshot(
                    &ctx.src_leader.ms,
                    ctx.target_group_id,
                    ctx.target_replicas,
                );
            }
        };

        var mctx = MigCtx{
            .cluster = self,
            .src_leader = src_leader,
            .target_group_id = target_group_id,
            .target_replicas = target_replicas,
        };

        const out = try PartitionMigrator.migratePartitionScoped(
            self.allocator,
            &self.router,
            &src_leader.pe,
            &dst_leader.pe,
            partition_id,
            src_leader.storage_partition_id,
            target_group_id,
            dst_leader.raft.node_id,
            target_replicas,
            existing_cursor,
            purge_source,
            true,
            .{ .ptr = &mctx, .quiesceSource = MigCtx.quiesce, .unfenceSource = MigCtx.unfence },
            .{ .ptr = &mctx, .replicateQuorum = MigCtx.replicate },
        );

        for (old_reps) |nid| {
            if (self.nodes.get(nid)) |onode| {
                try onode.markGroupMoved(old_gid, target_group_id);
                if (purge_source) {
                    onode.removeGroup(old_gid);
                }
            }
        }

        return out;
    }

    /// Live-splits `parent_partition_id` into two independent child Raft groups (`child_a`, `child_b`),
    /// fencing source writes before final delta catch-up, replicating both child groups across their
    /// Raft quorums via `InstallSnapshot`, and emitting `PARTITION_SPLIT`.
    pub fn splitPartitionGroup(
        self: *MultiRaftCluster,
        parent_partition_id: []const u8,
        child_a: ChildRouteSpec,
        child_b: ChildRouteSpec,
        split_key: ?[]const u8,
        existing_cursor: ?wire.Cursor,
        purge_source: bool,
    ) anyerror!SplitOutcome {
        const old_route = (self.router.getRoute(parent_partition_id) orelse return error.RouteNotFound);
        const old_gid = try self.allocator.dupe(u8, old_route.group_id);
        defer self.allocator.free(old_gid);
        const old_reps = try self.allocator.dupe(NodeId, old_route.replica_nodes);
        defer self.allocator.free(old_reps);

        const src_leader = self.findGroupLeader(old_gid) orelse
            blk: {
                _ = try self.waitForGroupLeader(old_gid, 120, self.step_ms);
                break :blk self.findGroupLeader(old_gid) orelse return error.NoLeaderAvailable;
            };

        var rcfg_a = src_leader.raft.config;
        rcfg_a.group_id = child_a.group_id;
        var rcfg_b = src_leader.raft.config;
        rcfg_b.group_id = child_b.group_id;

        try self.recordGroupStoragePid(child_a.group_id, src_leader.storage_partition_id);
        try self.recordGroupStoragePid(child_b.group_id, src_leader.storage_partition_id);

        // Spin up both child Raft groups
        for (child_a.replica_nodes) |nid| {
            const node = self.nodes.get(nid) orelse return error.InvalidNode;
            _ = try node.addGroup(.{
                .group_id = child_a.group_id,
                .partition_id = child_a.partition_id,
                .storage_partition_id = src_leader.storage_partition_id,
                .replica_nodes = child_a.replica_nodes,
                .raft_config = rcfg_a,
            });
        }
        for (child_b.replica_nodes) |nid| {
            const node = self.nodes.get(nid) orelse return error.InvalidNode;
            _ = try node.addGroup(.{
                .group_id = child_b.group_id,
                .partition_id = child_b.partition_id,
                .storage_partition_id = src_leader.storage_partition_id,
                .replica_nodes = child_b.replica_nodes,
                .raft_config = rcfg_b,
            });
        }

        const leader_a_id = (try self.waitForGroupLeader(child_a.group_id, 200, self.step_ms)) orelse return error.NoLeaderAvailable;
        const leader_b_id = (try self.waitForGroupLeader(child_b.group_id, 200, self.step_ms)) orelse return error.NoLeaderAvailable;
        const dst_a = self.findGroupLeader(child_a.group_id) orelse return error.NoLeaderAvailable;
        const dst_b = self.findGroupLeader(child_b.group_id) orelse return error.NoLeaderAvailable;

        var spec_a = child_a;
        spec_a.leader_node_id = leader_a_id;
        var spec_b = child_b;
        spec_b.leader_node_id = leader_b_id;

        const SplitCtx = struct {
            cluster: *MultiRaftCluster,
            src_leader: *RaftGroupHost,
            child_a: ChildRouteSpec,
            child_b: ChildRouteSpec,

            fn quiesce(ptr: *anyopaque) anyerror!void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                try ctx.cluster.quiesceSourceGroup(ctx.src_leader);
            }

            fn unfence(ptr: *anyopaque) void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                ctx.src_leader.write_fenced = false;
            }

            fn replicate(ptr: *anyopaque) anyerror!void {
                const ctx: *@This() = @ptrCast(@alignCast(ptr));
                try ctx.cluster.replicateGroupViaInstallSnapshot(
                    &ctx.src_leader.ms,
                    ctx.child_a.group_id,
                    ctx.child_a.replica_nodes,
                );
                try ctx.cluster.replicateGroupViaInstallSnapshot(
                    &ctx.src_leader.ms,
                    ctx.child_b.group_id,
                    ctx.child_b.replica_nodes,
                );
            }
        };

        var sctx = SplitCtx{
            .cluster = self,
            .src_leader = src_leader,
            .child_a = spec_a,
            .child_b = spec_b,
        };

        const out = try PartitionMigrator.splitPartitionScoped(
            self.allocator,
            &self.router,
            &src_leader.pe,
            &dst_a.pe,
            &dst_b.pe,
            parent_partition_id,
            src_leader.storage_partition_id,
            .{ spec_a, spec_b },
            .{ src_leader.storage_partition_id, src_leader.storage_partition_id },
            split_key,
            existing_cursor,
            purge_source,
            true,
            .{ .ptr = &sctx, .quiesceSource = SplitCtx.quiesce, .unfenceSource = SplitCtx.unfence },
            .{ .ptr = &sctx, .replicateQuorum = SplitCtx.replicate },
        );

        for (old_reps) |nid| {
            if (self.nodes.get(nid)) |onode| {
                try onode.markGroupSplitWithMeta(
                    old_gid,
                    child_a.partition_id,
                    child_a.group_id,
                    child_b.partition_id,
                    child_b.group_id,
                    split_key,
                );
                if (purge_source) {
                    onode.removeGroup(old_gid);
                }
            }
        }

        return out;
    }

    fn isCrossPartitionTx(self: *const MultiRaftCluster, tx: model.TxPayload) anyerror!bool {
        var first_gid: ?[]const u8 = null;
        var first_pid: ?[]const u8 = null;
        defer {
            if (first_gid) |g| self.allocator.free(g);
            if (first_pid) |p| self.allocator.free(p);
        }

        for (tx.read_set) |rs| {
            const rr = self.router.resolvePath(self.allocator, self.boundaries, rs.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return false,
            };
            defer rr.deinit(self.allocator);
            if (!std.mem.eql(u8, rr.storage_partition_id, tx.partition_id)) return true;
            if (first_gid == null) {
                first_gid = try self.allocator.dupe(u8, rr.group_id);
                first_pid = try self.allocator.dupe(u8, rr.partition_id);
            } else if (!std.mem.eql(u8, first_gid.?, rr.group_id) or !std.mem.eql(u8, first_pid.?, rr.partition_id)) {
                return true;
            }
        }

        for (tx.ops) |op| {
            const rr = self.router.resolvePath(self.allocator, self.boundaries, op.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return false,
            };
            defer rr.deinit(self.allocator);
            if (!std.mem.eql(u8, rr.storage_partition_id, tx.partition_id)) return true;
            if (first_gid == null) {
                first_gid = try self.allocator.dupe(u8, rr.group_id);
                first_pid = try self.allocator.dupe(u8, rr.partition_id);
            } else if (!std.mem.eql(u8, first_gid.?, rr.group_id) or !std.mem.eql(u8, first_pid.?, rr.partition_id)) {
                return true;
            }
        }
        return false;
    }
};

test "MultiRaftCluster hosts multiple Raft groups, redirects NOT_LEADER, rejects cross-partition TX, and handles live migration & split" {
    const testing = std.testing;
    var rng = Rng.init(8080);
    var clock = SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 2_000_000,
    });
    defer sim_net.deinit();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 2);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var sim_storages: [3]io_mod.SimStorageIO = undefined;
    var node_rngs: [3]Rng = undefined;
    for (0..3) |i| {
        node_rngs[i] = Rng.init(1000 + i);
        sim_storages[i] = io_mod.SimStorageIO.init(testing.allocator, &node_rngs[i], .{});
    }
    defer for (&sim_storages) |*s| s.deinit();

    var cluster = MultiRaftCluster.init(
        testing.allocator,
        &clock,
        sim_net.networkIO(),
        &boundaries,
        &schemas,
        &rls,
    );
    defer cluster.deinit();

    for (0..3) |i| {
        _ = try cluster.addNode(@intCast(i + 1), sim_storages[i].storageIO(), &node_rngs[i]);
    }

    const replicas = [_]NodeId{ 1, 2, 3 };
    try cluster.createPartitionGroup("acme", "acme", "grp_acme", &replicas, .{ .auto_compact_threshold = 0 });
    try cluster.createPartitionGroup("beta", "beta", "grp_beta", &replicas, .{ .auto_compact_threshold = 0 });
    try testing.expect(try cluster.waitForAllLeaders(200, 5));

    // Force stale leader hint in router to exercise automatic NOT_LEADER redirect
    const acme_leader = cluster.findGroupLeader("grp_acme").?.raft.node_id;
    const wrong_node: NodeId = (acme_leader % 3) + 1;
    (try cluster.router.handleNotLeader("acme", wrong_node)).deinit(testing.allocator);

    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 10 } },
    });
    defer doc1.deinit(testing.allocator);

    const m1 = try cluster.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, null, 8);
    defer m1.deinit(testing.allocator);
    try testing.expect(m1 == .ok);
    try testing.expect(cluster.leader_redirects >= 1);

    // Cross-partition TX rejected with CROSS_PARTITION_TX_NOT_SUPPORTED
    const cross_tx = try cluster.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-cross",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p1/likes"), .payload = .{ .int64 = 1 } },
                .{ .op = .set, .path = try Path.parse("/orgs/beta/posts/p2/likes"), .payload = .{ .int64 = 2 } },
            },
        },
    }, null, 4);
    defer cross_tx.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cross_partition_tx_not_supported, cross_tx.err);

    // Seed p2, p3, p4 in acme, then live-migrate acme -> grp_acme_v2, then live-split into acme#s0 & acme#s1
    for (2..5) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "m{d}", .{i});
        defer testing.allocator.free(mid);
        (try cluster.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc1,
        }, null, 8)).deinit(testing.allocator);
    }

    const mig = try cluster.migratePartitionGroup("acme", "grp_acme_v2", &replicas, null, true);
    defer mig.deinit(testing.allocator);
    try testing.expect(mig.signal == .partition_moved);

    // Verify Raft InstallSnapshot replicated to ALL replicas of grp_acme_v2 (snapshotIndex > 0)
    for (replicas) |nid| {
        const g = cluster.getNode(nid).?.getGroup("grp_acme_v2").?;
        try testing.expect(g.raft.log.snapshotIndex() >= 2);
        try testing.expect(g.raft.applied_index >= 2);
    }

    // Force immediate leader stepdown on migrated group to prove followers hold full Raft-committed state
    cluster.findGroupLeader("grp_acme_v2").?.raft.stepDown();
    try testing.expect((try cluster.waitForGroupLeader("grp_acme_v2", 200, 5)) != null);

    // Also test stale router cache refresh via PARTITION_MOVED
    try cluster.router.upsertRoute(.{
        .partition_id = "acme",
        .group_id = "grp_acme",
        .leader_node_id = 1,
        .replica_nodes = &replicas,
        .state = .active,
    });
    const v_mig = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/p3/likes"), null, 8);
    defer v_mig.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 10), v_mig.int64);
    try testing.expect(cluster.moved_retries >= 1);

    // Live split
    const sp = try cluster.splitPartitionGroup(
        "acme",
        .{ .partition_id = "acme#s0", .group_id = "grp_acme_s0", .replica_nodes = &replicas },
        .{ .partition_id = "acme#s1", .group_id = "grp_acme_s1", .replica_nodes = &replicas },
        null,
        null,
        true,
    );
    defer sp.deinit(testing.allocator);
    try testing.expect(sp.signal == .partition_split);

    // Verify both split child Raft groups replicated via InstallSnapshot across all replicas
    for (replicas) |nid| {
        const ga = cluster.getNode(nid).?.getGroup("grp_acme_s0").?;
        const gb = cluster.getNode(nid).?.getGroup("grp_acme_s1").?;
        try testing.expect(ga.raft.log.snapshotIndex() >= 2);
        try testing.expect(gb.raft.log.snapshotIndex() >= 2);
    }

    // Post-split idempotency check for pre-split mutation m1!
    const replay_m1 = try cluster.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, null, 8);
    defer replay_m1.deinit(testing.allocator);
    try testing.expect(replay_m1 == .ok);
    try testing.expectEqual(@as(u64, 1), replay_m1.ok.revision);

    // Migrate & split an already-split child partition (`acme#s0`) end-to-end!
    const child_mig = try cluster.migratePartitionGroup("acme#s0", "grp_acme_s0_mig", &replicas, null, true);
    defer child_mig.deinit(testing.allocator);
    try testing.expect(child_mig.signal == .partition_moved);

    // Verify stale router pointing to `grp_acme_s0` refreshes via PARTITION_MOVED
    try cluster.router.upsertRoute(.{
        .partition_id = "acme#s0",
        .group_id = "grp_acme_s0",
        .leader_node_id = 1,
        .replica_nodes = &replicas,
        .state = .active,
    });
    const prev_moved = cluster.moved_retries;
    const v_child = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/p1/likes"), null, 8);
    defer v_child.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 10), v_child.int64);
    try testing.expect(cluster.moved_retries > prev_moved);

    const child_sp = try cluster.splitPartitionGroup(
        "acme#s0",
        .{ .partition_id = "acme#s0a", .group_id = "grp_acme_s0a", .replica_nodes = &replicas },
        .{ .partition_id = "acme#s0b", .group_id = "grp_acme_s0b", .replica_nodes = &replicas },
        null,
        null,
        true,
    );
    defer child_sp.deinit(testing.allocator);
    try testing.expect(child_sp.signal == .partition_split);

    // Verify stale router pointing to `grp_acme_v2` refreshes via PARTITION_SPLIT
    try cluster.router.upsertRoute(.{
        .partition_id = "acme",
        .group_id = "grp_acme_v2",
        .leader_node_id = 1,
        .replica_nodes = &replicas,
        .state = .active,
    });
    const prev_split_retries = cluster.split_retries;
    const post_child_split = try cluster.mutate(.{
        .client_id = "c1",
        .mutation_id = "m_after_child_split",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_child_split"),
        .payload = doc1,
    }, null, 8);
    defer post_child_split.deinit(testing.allocator);
    try testing.expect(post_child_split == .ok);
    try testing.expect(cluster.split_retries > prev_split_retries);

    for (1..5) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}/likes", .{i});
        defer testing.allocator.free(ps);
        const val = try cluster.linearizableRead(try Path.parse(ps), null, 8);
        defer val.deinit(testing.allocator);
        try testing.expectEqual(@as(i64, 10), val.int64);
    }
}
