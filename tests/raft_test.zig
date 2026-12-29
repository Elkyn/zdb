const std = @import("std");
const testing = std.testing;
const zdb_core = @import("core");
const server = @import("server");
const zdb_server = server;

const model = zdb_core.model;
const codec = zdb_core.codec;
const io = zdb_core.io;
const io_mod = io;
const storage = zdb_core.storage;
const security = zdb_core.security;
const partition = zdb_core.partition;
const query = zdb_core.query;
const realtime = zdb_core.realtime;
const consensus = zdb_core.consensus;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const wire = codec.wire_codec;

const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;

const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const Receipts = partition.Receipts;
const MutateOutcome = partition.MutateOutcome;
const RealtimeEngine = realtime.RealtimeEngine;
const Executor = query.Executor;

const RaftNode = consensus.RaftNode;
const RaftConfig = consensus.RaftConfig;
const RaftSnapshot = consensus.RaftSnapshot;
const raft_snapshot = consensus.raft_snapshot;
const raft_transport = consensus.raft_transport;
const FollowerFallbackReason = consensus.FollowerFallbackReason;

const NodeId = io.NodeId;
const Rng = io.Rng;
const SimClock = io.SimClock;
const SimStorageIO = io.SimStorageIO;
const SimNetworkIO = io.SimNetworkIO;

const http_ws = server.http_ws;
const core_rpc = server.core_rpc;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;

const ClusterNodeIds = [_]NodeId{ 1, 2, 3 };

const NodeHarness = struct {
    node_rng: Rng,
    sim_io: SimStorageIO,
    lsm: LsmEngine,
    boundaries: BoundaryRegistry,
    schemas: SchemaRegistry,
    rls: RlsEngine,
    tracker: SecurityVersionTracker,
    ms: MembershipStore,
    pe: PartitionEngine,
    rt: RealtimeEngine,
    raft: RaftNode,

    fn create(
        alloc: std.mem.Allocator,
        nid: NodeId,
        clk: io.Clock,
        net: io.NetworkIO,
        base_seed: u64,
        raft_cfg: RaftConfig,
    ) !*NodeHarness {
        const self = try alloc.create(NodeHarness);
        errdefer alloc.destroy(self);

        self.node_rng = Rng.init(base_seed + nid);
        self.sim_io = SimStorageIO.init(alloc, &self.node_rng, .{});
        errdefer self.sim_io.deinit();

        self.lsm = try LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "raft_db", .{});
        errdefer self.lsm.close();

        self.boundaries = try BoundaryRegistry.initDefault(alloc, 8);
        errdefer self.boundaries.deinit();

        self.schemas = SchemaRegistry.init(alloc);
        errdefer self.schemas.deinit();

        self.rls = RlsEngine.init(alloc);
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
        self.ms = MembershipStore.init(alloc, &self.tracker);
        errdefer self.ms.deinit();
        _ = try self.ms.grantMembership("acme", "alice", "editor");

        self.pe = try PartitionEngine.init(
            alloc,
            &self.lsm,
            &self.boundaries,
            &self.schemas,
            &self.rls,
            self.ms.lookup(),
            &self.tracker,
            .{},
            clk,
        );
        errdefer self.pe.deinit();

        self.rt = RealtimeEngine.init(alloc, &self.pe, .{});
        errdefer self.rt.deinit();
        try self.rt.attachListener();

        self.raft = try RaftNode.init(
            alloc,
            nid,
            &ClusterNodeIds,
            raft_cfg,
            clk,
            &self.node_rng,
            net,
            &self.pe,
            &self.rls,
            &self.ms,
            &self.tracker,
            &self.rt,
        );
        return self;
    }

    fn destroy(self: *NodeHarness, alloc: std.mem.Allocator) void {
        self.raft.deinit();
        self.rt.deinit();
        self.pe.deinit();
        self.ms.deinit();
        self.rls.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.sim_io.deinit();
        alloc.destroy(self);
    }
};

fn stepCluster(nodes: *[3]*NodeHarness, clk: *SimClock, ticks: usize, step_ms: i64) !void {
    for (0..ticks) |_| {
        clk.advanceMs(step_ms);
        for (nodes) |n| try n.raft.step();
    }
}

fn findLeader(nodes: *const [3]*NodeHarness) ?usize {
    for (nodes, 0..) |n, i| {
        if (n.raft.isLeader()) return i;
    }
    return null;
}

fn waitForLeader(nodes: *[3]*NodeHarness, clk: *SimClock, max_ticks: usize) !usize {
    for (0..max_ticks) |_| {
        clk.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        if (findLeader(nodes)) |li| return li;
    }
    return error.NoLeaderElected;
}

fn proposeAndCommit(
    nodes: *[3]*NodeHarness,
    clk: *SimClock,
    leader_idx: usize,
    env: model.MutationEnvelope,
    auth: ?AuthContext,
) !MutateOutcome {
    const prop = try nodes[leader_idx].raft.proposeMutation(env, auth);
    try testing.expect(prop == .proposed);

    for (0..80) |_| {
        clk.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        const poll = nodes[leader_idx].raft.pollProposal(prop.proposed.index, prop.proposed.term);
        switch (poll) {
            .committed => |o| return o,
            .pending => {},
            .not_leader => return error.LeadershipLost,
        }
    }
    return error.CommitTimeout;
}

const RaftProbeNode = struct {
    allocator: std.mem.Allocator,
    id: NodeId,
    all_ids: []const NodeId,
    rng: io.Rng,
    clock: io.Clock,
    net: io.NetworkIO,
    sim_io: io.SimStorageIO,
    crashed: bool = false,
    started: bool = false,

    lsm: LsmEngine = undefined,
    boundaries: BoundaryRegistry = undefined,
    schemas: SchemaRegistry = undefined,
    rls: RlsEngine = undefined,
    tracker: SecurityVersionTracker = undefined,
    ms: MembershipStore = undefined,
    pe: PartitionEngine = undefined,
    rt: RealtimeEngine = undefined,
    raft: RaftNode = undefined,

    fn create(allocator: std.mem.Allocator, id: NodeId, all_ids: []const NodeId, seed: u64, clock: io.Clock, net: io.NetworkIO) !*@This() {
        const self = try allocator.create(@This());
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .id = id,
            .all_ids = all_ids,
            .rng = io.Rng.init(seed),
            .clock = clock,
            .net = net,
            .sim_io = io.SimStorageIO.init(allocator, &self.rng, .{ .reorder_before_fsync = true }),
        };
        errdefer self.sim_io.deinit();
        try self.start();
        return self;
    }

    fn start(self: *@This()) !void {
        self.lsm = try LsmEngine.open(self.allocator, self.sim_io.storageIO(), self.clock, "adv_raft", .{ .max_memtable_bytes = 64 * 1024 });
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
        _ = try self.ms.grantMembership("acme", "bob", "viewer");

        self.pe = try PartitionEngine.init(
            self.allocator,
            &self.lsm,
            &self.boundaries,
            &self.schemas,
            &self.rls,
            self.ms.lookup(),
            &self.tracker,
            .{},
            self.clock,
        );
        errdefer self.pe.deinit();
        self.rt = RealtimeEngine.init(self.allocator, &self.pe, .{});
        errdefer self.rt.deinit();
        try self.rt.attachListener();

        self.raft = try RaftNode.init(
            self.allocator,
            self.id,
            self.all_ids,
            .{ .sync_writes = true, .auto_compact_threshold = 0 },
            self.clock,
            &self.rng,
            self.net,
            &self.pe,
            &self.rls,
            &self.ms,
            &self.tracker,
            &self.rt,
        );
        self.crashed = false;
        self.started = true;
    }

    fn stop(self: *@This()) void {
        if (!self.started) return;
        self.raft.deinit();
        self.rt.deinit();
        self.pe.deinit();
        self.ms.deinit();
        self.rls.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.started = false;
    }

    fn crash(self: *@This()) !void {
        self.stop();
        try self.sim_io.crash();
        self.crashed = true;
    }

    fn restart(self: *@This()) !void {
        if (!self.crashed) return;
        try self.start();
    }

    fn destroy(self: *@This()) void {
        self.stop();
        self.sim_io.deinit();
        self.allocator.destroy(self);
    }
};

fn stepProbeNodes(nodes: []*RaftProbeNode, clk: *io.SimClock, leaders_by_term: *std.AutoHashMapUnmanaged(u64, NodeId), ticks: usize, step_ms: i64) !void {
    for (0..ticks) |_| {
        clk.advanceMs(step_ms);
        for (nodes) |n| {
            if (!n.crashed and n.started) {
                try n.raft.step();
                if (n.raft.isLeader()) {
                    const t = n.raft.currentTerm();
                    if (leaders_by_term.get(t)) |prev| {
                        try testing.expectEqual(prev, n.id);
                    } else {
                        try leaders_by_term.put(testing.allocator, t, n.id);
                    }
                }
            }
        }
    }
}

fn findProbeLeader(nodes: []*RaftProbeNode) ?*RaftProbeNode {
    for (nodes) |n| {
        if (!n.crashed and n.started and n.raft.isLeader()) return n;
    }
    return null;
}

fn waitProbeLeader(nodes: []*RaftProbeNode, clk: *io.SimClock, leaders_by_term: *std.AutoHashMapUnmanaged(u64, NodeId)) !*RaftProbeNode {
    if (findProbeLeader(nodes)) |l| return l;
    for (0..200) |_| {
        try stepProbeNodes(nodes, clk, leaders_by_term, 1, 10);
        if (findProbeLeader(nodes)) |l| return l;
    }
    return error.LeaderElectionTimeout;
}

test "raft: 3-node election, NOT_LEADER hint, and deterministic apply parity across all replicas" {
    var rng = Rng.init(4401);
    var clk = SimClock.init(1_700_000_000_000_000_000);
    var net = SimNetworkIO.init(testing.allocator, &clk, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer net.deinit();

    var nodes: [3]*NodeHarness = undefined;
    for (ClusterNodeIds, 0..) |nid, i| {
        nodes[i] = try NodeHarness.create(testing.allocator, nid, clk.clock(), net.networkIO(), 100, .{ .auto_compact_threshold = 0 });
    }
    defer for (nodes) |n| n.destroy(testing.allocator);

    const li = try waitForLeader(&nodes, &clk, 200);
    try stepCluster(&nodes, &clk, 10, 5);
    const fi = (li + 1) % 3;

    // Follower proposal returns NOT_LEADER with leader_hint
    const follower_prop = try nodes[fi].raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m-follower",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p0/title"),
        .payload = .{ .string = "rejected" },
    }, null);
    try testing.expect(follower_prop == .not_leader);
    try testing.expectEqual(nodes[li].raft.node_id, follower_prop.not_leader.leader_hint.?);

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 2, .authenticated = true };

    // Apply sequence: set p1 -> increment p1/likes -> delete p1 -> recreate p1 (generation = 2)
    const out1 = try proposeAndCommit(&nodes, &clk, li, .{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 10 },
    }, alice);
    defer out1.deinit(testing.allocator);
    try testing.expect(out1 == .ok);
    try testing.expectEqual(@as(u64, 1), out1.ok.revision);
    try testing.expectEqual(@as(u64, 1), out1.ok.generation);

    const out2 = try proposeAndCommit(&nodes, &clk, li, .{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 5 },
    }, alice);
    defer out2.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), out2.ok.revision);

    const out3 = try proposeAndCommit(&nodes, &clk, li, .{
        .client_id = "alice",
        .mutation_id = "m3",
        .record_generation = 1,
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1"),
    }, alice);
    defer out3.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 3), out3.ok.revision);

    const out4 = try proposeAndCommit(&nodes, &clk, li, .{
        .client_id = "alice",
        .mutation_id = "m4",
        .record_generation = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 99 },
    }, alice);
    defer out4.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 4), out4.ok.revision);
    try testing.expectEqual(@as(u64, 2), out4.ok.generation);

    // Let followers apply all committed entries
    try stepCluster(&nodes, &clk, 20, 5);

    // Verify all 3 replicas produced identical revision, generation, RecordEnvelope, ChangeEvents, and MutationReceipts!
    for (nodes) |n| {
        try testing.expectEqual(@as(u64, 4), try n.pe.currentRevision("acme", null));

        const env = (try n.pe.getEnvelope(try Path.parse("/orgs/acme/posts/p1"), null)).?;
        defer env.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 4), env.revision);
        try testing.expectEqual(@as(u64, 2), env.generation);
        try testing.expectEqual(@as(i64, 99), env.projectSubpath("likes").int64);

        const events = try ChangeJournal.scanFrom(testing.allocator, &n.lsm, "acme", 0, null);
        defer ChangeJournal.freeEvents(testing.allocator, events);
        try testing.expectEqual(@as(usize, 4), events.len);
        for (events, 1..) |ev, r| {
            try testing.expectEqual(@as(u64, r), ev.revision);
        }
        try testing.expectEqual(model.ChangeOp.delete, events[2].op);
        try testing.expectEqual(model.ChangeOp.insert, events[3].op);

        var scoped_buf: [Receipts.scoped_client_id_len]u8 = undefined;
        const scoped_client = Receipts.scopedClientId(&scoped_buf, "alice", alice);
        const rcheck = try Receipts.checkIdempotencyOrExpired(testing.allocator, &n.lsm, "acme", scoped_client, "m4", 0, null);
        defer rcheck.deinit(testing.allocator);
        try testing.expect(rcheck == .hit);
        try testing.expectEqual(@as(u64, 4), rcheck.hit.revision);
        try testing.expectEqual(@as(u64, 2), rcheck.hit.generation);
    }
}

test "raft: partition isolates old leader, majority elects new leader and commits, heal truncates stale uncommitted writes" {
    var rng = Rng.init(4402);
    var clk = SimClock.init(1_700_000_000_000_000_000);
    var net = SimNetworkIO.init(testing.allocator, &clk, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer net.deinit();

    var nodes: [3]*NodeHarness = undefined;
    for (ClusterNodeIds, 0..) |nid, i| {
        nodes[i] = try NodeHarness.create(testing.allocator, nid, clk.clock(), net.networkIO(), 200, .{ .auto_compact_threshold = 0 });
    }
    defer for (nodes) |n| n.destroy(testing.allocator);

    const old_li = try waitForLeader(&nodes, &clk, 200);
    const old_leader_id = nodes[old_li].raft.node_id;
    try stepCluster(&nodes, &clk, 10, 5);

    // Commit p1 before partition
    const c1 = try proposeAndCommit(&nodes, &clk, old_li, .{
        .client_id = "c1",
        .mutation_id = "before-split",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/val"),
        .payload = .{ .string = "durable-before-split" },
    }, null);
    defer c1.deinit(testing.allocator);
    try stepCluster(&nodes, &clk, 15, 5);

    // Isolate old leader from the 2-node majority
    try net.isolateNode(old_leader_id, &ClusterNodeIds, true);

    // Client writes stale uncommitted entry to isolated old leader (still thinks it's leader temporarily)
    const stale_prop = try nodes[old_li].raft.proposeMutation(.{
        .client_id = "c-stale",
        .mutation_id = "uncommitted-stale",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_stale/val"),
        .payload = .{ .string = "must-be-truncated" },
    }, null);
    try testing.expect(stale_prop == .proposed);

    // Wait for remaining 2-node majority to elect a new leader
    var new_li_opt: ?usize = null;
    for (0..250) |_| {
        clk.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        for (nodes, 0..) |n, i| {
            if (i != old_li and n.raft.isLeader()) {
                new_li_opt = i;
                break;
            }
        }
        if (new_li_opt != null) break;
    }
    try testing.expect(new_li_opt != null);
    const new_li = new_li_opt.?;

    // Commit p2 on the new majority leader
    const c2 = try proposeAndCommit(&nodes, &clk, new_li, .{
        .client_id = "c2",
        .mutation_id = "during-split",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2/val"),
        .payload = .{ .string = "committed-by-majority" },
    }, null);
    defer c2.deinit(testing.allocator);

    // Heal partition and let old leader reconcile
    net.healAll();
    try stepCluster(&nodes, &clk, 60, 5);

    // Old leader must have stepped down, truncated uncommitted p_stale, and applied committed p1 & p2!
    try testing.expect(!nodes[old_li].raft.isLeader());
    for (nodes) |n| {
        const v1 = try n.pe.get(try Path.parse("/orgs/acme/posts/p1/val"), null, null);
        defer v1.deinit(testing.allocator);
        try testing.expectEqualStrings("durable-before-split", v1.string);

        const v2 = try n.pe.get(try Path.parse("/orgs/acme/posts/p2/val"), null, null);
        defer v2.deinit(testing.allocator);
        try testing.expectEqualStrings("committed-by-majority", v2.string);

        const v_stale = try n.pe.get(try Path.parse("/orgs/acme/posts/p_stale/val"), null, null);
        defer v_stale.deinit(testing.allocator);
        try testing.expectEqual(Value.absent, v_stale);
    }
}

test "raft: lagging follower catches up via InstallSnapshot preserving Receipts and ChangeJournal for post-failover idempotency" {
    var rng = Rng.init(4403);
    var clk = SimClock.init(1_700_000_000_000_000_000);
    var net = SimNetworkIO.init(testing.allocator, &clk, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer net.deinit();

    var nodes: [3]*NodeHarness = undefined;
    for (ClusterNodeIds, 0..) |nid, i| {
        nodes[i] = try NodeHarness.create(testing.allocator, nid, clk.clock(), net.networkIO(), 300, .{
            .auto_compact_threshold = 0,
            .retain_log_entries = 2,
        });
    }
    defer for (nodes) |n| n.destroy(testing.allocator);

    const li = try waitForLeader(&nodes, &clk, 200);
    try stepCluster(&nodes, &clk, 10, 5);
    const lagging_idx = (li + 1) % 3;
    const other_idx = (li + 2) % 3;

    // Isolate lagging follower
    try net.isolateNode(nodes[lagging_idx].raft.node_id, &ClusterNodeIds, true);

    // Commit multiple mutations on 2-node majority (including an increment with mutation_id "inc-10")
    const inc_res = try proposeAndCommit(&nodes, &clk, li, .{
        .client_id = "c1",
        .mutation_id = "inc-10",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/counter/val"),
        .payload = .{ .int64 = 10 },
    }, null);
    defer inc_res.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), inc_res.ok.revision);

    for (1..6) |k| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/item{d}/n", .{k});
        defer testing.allocator.free(ps);
        const ms = try std.fmt.allocPrint(testing.allocator, "item-{d}", .{k});
        defer testing.allocator.free(ms);
        const r = try proposeAndCommit(&nodes, &clk, li, .{
            .client_id = "c1",
            .mutation_id = ms,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = .{ .int64 = @intCast(k) },
        }, null);
        defer r.deinit(testing.allocator);
    }

    try stepCluster(&nodes, &clk, 15, 5);

    // Compact leader's Raft log past what lagging follower has -> forces InstallSnapshot on heal!
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);

    net.healAll();
    try stepCluster(&nodes, &clk, 60, 5);

    // Verify InstallSnapshot transferred 0x01..0x05 + Receipts + ChangeJournal to lagging follower
    try testing.expect(nodes[lagging_idx].raft.snapshots_installed >= 1);
    try testing.expect(nodes[li].raft.snapshots_sent >= 1);

    const cnt_lag = try nodes[lagging_idx].pe.get(try Path.parse("/orgs/acme/posts/counter/val"), null, null);
    defer cnt_lag.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 10), cnt_lag.int64);

    const lag_events = try ChangeJournal.scanFrom(testing.allocator, &nodes[lagging_idx].lsm, "acme", 0, null);
    defer ChangeJournal.freeEvents(testing.allocator, lag_events);
    try testing.expectEqual(@as(usize, 6), lag_events.len);

    // Fail over away from old leader `li` to a new leader among {lagging_idx, other_idx}
    try net.isolateNode(nodes[li].raft.node_id, &ClusterNodeIds, true);
    var new_li_opt: ?usize = null;
    for (0..250) |_| {
        clk.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        if (nodes[lagging_idx].raft.isLeader()) {
            new_li_opt = lagging_idx;
            break;
        }
        if (nodes[other_idx].raft.isLeader()) {
            new_li_opt = other_idx;
            break;
        }
    }
    try testing.expect(new_li_opt != null);
    const new_li = new_li_opt.?;

    // Replay duplicate mutation_id "inc-10" on new leader -> idempotent receipt hit (rev=1), counter stays 10!
    const dup_res = try proposeAndCommit(&nodes, &clk, new_li, .{
        .client_id = "c1",
        .mutation_id = "inc-10",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/counter/val"),
        .payload = .{ .int64 = 10 },
    }, null);
    defer dup_res.deinit(testing.allocator);
    try testing.expect(dup_res == .ok);
    try testing.expectEqual(@as(u64, 1), dup_res.ok.revision);

    const cnt_after = try nodes[new_li].pe.get(try Path.parse("/orgs/acme/posts/counter/val"), null, null);
    defer cnt_after.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 10), cnt_after.int64);
}

test "raft: linearizable ReadIndex vs followerRead fast path and automatic security_version/lag fallback" {
    var rng = Rng.init(4404);
    var clk = SimClock.init(1_700_000_000_000_000_000);
    var net = SimNetworkIO.init(testing.allocator, &clk, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer net.deinit();

    var nodes: [3]*NodeHarness = undefined;
    for (ClusterNodeIds, 0..) |nid, i| {
        nodes[i] = try NodeHarness.create(testing.allocator, nid, clk.clock(), net.networkIO(), 400, .{ .auto_compact_threshold = 0 });
    }
    defer for (nodes) |n| n.destroy(testing.allocator);

    const li = try waitForLeader(&nodes, &clk, 200);
    try stepCluster(&nodes, &clk, 10, 5);
    const fi = (li + 1) % 3;

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 2, .authenticated = true };

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "linearizable-doc" } },
    });
    defer doc.deinit(testing.allocator);

    const w1 = try proposeAndCommit(&nodes, &clk, li, .{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc,
    }, alice);
    defer w1.deinit(testing.allocator);
    try stepCluster(&nodes, &clk, 15, 5);

    // 1. Fresh follower serves fast local read (`served_by_follower == true`)
    const fr_fast = try nodes[fi].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, .{});
    defer fr_fast.deinit(testing.allocator);
    try testing.expect(fr_fast == .ok);
    try testing.expect(fr_fast.ok.served_by_follower);
    try testing.expectEqualStrings("linearizable-doc", fr_fast.ok.value.string);

    // 2. Linearizable ReadIndex on leader confirms quorum heartbeat
    const ri = try nodes[li].raft.startReadIndex();
    try testing.expect(ri == .started);
    var ri_ready = false;
    for (0..20) |_| {
        clk.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        const rpoll = nodes[li].raft.pollReadIndex(ri.started.request_id);
        if (rpoll == .ready) {
            ri_ready = true;
            try testing.expect(rpoll.ready.applied_index >= rpoll.ready.read_index);
            break;
        }
    }
    try testing.expect(ri_ready);

    // 3. Revoke Alice's membership via Raft while `fi` is temporarily isolated -> security_version bumps on majority
    try net.isolateNode(nodes[fi].raft.node_id, &ClusterNodeIds, true);
    const rev_prop = try nodes[li].raft.proposeCommand(.{ .revoke_membership = .{
        .partition_id = "acme",
        .org_id = "acme",
        .uid = "alice",
    } });
    try testing.expect(rev_prop == .proposed);
    try stepCluster(&nodes, &clk, 20, 5);

    // Isolated follower still has stale security_version=2, so even with generous max_staleness_ns it falls back!
    const fr_stale_sec = try nodes[fi].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, .{
        .max_staleness_ns = 60 * std.time.ns_per_s,
        .min_security_version = 3,
    });
    defer fr_stale_sec.deinit(testing.allocator);
    try testing.expect(fr_stale_sec == .fallback_read_index);
    try testing.expectEqual(FollowerFallbackReason.stale_security_version, fr_stale_sec.fallback_read_index.reason);

    // Fallback to leader ReadIndex + read rejects revoked Alice with PermissionDenied!
    const ri2 = try nodes[li].raft.startReadIndex();
    try testing.expect(ri2 == .started);
    var ri2_ready = false;
    for (0..20) |_| {
        clk.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        if (nodes[li].raft.pollReadIndex(ri2.started.request_id) == .ready) {
            ri2_ready = true;
            break;
        }
    }
    try testing.expect(ri2_ready);
    const revoked_leader_val = try nodes[li].pe.get(try Path.parse("/orgs/acme/posts/p1/title"), alice, null);
    defer revoked_leader_val.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, revoked_leader_val);

    // Heal follower -> catches up to security_version=3 and also hides record from Alice (`.absent`)
    net.healAll();
    try stepCluster(&nodes, &clk, 30, 5);
    const fr_after_heal = try nodes[fi].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, .{
        .min_security_version = 3,
    });
    defer fr_after_heal.deinit(testing.allocator);
    try testing.expect(fr_after_heal == .ok);
    try testing.expectEqual(Value.absent, fr_after_heal.ok.value);
}

test "raft: 16-seed 5-node asymmetric partition, double failover, InstallSnapshot, ReadIndex, and followerRead fallback" {
    const NodeIds = [_]NodeId{ 1, 2, 3, 4, 5 };
    for (0..16) |seed_idx| {
        const seed: u64 = 0xCAFE_0000 + seed_idx;
        var rng = io.Rng.init(seed);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var net = io.SimNetworkIO.init(testing.allocator, &clk, &rng, .{
            .min_latency_ns = 1_000_000,
            .max_latency_ns = 4_000_000,
            .drop_prob_ppm = 25_000,
            .reorder_prob_ppm = 30_000,
        });
        defer net.deinit();

        var nodes_buf: [5]*RaftProbeNode = undefined;
        var init_c: usize = 0;
        defer {
            for (nodes_buf[0..init_c]) |n| n.destroy();
        }
        for (NodeIds, 0..) |nid, i| {
            nodes_buf[i] = try RaftProbeNode.create(testing.allocator, nid, &NodeIds, seed *% 17 +% nid, clk.clock(), net.networkIO());
            init_c += 1;
        }
        const nodes = nodes_buf[0..];

        var leaders_by_term = std.AutoHashMapUnmanaged(u64, NodeId).empty;
        defer leaders_by_term.deinit(testing.allocator);

        const l1 = try waitProbeLeader(nodes, &clk, &leaders_by_term);
        try stepProbeNodes(nodes, &clk, &leaders_by_term, 10, 5);

        const claims = try model.buildCanonicalObject(testing.allocator, &.{});
        defer claims.deinit(testing.allocator);
        const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 3, .authenticated = true };
        const bob = AuthContext{ .uid = "bob", .claims = claims, .security_version = 3, .authenticated = true };

        // Write 1 & tombstone p_dead on L1
        const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 100 } },
        });
        defer doc1.deinit(testing.allocator);
        const p1 = try l1.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = "m-init-1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc1,
        }, alice);
        try testing.expect(p1 == .proposed);
        for (0..40) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            const pr = l1.raft.pollProposal(p1.proposed.index, p1.proposed.term);
            defer pr.deinit(testing.allocator);
            if (pr == .committed) break;
        }

        const pdel = try l1.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = "m-del-dead",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_dead"),
            .payload = doc1,
        }, alice);
        try testing.expect(pdel == .proposed);
        for (0..40) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            const pr = l1.raft.pollProposal(pdel.proposed.index, pdel.proposed.term);
            defer pr.deinit(testing.allocator);
            if (pr == .committed) break;
        }
        const pdel2 = try l1.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = "m-del-dead-2",
            .record_generation = 1,
            .op = .delete,
            .path = try Path.parse("/orgs/acme/posts/p_dead"),
        }, alice);
        try testing.expect(pdel2 == .proposed);
        for (0..40) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            const pr = l1.raft.pollProposal(pdel2.proposed.index, pdel2.proposed.term);
            defer pr.deinit(testing.allocator);
            if (pr == .committed) break;
        }

        // Pick a lagging follower to isolate completely + inject asymmetric link between two others
        var lag_node: *RaftProbeNode = undefined;
        var asym_a: ?NodeId = null;
        var asym_b: ?NodeId = null;
        for (nodes) |n| {
            if (n.id != l1.id) {
                lag_node = n;
                break;
            }
        }
        for (nodes) |n| {
            if (n.id != l1.id and n.id != lag_node.id) {
                if (asym_a == null) asym_a = n.id else if (asym_b == null) asym_b = n.id;
            }
        }
        try net.isolateNode(lag_node.id, &NodeIds, true);
        try net.setPartition(asym_a.?, asym_b.?, true); // one-way asymmetric partition!

        // Failover 1: crash L1 -> remaining 3 connected nodes elect L2
        try l1.crash();
        const l2 = try waitProbeLeader(nodes, &clk, &leaders_by_term);
        try testing.expect(l2.id != l1.id and l2.id != lag_node.id);

        // Commit m-l2 + revoke Bob on L2, compact L2 log
        const p2 = try l2.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = "m-l2",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/posts/p1/score"),
            .payload = .{ .int64 = 50 },
        }, alice);
        try testing.expect(p2 == .proposed);
        for (0..50) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            const pr = l2.raft.pollProposal(p2.proposed.index, p2.proposed.term);
            defer pr.deinit(testing.allocator);
            if (pr == .committed) break;
        }

        _ = try l2.raft.proposeCommand(.{ .revoke_membership = .{
            .partition_id = "acme",
            .org_id = "acme",
            .uid = "bob",
        } });
        try stepProbeNodes(nodes, &clk, &leaders_by_term, 25, 5);
        try l2.raft.compactLog(l2.raft.applied_index);

        // Stale followerRead on isolated lag_node MUST fall back on security_version / lease
        const fr_lag = try lag_node.raft.followerRead(try Path.parse("/orgs/acme/posts/p1/score"), bob, .{
            .max_staleness_ns = 60 * std.time.ns_per_s,
            .min_security_version = 4,
        });
        defer fr_lag.deinit(testing.allocator);
        try testing.expect(fr_lag == .fallback_read_index);

        // Heal lag_node and restart L1 -> InstallSnapshot catches up lag_node, then Failover 2: crash L2 -> elect L3!
        net.faults.drop_prob_ppm = 0;
        net.faults.reorder_prob_ppm = 0;
        net.healAll();
        try l1.restart();
        try stepProbeNodes(nodes, &clk, &leaders_by_term, 80, 10);
        try testing.expect(lag_node.raft.snapshots_installed >= 1);

        try l2.crash();
        const l3 = try waitProbeLeader(nodes, &clk, &leaders_by_term);
        try testing.expect(l3.id != l2.id);

        // Linearizable ReadIndex on L3 after double failover
        const ri = try l3.raft.startReadIndex();
        try testing.expect(ri == .started);
        var ri_ok = false;
        for (0..40) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            if (l3.raft.pollReadIndex(ri.started.request_id) == .ready) {
                ri_ok = true;
                break;
            }
        }
        try testing.expect(ri_ok);

        const score_v = try l3.pe.get(try Path.parse("/orgs/acme/posts/p1/score"), alice, null);
        defer score_v.deinit(testing.allocator);
        try testing.expectEqual(@as(i64, 150), score_v.int64);

        // Idempotency preserved for m-l2 after double failover + InstallSnapshot!
        const dup_prop = try l3.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = "m-l2",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/posts/p1/score"),
            .payload = .{ .int64 = 50 },
        }, alice);
        try testing.expect(dup_prop == .proposed);
        for (0..50) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            const pr = l3.raft.pollProposal(dup_prop.proposed.index, dup_prop.proposed.term);
            defer pr.deinit(testing.allocator);
            if (pr == .committed) break;
        }
        const score_after_dup = try l3.pe.get(try Path.parse("/orgs/acme/posts/p1/score"), alice, null);
        defer score_after_dup.deinit(testing.allocator);
        try testing.expectEqual(@as(i64, 150), score_after_dup.int64);

        // Tombstone generation preserved on p_dead -> offline stale patch rejected
        const ghost_prop = try l3.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = "m-ghost",
            .record_generation = 1,
            .op = .patch,
            .path = try Path.parse("/orgs/acme/posts/p_dead"),
            .payload = doc1,
        }, alice);
        try testing.expect(ghost_prop == .proposed);
        var ghost_err: ?ErrorCode = null;
        for (0..50) |_| {
            try stepProbeNodes(nodes, &clk, &leaders_by_term, 1, 5);
            const pr = l3.raft.pollProposal(ghost_prop.proposed.index, ghost_prop.proposed.term);
            defer pr.deinit(testing.allocator);
            if (pr == .committed) {
                ghost_err = pr.committed.err;
                break;
            }
        }
        try testing.expectEqual(@as(?ErrorCode, .record_deleted), ghost_err);

        // Revoked Bob sees `.absent` on L3 (indistinguishable from missing record)
        const revoked_bob_val = try l3.pe.get(try Path.parse("/orgs/acme/posts/p1/score"), bob, null);
        defer revoked_bob_val.deinit(testing.allocator);
        try testing.expectEqual(Value.absent, revoked_bob_val);
    }
}

test "raft: pre-vote, command validation, chunked InstallSnapshot, and index backfill" {
    var rng = io_mod.Rng.init(55);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    const ids = [_]io_mod.NodeId{ 1, 2, 3 };
    const NodeBundle = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: LsmEngine,
        bounds: BoundaryRegistry,
        schemas: SchemaRegistry,
        rls: RlsEngine,
        tracker: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        rng: io_mod.Rng,
        raft: RaftNode,
    };

    var nodes: [3]*NodeBundle = undefined;
    for (0..3) |i| {
        const nb = try testing.allocator.create(NodeBundle);
        nb.rng = io_mod.Rng.init(100 + i);
        nb.sim_io = io_mod.SimStorageIO.init(testing.allocator, &nb.rng, .{});
        nb.lsm = try LsmEngine.open(testing.allocator, nb.sim_io.storageIO(), clock.clock(), "rnode", .{});
        nb.bounds = try BoundaryRegistry.initDefault(testing.allocator, 8);
        nb.schemas = SchemaRegistry.init(testing.allocator);
        nb.rls = RlsEngine.init(testing.allocator);
        nb.tracker = SecurityVersionTracker.init(1);
        nb.ms = MembershipStore.init(testing.allocator, &nb.tracker);
        nb.pe = try PartitionEngine.init(testing.allocator, &nb.lsm, &nb.bounds, &nb.schemas, &nb.rls, nb.ms.lookup(), &nb.tracker, .{}, clock.clock());
        nb.raft = try RaftNode.init(
            testing.allocator,
            ids[i],
            &ids,
            .{
                .group_id = "__raft__",
                .enable_pre_vote = true,
                .snapshot_chunk_bytes = 128, // Force multi-chunk InstallSnapshot!
                .auto_compact_threshold = 0,
            },
            clock.clock(),
            &nb.rng,
            sim_net.networkIO(),
            &nb.pe,
            &nb.rls,
            &nb.ms,
            &nb.tracker,
            null,
        );
        nb.raft.boundaries_mut = &nb.bounds;
        nodes[i] = nb;
    }
    defer {
        for (nodes) |nb| {
            nb.raft.deinit();
            nb.pe.deinit();
            nb.ms.deinit();
            nb.rls.deinit();
            nb.schemas.deinit();
            nb.bounds.deinit();
            nb.lsm.close();
            nb.sim_io.deinit();
            testing.allocator.destroy(nb);
        }
    }

    // Elect a leader
    var leader_idx: ?usize = null;
    for (0..400) |_| {
        clock.advanceMs(10);
        sim_net.networkIO().tick();
        for (nodes, 0..) |nb, idx| {
            try nb.raft.step();
            if (nb.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    try testing.expect(leader_idx != null);
    const lidx = leader_idx.?;
    const follower_idx: usize = (lidx + 1) % 3;

    // 1. Pre-proposal validation rejects invalid add_index (empty fields) BEFORE appending
    try testing.expectError(error.InvalidIndexDef, nodes[lidx].raft.proposeCommand(.{
        .add_index = .{
            .id = 99,
            .name = "bad_idx",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{},
            .state = .ready,
        },
    }));

    // 2. Write existing docs BEFORE creating index, then add_index(.ready) via Raft -> MUST backfill!
    for (0..5) |k| {
        const p = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/hist_{d}", .{k});
        defer testing.allocator.free(p);
        const mid = try std.fmt.allocPrint(testing.allocator, "hist-m-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "published" } },
            .{ .key = "score", .value = .{ .int64 = @intCast(k * 10) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[lidx].raft.proposeMutation(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(p),
            .payload = doc,
        }, null);
    }
    for (0..40) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }

    // Replicate add_index (ready) + register_boundary via Raft
    _ = try nodes[lidx].raft.proposeCommand(.{
        .add_index = .{
            .id = 5,
            .name = "posts_status",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "status", .direction = .asc }},
            .state = .ready,
        },
    });
    _ = try nodes[lidx].raft.proposeCommand(.{
        .register_boundary = .{
            .pattern = "/teams/$teamId/tasks/$taskId",
            .partition_source = "teamId",
            .partition_is_literal = false,
            .bucket_var = null,
            .bucket_count = 0,
        },
    });
    for (0..50) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }

    // Verify historical records were backfilled on BOTH leader AND follower, and boundary replicated!
    for (nodes) |nb| {
        const q = try Executor.execute(testing.allocator, &nb.pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "published" } }},
        }, null, .{});
        defer q.deinit(testing.allocator);
        try testing.expect(q == .ok);
        try testing.expectEqual(@as(usize, 5), q.ok.items.len);
        try testing.expectEqual(query.PlanKind.index_scan, q.ok.explain.plan_kind);

        const rb = try nb.bounds.resolve(testing.allocator, try Path.parse("/teams/alpha/tasks/t1"));
        defer rb.deinit(testing.allocator);
        try testing.expectEqualStrings("alpha", rb.partition_id);
    }

    // 3. Isolate follower_idx across 10 election timeouts -> Pre-vote MUST NOT increment its term!
    try sim_net.isolateNode(ids[follower_idx], &ids, true);
    const term_before_iso = nodes[follower_idx].raft.currentTerm();
    for (0..100) |_| {
        clock.advanceMs(50);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }
    try testing.expectEqual(term_before_iso, nodes[follower_idx].raft.currentTerm());
    try testing.expectEqual(consensus.Role.follower, nodes[follower_idx].raft.role);

    // 4. Write more entries on leader & compact log, then heal follower -> multi-chunk InstallSnapshot (> 128B chunks!)
    for (0..4) |k| {
        const p = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/snap_{d}", .{k});
        defer testing.allocator.free(p);
        const mid = try std.fmt.allocPrint(testing.allocator, "snap-m-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "published" } },
            .{ .key = "body", .value = .{ .string = "chunked-snapshot-payload-data-exceeding-128-bytes-easily" } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[lidx].raft.proposeMutation(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(p),
            .payload = doc,
        }, null);
    }
    for (0..40) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }
    try nodes[lidx].raft.compactLog(nodes[lidx].raft.applied_index);

    // Heal partition and drive multi-chunk snapshot catch-up
    sim_net.healAll();
    for (0..200) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
        if (nodes[follower_idx].raft.snapshots_installed >= 1 and
            nodes[follower_idx].raft.applied_index >= nodes[lidx].raft.applied_index)
        {
            break;
        }
    }
    try testing.expect(nodes[follower_idx].raft.snapshots_installed >= 1);
    try testing.expect(nodes[lidx].raft.snapshots_sent > 1); // Proves multiple chunks were streamed!
    const got_snap_doc = try nodes[follower_idx].pe.get(try Path.parse("/orgs/acme/posts/snap_3"), null, null);
    defer got_snap_doc.deinit(testing.allocator);
    try testing.expectEqualStrings("published", got_snap_doc.getField("status").string);
}

test "raft: RaftNode.validateCommand rejects malformed boundary patterns and chunked snapshot tolerates duplicate ACKs" {
    var rng = io_mod.Rng.init(105);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer net.deinit();

    const ids = [_]u32{ 1, 2, 3 };
    const NodeBundle = struct {
        sim: io_mod.SimStorageIO,
        lsm: LsmEngine,
        b: BoundaryRegistry,
        s: SchemaRegistry,
        rls: RlsEngine,
        tr: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        node_rng: io_mod.Rng,
        raft: RaftNode,
    };

    var bundles: [3]NodeBundle = undefined;
    var init_n: usize = 0;
    errdefer {
        for (bundles[0..init_n]) |*nb| {
            nb.raft.deinit();
            nb.pe.deinit();
            nb.ms.deinit();
            nb.rls.deinit();
            nb.s.deinit();
            nb.b.deinit();
            nb.lsm.close();
            nb.sim.deinit();
        }
    }
    for (0..3) |i| {
        const dir = try std.fmt.allocPrint(testing.allocator, "dup_ack_n{d}", .{i + 1});
        defer testing.allocator.free(dir);
        bundles[i].sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        bundles[i].lsm = try LsmEngine.open(testing.allocator, bundles[i].sim.storageIO(), clock.clock(), dir, .{});
        bundles[i].b = try BoundaryRegistry.initDefault(testing.allocator, 8);
        bundles[i].s = SchemaRegistry.init(testing.allocator);
        bundles[i].rls = RlsEngine.init(testing.allocator);
        bundles[i].tr = SecurityVersionTracker.init(1);
        bundles[i].ms = MembershipStore.init(testing.allocator, &bundles[i].tr);
        bundles[i].pe = try PartitionEngine.init(testing.allocator, &bundles[i].lsm, &bundles[i].b, &bundles[i].s, &bundles[i].rls, bundles[i].ms.lookup(), &bundles[i].tr, .{}, clock.clock());
        bundles[i].node_rng = io_mod.Rng.init(200 + i);
        bundles[i].raft = try RaftNode.init(
            testing.allocator,
            ids[i],
            &ids,
            .{
                .group_id = "__raft__",
                .snapshot_chunk_bytes = 1024, // force multi-chunk transfer
                .auto_compact_threshold = 1000,
                .election_timeout_min_ns = 100 * std.time.ns_per_ms,
                .election_timeout_max_ns = 180 * std.time.ns_per_ms,
                .heartbeat_interval_ns = 25 * std.time.ns_per_ms,
            },
            clock.clock(),
            &bundles[i].node_rng,
            net.networkIO(),
            &bundles[i].pe,
            &bundles[i].rls,
            &bundles[i].ms,
            &bundles[i].tr,
            null,
        );
        bundles[i].raft.boundaries_mut = &bundles[i].b;
        init_n += 1;
    }
    defer {
        for (&bundles) |*nb| {
            nb.raft.deinit();
            nb.pe.deinit();
            nb.ms.deinit();
            nb.rls.deinit();
            nb.s.deinit();
            nb.b.deinit();
            nb.lsm.close();
            nb.sim.deinit();
        }
    }

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..80) |_| {
        clock.advanceNs(20 * std.time.ns_per_ms);
        for (&bundles) |*nb| try nb.raft.step();
        for (&bundles, 0..) |*nb, idx| {
            if (nb.raft.role == .leader) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx orelse return error.NoLeaderElected;
    const follower_idx: usize = (li + 1) % 3;

    // 1. Malformed boundary patterns MUST be rejected by validateCommand before entering log
    try testing.expectError(error.InvalidPattern, bundles[li].raft.proposeCommand(.{
        .register_boundary = .{ .pattern = "/a//b", .partition_source = "a", .partition_is_literal = true },
    }));
    try testing.expectError(error.InvalidPattern, bundles[li].raft.proposeCommand(.{
        .register_boundary = .{ .pattern = "/a/$", .partition_source = "a", .partition_is_literal = true },
    }));

    // 2. Partition follower, write ~6 KiB of data on leader, compact log to trigger multi-chunk snapshot
    try net.isolateNode(ids[follower_idx], &ids, true);
    const big_str = try testing.allocator.alloc(u8, 1200);
    defer testing.allocator.free(big_str);
    @memset(big_str, 'Z');

    for (0..5) |k| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/dup_{d}", .{k});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "dup-m-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "blob", .value = .{ .string = big_str } },
        });
        defer doc.deinit(testing.allocator);
        const prop = try bundles[li].raft.proposeMutation(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        try testing.expect(prop == .proposed);
        for (0..15) |_| {
            clock.advanceNs(10 * std.time.ns_per_ms);
            for (&bundles) |*nb| try nb.raft.step();
        }
    }
    try bundles[li].raft.log.compactUpTo(bundles[li].raft.applied_index, bundles[li].raft.log.currentTerm());

    // Heal partition and inject duplicate intermediate chunk ACKs (`done=false, next_offset=1024`)
    net.healAll();
    const target_snap_idx = bundles[li].raft.log.snapshotIndex();
    var injected_dup = false;
    for (0..60) |_| {
        clock.advanceNs(20 * std.time.ns_per_ms);
        for (&bundles) |*nb| try nb.raft.step();
        if (!injected_dup and bundles[li].raft.peer_snap_progress.get(ids[follower_idx]) != null) {
            injected_dup = true;
            // Deliver two duplicate stale intermediate ACKs for offset 1024
            try raft_transport.sendRpc(testing.allocator, net.networkIO(), ids[follower_idx], ids[li], .{
                .install_snapshot_resp = .{
                    .term = bundles[li].raft.currentTerm(),
                    .last_included_index = target_snap_idx,
                    .success = true,
                    .next_offset = 1024,
                    .done = false,
                },
            });
            try raft_transport.sendRpc(testing.allocator, net.networkIO(), ids[follower_idx], ids[li], .{
                .install_snapshot_resp = .{
                    .term = bundles[li].raft.currentTerm(),
                    .last_included_index = target_snap_idx,
                    .success = true,
                    .next_offset = 1024,
                    .done = false,
                },
            });
        }
        if (bundles[follower_idx].raft.snapshots_installed >= 1) break;
    }
    try testing.expect(bundles[follower_idx].raft.snapshots_installed >= 1);
    const got = try bundles[follower_idx].pe.get(try Path.parse("/orgs/acme/posts/dup_4"), null, null);
    defer got.deinit(testing.allocator);
    try testing.expectEqualStrings(big_str, got.getField("blob").string);
}

test "raft: follower fails closed on sync_pull_req and subscribe_req without stale ACL reads" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Allocate 3 free ephemeral ports for Raft TCP listeners
    var raft_ports: [3]u16 = undefined;
    for (0..3) |i| {
        const a = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        var probe = try a.listen(testing.io, .{ .reuse_address = true });
        raft_ports[i] = probe.socket.address.getPort();
        probe.deinit(testing.io);
    }
    const peers_arg = try std.fmt.allocPrint(
        testing.allocator,
        "1@127.0.0.1:{d},2@127.0.0.1:{d},3@127.0.0.1:{d}",
        .{ raft_ports[0], raft_ports[1], raft_ports[2] },
    );
    defer testing.allocator.free(peers_arg);

    const NodeCtx = struct {
        cfg: ServerConfig,
        rt: *ServerRuntime,
        core: *core_rpc.CoreNode,
        thread: std.Thread,
        rpc_ep: []u8,
    };
    var nodes: [3]NodeCtx = undefined;
    var started: usize = 0;
    defer {
        for (0..started) |i| {
            nodes[i].core.requestStop();
            nodes[i].thread.join();
            nodes[i].core.deinit();
            nodes[i].rt.destroy();
            nodes[i].cfg.deinit();
            testing.allocator.free(nodes[i].rpc_ep);
        }
    }

    for (0..3) |i| {
        const ddir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/p2_r{d}", .{ tmp.sub_path, i + 1 });
        defer testing.allocator.free(ddir);
        const nid = try std.fmt.allocPrint(testing.allocator, "core-{d}", .{i + 1});
        defer testing.allocator.free(nid);
        const rl = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{raft_ports[i]});
        defer testing.allocator.free(rl);

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen",
            rl,
            "--peers",
            peers_arg,
            "--node-id",
            nid,
            "--data-dir",
            ddir,
            "--allow-anonymous-dev",
        }, null);
        errdefer cfg.deinit();
        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        errdefer rt.destroy();
        const core = try core_rpc.CoreNode.start(rt);
        errdefer core.deinit();
        const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core.bound_rpc_port});
        errdefer testing.allocator.free(rpc_ep);
        const th = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core});

        nodes[i] = .{ .cfg = cfg, .rt = rt, .core = core, .thread = th, .rpc_ep = rpc_ep };
        started += 1;
    }

    // Wait up to 3s for leader election
    var leader_idx: ?usize = null;
    for (0..150) |_| {
        for (0..3) |i| {
            if (nodes[i].rt.raft_engine.?.status().role == .leader) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 20) catch {};
        }
    }
    const li = leader_idx orelse return error.NoLeaderElected;
    const fi: usize = (li + 1) % 3;

    // 1. Follower MUST reject sync_pull_req with .not_leader
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "acme");
        try wire.writeU64Le(&sp, testing.allocator, 0);
        const sf = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, sp.items);
        defer testing.allocator.free(sf);

        const fresp = try nodes[fi].rt.handleWireFrame(testing.allocator, sf, null, null);
        defer testing.allocator.free(fresp);
        const fhdr = try wire.FrameHeader.decode(fresp);
        try testing.expectEqual(wire.MsgType.error_resp, fhdr.msg_type);
        try testing.expectEqual(@backingInt(model.ErrorCode.not_leader), std.mem.readInt(u16, fresp[wire.header_size..][0..2], .little));

        // Leader succeeds linearizably!
        const lresp = try nodes[li].rt.handleWireFrame(testing.allocator, sf, null, null);
        defer testing.allocator.free(lresp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, (try wire.FrameHeader.decode(lresp)).msg_type);
    }

    // 2. Follower CoreRpcServer MUST reject subscribe_req with .not_leader; Leader succeeds!
    {
        var subp: std.ArrayList(u8) = .empty;
        defer subp.deinit(testing.allocator);
        try wire.writeBytes(&subp, testing.allocator, "/orgs/acme/posts");
        try subp.append(testing.allocator, 1);
        try subp.append(testing.allocator, 0);
        const subf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, subp.items);
        defer testing.allocator.free(subf);

        const fcli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, nodes[fi].rpc_ep, null);
        defer fcli.release();
        const fresp = try fcli.callWireFrame(testing.allocator, null, subf);
        defer testing.allocator.free(fresp);
        try testing.expectEqual(wire.MsgType.error_resp, (try wire.FrameHeader.decode(fresp)).msg_type);
        try testing.expectEqual(@backingInt(model.ErrorCode.not_leader), std.mem.readInt(u16, fresp[wire.header_size..][0..2], .little));

        const lcli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, nodes[li].rpc_ep, null);
        defer lcli.release();
        const lresp = try lcli.callWireFrame(testing.allocator, null, subf);
        defer testing.allocator.free(lresp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(lresp)).msg_type);
    }
}
