const std = @import("std");
const testing = std.testing;
const core = @import("core");

const model = core.model;
const io = core.io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const realtime = core.realtime;
const consensus = core.consensus;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;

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

const RaftNode = consensus.RaftNode;
const RaftConfig = consensus.RaftConfig;
const FollowerFallbackReason = consensus.FollowerFallbackReason;

const NodeId = io.NodeId;
const Rng = io.Rng;
const SimClock = io.SimClock;
const SimStorageIO = io.SimStorageIO;
const SimNetworkIO = io.SimNetworkIO;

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

test "Jalon 4 Raft 1: 3-node election, NOT_LEADER hint, and deterministic apply() parity across all replicas" {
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

        const rcheck = try Receipts.checkIdempotencyOrExpired(testing.allocator, &n.lsm, "acme", "alice", "m4", 0, null);
        defer rcheck.deinit(testing.allocator);
        try testing.expect(rcheck == .hit);
        try testing.expectEqual(@as(u64, 4), rcheck.hit.revision);
        try testing.expectEqual(@as(u64, 2), rcheck.hit.generation);
    }
}

test "Jalon 4 Raft 2: Partition isolates old leader, majority elects new leader & commits, heal truncates stale uncommitted writes" {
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

test "Jalon 4 Raft 3: Lagging follower catches up via InstallSnapshot preserving Receipts/ChangeJournal for post-failover idempotency" {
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

test "Jalon 4 Raft 4: Linearizable ReadIndex vs followerRead fast path and automatic security_version/lag fallback" {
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
