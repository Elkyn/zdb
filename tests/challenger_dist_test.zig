const std = @import("std");
const testing = std.testing;
const core = @import("core");
const server = @import("server");

const model = core.model;
const codec = core.codec;
const io = core.io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;
const realtime = core.realtime;
const consensus = core.consensus;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const Receipts = partition.Receipts;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RealtimeEngine = realtime.RealtimeEngine;
const BackpressureManager = realtime.BackpressureManager;
const Coalescer = realtime.Coalescer;
const QueryAst = query.QueryAst;
const Executor = query.Executor;
const ScatterGatherExecutor = query.ScatterGatherExecutor;
const RaftNode = consensus.RaftNode;
const RaftConfig = consensus.RaftConfig;
const FollowerFallbackReason = consensus.FollowerFallbackReason;
const MultiRaftCluster = consensus.MultiRaftCluster;
const NodeId = io.NodeId;

const wire = codec.wire_codec;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = server.http_ws.ServerRuntime;
const HttpWsServer = server.http_ws.HttpWsServer;
const archive = server.archive;

// ============================================================================
// 1. Realtime Revocation & Backpressure Race Probes
// ============================================================================

test "Challenger RT-1: Rapid burst into Coalescer & BackpressureManager with mid-burst revocation leaks zero forbidden deltas" {
    for ([_]u64{ 0, 20 * std.time.ns_per_ms }) |window_ns| {
        for ([_]bool{ true, false }) |explicit_on_revocation| {
            var rng = io.Rng.init(1001 + window_ns);
            var clk = io.SimClock.init(1_700_000_000_000_000_000);
            var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
            defer sim.deinit();

            var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_burst", .{});
            defer lsm.close();

            var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
            defer boundaries.deinit();
            var schemas = SchemaRegistry.init(testing.allocator);
            defer schemas.deinit();

            var tracker = SecurityVersionTracker.init(1);
            var store = MembershipStore.init(testing.allocator, &tracker);
            defer store.deinit();
            _ = try store.grantMembership("acme", "alice", "member");
            _ = try store.grantMembership("acme", "bob", "member");

            var rls = RlsEngine.init(testing.allocator);
            defer rls.deinit();
            try rls.registerPolicy(.{
                .pattern = "/orgs/$orgId/posts/$postId",
                .can_get = "isMember($orgId)",
                .can_list = "isMember($orgId)",
                .can_create = "isMember($orgId)",
                .can_update = "isMember($orgId)",
                .can_delete = "isMember($orgId)",
            });

            var pe = try PartitionEngine.init(
                testing.allocator,
                &lsm,
                &boundaries,
                &schemas,
                &rls,
                store.lookup(),
                &tracker,
                .{},
                clk.clock(),
            );
            defer pe.deinit();
            pe.sync_wal = false;

            try pe.index_mgr.addIndex(.{
                .id = 1,
                .name = "posts_score_desc",
                .collection_pattern = "/orgs/$orgId/posts/$postId",
                .kind = .scalar,
                .fields = &.{.{ .name = "score", .direction = .desc }},
                .state = .ready,
            });

            var rt = RealtimeEngine.init(testing.allocator, &pe, .{
                .coalesce_window_ns = window_ns,
                .class_c_throttle_ns = 30 * std.time.ns_per_ms,
                .backpressure = .{ .max_pending_bytes = 512 * 1024, .max_tenant_pending_bytes = 2 * 1024 * 1024 },
            });
            defer rt.deinit();
            try rt.attachListener();

            // Conn 1 & 2: Alice (mutualized Class B + Class A + Class C)
            // Conn 3: Bob (healthy control client)
            try rt.registerConnection(1, "acme");
            try rt.registerConnection(2, "acme");
            try rt.registerConnection(3, "acme");

            const claims = try model.buildCanonicalObject(testing.allocator, &.{});
            defer claims.deinit(testing.allocator);
            const alice = AuthContext{
                .uid = "alice",
                .claims = claims,
                .security_version = tracker.currentVersion(),
                .authenticated = true,
            };
            const bob = AuthContext{
                .uid = "bob",
                .claims = claims,
                .security_version = tracker.currentVersion(),
                .authenticated = true,
            };

            const col = try Path.parse("/orgs/acme/posts");
            const q_top5 = QueryAst{
                .collection_path = col,
                .order_by = &.{.{ .field = "score", .direction = .desc }},
                .limit = 5,
            };

            const a1 = try rt.subscribeClassA(1, col, .direct_collection, alice, null);
            defer a1.deinit(testing.allocator);
            const b1 = try rt.subscribeClassB(1, q_top5, alice, null);
            defer b1.deinit(testing.allocator);
            const b2 = try rt.subscribeClassB(2, q_top5, alice, null);
            defer b2.deinit(testing.allocator);
            const c1 = try rt.subscribeClassC(1, .{ .collection_path = col, .count_only = true }, alice, null);
            defer c1.deinit(testing.allocator);

            const a_bob = try rt.subscribeClassA(3, col, .direct_collection, bob, null);
            defer a_bob.deinit(testing.allocator);
            const b_bob = try rt.subscribeClassB(3, q_top5, bob, null);
            defer b_bob.deinit(testing.allocator);

            // Rapidly burst 30 mutations (Class A + Class B + Class C queued in Coalescer/Backpressure)
            for (0..30) |i| {
                const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i % 8});
                defer testing.allocator.free(ps);
                const mid = try std.fmt.allocPrint(testing.allocator, "burst1-{d}", .{i});
                defer testing.allocator.free(mid);
                const doc = try model.buildCanonicalObject(testing.allocator, &.{
                    .{ .key = "score", .value = .{ .int64 = @intCast(100 + i) } },
                });
                defer doc.deinit(testing.allocator);
                (try pe.mutate(.{
                    .client_id = "bob",
                    .mutation_id = mid,
                    .op = .set,
                    .path = try Path.parse(ps),
                    .payload = doc,
                }, bob)).deinit(testing.allocator);
            }

            // Revoke Alice MID-BURST before coalesce window elapses and before drain!
            const rev_ev = try store.revokeMembership("acme", "alice");
            if (explicit_on_revocation) {
                try rt.onRevocation(rev_ev);
                try testing.expectEqual(@as(usize, 0), rt.coalescer.bufferedCount(a1.ok.subscription_id));
            }

            // Second half of burst AFTER revocation (including secret high-score docs)
            for (30..50) |i| {
                const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p_secret_{d}", .{i});
                defer testing.allocator.free(ps);
                const mid = try std.fmt.allocPrint(testing.allocator, "burst2-{d}", .{i});
                defer testing.allocator.free(mid);
                const doc = try model.buildCanonicalObject(testing.allocator, &.{
                    .{ .key = "score", .value = .{ .int64 = @intCast(10_000 + i) } },
                });
                defer doc.deinit(testing.allocator);
                (try pe.mutate(.{
                    .client_id = "bob",
                    .mutation_id = mid,
                    .op = .set,
                    .path = try Path.parse(ps),
                    .payload = doc,
                }, bob)).deinit(testing.allocator);
            }

            // Advance past coalescer & Class C throttle windows and drain
            clk.advanceMs(50);

            for ([_]u64{ 1, 2 }) |alice_conn| {
                const dr = try rt.drainConnection(testing.allocator, alice_conn);
                defer dr.deinit(testing.allocator);
                for (dr.items) |it| {
                    switch (it.payload) {
                        .change_event => return error.ForbiddenChangeEventLeakedAfterRevocation,
                        .view_delta => |vd| {
                            if (vd.kind != .exit) return error.ForbiddenViewDeltaLeakedAfterRevocation;
                        },
                        .invalidate => return error.ForbiddenInvalidateLeakedAfterRevocation,
                    }
                }
            }

            // Healthy Bob connection MUST still receive all deltas unaffected
            const dr_bob = try rt.drainConnection(testing.allocator, 3);
            defer dr_bob.deinit(testing.allocator);
            try testing.expect(dr_bob.force_resync == null);
            try testing.expect(dr_bob.items.len > 0);
        }
    }
}

test "Challenger RT-2: Slow client overload triggers FORCE_RESYNC + bounded memory while healthy same-tenant & cross-tenant clients continue" {
    var rng = io.Rng.init(1002);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_bp_race", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clk.clock());
    defer pe.deinit();
    pe.sync_wal = false;

    const max_conn_bytes: usize = 512;
    const max_tenant_bytes: usize = 64 * 1024;
    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{
            .max_pending_bytes = max_conn_bytes,
            .max_tenant_pending_bytes = max_tenant_bytes,
        },
    });
    defer rt.deinit();
    try rt.attachListener();

    // Conn 1: slow client (tenant_a)
    // Conn 2: healthy client (same tenant_a, drains regularly)
    // Conn 3: healthy client (different tenant_b, drains regularly)
    try rt.registerConnection(1, "tenant_a");
    try rt.registerConnection(2, "tenant_a");
    try rt.registerConnection(3, "tenant_b");

    const col = try Path.parse("/orgs/acme/posts");
    const s1 = try rt.subscribeClassA(1, col, .direct_collection, null, null);
    defer s1.deinit(testing.allocator);
    const s2 = try rt.subscribeClassA(2, col, .direct_collection, null, null);
    defer s2.deinit(testing.allocator);
    const s3 = try rt.subscribeClassA(3, col, .direct_collection, null, null);
    defer s3.deinit(testing.allocator);

    var healthy_2_events: usize = 0;
    var healthy_3_events: usize = 0;

    var payload_buf: [192]u8 = undefined;
    @memset(&payload_buf, 'Z');

    for (0..80) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/item{d}", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "bp-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &payload_buf } },
        });
        defer doc.deinit(testing.allocator);

        (try pe.mutate(.{
            .client_id = "writer",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        // Per-connection bound strictly enforced on slow Conn 1 and global pendingSocketBytes bounded!
        try testing.expect(rt.backpressure.connectionPendingBytes(1) <= max_conn_bytes);
        try testing.expect(rt.pendingSocketBytes() <= max_conn_bytes * 3);

        // Healthy clients drain every iteration
        const d2 = try rt.drainConnection(testing.allocator, 2);
        defer d2.deinit(testing.allocator);
        try testing.expect(d2.force_resync == null);
        healthy_2_events += d2.items.len;

        const d3 = try rt.drainConnection(testing.allocator, 3);
        defer d3.deinit(testing.allocator);
        try testing.expect(d3.force_resync == null);
        healthy_3_events += d3.items.len;
    }

    try testing.expectEqual(@as(usize, 80), healthy_2_events);
    try testing.expectEqual(@as(usize, 80), healthy_3_events);

    // Slow Conn 1 must have tripped FORCE_RESYNC with 0 leaked/queued bytes remaining
    try testing.expect(rt.backpressure.isForceResyncPending(1));
    try testing.expectEqual(@as(usize, 0), rt.backpressure.connectionPendingBytes(1));

    const d1 = try rt.drainConnection(testing.allocator, 1);
    defer d1.deinit(testing.allocator);
    try testing.expect(d1.force_resync != null);
    try testing.expectEqual(ErrorCode.force_resync, d1.force_resync.?.code);
    try testing.expectEqual(@as(usize, 0), d1.items.len);
}

// ============================================================================
// 2. Raft & Multi-Raft Adversarial DST Probes
// ============================================================================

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

test "Challenger Raft-1: 16-seed 5-node asymmetric partition, double failover, InstallSnapshot, ReadIndex & followerRead fallback" {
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

test "Challenger MultiRaft-1: 16-seed asymmetric partition, live migration & split, idempotency, tombstones & ScatterGather K-way merge" {
    for (0..16) |seed_idx| {
        const seed: u64 = 0xBEEF_0000 + seed_idx;
        var rng = io.Rng.init(seed);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var net = io.SimNetworkIO.init(testing.allocator, &clk, &rng, .{
            .min_latency_ns = 500_000,
            .max_latency_ns = 2_000_000,
            .drop_prob_ppm = 15_000,
        });
        defer net.deinit();

        var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
        defer boundaries.deinit();
        var schemas = SchemaRegistry.init(testing.allocator);
        defer schemas.deinit();
        try schemas.addIndex(.{
            .id = 1,
            .name = "msg_score_desc",
            .collection_pattern = "/orgs/$orgId/messages/$messageId",
            .kind = .scalar,
            .fields = &.{.{ .name = "score", .direction = .desc }},
            .state = .ready,
        });

        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/messages/$messageId",
            .can_get = "isMember($orgId)",
            .can_list = "isMember($orgId) && record.visible == true",
            .can_create = "isMember($orgId)",
            .can_update = "isMember($orgId)",
            .can_delete = "isMember($orgId)",
        });
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/posts/$postId",
            .can_get = "isMember($orgId)",
            .can_list = "isMember($orgId)",
            .can_create = "isMember($orgId)",
            .can_update = "isMember($orgId)",
            .can_delete = "isMember($orgId)",
        });

        var storages: [3]io.SimStorageIO = undefined;
        var nrngs: [3]io.Rng = undefined;
        for (0..3) |i| {
            nrngs[i] = io.Rng.init(seed *% 13 +% i +% 1);
            storages[i] = io.SimStorageIO.init(testing.allocator, &nrngs[i], .{});
        }
        defer for (&storages) |*s| s.deinit();

        var cluster = MultiRaftCluster.init(testing.allocator, &clk, net.networkIO(), &boundaries, &schemas, &rls);
        cluster.step_ms = 15;
        defer cluster.deinit();
        for (0..3) |i| _ = try cluster.addNode(@intCast(i + 1), storages[i].storageIO(), &nrngs[i]);

        const reps = [_]NodeId{ 1, 2, 3 };
        const cfg = RaftConfig{
            .election_timeout_min_ns = 50 * std.time.ns_per_ms,
            .election_timeout_max_ns = 100 * std.time.ns_per_ms,
            .heartbeat_interval_ns = 20 * std.time.ns_per_ms,
            .auto_compact_threshold = 0,
        };
        try cluster.createPartitionGroup("acme", "acme", "grp_acme", &reps, cfg);
        for (0..4) |b| {
            const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
            defer testing.allocator.free(pid);
            const gid = try std.fmt.allocPrint(testing.allocator, "grp_b{d}", .{b});
            defer testing.allocator.free(gid);
            try cluster.createPartitionGroup(pid, pid, gid, &reps, cfg);
        }
        try testing.expect(try cluster.waitForAllLeaders(100, 15));

        try cluster.grantMembership("acme", "acme", "alice", "editor");
        for (0..4) |b| {
            const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
            defer testing.allocator.free(pid);
            try cluster.grantMembership(pid, "acme", "alice", "editor");
        }

        const claims = try model.buildCanonicalObject(testing.allocator, &.{});
        defer claims.deinit(testing.allocator);
        const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 2, .authenticated = true };

        // Seed posts + tombstone in acme
        const doc_a = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 10 } },
        });
        defer doc_a.deinit(testing.allocator);
        const inc_res = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "inc-keep",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/posts/p_inc/score"),
            .payload = .{ .int64 = 42 },
        }, alice, 8);
        defer inc_res.deinit(testing.allocator);
        try testing.expect(inc_res == .ok);

        (try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "dead-create",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_dead"),
            .payload = doc_a,
        }, alice, 8)).deinit(testing.allocator);
        (try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "dead-del",
            .record_generation = 1,
            .op = .delete,
            .path = try Path.parse("/orgs/acme/posts/p_dead"),
        }, alice, 8)).deinit(testing.allocator);

        // Seed messages across buckets with tied scores (score=100) + hidden high scores (score=500, visible=false)
        for (0..6) |i| {
            const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/messages/msg_{d}", .{i});
            defer testing.allocator.free(pstr);
            const mid = try std.fmt.allocPrint(testing.allocator, "mm-{d}", .{i});
            defer testing.allocator.free(mid);
            const visible = (i < 4);
            const sc: i64 = if (!visible) 500 else if (i < 2) 100 else @intCast(50 - i);
            const mdoc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = sc } },
                .{ .key = "visible", .value = .{ .boolean = visible } },
            });
            defer mdoc.deinit(testing.allocator);
            (try cluster.mutate(.{
                .client_id = "alice",
                .mutation_id = mid,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = mdoc,
            }, alice, 8)).deinit(testing.allocator);
        }

        // Asymmetric partition + stepDown leader mid-stream
        const victim: NodeId = @intCast((seed % 3) + 1);
        const other: NodeId = @intCast(((seed + 1) % 3) + 1);
        try net.setPartition(victim, other, true);
        if (cluster.findGroupLeader("grp_acme")) |gl| {
            if (gl.raft.node_id == victim) gl.raft.stepDown();
        }
        try cluster.stepTicks(15, 15);
        try testing.expect(try cluster.waitForAllLeaders(100, 15));

        net.faults.drop_prob_ppm = 0;
        net.healAll();
        try cluster.stepTicks(10, 15);
        try testing.expect(try cluster.waitForAllLeaders(120, 15));

        // Live migration + split mid-stream
        const mig = try cluster.migratePartitionGroup("acme", "grp_acme_mig", &reps, null, true);
        defer mig.deinit(testing.allocator);
        try testing.expect(mig.signal == .partition_moved);

        const sp = try cluster.splitPartitionGroup(
            "acme",
            .{ .partition_id = "acme#s0", .group_id = "grp_s0", .replica_nodes = &reps },
            .{ .partition_id = "acme#s1", .group_id = "grp_s1", .replica_nodes = &reps },
            "/orgs/acme/posts/p_i",
            null,
            true,
        );
        defer sp.deinit(testing.allocator);
        try testing.expect(sp.signal == .partition_split);

        // Verify idempotency + tombstone preservation + linearizableRead post-split
        const inc_replay = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "inc-keep",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/posts/p_inc/score"),
            .payload = .{ .int64 = 42 },
        }, alice, 8);
        defer inc_replay.deinit(testing.allocator);
        try testing.expect(inc_replay == .ok);
        try testing.expectEqual(inc_res.ok.revision, inc_replay.ok.revision);

        const val_inc = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/p_inc/score"), alice, 8);
        defer val_inc.deinit(testing.allocator);
        try testing.expectEqual(@as(i64, 42), val_inc.int64);

        const ghost = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "ghost-split",
            .record_generation = 1,
            .op = .patch,
            .path = try Path.parse("/orgs/acme/posts/p_dead"),
            .payload = doc_a,
        }, alice, 8);
        defer ghost.deinit(testing.allocator);
        try testing.expectEqual(ErrorCode.record_deleted, ghost.err);

        // Verify ScatterGatherExecutor deterministic K-way merge (RLS before LIMIT + path ASC tie-breaker)
        const sg_q = QueryAst{
            .collection_path = try Path.parse("/orgs/acme/messages"),
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 2,
        };
        const sg_out = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, sg_q, alice, .{ .max_partitions = 8 });
        defer sg_out.deinit(testing.allocator);
        try testing.expect(sg_out == .ok);
        try testing.expectEqual(@as(usize, 2), sg_out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/messages/msg_0", sg_out.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/messages/msg_1", sg_out.ok.items[1].path.bytes);
    }
}

// ============================================================================
// 3. Server / Gateway / Archive Local HTTP & WS Probes
// ============================================================================

test "Challenger Server-1: Malformed/truncated WebSocket & Wire FrameHeader inputs cause zero panic/crash and leave HttpWsServer healthy" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/srv_fuzz", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    var srv = try HttpWsServer.bind(rt);
    const port = srv.bound_port;
    const srv_thread = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_thread.join();
    }

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. Send malformed/truncated Wire FrameHeaders inside valid WS binary frames -> expect clean error_resp
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        const hend = try readUntilHttpEnd(&rx, testing.allocator, s, testing.io);
        consumeHead(&rx, hend);

        const bad_frames = [_][]const u8{
            &.{}, // 0 bytes
            &.{0x44}, // 1 byte
            &.{ 0x44, 0x5A, 1, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, // 15 bytes (truncated 16B FrameHeader)
            &.{ 0xDE, 0xAD, 1, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, // bad magic
            &.{ 0x44, 0x5A, 99, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, // bad version
            &.{ 0x44, 0x5A, 1, 200, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, // unknown msg_type
            &.{ 0x44, 0x5A, 1, 22, 0, 0, 0, 0, 7, 0, 0, 0, 200, 0, 0, 0, 1, 2 }, // payload_len=200 > actual=2
        };

        for (bad_frames) |bf| {
            try sendMaskedWsBinary(s, testing.io, bf);
            const resp = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        }

        // Connection still alive: valid Ping -> Pong
        const ping_f = try wire.encodeFrame(testing.allocator, .ping, 0, 4242, "alive");
        defer testing.allocator.free(ping_f);
        try sendMaskedWsBinary(s, testing.io, ping_f);
        const pong_r = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(pong_r);
        const phdr = try wire.FrameHeader.decode(pong_r);
        try testing.expectEqual(wire.MsgType.pong, phdr.msg_type);
        try testing.expectEqual(@as(u32, 4242), phdr.request_id);
    }

    // 2. Send malformed/truncated/oversized RFC 6455 WS frame headers -> server closes cleanly without panic/DoS
    const bad_ws_raws = [_][]const u8{
        &.{ 0x82, 0xFE, 0x00 }, // truncated 16-bit extended length
        &.{ 0x82, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, // > max_ws_frame_bytes
        &.{ 0x82, 0x85, 0x11, 0x22 }, // truncated mask key
        &.{ 0x83, 0x80, 0x00, 0x00, 0x00, 0x00 }, // unsupported WS opcode 0x3
    };
    for (bad_ws_raws) |raw_ws| {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        const hend = try readUntilHttpEnd(&rx, testing.allocator, s, testing.io);
        consumeHead(&rx, hend);
        try sendAll(s, testing.io, raw_ws);
    }

    // 3. Verify server remains completely healthy on /healthz after all malformed inputs
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
    }
}

test "Challenger Archive-1: LocalObjectStoreServer HTTP backup + restore increments database_epoch and triggers client FORCE_RESYNC" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const store_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/objstore", .{&tmp.sub_path});
    defer testing.allocator.free(store_dir);
    const live_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/live_data", .{&tmp.sub_path});
    defer testing.allocator.free(live_dir);
    const restored_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/restored_data", .{&tmp.sub_path});
    defer testing.allocator.free(restored_dir);

    const obj_srv = try archive.LocalObjectStoreServer.start(testing.allocator, testing.io, store_dir, "127.0.0.1:0");
    const obj_thread = try std.Thread.spawn(.{}, archive.LocalObjectStoreServer.serve, .{obj_srv});
    defer {
        obj_srv.requestStop();
        obj_thread.join();
        obj_srv.destroy();
    }
    const archive_ep = try obj_srv.endpointAlloc(testing.allocator);
    defer testing.allocator.free(archive_ep);

    // Path traversal rejection on LocalObjectStoreServer
    var obj_client = try archive.ObjectStoreClient.initHttp(testing.allocator, testing.io, archive_ep, "zdb-bak");
    defer obj_client.deinit();
    try testing.expectError(error.InvalidPath, obj_client.putObject("../escape", "bad"));

    // Start live server and write pre-backup data
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        live_dir,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();
    const live_rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer live_rt.destroy();

    const pre_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 1 } },
    });
    defer pre_doc.deinit(testing.allocator);
    (try live_rt.partition_engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "pre-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = pre_doc,
    }, null)).deinit(testing.allocator);

    // Client subscribes before backup and captures cursor (epoch=1, rev=1)
    const sub_pre = try live_rt.class_a.subscribe(try Path.parse("/orgs/acme/posts"), .direct_collection, null, null);
    defer sub_pre.deinit(testing.allocator);
    try testing.expect(sub_pre == .ok);
    try testing.expectEqual(@as(u64, 1), sub_pre.ok.cursor.database_epoch);

    // Backup to LocalObjectStoreServer over HTTP
    const bsum = try archive.BackupManager.backupToStore(testing.allocator, &live_rt.lsm, &obj_client, "snap-1");
    defer bsum.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), bsum.database_epoch);

    // Write post-backup record (rev=2) on live DB that will be rolled back by restore
    (try live_rt.partition_engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "post-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_after"),
        .payload = pre_doc,
    }, null)).deinit(testing.allocator);

    // Restore into restored_dir -> database_epoch increments 1 -> 2
    const rsum = try archive.BackupManager.restoreFromStore(testing.allocator, testing.io, &obj_client, "snap-1", restored_dir);
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), rsum.previous_epoch);
    try testing.expectEqual(@as(u64, 2), rsum.new_epoch);

    var rest_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        restored_dir,
        "--allow-anonymous-dev",
    }, null);
    defer rest_cfg.deinit();
    const rest_rt = try ServerRuntime.create(testing.allocator, testing.io, rest_cfg);
    defer rest_rt.destroy();

    try testing.expectEqual(@as(u64, 2), rest_rt.partition_engine.databaseEpoch());
    try testing.expectEqual(@as(u64, 2), try rest_rt.partition_engine.readMetaU64("acme", "database_epoch", 0, null));

    // Pre-backup data intact, post-backup write absent
    const got_p1 = try rest_rt.partition_engine.get(try Path.parse("/orgs/acme/posts/p1/v"), null, null);
    defer got_p1.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 1), got_p1.int64);
    try testing.expectEqual(Value.absent, try rest_rt.partition_engine.get(try Path.parse("/orgs/acme/posts/p_after"), null, null));

    // Client resuming with pre-restore Cursor(epoch=1) receives FORCE_RESYNC (epoch_changed)
    const resync_out = try rest_rt.class_a.subscribe(try Path.parse("/orgs/acme/posts"), .direct_collection, null, sub_pre.ok.cursor);
    defer resync_out.deinit(testing.allocator);
    try testing.expect(resync_out == .resync);
    try testing.expectEqual(ErrorCode.force_resync, resync_out.resync.code);
    try testing.expectEqual(wire.SubscribeResyncReason.epoch_changed, resync_out.resync.reason);

    // Client SyncPullReq over HttpWsServer with old epoch=1 receives ErrorResp(force_resync)
    var rest_srv = try HttpWsServer.bind(rest_rt);
    const rest_port = rest_srv.bound_port;
    const rest_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&rest_srv});
    defer {
        rest_srv.deinit();
        rest_th.join();
    }
    const rest_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(rest_port) };
    const ws = try rest_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer ws.close(testing.io);
    try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    const hend = try readUntilHttpEnd(&rx, testing.allocator, ws, testing.io);
    consumeHead(&rx, hend);

    var sp_payload: std.ArrayList(u8) = .empty;
    defer sp_payload.deinit(testing.allocator);
    try wire.writeBytes(&sp_payload, testing.allocator, "acme");
    try wire.writeU64Le(&sp_payload, testing.allocator, 1); // after_rev
    try sp_payload.append(testing.allocator, 1); // has_epoch=true
    try wire.writeU64Le(&sp_payload, testing.allocator, 1); // stale epoch=1
    const sp_frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 55, sp_payload.items);
    defer testing.allocator.free(sp_frame);
    try sendMaskedWsBinary(ws, testing.io, sp_frame);

    const sp_resp = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
    defer testing.allocator.free(sp_resp);
    const sp_hdr = try wire.FrameHeader.decode(sp_resp);
    try testing.expectEqual(wire.MsgType.error_resp, sp_hdr.msg_type);
    var epos: usize = wire.header_size;
    const er = try wire.decodeErrorResp(sp_resp, &epos, testing.allocator);
    defer er.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.force_resync, er.code);
}

// --- Socket / WS Test Helpers ---

fn sendAll(stream: std.Io.net.Stream, io_inst: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io_inst, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn readAllHttp(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io_inst: std.Io) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [2048]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io_inst, &iov);
        if (n == 0) break;
        try out.appendSlice(allocator, tmp[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

fn readUntilHttpEnd(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io_inst: std.Io) !usize {
    var tmp: [1024]u8 = undefined;
    while (true) {
        if (std.mem.find(u8, buf.items, "\r\n\r\n")) |idx| return idx + 4;
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io_inst, &iov);
        if (n == 0) return error.UnexpectedEof;
        try buf.appendSlice(allocator, tmp[0..n]);
    }
}

fn consumeHead(buf: *std.ArrayList(u8), n: usize) void {
    if (n >= buf.items.len) {
        buf.clearRetainingCapacity();
        return;
    }
    const rem = buf.items.len - n;
    std.mem.copyForwards(u8, buf.items[0..rem], buf.items[n..]);
    buf.items.len = rem;
}

fn sendMaskedWsBinary(stream: std.Io.net.Stream, io_inst: std.Io, payload: []const u8) !void {
    var hdr: [14]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x82;
    if (payload.len < 126) {
        hdr[1] = 0x80 | @as(u8, @intCast(payload.len));
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 0x80 | 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 0x80 | 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }
    const mask = [4]u8{ 0x12, 0x34, 0x56, 0x78 };
    @memcpy(hdr[hlen .. hlen + 4], &mask);
    hlen += 4;
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io_inst, &wbuf);
    try w.interface.writeAll(hdr[0..hlen]);
    for (payload, 0..) |b, i| {
        try w.interface.writeByte(b ^ mask[i & 3]);
    }
    try w.interface.flush();
}

fn readNextWsPayload(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io_inst: std.Io) ![]u8 {
    var tmp: [2048]u8 = undefined;
    while (true) {
        const parsed = server.http_ws.parseWsFrame(buf.items) catch |err| switch (err) {
            error.NeedMoreData => {
                var iov = [_][]u8{&tmp};
                const n = try stream.read(io_inst, &iov);
                if (n == 0) return error.UnexpectedEof;
                try buf.appendSlice(allocator, tmp[0..n]);
                continue;
            },
            else => return err,
        };
        const out = try allocator.dupe(u8, parsed.payload);
        consumeHead(buf, parsed.total_len);
        return out;
    }
}
