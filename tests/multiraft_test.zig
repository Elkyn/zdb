const std = @import("std");
const testing = std.testing;
const core = @import("core");
const zdb_core = core;

const model = core.model;
const codec = core.codec;
const io = core.io;
const io_mod = io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;
const consensus = core.consensus;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const TxSubOp = model.TxSubOp;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;

const Rng = io.Rng;
const NodeId = io.NodeId;
const SimClock = io.SimClock;
const SimStorageIO = io.SimStorageIO;
const SimNetworkIO = io.SimNetworkIO;

const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;
const RaftConfig = consensus.RaftConfig;
const RaftSnapshot = consensus.RaftSnapshot;
const raft_snapshot = consensus.raft_snapshot;
const MultiRaftCluster = consensus.MultiRaftCluster;
const ChildRouteSpec = consensus.ChildRouteSpec;

const ScatterGatherExecutor = query.ScatterGatherExecutor;
const QueryAst = query.QueryAst;
const QueryFilter = query.QueryFilter;
const QueryOrderBy = query.QueryOrderBy;
const CostBudget = query.CostBudget;

const GlobalIndexManager = partition.GlobalIndexManager;
const GlobalInvalidationEvent = partition.GlobalInvalidationEvent;
const PartitionSource = partition.PartitionSource;
const PartitionEngine = partition.PartitionEngine;

fn makeDoc(alloc: std.mem.Allocator, title: []const u8, score: i64, published: bool) !Value {
    return try model.buildCanonicalObject(alloc, &.{
        .{ .key = "published", .value = .{ .boolean = published } },
        .{ .key = "score", .value = .{ .int64 = score } },
        .{ .key = "title", .value = .{ .string = title } },
    });
}

fn makeAggDoc(alloc: std.mem.Allocator, category: []const u8, score: i64) !Value {
    return try model.buildCanonicalObject(alloc, &.{
        .{ .key = "category", .value = .{ .string = category } },
        .{ .key = "score", .value = .{ .int64 = score } },
    });
}

fn defaultRaftCfg() RaftConfig {
    return .{
        .election_timeout_min_ns = 50 * std.time.ns_per_ms,
        .election_timeout_max_ns = 100 * std.time.ns_per_ms,
        .heartbeat_interval_ns = 15 * std.time.ns_per_ms,
    };
}

fn setup3NodeStorages(alloc: std.mem.Allocator, r1: *Rng, r2: *Rng, r3: *Rng) [3]SimStorageIO {
    return .{
        SimStorageIO.init(alloc, r1, .{}),
        SimStorageIO.init(alloc, r2, .{}),
        SimStorageIO.init(alloc, r3, .{}),
    };
}

fn makeAuth(uid: []const u8) AuthContext {
    return .{
        .uid = uid,
        .claims = .{ .object = &.{} },
        .security_version = 0,
        .authenticated = true,
    };
}

fn registerAllowAll(rls: *RlsEngine, pattern: []const u8) !void {
    try rls.registerPolicy(.{
        .pattern = pattern,
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });
}

const CapturedHookEvent = struct {
    target_id: u32,
    partition_id: []u8,
    revision: u64,
    record_path: Path,

    fn deinit(self: *CapturedHookEvent, alloc: std.mem.Allocator) void {
        alloc.free(self.partition_id);
        self.record_path.deinit(alloc);
    }
};

const TestHookCapture = struct {
    events: std.ArrayList(CapturedHookEvent) = .empty,
    alloc: std.mem.Allocator,

    fn deinit(self: *TestHookCapture) void {
        for (self.events.items) |*ev| ev.deinit(self.alloc);
        self.events.deinit(self.alloc);
    }

    fn onInvalidate(ptr: *anyopaque, ev: GlobalInvalidationEvent) void {
        const self: *TestHookCapture = @ptrCast(@alignCast(ptr));
        const pid = self.alloc.dupe(u8, ev.partition_id) catch return;
        errdefer self.alloc.free(pid);
        const rp = ev.record_path.clone(self.alloc) catch {
            self.alloc.free(pid);
            return;
        };
        self.events.append(self.alloc, .{
            .target_id = ev.target_id,
            .partition_id = pid,
            .revision = ev.revision,
            .record_path = rp,
        }) catch {
            self.alloc.free(pid);
            rp.deinit(self.alloc);
        };
    }
};

test "multiraft: PartitionRouter hotspot bucketing, NOT_LEADER redirect, and cross-partition tx rejection" {
    const alloc = std.testing.allocator;
    var clock = SimClock.init(1000);
    var net_rng = Rng.init(100);
    var net = SimNetworkIO.init(alloc, &clock, &net_rng, .{});
    defer net.deinit();

    var r1 = Rng.init(101);
    var r2 = Rng.init(102);
    var r3 = Rng.init(103);

    var storages = setup3NodeStorages(alloc, &r1, &r2, &r3);
    defer for (&storages) |*s| s.deinit();

    var boundaries = try BoundaryRegistry.initDefault(alloc, 4);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try registerAllowAll(&rls, "/orgs/$orgId/messages/$messageId");

    var cluster = MultiRaftCluster.init(alloc, &clock, net.networkIO(), &boundaries, &schemas, &rls);
    defer cluster.deinit();

    _ = try cluster.addNode(1, storages[0].storageIO(), &r1);
    _ = try cluster.addNode(2, storages[1].storageIO(), &r2);
    _ = try cluster.addNode(3, storages[2].storageIO(), &r3);

    const replicas = [_]NodeId{ 1, 2, 3 };
    const cfg = defaultRaftCfg();
    try cluster.createPartitionGroup("acme#b0", "acme#b0", "grp_b0", &replicas, cfg);
    try cluster.createPartitionGroup("acme#b1", "acme#b1", "grp_b1", &replicas, cfg);
    try cluster.createPartitionGroup("acme#b2", "acme#b2", "grp_b2", &replicas, cfg);
    try cluster.createPartitionGroup("acme#b3", "acme#b3", "grp_b3", &replicas, cfg);

    try std.testing.expect(try cluster.waitForAllLeaders(80, 10));

    try cluster.grantMembership("acme#b0", "acme", "alice", "admin");
    try cluster.grantMembership("acme#b1", "acme", "alice", "admin");
    try cluster.grantMembership("acme#b2", "acme", "alice", "admin");
    try cluster.grantMembership("acme#b3", "acme", "alice", "admin");

    const alice = makeAuth("alice");

    // Write 12 messages; verify bucket(id, 4) spreads across multiple distinct bucket partitions.
    var seen_buckets = [4]bool{ false, false, false, false };
    var idx: usize = 0;
    while (idx < 12) : (idx += 1) {
        var id_buf: [16]u8 = undefined;
        const id_str = try std.fmt.bufPrint(&id_buf, "msg_{d}", .{idx});
        const b = model.bucket(id_str, 4);
        seen_buckets[b] = true;

        var path_buf: [64]u8 = undefined;
        const path_str = try std.fmt.bufPrint(&path_buf, "/orgs/acme/messages/{s}", .{id_str});
        var mid_buf: [32]u8 = undefined;
        const mid_str = try std.fmt.bufPrint(&mid_buf, "m_seed_{d}", .{idx});

        var doc = try makeDoc(alloc, id_str, @intCast(idx * 10), true);
        defer doc.deinit(alloc);

        var out = try cluster.mutate(.{
            .client_id = "test-client",
            .mutation_id = mid_str,
            .op = .set,
            .path = try Path.parse(path_str),
            .payload = doc,
        }, alice, 4);
        defer out.deinit(alloc);
        try std.testing.expect(out == .ok);
        try std.testing.expectEqual(ErrorCode.ok, out.ok.status);

        // Verify linearizable read resolves to the routed bucket partition.
        var got = try cluster.linearizableRead(try Path.parse(path_str), alice, 4);
        defer got.deinit(alloc);
        try std.testing.expectEqualStrings(id_str, got.getField("title").string);
    }

    var distinct_count: usize = 0;
    for (seen_buckets) |used| {
        if (used) distinct_count += 1;
    }
    try std.testing.expect(distinct_count >= 3);

    // Inject a stale/wrong leader hint on acme#b0 and verify dynamic NOT_LEADER redirect updates router & succeeds.
    const real_b0_leader = cluster.router.getRoute("acme#b0").?.leader_node_id.?;
    const wrong_node: NodeId = if (real_b0_leader == 1) 2 else 1;
    var hint_sig = try cluster.router.handleNotLeader("acme#b0", wrong_node);
    defer hint_sig.deinit(alloc);

    var b0_id_buf: [16]u8 = undefined;
    var b0_id: []const u8 = "";
    var probe: usize = 0;
    while (probe < 64) : (probe += 1) {
        const cand = try std.fmt.bufPrint(&b0_id_buf, "b0_{d}", .{probe});
        if (model.bucket(cand, 4) == 0) {
            b0_id = cand;
            break;
        }
    }
    try std.testing.expect(b0_id.len > 0);

    var b0_path_buf: [64]u8 = undefined;
    const b0_path = try std.fmt.bufPrint(&b0_path_buf, "/orgs/acme/messages/{s}", .{b0_id});
    var redir_doc = try makeDoc(alloc, "redirected", 99, true);
    defer redir_doc.deinit(alloc);

    const before_redirects = cluster.leader_redirects;
    var redir_out = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_redir",
        .op = .set,
        .path = try Path.parse(b0_path),
        .payload = redir_doc,
    }, alice, 4);
    defer redir_out.deinit(alloc);
    try std.testing.expect(redir_out == .ok);
    try std.testing.expectEqual(ErrorCode.ok, redir_out.ok.status);
    try std.testing.expect(cluster.leader_redirects > before_redirects);
    try std.testing.expectEqual(real_b0_leader, cluster.router.getRoute("acme#b0").?.leader_node_id.?);

    // Cross-partition TX across acme#b0 and acme#b1 must fail with CROSS_PARTITION_TX_NOT_SUPPORTED.
    var b1_id_buf: [16]u8 = undefined;
    var b1_id: []const u8 = "";
    probe = 0;
    while (probe < 64) : (probe += 1) {
        const cand = try std.fmt.bufPrint(&b1_id_buf, "b1_{d}", .{probe});
        if (model.bucket(cand, 4) == 1) {
            b1_id = cand;
            break;
        }
    }
    try std.testing.expect(b1_id.len > 0);
    var b1_path_buf: [64]u8 = undefined;
    const b1_path = try std.fmt.bufPrint(&b1_path_buf, "/orgs/acme/messages/{s}", .{b1_id});

    var tx_doc_a = try makeDoc(alloc, "xa", 1, true);
    defer tx_doc_a.deinit(alloc);
    var tx_doc_b = try makeDoc(alloc, "xb", 2, true);
    defer tx_doc_b.deinit(alloc);

    const ops = [_]TxSubOp{
        .{ .op = .set, .path = try Path.parse(b0_path), .payload = tx_doc_a },
        .{ .op = .set, .path = try Path.parse(b1_path), .payload = tx_doc_b },
    };
    var cross_out = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_cross_tx",
        .op = .tx,
        .path = try Path.parse(b0_path),
        .tx = .{
            .partition_id = "acme#b0",
            .ops = &ops,
        },
    }, alice, 4);
    defer cross_out.deinit(alloc);
    try std.testing.expect(cross_out == .err);
    try std.testing.expectEqual(ErrorCode.cross_partition_tx_not_supported, cross_out.err);
}

test "multiraft: live migration and live split preserve tombstones, generation, and mutation_id idempotency" {
    const alloc = std.testing.allocator;
    var clock = SimClock.init(2000);
    var net_rng = Rng.init(200);
    var net = SimNetworkIO.init(alloc, &clock, &net_rng, .{});
    defer net.deinit();

    var r1 = Rng.init(201);
    var r2 = Rng.init(202);
    var r3 = Rng.init(203);

    var storages = setup3NodeStorages(alloc, &r1, &r2, &r3);
    defer for (&storages) |*s| s.deinit();

    var boundaries = try BoundaryRegistry.initDefault(alloc, 1);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try registerAllowAll(&rls, "/orgs/$orgId/posts/$postId");

    var cluster = MultiRaftCluster.init(alloc, &clock, net.networkIO(), &boundaries, &schemas, &rls);
    defer cluster.deinit();

    _ = try cluster.addNode(1, storages[0].storageIO(), &r1);
    _ = try cluster.addNode(2, storages[1].storageIO(), &r2);
    _ = try cluster.addNode(3, storages[2].storageIO(), &r3);

    const replicas = [_]NodeId{ 1, 2, 3 };
    const cfg = defaultRaftCfg();
    try cluster.createPartitionGroup("acme", "acme", "grp_acme_v1", &replicas, cfg);
    try std.testing.expect(try cluster.waitForAllLeaders(80, 10));
    try cluster.grantMembership("acme", "acme", "alice", "admin");

    const alice = makeAuth("alice");

    // Seed posts in both lexical halves so split distributes records across acme#s0 and acme#s1.
    var post_a = try makeDoc(alloc, "alpha", 10, true);
    defer post_a.deinit(alloc);
    var out_a = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_post_a",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/a_post"),
        .payload = post_a,
    }, alice, 4);
    defer out_a.deinit(alloc);
    try std.testing.expect(out_a == .ok);

    var post_z = try makeDoc(alloc, "zeta", 20, true);
    defer post_z.deinit(alloc);
    var out_z = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_post_z",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/z_post"),
        .payload = post_z,
    }, alice, 4);
    defer out_z.deinit(alloc);
    try std.testing.expect(out_z == .ok);

    // Non-idempotent increment with mutation_id "m_inc" to test idempotency across migration + split.
    var out_inc1 = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_inc",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/z_post/score"),
        .payload = .{ .int64 = 5 },
    }, alice, 4);
    defer out_inc1.deinit(alloc);
    try std.testing.expect(out_inc1 == .ok);

    // Create and delete a post to leave a tombstone with generation >= 1.
    var post_dead = try makeDoc(alloc, "dead", 1, true);
    defer post_dead.deinit(alloc);
    var out_dead_set = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_dead_set",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/m_dead"),
        .payload = post_dead,
    }, alice, 4);
    defer out_dead_set.deinit(alloc);
    try std.testing.expect(out_dead_set == .ok);
    const dead_gen = out_dead_set.ok.generation;

    var out_dead_del = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_dead_del",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/m_dead"),
    }, alice, 4);
    defer out_dead_del.deinit(alloc);
    try std.testing.expect(out_dead_del == .ok);

    // 1) Live migration of "acme" -> "grp_acme_v2"
    var mig = try cluster.migratePartitionGroup("acme", "grp_acme_v2", &replicas, null, true);
    defer mig.deinit(alloc);
    try std.testing.expect(mig.signal == .partition_moved);
    try std.testing.expectEqualStrings("acme", mig.signal.partition_moved.old_partition_id);
    try std.testing.expect(mig.signal.partition_moved.epoch >= 2);
    try std.testing.expect(mig.records_transferred >= 2);
    try std.testing.expect(try cluster.waitForAllLeaders(80, 10));

    // Verify reads & idempotency right after migration.
    var got_a_mig = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/a_post"), alice, 4);
    defer got_a_mig.deinit(alloc);
    try std.testing.expectEqualStrings("alpha", got_a_mig.getField("title").string);

    var out_inc_replay_mig = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_inc",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/z_post/score"),
        .payload = .{ .int64 = 5 },
    }, alice, 4);
    defer out_inc_replay_mig.deinit(alloc);
    try std.testing.expect(out_inc_replay_mig == .ok);
    try std.testing.expectEqual(out_inc1.ok.revision, out_inc_replay_mig.ok.revision);

    // 2) Live split of "acme" -> "acme#s0" (["".."/orgs/acme/posts/n")) and "acme#s1" (["/orgs/acme/posts/n"..))
    const child_a = ChildRouteSpec{
        .partition_id = "acme#s0",
        .group_id = "grp_acme_s0",
        .replica_nodes = &replicas,
    };
    const child_b = ChildRouteSpec{
        .partition_id = "acme#s1",
        .group_id = "grp_acme_s1",
        .replica_nodes = &replicas,
    };

    var sp = try cluster.splitPartitionGroup("acme", child_a, child_b, "/orgs/acme/posts/n", null, true);
    defer sp.deinit(alloc);
    try std.testing.expect(sp.signal == .partition_split);
    try std.testing.expectEqualStrings("acme", sp.signal.partition_split.old_partition_id);
    try std.testing.expectEqualStrings("acme#s0", sp.signal.partition_split.new_partition_ids[0]);
    try std.testing.expectEqualStrings("acme#s1", sp.signal.partition_split.new_partition_ids[1]);
    try std.testing.expect(sp.child_a_records >= 1);
    try std.testing.expect(sp.child_b_records >= 1);
    try std.testing.expect(try cluster.waitForAllLeaders(80, 10));

    try cluster.grantMembership("acme#s0", "acme", "alice", "admin");
    try cluster.grantMembership("acme#s1", "acme", "alice", "admin");

    // Verify committed data survived both migration and split across child partitions.
    var got_a_sp = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/a_post"), alice, 4);
    defer got_a_sp.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 10), got_a_sp.getField("score").int64);

    var got_z_sp = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/z_post"), alice, 4);
    defer got_z_sp.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 25), got_z_sp.getField("score").int64);

    // Replay m_inc again after split: must still be idempotent and score must remain 25.
    var out_inc_replay_sp = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_inc",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/z_post/score"),
        .payload = .{ .int64 = 5 },
    }, alice, 4);
    defer out_inc_replay_sp.deinit(alloc);
    try std.testing.expect(out_inc_replay_sp == .ok);
    try std.testing.expectEqual(out_inc1.ok.revision, out_inc_replay_sp.ok.revision);

    var got_z_after = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/z_post"), alice, 4);
    defer got_z_after.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 25), got_z_after.getField("score").int64);

    // Offline stale patch against deleted m_dead with old generation must NOT resurrect the tombstone.
    var stale_patch = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "title", .value = .{ .string = "zombie" } },
    });
    defer stale_patch.deinit(alloc);

    var out_zombie = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "m_zombie",
        .record_generation = dead_gen,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/m_dead"),
        .payload = stale_patch,
    }, alice, 4);
    defer out_zombie.deinit(alloc);
    try std.testing.expect(out_zombie == .err);
    try std.testing.expect(out_zombie.err == .generation_mismatch or out_zombie.err == .record_deleted);

    // Confirm /orgs/acme/posts/m_dead remains absent/deleted.
    const dead_val = try cluster.linearizableRead(try Path.parse("/orgs/acme/posts/m_dead"), alice, 4);
    defer dead_val.deinit(alloc);
    try std.testing.expectEqual(Value.absent, dead_val);
}

test "multiraft: ScatterGatherExecutor budget, RLS before LIMIT, K-way merge tie-breaker, and PageCursor" {
    const alloc = std.testing.allocator;
    var clock = SimClock.init(3000);
    var net_rng = Rng.init(300);
    var net = SimNetworkIO.init(alloc, &clock, &net_rng, .{});
    defer net.deinit();

    var r1 = Rng.init(301);
    var r2 = Rng.init(302);
    var r3 = Rng.init(303);

    var storages = setup3NodeStorages(alloc, &r1, &r2, &r3);
    defer for (&storages) |*s| s.deinit();

    var boundaries = try BoundaryRegistry.initDefault(alloc, 4);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();

    const idx_fields = [_]IndexField{
        .{ .name = "published", .direction = .asc },
        .{ .name = "score", .direction = .desc },
    };
    try schemas.addIndex(.{
        .id = 1,
        .name = "msg_pub_score",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .composite,
        .fields = &idx_fields,
    });

    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/messages/$messageId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.visible == true",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });

    var cluster = MultiRaftCluster.init(alloc, &clock, net.networkIO(), &boundaries, &schemas, &rls);
    defer cluster.deinit();

    _ = try cluster.addNode(1, storages[0].storageIO(), &r1);
    _ = try cluster.addNode(2, storages[1].storageIO(), &r2);
    _ = try cluster.addNode(3, storages[2].storageIO(), &r3);

    const replicas = [_]NodeId{ 1, 2, 3 };
    const cfg = defaultRaftCfg();
    try cluster.createPartitionGroup("acme#b0", "acme#b0", "grp_sg0", &replicas, cfg);
    try cluster.createPartitionGroup("acme#b1", "acme#b1", "grp_sg1", &replicas, cfg);
    try cluster.createPartitionGroup("acme#b2", "acme#b2", "grp_sg2", &replicas, cfg);
    try cluster.createPartitionGroup("acme#b3", "acme#b3", "grp_sg3", &replicas, cfg);
    try std.testing.expect(try cluster.waitForAllLeaders(80, 10));

    try cluster.grantMembership("acme#b0", "acme", "alice", "admin");
    try cluster.grantMembership("acme#b1", "acme", "alice", "admin");
    try cluster.grantMembership("acme#b2", "acme", "alice", "admin");
    try cluster.grantMembership("acme#b3", "acme", "alice", "admin");

    const alice = makeAuth("alice");

    // Find deterministic IDs landing in buckets 0, 1, 2, 3 so we control exact cross-partition order.
    var bucket_ids: [4][16]u8 = undefined;
    var bucket_lens: [4]usize = .{ 0, 0, 0, 0 };
    var p: usize = 0;
    while (p < 100 and (bucket_lens[0] == 0 or bucket_lens[1] == 0 or bucket_lens[2] == 0 or bucket_lens[3] == 0)) : (p += 1) {
        var tmp: [16]u8 = undefined;
        const s = try std.fmt.bufPrint(&tmp, "m_{d:0>2}", .{p});
        const b = model.bucket(s, 4);
        if (bucket_lens[b] == 0) {
            @memcpy(bucket_ids[b][0..s.len], s);
            bucket_lens[b] = s.len;
        }
    }
    for (bucket_lens) |l| try std.testing.expect(l > 0);

    // Seed:
    // - Top 2 by score (200, 190) are visible=false (must be filtered by RLS before LIMIT!)
    // - Two docs in different buckets tie at score=100 (must sort deterministically by path ASC!)
    // - Remaining two docs have score=80 and score=60 across the other buckets.
    const ItemSpec = struct { id: []const u8, score: i64, visible: bool, mid: []const u8 };
    const items = [_]ItemSpec{
        .{ .id = bucket_ids[0][0..bucket_lens[0]], .score = 200, .visible = false, .mid = "sg_1" },
        .{ .id = bucket_ids[1][0..bucket_lens[1]], .score = 190, .visible = false, .mid = "sg_2" },
        .{ .id = bucket_ids[2][0..bucket_lens[2]], .score = 100, .visible = true, .mid = "sg_3" },
        .{ .id = bucket_ids[3][0..bucket_lens[3]], .score = 100, .visible = true, .mid = "sg_4" },
        .{ .id = "tail_a", .score = 80, .visible = true, .mid = "sg_5" },
        .{ .id = "tail_b", .score = 60, .visible = true, .mid = "sg_6" },
    };

    for (items) |it| {
        var path_buf: [64]u8 = undefined;
        const path_str = try std.fmt.bufPrint(&path_buf, "/orgs/acme/messages/{s}", .{it.id});
        var doc = try model.buildCanonicalObject(alloc, &.{
            .{ .key = "published", .value = .{ .boolean = true } },
            .{ .key = "score", .value = .{ .int64 = it.score } },
            .{ .key = "visible", .value = .{ .boolean = it.visible } },
        });
        defer doc.deinit(alloc);
        var out = try cluster.mutate(.{
            .client_id = "test-client",
            .mutation_id = it.mid,
            .op = .set,
            .path = try Path.parse(path_str),
            .payload = doc,
        }, alice, 4);
        defer out.deinit(alloc);
        try std.testing.expect(out == .ok);
    }

    const filters = [_]QueryFilter{
        .{ .field = "published", .op = .eq, .value = .{ .boolean = true } },
    };
    const orders = [_]QueryOrderBy{
        .{ .field = "score", .direction = .desc },
    };
    const coll_path = try Path.parse("/orgs/acme/messages");
    const ast = QueryAst{
        .collection_path = coll_path,
        .filters = &filters,
        .order_by = &orders,
        .limit = 2,
    };

    // 1) Budget enforcement: max_partitions = 2 < 4 partitions -> TOO_MANY_PARTITIONS.
    var over_budget = try ScatterGatherExecutor.executeCluster(alloc, &cluster, ast, alice, .{
        .max_partitions = 2,
        .max_scan_records = 100,
    });
    defer over_budget.deinit(alloc);
    try std.testing.expect(over_budget == .err);
    try std.testing.expectEqual(ErrorCode.too_many_partitions, over_budget.err.code);

    // 2) Page 1 with limit=2: RLS drops score=200 & 190 BEFORE LIMIT, returning the two score=100 docs sorted by path ASC.
    var page1 = try ScatterGatherExecutor.executeCluster(alloc, &cluster, ast, alice, .{
        .max_partitions = 8,
        .max_scan_records = 200,
    });
    defer page1.deinit(alloc);
    try std.testing.expect(page1 == .ok);
    try std.testing.expectEqual(query.ExecutionMode.parallel_range_scan_merge, page1.ok.explain.execution);
    try std.testing.expectEqual(@as(usize, 4), page1.ok.explain.partitions_scanned);
    try std.testing.expectEqual(@as(usize, 4), page1.ok.sync_cursor.partition_cursors.len);
    try std.testing.expectEqual(@as(usize, 2), page1.ok.items.len);

    const b2_id = bucket_ids[2][0..bucket_lens[2]];
    const b3_id = bucket_ids[3][0..bucket_lens[3]];
    const first_expected_id = if (std.mem.order(u8, b2_id, b3_id) == .lt) b2_id else b3_id;
    const second_expected_id = if (std.mem.order(u8, b2_id, b3_id) == .lt) b3_id else b2_id;
    var exp1_buf: [64]u8 = undefined;
    var exp2_buf: [64]u8 = undefined;
    const exp1_path = try std.fmt.bufPrint(&exp1_buf, "/orgs/acme/messages/{s}", .{first_expected_id});
    const exp2_path = try std.fmt.bufPrint(&exp2_buf, "/orgs/acme/messages/{s}", .{second_expected_id});

    try std.testing.expectEqual(@as(i64, 100), page1.ok.items[0].payload.getField("score").int64);
    try std.testing.expectEqual(@as(i64, 100), page1.ok.items[1].payload.getField("score").int64);
    try std.testing.expectEqualStrings(exp1_path, page1.ok.items[0].path.bytes);
    try std.testing.expectEqualStrings(exp2_path, page1.ok.items[1].path.bytes);
    try std.testing.expect(page1.ok.next_page_cursor != null);

    // 3) Page 2 using PageCursor: returns score=80 then score=60 across partitions.
    const ast_p2 = QueryAst{
        .collection_path = coll_path,
        .filters = &filters,
        .order_by = &orders,
        .limit = 2,
        .page_cursor = page1.ok.next_page_cursor,
    };
    var page2 = try ScatterGatherExecutor.executeCluster(alloc, &cluster, ast_p2, alice, .{
        .max_partitions = 8,
        .max_scan_records = 200,
    });
    defer page2.deinit(alloc);
    try std.testing.expect(page2 == .ok);
    try std.testing.expectEqual(@as(usize, 2), page2.ok.items.len);
    try std.testing.expectEqualStrings("/orgs/acme/messages/tail_a", page2.ok.items[0].path.bytes);
    try std.testing.expectEqualStrings("/orgs/acme/messages/tail_b", page2.ok.items[1].path.bytes);
    try std.testing.expectEqual(@as(i64, 80), page2.ok.items[0].payload.getField("score").int64);
    try std.testing.expectEqual(@as(i64, 60), page2.ok.items[1].payload.getField("score").int64);
}

test "multiraft: GlobalIndexManager async secondary index, incremental aggregations, lag convergence, and Class C hook" {
    const alloc = std.testing.allocator;
    var clock = SimClock.init(4000);
    var net_rng = Rng.init(400);
    var net = SimNetworkIO.init(alloc, &clock, &net_rng, .{});
    defer net.deinit();

    var r1 = Rng.init(401);
    var r2 = Rng.init(402);
    var r3 = Rng.init(403);

    var storages = setup3NodeStorages(alloc, &r1, &r2, &r3);
    defer for (&storages) |*s| s.deinit();

    var boundaries = try BoundaryRegistry.initDefault(alloc, 1);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try registerAllowAll(&rls, "/orgs/$orgId/posts/$postId");

    var cluster = MultiRaftCluster.init(alloc, &clock, net.networkIO(), &boundaries, &schemas, &rls);
    defer cluster.deinit();

    _ = try cluster.addNode(1, storages[0].storageIO(), &r1);
    _ = try cluster.addNode(2, storages[1].storageIO(), &r2);
    _ = try cluster.addNode(3, storages[2].storageIO(), &r3);

    const replicas = [_]NodeId{ 1, 2, 3 };
    const cfg = defaultRaftCfg();
    try cluster.createPartitionGroup("acme", "acme", "grp_gi_acme", &replicas, cfg);
    try cluster.createPartitionGroup("beta", "beta", "grp_gi_beta", &replicas, cfg);
    try std.testing.expect(try cluster.waitForAllLeaders(80, 10));

    try cluster.grantMembership("acme", "acme", "alice", "admin");
    try cluster.grantMembership("beta", "beta", "bob", "admin");

    const alice = makeAuth("alice");
    const bob = makeAuth("bob");

    var gim = GlobalIndexManager.init(alloc);
    defer gim.deinit();

    const g_fields = [_]IndexField{
        .{ .name = "category", .direction = .asc },
        .{ .name = "score", .direction = .desc },
    };
    try gim.addGlobalIndex(.{
        .id = 1,
        .name = "global_posts_cat_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .fields = &g_fields,
    });
    try gim.addGlobalAggregation(.{
        .id = 10,
        .name = "posts_count_by_cat",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .count,
        .field = null,
        .group_by_field = "category",
    });
    try gim.addGlobalAggregation(.{
        .id = 11,
        .name = "posts_score_sum_all",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .sum,
        .field = "score",
        .group_by_field = null,
    });

    var hook_cap = TestHookCapture{ .alloc = alloc };
    defer hook_cap.deinit();
    try gim.addInvalidationHook(.{
        .ptr = &hook_cap,
        .onInvalidate = TestHookCapture.onInvalidate,
    });

    // Write 3 posts across two independent org partitions.
    var d1 = try makeAggDoc(alloc, "news", 10);
    defer d1.deinit(alloc);
    var m1 = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "gi_1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = d1,
    }, alice, 4);
    defer m1.deinit(alloc);
    try std.testing.expect(m1 == .ok);

    var d2 = try makeAggDoc(alloc, "news", 40);
    defer d2.deinit(alloc);
    var m2 = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "gi_2",
        .op = .set,
        .path = try Path.parse("/orgs/beta/posts/p2"),
        .payload = d2,
    }, bob, 4);
    defer m2.deinit(alloc);
    try std.testing.expect(m2 == .ok);

    var d3 = try makeAggDoc(alloc, "tech", 25);
    defer d3.deinit(alloc);
    var m3 = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "gi_3",
        .op = .set,
        .path = try Path.parse("/orgs/beta/posts/p3"),
        .payload = d3,
    }, bob, 4);
    defer m3.deinit(alloc);
    try std.testing.expect(m3 == .ok);

    const acme_leader = cluster.findGroupLeader("grp_gi_acme").?;
    const beta_leader = cluster.findGroupLeader("grp_gi_beta").?;

    try gim.observeRevision("acme", m1.ok.revision);
    try gim.observeRevision("beta", m3.ok.revision);
    try std.testing.expect(gim.totalLagRevisions() > 0);

    const sources = [_]PartitionSource{
        .{ .partition_id = "acme", .storage_partition_id = "acme", .engine = &acme_leader.pe },
        .{ .partition_id = "beta", .storage_partition_id = "beta", .engine = &beta_leader.pe },
    };

    const step1 = try gim.stepAll(&sources, 100);
    try std.testing.expect(step1.events_processed >= 3);
    try std.testing.expectEqual(@as(u64, 0), gim.totalLagRevisions());
    try std.testing.expectEqual(@as(u64, 0), gim.lagRevisions("acme"));
    try std.testing.expectEqual(@as(u64, 0), gim.lagRevisions("beta"));

    // Verify global secondary index query for category == "news" ordered by score DESC.
    const news_prefix = [_]Value{.{ .string = "news" }};
    const hits = try gim.queryGlobalIndex(alloc, 1, &news_prefix, 10);
    defer {
        for (hits) |*h| h.deinit(alloc);
        alloc.free(hits);
    }
    try std.testing.expectEqual(@as(usize, 2), hits.len);
    try std.testing.expectEqualStrings("/orgs/beta/posts/p2", hits[0].path.bytes);
    try std.testing.expectEqualStrings("/orgs/acme/posts/p1", hits[1].path.bytes);

    // Verify incremental aggregations and Class C invalidation hook emission.
    try std.testing.expectEqual(@as(i64, 2), gim.readAggregate(10, "news").count);
    try std.testing.expectEqual(@as(i64, 1), gim.readAggregate(10, "tech").count);
    try std.testing.expectEqual(@as(i64, 75), gim.readAggregate(11, null).sum_int);
    try std.testing.expect(hook_cap.events.items.len > 0);

    // Update p1 score (10 -> 15) and delete p3 (25), then step again to verify incremental adjustments.
    var d1_upd = try makeAggDoc(alloc, "news", 15);
    defer d1_upd.deinit(alloc);
    var m4 = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "gi_4",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = d1_upd,
    }, alice, 4);
    defer m4.deinit(alloc);
    try std.testing.expect(m4 == .ok);

    var m5 = try cluster.mutate(.{
        .client_id = "test-client",
        .mutation_id = "gi_5",
        .op = .delete,
        .path = try Path.parse("/orgs/beta/posts/p3"),
    }, bob, 4);
    defer m5.deinit(alloc);
    try std.testing.expect(m5 == .ok);

    _ = try gim.stepAll(&sources, 100);
    try std.testing.expectEqual(@as(u64, 0), gim.totalLagRevisions());
    try std.testing.expectEqual(@as(i64, 2), gim.readAggregate(10, "news").count);
    try std.testing.expectEqual(@as(i64, 0), gim.readAggregate(10, "tech").count);
    try std.testing.expectEqual(@as(i64, 55), gim.readAggregate(11, null).sum_int);
}

test "multiraft: 16-seed asymmetric partition, live migration and split, idempotency, tombstones, and ScatterGather K-way merge" {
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

test "multiraft: scoped InstallSnapshot never clobbers other groups and commits atomically with HardState" {
    var rng = io_mod.Rng.init(44);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "mr_snap_db", .{});
    defer lsm.close();
    var bounds = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer bounds.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &bounds, &schemas, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    // Find two org IDs that deterministically map to shard 0 and shard 1 under fnv1a64(pid) % 2
    var org_g0: []const u8 = "";
    var org_g1: []const u8 = "";
    const cands = [_][]const u8{ "org0", "org1", "org2", "org3", "org4", "org5", "acme", "beta" };
    for (cands) |c| {
        if (model.fnv1a64(c) % 2 == 0 and org_g0.len == 0) org_g0 = c;
        if (model.fnv1a64(c) % 2 == 1 and org_g1.len == 0) org_g1 = c;
    }
    try testing.expect(org_g0.len > 0 and org_g1.len > 0);

    const p0_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p0", .{org_g0});
    defer testing.allocator.free(p0_str);
    const p1_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p1", .{org_g1});
    defer testing.allocator.free(p1_str);
    const p1_new_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p1_newer", .{org_g1});
    defer testing.allocator.free(p1_new_str);

    const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
    defer doc.deinit(testing.allocator);

    const o0 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m0", .op = .set, .path = try Path.parse(p0_str), .payload = doc }, null);
    defer o0.deinit(testing.allocator);
    const o1 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse(p1_str), .payload = doc }, null);
    defer o1.deinit(testing.allocator);

    // Capture scoped snapshot for Group 0 ONLY
    const snap_g0 = try raft_snapshot.captureSnapshotScoped(testing.allocator, &pe, &ms, 10, 2, 0, 2);
    defer snap_g0.deinit(testing.allocator);

    // Advance Group 1 with a NEW committed write AFTER Group 0 snapshot was captured
    const o1_new = try pe.mutate(.{ .client_id = "c", .mutation_id = "m1_new", .op = .set, .path = try Path.parse(p1_new_str), .payload = doc }, null);
    defer o1_new.deinit(testing.allocator);
    try testing.expect(o1_new == .ok);

    // Atomically install Group 0 snapshot + RaftLog compaction in ONE single LSM sequence number
    var g0_log = try consensus.RaftLog.open(testing.allocator, &lsm, "__raft_g0__", true);
    defer g0_log.deinit();
    const seq_before = lsm.next_seq;
    try raft_snapshot.installSnapshotScopedAtomic(
        testing.allocator,
        &pe,
        &rls,
        &ms,
        &tracker,
        &bounds,
        &g0_log,
        &snap_g0,
        true,
        0,
        2,
    );
    // Atomic single WriteBatch committed BOTH data & HardState/applied_index!
    try testing.expectEqual(seq_before + 1, lsm.next_seq);
    try testing.expectEqual(@as(u64, 10), g0_log.snapshotIndex());
    try testing.expectEqual(@as(u64, 10), g0_log.appliedIndex());

    // Group 1's newer committed write MUST STILL BE PRESENT AND UNTOUCHED!
    const got_g1 = try pe.get(try Path.parse(p1_new_str), null, null);
    defer got_g1.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 1), got_g1.getField("v").int64);
}
