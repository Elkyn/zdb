const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const consensus = @import("../consensus/mod.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const Rng = io_mod.Rng;
const SimClock = io_mod.SimClock;
const SimStorageIO = io_mod.SimStorageIO;
const SimNetworkIO = io_mod.SimNetworkIO;
const NodeId = io_mod.NodeId;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MultiRaftCluster = consensus.MultiRaftCluster;
const ChildRouteSpec = consensus.ChildRouteSpec;
const PartitionSource = partition.PartitionSource;
const GlobalIndexManager = partition.GlobalIndexManager;
const ScatterGatherExecutor = query.ScatterGatherExecutor;
const ExecutionMode = query.ExecutionMode;
const QueryAst = query.QueryAst;
const Cursor = codec.wire_codec.Cursor;

pub const default_num_seeds: usize = 128;

const ExpectedDoc = struct {
    path: []u8,
    score: i64,
    visible: bool,
    deleted: bool,
    generation: u64,
    mutation_id: []u8,
    client_id: []u8,
    revision: u64,

    fn deinit(self: ExpectedDoc, allocator: Allocator) void {
        allocator.free(self.path);
        allocator.free(self.mutation_id);
        allocator.free(self.client_id);
    }
};

fn runSingleSeed(allocator: Allocator, seed: u64) !void {
    var rng = Rng.init(seed);
    var clock = SimClock.init(1_700_000_000_000_000_000);
    var sim_net = SimNetworkIO.init(allocator, &clock, &rng, .{
        .min_latency_ns = 500_000,
        .max_latency_ns = 2_000_000,
        .drop_prob_ppm = if (seed % 4 == 0) 15_000 else 0,
        .dup_prob_ppm = if (seed % 3 == 0) 10_000 else 0,
        .reorder_prob_ppm = if (seed % 5 == 0) 10_000 else 0,
    });
    defer sim_net.deinit();

    const num_buckets: u32 = 3;
    var boundaries = try model.BoundaryRegistry.initDefault(allocator, num_buckets);
    defer boundaries.deinit();

    var schemas = model.SchemaRegistry.init(allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "msg_score_desc",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    try schemas.addIndex(.{
        .id = 2,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rls = RlsEngine.init(allocator);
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
        .can_list = "isMember($orgId) && record.visible == true",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });

    var sim_storages: [3]SimStorageIO = undefined;
    var node_rngs: [3]Rng = undefined;
    for (0..3) |i| {
        node_rngs[i] = Rng.init(seed *% 31 +% i +% 1);
        sim_storages[i] = SimStorageIO.init(allocator, &node_rngs[i], .{
            .reorder_before_fsync = true,
        });
    }
    defer for (&sim_storages) |*s| s.deinit();

    var cluster = MultiRaftCluster.init(
        allocator,
        &clock,
        sim_net.networkIO(),
        &boundaries,
        &schemas,
        &rls,
    );
    cluster.step_ms = 15;
    defer cluster.deinit();

    for (0..3) |i| {
        _ = try cluster.addNode(@intCast(i + 1), sim_storages[i].storageIO(), &node_rngs[i]);
    }

    const reps = [_]NodeId{ 1, 2, 3 };
    const fast_raft_cfg = consensus.RaftConfig{
        .election_timeout_min_ns = 60 * std.time.ns_per_ms,
        .election_timeout_max_ns = 120 * std.time.ns_per_ms,
        .heartbeat_interval_ns = 25 * std.time.ns_per_ms,
        .auto_compact_threshold = 0,
        .sync_writes = true,
    };
    try cluster.createPartitionGroup("acme", "acme", "grp_acme", &reps, fast_raft_cfg);
    for (0..num_buckets) |b| {
        const pid = try std.fmt.allocPrint(allocator, "acme#b{d}", .{b});
        defer allocator.free(pid);
        const gid = try std.fmt.allocPrint(allocator, "grp_acme_b{d}", .{b});
        defer allocator.free(gid);
        try cluster.createPartitionGroup(pid, pid, gid, &reps, fast_raft_cfg);
    }

    try std.testing.expect(try cluster.waitForAllLeaders(80, 15));

    // Seed initial membership deterministically on all replicas of each group
    {
        var git = cluster.router.routes.valueIterator();
        while (git.next()) |rp| {
            for (reps) |nid| {
                const node = cluster.getNode(nid).?;
                const grp = node.getGroup(rp.*.group_id).?;
                _ = try grp.ms.grantMembership("acme", "alice", "editor");
                const drained = try grp.ms.drainEvents(allocator);
                for (drained) |ev| ev.deinit(allocator);
                allocator.free(drained);
            }
        }
    }

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = 2,
        .authenticated = true,
    };

    var gi = GlobalIndexManager.init(allocator);
    defer gi.deinit();
    try gi.addGlobalIndex(.{
        .id = 1,
        .name = "global_msg_score_desc",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .fields = &.{.{ .name = "score", .direction = .desc }},
    });
    try gi.addGlobalAggregation(.{
        .id = 2,
        .name = "global_msg_count",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .count,
    });
    try gi.addGlobalAggregation(.{
        .id = 3,
        .name = "global_msg_score_sum",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .sum,
        .field = "score",
    });

    var expected_msgs: std.StringHashMapUnmanaged(ExpectedDoc) = .empty;
    defer {
        var it = expected_msgs.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        expected_msgs.deinit(allocator);
    }

    var expected_posts: std.StringHashMapUnmanaged(ExpectedDoc) = .empty;
    defer {
        var it = expected_posts.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        expected_posts.deinit(allocator);
    }

    var bucket_counts: [3]usize = @splat(0);
    var mut_seq: usize = 0;

    // 1. Hotspot bucketed writes across N=3 Raft groups (6 messages -> balanced across buckets)
    for (0..6) |i| {
        const msg_id = try std.fmt.allocPrint(allocator, "m_{d}_{d}", .{ seed, i });
        defer allocator.free(msg_id);
        const path_s = try std.fmt.allocPrint(allocator, "/orgs/acme/messages/{s}", .{msg_id});
        defer allocator.free(path_s);
        const b = model.bucket(msg_id, num_buckets);
        bucket_counts[b] += 1;

        mut_seq += 1;
        const mid = try std.fmt.allocPrint(allocator, "mut-{d}", .{mut_seq});
        defer allocator.free(mid);
        const score = rng.intRange(i64, 1, 500);
        const visible = (rng.nextU64() % 4 != 0); // ~75% visible to Alice RLS

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = score } },
            .{ .key = "visible", .value = .{ .boolean = visible } },
        });
        defer doc.deinit(allocator);

        const out = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = doc,
        }, alice, 10);
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);

        try expected_msgs.put(allocator, try allocator.dupe(u8, path_s), .{
            .path = try allocator.dupe(u8, path_s),
            .score = score,
            .visible = visible,
            .deleted = false,
            .generation = out.ok.generation,
            .mutation_id = try allocator.dupe(u8, mid),
            .client_id = try allocator.dupe(u8, "alice"),
            .revision = out.ok.revision,
        });
    }

    // Verify FNV-1a bucketing distributed across multiple groups
    var used_buckets: usize = 0;
    for (bucket_counts) |c| {
        if (c > 0) used_buckets += 1;
    }
    try std.testing.expect(used_buckets >= 2);

    // 2. Seed posts in `acme` (including one deleted tombstone to verify generation preservation on split/migration!)
    for (0..4) |i| {
        const path_s = try std.fmt.allocPrint(allocator, "/orgs/acme/posts/p_{d}", .{i});
        defer allocator.free(path_s);
        mut_seq += 1;
        const mid = try std.fmt.allocPrint(allocator, "pm-{d}", .{mut_seq});
        defer allocator.free(mid);
        const score = rng.intRange(i64, 1, 500);
        const visible = (i % 3 != 0);

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = score } },
            .{ .key = "visible", .value = .{ .boolean = visible } },
        });
        defer doc.deinit(allocator);

        const out = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = doc,
        }, alice, 10);
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);

        try expected_posts.put(allocator, try allocator.dupe(u8, path_s), .{
            .path = try allocator.dupe(u8, path_s),
            .score = score,
            .visible = visible,
            .deleted = false,
            .generation = out.ok.generation,
            .mutation_id = try allocator.dupe(u8, mid),
            .client_id = try allocator.dupe(u8, "alice"),
            .revision = out.ok.revision,
        });
    }

    // Delete post p_0 -> tombstone generation=1
    {
        mut_seq += 1;
        const mid = try std.fmt.allocPrint(allocator, "pm-del-{d}", .{mut_seq});
        defer allocator.free(mid);
        const del_out = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .record_generation = 1,
            .op = .delete,
            .path = try Path.parse("/orgs/acme/posts/p_0"),
        }, alice, 10);
        defer del_out.deinit(allocator);
        try std.testing.expect(del_out == .ok);
        if (expected_posts.getPtr("/orgs/acme/posts/p_0")) |ep| {
            ep.deleted = true;
            ep.revision = del_out.ok.revision;
        }
    }

    // 3. Inject network partition + leader failover across Raft groups concurrently!
    const victim_node: NodeId = @intCast((seed % 3) + 1);
    try sim_net.isolateNode(victim_node, &reps, true);
    if (cluster.findGroupLeader("grp_acme")) |gl| {
        if (gl.raft.node_id == victim_node) gl.raft.stepDown();
    }
    try cluster.stepTicks(15, 15);
    try std.testing.expect(try cluster.waitForAllLeaders(100, 15));

    // Write under partial partition (majority quorum 2/3 still commits!)
    {
        const path_s = "/orgs/acme/posts/p_during_part";
        mut_seq += 1;
        const mid = try std.fmt.allocPrint(allocator, "pm-part-{d}", .{mut_seq});
        defer allocator.free(mid);
        const score = rng.intRange(i64, 10, 400);
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = score } },
            .{ .key = "visible", .value = .{ .boolean = true } },
        });
        defer doc.deinit(allocator);
        const out = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = doc,
        }, alice, 10);
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);
        try expected_posts.put(allocator, try allocator.dupe(u8, path_s), .{
            .path = try allocator.dupe(u8, path_s),
            .score = score,
            .visible = true,
            .deleted = false,
            .generation = out.ok.generation,
            .mutation_id = try allocator.dupe(u8, mid),
            .client_id = try allocator.dupe(u8, "alice"),
            .revision = out.ok.revision,
        });
    }

    // Heal node isolation (KEEP packet drops/dups/reordering active across migration, split & post-split!)
    sim_net.healAll();
    try cluster.stepTicks(10, 15);
    try std.testing.expect(try cluster.waitForAllLeaders(150, 15));

    // 4. Live migration & split mid-workload (alternating + combined across seeds)
    const cur_before_mig = Cursor{
        .database_epoch = 1,
        .partition_id = "acme",
        .revision = 1,
        .query_hash = 77,
        .security_version = 2,
        .partition_cursors = &.{.{ .partition_id = "acme", .revision = 1 }},
    };
    const do_mig = (seed % 4 == 0) or (seed % 4 == 2);
    const do_split = (seed % 4 == 1) or (seed % 4 == 2);

    if (do_mig) {
        const mig = try cluster.migratePartitionGroup("acme", "grp_acme_mig", &reps, cur_before_mig, true);
        defer mig.deinit(allocator);
        try std.testing.expect(mig.signal == .partition_moved);
    }

    if (do_split) {
        const sp = try cluster.splitPartitionGroup(
            "acme",
            .{ .partition_id = "acme#s0", .group_id = "grp_acme_s0", .replica_nodes = &reps },
            .{ .partition_id = "acme#s1", .group_id = "grp_acme_s1", .replica_nodes = &reps },
            null,
            cur_before_mig,
            true,
        );
        defer sp.deinit(allocator);
        try std.testing.expect(sp.signal == .partition_split);
        try std.testing.expectEqual(@as(usize, 2), sp.signal.partition_split.partition_cursors.len);
    }

    // 5. Abrupt node crash + restart during Multi-Raft DST (with network faults still active!)
    {
        const crash_idx: usize = @intCast((seed + 1) % 3);
        const crash_nid: NodeId = @intCast(crash_idx + 1);
        cluster.crashNode(crash_nid);
        try sim_storages[crash_idx].crash();
        try cluster.stepTicks(10, 15);
        try std.testing.expect(try cluster.waitForAllLeaders(150, 15));

        // Commit a write with 1 node crashed (2/3 majority quorum continues!)
        const crash_path = "/orgs/acme/posts/p_while_crashed";
        mut_seq += 1;
        const cmid = try std.fmt.allocPrint(allocator, "pm-crash-{d}", .{mut_seq});
        defer allocator.free(cmid);
        const cdoc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 333 } },
            .{ .key = "visible", .value = .{ .boolean = true } },
        });
        defer cdoc.deinit(allocator);
        const cout = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = cmid,
            .op = .set,
            .path = try Path.parse(crash_path),
            .payload = cdoc,
        }, alice, 10);
        defer cout.deinit(allocator);
        try std.testing.expect(cout == .ok);
        try expected_posts.put(allocator, try allocator.dupe(u8, crash_path), .{
            .path = try allocator.dupe(u8, crash_path),
            .score = 333,
            .visible = true,
            .deleted = false,
            .generation = cout.ok.generation,
            .mutation_id = try allocator.dupe(u8, cmid),
            .client_id = try allocator.dupe(u8, "alice"),
            .revision = cout.ok.revision,
        });

        // Restart crashed node and let it recover from WAL/SSTables & catch up via Raft
        const restarted = try cluster.reopenNode(crash_nid, sim_storages[crash_idx].storageIO(), &node_rngs[crash_idx], fast_raft_cfg);
        var git = restarted.groups.valueIterator();
        while (git.next()) |gp| {
            _ = try gp.*.ms.grantMembership("acme", "alice", "editor");
            const drained = try gp.*.ms.drainEvents(allocator);
            for (drained) |ev| ev.deinit(allocator);
            allocator.free(drained);
        }
        try cluster.stepTicks(35, 15);
        try std.testing.expect(try cluster.waitForAllLeaders(150, 15));
    }

    // Verify post-split tombstone generation=1 on p_0 rejects stale patch & idempotency replays pre-split mutation!
    {
        const patch_doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 999 } },
        });
        defer patch_doc.deinit(allocator);
        const ghost = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "ghost-after-split",
            .record_generation = 1,
            .op = .patch,
            .path = try Path.parse("/orgs/acme/posts/p_0"),
            .payload = patch_doc,
        }, alice, 8);
        defer ghost.deinit(allocator);
        try std.testing.expectEqual(ErrorCode.record_deleted, ghost.err);

        const ep1 = expected_posts.get("/orgs/acme/posts/p_1").?;
        const orig_p1_doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = ep1.score } },
            .{ .key = "visible", .value = .{ .boolean = ep1.visible } },
        });
        defer orig_p1_doc.deinit(allocator);
        const replay = try cluster.mutate(.{
            .client_id = ep1.client_id,
            .mutation_id = ep1.mutation_id,
            .op = .set,
            .path = try Path.parse(ep1.path),
            .payload = orig_p1_doc,
        }, alice, 8);
        defer replay.deinit(allocator);
        try std.testing.expect(replay == .ok);
        try std.testing.expectEqual(ep1.revision, replay.ok.revision);
    }

    // Write a new post after split and verify cross-partition TX rejection across split children / buckets
    {
        const post_split_path = "/orgs/acme/posts/p_after_split";
        mut_seq += 1;
        const mid = try std.fmt.allocPrint(allocator, "pm-post-{d}", .{mut_seq});
        defer allocator.free(mid);
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 450 } },
            .{ .key = "visible", .value = .{ .boolean = true } },
        });
        defer doc.deinit(allocator);
        const out = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(post_split_path),
            .payload = doc,
        }, alice, 8);
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);
        try expected_posts.put(allocator, try allocator.dupe(u8, post_split_path), .{
            .path = try allocator.dupe(u8, post_split_path),
            .score = 450,
            .visible = true,
            .deleted = false,
            .generation = out.ok.generation,
            .mutation_id = try allocator.dupe(u8, mid),
            .client_id = try allocator.dupe(u8, "alice"),
            .revision = out.ok.revision,
        });

        // Cross-partition TX across acme & bucketed message partition rejected
        const xtx = try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = "xtx-1",
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p_1/score"), .payload = .{ .int64 = 1 } },
                    .{ .op = .set, .path = try Path.parse("/orgs/acme/messages/m_other/score"), .payload = .{ .int64 = 2 } },
                },
            },
        }, alice, 4);
        defer xtx.deinit(allocator);
        try std.testing.expectEqual(ErrorCode.cross_partition_tx_not_supported, xtx.err);
    }

    // 6. Verify every committed post via linearizableRead after migration + split
    {
        var pit = expected_posts.valueIterator();
        while (pit.next()) |ep| {
            const val = try cluster.linearizableRead(try Path.parse(ep.path), alice, 8);
            defer val.deinit(allocator);
            if (ep.deleted) {
                try std.testing.expectEqual(Value.absent, val);
            } else {
                try std.testing.expect(val == .object);
                try std.testing.expectEqual(ep.score, val.getField("score").int64);
            }
        }
    }

    // 7. Bounded Scatter-Gather + K-way Merge-Sort vs Reference Sorted Order + RLS before LIMIT + TOO_MANY_PARTITIONS
    {
        const q_msgs = QueryAst{
            .collection_path = try Path.parse("/orgs/acme/messages"),
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 3,
        };
        const too_many = try ScatterGatherExecutor.executeCluster(allocator, &cluster, q_msgs, alice, .{ .max_partitions = 2 });
        defer too_many.deinit(allocator);
        try std.testing.expect(too_many == .err);
        try std.testing.expectEqual(ErrorCode.too_many_partitions, too_many.err.code);

        // Reference sorted visible messages
        var ref_list: std.ArrayList(ExpectedDoc) = .empty;
        defer ref_list.deinit(allocator);
        var mit = expected_msgs.valueIterator();
        while (mit.next()) |em| {
            if (!em.deleted and em.visible) {
                try ref_list.append(allocator, em.*);
            }
        }
        std.mem.sort(ExpectedDoc, ref_list.items, {}, struct {
            fn lessThan(_: void, a: ExpectedDoc, b: ExpectedDoc) bool {
                if (a.score != b.score) return a.score > b.score;
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);

        const sg_res = try ScatterGatherExecutor.executeCluster(allocator, &cluster, q_msgs, alice, .{ .max_partitions = 8 });
        defer sg_res.deinit(allocator);
        try std.testing.expect(sg_res == .ok);
        try std.testing.expectEqual(ExecutionMode.parallel_range_scan_merge, sg_res.ok.explain.execution);
        try std.testing.expectEqual(@as(usize, 3), sg_res.ok.explain.partitions_scanned);

        const exp_len = @min(@as(usize, 3), ref_list.items.len);
        try std.testing.expectEqual(exp_len, sg_res.ok.items.len);
        for (0..exp_len) |i| {
            try std.testing.expectEqualStrings(ref_list.items[i].path, sg_res.ok.items[i].path.bytes);
            try std.testing.expectEqual(ref_list.items[i].score, sg_res.ok.items[i].payload.getField("score").int64);
        }

        // Also scatter-gather across posts (1 or 2 partitions depending on split)
        const q_posts = QueryAst{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 10,
        };
        const sg_posts = try ScatterGatherExecutor.executeCluster(allocator, &cluster, q_posts, alice, .{ .max_partitions = 4 });
        defer sg_posts.deinit(allocator);
        try std.testing.expect(sg_posts == .ok);
        const exp_parts: usize = if (do_split) 2 else 1;
        try std.testing.expectEqual(exp_parts, sg_posts.ok.explain.partitions_scanned);
    }

    // 8. Async Global Secondary Index & Aggregation catches up to lag_revisions == 0
    {
        var sources: [3]PartitionSource = undefined;
        var expected_total_sum: i64 = 0;
        var expected_total_count: i64 = 0;
        for (0..num_buckets) |b| {
            const pid = try std.fmt.allocPrint(allocator, "acme#b{d}", .{b});
            defer allocator.free(pid);
            const r = cluster.router.getRoute(pid).?;
            const leader = cluster.findGroupLeader(r.group_id).?;
            sources[b] = .{
                .partition_id = leader.partition_id,
                .storage_partition_id = leader.storage_partition_id,
                .engine = &leader.pe,
            };
            const cur_rev = try leader.pe.currentRevision(leader.storage_partition_id, null);
            try gi.observeRevision(leader.partition_id, cur_rev);
        }

        var mit = expected_msgs.valueIterator();
        while (mit.next()) |em| {
            if (!em.deleted) {
                expected_total_count += 1;
                expected_total_sum += em.score;
            }
        }

        try std.testing.expect(gi.totalLagRevisions() > 0);
        _ = try gi.stepAll(&sources, 100);
        try std.testing.expectEqual(@as(u64, 0), gi.totalLagRevisions());
        try std.testing.expectEqual(expected_total_count, gi.readAggregate(2, null).count);
        try std.testing.expectEqual(expected_total_sum, gi.readAggregate(3, null).sum_int);
    }
}

test "MultiRaft DST 128 seeds: hotspot bucketing, partitions/failover, split/migration, scatter-gather K-way merge, and async global index" {
    const testing = std.testing;
    for (0..default_num_seeds) |s| {
        const seed: u64 = 0x5A4442_0500 + s;
        if (s < 8) {
            runSingleSeed(testing.allocator, seed) catch |err| {
                std.debug.print("\n[MultiRaft DST FAILED] seed={d} err={s}\n", .{ seed, @errorName(err) });
                return err;
            };
        } else {
            var seed_safe = std.heap.SafeAllocator.init(std.heap.page_allocator, .{
                .stack_trace_frames = 0,
                .check_write_after_free = false,
            });
            errdefer _ = seed_safe.deinit();
            runSingleSeed(seed_safe.allocator(), seed) catch |err| {
                std.debug.print("\n[MultiRaft DST FAILED] seed={d} err={s}\n", .{ seed, @errorName(err) });
                return err;
            };
            try testing.expectEqual(@as(usize, 0), seed_safe.deinit());
        }
    }
}
