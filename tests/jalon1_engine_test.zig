const std = @import("std");
const testing = std.testing;
const core = @import("core");

const model = core.model;
const codec = core.codec;
const io = core.io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;
const realtime = core.realtime;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const IndexState = model.IndexState;

const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;

const PartitionEngine = partition.PartitionEngine;
const TxExecutor = partition.TxExecutor;

const QueryAst = query.QueryAst;
const Planner = query.Planner;
const Executor = query.Executor;
const PlanKind = query.PlanKind;
const RefResolver = query.RefResolver;
const RefStatus = query.RefStatus;

const ClassAEngine = realtime.ClassAEngine;

test "Jalon 1 Engine 1: PartitionEngine subpath ops, increment, CAS, tombstone generation, idempotency, schema, readTree, deleteSubtree" {
    var rng = io.Rng.init(1101);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "pe_e2e", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();

    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addSchema(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .fields = &.{
            .{ .name = "name", .field_type = .string, .required = true },
            .{ .name = "age", .field_type = .int64, .required = false },
        },
        .strict_fields = true,
    });

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{ .max_scan_records = 3, .max_sync_delete_records = 2 },
        clk.clock(),
    );
    defer pe.deinit();

    // 1. Schema validation failure (`SCHEMA_VALIDATION_FAILED`) on missing required field or wrong type
    {
        const bad_user = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "age", .value = .{ .int64 = 30 } },
        });
        defer bad_user.deinit(testing.allocator);
        const r_schema_err = try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "u-bad-1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/users/u1"),
            .payload = bad_user,
        }, null);
        defer r_schema_err.deinit(testing.allocator);
        try testing.expect(r_schema_err == .err);
        try testing.expectEqual(ErrorCode.schema_validation_failed, r_schema_err.err);

        const good_user = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "age", .value = .{ .int64 = 30 } },
            .{ .key = "name", .value = .{ .string = "Alice" } },
        });
        defer good_user.deinit(testing.allocator);
        const r_schema_ok = try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "u-ok-1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/users/u1"),
            .payload = good_user,
        }, null);
        defer r_schema_ok.deinit(testing.allocator);
        try testing.expect(r_schema_ok == .ok);
    }

    // 2. Subpath set/patch/delete + increment + mutation_id idempotency
    const r_sub_set = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-set",
        .record_generation = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 10 },
    }, null);
    defer r_sub_set.deinit(testing.allocator);
    try testing.expect(r_sub_set == .ok);
    try testing.expectEqual(@as(u64, 1), r_sub_set.ok.generation);

    // Increment + replay idempotency
    const r_inc1 = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-inc",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 5 },
    }, null);
    defer r_inc1.deinit(testing.allocator);
    try testing.expect(r_inc1 == .ok);

    const r_inc_replay = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-inc",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 5 },
    }, null);
    defer r_inc_replay.deinit(testing.allocator);
    try testing.expect(r_inc_replay == .ok);
    try testing.expectEqual(r_inc1.ok.revision, r_inc_replay.ok.revision);

    const likes_v = try pe.get(try Path.parse("/orgs/acme/posts/p1/meta/likes"), null, null);
    defer likes_v.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 15), likes_v.int64);

    // Subpath patch (absent deletes, null sets explicit null)
    const patch_fields = [_]Field{
        .{ .key = "likes", .value = .absent },
        .{ .key = "note", .value = .null },
    };
    const r_patch = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-patch",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1/meta"),
        .payload = .{ .object = &patch_fields },
    }, null);
    defer r_patch.deinit(testing.allocator);
    try testing.expect(r_patch == .ok);

    // Subpath delete removes field while preserving record & generation
    const r_sub_del = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-sub-del",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/note"),
    }, null);
    defer r_sub_del.deinit(testing.allocator);
    try testing.expect(r_sub_del == .ok);
    try testing.expectEqual(@as(u64, 1), r_sub_del.ok.generation);

    // 3. compareAndSet
    const env_p1 = (try pe.getEnvelope(try Path.parse("/orgs/acme/posts/p1"), null)).?;
    defer env_p1.deinit(testing.allocator);

    const cas_miss = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "cas-miss",
        .op = .compare_and_set,
        .path = try Path.parse("/orgs/acme/posts/p1/title"),
        .payload = .{ .string = "fail" },
        .cas_expected_revision = env_p1.revision - 1,
        .cas_expected_generation = env_p1.generation,
    }, null);
    defer cas_miss.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cas_conflict, cas_miss.err);

    const cas_hit = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "cas-hit",
        .op = .compare_and_set,
        .path = try Path.parse("/orgs/acme/posts/p1/title"),
        .payload = .{ .string = "ok" },
        .cas_expected_revision = env_p1.revision,
        .cas_expected_generation = env_p1.generation,
    }, null);
    defer cas_hit.deinit(testing.allocator);
    try testing.expect(cas_hit == .ok);

    // 4. Boundary delete + tombstone generation rejection + recreate gen=2
    const r_del = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-del",
        .record_generation = 1,
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1"),
    }, null);
    defer r_del.deinit(testing.allocator);
    try testing.expect(r_del == .ok);

    const r_tomb_patch = try pe.mutate(.{
        .client_id = "c2",
        .mutation_id = "p1-tomb-patch",
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &.{.{ .key = "title", .value = .{ .string = "zombie" } }} },
    }, null);
    defer r_tomb_patch.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.record_deleted, r_tomb_patch.err);

    const r_recreate = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1-recreate",
        .record_generation = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/title"),
        .payload = .{ .string = "p1-v2" },
    }, null);
    defer r_recreate.deinit(testing.allocator);
    try testing.expect(r_recreate == .ok);
    try testing.expectEqual(@as(u64, 2), r_recreate.ok.generation);

    // 5. Bounded readTree (max_scan_records = 3) and bounded deleteSubtree (max_sync_delete_records = 2)
    for ([_][]const u8{ "p2", "p3", "p4" }) |pid| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/{s}/title", .{pid});
        defer testing.allocator.free(path_str);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{s}", .{pid});
        defer testing.allocator.free(mid);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_str),
            .payload = .{ .string = pid },
        }, null)).deinit(testing.allocator);
    }

    // 4 posts exist under /orgs/acme/posts -> readTree exceeds max_scan_records=3
    try testing.expectError(
        error.QueryTooExpensive,
        pe.readTree(testing.allocator, try Path.parse("/orgs/acme/posts"), true, null, null, null),
    );

    // Reading /orgs/acme/users (only 1 user) succeeds within max_scan_records=3
    const users_tree = try pe.readTree(testing.allocator, try Path.parse("/orgs/acme/users"), true, null, null, null);
    defer {
        for (users_tree) |r| r.deinit(testing.allocator);
        testing.allocator.free(users_tree);
    }
    try testing.expectEqual(@as(usize, 1), users_tree.len);

    // deleteSubtree on /orgs/acme/posts (4 records > max_sync_delete_records=2) -> BATCH_LIMIT_EXCEEDED
    const del_tree_fail = try pe.deleteSubtree(try Path.parse("/orgs/acme/posts"), "c1", "del-posts", 0, null);
    defer del_tree_fail.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.batch_limit_exceeded, del_tree_fail.err);

    // deleteSubtree on /orgs/acme/users (1 record <= 2) succeeds
    const del_tree_ok = try pe.deleteSubtree(try Path.parse("/orgs/acme/users"), "c1", "del-users", 0, null);
    defer del_tree_ok.deinit(testing.allocator);
    try testing.expect(del_tree_ok == .ok);
}

test "Jalon 1 Engine 2: Planner INDEX_REQUIRED, BUILDING exclusion, READY composite index + RLS before LIMIT, PageCursor, RefResolver" {
    var rng = io.Rng.init(1102);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "qry_e2e", .{});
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
    // Note: canList allows (visibility == 'public' || owner == auth.uid), so Bob's private posts are excluded!
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_list = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .can_get = "isMember($orgId) && record.public == true",
        .can_create = "isMember($orgId)",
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

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };

    // Seed target users for RefResolver
    {
        const user1_obj = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "public", .value = .{ .boolean = true } }});
        defer user1_obj.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "s", .mutation_id = "u1", .op = .set, .path = try Path.parse("/orgs/acme/users/u1"), .payload = user1_obj }, alice)).deinit(testing.allocator);

        const user2_obj = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "public", .value = .{ .boolean = false } }});
        defer user2_obj.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "s", .mutation_id = "u2", .op = .set, .path = try Path.parse("/orgs/acme/users/u2"), .payload = user2_obj }, alice)).deinit(testing.allocator);
    }

    // Register composite index (published ASC, score DESC) initially in BUILDING state
    try pe.index_mgr.addIndex(.{
        .id = 7,
        .name = "posts_pub_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "published", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = IndexState.building,
    });

    // Seed posts:
    // - p_bob1 (published=true, score=200, private to bob) -> forbidden for alice
    // - p_bob2 (published=true, score=150, private to bob) -> forbidden for alice
    // - p1     (published=true, score=100, alice)
    // - p3     (published=true, score=50, alice)  -- tie score=50, path p3 < p4
    // - p4     (published=true, score=50, alice)
    // - p_draft(published=false, score=999, alice)
    const posts = [_]struct {
        path: []const u8,
        owner: []const u8,
        pub_val: bool,
        score: i64,
        vis: []const u8,
        author_ref: []const u8,
    }{
        .{ .path = "/orgs/acme/posts/p_bob1", .owner = "bob", .pub_val = true, .score = 200, .vis = "private", .author_ref = "/orgs/acme/users/u2" },
        .{ .path = "/orgs/acme/posts/p_bob2", .owner = "bob", .pub_val = true, .score = 150, .vis = "private", .author_ref = "/orgs/acme/users/u2" },
        .{ .path = "/orgs/acme/posts/p1", .owner = "alice", .pub_val = true, .score = 100, .vis = "public", .author_ref = "/orgs/acme/users/u1" },
        .{ .path = "/orgs/acme/posts/p4", .owner = "alice", .pub_val = true, .score = 50, .vis = "private", .author_ref = "/orgs/acme/users/u2" },
        .{ .path = "/orgs/acme/posts/p3", .owner = "alice", .pub_val = true, .score = 50, .vis = "private", .author_ref = "/orgs/acme/users/u_missing" },
        .{ .path = "/orgs/acme/posts/p_draft", .owner = "alice", .pub_val = false, .score = 999, .vis = "public", .author_ref = "/orgs/acme/users/u1" },
    };
    for (posts, 0..) |p, i| {
        const obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "author", .value = .{ .reference = try Path.parse(p.author_ref) } },
            .{ .key = "owner", .value = .{ .string = p.owner } },
            .{ .key = "published", .value = .{ .boolean = p.pub_val } },
            .{ .key = "score", .value = .{ .int64 = p.score } },
            .{ .key = "visibility", .value = .{ .string = p.vis } },
        });
        defer obj.deinit(testing.allocator);
        const mid = try std.fmt.allocPrint(testing.allocator, "post-{d}", .{i});
        defer testing.allocator.free(mid);
        const auth = if (std.mem.eql(u8, p.owner, "bob")) bob else alice;
        (try pe.mutate(.{
            .client_id = p.owner,
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(p.path),
            .payload = obj,
        }, auth)).deinit(testing.allocator);
    }

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "published", .op = .eq, .value = .{ .boolean = true } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };

    // 1. Unindexed query (no index at all) -> INDEX_REQUIRED with suggested_index
    const q_unindexed = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "category", .op = .eq, .value = .{ .string = "tech" } }},
        .order_by = &.{.{ .field = "createdAt", .direction = .desc }},
        .limit = 5,
    };
    const plan_unindexed = try Planner.plan(testing.allocator, q_unindexed, &boundaries, &pe.index_mgr, &rls, alice, store.lookup(), .{});
    defer plan_unindexed.deinit(testing.allocator);
    try testing.expect(plan_unindexed == .err);
    try testing.expectEqual(ErrorCode.index_required, plan_unindexed.err.code);
    try testing.expect(plan_unindexed.err.suggested_index != null);

    // 2. BUILDING index MUST NOT be selected by Planner -> INDEX_REQUIRED with suggested_index
    const plan_building = try Planner.plan(testing.allocator, q, &boundaries, &pe.index_mgr, &rls, alice, store.lookup(), .{});
    defer plan_building.deinit(testing.allocator);
    try testing.expect(plan_building == .err);
    try testing.expectEqual(ErrorCode.index_required, plan_building.err.code);
    try testing.expect(plan_building.err.suggested_index != null);

    const exec_building = try Executor.execute(testing.allocator, &pe, q, alice, .{});
    defer exec_building.deinit(testing.allocator);
    try testing.expect(exec_building == .err);
    try testing.expectEqual(ErrorCode.index_required, exec_building.err.code);
    const si = exec_building.err.suggested_index.?;
    try testing.expectEqual(@as(usize, 2), si.fields.len);
    try testing.expectEqualStrings("published", si.fields[0].name);
    try testing.expectEqualStrings("score", si.fields[1].name);

    // 2. Promote index 7 to READY -> executes composite index_scan, filters Bob's top-2 BEFORE LIMIT 2!
    try pe.index_mgr.setIndexState(7, IndexState.ready);

    const page1 = try Executor.execute(testing.allocator, &pe, q, alice, .{});
    defer page1.deinit(testing.allocator);
    try testing.expect(page1 == .ok);
    try testing.expectEqual(PlanKind.index_scan, page1.ok.explain.plan_kind);
    try testing.expectEqual(@as(u32, 7), page1.ok.explain.index_id.?);
    try testing.expectEqual(@as(usize, 2), page1.ok.explain.rls_filtered); // p_bob1 and p_bob2 filtered
    try testing.expectEqual(@as(usize, 2), page1.ok.explain.results_returned);
    try testing.expectEqual(@as(usize, 2), page1.ok.items.len);
    // Returns p1 (100) and p3 (50, tie-breaker path ASC: p3 < p4)!
    try testing.expectEqualStrings("/orgs/acme/posts/p1", page1.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p3", page1.ok.items[1].path.bytes);
    try testing.expect(page1.ok.next_page_cursor != null);

    // 3. Page 2 using PageCursor -> returns p4 (50) and ends pagination
    var q_page2 = q;
    q_page2.page_cursor = page1.ok.next_page_cursor;
    const page2 = try Executor.execute(testing.allocator, &pe, q_page2, alice, .{});
    defer page2.deinit(testing.allocator);
    try testing.expect(page2 == .ok);
    try testing.expectEqual(@as(usize, 1), page2.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p4", page2.ok.items[0].path.bytes);
    try testing.expect(page2.ok.next_page_cursor == null);

    // 4. RefResolver.getMany + resolveIncludedRefs depth-1 batching with independent per-target RLS
    const direct_refs = try RefResolver.getMany(
        testing.allocator,
        &pe,
        &.{
            try Path.parse("/orgs/acme/users/u1"), // public -> ok
            try Path.parse("/orgs/acme/users/u2"), // private -> permission_denied
            try Path.parse("/orgs/acme/users/u1"), // duplicate -> deduplicated
            try Path.parse("/orgs/acme/users/u_missing"), // not_found
        },
        alice,
        null,
    );
    defer RefResolver.freeResults(testing.allocator, direct_refs);
    try testing.expectEqual(@as(usize, 3), direct_refs.len);
    try testing.expectEqual(RefStatus.ok, direct_refs[0].status);
    try testing.expect(direct_refs[0].record != null);
    // Protected private record reports `.not_found` identically to missing record (zero existence oracle)
    try testing.expectEqual(RefStatus.not_found, direct_refs[1].status);
    try testing.expect(direct_refs[1].record == null);
    try testing.expectEqual(RefStatus.not_found, direct_refs[2].status);
    try testing.expect(direct_refs[2].record == null);

    const included = try RefResolver.resolveIncludedRefs(
        testing.allocator,
        &pe,
        page1.ok.items,
        &.{"author"},
        alice,
        null,
    );
    defer RefResolver.freeResults(testing.allocator, included);
    try testing.expectEqual(@as(usize, 2), included.len);
    try testing.expectEqual(RefStatus.ok, included[0].status); // p1 -> u1
    try testing.expectEqual(RefStatus.not_found, included[1].status); // p3 -> u_missing
}

test "Jalon 1 Engine 3: TxExecutor single-partition OCC phantom range-read detection and cross-partition rejection" {
    var rng = io.Rng.init(1103);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "tx_e2e", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clk.clock(),
    );
    defer pe.deinit();

    // 1. Cross-partition tx rejected with CROSS_PARTITION_TX_NOT_SUPPORTED
    const cross_payload = model.TxPayload{
        .partition_id = "acme",
        .ops = &.{.{
            .op = .set,
            .path = try Path.parse("/orgs/other_org/posts/p1/likes"),
            .payload = .{ .int64 = 1 },
        }},
    };
    try testing.expectEqual(
        ErrorCode.cross_partition_tx_not_supported,
        try TxExecutor.validateOcc(testing.allocator, &lsm, &boundaries, &pe.index_mgr, cross_payload, 0, 0, null),
    );
    const cross_res = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-cross",
        .op = .tx,
        .path = Path.root,
        .tx = cross_payload,
    }, null);
    defer cross_res.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cross_partition_tx_not_supported, cross_res.err);

    // 2. Seed p1 (rev=1) with likes=25, then test secondary-index phantom range-read conflict
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-p1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 25 },
    }, null)).deinit(testing.allocator);

    var start_buf: std.ArrayList(u8) = .empty;
    defer start_buf.deinit(testing.allocator);
    try start_buf.append(testing.allocator, @backingInt(storage_codec.KeyFamily.index));
    try storage_codec.encodeBytes(&start_buf, testing.allocator, "acme");
    try storage_codec.encodeU32Be(&start_buf, testing.allocator, 1);
    try storage_codec.encodeKeyValue(&start_buf, testing.allocator, .{ .int64 = 10 });

    var end_buf: std.ArrayList(u8) = .empty;
    defer end_buf.deinit(testing.allocator);
    try end_buf.append(testing.allocator, @backingInt(storage_codec.KeyFamily.index));
    try storage_codec.encodeBytes(&end_buf, testing.allocator, "acme");
    try storage_codec.encodeU32Be(&end_buf, testing.allocator, 1);
    try storage_codec.encodeKeyValue(&end_buf, testing.allocator, .{ .int64 = 50 });

    const phantom_res = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-phantom",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 1,
                .start_key = start_buf.items,
                .end_key = end_buf.items,
                .snapshot_revision = 0, // rev 1 (likes=25) entered [10, 50) after snap=0!
            }},
            .ops = &.{.{
                .op = .set,
                .path = try Path.parse("/orgs/acme/posts/p2/likes"),
                .payload = .{ .int64 = 30 },
            }},
        },
    }, null);
    defer phantom_res.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.tx_conflict, phantom_res.err);

    // 3. Primary range-read conflict (index_id = 0) when snapshot_revision=0 and /orgs/acme/posts/p1 was modified
    const prim_range = try storage_codec.encodeRecordPrefixRange(testing.allocator, "acme", try Path.parse("/orgs/acme/posts"));
    defer prim_range.deinit(testing.allocator);

    const prim_phantom = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-prim-phantom",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 0,
                .start_key = prim_range.start,
                .end_key = prim_range.end,
                .snapshot_revision = 0,
            }},
            .ops = &.{.{
                .op = .set,
                .path = try Path.parse("/orgs/acme/posts/p2/likes"),
                .payload = .{ .int64 = 30 },
            }},
        },
    }, null);
    defer prim_phantom.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.tx_conflict, prim_phantom.err);

    // 4. Valid OCC transaction at snapshot_revision = 1 commits atomically
    const valid_tx = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-valid",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .read_set = &.{.{
                .path = try Path.parse("/orgs/acme/posts/p1"),
                .expected_revision = 1,
                .expected_generation = 1,
            }},
            .range_reads = &.{.{
                .index_id = 1,
                .start_key = start_buf.items,
                .end_key = end_buf.items,
                .snapshot_revision = 1,
            }},
            .ops = &.{
                .{ .op = .increment, .path = try Path.parse("/orgs/acme/posts/p1/likes"), .payload = .{ .int64 = 5 } },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2/likes"), .payload = .{ .int64 = 30 } },
            },
        },
    }, null);
    defer valid_tx.deinit(testing.allocator);
    try testing.expect(valid_tx == .ok);
    try testing.expectEqual(@as(u64, 2), valid_tx.ok.revision);

    const p1_likes = try pe.get(try Path.parse("/orgs/acme/posts/p1/likes"), null, null);
    defer p1_likes.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 30), p1_likes.int64);
}

test "Jalon 1 Engine 4: ClassAEngine gap-free snapshot R + replay R+1..live, (rev, ordinal) dedup, and CURSOR_EXPIRED" {
    var rng = io.Rng.init(1104);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_e2e", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clk.clock(),
    );
    defer pe.deinit();

    var rt = ClassAEngine.init(testing.allocator, &pe);
    defer rt.deinit();
    try rt.attachListener();

    // Commit p1 at rev=1
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/title"),
        .payload = .{ .string = "first" },
    }, null)).deinit(testing.allocator);

    // Subscribe to /orgs/acme/posts -> snapshot at R=1
    const sub1 = try rt.subscribe(try Path.parse("/orgs/acme/posts"), .direct_collection, null, null);
    defer sub1.deinit(testing.allocator);
    try testing.expect(sub1 == .ok);
    try testing.expectEqual(@as(u64, 1), sub1.ok.cursor.revision);
    try testing.expectEqual(@as(usize, 1), sub1.ok.snapshot.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", sub1.ok.snapshot[0].path.bytes);

    // Commit multi-op tx at rev=2 (ordinals 0 and 1) -> listener pushes to active subscription
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2-tx",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2/title"), .payload = .{ .string = "second" } },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p3/title"), .payload = .{ .string = "third" } },
            },
        },
    }, null)).deinit(testing.allocator);

    // Force duplicate replay via pollAndIngest -> (revision, ordinal) dedup prevents duplicates
    try rt.pollAndIngest(sub1.ok.subscription_id);

    const drained = try rt.drainPendingDeltas(testing.allocator, sub1.ok.subscription_id);
    defer {
        for (drained) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(drained);
    }
    try testing.expectEqual(@as(usize, 2), drained.len);
    try testing.expectEqual(@as(u64, 2), drained[0].revision);
    try testing.expectEqual(@as(u32, 0), drained[0].ordinal);
    try testing.expectEqual(@as(u64, 2), drained[1].revision);
    try testing.expectEqual(@as(u32, 1), drained[1].ordinal);

    // Resume from Cursor(R=1) -> gap-free replay of R+1..live (rev=2 ordinals 0, 1)
    const resume_ack = try rt.subscribe(try Path.parse("/orgs/acme/posts"), .direct_collection, null, sub1.ok.cursor);
    defer resume_ack.deinit(testing.allocator);
    try testing.expect(resume_ack == .ok);
    try testing.expectEqual(@as(usize, 0), resume_ack.ok.snapshot.len);
    try testing.expectEqual(@as(usize, 2), resume_ack.ok.deltas.len);
    try testing.expectEqual(@as(u64, 2), resume_ack.ok.cursor.revision);

    // Advance gc_floor_revision past R=1 -> resuming with Cursor(R=1) returns CURSOR_EXPIRED
    try pe.advanceGcFloor("acme", 5);
    const expired = try rt.subscribe(try Path.parse("/orgs/acme/posts"), .direct_collection, null, sub1.ok.cursor);
    defer expired.deinit(testing.allocator);
    try testing.expect(expired == .resync);
    try testing.expectEqual(ErrorCode.cursor_expired, expired.resync.code);
}
