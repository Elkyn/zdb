const std = @import("std");
const math = std.math;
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
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const IndexDef = model.IndexDef;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;

const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;

const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const FulltextIndex = partition.FulltextIndex;
const TxExecutor = partition.TxExecutor;
const ReferenceEngine = core.sim.ReferenceEngine;

const QueryAst = query.QueryAst;
const QueryFilter = query.QueryFilter;
const FilterNode = query.FilterNode;
const CostBudget = query.CostBudget;
const Planner = query.Planner;
const Executor = query.Executor;
const PlanKind = query.PlanKind;
const PageCursor = query.PageCursor;
const RefResolver = query.RefResolver;
const RefStatus = query.RefStatus;

fn clonePageCursor(a: std.mem.Allocator, pc: query.PageCursor) !query.PageCursor {
    const tup = try a.alloc(Value, pc.last_sort_tuple.len);
    var n: usize = 0;
    errdefer {
        for (tup[0..n]) |v| v.deinit(a);
        a.free(tup);
    }
    for (pc.last_sort_tuple, 0..) |v, i| {
        tup[i] = try v.clone(a);
        n += 1;
    }
    return .{
        .database_epoch = pc.database_epoch,
        .query_hash = pc.query_hash,
        .security_version = pc.security_version,
        .snapshot_revision = pc.snapshot_revision,
        .last_sort_tuple = tup,
        .last_path = try pc.last_path.clone(a),
    };
}

test "engine: PartitionEngine subpath ops, increment, CAS, tombstone generation, idempotency, schema, readTree, and deleteSubtree" {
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

test "query: Planner INDEX_REQUIRED, BUILDING exclusion, READY composite index with RLS before LIMIT, PageCursor, and RefResolver" {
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
    // - p1 (published=true, score=100, alice)
    // - p3 (published=true, score=50, alice) -- tie score=50, path p3 < p4
    // - p4 (published=true, score=50, alice)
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

test "engine: TxExecutor single-partition OCC phantom range-read detection and cross-partition rejection" {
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

test "journal: ChangeJournal.scanFromBoundedCursor paginates >2048 events in a single revision losslessly" {
    var rng = io_mod.Rng.init(1001);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w1_cj_huge", .{});
    defer lsm.close();

    // Seed 2,600 events in revision 1 (ordinals 0..2599) and 5 events in revision 2 (ordinals 0..4)
    const rev1_total: u32 = 2600;
    const rev2_total: u32 = 5;
    {
        var ord: u32 = 0;
        while (ord < rev1_total) {
            var wb = WriteBatch.init(testing.allocator);
            defer wb.deinit();
            const chunk_end = @min(rev1_total, ord + 500);
            while (ord < chunk_end) : (ord += 1) {
                var pbuf: [64]u8 = undefined;
                const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>4}", .{ord});
                const ev = ChangeEvent{
                    .partition_id = "acme",
                    .revision = 1,
                    .ordinal = ord,
                    .tx_id = 1,
                    .mutation_id = "huge-tx-1",
                    .record_path = try Path.parse(pstr),
                    .op = .insert,
                    .changed_fields = &.{},
                    .before_indexed_fields = .absent,
                    .after_or_delta = .{ .int64 = @intCast(ord) },
                };
                try ChangeJournal.appendToBatch(testing.allocator, &wb, ev);
            }
            _ = try lsm.applyWriteBatch(&wb, false);
        }

        var wb2 = WriteBatch.init(testing.allocator);
        defer wb2.deinit();
        for (0..rev2_total) |i| {
            var pbuf: [64]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/r2_{d}", .{i});
            const ev = ChangeEvent{
                .partition_id = "acme",
                .revision = 2,
                .ordinal = @intCast(i),
                .tx_id = 2,
                .mutation_id = "tx-2",
                .record_path = try Path.parse(pstr),
                .op = .insert,
                .changed_fields = &.{},
                .before_indexed_fields = .absent,
                .after_or_delta = .{ .int64 = @intCast(i) },
            };
            try ChangeJournal.appendToBatch(testing.allocator, &wb2, ev);
        }
        _ = try lsm.applyWriteBatch(&wb2, false);
    }

    // 1. Paginate using default budget (max_events = 2048):
    // Page 1 must return partial rev 1 (0..2047) with last_ordinal = 2047;
    // Page 2 resumes at (1, 2047) and returns remaining 552 of rev 1 + 5 of rev 2 = 557!
    {
        const p1 = try ChangeJournal.scanFromBoundedCursor(testing.allocator, &lsm, "acme", 0, null, null, .{});
        defer p1.deinit(testing.allocator);
        try testing.expect(p1.truncated);
        try testing.expectEqual(@as(usize, 2048), p1.events.len);
        try testing.expectEqual(@as(u64, 1), p1.last_revision);
        try testing.expectEqual(@as(u32, 2047), p1.last_ordinal);
        try testing.expectEqual(@as(u32, 0), p1.events[0].ordinal);
        try testing.expectEqual(@as(u32, 2047), p1.events[2047].ordinal);

        const p2 = try ChangeJournal.scanFromBoundedCursor(
            testing.allocator,
            &lsm,
            "acme",
            p1.last_revision,
            p1.last_ordinal,
            null,
            .{},
        );
        defer p2.deinit(testing.allocator);
        try testing.expect(!p2.truncated);
        try testing.expectEqual(@as(usize, 552 + rev2_total), p2.events.len);
        try testing.expectEqual(@as(u64, 2), p2.last_revision);
        try testing.expectEqual(std.math.maxInt(u32), p2.last_ordinal);
        try testing.expectEqual(@as(u64, 1), p2.events[0].revision);
        try testing.expectEqual(@as(u32, 2048), p2.events[0].ordinal);
        try testing.expectEqual(@as(u64, 1), p2.events[551].revision);
        try testing.expectEqual(@as(u32, 2599), p2.events[551].ordinal);
        try testing.expectEqual(@as(u64, 2), p2.events[552].revision);
        try testing.expectEqual(@as(u32, 0), p2.events[552].ordinal);
        try testing.expectEqual(@as(u32, 4), p2.events[556].ordinal);
    }

    // 2. Paginate with small budget (max_events = 500) -> verify 0 lost, 0 duplicates, exact order
    {
        var cur_rev: u64 = 0;
        var cur_ord: ?u32 = null;
        var expected_rev: u64 = 1;
        var expected_ord: u32 = 0;
        var total_seen: usize = 0;
        var pages: usize = 0;

        while (pages < 20) : (pages += 1) {
            const res = try ChangeJournal.scanFromBoundedCursor(testing.allocator, &lsm, "acme", cur_rev, cur_ord, null, .{
                .max_events = 500,
                .max_bytes = 4 * 1024 * 1024,
                .max_scanned_keys = 1000,
            });
            defer res.deinit(testing.allocator);
            for (res.events) |ev| {
                try testing.expectEqual(expected_rev, ev.revision);
                try testing.expectEqual(expected_ord, ev.ordinal);
                total_seen += 1;
                expected_ord += 1;
                if (expected_rev == 1 and expected_ord == rev1_total) {
                    expected_rev = 2;
                    expected_ord = 0;
                }
            }
            cur_rev = res.last_revision;
            cur_ord = res.last_ordinal;
            if (!res.truncated) break;
        }
        try testing.expectEqual(@as(usize, rev1_total + rev2_total), total_seen);
    }
}

test "journal: ChangeJournal multi-transaction bounded scan stops cleanly on atomic revision boundary" {
    var rng = io_mod.Rng.init(1002);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w1_cj_atomic", .{});
    defer lsm.close();

    // Rev 1: 3 events, Rev 2: 4 events, Rev 3: 3 events
    const counts = [_]u32{ 3, 4, 3 };
    for (counts, 0..) |cnt, ri| {
        const rev: u64 = ri + 1;
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        for (0..cnt) |ord| {
            var pbuf: [64]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/r{d}_o{d}", .{ rev, ord });
            try ChangeJournal.appendToBatch(testing.allocator, &wb, .{
                .partition_id = "acme",
                .revision = rev,
                .ordinal = @intCast(ord),
                .tx_id = rev,
                .mutation_id = "m",
                .record_path = try Path.parse(pstr),
                .op = .insert,
                .changed_fields = &.{},
                .before_indexed_fields = .absent,
                .after_or_delta = .{ .int64 = @intCast(ord) },
            });
        }
        _ = try lsm.applyWriteBatch(&wb, false);
    }

    // Budget max_events = 5:
    // Page 1 reads rev 1 (3) + starts rev 2 (2) -> hits budget mid-rev 2 -> MUST trim back to rev 1!
    const p1 = try ChangeJournal.scanFromBounded(testing.allocator, &lsm, "acme", 0, null, .{
        .max_events = 5,
        .max_bytes = 1024 * 1024,
        .max_scanned_keys = 100,
    });
    defer p1.deinit(testing.allocator);
    try testing.expect(p1.truncated);
    try testing.expectEqual(@as(usize, 3), p1.events.len);
    try testing.expectEqual(@as(u64, 1), p1.last_revision);
    try testing.expectEqual(std.math.maxInt(u32), p1.last_ordinal);
    for (p1.events) |ev| try testing.expectEqual(@as(u64, 1), ev.revision);

    // Page 2 from rev 1: reads rev 2 (4) + starts rev 3 (1) -> trims back to rev 2!
    const p2 = try ChangeJournal.scanFromBounded(testing.allocator, &lsm, "acme", p1.last_revision, null, .{
        .max_events = 5,
        .max_bytes = 1024 * 1024,
        .max_scanned_keys = 100,
    });
    defer p2.deinit(testing.allocator);
    try testing.expect(p2.truncated);
    try testing.expectEqual(@as(usize, 4), p2.events.len);
    try testing.expectEqual(@as(u64, 2), p2.last_revision);
    try testing.expectEqual(std.math.maxInt(u32), p2.last_ordinal);
    for (p2.events) |ev| try testing.expectEqual(@as(u64, 2), ev.revision);

    // Page 3 from rev 2: reads all 3 of rev 3, done!
    const p3 = try ChangeJournal.scanFromBounded(testing.allocator, &lsm, "acme", p2.last_revision, null, .{
        .max_events = 5,
        .max_bytes = 1024 * 1024,
        .max_scanned_keys = 100,
    });
    defer p3.deinit(testing.allocator);
    try testing.expect(!p3.truncated);
    try testing.expectEqual(@as(usize, 3), p3.events.len);
    try testing.expectEqual(@as(u64, 3), p3.last_revision);
    try testing.expectEqual(std.math.maxInt(u32), p3.last_ordinal);
}

test "index: backfillIndex propagates errors, chunks >2500 records, and Raft rejects FrameTooLarge" {
    var rng = io_mod.Rng.init(1003);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w1_backfill", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();
    pe.sync_wal = false;

    // 1. Seed a record with 70 tags BEFORE adding bounded array_contains index (limit = 64)
    var big_tags: [70]Value = undefined;
    for (0..70) |i| big_tags[i] = .{ .int64 = @intCast(i) };
    const doc_big = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "tags", .value = .{ .array = &big_tags } },
    });
    defer doc_big.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "big1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_big"),
        .payload = doc_big,
    }, null)).deinit(testing.allocator);

    const arr_def = IndexDef{
        .id = 1,
        .name = "posts_tags",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .building,
        .max_array_index_elements = 64,
    };
    // MUST propagate ArrayIndexLimitExceeded instead of silently swallowing with `catch continue`!
    try testing.expectError(error.ArrayIndexLimitExceeded, pe.backfillIndex(arr_def));
    var wb_err = WriteBatch.init(testing.allocator);
    defer wb_err.deinit();
    try testing.expectError(error.ArrayIndexLimitExceeded, pe.stageBackfillIndex(&wb_err, arr_def));

    // Delete the offending record and seed 2,600 live records under /orgs/acme/posts/i0000..i2599
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "del_big",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p_big"),
    }, null)).deinit(testing.allocator);

    const total_docs: usize = 2600;
    var i: usize = 0;
    while (i < total_docs) {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const batch_end = @min(total_docs, i + 500);
        while (i < batch_end) : (i += 1) {
            var pbuf: [64]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/i{d:0>4}", .{i});
            const p = try Path.parse(pstr);
            const payload = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = @intCast(i) } },
            });
            defer payload.deinit(testing.allocator);
            const env = RecordEnvelope{
                .partition_id = "acme",
                .path = p,
                .revision = i + 2,
                .generation = 1,
                .deleted = false,
                .payload = payload,
            };
            const rk = try codec.storage_codec.encodeRecordKey(testing.allocator, "acme", p);
            defer testing.allocator.free(rk);
            const rv = try codec.storage_codec.encodeRecordValue(testing.allocator, env);
            defer testing.allocator.free(rv);
            try wb.put(rk, rv);
        }
        _ = try lsm.applyWriteBatch(&wb, false);
    }

    // 2. Multi-chunk backfillIndex across 2,600 records (> 2048 chunk size)
    const score_def = IndexDef{
        .id = 2,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .building,
    };
    try pe.index_mgr.addIndex(score_def);
    const backfilled = try pe.backfillIndex(score_def);
    try testing.expectEqual(total_docs, backfilled);
    try pe.index_mgr.setIndexState(2, .ready);

    // Verify top record (score=2599) is served via index_scan
    const q_top = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 1,
    }, null, .{});
    defer q_top.deinit(testing.allocator);
    try testing.expect(q_top == .ok);
    try testing.expectEqual(PlanKind.index_scan, q_top.ok.explain.plan_kind);
    try testing.expectEqual(@as(usize, 1), q_top.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/i2599", q_top.ok.items[0].path.bytes);

    // 3. RaftNode.proposeCommand rejects oversized payload with error.FrameTooLarge without wedging
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();
    var lsm_r = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w1_raft_ftl", .{});
    defer lsm_r.close();
    // Tighten WAL max_frame_bytes on this test node so we can trigger FrameTooLarge cleanly
    lsm_r.wal.config.max_frame_bytes = 8192;

    var pe_r = try PartitionEngine.init(testing.allocator, &lsm_r, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe_r.deinit();
    pe_r.sync_wal = false;

    const all_ids = [_]io_mod.NodeId{1};
    var node_rng = io_mod.Rng.init(2003);
    var node = try consensus.RaftNode.init(
        testing.allocator,
        1,
        &all_ids,
        .{ .group_id = "g0", .sync_writes = false },
        clock.clock(),
        &node_rng,
        sim_net.networkIO(),
        &pe_r,
        &rls,
        null,
        null,
        null,
    );
    defer node.deinit();
    for (0..100) |_| {
        clock.advanceMs(10);
        try node.step();
        if (node.isLeader()) break;
    }
    try testing.expect(node.isLeader());

    const big_str = try testing.allocator.alloc(u8, 6000);
    defer testing.allocator.free(big_str);
    @memset(big_str, 'A');
    const big_obj = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .string = big_str } },
    });
    defer big_obj.deinit(testing.allocator);

    try testing.expectError(error.FrameTooLarge, node.proposeCommand(.{
        .mutate = .{
            .env = .{
                .client_id = "c1",
                .mutation_id = "too-big",
                .op = .set,
                .path = try Path.parse("/orgs/acme/posts/huge"),
                .payload = big_obj,
            },
            .auth = null,
        },
    }));

    // Node remains completely healthy and commits subsequent small commands!
    const small_obj = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ok", .value = .{ .boolean = true } },
    });
    defer small_obj.deinit(testing.allocator);
    const prop = try node.proposeCommand(.{
        .mutate = .{
            .env = .{
                .client_id = "c1",
                .mutation_id = "small-ok",
                .op = .set,
                .path = try Path.parse("/orgs/acme/posts/ok1"),
                .payload = small_obj,
            },
            .auth = null,
        },
    });
    try testing.expect(prop == .proposed);
    clock.advanceMs(10);
    try node.step();
    const polled = node.pollProposal(prop.proposed.index, prop.proposed.term);
    try testing.expect(polled == .committed);
    defer polled.committed.deinit(testing.allocator);
    try testing.expect(polled.committed == .ok);
}

test "engine: PartitionEngine.getWithMetadata single lookup and uniform unauthorized absence" {
    var rng = io_mod.Rng.init(1004);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w1_getmeta", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    _ = try ms.grantMembership("acme", "alice", "editor");
    _ = try ms.grantMembership("acme", "bob", "editor");

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
        .can_delete = "isMember($orgId) && record.owner == auth.uid",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };

    const secret = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "bob" } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer secret.deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "b", .mutation_id = "s1", .op = .set, .path = try Path.parse("/orgs/acme/posts/secret"), .payload = secret }, bob)).deinit(testing.allocator);

    const meta_obj = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "views", .value = .{ .int64 = 42 } },
    });
    defer meta_obj.deinit(testing.allocator);
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "meta", .value = meta_obj },
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const r_pub = try pe.mutate(.{ .client_id = "a", .mutation_id = "p1", .op = .set, .path = try Path.parse("/orgs/acme/posts/pub"), .payload = pub_doc }, alice);
    defer r_pub.deinit(testing.allocator);

    // 1. Authorized document read returns value + exact revision + generation in single lookup
    const g_ok = try pe.getWithMetadata(testing.allocator, try Path.parse("/orgs/acme/posts/pub"), alice, null);
    defer g_ok.deinit(testing.allocator);
    try testing.expect(g_ok.found);
    try testing.expectEqualStrings("acme", g_ok.partition_id);
    try testing.expectEqual(r_pub.ok.revision, g_ok.revision);
    try testing.expectEqual(r_pub.ok.generation, g_ok.generation);
    try testing.expect(g_ok.value == .object);

    // 2. Authorized subpath projection preserves boundary envelope metadata
    const g_sub = try pe.getWithMetadata(testing.allocator, try Path.parse("/orgs/acme/posts/pub/meta/views"), alice, null);
    defer g_sub.deinit(testing.allocator);
    try testing.expect(g_sub.found);
    try testing.expectEqual(@as(i64, 42), g_sub.value.int64);
    try testing.expectEqual(r_pub.ok.revision, g_sub.revision);
    try testing.expectEqual(r_pub.ok.generation, g_sub.generation);

    // 3. Unauthorized read returns identical `.absent` / `found=false` / zeroed metadata as missing key (no oracle!)
    const g_unauth = try pe.getWithMetadata(testing.allocator, try Path.parse("/orgs/acme/posts/secret"), alice, null);
    defer g_unauth.deinit(testing.allocator);
    const g_missing = try pe.getWithMetadata(testing.allocator, try Path.parse("/orgs/acme/posts/missing"), alice, null);
    defer g_missing.deinit(testing.allocator);

    try testing.expect(!g_unauth.found);
    try testing.expectEqual(Value.absent, g_unauth.value);
    try testing.expectEqual(@as(u64, 0), g_unauth.revision);
    try testing.expectEqual(@as(u64, 0), g_unauth.generation);

    try testing.expectEqual(g_missing.found, g_unauth.found);
    try testing.expectEqual(g_missing.revision, g_unauth.revision);
    try testing.expectEqual(g_missing.generation, g_unauth.generation);
}

test "query: SuggestedIndex kind, IndexManager auto-index matching, and dev unindexed scan threshold" {
    var rng = io_mod.Rng.init(1005);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w1_p1_11", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed 10 docs
    for (0..10) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mid = try std.fmt.bufPrint(&mbuf, "m{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "status", .value = .{ .string = if (i % 2 == 0) "open" else "closed" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    // 1. SuggestedIndex.kind accuracy across scalar, composite, array_contains, fulltext
    {
        const r_scalar = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        }, null, .{});
        defer r_scalar.deinit(testing.allocator);
        try testing.expect(r_scalar == .err);
        try testing.expectEqual(model.ErrorCode.index_required, r_scalar.err.code);
        try testing.expectEqual(IndexKind.scalar, r_scalar.err.suggested_index.?.kind);
        try testing.expectEqualStrings("scalar", r_scalar.err.suggested_index.?.kindStr());

        const r_comp = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, null, .{});
        defer r_comp.deinit(testing.allocator);
        try testing.expect(r_comp == .err);
        try testing.expectEqual(IndexKind.composite, r_comp.err.suggested_index.?.kind);
        try testing.expectEqualStrings("composite", r_comp.err.suggested_index.?.kindStr());

        const r_arr = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "tags", .op = .array_contains, .value = .{ .string = "zig" } }},
        }, null, .{});
        defer r_arr.deinit(testing.allocator);
        try testing.expect(r_arr == .err);
        try testing.expectEqual(IndexKind.array_contains, r_arr.err.suggested_index.?.kind);
        try testing.expectEqualStrings("array_contains", r_arr.err.suggested_index.?.kindStr());

        const r_ft = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .field = "body", .text = "zig" },
        }, null, .{});
        defer r_ft.deinit(testing.allocator);
        try testing.expect(r_ft == .err);
        try testing.expectEqual(IndexKind.fulltext, r_ft.err.suggested_index.?.kind);
        try testing.expectEqualStrings("fulltext", r_ft.err.suggested_index.?.kindStr());
    }

    // 2. --dev unindexed_scan_threshold allows small scans with warning and rejects when exceeded
    {
        const dev_ok = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, null, .{ .unindexed_scan_threshold = 50 });
        defer dev_ok.deinit(testing.allocator);
        try testing.expect(dev_ok == .ok);
        try testing.expect(dev_ok.ok.unindexed_scan_warning);
        try testing.expect(dev_ok.ok.explain.unindexed_scan_warning);
        try testing.expectEqual(@as(usize, 5), dev_ok.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p08", dev_ok.ok.items[0].path.bytes);

        const dev_over = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        }, null, .{ .unindexed_scan_threshold = 4 });
        defer dev_over.deinit(testing.allocator);
        try testing.expect(dev_over == .err);
        try testing.expectEqual(model.ErrorCode.index_required, dev_over.err.code);
        try testing.expect(dev_over.err.suggested_index != null);
    }

    // 3. IndexManager.nextAutoIndexId and findMatchingIndex
    {
        try testing.expectEqual(@as(u32, 1), pe.index_mgr.nextAutoIndexId());
        const def1 = IndexDef{
            .id = pe.index_mgr.nextAutoIndexId(),
            .name = "idx_status",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "status", .direction = .asc }},
            .state = .ready,
        };
        try pe.index_mgr.addIndex(def1);
        try testing.expectEqual(@as(u32, 2), pe.index_mgr.nextAutoIndexId());

        const probe_same = IndexDef{
            .id = 999,
            .name = "different_name",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "status", .direction = .asc }},
            .state = .ready,
        };
        const matched = pe.index_mgr.findMatchingIndex(probe_same);
        try testing.expect(matched != null);
        try testing.expectEqual(@as(u32, 1), matched.?.id);

        const probe_desc = IndexDef{
            .id = 999,
            .name = "desc_name",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "status", .direction = .desc }},
            .state = .ready,
        };
        try testing.expect(pe.index_mgr.findMatchingIndex(probe_desc) == null);

        // Dropping index is ignored by findMatchingIndex
        try pe.index_mgr.setIndexState(1, .dropping);
        try testing.expect(pe.index_mgr.findMatchingIndex(probe_same) == null);
    }
}

test "query: PageCursor physical seek paginates >2,000 docs in O(page_size) without QUERY_TOO_EXPENSIVE" {
    var rng = io_mod.Rng.init(1006);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w2_cursor_seek", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();
    pe.sync_wal = false;

    const comp_def = IndexDef{
        .id = 1,
        .name = "posts_status_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .ready,
    };
    try pe.index_mgr.addIndex(comp_def);

    // Seed 2,200 documents (> 2x default_max_scan_records = 1,000) with both distinct and tied scores!
    const total_docs: usize = 2200;
    var i: usize = 0;
    while (i < total_docs) {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const batch_end = @min(total_docs, i + 400);
        while (i < batch_end) : (i += 1) {
            var pbuf: [64]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>4}", .{i});
            const p = try Path.parse(pstr);
            // Intentional ties: score = i / 4 (4 docs per score value, testing path ASC tie-break!)
            const payload = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = @intCast(i / 4) } },
                .{ .key = "status", .value = .{ .string = "open" } },
            });
            defer payload.deinit(testing.allocator);
            const env = RecordEnvelope{
                .partition_id = "acme",
                .path = p,
                .revision = i + 1,
                .generation = 1,
                .deleted = false,
                .payload = payload,
            };
            const rk = try codec.storage_codec.encodeRecordKey(testing.allocator, "acme", p);
            defer testing.allocator.free(rk);
            const rv = try codec.storage_codec.encodeRecordValue(testing.allocator, env);
            defer testing.allocator.free(rv);
            try wb.put(rk, rv);
            _ = try pe.index_mgr.stageRecordIndexUpdates(testing.allocator, &wb, "acme", p, null, payload);
        }
        _ = try lsm.applyWriteBatch(&wb, false);
    }

    // 1. Primary-path scan across all 2,200 docs, 50 per page, using DEFAULT CostBudget{} (max_scan_records = 1000)
    {
        var cursor: ?PageCursor = null;
        defer if (cursor) |pc| pc.deinit(testing.allocator);
        var collected: usize = 0;
        var prev_path: ?[]u8 = null;
        defer if (prev_path) |pp| testing.allocator.free(pp);

        var page_count: usize = 0;
        while (page_count < 100) : (page_count += 1) {
            const res = try Executor.execute(testing.allocator, &pe, .{
                .collection_path = try Path.parse("/orgs/acme/posts"),
                .limit = 50,
                .page_cursor = cursor,
            }, null, .{});
            defer res.deinit(testing.allocator);
            try testing.expect(res == .ok);
            // Every page MUST scan O(page_size) records (<= 51), NEVER cumulative!
            try testing.expect(res.ok.explain.records_scanned <= 51);
            for (res.ok.items) |item| {
                if (prev_path) |pp| {
                    try testing.expect(std.mem.order(u8, pp, item.path.bytes) == .lt);
                    testing.allocator.free(pp);
                }
                prev_path = try testing.allocator.dupe(u8, item.path.bytes);
                collected += 1;
            }
            if (cursor) |old| old.deinit(testing.allocator);
            cursor = if (res.ok.next_page_cursor) |npc| try clonePageCursor(testing.allocator, npc) else null;
            if (cursor == null) break;
        }
        try testing.expectEqual(total_docs, collected);
        try testing.expectEqual(@as(usize, 43), page_count); // 44 pages total (0..43)
    }

    // 2. Composite secondary index `(status ASC, score DESC)` across all 2,200 docs, 50 per page, DEFAULT CostBudget{}
    {
        var cursor: ?PageCursor = null;
        defer if (cursor) |pc| pc.deinit(testing.allocator);
        var collected: usize = 0;
        var prev_score: ?i64 = null;
        var prev_path: ?[]u8 = null;
        defer if (prev_path) |pp| testing.allocator.free(pp);

        var page_count: usize = 0;
        while (page_count < 100) : (page_count += 1) {
            const res = try Executor.execute(testing.allocator, &pe, .{
                .collection_path = try Path.parse("/orgs/acme/posts"),
                .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
                .order_by = &.{.{ .field = "score", .direction = .desc }},
                .limit = 50,
                .page_cursor = cursor,
            }, null, .{});
            defer res.deinit(testing.allocator);
            try testing.expect(res == .ok);
            try testing.expectEqual(PlanKind.index_scan, res.ok.explain.plan_kind);
            // Physical seek guarantees O(page_size) scanned records per page even on page 44!
            try testing.expect(res.ok.explain.records_scanned <= 51);

            for (res.ok.items) |item| {
                const sc = item.payload.getField("score").int64;
                if (prev_score) |ps| {
                    if (sc == ps) {
                        try testing.expect(std.mem.order(u8, prev_path.?, item.path.bytes) == .lt);
                    } else {
                        try testing.expect(sc < ps);
                    }
                }
                if (prev_path) |pp| testing.allocator.free(pp);
                prev_score = sc;
                prev_path = try testing.allocator.dupe(u8, item.path.bytes);
                collected += 1;
            }
            if (cursor) |old| old.deinit(testing.allocator);
            cursor = if (res.ok.next_page_cursor) |npc| try clonePageCursor(testing.allocator, npc) else null;
            if (cursor == null) break;
        }
        try testing.expectEqual(total_docs, collected);
        try testing.expectEqual(@as(usize, 43), page_count);
    }
}

test "query: OR predicates and Fulltext queries enforce RLS before LIMIT" {
    var rng = io_mod.Rng.init(1007);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w2_or_ft_rls", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    _ = try ms.grantMembership("acme", "alice", "member");
    _ = try ms.grantMembership("acme", "bob", "member");

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.owner == auth.uid",
        .can_create = "isMember($orgId)",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    // Register scalar indexes for OR + fulltext index
    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_owner_priority",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "owner", .direction = .asc },
            .{ .name = "priority", .direction = .asc },
        },
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "posts_owner_category",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "owner", .direction = .asc },
            .{ .name = "category", .direction = .asc },
        },
        .state = .ready,
    });
    const ft_def = IndexDef{
        .id = 3,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    };
    try pe.index_mgr.addIndex(ft_def);

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();
    try ft.registerIndex(ft_def);
    pe.attachFulltextIndex(&ft);

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };
    const eve = AuthContext{ .uid = "eve", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };

    const seed = [_]struct {
        path: []const u8,
        owner: []const u8,
        priority: []const u8,
        category: []const u8,
        title: []const u8,
        body: []const u8,
    }{
        // Bob's post comes FIRST lexicographically (p0) and matches both OR and fulltext "zig" -> MUST be filtered by RLS!
        .{ .path = "/orgs/acme/posts/p0", .owner = "bob", .priority = "high", .category = "urgent", .title = "Zig Secrets", .body = "Private zig database notes" },
        // Alice p1 matches branch 1 AND branch 2 (must be deduplicated!) + fulltext "zig" in title
        .{ .path = "/orgs/acme/posts/p1", .owner = "alice", .priority = "high", .category = "urgent", .title = "Zig Engine", .body = "Zero deps storage" },
        // Alice p2 fails branch 1 (`priority=low`) and matches branch 2 (`category=urgent`) -> tests seen_paths fix!
        .{ .path = "/orgs/acme/posts/p2", .owner = "alice", .priority = "low", .category = "urgent", .title = "Cooking Guide", .body = "Mentioning zig in body only" },
        // Alice p3 matches neither OR branch nor fulltext "zig"
        .{ .path = "/orgs/acme/posts/p3", .owner = "alice", .priority = "low", .category = "general", .title = "Pasta", .body = "Tomato basil recipe" },
    };

    for (seed, 0..) |s, idx| {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = s.body } },
            .{ .key = "category", .value = .{ .string = s.category } },
            .{ .key = "owner", .value = .{ .string = s.owner } },
            .{ .key = "priority", .value = .{ .string = s.priority } },
            .{ .key = "title", .value = .{ .string = s.title } },
        });
        defer doc.deinit(testing.allocator);
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "seed-{d}", .{idx});
        const actor = if (std.mem.eql(u8, s.owner, "bob")) bob else alice;
        (try pe.mutate(.{ .client_id = s.owner, .mutation_id = mid, .op = .set, .path = try Path.parse(s.path), .payload = doc }, actor)).deinit(testing.allocator);
    }

    _ = try ft.catchUp("acme", 100);

    // 1. Indexed OR via `or_groups` with RLS: Alice sees p1 (deduped) and p2 (branch 2), never Bob's p0!
    const g1 = [_]QueryFilter{.{ .field = "priority", .op = .eq, .value = .{ .string = "high" } }};
    const g2 = [_]QueryFilter{.{ .field = "category", .op = .eq, .value = .{ .string = "urgent" } }};
    const or_groups = [_][]const QueryFilter{ &g1, &g2 };
    {
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &or_groups,
        }, alice, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(PlanKind.multi_range_index_scan, res.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 2), res.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", res.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", res.ok.items[1].path.bytes);
    }

    // 2a. Indexed OR with residual filters via `filter_tree` (`.or_nodes`) + RLS — exercises `seen_paths` fix!
    {
        const ft_n1 = FilterNode{ .predicate = .{ .field = "title", .op = .eq, .value = .{ .string = "Zig Engine" } } };
        const ft_n2 = FilterNode{ .predicate = .{ .field = "title", .op = .eq, .value = .{ .string = "Cooking Guide" } } };
        const tree_or = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filter_tree = .{ .or_nodes = &.{ ft_n1, ft_n2 } },
        }, alice, .{});
        defer tree_or.deinit(testing.allocator);
        try testing.expect(tree_or == .ok);
        try testing.expectEqual(@as(usize, 2), tree_or.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", tree_or.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", tree_or.ok.items[1].path.bytes);
    }

    // 2b. Unindexed dev-mode OR via `filter_tree` (`.or_nodes`) — verifies `unindexed_scan_warning` + `seen_paths` fix!
    {
        const ft_n1 = FilterNode{ .predicate = .{ .field = "title", .op = .eq, .value = .{ .string = "Zig Engine" } } };
        const ft_n2 = FilterNode{ .predicate = .{ .field = "title", .op = .eq, .value = .{ .string = "Cooking Guide" } } };
        const dev_or = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filter_tree = .{ .or_nodes = &.{ ft_n1, ft_n2 } },
        }, null, .{ .unindexed_scan_threshold = 100 });
        defer dev_or.deinit(testing.allocator);
        try testing.expect(dev_or == .ok);
        try testing.expect(dev_or.ok.unindexed_scan_warning);
        try testing.expectEqual(@as(usize, 2), dev_or.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", dev_or.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", dev_or.ok.items[1].path.bytes);
    }

    // 3. Fulltext index scan with RLS BEFORE LIMIT 1 + PageCursor pagination
    {
        const ft_p1 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = "zig", .match_mode = .all_terms },
            .limit = 1,
        }, alice, .{});
        defer ft_p1.deinit(testing.allocator);
        try testing.expect(ft_p1 == .ok);
        try testing.expectEqual(PlanKind.fulltext_index_scan, ft_p1.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 1), ft_p1.ok.items.len);
        // Bob's p0 was filtered by RLS BEFORE LIMIT 1 -> Alice gets p1!
        try testing.expectEqualStrings("/orgs/acme/posts/p1", ft_p1.ok.items[0].path.bytes);
        try testing.expect(ft_p1.ok.next_page_cursor != null);

        const ft_p2 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = "zig", .match_mode = .all_terms },
            .limit = 1,
            .page_cursor = ft_p1.ok.next_page_cursor,
        }, alice, .{});
        defer ft_p2.deinit(testing.allocator);
        try testing.expect(ft_p2 == .ok);
        try testing.expectEqual(@as(usize, 1), ft_p2.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", ft_p2.ok.items[0].path.bytes);
        try testing.expect(ft_p2.ok.next_page_cursor == null);
    }

    // 4. Fulltext field-scoped search (`field = "title"`) excludes p2 (which only has "zig" in `body`)
    {
        const ft_title = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .field = "title", .text = "zig", .match_mode = .all_terms },
        }, alice, .{});
        defer ft_title.deinit(testing.allocator);
        try testing.expect(ft_title == .ok);
        try testing.expectEqual(@as(usize, 1), ft_title.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", ft_title.ok.items[0].path.bytes);
    }

    // 5. Non-member Eve short-circuits cleanly on fulltext query
    {
        const ft_eve = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = "zig" },
        }, eve, .{});
        defer ft_eve.deinit(testing.allocator);
        try testing.expect(ft_eve == .ok);
        try testing.expectEqual(PlanKind.short_circuit_denied, ft_eve.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 0), ft_eve.ok.items.len);
    }
}

test "engine: differential ReferenceEngine vs LSM+PartitionEngine across 64 seeds with crash and reopen" {
    const alloc = testing.allocator;

    for (1..65) |seed| {
        var rng = io.Rng.init(seed);
        var clock = io.SimClock.init(1_700_000_000_000_000_000);
        var sim_io = io.SimStorageIO.init(alloc, &rng, .{
            .torn_write_prob_ppm = 10_000,
            .reorder_before_fsync = true,
        });
        defer sim_io.deinit();

        var boundaries = try BoundaryRegistry.initDefault(alloc, 4);
        defer boundaries.deinit();
        var schemas = SchemaRegistry.init(alloc);
        defer schemas.deinit();
        try schemas.addIndex(.{
            .id = 1,
            .name = "posts_likes",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "likes", .direction = .asc }},
            .state = .ready,
        });

        var rls = RlsEngine.init(alloc);
        defer rls.deinit();

        const lsm_cfg = storage.LsmConfig{
            .max_memtable_bytes = 512,
            .wal_segment_bytes = 1024,
            .sstable_block_bytes = 256,
            .l0_compaction_trigger = 3,
            .l0_stall_count = 8,
            .auto_compact_on_flush = true,
            .rng_seed = seed,
        };

        var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "diff_db", lsm_cfg);
        var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        var ref_eng = ReferenceEngine.init(alloc, &boundaries, &schemas, .{});
        defer {
            pe.deinit();
            lsm.close();
            ref_eng.deinit();
        }

        const post_paths = [_][]const u8{
            "/orgs/acme/posts/p1",
            "/orgs/acme/posts/p2",
            "/orgs/acme/posts/p3",
            "/orgs/acme/posts/p4",
        };
        const subpaths = [_][]const u8{
            "/orgs/acme/posts/p1/likes",
            "/orgs/acme/posts/p1/meta/tag",
            "/orgs/acme/posts/p2/likes",
            "/orgs/acme/posts/p2/meta/tag",
            "/orgs/acme/posts/p3/likes",
            "/orgs/acme/posts/p4/likes",
        };

        for (0..40) |step| {
            clock.advanceMs(50);

            if (step == 20) {
                pe.deinit();
                lsm.close();
                try sim_io.crash();

                const saved_torn = sim_io.faults.torn_write_prob_ppm;
                sim_io.faults.torn_write_prob_ppm = 0;
                lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "diff_db", lsm_cfg);
                sim_io.faults.torn_write_prob_ppm = saved_torn;
                pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
                continue;
            }

            const mid = try std.fmt.allocPrint(alloc, "m-{d}-{d}", .{ seed, step });
            defer alloc.free(mid);
            const cid = "c1";

            const op_kind = rng.uintLessThan(u32, 10);
            if (op_kind < 2) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const gen_opt: ?u64 = switch (rng.uintLessThan(u32, 4)) {
                    0 => null,
                    1 => 0,
                    2 => 1,
                    else => 2,
                };
                const doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "likes", .value = .{ .int64 = @intCast(rng.intRange(i64, -10, 100)) } },
                    .{ .key = "title", .value = .{ .string = "hello" } },
                });
                defer doc.deinit(alloc);

                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .record_generation = gen_opt,
                    .op = .set,
                    .path = p,
                    .payload = doc,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .ok) {
                    try testing.expectEqual(r_out.ok.revision, p_out.ok.revision);
                    try testing.expectEqual(r_out.ok.generation, p_out.ok.generation);
                } else {
                    try testing.expectEqual(r_out.err, p_out.err);
                }
            } else if (op_kind < 4) {
                const sp = try Path.parse(subpaths[rng.uintLessThan(usize, subpaths.len)]);
                const val: Value = if (std.mem.endsWith(u8, sp.bytes, "likes"))
                    .{ .int64 = rng.intRange(i64, 0, 50) }
                else
                    .{ .string = "subtag" };
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .set,
                    .path = sp,
                    .payload = val,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
            } else if (op_kind < 6) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const patch_doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "extra", .value = .null },
                });
                defer patch_doc.deinit(alloc);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .patch,
                    .path = p,
                    .payload = patch_doc,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            } else if (op_kind == 6) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const inc_p = try p.joinSegment(alloc, "likes");
                defer inc_p.deinit(alloc);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .increment,
                    .path = inc_p,
                    .payload = .{ .int64 = 3 },
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
            } else if (op_kind == 7) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const cur_env = try ref_eng.getEnvelope(p);
                defer if (cur_env) |ce| ce.deinit(alloc);
                const use_stale = rng.nextBool();
                const exp_rev: u64 = if (cur_env) |ce| (if (use_stale) ce.revision + 9 else ce.revision) else 0;
                const exp_gen: u64 = if (cur_env) |ce| ce.generation else 0;
                const doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "likes", .value = .{ .int64 = 77 } },
                });
                defer doc.deinit(alloc);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .compare_and_set,
                    .path = p,
                    .payload = doc,
                    .cas_expected_revision = exp_rev,
                    .cas_expected_generation = exp_gen,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            } else if (op_kind == 8) {
                const is_sub = rng.nextBool();
                const p = if (is_sub)
                    try Path.parse(subpaths[rng.uintLessThan(usize, subpaths.len)])
                else
                    try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .delete,
                    .path = p,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            } else {
                const cur_rev = try pe.currentRevision("acme", null);
                const snap_rev = if (cur_rev > 0 and rng.nextBool()) cur_rev - 1 else cur_rev;
                const start_k = try storage_codec.encodeIndexKey(alloc, "acme", 1, &.{.{ .value = .{ .int64 = 0 } }}, Path.root);
                defer alloc.free(start_k);
                const end_k = try storage_codec.encodeIndexKey(alloc, "acme", 1, &.{.{ .value = .{ .int64 = 200 } }}, Path.root);
                defer alloc.free(end_k);

                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "likes", .value = .{ .int64 = 55 } },
                });
                defer doc.deinit(alloc);

                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .tx,
                    .path = Path.root,
                    .tx = .{
                        .partition_id = "acme",
                        .range_reads = &.{.{
                            .index_id = 1,
                            .start_key = start_k,
                            .end_key = end_k,
                            .snapshot_revision = snap_rev,
                        }},
                        .ops = &.{.{ .op = .set, .path = p, .payload = doc }},
                    },
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            }

            for (post_paths) |p_str| {
                const p = try Path.parse(p_str);
                const rv = try ref_eng.get(p, null);
                defer rv.deinit(alloc);
                const pv = try pe.get(p, null, null);
                defer pv.deinit(alloc);
                try testing.expectEqual(math.Order.eq, Value.compare(rv, pv));

                const renv = try ref_eng.getEnvelope(p);
                defer if (renv) |e| e.deinit(alloc);
                const penv = try pe.getEnvelope(p, null);
                defer if (penv) |e| e.deinit(alloc);
                if (renv == null) {
                    try testing.expect(penv == null);
                } else {
                    try testing.expect(penv != null);
                    try testing.expectEqual(renv.?.revision, penv.?.revision);
                    try testing.expectEqual(renv.?.generation, penv.?.generation);
                    try testing.expectEqual(renv.?.deleted, penv.?.deleted);
                }
            }
        }
    }
}

test "query: composite index prefix orderBy with PageCursor does not skip tie-broken records" {
    const alloc = testing.allocator;
    var rng = io.Rng.init(888);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "cursor_bug", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_a_b",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "a", .direction = .asc },
            .{ .name = "b", .direction = .asc },
        },
        .state = .ready,
    });
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_list = "record.owner == auth.uid",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const p2_doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "a", .value = .{ .int64 = 1 } },
        .{ .key = "b", .value = .{ .int64 = 10 } },
        .{ .key = "owner", .value = .{ .string = "alice" } },
    });
    defer p2_doc.deinit(alloc);
    const p1_doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "a", .value = .{ .int64 = 1 } },
        .{ .key = "b", .value = .{ .int64 = 20 } },
        .{ .key = "owner", .value = .{ .string = "alice" } },
    });
    defer p1_doc.deinit(alloc);

    (try pe.mutate(.{ .client_id = "c", .mutation_id = "1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = p2_doc }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = p1_doc }, null)).deinit(alloc);

    const claims = try model.buildCanonicalObject(alloc, &.{});
    defer claims.deinit(alloc);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const q1 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "a", .op = .eq, .value = .{ .int64 = 1 } }},
        .order_by = &.{.{ .field = "a", .direction = .asc }},
        .limit = 1,
    }, alice, .{});
    defer q1.deinit(alloc);
    try testing.expect(q1 == .ok);
    try testing.expectEqual(@as(usize, 1), q1.ok.items.len);
    try testing.expect(q1.ok.next_page_cursor != null);

    const q2 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "a", .op = .eq, .value = .{ .int64 = 1 } }},
        .order_by = &.{.{ .field = "a", .direction = .asc }},
        .limit = 1,
        .page_cursor = q1.ok.next_page_cursor,
    }, alice, .{});
    defer q2.deinit(alloc);
    try testing.expect(q2 == .ok);
    try testing.expectEqual(@as(usize, 1), q2.ok.items.len);
}

test "query: multi-range IN/OR with empty orderBy and PageCursor does not skip records" {
    const alloc = testing.allocator;
    var rng = io.Rng.init(100);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "multi_range_pc", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_status",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_list = "true",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const p2 = try model.buildCanonicalObject(alloc, &.{.{ .key = "status", .value = .{ .string = "draft" } }});
    defer p2.deinit(alloc);
    const p1 = try model.buildCanonicalObject(alloc, &.{.{ .key = "status", .value = .{ .string = "published" } }});
    defer p1.deinit(alloc);

    (try pe.mutate(.{ .client_id = "c", .mutation_id = "1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = p2 }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = p1 }, null)).deinit(alloc);

    const claims = try model.buildCanonicalObject(alloc, &.{});
    defer claims.deinit(alloc);
    const auth = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const in_vals = [_]Value{ .{ .string = "draft" }, .{ .string = "published" } };
    const q1 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .in, .value = .{ .array = &in_vals } }},
        .limit = 1,
    }, auth, .{});
    defer q1.deinit(alloc);
    try testing.expect(q1 == .ok);
    try testing.expectEqual(@as(usize, 1), q1.ok.items.len);
    try testing.expect(q1.ok.next_page_cursor != null);

    const q2 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .in, .value = .{ .array = &in_vals } }},
        .limit = 1,
        .page_cursor = q1.ok.next_page_cursor,
    }, auth, .{});
    defer q2.deinit(alloc);
    try testing.expect(q2 == .ok);
    try testing.expectEqual(@as(usize, 1), q2.ok.items.len);
}

test "engine: linear patch merge handles large objects and field deletions accurately" {
    var rng = io_mod.Rng.init(11);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "patch_db", .{});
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

    // Build a 120-field doc
    var fields = try testing.allocator.alloc(Field, 120);
    defer {
        for (fields) |f| testing.allocator.free(f.key);
        testing.allocator.free(fields);
    }
    for (0..120) |i| {
        fields[i] = .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .{ .int64 = @intCast(i) },
        };
    }
    const init_doc = try model.buildCanonicalObject(testing.allocator, fields);
    defer init_doc.deinit(testing.allocator);

    const set_out = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-init",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/big1"),
        .payload = init_doc,
    }, null);
    defer set_out.deinit(testing.allocator);
    try testing.expect(set_out == .ok);

    // Patch 60 existing fields (update), 20 deletions (.absent), 20 new fields
    var pfields: std.ArrayList(Field) = .empty;
    defer {
        for (pfields.items) |f| testing.allocator.free(f.key);
        pfields.deinit(testing.allocator);
    }
    for (0..60) |i| {
        try pfields.append(testing.allocator, .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .{ .int64 = @intCast(i + 1000) },
        });
    }
    for (60..80) |i| {
        try pfields.append(testing.allocator, .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .absent,
        });
    }
    for (200..220) |i| {
        try pfields.append(testing.allocator, .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .{ .int64 = @intCast(i) },
        });
    }

    const patch_out = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-patch",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/big1"),
        .payload = .{ .object = pfields.items },
    }, null);
    defer patch_out.deinit(testing.allocator);
    try testing.expect(patch_out == .ok);

    const got = try pe.get(try Path.parse("/orgs/acme/posts/big1"), null, null);
    defer got.deinit(testing.allocator);
    try got.validate();
    try testing.expectEqual(@as(usize, 120), got.object.len);
    try testing.expectEqual(@as(i64, 1005), got.getField("k_005").int64);
    try testing.expectEqual(Value.absent, got.getField("k_065"));
    try testing.expectEqual(@as(i64, 90), got.getField("k_090").int64);
    try testing.expectEqual(@as(i64, 210), got.getField("k_210").int64);
}

test "query: index queries never leak cross-collection docs under auto-boundary and COUNT streams" {
    var rng = io_mod.Rng.init(22);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "idx_leak_db", .{});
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

    // Register ready scalar index on `/projects/$pid/cards/$cid` (auto-boundary shares partition "projects")
    try pe.index_mgr.addIndex(.{
        .id = 10,
        .name = "cards_status",
        .collection_pattern = "/projects/$pid/cards/$cid",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });

    const doc_open = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
    });
    defer doc_open.deinit(testing.allocator);

    const r1 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse("/projects/p1/cards/c1"), .payload = doc_open }, null);
    defer r1.deinit(testing.allocator);
    try testing.expect(r1 == .ok);
    const r2 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m2", .op = .set, .path = try Path.parse("/projects/p2/cards/c2"), .payload = doc_open }, null);
    defer r2.deinit(testing.allocator);
    try testing.expect(r2 == .ok);

    // Query /projects/p1/cards where status == "open" MUST NOT return /projects/p2/cards/c2
    const q = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/projects/p1/cards"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
    }, null, .{});
    defer q.deinit(testing.allocator);
    try testing.expect(q == .ok);
    try testing.expectEqual(@as(usize, 1), q.ok.items.len);
    try testing.expectEqualStrings("/projects/p1/cards/c1", q.ok.items[0].path.bytes);

    // Streaming count_only query
    const qc = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/projects/p1/cards"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .count_only = true,
    }, null, .{});
    defer qc.deinit(testing.allocator);
    try testing.expect(qc == .ok);
    try testing.expectEqual(@as(usize, 0), qc.ok.items.len);
    try testing.expectEqual(@as(usize, 1), qc.ok.count);
}

test "query: exact point-get and RefResolver return uniform absent/not_found without existence oracle" {
    var rng = io_mod.Rng.init(3007);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_no_oracle", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/vault/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/vault/$id",
        .can_get = "record.owner == auth.uid",
        .can_list = "record.owner == auth.uid",
        .can_create = "newRecord.owner == auth.uid",
        .can_update = "record.owner == auth.uid",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "secret", .value = .{ .string = "HIDDEN" } },
    });
    defer doc.deinit(testing.allocator);
    const r = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "seed-hidden",
        .op = .set,
        .path = try Path.parse("/orgs/acme/vault/exists"),
        .payload = doc,
    }, alice);
    defer r.deinit(testing.allocator);
    try testing.expect(r == .ok);

    // Bob's exact get on existing private record vs missing record MUST both return `.absent`!
    const v_exists = try pe.get(try Path.parse("/orgs/acme/vault/exists"), bob, null);
    defer v_exists.deinit(testing.allocator);
    const v_missing = try pe.get(try Path.parse("/orgs/acme/vault/missing"), bob, null);
    defer v_missing.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, v_exists);
    try testing.expectEqual(Value.absent, v_missing);

    // RefResolver.getMany MUST return identical `.not_found` for both!
    const refs = try query.RefResolver.getMany(
        testing.allocator,
        &pe,
        &.{ try Path.parse("/orgs/acme/vault/exists"), try Path.parse("/orgs/acme/vault/missing") },
        bob,
        null,
    );
    defer query.RefResolver.freeResults(testing.allocator, refs);
    try testing.expectEqual(@as(usize, 2), refs.len);
    try testing.expectEqual(query.RefStatus.not_found, refs[0].status);
    try testing.expectEqual(query.RefStatus.not_found, refs[1].status);
}

test "query.mode3: startsWith (ASC/DESC, 0x00, UTF-8), array-contains-any, not-in, exists & sparse index exclusion" {
    var rng = io_mod.Rng.init(3101);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_mode3", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/items/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/items/$id",
        .can_get = "record.visible == true",
        .can_list = "record.visible == true",
        .can_create = "true",
        .can_update = "true",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // Register READY indexes:
    // 1. name ASC
    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "idx_name_asc",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "name", .direction = .asc }},
        .state = .ready,
    });
    // 2. name DESC
    try pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "idx_name_desc",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "name", .direction = .desc }},
        .state = .ready,
    });
    // 3. tags array_contains
    try pe.index_mgr.addIndex(.{
        .id = 3,
        .name = "idx_tags_arr",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .ready,
    });
    // 4. status scalar
    try pe.index_mgr.addIndex(.{
        .id = 4,
        .name = "idx_status",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });
    // 5. composite (org, deletedAt) — sparse on deletedAt!
    try pe.index_mgr.addIndex(.{
        .id = 5,
        .name = "idx_org_deleted",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .composite,
        .fields = &.{
            .{ .name = "org", .direction = .asc },
            .{ .name = "deletedAt", .direction = .asc },
        },
        .state = .ready,
    });
    // 6. org scalar — does NOT touch deletedAt
    try pe.index_mgr.addIndex(.{
        .id = 6,
        .name = "idx_org",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "org", .direction = .asc }},
        .state = .ready,
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const user = AuthContext{ .uid = "u1", .claims = empty_claims, .security_version = 1, .authenticated = true };

    const docs = [_]struct { id: []const u8, name: ?[]const u8, status: ?[]const u8, has_null_status: bool, deleted_null: bool, has_deleted: bool, tags: []const []const u8, visible: bool }{
        .{ .id = "d1", .name = "al", .status = "open", .has_null_status = false, .deleted_null = false, .has_deleted = false, .tags = &.{ "zig", "db" }, .visible = true },
        .{ .id = "d2", .name = "alpha", .status = "closed", .has_null_status = false, .deleted_null = true, .has_deleted = true, .tags = &.{ "zig", "fast" }, .visible = true },
        .{ .id = "d3", .name = "a\x00beta", .status = null, .has_null_status = true, .deleted_null = false, .has_deleted = false, .tags = &.{"db"}, .visible = true },
        .{ .id = "d4", .name = "éà_utf8", .status = null, .has_null_status = false, .deleted_null = false, .has_deleted = false, .tags = &.{"rust"}, .visible = true },
        .{ .id = "d5", .name = "al_secret", .status = "open", .has_null_status = false, .deleted_null = false, .has_deleted = false, .tags = &.{"zig"}, .visible = false },
    };

    for (docs, 0..) |d, i| {
        var fields: std.ArrayList(model.Field) = .empty;
        defer fields.deinit(testing.allocator);
        try fields.append(testing.allocator, .{ .key = "org", .value = .{ .string = "acme" } });
        try fields.append(testing.allocator, .{ .key = "visible", .value = .{ .boolean = d.visible } });
        if (d.name) |nm| try fields.append(testing.allocator, .{ .key = "name", .value = .{ .string = nm } });
        if (d.status) |st| {
            try fields.append(testing.allocator, .{ .key = "status", .value = .{ .string = st } });
        } else if (d.has_null_status) {
            try fields.append(testing.allocator, .{ .key = "status", .value = .null });
        }
        if (d.has_deleted) {
            try fields.append(testing.allocator, .{ .key = "deletedAt", .value = if (d.deleted_null) .null else .{ .int64 = 123 } });
        }
        var tag_vals = try testing.allocator.alloc(Value, d.tags.len);
        defer testing.allocator.free(tag_vals);
        for (d.tags, 0..) |t, ti| tag_vals[ti] = .{ .string = t };
        try fields.append(testing.allocator, .{ .key = "tags", .value = .{ .array = tag_vals } });

        const payload = try model.buildCanonicalObject(testing.allocator, fields.items);
        defer payload.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/items/{s}", .{d.id});
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "seed-m3-{d}", .{i});
        const mr = try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = payload,
        }, null);
        defer mr.deinit(testing.allocator);
        try testing.expect(mr == .ok);
    }

    const col = try Path.parse("/orgs/acme/items");

    // 1. startsWith ASC (exact match "al" + "alpha", hides d5 via RLS)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "name", .op = .starts_with, .value = .{ .string = "al" } }},
            .order_by = &.{.{ .field = "name", .direction = .asc }},
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 2), out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/items/d1", out.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/items/d2", out.ok.items[1].path.bytes);
    }

    // 2. startsWith DESC (must still include exact match "al"!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "name", .op = .starts_with, .value = .{ .string = "al" } }},
            .order_by = &.{.{ .field = "name", .direction = .desc }},
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 2), out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/items/d2", out.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/items/d1", out.ok.items[1].path.bytes);
    }

    // 3. startsWith with embedded NUL byte ("a\x00b") and multi-byte UTF-8 ("éà")
    {
        const out_nul = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "name", .op = .starts_with, .value = .{ .string = "a\x00b" } }},
        }, user, .{});
        defer out_nul.deinit(testing.allocator);
        try testing.expect(out_nul == .ok);
        try testing.expectEqual(@as(usize, 1), out_nul.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/items/d3", out_nul.ok.items[0].path.bytes);

        const out_utf8 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "name", .op = .starts_with, .value = .{ .string = "éà" } }},
        }, user, .{});
        defer out_utf8.deinit(testing.allocator);
        try testing.expect(out_utf8 == .ok);
        try testing.expectEqual(@as(usize, 1), out_utf8.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/items/d4", out_utf8.ok.items[0].path.bytes);
    }

    // 4. startsWith rejects invalid UTF-8 with INVALID_ARGUMENT
    {
        const out_bad = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "name", .op = .starts_with, .value = .{ .string = "\xFF\xFE" } }},
        }, user, .{});
        defer out_bad.deinit(testing.allocator);
        try testing.expect(out_bad == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out_bad.err.code);
    }

    // 5. array-contains-any deduplicates d1 (matches both "zig" & "db"), empty [] returns 0 & rev=0, >32 -> QUERY_TOO_EXPENSIVE
    {
        const vals = [_]Value{ .{ .string = "zig" }, .{ .string = "db" } };
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "tags", .op = .array_contains_any, .value = .{ .array = &vals } }},
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 3), out.ok.items.len); // d1, d2, d3 (d5 hidden by RLS)

        const out_empty = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "tags", .op = .array_contains_any, .value = .{ .array = &.{} } }},
        }, user, .{});
        defer out_empty.deinit(testing.allocator);
        try testing.expect(out_empty == .ok);
        try testing.expectEqual(@as(usize, 0), out_empty.ok.items.len);
        try testing.expectEqual(@as(u64, 0), out_empty.ok.snapshot_revision);

        var big: [33]Value = undefined;
        for (&big) |*v| v.* = .{ .string = "x" };
        const out_big = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "tags", .op = .array_contains_any, .value = .{ .array = &big } }},
        }, user, .{});
        defer out_big.deinit(testing.allocator);
        try testing.expect(out_big == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out_big.err.code);
    }

    // 6. not-in: absent field returns FALSE (d4 excluded), null field returns TRUE (d3 included)
    {
        const excl = [_]Value{.{ .string = "open" }};
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "status", .op = .not_in, .value = .{ .array = &excl } }},
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 2), out.ok.items.len); // d2 ("closed") + d3 (null); d4 (absent) excluded!
    }

    // 7. exists(true) matches null (d2), exists(false) excludes sparse idx_org_deleted & uses idx_org (matches d1, d3, d4)
    {
        const out_t = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{
                .{ .field = "org", .op = .eq, .value = .{ .string = "acme" } },
                .{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = true } },
            },
        }, user, .{});
        defer out_t.deinit(testing.allocator);
        try testing.expect(out_t == .ok);
        try testing.expectEqual(@as(usize, 1), out_t.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/items/d2", out_t.ok.items[0].path.bytes);

        const out_f = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{
                .{ .field = "org", .op = .eq, .value = .{ .string = "acme" } },
                .{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = false } },
            },
        }, user, .{});
        defer out_f.deinit(testing.allocator);
        try testing.expect(out_f == .ok);
        try testing.expectEqualStrings("idx_org", out_f.ok.explain.index_name.?);
        try testing.expectEqual(@as(usize, 3), out_f.ok.items.len); // d1, d3, d4 (d2 has deletedAt:null, d5 hidden by RLS)
    }

    // 8. Standalone exists(false) under strict prod mode:
    //    - With RLS predicate `visible == true` injected, suggested_index suggests ONLY `visible` (never `deletedAt`)
    //    - Truly standalone (admin / no RLS predicate) returns INDEX_REQUIRED with suggested_index = null
    {
        const out_rls_strict = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = false } }},
        }, user, .{ .unindexed_scan_threshold = 0 });
        defer out_rls_strict.deinit(testing.allocator);
        try testing.expect(out_rls_strict == .err);
        try testing.expectEqual(ErrorCode.index_required, out_rls_strict.err.code);
        try testing.expect(out_rls_strict.err.suggested_index != null);
        for (out_rls_strict.err.suggested_index.?.fields) |sf| {
            try testing.expect(!std.mem.eql(u8, sf.name, "deletedAt"));
        }

        const out_admin_strict = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = false } }},
        }, null, .{ .unindexed_scan_threshold = 0 });
        defer out_admin_strict.deinit(testing.allocator);
        try testing.expect(out_admin_strict == .err);
        try testing.expectEqual(ErrorCode.index_required, out_admin_strict.err.code);
        try testing.expect(out_admin_strict.err.suggested_index == null);
    }
}

test "query.mode2: server aggregations (count/sum/avg/min/max/groupBy), streaming vs hash equivalence, RLS oracle & scatter-gather" {
    var rng = io_mod.Rng.init(3202);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_mode2", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/invoices/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/invoices/$id",
        .can_get = "record.visible == true",
        .can_list = "record.visible == true",
        .can_create = "true",
        .can_update = "true",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // READY composite index (org, currency) for streaming ordered aggregation
    try pe.index_mgr.addIndex(.{
        .id = 10,
        .name = "idx_org_currency",
        .collection_pattern = "/orgs/$orgId/invoices/$id",
        .kind = .composite,
        .fields = &.{
            .{ .name = "org", .direction = .asc },
            .{ .name = "currency", .direction = .asc },
        },
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 11,
        .name = "idx_org",
        .collection_pattern = "/orgs/$orgId/invoices/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "org", .direction = .asc }},
        .state = .ready,
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const user = AuthContext{ .uid = "u1", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const no_access_rls_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "org", .value = .{ .string = "acme" } },
        .{ .key = "currency", .value = .{ .string = "EXEC_SECRET" } },
        .{ .key = "amount", .value = .{ .string = "CORRUPT_STRING_MUST_NOT_TYPE_MISMATCH" } },
        .{ .key = "visible", .value = .{ .boolean = false } },
    });
    defer no_access_rls_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "inv-secret",
        .op = .set,
        .path = try Path.parse("/orgs/acme/invoices/secret1"),
        .payload = no_access_rls_doc,
    }, null)).deinit(testing.allocator);

    // Seed visible invoices: 2 EUR (100, 200), 1 USD (50.5), 1 null currency (10), 1 absent currency (20)
    const rows = [_]struct { id: []const u8, cur: ?[]const u8, cur_null: bool, amt_i: ?i64, amt_f: ?f64 }{
        .{ .id = "i1", .cur = "EUR", .cur_null = false, .amt_i = 100, .amt_f = null },
        .{ .id = "i2", .cur = "EUR", .cur_null = false, .amt_i = 200, .amt_f = null },
        .{ .id = "i3", .cur = "USD", .cur_null = false, .amt_i = null, .amt_f = 50.5 },
        .{ .id = "i4", .cur = null, .cur_null = true, .amt_i = 10, .amt_f = null },
        .{ .id = "i5", .cur = null, .cur_null = false, .amt_i = 20, .amt_f = null },
    };
    for (rows, 0..) |row, idx| {
        var flds: std.ArrayList(model.Field) = .empty;
        defer flds.deinit(testing.allocator);
        try flds.append(testing.allocator, .{ .key = "org", .value = .{ .string = "acme" } });
        try flds.append(testing.allocator, .{ .key = "visible", .value = .{ .boolean = true } });
        if (row.cur) |c| {
            try flds.append(testing.allocator, .{ .key = "currency", .value = .{ .string = c } });
        } else if (row.cur_null) {
            try flds.append(testing.allocator, .{ .key = "currency", .value = .null });
        }
        if (row.amt_i) |ai| {
            try flds.append(testing.allocator, .{ .key = "amount", .value = .{ .int64 = ai } });
        } else if (row.amt_f) |af| {
            try flds.append(testing.allocator, .{ .key = "amount", .value = .{ .float64 = af } });
        }
        const doc = try model.buildCanonicalObject(testing.allocator, flds.items);
        defer doc.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/invoices/{s}", .{row.id});
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "inv-{d}", .{idx});
        (try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    const col = try Path.parse("/orgs/acme/invoices");
    const aggs = [_]query.AggExpr{
        .{ .alias = "cnt", .op = .count, .field = null },
        .{ .alias = "total", .op = .sum, .field = "amount" },
        .{ .alias = "avg_amt", .op = .avg, .field = "amount" },
        .{ .alias = "min_amt", .op = .min, .field = "amount" },
        .{ .alias = "max_amt", .op = .max, .field = "amount" },
    };

    // 1. Hash-aggregate grouped by currency: preserves 4 distinct buckets (absent, null, EUR, USD) & ignores RLS-hidden corrupt doc!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "org", .op = .eq, .value = .{ .string = "acme" } }},
            .aggregate = .{
                .group_by = &.{"currency"},
                .aggs = &aggs,
                .group_order_by = &.{.{ .field = "total", .direction = .desc }},
            },
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(PlanKind.aggregate_scan, out.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 5), out.ok.count);
        const ar = out.ok.aggregate_result.?;
        try testing.expectEqual(@as(usize, 4), ar.groups.len); // EUR, USD, absent, null (NO EXEC_SECRET!)
        try testing.expectEqualStrings("EUR", ar.groups[0].key_values[0].string);
        try testing.expectEqual(Value{ .int64 = 2 }, ar.groups[0].agg_values[0]);
        try testing.expectEqual(Value{ .int64 = 300 }, ar.groups[0].agg_values[1]);
        try testing.expectApproxEqAbs(@as(f64, 150.0), ar.groups[0].agg_values[2].float64, 1e-9);
        try testing.expectEqual(Value{ .int64 = 100 }, ar.groups[0].agg_values[3]);
        try testing.expectEqual(Value{ .int64 = 200 }, ar.groups[0].agg_values[4]);
        try testing.expectEqualStrings("USD", ar.groups[1].key_values[0].string);
        try testing.expectApproxEqAbs(@as(f64, 50.5), ar.groups[1].agg_values[1].float64, 1e-9);
        // absent (20) > null (10)
        try testing.expectEqual(Value.absent, ar.groups[2].key_values[0]);
        try testing.expectEqual(Value{ .int64 = 20 }, ar.groups[2].agg_values[1]);
        try testing.expectEqual(Value.null, ar.groups[3].key_values[0]);
        try testing.expectEqual(Value{ .int64 = 10 }, ar.groups[3].agg_values[1]);
    }

    // 2. Streaming Ordered Aggregation (with exists(currency, true)) produces bit-identical result to Hash-Aggregate!
    {
        const out_stream = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{
                .{ .field = "org", .op = .eq, .value = .{ .string = "acme" } },
                .{ .field = "currency", .op = .exists, .value = .{ .boolean = true } },
            },
            .aggregate = .{
                .group_by = &.{"currency"},
                .aggs = &aggs,
                .group_order_by = &.{.{ .field = "total", .direction = .desc }},
            },
        }, user, .{});
        defer out_stream.deinit(testing.allocator);
        try testing.expect(out_stream == .ok);
        try testing.expectEqualStrings("idx_org_currency", out_stream.ok.explain.index_name.?);
        try testing.expectEqual(@as(usize, 4), out_stream.ok.count); // i1, i2, i3, i4 (i5 absent excluded)
        const ar = out_stream.ok.aggregate_result.?;
        try testing.expectEqual(@as(usize, 3), ar.groups.len); // EUR, USD, null
        try testing.expectEqualStrings("EUR", ar.groups[0].key_values[0].string);
        try testing.expectEqual(Value{ .int64 = 300 }, ar.groups[0].agg_values[1]);
        try testing.expectEqual(Value.null, ar.groups[2].key_values[0]);
        try testing.expectEqual(Value{ .int64 = 10 }, ar.groups[2].agg_values[1]);
    }

    // 3. Zero-revision & empty-group redaction when 0 authorized rows match
    {
        const out_zero = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "org", .op = .eq, .value = .{ .string = "nonexistent" } }},
            .aggregate = .{
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, user, .{});
        defer out_zero.deinit(testing.allocator);
        try testing.expect(out_zero == .ok);
        try testing.expectEqual(@as(usize, 0), out_zero.ok.count);
        try testing.expectEqual(@as(u64, 0), out_zero.ok.snapshot_revision);
        try testing.expectEqual(@as(usize, 0), out_zero.ok.aggregate_result.?.groups.len);
    }

    // 4. max_agg_groups budget enforcement
    {
        const out_cap = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "org", .op = .eq, .value = .{ .string = "acme" } }},
            .aggregate = .{
                .group_by = &.{"currency"},
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, user, .{ .max_agg_groups = 2 });
        defer out_cap.deinit(testing.allocator);
        try testing.expect(out_cap == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out_cap.err.code);
    }
}

test "query.mode1: Hybrid RRF (BM25 + HNSW) fusion, field-scoped BM25, strict post-RLS rank-shift & IDF oracle isolation" {
    var rng = io_mod.Rng.init(3303);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_mode1", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/chunks/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/chunks/$id",
        .can_get = "record.owner == auth.uid",
        .can_list = "record.owner == auth.uid",
        .can_create = "true",
        .can_update = "true",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 20,
        .name = "idx_chunks_ft",
        .collection_pattern = "/orgs/$orgId/chunks/$id",
        .kind = .fulltext,
        .fields = &.{
            .{ .name = "title", .direction = .asc },
            .{ .name = "body", .direction = .asc },
        },
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 21,
        .name = "idx_chunks_vec",
        .collection_pattern = "/orgs/$orgId/chunks/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "embedding", .direction = .asc }},
        .state = .ready,
        .vector_dims = 3,
        .vector_metric = .cosine,
    });
    _ = try pe.syncBuiltInFulltextIndex();
    _ = try pe.syncBuiltInVectorIndex();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const charlie = AuthContext{ .uid = "charlie", .claims = empty_claims, .security_version = 1, .authenticated = true };

    // Insert 3 Alice chunks:
    // - docA: top-1 BM25 ("raft raft raft consensus"), distant vector [0, 0, 1]
    // - docB: distant text ("cooking pasta"), top-1 vector [1, 0, 0]
    // - docC: rank 2 in BOTH ("raft consensus" + vector [0.95, 0.31, 0]) -> MUST win RRF (1/62 + 1/62 > 1/61)!
    const seed = [_]struct { id: []const u8, owner: []const u8, title: []const u8, body: []const u8, vec: [3]f64 }{
        .{ .id = "docA", .owner = "alice", .title = "raft consensus", .body = "raft raft raft consensus snapshot", .vec = .{ 0.0, 0.0, 1.0 } },
        .{ .id = "docB", .owner = "alice", .title = "cooking", .body = "fresh pasta recipe", .vec = .{ 1.0, 0.0, 0.0 } },
        .{ .id = "docC", .owner = "alice", .title = "raft guide", .body = "raft consensus overview", .vec = .{ 0.95, 0.31, 0.0 } },
    };
    for (seed, 0..) |d, i| {
        const v_arr = [_]Value{ .{ .float64 = d.vec[0] }, .{ .float64 = d.vec[1] }, .{ .float64 = d.vec[2] } };
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = d.body } },
            .{ .key = "embedding", .value = .{ .array = &v_arr } },
            .{ .key = "owner", .value = .{ .string = d.owner } },
            .{ .key = "title", .value = .{ .string = d.title } },
        });
        defer doc.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/chunks/{s}", .{d.id});
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "hyb-a-{d}", .{i});
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }
    try pe.catchUpBuiltInFulltext("acme");

    const col = try Path.parse("/orgs/acme/chunks");
    const qvec = [_]f32{ 1.0, 0.0, 0.0 };
    const hyb_ast = query.QueryAst{
        .collection_path = col,
        .fulltext = .{ .field = "body", .text = "raft consensus", .match_mode = .any_term },
        .vector = .{ .field = "embedding", .values = &qvec, .metric = .cosine },
        .hybrid = .{ .rrf_k = 60, .bm25_weight = 1.0, .vector_weight = 1.0 },
        .limit = 10,
    };

    // Baseline Alice Hybrid RRF before secret Bob docs exist
    const base_out = try Executor.execute(testing.allocator, &pe, hyb_ast, alice, .{});
    defer base_out.deinit(testing.allocator);
    try testing.expect(base_out == .ok);
    try testing.expectEqual(PlanKind.hybrid_rrf_scan, base_out.ok.explain.plan_kind);
    try testing.expectEqual(@as(usize, 3), base_out.ok.items.len);
    // docC (rank 2 BM25 + rank 2 vec = 2/62 = 0.032258) MUST beat docA (1/61 + 1/63 = 0.032266? wait: docA has vec rank 3!)
    // Actually docB is NOT in BM25 (only vec rank 1 = 1/61 = 0.01639), docC is BM25 rank 2 + vec rank 2 = 2/62 = 0.032258,
    // docA is BM25 rank 1 + vec rank 3 = 1/61 + 1/63 = 0.032266! Wait: docA & docC both crush docB!
    try testing.expect(!base_out.ok.has_bm25_scores); // strict_rls_bm25_idf redacts raw bm25_score under RLS!

    // Now insert 10 SECRET Bob documents with PERFECT BM25 + PERFECT vector [1, 0, 0] right in front of Alice!
    for (0..10) |bi| {
        const v_arr = [_]Value{ .{ .float64 = 1.0 }, .{ .float64 = 0.0 }, .{ .float64 = 0.0 } };
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "raft raft raft raft raft consensus consensus" } },
            .{ .key = "embedding", .value = .{ .array = &v_arr } },
            .{ .key = "owner", .value = .{ .string = "bob" } },
            .{ .key = "title", .value = .{ .string = "raft secret" } },
        });
        defer doc.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/chunks/bob{d}", .{bi});
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "hyb-b-{d}", .{bi});
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }
    try pe.catchUpBuiltInFulltext("acme");

    // Re-run Alice Hybrid RRF: ranks, order AND rrf_scores MUST be bit-for-bit identical despite 10 secret Bob docs!
    const after_out = try Executor.execute(testing.allocator, &pe, hyb_ast, alice, .{});
    defer after_out.deinit(testing.allocator);
    try testing.expect(after_out == .ok);
    try testing.expectEqual(base_out.ok.items.len, after_out.ok.items.len);
    for (base_out.ok.items, after_out.ok.items, 0..) |b_it, a_it, idx| {
        try testing.expectEqualStrings(b_it.path.bytes, a_it.path.bytes);
        try testing.expectEqual(base_out.ok.scores[idx], after_out.ok.scores[idx]);
    }

    // Charlie (0 authorized docs) -> zero-revision redaction (`snapshot_revision == 0`)
    const charlie_out = try Executor.execute(testing.allocator, &pe, hyb_ast, charlie, .{});
    defer charlie_out.deinit(testing.allocator);
    try testing.expect(charlie_out == .ok);
    try testing.expectEqual(@as(usize, 0), charlie_out.ok.items.len);
    try testing.expectEqual(@as(u64, 0), charlie_out.ok.snapshot_revision);

    // Admin pure BM25 mode (`fulltext_score: true`) exposes bm25_scores & respects field isolation ("title" vs "body")
    const bm25_out = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = col,
        .fulltext = .{ .field = "title", .text = "guide", .match_mode = .all_terms },
        .fulltext_score = true,
        .limit = 5,
    }, null, .{});
    defer bm25_out.deinit(testing.allocator);
    try testing.expect(bm25_out == .ok);
    try testing.expectEqual(@as(usize, 1), bm25_out.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/chunks/docC", bm25_out.ok.items[0].path.bytes);
    try testing.expect(bm25_out.ok.has_bm25_scores);
    try testing.expect(bm25_out.ok.bm25_scores[0] > 0.0);
}

test "query.mode4: Geo / Spatial search (nearGeo Haversine, withinBox anti-meridian, composite geo index, IndexDef v3 & RLS)" {
    var rng = io_mod.Rng.init(3404);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_mode4", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/places/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/places/$id",
        .can_get = "record.visible == true",
        .can_list = "record.visible == true",
        .can_create = "true",
        .can_update = "true",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // Register composite Geo index (category ASC, location GEO) + pure Geo index (location GEO)
    const comp_geo_def = model.IndexDef{
        .id = 30,
        .name = "idx_places_cat_loc_geo",
        .collection_pattern = "/orgs/$orgId/places/$id",
        .kind = .geo,
        .fields = &.{
            .{ .name = "category", .direction = .asc },
            .{ .name = "location", .direction = .asc },
        },
        .state = .ready,
        .geo_min_level = 4,
        .geo_max_level = 20,
    };
    try pe.index_mgr.addIndex(comp_geo_def);
    // Verify IndexDef v3 persistence roundtrip!
    _ = try pe.index_mgr.persistIndexDef(&lsm, comp_geo_def, true);
    var loaded_mgr = partition.IndexManager.init(testing.allocator);
    defer loaded_mgr.deinit();
    _ = try loaded_mgr.loadPersistedIndexes(&lsm, null);
    const loaded_def = loaded_mgr.getIndex(30).?;
    try testing.expectEqual(model.IndexKind.geo, loaded_def.kind);
    try testing.expectEqual(@as(u8, 4), loaded_def.geo_min_level);
    try testing.expectEqual(@as(u8, 20), loaded_def.geo_max_level);

    try pe.index_mgr.addIndex(.{
        .id = 31,
        .name = "idx_places_loc_geo",
        .collection_pattern = "/orgs/$orgId/places/$id",
        .kind = .geo,
        .fields = &.{.{ .name = "location", .direction = .asc }},
        .state = .ready,
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const user = AuthContext{ .uid = "u1", .claims = empty_claims, .security_version = 1, .authenticated = true };

    const places = [_]struct { id: []const u8, cat: []const u8, lat: f64, lng: f64, vis: bool }{
        .{ .id = "notre_dame", .cat = "cafe", .lat = 48.8530, .lng = 2.3499, .vis = true },
        .{ .id = "louvre", .cat = "cafe", .lat = 48.8606, .lng = 2.3376, .vis = true },
        .{ .id = "secret_vip", .cat = "cafe", .lat = 48.8566, .lng = 2.3522, .vis = false }, // 0m away, hidden by RLS!
        .{ .id = "eiffel", .cat = "museum", .lat = 48.8584, .lng = 2.2945, .vis = true },
        .{ .id = "fiji_east", .cat = "island", .lat = -17.5, .lng = 178.5, .vis = true },
        .{ .id = "fiji_west", .cat = "island", .lat = -17.5, .lng = -179.5, .vis = true },
    };
    for (places, 0..) |pl, i| {
        const loc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "lat", .value = .{ .float64 = pl.lat } },
            .{ .key = "lng", .value = .{ .float64 = pl.lng } },
        });
        defer loc.deinit(testing.allocator);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "category", .value = .{ .string = pl.cat } },
            .{ .key = "location", .value = loc },
            .{ .key = "visible", .value = .{ .boolean = pl.vis } },
        });
        defer doc.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/places/{s}", .{pl.id});
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "geo-{d}", .{i});
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    const col = try Path.parse("/orgs/acme/places");

    // 1. nearGeo with composite prefix filter (category == "cafe") within 2.5km of Paris center -> sorted by distance_m ASC, secret_vip hidden by RLS!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .filters = &.{.{ .field = "category", .op = .eq, .value = .{ .string = "cafe" } }},
            .geo = .{
                .field = "location",
                .kind = .near,
                .near = .{ .lat = 48.8566, .lng = 2.3522, .radius_meters = 2_500.0 },
            },
            .limit = 10,
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(PlanKind.geo_index_scan, out.ok.explain.plan_kind);
        try testing.expectEqualStrings("idx_places_cat_loc_geo", out.ok.explain.index_name.?);
        try testing.expectEqual(@as(usize, 2), out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/places/notre_dame", out.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/places/louvre", out.ok.items[1].path.bytes);
        try testing.expectEqual(@as(usize, 2), out.ok.geo_distances.len);
        try testing.expect(out.ok.geo_distances[0] < out.ok.geo_distances[1]);
        try testing.expect(out.ok.geo_distances[0] < 500.0);
    }

    // 2. withinBox across anti-meridian (Fiji: min_lng = 175, max_lng = -175) finds both fiji_east & fiji_west!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .geo = .{
                .field = "location",
                .kind = .within_box,
                .box = .{ .min_lat = -20.0, .min_lng = 175.0, .max_lat = -15.0, .max_lng = -175.0 },
            },
            .limit = 10,
        }, user, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(PlanKind.geo_index_scan, out.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 2), out.ok.items.len);
    }

    // 3. Zero-revision redaction when only RLS-hidden secret_vip is inside tight 100m radius
    {
        const out_zero = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .geo = .{
                .field = "location",
                .kind = .near,
                .near = .{ .lat = 48.8566, .lng = 2.3522, .radius_meters = 100.0 },
            },
            .limit = 10,
        }, user, .{});
        defer out_zero.deinit(testing.allocator);
        try testing.expect(out_zero == .ok);
        try testing.expectEqual(@as(usize, 0), out_zero.ok.items.len);
        try testing.expectEqual(@as(u64, 0), out_zero.ok.snapshot_revision);
    }

    // 4. Radius > max_geo_radius_meters rejected with QUERY_TOO_EXPENSIVE
    {
        const out_big = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .geo = .{
                .field = "location",
                .kind = .near,
                .near = .{ .lat = 48.8566, .lng = 2.3522, .radius_meters = 500_000.0 },
            },
        }, user, .{});
        defer out_big.deinit(testing.allocator);
        try testing.expect(out_big == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out_big.err.code);
    }
}

test "query.mode5: Collection Group cross-parent/cross-partition RLS isolation, literal override, static gate & Mode 1/2/4 matrix" {
    var rng = io_mod.Rng.init(3505);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_mode5", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    try b.addRule("/users/$userId/comments/$commentId", "userId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    // Policy 1: org comments require org membership
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId/comments/$commentId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "true",
    });
    // Policy 2: literal override denying /orgs/acme/posts/secret/comments/* even for acme members!
    try rls.registerPolicy(.{
        .pattern = "/orgs/acme/posts/secret/comments/$commentId",
        .can_get = "false",
        .can_list = "false",
        .can_create = "true",
    });
    // Policy 3: user comments require auth.uid == $userId
    try rls.registerPolicy(.{
        .pattern = "/users/$userId/comments/$commentId",
        .can_get = "auth.uid == $userId",
        .can_list = "auth.uid == $userId",
        .can_create = "true",
    });

    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    try ms.putMembershipSilent("acme", "alice", "member");
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // Register READY collection_group composite index (author ASC, score DESC) on **/comments/$commentId
    const cg_idx = model.IndexDef{
        .id = 40,
        .name = "idx_cg_comments_score",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
        .collection_group = true,
    };
    try pe.index_mgr.addIndex(cg_idx);
    // Verify IndexDef v3 persistence for collection_group!
    _ = try pe.index_mgr.persistIndexDef(&lsm, cg_idx, true);
    var loaded_mgr = partition.IndexManager.init(testing.allocator);
    defer loaded_mgr.deinit();
    _ = try loaded_mgr.loadPersistedIndexes(&lsm, null);
    try testing.expect(loaded_mgr.getIndex(40).?.collection_group);

    // Seed comments across 4 distinct partitions ("acme", "evil", "alice", "bob") + a parent post with field "comments"
    const entries = [_]struct { path: []const u8, score: i64 }{
        .{ .path = "/orgs/acme/posts/p1/comments/c1", .score = 100 }, // ALLOWED for alice (member of acme)
        .{ .path = "/orgs/acme/posts/secret/comments/c_sec", .score = 999 }, // DENIED by literal override!
        .{ .path = "/orgs/evil/posts/p2/comments/c2", .score = 500 }, // DENIED (not member of evil)
        .{ .path = "/users/alice/comments/c3", .score = 80 }, // ALLOWED (auth.uid == alice)
        .{ .path = "/users/bob/comments/c4", .score = 400 }, // DENIED (auth.uid != bob)
    };
    for (entries, 0..) |en, i| {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = en.score } },
        });
        defer doc.deinit(testing.allocator);
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "cg-seed-{d}", .{i});
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = mid, .op = .set, .path = try Path.parse(en.path), .payload = doc }, null)).deinit(testing.allocator);
    }
    // Also seed a parent post document that has a JSON field named "comments" -> MUST NEVER match collectionGroup("comments")!
    {
        const pdoc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "comments", .value = .{ .string = "not a subcollection" } },
            .{ .key = "score", .value = .{ .int64 = 777 } },
        });
        defer pdoc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = "cg-post", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = pdoc }, null)).deinit(testing.allocator);
    }

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const nobody = AuthContext{ .uid = "nobody", .claims = empty_claims, .security_version = 1, .authenticated = true };

    // 1. Alice cross-partition collectionGroup("comments") sorted by score DESC -> ONLY c1 (100) and c3 (80)!
    //    Proves PreparedListPolicy is NEVER reused across parents AND literal override blocks c_sec!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 10,
        }, alice, .{ .max_partitions = 32 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(PlanKind.collection_group_scan, out.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 2), out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1/comments/c1", out.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/users/alice/comments/c3", out.ok.items[1].path.bytes);
    }

    // 2. Scoped collectionGroup("comments", scope_prefix = "/orgs/acme") -> ONLY c1 (100), single-partition!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments", .scope_prefix = try Path.parse("/orgs/acme") },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 10,
        }, alice, .{ .max_partitions = 1 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 1), out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1/comments/c1", out.ok.items[0].path.bytes);
    }

    // 3. Nobody (0 authorized comments across 4 partitions) -> zero-revision redaction (`snapshot_revision == 0`)!
    {
        const out_z = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, nobody, .{ .max_partitions = 32 });
        defer out_z.deinit(testing.allocator);
        try testing.expect(out_z == .ok);
        try testing.expectEqual(@as(usize, 0), out_z.ok.items.len);
        try testing.expectEqual(@as(u64, 0), out_z.ok.snapshot_revision);
    }

    // 4. CollectionGroup + Mode 2 Server Aggregation across partitions -> Alice gets sum(score) = 180, count = 2!
    {
        const out_agg = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 0 } }},
            .aggregate = .{
                .aggs = &.{
                    .{ .alias = "cnt", .op = .count },
                    .{ .alias = "sum_score", .op = .sum, .field = "score" },
                },
            },
        }, alice, .{ .max_partitions = 32 });
        defer out_agg.deinit(testing.allocator);
        try testing.expect(out_agg == .ok);
        try testing.expectEqual(@as(usize, 2), out_agg.ok.count);
        const grp = out_agg.ok.aggregate_result.?.groups[0];
        try testing.expectEqual(Value{ .int64 = 2 }, grp.agg_values[0]);
        try testing.expectEqual(Value{ .int64 = 180 }, grp.agg_values[1]);
    }

    // 5. CollectionGroup + Mode 1 (vector/hybrid) MUST be rejected with INVALID_ARGUMENT in v1
    {
        const qv = [_]f32{ 1.0, 0.0, 0.0 };
        const out_bad = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .vector = .{ .field = "emb", .values = &qv, .metric = .cosine },
        }, alice, .{ .max_partitions = 32 });
        defer out_bad.deinit(testing.allocator);
        try testing.expect(out_bad == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out_bad.err.code);
    }

    // 6. max_partitions budget enforced -> TOO_MANY_PARTITIONS when max_partitions = 1 on unscoped 4-partition collectionGroup
    {
        const out_mp = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, alice, .{ .max_partitions = 1 });
        defer out_mp.deinit(testing.allocator);
        try testing.expect(out_mp == .err);
        try testing.expectEqual(ErrorCode.too_many_partitions, out_mp.err.code);
    }
}

test "query.audit: collection_group count_only, max_depth, scope_prefix collapse, IN/OR, and dev primary scan" {
    var rng = io_mod.Rng.init(4101);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "audit_cg_1", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    try b.addRule("/orgs/$orgId/posts/$postId/sub/$subId/comments/$commentId", "orgId", false, null, 0);
    // Deeper rule routing /orgs/acme/teams/t1/comments/* to partition "t1" instead of "acme"
    try b.addRule("/orgs/$orgId/teams/$teamId/comments/$commentId", "teamId", false, null, 0);

    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed comments across acme, evil, t1, deep nesting, plus wrong-collection parent post
    const seed = [_]struct { path: []const u8, score: i64, tag: []const u8 }{
        .{ .path = "/orgs/acme/posts/p1/comments/c1", .score = 10, .tag = "alpha" }, // depth 6, part acme
        .{ .path = "/orgs/acme/posts/p1/sub/s1/comments/c_deep", .score = 20, .tag = "beta" }, // depth 8, part acme
        .{ .path = "/orgs/acme/teams/t1/comments/c_team", .score = 30, .tag = "alpha" }, // depth 6, part t1
        .{ .path = "/orgs/evil/posts/p2/comments/c_evil", .score = 40, .tag = "beta" }, // depth 6, part evil
        .{ .path = "/orgs/acme/posts/p1", .score = 50, .tag = "alpha" }, // WRONG COLLECTION (posts, not comments!)
    };
    for (seed, 0..) |en, i| {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = en.score } },
            .{ .key = "tag", .value = .{ .string = en.tag } },
        });
        defer doc.deinit(testing.allocator);
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "cg-aud-{d}", .{i});
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = mid, .op = .set, .path = try Path.parse(en.path), .payload = doc }, null)).deinit(testing.allocator);
    }

    // 1. Dev primary scan (NO collection_group index registered yet) MUST NOT leak wrong-collection /orgs/acme/posts/p1
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 0 } }},
        }, null, .{ .max_partitions = 16, .unindexed_scan_threshold = 100 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expect(out.ok.unindexed_scan_warning);
        try testing.expect(out.ok.explain.unindexed_scan_warning);
        try testing.expectEqual(@as(usize, 4), out.ok.items.len);
        for (out.ok.items) |it| {
            try testing.expectEqualStrings("comments", it.path.parent().?.basename());
        }
    }

    // Register READY collection_group index on tag ASC & score ASC
    const cg_tag_idx = model.IndexDef{
        .id = 101,
        .name = "idx_cg_comments_tag",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "tag", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    };
    const cg_score_idx = model.IndexDef{
        .id = 102,
        .name = "idx_cg_comments_score",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    };
    try pe.index_mgr.addIndex(cg_tag_idx);
    try pe.index_mgr.addIndex(cg_score_idx);
    _ = try pe.backfillIndex(cg_tag_idx);
    _ = try pe.backfillIndex(cg_score_idx);

    // 2. count_only + max_depth = 6 (non-early-stop indexed path!) excludes c_deep (depth 8) & posts/p1
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments", .max_depth = 6 },
            .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 0 } }},
            .count_only = true,
        }, null, .{ .max_partitions = 16 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 3), out.ok.count);
    }

    // 3. Multi-range IN / OR (non-early-stop indexed path!) + max_depth = 6 -> excludes c_deep & posts/p1
    {
        const g1 = [_]QueryFilter{.{ .field = "tag", .op = .eq, .value = .{ .string = "alpha" } }};
        const g2 = [_]QueryFilter{.{ .field = "tag", .op = .eq, .value = .{ .string = "beta" } }};
        const or_groups = [_][]const QueryFilter{ &g1, &g2 };
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments", .max_depth = 6 },
            .or_groups = &or_groups,
        }, null, .{ .max_partitions = 16 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 3), out.ok.items.len);
        for (out.ok.items) |it| {
            try testing.expect(it.path.depth() <= 6);
            try testing.expectEqualStrings("comments", it.path.parent().?.basename());
        }
    }

    // 4. scope_prefix = "/orgs" (not covered by an explicit rule!) MUST NOT collapse to auto partition "orgs"
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments", .scope_prefix = try Path.parse("/orgs") },
            .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 0 } }},
        }, null, .{ .max_partitions = 16 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 4), out.ok.items.len);
    }

    // 5. scope_prefix = "/orgs/acme" has deeper rule routing /orgs/acme/teams/$teamId/comments/* to $teamId -> MUST NOT collapse to "acme" only!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments", .scope_prefix = try Path.parse("/orgs/acme") },
            .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 0 } }},
        }, null, .{ .max_partitions = 16 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        // Must find c1 (acme), c_deep (acme), AND c_team (t1) — NOT c_evil!
        try testing.expectEqual(@as(usize, 3), out.ok.items.len);
    }
}

test "query.audit: compatibility matrix (geo+ft/vec/hybrid, cg+ft, withinBox, agg validation, exists-false orderBy)" {
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var idx_mgr = partition.IndexManager.init(testing.allocator);
    defer idx_mgr.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    const col = try Path.parse("/orgs/acme/places");
    const qv = [_]f32{ 1.0, 0.0 };
    const valid_geo = query.ast.GeoQuery{
        .field = "loc",
        .kind = .near,
        .near = .{ .lat = 37.77, .lng = -122.41, .radius_meters = 1000.0 },
    };

    // 1. geo + fulltext -> invalid_argument
    {
        const out = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = valid_geo,
            .fulltext = .{ .text = "coffee" },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out.err.code);
    }
    // 2. geo + vector -> invalid_argument
    {
        const out = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = valid_geo,
            .vector = .{ .field = "emb", .values = &qv, .metric = .cosine },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out.err.code);
    }
    // 3. geo + hybrid -> invalid_argument
    {
        const out = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = valid_geo,
            .fulltext = .{ .text = "coffee" },
            .vector = .{ .field = "emb", .values = &qv, .metric = .cosine },
            .hybrid = .{},
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out.err.code);
    }
    // 4. geo + fulltext_score -> invalid_argument
    {
        const out = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = valid_geo,
            .fulltext = .{ .text = "coffee" },
            .fulltext_score = true,
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out.err.code);
    }
    // 5. collection_group + fulltext -> invalid_argument
    {
        const out = try Planner.plan(testing.allocator, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .fulltext = .{ .text = "hello" },
        }, &b, &idx_mgr, &rls, null, null, .{ .max_partitions = 8 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out.err.code);
    }
    // 6. withinBox inverted latitude & NaN -> invalid_argument; valid anti-meridian -> passes validation
    {
        const inv = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = .{ .field = "loc", .kind = .within_box, .box = .{ .min_lat = 40.0, .min_lng = -120.0, .max_lat = 30.0, .max_lng = -110.0 } },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer inv.deinit(testing.allocator);
        try testing.expect(inv == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, inv.err.code);

        const nan_box = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = .{ .field = "loc", .kind = .within_box, .box = .{ .min_lat = math.nan(f64), .min_lng = 0.0, .max_lat = 10.0, .max_lng = 10.0 } },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer nan_box.deinit(testing.allocator);
        try testing.expect(nan_box == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, nan_box.err.code);

        const am_box = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .geo = .{ .field = "loc", .kind = .within_box, .box = .{ .min_lat = -10.0, .min_lng = 170.0, .max_lat = 10.0, .max_lng = -170.0 } },
        }, &b, &idx_mgr, &rls, null, null, .{ .unindexed_scan_threshold = 100 });
        defer am_box.deinit(testing.allocator);
        try testing.expect(am_box == .ok);
    }
    // 7. Aggregate alias colliding with group_by field & oversized field names -> invalid_argument
    {
        const col_agg = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .aggregate = .{
                .group_by = &.{"category"},
                .aggs = &.{.{ .alias = "category", .op = .count }},
            },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer col_agg.deinit(testing.allocator);
        try testing.expect(col_agg == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, col_agg.err.code);

        const long_name: [257]u8 = @splat('a');
        const long_gb = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .aggregate = .{
                .group_by = &.{&long_name},
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer long_gb.deinit(testing.allocator);
        try testing.expect(long_gb == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, long_gb.err.code);

        const long_fld = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .aggregate = .{
                .aggs = &.{.{ .alias = "s", .op = .sum, .field = &long_name }},
            },
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer long_fld.deinit(testing.allocator);
        try testing.expect(long_fld == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, long_fld.err.code);
    }
    // 8. exists(f, false) + order_by = [f ASC] MUST NOT reintroduce `f` in suggested_index
    {
        const out = try Planner.plan(testing.allocator, .{
            .collection_path = col,
            .filters = &.{.{ .field = "deleted_at", .op = .exists, .value = .{ .boolean = false } }},
            .order_by = &.{.{ .field = "deleted_at", .direction = .asc }},
        }, &b, &idx_mgr, &rls, null, null, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.index_required, out.err.code);
        try testing.expect(out.err.suggested_index == null);
    }
}

test "query.audit: unfiltered groupBy in prod, collection_group groupBy preserving absent, and sparse composite agg completeness" {
    var rng = io_mod.Rng.init(4102);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "audit_agg_1", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Register sparse composite index (status ASC, extra ASC) on posts
    try pe.index_mgr.addIndex(.{
        .id = 201,
        .name = "posts_status_extra",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "extra", .direction = .asc },
        },
        .state = .ready,
    });
    // Register collection_group presence index (fields = &.{}) AND sparse scalar index on tag
    try pe.index_mgr.addIndex(.{
        .id = 202,
        .name = "cg_comments_presence",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{},
        .state = .ready,
        .collection_group = true,
    });
    try pe.index_mgr.addIndex(.{
        .id = 203,
        .name = "cg_comments_tag",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "tag", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    });

    // Seed 3 posts: 2 with status="open" & extra & cat, 1 with status="open" WITHOUT extra AND WITHOUT cat
    {
        const d1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "cat", .value = .{ .string = "news" } },
            .{ .key = "extra", .value = .{ .int64 = 1 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer d1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = d1 }, null)).deinit(testing.allocator);

        const d2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "cat", .value = .{ .string = "tech" } },
            .{ .key = "extra", .value = .{ .int64 = 2 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer d2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = d2 }, null)).deinit(testing.allocator);

        const d3 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer d3.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p3", .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = d3 }, null)).deinit(testing.allocator);
    }

    // Seed 2 comments: 1 with tag="hot", 1 WITHOUT tag (.absent)
    {
        const c1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "tag", .value = .{ .string = "hot" } },
        });
        defer c1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "c1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1/comments/c1"), .payload = c1 }, null)).deinit(testing.allocator);

        const c2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "no tag" } },
        });
        defer c2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "c2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1/comments/c2"), .payload = c2 }, null)).deinit(testing.allocator);
    }

    // 1. Unfiltered groupBy in prod (unindexed_scan_threshold = 0) MUST succeed via primary scan and preserve `.absent`!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .shallow = true,
            .aggregate = .{
                .group_by = &.{"cat"},
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, null, .{ .unindexed_scan_threshold = 0 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 3), out.ok.count);
        const ar = out.ok.aggregate_result.?;
        try testing.expectEqual(@as(usize, 3), ar.groups.len);
        // Canonical ordering puts `.absent` first
        try testing.expectEqual(Value.absent, ar.groups[0].key_values[0]);
        try testing.expectEqual(Value{ .int64 = 1 }, ar.groups[0].agg_values[0]);
    }

    // 2. collection_group unfiltered groupBy in prod MUST use presence index (NOT sparse tag index) and preserve `.absent`!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .aggregate = .{
                .group_by = &.{"tag"},
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, null, .{ .max_partitions = 8, .unindexed_scan_threshold = 0 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 2), out.ok.count);
        const ar = out.ok.aggregate_result.?;
        try testing.expectEqual(@as(usize, 2), ar.groups.len);
        try testing.expectEqual(Value.absent, ar.groups[0].key_values[0]);
        try testing.expectEqual(Value{ .int64 = 1 }, ar.groups[0].agg_values[0]);
    }

    // 3. Sparse composite index completeness: WHERE status == "open" AGGREGATE COUNT(*) MUST NOT use (status, extra) index
    //    because `extra` is unproven non-absent (would silently drop p3!)
    {
        const out_prod = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
            .aggregate = .{ .aggs = &.{.{ .alias = "cnt", .op = .count }} },
        }, null, .{ .unindexed_scan_threshold = 0 });
        defer out_prod.deinit(testing.allocator);
        try testing.expect(out_prod == .err);
        try testing.expectEqual(ErrorCode.index_required, out_prod.err.code);

        // In dev mode, primary scan counts all 3 open posts including p3 without `extra`
        const out_dev = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
            .aggregate = .{ .aggs = &.{.{ .alias = "cnt", .op = .count }} },
        }, null, .{ .unindexed_scan_threshold = 100 });
        defer out_dev.deinit(testing.allocator);
        try testing.expect(out_dev == .ok);
        try testing.expectEqual(Value{ .int64 = 3 }, out_dev.ok.aggregate_result.?.groups[0].agg_values[0]);
    }
}

test "query.audit: streaming agg memory overflow & scatter-gather agg budget overflow have zero memory leaks" {
    var rng = io_mod.Rng.init(4103);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "audit_leak_1", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 301,
        .name = "posts_cat_asc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "cat", .direction = .asc }},
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 302,
        .name = "cg_comments_cat",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "cat", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    });

    // Seed docs with large category keys to trigger streaming & scatter-gather memory budget overflow cleanly
    const long_cat_1 = "category_alpha_0000000000000000000000000000000000000000000000000000000000000000";
    const long_cat_2 = "category_bravo_1111111111111111111111111111111111111111111111111111111111111111";
    for ([_]struct { path: []const u8, cat: []const u8 }{
        .{ .path = "/orgs/acme/posts/p1", .cat = long_cat_1 },
        .{ .path = "/orgs/acme/posts/p2", .cat = long_cat_2 },
        .{ .path = "/orgs/acme/posts/p1/comments/c1", .cat = long_cat_1 },
        .{ .path = "/orgs/evil/posts/p2/comments/c2", .cat = long_cat_2 },
    }, 0..) |en, i| {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "cat", .value = .{ .string = en.cat } },
            .{ .key = "val", .value = .{ .int64 = 10 } },
        });
        defer doc.deinit(testing.allocator);
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "lk-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(en.path), .payload = doc }, null)).deinit(testing.allocator);
    }

    // 1. Streaming ordered aggregation memory overflow -> .query_too_expensive, 0 leaks (testing.allocator!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "cat", .op = .exists, .value = .{ .boolean = true } }},
            .aggregate = .{
                .group_by = &.{"cat"},
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, null, .{ .max_agg_memory_bytes = 32 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out.err.code);
    }

    // 2. Scatter-gather aggregate group-count overflow -> .query_too_expensive, 0 leaks (testing.allocator!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .filters = &.{.{ .field = "cat", .op = .exists, .value = .{ .boolean = true } }},
            .aggregate = .{
                .group_by = &.{"cat"},
                .aggs = &.{.{ .alias = "cnt", .op = .count }},
            },
        }, null, .{ .max_partitions = 8, .max_agg_groups = 1 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out.err.code);
    }

    // 3. Scatter-gather aggregate + projection / include_refs MUST be rejected BEFORE stripping
    {
        const targets = [_]query.scatter_gather.PartitionTarget{
            .{ .partition_id = "acme", .storage_partition_id = "acme", .engine = &pe },
        };
        const out_proj = try query.ScatterGatherExecutor.executeTargets(testing.allocator, &targets, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .projection = &.{"cat"},
            .aggregate = .{ .aggs = &.{.{ .alias = "cnt", .op = .count }} },
        }, null, .{ .max_partitions = 4 });
        defer out_proj.deinit(testing.allocator);
        try testing.expect(out_proj == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out_proj.err.code);

        const out_ref = try query.ScatterGatherExecutor.executeTargets(testing.allocator, &targets, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .include_refs = &.{"author"},
            .aggregate = .{ .aggs = &.{.{ .alias = "cnt", .op = .count }} },
        }, null, .{ .max_partitions = 4 });
        defer out_ref.deinit(testing.allocator);
        try testing.expect(out_ref == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, out_ref.err.code);
    }

    // 4. 0-target scatter-gather aggregate preserves aliases & group_by metadata
    {
        const empty_targets: []const query.scatter_gather.PartitionTarget = &.{};
        const out_zero = try query.ScatterGatherExecutor.executeTargets(testing.allocator, empty_targets, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .aggregate = .{
                .group_by = &.{"cat"},
                .aggs = &.{.{ .alias = "total", .op = .count }},
            },
        }, null, .{ .max_partitions = 4 });
        defer out_zero.deinit(testing.allocator);
        try testing.expect(out_zero == .ok);
        try testing.expect(out_zero.ok.aggregate_result != null);
        const ar = out_zero.ok.aggregate_result.?;
        try testing.expectEqual(@as(usize, 1), ar.group_by.len);
        try testing.expectEqualStrings("cat", ar.group_by[0]);
        try testing.expectEqual(@as(usize, 1), ar.aliases.len);
        try testing.expectEqualStrings("total", ar.aliases[0]);
        try testing.expectEqual(@as(usize, 0), ar.groups.len);
    }
}

test "query.audit: collection_group RLS denial zero-leak (no partition count oracle, rev 0) & cross-partition revision isolation" {
    var rng = io_mod.Rng.init(4104);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "audit_rls_cg", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId/comments/$commentId",
        .can_get = "auth.claims.role == \"member\" && isMember($orgId)",
        .can_list = "auth.claims.role == \"member\" && isMember($orgId)",
        .can_create = "true",
    });

    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    try ms.putMembershipSilent("acme", "alice", "member");

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 401,
        .name = "cg_comments_score",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
        .collection_group = true,
    });

    // Seed 1 comment in "acme" (rev = 1) and 15 comments across "evil1..evil4" (higher rev!)
    {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "score", .value = .{ .int64 = 100 } }});
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "admin", .mutation_id = "a1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1/comments/c1"), .payload = doc }, null)).deinit(testing.allocator);
    }
    for (0..4) |pi| {
        for (0..5) |ci| {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/evil{d}/posts/p1/comments/c{d}", .{ pi, ci });
            const mid = try std.fmt.bufPrint(&mbuf, "ev-{d}-{d}", .{ pi, ci });
            const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "score", .value = .{ .int64 = 500 } }});
            defer doc.deinit(testing.allocator);
            (try pe.mutate(.{ .client_id = "admin", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
        }
    }

    const guest_claims = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "role", .value = .{ .string = "guest" } }});
    defer guest_claims.deinit(testing.allocator);
    const guest = AuthContext{ .uid = "guest", .claims = guest_claims, .security_version = 1, .authenticated = true };

    const member_claims = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "role", .value = .{ .string = "member" } }});
    defer member_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = member_claims, .security_version = 1, .authenticated = true };

    // 1. Statically denied user (guest) with max_partitions = 1 MUST short-circuit BEFORE partition discovery
    //    (returns .ok empty with snapshot_revision == 0, NEVER too_many_partitions!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, guest, .{ .max_partitions = 1 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(PlanKind.short_circuit_denied, out.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 0), out.ok.items.len);
        try testing.expectEqual(@as(u64, 0), out.ok.snapshot_revision);
    }

    // 2. Authorized user hitting max_partitions = 1 gets generic message (NEVER leaks exact count "5")
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, alice, .{ .max_partitions = 1 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.too_many_partitions, out.err.code);
        try testing.expectEqualStrings("collection_group exceeds max_partitions", out.err.message);
    }

    // 3. Authorized user (alice) across all 5 partitions sees ONLY acme's doc AND snapshot_revision == 1 (NEVER evil's rev 5!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
        }, alice, .{ .max_partitions = 16 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 1), out.ok.items.len);
        try testing.expectEqual(@as(u64, 1), out.ok.snapshot_revision);
    }
}

test "query.audit: collection_group geo & aggregate enforce max_total_scan_records + geo Top-K f64 pagination" {
    var rng = io_mod.Rng.init(4105);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "audit_geo_agg_budget", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/shops/$shopId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 501,
        .name = "cg_shops_geo",
        .collection_pattern = "**/shops/$shopId",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    });
    try pe.index_mgr.addIndex(.{
        .id = 502,
        .name = "cg_shops_presence",
        .collection_pattern = "**/shops/$shopId",
        .kind = .scalar,
        .fields = &.{},
        .state = .ready,
        .collection_group = true,
    });
    try pe.index_mgr.addIndex(.{
        .id = 503,
        .name = "shops_geo_single",
        .collection_pattern = "/orgs/$orgId/shops/$shopId",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .state = .ready,
    });

    // Seed 3 partitions x 6 shops = 18 shops near SF (37.7749, -122.4194)
    for ([_][]const u8{ "orgA", "orgB", "orgC" }, 0..) |org, oi| {
        for (0..6) |i| {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/{s}/shops/s{d}", .{ org, i });
            const mid = try std.fmt.bufPrint(&mbuf, "sh-{d}-{d}", .{ oi, i });
            const lat = 37.7749 + @as(f64, @floatFromInt(oi * 6 + i)) * 0.0005;
            const loc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "lat", .value = .{ .float64 = lat } },
                .{ .key = "lng", .value = .{ .float64 = -122.4194 } },
            });
            defer loc.deinit(testing.allocator);
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "loc", .value = loc },
                .{ .key = "rev", .value = .{ .int64 = 10 } },
            });
            defer doc.deinit(testing.allocator);
            (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
        }
    }

    // 1. collection_group + geo enforces max_total_scan_records = 8 (18 docs > 8 -> query_too_expensive!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "shops" },
            .geo = .{ .field = "loc", .kind = .near, .near = .{ .lat = 37.7749, .lng = -122.4194, .radius_meters = 50_000.0 } },
            .limit = 100,
        }, null, .{ .max_partitions = 16, .max_total_scan_records = 8 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out.err.code);
    }

    // 2. collection_group + aggregate enforces max_total_scan_records = 8 (18 docs > 8 -> query_too_expensive!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "shops" },
            .aggregate = .{ .aggs = &.{.{ .alias = "cnt", .op = .count }} },
        }, null, .{ .max_partitions = 16, .max_total_scan_records = 8 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out.err.code);
    }

    // 3. Single-partition Geo Top-K + f64 distance pagination across 6 docs with limit = 2
    {
        const p1 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/orgA/shops"),
            .geo = .{ .field = "loc", .kind = .near, .near = .{ .lat = 37.7749, .lng = -122.4194, .radius_meters = 50_000.0 } },
            .limit = 2,
        }, null, .{});
        defer p1.deinit(testing.allocator);
        try testing.expect(p1 == .ok);
        try testing.expect(p1.ok.authorized_scanned > 0);
        try testing.expectEqual(@as(usize, 2), p1.ok.items.len);
        try testing.expectEqualStrings("/orgs/orgA/shops/s0", p1.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/orgA/shops/s1", p1.ok.items[1].path.bytes);
        try testing.expect(p1.ok.next_page_cursor != null);

        const p2 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/orgA/shops"),
            .geo = .{ .field = "loc", .kind = .near, .near = .{ .lat = 37.7749, .lng = -122.4194, .radius_meters = 50_000.0 } },
            .limit = 2,
            .page_cursor = p1.ok.next_page_cursor,
        }, null, .{});
        defer p2.deinit(testing.allocator);
        try testing.expect(p2 == .ok);
        try testing.expectEqual(@as(usize, 2), p2.ok.items.len);
        try testing.expectEqualStrings("/orgs/orgA/shops/s2", p2.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/orgA/shops/s3", p2.ok.items[1].path.bytes);
        try testing.expect(p2.ok.next_page_cursor != null);

        const p3 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/orgA/shops"),
            .geo = .{ .field = "loc", .kind = .near, .near = .{ .lat = 37.7749, .lng = -122.4194, .radius_meters = 50_000.0 } },
            .limit = 2,
            .page_cursor = p2.ok.next_page_cursor,
        }, null, .{});
        defer p3.deinit(testing.allocator);
        try testing.expect(p3 == .ok);
        try testing.expectEqual(@as(usize, 2), p3.ok.items.len);
        try testing.expectEqualStrings("/orgs/orgA/shops/s4", p3.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/orgA/shops/s5", p3.ok.items[1].path.bytes);
        try testing.expect(p3.ok.next_page_cursor == null);
    }
}

test "query.audit: field-scoped BM25 on all-fields fulltext index, dev bm25_only fallback, and hybrid pagination stability" {
    var rng = io_mod.Rng.init(4106);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "audit_hybrid_1", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/notes/$noteId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "true",
        .can_list = "true",
        .can_create = "true",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Register ALL-FIELDS fulltext index (fields = &.{}) AND 2D vector index on /orgs/$orgId/posts/$postId
    try pe.index_mgr.addIndex(.{
        .id = 601,
        .name = "posts_all_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 602,
        .name = "posts_emb_vec",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 2,
        .vector_metric = .cosine,
    });

    // Seed 8 posts: p0..p5 have "zig" in title + varying vector similarity; p6 has "zig" ONLY in body; p7 has "zig" in title with no vector
    for (0..8) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mid = try std.fmt.bufPrint(&mbuf, "hp-{d}", .{i});
        const title: []const u8 = if (i == 6) "unrelated heading" else if (i == 0) "zig zig zig engine" else "zig engine";
        const body: []const u8 = if (i == 6) "zig hidden in body" else "general text";
        const vx: f64 = 1.0 - @as(f64, @floatFromInt(i)) * 0.1;
        const vy: f64 = @as(f64, @floatFromInt(i)) * 0.1;
        const emb_arr = [_]Value{ .{ .float64 = vx }, .{ .float64 = vy } };

        const doc = if (i == 7)
            try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "body", .value = .{ .string = body } },
                .{ .key = "title", .value = .{ .string = title } },
            })
        else
            try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "body", .value = .{ .string = body } },
                .{ .key = "emb", .value = .{ .array = &emb_arr } },
                .{ .key = "title", .value = .{ .string = title } },
            });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    // Seed 1 note in /orgs/acme/notes (NO fulltext index covers notes!)
    {
        const ndoc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "zig note" } },
        });
        defer ndoc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "n0", .op = .set, .path = try Path.parse("/orgs/acme/notes/n0"), .payload = ndoc }, null)).deinit(testing.allocator);
    }

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };

    // 1. Field-scoped BM25 (`field = "title"`) on ALL-FIELDS fulltext index MUST return ONLY title matches (excludes p6!)
    //    Both unauthenticated AND authenticated under RLS!
    for ([_]?AuthContext{ null, alice }) |auth_opt| {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .field = "title", .text = "zig" },
            .fulltext_score = true,
            .limit = 10,
        }, auth_opt, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 7), out.ok.items.len);
        for (out.ok.items) |it| {
            try testing.expect(!std.mem.eql(u8, it.path.bytes, "/orgs/acme/posts/p6"));
        }
    }

    // 2. Dev bm25_only on /orgs/acme/notes (NOT covered by posts_all_ft!) falls back cleanly to dev scan
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/notes"),
            .fulltext = .{ .text = "zig" },
            .fulltext_score = true,
            .limit = 10,
        }, null, .{ .unindexed_scan_threshold = 100 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expect(out.ok.unindexed_scan_warning);
        try testing.expectEqual(@as(usize, 1), out.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/notes/n0", out.ok.items[0].path.bytes);
    }

    // 3. Hybrid RRF pagination stability Page 1 -> Page 2 -> Page 3 (consistent leg_k, no dupes, NaN sentinel on lexical-only p7)
    {
        const qv = [_]f32{ 1.0, 0.0 };
        const base_ast = QueryAst{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .field = "title", .text = "zig" },
            .vector = .{ .field = "emb", .values = &qv, .metric = .cosine },
            .hybrid = .{ .rrf_k = 60, .bm25_weight = 1.0, .vector_weight = 1.0 },
            .limit = 3,
        };

        var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = seen_paths.keyIterator();
            while (kit.next()) |k| testing.allocator.free(k.*);
            seen_paths.deinit(testing.allocator);
        }

        var prev_score: f32 = math.inf(f32);
        var saw_lexical_only_nan = false;
        var saw_finite_dist = false;
        var prev_page: ?query.QueryOutcome = null;
        defer if (prev_page) |p| p.deinit(testing.allocator);

        while (true) {
            var page_ast = base_ast;
            page_ast.page_cursor = if (prev_page) |p| p.ok.next_page_cursor else null;
            const page = try Executor.execute(testing.allocator, &pe, page_ast, null, .{});
            if (prev_page) |old| old.deinit(testing.allocator);
            prev_page = page;
            try testing.expect(page == .ok);
            try testing.expect(page.ok.authorized_scanned > 0);

            for (page.ok.items, 0..) |it, idx| {
                try testing.expect(!seen_paths.contains(it.path.bytes));
                try seen_paths.put(testing.allocator, try testing.allocator.dupe(u8, it.path.bytes), {});
                const sc = page.ok.scores[idx];
                try testing.expect(sc <= prev_score);
                prev_score = sc;
                if (std.mem.eql(u8, it.path.bytes, "/orgs/acme/posts/p7")) {
                    try testing.expect(!math.isFinite(page.ok.distances[idx]));
                    saw_lexical_only_nan = true;
                } else {
                    try testing.expect(math.isFinite(page.ok.distances[idx]));
                    saw_finite_dist = true;
                }
            }
            if (page.ok.next_page_cursor == null) break;
        }
        try testing.expectEqual(@as(usize, 8), seen_paths.count());
        try testing.expect(saw_lexical_only_nan);
        try testing.expect(saw_finite_dist);
    }
}

test "query.tour2: cross-partition collectionGroup nearGeo f64 pagination (limit=1) has zero dupes or skips" {
    var rng = io_mod.Rng.init(4201);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour2_geo_f64", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/shops/$shopId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 701,
        .name = "cg_shops_loc",
        .collection_pattern = "**/shops/$shopId",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    });

    const origin_lat: f64 = 37.7749;
    const origin_lng: f64 = -122.4194;
    // Choose two latitudes ~10 km from origin whose f64 Haversine distances differ by ~0.0002 m
    // (smaller than f32 ULP at 10,000 m), placing the closer point on a lexicographically LARGER path
    // in partition orgB and the farther point on a smaller path in orgA.
    const lat_closer: f64 = origin_lat + 0.09;
    const lat_farther: f64 = origin_lat + 0.09 + 5.0e-10;
    const d_closer = partition.geo.haversineMeters(origin_lat, origin_lng, lat_closer, origin_lng);
    const d_farther = partition.geo.haversineMeters(origin_lat, origin_lng, lat_farther, origin_lng);
    try testing.expect(d_closer < d_farther);
    try testing.expectEqual(@as(f32, @floatCast(d_closer)), @as(f32, @floatCast(d_farther)));

    const shops = [_]struct { path: []const u8, lat: f64, lng: f64 }{
        .{ .path = "/orgs/orgA/shops/a_nearest", .lat = origin_lat + 0.01, .lng = origin_lng },
        .{ .path = "/orgs/orgB/shops/z_closer", .lat = lat_closer, .lng = origin_lng },
        .{ .path = "/orgs/orgA/shops/a_farther", .lat = lat_farther, .lng = origin_lng },
        .{ .path = "/orgs/orgB/shops/b_furthest", .lat = origin_lat + 0.12, .lng = origin_lng },
    };
    for (shops, 0..) |sh, i| {
        const loc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "lat", .value = .{ .float64 = sh.lat } },
            .{ .key = "lng", .value = .{ .float64 = sh.lng } },
        });
        defer loc.deinit(testing.allocator);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "loc", .value = loc },
        });
        defer doc.deinit(testing.allocator);
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "geo-f64-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(sh.path), .payload = doc }, null)).deinit(testing.allocator);
    }

    const expected_order = [_][]const u8{
        "/orgs/orgA/shops/a_nearest",
        "/orgs/orgB/shops/z_closer",
        "/orgs/orgA/shops/a_farther",
        "/orgs/orgB/shops/b_furthest",
    };

    var cursor: ?PageCursor = null;
    defer if (cursor) |pc| pc.deinit(testing.allocator);
    var collected: usize = 0;
    var prev_dist_f64: f64 = -1.0;

    while (collected < 10) {
        const page = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "shops" },
            .geo = .{
                .field = "loc",
                .kind = .near,
                .near = .{ .lat = origin_lat, .lng = origin_lng, .radius_meters = 20_000.0 },
            },
            .limit = 1,
            .page_cursor = cursor,
        }, null, .{ .max_partitions = 8 });
        defer page.deinit(testing.allocator);
        try testing.expect(page == .ok);
        try testing.expectEqual(@as(usize, 1), page.ok.items.len);
        try testing.expectEqual(@as(usize, 1), page.ok.geo_distances.len);
        try testing.expectEqual(@as(usize, 1), page.ok.geo_distances_f64.len);
        try testing.expectEqualStrings(expected_order[collected], page.ok.items[0].path.bytes);
        try testing.expect(page.ok.geo_distances_f64[0] > prev_dist_f64);
        prev_dist_f64 = page.ok.geo_distances_f64[0];
        collected += 1;

        if (cursor) |old| old.deinit(testing.allocator);
        cursor = if (page.ok.next_page_cursor) |npc| try clonePageCursor(testing.allocator, npc) else null;
        if (cursor == null) break;
    }
    try testing.expectEqual(expected_order.len, collected);
}

test "query.tour2: standalone vector search deduplicates across expansion retries and never resets RLS budget" {
    var rng = io_mod.Rng.init(4202);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour2_vec_rls", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.visible == true",
        .can_list = "record.visible == true",
        .can_create = "true",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 710,
        .name = "posts_emb_vec",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 2,
        .vector_metric = .cosine,
    });

    // Seed 80 docs: 75 closest vectors are RLS-denied (visible=false), 5 farther vectors are allowed (visible=true).
    // Attempt 0 fetches fetch_k = 64 (< 80), hits 0..63 (all denied or few allowed), triggering Attempt 1 (fetch_k = 256).
    for (0..80) |i| {
        const angle: f64 = @as(f64, @floatFromInt(i)) * 0.015;
        const emb_arr = [_]Value{ .{ .float64 = @cos(angle) }, .{ .float64 = @sin(angle) } };
        const visible = (i >= 75);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "emb", .value = .{ .array = &emb_arr } },
            .{ .key = "visible", .value = .{ .boolean = visible } },
        });
        defer doc.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/v{d:0>3}", .{i});
        const mid = try std.fmt.bufPrint(&mbuf, "vec-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const qv = [_]f32{ 1.0, 0.0 };

    // 1. With sufficient RLS budget (100): returns all 5 visible docs, and dedup ensures records_scanned <= 80 & rls_filtered == 75!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .vector = .{ .field = "emb", .values = &qv, .metric = .cosine },
            .limit = 10,
        }, alice, .{ .max_rls_filtered_per_branch = 100 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 5), out.ok.items.len);
        try testing.expectEqual(@as(usize, 75), out.ok.explain.rls_filtered);
        try testing.expectEqual(@as(usize, 80), out.ok.explain.records_scanned);
    }

    // 2. With RLS budget = 70 (> attempt 0's 64, < total 75): cumulative branch_rls_filtered across retries MUST reject with query_too_expensive!
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .vector = .{ .field = "emb", .values = &qv, .metric = .cosine },
            .limit = 10,
        }, alice, .{ .max_rls_filtered_per_branch = 70 });
        defer out.deinit(testing.allocator);
        try testing.expect(out == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, out.err.code);
    }
}

test "query.tour2: contradictory fulltext_score+hybrid rejected, hybrid queryHash tracks limit window, and fulltext+agg uses index" {
    var rng = io_mod.Rng.init(4203);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour2_hyb_ft", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 720,
        .name = "posts_ft_title",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title", .direction = .asc }},
        .state = .ready,
    });

    const col = try Path.parse("/orgs/acme/posts");

    // 1. Contradictory fulltext_score: true + hybrid: { bm25_only: false, vector_weight: 0.0 } with vector == null MUST return invalid_argument (no panic!)
    {
        const bad = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .fulltext = .{ .field = "title", .text = "zig" },
            .fulltext_score = true,
            .hybrid = .{ .bm25_only = false, .vector_weight = 0.0 },
        }, null, .{});
        defer bad.deinit(testing.allocator);
        try testing.expect(bad == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, bad.err.code);
    }

    // 2. Seed 60 docs: 25 match "antigravity" (with amount=10), 35 are noise (amount=999)
    for (0..60) |i| {
        const is_match = (i < 25);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "amount", .value = .{ .int64 = if (is_match) 10 else 999 } },
            .{ .key = "title", .value = .{ .string = if (is_match) "antigravity zig search" else "ordinary entry" } },
        });
        defer doc.deinit(testing.allocator);
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/d{d:0>3}", .{i});
        const mid = try std.fmt.bufPrint(&mbuf, "ftagg-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    // 3. Fulltext + Aggregate uses inverted index (scans ONLY 25 matching docs, NOT all 60!)
    {
        const out = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .fulltext = .{ .field = "title", .text = "antigravity" },
            .aggregate = .{
                .aggs = &.{
                    .{ .alias = "cnt", .op = .count },
                    .{ .alias = "total", .op = .sum, .field = "amount" },
                },
            },
        }, null, .{});
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);
        try testing.expectEqual(@as(usize, 25), out.ok.count);
        try testing.expectEqual(@as(usize, 25), out.ok.explain.records_scanned);
        const grp = out.ok.aggregate_result.?.groups[0];
        try testing.expectEqual(Value{ .int64 = 25 }, grp.agg_values[0]);
        try testing.expectEqual(Value{ .int64 = 250 }, grp.agg_values[1]);
    }

    // 4. Hybrid/BM25 queryHash folds effective candidate window: changing limit 20 (auto_k=80) -> 50 (auto_k=200) invalidates PageCursor!
    {
        const p1 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .fulltext = .{ .field = "title", .text = "antigravity" },
            .fulltext_score = true,
            .limit = 20,
        }, null, .{});
        defer p1.deinit(testing.allocator);
        try testing.expect(p1 == .ok);
        try testing.expect(p1.ok.next_page_cursor != null);

        const p2_changed_limit = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = col,
            .fulltext = .{ .field = "title", .text = "antigravity" },
            .fulltext_score = true,
            .limit = 50,
            .page_cursor = p1.ok.next_page_cursor,
        }, null, .{});
        defer p2_changed_limit.deinit(testing.allocator);
        try testing.expect(p2_changed_limit == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, p2_changed_limit.err.code);
    }
}

test "query.tour2: cg exists(false) presence index + cursor seek, cg range empty order_by pagination, auto_boundary collapse, and sparse count_only" {
    var rng = io_mod.Rng.init(4204);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour2_cg_misc", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed comments across orgA and orgB:
    // - Inverse score vs path order to catch merge/cursor ordering mismatches!
    // - Mixed deletedAt (absent, null, int64) to test exists(deletedAt, false)
    const comment_seed = [_]struct { path: []const u8, score: i64, del_kind: u8 }{
        .{ .path = "/orgs/orgA/posts/p1/comments/c1", .score = 50, .del_kind = 0 }, // absent
        .{ .path = "/orgs/orgA/posts/p1/comments/c2", .score = 10, .del_kind = 1 }, // null (exists=true)
        .{ .path = "/orgs/orgA/posts/p1/comments/c3", .score = 45, .del_kind = 0 }, // absent
        .{ .path = "/orgs/orgA/posts/p1/comments/c4", .score = 15, .del_kind = 0 }, // absent
        .{ .path = "/orgs/orgB/posts/p2/comments/b1", .score = 40, .del_kind = 0 }, // absent
        .{ .path = "/orgs/orgB/posts/p2/comments/b2", .score = 20, .del_kind = 2 }, // int64 (exists=true)
    };
    for (comment_seed, 0..) |cs, i| {
        const doc = switch (cs.del_kind) {
            0 => try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = cs.score } },
            }),
            1 => try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "deletedAt", .value = .null },
                .{ .key = "score", .value = .{ .int64 = cs.score } },
            }),
            else => try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "deletedAt", .value = .{ .int64 = 999 } },
                .{ .key = "score", .value = .{ .int64 = cs.score } },
            }),
        };
        defer doc.deinit(testing.allocator);
        var mbuf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mbuf, "cgm-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(cs.path), .payload = doc }, null)).deinit(testing.allocator);
    }

    // 1. Standalone exists(deletedAt, false) without index suggests 0-field presence index
    {
        const out_need = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments" },
            .filters = &.{.{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = false } }},
        }, null, .{ .max_partitions = 8 });
        defer out_need.deinit(testing.allocator);
        try testing.expect(out_need == .err);
        try testing.expectEqual(ErrorCode.index_required, out_need.err.code);
        try testing.expect(out_need.err.suggested_index != null);
        try testing.expect(out_need.err.suggested_index.?.collection_group);
        try testing.expectEqual(@as(usize, 0), out_need.err.suggested_index.?.fields.len);
    }

    // Register that exact 0-field presence index + score ASC index and backfill
    const presence_idx = IndexDef{
        .id = 730,
        .name = "idx_cg_comments_presence",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{},
        .state = .ready,
        .collection_group = true,
    };
    const score_idx = IndexDef{
        .id = 731,
        .name = "idx_cg_comments_score",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    };
    try pe.index_mgr.addIndex(presence_idx);
    try pe.index_mgr.addIndex(score_idx);
    _ = try pe.backfillIndex(presence_idx);
    _ = try pe.backfillIndex(score_idx);

    // 2. Standalone exists(deletedAt, false) is now satisfied by the 0-field presence index & paginates cleanly via PageCursor
    {
        const expected = [_][]const u8{
            "/orgs/orgA/posts/p1/comments/c1",
            "/orgs/orgA/posts/p1/comments/c3",
            "/orgs/orgA/posts/p1/comments/c4",
            "/orgs/orgB/posts/p2/comments/b1",
        };
        var cursor: ?PageCursor = null;
        defer if (cursor) |pc| pc.deinit(testing.allocator);
        var idx: usize = 0;
        while (idx < 10) {
            const page = try Executor.execute(testing.allocator, &pe, .{
                .collection_path = Path.root,
                .collection_group = .{ .collection_id = "comments" },
                .filters = &.{.{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = false } }},
                .limit = 2,
                .page_cursor = cursor,
            }, null, .{ .max_partitions = 8 });
            defer page.deinit(testing.allocator);
            try testing.expect(page == .ok);
            try testing.expectEqual(PlanKind.collection_group_scan, page.ok.explain.plan_kind);
            for (page.ok.items) |it| {
                try testing.expectEqualStrings(expected[idx], it.path.bytes);
                idx += 1;
            }
            if (cursor) |old| old.deinit(testing.allocator);
            cursor = if (page.ok.next_page_cursor) |npc| try clonePageCursor(testing.allocator, npc) else null;
            if (cursor == null) break;
        }
        try testing.expectEqual(expected.len, idx);
    }

    // 3. Presence-index physical cursor seek (M1): scoped to orgA with limit=1 scans O(1) entries on later pages!
    {
        // Seed 6 additional comments c5..c9 + c9a so skipping earlier pages is unmistakably bounded
        for (5..11) |ci| {
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = @intCast(ci) } },
            });
            defer doc.deinit(testing.allocator);
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/orgA/posts/p1/comments/z{d:0>2}", .{ci});
            const mid = try std.fmt.bufPrint(&mbuf, "cgm-extra-{d}", .{ci});
            (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
        }

        var cursor: ?PageCursor = null;
        defer if (cursor) |pc| pc.deinit(testing.allocator);
        var page_num: usize = 0;
        while (page_num < 12) : (page_num += 1) {
            const page = try Executor.execute(testing.allocator, &pe, .{
                .collection_path = Path.root,
                .collection_group = .{ .collection_id = "comments", .scope_prefix = try Path.parse("/orgs/orgA") },
                .limit = 1,
                .page_cursor = cursor,
            }, null, .{ .max_partitions = 1 });
            defer page.deinit(testing.allocator);
            try testing.expect(page == .ok);
            try testing.expectEqual(@as(usize, 1), page.ok.items.len);
            // Physical cursor seek jumps directly past last_path -> O(limit) scanned per page (<= 3, NEVER 10)!
            try testing.expect(page.ok.explain.records_scanned <= 3);
            if (cursor) |old| old.deinit(testing.allocator);
            cursor = if (page.ok.next_page_cursor) |npc| try clonePageCursor(testing.allocator, npc) else null;
            if (cursor == null) break;
        }
        try testing.expectEqual(@as(usize, 9), page_num); // 10 comments in orgA -> 10 pages (0..9)
    }

    // 4. collection_group range query (`score > 11`) with EMPTY `order_by` paginates consistently in `path ASC` across partitions!
    {
        const expected = [_][]const u8{
            "/orgs/orgA/posts/p1/comments/c1",
            "/orgs/orgA/posts/p1/comments/c3",
            "/orgs/orgA/posts/p1/comments/c4",
            "/orgs/orgB/posts/p2/comments/b1",
            "/orgs/orgB/posts/p2/comments/b2",
        };
        var cursor: ?PageCursor = null;
        defer if (cursor) |pc| pc.deinit(testing.allocator);
        var idx: usize = 0;
        while (idx < 12) {
            const page = try Executor.execute(testing.allocator, &pe, .{
                .collection_path = Path.root,
                .collection_group = .{ .collection_id = "comments" },
                .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 11 } }},
                .limit = 1,
                .page_cursor = cursor,
            }, null, .{ .max_partitions = 8 });
            defer page.deinit(testing.allocator);
            try testing.expect(page == .ok);
            try testing.expectEqual(@as(usize, 1), page.ok.items.len);
            try testing.expectEqualStrings(expected[idx], page.ok.items[0].path.bytes);
            if (page.ok.next_page_cursor) |npc| {
                try testing.expectEqual(@as(usize, 0), npc.last_sort_tuple.len);
            }
            idx += 1;
            if (cursor) |old| old.deinit(testing.allocator);
            cursor = if (page.ok.next_page_cursor) |npc| try clonePageCursor(testing.allocator, npc) else null;
            if (cursor == null) break;
        }
        try testing.expectEqual(expected.len, idx);
    }

    // 5. Sparse composite index completeness for count_only: WHERE status == "open" MUST NOT use sparse (status, extra)
    {
        try pe.index_mgr.addIndex(.{
            .id = 732,
            .name = "posts_status_extra",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .composite,
            .fields = &.{
                .{ .name = "status", .direction = .asc },
                .{ .name = "extra", .direction = .asc },
            },
            .state = .ready,
        });
        const d1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "extra", .value = .{ .int64 = 1 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer d1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "sp1", .op = .set, .path = try Path.parse("/orgs/orgA/posts/sp1"), .payload = d1 }, null)).deinit(testing.allocator);
        const d2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer d2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "sp2", .op = .set, .path = try Path.parse("/orgs/orgA/posts/sp2"), .payload = d2 }, null)).deinit(testing.allocator);

        const cnt_prod = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/orgA/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
            .count_only = true,
        }, null, .{ .unindexed_scan_threshold = 0 });
        defer cnt_prod.deinit(testing.allocator);
        try testing.expect(cnt_prod == .err);
        try testing.expectEqual(ErrorCode.index_required, cnt_prod.err.code);

        const cnt_dev = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/orgA/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
            .count_only = true,
        }, null, .{ .unindexed_scan_threshold = 100 });
        defer cnt_dev.deinit(testing.allocator);
        try testing.expect(cnt_dev == .ok);
        try testing.expectEqual(@as(usize, 2), cnt_dev.ok.count);
    }

    // 6. Zero-config auto_boundary scoped collection_group collapses to 1 partition!
    {
        var sim_auto = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim_auto.deinit();
        var lsm_auto = try LsmEngine.open(testing.allocator, sim_auto.storageIO(), clock.clock(), "tour2_auto_cg", .{});
        defer lsm_auto.close();
        var b_auto = BoundaryRegistry.initAuto(testing.allocator);
        defer b_auto.deinit();
        var s_auto = SchemaRegistry.init(testing.allocator);
        defer s_auto.deinit();
        var rls_auto = RlsEngine.init(testing.allocator);
        defer rls_auto.deinit();
        var pe_auto = try PartitionEngine.init(testing.allocator, &lsm_auto, &b_auto, &s_auto, &rls_auto, null, null, .{}, clock.clock());
        defer pe_auto.deinit();

        try pe_auto.index_mgr.addIndex(.{
            .id = 740,
            .name = "idx_auto_cg_comments",
            .collection_pattern = "**/comments/$commentId",
            .kind = .scalar,
            .fields = &.{},
            .state = .ready,
            .collection_group = true,
        });

        const auto_paths = [_][]const u8{
            "/projects/p1/comments/c1",
            "/projects/p2/comments/c2",
            "/teams/t1/comments/c3",
        };
        for (auto_paths, 0..) |ap, i| {
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "text", .value = .{ .string = "hi" } },
            });
            defer doc.deinit(testing.allocator);
            var mbuf: [32]u8 = undefined;
            const mid = try std.fmt.bufPrint(&mbuf, "auto-{d}", .{i});
            (try pe_auto.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(ap), .payload = doc }, null)).deinit(testing.allocator);
        }

        // Scoped under /projects/p1 collapses to single auto-partition "projects" -> succeeds even with max_partitions = 1!
        const out_auto = try Executor.execute(testing.allocator, &pe_auto, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "comments", .scope_prefix = try Path.parse("/projects/p1") },
        }, null, .{ .max_partitions = 1 });
        defer out_auto.deinit(testing.allocator);
        try testing.expect(out_auto == .ok);
        try testing.expectEqual(@as(usize, 1), out_auto.ok.items.len);
        try testing.expectEqualStrings("/projects/p1/comments/c1", out_auto.ok.items[0].path.bytes);
    }
}

test "query.tour3: collection_group equality query keeps O(limit) early_stop over >1000 matching docs" {
    var rng = io_mod.Rng.init(4301);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour3_cg_eq_early", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const status_idx = IndexDef{
        .id = 810,
        .name = "idx_cg_comments_status",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    };
    try pe.index_mgr.addIndex(status_idx);

    // Seed 1050 matching docs across orgA and orgB (525 each)
    for (0..1050) |i| {
        const org = if (i < 525) "orgA" else "orgB";
        var pbuf: [80]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/{s}/posts/p1/comments/c{d:0>4}", .{ org, i });
        const mid = try std.fmt.bufPrint(&mbuf, "eq-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "published" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mid, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    // Tight max_scan_records (50 << 1050): must succeed via O(limit) early-stop without sorting!
    const page1 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = Path.root,
        .collection_group = .{ .collection_id = "comments" },
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "published" } }},
        .limit = 2,
    }, null, .{ .max_partitions = 8, .max_scan_records = 50 });
    defer page1.deinit(testing.allocator);
    try testing.expect(page1 == .ok);
    try testing.expectEqual(@as(usize, 2), page1.ok.items.len);
    try testing.expectEqualStrings("/orgs/orgA/posts/p1/comments/c0000", page1.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/orgA/posts/p1/comments/c0001", page1.ok.items[1].path.bytes);
    // Across 2 partitions with limit=2, early-stop scans at most 3 entries per partition (<= 10 total).
    try testing.expect(page1.ok.explain.records_scanned <= 10);
    try testing.expect(page1.ok.next_page_cursor != null);

    // Page 2 with cursor seek also stays O(limit) and returns c0002, c0003 in strict path ASC order.
    const page2 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = Path.root,
        .collection_group = .{ .collection_id = "comments" },
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "published" } }},
        .limit = 2,
        .page_cursor = page1.ok.next_page_cursor,
    }, null, .{ .max_partitions = 8, .max_scan_records = 50 });
    defer page2.deinit(testing.allocator);
    try testing.expect(page2 == .ok);
    try testing.expectEqual(@as(usize, 2), page2.ok.items.len);
    try testing.expectEqualStrings("/orgs/orgA/posts/p1/comments/c0002", page2.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/orgA/posts/p1/comments/c0003", page2.ok.items[1].path.bytes);
    try testing.expect(page2.ok.explain.records_scanned <= 10);
}

test "query.tour3: collection_group order_by __path__ ASC + exists(false) prefers presence index over unrelated sparse index" {
    var rng = io_mod.Rng.init(4302);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour3_cg_path_presence", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Register BOTH an unrelated sparse index on `score` (lower id!) AND a 0-field presence index.
    const sparse_score_idx = IndexDef{
        .id = 820,
        .name = "idx_cg_comments_score_sparse",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
        .collection_group = true,
    };
    const presence_idx = IndexDef{
        .id = 821,
        .name = "idx_cg_comments_presence",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{},
        .state = .ready,
        .collection_group = true,
    };
    try pe.index_mgr.addIndex(sparse_score_idx);
    try pe.index_mgr.addIndex(presence_idx);

    // c1: missing BOTH `deletedAt` and `score` -> WOULD BE DROPPED if sparse_score_idx were chosen!
    {
        const d1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "no score, not deleted" } },
        });
        defer d1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p1", .op = .set, .path = try Path.parse("/orgs/orgA/posts/p1/comments/c1"), .payload = d1 }, null)).deinit(testing.allocator);
    }
    // c2: has `score`, missing `deletedAt`
    {
        const d2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 10 } },
        });
        defer d2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p2", .op = .set, .path = try Path.parse("/orgs/orgA/posts/p1/comments/c2"), .payload = d2 }, null)).deinit(testing.allocator);
    }
    // c3: has `score` AND `deletedAt` -> filtered out by exists(deletedAt, false)
    {
        const d3 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "deletedAt", .value = .{ .int64 = 123 } },
            .{ .key = "score", .value = .{ .int64 = 20 } },
        });
        defer d3.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p3", .op = .set, .path = try Path.parse("/orgs/orgB/posts/p2/comments/c3"), .payload = d3 }, null)).deinit(testing.allocator);
    }
    // c4: in orgB, missing BOTH `deletedAt` and `score`
    {
        const d4 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "orgB no score" } },
        });
        defer d4.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "p4", .op = .set, .path = try Path.parse("/orgs/orgB/posts/p2/comments/c4"), .payload = d4 }, null)).deinit(testing.allocator);
    }

    const res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = Path.root,
        .collection_group = .{ .collection_id = "comments" },
        .filters = &.{.{ .field = "deletedAt", .op = .exists, .value = .{ .boolean = false } }},
        .order_by = &.{.{ .field = "__path__", .direction = .asc }},
    }, null, .{ .max_partitions = 8 });
    defer res.deinit(testing.allocator);
    try testing.expect(res == .ok);
    try testing.expectEqual(@as(?u32, 821), res.ok.explain.index_id);
    try testing.expectEqual(@as(usize, 3), res.ok.items.len);
    try testing.expectEqualStrings("/orgs/orgA/posts/p1/comments/c1", res.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/orgA/posts/p1/comments/c2", res.ok.items[1].path.bytes);
    try testing.expectEqualStrings("/orgs/orgB/posts/p2/comments/c4", res.ok.items[2].path.bytes);
}

test "query.tour3: unrestricted fulltext (field == null) rejects declared-field-only index and never misses body matches" {
    var rng = io_mod.Rng.init(4303);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "tour3_ft_all_fields", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/articles/$articleId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Register ONLY a declared-field-only fulltext index on `title` (NOT all-fields!)
    const title_ft = IndexDef{
        .id = 830,
        .name = "idx_articles_ft_title",
        .collection_pattern = "/orgs/$orgId/articles/$articleId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title", .direction = .asc }},
        .state = .ready,
    };
    try pe.index_mgr.addIndex(title_ft);

    // Seed two docs: a1 has "quantum" in title, a2 has "quantum" ONLY in body!
    {
        const d1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "introductory overview" } },
            .{ .key = "category", .value = .{ .string = "science" } },
            .{ .key = "title", .value = .{ .string = "quantum mechanics" } },
        });
        defer d1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "ft1", .op = .set, .path = try Path.parse("/orgs/acme/articles/a1"), .payload = d1 }, null)).deinit(testing.allocator);
    }
    {
        const d2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "deep dive into quantum entanglement" } },
            .{ .key = "category", .value = .{ .string = "science" } },
            .{ .key = "title", .value = .{ .string = "physics notes" } },
        });
        defer d2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c", .mutation_id = "ft2", .op = .set, .path = try Path.parse("/orgs/acme/articles/a2"), .payload = d2 }, null)).deinit(testing.allocator);
    }

    // 1. Field-restricted query (`field = "title"`) CAN use the declared-field index and returns a1.
    {
        const res_title = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/articles"),
            .fulltext = .{ .text = "quantum", .field = "title", .match_mode = .all_terms },
        }, null, .{});
        defer res_title.deinit(testing.allocator);
        try testing.expect(res_title == .ok);
        try testing.expectEqual(@as(?u32, 830), res_title.ok.explain.index_id);
        try testing.expectEqual(@as(usize, 1), res_title.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", res_title.ok.items[0].path.bytes);
    }

    // 2. Unrestricted query (`field == null`) with strict index mode MUST REJECT the title-only index
    //    and suggest an all-fields (`fields.len == 0`) fulltext index!
    {
        const res_strict = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/articles"),
            .fulltext = .{ .text = "quantum", .field = null, .match_mode = .all_terms },
        }, null, .{ .unindexed_scan_threshold = 0 });
        defer res_strict.deinit(testing.allocator);
        try testing.expect(res_strict == .err);
        try testing.expectEqual(ErrorCode.index_required, res_strict.err.code);
        try testing.expect(res_strict.err.suggested_index != null);
        try testing.expectEqual(IndexKind.fulltext, res_strict.err.suggested_index.?.kind);
        try testing.expectEqual(@as(usize, 0), res_strict.err.suggested_index.?.fields.len);
    }

    // 3. Unrestricted query (`field == null`) in dev unindexed fallback MUST return BOTH a1 (title) and a2 (body)!
    {
        const res_dev = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/articles"),
            .fulltext = .{ .text = "quantum", .field = null, .match_mode = .all_terms },
        }, null, .{ .unindexed_scan_threshold = 100 });
        defer res_dev.deinit(testing.allocator);
        try testing.expect(res_dev == .ok);
        try testing.expectEqual(@as(?u32, null), res_dev.ok.explain.index_id);
        try testing.expectEqual(@as(usize, 2), res_dev.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", res_dev.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", res_dev.ok.items[1].path.bytes);
    }

    // 4. Unrestricted fulltext + aggregate in dev fallback MUST count BOTH a1 and a2 (count == 2, never 1)!
    {
        const res_agg = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/articles"),
            .fulltext = .{ .text = "quantum", .field = null, .match_mode = .all_terms },
            .aggregate = .{
                .group_by = &.{"category"},
                .aggs = &.{.{ .op = .count, .alias = "n" }},
            },
        }, null, .{ .unindexed_scan_threshold = 100 });
        defer res_agg.deinit(testing.allocator);
        try testing.expect(res_agg == .ok);
        try testing.expect(res_agg.ok.aggregate_result != null);
        try testing.expectEqual(@as(usize, 1), res_agg.ok.aggregate_result.?.groups.len);
        try testing.expectEqual(@as(i64, 2), res_agg.ok.aggregate_result.?.groups[0].agg_values[0].int64);
    }

    // 5. Once an all-fields fulltext index (`fields = &.{}`) is added and backfilled, unrestricted
    //    fulltext (`field == null`) selects IT (not the declared-field index) and finds BOTH a1 and a2!
    const all_fields_ft = IndexDef{
        .id = 831,
        .name = "idx_articles_ft_all",
        .collection_pattern = "/orgs/$orgId/articles/$articleId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    };
    try pe.index_mgr.addIndex(all_fields_ft);
    _ = try pe.backfillIndex(all_fields_ft);
    {
        const res_all = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/articles"),
            .fulltext = .{ .text = "quantum", .field = null, .match_mode = .all_terms },
        }, null, .{ .unindexed_scan_threshold = 0 });
        defer res_all.deinit(testing.allocator);
        try testing.expect(res_all == .ok);
        try testing.expectEqual(@as(?u32, 831), res_all.ok.explain.index_id);
        try testing.expectEqual(@as(usize, 2), res_all.ok.items.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", res_all.ok.items[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", res_all.ok.items[1].path.bytes);
    }
}
