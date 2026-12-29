pub const ast = @import("ast.zig");
pub const aggregate = @import("aggregate.zig");
pub const budgets = @import("budgets.zig");
pub const explain = @import("explain.zig");
pub const planner = @import("planner.zig");
pub const projection = @import("projection.zig");
pub const ref_resolver = @import("ref_resolver.zig");
pub const executor = @import("executor.zig");
pub const scatter_gather = @import("scatter_gather.zig");

pub const QueryAst = ast.QueryAst;
pub const FilterNode = ast.FilterNode;
pub const FilterOp = ast.FilterOp;
pub const QueryFilter = ast.QueryFilter;
pub const QueryOrderBy = ast.QueryOrderBy;
pub const PageCursor = ast.PageCursor;
pub const FulltextQuery = ast.FulltextQuery;
pub const FulltextMatchMode = ast.FulltextMatchMode;
pub const VectorQuery = ast.VectorQuery;
pub const VectorMetric = ast.VectorMetric;
pub const HybridRrfSpec = ast.HybridRrfSpec;
pub const max_hybrid_k = ast.max_hybrid_k;
pub const GeoBox = ast.GeoBox;
pub const GeoNear = ast.GeoNear;
pub const GeoQueryKind = ast.GeoQueryKind;
pub const GeoQuery = ast.GeoQuery;
pub const CollectionGroupSpec = ast.CollectionGroupSpec;
pub const AggOp = ast.AggOp;
pub const AggExpr = ast.AggExpr;
pub const AggregateSpec = ast.AggregateSpec;
pub const OwnedAggregateSpec = aggregate.OwnedAggregateSpec;
pub const AggAccumulator = aggregate.AggAccumulator;
pub const AggGroupResult = aggregate.AggGroupResult;
pub const AggregateResult = aggregate.AggregateResult;
pub const AggPartialGroup = aggregate.AggPartialGroup;
pub const queryHash = ast.queryHash;
pub const max_query_filters = ast.max_query_filters;
pub const max_query_order_by = ast.max_query_order_by;
pub const max_query_or_groups = ast.max_query_or_groups;
pub const max_query_includes = ast.max_query_includes;
pub const max_query_projections = ast.max_query_projections;
pub const max_query_projection_bytes = ast.max_query_projection_bytes;
pub const max_suggested_index_fields = ast.max_suggested_index_fields;

pub const CostBudget = budgets.CostBudget;
pub const QueryBudget = budgets.QueryBudget;
pub const SuggestedIndex = budgets.SuggestedIndex;

pub const PlanKind = explain.PlanKind;
pub const ExplainReport = explain.ExplainReport;

pub const Planner = planner.Planner;
pub const PhysicalPlan = planner.PhysicalPlan;
pub const PlanFailure = planner.PlanFailure;
pub const PlanOutcome = planner.PlanOutcome;

pub const RefStatus = ref_resolver.RefStatus;
pub const RefResult = ref_resolver.RefResult;
pub const RefResolver = ref_resolver.RefResolver;

pub const UniqueProjectionFields = projection.UniqueProjectionFields;
pub const dedupSortProjectionFields = projection.dedupSortProjectionFields;
pub const projectPayload = projection.projectPayload;

pub const Executor = executor.Executor;
pub const QueryResult = executor.QueryResult;
pub const QueryOutcome = executor.QueryOutcome;
pub const matchesAllFilters = executor.matchesAllFilters;

pub const ExecutionMode = scatter_gather.ExecutionMode;
pub const PartitionTarget = scatter_gather.PartitionTarget;
pub const ScatterExplainReport = scatter_gather.ScatterExplainReport;
pub const ScatterGatherResult = scatter_gather.ScatterGatherResult;
pub const ScatterGatherOutcome = scatter_gather.ScatterGatherOutcome;
pub const ScatterGatherExecutor = scatter_gather.ScatterGatherExecutor;

test {
    _ = ast;
    _ = aggregate;
    _ = budgets;
    _ = explain;
    _ = planner;
    _ = projection;
    _ = ref_resolver;
    _ = executor;
    _ = scatter_gather;
}

test "Planner INDEX_REQUIRED, BUILDING index exclusion, and READY composite index scan" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const partition = @import("../partition/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(404);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "qry_idx", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try partition.PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    // Register index in BUILDING state first
    try pe.index_mgr.addIndex(.{
        .id = 10,
        .name = "idx_status_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .building,
    });

    // Seed records while index is BUILDING
    const docs = [_]struct { path: []const u8, status: []const u8, score: i64 }{
        .{ .path = "/orgs/acme/posts/p1", .status = "open", .score = 10 },
        .{ .path = "/orgs/acme/posts/p2", .status = "open", .score = 50 },
        .{ .path = "/orgs/acme/posts/p3", .status = "closed", .score = 99 },
    };
    for (docs, 0..) |d, i| {
        const obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = d.score } },
            .{ .key = "status", .value = .{ .string = d.status } },
        });
        defer obj.deinit(testing.allocator);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try model.Path.parse(d.path),
            .payload = obj,
        }, null)).deinit(testing.allocator);
    }

    const q = QueryAst{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 10,
    };

    // Must NOT select BUILDING index -> returns INDEX_REQUIRED with ready-to-apply SuggestedIndex
    const res_building = try Executor.execute(testing.allocator, &pe, q, null, .{});
    defer res_building.deinit(testing.allocator);
    try testing.expect(res_building == .err);
    try testing.expectEqual(model.ErrorCode.index_required, res_building.err.code);
    const si = res_building.err.suggested_index.?;
    try testing.expectEqual(@as(usize, 2), si.fields.len);
    try testing.expectEqualStrings("status", si.fields[0].name);
    try testing.expectEqualStrings("score", si.fields[1].name);
    try testing.expectEqual(model.SortDirection.desc, si.fields[1].direction);

    // Promote index to READY -> query executes via index_scan
    try pe.index_mgr.setIndexState(10, .ready);
    const res_ready = try Executor.execute(testing.allocator, &pe, q, null, .{});
    defer res_ready.deinit(testing.allocator);
    try testing.expect(res_ready == .ok);
    try testing.expectEqual(PlanKind.index_scan, res_ready.ok.explain.plan_kind);
    try testing.expectEqual(@as(u32, 10), res_ready.ok.explain.index_id.?);
    try testing.expectEqual(@as(usize, 2), res_ready.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", res_ready.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", res_ready.ok.items[1].path.bytes);
}

test "Query RLS injection before LIMIT, PageCursor pagination, OR cap, and RefResolver" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const partition = @import("../partition/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(505);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "qry_rls", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "editor");
    _ = try store.grantMembership("acme", "bob", "editor");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_list = "isMember($orgId) && record.owner == auth.uid",
        .can_create = "isMember($orgId)",
    });

    var pe = try partition.PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    // Index ONLY on (score DESC) so scan encounters Bob's score=100 before Alice's score=50,25!
    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    const claims_empty = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims_empty.deinit(testing.allocator);
    const alice = security.AuthContext{ .uid = "alice", .claims = claims_empty, .security_version = tracker.currentVersion(), .authenticated = true };
    const bob = security.AuthContext{ .uid = "bob", .claims = claims_empty, .security_version = tracker.currentVersion(), .authenticated = true };
    const eve = security.AuthContext{ .uid = "eve", .claims = claims_empty, .security_version = tracker.currentVersion(), .authenticated = true };

    // Seed Bob's post (score=100) and Alice's posts (score=50, 25)
    {
        const ob = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "bob" } },
            .{ .key = "score", .value = .{ .int64 = 100 } },
            .{ .key = "visibility", .value = .{ .string = "private" } },
        });
        defer ob.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "bob", .mutation_id = "b1", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p1"), .payload = ob }, bob)).deinit(testing.allocator);

        const oa1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "score", .value = .{ .int64 = 50 } },
            .{ .key = "visibility", .value = .{ .string = "public" } },
        });
        defer oa1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "alice", .mutation_id = "a1", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p2"), .payload = oa1 }, alice)).deinit(testing.allocator);

        const oa2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "score", .value = .{ .int64 = 25 } },
            .{ .key = "visibility", .value = .{ .string = "public" } },
        });
        defer oa2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "alice", .mutation_id = "a2", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p3"), .payload = oa2 }, alice)).deinit(testing.allocator);
    }

    // Alice queries LIMIT 1 ordered by score DESC: Bob's p1 (100) MUST be filtered BEFORE LIMIT 1 -> returns p2!
    const page1 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 1,
    }, alice, .{});
    defer page1.deinit(testing.allocator);
    try testing.expect(page1 == .ok);
    try testing.expectEqual(@as(usize, 1), page1.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", page1.ok.items[0].path.bytes);
    try testing.expect(page1.ok.next_page_cursor != null);

    // Page 2 using PageCursor -> returns p3
    const page2 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 1,
        .page_cursor = page1.ok.next_page_cursor,
    }, alice, .{});
    defer page2.deinit(testing.allocator);
    try testing.expect(page2 == .ok);
    try testing.expectEqual(@as(usize, 1), page2.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p3", page2.ok.items[0].path.bytes);
    try testing.expect(page2.ok.next_page_cursor == null);

    // Non-member Eve short-circuits in planner
    const eve_res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 10,
    }, eve, .{});
    defer eve_res.deinit(testing.allocator);
    try testing.expect(eve_res == .ok);
    try testing.expectEqual(PlanKind.short_circuit_denied, eve_res.ok.explain.plan_kind);
    try testing.expectEqual(@as(usize, 0), eve_res.ok.items.len);

    // OR/IN > 32 branches rejected with QUERY_TOO_EXPENSIVE
    var too_many_in: [33]model.Value = undefined;
    for (0..33) |i| too_many_in[i] = .{ .int64 = @intCast(i) };
    const or_cap = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "score", .op = .in, .value = .{ .array = &too_many_in } }},
    }, alice, .{});
    defer or_cap.deinit(testing.allocator);
    try testing.expect(or_cap == .err);
    try testing.expectEqual(model.ErrorCode.query_too_expensive, or_cap.err.code);

    // RefResolver.getMany deduplicates paths and enforces per-target RLS
    const refs = try RefResolver.getMany(
        testing.allocator,
        &pe,
        &.{
            try model.Path.parse("/orgs/acme/posts/p1"), // private to bob -> permission_denied for alice
            try model.Path.parse("/orgs/acme/posts/p2"), // public -> ok
            try model.Path.parse("/orgs/acme/posts/p2"), // duplicate -> deduplicated
            try model.Path.parse("/orgs/acme/posts/missing"), // not_found
        },
        alice,
        null,
    );
    defer RefResolver.freeResults(testing.allocator, refs);
    try testing.expectEqual(@as(usize, 3), refs.len);
    try testing.expectEqual(RefStatus.not_found, refs[0].status);
    try testing.expectEqual(RefStatus.ok, refs[1].status);
    try testing.expectEqual(RefStatus.not_found, refs[2].status);
}

test "Query count_only with RLS, include_refs, absent vs null index scan, DROPPING exclusion, and budgets" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const partition = @import("../partition/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(707);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "qry_edge", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");
    _ = try store.grantMembership("acme", "bob", "member");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .can_get = "isMember($orgId) && record.public == true",
        .can_create = "isMember($orgId)",
    });

    var pe = try partition.PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_age_asc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "age", .direction = .asc }},
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "posts_dropping",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "tag", .direction = .asc }},
        .state = .dropping,
    });

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = security.AuthContext{ .uid = "alice", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };
    const bob = security.AuthContext{ .uid = "bob", .claims = claims, .security_version = tracker.currentVersion(), .authenticated = true };

    // Users u1 (public=true) and u2 (public=false)
    {
        const user1 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "public", .value = .{ .boolean = true } }});
        defer user1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "a", .mutation_id = "u1", .op = .set, .path = try model.Path.parse("/orgs/acme/users/u1"), .payload = user1 }, alice)).deinit(testing.allocator);

        const user2 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "public", .value = .{ .boolean = false } }});
        defer user2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "a", .mutation_id = "u2", .op = .set, .path = try model.Path.parse("/orgs/acme/users/u2"), .payload = user2 }, alice)).deinit(testing.allocator);
    }

    // Posts: p1 (alice, age=20, ref->u1), p2 (alice, age=null, ref->u2), p3 (alice, age=absent), p4 (bob, age=30)
    {
        const p1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "age", .value = .{ .int64 = 20 } },
            .{ .key = "author", .value = .{ .reference = try model.Path.parse("/orgs/acme/users/u1") } },
            .{ .key = "owner", .value = .{ .string = "alice" } },
        });
        defer p1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "a", .mutation_id = "p1", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p1"), .payload = p1 }, alice)).deinit(testing.allocator);

        const p2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "age", .value = .null },
            .{ .key = "author", .value = .{ .reference = try model.Path.parse("/orgs/acme/users/u2") } },
            .{ .key = "owner", .value = .{ .string = "alice" } },
        });
        defer p2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "a", .mutation_id = "p2", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p2"), .payload = p2 }, alice)).deinit(testing.allocator);

        const p3 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
        });
        defer p3.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "a", .mutation_id = "p3", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p3"), .payload = p3 }, alice)).deinit(testing.allocator);

        const p4 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "age", .value = .{ .int64 = 30 } },
            .{ .key = "owner", .value = .{ .string = "bob" } },
            .{ .key = "visibility", .value = .{ .string = "private" } },
        });
        defer p4.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "b", .mutation_id = "p4", .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p4"), .payload = p4 }, bob)).deinit(testing.allocator);
    }

    // 1. DROPPING index excluded -> INDEX_REQUIRED
    const drop_res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "tag", .op = .eq, .value = .{ .string = "news" } }},
    }, alice, .{});
    defer drop_res.deinit(testing.allocator);
    try testing.expect(drop_res == .err);
    try testing.expectEqual(model.ErrorCode.index_required, drop_res.err.code);

    // 2. Bucketed collection /orgs/acme/messages -> TOO_MANY_PARTITIONS when max_partitions = 1
    const part_res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/messages"),
    }, alice, .{ .max_partitions = 1 });
    defer part_res.deinit(testing.allocator);
    try testing.expect(part_res == .err);
    try testing.expectEqual(model.ErrorCode.too_many_partitions, part_res.err.code);

    // 3. `age != 18` via index 1 omits p3 (age absent), filters p4 (bob) by RLS, returns p2 (null) and p1 (20), and resolves include_refs!
    const ne_res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "age", .op = .ne, .value = .{ .int64 = 18 } }},
        .order_by = &.{.{ .field = "age", .direction = .asc }},
        .include_refs = &.{"author"},
        .projection = &.{"age"},
    }, alice, .{});
    defer ne_res.deinit(testing.allocator);
    try testing.expect(ne_res == .ok);
    try testing.expectEqual(@as(usize, 2), ne_res.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", ne_res.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", ne_res.ok.items[1].path.bytes);
    try testing.expectEqual(@as(usize, 1), ne_res.ok.explain.rls_filtered);
    // Projection kept only `age`
    try testing.expectEqual(model.Value.absent, ne_res.ok.items[0].payload.getField("owner"));
    // Included refs: u2 (not_found — hidden by RLS, zero existence oracle), u1 (ok)
    try testing.expectEqual(@as(usize, 2), ne_res.ok.included_refs.len);
    try testing.expectEqual(RefStatus.not_found, ne_res.ok.included_refs[0].status);
    try testing.expectEqual(RefStatus.ok, ne_res.ok.included_refs[1].status);

    // 4. count_only applies RLS before count
    const cnt_res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
        .count_only = true,
    }, alice, .{});
    defer cnt_res.deinit(testing.allocator);
    try testing.expect(cnt_res == .ok);
    try testing.expectEqual(@as(usize, 3), cnt_res.ok.count); // p1, p2, p3 (not Bob's p4)
    try testing.expectEqual(@as(usize, 0), cnt_res.ok.items.len);

    // 5. Budget max_scan_records exceeded -> QUERY_TOO_EXPENSIVE
    const exp_res = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try model.Path.parse("/orgs/acme/posts"),
    }, alice, .{ .max_scan_records = 2 });
    defer exp_res.deinit(testing.allocator);
    try testing.expect(exp_res == .err);
    try testing.expectEqual(model.ErrorCode.query_too_expensive, exp_res.err.code);
}
