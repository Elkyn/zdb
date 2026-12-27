const std = @import("std");
const testing = std.testing;
const core = @import("core");

const model = core.model;
const io = core.io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const IndexDef = model.IndexDef;
const IndexState = model.IndexState;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;

const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const OnlineIndexBuilder = partition.OnlineIndexBuilder;
const BuildPhase = partition.BuildPhase;
const GcManager = partition.GcManager;
const FulltextIndex = partition.FulltextIndex;
const InvalidationEvent = partition.fulltext.InvalidationEvent;

const QueryAst = query.QueryAst;
const Planner = query.Planner;
const Executor = query.Executor;
const PlanKind = query.PlanKind;

test "Jalon 3 Ops 1: OnlineIndexBuilder excludes BUILDING from Planner, backfills throttled with concurrent writes, replays R+1..live, transitions to READY" {
    var rng = io.Rng.init(3301);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "j3_oib", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clk.clock());
    defer pe.deinit();

    // Seed 5 initial posts before index exists
    const initial_posts = [_]struct { path: []const u8, status: []const u8, score: i64 }{
        .{ .path = "/orgs/acme/posts/p1", .status = "open", .score = 10 },
        .{ .path = "/orgs/acme/posts/p2", .status = "open", .score = 20 },
        .{ .path = "/orgs/acme/posts/p3", .status = "closed", .score = 30 },
        .{ .path = "/orgs/acme/posts/p4", .status = "open", .score = 40 },
        .{ .path = "/orgs/acme/posts/p5", .status = "closed", .score = 50 },
    };
    for (initial_posts, 0..) |p, i| {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = p.score } },
            .{ .key = "status", .value = .{ .string = p.status } },
        });
        defer doc.deinit(testing.allocator);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(p.path),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 10,
    };

    // Start online build in .building state with throttled step = 2 records
    var builder = OnlineIndexBuilder.init(testing.allocator, &pe, .{
        .max_records_per_step = 2,
        .validate_on_complete = true,
    });
    defer builder.deinit();

    const idx_def = IndexDef{
        .id = 10,
        .name = "posts_status_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .building,
    };
    try builder.startBuild("acme", idx_def);
    try testing.expectEqual(IndexState.building, pe.index_mgr.getIndex(10).?.state);

    // Planner MUST NOT select BUILDING index -> returns INDEX_REQUIRED
    {
        const p_res = try Planner.plan(testing.allocator, q, &boundaries, &pe.index_mgr, &rls, null, null, .{});
        defer p_res.deinit(testing.allocator);
        try testing.expect(p_res == .err);
        try testing.expectEqual(ErrorCode.index_required, p_res.err.code);
    }

    // Step 1: backfills first 2 records while still .building
    const s1 = try builder.step("acme", 10);
    try testing.expect(!s1.done);
    try testing.expectEqual(BuildPhase.backfilling, s1.phase);
    try testing.expectEqual(@as(usize, 2), s1.records_processed);

    // Concurrent mutations arrive mid-backfill:
    // - Update p1 score 10 -> 120
    // - Delete p2
    // - Insert p6 (open, score = 99)
    {
        (try pe.mutate(.{
            .client_id = "c2",
            .mutation_id = "upd-p1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1/score"),
            .payload = .{ .int64 = 120 },
        }, null)).deinit(testing.allocator);

        (try pe.mutate(.{
            .client_id = "c2",
            .mutation_id = "del-p2",
            .op = .delete,
            .path = try Path.parse("/orgs/acme/posts/p2"),
        }, null)).deinit(testing.allocator);

        const doc6 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 99 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer doc6.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c2",
            .mutation_id = "ins-p6",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p6"),
            .payload = doc6,
        }, null)).deinit(testing.allocator);
    }

    // Still BUILDING during intermediate steps -> Executor still returns INDEX_REQUIRED
    {
        const exec_mid = try Executor.execute(testing.allocator, &pe, q, null, .{});
        defer exec_mid.deinit(testing.allocator);
        try testing.expect(exec_mid == .err);
        try testing.expectEqual(ErrorCode.index_required, exec_mid.err.code);
    }

    // Run remaining backfill + ChangeJournal replay R+1..live + validation to READY
    const final_step = try builder.runToCompletion("acme", 10);
    try testing.expect(final_step.done);
    try testing.expectEqual(BuildPhase.ready, final_step.phase);
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(10).?.state);

    // Query now selects index 10 and reflects all concurrent mutations accurately: p1(120), p6(99), p4(40)
    const exec_ready = try Executor.execute(testing.allocator, &pe, q, null, .{});
    defer exec_ready.deinit(testing.allocator);
    try testing.expect(exec_ready == .ok);
    try testing.expectEqual(PlanKind.index_scan, exec_ready.ok.explain.plan_kind);
    try testing.expectEqual(@as(u32, 10), exec_ready.ok.explain.index_id.?);
    try testing.expectEqual(@as(usize, 3), exec_ready.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", exec_ready.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p6", exec_ready.ok.items[1].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p4", exec_ready.ok.items[2].path.bytes);
}

test "Jalon 3 Ops 2: GcManager sweeps 0x03 journal, 0x04 receipts, 0x01 tombstones, advances 0x05 gc_floor_revision, prevents resurrection" {
    var rng = io.Rng.init(3302);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "j3_gc", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clk.clock());
    defer pe.deinit();

    const alice_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "Alice" } },
    });
    defer alice_doc.deinit(testing.allocator);

    // Rev 1: create alice (gen=1)
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = alice_doc,
    }, null)).deinit(testing.allocator);

    // Rev 2: delete alice (tombstone at rev=2, gen=1)
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .record_generation = 1,
        .op = .delete,
        .path = try Path.parse("/orgs/acme/users/alice"),
    }, null)).deinit(testing.allocator);

    // Rev 3..5: create other users
    for (3..6) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/users/u{d}", .{i});
        defer testing.allocator.free(ps);
        const ms = try std.fmt.allocPrint(testing.allocator, "m{d}", .{i});
        defer testing.allocator.free(ms);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = ms,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = alice_doc,
        }, null)).deinit(testing.allocator);
    }

    var gc = GcManager.init(testing.allocator, &pe, .{
        .retain_revisions = 1,
        .max_keys_per_sweep = 3,
        .snapshot_ttl_ns = 10 * std.time.ns_per_s,
    });
    defer gc.deinit();

    // Pin a leased snapshot at rev=5, then write rev=6..7
    _ = try gc.openLeasedSnapshot("acme", null);
    for (6..8) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/users/u{d}", .{i});
        defer testing.allocator.free(ps);
        const ms = try std.fmt.allocPrint(testing.allocator, "m{d}", .{i});
        defer testing.allocator.free(ms);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = ms,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = alice_doc,
        }, null)).deinit(testing.allocator);
    }

    // While leased snapshot is unexpired, floor caps at 5
    const step1 = try gc.sweepAll("acme", 6);
    try testing.expectEqual(@as(u64, 5), step1.new_gc_floor);
    try testing.expectEqual(@as(usize, 1), step1.tombstones_deleted);
    try testing.expect(step1.journal_deleted >= 1);
    try testing.expect(step1.receipts_deleted >= 1);

    // Advance clock past snapshot TTL -> snapshot expires and floor advances to 6 in 0x05
    clk.advanceNs(15 * std.time.ns_per_s);
    const step2 = try gc.sweepAll("acme", 6);
    try testing.expectEqual(@as(usize, 1), step2.snapshots_expired);
    try testing.expectEqual(@as(u64, 6), step2.new_gc_floor);
    try testing.expectEqual(@as(u64, 6), try pe.gcFloorRevision("acme", null));

    // Persisted tombstone generation watermark in 0x05
    try testing.expectEqual(
        @as(?u64, 1),
        try gc.readTombstoneMaxGeneration("acme", try Path.parse("/orgs/acme/users/alice"), null),
    );

    // Expired journal range -> CursorExpired
    try testing.expectError(error.CursorExpired, ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 2, null));

    // Stale offline patch attempts against swept/deleted alice MUST fail cleanly without resurrection
    const patch_payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "ResurrectedAlice" } },
    });
    defer patch_payload.deinit(testing.allocator);

    // 1. Stale base_revision < gc_floor_revision -> RECEIPT_EXPIRED
    const r_exp = try pe.mutate(.{
        .client_id = "offline",
        .mutation_id = "off-1",
        .base_revision = 2,
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_payload,
    }, null);
    defer r_exp.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.receipt_expired, r_exp.err);

    // 2. base_revision = 0, stale record_generation = 1 -> RECORD_DELETED (matching unswept tombstones & ReferenceEngine)
    const r_gen = try pe.mutate(.{
        .client_id = "offline",
        .mutation_id = "off-2",
        .base_revision = 0,
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_payload,
    }, null);
    defer r_gen.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.record_deleted, r_gen.err);

    // 3. Blind patch on swept tombstone -> RECORD_DELETED (matches ReferenceEngine; zero resurrection)
    const r_blind = try pe.mutate(.{
        .client_id = "offline",
        .mutation_id = "off-3",
        .base_revision = 0,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_payload,
    }, null);
    defer r_blind.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.record_deleted, r_blind.err);

    const alice_val = try pe.get(try Path.parse("/orgs/acme/users/alice"), null, null);
    defer alice_val.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, alice_val);

    // Recreating alice after swept tombstone must advance generation watermark -> generation == 2
    const recreate_payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "AliceV2" } },
    });
    defer recreate_payload.deinit(testing.allocator);
    const r_recreate = try pe.mutate(.{
        .client_id = "online",
        .mutation_id = "recreate-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = recreate_payload,
    }, null);
    defer r_recreate.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), r_recreate.ok.generation);
}

test "Jalon 3 Ops 3: FulltextIndex async ChangeJournal ingestion, lag_revisions -> 0, updates/deletes, Class C invalidation hook" {
    var rng = io.Rng.init(3303);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "j3_ft", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clk.clock());
    defer pe.deinit();

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();

    try ft.registerIndex(.{
        .id = 50,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{
            .{ .name = "title" },
            .{ .name = "body" },
        },
        .state = .ready,
    });

    const HookState = struct {
        events: usize = 0,
        last_sub_id: ?u64 = null,
        last_rev: u64 = 0,

        fn onInv(ptr: *anyopaque, ev: InvalidationEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.events += 1;
            self.last_sub_id = ev.sub_id;
            self.last_rev = ev.revision;
        }
    };
    var hook_state = HookState{};
    try ft.addInvalidationHook(.{ .ptr = &hook_state, .onInvalidate = HookState.onInv });
    try ft.registerWatch(42, "acme", "zig storage");

    // 1. Write 3 docs: p1 matches ("zig", "storage"), p2 unrelated ("cooking"), p3 matches ("zig")
    {
        const d1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "LSM Storage Engine in pure Zig." } },
            .{ .key = "title", .value = .{ .string = "ZDB Architecture" } },
        });
        defer d1.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = d1 }, null)).deinit(testing.allocator);

        const d2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "Homemade pasta sauce recipe." } },
            .{ .key = "title", .value = .{ .string = "Cooking Notes" } },
        });
        defer d2.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = d2 }, null)).deinit(testing.allocator);

        const d3 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "Deterministic testing with Zig." } },
            .{ .key = "title", .value = .{ .string = "DST Guide" } },
        });
        defer d3.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m3", .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = d3 }, null)).deinit(testing.allocator);
    }

    try testing.expectEqual(@as(u64, 3), try ft.lagRevisions("acme"));

    // Process 2 events -> lag drops from 3 to 1; only p1 matched watch "zig storage"
    const st1 = try ft.processJournalStep("acme", 2);
    try testing.expectEqual(@as(usize, 2), st1.events_processed);
    try testing.expectEqual(@as(u64, 1), st1.lag_revisions);
    try testing.expectEqual(@as(usize, 1), hook_state.events);
    try testing.expectEqual(@as(?u64, 42), hook_state.last_sub_id);

    // Process remaining -> lag drops to 0; p3 matched "zig"
    const st2 = try ft.processJournalStep("acme", 5);
    try testing.expectEqual(@as(usize, 1), st2.events_processed);
    try testing.expectEqual(@as(u64, 0), st2.lag_revisions);
    try testing.expectEqual(@as(usize, 2), hook_state.events);

    {
        const all_hits = try ft.search("acme", "zig storage", testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, all_hits);
        try testing.expectEqual(@as(usize, 1), all_hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", all_hits[0].bytes);

        const any_hits = try ft.searchWithMode("acme", "zig cooking", .any_term, testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, any_hits);
        try testing.expectEqual(@as(usize, 3), any_hits.len);
    }

    // 2. Update p3 to remove "zig" and add "raft", and delete p1 -> catchUp reduces lag to 0 and updates postings
    {
        const d3_upd = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "Raft consensus protocol." } },
            .{ .key = "title", .value = .{ .string = "DST Guide" } },
        });
        defer d3_upd.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m4", .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = d3_upd }, null)).deinit(testing.allocator);

        (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m5", .op = .delete, .path = try Path.parse("/orgs/acme/posts/p1") }, null)).deinit(testing.allocator);
    }

    _ = try ft.catchUp("acme", 4);
    try testing.expectEqual(@as(u64, 0), try ft.lagRevisions("acme"));
    try testing.expectEqual(@as(usize, 4), hook_state.events); // both m4 (removed "zig") and m5 (deleted "zig storage") invalidated watch 42

    {
        const zig_after = try ft.search("acme", "zig", testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, zig_after);
        try testing.expectEqual(@as(usize, 0), zig_after.len);

        const raft_after = try ft.search("acme", "raft", testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, raft_after);
        try testing.expectEqual(@as(usize, 1), raft_after.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p3", raft_after[0].bytes);
    }
}
