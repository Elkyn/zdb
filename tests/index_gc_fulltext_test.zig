const std = @import("std");
const testing = std.testing;
const core = @import("core");
const zdb_core = core;
const server = @import("server");
const zdb_server = server;

const model = core.model;
const codec = core.codec;
const io = core.io;
const io_mod = io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const IndexDef = model.IndexDef;
const IndexState = model.IndexState;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;

const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;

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

const http_ws = server.http_ws;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const http_helpers = @import("support/http_helpers.zig");
const sendHttpJsonBearer = http_helpers.sendHttpJsonBearer;
const sendHttpJsonWithHost = http_helpers.sendHttpJsonWithHost;

test "index: OnlineIndexBuilder excludes BUILDING from Planner, backfills with concurrent writes, replays R+1..live, and transitions to READY" {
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

test "gc: GcManager sweeps journal, receipts, and tombstones, advances gc_floor_revision, and prevents resurrection" {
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

test "fulltext: FulltextIndex async ChangeJournal ingestion, lag_revisions convergence, updates/deletes, and Class C invalidation hook" {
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

test "gc: GcManager tombstone sweep preserves generation watermark on recreation" {
    const alloc = testing.allocator;
    var rng = io.Rng.init(777);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "gc_recreate", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const doc1 = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Alice1" } }});
    defer doc1.deinit(alloc);
    const alice_path = try Path.parse("/orgs/acme/users/alice");

    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = alice_path, .payload = doc1 }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .delete, .path = alice_path }, null)).deinit(alloc);

    const doc_other = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Bob" } }});
    defer doc_other.deinit(alloc);
    for (0..3) |i| {
        const mid = try std.fmt.allocPrint(alloc, "other-{d}", .{i});
        defer alloc.free(mid);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = mid, .op = .set, .path = try Path.parse("/orgs/acme/users/bob"), .payload = doc_other }, null)).deinit(alloc);
    }

    var gc = GcManager.init(alloc, &pe, .{ .retain_revisions = 1, .max_keys_per_sweep = 64 });
    defer gc.deinit();
    const sweep_res = try gc.sweepAll("acme", 4);
    try testing.expectEqual(@as(usize, 1), sweep_res.tombstones_deleted);

    const doc2 = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Alice2" } }});
    defer doc2.deinit(alloc);
    const r3 = try pe.mutate(.{ .client_id = "c2", .mutation_id = "m3", .op = .set, .path = alice_path, .payload = doc2 }, null);
    defer r3.deinit(alloc);
    try testing.expectEqual(@as(u64, 2), r3.ok.generation);
}

test "gc: GcManager via POST /admin/gc purges dropped index keys and expired journal entries" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_gc", .{&tmp.sub_path});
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
    const srv_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_th.join();
    }

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. Create a secondary index on default boundary /orgs/$orgId/posts/$postId
    var idx_id: u32 = 0;
    {
        const idx_body =
            \\{"name":"items_cat_gc","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"scalar","fields":[{"name":"cat","direction":"asc"}]}
        ;
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/index", null, idx_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer parsed.deinit();
        idx_id = @intCast(parsed.value.object.get("id").?.integer);
    }

    // 2. Write 8 records (rev 1..8) -> populates 8 journal keys (0x03) and 8 index keys (0x02)
    for (0..8) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/i{d}\",\"op\":\"set\",\"payload\":{{\"cat\":\"cat_{d}\"}}}}",
            .{ i, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 3. Drop the index via DELETE /admin/index?id=<idx_id> (marks it `.dropping`)
    {
        const target = try std.fmt.allocPrint(testing.allocator, "/admin/index?id={d}", .{idx_id});
        defer testing.allocator.free(target);
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "DELETE", target, null, "");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 4. Trigger on-demand GC via POST /admin/gc retaining only 2 latest revisions
    {
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/gc", null, "{\"partition_id\":\"orgs\",\"retain_revisions\":2}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try testing.expect(obj.get("journal_deleted").?.integer >= 6);
        try testing.expectEqual(@as(i64, 8), obj.get("dropped_index_keys_deleted").?.integer);
        try testing.expectEqual(@as(i64, 1), obj.get("dropped_indexes_removed").?.integer);
    }

    // 5. Verify zero 0x02 index entries remain in LSM and dropped index is gone from /admin/schema
    {
        rt.lockEngineShared();
        const idx_start = [_]u8{@backingInt(codec.storage_codec.KeyFamily.index)};
        const idx_end = [_]u8{@backingInt(codec.storage_codec.KeyFamily.index) + 1};
        var it = try rt.lsm.iterator(&idx_start, &idx_end, null);
        defer it.deinit();
        var count: usize = 0;
        while (try it.next()) |_| count += 1;
        rt.unlockEngineShared();
        try testing.expectEqual(@as(usize, 0), count);

        const sr = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
        defer sr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sr.status);
        try testing.expect(std.mem.find(u8, sr.body, "items_cat_gc") == null);
    }
}

test "index: OnlineIndexBuilder async building-to-ready background build and index_jobs in GET /admin/schema" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_online_idx", .{&tmp.sub_path});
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
    const srv_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_th.join();
    }

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. Seed 30 posts on default boundary /orgs/$orgId/posts/$postId
    for (0..30) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/a_{d:0>2}\",\"op\":\"set\",\"payload\":{{\"score\":{d},\"title\":\"art-{d}\"}}}}",
            .{ i, (i + 1) * 10, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 2. Create an online index (`"online": true` -> starts as `.building` and runs in background)
    {
        const idx_body =
            \\{"name":"articles_score_online","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"scalar","fields":[{"name":"score","direction":"desc"}],"online":true}
        ;
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/index", null, idx_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(std.mem.find(u8, r.body, "\"state\":\"building\"") != null);
    }

    // 3. Poll GET /admin/schema until background OnlineIndexBuilder promotes the index to `.ready`
    var became_ready = false;
    var saw_index_job = false;
    for (0..100) |_| {
        const sr = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
        defer sr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sr.status);
        if (std.mem.find(u8, sr.body, "\"index_jobs\":[") != null and
            std.mem.find(u8, sr.body, "\"scanned_records\":30") != null and
            std.mem.find(u8, sr.body, "\"indexed_entries\":30") != null)
        {
            saw_index_job = true;
        }
        if (std.mem.find(u8, sr.body, "\"name\":\"articles_score_online\"") != null and
            std.mem.find(u8, sr.body, "\"state\":\"ready\"") != null and
            saw_index_job)
        {
            became_ready = true;
            break;
        }
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 20) catch {};
        }
    }
    try testing.expect(saw_index_job);
    try testing.expect(became_ready);

    // 4. Verify queries now execute via `index_scan` on `articles_score_online` and return sorted results
    {
        const q_body =
            \\{"collection":"/orgs/acme/posts","order_by":[{"field":"score","direction":"desc"}],"limit":3}
        ;
        const qr = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/query", null, q_body);
        defer qr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), qr.status);
        try testing.expect(std.mem.find(u8, qr.body, "\"plan_kind\":\"index_scan\"") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"index_name\":\"articles_score_online\"") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"score\":300") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"score\":290") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"score\":280") != null);
    }
}

test "fulltext: online fulltext index scheduling and concurrent multi-threaded fulltext queries and writes" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_ft_conc", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--dev",
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    var srv = try HttpWsServer.bind(rt);
    const th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.requestStop();
        th.join();
        srv.deinit();
    }
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(srv.bound_port) };
    const host = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{srv.bound_port});
    defer testing.allocator.free(host);

    // 1. Seed documents BEFORE creating the fulltext index
    for (0..8) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/seed_{d}\",\"op\":\"set\",\"payload\":{{\"body\":\"zig fulltext inverted index seed {d}\"}}}}",
            .{ i, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/mutate", host, "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 2. Schedule a .fulltext index with state = "building" -> OnlineIndexBuilder backfills & promotes to READY
    {
        const r = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/index",
            host,
            "",
            "{\"name\":\"posts_ft_online\",\"collection_pattern\":\"/orgs/$orgId/posts/$postId\",\"kind\":\"fulltext\",\"state\":\"building\",\"fields\":[{\"name\":\"body\",\"direction\":\"asc\"}]}",
        );
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // Wait up to 3s for OnlineIndexBuilder background worker to finish building & promote to READY
    var promoted = false;
    for (0..120) |_| {
        rt.lockEngineShared();
        const defs = try rt.partition_engine.index_mgr.listIndexesAlloc(testing.allocator);
        rt.unlockEngineShared();
        defer testing.allocator.free(defs);
        for (defs) |d| {
            if (std.mem.eql(u8, d.name, "posts_ft_online") and d.state == .ready) {
                promoted = true;
                break;
            }
        }
        if (promoted) break;
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 25) catch {};
        }
    }
    try testing.expect(promoted);

    // 3. Hammer concurrent writes + fulltext queries across multiple threads through ServerRuntime
    var failed = std.atomic.Value(usize).init(0);
    var queries_ok = std.atomic.Value(usize).init(0);
    var writes_ok = std.atomic.Value(usize).init(0);

    const WorkerCtx = struct {
        rt: *ServerRuntime,
        worker_id: usize,
        failed: *std.atomic.Value(usize),
        queries_ok: *std.atomic.Value(usize),
        writes_ok: *std.atomic.Value(usize),
    };

    const writerFn = struct {
        fn run(ctx: WorkerCtx) void {
            const alloc = std.heap.page_allocator;
            for (0..25) |i| {
                const body = std.fmt.allocPrint(
                    alloc,
                    "{{\"path\":\"/orgs/acme/posts/w{d}_{d}\",\"op\":\"set\",\"payload\":{{\"body\":\"zig concurrent writer {d} item {d}\"}}}}",
                    .{ ctx.worker_id, i, ctx.worker_id, i },
                ) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    return;
                };
                defer alloc.free(body);
                const res = ctx.rt.handleAdminSecurity(alloc, null, @backingInt(http_ws.AdminSecurityAction.json_mutate), body) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(res.body);
                if (res.status_code == 200) {
                    _ = ctx.writes_ok.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                }
            }
        }
    }.run;

    const readerFn = struct {
        fn run(ctx: WorkerCtx) void {
            const alloc = std.heap.page_allocator;
            const qbody = "{\"collection\":\"/orgs/acme/posts\",\"fulltext\":{\"field\":\"body\",\"text\":\"zig\"}}";
            for (0..35) |_| {
                const res = ctx.rt.handleAdminSecurity(alloc, null, @backingInt(http_ws.AdminSecurityAction.json_query), qbody) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(res.body);
                if (res.status_code == 200 and std.mem.find(u8, res.body, "fulltext_index_scan") != null) {
                    _ = ctx.queries_ok.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                }
            }
        }
    }.run;

    var writers: [2]std.Thread = undefined;
    var readers: [4]std.Thread = undefined;
    for (&writers, 0..) |*wt, idx| {
        wt.* = try std.Thread.spawn(.{}, writerFn, .{WorkerCtx{
            .rt = rt,
            .worker_id = idx,
            .failed = &failed,
            .queries_ok = &queries_ok,
            .writes_ok = &writes_ok,
        }});
    }
    for (&readers, 0..) |*rth, idx| {
        rth.* = try std.Thread.spawn(.{}, readerFn, .{WorkerCtx{
            .rt = rt,
            .worker_id = idx,
            .failed = &failed,
            .queries_ok = &queries_ok,
            .writes_ok = &writes_ok,
        }});
    }
    for (&writers) |*wt| wt.join();
    for (&readers) |*rth| rth.join();

    try testing.expectEqual(@as(usize, 0), failed.load(.acquire));
    try testing.expectEqual(@as(usize, 50), writes_ok.load(.acquire));
    try testing.expectEqual(@as(usize, 140), queries_ok.load(.acquire));

    // Final query verifies all seeded + written docs are searchable (8 + 50 = 58)
    {
        const q = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            host,
            "",
            "{\"collection\":\"/orgs/acme/posts\",\"fulltext\":{\"field\":\"body\",\"text\":\"zig\"},\"limit\":100}",
        );
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer p.deinit();
        try testing.expectEqual(@as(usize, 58), p.value.object.get("items").?.array.items.len);
    }
}

test "journal: ChangeJournal.scanFromBounded enforces event and byte budgets cleanly" {
    var rng = io_mod.Rng.init(3002);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_journal_budget", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // Write 10 journal events
    for (0..10) |i| {
        const mid = try std.fmt.allocPrint(testing.allocator, "jb-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "n", .value = .{ .int64 = @intCast(i) } }});
        defer doc.deinit(testing.allocator);
        const r = try pe.mutate(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, null);
        defer r.deinit(testing.allocator);
        try testing.expect(r == .ok);
    }

    // Paginate with max_events = 3 -> bounded chunks, zero skipped revisions!
    var cursor: u64 = 0;
    var total_events: usize = 0;
    var saw_truncated = false;
    for (0..10) |_| {
        const res = try partition.ChangeJournal.scanFromBounded(testing.allocator, &lsm, "acme", cursor, null, .{
            .max_events = 3,
            .max_bytes = 1024 * 1024,
            .max_scanned_keys = 100,
        });
        defer res.deinit(testing.allocator);
        total_events += res.events.len;
        cursor = res.last_revision;
        if (res.truncated) {
            saw_truncated = true;
            try testing.expectEqual(@as(usize, 3), res.events.len);
        } else {
            break;
        }
    }
    try testing.expect(saw_truncated);
    try testing.expectEqual(@as(usize, 10), total_events);
}
