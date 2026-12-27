const std = @import("std");
const testing = std.testing;
const core = @import("core");

const model = core.model;
const codec = core.codec;
const io_mod = core.io;
const storage = core.storage;
const partition = core.partition;
const query = core.query;
const security = core.security;
const consensus = core.consensus;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const IndexDef = model.IndexDef;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const FulltextIndex = partition.FulltextIndex;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const AuthContext = security.AuthContext;
const Executor = query.Executor;
const QueryAst = query.QueryAst;
const QueryFilter = query.QueryFilter;
const FilterNode = query.FilterNode;
const CostBudget = query.CostBudget;
const PlanKind = query.PlanKind;
const PageCursor = query.PageCursor;

test "Wave 1 P0-1: ChangeJournal.scanFromBoundedCursor paginates > 2048 events in single revision losslessly" {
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

test "Wave 1 P0-1: ChangeJournal multi-transaction bounded scan stops cleanly on atomic revision boundary" {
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

test "Wave 1 P0-3: backfillIndex propagates errors, chunks > 2500 records, and Raft rejects FrameTooLarge" {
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

test "Wave 1 P1-6: PartitionEngine.getWithMetadata single lookup and CWE-203 unauthorized absence" {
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

test "Wave 1 P1-11: SuggestedIndex kind, IndexManager.nextAutoIndexId/findMatchingIndex, and --dev unindexed_scan_threshold" {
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

test "Wave 2 P1-7: Real PageCursor physical seek paginates > 2,000 docs in O(page_size) without QUERY_TOO_EXPENSIVE" {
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

test "Wave 2 P1-7: OR predicates (or_groups & filter_tree) and Fulltext queries enforce RLS before LIMIT" {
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
        .fields = &.{
            .{ .name = "title" },
            .{ .name = "body" },
        },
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

fn clonePageCursor(allocator: std.mem.Allocator, pc: PageCursor) !PageCursor {
    const tup = try allocator.alloc(Value, pc.last_sort_tuple.len);
    var init_c: usize = 0;
    errdefer {
        for (tup[0..init_c]) |v| v.deinit(allocator);
        allocator.free(tup);
    }
    for (pc.last_sort_tuple, 0..) |v, i| {
        tup[i] = try v.clone(allocator);
        init_c += 1;
    }
    const p = try pc.last_path.clone(allocator);
    return .{
        .database_epoch = pc.database_epoch,
        .query_hash = pc.query_hash,
        .security_version = pc.security_version,
        .snapshot_revision = pc.snapshot_revision,
        .last_sort_tuple = tup,
        .last_path = p,
    };
}
