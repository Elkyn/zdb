pub const index_manager = @import("index_manager.zig");
pub const change_journal = @import("change_journal.zig");
pub const receipts = @import("receipts.zig");
pub const tx_executor = @import("tx_executor.zig");
pub const partition_engine = @import("partition_engine.zig");
pub const online_index_builder = @import("online_index_builder.zig");
pub const gc = @import("gc.zig");
pub const fulltext = @import("fulltext.zig");
pub const vector_index = @import("vector_index.zig");
pub const geo = @import("geo.zig");
pub const global_index = @import("global_index.zig");
pub const security_catalog = @import("security_catalog.zig");

pub const IndexManager = index_manager.IndexManager;
pub const IndexManagerError = index_manager.IndexManagerError;
pub const getFieldByName = index_manager.getFieldByName;

pub const ChangeJournal = change_journal.ChangeJournal;
pub const JournalError = change_journal.JournalError;

pub const Receipts = receipts.Receipts;
pub const ReceiptCheck = receipts.ReceiptCheck;

pub const TxExecutor = tx_executor.TxExecutor;

pub const PartitionEngine = partition_engine.PartitionEngine;
pub const MutateOutcome = partition_engine.MutateOutcome;
pub const EventListener = partition_engine.EventListener;
pub const PartitionStats = partition_engine.PartitionStats;

pub const OnlineIndexBuilder = online_index_builder.OnlineIndexBuilder;
pub const BuildConfig = online_index_builder.BuildConfig;
pub const BuildPhase = online_index_builder.BuildPhase;

pub const GcManager = gc.GcManager;
pub const GcConfig = gc.GcConfig;
pub const GcSweepStats = gc.GcSweepStats;

pub const FulltextIndex = fulltext.FulltextIndex;
pub const InvalidationHook = fulltext.InvalidationHook;

pub const VectorIndex = vector_index.VectorIndex;
pub const HnswGraph = vector_index.HnswGraph;
pub const VectorHit = vector_index.VectorHit;
pub const VectorError = vector_index.VectorError;

pub const GlobalIndexDef = global_index.GlobalIndexDef;
pub const GlobalAggKind = global_index.GlobalAggKind;
pub const GlobalAggDef = global_index.GlobalAggDef;
pub const GlobalAggValue = global_index.GlobalAggValue;
pub const GlobalInvalidationEvent = global_index.GlobalInvalidationEvent;
pub const GlobalInvalidationHook = global_index.GlobalInvalidationHook;
pub const GlobalIndexHit = global_index.GlobalIndexHit;
pub const PartitionFeedLag = global_index.PartitionFeedLag;
pub const GlobalStepOutcome = global_index.GlobalStepOutcome;
pub const PartitionSource = global_index.PartitionSource;
pub const GlobalIndexManager = global_index.GlobalIndexManager;
pub const SecurityCatalog = security_catalog.SecurityCatalog;

test {
    _ = index_manager;
    _ = change_journal;
    _ = receipts;
    _ = tx_executor;
    _ = partition_engine;
    _ = online_index_builder;
    _ = gc;
    _ = fulltext;
    _ = vector_index;
    _ = geo;
    _ = global_index;
    _ = security_catalog;
}

test "PartitionEngine matches ReferenceEngine canonical mutation, generation, and subpath semantics" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");
    const ref_mod = @import("../sim/reference_engine.zig");

    var rng = io_mod.Rng.init(101);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "part_test_1", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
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
        clock.clock(),
    );
    defer pe.deinit();

    var ref_eng = ref_mod.ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer ref_eng.deinit();

    // 1. Subpath set creates parent record + intermediate objects (gen=1)
    const env1 = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m1",
        .record_generation = 0,
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 42 },
    };
    const r_pe1 = try pe.mutate(env1, null);
    defer r_pe1.deinit(testing.allocator);
    const r_ref1 = try ref_eng.mutate(env1, null);
    defer r_ref1.deinit(testing.allocator);
    try testing.expectEqual(r_ref1.ok.revision, r_pe1.ok.revision);
    try testing.expectEqual(r_ref1.ok.generation, r_pe1.ok.generation);

    // 2. TYPE_MISMATCH on scalar intermediate
    const env_bad = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/meta/likes/nested"),
        .payload = .{ .int64 = 1 },
    };
    const r_pe_bad = try pe.mutate(env_bad, null);
    defer r_pe_bad.deinit(testing.allocator);
    const r_ref_bad = try ref_eng.mutate(env_bad, null);
    defer r_ref_bad.deinit(testing.allocator);
    try testing.expectEqual(r_ref_bad.err, r_pe_bad.err);
    try testing.expectEqual(model.ErrorCode.type_mismatch, r_pe_bad.err);

    // 3. Increment i64 + overflow check
    const env_inc = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m3",
        .op = .increment,
        .path = try model.Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 8 },
    };
    const r_pe_inc = try pe.mutate(env_inc, null);
    defer r_pe_inc.deinit(testing.allocator);
    const r_ref_inc = try ref_eng.mutate(env_inc, null);
    defer r_ref_inc.deinit(testing.allocator);
    try testing.expectEqual(r_ref_inc.ok.revision, r_pe_inc.ok.revision);

    const v_pe = try pe.get(try model.Path.parse("/orgs/acme/posts/p1/meta/likes"), null, null);
    defer v_pe.deinit(testing.allocator);
    const v_ref = try ref_eng.get(try model.Path.parse("/orgs/acme/posts/p1/meta/likes"), null);
    defer v_ref.deinit(testing.allocator);
    try testing.expectEqual(v_ref.int64, v_pe.int64);
    try testing.expectEqual(@as(i64, 50), v_pe.int64);

    // 4. Patch: absent deletes field, null sets Value.null
    const patch_fields = [_]model.Field{
        .{ .key = "likes", .value = .absent },
        .{ .key = "note", .value = .null },
    };
    const env_patch = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m4",
        .op = .patch,
        .path = try model.Path.parse("/orgs/acme/posts/p1/meta"),
        .payload = .{ .object = &patch_fields },
    };
    (try pe.mutate(env_patch, null)).deinit(testing.allocator);
    (try ref_eng.mutate(env_patch, null)).deinit(testing.allocator);

    const likes_after = try pe.get(try model.Path.parse("/orgs/acme/posts/p1/meta/likes"), null, null);
    defer likes_after.deinit(testing.allocator);
    try testing.expectEqual(model.Value.absent, likes_after);

    const note_after = try pe.get(try model.Path.parse("/orgs/acme/posts/p1/meta/note"), null, null);
    defer note_after.deinit(testing.allocator);
    try testing.expectEqual(model.Value.null, note_after);

    // 5. Boundary delete preserves generation; recreate bumps generation to 2
    const env_del = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m5",
        .record_generation = 1,
        .op = .delete,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
    };
    (try pe.mutate(env_del, null)).deinit(testing.allocator);
    (try ref_eng.mutate(env_del, null)).deinit(testing.allocator);

    // Offline patch on tombstone -> RECORD_DELETED
    const env_ghost = model.MutationEnvelope{
        .client_id = "c2",
        .mutation_id = "m6",
        .record_generation = 1,
        .op = .patch,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &patch_fields },
    };
    const r_pe_ghost = try pe.mutate(env_ghost, null);
    defer r_pe_ghost.deinit(testing.allocator);
    const r_ref_ghost = try ref_eng.mutate(env_ghost, null);
    defer r_ref_ghost.deinit(testing.allocator);
    try testing.expectEqual(r_ref_ghost.err, r_pe_ghost.err);
    try testing.expectEqual(model.ErrorCode.record_deleted, r_pe_ghost.err);

    // Recreate -> gen = 2
    const env_rec = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "m7",
        .record_generation = 0,
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/title"),
        .payload = .{ .string = "Reborn" },
    };
    const r_pe_rec = try pe.mutate(env_rec, null);
    defer r_pe_rec.deinit(testing.allocator);
    const r_ref_rec = try ref_eng.mutate(env_rec, null);
    defer r_ref_rec.deinit(testing.allocator);
    try testing.expectEqual(r_ref_rec.ok.generation, r_pe_rec.ok.generation);
    try testing.expectEqual(@as(u64, 2), r_pe_rec.ok.generation);
}

test "IndexManager secondary index entries, absent omission, bounded array_contains, and state persistence" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(202);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "idx_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_status_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "likes", .direction = .desc },
        },
        .state = .ready,
    });
    try schemas.addIndex(.{
        .id = 2,
        .name = "posts_tags",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .ready,
        .max_array_index_elements = 64,
    });

    var rls = security.RlsEngine.init(testing.allocator);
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
        clock.clock(),
    );
    defer pe.deinit();

    // Record p1 has status, likes, tags (deduped)
    const tags1 = [_]model.Value{ .{ .string = "zig" }, .{ .string = "db" }, .{ .string = "zig" } };
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 100 } },
        .{ .key = "status", .value = .{ .string = "open" } },
        .{ .key = "tags", .value = .{ .array = &tags1 } },
    });
    defer doc1.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, null)).deinit(testing.allocator);

    // Record p2 omits `likes` (absent) -> MUST be omitted from composite index 1, present in tags index 2
    const tags2 = [_]model.Value{.{ .string = "db" }};
    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
        .{ .key = "tags", .value = .{ .array = &tags2 } },
    });
    defer doc2.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p2"),
        .payload = doc2,
    }, null)).deinit(testing.allocator);

    const k1 = try IndexManager.buildRecordIndexKeys(
        testing.allocator,
        "acme",
        try model.Path.parse("/orgs/acme/posts/p1"),
        doc1,
        pe.index_mgr.getIndex(1).?,
    );
    defer {
        for (k1) |k| testing.allocator.free(k);
        testing.allocator.free(k1);
    }
    try testing.expectEqual(@as(usize, 1), k1.len);

    const k2 = try IndexManager.buildRecordIndexKeys(
        testing.allocator,
        "acme",
        try model.Path.parse("/orgs/acme/posts/p2"),
        doc2,
        pe.index_mgr.getIndex(1).?,
    );
    defer {
        for (k2) |k| testing.allocator.free(k);
        testing.allocator.free(k2);
    }
    try testing.expectEqual(@as(usize, 0), k2.len);

    // Array > 64 elements fails with ARRAY_INDEX_LIMIT_EXCEEDED
    var big_tags: [65]model.Value = undefined;
    for (0..65) |i| big_tags[i] = .{ .int64 = @intCast(i) };
    const doc_big = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "tags", .value = .{ .array = &big_tags } },
    });
    defer doc_big.deinit(testing.allocator);
    const big_res = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "p_big",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p3"),
        .payload = doc_big,
    }, null);
    defer big_res.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.array_index_limit_exceeded, big_res.err);

    // Index state persistence roundtrip
    _ = try pe.index_mgr.persistIndexState(&lsm, "acme", 1, .building);
    try pe.index_mgr.setIndexState(1, .ready);
    try pe.index_mgr.loadIndexStates(&lsm, "acme", null);
    try testing.expectEqual(model.IndexState.building, pe.index_mgr.getIndex(1).?.state);

    try testing.expect(pe.stats().index_entries_per_write > 0.0);
}

test "Receipts, ChangeJournal retention floor, OCC phantom conflicts, and bounded subtree ops" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(303);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "occ_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{ .max_scan_records = 10, .max_sync_delete_records = 2 },
        clock.clock(),
    );
    defer pe.deinit();

    // Seed p1 (rev=1)
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 10 },
    }, null)).deinit(testing.allocator);

    // Exact idempotent replay of m1 returns cached receipt
    const replay = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 10 },
    }, null);
    defer replay.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), replay.ok.revision);

    // Conflicting reuse of m1 with a different payload is rejected
    const replay_conflict = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 999 },
    }, null);
    defer replay_conflict.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.invalid_argument, replay_conflict.err);

    // Cross-partition TX rejected
    const cross = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx_cross",
        .op = .tx,
        .path = model.Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{.{
                .op = .set,
                .path = try model.Path.parse("/orgs/beta/posts/p1/likes"),
                .payload = .{ .int64 = 1 },
            }},
        },
    }, null);
    defer cross.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.cross_partition_tx_not_supported, cross.err);

    // Phantom range read conflict on secondary index 1 (snapshot_revision = 0, likes=10 fell in range)
    const codec = @import("../codec/mod.zig").storage_codec;
    var start_buf: std.ArrayList(u8) = .empty;
    defer start_buf.deinit(testing.allocator);
    try start_buf.append(testing.allocator, @backingInt(codec.KeyFamily.index));
    try codec.encodeBytes(&start_buf, testing.allocator, "acme");
    try codec.encodeU32Be(&start_buf, testing.allocator, 1);
    try codec.encodeKeyValue(&start_buf, testing.allocator, .{ .int64 = 5 });

    var end_buf: std.ArrayList(u8) = .empty;
    defer end_buf.deinit(testing.allocator);
    try end_buf.append(testing.allocator, @backingInt(codec.KeyFamily.index));
    try codec.encodeBytes(&end_buf, testing.allocator, "acme");
    try codec.encodeU32Be(&end_buf, testing.allocator, 1);
    try codec.encodeKeyValue(&end_buf, testing.allocator, .{ .int64 = 20 });

    const phantom = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx_phantom",
        .op = .tx,
        .path = model.Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 1,
                .start_key = start_buf.items,
                .end_key = end_buf.items,
                .snapshot_revision = 0,
            }},
            .ops = &.{.{
                .op = .set,
                .path = try model.Path.parse("/orgs/acme/posts/p2/likes"),
                .payload = .{ .int64 = 15 },
            }},
        },
    }, null);
    defer phantom.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.tx_conflict, phantom.err);
    try testing.expect(pe.stats().transaction_conflict_rate > 0.0);

    // Valid OCC TX succeeds (adds p2 and increments p1)
    const ok_tx = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx_ok",
        .op = .tx,
        .path = model.Path.root,
        .tx = .{
            .partition_id = "acme",
            .read_set = &.{.{
                .path = try model.Path.parse("/orgs/acme/posts/p1"),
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
                .{ .op = .increment, .path = try model.Path.parse("/orgs/acme/posts/p1/likes"), .payload = .{ .int64 = 5 } },
                .{ .op = .set, .path = try model.Path.parse("/orgs/acme/posts/p2/likes"), .payload = .{ .int64 = 15 } },
            },
        },
    }, null);
    defer ok_tx.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), ok_tx.ok.revision);

    // Add p3 -> 3 live records under /orgs/acme/posts, exceeding max_sync_delete_records = 2 -> BATCH_LIMIT_EXCEEDED
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m_p3",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p3/likes"),
        .payload = .{ .int64 = 20 },
    }, null)).deinit(testing.allocator);

    const del_sub_fail = try pe.deleteSubtree(try model.Path.parse("/orgs/acme/posts"), "c1", "del_tree_1", 0, null);
    defer del_sub_fail.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.batch_limit_exceeded, del_sub_fail.err);

    // Advance GC floor to 5 -> old unseen base_revision=2 triggers RECEIPT_EXPIRED & scanFrom(1) -> CursorExpired
    try pe.advanceGcFloor("acme", 5);
    const expired = try pe.mutate(.{
        .client_id = "c9",
        .mutation_id = "old_mut",
        .base_revision = 2,
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 1 },
    }, null);
    defer expired.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.receipt_expired, expired.err);

    try testing.expectError(error.CursorExpired, ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 1, null));
}

test "Denied transaction with empty-bound range_read rejects before loading ChangeJournal" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(313);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "occ_dos_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    // Deny-all RLS policy on posts
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "false",
        .can_list = "false",
        .can_create = "false",
        .can_update = "false",
        .can_delete = "false",
    });

    var pe = try PartitionEngine.init(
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

    // Populate 32 large (32 KiB) ChangeJournal events as system (total > 1 MiB of journal history)
    const big_str = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(big_str);
    @memset(big_str, 'Z');
    const big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = big_str } },
    });
    defer big_doc.deinit(testing.allocator);

    for (0..32) |i| {
        var path_buf: [64]u8 = undefined;
        var mid_buf: [32]u8 = undefined;
        const p_str = try std.fmt.bufPrint(&path_buf, "/orgs/acme/posts/p{d}", .{i});
        const m_str = try std.fmt.bufPrint(&mid_buf, "seed-{d}", .{i});
        (try pe.mutate(.{
            .client_id = "sys",
            .mutation_id = m_str,
            .op = .set,
            .path = try model.Path.parse(p_str),
            .payload = big_doc,
        }, null)).deinit(testing.allocator);
    }

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const mallory = security.AuthContext{
        .uid = "mallory",
        .claims = claims,
        .security_version = 1,
        .authenticated = true,
    };

    // Byte-capped allocator (64 KiB << 1 MiB journal) proves the denied TX NEVER loads the journal!
    var cap_buf: [64 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&cap_buf);
    var pe_capped = try PartitionEngine.init(
        fba.allocator(),
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe_capped.deinit();

    const small_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "hi" } },
    });
    defer small_doc.deinit(testing.allocator);

    // 1. Denied write op + empty-bound primary range_read -> rejected before journal scan with .permission_denied
    const denied_tx = try pe_capped.mutate(.{
        .client_id = "mallory",
        .mutation_id = "tx-dos-1",
        .op = .tx,
        .path = model.Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 0,
                .start_key = "",
                .end_key = "",
                .snapshot_revision = 0,
            }},
            .ops = &.{.{
                .op = .set,
                .path = try model.Path.parse("/orgs/acme/posts/p0"),
                .payload = small_doc,
            }},
        },
    }, mallory);
    defer denied_tx.deinit(fba.allocator());
    try testing.expect(denied_tx == .err);
    try testing.expectEqual(model.ErrorCode.permission_denied, denied_tx.err);

    // 2. Empty-bound primary range_read MUST fail closed with .permission_denied BEFORE loading the journal!
    const occ_only = try TxExecutor.validateOccAuthorized(
        fba.allocator(),
        &lsm,
        &boundaries,
        &pe.index_mgr,
        .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 0,
                .start_key = "",
                .end_key = "",
                .snapshot_revision = 0,
            }},
            .ops = &.{},
        },
        32,
        0,
        null,
        &rls,
        null,
        mallory,
    );
    try testing.expectEqual(model.ErrorCode.permission_denied, occ_only);
}

test "Legacy pre-upgrade raw-key receipt fallback hits safely while preventing cross-user poisoning" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(314);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "legacy_rcpt", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
        .can_delete = "auth.authenticated",
    });

    var pe = try PartitionEngine.init(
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

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = security.AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };
    const mallory = security.AuthContext{ .uid = "mallory", .claims = claims, .security_version = 1, .authenticated = true };

    // 1. Seed a pre-upgrade legacy receipt stored under raw client_id with request_hash == null
    {
        var wb = storage.WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try Receipts.putToBatch(testing.allocator, &wb, "acme", "shared-client", "legacy-m1", .{
            .revision = 42,
            .generation = 7,
            .status = .ok,
            .result = .absent,
            .request_hash = null,
        });
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // Authenticated retry of legacy-m1 hits the pre-upgrade receipt (rev=42, gen=7) without re-executing!
    const doc_legacy = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
    defer doc_legacy.deinit(testing.allocator);
    const legacy_retry = try pe.mutate(.{
        .client_id = "shared-client",
        .mutation_id = "legacy-m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p_legacy"),
        .payload = doc_legacy,
    }, alice);
    defer legacy_retry.deinit(testing.allocator);
    try testing.expect(legacy_retry == .ok);
    try testing.expectEqual(@as(u64, 42), legacy_retry.ok.revision);
    try testing.expectEqual(@as(u64, 7), legacy_retry.ok.generation);

    // 2. Post-upgrade: Mallory writes with ("shared-client", "fresh-m1"); her receipt is stored under
    //    Mallory's principal-scoped key with request_hash != null. Alice MUST NOT see Mallory's receipt!
    const doc_m = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "by", .value = .{ .string = "mallory" } }});
    defer doc_m.deinit(testing.allocator);
    const m_res = try pe.mutate(.{
        .client_id = "shared-client",
        .mutation_id = "fresh-m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p_mallory"),
        .payload = doc_m,
    }, mallory);
    defer m_res.deinit(testing.allocator);
    try testing.expect(m_res == .ok);

    const doc_a = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "by", .value = .{ .string = "alice" } }});
    defer doc_a.deinit(testing.allocator);
    const a_res = try pe.mutate(.{
        .client_id = "shared-client",
        .mutation_id = "fresh-m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p_alice"),
        .payload = doc_a,
    }, alice);
    defer a_res.deinit(testing.allocator);
    try testing.expect(a_res == .ok);
    try testing.expect(a_res.ok.revision != m_res.ok.revision);

    // 3. Even a post-upgrade unauthenticated raw-key receipt (request_hash != null) is NOT matched
    //    by an authenticated user via fallback!
    const doc_sys = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "by", .value = .{ .string = "sys" } }});
    defer doc_sys.deinit(testing.allocator);
    const sys_res = try pe.mutate(.{
        .client_id = "shared-client",
        .mutation_id = "raw-hashed-m2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p_sys"),
        .payload = doc_sys,
    }, null);
    defer sys_res.deinit(testing.allocator);
    try testing.expect(sys_res == .ok);

    const chk_alice = try Receipts.checkIdempotencyOrExpiredScoped(
        testing.allocator,
        &lsm,
        "acme",
        "shared-client",
        alice,
        "raw-hashed-m2",
        0,
        null,
    );
    defer chk_alice.deinit(testing.allocator);
    try testing.expect(chk_alice == .miss);
}

test "checkMutationRls validates envelope and secondary-index range_reads enforce static RLS precheck before journal scan" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const codec = @import("../codec/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(909);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "tx_sec_idx_rls", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var tracker = security.SecurityVersionTracker.init(1);
    var mstore = security.MembershipStore.init(testing.allocator, &tracker);
    defer mstore.deinit();
    _ = try mstore.grantMembership("acme", "alice", "editor");

    var rls = security.RlsEngine.init(testing.allocator);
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
        mstore.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 42,
        .name = "idx_posts_status",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = security.AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };
    const mallory = security.AuthContext{ .uid = "mallory", .claims = claims, .security_version = 1, .authenticated = true };

    // Seed a record as Alice so partition "acme" has revision >= 1.
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
    });
    defer doc1.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, alice)).deinit(testing.allocator);

    // 1. checkMutationRls rejects empty tx.ops (invalid envelope) BEFORE OCC/proposal!
    const empty_tx_env = model.MutationEnvelope{
        .client_id = "c1",
        .mutation_id = "empty-tx",
        .op = .tx,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .tx = .{
            .partition_id = "acme",
            .ops = &.{},
        },
    };
    try testing.expect(!(try pe.checkMutationRls(empty_tx_env, alice)));

    // 2. Unauthorized user (Mallory) with secondary-index range_read and EMPTY start_key
    //    gets .permission_denied BEFORE gc_floor / journal scan (even with snapshot_revision=0 < gc_floor=10)!
    const rr_empty = [_]model.RangeReadEntry{.{
        .index_id = 42,
        .start_key = "",
        .end_key = "",
        .snapshot_revision = 0,
    }};
    const tx_empty = model.TxPayload{
        .partition_id = "acme",
        .range_reads = &rr_empty,
        .ops = &.{},
    };
    const st_empty = try TxExecutor.validateOccAuthorized(
        testing.allocator,
        &lsm,
        &boundaries,
        &pe.index_mgr,
        tx_empty,
        5,
        10, // gc_floor > snapshot_revision: would return .tx_conflict if static RLS didn't run first!
        null,
        &rls,
        mstore.lookup(),
        mallory,
    );
    try testing.expectEqual(model.ErrorCode.permission_denied, st_empty);

    // 3. Unauthorized user (Mallory) with secondary-index range_read and 0x02-encoded start_key
    //    also gets .permission_denied BEFORE gc_floor / journal scan!
    const enc_idx_start = try codec.storage_codec.encodeIndexKey(
        testing.allocator,
        "acme",
        42,
        &.{.{ .value = .{ .string = "open" }, .direction = .asc }},
        try model.Path.parse("/orgs/acme/posts/p1"),
    );
    defer testing.allocator.free(enc_idx_start);
    const rr_enc = [_]model.RangeReadEntry{.{
        .index_id = 42,
        .start_key = enc_idx_start,
        .end_key = "",
        .snapshot_revision = 0,
    }};
    const tx_enc = model.TxPayload{
        .partition_id = "acme",
        .range_reads = &rr_enc,
        .ops = &.{},
    };
    const st_enc = try TxExecutor.validateOccAuthorized(
        testing.allocator,
        &lsm,
        &boundaries,
        &pe.index_mgr,
        tx_enc,
        5,
        10,
        null,
        &rls,
        mstore.lookup(),
        mallory,
    );
    try testing.expectEqual(model.ErrorCode.permission_denied, st_enc);

    // 4. Authorized member (Alice) passes static RLS precheck and proceeds to OCC validation (.ok at current_rev).
    const rr_alice = [_]model.RangeReadEntry{.{
        .index_id = 42,
        .start_key = enc_idx_start,
        .end_key = "",
        .snapshot_revision = 1,
    }};
    const tx_alice = model.TxPayload{
        .partition_id = "acme",
        .range_reads = &rr_alice,
        .ops = &.{},
    };
    const st_alice = try TxExecutor.validateOccAuthorized(
        testing.allocator,
        &lsm,
        &boundaries,
        &pe.index_mgr,
        tx_alice,
        1,
        0,
        null,
        &rls,
        mstore.lookup(),
        alice,
    );
    try testing.expectEqual(model.ErrorCode.ok, st_alice);
}

test "Write-only and immutable-field policies mask .increment overflow with uniform permission_denied" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9915);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "write_only_inc_oracle", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    // Policy 1: Write-only collection (`can_get = false`, `can_update = true`) for non-readers
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "auth.uid == 'reader'",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "false",
    });

    // Policy 2: Immutable-field write-only collection (`can_get = false`, `can_update = "newRecord.secret == record.secret"`)
    // Also serves as a same-partition ("acme") rollback trigger when mutated in a multi-op transaction.
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .can_get = "auth.uid == 'reader'",
        .can_create = "true",
        .can_update = "newRecord.secret == record.secret",
        .can_delete = "false",
    });

    var pe = try PartitionEngine.init(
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

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const writer = security.AuthContext{ .uid = "writer", .claims = claims, .authenticated = true };
    const reader = security.AuthContext{ .uid = "reader", .claims = claims, .authenticated = true };

    // Seed secret integer records (bypass RLS via null auth)
    const secret_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "secret", .value = .{ .int64 = 12345 } },
    });
    defer secret_doc.deinit(testing.allocator);

    (try pe.mutate(.{
        .client_id = "seed",
        .mutation_id = "s1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = secret_doc,
    }, null)).deinit(testing.allocator);

    (try pe.mutate(.{
        .client_id = "seed",
        .mutation_id = "s2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/users/u1"),
        .payload = secret_doc,
    }, null)).deinit(testing.allocator);

    // 1. Write-only policy (`can_get = false`, `can_update = true`):
    //    Single overflowing `.increment` MUST return `.permission_denied`, NOT `.numeric_overflow`!
    {
        const res_ovf = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "wo-single-ovf",
            .op = .increment,
            .path = try model.Path.parse("/orgs/acme/posts/p1/secret"),
            .payload = .{ .int64 = std.math.maxInt(i64) },
        }, writer);
        defer res_ovf.deinit(testing.allocator);
        try testing.expect(res_ovf == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, res_ovf.err);
    }

    //    Rolled-back tx on write-only policy: BOTH overflowing (+maxInt) AND non-overflowing (+1)
    //    MUST return uniform `.permission_denied` (eliminating the non-mutating binary-search oracle)!
    {
        const tx_ovf = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "wo-tx-ovf",
            .op = .tx,
            .path = model.Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{
                        .op = .increment,
                        .path = try model.Path.parse("/orgs/acme/posts/p1/secret"),
                        .payload = .{ .int64 = std.math.maxInt(i64) },
                    },
                    .{
                        .op = .set,
                        .path = try model.Path.parse("/orgs/acme/users/u1/secret"),
                        .payload = .{ .int64 = 0 },
                    },
                },
            },
        }, writer);
        defer tx_ovf.deinit(testing.allocator);
        try testing.expect(tx_ovf == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, tx_ovf.err);

        const tx_ok_inc = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "wo-tx-inc1",
            .op = .tx,
            .path = model.Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{
                        .op = .increment,
                        .path = try model.Path.parse("/orgs/acme/posts/p1/secret"),
                        .payload = .{ .int64 = 1 },
                    },
                    .{
                        .op = .set,
                        .path = try model.Path.parse("/orgs/acme/users/u1/secret"),
                        .payload = .{ .int64 = 0 },
                    },
                },
            },
        }, writer);
        defer tx_ok_inc.deinit(testing.allocator);
        try testing.expect(tx_ok_inc == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, tx_ok_inc.err);

        // Verify secret remained unmodified after both rolled-back transactions
        const v_after = try pe.get(try model.Path.parse("/orgs/acme/posts/p1/secret"), reader, null);
        defer v_after.deinit(testing.allocator);
        try testing.expectEqual(@as(i64, 12345), v_after.int64);
    }

    // 2. Immutable-field policy (`can_get = false`, `can_update = "newRecord.secret == record.secret"`):
    //    BOTH single mutations and rolled-back txs with overflowing (+maxInt) AND non-overflowing (+1)
    //    `.increment` MUST return uniform `.permission_denied`!
    {
        const imm_ovf = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "imm-single-ovf",
            .op = .increment,
            .path = try model.Path.parse("/orgs/acme/users/u1/secret"),
            .payload = .{ .int64 = std.math.maxInt(i64) },
        }, writer);
        defer imm_ovf.deinit(testing.allocator);
        try testing.expect(imm_ovf == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, imm_ovf.err);

        const imm_inc1 = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "imm-single-inc1",
            .op = .increment,
            .path = try model.Path.parse("/orgs/acme/users/u1/secret"),
            .payload = .{ .int64 = 1 },
        }, writer);
        defer imm_inc1.deinit(testing.allocator);
        try testing.expect(imm_inc1 == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, imm_inc1.err);

        const imm_tx_ovf = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "imm-tx-ovf",
            .op = .tx,
            .path = model.Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{.{
                    .op = .increment,
                    .path = try model.Path.parse("/orgs/acme/users/u1/secret"),
                    .payload = .{ .int64 = std.math.maxInt(i64) },
                }},
            },
        }, writer);
        defer imm_tx_ovf.deinit(testing.allocator);
        try testing.expect(imm_tx_ovf == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, imm_tx_ovf.err);

        const imm_tx_inc1 = try pe.mutate(.{
            .client_id = "w1",
            .mutation_id = "imm-tx-inc1",
            .op = .tx,
            .path = model.Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{.{
                    .op = .increment,
                    .path = try model.Path.parse("/orgs/acme/users/u1/secret"),
                    .payload = .{ .int64 = 1 },
                }},
            },
        }, writer);
        defer imm_tx_inc1.deinit(testing.allocator);
        try testing.expect(imm_tx_inc1 == .err);
        try testing.expectEqual(model.ErrorCode.permission_denied, imm_tx_inc1.err);
    }

    // 3. Authorized reader (`can_get = true`) STILL receives `.numeric_overflow` on overflowing `.increment`
    {
        const reader_ovf = try pe.mutate(.{
            .client_id = "r1",
            .mutation_id = "reader-ovf",
            .op = .increment,
            .path = try model.Path.parse("/orgs/acme/posts/p1/secret"),
            .payload = .{ .int64 = std.math.maxInt(i64) },
        }, reader);
        defer reader_ovf.deinit(testing.allocator);
        try testing.expect(reader_ovf == .err);
        try testing.expectEqual(model.ErrorCode.numeric_overflow, reader_ovf.err);
    }
}
