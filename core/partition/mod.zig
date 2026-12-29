pub const index_manager = @import("index_manager.zig");
pub const change_journal = @import("change_journal.zig");
pub const receipts = @import("receipts.zig");
pub const tx_executor = @import("tx_executor.zig");
pub const partition_engine = @import("partition_engine.zig");
pub const online_index_builder = @import("online_index_builder.zig");
pub const gc = @import("gc.zig");
pub const fulltext = @import("fulltext.zig");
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
