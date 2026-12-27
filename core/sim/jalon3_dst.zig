const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const realtime = @import("../realtime/mod.zig");

const Path = model.Path;
const Value = model.Value;
const IndexDef = model.IndexDef;
const IndexState = model.IndexState;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const Rng = io_mod.Rng;
const SimClock = io_mod.SimClock;
const SimStorageIO = io_mod.SimStorageIO;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const storage_codec = codec.storage_codec;
const PartitionEngine = partition.PartitionEngine;
const OnlineIndexBuilder = partition.online_index_builder.OnlineIndexBuilder;
const GcManager = partition.gc.GcManager;
const FulltextIndex = partition.fulltext.FulltextIndex;
const InvalidationEvent = partition.fulltext.InvalidationEvent;
const Planner = query.Planner;
const Executor = query.Executor;
const QueryAst = query.QueryAst;
const CostBudget = query.CostBudget;
const RlsEngine = security.RlsEngine;
const RealtimeEngine = realtime.RealtimeEngine;

pub const jalon3_default_seeds: usize = 128;

fn runSingleSeed(allocator: Allocator, seed: u64) !void {
    var rng = Rng.init(seed);
    var clock = SimClock.init(1_700_000_000_000_000_000 + @as(i64, @intCast(seed)) * 1_000_000);
    var sim_io = SimStorageIO.init(allocator, &rng, .{});
    defer sim_io.deinit();

    var boundaries = try BoundaryRegistry.initDefault(allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(allocator);
    defer rls.deinit();

    const idx_def = IndexDef{
        .id = 42,
        .name = "posts_status_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .building,
    };

    const ft_def = IndexDef{
        .id = 43,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title" }},
        .state = .ready,
    };

    const words = [_][]const u8{ "zig", "raft", "lsm", "mvcc", "wal", "sync", "cloud", "edge" };
    const statuses = [_][]const u8{ "open", "closed" };

    const mem_limit: usize = if (seed % 8 == 0) 1024 else 64 * 1024;
    var lsm = try LsmEngine.open(allocator, sim_io.storageIO(), clock.clock(), "j3_src", .{
        .max_memtable_bytes = mem_limit,
        .auto_compact_on_flush = true,
    });
    var lsm_open = true;
    defer if (lsm_open) lsm.close();

    var pe = try PartitionEngine.init(allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    var pe_open = true;
    defer if (pe_open) pe.deinit();

    // Track expected model for posts p0..p9
    var expected_alive: [10]bool = @splat(false);
    var expected_score: [10]i64 = @splat(0);
    var expected_status: [10][]const u8 = @splat("open");
    var expected_word: [10][]const u8 = @splat("zig");
    var expected_gen: [10]u64 = @splat(0);
    var deleted_at_rev: [10]u64 = @splat(0);
    var deleted_gen: [10]u64 = @splat(0);
    var mut_seq: u64 = 0;

    // Phase A: Seed initial records before secondary index exists
    const initial_count = rng.intRange(usize, 4, 8);
    for (0..initial_count) |i| {
        const slot = i % 10;
        const st = statuses[rng.uintLessThan(usize, statuses.len)];
        const sc: i64 = @intCast(rng.intRange(u32, 1, 500));
        const wd = words[rng.uintLessThan(usize, words.len)];
        mut_seq += 1;

        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        var tbuf: [64]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{slot});
        const mstr = try std.fmt.bufPrint(&mbuf, "init-{d}", .{mut_seq});
        const tstr = try std.fmt.bufPrint(&tbuf, "Post {s} item", .{wd});

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
            .{ .key = "status", .value = .{ .string = st } },
            .{ .key = "title", .value = .{ .string = tstr } },
        });
        defer doc.deinit(allocator);

        const out = try pe.mutate(.{
            .client_id = "dst",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        defer out.deinit(allocator);

        expected_alive[slot] = true;
        expected_score[slot] = sc;
        expected_status[slot] = st;
        expected_word[slot] = wd;
        expected_gen[slot] = out.ok.generation;
    }

    // Phase B: Start OnlineIndexBuilder (BUILDING) + interleave concurrent writes + simulate crash-resume
    {
        var builder = OnlineIndexBuilder.init(allocator, &pe, .{ .max_records_per_step = 2 });
        defer builder.deinit();
        try builder.startBuild("acme", idx_def);

        // Invariant 1a: While BUILDING, Planner MUST NEVER select index 42 (returns INDEX_REQUIRED)
        const col_path = try Path.parse("/orgs/acme/posts");
        const q_filters = [_]query.QueryFilter{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }};
        const q_orders = [_]query.QueryOrderBy{.{ .field = "score", .direction = .desc }};
        const q_ast = QueryAst{
            .collection_path = col_path,
            .filters = &q_filters,
            .order_by = &q_orders,
            .limit = 10,
        };

        {
            const p_out = try Planner.plan(allocator, q_ast, &boundaries, &pe.index_mgr, &rls, null, null, .{});
            defer p_out.deinit(allocator);
            if (p_out != .err or p_out.err.code != .index_required) {
                std.debug.print("seed {d}: Planner selected BUILDING index!\n", .{seed});
                return error.DstInvariantFailed;
            }
        }

        // Step backfill partially
        const step1 = try builder.step("acme", 42);
        if (step1.done or pe.index_mgr.getIndex(42).?.state != .building) {
            return error.DstInvariantFailed;
        }

        // Concurrent mutations while index is BUILDING
        const conc_ops = rng.intRange(usize, 2, 5);
        for (0..conc_ops) |_| {
            const slot = rng.uintLessThan(usize, 10);
            mut_seq += 1;
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{slot});
            const mstr = try std.fmt.bufPrint(&mbuf, "conc-{d}", .{mut_seq});

            if (expected_alive[slot] and rng.nextBool()) {
                const out = try pe.mutate(.{
                    .client_id = "dst",
                    .mutation_id = mstr,
                    .op = .delete,
                    .path = try Path.parse(pstr),
                }, null);
                defer out.deinit(allocator);
                expected_alive[slot] = false;
                deleted_at_rev[slot] = out.ok.revision;
                deleted_gen[slot] = expected_gen[slot];
            } else {
                const st = statuses[rng.uintLessThan(usize, statuses.len)];
                const sc: i64 = @intCast(rng.intRange(u32, 1, 500));
                const wd = words[rng.uintLessThan(usize, words.len)];
                var tbuf: [64]u8 = undefined;
                const tstr = try std.fmt.bufPrint(&tbuf, "Post {s} live", .{wd});
                const doc = try model.buildCanonicalObject(allocator, &.{
                    .{ .key = "score", .value = .{ .int64 = sc } },
                    .{ .key = "status", .value = .{ .string = st } },
                    .{ .key = "title", .value = .{ .string = tstr } },
                });
                defer doc.deinit(allocator);
                const out = try pe.mutate(.{
                    .client_id = "dst",
                    .mutation_id = mstr,
                    .op = .set,
                    .path = try Path.parse(pstr),
                    .payload = doc,
                }, null);
                defer out.deinit(allocator);
                expected_alive[slot] = true;
                expected_score[slot] = sc;
                expected_status[slot] = st;
                expected_word[slot] = wd;
                expected_gen[slot] = out.ok.generation;
            }

            // Still BUILDING -> Planner must still reject
            const p_mid = try Planner.plan(allocator, q_ast, &boundaries, &pe.index_mgr, &rls, null, null, .{});
            defer p_mid.deinit(allocator);
            if (p_mid != .err or p_mid.err.code != .index_required) {
                return error.DstInvariantFailed;
            }
        }
    }

    // Simulated restart mid-build on 50% of seeds
    if (rng.nextBool()) {
        pe.deinit();
        pe_open = false;
        lsm.close();
        lsm_open = false;

        lsm = try LsmEngine.open(allocator, sim_io.storageIO(), clock.clock(), "j3_src", .{
            .max_memtable_bytes = mem_limit,
            .auto_compact_on_flush = true,
        });
        lsm_open = true;
        pe = try PartitionEngine.init(allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        pe_open = true;
        try pe.index_mgr.addIndex(idx_def);
    }

    // Resume/finish OnlineIndexBuilder -> READY
    {
        var builder2 = OnlineIndexBuilder.init(allocator, &pe, .{ .max_records_per_step = 2 });
        defer builder2.deinit();
        const resumed = try builder2.resumeFromDisk("acme", 42);
        if (!resumed) return error.DstInvariantFailed;

        // Step one by one, checking Planner never sees READY until done=true
        while (true) {
            const st = try builder2.step("acme", 42);
            if (!st.done) {
                if (pe.index_mgr.getIndex(42).?.state != .building) return error.DstInvariantFailed;
            } else {
                if (st.phase != .ready or pe.index_mgr.getIndex(42).?.state != .ready) {
                    return error.DstInvariantFailed;
                }
                break;
            }
        }

        // Now Planner MUST select READY index 42 and Executor results must match expected_alive/status/score
        const col_path = try Path.parse("/orgs/acme/posts");
        const q_filters = [_]query.QueryFilter{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }};
        const q_orders = [_]query.QueryOrderBy{.{ .field = "score", .direction = .desc }};
        const q_ast = QueryAst{
            .collection_path = col_path,
            .filters = &q_filters,
            .order_by = &q_orders,
            .limit = 20,
        };
        const exec_out = try Executor.execute(allocator, &pe, q_ast, null, .{});
        defer exec_out.deinit(allocator);
        if (exec_out != .ok) return error.DstInvariantFailed;
        if (exec_out.ok.explain.index_id != 42) return error.DstInvariantFailed;

        var exp_open_count: usize = 0;
        for (0..10) |slot| {
            if (expected_alive[slot] and std.mem.eql(u8, expected_status[slot], "open")) {
                exp_open_count += 1;
            }
        }
        if (exec_out.ok.items.len != exp_open_count) {
            std.debug.print("seed {d}: expected {d} open posts, got {d}\n", .{ seed, exp_open_count, exec_out.ok.items.len });
            return error.DstInvariantFailed;
        }
        // Verify strict descending score order
        if (exec_out.ok.items.len > 1) {
            for (1..exec_out.ok.items.len) |i| {
                const prev_sc = exec_out.ok.items[i - 1].payload.getField("score").int64;
                const cur_sc = exec_out.ok.items[i].payload.getField("score").int64;
                if (prev_sc < cur_sc) return error.DstInvariantFailed;
            }
        }
    }

    // Phase C: Async FulltextIndex catch-up + Class C hook + committed content parity
    {
        var ft = FulltextIndex.init(allocator, &pe);
        defer ft.deinit();
        try ft.registerIndex(ft_def);

        const HookCounter = struct {
            hits: usize = 0,
            fn onInv(ptr: *anyopaque, _: InvalidationEvent) void {
                const self: *@This() = @ptrCast(@alignCast(ptr));
                self.hits += 1;
            }
        };
        var hc = HookCounter{};
        try ft.addInvalidationHook(.{ .ptr = &hc, .onInvalidate = HookCounter.onInv });
        const target_word = words[rng.uintLessThan(usize, words.len)];
        try ft.registerWatch(1, "acme", target_word);

        _ = try ft.catchUp("acme", 3);
        if ((try ft.lagRevisions("acme")) != 0 or ft.lag_revisions != 0) {
            return error.DstInvariantFailed;
        }

        const ft_hits = try ft.search("acme", target_word, allocator);
        defer FulltextIndex.freeSearchResults(allocator, ft_hits);

        var exp_word_count: usize = 0;
        for (0..10) |slot| {
            if (expected_alive[slot] and std.mem.eql(u8, expected_word[slot], target_word)) {
                exp_word_count += 1;
            }
        }
        if (ft_hits.len != exp_word_count) {
            std.debug.print("seed {d}: fulltext expected {d} hits for '{s}', got {d}\n", .{ seed, exp_word_count, target_word, ft_hits.len });
            return error.DstInvariantFailed;
        }

        // Write a new doc matching target_word -> lag > 0 -> catchUp -> lag == 0 & hook fired
        mut_seq += 1;
        var mbuf: [32]u8 = undefined;
        var tbuf: [64]u8 = undefined;
        const mstr = try std.fmt.bufPrint(&mbuf, "ft-{d}", .{mut_seq});
        const tstr = try std.fmt.bufPrint(&tbuf, "Breaking {s} news", .{target_word});
        const ft_doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 999 } },
            .{ .key = "status", .value = .{ .string = "open" } },
            .{ .key = "title", .value = .{ .string = tstr } },
        });
        defer ft_doc.deinit(allocator);
        const before_hooks = hc.hits;
        (try pe.mutate(.{
            .client_id = "dst",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_ft_new"),
            .payload = ft_doc,
        }, null)).deinit(allocator);

        if ((try ft.lagRevisions("acme")) != 1) return error.DstInvariantFailed;
        _ = try ft.catchUp("acme", 2);
        if ((try ft.lagRevisions("acme")) != 0) return error.DstInvariantFailed;
        if (hc.hits <= before_hooks) return error.DstInvariantFailed;
    }

    // Phase D: GC bounded sweep + tombstone anti-resurrection
    {
        // Ensure at least one deleted record exists before GC
        const del_slot: usize = 0;
        if (expected_alive[del_slot]) {
            mut_seq += 1;
            var mbuf: [32]u8 = undefined;
            const mstr = try std.fmt.bufPrint(&mbuf, "del-{d}", .{mut_seq});
            const dout = try pe.mutate(.{
                .client_id = "dst",
                .mutation_id = mstr,
                .op = .delete,
                .path = try Path.parse("/orgs/acme/posts/p0"),
            }, null);
            defer dout.deinit(allocator);
            expected_alive[del_slot] = false;
            deleted_at_rev[del_slot] = dout.ok.revision;
            deleted_gen[del_slot] = expected_gen[del_slot];
        }

        // Write one more revision after deletion so floor can safely exceed deleted_at_rev
        mut_seq += 1;
        var mbuf2: [32]u8 = undefined;
        const mstr2 = try std.fmt.bufPrint(&mbuf2, "post-del-{d}", .{mut_seq});
        const live_doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 10 } },
            .{ .key = "status", .value = .{ .string = "open" } },
            .{ .key = "title", .value = .{ .string = "After delete" } },
        });
        defer live_doc.deinit(allocator);
        (try pe.mutate(.{
            .client_id = "dst",
            .mutation_id = mstr2,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_after"),
            .payload = live_doc,
        }, null)).deinit(allocator);

        const cur_rev = try pe.currentRevision("acme", null);
        var gc = GcManager.init(allocator, &pe, .{
            .retain_revisions = 1,
            .max_keys_per_sweep = 3,
        });
        defer gc.deinit();

        const sweep_res = try gc.sweepAll("acme", cur_rev);
        if (sweep_res.new_gc_floor < cur_rev) return error.DstInvariantFailed;

        // Try offline stale write on deleted p0 with old base_revision -> RECEIPT_EXPIRED
        const patch_doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "title", .value = .{ .string = "Resurrected" } },
        });
        defer patch_doc.deinit(allocator);

        const stale_rev = @max(@as(u64, 1), deleted_at_rev[del_slot]);
        const r1 = try pe.mutate(.{
            .client_id = "offline",
            .mutation_id = "ghost-1",
            .base_revision = stale_rev,
            .record_generation = deleted_gen[del_slot],
            .op = .patch,
            .path = try Path.parse("/orgs/acme/posts/p0"),
            .payload = patch_doc,
        }, null);
        defer r1.deinit(allocator);
        if (r1 != .err or r1.err != .receipt_expired) return error.DstInvariantFailed;

        // Try offline stale write with base_revision=0 and matching deleted generation -> RECORD_DELETED
        if (deleted_gen[del_slot] >= 1) {
            const r2 = try pe.mutate(.{
                .client_id = "offline",
                .mutation_id = "ghost-2",
                .base_revision = 0,
                .record_generation = deleted_gen[del_slot],
                .op = .patch,
                .path = try Path.parse("/orgs/acme/posts/p0"),
                .payload = patch_doc,
            }, null);
            defer r2.deinit(allocator);
            if (r2 != .err or r2.err != .record_deleted) return error.DstInvariantFailed;
        }

        // Verify p0 remains absent (zero silent resurrection)
        const p0_val = try pe.get(try Path.parse("/orgs/acme/posts/p0"), null, null);
        defer p0_val.deinit(allocator);
        if (p0_val != .absent) return error.DstInvariantFailed;
    }

    // Phase E: Backup/Restore simulation bumping database_epoch and forcing clean resync
    {
        var rt = RealtimeEngine.init(allocator, &pe, .{});
        defer rt.deinit();
        try rt.registerConnection(1, "acme");
        const old_epoch = pe.databaseEpoch();
        const sub_out = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, null);
        defer sub_out.deinit(allocator);
        if (sub_out != .ok) return error.DstInvariantFailed;
        const old_cursor = sub_out.ok.cursor;

        // Simulate restore into `j3_restored` using SimStorageIO checkpoint copy + epoch increment
        const cp = try lsm.createCheckpoint(allocator);
        defer cp.deinit(allocator);

        const sio = sim_io.storageIO();
        try sio.mkdirAll("j3_restored");
        try sio.mkdirAll("j3_restored/sst");
        try sio.mkdirAll("j3_restored/wal");

        // Write MANIFEST with bumped database_epoch
        {
            const h = try sio.open("j3_restored/MANIFEST", .{ .read = true, .write = true, .create = true, .truncate = true });
            try sio.pwriteAll(h, cp.manifest_bytes, 0);
            try sio.fsync(h);
            sio.close(h);
        }
        for (cp.segment_paths) |rel| {
            const bytes = try lsm.store.readSegmentBytes(allocator, rel);
            defer allocator.free(bytes);
            const dst_path = try std.fmt.allocPrint(allocator, "j3_restored/{s}", .{rel});
            defer allocator.free(dst_path);
            const h = try sio.open(dst_path, .{ .read = true, .write = true, .create = true, .truncate = true });
            try sio.pwriteAll(h, bytes, 0);
            try sio.fsync(h);
            sio.close(h);
        }

        var lsm_rest = try LsmEngine.open(allocator, sio, clock.clock(), "j3_restored", .{});
        defer lsm_rest.close();
        const new_epoch = try lsm_rest.bumpDatabaseEpoch();
        if (new_epoch != old_epoch + 1) return error.DstInvariantFailed;

        // Also update 0x05 database_epoch metadata
        {
            var wb = WriteBatch.init(allocator);
            defer wb.deinit();
            const ek = try storage_codec.encodeMetaKey(allocator, "acme", "database_epoch");
            defer allocator.free(ek);
            var ebuf: [8]u8 = undefined;
            std.mem.writeInt(u64, &ebuf, new_epoch, .big);
            try wb.put(ek, &ebuf);
            _ = try lsm_rest.applyWriteBatch(&wb, true);
        }

        var pe_rest = try PartitionEngine.init(allocator, &lsm_rest, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe_rest.deinit();
        if (pe_rest.databaseEpoch() != new_epoch) return error.DstInvariantFailed;
        if ((try pe_rest.readMetaU64("acme", "database_epoch", 0, null)) != new_epoch) return error.DstInvariantFailed;

        // Resuming subscription with old_cursor on restored DB MUST return FORCE_RESYNC (.epoch_changed)
        var rt_rest = RealtimeEngine.init(allocator, &pe_rest, .{});
        defer rt_rest.deinit();
        try rt_rest.registerConnection(1, "acme");
        const resync_out = try rt_rest.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, old_cursor);
        defer resync_out.deinit(allocator);
        if (resync_out != .resync or resync_out.resync.code != .force_resync or resync_out.resync.reason != .epoch_changed) {
            return error.DstInvariantFailed;
        }
    }
}

test "Jalon 3 DST: 128 seeds verifying online indexing, GC anti-resurrection, async fulltext, and backup/restore epoch resync" {
    const testing = std.testing;
    for (0..jalon3_default_seeds) |i| {
        const seed: u64 = 0x33_0000 + @as(u64, @intCast(i));
        if (i < 16) {
            try runSingleSeed(testing.allocator, seed);
        } else {
            var seed_safe = std.heap.SafeAllocator.init(std.heap.page_allocator, .{
                .stack_trace_frames = 0,
                .check_write_after_free = false,
            });
            const res = runSingleSeed(seed_safe.allocator(), seed);
            try testing.expectEqual(@as(usize, 0), seed_safe.deinit());
            try res;
        }
    }
}
