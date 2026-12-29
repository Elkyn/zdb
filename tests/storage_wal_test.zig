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
const partition = core.partition;
const security = core.security;
const wire = codec.wire_codec;

const http_ws = server.http_ws;
const config_mod = server.config;
const ServerConfig = config_mod.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const Path = model.Path;
const Value = model.Value;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const BatchEntry = storage.BatchEntry;
const RangeDelete = storage.RangeDelete;
const CompactionStepStatus = storage.CompactionStepStatus;
const freeScanResults = storage.freeScanResults;

const http_helpers = @import("support/http_helpers.zig");
const sendHttpJsonHeaders = http_helpers.sendHttpJsonHeaders;

test "storage: LsmEngine atomic applyBatch, RangeDelete across memtable and SSTables, flush, and leveled compaction" {
    var rng = io.Rng.init(1001);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_range", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 2,
        .l0_stall_count = 8,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    // 1. Atomic multi-key WriteBatch across families 0x01, 0x02, 0x03
    var wb = WriteBatch.init(testing.allocator);
    defer wb.deinit();
    try wb.put("\x01acme\x00\x00/p1\x00\x00", "rec-p1");
    try wb.put("\x02acme\x00\x00\x00\x00\x00\x01/p1\x00\x00", "");
    try wb.put("\x03acme\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00", "ev-1");
    const s1 = try db.applyWriteBatch(&wb, true);
    try testing.expectEqual(@as(u64, 1), s1);

    {
        const v1 = (try db.get("\x01acme\x00\x00/p1\x00\x00", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("rec-p1", v1);
        const v2 = (try db.get("\x02acme\x00\x00\x00\x00\x00\x01/p1\x00\x00", null)).?;
        defer testing.allocator.free(v2);
        try testing.expectEqualStrings("", v2);
        const v3 = (try db.get("\x03acme\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00", null)).?;
        defer testing.allocator.free(v3);
        try testing.expectEqualStrings("ev-1", v3);
    }

    // 2. Write k/01..k/05 and flush to L0 SSTable, then write k/06..k/08 into MemTable
    _ = try db.applyBatch(&.{
        .{ .key = "k/01", .value = "v1" },
        .{ .key = "k/02", .value = "v2" },
        .{ .key = "k/03", .value = "v3" },
        .{ .key = "k/04", .value = "v4" },
        .{ .key = "k/05", .value = "v5" },
    }, &.{}, true);
    try db.flush();

    _ = try db.applyBatch(&.{
        .{ .key = "k/06", .value = "v6" },
        .{ .key = "k/07", .value = "v7" },
        .{ .key = "k/08", .value = "v8" },
    }, &.{}, true);

    // Apply RangeDelete [k/03, k/07) spanning both SSTable (k/03..k/05) and MemTable (k/06)
    _ = try db.applyBatch(&.{}, &.{
        .{ .start_key = "k/03", .end_key = "k/07" },
    }, true);

    // Verify point lookups and range scan across memtable + SSTable
    try testing.expect((try db.get("k/03", null)) == null);
    try testing.expect((try db.get("k/05", null)) == null);
    try testing.expect((try db.get("k/06", null)) == null);
    {
        const k7 = (try db.get("k/07", null)).?;
        defer testing.allocator.free(k7);
        try testing.expectEqualStrings("v7", k7);
    }

    {
        const scanned = try db.scan("k/", "k/\xff", null, testing.allocator);
        defer freeScanResults(testing.allocator, scanned);
        try testing.expectEqual(@as(usize, 4), scanned.len);
        try testing.expectEqualStrings("k/01", scanned[0].key);
        try testing.expectEqualStrings("k/02", scanned[1].key);
        try testing.expectEqualStrings("k/07", scanned[2].key);
        try testing.expectEqualStrings("k/08", scanned[3].key);
    }

    // Flush and trigger leveled compaction L0 -> L1; verify RangeDelete remains enforced
    try db.flush();
    try testing.expect(db.stats().l0_count >= 2);
    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
    try testing.expectEqual(@as(usize, 0), db.stats().l0_count);

    const post_comp_scan = try db.scan("k/", "k/\xff", null, testing.allocator);
    defer freeScanResults(testing.allocator, post_comp_scan);
    try testing.expectEqual(@as(usize, 4), post_comp_scan.len);
    try testing.expectEqualStrings("k/01", post_comp_scan[0].key);
    try testing.expectEqualStrings("k/02", post_comp_scan[1].key);
    try testing.expectEqualStrings("k/07", post_comp_scan[2].key);
    try testing.expectEqualStrings("k/08", post_comp_scan[3].key);
}

test "storage: MVCC snapshot isolation across overwrites, deletes, flush, and compaction" {
    var rng = io.Rng.init(2002);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_mvcc", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 2,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    _ = try db.applyBatch(&.{
        .{ .key = "doc/a", .value = "v1" },
        .{ .key = "doc/b", .value = "v1" },
    }, &.{}, true);

    const snap = try db.openSnapshot();

    // Overwrite doc/a and delete doc/b across multiple flushes + compaction while snapshot is pinned
    _ = try db.applyBatch(&.{
        .{ .key = "doc/a", .value = "v2" },
        .{ .key = "doc/b", .value = &.{}, .is_tombstone = true },
    }, &.{}, true);
    try db.flush();

    _ = try db.applyBatch(&.{
        .{ .key = "doc/a", .value = "v3" },
        .{ .key = "doc/c", .value = "v3" },
    }, &.{}, true);
    try db.flush();

    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);

    // Pinned snapshot still observes exact v1 state for doc/a and doc/b, and does not see doc/c
    {
        const old_a = (try db.get("doc/a", snap.seq)).?;
        defer testing.allocator.free(old_a);
        try testing.expectEqualStrings("v1", old_a);

        const old_b = (try db.get("doc/b", snap.seq)).?;
        defer testing.allocator.free(old_b);
        try testing.expectEqualStrings("v1", old_b);

        try testing.expect((try db.get("doc/c", snap.seq)) == null);

        const old_scan = try db.scan("doc/", "doc/\xff", snap.seq, testing.allocator);
        defer freeScanResults(testing.allocator, old_scan);
        try testing.expectEqual(@as(usize, 2), old_scan.len);
    }

    // Latest view sees v3 and deleted doc/b
    {
        const cur_a = (try db.get("doc/a", null)).?;
        defer testing.allocator.free(cur_a);
        try testing.expectEqualStrings("v3", cur_a);
        try testing.expect((try db.get("doc/b", null)) == null);
    }

    db.releaseSnapshot(snap);
    try testing.expectEqual(@as(usize, 0), db.stats().active_snapshots);
}

test "storage: WAL torn tail recovery, NoSpaceLeft, and WriteStall backpressure" {
    // Part A: Crash recovery truncating torn WAL tail
    {
        var rng = io.Rng.init(3003);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        const sio = sim.storageIO();

        {
            var db = try LsmEngine.open(testing.allocator, sio, clk.clock(), "lsm_crash", .{});
            defer db.close();

            _ = try db.applyBatch(&.{
                .{ .key = "k1", .value = "durable-val" },
            }, &.{}, true);
        }

        // Inject a partial/corrupt torn frame at the end of wal_00000001.log and fsync it
        {
            const h = try sio.open("lsm_crash/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);
            const sz = try sio.fileSize(h);
            const torn_tail = [_]u8{ 0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x00, 0x00 };
            try sio.pwriteAll(h, &torn_tail, sz);
            try sio.fsync(h);
        }

        // Reopen must cleanly truncate torn tail and recover k1, then accept new writes
        var db2 = try LsmEngine.open(testing.allocator, sio, clk.clock(), "lsm_crash", .{});
        defer db2.close();

        const v1 = (try db2.get("k1", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("durable-val", v1);

        const seq2 = try db2.applyBatch(&.{
            .{ .key = "k2", .value = "post-recovery" },
        }, &.{}, true);
        try testing.expectEqual(@as(u64, 2), seq2);
        const v2 = (try db2.get("k2", null)).?;
        defer testing.allocator.free(v2);
        try testing.expectEqualStrings("post-recovery", v2);
    }

    // Part B: NoSpaceLeft propagates cleanly without partial memtable visibility
    {
        var rng = io.Rng.init(3004);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var sim = io.SimStorageIO.init(testing.allocator, &rng, .{ .enospc_after_bytes = 256 });
        defer sim.deinit();

        var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_enospc", .{});
        defer db.close();

        _ = try db.applyBatch(&.{.{ .key = "ok", .value = "yes" }}, &.{}, true);

        var big_val: [512]u8 = undefined;
        @memset(&big_val, 'Z');
        try testing.expectError(
            error.NoSpaceLeft,
            db.applyBatch(&.{.{ .key = "too-big", .value = &big_val }}, &.{}, true),
        );

        // Failed batch must NOT appear in memtable, while prior batch remains intact
        try testing.expect((try db.get("too-big", null)) == null);
        const ok_v = (try db.get("ok", null)).?;
        defer testing.allocator.free(ok_v);
        try testing.expectEqualStrings("yes", ok_v);
    }

    // Part C: WriteStall backpressure when L0 reaches l0_stall_count, cleared by compactStep
    {
        var rng = io.Rng.init(3005);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();

        var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_stall", .{
            .max_memtable_bytes = 256,
            .l0_compaction_trigger = 2,
            .l0_stall_count = 4,
            .auto_compact_on_flush = false,
        });
        defer db.close();

        var hit_stall = false;
        for (0..10) |i| {
            var kbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "stall-{d:0>3}", .{i});
            _ = db.applyBatch(&.{.{ .key = k, .value = "val" }}, &.{}, true) catch |err| switch (err) {
                error.WriteStall => {
                    hit_stall = true;
                    break;
                },
                else => return err,
            };
            try db.flush();
        }
        try testing.expect(hit_stall);
        try testing.expect(db.stats().write_stall_active);

        const cres = try db.compactStep();
        try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
        try testing.expect(!db.stats().write_stall_active);

        const after_seq = try db.applyBatch(&.{.{ .key = "resumed", .value = "ok" }}, &.{}, true);
        try testing.expect(after_seq > 0);
    }
}

test "storage: LsmEngine persistence and recovery over PosixStorageIO" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clk = io.RealClock.init(testing.io);

    {
        var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clk.clock(), "db", .{
            .max_memtable_bytes = 256,
            .l0_compaction_trigger = 2,
        });
        defer db.close();

        _ = try db.applyBatch(&.{
            .{ .key = "p/1", .value = "one" },
            .{ .key = "p/2", .value = "two" },
            .{ .key = "p/3", .value = "three" },
        }, &.{}, true);
        try db.flush();

        // Write + RangeDelete staying in WAL (not flushed to SSTable)
        _ = try db.applyBatch(&.{
            .{ .key = "p/4", .value = "four" },
        }, &.{
            .{ .start_key = "p/2", .end_key = "p/3" },
        }, true);
    }

    // Reopen over real filesystem and verify SSTable + WAL replay
    {
        var db2 = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clk.clock(), "db", .{
            .max_memtable_bytes = 256,
        });
        defer db2.close();

        const rows = try db2.scan("p/", "p/\xff", null, testing.allocator);
        defer freeScanResults(testing.allocator, rows);
        try testing.expectEqual(@as(usize, 3), rows.len);
        try testing.expectEqualStrings("p/1", rows[0].key);
        try testing.expectEqualStrings("one", rows[0].value);
        try testing.expectEqualStrings("p/3", rows[1].key);
        try testing.expectEqualStrings("three", rows[1].value);
        try testing.expectEqualStrings("p/4", rows[2].key);
        try testing.expectEqualStrings("four", rows[2].value);
    }
}

test "storage: mid-WAL synced CRC corruption returns CorruptWal without truncating commits; syncDir and missing MANIFEST fail closed" {
    var rng = io_mod.Rng.init(33);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var frame2_offset: u64 = 0;
    {
        var wal = try storage.wal.Wal.open(testing.allocator, sio, "wal_mid/wal", .{ .max_segment_bytes = 64 * 1024 });
        defer wal.close();
        try testing.expect(sim.dir_sync_count >= 1);

        const p1 = try storage.wal.encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        try wal.appendFrame(1, p1, true);
        frame2_offset = wal.active_offset;

        const p2 = try storage.wal.encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2" }}, &.{});
        defer testing.allocator.free(p2);
        try wal.appendFrame(2, p2, true);

        const p3 = try storage.wal.encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "v3" }}, &.{});
        defer testing.allocator.free(p3);
        try wal.appendFrame(3, p3, true);
    }

    // Flip 1 byte in synced frame 2 (mid-segment, before valid frame 3!)
    {
        const h = try sio.open("wal_mid/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, frame2_offset + storage.wal.frame_header_bytes);
        b[0] ^= 0x55;
        try sio.pwriteAll(h, &b, frame2_offset + storage.wal.frame_header_bytes);
        try sio.fsync(h);
    }

    var wal2 = try storage.wal.Wal.open(testing.allocator, sio, "wal_mid/wal", .{ .max_segment_bytes = 64 * 1024 });
    defer wal2.close();
    const orig_size = try sio.fileSize(wal2.active_handle.?);
    var replayed: usize = 0;
    try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &replayed, struct {
        fn onF(c: *usize, _: u64, _: []const u8) !void {
            c.* += 1;
        }
    }.onF));
    // File was NOT silently truncated destroying frame 3!
    try testing.expectEqual(orig_size, try sio.fileSize(wal2.active_handle.?));

    // Missing MANIFEST when sst/*.sst files exist fails closed with CorruptManifest
    try sio.mkdirAll("orphan_db/sst");
    const sh = try sio.open("orphan_db/sst/00000001.sst", .{ .read = true, .write = true, .create = true });
    try sio.pwriteAll(sh, "dummy", 0);
    try sio.fsync(sh);
    sio.close(sh);
    try testing.expectError(error.CorruptManifest, storage.Manifest.loadOrCreate(testing.allocator, sio, "orphan_db"));
}

test "storage: applyBatch OOM after WAL append poisons engine and never reuses seq" {
    var rng = io_mod.Rng.init(77);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // Open engine with FailingAllocator that succeeds during setup, then fails inside MemTable.put
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    var lsm = try LsmEngine.open(fa.allocator(), sim.storageIO(), clock.clock(), "oom_db", .{});
    defer lsm.close();

    // Seed 1 batch cleanly
    const seq1 = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
    try testing.expectEqual(@as(u64, 1), seq1);

    // Trigger OOM right after encodeBatchPayload + WAL append (during MemTable.put allocations).
    // Use an 8 KiB value so MemTable's internal ArenaAllocator must request a fresh backing chunk
    // from `fa` inside `active_mem.mem.put(...)`, AFTER `wal.appendFrame` has succeeded.
    const big_val: [8192]u8 = @splat('X');
    var hit_poison = false;
    var delta: usize = 0;
    while (delta < 20) : (delta += 1) {
        fa.fail_index = fa.alloc_index + delta;
        const res = lsm.applyBatch(&.{
            .{ .key = "oom_key_a", .value = &big_val },
            .{ .key = "oom_key_b", .value = &big_val },
        }, &.{}, true);
        if (res) |_| {
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            if (lsm.poisoned) {
                hit_poison = true;
                break;
            }
        }
    }
    fa.fail_index = std.math.maxInt(usize);
    try testing.expect(hit_poison);
    // Sequence number advanced past the durable WAL frame and subsequent writes, reads, scans,
    // flushes, and checkpoints ALL fail-stop with EnginePoisoned (never exposing or flushing a torn batch).
    try testing.expect(lsm.next_seq >= 3);
    try testing.expectError(error.EnginePoisoned, lsm.applyBatch(&.{.{ .key = "k_after", .value = "v" }}, &.{}, true));
    try testing.expectError(error.EnginePoisoned, lsm.get("k1", null));
    try testing.expectError(error.EnginePoisoned, lsm.scan("", "", null, testing.allocator));
    try testing.expectError(error.EnginePoisoned, lsm.flush());
    try testing.expectError(error.EnginePoisoned, lsm.createCheckpoint(testing.allocator));

    // Clean reopen from WAL replays the full atomic batch cleanly without data loss
    var reopened = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "oom_db", .{});
    defer reopened.close();
    const got_a = (try reopened.get("oom_key_a", null)) orelse return error.MissingAfterWalReplay;
    defer testing.allocator.free(got_a);
    const got_b = (try reopened.get("oom_key_b", null)) orelse return error.MissingAfterWalReplay;
    defer testing.allocator.free(got_b);
    try testing.expectEqualSlices(u8, &big_val, got_a);
    try testing.expectEqualSlices(u8, &big_val, got_b);
}

test "storage: WAL corruption on unsynced frame before later synced commit fails closed with CorruptWal" {
    var rng = io_mod.Rng.init(99);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // Write 3 frames: frame 1 (sync=false), frame 2 (sync=false), frame 3 (sync=true).
    // Frame 3's fsync makes ALL 3 frames durable on disk!
    {
        var wal = try storage.wal.Wal.open(testing.allocator, sim.storageIO(), "wal_multi", .{});
        defer wal.close();
        try wal.appendFrame(1, "unsynced-frame-one", false);
        try wal.appendFrame(2, "unsynced-frame-two", false);
        try wal.appendFrame(3, "synced-frame-three", true);
    }

    // Corrupt a payload byte inside frame 1 (which itself had sync=false, and frame 2 also had sync=false,
    // while frame 3 at the end WAS synced).
    {
        const seg_path = "wal_multi/wal_00000001.log";
        const h = try sim.storageIO().open(seg_path, .{ .read = true, .write = true });
        defer sim.storageIO().close(h);
        var b: [1]u8 = undefined;
        _ = try sim.storageIO().preadAll(h, &b, storage.wal.wal_header_bytes + storage.wal.frame_header_bytes + 2);
        b[0] ^= 0xFF;
        try sim.storageIO().pwriteAll(h, &b, storage.wal.wal_header_bytes + storage.wal.frame_header_bytes + 2);
        try sim.storageIO().fsync(h);
    }

    // Reopening MUST return CorruptWal rather than silently truncating frames 1, 2, AND durable frame 3!
    var wal2 = try storage.wal.Wal.open(testing.allocator, sim.storageIO(), "wal_multi", .{});
    defer wal2.close();
    const Ctx = struct {
        fn onFrame(_: *@This(), _: u64, _: []const u8) anyerror!void {}
    };
    var ctx = Ctx{};
    try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &ctx, Ctx.onFrame));
}

test "storage: group commit writes durable-flagged WAL frames that fail closed on corruption and exposes archive_errors_total" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c6_wal_gc", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    // 1. Write via binary wire `mutate_req` (uses executeMutateSingleNode with defer_wal_sync + syncWal)
    {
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

        const payload_obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "msg", .value = .{ .string = "durable-group-commit" } },
        });
        defer payload_obj.deinit(testing.allocator);

        // Write 2 mutations via binary wire `mutate_req` (uses executeMutateSingleNode with defer_wal_sync + syncWal)
        const muts = [_]struct { mid: []const u8, path: []const u8 }{
            .{ .mid = "mut-c6-1", .path = "/orgs/acme/posts/p1" },
            .{ .mid = "mut-c6-2", .path = "/orgs/acme/posts/p2" },
        };
        for (muts, 0..) |m, idx| {
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(testing.allocator);
            try wire.writeBytes(&body, testing.allocator, "cli-c6");
            try wire.writeBytes(&body, testing.allocator, m.mid);
            try wire.writeU64Le(&body, testing.allocator, 0); // base_revision
            try body.append(testing.allocator, 0); // has_gen = false
            try body.append(testing.allocator, @backingInt(model.MutationOp.set));
            try wire.writeBytes(&body, testing.allocator, m.path);
            try wire.encodeValue(&body, testing.allocator, payload_obj);
            try wire.writeU64Le(&body, testing.allocator, 0);
            try wire.writeU64Le(&body, testing.allocator, 0);

            const req_frame = try wire.encodeFrame(testing.allocator, .mutate_req, 0, @intCast(idx + 1), body.items);
            defer testing.allocator.free(req_frame);

            const resp = try rt.handleWireFrame(testing.allocator, req_frame, null, null);
            defer testing.allocator.free(resp);
            const rhdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.mutate_resp, rhdr.msg_type);
        }

        const ls = rt.lsm.stats();
        try testing.expect(ls.group_commit_fsyncs >= 2);
        try testing.expect(rt.lsm.durableSeq() >= ls.current_seq);

        // Verify C3 metrics expose archive_errors_total in both JSON and Prometheus formats
        const json_m = try rt.renderMetricsJsonAlloc(testing.allocator);
        defer testing.allocator.free(json_m);
        try testing.expect(std.mem.find(u8, json_m, "\"archive_errors_total\":0") != null);

        const prom_m = try rt.renderMetricsPrometheusAlloc(testing.allocator);
        defer testing.allocator.free(prom_m);
        try testing.expect(std.mem.find(u8, prom_m, "archive_errors_total 0") != null);
    }

    // 2. Verify WAL frame 1 on disk carries `frame_flag_synced` (C6) and corrupting its payload
    // forces `LsmEngine.open` to FAIL CLOSED with `error.CorruptWal`!
    {
        const wal_path = try std.fmt.allocPrint(testing.allocator, "{s}/wal/wal_00000001.log", .{data_path});
        defer testing.allocator.free(wal_path);
        const wf = try std.Io.Dir.cwd().openFile(testing.io, wal_path, .{ .mode = .read_write });
        defer wf.close(testing.io);
        const sz = try wf.length(testing.io);
        try testing.expect(sz > storage.wal.wal_header_bytes + storage.wal.frame_header_bytes + 4);

        var hdr_bytes: [4]u8 = undefined;
        _ = try wf.readPositionalAll(testing.io, &hdr_bytes, storage.wal.wal_header_bytes);
        const len_and_flags = std.mem.readInt(u32, &hdr_bytes, .little);
        try testing.expect((len_and_flags & storage.wal.frame_flag_synced) != 0);

        const corrupt_off: u64 = storage.wal.wal_header_bytes + storage.wal.frame_header_bytes;
        var b: [1]u8 = undefined;
        _ = try wf.readPositionalAll(testing.io, &b, corrupt_off);
        b[0] ^= 0xFF;
        try wf.writePositionalAll(testing.io, &b, corrupt_off);
    }

    {
        var base_dir = try std.Io.Dir.cwd().openDir(testing.io, data_path, .{ .iterate = true });
        defer base_dir.close(testing.io);
        var sio = zdb_core.io.PosixStorageIO.init(testing.allocator, testing.io, base_dir);
        defer sio.deinit();
        var clk = zdb_core.io.RealClock.init(testing.io);
        const open_res = storage.LsmEngine.open(testing.allocator, sio.storageIO(), clk.clock(), ".", .{});
        try testing.expectError(error.CorruptWal, open_res);
    }
}
