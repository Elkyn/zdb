const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const journal_mod = @import("change_journal.zig");

const MutationReceipt = model.MutationReceipt;
const storage_codec = codec.storage_codec;
const WriteBatch = storage.WriteBatch;
const LsmEngine = storage.LsmEngine;

pub const CorruptReceiptError = error{CorruptReceipt};

pub const ReceiptCheck = union(enum) {
    hit: MutationReceipt,
    miss: void,
    expired: void,

    pub fn deinit(self: ReceiptCheck, allocator: Allocator) void {
        switch (self) {
            .hit => |r| r.deinit(allocator),
            .miss, .expired => {},
        }
    }
};

pub const SweepReceiptsResult = struct {
    deleted_count: usize,
    highest_swept_revision: u64,
    has_more: bool,
};

/// Reads and writes idempotency receipts (`0x04 | partition_id | client_id | mutation_id -> MutationReceipt`)
/// and checks `gc_floor_revision` (`0x05`) to prevent silent duplicate application or resurrection.
pub const Receipts = struct {
    pub const default_max_sweep_receipts: usize = 4096;
    pub const default_max_sweep_bytes: usize = 4 * 1024 * 1024;
    pub fn lookup(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        snapshot_seq: ?u64,
    ) anyerror!?MutationReceipt {
        const key = try storage_codec.encodeReceiptKey(allocator, partition_id, client_id, mutation_id);
        defer allocator.free(key);
        const raw = (try lsm.getWithAllocator(allocator, key, snapshot_seq)) orelse return null;
        defer allocator.free(raw);
        return storage_codec.decodeReceiptValue(allocator, raw) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CorruptReceipt,
        };
    }

    pub fn checkIdempotencyOrExpired(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        base_revision: u64,
        snapshot_seq: ?u64,
    ) anyerror!ReceiptCheck {
        const gc_floor = try journal_mod.ChangeJournal.readGcFloor(allocator, lsm, partition_id, snapshot_seq);
        if (try lookup(allocator, lsm, partition_id, client_id, mutation_id, snapshot_seq)) |receipt| {
            // Make idempotency 100% independent of physical GC timing across replicas:
            // any stored receipt with `revision <= gc_floor` is logically expired even if
            // physical GC has not swept it on this replica yet.
            if (gc_floor > 0 and receipt.revision <= gc_floor) {
                receipt.deinit(allocator);
                return .expired;
            }
            return .{ .hit = receipt };
        }
        if (base_revision != 0 and base_revision <= gc_floor) {
            return .expired;
        }
        return .miss;
    }

    pub fn putToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        receipt: MutationReceipt,
    ) Allocator.Error!void {
        const key = try storage_codec.encodeReceiptKey(allocator, partition_id, client_id, mutation_id);
        defer allocator.free(key);
        const val = try storage_codec.encodeReceiptValue(allocator, receipt);
        defer allocator.free(val);
        try batch.put(key, val);
    }

    /// Deterministically stages deletions for `0x04` receipts of `partition_id`
    /// with `receipt.revision <= max_revision` into `batch`, bounded by BOTH
    /// `max_receipts` and `max_bytes` so a single Raft apply NEVER exceeds the 32 MiB WAL frame limit.
    /// Propagates decode errors on corrupt receipt payloads instead of silently skipping them.
    pub fn stageSweepUpToFloorBounded(
        allocator: Allocator,
        lsm: *const LsmEngine,
        batch: *WriteBatch,
        partition_id: []const u8,
        max_revision: u64,
        max_receipts: usize,
        max_bytes: usize,
    ) anyerror!SweepReceiptsResult {
        if (max_revision == 0) {
            return .{ .deleted_count = 0, .highest_swept_revision = 0, .has_more = false };
        }

        var start_buf: std.ArrayList(u8) = .empty;
        defer start_buf.deinit(allocator);
        try start_buf.append(allocator, @backingInt(storage_codec.KeyFamily.receipt));
        try storage_codec.encodeBytes(&start_buf, allocator, partition_id);

        var end_buf: std.ArrayList(u8) = .empty;
        defer end_buf.deinit(allocator);
        try end_buf.append(allocator, @backingInt(storage_codec.KeyFamily.receipt));
        try storage_codec.encodeBytesNoTerm(&end_buf, allocator, partition_id);
        try end_buf.appendSlice(allocator, &.{ 0x00, 0x01 });

        var it = try lsm.iterator(start_buf.items, end_buf.items, null);
        defer it.deinit();

        var swept: usize = 0;
        var staged_bytes: usize = 0;
        var highest_swept: u64 = 0;
        var has_more = false;

        while (try it.next()) |kv| {
            const rcpt = storage_codec.decodeReceiptValue(allocator, kv.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptReceipt,
            };
            defer rcpt.deinit(allocator);
            if (rcpt.revision <= max_revision) {
                // WAL batch tombstone entry overhead is 9 bytes (flag + klen + vlen) + key.len.
                const entry_bytes = 9 + kv.key.len;
                if (swept >= max_receipts) {
                    has_more = true;
                    break;
                }
                if (staged_bytes +| entry_bytes > max_bytes) {
                    // Enforce `max_bytes` strictly even on the first receipt so a single oversized
                    // tombstone entry never bypasses the byte cap.
                    if (swept == 0) return error.RecordTooLarge;
                    has_more = true;
                    break;
                }
                try batch.delete(kv.key);
                swept += 1;
                staged_bytes +|= entry_bytes;
                if (rcpt.revision > highest_swept) highest_swept = rcpt.revision;
            }
        }
        return .{
            .deleted_count = swept,
            .highest_swept_revision = highest_swept,
            .has_more = has_more,
        };
    }

    /// Deterministically stages deletions for up to 4096 / 4 MiB of `0x04` receipts of `partition_id`
    /// with `receipt.revision <= max_revision` into `batch`.
    pub fn stageSweepUpToFloor(
        allocator: Allocator,
        lsm: *const LsmEngine,
        batch: *WriteBatch,
        partition_id: []const u8,
        max_revision: u64,
    ) anyerror!usize {
        const res = try stageSweepUpToFloorBounded(
            allocator,
            lsm,
            batch,
            partition_id,
            max_revision,
            default_max_sweep_receipts,
            default_max_sweep_bytes,
        );
        return res.deleted_count;
    }
};

test "Wave 5 F6: Receipts.checkIdempotencyOrExpired is 100% independent of physical GC timing" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(606);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    // Replica A: physically GC'd (receipt swept from disk); Replica B: NOT physically GC'd (receipt still on disk).
    // Both share identical replicated `gc_floor = 5`.
    var sim_a = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_a.deinit();
    var lsm_a = try LsmEngine.open(testing.allocator, sim_a.storageIO(), clock.clock(), "rcpt_a", .{});
    defer lsm_a.close();

    var sim_b = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_b.deinit();
    var lsm_b = try LsmEngine.open(testing.allocator, sim_b.storageIO(), clock.clock(), "rcpt_b", .{});
    defer lsm_b.close();

    // Seed identical gc_floor = 5 on both replicas + live receipt rev=6 on both + expired receipt rev=3 only on Replica B
    {
        var wb_a = WriteBatch.init(testing.allocator);
        defer wb_a.deinit();
        try journal_mod.ChangeJournal.writeGcFloorToBatch(testing.allocator, &wb_a, "acme", 5);
        try Receipts.putToBatch(testing.allocator, &wb_a, "acme", "c1", "m_live", .{
            .revision = 6,
            .generation = 1,
            .status = .ok,
            .result = .absent,
        });
        _ = try lsm_a.applyWriteBatch(&wb_a, true);
    }
    {
        var wb_b = WriteBatch.init(testing.allocator);
        defer wb_b.deinit();
        try journal_mod.ChangeJournal.writeGcFloorToBatch(testing.allocator, &wb_b, "acme", 5);
        try Receipts.putToBatch(testing.allocator, &wb_b, "acme", "c1", "m_expired", .{
            .revision = 3,
            .generation = 1,
            .status = .ok,
            .result = .absent,
        });
        try Receipts.putToBatch(testing.allocator, &wb_b, "acme", "c1", "m_at_floor", .{
            .revision = 5,
            .generation = 1,
            .status = .ok,
            .result = .absent,
        });
        try Receipts.putToBatch(testing.allocator, &wb_b, "acme", "c1", "m_live", .{
            .revision = 6,
            .generation = 1,
            .status = .ok,
            .result = .absent,
        });
        _ = try lsm_b.applyWriteBatch(&wb_b, true);
    }

    // 1. Retry with base_revision=2 (<= gc_floor=5): BOTH replicas return .expired!
    const ra_exp = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_a, "acme", "c1", "m_expired", 2, null);
    defer ra_exp.deinit(testing.allocator);
    const rb_exp = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_b, "acme", "c1", "m_expired", 2, null);
    defer rb_exp.deinit(testing.allocator);
    try testing.expect(ra_exp == .expired);
    try testing.expect(rb_exp == .expired);

    // 2. Retry with base_revision=5 (== gc_floor=5): BOTH replicas return .expired!
    const ra_fl = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_a, "acme", "c1", "m_at_floor", 5, null);
    defer ra_fl.deinit(testing.allocator);
    const rb_fl = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_b, "acme", "c1", "m_at_floor", 5, null);
    defer rb_fl.deinit(testing.allocator);
    try testing.expect(ra_fl == .expired);
    try testing.expect(rb_fl == .expired);

    // 3. Retry with base_revision=0 against unswept expired receipt (rev=3 <= gc_floor=5) on Replica B -> .expired (NOT .hit!)
    const rb_zero = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_b, "acme", "c1", "m_expired", 0, null);
    defer rb_zero.deinit(testing.allocator);
    try testing.expect(rb_zero == .expired);

    // 4. Fresh write with base_revision=0 and unseen mutation_id -> .miss on BOTH replicas!
    const ra_fresh = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_a, "acme", "c1", "m_brand_new", 0, null);
    defer ra_fresh.deinit(testing.allocator);
    const rb_fresh = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_b, "acme", "c1", "m_brand_new", 0, null);
    defer rb_fresh.deinit(testing.allocator);
    try testing.expect(ra_fresh == .miss);
    try testing.expect(rb_fresh == .miss);

    // 5. Live receipt (rev=6 > gc_floor=5) -> .hit with revision=6 on BOTH replicas!
    const ra_live = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_a, "acme", "c1", "m_live", 0, null);
    defer ra_live.deinit(testing.allocator);
    const rb_live = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm_b, "acme", "c1", "m_live", 0, null);
    defer rb_live.deinit(testing.allocator);
    try testing.expect(ra_live == .hit and ra_live.hit.revision == 6);
    try testing.expect(rb_live == .hit and rb_live.hit.revision == 6);
}

test "Wave 6 G2: Receipts.stageSweepUpToFloor sweeps receipts <= floor atomically and preserves newer/other-partition receipts" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(607);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rcpt_sweep_g2", .{});
    defer lsm.close();

    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try Receipts.putToBatch(testing.allocator, &wb, "acme", "c1", "m1", .{ .revision = 1, .generation = 1, .status = .ok, .result = .absent });
        try Receipts.putToBatch(testing.allocator, &wb, "acme", "c1", "m3", .{ .revision = 3, .generation = 1, .status = .ok, .result = .absent });
        try Receipts.putToBatch(testing.allocator, &wb, "acme", "c1", "m5", .{ .revision = 5, .generation = 1, .status = .ok, .result = .absent });
        try Receipts.putToBatch(testing.allocator, &wb, "acme", "c1", "m6", .{ .revision = 6, .generation = 1, .status = .ok, .result = .absent });
        try Receipts.putToBatch(testing.allocator, &wb, "beta", "c1", "b1", .{ .revision = 1, .generation = 1, .status = .ok, .result = .absent });
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try journal_mod.ChangeJournal.writeGcFloorToBatch(testing.allocator, &wb, "acme", 5);
        const swept = try Receipts.stageSweepUpToFloor(testing.allocator, &lsm, &wb, "acme", 5);
        try testing.expectEqual(@as(usize, 3), swept);
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // Swept receipts (<= 5) are physically deleted on disk
    try testing.expect((try Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m1", null)) == null);
    try testing.expect((try Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m3", null)) == null);
    try testing.expect((try Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m5", null)) == null);

    // Newer receipt (> 5) and other partition's receipt are preserved intact
    const live_acme = (try Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m6", null)).?;
    defer live_acme.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 6), live_acme.revision);

    const live_beta = (try Receipts.lookup(testing.allocator, &lsm, "beta", "c1", "b1", null)).?;
    defer live_beta.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), live_beta.revision);

    // checkIdempotencyOrExpired reflects deterministic post-sweep state
    const c_zero = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm, "acme", "c1", "m1", 0, null);
    defer c_zero.deinit(testing.allocator);
    try testing.expect(c_zero == .miss);

    const c_base = try Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm, "acme", "c1", "m5", 5, null);
    defer c_base.deinit(testing.allocator);
    try testing.expect(c_base == .expired);
}

test "Wave 7 H3: stageSweepUpToFloorBounded enforces count/byte limits with has_more and propagates corrupt receipt decode errors" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(7301);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rcpt_h3_bounded", .{});
    defer lsm.close();

    // Seed 7 expired receipts (rev 1..7) + 1 live receipt (rev 10)
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        for (1..8) |i| {
            var mbuf: [16]u8 = undefined;
            const mid = try std.fmt.bufPrint(&mbuf, "m{d:0>2}", .{i});
            try Receipts.putToBatch(testing.allocator, &wb, "acme", "c1", mid, .{
                .revision = i,
                .generation = 1,
                .status = .ok,
                .result = .absent,
            });
        }
        try Receipts.putToBatch(testing.allocator, &wb, "acme", "c1", "m99_live", .{
            .revision = 10,
            .generation = 1,
            .status = .ok,
            .result = .absent,
        });
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // 1. Count-bounded pass (max_receipts = 3): deletes 3, reports has_more = true
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const res = try Receipts.stageSweepUpToFloorBounded(testing.allocator, &lsm, &wb, "acme", 7, 3, 1024 * 1024);
        try testing.expectEqual(@as(usize, 3), res.deleted_count);
        try testing.expectEqual(@as(u64, 3), res.highest_swept_revision);
        try testing.expect(res.has_more);
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // 2. Byte-bounded pass (max_bytes = 40 -> fits 1 receipt entry ~25B, stops before 2nd ~50B): reports has_more = true
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const res = try Receipts.stageSweepUpToFloorBounded(testing.allocator, &lsm, &wb, "acme", 7, 100, 40);
        try testing.expectEqual(@as(usize, 1), res.deleted_count);
        try testing.expect(res.has_more);
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // 2b. Strict byte cap on first receipt (max_bytes smaller than single delete entry): returns error.RecordTooLarge!
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try testing.expectError(
            error.RecordTooLarge,
            Receipts.stageSweepUpToFloorBounded(testing.allocator, &lsm, &wb, "acme", 7, 100, 5),
        );
    }

    // 3. Final pass sweeps remaining 3 expired receipts and reports has_more = false while preserving rev=10
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const res = try Receipts.stageSweepUpToFloorBounded(testing.allocator, &lsm, &wb, "acme", 7, 10, 1024 * 1024);
        try testing.expectEqual(@as(usize, 3), res.deleted_count);
        try testing.expectEqual(@as(u64, 7), res.highest_swept_revision);
        try testing.expect(!res.has_more);
        _ = try lsm.applyWriteBatch(&wb, true);
    }
    const live = (try Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m99_live", null)).?;
    defer live.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 10), live.revision);

    // 4. Corrupt receipt payload MUST return error.CorruptReceipt instead of raw decode errors (UnexpectedEof / InvalidUtf8)!
    {
        const bad_key = try storage_codec.encodeReceiptKey(testing.allocator, "acme", "c1", "m_corrupt");
        defer testing.allocator.free(bad_key);
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try wb.put(bad_key, &.{ 0xDE, 0xAD, 0xBE }); // truncated/invalid receipt encoding
        _ = try lsm.applyWriteBatch(&wb, true);
    }
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try testing.expectError(
            error.CorruptReceipt,
            Receipts.stageSweepUpToFloorBounded(testing.allocator, &lsm, &wb, "acme", 10, 100, 1024 * 1024),
        );
    }

    // 5. Corrupt UTF-8 inside receipt payload MUST also map to error.CorruptReceipt (never raw error.InvalidUtf8)!
    {
        const bad_key = try storage_codec.encodeReceiptKey(testing.allocator, "acme", "c1", "m_corrupt");
        defer testing.allocator.free(bad_key);
        const raw_valid = try storage_codec.encodeReceiptValue(testing.allocator, .{
            .revision = 2,
            .generation = 1,
            .status = .ok,
            .result = .{ .string = "abc" },
        });
        defer testing.allocator.free(raw_valid);
        raw_valid[raw_valid.len - 1] = 0xFF; // corrupt UTF-8 byte in string payload
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try wb.put(bad_key, raw_valid);
        _ = try lsm.applyWriteBatch(&wb, true);
    }
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try testing.expectError(
            error.CorruptReceipt,
            Receipts.stageSweepUpToFloorBounded(testing.allocator, &lsm, &wb, "acme", 10, 100, 1024 * 1024),
        );
    }
}
