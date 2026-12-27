const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const journal_mod = @import("change_journal.zig");
const pe_mod = @import("partition_engine.zig");

const Path = model.Path;
const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const Snapshot = storage.Snapshot;
const ChangeJournal = journal_mod.ChangeJournal;
const PartitionEngine = pe_mod.PartitionEngine;

pub const tomb_gen_prefix: []const u8 = "tomb_gen:";

pub const GcConfig = struct {
    /// Minimum number of recent revisions to retain before advancing `gc_floor_revision`.
    retain_revisions: u64 = 100,
    /// Maximum total keys deleted/inspected across `0x03`, `0x04`, and `0x01` per sweep step.
    max_keys_per_sweep: usize = 256,
    /// Default TTL for leased MVCC snapshots before `sweepExpiredSnapshots` reclaims them.
    snapshot_ttl_ns: i64 = 300 * std.time.ns_per_s,
    /// Persist `(path -> max_generation)` watermark in `0x05` whenever a tombstone is swept.
    preserve_tombstone_watermarks: bool = true,
};

pub const GcSweepStats = struct {
    partition_id: []const u8,
    previous_gc_floor: u64,
    new_gc_floor: u64,
    journal_deleted: usize = 0,
    receipts_deleted: usize = 0,
    tombstones_deleted: usize = 0,
    snapshots_expired: usize = 0,
    keys_inspected: usize = 0,
    has_more: bool = false,
};

pub const SnapshotLease = struct {
    snap: Snapshot,
    partition_id: []u8,
    opened_ns: i64,
    expires_ns: i64,
    pinned_revision: u64,

    fn deinit(self: *SnapshotLease, allocator: Allocator) void {
        allocator.free(self.partition_id);
    }
};

const SweepPhase = enum {
    journal,
    receipts,
    tombstones,
};

const PartitionSweepCursor = struct {
    phase: SweepPhase = .journal,
    receipt_resume_key: ?[]u8 = null,
    record_resume_key: ?[]u8 = null,

    fn deinit(self: *PartitionSweepCursor, allocator: Allocator) void {
        if (self.receipt_resume_key) |k| allocator.free(k);
        if (self.record_resume_key) |k| allocator.free(k);
    }
};

/// Bounded garbage collector for `ChangeJournal` (`0x03`), `MutationReceipts` (`0x04`),
/// record tombstones (`0x01`), and expired MVCC snapshots.
/// Atomically advances `gc_floor_revision` in `0x05` and records `(path -> max_generation)`
/// tombstone watermarks so stale offline mutations never resurrect deleted records.
pub const GcManager = struct {
    allocator: Allocator,
    pe: *PartitionEngine,
    config: GcConfig,
    leases: std.ArrayList(SnapshotLease) = .empty,
    cursors: std.StringHashMapUnmanaged(PartitionSweepCursor) = .empty,

    pub fn init(allocator: Allocator, pe: *PartitionEngine, config: GcConfig) GcManager {
        return .{
            .allocator = allocator,
            .pe = pe,
            .config = config,
        };
    }

    pub fn deinit(self: *GcManager) void {
        for (self.leases.items) |*l| {
            self.pe.releaseSnapshot(l.snap);
            l.deinit(self.allocator);
        }
        self.leases.deinit(self.allocator);

        var it = self.cursors.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.cursors.deinit(self.allocator);
    }

    pub fn openLeasedSnapshot(
        self: *GcManager,
        partition_id: []const u8,
        ttl_ns_override: ?i64,
    ) anyerror!Snapshot {
        const snap = try self.pe.openSnapshot();
        errdefer self.pe.releaseSnapshot(snap);

        const now = self.pe.clock.nowNs();
        const ttl = ttl_ns_override orelse self.config.snapshot_ttl_ns;
        const pinned_rev = try self.pe.currentRevision(partition_id, snap.seq);

        const pid_dup = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(pid_dup);

        try self.leases.append(self.allocator, .{
            .snap = snap,
            .partition_id = pid_dup,
            .opened_ns = now,
            .expires_ns = now + ttl,
            .pinned_revision = pinned_rev,
        });
        return snap;
    }

    pub fn releaseLeasedSnapshot(self: *GcManager, snap: Snapshot) void {
        for (self.leases.items, 0..) |*l, i| {
            if (l.snap.id == snap.id) {
                self.pe.releaseSnapshot(l.snap);
                l.deinit(self.allocator);
                _ = self.leases.swapRemove(i);
                return;
            }
        }
        self.pe.releaseSnapshot(snap);
    }

    /// Releases any leased MVCC snapshots whose TTL has elapsed so they no longer pin GC/compaction.
    pub fn sweepExpiredSnapshots(self: *GcManager) usize {
        const now = self.pe.clock.nowNs();
        var expired: usize = 0;
        var i: usize = 0;
        while (i < self.leases.items.len) {
            if (now >= self.leases.items[i].expires_ns) {
                var lease = self.leases.swapRemove(i);
                self.pe.releaseSnapshot(lease.snap);
                lease.deinit(self.allocator);
                expired += 1;
            } else {
                i += 1;
            }
        }
        return expired;
    }

    /// Reads the persisted `(path -> max_generation)` watermark from `0x05` if preserved during tombstone GC.
    pub fn readTombstoneMaxGeneration(
        self: *const GcManager,
        partition_id: []const u8,
        path: Path,
        snapshot_seq: ?u64,
    ) anyerror!?u64 {
        const meta_name = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ tomb_gen_prefix, path.bytes });
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_name);
        defer self.allocator.free(key);
        const raw = (try self.pe.lsm.getWithAllocator(self.allocator, key, snapshot_seq)) orelse return null;
        defer self.allocator.free(raw);
        if (raw.len < 8) return null;
        return std.mem.readInt(u64, raw[0..8], .big);
    }

    /// Computes the safe target `gc_floor_revision` respecting `retain_revisions` and active MVCC snapshots.
    pub fn computeSafeTargetFloor(
        self: *const GcManager,
        partition_id: []const u8,
        explicit_target_floor: ?u64,
    ) anyerror!u64 {
        const cur_rev = try self.pe.currentRevision(partition_id, null);
        const retention_floor = if (explicit_target_floor) |tf|
            @min(tf, cur_rev)
        else if (cur_rev > self.config.retain_revisions)
            cur_rev - self.config.retain_revisions
        else
            0;

        var safe_floor = retention_floor;
        for (self.pe.lsm.mvcc.snapshots.items) |snap| {
            const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);
            if (snap_rev < safe_floor) {
                safe_floor = snap_rev;
            }
        }
        return safe_floor;
    }

    /// Runs a single bounded retention sweep step for `partition_id`.
    /// First expires stale leased snapshots, then sweeps up to `config.max_keys_per_sweep` keys across
    /// `ChangeJournal` (`0x03`), `MutationReceipts` (`0x04`), and record tombstones (`0x01`),
    /// and atomically updates `gc_floor_revision` and tombstone generation watermarks in `0x05`.
    pub fn sweepStep(
        self: *GcManager,
        partition_id: []const u8,
        explicit_target_floor: ?u64,
    ) anyerror!GcSweepStats {
        const snapshots_expired = self.sweepExpiredSnapshots();

        const prev_floor = try self.pe.gcFloorRevision(partition_id, null);
        const target_floor = @max(prev_floor, try self.computeSafeTargetFloor(partition_id, explicit_target_floor));

        var stats = GcSweepStats{
            .partition_id = partition_id,
            .previous_gc_floor = prev_floor,
            .new_gc_floor = target_floor,
            .snapshots_expired = snapshots_expired,
        };

        if (target_floor == 0 and prev_floor == 0) {
            return stats;
        }

        const budget = @max(@as(usize, 1), self.config.max_keys_per_sweep);
        var remaining: usize = budget;

        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        const cursor = try self.getOrCreateCursor(partition_id);
        var has_more = false;

        // 1. Sweep ChangeJournal (0x03) entries with revision <= target_floor
        if (cursor.phase == .journal) {
            if (remaining > 0) {
                const j_res = try self.sweepJournal(partition_id, target_floor, remaining, &wb);
                stats.journal_deleted = j_res.deleted;
                stats.keys_inspected += j_res.inspected;
                remaining -|= j_res.inspected;
                if (j_res.has_more) {
                    has_more = true;
                } else {
                    cursor.phase = .receipts;
                }
            } else {
                has_more = true;
            }
        }

        // 2. Sweep MutationReceipts (0x04) with receipt.revision < target_floor
        if (cursor.phase == .receipts) {
            if (remaining > 0) {
                const r_res = try self.sweepReceipts(partition_id, target_floor, remaining, cursor, &wb);
                stats.receipts_deleted = r_res.deleted;
                stats.keys_inspected += r_res.inspected;
                remaining -|= r_res.inspected;
                if (r_res.has_more) {
                    has_more = true;
                } else {
                    cursor.phase = .tombstones;
                }
            } else {
                has_more = true;
            }
        }

        // 3. Sweep Record tombstones (0x01) with rec.deleted and rec.revision < target_floor
        if (cursor.phase == .tombstones) {
            if (remaining > 0) {
                const t_res = try self.sweepTombstones(partition_id, target_floor, remaining, cursor, &wb);
                stats.tombstones_deleted = t_res.deleted;
                stats.keys_inspected += t_res.inspected;
                remaining -|= t_res.inspected;
                if (t_res.has_more) {
                    has_more = true;
                } else {
                    cursor.phase = .journal;
                }
            } else {
                has_more = true;
            }
        }

        if (target_floor > prev_floor) {
            try ChangeJournal.writeGcFloorToBatch(self.allocator, &wb, partition_id, target_floor);
        }

        if (wb.entries.items.len > 0) {
            _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
        }

        stats.has_more = has_more;
        return stats;
    }

    /// Runs bounded `sweepStep` repeatedly until all eligible keys up to `target_floor` are reclaimed.
    pub fn sweepAll(
        self: *GcManager,
        partition_id: []const u8,
        explicit_target_floor: ?u64,
    ) anyerror!GcSweepStats {
        var agg = GcSweepStats{
            .partition_id = partition_id,
            .previous_gc_floor = try self.pe.gcFloorRevision(partition_id, null),
            .new_gc_floor = 0,
        };
        var first = true;
        while (true) {
            const step = try self.sweepStep(partition_id, explicit_target_floor);
            if (first) {
                agg.previous_gc_floor = step.previous_gc_floor;
                first = false;
            }
            agg.new_gc_floor = step.new_gc_floor;
            agg.journal_deleted += step.journal_deleted;
            agg.receipts_deleted += step.receipts_deleted;
            agg.tombstones_deleted += step.tombstones_deleted;
            agg.snapshots_expired += step.snapshots_expired;
            agg.keys_inspected += step.keys_inspected;
            if (!step.has_more) break;
        }
        return agg;
    }

    const PhaseSweepResult = struct {
        deleted: usize = 0,
        inspected: usize = 0,
        has_more: bool = false,
    };

    fn sweepJournal(
        self: *GcManager,
        partition_id: []const u8,
        target_floor: u64,
        budget: usize,
        wb: *WriteBatch,
    ) anyerror!PhaseSweepResult {
        const start_key = try storage_codec.encodeChangeJournalKey(self.allocator, partition_id, 0, 0);
        defer self.allocator.free(start_key);

        const end_key = if (target_floor == std.math.maxInt(u64))
            try encodeFamilyPartitionEndKey(self.allocator, .change_journal, partition_id)
        else
            try storage_codec.encodeChangeJournalKey(self.allocator, partition_id, target_floor + 1, 0);
        defer self.allocator.free(end_key);

        var it = try self.pe.lsm.iterator(start_key, end_key, null);
        defer it.deinit();

        var res = PhaseSweepResult{};
        while (try it.next()) |kv| {
            if (res.inspected >= budget) {
                res.has_more = true;
                break;
            }
            res.inspected += 1;
            try wb.delete(kv.key);
            res.deleted += 1;
        }
        return res;
    }

    fn sweepReceipts(
        self: *GcManager,
        partition_id: []const u8,
        target_floor: u64,
        budget: usize,
        cursor: *PartitionSweepCursor,
        wb: *WriteBatch,
    ) anyerror!PhaseSweepResult {
        const part_start = try encodeFamilyPartitionStartKey(self.allocator, .receipt, partition_id);
        defer self.allocator.free(part_start);
        const end_key = try encodeFamilyPartitionEndKey(self.allocator, .receipt, partition_id);
        defer self.allocator.free(end_key);

        const seek_start = cursor.receipt_resume_key orelse part_start;

        var it = try self.pe.lsm.iterator(seek_start, end_key, null);
        defer it.deinit();

        var res = PhaseSweepResult{};
        var last_key: ?[]u8 = null;
        defer if (last_key) |k| self.allocator.free(k);

        while (try it.next()) |kv| {
            if (res.inspected >= budget) {
                res.has_more = true;
                break;
            }
            res.inspected += 1;

            if (last_key) |prev| self.allocator.free(prev);
            last_key = try appendZeroByte(self.allocator, kv.key);

            const rcpt = storage_codec.decodeReceiptValue(self.allocator, kv.value) catch continue;
            defer rcpt.deinit(self.allocator);

            if (rcpt.revision < target_floor) {
                try wb.delete(kv.key);
                res.deleted += 1;
            }
        }

        if (res.has_more) {
            if (cursor.receipt_resume_key) |old| self.allocator.free(old);
            cursor.receipt_resume_key = last_key;
            last_key = null;
        } else {
            if (cursor.receipt_resume_key) |old| {
                self.allocator.free(old);
                cursor.receipt_resume_key = null;
            }
        }
        return res;
    }

    fn sweepTombstones(
        self: *GcManager,
        partition_id: []const u8,
        target_floor: u64,
        budget: usize,
        cursor: *PartitionSweepCursor,
        wb: *WriteBatch,
    ) anyerror!PhaseSweepResult {
        const part_start = try encodeFamilyPartitionStartKey(self.allocator, .record, partition_id);
        defer self.allocator.free(part_start);
        const end_key = try encodeFamilyPartitionEndKey(self.allocator, .record, partition_id);
        defer self.allocator.free(end_key);

        const seek_start = cursor.record_resume_key orelse part_start;

        var it = try self.pe.lsm.iterator(seek_start, end_key, null);
        defer it.deinit();

        var res = PhaseSweepResult{};
        var last_key: ?[]u8 = null;
        defer if (last_key) |k| self.allocator.free(k);

        while (try it.next()) |kv| {
            if (res.inspected >= budget) {
                res.has_more = true;
                break;
            }
            res.inspected += 1;

            if (last_key) |prev| self.allocator.free(prev);
            last_key = try appendZeroByte(self.allocator, kv.key);

            const parsed = pe_mod.decodeRecordKey(self.allocator, kv.key) catch continue;
            defer {
                self.allocator.free(parsed.partition_id);
                parsed.path.deinit(self.allocator);
            }
            const rec = storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value) catch continue;
            defer rec.deinit(self.allocator);

            if (rec.deleted and rec.revision < target_floor) {
                if (self.config.preserve_tombstone_watermarks) {
                    const prev_wm = (try self.readTombstoneMaxGeneration(partition_id, parsed.path, null)) orelse 0;
                    const max_gen = @max(prev_wm, rec.generation);
                    const meta_name = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ tomb_gen_prefix, parsed.path.bytes });
                    defer self.allocator.free(meta_name);
                    const wm_key = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_name);
                    defer self.allocator.free(wm_key);
                    var buf: [8]u8 = undefined;
                    std.mem.writeInt(u64, &buf, max_gen, .big);
                    try wb.put(wm_key, &buf);
                }
                try wb.delete(kv.key);
                res.deleted += 1;
            }
        }

        if (res.has_more) {
            if (cursor.record_resume_key) |old| self.allocator.free(old);
            cursor.record_resume_key = last_key;
            last_key = null;
        } else {
            if (cursor.record_resume_key) |old| {
                self.allocator.free(old);
                cursor.record_resume_key = null;
            }
        }
        return res;
    }

    fn getOrCreateCursor(self: *GcManager, partition_id: []const u8) Allocator.Error!*PartitionSweepCursor {
        const gop = try self.cursors.getOrPut(self.allocator, partition_id);
        if (!gop.found_existing) {
            errdefer _ = self.cursors.remove(partition_id);
            gop.key_ptr.* = try self.allocator.dupe(u8, partition_id);
            gop.value_ptr.* = .{};
        }
        return gop.value_ptr;
    }
};

fn encodeFamilyPartitionStartKey(allocator: Allocator, family: storage_codec.KeyFamily, partition_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @intFromEnum(family));
    try storage_codec.encodeBytes(&buf, allocator, partition_id);
    return buf.toOwnedSlice(allocator);
}

fn encodeFamilyPartitionEndKey(allocator: Allocator, family: storage_codec.KeyFamily, partition_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @intFromEnum(family));
    try storage_codec.encodeBytesNoTerm(&buf, allocator, partition_id);
    try buf.appendSlice(allocator, &.{ 0x00, 0x01 });
    return buf.toOwnedSlice(allocator);
}

fn appendZeroByte(allocator: Allocator, key: []const u8) Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, key.len + 1);
    @memcpy(out[0..key.len], key);
    out[key.len] = 0x00;
    return out;
}

test "GcManager sweeps journal, receipts, tombstones, expired snapshots, and prevents silent resurrection" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(404);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "gc_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Rev 1: create alice
    const alice_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "Alice" } },
    });
    defer alice_doc.deinit(testing.allocator);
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

    // Rev 3..5: other writes
    for (3..6) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/users/u{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "m{d}", .{i});
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = alice_doc,
        }, null)).deinit(testing.allocator);
    }

    var gc = GcManager.init(testing.allocator, &pe, .{
        .retain_revisions = 1,
        .max_keys_per_sweep = 2,
        .snapshot_ttl_ns = 10 * std.time.ns_per_s,
    });
    defer gc.deinit();

    // Open a leased MVCC snapshot at rev=5 (Wait: open at rev=1? Let's test pinning at rev=5 -> no, pin BEFORE rev 4)
    // Open leased snapshot now (at rev=5), then write rev=6..7; while snapshot is alive, floor cannot pass 5!
    const snap = try gc.openLeasedSnapshot("acme", null);
    _ = snap;

    for (6..8) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/users/u{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "m{d}", .{i});
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = alice_doc,
        }, null)).deinit(testing.allocator);
    }

    const capped_step = try gc.sweepAll("acme", 6);
    try testing.expectEqual(@as(u64, 5), capped_step.new_gc_floor);
    try testing.expectEqual(@as(usize, 0), capped_step.snapshots_expired);
    try testing.expectEqual(@as(usize, 1), capped_step.tombstones_deleted);

    // Advance clock past TTL -> snapshot expires and floor advances to 6
    clock.advanceNs(11 * std.time.ns_per_s);
    const full_res = try gc.sweepAll("acme", 6);
    try testing.expectEqual(@as(usize, 1), full_res.snapshots_expired);
    try testing.expectEqual(@as(u64, 6), full_res.new_gc_floor);
    try testing.expect(full_res.journal_deleted >= 1);
    try testing.expect(full_res.receipts_deleted >= 1);
    try testing.expectEqual(@as(usize, 0), full_res.tombstones_deleted);

    // Tombstone generation watermark preserved in 0x05
    const wm = try gc.readTombstoneMaxGeneration("acme", try Path.parse("/orgs/acme/users/alice"), null);
    try testing.expectEqual(@as(?u64, 1), wm);

    // Stale offline mutation with base_revision=1 -> RECEIPT_EXPIRED
    const patch_obj = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "ZombieAlice" } },
    });
    defer patch_obj.deinit(testing.allocator);

    const stale_rev_res = try pe.mutate(.{
        .client_id = "offline-c",
        .mutation_id = "offline-m1",
        .base_revision = 1,
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_obj,
    }, null);
    defer stale_rev_res.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.receipt_expired, stale_rev_res.err);

    // Offline mutation with base_revision=0 and record_generation=1 matching swept tombstone -> RECORD_DELETED
    const stale_gen_res = try pe.mutate(.{
        .client_id = "offline-c",
        .mutation_id = "offline-m2",
        .base_revision = 0,
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_obj,
    }, null);
    defer stale_gen_res.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.record_deleted, stale_gen_res.err);

    // Blind offline patch without generation -> RECORD_DELETED (never resurrects)
    const blind_patch_res = try pe.mutate(.{
        .client_id = "offline-c",
        .mutation_id = "offline-m3",
        .base_revision = 0,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_obj,
    }, null);
    defer blind_patch_res.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.record_deleted, blind_patch_res.err);

    // Alice still absent
    const alice_val = try pe.get(try Path.parse("/orgs/acme/users/alice"), null, null);
    defer alice_val.deinit(testing.allocator);
    try testing.expectEqual(model.Value.absent, alice_val);

    // Recreating alice advances generation monotonically past tomb_gen (1 -> 2)
    const recreate_res = try pe.mutate(.{
        .client_id = "c2",
        .mutation_id = "recreate-alice",
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = alice_doc,
    }, null);
    defer recreate_res.deinit(testing.allocator);
    try testing.expect(recreate_res == .ok);
    try testing.expectEqual(@as(u64, 2), recreate_res.ok.generation);
}
