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
    retain_revisions: u64 = 10_000,
    /// Optional time-based minimum retention window in nanoseconds (`0` = disabled).
    /// When `> 0`, no revision committed younger than `now_ns - retention_ns` is pruned.
    retention_ns: u64 = 0,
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
    dropped_index_keys_deleted: usize = 0,
    dropped_indexes_removed: usize = 0,
    snapshots_expired: usize = 0,
    keys_inspected: usize = 0,
    has_more: bool = false,
};

pub const DroppedIndexSweepStats = struct {
    keys_deleted: usize = 0,
    indexes_removed: usize = 0,
    has_more: bool = false,
};

/// Production GC cycle summary ready for `ServerRuntime` background GC logging & metrics.
pub const GcCycleStats = struct {
    partition_id: []const u8 = "",
    previous_gc_floor: u64 = 0,
    new_gc_floor: u64 = 0,
    journal_deleted: usize = 0,
    receipts_deleted: usize = 0,
    tombstones_deleted: usize = 0,
    dropped_index_keys_deleted: usize = 0,
    dropped_indexes_removed: usize = 0,
    snapshots_expired: usize = 0,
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
    dropping_index_id: ?u32 = null,
    dropping_resume_key: ?[]u8 = null,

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

        if (self.dropping_resume_key) |k| {
            self.allocator.free(k);
            self.dropping_resume_key = null;
        }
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

    /// Computes the highest revision strictly older than `now_ns - config.retention_ns` using
    /// persisted `rev_ts:` commit timestamps in `0x05`. Returns `currentRevision` when `retention_ns == 0`.
    pub fn computeTimeBasedFloor(
        self: *const GcManager,
        partition_id: []const u8,
    ) anyerror!u64 {
        const cur_rev = try self.pe.currentRevision(partition_id, null);
        if (self.config.retention_ns == 0 or cur_rev == 0) return cur_rev;

        const now_ns = self.pe.clock.nowNs();
        const ret_i64: i64 = @intCast(@min(self.config.retention_ns, @as(u64, std.math.maxInt(i64))));
        const cutoff_ns: i64 = now_ns -| ret_i64;

        const start_key = try encodeMetaPrefixBound(self.allocator, partition_id, PartitionEngine.rev_ts_meta_prefix);
        defer self.allocator.free(start_key);
        const end_key = try encodeMetaPrefixBound(self.allocator, partition_id, PartitionEngine.rev_ts_meta_end);
        defer self.allocator.free(end_key);

        var it = try self.pe.lsm.iterator(start_key, end_key, null);
        defer it.deinit();

        var max_eligible: u64 = 0;
        while (try it.next()) |kv| {
            if (kv.value.len < 8) continue;
            const rev = decodeRevTsKeyRevision(self.allocator, kv.key) catch continue;
            const ts_ns = std.mem.readInt(i64, kv.value[0..8], .big);
            if (ts_ns < cutoff_ns) {
                if (rev > max_eligible) max_eligible = rev;
            } else {
                // Encountered a revision younger than `retention_ns`: never prune this or newer revisions!
                break;
            }
        }
        return @min(max_eligible, cur_rev);
    }

    /// Computes the safe target `gc_floor_revision` respecting `retain_revisions`,
    /// optional `retention_ns`, and active MVCC snapshots.
    pub fn computeSafeTargetFloor(
        self: *const GcManager,
        partition_id: []const u8,
        explicit_target_floor: ?u64,
    ) anyerror!u64 {
        const cur_rev = try self.pe.currentRevision(partition_id, null);
        var safe_floor = if (explicit_target_floor) |tf|
            @min(tf, cur_rev)
        else if (cur_rev > self.config.retain_revisions)
            cur_rev - self.config.retain_revisions
        else
            0;

        if (explicit_target_floor == null and self.config.retention_ns > 0) {
            const time_floor = try self.computeTimeBasedFloor(partition_id);
            if (time_floor < safe_floor) {
                safe_floor = time_floor;
            }
        }

        for (self.pe.lsm.mvcc.snapshots.items) |snap| {
            const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);
            if (snap_rev < safe_floor) {
                safe_floor = snap_rev;
            }
        }
        return safe_floor;
    }

    /// Runs a single bounded physical reclamation sweep strictly bounded by the already-replicated
    /// `gc_floor_revision` in `0x05` (used by Raft replicas after `RaftCommand.advance_gc_floor`).
    /// Never advances `gc_floor_revision` locally and NEVER deletes `0x04` physical receipts
    /// (`skip_receipts = true`): in Raft mode, receipts are reclaimed exclusively and
    /// deterministically through the Raft log inside `RaftNode.applyDecodedCommand(.advance_gc_floor)`
    /// so asymmetric local GC timing across replicas can never diverge `base_revision == 0` retries.
    pub fn sweepUpToReplicatedFloor(
        self: *GcManager,
        partition_id: []const u8,
    ) anyerror!GcSweepStats {
        const snapshots_expired = self.sweepExpiredSnapshots();
        const replicated_floor = try self.pe.gcFloorRevision(partition_id, null);
        var safe_sweep_floor = replicated_floor;
        for (self.pe.lsm.mvcc.snapshots.items) |snap| {
            const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);
            if (snap_rev < safe_sweep_floor) {
                safe_sweep_floor = snap_rev;
            }
        }
        return self.sweepPhysicalStep(partition_id, replicated_floor, safe_sweep_floor, false, snapshots_expired, true);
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
        return self.sweepPhysicalStep(partition_id, prev_floor, target_floor, true, snapshots_expired, false);
    }

    fn sweepPhysicalStep(
        self: *GcManager,
        partition_id: []const u8,
        prev_floor: u64,
        target_floor: u64,
        persist_new_floor: bool,
        snapshots_expired: usize,
        skip_receipts: bool,
    ) anyerror!GcSweepStats {
        var stats = GcSweepStats{
            .partition_id = partition_id,
            .previous_gc_floor = prev_floor,
            .new_gc_floor = if (persist_new_floor) target_floor else prev_floor,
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
                    cursor.phase = if (skip_receipts) .tombstones else .receipts;
                }
            } else {
                has_more = true;
            }
        }

        // 2. Sweep MutationReceipts (0x04) with receipt.revision <= target_floor
        // (Skipped when `skip_receipts == true` in Raft mode so replicas never delete 0x04 locally!)
        if (cursor.phase == .receipts) {
            if (skip_receipts) {
                cursor.phase = .tombstones;
            } else if (remaining > 0) {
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

        if (persist_new_floor and target_floor > prev_floor) {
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

    /// Purges stale `0x02` secondary index entries for indexes in `.dropping` state in bounded batches.
    /// Once all `0x02` entries for a `.dropping` index are deleted across all partitions, atomically
    /// deletes its persisted `IndexDef` catalog entry from `0x05` and removes it from `IndexManager`.
    pub fn collectDroppedIndexes(
        self: *GcManager,
        max_keys_override: ?usize,
    ) anyerror!DroppedIndexSweepStats {
        var stats = DroppedIndexSweepStats{};
        const budget = @max(@as(usize, 1), max_keys_override orelse self.config.max_keys_per_sweep);
        var remaining: usize = budget;

        while (remaining > 0) {
            const target_id = self.selectDroppingIndexId() orelse break;

            const start_default = [_]u8{@backingInt(storage_codec.KeyFamily.index)};
            const end_key = [_]u8{@backingInt(storage_codec.KeyFamily.index) + 1};
            const seek_start: []const u8 = self.dropping_resume_key orelse &start_default;

            var wb = WriteBatch.init(self.allocator);
            defer wb.deinit();

            var next_resume: ?[]u8 = null;
            defer if (next_resume) |k| self.allocator.free(k);
            var hit_budget = false;
            var deleted_here: usize = 0;

            {
                var it = try self.pe.lsm.iterator(seek_start, &end_key, null);
                defer it.deinit();

                while (try it.next()) |kv| {
                    const key_idx_id = extractIndexIdFromKey(kv.key) orelse continue;
                    if (key_idx_id != target_id) continue;

                    if (deleted_here >= remaining) {
                        next_resume = try self.allocator.dupe(u8, kv.key);
                        hit_budget = true;
                        break;
                    }
                    try wb.delete(kv.key);
                    deleted_here += 1;
                }
            }

            if (hit_budget) {
                if (wb.entries.items.len > 0) {
                    _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                }
                if (self.dropping_resume_key) |old| self.allocator.free(old);
                self.dropping_resume_key = next_resume;
                next_resume = null;
                stats.keys_deleted += deleted_here;
                stats.has_more = true;
                break;
            }

            // Reached EOF of 0x02 for `target_id`: delete persisted catalog definition and remove from IndexManager!
            try self.pe.index_mgr.stageDeleteIndexDef(&wb, target_id);
            if (wb.entries.items.len > 0) {
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
            }
            _ = self.pe.index_mgr.removeIndex(target_id);

            self.dropping_index_id = null;
            if (self.dropping_resume_key) |old| {
                self.allocator.free(old);
                self.dropping_resume_key = null;
            }

            stats.keys_deleted += deleted_here;
            stats.indexes_removed += 1;
            remaining -|= deleted_here;

            if (self.findAnyDroppingIndexId() != null and remaining == 0) {
                stats.has_more = true;
                break;
            }
        }

        if (!stats.has_more and self.findAnyDroppingIndexId() != null) {
            stats.has_more = true;
        }
        return stats;
    }

    /// Executes one bounded production GC cycle for `partition_id`:
    /// 1) Sweeps expired MVCC snapshots, `ChangeJournal` (`0x03`), `MutationReceipts` (`0x04`),
    ///    and tombstones (`0x01`), advancing `gc_floor_revision`.
    /// 2) Purges stale `0x02` entries for indexes in `.dropping` state and cleans up completed drops.
    pub fn runCycle(
        self: *GcManager,
        partition_id: []const u8,
        explicit_target_floor: ?u64,
    ) anyerror!GcCycleStats {
        const s = try self.sweepStep(partition_id, explicit_target_floor);
        const d = try self.collectDroppedIndexes(null);
        return .{
            .partition_id = partition_id,
            .previous_gc_floor = s.previous_gc_floor,
            .new_gc_floor = s.new_gc_floor,
            .journal_deleted = s.journal_deleted,
            .receipts_deleted = s.receipts_deleted,
            .tombstones_deleted = s.tombstones_deleted,
            .dropped_index_keys_deleted = d.keys_deleted,
            .dropped_indexes_removed = d.indexes_removed,
            .snapshots_expired = s.snapshots_expired,
            .has_more = s.has_more or d.has_more,
        };
    }

    /// Runs one bounded GC cycle across a list of partitions + dropped-index cleanup, returning aggregated stats.
    pub fn runCycleAllPartitions(
        self: *GcManager,
        partition_ids: []const []const u8,
    ) anyerror!GcCycleStats {
        var agg = GcCycleStats{};
        for (partition_ids) |pid| {
            const s = try self.sweepStep(pid, null);
            agg.journal_deleted += s.journal_deleted;
            agg.receipts_deleted += s.receipts_deleted;
            agg.tombstones_deleted += s.tombstones_deleted;
            agg.snapshots_expired += s.snapshots_expired;
            agg.new_gc_floor = @max(agg.new_gc_floor, s.new_gc_floor);
            if (s.has_more) agg.has_more = true;
        }
        const d = try self.collectDroppedIndexes(null);
        agg.dropped_index_keys_deleted += d.keys_deleted;
        agg.dropped_indexes_removed += d.indexes_removed;
        if (d.has_more) agg.has_more = true;
        return agg;
    }

    fn findAnyDroppingIndexId(self: *const GcManager) ?u32 {
        for (self.pe.index_mgr.indexes.items) |idx| {
            if (idx.state == .dropping) return idx.id;
        }
        return null;
    }

    fn selectDroppingIndexId(self: *GcManager) ?u32 {
        if (self.dropping_index_id) |cur_id| {
            if (self.pe.index_mgr.getIndex(cur_id)) |def| {
                if (def.state == .dropping) return cur_id;
            }
            self.dropping_index_id = null;
            if (self.dropping_resume_key) |old| {
                self.allocator.free(old);
                self.dropping_resume_key = null;
            }
        }
        const next_id = self.findAnyDroppingIndexId() orelse return null;
        self.dropping_index_id = next_id;
        return next_id;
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
            if (kv.key.len >= 12) {
                const ord = std.mem.readInt(u32, kv.key[kv.key.len - 4 ..][0..4], .big);
                if (ord == 0) {
                    const rev = std.mem.readInt(u64, kv.key[kv.key.len - 12 ..][0..8], .big);
                    const ts_key = try PartitionEngine.encodeRevTsMetaKey(self.allocator, partition_id, rev);
                    defer self.allocator.free(ts_key);
                    try wb.delete(ts_key);
                }
            }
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

            const rcpt = storage_codec.decodeReceiptValue(self.allocator, kv.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptReceipt,
            };
            defer rcpt.deinit(self.allocator);

            if (rcpt.revision <= target_floor) {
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

fn encodeMetaPrefixBound(allocator: Allocator, partition_id: []const u8, meta_prefix: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
    try storage_codec.encodeBytes(&buf, allocator, partition_id);
    try storage_codec.encodeBytesNoTerm(&buf, allocator, meta_prefix);
    return buf.toOwnedSlice(allocator);
}

fn decodeRevTsKeyRevision(allocator: Allocator, key: []const u8) !u64 {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.meta)) return error.InvalidEncoding;
    var pos: usize = 1;
    const pid = try storage_codec.decodeBytes(key, &pos, allocator);
    allocator.free(pid);
    const meta = try storage_codec.decodeBytes(key, &pos, allocator);
    defer allocator.free(meta);
    const pfx = PartitionEngine.rev_ts_meta_prefix;
    if (meta.len != pfx.len + 8 or !std.mem.startsWith(u8, meta, pfx)) return error.InvalidEncoding;
    return std.mem.readInt(u64, meta[pfx.len..][0..8], .big);
}

fn encodeFamilyPartitionStartKey(allocator: Allocator, family: storage_codec.KeyFamily, partition_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(family));
    try storage_codec.encodeBytes(&buf, allocator, partition_id);
    return buf.toOwnedSlice(allocator);
}

fn encodeFamilyPartitionEndKey(allocator: Allocator, family: storage_codec.KeyFamily, partition_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(family));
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

/// Zero-allocation extraction of `index_id` (u32 BE) from an encoded `0x02` secondary index key:
/// `0x02 | enc_bytes(partition_id) | enc_u32_be(index_id) | ...`
fn extractIndexIdFromKey(key: []const u8) ?u32 {
    if (key.len < 7 or key[0] != @backingInt(storage_codec.KeyFamily.index)) return null;
    var pos: usize = 1;
    while (pos < key.len) {
        if (key[pos] == 0x00) {
            if (pos + 1 >= key.len) return null;
            const next = key[pos + 1];
            pos += 2;
            if (next == 0x00) {
                if (pos + 4 > key.len) return null;
                return std.mem.readInt(u32, key[pos..][0..4], .big);
            } else if (next == 0xFF) {
                continue;
            } else {
                return null;
            }
        } else {
            pos += 1;
        }
    }
    return null;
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

test "GcManager runCycle purges dropped-index 0x02 keys in bounded batches, deletes persisted IndexDef, and reports GcCycleStats" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(405);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "gc_drop_idx_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const drop_def = model.IndexDef{
        .id = 10,
        .name = "posts_likes_drop",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .desc }},
        .state = .ready,
    };
    const keep_def = model.IndexDef{
        .id = 20,
        .name = "posts_status_keep",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    };
    try pe.index_mgr.addIndex(drop_def);
    _ = try pe.index_mgr.persistIndexDef(&lsm, drop_def, true);
    try pe.index_mgr.addIndex(keep_def);
    _ = try pe.index_mgr.persistIndexDef(&lsm, keep_def, true);

    // Seed 7 posts across two partitions ("acme" and "beta") -> 7 entries in index 10 and 7 in index 20
    for (0..7) |i| {
        const org = if (i < 4) "acme" else "beta";
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/{s}/posts/p{d}", .{ org, i });
        const mstr = try std.fmt.bufPrint(&mbuf, "seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "likes", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "status", .value = .{ .string = "live" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    // Mark index 10 as `.dropping` (stale 0x02 keys remain on disk until GC sweeps them)
    try pe.index_mgr.setIndexState(10, .dropping);
    _ = try pe.index_mgr.persistIndexDef(&lsm, pe.index_mgr.getIndex(10).?, true);

    var gc = GcManager.init(testing.allocator, &pe, .{
        .retain_revisions = 1,
        .max_keys_per_sweep = 3, // force multiple bounded batches for 7 dropped-index keys
    });
    defer gc.deinit();

    // First cycle deletes at most 3 keys of dropped index 10 and reports has_more = true
    const c1 = try gc.runCycle("acme", 2);
    try testing.expectEqual(@as(usize, 3), c1.dropped_index_keys_deleted);
    try testing.expectEqual(@as(usize, 0), c1.dropped_indexes_removed);
    try testing.expect(c1.has_more);
    try testing.expect(pe.index_mgr.getIndex(10) != null); // still dropping until fully purged

    // Keep running cycles until all dropped index keys and catalog entry are cleaned up
    var total_dropped_keys = c1.dropped_index_keys_deleted;
    var total_removed = c1.dropped_indexes_removed;
    var guard: usize = 0;
    while (guard < 20) : (guard += 1) {
        const cn = try gc.runCycle("acme", 2);
        total_dropped_keys += cn.dropped_index_keys_deleted;
        total_removed += cn.dropped_indexes_removed;
        if (!cn.has_more) break;
    }

    try testing.expectEqual(@as(usize, 7), total_dropped_keys);
    try testing.expectEqual(@as(usize, 1), total_removed);
    try testing.expect(pe.index_mgr.getIndex(10) == null);
    try testing.expect(pe.index_mgr.getIndex(20) != null);

    // Verify 0 keys remain for index 10 in 0x02, while all 7 keys for live index 20 remain intact!
    const idx_start = [_]u8{@backingInt(storage_codec.KeyFamily.index)};
    const idx_end = [_]u8{@backingInt(storage_codec.KeyFamily.index) + 1};
    const remaining_idx_kvs = try lsm.scan(&idx_start, &idx_end, null, testing.allocator);
    defer storage.freeScanResults(testing.allocator, remaining_idx_kvs);
    try testing.expectEqual(@as(usize, 7), remaining_idx_kvs.len);
    for (remaining_idx_kvs) |kv| {
        try testing.expectEqual(@as(?u32, 20), extractIndexIdFromKey(kv.key));
    }

    // Verify persisted IndexDef for 10 was also deleted from 0x05 __catalog__!
    var reloaded_mgr = @import("index_manager.zig").IndexManager.init(testing.allocator);
    defer reloaded_mgr.deinit();
    try reloaded_mgr.loadPersistedIndexes(&lsm, null);
    try testing.expect(reloaded_mgr.getIndex(10) == null);
    try testing.expect(reloaded_mgr.getIndex(20) != null);
}

test "Wave 4A C2: time-based retention_ns protects young revisions and sweepUpToReplicatedFloor respects replicated floor" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    // Verify safe production defaults
    const default_cfg = GcConfig{};
    try testing.expectEqual(@as(u64, 10_000), default_cfg.retain_revisions);
    try testing.expectEqual(@as(u64, 0), default_cfg.retention_ns);

    var rng = io_mod.Rng.init(4002);
    var clock = io_mod.SimClock.init(1_000 * std.time.ns_per_s);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "gc_c2_time", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 1 } },
    });
    defer doc.deinit(testing.allocator);

    // Rev 1 & 2 at t = 1000s
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = doc }, null)).deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = doc }, null)).deinit(testing.allocator);

    // Advance clock by 120s -> Rev 3 & 4 at t = 1120s
    clock.advanceNs(120 * std.time.ns_per_s);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m3", .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = doc }, null)).deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m4", .op = .set, .path = try Path.parse("/orgs/acme/posts/p4"), .payload = doc }, null)).deinit(testing.allocator);

    // Now at t = 1130s: retention_ns = 60s -> cutoff = 1070s.
    // Rev 1 & 2 (1000s < 1070s) are eligible; Rev 3 & 4 (1120s >= 1070s) MUST be retained!
    clock.advanceNs(10 * std.time.ns_per_s);
    var gc = GcManager.init(testing.allocator, &pe, .{
        .retain_revisions = 1,
        .retention_ns = 60 * std.time.ns_per_s,
        .max_keys_per_sweep = 64,
    });
    defer gc.deinit();

    try testing.expectEqual(@as(u64, 2), try gc.computeTimeBasedFloor("acme"));
    try testing.expectEqual(@as(u64, 2), try gc.computeSafeTargetFloor("acme", null));

    const stats1 = try gc.sweepAll("acme", null);
    try testing.expectEqual(@as(u64, 2), stats1.new_gc_floor);
    try testing.expectEqual(@as(usize, 2), stats1.journal_deleted);

    // Revs 3 & 4 are still readable from ChangeJournal
    const retained = try ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 2, null);
    defer ChangeJournal.freeEvents(testing.allocator, retained);
    try testing.expectEqual(@as(usize, 2), retained.len);
    try testing.expectEqual(@as(u64, 3), retained[0].revision);
    try testing.expectEqual(@as(u64, 4), retained[1].revision);

    // Advance clock another 60s (t = 1190s, cutoff = 1130s): all 4 revs are now old,
    // so retain_revisions = 1 caps target floor at 4 - 1 = 3!
    clock.advanceNs(60 * std.time.ns_per_s);
    try testing.expectEqual(@as(u64, 4), try gc.computeTimeBasedFloor("acme"));
    try testing.expectEqual(@as(u64, 3), try gc.computeSafeTargetFloor("acme", null));

    // sweepUpToReplicatedFloor sweeps journal & tombstones up to persisted gc_floor (3)
    // without modifying floor and NEVER deletes 0x04 receipts locally (J1).
    try pe.advanceGcFloor("acme", 3);
    const rep_stats = try gc.sweepUpToReplicatedFloor("acme");
    try testing.expectEqual(@as(u64, 3), rep_stats.new_gc_floor);
    try testing.expectEqual(@as(u64, 3), try pe.gcFloorRevision("acme", null));
    try testing.expectEqual(@as(usize, 0), rep_stats.receipts_deleted);
    const receipts_mod = @import("receipts.zig");
    const retained_m3 = (try receipts_mod.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m3", null)).?;
    defer retained_m3.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 3), retained_m3.revision);
}

test "Wave 8 I1: GcManager.sweepReceipts propagates error.CorruptReceipt on corrupt receipt payload" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(8101);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "gc_i1_corrupt", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 1 } },
    });
    defer doc.deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = doc }, null)).deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = doc }, null)).deinit(testing.allocator);

    // Corrupt a receipt entry on disk
    const bad_key = try storage_codec.encodeReceiptKey(testing.allocator, "acme", "c1", "m_corrupt");
    defer testing.allocator.free(bad_key);
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try wb.put(bad_key, &.{ 0xBA, 0xAD });
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    var gc = GcManager.init(testing.allocator, &pe, .{ .retain_revisions = 1, .max_keys_per_sweep = 64 });
    defer gc.deinit();
    try testing.expectError(error.CorruptReceipt, gc.sweepAll("acme", 1));
}
