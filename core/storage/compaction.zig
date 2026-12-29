const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");
const mem_mod = @import("memtable.zig");
const sst_mod = @import("sstable.zig");
const man_mod = @import("manifest.zig");
const seg_mod = @import("segment_store.zig");
const mvcc_mod = @import("mvcc.zig");
const bloom_mod = @import("bloom.zig");
const block_cache_mod = @import("block_cache.zig");

const Clock = io_mod.Clock;
const StorageIO = io_mod.StorageIO;
const InternalEntry = mem_mod.InternalEntry;
const RangeTombstone = mem_mod.RangeTombstone;
const SstableBuilder = sst_mod.SstableBuilder;
const SstableReader = sst_mod.SstableReader;
const SstableError = sst_mod.SstableError;
const Manifest = man_mod.Manifest;
const SstableMeta = man_mod.SstableMeta;
const SegmentStore = seg_mod.SegmentStore;
const SnapshotRegistry = mvcc_mod.SnapshotRegistry;
const BlockCache = block_cache_mod.BlockCache;
const SyncRwLock = block_cache_mod.SyncRwLock;
const SyncMutex = block_cache_mod.SyncMutex;

pub const CompactionLocks = struct {
    rwlock: *SyncRwLock,
    mvcc_mutex: *SyncMutex,
    manifest_renamed_out: ?*bool = null,
};

pub const CompactionConfig = struct {
    l0_compaction_trigger: usize = 4,
    l0_stall_count: usize = 12,
    l1_max_bytes: u64 = 16 * 1024 * 1024,
    level_size_multiplier: u64 = 10,
    sstable_target_file_bytes: u64 = 4 * 1024 * 1024,
    sstable_block_bytes: usize = sst_mod.default_block_bytes,
    bloom_bits_per_key: u8 = bloom_mod.default_bits_per_key,
    pending_compaction_bytes_limit: u64 = 64 * 1024 * 1024,
    compaction_bytes_per_sec: u64 = 0, // 0 = unthrottled
};

pub const CompactionStepStatus = enum {
    idle,
    compacted,
    throttled,
};

pub const CompactionStepOutcome = struct {
    status: CompactionStepStatus,
    bytes_read: u64 = 0,
    bytes_written: u64 = 0,
    input_files: usize = 0,
    output_files: usize = 0,
};

pub const CompactionThrottler = struct {
    last_ns: ?i64 = null,
    budget_bytes: i64 = 0,

    pub fn allowStep(self: *CompactionThrottler, clock: Clock, bytes_per_sec: u64, target_file_bytes: u64) bool {
        if (bytes_per_sec == 0) return true;
        const now = clock.nowNs();
        if (self.last_ns) |prev| {
            const elapsed_ns = @max(now - prev, 0);
            const added: i64 = @intCast((@as(u128, @intCast(elapsed_ns)) * bytes_per_sec) / 1_000_000_000);
            const max_burst: i64 = @intCast(@max(bytes_per_sec, target_file_bytes));
            self.budget_bytes = @min(max_burst, self.budget_bytes + added);
        } else {
            self.budget_bytes = @intCast(@max(bytes_per_sec, target_file_bytes));
        }
        self.last_ns = now;
        return self.budget_bytes > 0;
    }

    pub fn recordBytes(self: *CompactionThrottler, bytes_written: u64) void {
        self.budget_bytes -|= @intCast(@min(bytes_written, std.math.maxInt(i64)));
    }
};

pub fn estimatePendingCompactionBytes(manifest: *const Manifest, config: CompactionConfig) u64 {
    var pending: u64 = 0;
    if (manifest.levels[0].items.len >= config.l0_compaction_trigger) {
        pending += manifest.totalBytesAtLevel(0);
    }
    var target = config.l1_max_bytes;
    var lvl: usize = 1;
    while (lvl + 1 < man_mod.max_levels) : (lvl += 1) {
        const lvl_bytes = manifest.totalBytesAtLevel(lvl);
        if (lvl_bytes > target) {
            pending += lvl_bytes - target;
        }
        target *|= config.level_size_multiplier;
    }
    return pending;
}

pub fn isWriteStalled(manifest: *const Manifest, config: CompactionConfig) bool {
    if (manifest.levels[0].items.len >= config.l0_stall_count) return true;
    if (estimatePendingCompactionBytes(manifest, config) >= config.pending_compaction_bytes_limit) return true;
    return false;
}

const CompactionInputIter = struct {
    reader: *const SstableReader,
    iter: SstableReader.Iterator,
    rank: usize,
    current: ?InternalEntry = null,

    fn advance(self: *CompactionInputIter) SstableError!void {
        self.current = try self.iter.next();
    }

    fn deinit(self: *CompactionInputIter) void {
        self.iter.deinit();
    }
};

const OwnedRt = struct {
    start_key: []u8,
    end_key: []u8,
    seq: u64,

    fn deinit(self: OwnedRt, allocator: Allocator) void {
        allocator.free(self.start_key);
        allocator.free(self.end_key);
    }

    fn asRangeTombstone(self: OwnedRt) RangeTombstone {
        return .{
            .start_key = self.start_key,
            .end_key = self.end_key,
            .seq = self.seq,
        };
    }
};

/// Performs a single leveled compaction step (`L0 -> L1` or `Li -> L(i+1)`).
/// Cleans up obsolete MVCC versions, point tombstones, and RangeTombstones at eligible/bottommost levels.
pub fn runCompactionStep(
    allocator: Allocator,
    io: StorageIO,
    clock: Clock,
    store: *const SegmentStore,
    manifest: *Manifest,
    readers: *std.AutoHashMapUnmanaged(u64, *SstableReader),
    mvcc: *const SnapshotRegistry,
    current_seq: u64,
    config: CompactionConfig,
    throttler: *CompactionThrottler,
) anyerror!CompactionStepOutcome {
    return runCompactionStepWithContext(
        allocator,
        io,
        clock,
        store,
        manifest,
        readers,
        mvcc,
        current_seq,
        config,
        throttler,
        null,
        null,
    );
}

/// Concurrent-safe leveled compaction step with optional global `BlockCache` invalidation
/// and fine-grained `CompactionLocks` (so heavy merge & SSTable I/O runs completely outside `rwlock`).
pub fn runCompactionStepWithContext(
    allocator: Allocator,
    io: StorageIO,
    clock: Clock,
    store: *const SegmentStore,
    manifest: *Manifest,
    readers: *std.AutoHashMapUnmanaged(u64, *SstableReader),
    mvcc: *const SnapshotRegistry,
    current_seq: u64,
    config: CompactionConfig,
    throttler: *CompactionThrottler,
    block_cache: ?*BlockCache,
    locks: ?CompactionLocks,
) anyerror!CompactionStepOutcome {
    if (!throttler.allowStep(clock, config.compaction_bytes_per_sec, config.sstable_target_file_bytes)) {
        return .{ .status = .throttled };
    }

    // 1. Choose source level & input SSTables + retain input readers under shared read lock
    var src_level: usize = 0;
    var dst_level: u8 = 1;
    var src_ids: std.ArrayList(u64) = .empty;
    defer src_ids.deinit(allocator);
    var dst_ids: std.ArrayList(u64) = .empty;
    defer dst_ids.deinit(allocator);

    var retained_inputs: std.ArrayList(*SstableReader) = .empty;
    defer {
        for (retained_inputs.items) |r| r.release();
        retained_inputs.deinit(allocator);
    }

    var is_bottommost = true;
    var oldest_snap: u64 = current_seq;

    {
        if (locks) |lk| lk.rwlock.lockShared();
        defer if (locks) |lk| lk.rwlock.unlockShared();

        var range_min: []const u8 = &.{};
        var range_max: []const u8 = &.{};
        var range_unbounded = false;

        if (manifest.levels[0].items.len >= config.l0_compaction_trigger) {
            src_level = 0;
            for (manifest.levels[0].items) |m| {
                try src_ids.append(allocator, m.id);
                updateCombinedRange(m, &range_min, &range_max, &range_unbounded);
            }
        } else {
            var found = false;
            var target = config.l1_max_bytes;
            var lvl: usize = 1;
            while (lvl + 1 < man_mod.max_levels) : (lvl += 1) {
                if (manifest.totalBytesAtLevel(lvl) > target and manifest.levels[lvl].items.len > 0) {
                    src_level = lvl;
                    const m = manifest.levels[lvl].items[0];
                    try src_ids.append(allocator, m.id);
                    updateCombinedRange(m, &range_min, &range_max, &range_unbounded);
                    found = true;
                    break;
                }
                target *|= config.level_size_multiplier;
            }
            if (!found) return .{ .status = .idle };
        }

        dst_level = @intCast(src_level + 1);

        // Find overlapping SSTables in dst_level
        for (manifest.levels[dst_level].items) |m| {
            if (m.overlapsRange(range_min, range_max, range_unbounded)) {
                try dst_ids.append(allocator, m.id);
            }
        }

        // Check if dst_level is bottommost for the combined input key range
        var full_min = range_min;
        var full_max = range_max;
        var full_unbounded = range_unbounded;
        for (dst_ids.items) |id| {
            for (manifest.levels[dst_level].items) |m| {
                if (m.id == id) {
                    updateCombinedRange(m, &full_min, &full_max, &full_unbounded);
                    break;
                }
            }
        }

        var deeper: usize = @as(usize, dst_level) + 1;
        while (deeper < man_mod.max_levels) : (deeper += 1) {
            for (manifest.levels[deeper].items) |m| {
                if (m.overlapsRange(full_min, full_max, full_unbounded)) {
                    is_bottommost = false;
                    break;
                }
            }
            if (!is_bottommost) break;
        }

        // Retain input readers in exact merge priority order (src newest-first, then dst)
        try retained_inputs.ensureUnusedCapacity(allocator, src_ids.items.len + dst_ids.items.len);
        var si: usize = src_ids.items.len;
        while (si > 0) {
            si -= 1;
            const reader = readers.get(src_ids.items[si]) orelse return error.CorruptSstable;
            reader.retain();
            retained_inputs.appendAssumeCapacity(reader);
        }
        for (dst_ids.items) |id| {
            const reader = readers.get(id) orelse return error.CorruptSstable;
            reader.retain();
            retained_inputs.appendAssumeCapacity(reader);
        }

        if (locks) |lk| {
            lk.mvcc_mutex.lock();
            oldest_snap = mvcc.oldestPinnedSeq(current_seq);
            lk.mvcc_mutex.unlock();
        } else {
            oldest_snap = mvcc.oldestPinnedSeq(current_seq);
        }
    }

    // 2. Open iterators & collect RangeTombstones across retained input SSTables (OUTSIDE rwlock)
    var inputs: std.ArrayList(CompactionInputIter) = .empty;
    defer {
        for (inputs.items) |*inp| inp.deinit();
        inputs.deinit(allocator);
    }
    var all_rts: std.ArrayList(OwnedRt) = .empty;
    defer {
        for (all_rts.items) |rt| rt.deinit(allocator);
        all_rts.deinit(allocator);
    }

    var bytes_read: u64 = 0;
    for (retained_inputs.items, 0..) |reader, rank| {
        bytes_read += reader.file_size;
        var it = reader.iteratorWithOptions(allocator, .{ .fill_cache = false });
        var it_owned = false;
        errdefer if (!it_owned) it.deinit();
        try it.seekToFirst();
        const first = try it.next();
        try inputs.append(allocator, .{ .reader = reader, .iter = it, .rank = rank, .current = first });
        it_owned = true;
        for (reader.range_tombstones) |rt| {
            try all_rts.ensureUnusedCapacity(allocator, 1);
            const sk = try allocator.dupe(u8, rt.start_key);
            errdefer allocator.free(sk);
            const ek = try allocator.dupe(u8, rt.end_key);
            all_rts.appendAssumeCapacity(.{
                .start_key = sk,
                .end_key = ek,
                .seq = rt.seq,
            });
        }
    }

    // Pre-filter RangeTombstones that survive compaction (dropped at bottommost level when <= oldest_snap)
    var surviving_rts: std.ArrayList(OwnedRt) = .empty;
    defer surviving_rts.deinit(allocator);
    for (all_rts.items) |rt| {
        if (is_bottommost and rt.seq <= oldest_snap) continue;
        try surviving_rts.append(allocator, rt);
    }

    // 3 & 4. Stream-merge inputs directly into output SSTables (O(1) RAM w.r.t. dataset size),
    // splitting output files by compressed on-disk footprint while keeping identical user keys
    // in the same SSTable and L1+ key ranges strictly non-overlapping.
    const saved_next_sst_id: u64 = blk: {
        if (locks) |lk| lk.rwlock.lock();
        defer if (locks) |lk| lk.rwlock.unlock();
        break :blk manifest.next_sst_id;
    };
    var committed = false;
    errdefer if (!committed) {
        if (locks) |lk| lk.rwlock.lock();
        manifest.next_sst_id = saved_next_sst_id;
        if (locks) |lk| lk.rwlock.unlock();
    };

    var new_metas: std.ArrayList(SstableMeta) = .empty;
    defer {
        for (new_metas.items) |m| {
            if (!committed) store.removeSst(m.id) catch {};
            m.deinit(allocator);
        }
        new_metas.deinit(allocator);
    }
    var new_readers: std.ArrayList(*SstableReader) = .empty;
    defer {
        for (new_readers.items) |r| r.close();
        new_readers.deinit(allocator);
    }

    var bytes_written: u64 = 0;

    const StreamSstState = struct {
        builder: ?SstableBuilder = null,
        sst_id: u64 = 0,
        sst_path: ?[]u8 = null,
        first_key: std.ArrayList(u8) = .empty,

        fn deinit(st: *@This(), alloc: Allocator) void {
            if (st.builder) |*b| {
                b.deinit();
                st.builder = null;
            }
            if (st.sst_path) |p| {
                alloc.free(p);
                st.sst_path = null;
            }
            st.first_key.deinit(alloc);
        }

        fn openNext(
            st: *@This(),
            alloc: Allocator,
            sio: StorageIO,
            seg_store: *const SegmentStore,
            man: *Manifest,
            cfg: CompactionConfig,
            lk_opt: ?CompactionLocks,
        ) anyerror!void {
            const sst_id: u64 = blk_id: {
                if (lk_opt) |lk| lk.rwlock.lock();
                defer if (lk_opt) |lk| lk.rwlock.unlock();
                break :blk_id man.allocSstId();
            };
            const sst_path = try seg_store.sstPath(alloc, sst_id);
            errdefer alloc.free(sst_path);

            st.builder = try SstableBuilder.init(alloc, sio, sst_path, .{
                .block_bytes = cfg.sstable_block_bytes,
                .bloom_bits_per_key = cfg.bloom_bits_per_key,
            });
            st.sst_id = sst_id;
            st.sst_path = sst_path;
            st.first_key.clearRetainingCapacity();
        }

        fn finalizeCurrent(
            st: *@This(),
            alloc: Allocator,
            sio: StorageIO,
            dst_lvl: u8,
            bc: ?*BlockCache,
            rts: []const OwnedRt,
            next_chunk_first_key: ?[]const u8,
            metas: *std.ArrayList(SstableMeta),
            out_readers: *std.ArrayList(*SstableReader),
            total_bytes_written: *u64,
        ) anyerror!void {
            var b = &(st.builder orelse return);
            const is_first_chunk = (metas.items.len == 0);
            const cur_chunk_first_key: ?[]const u8 = if (st.first_key.items.len > 0) st.first_key.items else null;

            for (rts) |rt| {
                // Clamp [eff_start, eff_end) to this chunk's key bounds so L1+ SSTables remain non-overlapping
                var eff_start: []const u8 = rt.start_key;
                if (!is_first_chunk) {
                    if (cur_chunk_first_key) |cfk| {
                        if (std.mem.order(u8, eff_start, cfk) == .lt) {
                            eff_start = cfk;
                        }
                    }
                }
                var eff_end: []const u8 = rt.end_key;
                if (next_chunk_first_key) |nk| {
                    if (eff_end.len == 0 or std.mem.order(u8, eff_end, nk) == .gt) {
                        eff_end = nk;
                    }
                }
                if (eff_end.len > 0 and std.mem.order(u8, eff_start, eff_end) != .lt) continue;

                try b.addRangeTombstone(.{
                    .start_key = eff_start,
                    .end_key = eff_end,
                    .seq = rt.seq,
                });
            }

            const stats = try b.finish();
            defer stats.deinit(alloc);
            total_bytes_written.* += stats.file_size;

            const reader = try SstableReader.openWithCache(alloc, sio, st.sst_path.?, st.sst_id, bc);
            var reader_owned = false;
            errdefer if (!reader_owned) reader.close();
            try out_readers.append(alloc, reader);
            reader_owned = true;

            try metas.ensureUnusedCapacity(alloc, 1);
            const mk = try alloc.dupe(u8, stats.min_key);
            errdefer alloc.free(mk);
            const xk = try alloc.dupe(u8, stats.max_key);
            metas.appendAssumeCapacity(.{
                .id = st.sst_id,
                .level = dst_lvl,
                .file_size = stats.file_size,
                .entry_count = stats.entry_count,
                .min_seq = stats.min_seq,
                .max_seq = stats.max_seq,
                .min_key = mk,
                .max_key = xk,
                .has_unbounded_range_del = stats.has_unbounded_range_del,
            });

            b.deinit();
            st.builder = null;
            alloc.free(st.sst_path.?);
            st.sst_path = null;
            st.first_key.clearRetainingCapacity();
        }
    };

    var out_state = StreamSstState{};
    defer out_state.deinit(allocator);

    var last_key: std.ArrayList(u8) = .empty;
    defer last_key.deinit(allocator);
    var has_last = false;
    var emitted_le_snap_for_key = false;

    var merge_sel = try CompactionMergeSelector.init(allocator, inputs.items);
    defer merge_sel.deinit(allocator);

    while (merge_sel.peekSmallest(inputs.items)) |idx| {
        const entry = inputs.items[idx].current.?;
        const is_new_key = !has_last or !std.mem.eql(u8, entry.key, last_key.items);
        if (is_new_key) {
            last_key.clearRetainingCapacity();
            try last_key.appendSlice(allocator, entry.key);
            has_last = true;
            emitted_le_snap_for_key = false;
        }

        // Check range tombstones covering entry.key with rt.seq <= oldest_snap
        var max_rt_le_snap: ?u64 = null;
        for (all_rts.items) |rt| {
            if (rt.seq <= oldest_snap and rt.asRangeTombstone().covers(entry.key)) {
                if (max_rt_le_snap == null or rt.seq > max_rt_le_snap.?) {
                    max_rt_le_snap = rt.seq;
                }
            }
        }

        var keep = true;
        if (entry.seq > oldest_snap) {
            // Visible to a newer snapshot or live reader; preserve
            keep = true;
        } else {
            if (emitted_le_snap_for_key) {
                keep = false;
            } else {
                emitted_le_snap_for_key = true;
                if (max_rt_le_snap) |rseq| {
                    if (rseq > entry.seq) {
                        keep = false;
                    }
                }
                if (keep and entry.kind == .tombstone and is_bottommost) {
                    keep = false;
                }
            }
        }

        if (keep) {
            // Roll over to a fresh output SSTable only on a user-key boundary once the
            // current SSTable's compressed on-disk size reaches `sstable_target_file_bytes`.
            if (out_state.builder) |*cur_b| {
                if (cur_b.entry_count > 0 and
                    !std.mem.eql(u8, entry.key, cur_b.max_key) and
                    cur_b.estimatedFileBytes() >= config.sstable_target_file_bytes)
                {
                    try out_state.finalizeCurrent(
                        allocator,
                        io,
                        dst_level,
                        block_cache,
                        surviving_rts.items,
                        entry.key,
                        &new_metas,
                        &new_readers,
                        &bytes_written,
                    );
                }
            }
            if (out_state.builder == null) {
                try out_state.openNext(allocator, io, store, manifest, config, locks);
                try out_state.first_key.appendSlice(allocator, entry.key);
            }
            try out_state.builder.?.addEntry(entry);
        }

        try inputs.items[idx].advance();
        merge_sel.onAdvanced(inputs.items, idx);
    }

    // Close input iterators early before finalizing last SSTable & manifest
    for (inputs.items) |*inp| inp.deinit();
    inputs.clearRetainingCapacity();

    if (out_state.builder != null) {
        try out_state.finalizeCurrent(
            allocator,
            io,
            dst_level,
            block_cache,
            surviving_rts.items,
            null,
            &new_metas,
            &new_readers,
            &bytes_written,
        );
    } else if (new_metas.items.len == 0 and surviving_rts.items.len > 0) {
        // Only range tombstones survived (not bottommost) -> emit 1 SSTable
        try out_state.openNext(allocator, io, store, manifest, config, locks);
        try out_state.finalizeCurrent(
            allocator,
            io,
            dst_level,
            block_cache,
            surviving_rts.items,
            null,
            &new_metas,
            &new_readers,
            &bytes_written,
        );
    }

    const output_file_count = new_metas.items.len;

    // 5. Persist staged Manifest BEFORE mutating live manifest/readers so ENOSPC/IO errors leave state intact
    var old_readers: std.ArrayList(*SstableReader) = .empty;
    defer old_readers.deinit(allocator);
    try old_readers.ensureTotalCapacity(allocator, src_ids.items.len + dst_ids.items.len);

    var staged = Manifest{
        .allocator = allocator,
        .io = manifest.io,
        .base_dir = manifest.base_dir,
        .database_epoch = 0,
        .next_seq = 0,
        .wal_min_segment = 0,
        .next_sst_id = 0,
    };
    defer {
        // Staged metas are borrowed slices; free only the ArrayList buffers.
        for (&staged.levels) |*lvl| lvl.deinit(allocator);
    }

    {
        if (locks) |lk| lk.rwlock.lock();
        defer if (locks) |lk| lk.rwlock.unlock();

        try readers.ensureUnusedCapacity(allocator, @intCast(new_metas.items.len));
        try manifest.levels[dst_level].ensureUnusedCapacity(allocator, new_metas.items.len);

        staged.database_epoch = manifest.database_epoch;
        staged.next_seq = manifest.next_seq;
        staged.wal_min_segment = manifest.wal_min_segment;
        staged.next_sst_id = manifest.next_sst_id;

        for (manifest.levels, 0..) |lvl, li| {
            for (lvl.items) |m| {
                if (li == src_level and containsId(src_ids.items, m.id)) continue;
                if (li == dst_level and containsId(dst_ids.items, m.id)) continue;
                try staged.levels[li].append(allocator, m);
            }
        }
        try staged.levels[dst_level].appendSlice(allocator, new_metas.items);
        std.mem.sort(SstableMeta, staged.levels[dst_level].items, {}, struct {
            fn lessThan(_: void, a: SstableMeta, b: SstableMeta) bool {
                return std.mem.order(u8, a.min_key, b.min_key) == .lt;
            }
        }.lessThan);
    }

    // Durable manifest save OUTSIDE rwlock
    var manifest_renamed = false;
    staged.saveWithRenameFlag(&manifest_renamed) catch |err| {
        if (manifest_renamed) {
            // MANIFEST.tmp -> MANIFEST already succeeded on disk, while syncDir failed.
            // Mark committed = true so errdefer NEVER rolls back next_sst_id and defer
            // NEVER deletes the newly published output SSTables!
            committed = true;
            if (locks) |lk| {
                if (lk.manifest_renamed_out) |out| out.* = true;
            }
        }
        return err;
    };
    if (locks) |lk| {
        if (lk.manifest_renamed_out) |out| out.* = manifest_renamed;
    }
    committed = true;

    // 6. Manifest is now durable on disk; perform infallible atomic swap under rwlock exclusive
    {
        if (locks) |lk| lk.rwlock.lock();
        defer if (locks) |lk| lk.rwlock.unlock();

        for (src_ids.items) |id| {
            if (manifest.removeSstable(@intCast(src_level), id)) |old| old.deinit(allocator);
            if (readers.fetchRemove(id)) |kv| old_readers.appendAssumeCapacity(kv.value);
        }
        for (dst_ids.items) |id| {
            if (manifest.removeSstable(dst_level, id)) |old| old.deinit(allocator);
            if (readers.fetchRemove(id)) |kv| old_readers.appendAssumeCapacity(kv.value);
        }
        for (new_metas.items, 0..) |m, idx| {
            manifest.levels[dst_level].appendAssumeCapacity(m);
            readers.putAssumeCapacity(m.id, new_readers.items[idx]);
        }
        new_metas.clearRetainingCapacity();
        new_readers.clearRetainingCapacity();

        std.mem.sort(SstableMeta, manifest.levels[dst_level].items, {}, struct {
            fn lessThan(_: void, a: SstableMeta, b: SstableMeta) bool {
                return std.mem.order(u8, a.min_key, b.min_key) == .lt;
            }
        }.lessThan);
    }

    // 7. Invalidate compacted SST blocks in BlockCache in a single pass and mark obsolete readers for deletion
    if (block_cache) |bc| {
        const total_obsolete = src_ids.items.len + dst_ids.items.len;
        if (total_obsolete > 0) {
            var stack_ids: [32]u64 = undefined;
            if (total_obsolete <= stack_ids.len) {
                @memcpy(stack_ids[0..src_ids.items.len], src_ids.items);
                @memcpy(stack_ids[src_ids.items.len..total_obsolete], dst_ids.items);
                bc.invalidateFiles(stack_ids[0..total_obsolete]);
            } else if (allocator.alloc(u64, total_obsolete)) |obsolete_ids| {
                defer allocator.free(obsolete_ids);
                @memcpy(obsolete_ids[0..src_ids.items.len], src_ids.items);
                @memcpy(obsolete_ids[src_ids.items.len..total_obsolete], dst_ids.items);
                bc.invalidateFiles(obsolete_ids);
            } else |_| {
                bc.invalidateFiles(src_ids.items);
                bc.invalidateFiles(dst_ids.items);
            }
        }
    }
    for (old_readers.items) |r| {
        r.markForDeletion();
        r.release();
    }

    throttler.recordBytes(bytes_written);

    return .{
        .status = .compacted,
        .bytes_read = bytes_read,
        .bytes_written = bytes_written,
        .input_files = src_ids.items.len + dst_ids.items.len,
        .output_files = output_file_count,
    };
}

fn containsId(ids: []const u64, target: u64) bool {
    for (ids) |id| {
        if (id == target) return true;
    }
    return false;
}

fn updateCombinedRange(
    m: SstableMeta,
    min_k: *[]const u8,
    max_k: *[]const u8,
    unbounded: *bool,
) void {
    if (m.min_key.len > 0 and (min_k.len == 0 or std.mem.order(u8, m.min_key, min_k.*) == .lt)) {
        min_k.* = m.min_key;
    }
    if (m.has_unbounded_range_del) {
        unbounded.* = true;
    } else if (m.max_key.len > 0 and (max_k.len == 0 or std.mem.order(u8, m.max_key, max_k.*) == .gt)) {
        max_k.* = m.max_key;
    }
}

inline fn inputLessThan(inputs: []const CompactionInputIter, a_idx: usize, b_idx: usize) bool {
    const a = inputs[a_idx].current.?;
    const b = inputs[b_idx].current.?;
    const ord = mem_mod.compareInternalKeys(a.key, a.seq, a.kind, b.key, b.seq, b.kind);
    return ord == .lt or (ord == .eq and inputs[a_idx].rank < inputs[b_idx].rank);
}

fn pickSmallestInput(inputs: []const CompactionInputIter) ?usize {
    var best_idx: ?usize = null;
    for (inputs, 0..) |inp, i| {
        if (inp.current == null) continue;
        if (best_idx) |bi| {
            if (inputLessThan(inputs, i, bi)) {
                best_idx = i;
            }
        } else {
            best_idx = i;
        }
    }
    return best_idx;
}

/// Adaptive K-way merge selector for SSTable compaction:
/// - `inputs.len <= 4`: zero-overhead linear scan (`pickSmallestInput`).
/// - `inputs.len > 4`: binary min-heap preserving exact internal-key order & rank tie-breaking.
const CompactionMergeSelector = struct {
    const linear_threshold: usize = 4;

    use_heap: bool = false,
    stack_buf: [64]usize = undefined,
    heap_owned: ?[]usize = null,
    heap_len: usize = 0,

    fn init(allocator: Allocator, inputs: []const CompactionInputIter) Allocator.Error!CompactionMergeSelector {
        var self = CompactionMergeSelector{};
        if (inputs.len <= linear_threshold) return self;

        self.use_heap = true;
        const buf: []usize = if (inputs.len <= self.stack_buf.len)
            self.stack_buf[0..inputs.len]
        else blk: {
            const owned = try allocator.alloc(usize, inputs.len);
            self.heap_owned = owned;
            break :blk owned;
        };

        var len: usize = 0;
        for (inputs, 0..) |inp, i| {
            if (inp.current != null) {
                buf[len] = i;
                len += 1;
            }
        }
        self.heap_len = len;

        // Floyd O(K) bottom-up heapify
        var i: usize = len / 2;
        while (i > 0) {
            i -= 1;
            siftDown(buf[0..len], inputs, i);
        }
        return self;
    }

    fn deinit(self: *CompactionMergeSelector, allocator: Allocator) void {
        if (self.heap_owned) |owned| {
            allocator.free(owned);
            self.heap_owned = null;
        }
    }

    inline fn heapSlice(self: *CompactionMergeSelector) []usize {
        return if (self.heap_owned) |owned| owned[0..self.heap_len] else self.stack_buf[0..self.heap_len];
    }

    fn peekSmallest(self: *CompactionMergeSelector, inputs: []const CompactionInputIter) ?usize {
        if (!self.use_heap) return pickSmallestInput(inputs);
        if (self.heap_len == 0) return null;
        return self.heapSlice()[0];
    }

    fn onAdvanced(self: *CompactionMergeSelector, inputs: []const CompactionInputIter, idx: usize) void {
        if (!self.use_heap) return;
        std.debug.assert(self.heap_len > 0 and self.heapSlice()[0] == idx);
        if (inputs[idx].current != null) {
            siftDown(self.heapSlice(), inputs, 0);
        } else {
            self.heap_len -= 1;
            if (self.heap_len > 0) {
                const full = if (self.heap_owned) |owned| owned else self.stack_buf[0..];
                full[0] = full[self.heap_len];
                siftDown(full[0..self.heap_len], inputs, 0);
            }
        }
    }

    fn siftDown(heap: []usize, inputs: []const CompactionInputIter, start: usize) void {
        var i = start;
        const n = heap.len;
        while (true) {
            const left = 2 * i + 1;
            if (left >= n) break;
            const right = left + 1;
            var smallest = left;
            if (right < n and inputLessThan(inputs, heap[right], heap[left])) {
                smallest = right;
            }
            if (inputLessThan(inputs, heap[smallest], heap[i])) {
                std.mem.swap(usize, &heap[i], &heap[smallest]);
                i = smallest;
            } else {
                break;
            }
        }
    }
};

test "Compaction L0 -> L1 merges, deduplicates, drops bottommost tombstones, and throttles via Clock" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(303);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var store = try SegmentStore.init(testing.allocator, sio, "db");
    defer store.deinit();
    var manifest = try Manifest.loadOrCreate(testing.allocator, sio, "db");
    defer manifest.deinit();
    var readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty;
    defer {
        var vit = readers.valueIterator();
        while (vit.next()) |r| r.*.close();
        readers.deinit(testing.allocator);
    }
    var mvcc = SnapshotRegistry.init(testing.allocator);
    defer mvcc.deinit();

    // Create 4 L0 SSTables with overlapping keys + tombstone
    for (0..4) |i| {
        const id = manifest.allocSstId();
        const path = try store.sstPath(testing.allocator, id);
        defer testing.allocator.free(path);
        var b = try SstableBuilder.init(testing.allocator, sio, path, .{});
        defer b.deinit();
        const seq: u64 = i + 1;
        if (i < 3) {
            try b.addEntry(.{ .key = "k1", .seq = seq, .kind = .put, .value = "val" });
        } else {
            try b.addEntry(.{ .key = "k1", .seq = seq, .kind = .tombstone, .value = "" });
        }
        try b.addEntry(.{ .key = "k2", .seq = seq, .kind = .put, .value = "alive" });
        const stats = try b.finish();
        defer stats.deinit(testing.allocator);

        const r = try SstableReader.open(testing.allocator, sio, path);
        try readers.put(testing.allocator, id, r);
        try manifest.addSstable(.{
            .id = id,
            .level = 0,
            .file_size = stats.file_size,
            .entry_count = stats.entry_count,
            .min_seq = stats.min_seq,
            .max_seq = stats.max_seq,
            .min_key = try testing.allocator.dupe(u8, stats.min_key),
            .max_key = try testing.allocator.dupe(u8, stats.max_key),
        });
    }

    var throttler = CompactionThrottler{};
    const cfg = CompactionConfig{
        .l0_compaction_trigger = 4,
        .compaction_bytes_per_sec = 100, // tight throttle (< 1 SSTable size)
        .sstable_target_file_bytes = 64,
    };

    const out1 = try runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 4, cfg, &throttler);
    try testing.expectEqual(CompactionStepStatus.compacted, out1.status);
    try testing.expectEqual(@as(usize, 0), manifest.levels[0].items.len);
    try testing.expect(manifest.levels[1].items.len >= 1);

    // Verify k1 tombstone was dropped at bottommost L1 and only k2 remains
    var k1_found = false;
    var k2_found = false;
    for (manifest.levels[1].items) |m| {
        const r = readers.get(m.id).?;
        const res1 = try r.get("k1", 4, testing.allocator);
        defer res1.deinit(testing.allocator);
        if (res1 != .not_found) k1_found = true;

        const res2 = try r.get("k2", 4, testing.allocator);
        defer res2.deinit(testing.allocator);
        if (res2 == .found) k2_found = true;
    }
    try testing.expect(!k1_found);
    try testing.expect(k2_found);

    // Next immediate call without clock advance should be throttled (budget depleted)
    const out2 = try runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 4, cfg, &throttler);
    try testing.expectEqual(CompactionStepStatus.throttled, out2.status);

    // Advance clock 2 seconds -> unthrottled and idle
    clock.advanceMs(2000);
    const out3 = try runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 4, cfg, &throttler);
    try testing.expectEqual(CompactionStepStatus.idle, out3.status);
}

test "Compaction rolls back cleanly on ENOSPC during manifest.save()" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(404);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var store = try SegmentStore.init(testing.allocator, sio, "db");
    defer store.deinit();
    var manifest = try Manifest.loadOrCreate(testing.allocator, sio, "db");
    defer manifest.deinit();
    var readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty;
    defer {
        var vit = readers.valueIterator();
        while (vit.next()) |r| r.*.close();
        readers.deinit(testing.allocator);
    }
    var mvcc = SnapshotRegistry.init(testing.allocator);
    defer mvcc.deinit();

    for (0..3) |i| {
        const id = manifest.allocSstId();
        const path = try store.sstPath(testing.allocator, id);
        defer testing.allocator.free(path);
        var b = try SstableBuilder.init(testing.allocator, sio, path, .{});
        defer b.deinit();
        try b.addEntry(.{ .key = "k1", .seq = i + 1, .kind = .put, .value = "value-payload-123456" });
        const stats = try b.finish();
        defer stats.deinit(testing.allocator);
        try readers.put(testing.allocator, id, try SstableReader.open(testing.allocator, sio, path));
        try manifest.addSstable(.{
            .id = id,
            .level = 0,
            .file_size = stats.file_size,
            .entry_count = stats.entry_count,
            .min_seq = stats.min_seq,
            .max_seq = stats.max_seq,
            .min_key = try testing.allocator.dupe(u8, stats.min_key),
            .max_key = try testing.allocator.dupe(u8, stats.max_key),
        });
    }
    try manifest.save();

    const base_bytes = sim.totalBytesUsed();
    // Allow building one small merged SSTable (~180-220 bytes), fail on MANIFEST.tmp write
    // Measure exact quota by stepping or setting tight quota that covers new SSTable (< 260 bytes)
    // but fails when MANIFEST.tmp (~240 bytes) tries to write concurrently before old SSTs are deleted.
    var throttler = CompactionThrottler{};
    const cfg = CompactionConfig{ .l0_compaction_trigger = 3 };

    // First find exact SSTable growth by running once? No, probe: old L0 SSTs + MANIFEST exist;
    // new SSTable ~180 bytes + MANIFEST.tmp ~200 bytes > 320 bytes total growth.
    // Set quota = base_bytes + 250 so new SSTable fits, MANIFEST.tmp fails with NoSpaceLeft!
    sim.faults.enospc_after_bytes = base_bytes + 250;
    const res = runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 3, cfg, &throttler);
    try testing.expectError(error.NoSpaceLeft, res);

    // Clear quota: in-memory manifest & readers must still have all 3 L0 SSTables intact and readable!
    sim.faults.enospc_after_bytes = null;
    try testing.expectEqual(@as(usize, 3), manifest.levels[0].items.len);
    try testing.expectEqual(@as(usize, 0), manifest.levels[1].items.len);
    try testing.expectEqual(@as(usize, 3), readers.count());

    // Compaction succeeds cleanly once space is available
    const ok_res = try runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 3, cfg, &throttler);
    try testing.expectEqual(CompactionStepStatus.compacted, ok_res.status);
    try testing.expectEqual(@as(usize, 0), manifest.levels[0].items.len);
    try testing.expectEqual(@as(usize, 1), manifest.levels[1].items.len);
}

test "Compaction retains newly published output SSTables when syncDir fails after MANIFEST rename" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1707);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    const PostRenameSyncFailIO = struct {
        inner: StorageIO,
        arm_fail: bool = false,
        saw_rename: bool = false,

        fn storageIO(self: *@This()) StorageIO {
            return .{
                .ptr = self,
                .vtable = &.{
                    .open = openFn,
                    .close = closeFn,
                    .pread = preadFn,
                    .pwrite = pwriteFn,
                    .fsync = fsyncFn,
                    .truncate = truncateFn,
                    .fileSize = fileSizeFn,
                    .rename = renameFn,
                    .remove = removeFn,
                    .listDir = listDirFn,
                    .mkdirAll = mkdirAllFn,
                    .syncDir = syncDirFn,
                },
            };
        }
        fn openFn(p: *anyopaque, path: []const u8, flags: io_mod.OpenFlags) io_mod.StorageError!io_mod.FileHandle {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.open(path, flags);
        }
        fn closeFn(p: *anyopaque, h: io_mod.FileHandle) void {
            @as(*@This(), @ptrCast(@alignCast(p))).inner.close(h);
        }
        fn preadFn(p: *anyopaque, h: io_mod.FileHandle, buf: []u8, off: u64) io_mod.StorageError!usize {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.pread(h, buf, off);
        }
        fn pwriteFn(p: *anyopaque, h: io_mod.FileHandle, data: []const u8, off: u64) io_mod.StorageError!usize {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.pwrite(h, data, off);
        }
        fn fsyncFn(p: *anyopaque, h: io_mod.FileHandle) io_mod.StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.fsync(h);
        }
        fn truncateFn(p: *anyopaque, h: io_mod.FileHandle, nl: u64) io_mod.StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.truncate(h, nl);
        }
        fn fileSizeFn(p: *anyopaque, h: io_mod.FileHandle) io_mod.StorageError!u64 {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.fileSize(h);
        }
        fn renameFn(p: *anyopaque, o: []const u8, n: []const u8) io_mod.StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(p));
            try self.inner.rename(o, n);
            if (std.mem.endsWith(u8, n, "/MANIFEST")) self.saw_rename = true;
        }
        fn removeFn(p: *anyopaque, path: []const u8) io_mod.StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.remove(path);
        }
        fn listDirFn(p: *anyopaque, path: []const u8, alloc: Allocator) io_mod.StorageError![][]u8 {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.listDir(path, alloc);
        }
        fn mkdirAllFn(p: *anyopaque, path: []const u8) io_mod.StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.mkdirAll(path);
        }
        fn syncDirFn(p: *anyopaque, path: []const u8) io_mod.StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(p));
            if (self.arm_fail and self.saw_rename) {
                self.arm_fail = false;
                self.saw_rename = false;
                return error.InputOutput;
            }
            return self.inner.syncDir(path);
        }
    };

    var fio = PostRenameSyncFailIO{ .inner = sim.storageIO() };
    const sio = fio.storageIO();

    var store = try SegmentStore.init(testing.allocator, sio, "db_comp_k4");
    defer store.deinit();
    var manifest = try Manifest.loadOrCreate(testing.allocator, sio, "db_comp_k4");
    defer manifest.deinit();
    var readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty;
    defer {
        var vit = readers.valueIterator();
        while (vit.next()) |r| r.*.close();
        readers.deinit(testing.allocator);
    }
    var mvcc = SnapshotRegistry.init(testing.allocator);
    defer mvcc.deinit();

    for (0..3) |i| {
        const id = manifest.allocSstId();
        const path = try store.sstPath(testing.allocator, id);
        defer testing.allocator.free(path);
        var b = try SstableBuilder.init(testing.allocator, sio, path, .{});
        defer b.deinit();
        try b.addEntry(.{ .key = "k1", .seq = i + 1, .kind = .put, .value = "payload" });
        const stats = try b.finish();
        defer stats.deinit(testing.allocator);
        try readers.put(testing.allocator, id, try SstableReader.open(testing.allocator, sio, path));
        try manifest.addSstable(.{
            .id = id,
            .level = 0,
            .file_size = stats.file_size,
            .entry_count = stats.entry_count,
            .min_seq = stats.min_seq,
            .max_seq = stats.max_seq,
            .min_key = try testing.allocator.dupe(u8, stats.min_key),
            .max_key = try testing.allocator.dupe(u8, stats.max_key),
        });
    }
    try manifest.save();

    const id_before = manifest.next_sst_id;
    var throttler = CompactionThrottler{};
    const cfg = CompactionConfig{ .l0_compaction_trigger = 3 };
    fio.saw_rename = false;
    fio.arm_fail = true;
    try testing.expectError(
        error.InputOutput,
        runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 3, cfg, &throttler),
    );

    // next_sst_id MUST NOT roll back, and the renamed MANIFEST's L1 SSTable MUST still exist and be readable!
    try testing.expect(manifest.next_sst_id > id_before);
    var reloaded = try Manifest.loadOrCreate(testing.allocator, sim.storageIO(), "db_comp_k4");
    defer reloaded.deinit();
    try testing.expectEqual(@as(usize, 0), reloaded.levels[0].items.len);
    try testing.expectEqual(@as(usize, 1), reloaded.levels[1].items.len);
    const out_id = reloaded.levels[1].items[0].id;
    const out_path = try store.sstPath(testing.allocator, out_id);
    defer testing.allocator.free(out_path);
    const out_r = try SstableReader.open(testing.allocator, sim.storageIO(), out_path);
    defer out_r.close();
    const got = try out_r.get("k1", 3, testing.allocator);
    defer got.deinit(testing.allocator);
    try testing.expectEqualStrings("payload", got.found.value);
}

test "Compaction high-fan-in (> 4 L0 inputs) binary min-heap merges identically with exact rank tie-breaking" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(4044);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var store = try SegmentStore.init(testing.allocator, sio, "db_heap");
    defer store.deinit();
    var manifest = try Manifest.loadOrCreate(testing.allocator, sio, "db_heap");
    defer manifest.deinit();
    var readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty;
    defer {
        var vit = readers.valueIterator();
        while (vit.next()) |r| r.*.close();
        readers.deinit(testing.allocator);
    }
    var mvcc = SnapshotRegistry.init(testing.allocator);
    defer mvcc.deinit();

    // Create 10 overlapping L0 SSTables (> linear_threshold=4) so CompactionMergeSelector uses binary min-heap!
    for (0..10) |i| {
        const id = manifest.allocSstId();
        const path = try store.sstPath(testing.allocator, id);
        defer testing.allocator.free(path);
        var b = try SstableBuilder.init(testing.allocator, sio, path, .{});
        defer b.deinit();
        const seq: u64 = i + 1;
        var vbuf: [16]u8 = undefined;
        const val = try std.fmt.bufPrint(&vbuf, "v-{d}", .{i});
        // Every SSTable writes overlapping key "k_shared" (highest seq wins) plus unique key "k_u{i}"
        try b.addEntry(.{ .key = "k_shared", .seq = seq, .kind = .put, .value = val });
        var kbuf: [16]u8 = undefined;
        const uk = try std.fmt.bufPrint(&kbuf, "k_u{d:0>2}", .{i});
        try b.addEntry(.{ .key = uk, .seq = seq, .kind = .put, .value = val });
        const stats = try b.finish();
        defer stats.deinit(testing.allocator);

        try readers.put(testing.allocator, id, try SstableReader.open(testing.allocator, sio, path));
        try manifest.addSstable(.{
            .id = id,
            .level = 0,
            .file_size = stats.file_size,
            .entry_count = stats.entry_count,
            .min_seq = stats.min_seq,
            .max_seq = stats.max_seq,
            .min_key = try testing.allocator.dupe(u8, stats.min_key),
            .max_key = try testing.allocator.dupe(u8, stats.max_key),
        });
    }

    var throttler = CompactionThrottler{};
    const cfg = CompactionConfig{
        .l0_compaction_trigger = 8,
        .sstable_target_file_bytes = 64 * 1024,
    };

    const res = try runCompactionStep(testing.allocator, sio, clock.clock(), &store, &manifest, &readers, &mvcc, 10, cfg, &throttler);
    try testing.expectEqual(CompactionStepStatus.compacted, res.status);
    try testing.expectEqual(@as(usize, 10), res.input_files);
    try testing.expectEqual(@as(usize, 0), manifest.levels[0].items.len);
    try testing.expectEqual(@as(usize, 1), manifest.levels[1].items.len);

    const out_r = readers.get(manifest.levels[1].items[0].id).?;
    const shared = try out_r.get("k_shared", 10, testing.allocator);
    defer shared.deinit(testing.allocator);
    try testing.expect(shared == .found);
    try testing.expectEqualStrings("v-9", shared.found.value);

    for (0..10) |i| {
        var kbuf: [16]u8 = undefined;
        var vbuf: [16]u8 = undefined;
        const uk = try std.fmt.bufPrint(&kbuf, "k_u{d:0>2}", .{i});
        const exp = try std.fmt.bufPrint(&vbuf, "v-{d}", .{i});
        const got_u = try out_r.get(uk, 10, testing.allocator);
        defer got_u.deinit(testing.allocator);
        try testing.expect(got_u == .found);
        try testing.expectEqualStrings(exp, got_u.found.value);
    }
}
