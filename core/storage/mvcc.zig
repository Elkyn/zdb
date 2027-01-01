const std = @import("std");
const Allocator = std.mem.Allocator;
const mem_mod = @import("memtable.zig");
const sst_mod = @import("sstable.zig");
const block_cache_mod = @import("block_cache.zig");

const MemTable = mem_mod.MemTable;
const InternalEntry = mem_mod.InternalEntry;
const RangeTombstone = mem_mod.RangeTombstone;
const ValueKind = mem_mod.ValueKind;
const SstableReader = sst_mod.SstableReader;
const SstableError = sst_mod.SstableError;
const SyncRwLock = block_cache_mod.SyncRwLock;

pub const Snapshot = struct {
    id: u64,
    seq: u64,
};

/// MVCC Snapshot registry pinning `seq` watermarks without blocking writers.
pub const SnapshotRegistry = struct {
    allocator: Allocator,
    snapshots: std.ArrayList(Snapshot) = .empty,
    next_id: u64 = 1,

    pub fn init(allocator: Allocator) SnapshotRegistry {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *SnapshotRegistry) void {
        self.snapshots.deinit(self.allocator);
    }

    pub fn openSnapshot(self: *SnapshotRegistry, current_seq: u64) Allocator.Error!Snapshot {
        const snap = Snapshot{
            .id = self.next_id,
            .seq = current_seq,
        };
        self.next_id += 1;
        try self.snapshots.append(self.allocator, snap);
        return snap;
    }

    pub fn releaseSnapshot(self: *SnapshotRegistry, snap: Snapshot) void {
        for (self.snapshots.items, 0..) |s, i| {
            if (s.id == snap.id) {
                _ = self.snapshots.swapRemove(i);
                return;
            }
        }
    }

    pub fn oldestPinnedSeq(self: *const SnapshotRegistry, fallback_seq: u64) u64 {
        if (self.snapshots.items.len == 0) return fallback_seq;
        var min_s: u64 = self.snapshots.items[0].seq;
        for (self.snapshots.items[1..]) |s| {
            if (s.seq < min_s) min_s = s.seq;
        }
        return @min(min_s, fallback_seq);
    }

    pub fn activeCount(self: *const SnapshotRegistry) usize {
        return self.snapshots.items.len;
    }
};

pub const KvEntry = struct {
    key: []u8,
    value: []u8,

    pub fn deinit(self: KvEntry, allocator: Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

pub fn freeScanResults(allocator: Allocator, items: []KvEntry) void {
    for (items) |it| it.deinit(allocator);
    allocator.free(items);
}

pub const KvView = struct {
    key: []const u8,
    value: []const u8,
    seq: u64,
};

pub const LiveMemConfig = struct {
    mem: *MemTable,
    rwlock: *SyncRwLock,
    snapshot_seq: u64,
    /// Range tombstones captured under `rwlock.lockShared()` when the iterator was created.
    /// Their key slices reside in `mem.arena`, pinned for the full iterator lifetime by `LiveMemSource`.
    range_tombstones: []const RangeTombstone = &.{},
};

/// Lazy chunked cursor over a live mutable `MemTable`.
/// Retains `mem` for its full lifetime and acquires `rwlock.lockShared()` only to capture up to
/// `chunk_capacity` entries (`seq <= snapshot_seq`, `key < end_key`) by zero-copy borrowing
/// immutable slices directly from `mem.arena`, avoiding O(N) full-range copies on `LIMIT` queries
/// while never holding `rwlock` across user iteration or disk I/O.
pub const LiveMemSource = struct {
    pub const chunk_capacity: usize = 64;

    allocator: Allocator,
    mem: *MemTable,
    rwlock: *SyncRwLock,
    snapshot_seq: u64,
    end_key: []const u8,
    entries: [chunk_capacity]InternalEntry = undefined,
    len: usize = 0,
    idx: usize = 0,
    exhausted: bool = false,
    has_resume: bool = false,
    resume_key: []const u8 = &.{},

    pub fn create(
        allocator: Allocator,
        cfg: LiveMemConfig,
        start_key: []const u8,
        end_key: []const u8,
    ) Allocator.Error!*LiveMemSource {
        const self = try allocator.create(LiveMemSource);
        cfg.mem.retain();
        self.* = .{
            .allocator = allocator,
            .mem = cfg.mem,
            .rwlock = cfg.rwlock,
            .snapshot_seq = cfg.snapshot_seq,
            .end_key = end_key,
        };

        self.refill(start_key);
        return self;
    }

    pub fn destroy(self: *LiveMemSource) void {
        const alloc = self.allocator;
        self.mem.release();
        alloc.destroy(self);
    }

    fn invalidate(self: *LiveMemSource) void {
        self.len = 0;
        self.idx = 0;
        self.exhausted = true;
    }

    fn refill(self: *LiveMemSource, initial_start_key: ?[]const u8) void {
        self.len = 0;
        self.idx = 0;
        if (self.exhausted) return;

        {
            self.rwlock.lockShared();
            defer self.rwlock.unlockShared();

            var it = if (self.has_resume)
                self.mem.seekIterator(self.resume_key)
            else blk: {
                const sk = initial_start_key orelse &.{};
                break :blk if (sk.len > 0) self.mem.seekIterator(sk) else self.mem.iterator();
            };

            while (it.next()) |entry| {
                if (self.end_key.len > 0 and std.mem.order(u8, entry.key, self.end_key) != .lt) {
                    self.exhausted = true;
                    break;
                }
                if (self.has_resume and std.mem.order(u8, entry.key, self.resume_key) != .gt) {
                    continue;
                }
                if (entry.seq > self.snapshot_seq) continue;
                if (self.len > 0 and std.mem.eql(u8, entry.key, self.entries[self.len - 1].key)) {
                    // Older version of the same user key within this single MemTable cannot affect output
                    continue;
                }

                // Zero-copy borrow: `self.mem` is retained for the full lifetime of `LiveMemSource`,
                // and `MemTable` arena key/value bytes are immutable once allocated.
                self.entries[self.len] = .{
                    .key = entry.key,
                    .seq = entry.seq,
                    .kind = entry.kind,
                    .value = if (entry.kind == .put) entry.value else &.{},
                };
                self.len += 1;
                if (self.len == chunk_capacity) break;
            } else {
                self.exhausted = true;
            }
        }

        if (self.len > 0) {
            self.resume_key = self.entries[self.len - 1].key;
            self.has_resume = true;
        }
    }

    pub fn reseek(self: *LiveMemSource, start_key: []const u8, end_key: []const u8) Allocator.Error!void {
        self.end_key = end_key;
        self.len = 0;
        self.idx = 0;
        self.exhausted = false;
        self.has_resume = false;
        self.resume_key = &.{};
        self.refill(start_key);
    }

    pub fn next(self: *LiveMemSource) Allocator.Error!?InternalEntry {
        if (self.idx < self.len) {
            const e = self.entries[self.idx];
            self.idx += 1;
            return e;
        }
        if (self.exhausted) return null;
        self.refill(null);
        if (self.len == 0) return null;
        const e = self.entries[0];
        self.idx = 1;
        return e;
    }
};

/// Lazy concatenated iterator over a sorted, non-overlapping L1..Ln SSTable level.
/// Binary-searches to the first SSTable with `max_key >= start_key` and seeks ONLY that 1 SSTable,
/// opening subsequent files in the level strictly on demand when the current SSTable reaches EOF.
pub const LevelConcatSource = struct {
    allocator: Allocator,
    readers: []*const SstableReader,
    file_idx: usize = 0,
    current_iter: ?SstableReader.Iterator = null,

    pub fn init(
        allocator: Allocator,
        readers: []const *const SstableReader,
        start_key: []const u8,
    ) SstableError!LevelConcatSource {
        const owned = try allocator.alloc(*const SstableReader, readers.len);
        for (readers, 0..) |r, i| {
            r.retain();
            owned[i] = r;
        }

        var self = LevelConcatSource{
            .allocator = allocator,
            .readers = owned,
        };
        errdefer self.deinit();

        try self.seek(start_key);
        return self;
    }

    pub fn deinit(self: *LevelConcatSource) void {
        if (self.current_iter) |*it| {
            it.deinit();
            self.current_iter = null;
        }
        for (self.readers) |r| r.release();
        if (self.readers.len > 0) self.allocator.free(self.readers);
        self.readers = &.{};
    }

    fn findStartFile(readers: []const *const SstableReader, target_key: []const u8) usize {
        if (target_key.len == 0 or readers.len == 0) return 0;
        var lo: usize = 0;
        var hi: usize = readers.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const r = readers[mid];
            if (r.blocks.len == 0) {
                lo = mid + 1;
                continue;
            }
            const max_k = r.blocks[r.blocks.len - 1].last_key;
            if (std.mem.order(u8, max_k, target_key) == .lt) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    fn invalidate(self: *LevelConcatSource) void {
        if (self.current_iter) |*it| {
            it.deinit();
            self.current_iter = null;
        }
        self.file_idx = self.readers.len;
    }

    pub fn seek(self: *LevelConcatSource, start_key: []const u8) SstableError!void {
        errdefer self.invalidate();
        const target_file = findStartFile(self.readers, start_key);
        if (self.current_iter != null and target_file == self.file_idx and target_file < self.readers.len) {
            if (start_key.len > 0) {
                try self.current_iter.?.seek(start_key);
            } else {
                try self.current_iter.?.seekToFirst();
            }
            return;
        }
        if (self.current_iter) |*it| {
            it.deinit();
            self.current_iter = null;
        }
        self.file_idx = target_file;
        while (self.file_idx < self.readers.len) {
            const r = self.readers[self.file_idx];
            if (r.blocks.len == 0) {
                self.file_idx += 1;
                continue;
            }
            var it = r.iterator();
            var it_owned = false;
            errdefer if (!it_owned) it.deinit();
            if (start_key.len > 0) {
                try it.seek(start_key);
            } else {
                try it.seekToFirst();
            }
            self.current_iter = it;
            it_owned = true;
            return;
        }
    }

    pub fn next(self: *LevelConcatSource) SstableError!?InternalEntry {
        errdefer self.invalidate();
        while (self.current_iter != null) {
            if (try self.current_iter.?.next()) |entry| {
                return entry;
            }
            self.current_iter.?.deinit();
            self.current_iter = null;
            self.file_idx += 1;
            while (self.file_idx < self.readers.len) {
                const r = self.readers[self.file_idx];
                if (r.blocks.len == 0) {
                    self.file_idx += 1;
                    continue;
                }
                var it = r.iterator();
                var it_owned = false;
                errdefer if (!it_owned) it.deinit();
                try it.seekToFirst();
                self.current_iter = it;
                it_owned = true;
                break;
            }
        }
        return null;
    }
};

const MemSource = struct {
    mem: *const MemTable,
    it: MemTable.Iterator,
};

const SourceKind = union(enum) {
    mem: MemSource,
    live_mem: *LiveMemSource,
    sst: SstableReader.Iterator,
    level_concat: LevelConcatSource,
};

const MergeSource = struct {
    kind: SourceKind,
    rank: usize,
    current: ?InternalEntry = null,

    fn deinit(self: *MergeSource) void {
        switch (self.kind) {
            .mem => {},
            .live_mem => |lm| lm.destroy(),
            .sst => |*it| it.deinit(),
            .level_concat => |*lc| lc.deinit(),
        }
    }

    fn advance(self: *MergeSource) SstableError!void {
        // Clear borrowed entry BEFORE any fallible cursor advance so an I/O or OOM error
        // while crossing a block boundary can never leave `current` pointing into a freed block.
        self.current = null;
        switch (self.kind) {
            .mem => |*ms| {
                self.current = ms.it.next();
            },
            .live_mem => |lm| {
                self.current = lm.next() catch |err| {
                    lm.invalidate();
                    return err;
                };
            },
            .sst => |*it| {
                self.current = it.next() catch |err| {
                    it.block_idx = it.reader.blocks.len;
                    it.pos = it.block_buf.len;
                    return err;
                };
            },
            .level_concat => |*lc| {
                self.current = lc.next() catch |err| {
                    lc.invalidate();
                    return err;
                };
            },
        }
    }
};

/// Snapshot-aware merging iterator over active MemTable, immutable MemTables, and L0..Ln SSTables.
/// Respects point tombstones, MVCC `snapshot_seq` visibility, and `RangeTombstone`s.
pub const SnapshotIterator = struct {
    allocator: Allocator,
    snapshot_seq: u64,
    start_key_buf: std.ArrayList(u8) = .empty,
    end_key_buf: std.ArrayList(u8) = .empty,
    sources: std.ArrayList(MergeSource) = .empty,
    range_tombstones: std.ArrayList(RangeTombstone) = .empty,
    last_user_key: std.ArrayList(u8) = .empty,
    has_last_key: bool = false,
    pending_advance_source: ?usize = null,

    pub fn init(
        allocator: Allocator,
        snapshot_seq: u64,
        start_key: []const u8,
        end_key: []const u8,
        memtables: []const *const MemTable,
        sst_readers: []const *const SstableReader,
    ) SstableError!SnapshotIterator {
        return initExtended(allocator, snapshot_seq, start_key, end_key, null, memtables, sst_readers, &.{});
    }

    pub fn initExtended(
        allocator: Allocator,
        snapshot_seq: u64,
        start_key: []const u8,
        end_key: []const u8,
        live_mem: ?LiveMemConfig,
        memtables: []const *const MemTable,
        sst_readers: []const *const SstableReader,
        level_sst_slices: []const []const *const SstableReader,
    ) SstableError!SnapshotIterator {
        var self = SnapshotIterator{
            .allocator = allocator,
            .snapshot_seq = snapshot_seq,
        };
        errdefer self.deinit();

        try self.start_key_buf.appendSlice(allocator, start_key);
        try self.end_key_buf.appendSlice(allocator, end_key);

        var rank: usize = 0;

        if (live_mem) |lm_cfg| {
            for (lm_cfg.range_tombstones) |rt| {
                if (rt.seq <= snapshot_seq) {
                    try self.range_tombstones.append(allocator, rt);
                }
            }
            const lm = try LiveMemSource.create(allocator, lm_cfg, start_key, self.end_key_buf.items);
            var lm_owned = false;
            errdefer if (!lm_owned) lm.destroy();
            const first = try lm.next();
            try self.sources.append(allocator, .{
                .kind = .{ .live_mem = lm },
                .rank = rank,
                .current = first,
            });
            lm_owned = true;
            rank += 1;
        }

        for (memtables) |mem| {
            for (mem.range_tombstones.items) |rt| {
                if (rt.seq <= snapshot_seq) {
                    try self.range_tombstones.append(allocator, rt);
                }
            }
            var it = if (start_key.len > 0) mem.seekIterator(start_key) else mem.iterator();
            const first = it.next();
            try self.sources.append(allocator, .{
                .kind = .{ .mem = .{ .mem = mem, .it = it } },
                .rank = rank,
                .current = first,
            });
            rank += 1;
        }

        for (sst_readers) |reader| {
            for (reader.range_tombstones) |rt| {
                if (rt.seq <= snapshot_seq) {
                    try self.range_tombstones.append(allocator, rt);
                }
            }
            var it = reader.iterator();
            var it_owned = false;
            errdefer if (!it_owned) it.deinit();
            if (start_key.len > 0) {
                try it.seek(start_key);
            } else {
                try it.seekToFirst();
            }
            const first = try it.next();
            try self.sources.append(allocator, .{
                .kind = .{ .sst = it },
                .rank = rank,
                .current = first,
            });
            it_owned = true;
            rank += 1;
        }

        for (level_sst_slices) |lvl_readers| {
            if (lvl_readers.len == 0) continue;
            for (lvl_readers) |reader| {
                for (reader.range_tombstones) |rt| {
                    if (rt.seq <= snapshot_seq) {
                        try self.range_tombstones.append(allocator, rt);
                    }
                }
            }
            var lc = try LevelConcatSource.init(allocator, lvl_readers, start_key);
            var lc_owned = false;
            errdefer if (!lc_owned) lc.deinit();
            const first = try lc.next();
            try self.sources.append(allocator, .{
                .kind = .{ .level_concat = lc },
                .rank = rank,
                .current = first,
            });
            lc_owned = true;
            rank += 1;
        }

        return self;
    }

    pub fn deinit(self: *SnapshotIterator) void {
        self.pending_advance_source = null;
        for (self.sources.items) |*src| src.deinit();
        self.sources.deinit(self.allocator);
        self.range_tombstones.deinit(self.allocator);
        self.last_user_key.deinit(self.allocator);
        self.start_key_buf.deinit(self.allocator);
        self.end_key_buf.deinit(self.allocator);
    }

    /// Tightens or widens only the exclusive upper bound `end_key` without re-seeking unaffected sources.
    /// OOM-atomic: pre-allocates `end_key_buf` before mutating state so `end_key_buf` and
    /// `LiveMemSource.end_key` can never desync. When widening past the previous `end_key`,
    /// re-primes any exhausted `LiveMemSource` from its resume key (or `start_key_buf`).
    pub fn setEndKey(self: *SnapshotIterator, new_end_key: []const u8) Allocator.Error!void {
        try self.end_key_buf.ensureTotalCapacity(self.allocator, new_end_key.len);

        const old_end = self.end_key_buf.items;
        const widened = old_end.len > 0 and (new_end_key.len == 0 or std.mem.order(u8, new_end_key, old_end) == .gt);

        self.end_key_buf.clearRetainingCapacity();
        self.end_key_buf.appendSliceAssumeCapacity(new_end_key);

        for (self.sources.items) |*src| {
            if (src.kind == .live_mem) {
                const lm = src.kind.live_mem;
                lm.end_key = self.end_key_buf.items;
                if (widened and lm.exhausted) {
                    lm.exhausted = false;
                    if (src.current == null) {
                        lm.refill(if (lm.has_resume) null else self.start_key_buf.items);
                        src.current = try lm.next();
                    }
                }
            }
        }
    }

    /// Re-positions this `SnapshotIterator` to `[new_start_key, new_end_key)` within the same
    /// snapshot (`snapshot_seq`), reusing all retained SSTable readers, `LevelConcatSource`s,
    /// active/immutable MemTable sources, range tombstones, and internal buffers.
    /// Callers must ensure the retained sources cover `[new_start_key, new_end_key)` (e.g. by
    /// opening the iterator over the enclosing `[min_start, max_end)` range).
    pub fn reseek(
        self: *SnapshotIterator,
        new_start_key: []const u8,
        new_end_key: []const u8,
    ) SstableError!void {
        const can_skip_already_past: bool =
            (std.mem.order(u8, new_start_key, self.start_key_buf.items) != .lt) and
            (!self.has_last_key or std.mem.order(u8, new_start_key, self.last_user_key.items) == .gt);

        try self.start_key_buf.ensureTotalCapacity(self.allocator, new_start_key.len);
        try self.end_key_buf.ensureTotalCapacity(self.allocator, new_end_key.len);

        self.start_key_buf.clearRetainingCapacity();
        self.start_key_buf.appendSliceAssumeCapacity(new_start_key);
        self.end_key_buf.clearRetainingCapacity();
        self.end_key_buf.appendSliceAssumeCapacity(new_end_key);

        for (self.sources.items) |*src| {
            if (src.kind == .live_mem) {
                src.kind.live_mem.end_key = self.end_key_buf.items;
            }
        }

        self.has_last_key = false;
        self.last_user_key.clearRetainingCapacity();
        self.pending_advance_source = null;

        for (self.sources.items) |*src| {
            switch (src.kind) {
                .live_mem => |lm| {
                    src.current = null;
                    try lm.reseek(self.start_key_buf.items, self.end_key_buf.items);
                    src.current = try lm.next();
                },
                .mem => |*ms| {
                    if (can_skip_already_past) {
                        if (src.current == null) continue;
                        if (std.mem.order(u8, src.current.?.key, self.start_key_buf.items) != .lt) continue;
                    }
                    ms.it = if (self.start_key_buf.items.len > 0)
                        ms.mem.seekIterator(self.start_key_buf.items)
                    else
                        ms.mem.iterator();
                    src.current = ms.it.next();
                },
                .sst => |*it| {
                    if (it.reader.blocks.len == 0) {
                        src.current = null;
                        continue;
                    }
                    if (can_skip_already_past) {
                        if (src.current == null) continue;
                        if (std.mem.order(u8, src.current.?.key, self.start_key_buf.items) != .lt) continue;
                    }
                    src.current = null;
                    if (self.start_key_buf.items.len > 0) {
                        it.seek(self.start_key_buf.items) catch |err| {
                            it.block_idx = it.reader.blocks.len;
                            it.pos = it.block_buf.len;
                            return err;
                        };
                    } else {
                        it.seekToFirst() catch |err| {
                            it.block_idx = it.reader.blocks.len;
                            it.pos = it.block_buf.len;
                            return err;
                        };
                    }
                    src.current = it.next() catch |err| {
                        it.block_idx = it.reader.blocks.len;
                        it.pos = it.block_buf.len;
                        return err;
                    };
                },
                .level_concat => |*lc| {
                    if (can_skip_already_past) {
                        if (src.current == null) continue;
                        if (std.mem.order(u8, src.current.?.key, self.start_key_buf.items) != .lt) continue;
                    }
                    src.current = null;
                    try lc.seek(self.start_key_buf.items);
                    src.current = try lc.next();
                },
            }
        }
    }

    fn maxCoveringRangeTombstone(self: *const SnapshotIterator, user_key: []const u8) ?u64 {
        var best: ?u64 = null;
        for (self.range_tombstones.items) |rt| {
            if (!rt.covers(user_key)) continue;
            if (best == null or rt.seq > best.?) best = rt.seq;
        }
        return best;
    }

    fn pickSmallestSource(self: *const SnapshotIterator) ?usize {
        var best_idx: ?usize = null;
        for (self.sources.items, 0..) |src, i| {
            const cur = src.current orelse continue;
            if (best_idx) |bi| {
                const best = self.sources.items[bi].current.?;
                const ord = mem_mod.compareInternalKeys(cur.key, cur.seq, cur.kind, best.key, best.seq, best.kind);
                if (ord == .lt or (ord == .eq and src.rank < self.sources.items[bi].rank)) {
                    best_idx = i;
                }
            } else {
                best_idx = i;
            }
        }
        return best_idx;
    }

    /// Returns the next live key/value visible at `snapshot_seq`.
    /// Returned slices remain valid until the next call to `next()`, `reseek()`, or `deinit()`.
    pub fn next(self: *SnapshotIterator) SstableError!?KvView {
        if (self.pending_advance_source) |pidx| {
            self.pending_advance_source = null;
            try self.sources.items[pidx].advance();
        }

        while (true) {
            const idx = self.pickSmallestSource() orelse return null;
            const entry = self.sources.items[idx].current.?;

            if (self.end_key_buf.items.len > 0 and std.mem.order(u8, entry.key, self.end_key_buf.items) != .lt) {
                return null;
            }

            if (entry.seq > self.snapshot_seq) {
                try self.sources.items[idx].advance();
                continue;
            }

            if (self.has_last_key and std.mem.eql(u8, entry.key, self.last_user_key.items)) {
                try self.sources.items[idx].advance();
                continue;
            }

            // New distinct user_key at newest visible seq <= snapshot_seq
            try self.last_user_key.ensureTotalCapacity(self.allocator, entry.key.len);
            self.last_user_key.clearRetainingCapacity();
            self.last_user_key.appendSliceAssumeCapacity(entry.key);
            self.has_last_key = true;

            const rt_seq = self.maxCoveringRangeTombstone(self.last_user_key.items);
            if (rt_seq) |rseq| {
                if (rseq > entry.seq) {
                    try self.sources.items[idx].advance();
                    continue;
                }
            }

            if (entry.kind == .tombstone) {
                try self.sources.items[idx].advance();
                continue;
            }

            // Lazy advance: defer advancing `sources[idx]` until the next `next()` call so
            // `entry.key` and `entry.value` are borrowed directly from the source with zero value copy.
            self.pending_advance_source = idx;
            return .{
                .key = entry.key,
                .value = entry.value,
                .seq = entry.seq,
            };
        }
    }
};

test "SnapshotRegistry and SnapshotIterator merging across memtables and range tombstones" {
    const testing = std.testing;
    var reg = SnapshotRegistry.init(testing.allocator);
    defer reg.deinit();

    const m_imm = try MemTable.create(testing.allocator, 1024 * 1024, 1);
    defer m_imm.destroy();
    try m_imm.put("a", 1, .put, "a1");
    try m_imm.put("b", 2, .put, "b2");
    try m_imm.put("c", 3, .put, "c3");

    const s3 = try reg.openSnapshot(3);
    try testing.expectEqual(@as(u64, 3), reg.oldestPinnedSeq(10));

    const m_act = try MemTable.create(testing.allocator, 1024 * 1024, 2);
    defer m_act.destroy();
    try m_act.put("b", 4, .put, "b4");
    try m_act.addRangeTombstone("a", "c", 5); // deletes a and b at seq 5

    const s5 = try reg.openSnapshot(5);

    // At s3: a=a1, b=b2, c=c3
    {
        var it = try SnapshotIterator.init(testing.allocator, s3.seq, "", "", &.{ m_act, m_imm }, &.{});
        defer it.deinit();
        const k1 = (try it.next()).?;
        try testing.expectEqualStrings("a", k1.key);
        try testing.expectEqualStrings("a1", k1.value);
        const k2 = (try it.next()).?;
        try testing.expectEqualStrings("b", k2.key);
        try testing.expectEqualStrings("b2", k2.value);
        const k3 = (try it.next()).?;
        try testing.expectEqualStrings("c", k3.key);
        try testing.expectEqualStrings("c3", k3.value);
        try testing.expect((try it.next()) == null);
    }

    // At s5: only c=c3 survives
    {
        var it = try SnapshotIterator.init(testing.allocator, s5.seq, "", "", &.{ m_act, m_imm }, &.{});
        defer it.deinit();
        const k1 = (try it.next()).?;
        try testing.expectEqualStrings("c", k1.key);
        try testing.expectEqualStrings("c3", k1.value);
        try testing.expect((try it.next()) == null);
    }

    reg.releaseSnapshot(s3);
    try testing.expectEqual(@as(u64, 5), reg.oldestPinnedSeq(10));
    reg.releaseSnapshot(s5);
    try testing.expectEqual(@as(u64, 10), reg.oldestPinnedSeq(10));
}

test "LiveMemSource lazy 64-entry chunking across 200 keys with live concurrent writes and MVCC isolation" {
    const testing = std.testing;
    var rwlock = SyncRwLock.init;
    const mem = try MemTable.create(testing.allocator, 1024 * 1024, 99);
    defer mem.release();

    // Populate 200 keys with multiple versions (seq 1 and seq 2)
    for (0..200) |i| {
        var kbuf: [24]u8 = undefined;
        var v1buf: [24]u8 = undefined;
        var v2buf: [24]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
        const v1 = try std.fmt.bufPrint(&v1buf, "v1-{d:0>4}", .{i});
        const v2 = try std.fmt.bufPrint(&v2buf, "v2-{d:0>4}", .{i});
        try mem.put(k, 1, .put, v1);
        try mem.put(k, 2, .put, v2);
    }
    // Delete [k-0050, k-0060) via range tombstone at seq 3
    try mem.addRangeTombstone("k-0050", "k-0060", 3);

    // 1. Full scan at seq 3 crosses multiple 64-entry chunks while live writes at seq 10 arrive mid-iteration
    {
        var it = try SnapshotIterator.initExtended(
            testing.allocator,
            3,
            "k-0000",
            "k-0200",
            .{
                .mem = mem,
                .rwlock = &rwlock,
                .snapshot_seq = 3,
                .range_tombstones = mem.range_tombstones.items,
            },
            &.{},
            &.{},
            &.{},
        );
        defer it.deinit();

        var count: usize = 0;
        while (try it.next()) |view| {
            // Mutate live memtable mid-iteration across chunk boundaries!
            if (count == 20) {
                rwlock.lock();
                try mem.put("k-0099", 10, .put, "future-overwrite");
                try mem.put("k-0100a", 10, .put, "future-insert");
                rwlock.unlock();
            }
            const expected_idx: usize = if (count < 50) count else count + 10;
            var kbuf: [24]u8 = undefined;
            var vbuf: [24]u8 = undefined;
            const ek = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{expected_idx});
            const ev = try std.fmt.bufPrint(&vbuf, "v2-{d:0>4}", .{expected_idx});
            try testing.expectEqualStrings(ek, view.key);
            try testing.expectEqualStrings(ev, view.value);
            count += 1;
        }
        try testing.expectEqual(@as(usize, 190), count);
    }

    // 2. Early stop (LIMIT 10) releases cleanly with zero leaks
    {
        var it = try SnapshotIterator.initExtended(
            testing.allocator,
            10,
            "k-0000",
            "k-0200",
            .{
                .mem = mem,
                .rwlock = &rwlock,
                .snapshot_seq = 10,
                .range_tombstones = mem.range_tombstones.items,
            },
            &.{},
            &.{},
            &.{},
        );
        defer it.deinit();

        var n: usize = 0;
        while (n < 10) : (n += 1) {
            const view = (try it.next()).?;
            try testing.expect(view.key.len > 0);
        }
    }
}

test "LevelConcatSource lazily reads only the active SSTable until EOF" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    var rng = io_mod.Rng.init(1515);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const cache = try block_cache_mod.BlockCache.create(testing.allocator, 1024 * 1024);
    defer cache.destroy();

    // Build 4 sorted, non-overlapping L1 SSTables: [0..10), [10..20), [20..30), [30..40)
    var readers: [4]*SstableReader = undefined;
    var opened: usize = 0;
    defer for (readers[0..opened]) |r| r.close();

    for (0..4) |fidx| {
        var pbuf: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&pbuf, "sst/l1_{d}.sst", .{fidx});
        var b = try sst_mod.SstableBuilder.init(testing.allocator, sio, path, .{ .block_bytes = 4096 });
        defer b.deinit();
        for (0..10) |j| {
            const knum = fidx * 10 + j;
            var kbuf: [24]u8 = undefined;
            var vbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "key-{d:0>4}", .{knum});
            const v = try std.fmt.bufPrint(&vbuf, "val-{d:0>4}", .{knum});
            try b.addEntry(.{ .key = k, .seq = 1, .kind = .put, .value = v });
        }
        const st = try b.finish();
        defer st.deinit(testing.allocator);

        readers[fidx] = try SstableReader.openWithCache(testing.allocator, sio, path, fidx + 1, cache);
        opened += 1;
    }

    const level_slice: []const *const SstableReader = &.{ readers[0], readers[1], readers[2], readers[3] };
    var it = try SnapshotIterator.initExtended(
        testing.allocator,
        1,
        "key-0015",
        "key-0040",
        null,
        &.{},
        &.{},
        &.{level_slice},
    );
    defer it.deinit();

    // Binary search landed directly on readers[1]; readers[0], readers[2], readers[3] MUST NOT have been read yet!
    try testing.expectEqual(@as(u64, 1), cache.stats().misses);

    // Exhaust iterator across readers[1] -> readers[2] -> readers[3]
    var expected: usize = 15;
    while (try it.next()) |view| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [24]u8 = undefined;
        const ek = try std.fmt.bufPrint(&kbuf, "key-{d:0>4}", .{expected});
        const ev = try std.fmt.bufPrint(&vbuf, "val-{d:0>4}", .{expected});
        try testing.expectEqualStrings(ek, view.key);
        try testing.expectEqualStrings(ev, view.value);
        expected += 1;
    }
    try testing.expectEqual(@as(usize, 40), expected);
    // Exactly 3 SSTables read (readers[1], readers[2], readers[3]); readers[0] never touched!
    try testing.expectEqual(@as(u64, 3), cache.stats().misses);
}

test "SnapshotIterator.reseek exact parity across active memtable, imm memtable, SSTables, and range tombstones" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    var rng = io_mod.Rng.init(1717);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const cache = try block_cache_mod.BlockCache.create(testing.allocator, 1024 * 1024);
    defer cache.destroy();

    // 1. Two non-overlapping L1 SSTables covering k-0000..k-0039 at seq 1, plus an L0 SSTable with
    //    updates at seq 2 and a range tombstone [k-0012, k-0016) at seq 3.
    var l1_readers: [2]*SstableReader = undefined;
    var l1_opened: usize = 0;
    defer for (l1_readers[0..l1_opened]) |r| r.close();

    for (0..2) |fidx| {
        var pbuf: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&pbuf, "sst/reseek_l1_{d}.sst", .{fidx});
        var b = try sst_mod.SstableBuilder.init(testing.allocator, sio, path, .{ .block_bytes = 256 });
        defer b.deinit();
        for (0..20) |j| {
            const knum = fidx * 20 + j;
            var kbuf: [24]u8 = undefined;
            var vbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{knum});
            const v = try std.fmt.bufPrint(&vbuf, "l1-{d:0>4}", .{knum});
            try b.addEntry(.{ .key = k, .seq = 1, .kind = .put, .value = v });
        }
        const st = try b.finish();
        defer st.deinit(testing.allocator);
        l1_readers[fidx] = try SstableReader.openWithCache(testing.allocator, sio, path, fidx + 1, cache);
        l1_opened += 1;
    }

    const l0_reader: *SstableReader = blk_l0: {
        var b = try sst_mod.SstableBuilder.init(testing.allocator, sio, "sst/reseek_l0.sst", .{ .block_bytes = 256 });
        defer b.deinit();
        try b.addEntry(.{ .key = "k-0005", .seq = 2, .kind = .put, .value = "l0-0005" });
        try b.addEntry(.{ .key = "k-0018", .seq = 2, .kind = .tombstone, .value = "" });
        try b.addEntry(.{ .key = "k-0025", .seq = 2, .kind = .put, .value = "l0-0025" });
        try b.addRangeTombstone(.{ .start_key = "k-0012", .end_key = "k-0016", .seq = 3 });
        const st = try b.finish();
        defer st.deinit(testing.allocator);
        break :blk_l0 try SstableReader.openWithCache(testing.allocator, sio, "sst/reseek_l0.sst", 10, cache);
    };
    defer l0_reader.close();

    // 2. Immutable memtable with seq 4 updates (resurrecting k-0014 > rt seq 3) and point tombstone on k-0026
    const m_imm = try MemTable.create(testing.allocator, 1024 * 1024, 1);
    defer m_imm.release();
    try m_imm.put("k-0014", 4, .put, "imm-0014");
    try m_imm.put("k-0026", 4, .tombstone, "");
    try m_imm.put("k-0033", 4, .put, "imm-0033");

    // 3. Active LiveMemSource with seq 5 updates, seq 5 range tombstone [k-0028, k-0031), and future seq 99 writes
    var rwlock = SyncRwLock.init;
    const m_act = try MemTable.create(testing.allocator, 1024 * 1024, 2);
    defer m_act.release();
    try m_act.put("k-0007", 5, .put, "act-0007");
    try m_act.put("k-0030", 6, .put, "act-0030"); // > seq 5 range tombstone -> visible at seq 6, hidden at seq 5!
    try m_act.addRangeTombstone("k-0028", "k-0031", 5);
    try m_act.put("k-0005", 99, .put, "future-0005");
    try m_act.put("k-0025", 99, .tombstone, "");

    const l1_slice: []const *const SstableReader = &.{ l1_readers[0], l1_readers[1] };
    const ranges = [_]struct { s: []const u8, e: []const u8 }{
        .{ .s = "k-0002", .e = "k-0008" },
        .{ .s = "k-0011", .e = "k-0019" },
        .{ .s = "k-0020", .e = "k-0021" },
        .{ .s = "k-0024", .e = "k-0035" },
        .{ .s = "k-0038", .e = "k-0045" },
        // Also test non-monotonic / overlapping reseek back to an earlier range
        .{ .s = "k-0011", .e = "k-0017" },
    };

    for ([_]u64{ 5, 6 }) |snap_seq| {
        const lm_cfg = LiveMemConfig{
            .mem = m_act,
            .rwlock = &rwlock,
            .snapshot_seq = snap_seq,
            .range_tombstones = m_act.range_tombstones.items,
        };
        var reused = try SnapshotIterator.initExtended(
            testing.allocator,
            snap_seq,
            ranges[0].s,
            "k-0045",
            lm_cfg,
            &.{m_imm},
            &.{l0_reader},
            &.{l1_slice},
        );
        defer reused.deinit();

        for (ranges, 0..) |r, ri| {
            if (ri == 0) {
                try reused.setEndKey(r.e);
            } else {
                try reused.reseek(r.s, r.e);
            }

            var fresh = try SnapshotIterator.initExtended(
                testing.allocator,
                snap_seq,
                r.s,
                r.e,
                lm_cfg,
                &.{m_imm},
                &.{l0_reader},
                &.{l1_slice},
            );
            defer fresh.deinit();

            while (true) {
                const a = try reused.next();
                const b = try fresh.next();
                if (a == null and b == null) break;
                try testing.expect(a != null and b != null);
                try testing.expectEqualStrings(b.?.key, a.?.key);
                try testing.expectEqualStrings(b.?.value, a.?.value);
                try testing.expectEqual(b.?.seq, a.?.seq);
            }
        }
    }
}

test "SnapshotIterator lazy advance handles setEndKey mid-scan, reseek while pending, and LiveMemSource pin safety" {
    const testing = std.testing;
    var rwlock = SyncRwLock.init;
    const m_act = try MemTable.create(testing.allocator, 1024 * 1024, 303);
    const m_imm = try MemTable.create(testing.allocator, 1024 * 1024, 404);
    defer m_imm.release();

    try m_imm.put("a", 1, .put, "imm-a");
    try m_imm.put("b", 1, .put, "imm-b");
    try m_imm.put("c", 1, .put, "imm-c");
    try m_imm.put("d", 1, .put, "imm-d");
    try m_imm.put("e", 1, .put, "imm-e");

    try m_act.put("b", 2, .put, "act-b");
    try m_act.put("c", 2, .tombstone, "");
    try m_act.put("d", 2, .put, "act-d-v2");
    try m_act.put("d", 1, .put, "act-d-v1");

    var it = try SnapshotIterator.initExtended(
        testing.allocator,
        2,
        "a",
        "z",
        .{
            .mem = m_act,
            .rwlock = &rwlock,
            .snapshot_seq = 2,
            .range_tombstones = &.{},
        },
        &.{m_imm},
        &.{},
        &.{},
    );
    defer it.deinit();

    // Simulate engine flushing & releasing active_mem while LiveMemSource keeps it pinned!
    m_act.release();

    // 1. Yield "a" (pending_advance_source points to m_imm), then tighten end_key mid-scan to "e".
    const v1 = (try it.next()).?;
    try testing.expectEqualStrings("a", v1.key);
    try testing.expectEqualStrings("imm-a", v1.value);
    try it.setEndKey("e");

    // 2. Next yields "b" from LiveMemSource (deduplicating imm-b), skipping tombstone "c", then "d".
    const v2 = (try it.next()).?;
    try testing.expectEqualStrings("b", v2.key);
    try testing.expectEqualStrings("act-b", v2.value);

    // 3. Reseek immediately while pending_advance_source != null (backwards to "b", then forward to "d").
    try it.reseek("b", "e");
    const r1 = (try it.next()).?;
    try testing.expectEqualStrings("b", r1.key);
    try testing.expectEqualStrings("act-b", r1.value);
    const r2 = (try it.next()).?;
    try testing.expectEqualStrings("d", r2.key);
    try testing.expectEqualStrings("act-d-v2", r2.value);
    try testing.expect((try it.next()) == null);
}

test "SnapshotIterator.initExtended OOM via FailingAllocator has zero double-free or leak" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    var rng = io_mod.Rng.init(2027);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const cache = try block_cache_mod.BlockCache.create(testing.allocator, 1024 * 1024);
    defer cache.destroy();

    // Build L0 SSTable with entries AND multiple range tombstones so range_tombstones.append
    // exercises allocation growth after/around SST cursor setup.
    const l0_reader: *SstableReader = blk_l0: {
        var b = try sst_mod.SstableBuilder.init(testing.allocator, sio, "sst/oom_l0.sst", .{ .block_bytes = 256 });
        defer b.deinit();
        for (0..8) |i| {
            var kbuf: [24]u8 = undefined;
            var vbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = try std.fmt.bufPrint(&vbuf, "v-{d:0>4}", .{i});
            try b.addEntry(.{ .key = k, .seq = 2, .kind = .put, .value = v });
        }
        for (0..12) |i| {
            var sbuf: [24]u8 = undefined;
            var ebuf: [24]u8 = undefined;
            const sk = try std.fmt.bufPrint(&sbuf, "z-{d:0>4}", .{i * 2});
            const ek = try std.fmt.bufPrint(&ebuf, "z-{d:0>4}", .{i * 2 + 1});
            try b.addRangeTombstone(.{ .start_key = sk, .end_key = ek, .seq = 3 });
        }
        const st = try b.finish();
        defer st.deinit(testing.allocator);
        break :blk_l0 try SstableReader.openWithCache(testing.allocator, sio, "sst/oom_l0.sst", 1, cache);
    };
    defer l0_reader.close();

    const l1_reader: *SstableReader = blk_l1: {
        var b = try sst_mod.SstableBuilder.init(testing.allocator, sio, "sst/oom_l1.sst", .{ .block_bytes = 256 });
        defer b.deinit();
        try b.addEntry(.{ .key = "k-0001", .seq = 1, .kind = .put, .value = "l1-1" });
        try b.addRangeTombstone(.{ .start_key = "y-0000", .end_key = "y-0001", .seq = 1 });
        const st = try b.finish();
        defer st.deinit(testing.allocator);
        break :blk_l1 try SstableReader.openWithCache(testing.allocator, sio, "sst/oom_l1.sst", 2, cache);
    };
    defer l1_reader.close();

    const m_imm = try MemTable.create(testing.allocator, 1024 * 1024, 11);
    defer m_imm.release();
    try m_imm.put("k-0002", 4, .put, "imm-2");
    try m_imm.addRangeTombstone("x-0000", "x-0001", 4);

    var rwlock = SyncRwLock.init;
    const m_act = try MemTable.create(testing.allocator, 1024 * 1024, 22);
    defer m_act.release();
    try m_act.put("k-0003", 5, .put, "act-3");
    try m_act.addRangeTombstone("w-0000", "w-0001", 5);

    const lm_cfg = LiveMemConfig{
        .mem = m_act,
        .rwlock = &rwlock,
        .snapshot_seq = 10,
        .range_tombstones = m_act.range_tombstones.items,
    };
    const l1_slice: []const *const SstableReader = &.{l1_reader};

    var fail_index: usize = 0;
    while (fail_index < 128) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var it = SnapshotIterator.initExtended(
            fa.allocator(),
            10,
            "k-0000",
            "k-0099",
            lm_cfg,
            &.{m_imm},
            &.{l0_reader},
            &.{l1_slice},
        ) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            // Every failed init MUST leave reader & memtable refcounts strictly at 1 (no double-release or leak).
            try testing.expectEqual(@as(u32, 1), m_act.refCount());
            continue;
        };
        defer it.deinit();
        fa.fail_index = std.math.maxInt(usize);
        var count: usize = 0;
        while (try it.next()) |_| count += 1;
        try testing.expectEqual(@as(usize, 8), count);
        break;
    }
    try testing.expect(fail_index >= 5 and fail_index < 128);
    try testing.expectEqual(@as(u32, 1), m_act.refCount());
}

test "SnapshotIterator.setEndKey widens exhausted LiveMemSource and stays atomic on OOM" {
    const testing = std.testing;
    var rwlock = SyncRwLock.init;
    const m_act = try MemTable.create(testing.allocator, 1024 * 1024, 505);
    defer m_act.release();

    for (0..10) |i| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [24]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
        const v = try std.fmt.bufPrint(&vbuf, "v-{d:0>4}", .{i});
        try m_act.put(k, 2, .put, v);
    }

    const lm_cfg = LiveMemConfig{
        .mem = m_act,
        .rwlock = &rwlock,
        .snapshot_seq = 2,
        .range_tombstones = &.{},
    };

    // 1. Drain LiveMemSource to original end_key ("k-0003"), widen to "k-0007", then widen to unbounded "".
    {
        var it = try SnapshotIterator.initExtended(
            testing.allocator,
            2,
            "k-0000",
            "k-0003",
            lm_cfg,
            &.{},
            &.{},
            &.{},
        );
        defer it.deinit();

        for (0..3) |i| {
            var kbuf: [24]u8 = undefined;
            const ek = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = (try it.next()).?;
            try testing.expectEqualStrings(ek, v.key);
        }
        try testing.expect((try it.next()) == null);
        try testing.expect(it.sources.items[0].kind.live_mem.exhausted);

        // Widen to k-0007 -> active-MemTable rows k-0003..k-0006 MUST be returned!
        try it.setEndKey("k-0007");
        for (3..7) |i| {
            var kbuf: [24]u8 = undefined;
            const ek = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = (try it.next()).?;
            try testing.expectEqualStrings(ek, v.key);
        }
        try testing.expect((try it.next()) == null);

        // Widen to unbounded "" -> remaining rows k-0007..k-0009 MUST be returned!
        try it.setEndKey("");
        for (7..10) |i| {
            var kbuf: [24]u8 = undefined;
            const ek = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = (try it.next()).?;
            try testing.expectEqualStrings(ek, v.key);
        }
        try testing.expect((try it.next()) == null);
    }

    // 2. Empty initial range [k-0005, k-0005) -> LiveMemSource hits end_key with 0 entries; widen to k-0008.
    {
        var it = try SnapshotIterator.initExtended(
            testing.allocator,
            2,
            "k-0005",
            "k-0005",
            lm_cfg,
            &.{},
            &.{},
            &.{},
        );
        defer it.deinit();

        try testing.expect((try it.next()) == null);
        try it.setEndKey("k-0008");
        for (5..8) |i| {
            var kbuf: [24]u8 = undefined;
            const ek = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = (try it.next()).?;
            try testing.expectEqualStrings(ek, v.key);
        }
        try testing.expect((try it.next()) == null);
    }

    // 3. Widen while pending_advance_source is still set on LiveMemSource.
    {
        var it = try SnapshotIterator.initExtended(
            testing.allocator,
            2,
            "k-0000",
            "k-0001",
            lm_cfg,
            &.{},
            &.{},
            &.{},
        );
        defer it.deinit();

        const v0 = (try it.next()).?;
        try testing.expectEqualStrings("k-0000", v0.key);
        try testing.expect(it.pending_advance_source != null);
        try it.setEndKey("k-0003");
        const v1 = (try it.next()).?;
        try testing.expectEqualStrings("k-0001", v1.key);
        const v2 = (try it.next()).?;
        try testing.expectEqualStrings("k-0002", v2.key);
        try testing.expect((try it.next()) == null);
    }

    // 4. OOM during setEndKey growth leaves end_key_buf and LiveMemSource.end_key synchronized.
    {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
        var it = try SnapshotIterator.initExtended(
            fa.allocator(),
            2,
            "k-0000",
            "k-0003",
            lm_cfg,
            &.{},
            &.{},
            &.{},
        );
        defer it.deinit();

        // Fail the very next allocation or remap/resize (end_key_buf growth for a 256-byte key)
        fa.fail_index = fa.alloc_index;
        fa.resize_fail_index = fa.resize_index;
        const huge_end: [256]u8 = @splat('z');
        try testing.expectError(error.OutOfMemory, it.setEndKey(&huge_end));
        try testing.expectEqualStrings("k-0003", it.end_key_buf.items);
        try testing.expectEqualStrings("k-0003", it.sources.items[0].kind.live_mem.end_key);

        // Disable OOM and confirm original bound [k-0000, k-0003) still iterates cleanly.
        fa.fail_index = std.math.maxInt(usize);
        fa.resize_fail_index = std.math.maxInt(usize);
        for (0..3) |i| {
            var kbuf: [24]u8 = undefined;
            const ek = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = (try it.next()).?;
            try testing.expectEqualStrings(ek, v.key);
        }
        try testing.expect((try it.next()) == null);
    }
}

test "SnapshotIterator clears borrowed current and exhausts SST source on block-boundary advance error" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    var rng = io_mod.Rng.init(9091);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Build a multi-block SSTable (no shared cache so block 1 is loaded lazily on boundary crossing).
    var b = try sst_mod.SstableBuilder.init(testing.allocator, sio, "sst/corrupt_blk1.sst", .{ .block_bytes = 64 });
    defer b.deinit();
    for (0..12) |i| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [24]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
        const v = try std.fmt.bufPrint(&vbuf, "val-{d:0>4}-payload", .{i});
        try b.addEntry(.{ .key = k, .seq = 1, .kind = .put, .value = v });
    }
    const st = try b.finish();
    defer st.deinit(testing.allocator);

    const reader = try SstableReader.open(testing.allocator, sio, "sst/corrupt_blk1.sst");
    defer reader.close();
    try testing.expect(reader.blocks.len >= 2);

    var it = try SnapshotIterator.init(testing.allocator, 1, "", "", &.{}, &.{reader});
    defer it.deinit();

    // Corrupt block 1 on disk after block 0 is already loaded.
    {
        const h = try sio.open("sst/corrupt_blk1.sst", .{ .read = true, .write = true, .create = false });
        defer sio.close(h);
        var byte: [1]u8 = undefined;
        const off = reader.blocks[1].offset;
        _ = try sio.preadAll(h, &byte, off);
        byte[0] ^= 0xFF;
        try sio.pwriteAll(h, &byte, off);
    }

    // Drain block 0 until crossing into corrupted block 1 triggers an error.
    var saw_err = false;
    var yielded: usize = 0;
    while (yielded < 12) : (yielded += 1) {
        _ = it.next() catch |err| {
            try testing.expectEqual(error.CorruptSstable, err);
            saw_err = true;
            break;
        };
    }
    try testing.expect(saw_err);
    try testing.expect(it.sources.items[0].current == null);
    // Subsequent next() must NOT dereference freed block 0 and must cleanly return null.
    try testing.expect((try it.next()) == null);
}
