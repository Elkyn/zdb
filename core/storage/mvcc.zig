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
/// Acquires `rwlock.lockShared()` only to copy up to `chunk_capacity` entries (`seq <= snapshot_seq`,
/// `key < end_key`), avoiding O(N) full-range copies on `LIMIT` queries while never holding `rwlock`
/// across user iteration or disk I/O.
pub const LiveMemSource = struct {
    pub const chunk_capacity: usize = 64;

    allocator: Allocator,
    mem: *MemTable,
    rwlock: *SyncRwLock,
    snapshot_seq: u64,
    end_key: []const u8,
    chunk_arena: std.heap.ArenaAllocator,
    entries: [chunk_capacity]InternalEntry = undefined,
    len: usize = 0,
    idx: usize = 0,
    exhausted: bool = false,
    has_resume: bool = false,
    resume_key: std.ArrayList(u8) = .empty,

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
            .chunk_arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer self.destroy();

        try self.refill(start_key);
        return self;
    }

    pub fn destroy(self: *LiveMemSource) void {
        const alloc = self.allocator;
        self.resume_key.deinit(alloc);
        self.chunk_arena.deinit();
        self.mem.release();
        alloc.destroy(self);
    }

    fn refill(self: *LiveMemSource, initial_start_key: ?[]const u8) Allocator.Error!void {
        self.len = 0;
        self.idx = 0;
        if (self.exhausted) return;

        _ = self.chunk_arena.reset(.retain_capacity);
        const chunk_alloc = self.chunk_arena.allocator();

        {
            self.rwlock.lockShared();
            defer self.rwlock.unlockShared();

            var it = if (self.has_resume)
                self.mem.seekIterator(self.resume_key.items)
            else blk: {
                const sk = initial_start_key orelse &.{};
                break :blk if (sk.len > 0) self.mem.seekIterator(sk) else self.mem.iterator();
            };

            while (it.next()) |entry| {
                if (self.end_key.len > 0 and std.mem.order(u8, entry.key, self.end_key) != .lt) {
                    self.exhausted = true;
                    break;
                }
                if (self.has_resume and std.mem.order(u8, entry.key, self.resume_key.items) != .gt) {
                    continue;
                }
                if (entry.seq > self.snapshot_seq) continue;
                if (self.len > 0 and std.mem.eql(u8, entry.key, self.entries[self.len - 1].key)) {
                    // Older version of the same user key within this single MemTable cannot affect output
                    continue;
                }

                const k_dup = try chunk_alloc.dupe(u8, entry.key);
                const v_dup = if (entry.kind == .put and entry.value.len > 0)
                    try chunk_alloc.dupe(u8, entry.value)
                else
                    &.{};
                self.entries[self.len] = .{
                    .key = k_dup,
                    .seq = entry.seq,
                    .kind = entry.kind,
                    .value = v_dup,
                };
                self.len += 1;
                if (self.len == chunk_capacity) break;
            } else {
                self.exhausted = true;
            }
        }

        if (self.len > 0 and !self.exhausted) {
            const last = self.entries[self.len - 1];
            self.resume_key.clearRetainingCapacity();
            try self.resume_key.appendSlice(self.allocator, last.key);
            self.has_resume = true;
        }
    }

    pub fn next(self: *LiveMemSource) Allocator.Error!?InternalEntry {
        if (self.idx < self.len) {
            const e = self.entries[self.idx];
            self.idx += 1;
            return e;
        }
        if (self.exhausted) return null;
        try self.refill(null);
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

    pub fn seek(self: *LevelConcatSource, start_key: []const u8) SstableError!void {
        if (self.current_iter) |*it| {
            it.deinit();
            self.current_iter = null;
        }
        self.file_idx = findStartFile(self.readers, start_key);
        while (self.file_idx < self.readers.len) {
            const r = self.readers[self.file_idx];
            if (r.blocks.len == 0) {
                self.file_idx += 1;
                continue;
            }
            var it = r.iterator();
            errdefer it.deinit();
            if (start_key.len > 0) {
                try it.seek(start_key);
            } else {
                try it.seekToFirst();
            }
            self.current_iter = it;
            return;
        }
    }

    pub fn next(self: *LevelConcatSource) SstableError!?InternalEntry {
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
                errdefer it.deinit();
                try it.seekToFirst();
                self.current_iter = it;
                break;
            }
        }
        return null;
    }
};

const SourceKind = union(enum) {
    mem: MemTable.Iterator,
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
        switch (self.kind) {
            .mem => |*it| {
                self.current = it.next();
            },
            .live_mem => |lm| {
                self.current = try lm.next();
            },
            .sst => |*it| {
                self.current = try it.next();
            },
            .level_concat => |*lc| {
                self.current = try lc.next();
            },
        }
    }
};

/// Snapshot-aware merging iterator over active MemTable, immutable MemTables, and L0..Ln SSTables.
/// Respects point tombstones, MVCC `snapshot_seq` visibility, and `RangeTombstone`s.
pub const SnapshotIterator = struct {
    allocator: Allocator,
    snapshot_seq: u64,
    end_key: []u8,
    sources: std.ArrayList(MergeSource) = .empty,
    range_tombstones: std.ArrayList(RangeTombstone) = .empty,
    last_user_key: std.ArrayList(u8) = .empty,
    has_last_key: bool = false,
    cur_val_buf: std.ArrayList(u8) = .empty,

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
            .end_key = try allocator.dupe(u8, end_key),
        };
        errdefer self.deinit();

        var rank: usize = 0;

        if (live_mem) |lm_cfg| {
            for (lm_cfg.range_tombstones) |rt| {
                if (rt.seq <= snapshot_seq) {
                    try self.range_tombstones.append(allocator, rt);
                }
            }
            const lm = try LiveMemSource.create(allocator, lm_cfg, start_key, self.end_key);
            errdefer lm.destroy();
            const first = try lm.next();
            try self.sources.append(allocator, .{
                .kind = .{ .live_mem = lm },
                .rank = rank,
                .current = first,
            });
            rank += 1;
        }

        for (memtables) |mem| {
            var it = if (start_key.len > 0) mem.seekIterator(start_key) else mem.iterator();
            const first = it.next();
            try self.sources.append(allocator, .{
                .kind = .{ .mem = it },
                .rank = rank,
                .current = first,
            });
            rank += 1;

            for (mem.range_tombstones.items) |rt| {
                if (rt.seq <= snapshot_seq) {
                    try self.range_tombstones.append(allocator, rt);
                }
            }
        }

        for (sst_readers) |reader| {
            var it = reader.iterator();
            errdefer it.deinit();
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
            rank += 1;

            for (reader.range_tombstones) |rt| {
                if (rt.seq <= snapshot_seq) {
                    try self.range_tombstones.append(allocator, rt);
                }
            }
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
            errdefer lc.deinit();
            const first = try lc.next();
            try self.sources.append(allocator, .{
                .kind = .{ .level_concat = lc },
                .rank = rank,
                .current = first,
            });
            rank += 1;
        }

        return self;
    }

    pub fn deinit(self: *SnapshotIterator) void {
        for (self.sources.items) |*src| src.deinit();
        self.sources.deinit(self.allocator);
        self.range_tombstones.deinit(self.allocator);
        self.last_user_key.deinit(self.allocator);
        self.cur_val_buf.deinit(self.allocator);
        self.allocator.free(self.end_key);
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
    /// Returned slices remain valid until the next call to `next()` or `deinit()`.
    pub fn next(self: *SnapshotIterator) SstableError!?KvView {
        while (true) {
            const idx = self.pickSmallestSource() orelse return null;
            const entry = self.sources.items[idx].current.?;

            if (self.end_key.len > 0 and std.mem.order(u8, entry.key, self.end_key) != .lt) {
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
            self.last_user_key.clearRetainingCapacity();
            try self.last_user_key.appendSlice(self.allocator, entry.key);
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

            const entry_seq = entry.seq;
            self.cur_val_buf.clearRetainingCapacity();
            try self.cur_val_buf.appendSlice(self.allocator, entry.value);
            try self.sources.items[idx].advance();

            return .{
                .key = self.last_user_key.items,
                .value = self.cur_val_buf.items,
                .seq = entry_seq,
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

test "Wave 15: LiveMemSource lazy 64-entry chunking across 200 keys with live concurrent writes and MVCC isolation" {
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

test "Wave 15: LevelConcatSource lazily reads only the active SSTable until EOF" {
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
