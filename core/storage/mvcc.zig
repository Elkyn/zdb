const std = @import("std");
const Allocator = std.mem.Allocator;
const mem_mod = @import("memtable.zig");
const sst_mod = @import("sstable.zig");

const MemTable = mem_mod.MemTable;
const InternalEntry = mem_mod.InternalEntry;
const RangeTombstone = mem_mod.RangeTombstone;
const ValueKind = mem_mod.ValueKind;
const SstableReader = sst_mod.SstableReader;
const SstableError = sst_mod.SstableError;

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

const SourceKind = union(enum) {
    mem: MemTable.Iterator,
    sst: SstableReader.Iterator,
};

const MergeSource = struct {
    kind: SourceKind,
    rank: usize,
    current: ?InternalEntry = null,

    fn deinit(self: *MergeSource) void {
        switch (self.kind) {
            .mem => {},
            .sst => |*it| it.deinit(),
        }
    }

    fn advance(self: *MergeSource) SstableError!void {
        switch (self.kind) {
            .mem => |*it| {
                self.current = it.next();
            },
            .sst => |*it| {
                self.current = try it.next();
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
        var self = SnapshotIterator{
            .allocator = allocator,
            .snapshot_seq = snapshot_seq,
            .end_key = try allocator.dupe(u8, end_key),
        };
        errdefer self.deinit();

        var rank: usize = 0;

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
