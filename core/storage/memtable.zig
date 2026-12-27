const std = @import("std");
const Allocator = std.mem.Allocator;

pub const default_max_memtable_bytes: usize = 4 * 1024 * 1024;
const max_height: usize = 12;

pub const ValueKind = enum(u8) {
    tombstone = 0,
    put = 1,
};

pub const InternalEntry = struct {
    key: []const u8,
    seq: u64,
    kind: ValueKind,
    value: []const u8,
};

pub const RangeTombstone = struct {
    start_key: []const u8,
    end_key: []const u8, // half-open [start_key, end_key); empty end_key = unbounded
    seq: u64,

    pub fn covers(self: RangeTombstone, user_key: []const u8) bool {
        if (std.mem.order(u8, user_key, self.start_key) == .lt) return false;
        if (self.end_key.len == 0) return true;
        return std.mem.order(u8, user_key, self.end_key) == .lt;
    }
};

pub fn compareInternalKeys(
    a_key: []const u8,
    a_seq: u64,
    a_kind: ValueKind,
    b_key: []const u8,
    b_seq: u64,
    b_kind: ValueKind,
) std.math.Order {
    const k_ord = std.mem.order(u8, a_key, b_key);
    if (k_ord != .eq) return k_ord;
    if (a_seq != b_seq) return std.math.order(b_seq, a_seq); // descending seq
    return std.math.order(@backingInt(b_kind), @backingInt(a_kind));
}

const Node = struct {
    key: []const u8,
    seq: u64,
    kind: ValueKind,
    value: []const u8,
    height: u8,
    // Flexible trailing array of `next` pointers allocated from arena
    next_ptr: [*]?*Node,

    fn next(self: *const Node, level: usize) ?*Node {
        return self.next_ptr[level];
    }

    fn setNext(self: *Node, level: usize, node: ?*Node) void {
        self.next_ptr[level] = node;
    }
};

/// Arena-backed ordered SkipList MemTable supporting point puts, tombstones,
/// range tombstones, MVCC snapshot reads, and zero-stall immutable handoff.
pub const MemTable = struct {
    backing_allocator: Allocator,
    arena: std.heap.ArenaAllocator,
    head: *Node,
    current_height: usize = 1,
    max_bytes: usize,
    approx_bytes: usize = 0,
    entry_count: usize = 0,
    frozen: bool = false,
    prng_state: u64,
    ref_count: std.atomic.Value(u32) = .init(1),
    range_tombstones: std.ArrayList(RangeTombstone) = .empty,

    pub fn create(backing_allocator: Allocator, max_bytes: usize, rng_seed: u64) Allocator.Error!*MemTable {
        const self = try backing_allocator.create(MemTable);
        errdefer backing_allocator.destroy(self);

        self.* = .{
            .backing_allocator = backing_allocator,
            .arena = std.heap.ArenaAllocator.init(backing_allocator),
            .head = undefined,
            .max_bytes = max_bytes,
            .prng_state = if (rng_seed == 0) 0x9e3779b97f4a7c15 else rng_seed,
        };
        errdefer self.arena.deinit();

        const alloc = self.arena.allocator();
        self.head = try allocNode(alloc, &.{}, 0, .tombstone, &.{}, max_height);
        return self;
    }

    pub fn retain(self: *MemTable) void {
        _ = self.ref_count.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *MemTable) void {
        const prev = self.ref_count.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev == 1) {
            self.destroyNow();
        }
    }

    pub fn refCount(self: *const MemTable) u32 {
        return self.ref_count.load(.acquire);
    }

    pub fn destroy(self: *MemTable) void {
        self.release();
    }

    fn destroyNow(self: *MemTable) void {
        const backing = self.backing_allocator;
        self.arena.deinit();
        backing.destroy(self);
    }

    fn allocNode(
        alloc: Allocator,
        key: []const u8,
        seq: u64,
        kind: ValueKind,
        value: []const u8,
        height: usize,
    ) Allocator.Error!*Node {
        const node = try alloc.create(Node);
        const nexts = try alloc.alloc(?*Node, height);
        @memset(nexts, null);
        node.* = .{
            .key = key,
            .seq = seq,
            .kind = kind,
            .value = value,
            .height = @intCast(height),
            .next_ptr = nexts.ptr,
        };
        return node;
    }

    fn randomHeight(self: *MemTable) usize {
        var h: usize = 1;
        while (h < max_height) {
            self.prng_state ^= self.prng_state >> 12;
            self.prng_state ^= self.prng_state << 25;
            self.prng_state ^= self.prng_state >> 27;
            const r = self.prng_state *% 0x2545F4914F6CDD1D;
            if ((r & 3) != 0) break; // p = 1/4
            h += 1;
        }
        return h;
    }

    pub fn isFull(self: *const MemTable) bool {
        return self.approx_bytes >= self.max_bytes;
    }

    pub fn freeze(self: *MemTable) void {
        self.frozen = true;
    }

    pub fn isEmpty(self: *const MemTable) bool {
        return self.entry_count == 0 and self.range_tombstones.items.len == 0;
    }

    /// Inserts or updates a point entry `(key, seq, kind, value)`.
    /// If an entry with exact `(key, seq)` already exists (within the same atomic batch), updates it in place.
    pub fn put(self: *MemTable, key: []const u8, seq: u64, kind: ValueKind, value: []const u8) Allocator.Error!void {
        std.debug.assert(!self.frozen);
        const alloc = self.arena.allocator();

        var prev: [max_height]*Node = undefined;
        var cur: *Node = self.head;
        var lvl: usize = self.current_height;
        while (lvl > 0) {
            lvl -= 1;
            while (cur.next(lvl)) |nxt| {
                const ord = compareInternalKeys(nxt.key, nxt.seq, nxt.kind, key, seq, kind);
                if (ord == .lt) {
                    cur = nxt;
                } else {
                    break;
                }
            }
            prev[lvl] = cur;
        }

        // Check if exact (key, seq) already exists at prev[0].next(0) or nearby same-key-same-seq
        if (prev[0].next(0)) |cand| {
            if (cand.seq == seq and std.mem.eql(u8, cand.key, key)) {
                cand.kind = kind;
                cand.value = if (kind == .put) try alloc.dupe(u8, value) else &.{};
                self.approx_bytes += value.len;
                return;
            }
        }
        // Also check if prev[0] itself has same (key, seq) due to kind ordering
        if (prev[0] != self.head and prev[0].seq == seq and std.mem.eql(u8, prev[0].key, key)) {
            prev[0].kind = kind;
            prev[0].value = if (kind == .put) try alloc.dupe(u8, value) else &.{};
            self.approx_bytes += value.len;
            return;
        }

        const k_dup = try alloc.dupe(u8, key);
        const v_dup = if (kind == .put) try alloc.dupe(u8, value) else &.{};

        const h = self.randomHeight();
        if (h > self.current_height) {
            for (self.current_height..h) |i| {
                prev[i] = self.head;
            }
            self.current_height = h;
        }

        const node = try allocNode(alloc, k_dup, seq, kind, v_dup, h);
        for (0..h) |i| {
            node.setNext(i, prev[i].next(i));
            prev[i].setNext(i, node);
        }

        self.entry_count += 1;
        self.approx_bytes += @sizeOf(Node) + h * @sizeOf(?*Node) + k_dup.len + v_dup.len;
    }

    pub fn addRangeTombstone(self: *MemTable, start_key: []const u8, end_key: []const u8, seq: u64) Allocator.Error!void {
        std.debug.assert(!self.frozen);
        if (end_key.len > 0 and std.mem.order(u8, start_key, end_key) != .lt) return;
        const alloc = self.arena.allocator();
        const sk = try alloc.dupe(u8, start_key);
        const ek = try alloc.dupe(u8, end_key);
        try self.range_tombstones.append(alloc, .{
            .start_key = sk,
            .end_key = ek,
            .seq = seq,
        });
        self.approx_bytes += @sizeOf(RangeTombstone) + sk.len + ek.len;
    }

    pub fn maxCoveringRangeTombstone(self: *const MemTable, user_key: []const u8, snapshot_seq: u64) ?u64 {
        var best: ?u64 = null;
        for (self.range_tombstones.items) |rt| {
            if (rt.seq > snapshot_seq) continue;
            if (!rt.covers(user_key)) continue;
            if (best == null or rt.seq > best.?) {
                best = rt.seq;
            }
        }
        return best;
    }

    pub const LookupResult = union(enum) {
        not_found,
        deleted: u64, // seq of deletion
        found: struct {
            value: []const u8,
            seq: u64,
        },
    };

    /// Looks up `user_key` at `snapshot_seq` within this MemTable (including RangeTombstones).
    pub fn get(self: *const MemTable, user_key: []const u8, snapshot_seq: u64) LookupResult {
        const rt_seq = self.maxCoveringRangeTombstone(user_key, snapshot_seq);

        // Seek first node with key >= user_key and seq <= snapshot_seq
        var cur: *const Node = self.head;
        var lvl: usize = self.current_height;
        while (lvl > 0) {
            lvl -= 1;
            while (cur.next(lvl)) |nxt| {
                const ord = compareInternalKeys(nxt.key, nxt.seq, nxt.kind, user_key, snapshot_seq, .put);
                if (ord == .lt) {
                    cur = nxt;
                } else {
                    break;
                }
            }
        }

        if (cur.next(0)) |cand| {
            if (std.mem.eql(u8, cand.key, user_key) and cand.seq <= snapshot_seq) {
                if (rt_seq) |rseq| {
                    if (rseq > cand.seq) {
                        return .{ .deleted = rseq };
                    }
                }
                if (cand.kind == .tombstone) {
                    return .{ .deleted = cand.seq };
                }
                return .{ .found = .{ .value = cand.value, .seq = cand.seq } };
            }
        }

        if (rt_seq) |rseq| {
            return .{ .deleted = rseq };
        }
        return .not_found;
    }

    pub const Iterator = struct {
        current: ?*const Node,

        pub fn next(self: *Iterator) ?InternalEntry {
            const n = self.current orelse return null;
            self.current = n.next(0);
            return .{
                .key = n.key,
                .seq = n.seq,
                .kind = n.kind,
                .value = n.value,
            };
        }

        pub fn peek(self: *const Iterator) ?InternalEntry {
            const n = self.current orelse return null;
            return .{
                .key = n.key,
                .seq = n.seq,
                .kind = n.kind,
                .value = n.value,
            };
        }
    };

    pub fn iterator(self: *const MemTable) Iterator {
        return .{ .current = self.head.next(0) };
    }

    pub fn seekIterator(self: *const MemTable, start_key: []const u8) Iterator {
        if (start_key.len == 0) return self.iterator();
        var cur: *const Node = self.head;
        var lvl: usize = self.current_height;
        while (lvl > 0) {
            lvl -= 1;
            while (cur.next(lvl)) |nxt| {
                const ord = std.mem.order(u8, nxt.key, start_key);
                if (ord == .lt) {
                    cur = nxt;
                } else {
                    break;
                }
            }
        }
        return .{ .current = cur.next(0) };
    }
};

test "MemTable SkipList ordering, MVCC versions, range tombstones, and arena cleanup" {
    const testing = std.testing;
    const mem = try MemTable.create(testing.allocator, 1024 * 1024, 42);
    defer mem.destroy();

    try mem.put("b", 1, .put, "b1");
    try mem.put("a", 2, .put, "a2");
    try mem.put("c", 3, .put, "c3");
    try mem.put("b", 4, .put, "b4");
    try mem.put("a", 5, .tombstone, "");
    try mem.addRangeTombstone("b", "d", 6);
    try mem.put("c", 7, .put, "c7");

    // Snapshot 1: b=b1, a=absent, c=absent
    try testing.expectEqualStrings("b1", mem.get("b", 1).found.value);
    try testing.expect(mem.get("a", 1) == .not_found);

    // Snapshot 4: a=a2, b=b4, c=c3
    try testing.expectEqualStrings("a2", mem.get("a", 4).found.value);
    try testing.expectEqualStrings("b4", mem.get("b", 4).found.value);
    try testing.expectEqualStrings("c3", mem.get("c", 4).found.value);

    // Snapshot 5: a deleted at 5
    try testing.expectEqual(@as(u64, 5), mem.get("a", 5).deleted);

    // Snapshot 6: range [b, d) deleted at 6
    try testing.expectEqual(@as(u64, 6), mem.get("b", 6).deleted);
    try testing.expectEqual(@as(u64, 6), mem.get("c", 6).deleted);

    // Snapshot 7: c recreated at 7 > range tombstone 6; b still deleted
    try testing.expectEqualStrings("c7", mem.get("c", 7).found.value);
    try testing.expectEqual(@as(u64, 6), mem.get("b", 7).deleted);

    // Verify iterator order: key ASC, seq DESC
    var it = mem.iterator();
    const first = it.next().?;
    try testing.expectEqualStrings("a", first.key);
    try testing.expectEqual(@as(u64, 5), first.seq);
    const second = it.next().?;
    try testing.expectEqualStrings("a", second.key);
    try testing.expectEqual(@as(u64, 2), second.seq);
}

test "D6: MemTable per-memtable atomic refcounting retains and frees independently" {
    const testing = std.testing;
    const mem = try MemTable.create(testing.allocator, 4096, 77);
    try testing.expectEqual(@as(u32, 1), mem.refCount());
    try mem.put("k", 1, .put, "v");
    mem.freeze();

    mem.retain();
    try testing.expectEqual(@as(u32, 2), mem.refCount());
    // Releasing the engine's reference keeps memtable alive for the remaining reader.
    mem.release();
    try testing.expectEqual(@as(u32, 1), mem.refCount());
    try testing.expectEqualStrings("v", mem.get("k", 1).found.value);
    // Final release frees immediately without leaking.
    mem.release();
}
