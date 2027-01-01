const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");

const ChangeEvent = model.ChangeEvent;
const storage_codec = codec.storage_codec;
const WriteBatch = storage.WriteBatch;
const LsmEngine = storage.LsmEngine;

pub const JournalError = error{
    CursorExpired,
    OutOfMemory,
};

pub const ScanBudget = struct {
    max_events: usize = 2048,
    max_bytes: usize = 4 * 1024 * 1024,
    max_scanned_keys: usize = 8192,
};

pub const BoundedScanResult = struct {
    events: []ChangeEvent,
    truncated: bool,
    last_revision: u64,
    last_ordinal: u32 = std.math.maxInt(u32),

    pub fn deinit(self: BoundedScanResult, allocator: Allocator) void {
        ChangeJournal.freeEvents(allocator, self.events);
    }
};

pub const gc_floor_meta_key: []const u8 = "gc_floor_revision";
pub const next_revision_meta_key: []const u8 = "next_revision";
pub const next_tx_id_meta_key: []const u8 = "next_tx_id";
pub const security_version_meta_key: []const u8 = "security_version";

/// Reads and writes `0x03 | enc_bytes(partition_id) | revision (u64 BE) | ordinal (u32 BE) -> ChangeEvent`
/// and enforces journal retention floor (`gc_floor_revision` in `0x05`).
pub const ChangeJournal = struct {
    /// Pre-encoded `0x03 | enc_bytes(partition_id)` prefix with inline stack storage
    /// (heap fallback only for unusually long partition IDs) so journal appends and scans
    /// avoid re-encoding/decoding `partition_id` on every entry.
    pub const JournalPrefix = struct {
        stack_buf: [128]u8 = undefined,
        heap_buf: ?[]u8 = null,
        len: usize = 0,

        pub fn init(allocator: Allocator, partition_id: []const u8) Allocator.Error!JournalPrefix {
            var self = JournalPrefix{};
            var escaped_len: usize = 1 + 2; // 0x03 + 0x00, 0x00 terminator
            for (partition_id) |b| {
                escaped_len += if (b == 0x00) 2 else 1;
            }
            const dst: []u8 = if (escaped_len <= self.stack_buf.len)
                self.stack_buf[0..escaped_len]
            else blk: {
                const h = try allocator.alloc(u8, escaped_len);
                self.heap_buf = h;
                break :blk h;
            };
            var pos: usize = 0;
            dst[pos] = @backingInt(storage_codec.KeyFamily.change_journal);
            pos += 1;
            for (partition_id) |b| {
                if (b == 0x00) {
                    dst[pos] = 0x00;
                    dst[pos + 1] = 0xFF;
                    pos += 2;
                } else {
                    dst[pos] = b;
                    pos += 1;
                }
            }
            dst[pos] = 0x00;
            dst[pos + 1] = 0x00;
            self.len = escaped_len;
            return self;
        }

        pub fn deinit(self: *JournalPrefix, allocator: Allocator) void {
            if (self.heap_buf) |h| {
                allocator.free(h);
                self.heap_buf = null;
            }
        }

        pub inline fn bytes(self: *const JournalPrefix) []const u8 {
            if (self.heap_buf) |h| return h;
            return self.stack_buf[0..self.len];
        }

        /// Encodes `0x03 | enc_bytes(partition_id) | revision(u64 BE) | ordinal(u32 BE)`
        /// in a single exact allocation.
        pub fn encodeKeyAlloc(self: *const JournalPrefix, allocator: Allocator, revision: u64, ordinal: u32) Allocator.Error![]u8 {
            const pfx = self.bytes();
            const out = try allocator.alloc(u8, pfx.len + 12);
            @memcpy(out[0..pfx.len], pfx);
            std.mem.writeInt(u64, out[pfx.len..][0..8], revision, .big);
            std.mem.writeInt(u32, out[pfx.len + 8 ..][0..4], ordinal, .big);
            return out;
        }

        /// Encodes `0x03 | enc_bytes(partition_id) | revision(u64 BE) | ordinal(u32 BE)` into
        /// `stack_buf` when it fits, or allocates into `heap_out` otherwise.
        fn encodeKeyBuffered(
            self: *const JournalPrefix,
            stack_buf: []u8,
            heap_out: *?[]u8,
            allocator: Allocator,
            revision: u64,
            ordinal: u32,
        ) Allocator.Error![]const u8 {
            const pfx = self.bytes();
            const total = pfx.len + 12;
            const dst: []u8 = if (total <= stack_buf.len)
                stack_buf[0..total]
            else blk: {
                const h = try allocator.alloc(u8, total);
                heap_out.* = h;
                break :blk h;
            };
            @memcpy(dst[0..pfx.len], pfx);
            std.mem.writeInt(u64, dst[pfx.len..][0..8], revision, .big);
            std.mem.writeInt(u32, dst[pfx.len + 8 ..][0..4], ordinal, .big);
            return dst;
        }

        /// Encodes exclusive partition end key `0x03 | enc_bytes_no_term(partition_id) | 0x00 | 0x01`.
        pub fn encodeEndKeyAlloc(self: *const JournalPrefix, allocator: Allocator) Allocator.Error![]u8 {
            const pfx = self.bytes();
            const out = try allocator.dupe(u8, pfx);
            out[out.len - 1] = 0x01;
            return out;
        }

        fn encodeEndKeyBuffered(
            self: *const JournalPrefix,
            stack_buf: []u8,
            heap_out: *?[]u8,
            allocator: Allocator,
        ) Allocator.Error![]const u8 {
            const pfx = self.bytes();
            const dst: []u8 = if (pfx.len <= stack_buf.len)
                stack_buf[0..pfx.len]
            else blk: {
                const h = try allocator.alloc(u8, pfx.len);
                heap_out.* = h;
                break :blk h;
            };
            @memcpy(dst, pfx);
            dst[dst.len - 1] = 0x01;
            return dst;
        }
    };

    pub fn appendToBatchWithPrefix(
        batch: *WriteBatch,
        prefix: *const JournalPrefix,
        ev: ChangeEvent,
    ) anyerror!void {
        const key = try prefix.encodeKeyAlloc(batch.allocator, ev.revision, ev.ordinal);
        errdefer batch.allocator.free(key);
        const val = try storage_codec.encodeChangeEventValue(batch.allocator, ev);
        errdefer batch.allocator.free(val);
        try batch.putOwned(key, val);
    }

    pub fn appendToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        ev: ChangeEvent,
    ) anyerror!void {
        var prefix = try JournalPrefix.init(allocator, ev.partition_id);
        defer prefix.deinit(allocator);
        try appendToBatchWithPrefix(batch, &prefix, ev);
    }

    pub fn readGcFloor(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        snapshot_seq: ?u64,
    ) anyerror!u64 {
        var key_stack_buf: [256]u8 = undefined;
        var key_fba = std.heap.FixedBufferAllocator.init(&key_stack_buf);
        var key_heap: ?[]u8 = null;
        defer if (key_heap) |kh| allocator.free(kh);

        const key: []const u8 = storage_codec.encodeMetaKey(key_fba.allocator(), partition_id, gc_floor_meta_key) catch blk: {
            const kh = try storage_codec.encodeMetaKey(allocator, partition_id, gc_floor_meta_key);
            key_heap = kh;
            break :blk kh;
        };

        const MetaCtx = struct {
            out: u64 = 0,
            fn onBytes(ctx: *@This(), raw: []const u8) anyerror!void {
                if (raw.len >= 8) {
                    ctx.out = std.mem.readInt(u64, raw[0..8], .big);
                }
            }
        };
        var ctx = MetaCtx{};
        _ = try lsm.getPinnedWithCallback(key, snapshot_seq, &ctx, MetaCtx.onBytes);
        return ctx.out;
    }

    pub fn writeGcFloorToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        gc_floor_revision: u64,
    ) Allocator.Error!void {
        _ = allocator;
        const key = try storage_codec.encodeMetaKey(batch.allocator, partition_id, gc_floor_meta_key);
        errdefer batch.allocator.free(key);
        const val = try batch.allocator.alloc(u8, 8);
        errdefer batch.allocator.free(val);
        std.mem.writeInt(u64, val[0..8], gc_floor_revision, .big);
        try batch.putOwned(key, val);
    }

    /// Checks if `R+1..live` is retained for a cursor/snapshot at `after_revision = R`.
    /// Returns `error.CursorExpired` if `after_revision < gc_floor_revision`.
    pub fn checkRetention(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        snapshot_seq: ?u64,
    ) anyerror!void {
        const gc_floor = try readGcFloor(allocator, lsm, partition_id, snapshot_seq);
        if (after_revision < gc_floor) {
            return error.CursorExpired;
        }
    }

    /// Scans `ChangeEvent`s for `partition_id` with `revision > after_revision` at `snapshot_seq`
    /// subject to strict event, decoded-byte, and scanned-key budgets to prevent resource exhaustion.
    /// Guarantees atomic revision boundaries whenever earlier complete revisions exist in the page,
    /// and exposes `last_ordinal` so single transactions exceeding budget can be paginated losslessly.
    pub fn scanFromBounded(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        snapshot_seq: ?u64,
        budget: ScanBudget,
    ) anyerror!BoundedScanResult {
        return scanFromBoundedCursor(allocator, lsm, partition_id, after_revision, null, snapshot_seq, budget);
    }

    /// Cursor-resumable bounded scan starting strictly after `(after_revision, after_ordinal)`.
    /// - When `after_ordinal == null` (or `maxInt(u32)`): starts at `(after_revision + 1, 0)`.
    /// - When `after_ordinal == ord < maxInt(u32)`: starts at `(after_revision, ord + 1)`.
    /// Never silently drops remaining ordinals of a revision:
    /// - If budget is hit mid-revision and complete earlier revisions were already collected,
    ///   trims back to the last complete revision (`last_ordinal = maxInt(u32)`, `truncated = true`).
    /// - If the very first revision in this page alone exceeds budget, returns its partial prefix
    ///   with `last_revision = rev`, `last_ordinal = last_emitted_ordinal`, `truncated = true`.
    pub fn scanFromBoundedCursor(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        after_ordinal: ?u32,
        snapshot_seq: ?u64,
        budget: ScanBudget,
    ) anyerror!BoundedScanResult {
        const gc_floor = try readGcFloor(allocator, lsm, partition_id, snapshot_seq);
        const resume_in_revision = if (after_ordinal) |ord| ord < std.math.maxInt(u32) else false;
        if (resume_in_revision) {
            if (gc_floor > 0 and after_revision <= gc_floor) return error.CursorExpired;
        } else {
            if (after_revision < gc_floor) return error.CursorExpired;
        }

        const start_rev: u64 = if (resume_in_revision)
            after_revision
        else blk: {
            if (after_revision == std.math.maxInt(u64)) {
                return .{
                    .events = try allocator.alloc(ChangeEvent, 0),
                    .truncated = false,
                    .last_revision = after_revision,
                    .last_ordinal = std.math.maxInt(u32),
                };
            }
            break :blk after_revision + 1;
        };
        const start_ord: u32 = if (resume_in_revision) after_ordinal.? + 1 else 0;

        var prefix = try JournalPrefix.init(allocator, partition_id);
        defer prefix.deinit(allocator);
        const pfx_bytes = prefix.bytes();

        var start_stack: [144]u8 = undefined;
        var start_heap: ?[]u8 = null;
        defer if (start_heap) |h| allocator.free(h);
        const start_key = try prefix.encodeKeyBuffered(&start_stack, &start_heap, allocator, start_rev, start_ord);

        var end_stack: [144]u8 = undefined;
        var end_heap: ?[]u8 = null;
        defer if (end_heap) |h| allocator.free(h);
        const end_key = try prefix.encodeEndKeyBuffered(&end_stack, &end_heap, allocator);

        var it = try lsm.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        var events: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (events.items) |ev| ev.deinit(allocator);
            events.deinit(allocator);
        }

        var scanned_keys: usize = 0;
        var used_bytes: usize = 0;
        var last_rev: u64 = after_revision;
        var last_ord: u32 = after_ordinal orelse std.math.maxInt(u32);
        var truncated = false;

        while (try it.next()) |kv| {
            const entry_bytes = kv.key.len + kv.value.len;
            const hit_budget = scanned_keys >= budget.max_scanned_keys or
                events.items.len >= budget.max_events or
                (events.items.len > 0 and (entry_bytes > budget.max_bytes or used_bytes > budget.max_bytes - entry_bytes));

            const parsed = try decodeJournalKeySuffixWithPrefix(kv.key, pfx_bytes);

            if (hit_budget) {
                truncated = true;
                if (events.items.len > 0) {
                    const tail_rev = events.items[events.items.len - 1].revision;
                    if (parsed.revision != tail_rev) {
                        // Clean revision boundary: all events of `tail_rev` were already collected.
                        last_rev = tail_rev;
                        last_ord = std.math.maxInt(u32);
                    } else if (events.items[0].revision < tail_rev) {
                        // Hit budget mid-revision, and we have complete earlier revisions:
                        // trim back to the last complete revision so revision boundaries stay atomic.
                        var keep_len = events.items.len;
                        while (keep_len > 0 and events.items[keep_len - 1].revision == tail_rev) {
                            keep_len -= 1;
                            events.items[keep_len].deinit(allocator);
                        }
                        events.items.len = keep_len;
                        last_rev = events.items[keep_len - 1].revision;
                        last_ord = std.math.maxInt(u32);
                    } else {
                        // Single revision alone exceeds budget: return partial slice with exact ordinal cursor.
                        last_rev = tail_rev;
                        last_ord = events.items[events.items.len - 1].ordinal;
                    }
                }
                break;
            }

            scanned_keys += 1;
            used_bytes +|= entry_bytes;

            const ev = try storage_codec.decodeChangeEventValue(
                allocator,
                partition_id,
                parsed.revision,
                parsed.ordinal,
                kv.value,
            );
            last_rev = parsed.revision;
            last_ord = std.math.maxInt(u32);
            try events.append(allocator, ev);
        }

        return .{
            .events = try events.toOwnedSlice(allocator),
            .truncated = truncated,
            .last_revision = last_rev,
            .last_ordinal = last_ord,
        };
    }

    /// Scans `ChangeEvent`s for `partition_id` with `revision > after_revision` at `snapshot_seq`.
    /// Enforces retention floor (`after_revision < gc_floor_revision` -> `error.CursorExpired`).
    pub fn scanFrom(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        snapshot_seq: ?u64,
    ) anyerror![]ChangeEvent {
        try checkRetention(allocator, lsm, partition_id, after_revision, snapshot_seq);

        if (after_revision == std.math.maxInt(u64)) {
            return try allocator.alloc(ChangeEvent, 0);
        }

        const start_rev = after_revision + 1;
        var prefix = try JournalPrefix.init(allocator, partition_id);
        defer prefix.deinit(allocator);
        const pfx_bytes = prefix.bytes();

        var start_stack: [144]u8 = undefined;
        var start_heap: ?[]u8 = null;
        defer if (start_heap) |h| allocator.free(h);
        const start_key = try prefix.encodeKeyBuffered(&start_stack, &start_heap, allocator, start_rev, 0);

        var end_stack: [144]u8 = undefined;
        var end_heap: ?[]u8 = null;
        defer if (end_heap) |h| allocator.free(h);
        const end_key = try prefix.encodeEndKeyBuffered(&end_stack, &end_heap, allocator);

        var it = try lsm.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        var events: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (events.items) |ev| ev.deinit(allocator);
            events.deinit(allocator);
        }

        while (try it.next()) |kv| {
            const parsed = try decodeJournalKeySuffixWithPrefix(kv.key, pfx_bytes);
            const ev = try storage_codec.decodeChangeEventValue(
                allocator,
                partition_id,
                parsed.revision,
                parsed.ordinal,
                kv.value,
            );
            try events.append(allocator, ev);
        }

        return events.toOwnedSlice(allocator);
    }

    /// Streaming iterator over `ChangeEvent`s in `[after_revision + 1, max_revision_inclusive]`.
    /// Decodes only one event at a time so callers never materialize unbounded journal slices.
    pub const RangeStream = struct {
        allocator: Allocator,
        partition_id: []const u8,
        it: ?storage.SnapshotIterator = null,
        start_key: ?[]u8 = null,
        end_key: ?[]u8 = null,

        pub const NextItem = struct {
            event: ChangeEvent,
            encoded_bytes: usize,
        };

        pub fn deinit(self: *RangeStream) void {
            if (self.it) |*iter| iter.deinit();
            if (self.start_key) |k| self.allocator.free(k);
            if (self.end_key) |k| self.allocator.free(k);
            self.it = null;
            self.start_key = null;
            self.end_key = null;
        }

        pub fn next(self: *RangeStream) anyerror!?NextItem {
            const iter = if (self.it) |*i| i else return null;
            const kv = (try iter.next()) orelse return null;
            const sk = self.start_key.?;
            const parsed = try decodeJournalKeySuffixWithPrefix(kv.key, sk[0 .. sk.len - 12]);
            const ev = try storage_codec.decodeChangeEventValue(
                self.allocator,
                self.partition_id,
                parsed.revision,
                parsed.ordinal,
                kv.value,
            );
            return .{
                .event = ev,
                .encoded_bytes = kv.key.len + kv.value.len,
            };
        }
    };

    /// Opens a streaming iterator over `ChangeEvent`s for `partition_id` within
    /// `[after_revision + 1, max_revision_inclusive]`.
    pub fn streamRange(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        max_revision_inclusive: u64,
        snapshot_seq: ?u64,
    ) anyerror!RangeStream {
        try checkRetention(allocator, lsm, partition_id, after_revision, snapshot_seq);
        if (after_revision >= max_revision_inclusive) {
            return .{
                .allocator = allocator,
                .partition_id = partition_id,
            };
        }

        const start_rev = after_revision + 1;
        var prefix = try JournalPrefix.init(allocator, partition_id);
        defer prefix.deinit(allocator);

        const start_key = try prefix.encodeKeyAlloc(allocator, start_rev, 0);
        errdefer allocator.free(start_key);

        const end_key = if (max_revision_inclusive == std.math.maxInt(u64))
            try prefix.encodeEndKeyAlloc(allocator)
        else
            try prefix.encodeKeyAlloc(allocator, max_revision_inclusive + 1, 0);
        errdefer allocator.free(end_key);

        const it = try lsm.iterator(start_key, end_key, snapshot_seq);
        return .{
            .allocator = allocator,
            .partition_id = partition_id,
            .it = it,
            .start_key = start_key,
            .end_key = end_key,
        };
    }

    /// Scans `ChangeEvent`s for `partition_id` within `[min_revision_exclusive + 1, max_revision_inclusive]`.
    pub fn scanRange(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        max_revision_inclusive: u64,
        snapshot_seq: ?u64,
    ) anyerror![]ChangeEvent {
        try checkRetention(allocator, lsm, partition_id, after_revision, snapshot_seq);
        if (after_revision >= max_revision_inclusive) {
            return try allocator.alloc(ChangeEvent, 0);
        }

        const start_rev = after_revision + 1;
        var prefix = try JournalPrefix.init(allocator, partition_id);
        defer prefix.deinit(allocator);
        const pfx_bytes = prefix.bytes();

        var start_stack: [144]u8 = undefined;
        var start_heap: ?[]u8 = null;
        defer if (start_heap) |h| allocator.free(h);
        const start_key = try prefix.encodeKeyBuffered(&start_stack, &start_heap, allocator, start_rev, 0);

        var end_stack: [144]u8 = undefined;
        var end_heap: ?[]u8 = null;
        defer if (end_heap) |h| allocator.free(h);
        const end_key = if (max_revision_inclusive == std.math.maxInt(u64))
            try prefix.encodeEndKeyBuffered(&end_stack, &end_heap, allocator)
        else
            try prefix.encodeKeyBuffered(&end_stack, &end_heap, allocator, max_revision_inclusive + 1, 0);

        var it = try lsm.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        var events: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (events.items) |ev| ev.deinit(allocator);
            events.deinit(allocator);
        }

        while (try it.next()) |kv| {
            const parsed = try decodeJournalKeySuffixWithPrefix(kv.key, pfx_bytes);
            const ev = try storage_codec.decodeChangeEventValue(
                allocator,
                partition_id,
                parsed.revision,
                parsed.ordinal,
                kv.value,
            );
            try events.append(allocator, ev);
        }

        return events.toOwnedSlice(allocator);
    }

    pub fn freeEvents(allocator: Allocator, events: []ChangeEvent) void {
        for (events) |ev| ev.deinit(allocator);
        allocator.free(events);
    }
};

fn decodeJournalKeySuffixWithPrefix(
    key: []const u8,
    prefix: []const u8,
) error{ InvalidEncoding, UnexpectedEof }!struct { revision: u64, ordinal: u32 } {
    if (key.len < prefix.len or !std.mem.eql(u8, key[0..prefix.len], prefix)) {
        if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.change_journal)) {
            return error.InvalidEncoding;
        }
        if (key.len < prefix.len and std.mem.eql(u8, key, prefix[0..key.len])) {
            return error.UnexpectedEof;
        }
        return error.InvalidEncoding;
    }
    if (prefix.len + 12 > key.len) return error.UnexpectedEof;
    const revision = std.mem.readInt(u64, key[prefix.len..][0..8], .big);
    const ordinal = std.mem.readInt(u32, key[prefix.len + 8 ..][0..4], .big);
    return .{ .revision = revision, .ordinal = ordinal };
}
