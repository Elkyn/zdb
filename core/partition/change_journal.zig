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
    pub fn appendToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        ev: ChangeEvent,
    ) anyerror!void {
        const key = try storage_codec.encodeChangeJournalKey(allocator, ev.partition_id, ev.revision, ev.ordinal);
        defer allocator.free(key);
        const val = try storage_codec.encodeChangeEventValue(allocator, ev);
        defer allocator.free(val);
        try batch.put(key, val);
    }

    pub fn readGcFloor(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        snapshot_seq: ?u64,
    ) anyerror!u64 {
        const key = try storage_codec.encodeMetaKey(allocator, partition_id, gc_floor_meta_key);
        defer allocator.free(key);
        const raw = (try lsm.getWithAllocator(allocator, key, snapshot_seq)) orelse return 0;
        defer allocator.free(raw);
        if (raw.len < 8) return 0;
        return std.mem.readInt(u64, raw[0..8], .big);
    }

    pub fn writeGcFloorToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        gc_floor_revision: u64,
    ) Allocator.Error!void {
        const key = try storage_codec.encodeMetaKey(allocator, partition_id, gc_floor_meta_key);
        defer allocator.free(key);
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, gc_floor_revision, .big);
        try batch.put(key, &buf);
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
    pub fn scanFromBounded(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        after_revision: u64,
        snapshot_seq: ?u64,
        budget: ScanBudget,
    ) anyerror!BoundedScanResult {
        try checkRetention(allocator, lsm, partition_id, after_revision, snapshot_seq);

        if (after_revision == std.math.maxInt(u64)) {
            return .{
                .events = try allocator.alloc(ChangeEvent, 0),
                .truncated = false,
                .last_revision = after_revision,
            };
        }

        const start_rev = after_revision + 1;
        const start_key = try storage_codec.encodeChangeJournalKey(allocator, partition_id, start_rev, 0);
        defer allocator.free(start_key);

        const end_key = try encodeJournalPartitionEndKey(allocator, partition_id);
        defer allocator.free(end_key);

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
        var truncated = false;

        while (try it.next()) |kv| {
            if (scanned_keys >= budget.max_scanned_keys or events.items.len >= budget.max_events) {
                truncated = true;
                break;
            }
            const entry_bytes = kv.key.len + kv.value.len;
            if (events.items.len > 0 and (entry_bytes > budget.max_bytes or used_bytes > budget.max_bytes - entry_bytes)) {
                truncated = true;
                break;
            }
            scanned_keys += 1;
            used_bytes +|= entry_bytes;

            const parsed = try decodeJournalKeySuffix(allocator, kv.key, partition_id);
            const ev = try storage_codec.decodeChangeEventValue(
                allocator,
                partition_id,
                parsed.revision,
                parsed.ordinal,
                kv.value,
            );
            last_rev = parsed.revision;
            try events.append(allocator, ev);
        }

        return .{
            .events = try events.toOwnedSlice(allocator),
            .truncated = truncated,
            .last_revision = last_rev,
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
        const start_key = try storage_codec.encodeChangeJournalKey(allocator, partition_id, start_rev, 0);
        defer allocator.free(start_key);

        const end_key = try encodeJournalPartitionEndKey(allocator, partition_id);
        defer allocator.free(end_key);

        var it = try lsm.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        var events: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (events.items) |ev| ev.deinit(allocator);
            events.deinit(allocator);
        }

        while (try it.next()) |kv| {
            const parsed = try decodeJournalKeySuffix(allocator, kv.key, partition_id);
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
        const start_key = try storage_codec.encodeChangeJournalKey(allocator, partition_id, start_rev, 0);
        defer allocator.free(start_key);

        const end_key = if (max_revision_inclusive == std.math.maxInt(u64))
            try encodeJournalPartitionEndKey(allocator, partition_id)
        else
            try storage_codec.encodeChangeJournalKey(allocator, partition_id, max_revision_inclusive + 1, 0);
        defer allocator.free(end_key);

        var it = try lsm.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        var events: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (events.items) |ev| ev.deinit(allocator);
            events.deinit(allocator);
        }

        while (try it.next()) |kv| {
            const parsed = try decodeJournalKeySuffix(allocator, kv.key, partition_id);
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

/// Constructs an exclusive upper bound `0x03 | enc_bytes_no_term(partition_id) | 0x00 | 0x01`,
/// which is strictly greater than all keys `0x03 | enc_bytes(partition_id) | ...` (which have `0x00, 0x00`)
/// and strictly less than any longer `partition_id` sharing the same prefix (which have non-zero or `0x00, 0xFF`).
fn encodeJournalPartitionEndKey(allocator: Allocator, partition_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.change_journal));
    try storage_codec.encodeBytesNoTerm(&buf, allocator, partition_id);
    try buf.appendSlice(allocator, &.{ 0x00, 0x01 });
    return buf.toOwnedSlice(allocator);
}

fn decodeJournalKeySuffix(
    allocator: Allocator,
    key: []const u8,
    expected_partition_id: []const u8,
) anyerror!struct { revision: u64, ordinal: u32 } {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.change_journal)) {
        return error.InvalidEncoding;
    }
    var pos: usize = 1;
    const pid = try storage_codec.decodeBytes(key, &pos, allocator);
    defer allocator.free(pid);
    if (!std.mem.eql(u8, pid, expected_partition_id)) return error.InvalidEncoding;
    if (pos + 12 > key.len) return error.UnexpectedEof;
    const revision = std.mem.readInt(u64, key[pos..][0..8], .big);
    pos += 8;
    const ordinal = std.mem.readInt(u32, key[pos..][0..4], .big);
    return .{ .revision = revision, .ordinal = ordinal };
}
