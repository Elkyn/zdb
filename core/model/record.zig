const std = @import("std");
const Allocator = std.mem.Allocator;
const Path = @import("path.zig").Path;
const Value = @import("value.zig").Value;

pub const default_max_payload_bytes: usize = 256 * 1024; // 256 KiB
pub const hard_max_payload_bytes: usize = 1024 * 1024; // 1 MiB hard ceiling
pub const default_max_scan_records: usize = 1_000;
pub const default_max_sync_delete_records: usize = 256;

pub const ErrorCode = enum(u16) {
    ok = 0,
    generation_mismatch = 1,
    record_deleted = 2,
    cas_conflict = 3,
    tx_conflict = 4,
    cross_partition_tx_not_supported = 5,
    type_mismatch = 6,
    numeric_overflow = 7,
    receipt_expired = 8,
    batch_limit_exceeded = 9,
    index_required = 10,
    query_too_expensive = 11,
    too_many_partitions = 12,
    permission_denied = 13,
    cursor_expired = 14,
    force_resync = 15,
    record_too_large = 16,
    schema_validation_failed = 17,
    array_index_limit_exceeded = 18,
    invalid_path = 19,
    invalid_argument = 20,
    not_found = 21,
    not_leader = 22,
    partition_moved = 23,
    partition_split = 24,
    internal_error = 255,

    pub fn name(self: ErrorCode) []const u8 {
        return switch (self) {
            .ok => "OK",
            .generation_mismatch => "GENERATION_MISMATCH",
            .record_deleted => "RECORD_DELETED",
            .cas_conflict => "CAS_CONFLICT",
            .tx_conflict => "TX_CONFLICT",
            .cross_partition_tx_not_supported => "CROSS_PARTITION_TX_NOT_SUPPORTED",
            .type_mismatch => "TYPE_MISMATCH",
            .numeric_overflow => "NUMERIC_OVERFLOW",
            .receipt_expired => "RECEIPT_EXPIRED",
            .batch_limit_exceeded => "BATCH_LIMIT_EXCEEDED",
            .index_required => "INDEX_REQUIRED",
            .query_too_expensive => "QUERY_TOO_EXPENSIVE",
            .too_many_partitions => "TOO_MANY_PARTITIONS",
            .permission_denied => "PERMISSION_DENIED",
            .cursor_expired => "CURSOR_EXPIRED",
            .force_resync => "FORCE_RESYNC",
            .record_too_large => "RECORD_TOO_LARGE",
            .schema_validation_failed => "SCHEMA_VALIDATION_FAILED",
            .array_index_limit_exceeded => "ARRAY_INDEX_LIMIT_EXCEEDED",
            .invalid_path => "INVALID_PATH",
            .invalid_argument => "INVALID_ARGUMENT",
            .not_found => "NOT_FOUND",
            .not_leader => "NOT_LEADER",
            .partition_moved => "PARTITION_MOVED",
            .partition_split => "PARTITION_SPLIT",
            .internal_error => "INTERNAL_ERROR",
        };
    }
};

pub const RecordConfig = struct {
    max_payload_bytes: usize = default_max_payload_bytes,
    max_scan_records: usize = default_max_scan_records,
    max_sync_delete_records: usize = default_max_sync_delete_records,

    pub fn effectiveMaxPayloadBytes(self: RecordConfig) usize {
        return @min(self.max_payload_bytes, hard_max_payload_bytes);
    }
};

pub const RecordEnvelope = struct {
    partition_id: []const u8,
    path: Path,
    revision: u64,
    generation: u64,
    deleted: bool,
    payload: Value, // must be .object

    pub fn clone(self: RecordEnvelope, allocator: Allocator) Allocator.Error!RecordEnvelope {
        const pid = try allocator.dupe(u8, self.partition_id);
        errdefer allocator.free(pid);
        const p = try self.path.clone(allocator);
        errdefer p.deinit(allocator);
        const pay = try self.payload.clone(allocator);
        return .{
            .partition_id = pid,
            .path = p,
            .revision = self.revision,
            .generation = self.generation,
            .deleted = self.deleted,
            .payload = pay,
        };
    }

    pub fn deinit(self: RecordEnvelope, allocator: Allocator) void {
        allocator.free(self.partition_id);
        self.path.deinit(allocator);
        self.payload.deinit(allocator);
    }

    /// Projects a relative subpath (e.g. "likes" or "author/name") from this record's payload.
    /// Returns `.absent` if the record is deleted or any segment is missing / non-object.
    pub fn projectSubpath(self: RecordEnvelope, subpath: []const u8) Value {
        if (self.deleted) return .absent;
        if (subpath.len == 0) return self.payload;
        var cur: Value = self.payload;
        var it = std.mem.splitScalar(u8, subpath, '/');
        while (it.next()) |seg| {
            if (cur != .object) return .absent;
            cur = cur.getField(seg);
            if (cur == .absent) return .absent;
        }
        return cur;
    }
};

/// Computes deterministic encoded payload byte size for size-limit enforcement.
pub fn estimatePayloadBytes(val: Value) usize {
    return switch (val) {
        .absent => 1,
        .null => 1,
        .boolean => 2,
        .int64, .float64, .timestamp => 9,
        .string => |s| 5 + s.len,
        .bytes => |b| 5 + b.len,
        .reference => |p| 5 + p.bytes.len,
        .array => |items| blk: {
            var total: usize = 5;
            for (items) |item| {
                total += estimatePayloadBytes(item);
            }
            break :blk total;
        },
        .object => |fields| blk: {
            var total: usize = 5;
            for (fields) |f| {
                total += 5 + f.key.len + estimatePayloadBytes(f.value);
            }
            break :blk total;
        },
    };
}

pub fn enforcePayloadLimit(payload: Value, cfg: RecordConfig) error{RecordTooLarge}!void {
    const limit = cfg.effectiveMaxPayloadBytes();
    if (estimatePayloadBytes(payload) > limit) {
        return error.RecordTooLarge;
    }
}

test "RecordEnvelope subpath projection and payload limits" {
    const testing = std.testing;
    const value_mod = @import("value.zig");

    const inner = try value_mod.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "Alice" } },
    });
    defer inner.deinit(testing.allocator);

    const payload = try value_mod.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = inner },
        .{ .key = "likes", .value = .{ .int64 = 42 } },
    });
    defer payload.deinit(testing.allocator);

    const env = RecordEnvelope{
        .partition_id = "acme",
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .revision = 1,
        .generation = 1,
        .deleted = false,
        .payload = payload,
    };

    try testing.expectEqual(Value{ .int64 = 42 }, env.projectSubpath("likes"));
    try testing.expectEqualStrings("Alice", env.projectSubpath("author/name").string);
    try testing.expectEqual(Value.absent, env.projectSubpath("missing/field"));

    const big_bytes = try testing.allocator.alloc(u8, 300 * 1024);
    defer testing.allocator.free(big_bytes);
    @memset(big_bytes, 'x');
    const big_obj = try value_mod.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .bytes = big_bytes } },
    });
    defer big_obj.deinit(testing.allocator);
    try testing.expectError(error.RecordTooLarge, enforcePayloadLimit(big_obj, .{}));
}
