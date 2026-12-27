const std = @import("std");
const math = std.math;
const Allocator = std.mem.Allocator;
const Path = @import("path.zig").Path;

pub const ValueTag = enum(u8) {
    absent = 0,
    null = 1,
    boolean = 2,
    int64 = 3,
    float64 = 4,
    timestamp = 5,
    string = 6,
    bytes = 7,
    reference = 8,
    array = 9,
    object = 10,
};

pub const Field = struct {
    key: []const u8,
    value: Value,
};

pub const max_value_depth: usize = 64;

pub const ValueError = error{
    InvalidUtf8,
    InvalidPath,
    NonCanonicalObject,
    AbsentInObject,
    MaxDepthExceeded,
    OutOfMemory,
};

/// Canonical ZDB Value model, shared across storage, wire, and FFI boundaries.
pub const Value = union(ValueTag) {
    absent: void,
    null: void,
    boolean: bool,
    int64: i64,
    float64: f64,
    timestamp: i64, // UTC microseconds since 1970-01-01T00:00:00Z
    string: []const u8, // valid UTF-8, binary collation
    bytes: []const u8,
    reference: Path,
    array: []const Value,
    object: []const Field, // strictly sorted ascending by key, unique keys, no absent values

    pub fn typeRank(self: Value) u8 {
        return switch (self) {
            .absent => 0,
            .null => 1,
            .boolean => 2,
            .int64, .float64 => 3,
            .timestamp => 4,
            .string => 5,
            .bytes => 6,
            .reference => 7,
            .array => 8,
            .object => 9,
        };
    }

    /// Strict total ordering across all ZDB Value types.
    /// - absent < null < boolean < number(int64/float64) < timestamp < string < bytes < reference < array < object
    /// - Numbers compare losslessly across int64 and float64:
    ///   -Inf < finite numbers < +Inf < NaN (all NaNs compare .eq; -0.0 == +0.0 == int64(0))
    pub fn compare(a: Value, b: Value) math.Order {
        const ra = a.typeRank();
        const rb = b.typeRank();
        if (ra != rb) return math.order(ra, rb);

        return switch (a) {
            .absent, .null => .eq,
            .boolean => |va| math.order(@intFromBool(va), @intFromBool(b.boolean)),
            .int64 => |ia| switch (b) {
                .int64 => |ib| math.order(ia, ib),
                .float64 => |fb| compareIntFloat(ia, fb),
                else => unreachable,
            },
            .float64 => |fa| switch (b) {
                .int64 => |ib| invertOrder(compareIntFloat(ib, fa)),
                .float64 => |fb| compareFloatFloat(fa, fb),
                else => unreachable,
            },
            .timestamp => |ta| math.order(ta, b.timestamp),
            .string => |sa| std.mem.order(u8, sa, b.string),
            .bytes => |ba| std.mem.order(u8, ba, b.bytes),
            .reference => |pa| std.mem.order(u8, pa.bytes, b.reference.bytes),
            .array => |aa| blk: {
                const ab = b.array;
                const min_len = @min(aa.len, ab.len);
                for (0..min_len) |i| {
                    const ord = compare(aa[i], ab[i]);
                    if (ord != .eq) break :blk ord;
                }
                break :blk math.order(aa.len, ab.len);
            },
            .object => |oa| blk: {
                const ob = b.object;
                const min_len = @min(oa.len, ob.len);
                for (0..min_len) |i| {
                    const k_ord = std.mem.order(u8, oa[i].key, ob[i].key);
                    if (k_ord != .eq) break :blk k_ord;
                    const v_ord = compare(oa[i].value, ob[i].value);
                    if (v_ord != .eq) break :blk v_ord;
                }
                break :blk math.order(oa.len, ob.len);
            },
        };
    }

    pub fn eql(a: Value, b: Value) bool {
        return compare(a, b) == .eq;
    }

    /// Validates invariants recursively:
    /// - strings are valid UTF-8
    /// - references are valid Paths
    /// - objects have strictly ascending unique UTF-8 keys and no `absent` values
    pub fn validate(self: Value) ValueError!void {
        return self.validateDepth(0);
    }

    fn validateDepth(self: Value, depth: usize) ValueError!void {
        if (depth > max_value_depth) return error.MaxDepthExceeded;
        switch (self) {
            .absent, .null, .boolean, .int64, .float64, .timestamp, .bytes => {},
            .string => |s| {
                if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
            },
            .reference => |p| {
                _ = Path.parse(p.bytes) catch return error.InvalidPath;
            },
            .array => |items| {
                for (items) |item| {
                    try item.validateDepth(depth + 1);
                }
            },
            .object => |fields| {
                var prev_key: ?[]const u8 = null;
                for (fields) |f| {
                    if (!std.unicode.utf8ValidateSlice(f.key)) return error.InvalidUtf8;
                    if (f.value == .absent) return error.AbsentInObject;
                    if (prev_key) |pk| {
                        if (std.mem.order(u8, pk, f.key) != .lt) return error.NonCanonicalObject;
                    }
                    prev_key = f.key;
                    try f.value.validateDepth(depth + 1);
                }
            },
        }
    }

    /// Deep clone using `allocator`.
    pub fn clone(self: Value, allocator: Allocator) Allocator.Error!Value {
        return switch (self) {
            .absent => .absent,
            .null => .null,
            .boolean => |v| .{ .boolean = v },
            .int64 => |v| .{ .int64 = v },
            .float64 => |v| .{ .float64 = v },
            .timestamp => |v| .{ .timestamp = v },
            .string => |s| .{ .string = try allocator.dupe(u8, s) },
            .bytes => |b| .{ .bytes = try allocator.dupe(u8, b) },
            .reference => |p| .{ .reference = try p.clone(allocator) },
            .array => |items| blk: {
                const out = try allocator.alloc(Value, items.len);
                var initialized: usize = 0;
                errdefer {
                    for (out[0..initialized]) |item| item.deinit(allocator);
                    allocator.free(out);
                }
                for (items, 0..) |item, i| {
                    out[i] = try item.clone(allocator);
                    initialized += 1;
                }
                break :blk .{ .array = out };
            },
            .object => |fields| blk: {
                const out = try allocator.alloc(Field, fields.len);
                var initialized: usize = 0;
                errdefer {
                    for (out[0..initialized]) |f| {
                        allocator.free(f.key);
                        f.value.deinit(allocator);
                    }
                    allocator.free(out);
                }
                for (fields, 0..) |f, i| {
                    const k = try allocator.dupe(u8, f.key);
                    errdefer allocator.free(k);
                    const v = try f.value.clone(allocator);
                    out[i] = .{ .key = k, .value = v };
                    initialized += 1;
                }
                break :blk .{ .object = out };
            },
        };
    }

    /// Recursively frees memory owned by this Value (assuming all nested slices were allocated by `allocator`).
    pub fn deinit(self: Value, allocator: Allocator) void {
        switch (self) {
            .absent, .null, .boolean, .int64, .float64, .timestamp => {},
            .string => |s| allocator.free(s),
            .bytes => |b| allocator.free(b),
            .reference => |p| p.deinit(allocator),
            .array => |items| {
                for (items) |item| item.deinit(allocator);
                allocator.free(items);
            },
            .object => |fields| {
                for (fields) |f| {
                    allocator.free(f.key);
                    f.value.deinit(allocator);
                }
                allocator.free(fields);
            },
        }
    }

    /// Looks up a field inside an `.object` using binary search (keys are canonically sorted).
    pub fn getField(self: Value, key: []const u8) Value {
        if (self != .object) return .absent;
        const fields = self.object;
        var lo: usize = 0;
        var hi: usize = fields.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, key, fields[mid].key)) {
                .lt => hi = mid,
                .gt => lo = mid + 1,
                .eq => return fields[mid].value,
            }
        }
        return .absent;
    }
};

/// Builds a canonical `.object` slice from arbitrary unsorted fields:
/// - Strips `.absent` values
/// - Clones keys and values into `allocator`
/// - Sorts ascending by `key`
/// - If duplicate keys exist in input, the last occurrence wins (and earlier ones are freed)
pub fn buildCanonicalObject(allocator: Allocator, input: []const Field) ValueError!Value {
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        list.deinit(allocator);
    }

    for (input) |f| {
        if (!std.unicode.utf8ValidateSlice(f.key)) return error.InvalidUtf8;
        if (f.value == .absent) continue;
        try f.value.validate();
        const k = try allocator.dupe(u8, f.key);
        errdefer allocator.free(k);
        const v = try f.value.clone(allocator);
        errdefer v.deinit(allocator);
        try list.append(allocator, .{ .key = k, .value = v });
    }

    std.mem.sort(Field, list.items, {}, struct {
        fn lessThan(_: void, a: Field, b: Field) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.lessThan);

    // Deduplicate sorted keys (keep last in stable sort? Note std.mem.sort is block/pdq sort,
    // so if callers want deterministic override they should pass unique keys; still deduplicate cleanly).
    if (list.items.len > 1) {
        var write_idx: usize = 0;
        for (0..list.items.len) |i| {
            if (write_idx > 0 and std.mem.eql(u8, list.items[write_idx - 1].key, list.items[i].key)) {
                allocator.free(list.items[write_idx - 1].key);
                list.items[write_idx - 1].value.deinit(allocator);
                list.items[write_idx - 1] = list.items[i];
            } else {
                list.items[write_idx] = list.items[i];
                write_idx += 1;
            }
        }
        list.items.len = write_idx;
    }

    return .{ .object = try list.toOwnedSlice(allocator) };
}

fn invertOrder(ord: math.Order) math.Order {
    return switch (ord) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}

fn floatClassRank(f: f64) u8 {
    if (math.isNan(f)) return 3; // NaN is highest
    if (math.isInf(f)) return if (f < 0) 0 else 2; // -Inf = 0, +Inf = 2
    return 1; // finite = 1
}

pub fn compareFloatFloat(a: f64, b: f64) math.Order {
    const ca = floatClassRank(a);
    const cb = floatClassRank(b);
    if (ca != cb) return math.order(ca, cb);
    if (ca != 1) return .eq; // both -Inf, both +Inf, or both NaN
    if (a == 0.0 and b == 0.0) return .eq; // -0.0 == +0.0
    return math.order(a, b);
}

pub fn compareIntFloat(i: i64, f: f64) math.Order {
    const cf = floatClassRank(f);
    if (cf == 0) return .gt; // i > -Inf
    if (cf >= 2) return .lt; // i < +Inf < NaN

    // Exact boundary checks:
    // -9223372036854775808.0 == -2^63 == minInt(i64)
    //  9223372036854775808.0 == +2^63 == maxInt(i64) + 1
    if (f < -9223372036854775808.0) return .gt;
    if (f >= 9223372036854775808.0) return .lt;

    const trunc_f = @trunc(f);
    const ti: i64 = @intFromFloat(trunc_f);
    const frac = f - trunc_f;

    const int_ord = math.order(i, ti);
    if (int_ord != .eq) return int_ord;
    if (frac > 0.0) return .lt;
    if (frac < 0.0) return .gt;
    return .eq;
}

test "Value strict total ordering and int64/float64 exact comparison" {
    const testing = std.testing;

    // Cross-type rank ordering
    try testing.expectEqual(math.Order.lt, Value.compare(.absent, .null));
    try testing.expectEqual(math.Order.lt, Value.compare(.null, .{ .boolean = false }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .boolean = true }, .{ .float64 = -math.inf(f64) }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .float64 = math.nan(f64) }, .{ .timestamp = math.minInt(i64) }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .timestamp = math.maxInt(i64) }, .{ .string = "" }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .string = "z" }, .{ .bytes = "" }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .bytes = "\xff" }, .{ .reference = Path.root }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .reference = try Path.parse("/z") }, .{ .array = &.{} }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .array = &.{} }, .{ .object = &.{} }));

    // Special float & zero equivalences
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .float64 = -0.0 }, .{ .float64 = 0.0 }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .int64 = 0 }, .{ .float64 = -0.0 }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .float64 = math.nan(f64) }, .{ .float64 = -math.nan(f64) }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .float64 = -math.inf(f64) }, .{ .int64 = math.minInt(i64) }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .int64 = math.maxInt(i64) }, .{ .float64 = math.inf(f64) }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .float64 = math.inf(f64) }, .{ .float64 = math.nan(f64) }));

    // 2^53 precision boundary
    const two53: i64 = 9007199254740992;
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .int64 = two53 }, .{ .float64 = 9007199254740992.0 }));
    try testing.expectEqual(math.Order.gt, Value.compare(.{ .int64 = two53 + 1 }, .{ .float64 = 9007199254740992.0 }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .int64 = two53 + 1 }, .{ .float64 = 9007199254740994.0 }));

    // Fractional comparisons near 0, positive, negative
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .int64 = 0 }, .{ .float64 = 0.5 }));
    try testing.expectEqual(math.Order.gt, Value.compare(.{ .int64 = 0 }, .{ .float64 = -0.5 }));
    try testing.expectEqual(math.Order.gt, Value.compare(.{ .int64 = -1 }, .{ .float64 = -1.5 }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .int64 = -2 }, .{ .float64 = -1.5 }));

    // minInt(i64) and maxInt(i64)
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .int64 = math.minInt(i64) }, .{ .float64 = -9223372036854775808.0 }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .int64 = math.maxInt(i64) }, .{ .float64 = 9223372036854775808.0 }));
    try testing.expectEqual(math.Order.gt, Value.compare(.{ .int64 = math.maxInt(i64) }, .{ .float64 = 9223372036854774784.0 }));

    // Canonical object construction strips absent and sorts keys
    const obj = try buildCanonicalObject(testing.allocator, &.{
        .{ .key = "z", .value = .{ .int64 = 1 } },
        .{ .key = "gone", .value = .absent },
        .{ .key = "a", .value = .null },
    });
    defer obj.deinit(testing.allocator);
    try obj.validate();
    try testing.expectEqual(@as(usize, 2), obj.object.len);
    try testing.expectEqualStrings("a", obj.object[0].key);
    try testing.expectEqualStrings("z", obj.object[1].key);
    try testing.expectEqual(Value.null, obj.getField("a"));
    try testing.expectEqual(Value.absent, obj.getField("gone"));
}
