const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const ast_mod = @import("ast.zig");

const Value = model.Value;
const Field = model.Field;

/// Sorted, deduplicated list of projection field names.
/// Uses the caller-provided stack buffer when `fields.len <= ast_mod.max_query_projections`,
/// falling back to a heap-owned slice when larger.
pub const UniqueProjectionFields = struct {
    items: []const []const u8,
    heap_owned: bool,

    pub fn deinit(self: UniqueProjectionFields, allocator: Allocator) void {
        if (self.heap_owned) allocator.free(self.items);
    }
};

fn fieldNameLessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Deduplicates and lexicographically sorts projection field names ONCE before per-row projection,
/// avoiding redundant duplicate scans and per-row sorting in both single-partition and scatter-gather queries.
pub fn dedupSortProjectionFields(
    allocator: Allocator,
    fields: []const []const u8,
    stack_buf: *[ast_mod.max_query_projections][]const u8,
) Allocator.Error!UniqueProjectionFields {
    if (fields.len <= ast_mod.max_query_projections) {
        if (fields.len == 0) {
            return .{ .items = stack_buf[0..0], .heap_owned = false };
        }
        @memcpy(stack_buf[0..fields.len], fields);
        std.mem.sort([]const u8, stack_buf[0..fields.len], {}, fieldNameLessThan);
        var unique_len: usize = 1;
        for (stack_buf[1..fields.len]) |f| {
            if (!std.mem.eql(u8, stack_buf[unique_len - 1], f)) {
                stack_buf[unique_len] = f;
                unique_len += 1;
            }
        }
        return .{ .items = stack_buf[0..unique_len], .heap_owned = false };
    }

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(allocator);
    for (fields) |f| {
        const gop = try seen.getOrPut(allocator, f);
        if (!gop.found_existing) {
            try out.append(allocator, f);
        }
    }
    std.mem.sort([]const u8, out.items, {}, fieldNameLessThan);
    return .{ .items = try out.toOwnedSlice(allocator), .heap_owned = true };
}

/// Projects `payload` to only the fields present in `unique_sorted_fields`.
/// Preserves canonical lexicographical key ordering because `unique_sorted_fields` is already sorted and unique.
/// Non-object payloads are cloned unchanged.
pub fn projectPayload(
    allocator: Allocator,
    payload: Value,
    unique_sorted_fields: []const []const u8,
) Allocator.Error!Value {
    if (payload != .object) return payload.clone(allocator);
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        list.deinit(allocator);
    }
    try list.ensureTotalCapacity(allocator, @min(unique_sorted_fields.len, payload.object.len));
    for (unique_sorted_fields) |fname| {
        const v = payload.getField(fname);
        if (v == .absent) continue;
        const k = try allocator.dupe(u8, fname);
        errdefer allocator.free(k);
        const vc = try v.clone(allocator);
        try list.append(allocator, .{ .key = k, .value = vc });
    }
    return .{ .object = try list.toOwnedSlice(allocator) };
}

test "query.projection: dedupSortProjectionFields stack fast-path, overflow heap path, and OOM safety" {
    const testing = std.testing;
    var stack_buf: [ast_mod.max_query_projections][]const u8 = undefined;

    // 1. Empty slice
    {
        const res = try dedupSortProjectionFields(testing.allocator, &.{}, &stack_buf);
        defer res.deinit(testing.allocator);
        try testing.expect(!res.heap_owned);
        try testing.expectEqual(@as(usize, 0), res.items.len);
    }

    // 2. Stack fast-path with duplicates and unsorted names
    {
        const input = [_][]const u8{ "zeta", "alpha", "beta", "alpha", "zeta", "gamma" };
        const res = try dedupSortProjectionFields(testing.allocator, &input, &stack_buf);
        defer res.deinit(testing.allocator);
        try testing.expect(!res.heap_owned);
        try testing.expectEqual(@as(usize, 4), res.items.len);
        try testing.expectEqualStrings("alpha", res.items[0]);
        try testing.expectEqualStrings("beta", res.items[1]);
        try testing.expectEqualStrings("gamma", res.items[2]);
        try testing.expectEqualStrings("zeta", res.items[3]);
    }

    // 3. Overflow heap path (> max_query_projections) with duplicates + deterministic OOM sweep
    {
        const total = ast_mod.max_query_projections + 12;
        var names: [total][8]u8 = undefined;
        var slices: [total][]const u8 = undefined;
        for (0..total) |i| {
            // Deliberately create duplicates and reverse ordering
            const id = (total - 1 - i) % 50;
            const s = std.fmt.bufPrint(&names[i], "f_{d:0>3}", .{id}) catch unreachable;
            slices[i] = s;
        }

        const res = try dedupSortProjectionFields(testing.allocator, &slices, &stack_buf);
        defer res.deinit(testing.allocator);
        try testing.expect(res.heap_owned);
        try testing.expectEqual(@as(usize, 50), res.items.len);
        for (0..50) |i| {
            var expected_buf: [8]u8 = undefined;
            const expected = std.fmt.bufPrint(&expected_buf, "f_{d:0>3}", .{i}) catch unreachable;
            try testing.expectEqualStrings(expected, res.items[i]);
        }

        // Sweep every allocation failure point in overflow path -> zero leaks
        var fail_idx: usize = 0;
        while (fail_idx < 1024) : (fail_idx += 1) {
            var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_idx });
            const maybe = dedupSortProjectionFields(fa.allocator(), &slices, &stack_buf);
            if (maybe) |ok| {
                ok.deinit(fa.allocator());
                if (!fa.has_induced_failure) break;
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
            }
        }
    }
}

test "query.projection: projectPayload object filtering, non-object cloning, and OOM safety" {
    const testing = std.testing;

    const payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "age", .value = .{ .int64 = 42 } },
        .{ .key = "name", .value = .{ .string = "alice" } },
        .{ .key = "secret", .value = .{ .string = "do-not-leak" } },
    });
    defer payload.deinit(testing.allocator);

    var stack_buf: [ast_mod.max_query_projections][]const u8 = undefined;
    const unique = try dedupSortProjectionFields(testing.allocator, &.{ "name", "missing", "age", "name" }, &stack_buf);
    defer unique.deinit(testing.allocator);

    const projected = try projectPayload(testing.allocator, payload, unique.items);
    defer projected.deinit(testing.allocator);

    try testing.expect(projected == .object);
    try testing.expectEqual(@as(usize, 2), projected.object.len);
    try testing.expectEqualStrings("age", projected.object[0].key);
    try testing.expectEqual(@as(i64, 42), projected.object[0].value.int64);
    try testing.expectEqualStrings("name", projected.object[1].key);
    try testing.expectEqualStrings("alice", projected.object[1].value.string);
    try testing.expect(projected.getField("secret") == .absent);

    // Non-object payload is cloned verbatim
    const scalar = Value{ .string = "raw-scalar" };
    const scalar_proj = try projectPayload(testing.allocator, scalar, unique.items);
    defer scalar_proj.deinit(testing.allocator);
    try testing.expectEqualStrings("raw-scalar", scalar_proj.string);

    // Sweep every allocation failure point in projectPayload -> zero leaks
    var fail_idx: usize = 0;
    while (fail_idx < 1024) : (fail_idx += 1) {
        var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_idx });
        const maybe = projectPayload(fa.allocator(), payload, unique.items);
        if (maybe) |ok| {
            ok.deinit(fa.allocator());
            if (!fa.has_induced_failure) break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
        }
    }
}
