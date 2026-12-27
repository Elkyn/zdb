const std = @import("std");
const Allocator = std.mem.Allocator;
const Path = @import("path.zig").Path;
const BoundaryRegistry = @import("path.zig").BoundaryRegistry;
const Value = @import("value.zig").Value;

pub const default_max_array_index_elements: usize = 64;

pub const SortDirection = enum(u8) {
    asc = 0,
    desc = 1,
};

pub const IndexState = enum(u8) {
    building = 0,
    ready = 1,
    dropping = 2,
};

pub const IndexKind = enum(u8) {
    scalar = 0,
    composite = 1,
    array_contains = 2,
    fulltext = 3,
};

pub const IndexField = struct {
    name: []const u8,
    direction: SortDirection = .asc,
};

pub const IndexDef = struct {
    id: u32,
    name: []const u8,
    collection_pattern: []const u8,
    kind: IndexKind,
    fields: []const IndexField,
    state: IndexState = .ready,
    max_array_index_elements: usize = default_max_array_index_elements,
};

pub const FieldType = enum(u8) {
    any = 0,
    null = 1,
    boolean = 2,
    int64 = 3,
    float64 = 4,
    number = 5, // int64 or float64
    timestamp = 6,
    string = 7,
    bytes = 8,
    reference = 9,
    array = 10,
    object = 11,

    pub fn matches(self: FieldType, val: Value) bool {
        return switch (self) {
            .any => val != .absent,
            .null => val == .null,
            .boolean => val == .boolean,
            .int64 => val == .int64,
            .float64 => val == .float64,
            .number => val == .int64 or val == .float64,
            .timestamp => val == .timestamp,
            .string => val == .string,
            .bytes => val == .bytes,
            .reference => val == .reference,
            .array => val == .array,
            .object => val == .object,
        };
    }
};

pub const FieldRule = struct {
    name: []const u8,
    field_type: FieldType,
    required: bool = false,
    nullable: bool = false,
};

pub fn getFieldByPath(doc: Value, name: []const u8) Value {
    if (doc != .object) return .absent;
    const direct = doc.getField(name);
    if (direct != .absent) return direct;

    if (std.mem.findScalar(u8, name, '.') == null) return .absent;

    var cur: Value = doc;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |seg| {
        if (cur != .object) return .absent;
        cur = cur.getField(seg);
        if (cur == .absent) return .absent;
    }
    return cur;
}

pub const CollectionSchema = struct {
    pattern: []const u8,
    fields: []const FieldRule,
    strict_fields: bool = false,

    pub fn validateRecord(self: CollectionSchema, payload: Value) error{SchemaValidationFailed}!void {
        if (payload != .object) return error.SchemaValidationFailed;

        // Check required fields and types for declared fields
        for (self.fields) |rule| {
            const v = getFieldByPath(payload, rule.name);
            if (v == .absent) {
                if (rule.required) return error.SchemaValidationFailed;
                continue;
            }
            if (v == .null) {
                if (!rule.nullable and rule.field_type != .null and rule.field_type != .any) {
                    return error.SchemaValidationFailed;
                }
                continue;
            }
            if (!rule.field_type.matches(v)) {
                return error.SchemaValidationFailed;
            }
        }

        if (self.strict_fields) {
            for (payload.object) |f| {
                var declared = false;
                for (self.fields) |rule| {
                    if (std.mem.eql(u8, f.key, rule.name)) {
                        declared = true;
                        break;
                    }
                }
                if (!declared) return error.SchemaValidationFailed;
            }
        }
    }
};

pub const SchemaValidationError = error{
    SchemaValidationFailed,
    ArrayIndexLimitExceeded,
    TypeMismatch,
    OutOfMemory,
};

/// Extracts deduplicated scalar elements from an `.array` value for `array_contains` indexing.
/// Fails with `ArrayIndexLimitExceeded` if deduplicated elements exceed `max_elements`.
pub fn extractBoundedArrayElements(
    allocator: Allocator,
    val: Value,
    max_elements: usize,
) SchemaValidationError![]Value {
    if (val == .absent or val == .null) return allocator.alloc(Value, 0);
    if (val != .array) return error.TypeMismatch;

    var out: std.ArrayList(Value) = .empty;
    errdefer out.deinit(allocator);

    for (val.array) |elem| {
        switch (elem) {
            .absent, .array, .object => return error.TypeMismatch,
            else => {},
        }
        var duplicate = false;
        for (out.items) |existing| {
            if (Value.compare(existing, elem) == .eq) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        if (out.items.len >= max_elements) {
            return error.ArrayIndexLimitExceeded;
        }
        try out.append(allocator, elem);
    }

    return out.toOwnedSlice(allocator);
}

pub const SchemaRegistry = struct {
    allocator: Allocator,
    schemas: std.ArrayList(CollectionSchema),
    indexes: std.ArrayList(IndexDef),

    pub fn init(allocator: Allocator) SchemaRegistry {
        return .{
            .allocator = allocator,
            .schemas = .empty,
            .indexes = .empty,
        };
    }

    pub fn deinit(self: *SchemaRegistry) void {
        self.schemas.deinit(self.allocator);
        self.indexes.deinit(self.allocator);
    }

    pub fn addSchema(self: *SchemaRegistry, schema: CollectionSchema) Allocator.Error!void {
        try self.schemas.append(self.allocator, schema);
    }

    pub fn addIndex(self: *SchemaRegistry, index_def: IndexDef) Allocator.Error!void {
        try self.indexes.append(self.allocator, index_def);
    }

    pub fn findSchema(self: *const SchemaRegistry, record_path: Path) ?CollectionSchema {
        for (self.schemas.items) |s| {
            if (BoundaryRegistry.matchPatternExact(s.pattern, record_path)) {
                return s;
            }
        }
        return null;
    }

    pub fn validateWrite(self: *const SchemaRegistry, record_path: Path, payload: Value) SchemaValidationError!void {
        if (self.findSchema(record_path)) |schema| {
            try schema.validateRecord(payload);
        }

        // Enforce bounded array indexing limits on matching array_contains indexes
        for (self.indexes.items) |idx| {
            if (idx.kind != .array_contains or idx.state == .dropping) continue;
            if (!BoundaryRegistry.matchPatternExact(idx.collection_pattern, record_path)) continue;
            if (idx.fields.len == 0) continue;
            const field_val = getFieldByPath(payload, idx.fields[0].name);
            if (field_val == .absent or field_val == .null) continue;
            const elems = try extractBoundedArrayElements(self.allocator, field_val, idx.max_array_index_elements);
            self.allocator.free(elems);
        }
    }
};

test "Schema validation and bounded array indexing" {
    const testing = std.testing;
    const value_mod = @import("value.zig");

    var reg = SchemaRegistry.init(testing.allocator);
    defer reg.deinit();

    try reg.addSchema(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .fields = &.{
            .{ .name = "title", .field_type = .string, .required = true },
            .{ .name = "likes", .field_type = .int64, .required = false },
        },
        .strict_fields = true,
    });
    try reg.addIndex(.{
        .id = 1,
        .name = "posts_tags",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags" }},
        .max_array_index_elements = 64,
    });

    const p = try Path.parse("/orgs/acme/posts/p1");
    const valid_obj = try value_mod.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 10 } },
        .{ .key = "title", .value = .{ .string = "Hello" } },
    });
    defer valid_obj.deinit(testing.allocator);
    try reg.validateWrite(p, valid_obj);

    const missing_req = try value_mod.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 10 } },
    });
    defer missing_req.deinit(testing.allocator);
    try testing.expectError(error.SchemaValidationFailed, reg.validateWrite(p, missing_req));

    // Bounded array > 64 elements fails with ArrayIndexLimitExceeded
    const big_arr = try testing.allocator.alloc(Value, 65);
    defer testing.allocator.free(big_arr);
    for (big_arr, 0..) |*slot, i| {
        slot.* = .{ .int64 = @intCast(i) };
    }
    const elems_ok = try extractBoundedArrayElements(testing.allocator, .{ .array = big_arr[0..64] }, 64);
    testing.allocator.free(elems_ok);
    try testing.expectError(
        error.ArrayIndexLimitExceeded,
        extractBoundedArrayElements(testing.allocator, .{ .array = big_arr }, 64),
    );
}
