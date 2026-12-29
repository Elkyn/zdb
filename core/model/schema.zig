const std = @import("std");
const Allocator = std.mem.Allocator;
const Path = @import("path.zig").Path;
const BoundaryRegistry = @import("path.zig").BoundaryRegistry;
const Value = @import("value.zig").Value;

pub const default_max_array_index_elements: usize = 64;
pub const max_vector_dimensions: usize = 4096;
pub const default_vector_m: u16 = 16;
pub const default_vector_ef_construction: u16 = 100;
pub const min_vector_m: u16 = 4;
pub const max_vector_m: u16 = 64;
pub const min_vector_ef_construction: u16 = 16;
pub const max_vector_ef_construction: u16 = 512;

pub const VectorMetric = enum(u8) {
    cosine = 0,
    l2 = 1,
    dot = 2,
};

pub const GeoCurve = enum(u8) {
    hilbert64 = 0,
};

pub const default_geo_min_level: u8 = 4;
pub const default_geo_max_level: u8 = 20;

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
    vector = 4,
    geo = 5,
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
    vector_dims: u32 = 0,
    vector_metric: VectorMetric = .cosine,
    vector_m: u16 = default_vector_m,
    vector_ef_construction: u16 = default_vector_ef_construction,
    geo_curve: GeoCurve = .hilbert64,
    geo_min_level: u8 = default_geo_min_level,
    geo_max_level: u8 = default_geo_max_level,
    collection_group: bool = false,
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
    geo = 12,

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
            .geo => isValidGeoValue(val),
        };
    }
};

fn isValidGeoValue(val: Value) bool {
    if (val != .object) return false;
    const lat_v = val.getField("lat");
    if (lat_v != .absent) {
        const lng_v = blk: {
            const a = val.getField("lng");
            if (a != .absent) break :blk a;
            break :blk val.getField("lon");
        };
        const lat: f64 = switch (lat_v) {
            .float64 => |fl| fl,
            .int64 => |iv| @floatFromInt(iv),
            else => return false,
        };
        const lng: f64 = switch (lng_v) {
            .float64 => |fl| fl,
            .int64 => |iv| @floatFromInt(iv),
            else => return false,
        };
        return std.math.isFinite(lat) and std.math.isFinite(lng) and
            lat >= -90.0 and lat <= 90.0 and lng >= -180.0 and lng <= 180.0;
    }
    const type_v = val.getField("type");
    if (type_v == .string and std.mem.eql(u8, type_v.string, "Point")) {
        const coords_v = val.getField("coordinates");
        if (coords_v == .array and coords_v.array.len >= 2) {
            const lng: f64 = switch (coords_v.array[0]) {
                .float64 => |fl| fl,
                .int64 => |iv| @floatFromInt(iv),
                else => return false,
            };
            const lat: f64 = switch (coords_v.array[1]) {
                .float64 => |fl| fl,
                .int64 => |iv| @floatFromInt(iv),
                else => return false,
            };
            return std.math.isFinite(lat) and std.math.isFinite(lng) and
                lat >= -90.0 and lat <= 90.0 and lng >= -180.0 and lng <= 180.0;
        }
    }
    return false;
}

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

pub const SchemaMode = enum(u8) {
    off = 0,
    warn = 1,
    strict = 2,

    pub fn toString(self: SchemaMode) []const u8 {
        return switch (self) {
            .off => "off",
            .warn => "warn",
            .strict => "strict",
        };
    }

    pub fn parse(s: []const u8) ?SchemaMode {
        if (std.mem.eql(u8, s, "off")) return .off;
        if (std.mem.eql(u8, s, "warn")) return .warn;
        if (std.mem.eql(u8, s, "strict")) return .strict;
        return null;
    }
};

pub const SchemaRule = struct {
    collection_pattern: []const u8,
    match_pattern: []const u8 = "",
    mode: SchemaMode = .strict,
    strict_fields: bool = false,
    fields: []const FieldRule = &.{},

    pub fn effectiveMatchPattern(self: SchemaRule) []const u8 {
        return if (self.match_pattern.len > 0) self.match_pattern else self.collection_pattern;
    }

    pub fn asCollectionSchema(self: SchemaRule) CollectionSchema {
        return .{
            .pattern = self.effectiveMatchPattern(),
            .fields = self.fields,
            .strict_fields = self.strict_fields,
        };
    }
};

pub const OwnedSchemaRule = struct {
    collection_pattern: []u8,
    match_pattern: []u8,
    mode: SchemaMode,
    strict_fields: bool,
    fields: []FieldRule,

    pub fn fromRule(allocator: Allocator, rule: SchemaRule) Allocator.Error!OwnedSchemaRule {
        const cpat = try allocator.dupe(u8, rule.collection_pattern);
        errdefer allocator.free(cpat);
        const mpat = try allocator.dupe(u8, rule.effectiveMatchPattern());
        errdefer allocator.free(mpat);
        const fields = try allocator.alloc(FieldRule, rule.fields.len);
        var init_c: usize = 0;
        errdefer {
            for (fields[0..init_c]) |f| allocator.free(f.name);
            allocator.free(fields);
        }
        for (rule.fields, 0..) |f, i| {
            fields[i] = .{
                .name = try allocator.dupe(u8, f.name),
                .field_type = f.field_type,
                .required = f.required,
                .nullable = f.nullable,
            };
            init_c += 1;
        }
        return .{
            .collection_pattern = cpat,
            .match_pattern = mpat,
            .mode = rule.mode,
            .strict_fields = rule.strict_fields,
            .fields = fields,
        };
    }

    pub fn deinit(self: OwnedSchemaRule, allocator: Allocator) void {
        allocator.free(self.collection_pattern);
        allocator.free(self.match_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }

    pub fn asRule(self: *const OwnedSchemaRule) SchemaRule {
        return .{
            .collection_pattern = self.collection_pattern,
            .match_pattern = self.match_pattern,
            .mode = self.mode,
            .strict_fields = self.strict_fields,
            .fields = self.fields,
        };
    }

    pub fn asCollectionSchema(self: *const OwnedSchemaRule) CollectionSchema {
        return .{
            .pattern = self.match_pattern,
            .fields = self.fields,
            .strict_fields = self.strict_fields,
        };
    }
};

pub const schema_rule_codec_version: u8 = 1;

pub fn encodeSchemaRuleAlloc(allocator: Allocator, rule: SchemaRule) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.append(allocator, schema_rule_codec_version);
    try buf.append(allocator, @backingInt(rule.mode));
    try buf.append(allocator, @intFromBool(rule.strict_fields));

    var len4: [4]u8 = undefined;
    std.mem.writeInt(u32, &len4, @intCast(rule.collection_pattern.len), .little);
    try buf.appendSlice(allocator, &len4);
    try buf.appendSlice(allocator, rule.collection_pattern);

    const mpat = rule.effectiveMatchPattern();
    std.mem.writeInt(u32, &len4, @intCast(mpat.len), .little);
    try buf.appendSlice(allocator, &len4);
    try buf.appendSlice(allocator, mpat);

    std.mem.writeInt(u32, &len4, @intCast(rule.fields.len), .little);
    try buf.appendSlice(allocator, &len4);
    for (rule.fields) |f| {
        std.mem.writeInt(u32, &len4, @intCast(f.name.len), .little);
        try buf.appendSlice(allocator, &len4);
        try buf.appendSlice(allocator, f.name);
        try buf.append(allocator, @backingInt(f.field_type));
        try buf.append(allocator, @intFromBool(f.required));
        try buf.append(allocator, @intFromBool(f.nullable));
    }

    return buf.toOwnedSlice(allocator);
}

pub fn decodeOwnedSchemaRule(allocator: Allocator, raw: []const u8) error{ CorruptCatalog, OutOfMemory }!OwnedSchemaRule {
    if (raw.len < 3 + 12) return error.CorruptCatalog;
    if (raw[0] != schema_rule_codec_version) return error.CorruptCatalog;
    const mode = std.enums.fromInt(SchemaMode, raw[1]) orelse return error.CorruptCatalog;
    if (raw[2] > 1) return error.CorruptCatalog;
    const strict_fields = raw[2] != 0;
    var pos: usize = 3;

    if (pos + 4 > raw.len) return error.CorruptCatalog;
    const cpat_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
    pos += 4;
    if (pos + cpat_len > raw.len) return error.CorruptCatalog;
    const cpat = try allocator.dupe(u8, raw[pos .. pos + cpat_len]);
    errdefer allocator.free(cpat);
    pos += cpat_len;

    if (pos + 4 > raw.len) return error.CorruptCatalog;
    const mpat_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
    pos += 4;
    if (pos + mpat_len > raw.len) return error.CorruptCatalog;
    const mpat = try allocator.dupe(u8, raw[pos .. pos + mpat_len]);
    errdefer allocator.free(mpat);
    pos += mpat_len;

    if (pos + 4 > raw.len) return error.CorruptCatalog;
    const fcount = std.mem.readInt(u32, raw[pos..][0..4], .little);
    pos += 4;
    if (@as(u64, fcount) * 7 > raw.len - pos) return error.CorruptCatalog;

    const fields = try allocator.alloc(FieldRule, fcount);
    var init_n: usize = 0;
    errdefer {
        for (fields[0..init_n]) |f| allocator.free(f.name);
        allocator.free(fields);
    }

    for (0..fcount) |i| {
        if (pos + 4 > raw.len) return error.CorruptCatalog;
        const flen = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (pos + flen + 3 > raw.len) return error.CorruptCatalog;
        const fname = try allocator.dupe(u8, raw[pos .. pos + flen]);
        pos += flen;
        const ftype = std.enums.fromInt(FieldType, raw[pos]) orelse {
            allocator.free(fname);
            return error.CorruptCatalog;
        };
        const req_b = raw[pos + 1];
        const null_b = raw[pos + 2];
        if (req_b > 1 or null_b > 1) {
            allocator.free(fname);
            return error.CorruptCatalog;
        }
        pos += 3;
        fields[i] = .{
            .name = fname,
            .field_type = ftype,
            .required = req_b != 0,
            .nullable = null_b != 0,
        };
        init_n += 1;
    }

    if (pos != raw.len) return error.CorruptCatalog;
    return .{
        .collection_pattern = cpat,
        .match_pattern = mpat,
        .mode = mode,
        .strict_fields = strict_fields,
        .fields = fields,
    };
}

pub fn deinitOwnedSchemaRules(allocator: Allocator, rules: []OwnedSchemaRule) void {
    for (rules) |r| r.deinit(allocator);
    allocator.free(rules);
}

pub fn cloneOwnedSchemaRules(allocator: Allocator, rules: []const OwnedSchemaRule) Allocator.Error![]OwnedSchemaRule {
    const out = try allocator.alloc(OwnedSchemaRule, rules.len);
    var init_n: usize = 0;
    errdefer {
        for (out[0..init_n]) |r| r.deinit(allocator);
        allocator.free(out);
    }
    for (rules, 0..) |*r, i| {
        out[i] = try OwnedSchemaRule.fromRule(allocator, r.asRule());
        init_n += 1;
    }
    return out;
}

pub fn encodeSchemaRuleSetAlloc(allocator: Allocator, rules: []const SchemaRule) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.append(allocator, schema_rule_codec_version);
    var len4: [4]u8 = undefined;
    std.mem.writeInt(u32, &len4, @intCast(rules.len), .little);
    try buf.appendSlice(allocator, &len4);

    for (rules) |rule| {
        const enc = try encodeSchemaRuleAlloc(allocator, rule);
        defer allocator.free(enc);
        std.mem.writeInt(u32, &len4, @intCast(enc.len), .little);
        try buf.appendSlice(allocator, &len4);
        try buf.appendSlice(allocator, enc);
    }

    return buf.toOwnedSlice(allocator);
}

pub fn decodeOwnedSchemaRuleSet(allocator: Allocator, raw: []const u8) error{ CorruptCatalog, OutOfMemory }![]OwnedSchemaRule {
    if (raw.len < 5) return error.CorruptCatalog;
    if (raw[0] != schema_rule_codec_version) return error.CorruptCatalog;
    const count = std.mem.readInt(u32, raw[1..5], .little);
    var pos: usize = 5;
    if (@as(u64, count) * 4 > raw.len - pos) return error.CorruptCatalog;

    const out = try allocator.alloc(OwnedSchemaRule, count);
    var init_n: usize = 0;
    errdefer {
        for (out[0..init_n]) |r| r.deinit(allocator);
        allocator.free(out);
    }

    for (0..count) |i| {
        if (pos + 4 > raw.len) return error.CorruptCatalog;
        const rlen = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (pos + rlen > raw.len) return error.CorruptCatalog;
        out[i] = try decodeOwnedSchemaRule(allocator, raw[pos .. pos + rlen]);
        pos += rlen;
        init_n += 1;
    }

    if (pos != raw.len) return error.CorruptCatalog;
    return out;
}

pub fn validateSchemaRules(rules: []const OwnedSchemaRule, record_path: Path, payload: Value) SchemaValidationError!void {
    for (rules) |*r| {
        if (r.mode != .strict) continue;
        if (BoundaryRegistry.matchPatternExact(r.match_pattern, record_path)) {
            try r.asCollectionSchema().validateRecord(payload);
        }
    }
}

pub const SchemaRegistry = struct {
    allocator: Allocator,
    schemas: std.ArrayList(CollectionSchema),
    indexes: std.ArrayList(IndexDef),
    rules: std.ArrayList(OwnedSchemaRule) = .empty,

    pub fn init(allocator: Allocator) SchemaRegistry {
        return .{
            .allocator = allocator,
            .schemas = .empty,
            .indexes = .empty,
            .rules = .empty,
        };
    }

    pub fn deinit(self: *SchemaRegistry) void {
        self.schemas.deinit(self.allocator);
        self.indexes.deinit(self.allocator);
        self.clearRules();
        self.rules.deinit(self.allocator);
    }

    pub fn clearRules(self: *SchemaRegistry) void {
        for (self.rules.items) |r| r.deinit(self.allocator);
        self.rules.clearRetainingCapacity();
    }

    pub fn putRule(self: *SchemaRegistry, rule: SchemaRule) Allocator.Error!void {
        const owned = try OwnedSchemaRule.fromRule(self.allocator, rule);
        errdefer owned.deinit(self.allocator);
        for (self.rules.items) |*existing| {
            if (std.mem.eql(u8, existing.collection_pattern, owned.collection_pattern)) {
                existing.deinit(self.allocator);
                existing.* = owned;
                return;
            }
        }
        try self.rules.append(self.allocator, owned);
    }

    pub fn deleteRule(self: *SchemaRegistry, collection_pattern: []const u8) bool {
        for (self.rules.items, 0..) |r, i| {
            if (std.mem.eql(u8, r.collection_pattern, collection_pattern)) {
                r.deinit(self.allocator);
                _ = self.rules.orderedRemove(i);
                return true;
            }
        }
        return false;
    }

    pub fn findRule(self: *const SchemaRegistry, collection_pattern: []const u8) ?SchemaRule {
        for (self.rules.items) |*r| {
            if (std.mem.eql(u8, r.collection_pattern, collection_pattern)) {
                return r.asRule();
            }
        }
        return null;
    }

    pub fn findMatchingRule(self: *const SchemaRegistry, record_path: Path) ?SchemaRule {
        for (self.rules.items) |*r| {
            if (BoundaryRegistry.matchPatternExact(r.match_pattern, record_path)) {
                return r.asRule();
            }
        }
        return null;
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

    pub fn validateStaticSchemasAndIndexes(self: *const SchemaRegistry, record_path: Path, payload: Value) SchemaValidationError!void {
        if (self.findSchema(record_path)) |schema| {
            try schema.validateRecord(payload);
        }

        // Enforce bounded array indexing limits on matching array_contains indexes
        for (self.indexes.items) |idx| {
            if (idx.kind != .array_contains or idx.state == .dropping) continue;
            if (!BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, record_path)) continue;
            if (idx.fields.len == 0) continue;
            const field_val = getFieldByPath(payload, idx.fields[0].name);
            if (field_val == .absent or field_val == .null) continue;
            const elems = try extractBoundedArrayElements(self.allocator, field_val, idx.max_array_index_elements);
            self.allocator.free(elems);
        }
    }

    pub fn validateWrite(self: *const SchemaRegistry, record_path: Path, payload: Value) SchemaValidationError!void {
        try validateSchemaRules(self.rules.items, record_path, payload);
        try self.validateStaticSchemasAndIndexes(record_path, payload);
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
