const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");

const model = zdb_core.model;
const codec = zdb_core.codec;
const security = zdb_core.security;

const wire = codec.wire_codec;
const wire_payloads = codec.wire_payloads;
const Path = model.Path;
const Value = model.Value;
const Field = model.Field;

pub const writeJsonString = wire_payloads.appendJsonString;

pub fn buildSchemaMatchPatternAlloc(allocator: Allocator, collection_pattern: []const u8) Allocator.Error![]u8 {
    // Collection paths in ZDB have odd segment counts (e.g. "/notes" or "/orgs/$orgId/posts");
    // boundary record patterns have even segment counts (e.g. "/notes/$id" or "/orgs/$orgId/posts/$postId").
    // Support registering either form by appending "/$id" when an odd-segment collection path is given.
    var seg_count: usize = 0;
    var it = std.mem.splitScalar(u8, collection_pattern[1..], '/');
    var last_seg: []const u8 = "";
    while (it.next()) |seg| {
        if (seg.len > 0) {
            seg_count += 1;
            last_seg = seg;
        }
    }
    if (seg_count > 0 and (seg_count % 2 == 1) and !std.mem.startsWith(u8, last_seg, "$")) {
        return std.fmt.allocPrint(allocator, "{s}/$id", .{collection_pattern});
    }
    return allocator.dupe(u8, collection_pattern);
}

pub fn writeModelValueJson(out: *std.ArrayList(u8), allocator: Allocator, val: Value) Allocator.Error!void {
    const js_max_safe_int: i64 = 9007199254740991;
    switch (val) {
        .absent, .null => try out.appendSlice(allocator, "null"),
        .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
        .int64 => |i| {
            if (i > js_max_safe_int or i < -js_max_safe_int) {
                try out.print(allocator, "{{\"$i64\":\"{d}\"}}", .{i});
            } else {
                try out.print(allocator, "{d}", .{i});
            }
        },
        .float64 => |f| {
            if (std.math.isNan(f)) {
                try out.appendSlice(allocator, "{\"$f64\":\"NaN\"}");
            } else if (std.math.isInf(f)) {
                if (f < 0) {
                    try out.appendSlice(allocator, "{\"$f64\":\"-Infinity\"}");
                } else {
                    try out.appendSlice(allocator, "{\"$f64\":\"Infinity\"}");
                }
            } else if (@trunc(f) == f) {
                try out.print(allocator, "{{\"$f64\":{d}}}", .{f});
            } else {
                try out.print(allocator, "{d}", .{f});
            }
        },
        .timestamp => |ts| {
            if (ts > js_max_safe_int or ts < -js_max_safe_int) {
                try out.print(allocator, "{{\"$ts\":\"{d}\"}}", .{ts});
            } else {
                try out.print(allocator, "{{\"$ts\":{d}}}", .{ts});
            }
        },
        .string => |s| try writeJsonString(out, allocator, s),
        .bytes => |b| {
            const enc_len = std.base64.standard.Encoder.calcSize(b.len);
            const b64_buf = try allocator.alloc(u8, enc_len);
            defer allocator.free(b64_buf);
            const encoded = std.base64.standard.Encoder.encode(b64_buf, b);
            try out.appendSlice(allocator, "{\"$bytes\":");
            try writeJsonString(out, allocator, encoded);
            try out.append(allocator, '}');
        },
        .reference => |p| {
            try out.appendSlice(allocator, "{\"$ref\":");
            try writeJsonString(out, allocator, p.bytes);
            try out.append(allocator, '}');
        },
        .array => |arr| {
            try out.append(allocator, '[');
            for (arr, 0..) |item, i| {
                if (i > 0) try out.append(allocator, ',');
                try writeModelValueJson(out, allocator, item);
            }
            try out.append(allocator, ']');
        },
        .object => |fields| {
            try out.append(allocator, '{');
            for (fields, 0..) |f, i| {
                if (i > 0) try out.append(allocator, ',');
                try writeJsonString(out, allocator, f.key);
                try out.append(allocator, ':');
                try writeModelValueJson(out, allocator, f.value);
            }
            try out.append(allocator, '}');
        },
    }
}

pub fn jsonValueToModelValue(allocator: Allocator, jv: std.json.Value) !Value {
    return jsonValueToModelValueDepth(allocator, jv, 0);
}

fn jsonValueToModelValueDepth(allocator: Allocator, jv: std.json.Value, depth: usize) !Value {
    if (depth > model.max_value_depth) return error.InvalidArgument;
    return switch (jv) {
        .null => .null,
        .bool => |b| .{ .boolean = b },
        .integer => |i| .{ .int64 = i },
        .float => |f| .{ .float64 = f },
        .number_string => |s| blk: {
            if (std.fmt.parseInt(i64, s, 10)) |iv| break :blk .{ .int64 = iv } else |_| {}
            if (std.fmt.parseFloat(f64, s)) |fv| break :blk .{ .float64 = fv } else |_| {}
            return error.InvalidArgument;
        },
        .string => |s| .{ .string = try allocator.dupe(u8, s) },
        .array => |arr| blk: {
            const elems = try allocator.alloc(Value, arr.items.len);
            var init_len: usize = 0;
            errdefer {
                for (elems[0..init_len]) |el| el.deinit(allocator);
                allocator.free(elems);
            }
            for (arr.items, 0..) |item, i| {
                elems[i] = try jsonValueToModelValueDepth(allocator, item, depth + 1);
                init_len += 1;
            }
            break :blk .{ .array = elems };
        },
        .object => |obj| blk: {
            // Decode lossless typed JSON wrappers when a single reserved `$` key is present.
            if (obj.count() == 1) {
                if (obj.get("$ts")) |tv| {
                    const ts: i64 = switch (tv) {
                        .integer => |i| i,
                        .string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                        .number_string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                        else => return error.InvalidArgument,
                    };
                    break :blk .{ .timestamp = ts };
                }
                if (obj.get("$ref")) |rv| {
                    if (rv != .string) return error.InvalidArgument;
                    _ = Path.parse(rv.string) catch return error.InvalidArgument;
                    const dup = try allocator.dupe(u8, rv.string);
                    break :blk .{ .reference = .{ .bytes = dup } };
                }
                if (obj.get("$bytes")) |bv| {
                    if (bv != .string) return error.InvalidArgument;
                    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(bv.string) catch return error.InvalidArgument;
                    const out_bytes = try allocator.alloc(u8, dec_len);
                    errdefer allocator.free(out_bytes);
                    std.base64.standard.Decoder.decode(out_bytes, bv.string) catch return error.InvalidArgument;
                    break :blk .{ .bytes = out_bytes };
                }
                if (obj.get("$i64")) |iv| {
                    const i64_val: i64 = switch (iv) {
                        .integer => |i| i,
                        .string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                        .number_string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                        else => return error.InvalidArgument,
                    };
                    break :blk .{ .int64 = i64_val };
                }
                if (obj.get("$f64")) |fv| {
                    const f64_val: f64 = switch (fv) {
                        .float => |f| f,
                        .integer => |i| @floatFromInt(i),
                        .string => |s| parseSpecialOrFloat64(s) catch return error.InvalidArgument,
                        .number_string => |s| parseSpecialOrFloat64(s) catch return error.InvalidArgument,
                        else => return error.InvalidArgument,
                    };
                    break :blk .{ .float64 = f64_val };
                }
            }

            const kvs = try allocator.alloc(Field, obj.count());
            var init_len: usize = 0;
            errdefer {
                for (kvs[0..init_len]) |kv| {
                    allocator.free(kv.key);
                    kv.value.deinit(allocator);
                }
                allocator.free(kvs);
            }
            var it = obj.iterator();
            var idx: usize = 0;
            while (it.next()) |entry| {
                const k = try allocator.dupe(u8, entry.key_ptr.*);
                errdefer allocator.free(k);
                const v = try jsonValueToModelValueDepth(allocator, entry.value_ptr.*, depth + 1);
                kvs[idx] = .{ .key = k, .value = v };
                idx += 1;
                init_len += 1;
            }
            const built = try model.buildCanonicalObject(allocator, kvs);
            for (kvs) |kv| {
                allocator.free(kv.key);
                kv.value.deinit(allocator);
            }
            allocator.free(kvs);
            break :blk built;
        },
    };
}

pub fn parseSpecialOrFloat64(s: []const u8) error{InvalidArgument}!f64 {
    if (std.ascii.eqlIgnoreCase(s, "nan")) return std.math.nan(f64);
    if (std.ascii.eqlIgnoreCase(s, "infinity") or std.ascii.eqlIgnoreCase(s, "+infinity") or
        std.ascii.eqlIgnoreCase(s, "inf") or std.ascii.eqlIgnoreCase(s, "+inf"))
    {
        return std.math.inf(f64);
    }
    if (std.ascii.eqlIgnoreCase(s, "-infinity") or std.ascii.eqlIgnoreCase(s, "-inf")) {
        return -std.math.inf(f64);
    }
    return std.fmt.parseFloat(f64, s) catch return error.InvalidArgument;
}

pub fn getJsonOptStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v == .string) return v.string;
    return null;
}

pub fn parseRlsOperationStr(s: []const u8) error{InvalidArgument}!security.Operation {
    if (std.ascii.eqlIgnoreCase(s, "get")) return .get;
    if (std.ascii.eqlIgnoreCase(s, "list")) return .list;
    if (std.ascii.eqlIgnoreCase(s, "create")) return .create;
    if (std.ascii.eqlIgnoreCase(s, "update")) return .update;
    if (std.ascii.eqlIgnoreCase(s, "delete")) return .delete;
    return error.InvalidArgument;
}

pub fn formatRlsExprBuf(out: *std.ArrayList(u8), allocator: Allocator, expr: *const security.Expr, is_root: bool) Allocator.Error!void {
    switch (expr.*) {
        .literal => |v| switch (v) {
            .absent, .null => try out.appendSlice(allocator, "null"),
            .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
            .int64 => |i| try out.print(allocator, "{d}", .{i}),
            .float64 => |f| try out.print(allocator, "{d}", .{f}),
            .timestamp => |ts| try out.print(allocator, "{d}", .{ts}),
            .string => |s| {
                try out.append(allocator, '\'');
                for (s) |c| {
                    if (c == '\'' or c == '\\') try out.append(allocator, '\\');
                    try out.append(allocator, c);
                }
                try out.append(allocator, '\'');
            },
            .reference => |p| {
                try out.append(allocator, '\'');
                try out.appendSlice(allocator, p.bytes);
                try out.append(allocator, '\'');
            },
            else => try out.appendSlice(allocator, "null"),
        },
        .auth_obj => try out.appendSlice(allocator, "auth"),
        .auth_uid => try out.appendSlice(allocator, "auth.uid"),
        .auth_authenticated => try out.appendSlice(allocator, "auth.authenticated"),
        .auth_claim => |segs| {
            try out.appendSlice(allocator, "auth.claims");
            for (segs) |seg| {
                try out.append(allocator, '.');
                try out.appendSlice(allocator, seg);
            }
        },
        .path_var => |name| {
            try out.append(allocator, '$');
            try out.appendSlice(allocator, name);
        },
        .record_self => try out.appendSlice(allocator, "record"),
        .record_field => |segs| {
            try out.appendSlice(allocator, "record");
            for (segs) |seg| {
                try out.append(allocator, '.');
                try out.appendSlice(allocator, seg);
            }
        },
        .new_record_self => try out.appendSlice(allocator, "newRecord"),
        .new_record_field => |segs| {
            try out.appendSlice(allocator, "newRecord");
            for (segs) |seg| {
                try out.append(allocator, '.');
                try out.appendSlice(allocator, seg);
            }
        },
        .list => |items| {
            try out.append(allocator, '[');
            for (items, 0..) |*item, i| {
                if (i > 0) try out.appendSlice(allocator, ", ");
                try formatRlsExprBuf(out, allocator, item, true);
            }
            try out.append(allocator, ']');
        },
        .is_member => |m| {
            try out.appendSlice(allocator, "isMember(");
            try formatRlsExprBuf(out, allocator, m.org_expr, true);
            if (m.roles.len == 1) {
                try out.appendSlice(allocator, ", '");
                try out.appendSlice(allocator, m.roles[0]);
                try out.append(allocator, '\'');
            } else if (m.roles.len > 1) {
                try out.appendSlice(allocator, ", [");
                for (m.roles, 0..) |r, ri| {
                    if (ri > 0) try out.appendSlice(allocator, ", ");
                    try out.append(allocator, '\'');
                    try out.appendSlice(allocator, r);
                    try out.append(allocator, '\'');
                }
                try out.append(allocator, ']');
            }
            try out.append(allocator, ')');
        },
        .not => |inner| {
            try out.appendSlice(allocator, "!(");
            try formatRlsExprBuf(out, allocator, inner, true);
            try out.append(allocator, ')');
        },
        .binary => |b| {
            const op_str: []const u8 = switch (b.op) {
                .eq => "==",
                .neq => "!=",
                .lt => "<",
                .lte => "<=",
                .gt => ">",
                .gte => ">=",
                .in_op => "in",
                .and_op => "&&",
                .or_op => "||",
            };
            if (!is_root) try out.append(allocator, '(');
            try formatRlsExprBuf(out, allocator, b.lhs, false);
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, op_str);
            try out.append(allocator, ' ');
            try formatRlsExprBuf(out, allocator, b.rhs, false);
            if (!is_root) try out.append(allocator, ')');
        },
    }
}

pub fn formatRlsExprAlloc(allocator: Allocator, expr: *const security.Expr) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try formatRlsExprBuf(&out, allocator, expr, true);
    return out.toOwnedSlice(allocator);
}

pub fn formatRlsSimulateResp(
    allocator: Allocator,
    allowed: bool,
    matched_pattern: ?[]const u8,
    expression: ?[]const u8,
    err_msg: ?[]const u8,
) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(allocator, "{{\"allowed\":{s},\"matched_pattern\":", .{if (allowed) "true" else "false"});
    if (matched_pattern) |mp| {
        try writeJsonString(&out, allocator, mp);
    } else {
        try out.appendSlice(allocator, "null");
    }
    try out.appendSlice(allocator, ",\"expression\":");
    if (expression) |ex| {
        try writeJsonString(&out, allocator, ex);
    } else {
        try out.appendSlice(allocator, "null");
    }
    try out.appendSlice(allocator, ",\"error\":");
    if (err_msg) |em| {
        try writeJsonString(&out, allocator, em);
    } else {
        try out.appendSlice(allocator, "null");
    }
    try out.append(allocator, '}');
    return out.toOwnedSlice(allocator);
}

pub fn parseJsonFilterOp(s: []const u8) error{InvalidArgument}!wire.FilterOp {
    if (std.mem.eql(u8, s, "==") or std.ascii.eqlIgnoreCase(s, "eq")) return .eq;
    if (std.mem.eql(u8, s, "!=") or std.ascii.eqlIgnoreCase(s, "ne")) return .ne;
    if (std.mem.eql(u8, s, "<") or std.ascii.eqlIgnoreCase(s, "lt")) return .lt;
    if (std.mem.eql(u8, s, "<=") or std.ascii.eqlIgnoreCase(s, "le")) return .le;
    if (std.mem.eql(u8, s, ">") or std.ascii.eqlIgnoreCase(s, "gt")) return .gt;
    if (std.mem.eql(u8, s, ">=") or std.ascii.eqlIgnoreCase(s, "ge")) return .ge;
    if (std.ascii.eqlIgnoreCase(s, "in")) return .in;
    if (std.ascii.eqlIgnoreCase(s, "array_contains") or std.ascii.eqlIgnoreCase(s, "array-contains")) return .array_contains;
    if (std.ascii.eqlIgnoreCase(s, "startsWith") or std.ascii.eqlIgnoreCase(s, "starts_with") or std.ascii.eqlIgnoreCase(s, "prefix")) return .starts_with;
    if (std.ascii.eqlIgnoreCase(s, "array_contains_any") or std.ascii.eqlIgnoreCase(s, "array-contains-any")) return .array_contains_any;
    if (std.ascii.eqlIgnoreCase(s, "not_in") or std.ascii.eqlIgnoreCase(s, "not-in")) return .not_in;
    if (std.ascii.eqlIgnoreCase(s, "exists")) return .exists;
    return error.InvalidArgument;
}

pub fn parseJsonFilterList(
    allocator: Allocator,
    arr: std.json.Array,
    out: *std.ArrayList(wire.QueryFilter),
) !void {
    for (arr.items) |item| {
        if (item != .object) return error.InvalidArgument;
        const field_str = getJsonOptStr(item.object, "field") orelse return error.InvalidArgument;
        const op_str = getJsonOptStr(item.object, "op") orelse return error.InvalidArgument;
        const val_jv = item.object.get("value") orelse return error.InvalidArgument;
        const op = try parseJsonFilterOp(op_str);
        const val = try jsonValueToModelValue(allocator, val_jv);
        errdefer val.deinit(allocator);
        const fname = try allocator.dupe(u8, field_str);
        errdefer allocator.free(fname);
        try out.append(allocator, .{ .field = fname, .op = op, .value = val });
    }
}

pub fn parseJsonOptU64(obj: std.json.ObjectMap, key: []const u8) error{InvalidArgument}!?u64 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .null => null,
        .integer => |i| if (i >= 0) @as(u64, @intCast(i)) else error.InvalidArgument,
        .string => |s| if (s.len == 0) null else (std.fmt.parseInt(u64, s, 10) catch error.InvalidArgument),
        .number_string => |s| std.fmt.parseInt(u64, s, 10) catch error.InvalidArgument,
        else => error.InvalidArgument,
    };
}

pub fn parseFieldTypeStr(s: []const u8) error{InvalidArgument}!model.FieldType {
    if (std.ascii.eqlIgnoreCase(s, "any")) return .any;
    if (std.ascii.eqlIgnoreCase(s, "null")) return .null;
    if (std.ascii.eqlIgnoreCase(s, "boolean") or std.ascii.eqlIgnoreCase(s, "bool")) return .boolean;
    if (std.ascii.eqlIgnoreCase(s, "int64") or std.ascii.eqlIgnoreCase(s, "int") or std.ascii.eqlIgnoreCase(s, "integer")) return .int64;
    if (std.ascii.eqlIgnoreCase(s, "float64") or std.ascii.eqlIgnoreCase(s, "float")) return .float64;
    if (std.ascii.eqlIgnoreCase(s, "number")) return .number;
    if (std.ascii.eqlIgnoreCase(s, "timestamp")) return .timestamp;
    if (std.ascii.eqlIgnoreCase(s, "string")) return .string;
    if (std.ascii.eqlIgnoreCase(s, "bytes")) return .bytes;
    if (std.ascii.eqlIgnoreCase(s, "reference") or std.ascii.eqlIgnoreCase(s, "ref")) return .reference;
    if (std.ascii.eqlIgnoreCase(s, "array")) return .array;
    if (std.ascii.eqlIgnoreCase(s, "object")) return .object;
    return error.InvalidArgument;
}
