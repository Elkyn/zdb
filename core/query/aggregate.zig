const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const ast_mod = @import("ast.zig");

const Value = model.Value;
const storage_codec = codec.storage_codec;
pub const AggOp = ast_mod.AggOp;
pub const AggExpr = ast_mod.AggExpr;
pub const AggregateSpec = ast_mod.AggregateSpec;
pub const QueryOrderBy = ast_mod.QueryOrderBy;

pub const AggError = error{
    TypeMismatch,
    NumericOverflow,
    BudgetExceeded,
    OutOfMemory,
};

pub const OwnedAggExpr = struct {
    alias: []u8,
    op: AggOp,
    field: ?[]u8 = null,

    pub fn fromExpr(allocator: Allocator, e: AggExpr) Allocator.Error!OwnedAggExpr {
        const alias = try allocator.dupe(u8, e.alias);
        errdefer allocator.free(alias);
        const fld: ?[]u8 = if (e.field) |f| (if (f.len > 0) try allocator.dupe(u8, f) else null) else null;
        return .{
            .alias = alias,
            .op = e.op,
            .field = fld,
        };
    }

    pub fn deinit(self: OwnedAggExpr, allocator: Allocator) void {
        allocator.free(self.alias);
        if (self.field) |f| allocator.free(f);
    }
};

pub const OwnedAggregateSpec = struct {
    group_by: [][]u8,
    aggs: []OwnedAggExpr,
    group_limit: ?u32 = null,
    group_order_by: []QueryOrderBy,

    pub fn fromSpec(allocator: Allocator, spec: AggregateSpec) Allocator.Error!OwnedAggregateSpec {
        const gb = try allocator.alloc([]u8, spec.group_by.len);
        var gb_init: usize = 0;
        errdefer {
            for (gb[0..gb_init]) |g| allocator.free(g);
            allocator.free(gb);
        }
        for (spec.group_by, 0..) |g, i| {
            gb[i] = try allocator.dupe(u8, g);
            gb_init += 1;
        }

        const aggs = try allocator.alloc(OwnedAggExpr, spec.aggs.len);
        var a_init: usize = 0;
        errdefer {
            for (aggs[0..a_init]) |a| a.deinit(allocator);
            allocator.free(aggs);
        }
        for (spec.aggs, 0..) |a, i| {
            aggs[i] = try OwnedAggExpr.fromExpr(allocator, a);
            a_init += 1;
        }

        const gob = try allocator.alloc(QueryOrderBy, spec.group_order_by.len);
        var ob_init: usize = 0;
        errdefer {
            for (gob[0..ob_init]) |o| allocator.free(o.field);
            allocator.free(gob);
        }
        for (spec.group_order_by, 0..) |o, i| {
            gob[i] = .{
                .field = try allocator.dupe(u8, o.field),
                .direction = o.direction,
            };
            ob_init += 1;
        }

        return .{
            .group_by = gb,
            .aggs = aggs,
            .group_limit = spec.group_limit,
            .group_order_by = gob,
        };
    }

    pub fn deinit(self: OwnedAggregateSpec, allocator: Allocator) void {
        for (self.group_by) |g| allocator.free(g);
        allocator.free(self.group_by);
        for (self.aggs) |a| a.deinit(allocator);
        allocator.free(self.aggs);
        for (self.group_order_by) |o| allocator.free(o.field);
        allocator.free(self.group_order_by);
    }
};

pub fn estimateValueMemBytes(v: Value) usize {
    return switch (v) {
        .absent, .null, .boolean, .int64, .float64, .timestamp => @sizeOf(Value),
        .string => |s| @sizeOf(Value) + s.len,
        .bytes => |b| @sizeOf(Value) + b.len,
        .reference => |p| @sizeOf(Value) + p.bytes.len,
        .array => |arr| blk: {
            var total: usize = @sizeOf(Value);
            for (arr) |item| total += estimateValueMemBytes(item);
            break :blk total;
        },
        .object => |fields| blk: {
            var total: usize = @sizeOf(Value);
            for (fields) |f| total += f.key.len + estimateValueMemBytes(f.value);
            break :blk total;
        },
    };
}

/// Internal accumulator state for a single aggregation expression inside a group.
/// Used for both single-partition execution and exact scatter-gather partial merging.
pub const AggAccumulator = struct {
    row_count: u64 = 0,
    non_null_count: u64 = 0,
    sum_i128: i128 = 0,
    sum_f64: f64 = 0.0,
    comp_f64: f64 = 0.0,
    has_float: bool = false,
    min_val: ?Value = null,
    max_val: ?Value = null,
    owned_bytes: usize = 0,

    pub fn deinit(self: *AggAccumulator, allocator: Allocator) void {
        if (self.min_val) |mv| mv.deinit(allocator);
        if (self.max_val) |mv| mv.deinit(allocator);
        self.min_val = null;
        self.max_val = null;
        self.owned_bytes = 0;
    }

    pub fn clone(self: AggAccumulator, allocator: Allocator) Allocator.Error!AggAccumulator {
        const min_dup: ?Value = if (self.min_val) |mv| try mv.clone(allocator) else null;
        errdefer if (min_dup) |mv| mv.deinit(allocator);
        const max_dup: ?Value = if (self.max_val) |mv| try mv.clone(allocator) else null;
        return .{
            .row_count = self.row_count,
            .non_null_count = self.non_null_count,
            .sum_i128 = self.sum_i128,
            .sum_f64 = self.sum_f64,
            .comp_f64 = self.comp_f64,
            .has_float = self.has_float,
            .min_val = min_dup,
            .max_val = max_dup,
            .owned_bytes = self.owned_bytes,
        };
    }

    fn neumaierAdd(self: *AggAccumulator, x: f64) AggError!void {
        if (!std.math.isFinite(x)) return error.NumericOverflow;
        const t = self.sum_f64 + x;
        if (!std.math.isFinite(t)) return error.NumericOverflow;
        if (@abs(self.sum_f64) >= @abs(x)) {
            self.comp_f64 += (self.sum_f64 - t) + x;
        } else {
            self.comp_f64 += (x - t) + self.sum_f64;
        }
        self.sum_f64 = t;
    }

    pub fn addValue(
        self: *AggAccumulator,
        allocator: Allocator,
        op: AggOp,
        has_field: bool,
        v: Value,
        agg_bytes: *usize,
        max_agg_bytes: usize,
    ) AggError!void {
        self.row_count += 1;
        switch (op) {
            .count => {
                if (!has_field) {
                    self.non_null_count += 1;
                } else if (v != .absent and v != .null) {
                    self.non_null_count += 1;
                }
            },
            .sum => {
                if (v == .absent or v == .null) return;
                switch (v) {
                    .int64 => |iv| {
                        self.non_null_count += 1;
                        if (self.has_float) {
                            try self.neumaierAdd(@floatFromInt(iv));
                        } else {
                            self.sum_i128 += @as(i128, iv);
                        }
                    },
                    .float64 => |fv| {
                        if (!std.math.isFinite(fv)) return error.NumericOverflow;
                        self.non_null_count += 1;
                        if (!self.has_float) {
                            self.sum_f64 = @floatFromInt(self.sum_i128);
                            self.comp_f64 = 0.0;
                            self.sum_i128 = 0;
                            self.has_float = true;
                        }
                        try self.neumaierAdd(fv);
                    },
                    else => return error.TypeMismatch,
                }
            },
            .avg => {
                if (v == .absent or v == .null) return;
                switch (v) {
                    .int64 => |iv| {
                        self.non_null_count += 1;
                        try self.neumaierAdd(@floatFromInt(iv));
                    },
                    .float64 => |fv| {
                        if (!std.math.isFinite(fv)) return error.NumericOverflow;
                        self.non_null_count += 1;
                        try self.neumaierAdd(fv);
                    },
                    else => return error.TypeMismatch,
                }
            },
            .min => {
                if (v == .absent or v == .null) return;
                self.non_null_count += 1;
                if (self.min_val == null or Value.compare(v, self.min_val.?) == .lt) {
                    const new_bytes = estimateValueMemBytes(v);
                    const old_bytes = if (self.min_val) |old| estimateValueMemBytes(old) else 0;
                    const projected = (agg_bytes.* -| old_bytes) +| new_bytes;
                    if (projected > max_agg_bytes) return error.BudgetExceeded;
                    const cloned = try v.clone(allocator);
                    if (self.min_val) |old| old.deinit(allocator);
                    self.min_val = cloned;
                    self.owned_bytes = (self.owned_bytes -| old_bytes) + new_bytes;
                    agg_bytes.* = projected;
                }
            },
            .max => {
                if (v == .absent or v == .null) return;
                self.non_null_count += 1;
                if (self.max_val == null or Value.compare(v, self.max_val.?) == .gt) {
                    const new_bytes = estimateValueMemBytes(v);
                    const old_bytes = if (self.max_val) |old| estimateValueMemBytes(old) else 0;
                    const projected = (agg_bytes.* -| old_bytes) +| new_bytes;
                    if (projected > max_agg_bytes) return error.BudgetExceeded;
                    const cloned = try v.clone(allocator);
                    if (self.max_val) |old| old.deinit(allocator);
                    self.max_val = cloned;
                    self.owned_bytes = (self.owned_bytes -| old_bytes) + new_bytes;
                    agg_bytes.* = projected;
                }
            },
        }
    }

    pub fn mergeFrom(
        self: *AggAccumulator,
        allocator: Allocator,
        op: AggOp,
        other: AggAccumulator,
        agg_bytes: *usize,
        max_agg_bytes: usize,
    ) AggError!void {
        self.row_count += other.row_count;
        switch (op) {
            .count => {
                self.non_null_count += other.non_null_count;
            },
            .sum => {
                if (other.non_null_count == 0) return;
                self.non_null_count += other.non_null_count;
                if (!self.has_float and !other.has_float) {
                    self.sum_i128 += other.sum_i128;
                } else {
                    if (!self.has_float) {
                        self.sum_f64 = @floatFromInt(self.sum_i128);
                        self.comp_f64 = 0.0;
                        self.sum_i128 = 0;
                        self.has_float = true;
                    }
                    if (other.has_float) {
                        try self.neumaierAdd(other.sum_f64);
                        try self.neumaierAdd(other.comp_f64);
                    } else {
                        try self.neumaierAdd(@floatFromInt(other.sum_i128));
                    }
                }
            },
            .avg => {
                if (other.non_null_count == 0) return;
                self.non_null_count += other.non_null_count;
                try self.neumaierAdd(other.sum_f64);
                try self.neumaierAdd(other.comp_f64);
            },
            .min => {
                if (other.min_val) |omv| {
                    self.non_null_count += other.non_null_count;
                    if (self.min_val == null or Value.compare(omv, self.min_val.?) == .lt) {
                        const new_bytes = estimateValueMemBytes(omv);
                        const old_bytes = if (self.min_val) |old| estimateValueMemBytes(old) else 0;
                        const projected = (agg_bytes.* -| old_bytes) +| new_bytes;
                        if (projected > max_agg_bytes) return error.BudgetExceeded;
                        const cloned = try omv.clone(allocator);
                        if (self.min_val) |old| old.deinit(allocator);
                        self.min_val = cloned;
                        self.owned_bytes = (self.owned_bytes -| old_bytes) + new_bytes;
                        agg_bytes.* = projected;
                    }
                }
            },
            .max => {
                if (other.max_val) |omv| {
                    self.non_null_count += other.non_null_count;
                    if (self.max_val == null or Value.compare(omv, self.max_val.?) == .gt) {
                        const new_bytes = estimateValueMemBytes(omv);
                        const old_bytes = if (self.max_val) |old| estimateValueMemBytes(old) else 0;
                        const projected = (agg_bytes.* -| old_bytes) +| new_bytes;
                        if (projected > max_agg_bytes) return error.BudgetExceeded;
                        const cloned = try omv.clone(allocator);
                        if (self.max_val) |old| old.deinit(allocator);
                        self.max_val = cloned;
                        self.owned_bytes = (self.owned_bytes -| old_bytes) + new_bytes;
                        agg_bytes.* = projected;
                    }
                }
            },
        }
    }

    pub fn finalize(self: AggAccumulator, allocator: Allocator, op: AggOp) AggError!Value {
        return switch (op) {
            .count => .{ .int64 = std.math.cast(i64, self.non_null_count) orelse return error.NumericOverflow },
            .sum => blk: {
                if (self.non_null_count == 0) break :blk .null;
                if (self.has_float) {
                    const final_f = self.sum_f64 + self.comp_f64;
                    if (!std.math.isFinite(final_f)) return error.NumericOverflow;
                    break :blk .{ .float64 = final_f };
                }
                if (self.sum_i128 < std.math.minInt(i64) or self.sum_i128 > std.math.maxInt(i64)) {
                    return error.NumericOverflow;
                }
                break :blk .{ .int64 = @intCast(self.sum_i128) };
            },
            .avg => blk: {
                if (self.non_null_count == 0) break :blk .null;
                const total = self.sum_f64 + self.comp_f64;
                if (!std.math.isFinite(total)) return error.NumericOverflow;
                const avg_v = total / @as(f64, @floatFromInt(self.non_null_count));
                if (!std.math.isFinite(avg_v)) return error.NumericOverflow;
                break :blk .{ .float64 = avg_v };
            },
            .min => if (self.min_val) |mv| try mv.clone(allocator) else .null,
            .max => if (self.max_val) |mv| try mv.clone(allocator) else .null,
        };
    }
};

pub const AggGroupResult = struct {
    key_values: []Value,
    agg_values: []Value,

    pub fn deinit(self: AggGroupResult, allocator: Allocator) void {
        for (self.key_values) |v| v.deinit(allocator);
        allocator.free(self.key_values);
        for (self.agg_values) |v| v.deinit(allocator);
        allocator.free(self.agg_values);
    }

    pub fn clone(self: AggGroupResult, allocator: Allocator) Allocator.Error!AggGroupResult {
        const kv = try allocator.alloc(Value, self.key_values.len);
        var ki: usize = 0;
        errdefer {
            for (kv[0..ki]) |v| v.deinit(allocator);
            allocator.free(kv);
        }
        for (self.key_values, 0..) |v, i| {
            kv[i] = try v.clone(allocator);
            ki += 1;
        }
        const av = try allocator.alloc(Value, self.agg_values.len);
        var ai: usize = 0;
        errdefer {
            for (av[0..ai]) |v| v.deinit(allocator);
            allocator.free(av);
        }
        for (self.agg_values, 0..) |v, i| {
            av[i] = try v.clone(allocator);
            ai += 1;
        }
        return .{ .key_values = kv, .agg_values = av };
    }
};

pub const AggregateResult = struct {
    group_by: [][]u8,
    aliases: [][]u8,
    groups: []AggGroupResult,

    pub fn deinit(self: AggregateResult, allocator: Allocator) void {
        for (self.group_by) |g| allocator.free(g);
        allocator.free(self.group_by);
        for (self.aliases) |a| allocator.free(a);
        allocator.free(self.aliases);
        for (self.groups) |g| g.deinit(allocator);
        allocator.free(self.groups);
    }
};

pub const AggPartialGroup = struct {
    key_values: []Value,
    accs: []AggAccumulator,

    pub fn deinit(self: *AggPartialGroup, allocator: Allocator) void {
        for (self.key_values) |v| v.deinit(allocator);
        allocator.free(self.key_values);
        for (self.accs) |*a| a.deinit(allocator);
        allocator.free(self.accs);
    }
};

/// Encodes group key values preserving strict `absent` (0x00) vs `null` (0x01) distinction.
pub fn encodeGroupKey(buf: *std.ArrayList(u8), allocator: Allocator, values: []const Value) anyerror!void {
    for (values) |v| {
        if (v == .absent) {
            try buf.append(allocator, 0x00);
        } else {
            try storage_codec.encodeKeyValue(buf, allocator, v);
        }
    }
}

pub const AggTable = struct {
    const GroupState = struct {
        key_values: []Value,
        accs: []AggAccumulator,
    };

    map: std.StringHashMapUnmanaged(GroupState) = .empty,
    agg_bytes: usize = 0,
    max_groups: usize,
    max_memory_bytes: usize,

    pub fn init(max_groups: usize, max_memory_bytes: usize) AggTable {
        return .{
            .max_groups = max_groups,
            .max_memory_bytes = max_memory_bytes,
        };
    }

    pub fn deinit(self: *AggTable, allocator: Allocator) void {
        var it = self.map.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            for (e.value_ptr.key_values) |v| v.deinit(allocator);
            allocator.free(e.value_ptr.key_values);
            for (e.value_ptr.accs) |*a| a.deinit(allocator);
            allocator.free(e.value_ptr.accs);
        }
        self.map.deinit(allocator);
    }

    pub fn getOrCreateGroup(
        self: *AggTable,
        allocator: Allocator,
        encoded_key: []const u8,
        key_values: []const Value,
        num_aggs: usize,
    ) AggError!*GroupState {
        if (self.map.getPtr(encoded_key)) |ptr| return ptr;

        if (self.map.count() >= self.max_groups) return error.BudgetExceeded;

        var entry_bytes: usize = encoded_key.len + @sizeOf(GroupState) + num_aggs * @sizeOf(AggAccumulator) + 64;
        for (key_values) |kv| entry_bytes +|= estimateValueMemBytes(kv);
        if (self.agg_bytes +| entry_bytes > self.max_memory_bytes) return error.BudgetExceeded;

        const owned_key = try allocator.dupe(u8, encoded_key);
        errdefer allocator.free(owned_key);

        const owned_kvs = try allocator.alloc(Value, key_values.len);
        var ki: usize = 0;
        errdefer {
            for (owned_kvs[0..ki]) |v| v.deinit(allocator);
            allocator.free(owned_kvs);
        }
        for (key_values, 0..) |kv, i| {
            owned_kvs[i] = try kv.clone(allocator);
            ki += 1;
        }

        const accs = try allocator.alloc(AggAccumulator, num_aggs);
        errdefer allocator.free(accs);
        for (accs) |*a| a.* = .{};

        try self.map.put(allocator, owned_key, .{
            .key_values = owned_kvs,
            .accs = accs,
        });
        self.agg_bytes += entry_bytes;
        return self.map.getPtr(owned_key).?;
    }

    pub fn toPartialGroups(self: *AggTable, allocator: Allocator) Allocator.Error![]AggPartialGroup {
        const out = try allocator.alloc(AggPartialGroup, self.map.count());
        var i: usize = 0;
        var it = self.map.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            out[i] = .{
                .key_values = e.value_ptr.key_values,
                .accs = e.value_ptr.accs,
            };
            i += 1;
        }
        self.map.deinit(allocator);
        self.map = .empty;
        return out;
    }

    pub fn finalizeResult(
        self: *AggTable,
        allocator: Allocator,
        spec: OwnedAggregateSpec,
    ) AggError!AggregateResult {
        const gb = try allocator.alloc([]u8, spec.group_by.len);
        var gbi: usize = 0;
        errdefer {
            for (gb[0..gbi]) |g| allocator.free(g);
            allocator.free(gb);
        }
        for (spec.group_by, 0..) |g, i| {
            gb[i] = try allocator.dupe(u8, g);
            gbi += 1;
        }

        const aliases = try allocator.alloc([]u8, spec.aggs.len);
        var ali: usize = 0;
        errdefer {
            for (aliases[0..ali]) |a| allocator.free(a);
            allocator.free(aliases);
        }
        for (spec.aggs, 0..) |a, i| {
            aliases[i] = try allocator.dupe(u8, a.alias);
            ali += 1;
        }

        var groups: std.ArrayList(AggGroupResult) = .empty;
        errdefer {
            for (groups.items) |g| g.deinit(allocator);
            groups.deinit(allocator);
        }

        var it = self.map.iterator();
        while (it.next()) |e| {
            const st = e.value_ptr.*;
            const kvs = try allocator.alloc(Value, st.key_values.len);
            var ki: usize = 0;
            errdefer {
                for (kvs[0..ki]) |v| v.deinit(allocator);
                allocator.free(kvs);
            }
            for (st.key_values, 0..) |kv, i| {
                kvs[i] = try kv.clone(allocator);
                ki += 1;
            }

            const avs = try allocator.alloc(Value, spec.aggs.len);
            var ai: usize = 0;
            errdefer {
                for (avs[0..ai]) |v| v.deinit(allocator);
                allocator.free(avs);
            }
            for (spec.aggs, 0..) |expr, i| {
                avs[i] = try st.accs[i].finalize(allocator, expr.op);
                ai += 1;
            }

            try groups.append(allocator, .{ .key_values = kvs, .agg_values = avs });
        }

        sortAndTruncateGroups(allocator, &groups, spec.group_by, spec.aggs, spec.group_order_by, spec.group_limit);

        return .{
            .group_by = gb,
            .aliases = aliases,
            .groups = try groups.toOwnedSlice(allocator),
        };
    }
};

pub fn sortAndTruncateGroups(
    allocator: Allocator,
    groups: *std.ArrayList(AggGroupResult),
    group_by: []const []const u8,
    aggs: []const OwnedAggExpr,
    group_order_by: []const QueryOrderBy,
    group_limit: ?u32,
) void {
    const SortKeyRef = struct {
        is_alias: bool,
        idx: usize,
        dir: model.SortDirection,
    };
    var sort_keys_buf: [ast_mod.max_query_order_by]SortKeyRef = undefined;
    var sk_len: usize = 0;
    for (group_order_by) |ob| {
        if (sk_len >= sort_keys_buf.len) break;
        var found = false;
        for (group_by, 0..) |gb, gi| {
            if (std.mem.eql(u8, gb, ob.field)) {
                sort_keys_buf[sk_len] = .{ .is_alias = false, .idx = gi, .dir = ob.direction };
                sk_len += 1;
                found = true;
                break;
            }
        }
        if (!found) {
            for (aggs, 0..) |a, ai| {
                if (std.mem.eql(u8, a.alias, ob.field)) {
                    sort_keys_buf[sk_len] = .{ .is_alias = true, .idx = ai, .dir = ob.direction };
                    sk_len += 1;
                    break;
                }
            }
        }
    }

    const SortCtx = struct {
        keys: []const SortKeyRef,
        pub fn lessThan(ctx: @This(), a: AggGroupResult, b: AggGroupResult) bool {
            for (ctx.keys) |sk| {
                const va = if (sk.is_alias) a.agg_values[sk.idx] else a.key_values[sk.idx];
                const vb = if (sk.is_alias) b.agg_values[sk.idx] else b.key_values[sk.idx];
                const ord = Value.compare(va, vb);
                if (ord != .eq) {
                    return if (sk.dir == .asc) ord == .lt else ord == .gt;
                }
            }
            // Deterministic canonical tie-breaker: group key values ASC
            for (a.key_values, b.key_values) |ka, kb| {
                const ord = Value.compare(ka, kb);
                if (ord != .eq) return ord == .lt;
            }
            return false;
        }
    };

    if (groups.items.len > 1) {
        std.mem.sort(AggGroupResult, groups.items, SortCtx{ .keys = sort_keys_buf[0..sk_len] }, SortCtx.lessThan);
    }

    if (group_limit) |lim| {
        const l: usize = @intCast(lim);
        if (groups.items.len > l) {
            for (groups.items[l..]) |g| g.deinit(allocator);
            groups.items.len = l;
        }
    }
}

pub fn buildEmptyAggregateResult(allocator: Allocator, spec: OwnedAggregateSpec) Allocator.Error!AggregateResult {
    const gb = try allocator.alloc([]u8, spec.group_by.len);
    var gbi: usize = 0;
    errdefer {
        for (gb[0..gbi]) |g| allocator.free(g);
        allocator.free(gb);
    }
    for (spec.group_by, 0..) |g, i| {
        gb[i] = try allocator.dupe(u8, g);
        gbi += 1;
    }

    const aliases = try allocator.alloc([]u8, spec.aggs.len);
    var ali: usize = 0;
    errdefer {
        for (aliases[0..ali]) |a| allocator.free(a);
        allocator.free(aliases);
    }
    for (spec.aggs, 0..) |a, i| {
        aliases[i] = try allocator.dupe(u8, a.alias);
        ali += 1;
    }

    return .{
        .group_by = gb,
        .aliases = aliases,
        .groups = try allocator.alloc(AggGroupResult, 0),
    };
}

test "aggregate: i128 sum order-independence, Neumaier compensation, overflow/NaN guards, absent vs null" {
    const testing = std.testing;

    // 1. i128 sum order-independent: [i64::MAX, 1, -1] succeeds = i64::MAX
    {
        var acc = AggAccumulator{};
        var bytes: usize = 0;
        try acc.addValue(testing.allocator, .sum, true, .{ .int64 = std.math.maxInt(i64) }, &bytes, 1024);
        try acc.addValue(testing.allocator, .sum, true, .{ .int64 = 1 }, &bytes, 1024);
        try acc.addValue(testing.allocator, .sum, true, .{ .int64 = -1 }, &bytes, 1024);
        const v = try acc.finalize(testing.allocator, .sum);
        try testing.expectEqual(Value{ .int64 = std.math.maxInt(i64) }, v);
    }

    // 2. [i64::MAX, 1] -> NumericOverflow
    {
        var acc = AggAccumulator{};
        var bytes: usize = 0;
        try acc.addValue(testing.allocator, .sum, true, .{ .int64 = std.math.maxInt(i64) }, &bytes, 1024);
        try acc.addValue(testing.allocator, .sum, true, .{ .int64 = 1 }, &bytes, 1024);
        try testing.expectError(error.NumericOverflow, acc.finalize(testing.allocator, .sum));
    }

    // 3. Neumaier compensation: 1e16 + 1.0 - 1e16 == 1.0
    {
        var acc = AggAccumulator{};
        var bytes: usize = 0;
        try acc.addValue(testing.allocator, .sum, true, .{ .float64 = 1.0e16 }, &bytes, 1024);
        try acc.addValue(testing.allocator, .sum, true, .{ .float64 = 1.0 }, &bytes, 1024);
        try acc.addValue(testing.allocator, .sum, true, .{ .float64 = -1.0e16 }, &bytes, 1024);
        const v = try acc.finalize(testing.allocator, .sum);
        try testing.expectApproxEqAbs(@as(f64, 1.0), v.float64, 1e-9);
    }

    // 4. 1e308 + 1e308 -> NumericOverflow (never NaN/Inf)
    {
        var acc = AggAccumulator{};
        var bytes: usize = 0;
        try acc.addValue(testing.allocator, .sum, true, .{ .float64 = 1.0e308 }, &bytes, 1024);
        try testing.expectError(error.NumericOverflow, acc.addValue(testing.allocator, .sum, true, .{ .float64 = 1.0e308 }, &bytes, 1024));
    }

    // 5. TypeMismatch on string in sum/avg
    {
        var acc = AggAccumulator{};
        var bytes: usize = 0;
        try testing.expectError(error.TypeMismatch, acc.addValue(testing.allocator, .sum, true, .{ .string = "oops" }, &bytes, 1024));
    }

    // 6. Scatter-gather merge for weighted avg: (100 rows * 10) + (1 row * 100) = 1100 / 101
    {
        var a = AggAccumulator{};
        var b = AggAccumulator{};
        var bytes: usize = 0;
        for (0..100) |_| try a.addValue(testing.allocator, .avg, true, .{ .int64 = 10 }, &bytes, 1024);
        try b.addValue(testing.allocator, .avg, true, .{ .int64 = 100 }, &bytes, 1024);
        try a.mergeFrom(testing.allocator, .avg, b, &bytes, 1024);
        const v = try a.finalize(testing.allocator, .avg);
        try testing.expectApproxEqAbs(@as(f64, 1100.0 / 101.0), v.float64, 1e-9);
    }

    // 7. min/max memory replacement frees old strings cleanly (checked by testing.allocator)
    {
        var acc = AggAccumulator{};
        defer acc.deinit(testing.allocator);
        var bytes: usize = 0;
        try acc.addValue(testing.allocator, .min, true, .{ .string = "zzz_long_string" }, &bytes, 1024);
        try acc.addValue(testing.allocator, .min, true, .{ .string = "mmm" }, &bytes, 1024);
        try acc.addValue(testing.allocator, .min, true, .{ .string = "aaa" }, &bytes, 1024);
        const v = try acc.finalize(testing.allocator, .min);
        defer v.deinit(testing.allocator);
        try testing.expectEqualStrings("aaa", v.string);
    }
}
