const std = @import("std");
const Allocator = std.mem.Allocator;

const model = @import("../model/mod.zig");
const wire = @import("wire_codec.zig");
const query = @import("../query/mod.zig");
const partition_engine = @import("../partition/partition_engine.zig");

const Path = model.Path;
const Value = model.Value;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const ReadSetEntry = model.ReadSetEntry;
const RangeReadEntry = model.RangeReadEntry;
const TxSubOp = model.TxSubOp;
const SortDirection = model.SortDirection;
const QueryAst = query.QueryAst;
const PartitionEngine = partition_engine.PartitionEngine;

/// Guards wire-decoded array/list counts against malformed length prefixes and OOM DoS.
pub fn checkDecodeCount(input: []const u8, pos: usize, count: u32, min_bytes_per_elem: usize) !void {
    @setRuntimeSafety(true);
    if (count > wire.max_decode_elements) return error.InvalidEncoding;
    const remaining = input.len -| pos;
    const needed = std.math.mul(usize, count, min_bytes_per_elem) catch return error.UnexpectedEof;
    if (needed > remaining) return error.UnexpectedEof;
}

pub const DecodedQueryPayload = struct {
    ast: QueryAst,
    exact_get: bool,
    or_groups_owned: [][]wire.QueryFilter = &.{},

    pub fn deinit(self: *DecodedQueryPayload, allocator: Allocator) void {
        allocator.free(self.ast.collection_path.bytes);
        for (self.ast.filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(self.ast.filters);
        for (self.or_groups_owned) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (self.or_groups_owned.len > 0) allocator.free(self.or_groups_owned);
        if (self.ast.or_groups.len > 0) allocator.free(self.ast.or_groups);
        if (self.ast.fulltext) |ft| {
            if (ft.field) |fld| allocator.free(fld);
            allocator.free(ft.text);
        }
        if (self.ast.vector) |vq| {
            allocator.free(vq.field);
            allocator.free(vq.values);
        }
        for (self.ast.order_by) |ob| allocator.free(ob.field);
        allocator.free(self.ast.order_by);
        if (self.ast.page_cursor) |pc| pc.deinit(allocator);
        for (self.ast.projection) |p| allocator.free(p);
        allocator.free(self.ast.projection);
        for (self.ast.include_refs) |r| allocator.free(r);
        allocator.free(self.ast.include_refs);
    }
};

pub fn decodeQueryPayload(allocator: Allocator, input: []const u8) !DecodedQueryPayload {
    @setRuntimeSafety(true);
    var budget = wire.DecodeBudget{};
    var pos: usize = 0;
    const raw_path = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(raw_path);
    const path = Path.parse(raw_path) catch return error.InvalidPath;

    if (pos >= input.len) return error.UnexpectedEof;
    const flags = input[pos];
    pos += 1;

    const shallow = (flags & 0x01) != 0;
    const count_only = (flags & 0x02) != 0;
    const has_depth = (flags & 0x04) != 0;
    const has_limit = (flags & 0x08) != 0;
    const has_pc = (flags & 0x10) != 0;
    const exact_get = (flags & 0x20) != 0;
    const has_or_groups = (flags & 0x40) != 0;
    const has_fulltext = (flags & 0x80) != 0;

    const depth: ?u16 = if (has_depth) try wire.readU16Le(input, &pos) else null;

    const fcount = try wire.readU32Le(input, &pos);
    if (fcount > query.ast.max_query_filters) return error.InvalidEncoding;
    try checkDecodeCount(input, pos, fcount, 6);
    const filters = try allocator.alloc(wire.QueryFilter, fcount);
    var f_init: usize = 0;
    errdefer {
        for (filters[0..f_init]) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(filters);
    }
    for (0..fcount) |i| {
        const fname = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(fname);
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(wire.FilterOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const val = try wire.decodeValueWithBudget(input, &pos, allocator, &budget);
        filters[i] = .{ .field = fname, .op = op, .value = val };
        f_init += 1;
    }

    const ob_count = try wire.readU32Le(input, &pos);
    if (ob_count > query.ast.max_query_order_by) return error.InvalidEncoding;
    try checkDecodeCount(input, pos, ob_count, 5);
    const order_by = try allocator.alloc(wire.QueryOrderBy, ob_count);
    var ob_init: usize = 0;
    errdefer {
        for (order_by[0..ob_init]) |ob| allocator.free(ob.field);
        allocator.free(order_by);
    }
    for (0..ob_count) |i| {
        const fname = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(fname);
        if (pos >= input.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        order_by[i] = .{ .field = fname, .direction = dir };
        ob_init += 1;
    }

    const limit: ?u32 = if (has_limit) try wire.readU32Le(input, &pos) else null;
    const page_cursor: ?wire.PageCursor = if (has_pc) try wire.decodePageCursorWithBudget(input, &pos, allocator, &budget) else null;
    errdefer if (page_cursor) |pc| pc.deinit(allocator);

    const proj_count = try wire.readU32Le(input, &pos);
    if (proj_count > query.ast.max_query_projections) return error.InvalidEncoding;
    try checkDecodeCount(input, pos, proj_count, 4);
    const proj = try allocator.alloc([]const u8, proj_count);
    var p_init: usize = 0;
    errdefer {
        for (proj[0..p_init]) |p| allocator.free(p);
        allocator.free(proj);
    }
    var proj_bytes: usize = 0;
    for (0..proj_count) |i| {
        const p_slice = try wire.readBytesSlice(input, &pos);
        proj_bytes = std.math.add(usize, proj_bytes, p_slice.len) catch return error.InvalidEncoding;
        if (proj_bytes > query.ast.max_query_projection_bytes) return error.InvalidEncoding;
        proj[i] = try allocator.dupe(u8, p_slice);
        p_init += 1;
    }

    const ref_count = try wire.readU32Le(input, &pos);
    if (ref_count > query.ast.max_query_includes) return error.InvalidEncoding;
    try checkDecodeCount(input, pos, ref_count, 4);
    const refs = try allocator.alloc([]const u8, ref_count);
    var r_init: usize = 0;
    errdefer {
        for (refs[0..r_init]) |r| allocator.free(r);
        allocator.free(refs);
    }
    for (0..ref_count) |i| {
        refs[i] = try wire.readBytesDup(input, &pos, allocator);
        r_init += 1;
    }

    // Backwards-compatible trailing extensions for OR groups (0x40) & fulltext search (0x80)
    var or_groups_owned: [][]wire.QueryFilter = &.{};
    var or_groups_const: []const []const wire.QueryFilter = &.{};
    var og_init: usize = 0;
    errdefer {
        for (or_groups_owned[0..og_init]) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (or_groups_owned.len > 0) allocator.free(or_groups_owned);
        if (or_groups_const.len > 0) allocator.free(or_groups_const);
    }
    if (has_or_groups) {
        const og_count = try wire.readU32Le(input, &pos);
        if (og_count > query.ast.max_query_or_groups) return error.InvalidEncoding;
        try checkDecodeCount(input, pos, og_count, 4);
        if (og_count > 0) {
            or_groups_owned = try allocator.alloc([]wire.QueryFilter, og_count);
            const const_slices = try allocator.alloc([]const wire.QueryFilter, og_count);
            or_groups_const = const_slices;
            for (0..og_count) |gi| {
                const g_len = try wire.readU32Le(input, &pos);
                if (g_len > query.ast.max_query_filters) return error.InvalidEncoding;
                try checkDecodeCount(input, pos, g_len, 6);
                const grp = try allocator.alloc(wire.QueryFilter, g_len);
                var g_init: usize = 0;
                errdefer {
                    for (grp[0..g_init]) |f| {
                        allocator.free(f.field);
                        f.value.deinit(allocator);
                    }
                    allocator.free(grp);
                }
                for (0..g_len) |fi| {
                    const fname = try wire.readBytesDup(input, &pos, allocator);
                    errdefer allocator.free(fname);
                    if (pos >= input.len) return error.UnexpectedEof;
                    const op = std.enums.fromInt(wire.FilterOp, input[pos]) orelse return error.InvalidEncoding;
                    pos += 1;
                    const val = try wire.decodeValueWithBudget(input, &pos, allocator, &budget);
                    grp[fi] = .{ .field = fname, .op = op, .value = val };
                    g_init += 1;
                }
                or_groups_owned[gi] = grp;
                const_slices[gi] = grp;
                og_init += 1;
            }
        }
    }

    var fulltext: ?query.ast.FulltextQuery = null;
    errdefer if (fulltext) |ft| {
        if (ft.field) |fld| allocator.free(fld);
        allocator.free(ft.text);
    };
    if (has_fulltext) {
        const ft_field_slice = try wire.readBytesSlice(input, &pos);
        if (ft_field_slice.len > query.ast.max_fulltext_field_bytes) return error.InvalidEncoding;
        const ft_text_slice = try wire.readBytesSlice(input, &pos);
        if (ft_text_slice.len > query.ast.max_fulltext_query_bytes) return error.InvalidEncoding;

        const ft_field: ?[]u8 = if (ft_field_slice.len == 0) null else try allocator.dupe(u8, ft_field_slice);
        errdefer if (ft_field) |fld| allocator.free(fld);
        const ft_text = try allocator.dupe(u8, ft_text_slice);
        fulltext = .{ .field = ft_field, .text = ft_text, .match_mode = .all_terms };
    }

    var vector: ?query.ast.VectorQuery = null;
    errdefer if (vector) |vq| {
        allocator.free(vq.field);
        allocator.free(vq.values);
    };
    // Backwards-compatible trailing extension block (`ext_flags` bit 0x01 = vector similarity query)
    if (pos < input.len) {
        const ext_flags = input[pos];
        pos += 1;
        if ((ext_flags & 0x01) != 0) {
            const vfield_slice = try wire.readBytesSlice(input, &pos);
            if (vfield_slice.len == 0 or vfield_slice.len > query.ast.max_vector_field_bytes) return error.InvalidEncoding;
            if (pos >= input.len) return error.UnexpectedEof;
            const vmetric = std.enums.fromInt(model.VectorMetric, input[pos]) orelse return error.InvalidEncoding;
            pos += 1;
            const vef = try wire.readU16Le(input, &pos);
            if (pos >= input.len) return error.UnexpectedEof;
            const has_max_d = input[pos] != 0;
            pos += 1;
            var max_dist: ?f32 = null;
            if (has_max_d) {
                const mbits = try wire.readU32Le(input, &pos);
                const mf: f32 = @bitCast(mbits);
                if (!std.math.isFinite(mf)) return error.InvalidEncoding;
                max_dist = mf;
            }
            const dims = try wire.readU32Le(input, &pos);
            if (dims == 0 or dims > query.ast.max_vector_dimensions) return error.InvalidEncoding;
            try checkDecodeCount(input, pos, dims, 4);
            const vals = try allocator.alloc(f32, dims);
            errdefer allocator.free(vals);
            for (0..dims) |di| {
                const fbits = try wire.readU32Le(input, &pos);
                const fv: f32 = @bitCast(fbits);
                if (!std.math.isFinite(fv)) return error.InvalidEncoding;
                vals[di] = fv;
            }
            const vfield = try allocator.dupe(u8, vfield_slice);
            vector = .{
                .field = vfield,
                .values = vals,
                .metric = vmetric,
                .ef_search = vef,
                .max_distance = max_dist,
            };
        }
    }

    return .{
        .ast = .{
            .collection_path = path,
            .filters = filters,
            .or_groups = or_groups_const,
            .fulltext = fulltext,
            .vector = vector,
            .order_by = order_by,
            .limit = limit,
            .page_cursor = page_cursor,
            .shallow = shallow,
            .depth = depth,
            .projection = proj,
            .count_only = count_only,
            .include_refs = refs,
        },
        .exact_get = exact_get,
        .or_groups_owned = or_groups_owned,
    };
}

pub const DecodedSubscribeQuerySpec = struct {
    filters: []wire.QueryFilter = &.{},
    order_by: []wire.QueryOrderBy = &.{},
    limit: ?u32 = null,
    or_groups: [][]wire.QueryFilter = &.{},
    fulltext: ?query.ast.FulltextQuery = null,
    count_only: bool = false,

    pub fn deinit(self: *DecodedSubscribeQuerySpec, allocator: Allocator) void {
        for (self.filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        if (self.filters.len > 0) allocator.free(self.filters);
        for (self.order_by) |ob| allocator.free(ob.field);
        if (self.order_by.len > 0) allocator.free(self.order_by);
        for (self.or_groups) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (self.or_groups.len > 0) allocator.free(self.or_groups);
        if (self.fulltext) |ft| {
            if (ft.field) |fld| allocator.free(fld);
            allocator.free(ft.text);
        }
    }
};

/// Decodes the backwards-compatible trailing Class B/C query spec on `SUBSCRIBE_REQ` frames
/// (`u8(1)` + filters + order_by + has_limit/limit + or_groups + has_fulltext/field/query).
pub fn decodeOptionalSubscribeQuerySpec(
    allocator: Allocator,
    input: []const u8,
    pos: *usize,
) !?DecodedSubscribeQuerySpec {
    @setRuntimeSafety(true);
    if (pos.* >= input.len) return null;
    const has_spec = input[pos.*] != 0;
    pos.* += 1;
    if (!has_spec) return null;

    var budget = wire.DecodeBudget{};

    const fcount = try wire.readU32Le(input, pos);
    if (fcount > query.ast.max_query_filters) return error.InvalidEncoding;
    try checkDecodeCount(input, pos.*, fcount, 6);
    const filters = try allocator.alloc(wire.QueryFilter, fcount);
    var f_init: usize = 0;
    errdefer {
        for (filters[0..f_init]) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(filters);
    }
    for (0..fcount) |i| {
        const fname = try wire.readBytesDup(input, pos, allocator);
        errdefer allocator.free(fname);
        if (pos.* >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(wire.FilterOp, input[pos.*]) orelse return error.InvalidEncoding;
        pos.* += 1;
        const val = try wire.decodeValueWithBudget(input, pos, allocator, &budget);
        filters[i] = .{ .field = fname, .op = op, .value = val };
        f_init += 1;
    }

    const ob_count = try wire.readU32Le(input, pos);
    if (ob_count > query.ast.max_query_order_by) return error.InvalidEncoding;
    try checkDecodeCount(input, pos.*, ob_count, 5);
    const order_by = try allocator.alloc(wire.QueryOrderBy, ob_count);
    var ob_init: usize = 0;
    errdefer {
        for (order_by[0..ob_init]) |ob| allocator.free(ob.field);
        allocator.free(order_by);
    }
    for (0..ob_count) |i| {
        const fname = try wire.readBytesDup(input, pos, allocator);
        errdefer allocator.free(fname);
        if (pos.* >= input.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, input[pos.*]) orelse return error.InvalidEncoding;
        pos.* += 1;
        order_by[i] = .{ .field = fname, .direction = dir };
        ob_init += 1;
    }

    if (pos.* >= input.len) return error.UnexpectedEof;
    const has_limit = input[pos.*] != 0;
    pos.* += 1;
    const limit: ?u32 = if (has_limit) try wire.readU32Le(input, pos) else null;

    const og_count = try wire.readU32Le(input, pos);
    if (og_count > query.ast.max_query_or_groups) return error.InvalidEncoding;
    try checkDecodeCount(input, pos.*, og_count, 4);
    const or_groups = try allocator.alloc([]wire.QueryFilter, og_count);
    var og_init: usize = 0;
    errdefer {
        for (or_groups[0..og_init]) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        allocator.free(or_groups);
    }
    for (0..og_count) |gi| {
        const g_len = try wire.readU32Le(input, pos);
        if (g_len > query.ast.max_query_filters) return error.InvalidEncoding;
        try checkDecodeCount(input, pos.*, g_len, 6);
        const grp = try allocator.alloc(wire.QueryFilter, g_len);
        var g_init: usize = 0;
        errdefer {
            for (grp[0..g_init]) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        for (0..g_len) |fi| {
            const fname = try wire.readBytesDup(input, pos, allocator);
            errdefer allocator.free(fname);
            if (pos.* >= input.len) return error.UnexpectedEof;
            const op = std.enums.fromInt(wire.FilterOp, input[pos.*]) orelse return error.InvalidEncoding;
            pos.* += 1;
            const val = try wire.decodeValueWithBudget(input, pos, allocator, &budget);
            grp[fi] = .{ .field = fname, .op = op, .value = val };
            g_init += 1;
        }
        or_groups[gi] = grp;
        og_init += 1;
    }

    if (pos.* >= input.len) return error.UnexpectedEof;
    const has_ft = input[pos.*] != 0;
    pos.* += 1;
    var fulltext: ?query.ast.FulltextQuery = null;
    if (has_ft) {
        const ft_field_slice = try wire.readBytesSlice(input, pos);
        if (ft_field_slice.len > query.ast.max_fulltext_field_bytes) return error.InvalidEncoding;
        const ft_text_slice = try wire.readBytesSlice(input, pos);
        if (ft_text_slice.len > query.ast.max_fulltext_query_bytes) return error.InvalidEncoding;

        const ft_field: ?[]u8 = if (ft_field_slice.len == 0) null else try allocator.dupe(u8, ft_field_slice);
        errdefer if (ft_field) |fld| allocator.free(fld);
        const ft_text = try allocator.dupe(u8, ft_text_slice);
        fulltext = .{ .field = ft_field, .text = ft_text, .match_mode = .all_terms };
    }

    var count_only = false;
    if (pos.* < input.len) {
        count_only = input[pos.*] != 0;
        pos.* += 1;
    }

    return .{
        .filters = filters,
        .order_by = order_by,
        .limit = limit,
        .or_groups = or_groups,
        .fulltext = fulltext,
        .count_only = count_only,
    };
}

pub fn encodeQueryRespPayload(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    snapshot_revision: u64,
    database_epoch: u64,
    count: usize,
    items: []const RecordEnvelope,
    next_page_cursor: ?wire.PageCursor,
    included_refs: []const query.RefResult,
) !void {
    try wire.writeU64Le(buf, allocator, snapshot_revision);
    try wire.writeU64Le(buf, allocator, database_epoch);
    try wire.writeU64Le(buf, allocator, @intCast(count));
    try wire.writeU32Le(buf, allocator, @intCast(items.len));
    for (items) |rec| {
        try encodeWireRecordEnvelope(buf, allocator, rec);
    }
    if (next_page_cursor) |pc| {
        try buf.append(allocator, 1);
        try wire.encodePageCursor(buf, allocator, pc);
    } else {
        try buf.append(allocator, 0);
    }
    try wire.writeU32Le(buf, allocator, @intCast(included_refs.len));
    for (included_refs) |rr| {
        try wire.writeBytes(buf, allocator, rr.path.bytes);
        try buf.append(allocator, @backingInt(rr.status));
        if (rr.record) |rec| {
            try buf.append(allocator, 1);
            try encodeWireRecordEnvelope(buf, allocator, rec);
        } else {
            try buf.append(allocator, 0);
        }
    }
}

pub fn encodeQueryRespPayloadWithDistances(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    snapshot_revision: u64,
    database_epoch: u64,
    count: usize,
    items: []const RecordEnvelope,
    next_page_cursor: ?wire.PageCursor,
    included_refs: []const query.RefResult,
    distances: []const f32,
) !void {
    try encodeQueryRespPayload(
        buf,
        allocator,
        snapshot_revision,
        database_epoch,
        count,
        items,
        next_page_cursor,
        included_refs,
    );
    if (distances.len > 0) {
        try buf.append(allocator, 0x01); // ext_flags: bit 0 = has_distances
        try wire.writeU32Le(buf, allocator, @intCast(distances.len));
        for (distances) |d| {
            try wire.writeU32Le(buf, allocator, @bitCast(d));
        }
    }
}

pub fn encodeWireRecordEnvelope(buf: *std.ArrayList(u8), allocator: Allocator, rec: RecordEnvelope) !void {
    try wire.writeBytes(buf, allocator, rec.partition_id);
    try wire.writeBytes(buf, allocator, rec.path.bytes);
    try wire.writeU64Le(buf, allocator, rec.revision);
    try wire.writeU64Le(buf, allocator, rec.generation);
    try buf.append(allocator, @intFromBool(rec.deleted));
    try wire.encodeValue(buf, allocator, rec.payload);
}

pub fn encodeWireChangeEvent(buf: *std.ArrayList(u8), allocator: Allocator, ev: ChangeEvent) !void {
    try wire.writeBytes(buf, allocator, ev.partition_id);
    try wire.writeU64Le(buf, allocator, ev.revision);
    try wire.writeU32Le(buf, allocator, ev.ordinal);
    try wire.writeU64Le(buf, allocator, ev.tx_id);
    try wire.writeBytes(buf, allocator, ev.mutation_id);
    try wire.writeBytes(buf, allocator, ev.record_path.bytes);
    try buf.append(allocator, @backingInt(ev.op));
    try wire.writeU32Le(buf, allocator, @intCast(ev.changed_fields.len));
    for (ev.changed_fields) |cf| {
        try wire.writeBytes(buf, allocator, cf);
    }
    try wire.encodeValue(buf, allocator, ev.before_indexed_fields);
    try wire.encodeValue(buf, allocator, ev.after_or_delta);
}

pub fn decodeMutationEnvelope(allocator: Allocator, input: []const u8) !MutationEnvelope {
    @setRuntimeSafety(true);
    var pos: usize = 0;
    const cid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(cid);
    const mid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(mid);
    const base_rev = try wire.readU64Le(input, &pos);
    if (pos >= input.len) return error.UnexpectedEof;
    const has_gen = input[pos] != 0;
    pos += 1;
    const rec_gen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
    if (pos >= input.len) return error.UnexpectedEof;
    const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
    pos += 1;
    const raw_path = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(raw_path);
    const path = Path.parse(raw_path) catch return error.InvalidPath;
    const payload = try wire.decodeValue(input, &pos, allocator);
    errdefer payload.deinit(allocator);
    const cas_rev = try wire.readU64Le(input, &pos);
    const cas_gen = try wire.readU64Le(input, &pos);
    return .{
        .client_id = cid,
        .mutation_id = mid,
        .base_revision = base_rev,
        .record_generation = rec_gen,
        .op = op,
        .path = path,
        .payload = payload,
        .cas_expected_revision = cas_rev,
        .cas_expected_generation = cas_gen,
    };
}

pub fn freeDecodedMutationEnvelope(allocator: Allocator, env: MutationEnvelope) void {
    allocator.free(env.client_id);
    allocator.free(env.mutation_id);
    allocator.free(env.path.bytes);
    env.payload.deinit(allocator);
}

pub const DecodedTxReq = struct {
    env: MutationEnvelope,
    read_set: []ReadSetEntry,
    range_reads: []RangeReadEntry,
    ops: []TxSubOp,

    pub fn deinit(self: *DecodedTxReq, allocator: Allocator) void {
        allocator.free(self.env.client_id);
        allocator.free(self.env.mutation_id);
        if (self.env.tx) |t| allocator.free(t.partition_id);
        for (self.read_set) |rs| allocator.free(rs.path.bytes);
        allocator.free(self.read_set);
        for (self.range_reads) |rr| {
            allocator.free(rr.start_key);
            allocator.free(rr.end_key);
        }
        allocator.free(self.range_reads);
        for (self.ops) |op| {
            allocator.free(op.path.bytes);
            op.payload.deinit(allocator);
        }
        allocator.free(self.ops);
    }
};

pub fn decodeTxReq(allocator: Allocator, input: []const u8) !DecodedTxReq {
    @setRuntimeSafety(true);
    var budget = wire.DecodeBudget{};
    var pos: usize = 0;
    const cid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(cid);
    const mid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(mid);
    const base_rev = try wire.readU64Le(input, &pos);
    const pid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(pid);

    const rs_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, rs_count, 20);
    if (rs_count > PartitionEngine.max_tx_read_set) return error.BatchLimitExceeded;
    const read_set = try allocator.alloc(ReadSetEntry, rs_count);
    var rs_init: usize = 0;
    errdefer {
        for (read_set[0..rs_init]) |r| allocator.free(r.path.bytes);
        allocator.free(read_set);
    }
    for (0..rs_count) |i| {
        const rp = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(rp);
        const p = Path.parse(rp) catch return error.InvalidPath;
        const rev = try wire.readU64Le(input, &pos);
        const gen = try wire.readU64Le(input, &pos);
        read_set[i] = .{ .path = p, .expected_revision = rev, .expected_generation = gen };
        rs_init += 1;
    }

    const rr_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, rr_count, 20);
    if (rr_count > PartitionEngine.max_tx_range_reads) return error.BatchLimitExceeded;
    const range_reads = try allocator.alloc(RangeReadEntry, rr_count);
    var rr_init: usize = 0;
    errdefer {
        for (range_reads[0..rr_init]) |r| {
            allocator.free(r.start_key);
            allocator.free(r.end_key);
        }
        allocator.free(range_reads);
    }
    for (0..rr_count) |i| {
        const iid = try wire.readU32Le(input, &pos);
        const sk = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(sk);
        const ek = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(ek);
        const srev = try wire.readU64Le(input, &pos);
        range_reads[i] = .{ .index_id = iid, .start_key = sk, .end_key = ek, .snapshot_revision = srev };
        rr_init += 1;
    }

    const ops_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ops_count, 23);
    if (ops_count > PartitionEngine.max_tx_ops) return error.BatchLimitExceeded;
    const ops = try allocator.alloc(TxSubOp, ops_count);
    var ops_init: usize = 0;
    errdefer {
        for (ops[0..ops_init]) |op| {
            allocator.free(op.path.bytes);
            op.payload.deinit(allocator);
        }
        allocator.free(ops);
    }
    for (0..ops_count) |i| {
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const rp = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(rp);
        const p = Path.parse(rp) catch return error.InvalidPath;
        if (pos >= input.len) return error.UnexpectedEof;
        const has_gen = input[pos] != 0;
        pos += 1;
        const rgen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
        const payload = try wire.decodeValueWithBudget(input, &pos, allocator, &budget);
        errdefer payload.deinit(allocator);
        const cas_rev = try wire.readU64Le(input, &pos);
        const cas_gen = try wire.readU64Le(input, &pos);
        ops[i] = .{
            .op = op,
            .path = p,
            .record_generation = rgen,
            .payload = payload,
            .cas_expected_revision = cas_rev,
            .cas_expected_generation = cas_gen,
        };
        ops_init += 1;
    }

    return .{
        .env = .{
            .client_id = cid,
            .mutation_id = mid,
            .base_revision = base_rev,
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = pid,
                .read_set = read_set,
                .range_reads = range_reads,
                .ops = ops,
            },
        },
        .read_set = read_set,
        .range_reads = range_reads,
        .ops = ops,
    };
}

pub fn appendJsonString(out: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    try out.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                try out.print(allocator, "\\u{x:0>4}", .{c});
            },
            else => try out.append(allocator, c),
        }
    }
    try out.append(allocator, '"');
}

/// Canonical JSON representation of `SuggestedIndex` shared across server and C-ABI.
/// Properly escapes all string fields and always includes `"kind"`.
pub fn formatSuggestedIndexJson(allocator: Allocator, si: query.budgets.SuggestedIndex) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"name\":");
    try appendJsonString(&buf, allocator, si.name);
    try buf.appendSlice(allocator, ",\"collection_pattern\":");
    try appendJsonString(&buf, allocator, si.collection_pattern);
    try buf.print(allocator, ",\"kind\":\"{s}\",\"fields\":[", .{si.kindStr()});
    for (si.fields, 0..) |f, i| {
        if (i > 0) try buf.append(allocator, ',');
        const dir_str: []const u8 = if (f.direction == .asc) "asc" else "desc";
        try buf.appendSlice(allocator, "{\"name\":");
        try appendJsonString(&buf, allocator, f.name);
        try buf.print(allocator, ",\"direction\":\"{s}\"}}", .{dir_str});
    }
    if (si.kind == .vector) {
        const m_str: []const u8 = switch (si.vector_metric) {
            .cosine => "cosine",
            .l2 => "l2",
            .dot => "dot",
        };
        try buf.print(allocator, "],\"dimensions\":{d},\"metric\":\"{s}\"}}", .{ si.vector_dims, m_str });
    } else {
        try buf.appendSlice(allocator, "]}");
    }
    return buf.toOwnedSlice(allocator);
}

test "formatSuggestedIndexJson escapes strings and includes kind" {
    const testing = std.testing;
    const fields = [_]model.IndexField{
        .{ .name = "a\"b\\c", .direction = .desc },
    };
    const si = query.budgets.SuggestedIndex{
        .name = "idx_\"test\"",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &fields,
    };
    const json = try formatSuggestedIndexJson(testing.allocator, si);
    defer testing.allocator.free(json);

    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try testing.expectEqualStrings("idx_\"test\"", obj.get("name").?.string);
    try testing.expectEqualStrings("/orgs/$orgId/posts/$postId", obj.get("collection_pattern").?.string);
    try testing.expectEqualStrings("scalar", obj.get("kind").?.string);
    const f0 = obj.get("fields").?.array.items[0].object;
    try testing.expectEqualStrings("a\"b\\c", f0.get("name").?.string);
    try testing.expectEqualStrings("desc", f0.get("direction").?.string);
}

test "decodeQueryPayload and decodeOptionalSubscribeQuerySpec reject excessive filters and order_by" {
    const testing = std.testing;

    // 1. decodeQueryPayload with 100 filters -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0); // flags
        try wire.writeU32Le(&buf, testing.allocator, 100); // > max_query_filters (64)
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }

    // 2. decodeQueryPayload with 100 order_by fields -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0); // flags
        try wire.writeU32Le(&buf, testing.allocator, 0); // 0 filters
        try wire.writeU32Le(&buf, testing.allocator, 100); // > max_query_order_by (16)
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }

    // 3. decodeOptionalSubscribeQuerySpec with 100 filters -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.append(testing.allocator, 1); // has_spec
        try wire.writeU32Le(&buf, testing.allocator, 100); // > max_query_filters
        var pos: usize = 0;
        try testing.expectError(error.InvalidEncoding, decodeOptionalSubscribeQuerySpec(testing.allocator, buf.items, &pos));
    }

    // 4. decodeOptionalSubscribeQuerySpec with 100 order_by -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.append(testing.allocator, 1); // has_spec
        try wire.writeU32Le(&buf, testing.allocator, 0); // 0 filters
        try wire.writeU32Le(&buf, testing.allocator, 100); // > max_query_order_by
        var pos: usize = 0;
        try testing.expectError(error.InvalidEncoding, decodeOptionalSubscribeQuerySpec(testing.allocator, buf.items, &pos));
    }

    // 5. decodeQueryPayload with proj_count = 65 -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0); // flags
        try wire.writeU32Le(&buf, testing.allocator, 0); // 0 filters
        try wire.writeU32Le(&buf, testing.allocator, 0); // 0 order_by
        try wire.writeU32Le(&buf, testing.allocator, query.ast.max_query_projections + 1); // 65 > 64
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }

    // 6. decodeQueryPayload with oversized cumulative projection bytes (> 4096) -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0); // flags
        try wire.writeU32Le(&buf, testing.allocator, 0); // 0 filters
        try wire.writeU32Le(&buf, testing.allocator, 0); // 0 order_by
        try wire.writeU32Le(&buf, testing.allocator, 2); // 2 projection fields
        const big_field: [query.ast.max_query_projection_bytes / 2 + 1]u8 = @splat('a');
        try wire.writeBytes(&buf, testing.allocator, &big_field);
        try wire.writeBytes(&buf, testing.allocator, &big_field);
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }
}

test "security.wire_payloads: decodeQueryPayload and decodeOptionalSubscribeQuerySpec cap fulltext query and field bytes" {
    const testing = std.testing;

    // 1. decodeQueryPayload with fulltext text > max_fulltext_query_bytes (4097 B) -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0x80); // has_fulltext
        try wire.writeU32Le(&buf, testing.allocator, 0); // filters
        try wire.writeU32Le(&buf, testing.allocator, 0); // order_by
        try wire.writeU32Le(&buf, testing.allocator, 0); // projection
        try wire.writeU32Le(&buf, testing.allocator, 0); // include_refs
        try wire.writeBytes(&buf, testing.allocator, "body");
        const oversized_text: [query.ast.max_fulltext_query_bytes + 1]u8 = @splat('a');
        try wire.writeBytes(&buf, testing.allocator, &oversized_text);
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }

    // 2. decodeQueryPayload with fulltext field > max_fulltext_field_bytes (257 B) -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0x80); // has_fulltext
        try wire.writeU32Le(&buf, testing.allocator, 0); // filters
        try wire.writeU32Le(&buf, testing.allocator, 0); // order_by
        try wire.writeU32Le(&buf, testing.allocator, 0); // projection
        try wire.writeU32Le(&buf, testing.allocator, 0); // include_refs
        const oversized_field: [query.ast.max_fulltext_field_bytes + 1]u8 = @splat('f');
        try wire.writeBytes(&buf, testing.allocator, &oversized_field);
        try wire.writeBytes(&buf, testing.allocator, "hello");
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }

    // 3. decodeQueryPayload at exact max_fulltext_query_bytes (4096 B) succeeds cleanly
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/posts");
        try buf.append(testing.allocator, 0x80); // has_fulltext
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeBytes(&buf, testing.allocator, "");
        const max_text: [query.ast.max_fulltext_query_bytes]u8 = @splat('a');
        try wire.writeBytes(&buf, testing.allocator, &max_text);
        var dec = try decodeQueryPayload(testing.allocator, buf.items);
        defer dec.deinit(testing.allocator);
        try testing.expect(dec.ast.fulltext != null);
        try testing.expectEqual(query.ast.max_fulltext_query_bytes, dec.ast.fulltext.?.text.len);
    }

    // 4. decodeOptionalSubscribeQuerySpec rejects oversized fulltext text & field
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.append(testing.allocator, 1); // has_spec
        try wire.writeU32Le(&buf, testing.allocator, 0); // filters
        try wire.writeU32Le(&buf, testing.allocator, 0); // order_by
        try buf.append(testing.allocator, 0); // has_limit
        try wire.writeU32Le(&buf, testing.allocator, 0); // or_groups
        try buf.append(testing.allocator, 1); // has_ft
        try wire.writeBytes(&buf, testing.allocator, "body");
        const oversized_text: [query.ast.max_fulltext_query_bytes + 1]u8 = @splat('x');
        try wire.writeBytes(&buf, testing.allocator, &oversized_text);
        var pos: usize = 0;
        try testing.expectError(error.InvalidEncoding, decodeOptionalSubscribeQuerySpec(testing.allocator, buf.items, &pos));
    }
}

test "security.wire_payloads: decodeQueryPayload vector trailing extension round-trip and NaN/dim bounds" {
    const testing = std.testing;

    // 1. Valid vector trailing extension decodes cleanly
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/docs");
        try buf.append(testing.allocator, 0); // flags
        try wire.writeU32Le(&buf, testing.allocator, 0); // filters
        try wire.writeU32Le(&buf, testing.allocator, 0); // order_by
        try wire.writeU32Le(&buf, testing.allocator, 0); // projection
        try wire.writeU32Le(&buf, testing.allocator, 0); // include_refs
        try buf.append(testing.allocator, 0x01); // ext_flags: vector
        try wire.writeBytes(&buf, testing.allocator, "embedding");
        try buf.append(testing.allocator, @backingInt(model.VectorMetric.cosine));
        try wire.writeU16Le(&buf, testing.allocator, 64); // ef_search
        try buf.append(testing.allocator, 1); // has_max_distance
        try wire.writeU32Le(&buf, testing.allocator, @bitCast(@as(f32, 0.35)));
        try wire.writeU32Le(&buf, testing.allocator, 3); // dims
        try wire.writeU32Le(&buf, testing.allocator, @bitCast(@as(f32, 1.0)));
        try wire.writeU32Le(&buf, testing.allocator, @bitCast(@as(f32, -0.5)));
        try wire.writeU32Le(&buf, testing.allocator, @bitCast(@as(f32, 0.25)));

        var dec = try decodeQueryPayload(testing.allocator, buf.items);
        defer dec.deinit(testing.allocator);
        try testing.expect(dec.ast.vector != null);
        const vq = dec.ast.vector.?;
        try testing.expectEqualStrings("embedding", vq.field);
        try testing.expectEqual(model.VectorMetric.cosine, vq.metric);
        try testing.expectEqual(@as(u16, 64), vq.ef_search);
        try testing.expectApproxEqAbs(@as(f32, 0.35), vq.max_distance.?, 1e-6);
        try testing.expectEqual(@as(usize, 3), vq.values.len);
        try testing.expectApproxEqAbs(@as(f32, -0.5), vq.values[1], 1e-6);
    }

    // 2. NaN in vector values -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/docs");
        try buf.append(testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try buf.append(testing.allocator, 0x01);
        try wire.writeBytes(&buf, testing.allocator, "embedding");
        try buf.append(testing.allocator, 0);
        try wire.writeU16Le(&buf, testing.allocator, 0);
        try buf.append(testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 1);
        try wire.writeU32Le(&buf, testing.allocator, @bitCast(std.math.nan(f32)));
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }

    // 3. Dimensions > 4096 -> error.InvalidEncoding
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try wire.writeBytes(&buf, testing.allocator, "/orgs/acme/docs");
        try buf.append(testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 0);
        try buf.append(testing.allocator, 0x01);
        try wire.writeBytes(&buf, testing.allocator, "embedding");
        try buf.append(testing.allocator, 0);
        try wire.writeU16Le(&buf, testing.allocator, 0);
        try buf.append(testing.allocator, 0);
        try wire.writeU32Le(&buf, testing.allocator, 4097);
        try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, buf.items));
    }
}
