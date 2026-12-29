const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");

pub const Path = model.Path;
pub const Value = model.Value;
pub const SortDirection = model.SortDirection;
pub const FilterOp = codec.wire_codec.FilterOp;
pub const QueryFilter = codec.wire_codec.QueryFilter;
pub const QueryOrderBy = codec.wire_codec.QueryOrderBy;
pub const PageCursor = codec.wire_codec.PageCursor;

pub const max_query_filters: usize = 64;
pub const max_query_order_by: usize = 16;
pub const max_query_or_groups: usize = 16;
pub const max_query_includes: usize = 16;
pub const max_query_projections: usize = 64;
pub const max_query_projection_bytes: usize = 4096;
pub const max_fulltext_query_bytes: usize = 4096;
pub const max_fulltext_field_bytes: usize = 256;
pub const max_fulltext_query_tokens: usize = 64;
pub const max_vector_field_bytes: usize = 256;
pub const max_vector_dimensions: usize = model.max_vector_dimensions;
pub const max_suggested_index_fields: usize = 32;
pub const VectorMetric = model.VectorMetric;

pub const FilterNode = union(enum) {
    predicate: QueryFilter,
    and_nodes: []const FilterNode,
    or_nodes: []const FilterNode,
};

pub const FulltextMatchMode = enum(u8) {
    all_terms = 0,
    any_term = 1,
};

pub const FulltextQuery = struct {
    /// Optional field name (or dot-path) to restrict token matching to;
    /// when `null` or empty, matches across all string fields of the document.
    field: ?[]const u8 = null,
    text: []const u8,
    match_mode: FulltextMatchMode = .all_terms,
};

pub const VectorQuery = struct {
    /// Document field name (or dot-path) storing the embedding array or packed f32 bytes.
    field: []const u8,
    /// Finite query embedding vector (1..4096 dimensions).
    values: []const f32,
    /// Distance metric (`cosine`, `l2`, or `dot`). Smaller distance = closer match.
    metric: VectorMetric = .cosine,
    /// Optional HNSW search beam width override (0 = engine default).
    ef_search: u16 = 0,
    /// Optional inclusive maximum distance threshold.
    max_distance: ?f32 = null,
};

pub const QueryAst = struct {
    collection_path: Path,
    filters: []const QueryFilter = &.{},
    filter_tree: ?FilterNode = null,
    /// Optional disjunction of conjunctions: `(or_groups[0]) OR (or_groups[1]) OR ...`,
    /// combined via AND with `filters` and `filter_tree`, capped at `max_or_branches`.
    or_groups: []const []const QueryFilter = &.{},
    /// Optional full-text search predicate evaluated via `FulltextIndex` (or bounded scan in dev mode).
    fulltext: ?FulltextQuery = null,
    /// Optional vector similarity search evaluated via `VectorIndex` HNSW (or bounded SIMD scan in dev mode).
    vector: ?VectorQuery = null,
    order_by: []const QueryOrderBy = &.{},
    limit: ?u32 = null,
    page_cursor: ?PageCursor = null,
    shallow: bool = false,
    depth: ?u16 = null,
    projection: []const []const u8 = &.{},
    count_only: bool = false,
    include_refs: []const []const u8 = &.{},
};

pub fn queryHash(ast: QueryAst) u64 {
    var h = std.hash.Wyhash.init(0x5A44425F515259);
    h.update(ast.collection_path.bytes);
    h.update(&.{ @intFromBool(ast.shallow), @intFromBool(ast.count_only) });
    if (ast.depth) |d| {
        var dbuf: [2]u8 = undefined;
        std.mem.writeInt(u16, &dbuf, d, .little);
        h.update(&dbuf);
    }
    for (ast.filters) |f| hashFilter(&h, f);
    if (ast.filter_tree) |ft| hashFilterNode(&h, ft);
    if (ast.or_groups.len > 0) {
        h.update(&.{0x04});
        for (ast.or_groups) |grp| {
            h.update(&.{0x05});
            for (grp) |f| hashFilter(&h, f);
        }
    }
    if (ast.fulltext) |ftq| {
        h.update(&.{ 0x06, @backingInt(ftq.match_mode) });
        if (ftq.field) |fld| {
            h.update(&.{0x01});
            h.update(fld);
        } else {
            h.update(&.{0x00});
        }
        h.update(ftq.text);
    }
    if (ast.vector) |vq| {
        h.update(&.{ 0x07, @backingInt(vq.metric) });
        h.update(vq.field);
        var u16buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &u16buf, vq.ef_search, .little);
        h.update(&u16buf);
        if (vq.max_distance) |md| {
            h.update(&.{0x01});
            var fbuf: [4]u8 = undefined;
            std.mem.writeInt(u32, &fbuf, @bitCast(md), .little);
            h.update(&fbuf);
        } else {
            h.update(&.{0x00});
        }
        var dlen: [4]u8 = undefined;
        std.mem.writeInt(u32, &dlen, @intCast(vq.values.len), .little);
        h.update(&dlen);
        for (vq.values) |v| {
            var fbuf: [4]u8 = undefined;
            std.mem.writeInt(u32, &fbuf, @bitCast(v), .little);
            h.update(&fbuf);
        }
    }
    for (ast.order_by) |ob| {
        h.update(ob.field);
        h.update(&.{@backingInt(ob.direction)});
    }
    for (ast.projection) |p| h.update(p);
    for (ast.include_refs) |r| h.update(r);
    return h.final();
}

fn hashFilterNode(h: *std.hash.Wyhash, node: FilterNode) void {
    switch (node) {
        .predicate => |f| {
            h.update(&.{0x01});
            hashFilter(h, f);
        },
        .and_nodes => |nodes| {
            h.update(&.{0x02});
            for (nodes) |n| hashFilterNode(h, n);
        },
        .or_nodes => |nodes| {
            h.update(&.{0x03});
            for (nodes) |n| hashFilterNode(h, n);
        },
    }
}

fn hashFilter(h: *std.hash.Wyhash, f: QueryFilter) void {
    h.update(f.field);
    h.update(&.{@backingInt(f.op)});
    hashValue(h, f.value);
}

fn hashValue(h: *std.hash.Wyhash, val: Value) void {
    h.update(&.{@backingInt(std.meta.activeTag(val))});
    switch (val) {
        .absent, .null => {},
        .boolean => |b| h.update(&.{@intFromBool(b)}),
        .int64 => |i| {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, i, .little);
            h.update(&buf);
        },
        .float64 => |f| {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, @bitCast(f), .little);
            h.update(&buf);
        },
        .timestamp => |t| {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, t, .little);
            h.update(&buf);
        },
        .string => |s| h.update(s),
        .bytes => |b| h.update(b),
        .reference => |p| h.update(p.bytes),
        .array => |arr| {
            for (arr) |item| hashValue(h, item);
        },
        .object => |fields| {
            for (fields) |f| {
                h.update(f.key);
                hashValue(h, f.value);
            }
        },
    }
}
