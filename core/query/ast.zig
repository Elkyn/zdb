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
pub const max_geo_field_bytes: usize = 256;
pub const max_hybrid_k: usize = 1_000;
pub const max_suggested_index_fields: usize = 32;
pub const max_agg_expressions: usize = 8;
pub const max_agg_group_by_fields: usize = 4;
pub const max_agg_alias_bytes: usize = 64;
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

pub const GeoBox = struct {
    min_lat: f64,
    min_lng: f64,
    max_lat: f64,
    max_lng: f64,
};

pub const GeoNear = struct {
    lat: f64,
    lng: f64,
    radius_meters: f64,
};

pub const GeoQueryKind = enum(u8) {
    near = 0,
    within_box = 1,
};

pub const GeoQuery = struct {
    field: []const u8,
    kind: GeoQueryKind,
    near: ?GeoNear = null,
    box: ?GeoBox = null,
};

pub const CollectionGroupSpec = struct {
    collection_id: []const u8,
    scope_prefix: ?Path = null,
    min_depth: ?u16 = null,
    max_depth: ?u16 = null,
};

pub const HybridRrfSpec = struct {
    /// RRF damping constant k (Cormack et al. default = 60, range 1..10_000).
    rrf_k: u32 = 60,
    /// Relative weight for BM25 fulltext leg (>= 0.0, finite).
    bm25_weight: f32 = 1.0,
    /// Relative weight for HNSW vector leg (>= 0.0, finite).
    vector_weight: f32 = 1.0,
    /// Okapi BM25 term-frequency saturation parameter (0.0..10.0).
    bm25_k1: f32 = 1.2,
    /// Okapi BM25 length normalization parameter (0.0..1.0).
    bm25_b: f32 = 0.75,
    /// Max candidates per leg (0 = auto: min(max(limit * candidate_multiplier, 64), max_hybrid_k)).
    bm25_k: u32 = 0,
    vector_k: u32 = 0,
    /// Pre-fusion oversampling multiplier (1..16, default 4).
    candidate_multiplier: u16 = 4,
    /// Pure BM25 lexical scoring mode without vector leg (`vector == null`, `vector_weight == 0.0`).
    bm25_only: bool = false,
};

pub const AggOp = enum(u8) {
    count = 0,
    sum = 1,
    avg = 2,
    min = 3,
    max = 4,
};

pub const AggExpr = struct {
    /// Unique output name within each group (1..64 UTF-8 bytes).
    alias: []const u8,
    op: AggOp,
    /// Required for `sum`, `avg`, `min`, `max`; optional for `count` (`null` = COUNT(*)).
    field: ?[]const u8 = null,
};

pub const AggregateSpec = struct {
    group_by: []const []const u8 = &.{},
    aggs: []const AggExpr,
    group_limit: ?u32 = null,
    group_order_by: []const QueryOrderBy = &.{},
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
    /// Optional Hybrid RRF (BM25 + HNSW) or pure BM25 scoring configuration.
    hybrid: ?HybridRrfSpec = null,
    /// Shorthand for pure BM25 scoring on a `fulltext` query without vector leg.
    fulltext_score: bool = false,
    /// Optional server-side aggregation (`count`, `sum`, `avg`, `min`, `max`, `groupBy`) evaluated strictly post-RLS.
    aggregate: ?AggregateSpec = null,
    /// Optional Geo / Spatial predicate (`nearGeo` or `withinBox`) evaluated via Hilbert 64-bit index + exact Haversine/Box.
    geo: ?GeoQuery = null,
    /// Optional Collection Group query spanning all sub-collections named `collection_id` across parents/partitions.
    collection_group: ?CollectionGroupSpec = null,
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
    if (ast.geo) |gq| {
        h.update(&.{ 0x08, @backingInt(gq.kind) });
        h.update(gq.field);
        var f64buf: [8]u8 = undefined;
        switch (gq.kind) {
            .near => if (gq.near) |gn| {
                const nlat: f64 = if (gn.lat == 0.0) 0.0 else gn.lat;
                const nlng: f64 = if (gn.lng == 0.0) 0.0 else gn.lng;
                const nrad: f64 = if (gn.radius_meters == 0.0) 0.0 else gn.radius_meters;
                std.mem.writeInt(u64, &f64buf, @bitCast(nlat), .little);
                h.update(&f64buf);
                std.mem.writeInt(u64, &f64buf, @bitCast(nlng), .little);
                h.update(&f64buf);
                std.mem.writeInt(u64, &f64buf, @bitCast(nrad), .little);
                h.update(&f64buf);
            },
            .within_box => if (gq.box) |gb| {
                const v1: f64 = if (gb.min_lat == 0.0) 0.0 else gb.min_lat;
                const v2: f64 = if (gb.min_lng == 0.0) 0.0 else gb.min_lng;
                const v3: f64 = if (gb.max_lat == 0.0) 0.0 else gb.max_lat;
                const v4: f64 = if (gb.max_lng == 0.0) 0.0 else gb.max_lng;
                std.mem.writeInt(u64, &f64buf, @bitCast(v1), .little);
                h.update(&f64buf);
                std.mem.writeInt(u64, &f64buf, @bitCast(v2), .little);
                h.update(&f64buf);
                std.mem.writeInt(u64, &f64buf, @bitCast(v3), .little);
                h.update(&f64buf);
                std.mem.writeInt(u64, &f64buf, @bitCast(v4), .little);
                h.update(&f64buf);
            },
        }
    }
    if (ast.collection_group) |cg| {
        h.update(&.{0x09});
        h.update(cg.collection_id);
        if (cg.scope_prefix) |sp| {
            h.update(&.{0x01});
            h.update(sp.bytes);
        } else {
            h.update(&.{0x00});
        }
        var dbuf: [2]u8 = undefined;
        if (cg.min_depth) |md| {
            h.update(&.{0x01});
            std.mem.writeInt(u16, &dbuf, md, .little);
            h.update(&dbuf);
        } else {
            h.update(&.{0x00});
        }
        if (cg.max_depth) |md| {
            h.update(&.{0x01});
            std.mem.writeInt(u16, &dbuf, md, .little);
            h.update(&dbuf);
        } else {
            h.update(&.{0x00});
        }
    }
    if (ast.aggregate) |agg| {
        h.update(&.{0x0A});
        var glen: [4]u8 = undefined;
        std.mem.writeInt(u32, &glen, @intCast(agg.group_by.len), .little);
        h.update(&glen);
        for (agg.group_by) |g| {
            h.update(&.{0x01});
            h.update(g);
        }
        var alen: [4]u8 = undefined;
        std.mem.writeInt(u32, &alen, @intCast(agg.aggs.len), .little);
        h.update(&alen);
        for (agg.aggs) |a| {
            h.update(&.{@backingInt(a.op)});
            h.update(a.alias);
            if (a.field) |fld| {
                h.update(&.{0x01});
                h.update(fld);
            } else {
                h.update(&.{0x00});
            }
        }
        if (agg.group_limit) |gl| {
            h.update(&.{0x01});
            var lbuf: [4]u8 = undefined;
            std.mem.writeInt(u32, &lbuf, gl, .little);
            h.update(&lbuf);
        } else {
            h.update(&.{0x00});
        }
        for (agg.group_order_by) |ob| {
            h.update(ob.field);
            h.update(&.{@backingInt(ob.direction)});
        }
    }
    if (ast.hybrid != null or ast.fulltext_score) {
        h.update(&.{ 0x0B, @intFromBool(ast.fulltext_score) });
        const eff_hyb: HybridRrfSpec = ast.hybrid orelse .{
            .bm25_only = true,
            .vector_weight = 0.0,
        };
        const eff_lim: usize = @min(ast.limit orelse max_hybrid_k, max_hybrid_k);
        const auto_k: u32 = @intCast(@min(@max(eff_lim *| @as(usize, eff_hyb.candidate_multiplier), 64), max_hybrid_k));
        const eff_bm25_k: u32 = if (eff_hyb.bm25_k > 0) @min(eff_hyb.bm25_k, @as(u32, @intCast(max_hybrid_k))) else auto_k;
        const eff_vec_k: u32 = if (eff_hyb.bm25_only)
            0
        else if (eff_hyb.vector_k > 0)
            @min(eff_hyb.vector_k, @as(u32, @intCast(max_hybrid_k)))
        else
            auto_k;
        var kbuf: [4]u8 = undefined;
        std.mem.writeInt(u32, &kbuf, eff_bm25_k, .little);
        h.update(&kbuf);
        std.mem.writeInt(u32, &kbuf, eff_vec_k, .little);
        h.update(&kbuf);
        if (ast.hybrid) |hyb| {
            h.update(&.{ 0x01, @intFromBool(hyb.bm25_only) });
            var u32buf: [4]u8 = undefined;
            std.mem.writeInt(u32, &u32buf, hyb.rrf_k, .little);
            h.update(&u32buf);
            std.mem.writeInt(u32, &u32buf, @bitCast(hyb.bm25_weight), .little);
            h.update(&u32buf);
            std.mem.writeInt(u32, &u32buf, @bitCast(hyb.vector_weight), .little);
            h.update(&u32buf);
            std.mem.writeInt(u32, &u32buf, @bitCast(hyb.bm25_k1), .little);
            h.update(&u32buf);
            std.mem.writeInt(u32, &u32buf, @bitCast(hyb.bm25_b), .little);
            h.update(&u32buf);
            std.mem.writeInt(u32, &u32buf, hyb.bm25_k, .little);
            h.update(&u32buf);
            std.mem.writeInt(u32, &u32buf, hyb.vector_k, .little);
            h.update(&u32buf);
            var u16buf: [2]u8 = undefined;
            std.mem.writeInt(u16, &u16buf, hyb.candidate_multiplier, .little);
            h.update(&u16buf);
        } else {
            h.update(&.{0x00});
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
