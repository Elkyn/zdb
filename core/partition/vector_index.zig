const std = @import("std");
const math = std.math;
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");
const pe_mod = @import("partition_engine.zig");

const SyncRwLock = storage.block_cache.SyncRwLock;
const SyncMutex = storage.block_cache.SyncMutex;

const Path = model.Path;
const Value = model.Value;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const VectorMetric = model.VectorMetric;
const storage_codec = codec.storage_codec;
const ChangeJournal = journal_mod.ChangeJournal;
const PartitionEngine = pe_mod.PartitionEngine;

pub const max_vector_dimensions: usize = model.max_vector_dimensions;
pub const max_vector_k: usize = 1000;
pub const max_vector_ef_search: usize = 1024;
pub const exact_scan_threshold: usize = 256;
pub const max_hnsw_layers: usize = 16;

pub const VectorError = Allocator.Error || error{
    InvalidVector,
    DimensionMismatch,
    BudgetExceeded,
};

pub const VectorHit = struct {
    path: []u8,
    distance: f32,

    pub fn deinit(self: VectorHit, allocator: Allocator) void {
        allocator.free(self.path);
    }
};

// ============================================================================
// Pure-Zig SIMD Distance Kernels (@Vector(8, f32) -> AVX2 / NEON)
// ============================================================================

const SimdLane = @Vector(8, f32);

pub fn isFiniteVec(v: []const f32) bool {
    for (v) |x| {
        if (!math.isFinite(x)) return false;
    }
    return true;
}

/// SIMD-accelerated dot product between two equal-length `f32` slices (4-accumulator unrolled).
pub fn dotSimd(a: []const f32, b: []const f32) f32 {
    std.debug.assert(a.len == b.len);
    var acc0: SimdLane = @splat(0.0);
    var acc1: SimdLane = @splat(0.0);
    var acc2: SimdLane = @splat(0.0);
    var acc3: SimdLane = @splat(0.0);
    var i: usize = 0;
    while (i + 32 <= a.len) : (i += 32) {
        acc0 += @as(SimdLane, a[i..][0..8].*) * @as(SimdLane, b[i..][0..8].*);
        acc1 += @as(SimdLane, a[i + 8 ..][0..8].*) * @as(SimdLane, b[i + 8 ..][0..8].*);
        acc2 += @as(SimdLane, a[i + 16 ..][0..8].*) * @as(SimdLane, b[i + 16 ..][0..8].*);
        acc3 += @as(SimdLane, a[i + 24 ..][0..8].*) * @as(SimdLane, b[i + 24 ..][0..8].*);
    }
    var acc: SimdLane = (acc0 + acc1) + (acc2 + acc3);
    while (i + 8 <= a.len) : (i += 8) {
        const va: SimdLane = a[i..][0..8].*;
        const vb: SimdLane = b[i..][0..8].*;
        acc += va * vb;
    }
    var sum: f32 = @reduce(.Add, acc);
    while (i < a.len) : (i += 1) {
        sum += a[i] * b[i];
    }
    return sum;
}

/// SIMD-accelerated squared Euclidean (L2) distance between two equal-length `f32` slices (4-accumulator unrolled).
pub fn l2SquaredSimd(a: []const f32, b: []const f32) f32 {
    std.debug.assert(a.len == b.len);
    var acc0: SimdLane = @splat(0.0);
    var acc1: SimdLane = @splat(0.0);
    var acc2: SimdLane = @splat(0.0);
    var acc3: SimdLane = @splat(0.0);
    var i: usize = 0;
    while (i + 32 <= a.len) : (i += 32) {
        const d0 = @as(SimdLane, a[i..][0..8].*) - @as(SimdLane, b[i..][0..8].*);
        const d1 = @as(SimdLane, a[i + 8 ..][0..8].*) - @as(SimdLane, b[i + 8 ..][0..8].*);
        const d2 = @as(SimdLane, a[i + 16 ..][0..8].*) - @as(SimdLane, b[i + 16 ..][0..8].*);
        const d3 = @as(SimdLane, a[i + 24 ..][0..8].*) - @as(SimdLane, b[i + 24 ..][0..8].*);
        acc0 += d0 * d0;
        acc1 += d1 * d1;
        acc2 += d2 * d2;
        acc3 += d3 * d3;
    }
    var acc: SimdLane = (acc0 + acc1) + (acc2 + acc3);
    while (i + 8 <= a.len) : (i += 8) {
        const va: SimdLane = a[i..][0..8].*;
        const vb: SimdLane = b[i..][0..8].*;
        const diff = va - vb;
        acc += diff * diff;
    }
    var sum: f32 = @reduce(.Add, acc);
    while (i < a.len) : (i += 1) {
        const d = a[i] - b[i];
        sum += d * d;
    }
    return if (sum < 0.0) 0.0 else sum;
}

fn dotAndNormsSimd(a: []const f32, b: []const f32) struct { ab: f32, na: f32, nb: f32 } {
    std.debug.assert(a.len == b.len);
    var ab0: SimdLane = @splat(0.0);
    var ab1: SimdLane = @splat(0.0);
    var na0: SimdLane = @splat(0.0);
    var na1: SimdLane = @splat(0.0);
    var nb0: SimdLane = @splat(0.0);
    var nb1: SimdLane = @splat(0.0);
    var i: usize = 0;
    while (i + 16 <= a.len) : (i += 16) {
        const a0: SimdLane = a[i..][0..8].*;
        const b0: SimdLane = b[i..][0..8].*;
        const a1: SimdLane = a[i + 8 ..][0..8].*;
        const b1: SimdLane = b[i + 8 ..][0..8].*;
        ab0 += a0 * b0;
        na0 += a0 * a0;
        nb0 += b0 * b0;
        ab1 += a1 * b1;
        na1 += a1 * a1;
        nb1 += b1 * b1;
    }
    var ab_v = ab0 + ab1;
    var na_v = na0 + na1;
    var nb_v = nb0 + nb1;
    while (i + 8 <= a.len) : (i += 8) {
        const va: SimdLane = a[i..][0..8].*;
        const vb: SimdLane = b[i..][0..8].*;
        ab_v += va * vb;
        na_v += va * va;
        nb_v += vb * vb;
    }
    var ab: f32 = @reduce(.Add, ab_v);
    var na: f32 = @reduce(.Add, na_v);
    var nb: f32 = @reduce(.Add, nb_v);
    while (i < a.len) : (i += 1) {
        ab += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    return .{ .ab = ab, .na = na, .nb = nb };
}

fn dotAndNormBSimd(q: []const f32, b: []const f32) struct { ab: f32, nb: f32 } {
    std.debug.assert(q.len == b.len);
    var ab0: SimdLane = @splat(0.0);
    var ab1: SimdLane = @splat(0.0);
    var nb0: SimdLane = @splat(0.0);
    var nb1: SimdLane = @splat(0.0);
    var i: usize = 0;
    while (i + 16 <= q.len) : (i += 16) {
        const q0: SimdLane = q[i..][0..8].*;
        const b0: SimdLane = b[i..][0..8].*;
        const q1: SimdLane = q[i + 8 ..][0..8].*;
        const b1: SimdLane = b[i + 8 ..][0..8].*;
        ab0 += q0 * b0;
        nb0 += b0 * b0;
        ab1 += q1 * b1;
        nb1 += b1 * b1;
    }
    var ab_v = ab0 + ab1;
    var nb_v = nb0 + nb1;
    while (i + 8 <= q.len) : (i += 8) {
        const vq: SimdLane = q[i..][0..8].*;
        const vb: SimdLane = b[i..][0..8].*;
        ab_v += vq * vb;
        nb_v += vb * vb;
    }
    var ab: f32 = @reduce(.Add, ab_v);
    var nb: f32 = @reduce(.Add, nb_v);
    while (i < q.len) : (i += 1) {
        ab += q[i] * b[i];
        nb += b[i] * b[i];
    }
    return .{ .ab = ab, .nb = nb };
}

/// Precomputes L2 norm `sqrt(dot(v, v))` once for a query vector. Returns `0.0` if zero/non-finite.
pub fn vectorL2Norm(v: []const f32) f32 {
    const n2 = dotSimd(v, v);
    if (!(n2 > 0.0) or !math.isFinite(n2)) return 0.0;
    return @sqrt(n2);
}

/// Normalizes `src` into `dst` (L2 unit norm). Returns `false` if the vector has zero norm.
pub fn normalizeInto(src: []const f32, dst: []f32) bool {
    std.debug.assert(src.len == dst.len);
    const norm_sq = dotSimd(src, src);
    if (!(norm_sq > 0.0) or !math.isFinite(norm_sq)) {
        @memset(dst, 0.0);
        return false;
    }
    const inv_norm: f32 = 1.0 / @sqrt(norm_sq);
    const vinv: SimdLane = @splat(inv_norm);
    var i: usize = 0;
    while (i + 8 <= src.len) : (i += 8) {
        const v: SimdLane = src[i..][0..8].*;
        dst[i..][0..8].* = v * vinv;
    }
    while (i < src.len) : (i += 1) {
        dst[i] = src[i] * inv_norm;
    }
    return true;
}

/// Computes canonical distance (smaller = closer) between a prepared query vector
/// and a prepared stored vector.
/// - `.cosine`: both inputs must already be L2-normalized (or zero if zero-norm).
///   Returns `1.0 - dot(a, b)` clamped to `[0.0, 2.0]` (zero-norm yields `1.0`).
/// - `.l2`: returns squared Euclidean distance `>= 0.0`.
/// - `.dot`: returns `-dot(a, b)` so smaller distance = larger inner product.
pub fn computePreparedDistance(
    metric: VectorMetric,
    a: []const f32,
    a_has_norm: bool,
    b: []const f32,
    b_has_norm: bool,
) f32 {
    return switch (metric) {
        .cosine => blk: {
            if (!a_has_norm or !b_has_norm) break :blk 1.0;
            const d = 1.0 - dotSimd(a, b);
            break :blk if (d < 0.0) 0.0 else if (d > 2.0) 2.0 else d;
        },
        .l2 => l2SquaredSimd(a, b),
        .dot => -dotSimd(a, b),
    };
}

/// Computes distance directly between two raw (un-normalized) vectors in a single SIMD pass.
pub fn computeRawDistance(metric: VectorMetric, a: []const f32, b: []const f32) f32 {
    std.debug.assert(a.len == b.len);
    return switch (metric) {
        .cosine => blk: {
            const res = dotAndNormsSimd(a, b);
            if (!(res.na > 0.0) or !(res.nb > 0.0)) break :blk 1.0;
            const denom = @sqrt(res.na) * @sqrt(res.nb);
            if (!(denom > 0.0) or !math.isFinite(denom)) break :blk 1.0;
            const d = 1.0 - (res.ab / denom);
            break :blk if (d < 0.0) 0.0 else if (d > 2.0) 2.0 else d;
        },
        .l2 => l2SquaredSimd(a, b),
        .dot => -dotSimd(a, b),
    };
}

/// Computes distance between a raw query `q` (with precomputed `q_norm = vectorL2Norm(q)`)
/// and a raw candidate vector `b` in a single SIMD pass without recomputing `dot(q, q)`.
pub fn computeRawDistanceWithQueryNorm(metric: VectorMetric, q: []const f32, q_norm: f32, b: []const f32) f32 {
    std.debug.assert(q.len == b.len);
    return switch (metric) {
        .cosine => blk: {
            if (!(q_norm > 0.0) or !math.isFinite(q_norm)) break :blk 1.0;
            const res = dotAndNormBSimd(q, b);
            if (!(res.nb > 0.0)) break :blk 1.0;
            const denom = q_norm * @sqrt(res.nb);
            if (!(denom > 0.0) or !math.isFinite(denom)) break :blk 1.0;
            const d = 1.0 - (res.ab / denom);
            break :blk if (d < 0.0) 0.0 else if (d > 2.0) 2.0 else d;
        },
        .l2 => l2SquaredSimd(q, b),
        .dot => -dotSimd(q, b),
    };
}

/// Extracts a finite `[]f32` embedding from a document `Value` field:
/// - `.array` of numeric elements (`.float64` or `.int64`), OR
/// - `.bytes` containing packed little-endian IEEE-754 `f32` values (`len % 4 == 0`).
/// Returns `null` if the field is `.absent`, `.null`, non-vector, contains non-finite numbers,
/// exceeds `max_vector_dimensions`, or does not match `expected_dims` (when `expected_dims > 0`).
pub fn extractVectorFromValueAlloc(
    allocator: Allocator,
    val: Value,
    expected_dims: usize,
) Allocator.Error!?[]f32 {
    switch (val) {
        .array => |arr| {
            if (arr.len == 0 or arr.len > max_vector_dimensions) return null;
            if (expected_dims > 0 and arr.len != expected_dims) return null;
            const out = try allocator.alloc(f32, arr.len);
            errdefer allocator.free(out);
            for (arr, 0..) |elem, i| {
                const f: f32 = switch (elem) {
                    .float64 => |v| @floatCast(v),
                    .int64 => |v| @floatFromInt(v),
                    else => {
                        allocator.free(out);
                        return null;
                    },
                };
                if (!math.isFinite(f)) {
                    allocator.free(out);
                    return null;
                }
                out[i] = f;
            }
            return out;
        },
        .bytes => |raw| {
            if (raw.len == 0 or (raw.len & 3) != 0) return null;
            const dims = raw.len / 4;
            if (dims == 0 or dims > max_vector_dimensions) return null;
            if (expected_dims > 0 and dims != expected_dims) return null;
            const out = try allocator.alloc(f32, dims);
            errdefer allocator.free(out);
            for (0..dims) |i| {
                const bits = std.mem.readInt(u32, raw[i * 4 ..][0..4], .little);
                const f: f32 = @bitCast(bits);
                if (!math.isFinite(f)) {
                    allocator.free(out);
                    return null;
                }
                out[i] = f;
            }
            return out;
        },
        else => return null,
    }
}

// ============================================================================
// Deterministic Multi-Layer HNSW Graph (Per-Index, Per-Partition)
// ============================================================================

const DistNode = struct {
    id: u32,
    dist: f32,
};

fn lessDistNode(_: void, a: DistNode, b: DistNode) bool {
    if (a.dist != b.dist) return a.dist < b.dist;
    return a.id < b.id;
}

fn greaterDistNode(_: void, a: DistNode, b: DistNode) bool {
    if (a.dist != b.dist) return a.dist > b.dist;
    return a.id > b.id;
}

const NodeMeta = struct {
    alive: bool = false,
    has_norm: bool = true,
    level: u8 = 0,
    path: []u8 = &.{},
    /// Adjacency lists per layer `0..=level`.
    layers: []std.ArrayList(u32) = &.{},

    fn deinit(self: *NodeMeta, allocator: Allocator) void {
        if (self.path.len > 0) {
            allocator.free(self.path);
            self.path = &.{};
        }
        for (self.layers) |*adj| {
            adj.deinit(allocator);
        }
        if (self.layers.len > 0) {
            allocator.free(self.layers);
            self.layers = &.{};
        }
        self.alive = false;
        self.level = 0;
    }
};

const max_pooled_visited_lists: usize = 32;

const VisitedList = struct {
    marks: []u32 = &.{},
    epoch: u32 = 0,

    fn prepare(self: *VisitedList, allocator: Allocator, min_len: usize) Allocator.Error!void {
        if (self.marks.len < min_len) {
            const old_len = self.marks.len;
            const new_cap = @max(min_len, @max(old_len * 2, 256));
            self.marks = try allocator.realloc(self.marks, new_cap);
            @memset(self.marks[old_len..], 0);
        }
        self.epoch +%= 1;
        if (self.epoch == 0) {
            @memset(self.marks, 0);
            self.epoch = 1;
        }
    }

    inline fn isVisited(self: *const VisitedList, id: u32) bool {
        return self.marks[id] == self.epoch;
    }

    inline fn mark(self: *VisitedList, id: u32) void {
        self.marks[id] = self.epoch;
    }

    fn deinit(self: *VisitedList, allocator: Allocator) void {
        if (self.marks.len > 0) {
            allocator.free(self.marks);
            self.marks = &.{};
        }
        self.epoch = 0;
    }
};

const VisitedListPool = struct {
    mutex: SyncMutex = .init,
    pool: [max_pooled_visited_lists]VisitedList = undefined,
    len: usize = 0,

    fn acquire(self: *VisitedListPool, allocator: Allocator, min_len: usize) Allocator.Error!VisitedList {
        var vl: VisitedList = blk: {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (self.len > 0) {
                self.len -= 1;
                break :blk self.pool[self.len];
            }
            break :blk .{};
        };
        errdefer vl.deinit(allocator);
        try vl.prepare(allocator, min_len);
        return vl;
    }

    fn release(self: *VisitedListPool, allocator: Allocator, vl_in: VisitedList) void {
        var vl = vl_in;
        self.mutex.lock();
        if (self.len < max_pooled_visited_lists) {
            self.pool[self.len] = vl;
            self.len += 1;
            self.mutex.unlock();
            return;
        }
        self.mutex.unlock();
        vl.deinit(allocator);
    }

    fn deinit(self: *VisitedListPool, allocator: Allocator) void {
        self.mutex.lock();
        const n = self.len;
        self.len = 0;
        self.mutex.unlock();
        for (0..n) |i| {
            self.pool[i].deinit(allocator);
        }
    }
};

pub const HnswGraph = struct {
    allocator: Allocator,
    index_id: u32,
    dims: usize,
    metric: VectorMetric,
    m: u16,
    m0: u16,
    ef_construction: u16,
    inv_ln_m: f64,

    /// Contiguous vector slab: node `id` occupies `vectors[id * dims .. (id + 1) * dims]`.
    /// For `.cosine`, stored vectors are L2-normalized on insert.
    vectors: std.ArrayList(f32) = .empty,
    nodes: std.ArrayList(NodeMeta) = .empty,
    free_slots: std.ArrayList(u32) = .empty,
    path_to_id: std.StringHashMapUnmanaged(u32) = .empty,
    visited_pool: VisitedListPool = .{},

    active_count: usize = 0,
    entry_point: ?u32 = null,
    max_level: u8 = 0,

    pub fn init(
        allocator: Allocator,
        index_id: u32,
        dims: usize,
        metric: VectorMetric,
        m_raw: u16,
        ef_c_raw: u16,
    ) HnswGraph {
        const m = std.math.clamp(m_raw, model.min_vector_m, model.max_vector_m);
        const ef_c = std.math.clamp(ef_c_raw, model.min_vector_ef_construction, model.max_vector_ef_construction);
        return .{
            .allocator = allocator,
            .index_id = index_id,
            .dims = dims,
            .metric = metric,
            .m = m,
            .m0 = m * 2,
            .ef_construction = ef_c,
            .inv_ln_m = 1.0 / @log(@as(f64, @floatFromInt(m))),
        };
    }

    pub fn deinit(self: *HnswGraph) void {
        self.clear();
        self.visited_pool.deinit(self.allocator);
        self.vectors.deinit(self.allocator);
        self.nodes.deinit(self.allocator);
        self.free_slots.deinit(self.allocator);
        self.path_to_id.deinit(self.allocator);
    }

    pub fn clear(self: *HnswGraph) void {
        for (self.nodes.items) |*n| {
            n.deinit(self.allocator);
        }
        self.nodes.clearRetainingCapacity();
        self.vectors.clearRetainingCapacity();
        self.free_slots.clearRetainingCapacity();
        self.path_to_id.clearRetainingCapacity();
        self.active_count = 0;
        self.entry_point = null;
        self.max_level = 0;
    }

    fn nodeVec(self: *const HnswGraph, id: u32) []const f32 {
        const base = @as(usize, id) * self.dims;
        return self.vectors.items[base .. base + self.dims];
    }

    fn nodeVecMut(self: *HnswGraph, id: u32) []f32 {
        const base = @as(usize, id) * self.dims;
        return self.vectors.items[base .. base + self.dims];
    }

    /// Deterministic level assignment via Wyhash(index_id, record_path) so all Raft replicas
    /// and deterministic simulation runs construct identical HNSW graphs.
    fn deterministicLevel(self: *const HnswGraph, record_path: []const u8) u8 {
        var h = std.hash.Wyhash.init(0x5A44425F564543 ^ @as(u64, self.index_id));
        h.update(record_path);
        const raw = h.final();
        // Map to (0, 1] strictly positive so -ln(u) is finite.
        const u_int: u64 = (raw >> 11) | 1;
        const u: f64 = @as(f64, @floatFromInt(u_int)) / @as(f64, @floatFromInt(@as(u64, 1) << 53));
        const lvl_f = @floor(-@log(u) * self.inv_ln_m);
        if (!math.isFinite(lvl_f) or lvl_f <= 0.0) return 0;
        const clamped = @min(lvl_f, @as(f64, @floatFromInt(max_hnsw_layers - 1)));
        return @intFromFloat(clamped);
    }

    fn distNodeToQuery(self: *const HnswGraph, id: u32, q: []const f32, q_has_norm: bool) f32 {
        return computePreparedDistance(self.metric, q, q_has_norm, self.nodeVec(id), self.nodes.items[id].has_norm);
    }

    fn distNodes(self: *const HnswGraph, a: u32, b: u32) f32 {
        return computePreparedDistance(
            self.metric,
            self.nodeVec(a),
            self.nodes.items[a].has_norm,
            self.nodeVec(b),
            self.nodes.items[b].has_norm,
        );
    }

    /// Removes `record_path` if present, unlinking incoming edges and recycling the slot.
    pub fn remove(self: *HnswGraph, record_path: []const u8) bool {
        const kv = self.path_to_id.fetchRemove(record_path) orelse return false;
        const id = kv.value;
        const node = &self.nodes.items[id];
        if (!node.alive) return false;

        // Remove `id` from every neighbor's adjacency list on every layer.
        for (node.layers, 0..) |*adj, lvl| {
            for (adj.items) |nb_id| {
                if (nb_id >= self.nodes.items.len) continue;
                const nb = &self.nodes.items[nb_id];
                if (!nb.alive or lvl >= nb.layers.len) continue;
                removeNeighbor(&nb.layers[lvl], id);
            }
        }

        node.deinit(self.allocator);
        self.active_count -= 1;
        self.free_slots.append(self.allocator, id) catch {};

        if (self.entry_point != null and self.entry_point.? == id) {
            self.recomputeEntryPoint();
        }
        return true;
    }

    fn recomputeEntryPoint(self: *HnswGraph) void {
        var best_id: ?u32 = null;
        var best_lvl: u8 = 0;
        for (self.nodes.items, 0..) |*n, idx| {
            if (!n.alive) continue;
            if (best_id == null or n.level > best_lvl) {
                best_id = @intCast(idx);
                best_lvl = n.level;
            }
        }
        self.entry_point = best_id;
        self.max_level = best_lvl;
    }

    /// Inserts or updates `record_path` with `raw_vec` (length must equal `self.dims`).
    pub fn upsert(self: *HnswGraph, record_path: []const u8, raw_vec: []const f32) VectorError!void {
        if (raw_vec.len != self.dims) return error.DimensionMismatch;
        if (!isFiniteVec(raw_vec)) return error.InvalidVector;

        if (self.path_to_id.contains(record_path)) {
            _ = self.remove(record_path);
        }

        const id: u32 = if (self.free_slots.items.len > 0)
            self.free_slots.pop().?
        else blk: {
            const new_id: u32 = @intCast(self.nodes.items.len);
            try self.vectors.resize(self.allocator, self.vectors.items.len + self.dims);
            try self.nodes.append(self.allocator, .{});
            break :blk new_id;
        };

        const path_dup = try self.allocator.dupe(u8, record_path);
        errdefer self.allocator.free(path_dup);

        const lvl = self.deterministicLevel(record_path);
        const layers = try self.allocator.alloc(std.ArrayList(u32), @as(usize, lvl) + 1);
        for (layers) |*adj| adj.* = .empty;
        errdefer {
            for (layers) |*adj| adj.deinit(self.allocator);
            self.allocator.free(layers);
        }

        const dst = self.nodeVecMut(id);
        var has_norm = true;
        if (self.metric == .cosine) {
            has_norm = normalizeInto(raw_vec, dst);
        } else {
            @memcpy(dst, raw_vec);
        }

        self.nodes.items[id] = .{
            .alive = true,
            .has_norm = has_norm,
            .level = lvl,
            .path = path_dup,
            .layers = layers,
        };
        try self.path_to_id.put(self.allocator, path_dup, id);
        self.active_count += 1;

        const ep_opt = self.entry_point;
        if (ep_opt == null) {
            self.entry_point = id;
            self.max_level = lvl;
            return;
        }

        var curr_obj = ep_opt.?;
        const q_vec = self.nodeVec(id);
        var curr_dist = self.distNodeToQuery(curr_obj, q_vec, has_norm);

        // Phase 1: Greedy descent on upper layers > lvl
        var lc: i32 = @as(i32, self.max_level);
        while (lc > @as(i32, lvl)) : (lc -= 1) {
            const u_lc: usize = @intCast(lc);
            var changed = true;
            while (changed) {
                changed = false;
                if (u_lc < self.nodes.items[curr_obj].layers.len) {
                    for (self.nodes.items[curr_obj].layers[u_lc].items) |nb| {
                        if (!self.nodes.items[nb].alive) continue;
                        const d = self.distNodeToQuery(nb, q_vec, has_norm);
                        if (d < curr_dist) {
                            curr_dist = d;
                            curr_obj = nb;
                            changed = true;
                        }
                    }
                }
            }
        }

        // Phase 2: Beam search & bidirectional linking on layers min(lvl, max_level) .. 0
        var ins_lc: i32 = @min(@as(i32, lvl), @as(i32, self.max_level));
        while (ins_lc >= 0) : (ins_lc -= 1) {
            const u_lc: usize = @intCast(ins_lc);
            const candidates = try self.searchLayer(q_vec, has_norm, curr_obj, self.ef_construction, u_lc);
            defer self.allocator.free(candidates);

            if (candidates.len > 0) {
                curr_obj = candidates[0].id;
            }

            const max_links: usize = if (u_lc == 0) self.m0 else self.m;
            const selected = try self.selectNeighborsHeuristic(candidates, id, max_links);
            defer self.allocator.free(selected);
            for (selected) |nb_id| {
                if (nb_id == id) continue;
                try appendUniqueNeighbor(self.allocator, &self.nodes.items[id].layers[u_lc], nb_id);
                if (u_lc < self.nodes.items[nb_id].layers.len) {
                    try appendUniqueNeighbor(self.allocator, &self.nodes.items[nb_id].layers[u_lc], id);
                    if (self.nodes.items[nb_id].layers[u_lc].items.len > max_links) {
                        try self.pruneNeighbors(nb_id, u_lc, max_links);
                    }
                }
            }
        }

        if (lvl > self.max_level) {
            self.entry_point = id;
            self.max_level = lvl;
        }
    }

    /// HNSW Algorithm 4 diversity-preserving neighbor selection (`keepPrunedConnections = true`).
    fn selectNeighborsHeuristic(
        self: *const HnswGraph,
        sorted_cands: []const DistNode,
        skip_id: u32,
        max_links: usize,
    ) Allocator.Error![]u32 {
        var selected: std.ArrayList(u32) = .empty;
        errdefer selected.deinit(self.allocator);
        try selected.ensureTotalCapacity(self.allocator, @min(sorted_cands.len, max_links));

        var discarded: std.ArrayList(u32) = .empty;
        defer discarded.deinit(self.allocator);

        for (sorted_cands) |cand| {
            if (cand.id == skip_id or !self.nodes.items[cand.id].alive) continue;
            if (selected.items.len >= max_links) break;
            var closer_to_selected = false;
            for (selected.items) |sel_id| {
                if (self.distNodes(cand.id, sel_id) < cand.dist) {
                    closer_to_selected = true;
                    break;
                }
            }
            if (!closer_to_selected) {
                selected.appendAssumeCapacity(cand.id);
            } else {
                try discarded.append(self.allocator, cand.id);
            }
        }
        // keepPrunedConnections: backfill up to max_links with closest discarded neighbors
        for (discarded.items) |did| {
            if (selected.items.len >= max_links) break;
            selected.appendAssumeCapacity(did);
        }
        return selected.toOwnedSlice(self.allocator);
    }

    fn pruneNeighbors(self: *HnswGraph, node_id: u32, layer: usize, max_links: usize) Allocator.Error!void {
        const adj = &self.nodes.items[node_id].layers[layer];
        if (adj.items.len <= max_links) return;

        var scored = try self.allocator.alloc(DistNode, adj.items.len);
        defer self.allocator.free(scored);
        var count: usize = 0;
        for (adj.items) |nb| {
            if (!self.nodes.items[nb].alive) continue;
            scored[count] = .{
                .id = nb,
                .dist = self.distNodes(node_id, nb),
            };
            count += 1;
        }
        std.mem.sort(DistNode, scored[0..count], {}, lessDistNode);
        const selected = try self.selectNeighborsHeuristic(scored[0..count], node_id, max_links);
        defer self.allocator.free(selected);
        adj.clearRetainingCapacity();
        for (selected) |sid| {
            try adj.append(self.allocator, sid);
        }
    }

    inline fn distNodeToQueryMetric(
        self: *const HnswGraph,
        comptime metric: VectorMetric,
        id: u32,
        q: []const f32,
        q_has_norm: bool,
    ) f32 {
        return switch (metric) {
            .cosine => blk: {
                if (!q_has_norm or !self.nodes.items[id].has_norm) break :blk 1.0;
                const d = 1.0 - dotSimd(q, self.nodeVec(id));
                break :blk if (d < 0.0) 0.0 else if (d > 2.0) 2.0 else d;
            },
            .l2 => l2SquaredSimd(q, self.nodeVec(id)),
            .dot => -dotSimd(q, self.nodeVec(id)),
        };
    }

    /// Standard HNSW beam search on a single `layer`, returning up to `ef` alive nodes
    /// sorted ascending by distance to `q_vec` (tie-broken by ascending `id`).
    fn searchLayer(
        self: *const HnswGraph,
        q_vec: []const f32,
        q_has_norm: bool,
        ep: u32,
        ef: usize,
        layer: usize,
    ) Allocator.Error![]DistNode {
        return switch (self.metric) {
            .cosine => self.searchLayerMetric(.cosine, q_vec, q_has_norm, ep, ef, layer),
            .l2 => self.searchLayerMetric(.l2, q_vec, q_has_norm, ep, ef, layer),
            .dot => self.searchLayerMetric(.dot, q_vec, q_has_norm, ep, ef, layer),
        };
    }

    fn searchLayerMetric(
        self: *const HnswGraph,
        comptime metric: VectorMetric,
        q_vec: []const f32,
        q_has_norm: bool,
        ep: u32,
        ef: usize,
        layer: usize,
    ) Allocator.Error![]DistNode {
        const eff_ef = @max(ef, 1);
        const node_count = self.nodes.items.len;

        var visited = try @constCast(&self.visited_pool).acquire(self.allocator, node_count);
        defer @constCast(&self.visited_pool).release(self.allocator, visited);

        // Min-heap of unexplored candidates (pop closest first)
        var candidates: std.PriorityQueue(DistNode, void, struct {
            fn cmp(_: void, a: DistNode, b: DistNode) math.Order {
                if (a.dist != b.dist) return math.order(a.dist, b.dist);
                return math.order(a.id, b.id);
            }
        }.cmp) = .empty;
        defer candidates.deinit(self.allocator);

        // Max-heap of top-ef results (peek worst distance in O(1); larger id pops first on ties
        // so draining backwards yields exact `lessDistNode` order without a post-sort).
        var results: std.PriorityQueue(DistNode, void, struct {
            fn cmp(_: void, a: DistNode, b: DistNode) math.Order {
                if (a.dist != b.dist) return math.order(b.dist, a.dist);
                return math.order(b.id, a.id);
            }
        }.cmp) = .empty;
        defer results.deinit(self.allocator);

        const init_cap = @min(eff_ef + 1, node_count);
        if (init_cap > 0) {
            try candidates.ensureTotalCapacity(self.allocator, init_cap);
            try results.ensureTotalCapacity(self.allocator, init_cap);
        }

        if (ep < node_count and self.nodes.items[ep].alive) {
            visited.mark(ep);
            const d0 = self.distNodeToQueryMetric(metric, ep, q_vec, q_has_norm);
            try candidates.push(self.allocator, .{ .id = ep, .dist = d0 });
            try results.push(self.allocator, .{ .id = ep, .dist = d0 });
        }

        while (candidates.items.len > 0) {
            const c = candidates.pop().?;
            if (results.items.len >= eff_ef) {
                const worst = results.peek().?;
                if (c.dist > worst.dist) break;
            }
            if (layer >= self.nodes.items[c.id].layers.len) continue;
            for (self.nodes.items[c.id].layers[layer].items) |nb| {
                if (nb >= node_count or visited.isVisited(nb)) continue;
                visited.mark(nb);
                if (!self.nodes.items[nb].alive) continue;
                const d = self.distNodeToQueryMetric(metric, nb, q_vec, q_has_norm);
                if (results.items.len < eff_ef or d < results.peek().?.dist) {
                    try candidates.push(self.allocator, .{ .id = nb, .dist = d });
                    try results.push(self.allocator, .{ .id = nb, .dist = d });
                    if (results.items.len > eff_ef) {
                        _ = results.pop();
                    }
                }
            }
        }

        const out = try self.allocator.alloc(DistNode, results.items.len);
        var idx: usize = out.len;
        while (results.items.len > 0) {
            idx -= 1;
            out[idx] = results.pop().?;
        }
        return out;
    }

    fn greedyDescentToLayer0(
        self: *const HnswGraph,
        comptime metric: VectorMetric,
        q_slice: []const f32,
        q_has_norm: bool,
        start_obj: u32,
    ) u32 {
        var curr_obj = start_obj;
        var curr_dist = self.distNodeToQueryMetric(metric, curr_obj, q_slice, q_has_norm);
        var lc: i32 = @as(i32, self.max_level);
        while (lc > 0) : (lc -= 1) {
            const u_lc: usize = @intCast(lc);
            var changed = true;
            while (changed) {
                changed = false;
                if (u_lc < self.nodes.items[curr_obj].layers.len) {
                    for (self.nodes.items[curr_obj].layers[u_lc].items) |nb| {
                        if (!self.nodes.items[nb].alive) continue;
                        const d = self.distNodeToQueryMetric(metric, nb, q_slice, q_has_norm);
                        if (d < curr_dist) {
                            curr_dist = d;
                            curr_obj = nb;
                            changed = true;
                        }
                    }
                }
            }
        }
        return curr_obj;
    }

    fn exactScanMetric(
        self: *const HnswGraph,
        comptime metric: VectorMetric,
        allocator: Allocator,
        q_slice: []const f32,
        q_has_norm: bool,
        capped_k: usize,
        max_distance: ?f32,
    ) Allocator.Error![]DistNode {
        const SortCtx = struct {
            nodes: []const NodeMeta,
            fn less(ctx: @This(), a: DistNode, b: DistNode) bool {
                if (a.dist != b.dist) return a.dist < b.dist;
                return std.mem.lessThan(u8, ctx.nodes[a.id].path, ctx.nodes[b.id].path);
            }
            fn worstFirst(ctx: @This(), a: DistNode, b: DistNode) math.Order {
                if (a.dist != b.dist) return math.order(b.dist, a.dist);
                return std.mem.order(u8, ctx.nodes[b.id].path, ctx.nodes[a.id].path);
            }
        };
        const ctx = SortCtx{ .nodes = self.nodes.items };

        if (self.active_count > capped_k * 2) {
            var top_k: std.PriorityQueue(DistNode, SortCtx, SortCtx.worstFirst) = .initContext(ctx);
            defer top_k.deinit(allocator);
            try top_k.ensureTotalCapacity(allocator, capped_k);

            for (self.nodes.items, 0..) |*n, idx| {
                if (!n.alive) continue;
                const d = self.distNodeToQueryMetric(metric, @intCast(idx), q_slice, q_has_norm);
                if (max_distance) |md| {
                    if (d > md) continue;
                }
                if (top_k.items.len < capped_k) {
                    try top_k.push(allocator, .{ .id = @intCast(idx), .dist = d });
                } else {
                    const worst = top_k.peek().?;
                    if (d < worst.dist or (d == worst.dist and std.mem.lessThan(u8, n.path, self.nodes.items[worst.id].path))) {
                        _ = top_k.pop();
                        try top_k.push(allocator, .{ .id = @intCast(idx), .dist = d });
                    }
                }
            }

            const out = try allocator.alloc(DistNode, top_k.items.len);
            var pos: usize = out.len;
            while (top_k.items.len > 0) {
                pos -= 1;
                out[pos] = top_k.pop().?;
            }
            return out;
        }

        var scored: std.ArrayList(DistNode) = .empty;
        defer scored.deinit(allocator);
        try scored.ensureTotalCapacity(allocator, self.active_count);
        for (self.nodes.items, 0..) |*n, idx| {
            if (!n.alive) continue;
            const d = self.distNodeToQueryMetric(metric, @intCast(idx), q_slice, q_has_norm);
            if (max_distance) |md| {
                if (d > md) continue;
            }
            scored.appendAssumeCapacity(.{ .id = @intCast(idx), .dist = d });
        }
        std.mem.sort(DistNode, scored.items, ctx, SortCtx.less);
        const out_n = @min(scored.items.len, capped_k);
        const out = try allocator.alloc(DistNode, out_n);
        @memcpy(out, scored.items[0..out_n]);
        return out;
    }

    /// Searches the graph for up to `k` nearest neighbors to `raw_query`.
    /// Uses 100% exact SIMD flat scan when `active_count <= exact_scan_threshold`,
    /// and HNSW beam search with `ef = max(ef_search, k * 8, 96)` above that threshold.
    pub fn search(
        self: *const HnswGraph,
        allocator: Allocator,
        raw_query: []const f32,
        k: usize,
        ef_search_opt: u16,
        max_distance: ?f32,
    ) VectorError![]VectorHit {
        if (raw_query.len != self.dims) return error.DimensionMismatch;
        if (!isFiniteVec(raw_query)) return error.InvalidVector;
        if (k == 0 or self.active_count == 0) return allocator.alloc(VectorHit, 0);

        const capped_k = @min(k, max_vector_k);

        // Prepare query vector once per search (normalize once for cosine; zero-copy for l2/dot)
        var q_buf: [max_vector_dimensions]f32 = undefined;
        var q_slice: []const f32 = raw_query;
        var q_has_norm = true;
        if (self.metric == .cosine) {
            const dst = q_buf[0..self.dims];
            q_has_norm = normalizeInto(raw_query, dst);
            q_slice = dst;
        }

        const top_nodes: []DistNode = if (self.active_count <= exact_scan_threshold or self.entry_point == null) blk_exact: {
            break :blk_exact switch (self.metric) {
                .cosine => try self.exactScanMetric(.cosine, allocator, q_slice, q_has_norm, capped_k, max_distance),
                .l2 => try self.exactScanMetric(.l2, allocator, q_slice, q_has_norm, capped_k, max_distance),
                .dot => try self.exactScanMetric(.dot, allocator, q_slice, q_has_norm, capped_k, max_distance),
            };
        } else blk_hnsw: {
            const curr_obj = switch (self.metric) {
                .cosine => self.greedyDescentToLayer0(.cosine, q_slice, q_has_norm, self.entry_point.?),
                .l2 => self.greedyDescentToLayer0(.l2, q_slice, q_has_norm, self.entry_point.?),
                .dot => self.greedyDescentToLayer0(.dot, q_slice, q_has_norm, self.entry_point.?),
            };

            const base_ef: usize = if (ef_search_opt > 0)
                @min(@as(usize, ef_search_opt), max_vector_ef_search)
            else
                @min(@max(capped_k * 8, 96), max_vector_ef_search);
            const eff_ef = @max(base_ef, capped_k);

            const found = try self.searchLayer(q_slice, q_has_norm, curr_obj, eff_ef, 0);
            defer self.allocator.free(found);

            var scored: std.ArrayList(DistNode) = .empty;
            defer scored.deinit(allocator);
            try scored.ensureTotalCapacity(allocator, found.len);
            for (found) |dn| {
                if (max_distance) |md| {
                    if (dn.dist > md) continue;
                }
                scored.appendAssumeCapacity(dn);
            }

            // Deterministic sort: distance ascending, then record path ascending
            const SortCtx = struct {
                nodes: []const NodeMeta,
                fn less(ctx: @This(), a: DistNode, b: DistNode) bool {
                    if (a.dist != b.dist) return a.dist < b.dist;
                    return std.mem.lessThan(u8, ctx.nodes[a.id].path, ctx.nodes[b.id].path);
                }
            };
            std.mem.sort(DistNode, scored.items, SortCtx{ .nodes = self.nodes.items }, SortCtx.less);
            const out_n = @min(scored.items.len, capped_k);
            const res = try allocator.alloc(DistNode, out_n);
            @memcpy(res, scored.items[0..out_n]);
            break :blk_hnsw res;
        };
        defer allocator.free(top_nodes);

        const out = try allocator.alloc(VectorHit, top_nodes.len);
        var init_c: usize = 0;
        errdefer {
            for (out[0..init_c]) |h| h.deinit(allocator);
            allocator.free(out);
        }
        for (top_nodes, 0..) |dn, i| {
            out[i] = .{
                .path = try allocator.dupe(u8, self.nodes.items[dn.id].path),
                .distance = dn.dist,
            };
            init_c += 1;
        }
        return out;
    }
};

fn appendUniqueNeighbor(allocator: Allocator, adj: *std.ArrayList(u32), target: u32) Allocator.Error!void {
    for (adj.items) |existing| {
        if (existing == target) return;
    }
    try adj.append(allocator, target);
}

fn removeNeighbor(adj: *std.ArrayList(u32), target: u32) void {
    for (adj.items, 0..) |existing, i| {
        if (existing == target) {
            _ = adj.swapRemove(i);
            return;
        }
    }
}

// ============================================================================
// VectorIndex: Multi-Partition, Multi-Index Manager Synchronized via ChangeJournal
// ============================================================================

const OwnedVecDef = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    field_name: []u8,
    dims: u32,
    metric: VectorMetric,
    m: u16,
    ef_construction: u16,

    fn fromDef(allocator: Allocator, def: IndexDef) Allocator.Error!OwnedVecDef {
        const name = try allocator.dupe(u8, def.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, def.collection_pattern);
        errdefer allocator.free(pat);
        const fname = try allocator.dupe(u8, if (def.fields.len > 0) def.fields[0].name else "");
        errdefer allocator.free(fname);
        return .{
            .id = def.id,
            .name = name,
            .collection_pattern = pat,
            .field_name = fname,
            .dims = def.vector_dims,
            .metric = def.vector_metric,
            .m = def.vector_m,
            .ef_construction = def.vector_ef_construction,
        };
    }

    fn deinit(self: OwnedVecDef, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        allocator.free(self.field_name);
    }
};

const unsynced_catalog_gen: u64 = std.math.maxInt(u64);

const PartitionVectorState = struct {
    processed_rev: u64 = 0,
    /// `IndexManager.catalogGeneration()` at which all active vector defs in this partition were synced
    synced_catalog_gen: u64 = unsynced_catalog_gen,
    /// index_id -> HnswGraph
    graphs: std.AutoHashMapUnmanaged(u32, *HnswGraph) = .empty,
    /// index_ids already synced for this partition (even if 0 records matched)
    synced_def_ids: std.AutoHashMapUnmanaged(u32, void) = .empty,

    fn clear(self: *PartitionVectorState, allocator: Allocator) void {
        var it = self.graphs.valueIterator();
        while (it.next()) |gp| {
            gp.*.deinit();
            allocator.destroy(gp.*);
        }
        self.graphs.clearRetainingCapacity();
        self.synced_def_ids.clearRetainingCapacity();
        self.synced_catalog_gen = unsynced_catalog_gen;
    }

    fn deinit(self: *PartitionVectorState, allocator: Allocator) void {
        self.clear(allocator);
        self.graphs.deinit(allocator);
        self.synced_def_ids.deinit(allocator);
    }
};

pub const VectorIndex = struct {
    allocator: Allocator,
    pe: *PartitionEngine,
    rwlock: SyncRwLock = .init,
    defs: std.ArrayList(OwnedVecDef) = .empty,
    partitions: std.StringHashMapUnmanaged(*PartitionVectorState) = .empty,
    synced_catalog_gen: u64 = unsynced_catalog_gen,
    sync_count: u64 = 0,
    rebuild_count: u64 = 0,

    pub fn init(allocator: Allocator, pe: *PartitionEngine) VectorIndex {
        return .{
            .allocator = allocator,
            .pe = pe,
        };
    }

    pub fn deinit(self: *VectorIndex) void {
        for (self.defs.items) |d| d.deinit(self.allocator);
        self.defs.deinit(self.allocator);

        var pit = self.partitions.iterator();
        while (pit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.*.deinit(self.allocator);
            self.allocator.destroy(e.value_ptr.*);
        }
        self.partitions.deinit(self.allocator);
    }

    pub fn hasDefId(self: *const VectorIndex, id: u32) bool {
        for (self.defs.items) |d| {
            if (d.id == id) return true;
        }
        return false;
    }

    pub fn hasRemovedDef(self: *const VectorIndex, mgr: *const index_mod.IndexManager) bool {
        for (self.defs.items) |d| {
            const cur = mgr.getIndex(d.id) orelse return true;
            if (cur.kind != .vector or cur.state == .dropping) return true;
        }
        return false;
    }

    /// Indexes or deletes a single document directly during `OnlineIndexBuilder` backfill/replay.
    pub fn indexDocumentDirect(
        self: *VectorIndex,
        partition_id: []const u8,
        record_path: Path,
        payload: ?Value,
        revision: u64,
    ) anyerror!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const ps = try self.getOrCreatePartitionLocked(partition_id);
        try self.indexDocIntoPartitionLocked(ps, record_path, payload);
        if (revision > ps.processed_rev) {
            ps.processed_rev = revision;
        }
    }

    pub fn advanceProcessedRevision(self: *VectorIndex, partition_id: []const u8, rev: u64) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const ps = try self.getOrCreatePartitionLocked(partition_id);
        if (rev > ps.processed_rev) {
            ps.processed_rev = rev;
        }
    }

    pub fn isSyncedWithCatalog(self: *const VectorIndex, catalog_gen: u64) bool {
        const rw = @constCast(&self.rwlock);
        rw.lockShared();
        defer rw.unlockShared();
        return catalog_gen != unsynced_catalog_gen and self.synced_catalog_gen == catalog_gen;
    }

    /// Marks `def_id` as synced in `partition_id` (creating partition state if needed),
    /// e.g. when `OnlineIndexBuilder` finishes backfilling/replaying a `.vector` index.
    pub fn markDefSynced(self: *VectorIndex, partition_id: []const u8, def_id: u32) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const ps = try self.getOrCreatePartitionLocked(partition_id);
        try ps.synced_def_ids.put(self.allocator, def_id, {});
        if (self.synced_catalog_gen != unsynced_catalog_gen and self.allDefsSyncedLocked(ps)) {
            ps.synced_catalog_gen = self.synced_catalog_gen;
        }
    }

    fn allDefsSyncedLocked(self: *const VectorIndex, ps: *const PartitionVectorState) bool {
        for (self.defs.items) |def| {
            if (!ps.synced_def_ids.contains(def.id)) return false;
        }
        return true;
    }

    /// O(1) fast-path revision advance when a commit touched only records that do not match
    /// any active vector def and `partition_id` is already synced up to `expected_prev_rev`
    /// at the exact `catalog_gen`.
    pub fn tryAdvanceProcessedRevisionIfSynced(
        self: *VectorIndex,
        partition_id: []const u8,
        expected_prev_rev: u64,
        new_rev: u64,
        catalog_gen: u64,
    ) bool {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const ps = self.partitions.get(partition_id) orelse return false;
        if (ps.processed_rev != expected_prev_rev) return false;
        if (catalog_gen == unsynced_catalog_gen or ps.synced_catalog_gen != catalog_gen) return false;
        if (new_rev > ps.processed_rev) {
            ps.processed_rev = new_rev;
        }
        return true;
    }

    /// Synchronizes registered `.vector` definitions from `pe.index_mgr`.
    pub fn syncFromIndexManager(self: *VectorIndex) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();

        const cur_gen = self.pe.index_mgr.catalogGeneration();
        if (cur_gen != unsynced_catalog_gen and self.synced_catalog_gen == cur_gen) return;
        self.sync_count += 1;

        for (self.pe.index_mgr.indexes.items) |*idx| {
            if (idx.kind != .vector or idx.state == .dropping) continue;
            var exists = false;
            for (self.defs.items) |d| {
                if (d.id == idx.id) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                const owned = try OwnedVecDef.fromDef(self.allocator, idx.asView());
                errdefer owned.deinit(self.allocator);
                try self.defs.append(self.allocator, owned);
            }
        }

        if (self.hasRemovedDef(&self.pe.index_mgr)) {
            self.synced_catalog_gen = unsynced_catalog_gen;
        } else {
            self.synced_catalog_gen = cur_gen;
            var pit = self.partitions.valueIterator();
            while (pit.next()) |ps_ptr| {
                if (self.allDefsSyncedLocked(ps_ptr.*)) {
                    ps_ptr.*.synced_catalog_gen = cur_gen;
                } else {
                    ps_ptr.*.synced_catalog_gen = unsynced_catalog_gen;
                }
            }
        }
    }

    fn getOrCreatePartitionLocked(self: *VectorIndex, partition_id: []const u8) Allocator.Error!*PartitionVectorState {
        if (self.partitions.get(partition_id)) |ps| return ps;
        const pid_dup = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(pid_dup);
        const ps = try self.allocator.create(PartitionVectorState);
        errdefer self.allocator.destroy(ps);
        ps.* = .{};
        try self.partitions.put(self.allocator, pid_dup, ps);
        return ps;
    }

    fn getOrCreateGraphLocked(self: *VectorIndex, ps: *PartitionVectorState, def: OwnedVecDef) Allocator.Error!*HnswGraph {
        if (ps.graphs.get(def.id)) |g| return g;
        const g = try self.allocator.create(HnswGraph);
        errdefer self.allocator.destroy(g);
        g.* = HnswGraph.init(self.allocator, def.id, def.dims, def.metric, def.m, def.ef_construction);
        try ps.graphs.put(self.allocator, def.id, g);
        return g;
    }

    fn indexDocIntoPartitionLocked(
        self: *VectorIndex,
        ps: *PartitionVectorState,
        record_path: Path,
        payload: ?Value,
    ) anyerror!void {
        for (self.defs.items) |def| {
            if (!model.BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, record_path)) continue;
            const g = try self.getOrCreateGraphLocked(ps, def);
            if (payload) |doc| {
                const fval = index_mod.getFieldByName(doc, def.field_name);
                if (try extractVectorFromValueAlloc(self.allocator, fval, def.dims)) |vec| {
                    defer self.allocator.free(vec);
                    try g.upsert(record_path.bytes, vec);
                } else {
                    _ = g.remove(record_path.bytes);
                }
            } else {
                _ = g.remove(record_path.bytes);
            }
        }
    }

    /// Rebuilds all vector graphs for `partition_id` from a consistent MVCC snapshot.
    pub fn rebuildPartitionFromSnapshot(self: *VectorIndex, partition_id: []const u8) anyerror!usize {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        return self.rebuildPartitionLocked(partition_id);
    }

    fn rebuildPartitionLocked(self: *VectorIndex, partition_id: []const u8) anyerror!usize {
        const ps = try self.getOrCreatePartitionLocked(partition_id);
        ps.clear(self.allocator);

        const snap = try self.pe.openSnapshot();
        defer self.pe.releaseSnapshot(snap);
        const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);

        const range = try storage_codec.encodeRecordPrefixRange(self.allocator, partition_id, Path.root);
        defer range.deinit(self.allocator);

        var it = try self.pe.lsm.iterator(range.start, range.end, snap.seq);
        defer it.deinit();

        var count: usize = 0;
        while (try it.next()) |kv| {
            const parsed = pe_mod.decodeRecordKey(self.allocator, kv.key) catch continue;
            defer {
                self.allocator.free(parsed.partition_id);
                parsed.path.deinit(self.allocator);
            }
            const rec = storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value) catch continue;
            defer rec.deinit(self.allocator);
            if (rec.deleted) continue;
            try self.indexDocIntoPartitionLocked(ps, rec.path, rec.payload);
            count += 1;
        }
        for (self.defs.items) |def| {
            try ps.synced_def_ids.put(self.allocator, def.id, {});
        }
        ps.processed_rev = snap_rev;
        ps.synced_catalog_gen = self.synced_catalog_gen;
        self.rebuild_count += 1;
        return count;
    }

    /// Incrementally advances `partition_id`'s vector graphs from `ChangeJournal`
    /// (or performs a clean snapshot rebuild on cold start / journal GC expiry).
    pub fn catchUp(self: *VectorIndex, partition_id: []const u8, max_events: usize) anyerror!usize {
        self.rwlock.lock();
        defer self.rwlock.unlock();

        if (self.defs.items.len == 0) return 0;

        const live_rev = try self.pe.currentRevision(partition_id, null);
        const existing = self.partitions.get(partition_id);
        if (existing == null) {
            return self.rebuildPartitionLocked(partition_id);
        }
        const ps = existing.?;

        // Ensure any newly-added vector index def gets populated via snapshot rebuild
        for (self.defs.items) |def| {
            if (!ps.synced_def_ids.contains(def.id)) {
                return self.rebuildPartitionLocked(partition_id);
            }
        }

        if (ps.processed_rev >= live_rev) return 0;

        const events = ChangeJournal.scanFrom(
            self.allocator,
            self.pe.lsm,
            partition_id,
            ps.processed_rev,
            null,
        ) catch |err| switch (err) {
            error.CursorExpired => return self.rebuildPartitionLocked(partition_id),
            else => return err,
        };
        defer {
            for (events) |ev| ev.deinit(self.allocator);
            self.allocator.free(events);
        }

        for (events) |ev| {
            var matches_any = false;
            for (self.defs.items) |def| {
                if (model.BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, ev.record_path)) {
                    matches_any = true;
                    break;
                }
            }
            if (matches_any) {
                if (ev.op == .delete) {
                    try self.indexDocIntoPartitionLocked(ps, ev.record_path, null);
                } else {
                    const live = try self.pe.getEnvelopeDirect(partition_id, ev.record_path, null);
                    defer if (live) |r| r.deinit(self.allocator);
                    if (live) |r| {
                        if (r.deleted) {
                            try self.indexDocIntoPartitionLocked(ps, ev.record_path, null);
                        } else {
                            try self.indexDocIntoPartitionLocked(ps, ev.record_path, r.payload);
                        }
                    } else {
                        try self.indexDocIntoPartitionLocked(ps, ev.record_path, null);
                    }
                }
            }
            if (ev.revision > ps.processed_rev) {
                ps.processed_rev = ev.revision;
            }
        }
        if (events.len < max_events and live_rev > ps.processed_rev) {
            ps.processed_rev = live_rev;
        }
        return events.len;
    }

    /// Searches a specific ready vector index (`index_id`) within `partition_id` for up to `k` nearest neighbors.
    /// Caller owns returned `[]VectorHit` and each hit's `path`.
    pub fn searchIndex(
        self: *const VectorIndex,
        allocator: Allocator,
        partition_id: []const u8,
        index_id: u32,
        query_vec: []const f32,
        k: usize,
        ef_search: u16,
        max_distance: ?f32,
    ) VectorError![]VectorHit {
        const rw = @constCast(&self.rwlock);
        rw.lockShared();
        defer rw.unlockShared();

        const ps = self.partitions.get(partition_id) orelse return allocator.alloc(VectorHit, 0);
        const g = ps.graphs.get(index_id) orelse return allocator.alloc(VectorHit, 0);
        return g.search(allocator, query_vec, k, ef_search, max_distance);
    }

    pub fn activeVectorCount(self: *const VectorIndex, partition_id: []const u8, index_id: u32) usize {
        const rw = @constCast(&self.rwlock);
        rw.lockShared();
        defer rw.unlockShared();
        const ps = self.partitions.get(partition_id) orelse return 0;
        const g = ps.graphs.get(index_id) orelse return 0;
        return g.active_count;
    }
};

// ============================================================================
// Unit Tests: SIMD Kernels, HNSW Recall@10, Tombstone Recycling, ChangeJournal
// ============================================================================

test "SIMD dot, L2, and cosine kernels match scalar across arbitrary dimensions" {
    const testing = std.testing;
    const dims_list = [_]usize{ 1, 3, 7, 8, 9, 15, 16, 31, 64, 129, 384 };

    for (dims_list) |d| {
        const a = try testing.allocator.alloc(f32, d);
        defer testing.allocator.free(a);
        const b = try testing.allocator.alloc(f32, d);
        defer testing.allocator.free(b);

        var scalar_dot: f32 = 0.0;
        var scalar_l2: f32 = 0.0;
        for (0..d) |i| {
            const fa: f32 = @as(f32, @floatFromInt(@as(i32, @intCast(i % 13)) - 6)) * 0.25;
            const fb: f32 = @as(f32, @floatFromInt(@as(i32, @intCast((i * 5) % 11)) - 5)) * 0.2;
            a[i] = fa;
            b[i] = fb;
            scalar_dot += fa * fb;
            const diff = fa - fb;
            scalar_l2 += diff * diff;
        }

        try testing.expectApproxEqAbs(scalar_dot, dotSimd(a, b), 1e-4);
        try testing.expectApproxEqAbs(scalar_l2, l2SquaredSimd(a, b), 1e-4);

        const an = try testing.allocator.alloc(f32, d);
        defer testing.allocator.free(an);
        const bn = try testing.allocator.alloc(f32, d);
        defer testing.allocator.free(bn);
        const ha = normalizeInto(a, an);
        const hb = normalizeInto(b, bn);
        const d_prep = computePreparedDistance(.cosine, an, ha, bn, hb);
        const d_raw = computeRawDistance(.cosine, a, b);
        try testing.expectApproxEqAbs(d_raw, d_prep, 1e-4);
    }

    // Zero-norm cosine distance must never return NaN
    const z = [_]f32{ 0.0, 0.0, 0.0, 0.0 };
    const u = [_]f32{ 1.0, 0.0, 0.0, 0.0 };
    try testing.expectEqual(@as(f32, 1.0), computeRawDistance(.cosine, &z, &u));
}

test "HnswGraph 1000-vector 64D recall@10 >= 95% and tombstone/update lifecycle" {
    const testing = std.testing;
    const dims: usize = 64;
    const n_vecs: usize = 1000;

    var graph = HnswGraph.init(testing.allocator, 1, dims, .cosine, 16, 128);
    defer graph.deinit();

    var prng = std.Random.DefaultPrng.init(0x5A4442_2026);
    const rng = prng.random();

    const dataset = try testing.allocator.alloc([dims]f32, n_vecs);
    defer testing.allocator.free(dataset);

    var path_buf: [64]u8 = undefined;
    for (0..n_vecs) |i| {
        for (0..dims) |j| {
            dataset[i][j] = rng.float(f32) * 2.0 - 1.0;
        }
        const p = try std.fmt.bufPrint(&path_buf, "/docs/v_{d:0>4}", .{i});
        try graph.upsert(p, &dataset[i]);
    }
    try testing.expectEqual(n_vecs, graph.active_count);

    // Measure recall@10 over 20 random queries against exact brute-force ground truth
    const n_queries: usize = 20;
    const k: usize = 10;
    var total_hits: usize = 0;

    for (0..n_queries) |_| {
        var q: [dims]f32 = undefined;
        for (0..dims) |j| q[j] = rng.float(f32) * 2.0 - 1.0;

        // Ground truth top-10
        const ExactPair = struct { idx: usize, dist: f32 };
        const exact = try testing.allocator.alloc(ExactPair, n_vecs);
        defer testing.allocator.free(exact);
        for (0..n_vecs) |i| {
            exact[i] = .{ .idx = i, .dist = computeRawDistance(.cosine, &q, &dataset[i]) };
        }
        std.mem.sort(ExactPair, exact, {}, struct {
            fn less(_: void, a: ExactPair, b: ExactPair) bool {
                return a.dist < b.dist;
            }
        }.less);

        const hnsw_res = try graph.search(testing.allocator, &q, k, 96, null);
        defer {
            for (hnsw_res) |h| h.deinit(testing.allocator);
            testing.allocator.free(hnsw_res);
        }
        try testing.expectEqual(k, hnsw_res.len);

        for (hnsw_res) |h| {
            for (exact[0..k]) |ex| {
                const ep = try std.fmt.bufPrint(&path_buf, "/docs/v_{d:0>4}", .{ex.idx});
                if (std.mem.eql(u8, h.path, ep)) {
                    total_hits += 1;
                    break;
                }
            }
        }
    }

    const recall = @as(f64, @floatFromInt(total_hits)) / @as(f64, @floatFromInt(n_queries * k));
    try testing.expect(recall >= 0.95);

    // Delete 200 vectors including entry point, update 50, verify exact consistency
    for (0..200) |i| {
        const p = try std.fmt.bufPrint(&path_buf, "/docs/v_{d:0>4}", .{i});
        try testing.expect(graph.remove(p));
    }
    try testing.expectEqual(n_vecs - 200, graph.active_count);

    // Re-insert a target vector at known position and confirm exact nearest neighbor (distance ~ 0)
    var needle: [dims]f32 = @splat(0.0);
    needle[0] = 1.0;
    needle[7] = 0.5;
    try graph.upsert("/docs/needle", &needle);

    const top1 = try graph.search(testing.allocator, &needle, 1, 64, null);
    defer {
        for (top1) |h| h.deinit(testing.allocator);
        testing.allocator.free(top1);
    }
    try testing.expectEqual(@as(usize, 1), top1.len);
    try testing.expectEqualStrings("/docs/needle", top1[0].path);
    try testing.expectApproxEqAbs(@as(f32, 0.0), top1[0].distance, 1e-5);

    // Reject NaN and dimension mismatch
    var bad_nan = needle;
    bad_nan[3] = math.nan(f32);
    try testing.expectError(error.InvalidVector, graph.upsert("/docs/bad", &bad_nan));
    try testing.expectError(error.InvalidVector, graph.search(testing.allocator, &bad_nan, 5, 32, null));
    try testing.expectError(error.DimensionMismatch, graph.search(testing.allocator, needle[0..16], 5, 32, null));
}

test "extractVectorFromValueAlloc supports JSON number arrays and packed f32 bytes" {
    const testing = std.testing;
    const elems = [_]Value{ .{ .float64 = 1.5 }, .{ .int64 = -2 }, .{ .float64 = 0.25 } };
    const v_arr = Value{ .array = &elems };
    const got_arr = (try extractVectorFromValueAlloc(testing.allocator, v_arr, 3)).?;
    defer testing.allocator.free(got_arr);
    try testing.expectApproxEqAbs(@as(f32, 1.5), got_arr[0], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, -2.0), got_arr[1], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 0.25), got_arr[2], 1e-6);

    // Packed little-endian f32 bytes
    var raw: [12]u8 = undefined;
    std.mem.writeInt(u32, raw[0..4], @bitCast(@as(f32, 1.5)), .little);
    std.mem.writeInt(u32, raw[4..8], @bitCast(@as(f32, -2.0)), .little);
    std.mem.writeInt(u32, raw[8..12], @bitCast(@as(f32, 0.25)), .little);
    const got_bytes = (try extractVectorFromValueAlloc(testing.allocator, .{ .bytes = &raw }, 3)).?;
    defer testing.allocator.free(got_bytes);
    try testing.expectApproxEqAbs(@as(f32, 1.5), got_bytes[0], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, -2.0), got_bytes[1], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 0.25), got_bytes[2], 1e-6);

    // Reject NaN and wrong dimensions
    const bad_elems = [_]Value{ .{ .float64 = math.nan(f64) }, .{ .float64 = 1.0 } };
    try testing.expect((try extractVectorFromValueAlloc(testing.allocator, .{ .array = &bad_elems }, 2)) == null);
    try testing.expect((try extractVectorFromValueAlloc(testing.allocator, v_arr, 4)) == null);
}

test "VectorIndex synced_def_ids prevents repeated full rebuilds when unrelated vector def has 0 docs" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(4242);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "vec_no_rebuild", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Register a vector index on /orgs/$orgId/articles/$id (0 docs in partition "acme")
    try pe.index_mgr.addIndex(.{
        .id = 10,
        .name = "articles_emb",
        .collection_pattern = "/orgs/$orgId/articles/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 4,
        .vector_metric = .cosine,
    });

    var vi = VectorIndex.init(testing.allocator, &pe);
    defer vi.deinit();
    try vi.syncFromIndexManager();

    // Cold catchUp performs exactly 1 initial snapshot rebuild and marks def 10 synced
    _ = try vi.catchUp("acme", 256);
    try testing.expectEqual(@as(u64, 1), vi.rebuild_count);

    // Write 30 records to an UNRELATED collection /orgs/acme/posts/* and call catchUp after each write
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..30) |i| {
        const p_str = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const m_str = try std.fmt.bufPrint(&mbuf, "m{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "hello" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = m_str,
            .op = .set,
            .path = try Path.parse(p_str),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        _ = try vi.catchUp("acme", 256);
        // Must NEVER re-trigger full snapshot rebuild when def 10 has 0 docs!
        try testing.expectEqual(@as(u64, 1), vi.rebuild_count);
    }

    try testing.expectEqual(@as(usize, 0), vi.activeVectorCount("acme", 10));
    try testing.expectEqual(@as(u64, 30), vi.partitions.get("acme").?.processed_rev);

    // Adding a second vector def DOES trigger 1 rebuild on next catchUp, then stays at 2
    try pe.index_mgr.addIndex(.{
        .id = 11,
        .name = "notes_emb",
        .collection_pattern = "/orgs/$orgId/notes/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 4,
        .vector_metric = .l2,
    });
    // Stale catalog_gen causes O(1) tryAdvanceProcessedRevisionIfSynced to reject immediately
    try testing.expect(!vi.tryAdvanceProcessedRevisionIfSynced("acme", 30, 31, pe.index_mgr.catalogGeneration()));

    try vi.syncFromIndexManager();
    _ = try vi.catchUp("acme", 256);
    try testing.expectEqual(@as(u64, 2), vi.rebuild_count);
    _ = try vi.catchUp("acme", 256);
    try testing.expectEqual(@as(u64, 2), vi.rebuild_count);

    // Matching catalog_gen allows O(1) fast-path revision advance
    try testing.expect(vi.tryAdvanceProcessedRevisionIfSynced("acme", 30, 31, pe.index_mgr.catalogGeneration()));
    try testing.expectEqual(@as(u64, 31), vi.partitions.get("acme").?.processed_rev);

    // markDefSynced registers a new def on a partition without triggering a redundant rebuild
    try pe.index_mgr.addIndex(.{
        .id = 12,
        .name = "items_emb",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 4,
        .vector_metric = .cosine,
    });
    try vi.syncFromIndexManager();
    try vi.markDefSynced("acme", 12);
    try testing.expectEqual(pe.index_mgr.catalogGeneration(), vi.partitions.get("acme").?.synced_catalog_gen);
    _ = try vi.catchUp("acme", 256);
    try testing.expectEqual(@as(u64, 2), vi.rebuild_count);
}

test "VectorIndex.syncFromIndexManager is an O(1) no-op when catalog_generation is unchanged" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9910);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "vec_o1_sync", .{});
    defer lsm.close();
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var vi = VectorIndex.init(testing.allocator, &pe);
    defer vi.deinit();

    // Very first sync MUST run even when catalog_generation == 0
    try testing.expectEqual(@as(u64, 0), pe.index_mgr.catalogGeneration());
    try testing.expectEqual(unsynced_catalog_gen, vi.synced_catalog_gen);
    try vi.syncFromIndexManager();
    try testing.expectEqual(@as(u64, 1), vi.sync_count);
    try testing.expectEqual(@as(u64, 0), vi.synced_catalog_gen);

    // Repeated sync with unchanged generation == 0 is a true O(1) no-op
    try vi.syncFromIndexManager();
    try vi.syncFromIndexManager();
    try testing.expectEqual(@as(u64, 1), vi.sync_count);

    // Adding a vector index bumps catalog_generation -> sync runs once, then stays O(1) no-op
    try pe.index_mgr.addIndex(.{
        .id = 50,
        .name = "docs_emb",
        .collection_pattern = "/orgs/$orgId/docs/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 4,
        .vector_metric = .cosine,
    });
    try vi.syncFromIndexManager();
    try testing.expectEqual(@as(u64, 2), vi.sync_count);
    try testing.expectEqual(@as(usize, 1), vi.defs.items.len);

    // No-op setIndexState (.ready -> .ready) does not bump catalog_generation -> sync stays O(1) no-op
    try pe.index_mgr.setIndexState(50, .ready);
    try vi.syncFromIndexManager();
    try testing.expectEqual(@as(u64, 2), vi.sync_count);

    // syncBuiltInVectorIndex also short-circuits in O(1) when generation is unchanged
    const built_in = (try pe.syncBuiltInVectorIndex()).?;
    const built_in_syncs = built_in.sync_count;
    const built_in_2 = (try pe.syncBuiltInVectorIndex()).?;
    try testing.expectEqual(built_in, built_in_2);
    try testing.expectEqual(built_in_syncs, built_in.sync_count);
}

test "VisitedListPool epoch reuse, wrap-around, precomputed query norm, and bounded top-K exact scan" {
    const testing = std.testing;

    // 1. VisitedListPool reuse, growth, and epoch u32 wrap-around
    var pool = VisitedListPool{};
    defer pool.deinit(testing.allocator);

    var vl = try pool.acquire(testing.allocator, 10);
    try testing.expectEqual(@as(u32, 1), vl.epoch);
    vl.mark(3);
    try testing.expect(vl.isVisited(3));
    try testing.expect(!vl.isVisited(4));
    // Force epoch wrap-around on next acquire
    vl.epoch = math.maxInt(u32);
    pool.release(testing.allocator, vl);

    var vl2 = try pool.acquire(testing.allocator, 500);
    try testing.expectEqual(@as(u32, 1), vl2.epoch);
    try testing.expect(vl2.marks.len >= 500);
    try testing.expect(!vl2.isVisited(3));
    try testing.expect(!vl2.isVisited(499));
    vl2.mark(499);
    try testing.expect(vl2.isVisited(499));
    pool.release(testing.allocator, vl2);

    // 2. computeRawDistanceWithQueryNorm matches computeRawDistance across metrics & dims
    const dims_list = [_]usize{ 1, 7, 16, 32, 33, 64, 128 };
    var prng = std.Random.DefaultPrng.init(0xC051_1E);
    const rng = prng.random();
    for (dims_list) |d| {
        const q = try testing.allocator.alloc(f32, d);
        defer testing.allocator.free(q);
        const b = try testing.allocator.alloc(f32, d);
        defer testing.allocator.free(b);
        for (0..d) |i| {
            q[i] = rng.float(f32) * 2.0 - 1.0;
            b[i] = rng.float(f32) * 2.0 - 1.0;
        }
        const q_norm = vectorL2Norm(q);
        for ([_]VectorMetric{ .cosine, .l2, .dot }) |m| {
            const d_raw = computeRawDistance(m, q, b);
            const d_pre = computeRawDistanceWithQueryNorm(m, q, q_norm, b);
            try testing.expectApproxEqAbs(d_raw, d_pre, 1e-5);
        }
    }
    const zero_v = [_]f32{ 0.0, 0.0, 0.0, 0.0 };
    const unit_v = [_]f32{ 1.0, 0.0, 0.0, 0.0 };
    try testing.expectEqual(@as(f32, 0.0), vectorL2Norm(&zero_v));
    try testing.expectEqual(@as(f32, 1.0), computeRawDistanceWithQueryNorm(.cosine, &zero_v, 0.0, &unit_v));

    // 3. Bounded top-K exact scan (active_count = 100 > k * 2 = 20) matches brute force including ties
    inline for ([_]VectorMetric{ .cosine, .l2, .dot }) |metric| {
        var g = HnswGraph.init(testing.allocator, 7, 32, metric, 16, 64);
        defer g.deinit();

        var vecs: [100][32]f32 = undefined;
        var pbuf: [32]u8 = undefined;
        for (0..100) |i| {
            if (i < 6) {
                // Force identical vectors so path-ASC tie breaking is exercised in top-K heap
                @memset(&vecs[i], 0.0);
                vecs[i][0] = 1.0;
            } else {
                for (0..32) |j| vecs[i][j] = rng.float(f32) * 2.0 - 1.0;
            }
            const p = try std.fmt.bufPrint(&pbuf, "/items/doc_{d:0>3}", .{99 - i});
            try g.upsert(p, &vecs[i]);
        }

        var q: [32]f32 = @splat(0.0);
        q[0] = 1.0;
        const hits = try g.search(testing.allocator, &q, 10, 0, null);
        defer {
            for (hits) |h| h.deinit(testing.allocator);
            testing.allocator.free(hits);
        }
        try testing.expectEqual(@as(usize, 10), hits.len);
        // Verify strictly sorted by (dist ASC, path ASC)
        for (1..hits.len) |i| {
            if (hits[i - 1].distance == hits[i].distance) {
                try testing.expect(std.mem.lessThan(u8, hits[i - 1].path, hits[i].path));
            } else {
                try testing.expect(hits[i - 1].distance < hits[i].distance);
            }
        }
        // First 6 hits are the tied unit vectors ordered by path ASC: doc_094 .. doc_099
        try testing.expectEqualStrings("/items/doc_094", hits[0].path);
        try testing.expectEqualStrings("/items/doc_099", hits[5].path);
    }

    // 4. Verify searchLayer backward heap drain produces exact lessDistNode order without post-sort
    {
        var g = HnswGraph.init(testing.allocator, 9, 32, .l2, 16, 64);
        defer g.deinit();
        var pbuf: [32]u8 = undefined;
        for (0..300) |i| {
            var v: [32]f32 = undefined;
            // Create deliberate duplicate distances across groups of 5 vectors
            const grp = i / 5;
            for (0..32) |j| v[j] = @as(f32, @floatFromInt((grp * 7 + j) % 19)) * 0.1;
            const p = try std.fmt.bufPrint(&pbuf, "/g/v_{d:0>3}", .{i});
            try g.upsert(p, &v);
        }
        var q: [32]f32 = @splat(0.5);
        const found = try g.searchLayer(&q, true, g.entry_point.?, 64, 0);
        defer testing.allocator.free(found);
        try testing.expect(found.len > 10);
        for (1..found.len) |i| {
            try testing.expect(lessDistNode({}, found[i - 1], found[i]));
        }
    }
}
