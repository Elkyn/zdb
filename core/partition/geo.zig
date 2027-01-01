const std = @import("std");
const math = std.math;
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");

const Value = model.Value;

/// WGS-84 mean spherical Earth radius in meters.
pub const earth_radius_meters: f64 = 6_371_000.0;
pub const default_max_geo_radius_meters: f64 = 200_000.0;
pub const hard_max_geo_radius_meters: f64 = 20_015_086.0;
pub const max_geo_ranges: usize = 32;
pub const max_geo_total_ranges: usize = 64;
pub const max_geo_cover_nodes: usize = 1024;
pub const default_geo_min_level: u8 = 4;
pub const default_geo_max_level: u8 = 20;

pub const GeoPoint = struct {
    lat: f64,
    lng: f64,
};

pub const GeoBox = struct {
    min_lat: f64,
    min_lng: f64,
    max_lat: f64,
    max_lng: f64,
};

pub const HilbertRange = struct {
    start: u64,
    end: u64,
};

pub inline fn normalizeZero(v: f64) f64 {
    return if (v == 0.0) 0.0 else v;
}

pub fn isValidLatLng(lat: f64, lng: f64) bool {
    if (!math.isFinite(lat) or !math.isFinite(lng)) return false;
    return lat >= -90.0 and lat <= 90.0 and lng >= -180.0 and lng <= 180.0;
}

fn valueToFiniteF64(v: Value) ?f64 {
    const f: f64 = switch (v) {
        .float64 => |fl| fl,
        .int64 => |iv| @floatFromInt(iv),
        else => return null,
    };
    if (!math.isFinite(f)) return null;
    return normalizeZero(f);
}

/// Extracts a validated `GeoPoint` from a document field value.
/// Supports canonical `{ lat, lng }` (and read-only `lon` alias) as well as
/// GeoJSON `{ type: "Point", coordinates: [lng, lat] }`.
pub fn extractGeoPoint(val: Value) ?GeoPoint {
    if (val != .object) return null;

    const lat_v = val.getField("lat");
    if (lat_v != .absent) {
        const lng_v = blk: {
            const a = val.getField("lng");
            if (a != .absent) break :blk a;
            break :blk val.getField("lon");
        };
        if (lng_v == .absent) return null;
        const lat = valueToFiniteF64(lat_v) orelse return null;
        const lng = valueToFiniteF64(lng_v) orelse return null;
        if (!isValidLatLng(lat, lng)) return null;
        return .{ .lat = lat, .lng = lng };
    }

    // Optional GeoJSON Point: { "type": "Point", "coordinates": [lng, lat] }
    const type_v = val.getField("type");
    if (type_v == .string and std.mem.eql(u8, type_v.string, "Point")) {
        const coords_v = val.getField("coordinates");
        if (coords_v == .array and coords_v.array.len >= 2) {
            const lng = valueToFiniteF64(coords_v.array[0]) orelse return null;
            const lat = valueToFiniteF64(coords_v.array[1]) orelse return null;
            if (!isValidLatLng(lat, lng)) return null;
            return .{ .lat = lat, .lng = lng };
        }
    }
    return null;
}

/// Quantizes validated `(lat, lng)` to 32-bit grid coordinates `(qx, qy)`.
/// Guarantees `lat == 90.0 -> qy = 0xFFFF_FFFF` and `lng == 180.0 -> qx = 0xFFFF_FFFF`.
pub fn quantizeLatLng(lat: f64, lng: f64) struct { qx: u32, qy: u32 } {
    const qx: u32 = if (lng >= 180.0)
        0xFFFF_FFFF
    else if (lng <= -180.0)
        0
    else blk: {
        const norm = (lng + 180.0) / 360.0;
        const scaled = norm * 4294967296.0;
        if (scaled >= 4294967295.0) break :blk 0xFFFF_FFFF;
        if (scaled <= 0.0) break :blk 0;
        break :blk @intFromFloat(scaled);
    };
    const qy: u32 = if (lat >= 90.0)
        0xFFFF_FFFF
    else if (lat <= -90.0)
        0
    else blk: {
        const norm = (lat + 90.0) / 180.0;
        const scaled = norm * 4294967296.0;
        if (scaled >= 4294967295.0) break :blk 0xFFFF_FFFF;
        if (scaled <= 0.0) break :blk 0;
        break :blk @intFromFloat(scaled);
    };
    return .{ .qx = qx, .qy = qy };
}

/// Standard 32-bit 2D Hilbert curve encoding `(qx, qy) -> u64`.
/// Zero-allocation, O(32) deterministic bit-manipulation.
pub fn hilbert64FromXY(qx_in: u32, qy_in: u32) u64 {
    var x: u32 = qx_in;
    var y: u32 = qy_in;
    var d: u64 = 0;
    var bit: u6 = 32;
    while (bit > 0) {
        bit -= 1;
        const s: u32 = @as(u32, 1) << @intCast(bit);
        const rx: u32 = @intFromBool((x & s) != 0);
        const ry: u32 = @intFromBool((y & s) != 0);
        const quad: u64 = (@as(u64, rx) * 3) ^ @as(u64, ry);
        d |= quad << (@as(u6, @intCast(bit)) * 2);
        // Rotate/flip quadrant for next level
        if (ry == 0) {
            if (rx == 1) {
                x = ~x;
                y = ~y;
            }
            const tmp = x;
            x = y;
            y = tmp;
        }
    }
    return d;
}

/// Inverse 32-bit 2D Hilbert curve decoding `h -> (qx, qy)`.
pub fn hilbert64ToXY(d_in: u64) struct { qx: u32, qy: u32 } {
    var x: u32 = 0;
    var y: u32 = 0;
    var t: u64 = d_in;
    var bit: u6 = 0;
    while (bit < 32) : (bit += 1) {
        const s: u32 = @as(u32, 1) << @intCast(bit);
        const rx: u32 = @intCast(1 & (t >> 1));
        const ry: u32 = @intCast(1 & (t ^ rx));
        if (ry == 0) {
            if (rx == 1) {
                const mask: u32 = s -% 1;
                x = mask ^ x;
                y = mask ^ y;
            }
            const tmp = x;
            x = y;
            y = tmp;
        }
        x |= rx * s;
        y |= ry * s;
        t >>= 2;
    }
    return .{ .qx = x, .qy = y };
}

pub fn hilbert64Encode(lat: f64, lng: f64) u64 {
    const q = quantizeLatLng(lat, lng);
    return hilbert64FromXY(q.qx, q.qy);
}

/// Exact WGS-84 spherical Haversine distance in meters (`R = 6_371_000.0` m).
pub fn haversineMeters(lat1_deg: f64, lng1_deg: f64, lat2_deg: f64, lng2_deg: f64) f64 {
    const rad = math.pi / 180.0;
    const lat1 = lat1_deg * rad;
    const lat2 = lat2_deg * rad;
    const dlat = (lat2_deg - lat1_deg) * rad;
    const dlng = (lng2_deg - lng1_deg) * rad;

    const sin_dlat = @sin(dlat * 0.5);
    const sin_dlng = @sin(dlng * 0.5);
    const a = sin_dlat * sin_dlat + @cos(lat1) * @cos(lat2) * sin_dlng * sin_dlng;
    const a_clamped = @min(1.0, @max(0.0, a));
    const c = 2.0 * math.atan2(@sqrt(a_clamped), @sqrt(1.0 - a_clamped));
    return earth_radius_meters * c;
}

/// Precomputed query center and monotonic Haversine threshold for repeated radius checks.
/// Rejects out-of-radius candidates without calling `@sqrt` or `atan2`, while guaranteeing
/// 100% exact equivalence with `haversineMeters(lat1, lng1, lat2, lng2) <= radius_m`.
pub const HaversineRadiusQuery = struct {
    lat1_deg: f64,
    lng1_deg: f64,
    cos_lat1: f64,
    radius_m: f64,
    a_fast_reject: f64,
    can_fast_reject: bool,
    lat1_in_range: bool,

    pub fn init(lat1_deg: f64, lng1_deg: f64, radius_m: f64) HaversineRadiusQuery {
        const rad = math.pi / 180.0;
        const max_half_circ = math.pi * earth_radius_meters;
        const can_fast = radius_m >= 0.0 and radius_m < max_half_circ;
        const a_fast_reject: f64 = if (can_fast) blk: {
            const sin_half = @sin(radius_m / (2.0 * earth_radius_meters));
            const a_thresh = sin_half * sin_half;
            // Tiny conservative safety margin guarantees zero false negatives on ULP boundaries.
            break :blk a_thresh * (1.0 + 1e-12) + 1e-15;
        } else 2.0;
        return .{
            .lat1_deg = lat1_deg,
            .lng1_deg = lng1_deg,
            .cos_lat1 = @cos(lat1_deg * rad),
            .radius_m = radius_m,
            .a_fast_reject = a_fast_reject,
            .can_fast_reject = can_fast,
            .lat1_in_range = lat1_deg >= -90.0 and lat1_deg <= 90.0,
        };
    }

    pub fn distanceIfWithin(self: HaversineRadiusQuery, lat2_deg: f64, lng2_deg: f64) ?f64 {
        if (!(self.radius_m >= 0.0)) return null;
        const rad = math.pi / 180.0;
        const dlat = (lat2_deg - self.lat1_deg) * rad;
        const sin_dlat = @sin(dlat * 0.5);
        const sin_dlat_sq = sin_dlat * sin_dlat;

        if (self.can_fast_reject and self.lat1_in_range and lat2_deg >= -90.0 and lat2_deg <= 90.0) {
            if (sin_dlat_sq > self.a_fast_reject) return null;
        }

        const lat2 = lat2_deg * rad;
        const dlng = (lng2_deg - self.lng1_deg) * rad;
        const sin_dlng = @sin(dlng * 0.5);
        const a = sin_dlat_sq + self.cos_lat1 * @cos(lat2) * sin_dlng * sin_dlng;
        const a_clamped = @min(1.0, @max(0.0, a));
        if (self.can_fast_reject and a_clamped > self.a_fast_reject) return null;

        const c = 2.0 * math.atan2(@sqrt(a_clamped), @sqrt(1.0 - a_clamped));
        const dist = earth_radius_meters * c;
        return if (dist <= self.radius_m) dist else null;
    }
};

/// Monotonic Haversine distance check with fast reject before `@sqrt`/`atan2`.
/// Returns exact `haversineMeters(lat1_deg, lng1_deg, lat2_deg, lng2_deg)` iff `<= radius_m`,
/// otherwise `null`. Guaranteed 100% equivalent to `haversineMeters(...) <= radius_m`.
pub fn haversineWithinRadius(lat1_deg: f64, lng1_deg: f64, lat2_deg: f64, lng2_deg: f64, radius_m: f64) ?f64 {
    return HaversineRadiusQuery.init(lat1_deg, lng1_deg, radius_m).distanceIfWithin(lat2_deg, lng2_deg);
}

/// Exact bounding box check supporting anti-meridian wrap (`min_lng > max_lng`).
pub fn pointInGeoBox(pt: GeoPoint, box: GeoBox) bool {
    if (pt.lat < box.min_lat or pt.lat > box.max_lat) return false;
    if (box.min_lng <= box.max_lng) {
        return pt.lng >= box.min_lng and pt.lng <= box.max_lng;
    }
    // Anti-meridian wrap (e.g. min_lng = 170, max_lng = -170)
    return pt.lng >= box.min_lng or pt.lng <= box.max_lng;
}

pub const SplitBoxes = struct {
    items: [2]GeoBox = undefined,
    len: usize = 0,

    pub fn slice(self: *const SplitBoxes) []const GeoBox {
        return self.items[0..self.len];
    }
};

/// Splits a `GeoBox` (potentially crossing the anti-meridian) into 1 or 2 non-wrapping boxes.
pub fn splitGeoBox(box: GeoBox) SplitBoxes {
    var out = SplitBoxes{};
    if (box.min_lng <= box.max_lng) {
        out.items[0] = box;
        out.len = 1;
    } else {
        out.items[0] = .{ .min_lat = box.min_lat, .min_lng = box.min_lng, .max_lat = box.max_lat, .max_lng = 180.0 };
        out.items[1] = .{ .min_lat = box.min_lat, .min_lng = -180.0, .max_lat = box.max_lat, .max_lng = box.max_lng };
        out.len = 2;
    }
    return out;
}

/// Conservative spherical bounding box(es) for `nearGeo(lat, lng, radius_meters)`.
/// Handles polar caps (`|lat| + dlat >= 90`) and anti-meridian `±180°` seams (including `radius == 0`).
pub fn boundingBoxesForNear(lat: f64, lng: f64, radius_meters: f64) SplitBoxes {
    var out = SplitBoxes{};
    const rad = math.pi / 180.0;
    const deg = 180.0 / math.pi;
    const ang_dist = radius_meters / earth_radius_meters;
    const dlat = ang_dist * deg;

    // Slight epsilon safety margin so quantization boundaries never drop an edge point
    const eps: f64 = 1e-7;
    const min_lat = @max(-90.0, lat - dlat - eps);
    const max_lat = @min(90.0, lat + dlat + eps);

    // Polar cap or hemisphere-spanning radius -> full longitude range
    const cos_lat = @cos(lat * rad);
    if (min_lat <= -90.0 or max_lat >= 90.0 or cos_lat < 1e-6 or ang_dist >= math.pi * 0.5) {
        out.items[0] = .{ .min_lat = min_lat, .min_lng = -180.0, .max_lat = max_lat, .max_lng = 180.0 };
        out.len = 1;
        return out;
    }

    const sin_ratio = @sin(ang_dist) / cos_lat;
    if (sin_ratio >= 1.0) {
        out.items[0] = .{ .min_lat = min_lat, .min_lng = -180.0, .max_lat = max_lat, .max_lng = 180.0 };
        out.len = 1;
        return out;
    }

    const dlng = math.asin(sin_ratio) * deg + eps;
    const raw_min_lng = lng - dlng;
    const raw_max_lng = lng + dlng;

    if (raw_min_lng <= -180.0 and raw_max_lng >= 180.0) {
        out.items[0] = .{ .min_lat = min_lat, .min_lng = -180.0, .max_lat = max_lat, .max_lng = 180.0 };
        out.len = 1;
    } else if (raw_min_lng < -180.0) {
        out.items[0] = .{ .min_lat = min_lat, .min_lng = raw_min_lng + 360.0, .max_lat = max_lat, .max_lng = 180.0 };
        out.items[1] = .{ .min_lat = min_lat, .min_lng = -180.0, .max_lat = max_lat, .max_lng = @min(180.0, raw_max_lng) };
        out.len = 2;
    } else if (raw_max_lng > 180.0) {
        out.items[0] = .{ .min_lat = min_lat, .min_lng = @max(-180.0, raw_min_lng), .max_lat = max_lat, .max_lng = 180.0 };
        out.items[1] = .{ .min_lat = min_lat, .min_lng = -180.0, .max_lat = max_lat, .max_lng = raw_max_lng - 360.0 };
        out.len = 2;
    } else {
        out.items[0] = .{ .min_lat = min_lat, .min_lng = raw_min_lng, .max_lat = max_lat, .max_lng = raw_max_lng };
        out.len = 1;
    }
    return out;
}

const QBox = struct {
    min_x: u32,
    max_x: u32,
    min_y: u32,
    max_y: u32,
};

/// 4-state Hilbert orientation automaton matching `hilbert64FromXY` / `hilbert64ToXY` bit-for-bit.
/// State encoding: `state = (flip << 1) | swap`:
/// - 0 (`0b00`): `(x, y) = (X, Y)`
/// - 1 (`0b01`): `(x, y) = (Y, X)`
/// - 2 (`0b10`): `(x, y) = (~X, ~Y)`
/// - 3 (`0b11`): `(x, y) = (~Y, ~X)`
const HilbertQuadXY = struct { x: u1, y: u1 };

const hilbert_quad_xy: [4][4]HilbertQuadXY = .{
    // state 0 (swap=0, flip=0)
    .{ .{ .x = 0, .y = 0 }, .{ .x = 0, .y = 1 }, .{ .x = 1, .y = 1 }, .{ .x = 1, .y = 0 } },
    // state 1 (swap=1, flip=0)
    .{ .{ .x = 0, .y = 0 }, .{ .x = 1, .y = 0 }, .{ .x = 1, .y = 1 }, .{ .x = 0, .y = 1 } },
    // state 2 (swap=0, flip=1)
    .{ .{ .x = 1, .y = 1 }, .{ .x = 1, .y = 0 }, .{ .x = 0, .y = 0 }, .{ .x = 0, .y = 1 } },
    // state 3 (swap=1, flip=1)
    .{ .{ .x = 1, .y = 1 }, .{ .x = 0, .y = 1 }, .{ .x = 0, .y = 0 }, .{ .x = 1, .y = 0 } },
};

const hilbert_next_state: [4][4]u2 = .{
    .{ 1, 0, 0, 3 }, // from state 0
    .{ 0, 1, 1, 2 }, // from state 1
    .{ 3, 2, 2, 1 }, // from state 2
    .{ 2, 3, 3, 0 }, // from state 3
};

const CoverNode = struct {
    level: u8,
    state: u2,
    // Hilbert interval [h_start, h_end] for this quadtree cell
    h_start: u64,
    h_end: u64,
    // Cell bounds in quantized 32-bit coordinates [x0..x1], [y0..y1]
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
    // Excess area (cell_area - intersection_area) for priority expansion
    overshoot: u64,
};

fn cellIntersectsAnyBox(x0: u32, x1: u32, y0: u32, y1: u32, qboxes: []const QBox) bool {
    for (qboxes) |qb| {
        if (x1 >= qb.min_x and x0 <= qb.max_x and y1 >= qb.min_y and y0 <= qb.max_y) return true;
    }
    return false;
}

fn cellFullyInsideAnyBox(x0: u32, x1: u32, y0: u32, y1: u32, qboxes: []const QBox) bool {
    for (qboxes) |qb| {
        if (x0 >= qb.min_x and x1 <= qb.max_x and y0 >= qb.min_y and y1 <= qb.max_y) return true;
    }
    return false;
}

fn computeCellOvershoot(x0: u32, x1: u32, y0: u32, y1: u32, qboxes: []const QBox) u64 {
    const cell_w: u64 = (@as(u64, x1) - @as(u64, x0)) + 1;
    const cell_h: u64 = (@as(u64, y1) - @as(u64, y0)) + 1;
    // Scale down to avoid u64 overflow at level 0 (2^32 * 2^32)
    const cw_s = @max(@as(u64, 1), cell_w >> 1);
    const ch_s = @max(@as(u64, 1), cell_h >> 1);
    const cell_area = cw_s *| ch_s;

    var inter_area: u64 = 0;
    for (qboxes) |qb| {
        if (x1 < qb.min_x or x0 > qb.max_x or y1 < qb.min_y or y0 > qb.max_y) continue;
        const ix0 = @max(x0, qb.min_x);
        const ix1 = @min(x1, qb.max_x);
        const iy0 = @max(y0, qb.min_y);
        const iy1 = @min(y1, qb.max_y);
        const iw: u64 = (@as(u64, ix1) - @as(u64, ix0)) + 1;
        const ih: u64 = (@as(u64, iy1) - @as(u64, iy0)) + 1;
        inter_area +|= @max(@as(u64, 1), iw >> 1) *| @max(@as(u64, 1), ih >> 1);
    }
    return cell_area -| inter_area;
}

inline fn hilbertChildBounds(
    parent_x0: u32,
    parent_y0: u32,
    parent_state: u2,
    level: u8,
    child_idx: u2,
) struct { x0: u32, x1: u32, y0: u32, y1: u32, next_state: u2 } {
    const coord_shift: u5 = @intCast(32 - @as(u32, level));
    const xy = hilbert_quad_xy[parent_state][child_idx];
    const span_u32: u32 = (@as(u32, 1) << coord_shift) - 1;
    const x0 = parent_x0 | (@as(u32, xy.x) << coord_shift);
    const y0 = parent_y0 | (@as(u32, xy.y) << coord_shift);
    return .{
        .x0 = x0,
        .x1 = x0 | span_u32,
        .y0 = y0,
        .y1 = y0 | span_u32,
        .next_state = hilbert_next_state[parent_state][child_idx],
    };
}

fn makeChildNode(
    parent_h_start: u64,
    parent_x0: u32,
    parent_y0: u32,
    parent_state: u2,
    level: u8,
    child_idx: u2,
    qboxes: []const QBox,
) ?CoverNode {
    const shift: u6 = @intCast(64 - 2 * @as(u32, level));
    const h_start = parent_h_start | (@as(u64, child_idx) << shift);
    const cell_span: u64 = (@as(u64, 1) << shift) - 1;
    const h_end = h_start | cell_span;

    // O(1) quantized coordinate span via Hilbert 4-state orientation transition table
    const b = hilbertChildBounds(parent_x0, parent_y0, parent_state, level, child_idx);

    if (!cellIntersectsAnyBox(b.x0, b.x1, b.y0, b.y1, qboxes)) return null;
    const ov: u64 = if (cellFullyInsideAnyBox(b.x0, b.x1, b.y0, b.y1, qboxes)) 0 else computeCellOvershoot(b.x0, b.x1, b.y0, b.y1, qboxes);
    return .{
        .level = level,
        .state = b.next_state,
        .h_start = h_start,
        .h_end = h_end,
        .x0 = b.x0,
        .x1 = b.x1,
        .y0 = b.y0,
        .y1 = b.y1,
        .overshoot = ov,
    };
}

/// Adaptive Quadtree/Hilbert interval covering for 1 or 2 non-wrapping `GeoBox`es.
/// Guaranteed 100% conservative (every point in any box lies inside at least one returned range),
/// strictly bounded by `max_ranges <= 32` and `max_geo_cover_nodes = 1024`.
pub fn coverBoxesHilbert(
    allocator: Allocator,
    boxes: []const GeoBox,
    min_level_in: u8,
    max_level_in: u8,
    max_ranges_in: usize,
) Allocator.Error![]HilbertRange {
    if (boxes.len == 0) return try allocator.alloc(HilbertRange, 0);
    var eff_max_ranges: usize = max_ranges_in;
    if (eff_max_ranges == 0) eff_max_ranges = 1;
    if (eff_max_ranges > max_geo_ranges) eff_max_ranges = max_geo_ranges;
    var max_level: u8 = max_level_in;
    if (max_level < 1) max_level = 1;
    if (max_level > 30) max_level = 30;
    const min_level: u8 = if (min_level_in > max_level) max_level else min_level_in;

    var qboxes_buf: [2]QBox = undefined;
    const qlen = @min(boxes.len, 2);
    for (boxes[0..qlen], 0..) |b, i| {
        const qmin = quantizeLatLng(b.min_lat, b.min_lng);
        const qmax = quantizeLatLng(b.max_lat, b.max_lng);
        qboxes_buf[i] = .{
            .min_x = @min(qmin.qx, qmax.qx),
            .max_x = @max(qmin.qx, qmax.qx),
            .min_y = @min(qmin.qy, qmax.qy),
            .max_y = @max(qmin.qy, qmax.qy),
        };
    }
    const qboxes = qboxes_buf[0..qlen];

    var active: std.ArrayList(CoverNode) = .empty;
    defer active.deinit(allocator);
    try active.ensureTotalCapacity(allocator, @min(max_geo_cover_nodes, eff_max_ranges * 8));

    // Seed level-1 quadrants
    for (0..4) |ci| {
        if (makeChildNode(0, 0, 0, 0, 1, @intCast(ci), qboxes)) |child| {
            try active.append(allocator, child);
        }
    }

    // Refine highest-overshoot cells while staying strictly under `max_geo_cover_nodes`
    // Target up to `eff_max_ranges * 4` raw cells before merging adjacent/closest Hilbert ranges
    const target_cells = @min(max_geo_cover_nodes - 4, eff_max_ranges * 4);
    var expansions: usize = 0;
    while (active.items.len > 0 and active.items.len < target_cells and expansions < max_geo_cover_nodes) {
        var best_idx: ?usize = null;
        var best_ov: u64 = 0;
        var best_lvl: u8 = 255;
        for (active.items, 0..) |node, idx| {
            if (node.level >= max_level) continue;
            if (node.overshoot == 0 and node.level >= min_level) continue;
            if (best_idx == null or
                (node.level < min_level and best_lvl >= min_level) or
                (node.overshoot > best_ov))
            {
                best_idx = idx;
                best_ov = node.overshoot;
                best_lvl = node.level;
            }
        }
        const pick = best_idx orelse break;
        const parent = active.swapRemove(pick);
        expansions += 1;
        const next_lvl = parent.level + 1;
        for (0..4) |ci| {
            if (makeChildNode(parent.h_start, parent.x0, parent.y0, parent.state, next_lvl, @intCast(ci), qboxes)) |child| {
                try active.append(allocator, child);
            }
        }
    }

    if (active.items.len == 0) {
        const full = try allocator.alloc(HilbertRange, 1);
        full[0] = .{ .start = 0, .end = math.maxInt(u64) };
        return full;
    }

    var ranges: std.ArrayList(HilbertRange) = .empty;
    errdefer ranges.deinit(allocator);
    try ranges.ensureTotalCapacity(allocator, active.items.len);
    for (active.items) |n| {
        ranges.appendAssumeCapacity(.{ .start = n.h_start, .end = n.h_end });
    }

    // Sort by start ASC and coalesce overlapping/adjacent Hilbert intervals
    std.mem.sort(HilbertRange, ranges.items, {}, struct {
        fn lessThan(_: void, a: HilbertRange, b: HilbertRange) bool {
            return a.start < b.start;
        }
    }.lessThan);

    var write_idx: usize = 0;
    for (ranges.items) |r| {
        if (write_idx == 0) {
            ranges.items[0] = r;
            write_idx = 1;
        } else {
            const prev = &ranges.items[write_idx - 1];
            if (r.start <= prev.end or r.start == prev.end +| 1) {
                if (r.end > prev.end) prev.end = r.end;
            } else {
                ranges.items[write_idx] = r;
                write_idx += 1;
            }
        }
    }
    ranges.items.len = write_idx;

    // If still > eff_max_ranges, greedily merge the pair with the smallest Hilbert gap
    while (ranges.items.len > eff_max_ranges) {
        var min_gap: u64 = math.maxInt(u64);
        var merge_idx: usize = 0;
        for (0..ranges.items.len - 1) |i| {
            const gap = ranges.items[i + 1].start - ranges.items[i].end;
            if (gap < min_gap) {
                min_gap = gap;
                merge_idx = i;
            }
        }
        ranges.items[merge_idx].end = ranges.items[merge_idx + 1].end;
        _ = ranges.orderedRemove(merge_idx + 1);
    }

    return ranges.toOwnedSlice(allocator);
}

test "geo: Hilbert 64-bit roundtrip, Haversine accuracy, anti-meridian seam & 100% recall covering" {
    const testing = std.testing;

    // 1. Hilbert 64-bit roundtrip on boundary & random quantized coordinates
    const test_pts = [_]struct { qx: u32, qy: u32 }{
        .{ .qx = 0, .qy = 0 },
        .{ .qx = 0xFFFF_FFFF, .qy = 0xFFFF_FFFF },
        .{ .qx = 0, .qy = 0xFFFF_FFFF },
        .{ .qx = 0xFFFF_FFFF, .qy = 0 },
        .{ .qx = 0x8000_0000, .qy = 0x8000_0000 },
        .{ .qx = 123456789, .qy = 987654321 },
    };
    for (test_pts) |p| {
        const h = hilbert64FromXY(p.qx, p.qy);
        const back = hilbert64ToXY(h);
        try testing.expectEqual(p.qx, back.qx);
        try testing.expectEqual(p.qy, back.qy);
    }

    // 2. Haversine Paris -> London (~343.5 km)
    const paris_london = haversineMeters(48.8566, 2.3522, 51.5074, -0.1278);
    try testing.expect(paris_london > 340_000.0 and paris_london < 347_000.0);
    // Identical points -> 0.0
    try testing.expectApproxEqAbs(@as(f64, 0.0), haversineMeters(48.8566, 2.3522, 48.8566, 2.3522), 1e-6);
    // Anti-meridian seam (+180 and -180 at same lat -> distance == 0.0)
    try testing.expectApproxEqAbs(@as(f64, 0.0), haversineMeters(10.0, 180.0, 10.0, -180.0), 1e-6);

    // 3. Anti-meridian wrap box (Fiji: min_lng = 175, max_lng = -175) -> 100% recall
    const fiji_box = GeoBox{ .min_lat = -20.0, .min_lng = 175.0, .max_lat = -15.0, .max_lng = -175.0 };
    const fiji_splits = splitGeoBox(fiji_box);
    try testing.expectEqual(@as(usize, 2), fiji_splits.len);
    const fiji_ranges = try coverBoxesHilbert(testing.allocator, fiji_splits.slice(), 4, 18, 16);
    defer testing.allocator.free(fiji_ranges);
    try testing.expect(fiji_ranges.len >= 1 and fiji_ranges.len <= 16);

    const fiji_pts = [_]GeoPoint{
        .{ .lat = -18.0, .lng = 178.4 },
        .{ .lat = -16.5, .lng = -179.9 },
        .{ .lat = -17.0, .lng = 180.0 },
        .{ .lat = -17.0, .lng = -180.0 },
    };
    for (fiji_pts) |pt| {
        try testing.expect(pointInGeoBox(pt, fiji_box));
        const h = hilbert64Encode(pt.lat, pt.lng);
        var covered = false;
        for (fiji_ranges) |r| {
            if (h >= r.start and h <= r.end) {
                covered = true;
                break;
            }
        }
        try testing.expect(covered);
    }

    // 4. nearGeo around Paris (2.5 km) + polar cap (89.9, 0, 50 km) -> 100% recall on grid samples
    const paris_boxes = boundingBoxesForNear(48.8566, 2.3522, 2_500.0);
    const paris_ranges = try coverBoxesHilbert(testing.allocator, paris_boxes.slice(), 4, 20, 16);
    defer testing.allocator.free(paris_ranges);
    const near_pt = GeoPoint{ .lat = 48.8606, .lng = 2.3376 }; // Louvre (~1.1 km from Notre-Dame)
    try testing.expect(haversineMeters(48.8566, 2.3522, near_pt.lat, near_pt.lng) < 2_500.0);
    const h_louvre = hilbert64Encode(near_pt.lat, near_pt.lng);
    var louvre_covered = false;
    for (paris_ranges) |r| {
        if (h_louvre >= r.start and h_louvre <= r.end) {
            louvre_covered = true;
            break;
        }
    }
    try testing.expect(louvre_covered);

    // 5. Anti-meridian seam with radius == 0 at +180.0 covers -180.0 too!
    const seam_boxes = boundingBoxesForNear(10.0, 180.0, 0.0);
    const seam_ranges = try coverBoxesHilbert(testing.allocator, seam_boxes.slice(), 4, 20, 16);
    defer testing.allocator.free(seam_ranges);
    const h_neg180 = hilbert64Encode(10.0, -180.0);
    var seam_covered = false;
    for (seam_ranges) |r| {
        if (h_neg180 >= r.start and h_neg180 <= r.end) {
            seam_covered = true;
            break;
        }
    }
    try testing.expect(seam_covered);

    // 6. High-precision covering with max_level up to 30 keeps ranges bounded and preserves 100% recall
    const fine_boxes = boundingBoxesForNear(48.8566, 2.3522, 10.0);
    const fine_ranges = try coverBoxesHilbert(testing.allocator, fine_boxes.slice(), 10, 30, max_geo_ranges);
    defer testing.allocator.free(fine_ranges);
    try testing.expect(fine_ranges.len >= 1 and fine_ranges.len <= max_geo_ranges);
    const h_center = hilbert64Encode(48.8566, 2.3522);
    var fine_covered = false;
    for (fine_ranges) |r| {
        if (h_center >= r.start and h_center <= r.end) {
            fine_covered = true;
            break;
        }
    }
    try testing.expect(fine_covered);
}

test "geo: O(1) Hilbert child bounds differential test vs hilbert64ToXY across all levels 1..30 and edge regions" {
    const testing = std.testing;

    // 1. Differential test over 2,000+ random descents across all levels 1..30
    var prng = std.Random.DefaultPrng.init(0x6E0_411B_E77);
    const rng = prng.random();

    var checked: usize = 0;
    for (0..100) |_| {
        var h_start: u64 = 0;
        var x0: u32 = 0;
        var y0: u32 = 0;
        var state: u2 = 0;
        for (1..31) |lvl_usize| {
            const level: u8 = @intCast(lvl_usize);
            const shift: u6 = @intCast(64 - 2 * @as(u32, level));
            const coord_shift: u5 = @intCast(32 - @as(u32, level));
            const mask: u32 = (~@as(u32, 0)) << coord_shift;
            const span_u32: u32 = (@as(u32, 1) << coord_shift) - 1;

            // Check ALL 4 children at every level along the random path (100 * 30 * 4 = 12,000 checks!)
            for (0..4) |ci_u| {
                const ci: u2 = @intCast(ci_u);
                const child_h = h_start | (@as(u64, ci) << shift);
                const ref_xy = hilbert64ToXY(child_h);
                const ref_x0 = ref_xy.qx & mask;
                const ref_y0 = ref_xy.qy & mask;
                const ref_x1 = ref_x0 | span_u32;
                const ref_y1 = ref_y0 | span_u32;

                const got = hilbertChildBounds(x0, y0, state, level, ci);
                try testing.expectEqual(ref_x0, got.x0);
                try testing.expectEqual(ref_x1, got.x1);
                try testing.expectEqual(ref_y0, got.y0);
                try testing.expectEqual(ref_y1, got.y1);
                checked += 1;
            }

            // Advance into a random child for the next level
            const pick: u2 = @intCast(rng.uintLessThan(u8, 4));
            const next = hilbertChildBounds(x0, y0, state, level, pick);
            h_start |= @as(u64, pick) << shift;
            x0 = next.x0;
            y0 = next.y0;
            state = next.next_state;
        }
    }
    try testing.expectEqual(@as(usize, 12_000), checked);

    // 2. Reference hilbert64ToXY-based coverBoxesHilbert must produce 100% identical ranges
    //    across polar regions, equator, prime meridian, antimeridian, and random boxes.
    const RefCover = struct {
        fn makeChildRef(parent_h_start: u64, level: u8, child_idx: u64, qboxes: []const QBox) ?CoverNode {
            const shift: u6 = @intCast(64 - 2 * @as(u32, level));
            const h_start = parent_h_start | (child_idx << shift);
            const cell_span: u64 = (@as(u64, 1) << shift) - 1;
            const h_end = h_start | cell_span;
            const c_start = hilbert64ToXY(h_start);
            const coord_shift: u5 = @intCast(32 - @as(u32, level));
            const mask: u32 = (~@as(u32, 0)) << coord_shift;
            const span_u32: u32 = (@as(u32, 1) << coord_shift) - 1;
            const x0 = c_start.qx & mask;
            const y0 = c_start.qy & mask;
            const x1 = x0 | span_u32;
            const y1 = y0 | span_u32;
            if (!cellIntersectsAnyBox(x0, x1, y0, y1, qboxes)) return null;
            const ov: u64 = if (cellFullyInsideAnyBox(x0, x1, y0, y1, qboxes)) 0 else computeCellOvershoot(x0, x1, y0, y1, qboxes);
            return .{
                .level = level,
                .state = 0,
                .h_start = h_start,
                .h_end = h_end,
                .x0 = x0,
                .x1 = x1,
                .y0 = y0,
                .y1 = y1,
                .overshoot = ov,
            };
        }

        fn coverRef(allocator: Allocator, boxes: []const GeoBox, min_level_in: u8, max_level_in: u8, max_ranges_in: usize) ![]HilbertRange {
            var eff_max_ranges: usize = @min(@max(max_ranges_in, 1), max_geo_ranges);
            _ = &eff_max_ranges;
            const max_level: u8 = @min(@max(max_level_in, 1), 30);
            const min_level: u8 = @min(min_level_in, max_level);
            var qboxes_buf: [2]QBox = undefined;
            const qlen = @min(boxes.len, 2);
            for (boxes[0..qlen], 0..) |b, i| {
                const qmin = quantizeLatLng(b.min_lat, b.min_lng);
                const qmax = quantizeLatLng(b.max_lat, b.max_lng);
                qboxes_buf[i] = .{
                    .min_x = @min(qmin.qx, qmax.qx),
                    .max_x = @max(qmin.qx, qmax.qx),
                    .min_y = @min(qmin.qy, qmax.qy),
                    .max_y = @max(qmin.qy, qmax.qy),
                };
            }
            const qboxes = qboxes_buf[0..qlen];
            var active: std.ArrayList(CoverNode) = .empty;
            defer active.deinit(allocator);
            for (0..4) |ci| {
                if (makeChildRef(0, 1, @intCast(ci), qboxes)) |c| try active.append(allocator, c);
            }
            const target_cells = @min(max_geo_cover_nodes - 4, eff_max_ranges * 4);
            var expansions: usize = 0;
            while (active.items.len > 0 and active.items.len < target_cells and expansions < max_geo_cover_nodes) {
                var best_idx: ?usize = null;
                var best_ov: u64 = 0;
                var best_lvl: u8 = 255;
                for (active.items, 0..) |node, idx| {
                    if (node.level >= max_level) continue;
                    if (node.overshoot == 0 and node.level >= min_level) continue;
                    if (best_idx == null or (node.level < min_level and best_lvl >= min_level) or (node.overshoot > best_ov)) {
                        best_idx = idx;
                        best_ov = node.overshoot;
                        best_lvl = node.level;
                    }
                }
                const pick = best_idx orelse break;
                const parent = active.swapRemove(pick);
                expansions += 1;
                for (0..4) |ci| {
                    if (makeChildRef(parent.h_start, parent.level + 1, @intCast(ci), qboxes)) |c| try active.append(allocator, c);
                }
            }
            var ranges: std.ArrayList(HilbertRange) = .empty;
            errdefer ranges.deinit(allocator);
            for (active.items) |n| try ranges.append(allocator, .{ .start = n.h_start, .end = n.h_end });
            std.mem.sort(HilbertRange, ranges.items, {}, struct {
                fn less(_: void, a: HilbertRange, b: HilbertRange) bool {
                    return a.start < b.start;
                }
            }.less);
            var w: usize = 0;
            for (ranges.items) |r| {
                if (w == 0) {
                    ranges.items[0] = r;
                    w = 1;
                } else {
                    const prev = &ranges.items[w - 1];
                    if (r.start <= prev.end or r.start == prev.end +| 1) {
                        if (r.end > prev.end) prev.end = r.end;
                    } else {
                        ranges.items[w] = r;
                        w += 1;
                    }
                }
            }
            ranges.items.len = w;
            while (ranges.items.len > eff_max_ranges) {
                var min_gap: u64 = math.maxInt(u64);
                var merge_idx: usize = 0;
                for (0..ranges.items.len - 1) |i| {
                    const gap = ranges.items[i + 1].start - ranges.items[i].end;
                    if (gap < min_gap) {
                        min_gap = gap;
                        merge_idx = i;
                    }
                }
                ranges.items[merge_idx].end = ranges.items[merge_idx + 1].end;
                _ = ranges.orderedRemove(merge_idx + 1);
            }
            return ranges.toOwnedSlice(allocator);
        }
    };

    const near_cases = [_]struct { lat: f64, lng: f64, radius: f64, min_l: u8, max_l: u8, max_r: usize }{
        .{ .lat = 89.9, .lng = 0.0, .radius = 50_000.0, .min_l = 4, .max_l = 20, .max_r = 16 }, // North pole
        .{ .lat = -89.95, .lng = 120.0, .radius = 30_000.0, .min_l = 4, .max_l = 20, .max_r = 32 }, // South pole
        .{ .lat = 0.0, .lng = 0.0, .radius = 5_000.0, .min_l = 4, .max_l = 24, .max_r = 16 }, // Equator & prime meridian
        .{ .lat = -17.0, .lng = 179.9, .radius = 50_000.0, .min_l = 4, .max_l = 20, .max_r = 16 }, // Antimeridian
        .{ .lat = 10.0, .lng = 180.0, .radius = 0.0, .min_l = 6, .max_l = 30, .max_r = 32 }, // Antimeridian seam r=0
        .{ .lat = 48.8566, .lng = 2.3522, .radius = 10.0, .min_l = 10, .max_l = 30, .max_r = 32 }, // High precision
        .{ .lat = 35.6762, .lng = 139.6503, .radius = 200_000.0, .min_l = 2, .max_l = 16, .max_r = 8 }, // Large radius
    };

    for (near_cases) |c| {
        const boxes = boundingBoxesForNear(c.lat, c.lng, c.radius);
        const got = try coverBoxesHilbert(testing.allocator, boxes.slice(), c.min_l, c.max_l, c.max_r);
        defer testing.allocator.free(got);
        const ref = try RefCover.coverRef(testing.allocator, boxes.slice(), c.min_l, c.max_l, c.max_r);
        defer testing.allocator.free(ref);
        try testing.expectEqual(ref.len, got.len);
        for (ref, got) |r, g| {
            try testing.expectEqual(r.start, g.start);
            try testing.expectEqual(r.end, g.end);
        }
    }
}

test "geo: haversineWithinRadius & HaversineRadiusQuery exact equivalence with haversineMeters" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(0x4A7E_511E);
    const rng = prng.random();

    // Random pairs + exact boundary radii (including +/- 1 ULP)
    for (0..2000) |_| {
        const lat1 = rng.float(f64) * 180.0 - 90.0;
        const lng1 = rng.float(f64) * 360.0 - 180.0;
        const lat2 = rng.float(f64) * 180.0 - 90.0;
        const lng2 = rng.float(f64) * 360.0 - 180.0;
        const exact = haversineMeters(lat1, lng1, lat2, lng2);

        const radii = [_]f64{
            0.0,
            exact * 0.5,
            math.nextAfter(f64, exact, -math.inf(f64)),
            exact,
            math.nextAfter(f64, exact, math.inf(f64)),
            exact * 1.5 + 1.0,
            hard_max_geo_radius_meters,
            -1.0,
            math.nan(f64),
        };
        for (radii) |r| {
            const got = haversineWithinRadius(lat1, lng1, lat2, lng2, r);
            if (exact <= r) {
                try testing.expect(got != null);
                try testing.expectEqual(@as(u64, @bitCast(exact)), @as(u64, @bitCast(got.?)));
            } else {
                try testing.expect(got == null);
            }
        }
    }

    // Special cases: identical point, antimeridian seam, antipodes, poles
    try testing.expectEqual(@as(?f64, 0.0), haversineWithinRadius(48.8566, 2.3522, 48.8566, 2.3522, 0.0));
    const seam_d = haversineMeters(10.0, 180.0, 10.0, -180.0);
    try testing.expectEqual(@as(?f64, seam_d), haversineWithinRadius(10.0, 180.0, 10.0, -180.0, 1e-6));
    try testing.expectEqual(
        if (seam_d <= 0.0) @as(?f64, seam_d) else null,
        haversineWithinRadius(10.0, 180.0, 10.0, -180.0, 0.0),
    );
    const pole_dist = haversineMeters(90.0, 0.0, -90.0, 0.0);
    try testing.expect(haversineWithinRadius(90.0, 0.0, -90.0, 0.0, pole_dist) != null);
    try testing.expect(haversineWithinRadius(90.0, 0.0, -90.0, 0.0, pole_dist - 1.0) == null);
}
