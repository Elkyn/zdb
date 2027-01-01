const std = @import("std");
const math = std.math;
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const Path = model.Path;
const Value = model.Value;
const ValueTag = model.ValueTag;
const Field = model.Field;
const RecordEnvelope = model.RecordEnvelope;
const MutationReceipt = model.MutationReceipt;
const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const ErrorCode = model.ErrorCode;
const SortDirection = model.SortDirection;

pub const KeyFamily = enum(u8) {
    record = 0x01,
    index = 0x02,
    change_journal = 0x03,
    receipt = 0x04,
    meta = 0x05,
};

pub const max_value_depth: usize = 64;

pub const StorageCodecError = error{
    AbsentNotEncodable,
    InvalidEncoding,
    UnexpectedEof,
    InvalidPath,
    InvalidUtf8,
    MaxDepthExceeded,
    OutOfMemory,
};

/// Escapes `0x00` as `0x00, 0xFF` without appending a terminator (for prefix bounds).
pub fn encodeBytesNoTerm(buf: *std.ArrayList(u8), allocator: Allocator, bytes: []const u8) Allocator.Error!void {
    try buf.ensureUnusedCapacity(allocator, bytes.len);
    var rest = bytes;
    if (std.mem.findScalar(u8, rest, 0x00)) |first_zero| {
        if (first_zero > 0) {
            buf.appendSliceAssumeCapacity(rest[0..first_zero]);
        }
        try buf.appendSlice(allocator, &.{ 0x00, 0xFF });
        rest = rest[first_zero + 1 ..];
        while (std.mem.findScalar(u8, rest, 0x00)) |zero_idx| {
            if (zero_idx > 0) {
                try buf.appendSlice(allocator, rest[0..zero_idx]);
            }
            try buf.appendSlice(allocator, &.{ 0x00, 0xFF });
            rest = rest[zero_idx + 1 ..];
        }
        if (rest.len > 0) {
            try buf.appendSlice(allocator, rest);
        }
    } else if (rest.len > 0) {
        buf.appendSliceAssumeCapacity(rest);
    }
}

/// Escapes `0x00` as `0x00, 0xFF` and appends `0x00, 0x00` terminator.
pub fn encodeBytes(buf: *std.ArrayList(u8), allocator: Allocator, bytes: []const u8) Allocator.Error!void {
    try buf.ensureUnusedCapacity(allocator, bytes.len + 2);
    var rest = bytes;
    if (std.mem.findScalar(u8, rest, 0x00)) |first_zero| {
        if (first_zero > 0) {
            buf.appendSliceAssumeCapacity(rest[0..first_zero]);
        }
        try buf.appendSlice(allocator, &.{ 0x00, 0xFF });
        rest = rest[first_zero + 1 ..];
        while (std.mem.findScalar(u8, rest, 0x00)) |zero_idx| {
            if (zero_idx > 0) {
                try buf.appendSlice(allocator, rest[0..zero_idx]);
            }
            try buf.appendSlice(allocator, &.{ 0x00, 0xFF });
            rest = rest[zero_idx + 1 ..];
        }
        if (rest.len > 0) {
            try buf.appendSlice(allocator, rest);
        }
        try buf.appendSlice(allocator, &.{ 0x00, 0x00 });
    } else {
        if (rest.len > 0) {
            buf.appendSliceAssumeCapacity(rest);
        }
        buf.appendSliceAssumeCapacity(&.{ 0x00, 0x00 });
    }
}

pub fn decodeBytes(input: []const u8, pos: *usize, allocator: Allocator) StorageCodecError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    while (pos.* < input.len) {
        const b = input[pos.*];
        pos.* += 1;
        if (b == 0x00) {
            if (pos.* >= input.len) return error.UnexpectedEof;
            const next = input[pos.*];
            pos.* += 1;
            if (next == 0x00) {
                return out.toOwnedSlice(allocator);
            } else if (next == 0xFF) {
                try out.append(allocator, 0x00);
            } else {
                return error.InvalidEncoding;
            }
        } else {
            try out.append(allocator, b);
        }
    }
    return error.UnexpectedEof;
}

pub fn encodeU16Be(buf: *std.ArrayList(u8), allocator: Allocator, v: u16) Allocator.Error!void {
    var tmp: [2]u8 = undefined;
    std.mem.writeInt(u16, &tmp, v, .big);
    try buf.appendSlice(allocator, &tmp);
}

pub fn encodeU32Be(buf: *std.ArrayList(u8), allocator: Allocator, v: u32) Allocator.Error!void {
    var tmp: [4]u8 = undefined;
    std.mem.writeInt(u32, &tmp, v, .big);
    try buf.appendSlice(allocator, &tmp);
}

pub fn encodeU64Be(buf: *std.ArrayList(u8), allocator: Allocator, v: u64) Allocator.Error!void {
    var tmp: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp, v, .big);
    try buf.appendSlice(allocator, &tmp);
}

fn readU16Be(input: []const u8, pos: *usize) StorageCodecError!u16 {
    if (pos.* + 2 > input.len) return error.UnexpectedEof;
    const v = std.mem.readInt(u16, input[pos.*..][0..2], .big);
    pos.* += 2;
    return v;
}

fn readU32Be(input: []const u8, pos: *usize) StorageCodecError!u32 {
    if (pos.* + 4 > input.len) return error.UnexpectedEof;
    const v = std.mem.readInt(u32, input[pos.*..][0..4], .big);
    pos.* += 4;
    return v;
}

fn readU64Be(input: []const u8, pos: *usize) StorageCodecError!u64 {
    if (pos.* + 8 > input.len) return error.UnexpectedEof;
    const v = std.mem.readInt(u64, input[pos.*..][0..8], .big);
    pos.* += 8;
    return v;
}

// --- Key Builders ---

pub fn encodeRecordKey(allocator: Allocator, partition_id: []const u8, path: Path) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.ensureTotalCapacityPrecise(allocator, 1 + partition_id.len + 2 + path.bytes.len + 2);
    buf.appendAssumeCapacity(@backingInt(KeyFamily.record));
    try encodeBytes(&buf, allocator, partition_id);
    try encodeBytes(&buf, allocator, path.bytes);
    return buf.toOwnedSlice(allocator);
}

pub const KeyRange = struct {
    start: []u8,
    end: []u8,

    pub fn deinit(self: KeyRange, allocator: Allocator) void {
        allocator.free(self.start);
        allocator.free(self.end);
    }
};

pub const max_decode_elements: u32 = 16_777_216;

fn checkDecodeCount(input: []const u8, pos: usize, count: u32, min_bytes_per_elem: usize) StorageCodecError!void {
    if (count > max_decode_elements) return error.InvalidEncoding;
    const remaining = input.len - pos;
    const needed = @as(u64, count) * @as(u64, min_bytes_per_elem);
    if (needed > remaining) return error.UnexpectedEof;
}

/// Builds `[0x01 | enc_bytes(partition_id) | enc_bytes_no_term(prefix ++ "/"), ... ++ "\xFF"]`
/// for scanning records strictly under `prefix` (excluding `prefix` itself, including when `prefix` is `/`).
pub fn encodeRecordPrefixRange(allocator: Allocator, partition_id: []const u8, prefix: Path) Allocator.Error!KeyRange {
    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try start.append(allocator, @backingInt(KeyFamily.record));
    try encodeBytes(&start, allocator, partition_id);
    try encodeBytesNoTerm(&start, allocator, prefix.bytes);
    if (!prefix.isRoot()) {
        try start.append(allocator, '/');
    }

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try end.appendSlice(allocator, start.items);
    try end.append(allocator, 0xFF);

    if (prefix.isRoot()) {
        // Key for "/" ends with 0x00, 0x00; starting at 0x00, 0x01 excludes "/" while matching all children "/..."
        try start.appendSlice(allocator, &.{ 0x00, 0x01 });
    }

    const owned_start = try start.toOwnedSlice(allocator);
    errdefer allocator.free(owned_start);
    const owned_end = try end.toOwnedSlice(allocator);
    return .{
        .start = owned_start,
        .end = owned_end,
    };
}

pub const IndexKeyComponent = struct {
    value: Value,
    direction: SortDirection = .asc,
};

/// Encodes a `0x02` Geo index key:
/// `0x02 | enc_bytes(partition_id) | index_id (u32 BE) | [prefix_comps...] | 0x0A | hilbert_u64_be | enc_bytes(record_path)`
pub fn encodeGeoIndexKey(
    allocator: Allocator,
    partition_id: []const u8,
    index_id: u32,
    prefix_comps: []const IndexKeyComponent,
    hilbert_u64: u64,
    record_path: Path,
) StorageCodecError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(KeyFamily.index));
    try encodeBytes(&buf, allocator, partition_id);
    try encodeU32Be(&buf, allocator, index_id);
    for (prefix_comps) |comp| {
        try encodeKeyValueDirected(&buf, allocator, comp.value, comp.direction);
    }
    try buf.append(allocator, KeyValueTag.geo_cell);
    try encodeU64Be(&buf, allocator, hilbert_u64);
    try encodeBytes(&buf, allocator, record_path.bytes);
    return buf.toOwnedSlice(allocator);
}

pub fn encodeIndexKey(
    allocator: Allocator,
    partition_id: []const u8,
    index_id: u32,
    components: []const IndexKeyComponent,
    path: Path,
) StorageCodecError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(KeyFamily.index));
    try encodeBytes(&buf, allocator, partition_id);
    try encodeU32Be(&buf, allocator, index_id);
    for (components) |comp| {
        try encodeKeyValueDirected(&buf, allocator, comp.value, comp.direction);
    }
    try encodeBytes(&buf, allocator, path.bytes);
    return buf.toOwnedSlice(allocator);
}

pub fn encodeChangeJournalKey(
    allocator: Allocator,
    partition_id: []const u8,
    revision: u64,
    ordinal: u32,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.ensureTotalCapacityPrecise(allocator, 1 + partition_id.len + 2 + 8 + 4);
    buf.appendAssumeCapacity(@backingInt(KeyFamily.change_journal));
    try encodeBytes(&buf, allocator, partition_id);
    try encodeU64Be(&buf, allocator, revision);
    try encodeU32Be(&buf, allocator, ordinal);
    return buf.toOwnedSlice(allocator);
}

pub fn encodeReceiptKey(
    allocator: Allocator,
    partition_id: []const u8,
    client_id: []const u8,
    mutation_id: []const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.ensureTotalCapacityPrecise(allocator, 1 + partition_id.len + 2 + client_id.len + 2 + mutation_id.len + 2);
    buf.appendAssumeCapacity(@backingInt(KeyFamily.receipt));
    try encodeBytes(&buf, allocator, partition_id);
    try encodeBytes(&buf, allocator, client_id);
    try encodeBytes(&buf, allocator, mutation_id);
    return buf.toOwnedSlice(allocator);
}

pub fn encodeMetaKey(
    allocator: Allocator,
    partition_id: []const u8,
    meta_key: []const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.ensureTotalCapacityPrecise(allocator, 1 + partition_id.len + 2 + meta_key.len + 2);
    buf.appendAssumeCapacity(@backingInt(KeyFamily.meta));
    try encodeBytes(&buf, allocator, partition_id);
    try encodeBytes(&buf, allocator, meta_key);
    return buf.toOwnedSlice(allocator);
}

// --- Unified Order-Preserving Key Value Encoding ---

pub const KeyValueTag = struct {
    pub const @"null": u8 = 0x01;
    pub const boolean: u8 = 0x02;
    pub const number: u8 = 0x03;
    pub const timestamp: u8 = 0x04;
    pub const string: u8 = 0x05;
    pub const bytes: u8 = 0x06;
    pub const reference: u8 = 0x07;
    pub const array: u8 = 0x08;
    pub const object: u8 = 0x09;
    pub const geo_cell: u8 = 0x0A;
};

const NumSubTag = struct {
    pub const neg_inf: u8 = 0x00;
    pub const neg_finite: u8 = 0x01;
    pub const zero: u8 = 0x02;
    pub const pos_finite: u8 = 0x03;
    pub const pos_inf: u8 = 0x04;
    pub const nan: u8 = 0x05;
};

const exp_bias: i32 = 32768;

pub fn encodeKeyValueDirected(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    val: Value,
    direction: SortDirection,
) StorageCodecError!void {
    const start_len = buf.items.len;
    try encodeKeyValue(buf, allocator, val);
    if (direction == .desc) {
        for (buf.items[start_len..]) |*b| {
            b.* ^= 0xFF;
        }
    }
}

pub fn encodeKeyValueAlloc(allocator: Allocator, val: Value, direction: SortDirection) StorageCodecError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try encodeKeyValueDirected(&buf, allocator, val, direction);
    return buf.toOwnedSlice(allocator);
}

/// Encodes `val` into big-endian lexicographical order-preserving bytes.
/// Guarantees: `std.mem.order(u8, enc(a), enc(b)) == Value.compare(a, b)` for all non-absent Values.
pub fn encodeKeyValue(buf: *std.ArrayList(u8), allocator: Allocator, val: Value) StorageCodecError!void {
    return encodeKeyValueDepth(buf, allocator, val, 0);
}

fn encodeKeyValueDepth(buf: *std.ArrayList(u8), allocator: Allocator, val: Value, depth: usize) StorageCodecError!void {
    if (depth > max_value_depth) return error.MaxDepthExceeded;
    switch (val) {
        .absent => return error.AbsentNotEncodable,
        .null => try buf.append(allocator, KeyValueTag.null),
        .boolean => |b| try buf.appendSlice(allocator, &.{ KeyValueTag.boolean, @intFromBool(b) }),
        .int64 => |i| try encodeNumberInt64(buf, allocator, i),
        .float64 => |f| try encodeNumberFloat64(buf, allocator, f),
        .timestamp => |ts| {
            try buf.append(allocator, KeyValueTag.timestamp);
            const ordered: u64 = @as(u64, @bitCast(ts)) ^ (@as(u64, 1) << 63);
            try encodeU64Be(buf, allocator, ordered);
        },
        .string => |s| {
            try buf.append(allocator, KeyValueTag.string);
            try encodeBytes(buf, allocator, s);
        },
        .bytes => |b| {
            try buf.append(allocator, KeyValueTag.bytes);
            try encodeBytes(buf, allocator, b);
        },
        .reference => |p| {
            try buf.append(allocator, KeyValueTag.reference);
            try encodeBytes(buf, allocator, p.bytes);
        },
        .array => |items| {
            try buf.append(allocator, KeyValueTag.array);
            for (items) |item| {
                try buf.append(allocator, 0x01);
                try encodeKeyValueDepth(buf, allocator, item, depth + 1);
            }
            try buf.append(allocator, 0x00);
        },
        .object => |fields| {
            try buf.append(allocator, KeyValueTag.object);
            for (fields) |f| {
                try buf.append(allocator, 0x01);
                try encodeBytes(buf, allocator, f.key);
                try encodeKeyValueDepth(buf, allocator, f.value, depth + 1);
            }
            try buf.append(allocator, 0x00);
        },
    }
}

fn encodeNumberInt64(buf: *std.ArrayList(u8), allocator: Allocator, i: i64) Allocator.Error!void {
    try buf.append(allocator, KeyValueTag.number);
    if (i == 0) {
        try buf.append(allocator, NumSubTag.zero);
        return;
    }
    const is_neg = i < 0;
    const mag: u64 = if (is_neg) @as(u64, @bitCast(-%i)) else @as(u64, @intCast(i));
    const lz: u6 = @intCast(@clz(mag));
    const unbiased_exp: i32 = 63 - @as(i32, lz);
    const biased: u16 = @intCast(exp_bias + unbiased_exp);
    const mantissa_norm: u64 = mag << lz;
    try encodeNormalizedNumber(buf, allocator, is_neg, biased, mantissa_norm);
}

fn encodeNumberFloat64(buf: *std.ArrayList(u8), allocator: Allocator, f: f64) Allocator.Error!void {
    try buf.append(allocator, KeyValueTag.number);
    if (math.isNan(f)) {
        try buf.append(allocator, NumSubTag.nan);
        return;
    }
    if (math.isInf(f)) {
        try buf.append(allocator, if (f < 0) NumSubTag.neg_inf else NumSubTag.pos_inf);
        return;
    }
    if (f == 0.0) {
        try buf.append(allocator, NumSubTag.zero);
        return;
    }

    const bits: u64 = @bitCast(f);
    const is_neg = (bits >> 63) != 0;
    const raw_exp: i32 = @intCast((bits >> 52) & 0x7FF);
    const raw_frac: u64 = bits & ((@as(u64, 1) << 52) - 1);

    if (raw_exp == 0) {
        // Subnormal: (-1)^s * 2^(-1074) * raw_frac (raw_frac != 0)
        const lz: u6 = @intCast(@clz(raw_frac));
        const unbiased_exp: i32 = -1074 + (63 - @as(i32, lz));
        const biased: u16 = @intCast(exp_bias + unbiased_exp);
        const mantissa_norm: u64 = raw_frac << lz;
        try encodeNormalizedNumber(buf, allocator, is_neg, biased, mantissa_norm);
    } else {
        // Normal: (-1)^s * 2^(raw_exp - 1023) * (1 + raw_frac / 2^52)
        const unbiased_exp: i32 = raw_exp - 1023;
        const biased: u16 = @intCast(exp_bias + unbiased_exp);
        const mantissa_norm: u64 = (@as(u64, 1) << 63) | (raw_frac << 11);
        try encodeNormalizedNumber(buf, allocator, is_neg, biased, mantissa_norm);
    }
}

fn encodeNormalizedNumber(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    is_neg: bool,
    biased: u16,
    mantissa_norm: u64,
) Allocator.Error!void {
    if (is_neg) {
        try buf.append(allocator, NumSubTag.neg_finite);
        try encodeU16Be(buf, allocator, ~biased);
        try encodeU64Be(buf, allocator, ~mantissa_norm);
    } else {
        try buf.append(allocator, NumSubTag.pos_finite);
        try encodeU16Be(buf, allocator, biased);
        try encodeU64Be(buf, allocator, mantissa_norm);
    }
}

pub fn decodeKeyValue(input: []const u8, pos: *usize, allocator: Allocator) StorageCodecError!Value {
    return decodeKeyValueInternal(input, pos, allocator, 0);
}

fn decodeKeyValueInternal(input: []const u8, pos: *usize, allocator: Allocator, depth: usize) StorageCodecError!Value {
    if (depth > max_value_depth) return error.MaxDepthExceeded;
    if (pos.* >= input.len) return error.UnexpectedEof;
    const tag = input[pos.*];
    pos.* += 1;

    switch (tag) {
        KeyValueTag.null => return .null,
        KeyValueTag.boolean => {
            if (pos.* >= input.len) return error.UnexpectedEof;
            const b = input[pos.*];
            pos.* += 1;
            return switch (b) {
                0x00 => .{ .boolean = false },
                0x01 => .{ .boolean = true },
                else => error.InvalidEncoding,
            };
        },
        KeyValueTag.number => return decodeNumber(input, pos),
        KeyValueTag.timestamp => {
            const ordered = try readU64Be(input, pos);
            const raw: i64 = @bitCast(ordered ^ (@as(u64, 1) << 63));
            return .{ .timestamp = raw };
        },
        KeyValueTag.string => {
            const s = try decodeBytes(input, pos, allocator);
            errdefer allocator.free(s);
            if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
            return .{ .string = s };
        },
        KeyValueTag.bytes => {
            const b = try decodeBytes(input, pos, allocator);
            return .{ .bytes = b };
        },
        KeyValueTag.reference => {
            const raw = try decodeBytes(input, pos, allocator);
            errdefer allocator.free(raw);
            const p = Path.parse(raw) catch return error.InvalidPath;
            return .{ .reference = p };
        },
        KeyValueTag.array => {
            var list: std.ArrayList(Value) = .empty;
            errdefer {
                for (list.items) |it| it.deinit(allocator);
                list.deinit(allocator);
            }
            while (true) {
                if (pos.* >= input.len) return error.UnexpectedEof;
                const marker = input[pos.*];
                pos.* += 1;
                if (marker == 0x00) break;
                if (marker != 0x01) return error.InvalidEncoding;
                const elem = try decodeKeyValueInternal(input, pos, allocator, depth + 1);
                errdefer elem.deinit(allocator);
                try list.append(allocator, elem);
            }
            return .{ .array = try list.toOwnedSlice(allocator) };
        },
        KeyValueTag.object => {
            var list: std.ArrayList(Field) = .empty;
            errdefer {
                for (list.items) |f| {
                    allocator.free(f.key);
                    f.value.deinit(allocator);
                }
                list.deinit(allocator);
            }
            while (true) {
                if (pos.* >= input.len) return error.UnexpectedEof;
                const marker = input[pos.*];
                pos.* += 1;
                if (marker == 0x00) break;
                if (marker != 0x01) return error.InvalidEncoding;
                const k = try decodeBytes(input, pos, allocator);
                errdefer allocator.free(k);
                if (!std.unicode.utf8ValidateSlice(k)) return error.InvalidUtf8;
                const v = try decodeKeyValueInternal(input, pos, allocator, depth + 1);
                errdefer v.deinit(allocator);
                try list.append(allocator, .{ .key = k, .value = v });
            }
            return .{ .object = try list.toOwnedSlice(allocator) };
        },
        else => return error.InvalidEncoding,
    }
}

fn decodeNumber(input: []const u8, pos: *usize) StorageCodecError!Value {
    if (pos.* >= input.len) return error.UnexpectedEof;
    const sub = input[pos.*];
    pos.* += 1;

    switch (sub) {
        NumSubTag.neg_inf => return .{ .float64 = -math.inf(f64) },
        NumSubTag.zero => return .{ .int64 = 0 },
        NumSubTag.pos_inf => return .{ .float64 = math.inf(f64) },
        NumSubTag.nan => return .{ .float64 = math.nan(f64) },
        NumSubTag.neg_finite, NumSubTag.pos_finite => {
            const is_neg = sub == NumSubTag.neg_finite;
            const raw_exp = try readU16Be(input, pos);
            const raw_mant = try readU64Be(input, pos);
            const biased: u16 = if (is_neg) ~raw_exp else raw_exp;
            const mantissa_norm: u64 = if (is_neg) ~raw_mant else raw_mant;
            if ((mantissa_norm >> 63) == 0) return error.InvalidEncoding;

            const unbiased_exp: i32 = @as(i32, biased) - exp_bias;

            // Check if exact i64
            if (unbiased_exp == 63 and is_neg and mantissa_norm == (@as(u64, 1) << 63)) {
                return .{ .int64 = math.minInt(i64) };
            }
            if (unbiased_exp >= 0 and unbiased_exp <= 62) {
                const shift: u6 = @intCast(63 - unbiased_exp);
                const low_mask: u64 = (@as(u64, 1) << shift) - 1;
                if ((mantissa_norm & low_mask) == 0) {
                    const mag: i64 = @intCast(mantissa_norm >> shift);
                    return .{ .int64 = if (is_neg) -mag else mag };
                }
            }

            // Reconstruct f64
            const sign_bit: u64 = if (is_neg) (@as(u64, 1) << 63) else 0;
            if (unbiased_exp >= -1022 and unbiased_exp <= 1023) {
                const f_exp: u64 = @intCast(unbiased_exp + 1023);
                const f_frac: u64 = (mantissa_norm >> 11) & ((@as(u64, 1) << 52) - 1);
                const bits = sign_bit | (f_exp << 52) | f_frac;
                return .{ .float64 = @bitCast(bits) };
            }
            if (unbiased_exp >= -1074 and unbiased_exp < -1022) {
                const shift: u6 = @intCast(63 - (unbiased_exp + 1074));
                const f_frac: u64 = mantissa_norm >> shift;
                const bits = sign_bit | f_frac;
                return .{ .float64 = @bitCast(bits) };
            }
            return error.InvalidEncoding;
        },
        else => return error.InvalidEncoding,
    }
}

// --- Exact Tag-Preserving Payload Encoding (for 0x01 RecordEnvelope, 0x03 ChangeEvent, 0x04 Receipt) ---

pub fn encodePayloadValue(buf: *std.ArrayList(u8), allocator: Allocator, val: Value) StorageCodecError!void {
    return encodePayloadValueDepth(buf, allocator, val, 0);
}

fn encodePayloadValueDepth(buf: *std.ArrayList(u8), allocator: Allocator, val: Value, depth: usize) StorageCodecError!void {
    if (depth > max_value_depth) return error.MaxDepthExceeded;
    try buf.append(allocator, @backingInt(std.meta.activeTag(val)));
    switch (val) {
        .absent, .null => {},
        .boolean => |b| try buf.append(allocator, @intFromBool(b)),
        .int64 => |i| try encodeU64Be(buf, allocator, @bitCast(i)),
        .float64 => |f| try encodeU64Be(buf, allocator, @bitCast(f)),
        .timestamp => |ts| try encodeU64Be(buf, allocator, @bitCast(ts)),
        .string => |s| {
            try encodeU32Be(buf, allocator, @intCast(s.len));
            try buf.appendSlice(allocator, s);
        },
        .bytes => |b| {
            try encodeU32Be(buf, allocator, @intCast(b.len));
            try buf.appendSlice(allocator, b);
        },
        .reference => |p| {
            try encodeU32Be(buf, allocator, @intCast(p.bytes.len));
            try buf.appendSlice(allocator, p.bytes);
        },
        .array => |items| {
            try encodeU32Be(buf, allocator, @intCast(items.len));
            for (items) |item| {
                try encodePayloadValueDepth(buf, allocator, item, depth + 1);
            }
        },
        .object => |fields| {
            try encodeU32Be(buf, allocator, @intCast(fields.len));
            for (fields) |f| {
                try encodeU32Be(buf, allocator, @intCast(f.key.len));
                try buf.appendSlice(allocator, f.key);
                try encodePayloadValueDepth(buf, allocator, f.value, depth + 1);
            }
        },
    }
}

pub fn decodePayloadValue(input: []const u8, pos: *usize, allocator: Allocator) StorageCodecError!Value {
    return decodePayloadValueInternal(true, false, input, pos, allocator, 0);
}

/// Decodes an exact tag-preserving payload from CRC32C-verified internal storage bytes,
/// preserving all bounds/tag/count checks while skipping redundant UTF-8 re-validation.
pub fn decodePayloadValueTrusted(input: []const u8, pos: *usize, allocator: Allocator) StorageCodecError!Value {
    return decodePayloadValueInternal(false, false, input, pos, allocator, 0);
}

/// Zero-copy borrowed payload decode from CRC32C-verified internal storage bytes.
/// Slices all `.string`, `.bytes`, `.reference` path bytes, and `.object` field keys directly
/// into `input` with ZERO `allocator.dupe` calls; only allocates container slices (`[]Value`,
/// `[]Field`) from `arena_alloc`.
///
/// LIFETIME INVARIANT: The returned `Value` is valid ONLY while `input` remains alive and
/// immutable. NEVER call `Value.deinit` on a borrowed value (reset `arena_alloc` or call
/// `deinitBorrowedValue`), and clone before letting any value escape the pinned buffer scope.
pub fn decodePayloadValueBorrowed(input: []const u8, pos: *usize, arena_alloc: Allocator) StorageCodecError!Value {
    return decodePayloadValueInternal(false, true, input, pos, arena_alloc, 0);
}

/// Frees ONLY container slices (`[]Value`, `[]Field`) allocated by `decodePayloadValueBorrowed`,
/// leaving borrowed `.string`, `.bytes`, `.reference`, and field `.key` slices untouched.
pub fn deinitBorrowedValue(val: Value, allocator: Allocator) void {
    switch (val) {
        .absent, .null, .boolean, .int64, .float64, .timestamp, .string, .bytes, .reference => {},
        .array => |items| {
            if (items.len > 0) {
                for (items) |item| deinitBorrowedValue(item, allocator);
                allocator.free(items);
            }
        },
        .object => |fields| {
            if (fields.len > 0) {
                for (fields) |f| deinitBorrowedValue(f.value, allocator);
                allocator.free(fields);
            }
        },
    }
}

fn decodePayloadValueInternal(
    comptime validate_utf8: bool,
    comptime borrowed: bool,
    input: []const u8,
    pos: *usize,
    allocator: Allocator,
    depth: usize,
) StorageCodecError!Value {
    if (depth > max_value_depth) return error.MaxDepthExceeded;
    if (pos.* >= input.len) return error.UnexpectedEof;
    const raw_tag = input[pos.*];
    pos.* += 1;
    const tag = std.enums.fromInt(ValueTag, raw_tag) orelse return error.InvalidEncoding;

    switch (tag) {
        .absent => return .absent,
        .null => return .null,
        .boolean => {
            if (pos.* >= input.len) return error.UnexpectedEof;
            const b = input[pos.*];
            pos.* += 1;
            return switch (b) {
                0 => .{ .boolean = false },
                1 => .{ .boolean = true },
                else => error.InvalidEncoding,
            };
        },
        .int64 => return .{ .int64 = @bitCast(try readU64Be(input, pos)) },
        .float64 => return .{ .float64 = @bitCast(try readU64Be(input, pos)) },
        .timestamp => return .{ .timestamp = @bitCast(try readU64Be(input, pos)) },
        .string => {
            const len = try readU32Be(input, pos);
            if (len > input.len - pos.*) return error.UnexpectedEof;
            const slice = input[pos.* .. pos.* + len];
            pos.* += len;
            if (comptime validate_utf8) {
                if (!std.unicode.utf8ValidateSlice(slice)) return error.InvalidUtf8;
            }
            if (comptime borrowed) {
                return .{ .string = slice };
            }
            return .{ .string = try allocator.dupe(u8, slice) };
        },
        .bytes => {
            const len = try readU32Be(input, pos);
            if (len > input.len - pos.*) return error.UnexpectedEof;
            const slice = input[pos.* .. pos.* + len];
            pos.* += len;
            if (comptime borrowed) {
                return .{ .bytes = slice };
            }
            return .{ .bytes = try allocator.dupe(u8, slice) };
        },
        .reference => {
            const len = try readU32Be(input, pos);
            if (len > input.len - pos.*) return error.UnexpectedEof;
            const slice = input[pos.* .. pos.* + len];
            pos.* += len;
            if (comptime borrowed) {
                const p = Path.parse(slice) catch return error.InvalidPath;
                return .{ .reference = p };
            }
            const dup = try allocator.dupe(u8, slice);
            errdefer allocator.free(dup);
            const p = Path.parse(dup) catch return error.InvalidPath;
            return .{ .reference = p };
        },
        .array => {
            const count = try readU32Be(input, pos);
            try checkDecodeCount(input, pos.*, count, 1);
            if (count == 0) return .{ .array = &.{} };
            const out = try allocator.alloc(Value, count);
            var init_count: usize = 0;
            errdefer {
                for (out[0..init_count]) |it| {
                    if (comptime borrowed) {
                        deinitBorrowedValue(it, allocator);
                    } else {
                        it.deinit(allocator);
                    }
                }
                allocator.free(out);
            }
            for (0..count) |i| {
                out[i] = try decodePayloadValueInternal(validate_utf8, borrowed, input, pos, allocator, depth + 1);
                init_count += 1;
            }
            return .{ .array = out };
        },
        .object => {
            const count = try readU32Be(input, pos);
            try checkDecodeCount(input, pos.*, count, 5);
            if (count == 0) return .{ .object = &.{} };
            const out = try allocator.alloc(Field, count);
            var init_count: usize = 0;
            errdefer {
                for (out[0..init_count]) |f| {
                    if (comptime borrowed) {
                        deinitBorrowedValue(f.value, allocator);
                    } else {
                        allocator.free(f.key);
                        f.value.deinit(allocator);
                    }
                }
                allocator.free(out);
            }
            for (0..count) |i| {
                const klen = try readU32Be(input, pos);
                if (klen > input.len - pos.*) return error.UnexpectedEof;
                const kslice = input[pos.* .. pos.* + klen];
                pos.* += klen;
                if (comptime validate_utf8) {
                    if (!std.unicode.utf8ValidateSlice(kslice)) return error.InvalidUtf8;
                }
                if (comptime borrowed) {
                    const val = try decodePayloadValueInternal(validate_utf8, true, input, pos, allocator, depth + 1);
                    out[i] = .{ .key = kslice, .value = val };
                } else {
                    const kdup = try allocator.dupe(u8, kslice);
                    errdefer allocator.free(kdup);
                    const val = try decodePayloadValueInternal(validate_utf8, false, input, pos, allocator, depth + 1);
                    out[i] = .{ .key = kdup, .value = val };
                }
                init_count += 1;
            }
            return .{ .object = out };
        },
    }
}

pub fn encodeRecordValue(allocator: Allocator, rec: RecordEnvelope) StorageCodecError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try encodeU64Be(&buf, allocator, rec.revision);
    try encodeU64Be(&buf, allocator, rec.generation);
    try buf.append(allocator, @intFromBool(rec.deleted));
    try encodePayloadValue(&buf, allocator, rec.payload);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeRecordValue(
    allocator: Allocator,
    partition_id: []const u8,
    path: Path,
    encoded: []const u8,
) StorageCodecError!RecordEnvelope {
    return decodeRecordValueInternal(true, false, allocator, partition_id, path, encoded);
}

/// Decodes a `RecordEnvelope` from CRC32C-verified internal storage bytes, preserving all
/// bounds/tag/count checks while skipping redundant UTF-8 re-validation on stored strings.
pub fn decodeRecordValueTrusted(
    allocator: Allocator,
    partition_id: []const u8,
    path: Path,
    encoded: []const u8,
) StorageCodecError!RecordEnvelope {
    return decodeRecordValueInternal(false, false, allocator, partition_id, path, encoded);
}

/// Zero-copy borrowed `RecordEnvelope` decode from CRC32C-verified internal storage bytes.
/// Borrows `partition_id`, `path.bytes`, and every `.string`, `.bytes`, `.reference`, and
/// object `Field.key` directly without duplicating them; only container slices (`[]Field`,
/// `[]Value`) are allocated from `arena_alloc`.
///
/// LIFETIME INVARIANT: The returned `RecordEnvelope` MUST NOT outlive `partition_id`, `path.bytes`,
/// `encoded`, or `arena_alloc`. NEVER call `RecordEnvelope.deinit` on a borrowed envelope; clone
/// into an owned allocator if the record must escape its pinned scope.
pub fn decodeRecordValueBorrowed(
    arena_alloc: Allocator,
    partition_id: []const u8,
    path: Path,
    encoded: []const u8,
) StorageCodecError!RecordEnvelope {
    return decodeRecordValueInternal(false, true, arena_alloc, partition_id, path, encoded);
}

fn decodeRecordValueInternal(
    comptime validate_utf8: bool,
    comptime borrowed: bool,
    allocator: Allocator,
    partition_id: []const u8,
    path: Path,
    encoded: []const u8,
) StorageCodecError!RecordEnvelope {
    var pos: usize = 0;
    const rev = try readU64Be(encoded, &pos);
    const gen = try readU64Be(encoded, &pos);
    if (pos >= encoded.len) return error.UnexpectedEof;
    const del_byte = encoded[pos];
    pos += 1;
    const deleted = switch (del_byte) {
        0 => false,
        1 => true,
        else => return error.InvalidEncoding,
    };
    const payload = try decodePayloadValueInternal(validate_utf8, borrowed, encoded, &pos, allocator, 0);
    if (comptime borrowed) {
        return .{
            .partition_id = partition_id,
            .path = path,
            .revision = rev,
            .generation = gen,
            .deleted = deleted,
            .payload = payload,
        };
    }
    errdefer payload.deinit(allocator);
    const pid_dup = try allocator.dupe(u8, partition_id);
    errdefer allocator.free(pid_dup);
    const path_dup = try path.clone(allocator);
    return .{
        .partition_id = pid_dup,
        .path = path_dup,
        .revision = rev,
        .generation = gen,
        .deleted = deleted,
        .payload = payload,
    };
}

pub fn encodeReceiptValue(allocator: Allocator, receipt: MutationReceipt) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try encodeU64Be(&buf, allocator, receipt.revision);
    try encodeU64Be(&buf, allocator, receipt.generation);
    try encodeU16Be(&buf, allocator, @backingInt(receipt.status));
    const result_start = buf.items.len;
    encodePayloadValue(&buf, allocator, receipt.result) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            buf.shrinkRetainingCapacity(result_start);
            try buf.append(allocator, @backingInt(ValueTag.absent));
        },
    };
    if (receipt.request_hash) |rh| {
        try buf.append(allocator, 0x01);
        try buf.appendSlice(allocator, &rh);
    }
    return buf.toOwnedSlice(allocator);
}

pub fn decodeReceiptValue(allocator: Allocator, encoded: []const u8) StorageCodecError!MutationReceipt {
    var pos: usize = 0;
    const rev = try readU64Be(encoded, &pos);
    const gen = try readU64Be(encoded, &pos);
    const raw_status = try readU16Be(encoded, &pos);
    const status = std.enums.fromInt(ErrorCode, raw_status) orelse return error.InvalidEncoding;
    const res = try decodePayloadValue(encoded, &pos, allocator);
    errdefer res.deinit(allocator);
    var req_hash: ?[32]u8 = null;
    if (pos < encoded.len) {
        if (encoded.len - pos == 33 and encoded[pos] == 0x01) {
            req_hash = encoded[pos + 1 .. pos + 33][0..32].*;
            pos += 33;
        } else {
            return error.InvalidEncoding;
        }
    }
    return .{
        .revision = rev,
        .generation = gen,
        .status = status,
        .result = res,
        .request_hash = req_hash,
    };
}

pub fn encodeChangeEventValue(allocator: Allocator, ev: ChangeEvent) StorageCodecError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try encodeU64Be(&buf, allocator, ev.tx_id);
    try encodeU32Be(&buf, allocator, @intCast(ev.mutation_id.len));
    try buf.appendSlice(allocator, ev.mutation_id);
    try encodeU32Be(&buf, allocator, @intCast(ev.record_path.bytes.len));
    try buf.appendSlice(allocator, ev.record_path.bytes);
    try buf.append(allocator, @backingInt(ev.op));
    try encodeU32Be(&buf, allocator, @intCast(ev.changed_fields.len));
    for (ev.changed_fields) |cf| {
        try encodeU32Be(&buf, allocator, @intCast(cf.len));
        try buf.appendSlice(allocator, cf);
    }
    try encodePayloadValue(&buf, allocator, ev.before_indexed_fields);
    try encodePayloadValue(&buf, allocator, ev.after_or_delta);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeChangeEventValue(
    allocator: Allocator,
    partition_id: []const u8,
    revision: u64,
    ordinal: u32,
    encoded: []const u8,
) StorageCodecError!ChangeEvent {
    var pos: usize = 0;
    const tx_id = try readU64Be(encoded, &pos);

    const mid_len = try readU32Be(encoded, &pos);
    if (mid_len > encoded.len - pos) return error.UnexpectedEof;
    const mid = try allocator.dupe(u8, encoded[pos .. pos + mid_len]);
    pos += mid_len;
    errdefer allocator.free(mid);

    const path_len = try readU32Be(encoded, &pos);
    if (path_len > encoded.len - pos) return error.UnexpectedEof;
    const path_dup = try allocator.dupe(u8, encoded[pos .. pos + path_len]);
    pos += path_len;
    errdefer allocator.free(path_dup);
    const rpath = Path.parse(path_dup) catch return error.InvalidPath;

    if (pos >= encoded.len) return error.UnexpectedEof;
    const op = std.enums.fromInt(ChangeOp, encoded[pos]) orelse return error.InvalidEncoding;
    pos += 1;

    const cf_count = try readU32Be(encoded, &pos);
    try checkDecodeCount(encoded, pos, cf_count, 4);
    const cf = try allocator.alloc([]const u8, cf_count);
    var cf_init: usize = 0;
    errdefer {
        for (cf[0..cf_init]) |s| allocator.free(s);
        allocator.free(cf);
    }
    for (0..cf_count) |i| {
        const flen = try readU32Be(encoded, &pos);
        if (flen > encoded.len - pos) return error.UnexpectedEof;
        cf[i] = try allocator.dupe(u8, encoded[pos .. pos + flen]);
        pos += flen;
        cf_init += 1;
    }

    const before = try decodePayloadValue(encoded, &pos, allocator);
    errdefer before.deinit(allocator);
    const after = try decodePayloadValue(encoded, &pos, allocator);
    errdefer after.deinit(allocator);

    const pid_dup = try allocator.dupe(u8, partition_id);
    return .{
        .partition_id = pid_dup,
        .revision = revision,
        .ordinal = ordinal,
        .tx_id = tx_id,
        .mutation_id = mid,
        .record_path = rpath,
        .op = op,
        .changed_fields = cf,
        .before_indexed_fields = before,
        .after_or_delta = after,
    };
}

test "StorageCodec unified number & total order preservation" {
    const testing = std.testing;
    const samples = [_]Value{
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .float64 = -math.inf(f64) },
        .{ .float64 = -1e300 },
        .{ .int64 = math.minInt(i64) },
        .{ .float64 = -9223372036854775808.0 },
        .{ .int64 = -9007199254740993 },
        .{ .int64 = -9007199254740992 },
        .{ .float64 = -9007199254740992.0 },
        .{ .float64 = -1.5 },
        .{ .int64 = -1 },
        .{ .float64 = -1e-310 },
        .{ .float64 = -5e-324 },
        .{ .float64 = -0.0 },
        .{ .int64 = 0 },
        .{ .float64 = 0.0 },
        .{ .float64 = 5e-324 },
        .{ .float64 = 1e-310 },
        .{ .float64 = 0.5 },
        .{ .int64 = 5 },
        .{ .float64 = 5.0 },
        .{ .int64 = 9007199254740992 },
        .{ .float64 = 9007199254740992.0 },
        .{ .int64 = 9007199254740993 },
        .{ .int64 = math.maxInt(i64) },
        .{ .float64 = 9223372036854775808.0 },
        .{ .float64 = 1e300 },
        .{ .float64 = math.inf(f64) },
        .{ .float64 = math.nan(f64) },
        .{ .timestamp = math.minInt(i64) },
        .{ .timestamp = 0 },
        .{ .timestamp = math.maxInt(i64) },
        .{ .string = "" },
        .{ .string = "a" },
        .{ .string = "a\x00b" },
        .{ .string = "b" },
        .{ .bytes = &.{0x00} },
        .{ .bytes = &.{ 0x00, 0x00 } },
        .{ .bytes = &.{ 0x00, 0xFF } },
        .{ .bytes = &.{0xFF} },
        .{ .reference = Path.root },
        .{ .reference = try Path.parse("/orgs/acme") },
        .{ .array = &.{} },
        .{ .array = &.{.{ .int64 = 1 }} },
        .{ .array = &.{ .{ .int64 = 1 }, .{ .string = "x" } } },
        .{ .object = &.{} },
        .{ .object = &.{.{ .key = "a", .value = .{ .int64 = 1 } }} },
        .{ .object = &.{ .{ .key = "a", .value = .{ .int64 = 1 } }, .{ .key = "b", .value = .null } } },
    };

    for (samples) |a| {
        const enc_a = try encodeKeyValueAlloc(testing.allocator, a, .asc);
        defer testing.allocator.free(enc_a);
        const desc_a = try encodeKeyValueAlloc(testing.allocator, a, .desc);
        defer testing.allocator.free(desc_a);

        // Decode roundtrip preserves Value.compare == .eq
        var pos: usize = 0;
        const dec_a = try decodeKeyValue(enc_a, &pos, testing.allocator);
        defer dec_a.deinit(testing.allocator);
        try testing.expectEqual(enc_a.len, pos);
        try testing.expectEqual(math.Order.eq, Value.compare(a, dec_a));

        for (samples) |b| {
            const enc_b = try encodeKeyValueAlloc(testing.allocator, b, .asc);
            defer testing.allocator.free(enc_b);
            const desc_b = try encodeKeyValueAlloc(testing.allocator, b, .desc);
            defer testing.allocator.free(desc_b);

            const expected = Value.compare(a, b);
            try testing.expectEqual(expected, std.mem.order(u8, enc_a, enc_b));
            const expected_desc: math.Order = switch (expected) {
                .lt => .gt,
                .gt => .lt,
                .eq => .eq,
            };
            try testing.expectEqual(expected_desc, std.mem.order(u8, desc_a, desc_b));
        }
    }
}

test "StorageCodec record prefix range and envelope roundtrips" {
    const testing = std.testing;
    const range = try encodeRecordPrefixRange(testing.allocator, "acme", try Path.parse("/orgs/acme/posts"));
    defer range.deinit(testing.allocator);

    const k_child = try encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p1"));
    defer testing.allocator.free(k_child);
    const k_sibling = try encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts2/p1"));
    defer testing.allocator.free(k_sibling);
    const k_self = try encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts"));
    defer testing.allocator.free(k_self);

    try testing.expect(std.mem.order(u8, k_child, range.start) != .lt);
    try testing.expect(std.mem.order(u8, k_child, range.end) == .lt);
    try testing.expect(std.mem.order(u8, k_sibling, range.end) != .lt);
    try testing.expect(std.mem.order(u8, k_self, range.start) == .lt);

    // Root prefix range excludes "/" itself and includes all children under "/"
    const root_range = try encodeRecordPrefixRange(testing.allocator, "acme", Path.root);
    defer root_range.deinit(testing.allocator);
    const k_root = try encodeRecordKey(testing.allocator, "acme", Path.root);
    defer testing.allocator.free(k_root);
    const k_top = try encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs"));
    defer testing.allocator.free(k_top);
    try testing.expect(std.mem.order(u8, k_root, root_range.start) == .lt);
    try testing.expect(std.mem.order(u8, k_top, root_range.start) != .lt);
    try testing.expect(std.mem.order(u8, k_top, root_range.end) == .lt);
}

test "StorageCodec rejects truncated untrusted u32 counts before allocating" {
    const testing = std.testing;
    const bad_arr = [_]u8{ @backingInt(ValueTag.array), 0xFF, 0xFF, 0xFF, 0xFF };
    var pos: usize = 0;
    try testing.expectError(error.InvalidEncoding, decodePayloadValue(&bad_arr, &pos, testing.allocator));

    const trunc_obj = [_]u8{ @backingInt(ValueTag.object), 0x00, 0x00, 0x03, 0xE8 };
    pos = 0;
    try testing.expectError(error.UnexpectedEof, decodePayloadValue(&trunc_obj, &pos, testing.allocator));

    // ChangeEvent with valid path "/" and cf_count = 0xFFFFFFFF
    var bad_ev: [8 + 4 + 4 + 1 + 1 + 4]u8 = @splat(0);
    // path_len = 1 (BE) at offset 12..16, path = '/' at 16, op = 0 at 17, cf_count = 0xFFFFFFFF at 18..22
    bad_ev[15] = 1;
    bad_ev[16] = '/';
    @memset(bad_ev[18..22], 0xFF);
    try testing.expectError(
        error.InvalidEncoding,
        decodeChangeEventValue(testing.allocator, "acme", 1, 0, &bad_ev),
    );
}

test "decodeRecordValueTrusted matches decodeRecordValue and preserves bounds checks" {
    const testing = std.testing;
    const p = try Path.parse("/orgs/acme/posts/p1");
    const payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = .{ .string = "alice" } },
        .{ .key = "score", .value = .{ .int64 = 42 } },
        .{ .key = "tags", .value = .{ .array = &.{ .{ .string = "zig" }, .{ .string = "zdb" } } } },
        .{ .key = "ref", .value = .{ .reference = try Path.parse("/orgs/acme/users/u1") } },
    });
    defer payload.deinit(testing.allocator);

    const env = RecordEnvelope{
        .partition_id = "acme",
        .path = p,
        .revision = 7,
        .generation = 2,
        .deleted = false,
        .payload = payload,
    };
    const encoded = try encodeRecordValue(testing.allocator, env);
    defer testing.allocator.free(encoded);

    const dec_strict = try decodeRecordValue(testing.allocator, "acme", p, encoded);
    defer dec_strict.deinit(testing.allocator);
    const dec_trusted = try decodeRecordValueTrusted(testing.allocator, "acme", p, encoded);
    defer dec_trusted.deinit(testing.allocator);

    try testing.expectEqual(dec_strict.revision, dec_trusted.revision);
    try testing.expectEqual(dec_strict.generation, dec_trusted.generation);
    try testing.expectEqual(dec_strict.deleted, dec_trusted.deleted);
    try testing.expectEqual(math.Order.eq, Value.compare(dec_strict.payload, dec_trusted.payload));

    // Bounds checks remain active in decodeRecordValueTrusted
    try testing.expectError(error.UnexpectedEof, decodeRecordValueTrusted(testing.allocator, "acme", p, encoded[0 .. encoded.len - 2]));

    // Untrusted decodeRecordValue still rejects invalid UTF-8 in stored string payloads
    const bad_utf8 = [_]u8{
        0, 0, 0, 0, 0, 0, 0, 1, // rev
        0, 0, 0, 0, 0, 0, 0, 1, // gen
        0, // deleted = false
        @backingInt(ValueTag.string),
        0, 0, 0, 2, // len = 2
        0xFF, 0xFE, // invalid UTF-8
    };
    try testing.expectError(error.InvalidUtf8, decodeRecordValue(testing.allocator, "acme", p, &bad_utf8));
}

test "StorageCodec enforces max_value_depth recursion limit without stack overflow" {
    const testing = std.testing;
    const alloc = testing.allocator;

    // Build an 80-level nested array payload (> max_value_depth = 64)
    var deep_arr: std.ArrayList(u8) = .empty;
    defer deep_arr.deinit(alloc);
    for (0..max_value_depth + 16) |_| {
        try deep_arr.append(alloc, @backingInt(ValueTag.array));
        try encodeU32Be(&deep_arr, alloc, 1);
    }
    try deep_arr.append(alloc, @backingInt(ValueTag.null));

    var pos: usize = 0;
    try testing.expectError(error.MaxDepthExceeded, decodePayloadValue(deep_arr.items, &pos, alloc));
    pos = 0;
    try testing.expectError(error.MaxDepthExceeded, decodePayloadValueTrusted(deep_arr.items, &pos, alloc));

    // Build an 80-level nested object payload (> max_value_depth = 64)
    var deep_obj: std.ArrayList(u8) = .empty;
    defer deep_obj.deinit(alloc);
    for (0..max_value_depth + 16) |_| {
        try deep_obj.append(alloc, @backingInt(ValueTag.object));
        try encodeU32Be(&deep_obj, alloc, 1);
        try encodeU32Be(&deep_obj, alloc, 1);
        try deep_obj.append(alloc, 'k');
    }
    try deep_obj.append(alloc, @backingInt(ValueTag.null));

    pos = 0;
    try testing.expectError(error.MaxDepthExceeded, decodePayloadValue(deep_obj.items, &pos, alloc));

    // Build an 80-level nested key-encoded array (> max_value_depth = 64)
    var deep_key_arr: std.ArrayList(u8) = .empty;
    defer deep_key_arr.deinit(alloc);
    for (0..max_value_depth + 16) |_| {
        try deep_key_arr.append(alloc, KeyValueTag.array);
        try deep_key_arr.append(alloc, 0x01);
    }
    try deep_key_arr.append(alloc, KeyValueTag.null);
    for (0..max_value_depth + 16) |_| {
        try deep_key_arr.append(alloc, 0x00);
    }

    pos = 0;
    try testing.expectError(error.MaxDepthExceeded, decodeKeyValue(deep_key_arr.items, &pos, alloc));

    // Exactly max_value_depth levels of nesting (leaf at depth == max_value_depth) must succeed cleanly
    var exact_arr: std.ArrayList(u8) = .empty;
    defer exact_arr.deinit(alloc);
    for (0..max_value_depth) |_| {
        try exact_arr.append(alloc, @backingInt(ValueTag.array));
        try encodeU32Be(&exact_arr, alloc, 1);
    }
    try exact_arr.append(alloc, @backingInt(ValueTag.null));

    pos = 0;
    const ok_val = try decodePayloadValue(exact_arr.items, &pos, alloc);
    defer ok_val.deinit(alloc);
    try testing.expectEqual(exact_arr.items.len, pos);
}

test "StorageCodec encodePayloadValue and encodeKeyValue enforce max_value_depth symmetrically with decode" {
    const testing = std.testing;
    const alloc = testing.allocator;

    const buildNestedArray = struct {
        fn build(a: Allocator, levels: usize) !Value {
            var cur: Value = .null;
            errdefer cur.deinit(a);
            for (0..levels) |_| {
                const elem = try a.alloc(Value, 1);
                elem[0] = cur;
                cur = .{ .array = elem };
            }
            return cur;
        }
    }.build;

    const buildNestedObject = struct {
        fn build(a: Allocator, levels: usize) !Value {
            var cur: Value = .null;
            errdefer cur.deinit(a);
            for (0..levels) |_| {
                const fields = try a.alloc(Field, 1);
                errdefer a.free(fields);
                const k = try a.dupe(u8, "n");
                fields[0] = .{ .key = k, .value = cur };
                cur = .{ .object = fields };
            }
            return cur;
        }
    }.build;

    // 1. Exactly max_value_depth (64) nested levels MUST encode AND decode cleanly
    const arr_ok = try buildNestedArray(alloc, max_value_depth);
    defer arr_ok.deinit(alloc);
    {
        var pbuf: std.ArrayList(u8) = .empty;
        defer pbuf.deinit(alloc);
        try encodePayloadValue(&pbuf, alloc, arr_ok);
        var pos: usize = 0;
        const dec = try decodePayloadValue(pbuf.items, &pos, alloc);
        defer dec.deinit(alloc);
        try testing.expectEqual(pbuf.items.len, pos);
        try testing.expectEqual(math.Order.eq, Value.compare(arr_ok, dec));

        var kbuf: std.ArrayList(u8) = .empty;
        defer kbuf.deinit(alloc);
        try encodeKeyValue(&kbuf, alloc, arr_ok);
        pos = 0;
        const kdec = try decodeKeyValue(kbuf.items, &pos, alloc);
        defer kdec.deinit(alloc);
        try testing.expectEqual(kbuf.items.len, pos);
        try testing.expectEqual(math.Order.eq, Value.compare(arr_ok, kdec));
    }

    // 2. max_value_depth + 1 (65) nested levels MUST fail with error.MaxDepthExceeded on BOTH encodePayloadValue & encodeKeyValue
    const arr_too_deep = try buildNestedArray(alloc, max_value_depth + 1);
    defer arr_too_deep.deinit(alloc);
    {
        var pbuf: std.ArrayList(u8) = .empty;
        defer pbuf.deinit(alloc);
        try testing.expectError(error.MaxDepthExceeded, encodePayloadValue(&pbuf, alloc, arr_too_deep));

        var kbuf: std.ArrayList(u8) = .empty;
        defer kbuf.deinit(alloc);
        try testing.expectError(error.MaxDepthExceeded, encodeKeyValue(&kbuf, alloc, arr_too_deep));
    }

    const obj_too_deep = try buildNestedObject(alloc, max_value_depth + 1);
    defer obj_too_deep.deinit(alloc);
    {
        var pbuf: std.ArrayList(u8) = .empty;
        defer pbuf.deinit(alloc);
        try testing.expectError(error.MaxDepthExceeded, encodePayloadValue(&pbuf, alloc, obj_too_deep));

        var kbuf: std.ArrayList(u8) = .empty;
        defer kbuf.deinit(alloc);
        try testing.expectError(error.MaxDepthExceeded, encodeKeyValue(&kbuf, alloc, obj_too_deep));

        const env = RecordEnvelope{
            .partition_id = "acme",
            .path = try Path.parse("/orgs/acme/posts/deep"),
            .revision = 1,
            .generation = 1,
            .deleted = false,
            .payload = obj_too_deep,
        };
        try testing.expectError(error.MaxDepthExceeded, encodeRecordValue(alloc, env));
    }
}

test "StorageCodec bulk encodeBytes/encodeBytesNoTerm and encodeRecordKey parity across zero-byte patterns" {
    const testing = std.testing;
    const alloc = testing.allocator;

    const ff64: [64]u8 = @splat(0xFF);
    const cases = [_][]const u8{
        "",
        "plain-ascii-key-without-zeros",
        "\x00",
        "\x00\x00",
        "\x00\x00\x00",
        "\x00leading",
        "trailing\x00",
        "a\x00b",
        "a\x00\x00b\x00c\x00",
        &ff64,
        "long/path/with/many/segments/0123456789abcdef/and/no/nul/bytes",
    };

    for (cases) |raw| {
        // Compute reference byte-by-byte encoding
        var ref_noterm: std.ArrayList(u8) = .empty;
        defer ref_noterm.deinit(alloc);
        for (raw) |b| {
            if (b == 0x00) {
                try ref_noterm.appendSlice(alloc, &.{ 0x00, 0xFF });
            } else {
                try ref_noterm.append(alloc, b);
            }
        }
        var ref_term: std.ArrayList(u8) = .empty;
        defer ref_term.deinit(alloc);
        try ref_term.appendSlice(alloc, ref_noterm.items);
        try ref_term.appendSlice(alloc, &.{ 0x00, 0x00 });

        var got_noterm: std.ArrayList(u8) = .empty;
        defer got_noterm.deinit(alloc);
        try encodeBytesNoTerm(&got_noterm, alloc, raw);
        try testing.expectEqualSlices(u8, ref_noterm.items, got_noterm.items);

        var got_term: std.ArrayList(u8) = .empty;
        defer got_term.deinit(alloc);
        try encodeBytes(&got_term, alloc, raw);
        try testing.expectEqualSlices(u8, ref_term.items, got_term.items);

        var pos: usize = 0;
        const decoded = try decodeBytes(got_term.items, &pos, alloc);
        defer alloc.free(decoded);
        try testing.expectEqual(got_term.items.len, pos);
        try testing.expectEqualSlices(u8, raw, decoded);
    }

    // encodeRecordKey with normal and NUL-containing partition_id
    const p = try Path.parse("/orgs/acme/users/42");
    for ([_][]const u8{ "acme", "p\x00with\x00nul" }) |pid| {
        const rk = try encodeRecordKey(alloc, pid, p);
        defer alloc.free(rk);
        try testing.expectEqual(@backingInt(KeyFamily.record), rk[0]);
        var pos: usize = 1;
        const dec_pid = try decodeBytes(rk, &pos, alloc);
        defer alloc.free(dec_pid);
        const dec_path = try decodeBytes(rk, &pos, alloc);
        defer alloc.free(dec_path);
        try testing.expectEqual(rk.len, pos);
        try testing.expectEqualStrings(pid, dec_pid);
        try testing.expectEqualStrings(p.bytes, dec_path);
    }
}

test "StorageCodec decodeRecordValueBorrowed zero-copy parity with decodeRecordValueTrusted across all value types" {
    const testing = std.testing;
    const alloc = testing.allocator;

    const nested_obj = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "deep_bytes", .value = .{ .bytes = "\x00\x01\xfe\xff" } },
        .{ .key = "deep_str", .value = .{ .string = "nested utf8 🚀" } },
        .{ .key = "empty_arr", .value = .{ .array = &.{} } },
        .{ .key = "empty_obj", .value = .{ .object = &.{} } },
    });
    defer nested_obj.deinit(alloc);

    const arr_items = [_]Value{
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .int64 = math.minInt(i64) },
        .{ .int64 = 42 },
        .{ .int64 = math.maxInt(i64) },
        .{ .float64 = -3.141592653589793 },
        .{ .timestamp = 1_700_000_000_123_456 },
        .{ .string = "array-elem-str" },
        .{ .bytes = "raw\x00blob" },
        .{ .reference = try Path.parse("/orgs/acme/users/u1") },
        nested_obj,
    };

    const payload = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "arr", .value = .{ .array = &arr_items } },
        .{ .key = "bin", .value = .{ .bytes = "\xde\xad\xbe\xef" } },
        .{ .key = "bool_f", .value = .{ .boolean = false } },
        .{ .key = "bool_t", .value = .{ .boolean = true } },
        .{ .key = "flt", .value = .{ .float64 = 12345.6789 } },
        .{ .key = "int_neg", .value = .{ .int64 = -9876543210 } },
        .{ .key = "nested", .value = nested_obj },
        .{ .key = "nil", .value = .null },
        .{ .key = "ref", .value = .{ .reference = try Path.parse("/orgs/acme/posts/p99") } },
        .{ .key = "title", .value = .{ .string = "Zero-copy borrowed decode!" } },
        .{ .key = "ts", .value = .{ .timestamp = 1_712_345_678_999_000 } },
    });
    defer payload.deinit(alloc);

    const pid = "acme-tenant-42";
    const path = try Path.parse("/orgs/acme-tenant-42/posts/p1");
    for ([_]bool{ false, true }) |del| {
        const orig = RecordEnvelope{
            .partition_id = pid,
            .path = path,
            .revision = 777,
            .generation = 19,
            .deleted = del,
            .payload = payload,
        };
        const encoded = try encodeRecordValue(alloc, orig);
        defer alloc.free(encoded);

        const owned = try decodeRecordValueTrusted(alloc, pid, path, encoded);
        defer owned.deinit(alloc);

        // Decode borrowed strictly inside a stack FixedBufferAllocator (ZERO heap allocations!)
        var stack_buf: [4096]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
        const borrowed = try decodeRecordValueBorrowed(fba.allocator(), pid, path, encoded);

        try testing.expectEqualStrings(owned.partition_id, borrowed.partition_id);
        try testing.expectEqualStrings(owned.path.bytes, borrowed.path.bytes);
        try testing.expectEqual(owned.revision, borrowed.revision);
        try testing.expectEqual(owned.generation, borrowed.generation);
        try testing.expectEqual(owned.deleted, borrowed.deleted);
        try testing.expect(Value.eql(owned.payload, borrowed.payload));

        // Verify true zero-copy pointer aliasing: partition_id, path, keys, strings, bytes, references
        // MUST point directly into input slices, NOT into `stack_buf`.
        const enc_start = @intFromPtr(encoded.ptr);
        const enc_end = enc_start + encoded.len;
        try testing.expectEqual(@intFromPtr(pid.ptr), @intFromPtr(borrowed.partition_id.ptr));
        try testing.expectEqual(@intFromPtr(path.bytes.ptr), @intFromPtr(borrowed.path.bytes.ptr));

        for (borrowed.payload.object) |f| {
            const kptr = @intFromPtr(f.key.ptr);
            try testing.expect(kptr >= enc_start and kptr + f.key.len <= enc_end);
            switch (f.value) {
                .string => |s| {
                    const p = @intFromPtr(s.ptr);
                    try testing.expect(p >= enc_start and p + s.len <= enc_end);
                },
                .bytes => |b| {
                    const p = @intFromPtr(b.ptr);
                    try testing.expect(p >= enc_start and p + b.len <= enc_end);
                },
                .reference => |r| {
                    const p = @intFromPtr(r.bytes.ptr);
                    try testing.expect(p >= enc_start and p + r.bytes.len <= enc_end);
                },
                else => {},
            }
        }

        // Verify deinitBorrowedValue cleanly frees container slices when using a tracking allocator
        const borrowed_gpa = try decodeRecordValueBorrowed(alloc, pid, path, encoded);
        defer deinitBorrowedValue(borrowed_gpa.payload, alloc);
        try testing.expect(Value.eql(owned.payload, borrowed_gpa.payload));

        // Verify truncated inputs fail cleanly without leaking container slices
        if (encoded.len > 20) {
            try testing.expectError(error.UnexpectedEof, decodeRecordValueBorrowed(alloc, pid, path, encoded[0 .. encoded.len - 5]));
        }
    }
}
