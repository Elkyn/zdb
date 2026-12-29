const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const Path = model.Path;
const Value = model.Value;
const ValueTag = model.ValueTag;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const MutationReceipt = model.MutationReceipt;
const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const SortDirection = model.SortDirection;

pub const magic_bytes: u16 = 0x5A44;
pub const protocol_version: u8 = 1;
pub const header_size: usize = 16;
pub const max_decode_elements: u32 = 16_777_216;
pub const max_value_depth: usize = 64;

pub const MsgType = enum(u8) {
    auth_req = 1,
    auth_resp = 2,
    query_req = 3,
    query_resp = 4,
    mutate_req = 5,
    mutate_resp = 6,
    tx_req = 7,
    tx_resp = 8,
    subscribe_req = 9,
    subscribe_ack = 10,
    subscribe_delta = 11,
    subscribe_resync = 12,
    unsubscribe_req = 13,
    sync_pull_req = 14,
    sync_pull_resp = 15,
    explain_req = 16,
    explain_resp = 17,
    admin_index_req = 18,
    admin_index_resp = 19,
    admin_backup_req = 20,
    admin_backup_resp = 21,
    ping = 22,
    pong = 23,
    error_resp = 255,
};

pub const FrameFlags = packed struct(u16) {
    compressed: bool = false,
    has_cursor: bool = false,
    end_of_stream: bool = false,
    _reserved: u13 = 0,
};

pub const FrameHeader = struct {
    magic: u16 = magic_bytes,
    version: u8 = protocol_version,
    msg_type: MsgType,
    flags: u16 = 0,
    reserved: u16 = 0,
    request_id: u32,
    payload_len: u32,

    pub fn encode(self: FrameHeader) [header_size]u8 {
        var buf: [header_size]u8 = undefined;
        std.mem.writeInt(u16, buf[0..2], self.magic, .little);
        buf[2] = self.version;
        buf[3] = @backingInt(self.msg_type);
        std.mem.writeInt(u16, buf[4..6], self.flags, .little);
        std.mem.writeInt(u16, buf[6..8], self.reserved, .little);
        std.mem.writeInt(u32, buf[8..12], self.request_id, .little);
        std.mem.writeInt(u32, buf[12..16], self.payload_len, .little);
        return buf;
    }

    pub fn decode(bytes: []const u8) WireError!FrameHeader {
        if (bytes.len < header_size) return error.UnexpectedEof;
        const magic = std.mem.readInt(u16, bytes[0..2], .little);
        if (magic != magic_bytes) return error.InvalidMagic;
        const version = bytes[2];
        if (version != protocol_version) return error.UnsupportedVersion;
        const msg_type = std.enums.fromInt(MsgType, bytes[3]) orelse return error.UnknownMessageType;
        return .{
            .magic = magic,
            .version = version,
            .msg_type = msg_type,
            .flags = std.mem.readInt(u16, bytes[4..6], .little),
            .reserved = std.mem.readInt(u16, bytes[6..8], .little),
            .request_id = std.mem.readInt(u32, bytes[8..12], .little),
            .payload_len = std.mem.readInt(u32, bytes[12..16], .little),
        };
    }
};

pub const PartitionRevision = struct {
    partition_id: []const u8,
    revision: u64,
};

pub const no_ordinal: u32 = std.math.maxInt(u32);

pub const Cursor = struct {
    database_epoch: u64,
    partition_id: []const u8,
    revision: u64,
    query_hash: u64,
    security_version: u64,
    partition_cursors: []const PartitionRevision = &.{},

    pub fn deinit(self: Cursor, allocator: Allocator) void {
        allocator.free(self.partition_id);
        for (self.partition_cursors) |pc| allocator.free(pc.partition_id);
        allocator.free(self.partition_cursors);
    }
};

pub const PageCursor = struct {
    database_epoch: u64,
    query_hash: u64,
    security_version: u64,
    snapshot_revision: u64,
    last_sort_tuple: []const Value,
    last_path: Path,

    pub fn deinit(self: PageCursor, allocator: Allocator) void {
        for (self.last_sort_tuple) |v| v.deinit(allocator);
        allocator.free(self.last_sort_tuple);
        self.last_path.deinit(allocator);
    }
};

pub const ErrorResp = struct {
    code: ErrorCode,
    message: []const u8,
    detail: []const u8 = "",

    pub fn deinit(self: ErrorResp, allocator: Allocator) void {
        allocator.free(self.message);
        allocator.free(self.detail);
    }
};

pub const FilterOp = enum(u8) {
    eq = 0,
    ne = 1,
    lt = 2,
    le = 3,
    gt = 4,
    ge = 5,
    in = 6,
    array_contains = 7,
    starts_with = 8,
    array_contains_any = 9,
    not_in = 10,
    exists = 11,
};

pub const QueryFilter = struct {
    field: []const u8,
    op: FilterOp,
    value: Value,
};

pub const QueryOrderBy = struct {
    field: []const u8,
    direction: SortDirection = .asc,
};

pub const QueryReq = struct {
    path: Path,
    shallow: bool = false,
    depth: u16 = 1,
    filters: []const QueryFilter = &.{},
    order_by: []const QueryOrderBy = &.{},
    limit: u32 = 100,
    page_cursor: ?PageCursor = null,
    include_refs: []const []const u8 = &.{},
};

pub const AuthReq = struct {
    token: []const u8,
};

pub const AuthResp = struct {
    authenticated: bool,
    subject: []const u8,
    security_version: u64,
};

pub const SubscribeResyncReason = enum(u8) {
    cursor_expired = 1,
    epoch_changed = 2,
    backpressure = 3,
    security_revoked = 4,
    partition_moved = 5,
    partition_split = 6,
};

pub const WireError = error{
    UnexpectedEof,
    InvalidMagic,
    UnsupportedVersion,
    UnknownMessageType,
    InvalidEncoding,
    InvalidUtf8,
    InvalidPath,
    OutOfMemory,
};

// --- Little-Endian Primitive Helpers ---

pub fn writeU16Le(buf: *std.ArrayList(u8), allocator: Allocator, v: u16) Allocator.Error!void {
    var tmp: [2]u8 = undefined;
    std.mem.writeInt(u16, &tmp, v, .little);
    try buf.appendSlice(allocator, &tmp);
}

pub fn writeU32Le(buf: *std.ArrayList(u8), allocator: Allocator, v: u32) Allocator.Error!void {
    var tmp: [4]u8 = undefined;
    std.mem.writeInt(u32, &tmp, v, .little);
    try buf.appendSlice(allocator, &tmp);
}

pub fn writeU64Le(buf: *std.ArrayList(u8), allocator: Allocator, v: u64) Allocator.Error!void {
    var tmp: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp, v, .little);
    try buf.appendSlice(allocator, &tmp);
}

pub fn writeBytes(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    try writeU32Le(buf, allocator, @intCast(s.len));
    try buf.appendSlice(allocator, s);
}

pub fn readU16Le(input: []const u8, pos: *usize) WireError!u16 {
    if (pos.* + 2 > input.len) return error.UnexpectedEof;
    const v = std.mem.readInt(u16, input[pos.*..][0..2], .little);
    pos.* += 2;
    return v;
}

pub fn readU32Le(input: []const u8, pos: *usize) WireError!u32 {
    if (pos.* + 4 > input.len) return error.UnexpectedEof;
    const v = std.mem.readInt(u32, input[pos.*..][0..4], .little);
    pos.* += 4;
    return v;
}

pub fn readU64Le(input: []const u8, pos: *usize) WireError!u64 {
    if (pos.* + 8 > input.len) return error.UnexpectedEof;
    const v = std.mem.readInt(u64, input[pos.*..][0..8], .little);
    pos.* += 8;
    return v;
}

pub fn readBytesSlice(input: []const u8, pos: *usize) WireError![]const u8 {
    const len = try readU32Le(input, pos);
    if (len > input.len - pos.*) return error.UnexpectedEof;
    const slice = input[pos.* .. pos.* + len];
    pos.* += len;
    return slice;
}

fn checkDecodeCount(input: []const u8, pos: usize, count: u32, min_bytes_per_elem: usize) WireError!void {
    if (count > max_decode_elements) return error.InvalidEncoding;
    const remaining = input.len - pos;
    const needed = @as(u64, count) * @as(u64, min_bytes_per_elem);
    if (needed > remaining) return error.UnexpectedEof;
}

pub fn readBytesDup(input: []const u8, pos: *usize, allocator: Allocator) WireError![]u8 {
    const slice = try readBytesSlice(input, pos);
    return allocator.dupe(u8, slice);
}

// --- Canonical Wire Value Encoding (LE) ---

pub fn encodeValue(buf: *std.ArrayList(u8), allocator: Allocator, val: Value) Allocator.Error!void {
    try buf.append(allocator, @backingInt(std.meta.activeTag(val)));
    switch (val) {
        .absent, .null => {},
        .boolean => |b| try buf.append(allocator, @intFromBool(b)),
        .int64 => |i| try writeU64Le(buf, allocator, @bitCast(i)),
        .float64 => |f| try writeU64Le(buf, allocator, @bitCast(f)),
        .timestamp => |ts| try writeU64Le(buf, allocator, @bitCast(ts)),
        .string => |s| try writeBytes(buf, allocator, s),
        .bytes => |b| try writeBytes(buf, allocator, b),
        .reference => |p| try writeBytes(buf, allocator, p.bytes),
        .array => |items| {
            try writeU32Le(buf, allocator, @intCast(items.len));
            for (items) |item| {
                try encodeValue(buf, allocator, item);
            }
        },
        .object => |fields| {
            try writeU32Le(buf, allocator, @intCast(fields.len));
            for (fields) |f| {
                try writeBytes(buf, allocator, f.key);
                try encodeValue(buf, allocator, f.value);
            }
        },
    }
}

pub const max_decode_nodes: usize = 65_536;
pub const max_decoded_bytes: usize = 16 * 1024 * 1024;
pub const max_page_cursor_values: usize = 32;
pub const max_cursor_partitions: usize = 1024;

/// Shared per-frame / per-value decode resource budget preventing heap-amplification DoS
/// (e.g., dense 1-byte null arrays expanding into massive `Value` union allocations).
pub const DecodeBudget = struct {
    nodes_used: usize = 0,
    bytes_used: usize = 0,
    max_nodes: usize = max_decode_nodes,
    max_bytes: usize = max_decoded_bytes,

    pub fn reserve(self: *DecodeBudget, add_nodes: usize, add_bytes: usize) WireError!void {
        if (add_nodes > self.max_nodes or self.nodes_used > self.max_nodes - add_nodes) {
            return error.InvalidEncoding;
        }
        if (add_bytes > self.max_bytes or self.bytes_used > self.max_bytes - add_bytes) {
            return error.InvalidEncoding;
        }
        self.nodes_used += add_nodes;
        self.bytes_used += add_bytes;
    }

    pub fn checkContainerAlloc(self: *DecodeBudget, count: u32, elem_mem_size: usize) WireError!void {
        const c: usize = @intCast(count);
        if (c > self.max_nodes or self.nodes_used > self.max_nodes - c) {
            return error.InvalidEncoding;
        }
        const alloc_bytes = std.math.mul(usize, c, elem_mem_size) catch return error.InvalidEncoding;
        if (alloc_bytes > self.max_bytes or self.bytes_used > self.max_bytes - alloc_bytes) {
            return error.InvalidEncoding;
        }
        self.bytes_used += alloc_bytes;
    }
};

pub fn decodeValue(input: []const u8, pos: *usize, allocator: Allocator) WireError!Value {
    var budget = DecodeBudget{};
    return decodeValueWithBudget(input, pos, allocator, &budget);
}

pub fn decodeValueWithBudget(
    input: []const u8,
    pos: *usize,
    allocator: Allocator,
    budget: *DecodeBudget,
) WireError!Value {
    return decodeValueDepth(input, pos, allocator, 0, budget);
}

fn decodeValueDepth(
    input: []const u8,
    pos: *usize,
    allocator: Allocator,
    depth: usize,
    budget: *DecodeBudget,
) WireError!Value {
    if (depth > max_value_depth) return error.InvalidEncoding;
    try budget.reserve(1, 0);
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
        .int64 => return .{ .int64 = @bitCast(try readU64Le(input, pos)) },
        .float64 => return .{ .float64 = @bitCast(try readU64Le(input, pos)) },
        .timestamp => return .{ .timestamp = @bitCast(try readU64Le(input, pos)) },
        .string => {
            const slice = try readBytesSlice(input, pos);
            try budget.reserve(0, slice.len);
            if (!std.unicode.utf8ValidateSlice(slice)) return error.InvalidUtf8;
            return .{ .string = try allocator.dupe(u8, slice) };
        },
        .bytes => {
            const slice = try readBytesSlice(input, pos);
            try budget.reserve(0, slice.len);
            return .{ .bytes = try allocator.dupe(u8, slice) };
        },
        .reference => {
            const slice = try readBytesSlice(input, pos);
            try budget.reserve(0, slice.len);
            const dup = try allocator.dupe(u8, slice);
            errdefer allocator.free(dup);
            const p = Path.parse(dup) catch return error.InvalidPath;
            return .{ .reference = p };
        },
        .array => {
            const count = try readU32Le(input, pos);
            try checkDecodeCount(input, pos.*, count, 1);
            try budget.checkContainerAlloc(count, @sizeOf(Value));
            const out = try allocator.alloc(Value, count);
            var init_count: usize = 0;
            errdefer {
                for (out[0..init_count]) |it| it.deinit(allocator);
                allocator.free(out);
            }
            for (0..count) |i| {
                out[i] = try decodeValueDepth(input, pos, allocator, depth + 1, budget);
                init_count += 1;
            }
            return .{ .array = out };
        },
        .object => {
            const count = try readU32Le(input, pos);
            try checkDecodeCount(input, pos.*, count, 5);
            try budget.checkContainerAlloc(count, @sizeOf(Field));
            const out = try allocator.alloc(Field, count);
            var init_count: usize = 0;
            errdefer {
                for (out[0..init_count]) |f| {
                    allocator.free(f.key);
                    f.value.deinit(allocator);
                }
                allocator.free(out);
            }
            for (0..count) |i| {
                const kslice = try readBytesSlice(input, pos);
                try budget.reserve(0, kslice.len);
                if (!std.unicode.utf8ValidateSlice(kslice)) return error.InvalidUtf8;
                const kdup = try allocator.dupe(u8, kslice);
                errdefer allocator.free(kdup);
                const val = try decodeValueDepth(input, pos, allocator, depth + 1, budget);
                out[i] = .{ .key = kdup, .value = val };
                init_count += 1;
            }
            return .{ .object = out };
        },
    }
}

// --- Cursor & PageCursor Codecs ---

pub fn encodeCursor(buf: *std.ArrayList(u8), allocator: Allocator, c: Cursor) Allocator.Error!void {
    try writeU64Le(buf, allocator, c.database_epoch);
    try writeBytes(buf, allocator, c.partition_id);
    try writeU64Le(buf, allocator, c.revision);
    try writeU64Le(buf, allocator, c.query_hash);
    try writeU64Le(buf, allocator, c.security_version);
    try writeU32Le(buf, allocator, @intCast(c.partition_cursors.len));
    for (c.partition_cursors) |pc| {
        try writeBytes(buf, allocator, pc.partition_id);
        try writeU64Le(buf, allocator, pc.revision);
    }
}

pub fn decodeCursor(input: []const u8, pos: *usize, allocator: Allocator) WireError!Cursor {
    const epoch = try readU64Le(input, pos);
    const pid = try readBytesDup(input, pos, allocator);
    errdefer allocator.free(pid);
    const rev = try readU64Le(input, pos);
    const qhash = try readU64Le(input, pos);
    const sec_ver = try readU64Le(input, pos);
    const vec_len = try readU32Le(input, pos);
    if (vec_len > max_cursor_partitions) return error.InvalidEncoding;
    try checkDecodeCount(input, pos.*, vec_len, 12);
    const vec = try allocator.alloc(PartitionRevision, vec_len);
    var init_count: usize = 0;
    errdefer {
        for (vec[0..init_count]) |pc| allocator.free(pc.partition_id);
        allocator.free(vec);
    }
    for (0..vec_len) |i| {
        const p = try readBytesDup(input, pos, allocator);
        errdefer allocator.free(p);
        const r = try readU64Le(input, pos);
        vec[i] = .{ .partition_id = p, .revision = r };
        init_count += 1;
    }
    return .{
        .database_epoch = epoch,
        .partition_id = pid,
        .revision = rev,
        .query_hash = qhash,
        .security_version = sec_ver,
        .partition_cursors = vec,
    };
}

pub fn encodePageCursor(buf: *std.ArrayList(u8), allocator: Allocator, pc: PageCursor) Allocator.Error!void {
    try writeU64Le(buf, allocator, pc.database_epoch);
    try writeU64Le(buf, allocator, pc.query_hash);
    try writeU64Le(buf, allocator, pc.security_version);
    try writeU64Le(buf, allocator, pc.snapshot_revision);
    try writeU32Le(buf, allocator, @intCast(pc.last_sort_tuple.len));
    for (pc.last_sort_tuple) |v| {
        try encodeValue(buf, allocator, v);
    }
    try writeBytes(buf, allocator, pc.last_path.bytes);
}

pub fn decodePageCursor(input: []const u8, pos: *usize, allocator: Allocator) WireError!PageCursor {
    var budget = DecodeBudget{};
    return decodePageCursorWithBudget(input, pos, allocator, &budget);
}

pub fn decodePageCursorWithBudget(
    input: []const u8,
    pos: *usize,
    allocator: Allocator,
    budget: *DecodeBudget,
) WireError!PageCursor {
    const epoch = try readU64Le(input, pos);
    const qhash = try readU64Le(input, pos);
    const sec_ver = try readU64Le(input, pos);
    const snap_rev = try readU64Le(input, pos);
    const tup_len = try readU32Le(input, pos);
    try checkDecodeCount(input, pos.*, tup_len, 1);
    if (tup_len > max_page_cursor_values) return error.InvalidEncoding;
    try budget.checkContainerAlloc(tup_len, @sizeOf(Value));
    const tup = try allocator.alloc(Value, tup_len);
    var init_count: usize = 0;
    errdefer {
        for (tup[0..init_count]) |v| v.deinit(allocator);
        allocator.free(tup);
    }
    for (0..tup_len) |i| {
        tup[i] = try decodeValueWithBudget(input, pos, allocator, budget);
        init_count += 1;
    }
    const raw_path_slice = try readBytesSlice(input, pos);
    try budget.reserve(0, raw_path_slice.len);
    const raw_path = try allocator.dupe(u8, raw_path_slice);
    errdefer allocator.free(raw_path);
    const p = Path.parse(raw_path) catch return error.InvalidPath;
    return .{
        .database_epoch = epoch,
        .query_hash = qhash,
        .security_version = sec_ver,
        .snapshot_revision = snap_rev,
        .last_sort_tuple = tup,
        .last_path = p,
    };
}

// --- Frame & Common Message Codecs ---

pub fn encodeFrame(
    allocator: Allocator,
    msg_type: MsgType,
    flags: u16,
    request_id: u32,
    payload: []const u8,
) Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, header_size + payload.len);
    const hdr = (FrameHeader{
        .msg_type = msg_type,
        .flags = flags,
        .request_id = request_id,
        .payload_len = @intCast(payload.len),
    }).encode();
    @memcpy(out[0..header_size], &hdr);
    if (payload.len > 0) {
        @memcpy(out[header_size..], payload);
    }
    return out;
}

pub fn encodeErrorResp(buf: *std.ArrayList(u8), allocator: Allocator, err: ErrorResp) Allocator.Error!void {
    try writeU16Le(buf, allocator, @backingInt(err.code));
    try writeBytes(buf, allocator, err.message);
    try writeBytes(buf, allocator, err.detail);
}

pub fn decodeErrorResp(input: []const u8, pos: *usize, allocator: Allocator) WireError!ErrorResp {
    const raw_code = try readU16Le(input, pos);
    const code = std.enums.fromInt(ErrorCode, raw_code) orelse return error.InvalidEncoding;
    const msg = try readBytesDup(input, pos, allocator);
    errdefer allocator.free(msg);
    const det = try readBytesDup(input, pos, allocator);
    return .{
        .code = code,
        .message = msg,
        .detail = det,
    };
}

pub fn encodeMutationEnvelope(buf: *std.ArrayList(u8), allocator: Allocator, env: MutationEnvelope) Allocator.Error!void {
    try writeBytes(buf, allocator, env.client_id);
    try writeBytes(buf, allocator, env.mutation_id);
    try writeU64Le(buf, allocator, env.base_revision);
    if (env.record_generation) |gen| {
        try buf.append(allocator, 1);
        try writeU64Le(buf, allocator, gen);
    } else {
        try buf.append(allocator, 0);
    }
    try buf.append(allocator, @backingInt(env.op));
    try writeBytes(buf, allocator, env.path.bytes);
    try encodeValue(buf, allocator, env.payload);
    try writeU64Le(buf, allocator, env.cas_expected_revision);
    try writeU64Le(buf, allocator, env.cas_expected_generation);
}

pub fn encodeMutationReceipt(buf: *std.ArrayList(u8), allocator: Allocator, r: MutationReceipt) Allocator.Error!void {
    try writeU64Le(buf, allocator, r.revision);
    try writeU64Le(buf, allocator, r.generation);
    try writeU16Le(buf, allocator, @backingInt(r.status));
    try encodeValue(buf, allocator, r.result);
}

pub fn decodeMutationReceipt(input: []const u8, pos: *usize, allocator: Allocator) WireError!MutationReceipt {
    const rev = try readU64Le(input, pos);
    const gen = try readU64Le(input, pos);
    const raw_status = try readU16Le(input, pos);
    const status = std.enums.fromInt(ErrorCode, raw_status) orelse return error.InvalidEncoding;
    const res = try decodeValue(input, pos, allocator);
    return .{
        .revision = rev,
        .generation = gen,
        .status = status,
        .result = res,
    };
}

test "WireCodec frame header, value, cursor, and page cursor roundtrips" {
    const testing = std.testing;
    const frame = try encodeFrame(testing.allocator, .query_req, 0x03, 42, "abc");
    defer testing.allocator.free(frame);

    const hdr = try FrameHeader.decode(frame);
    try testing.expectEqual(magic_bytes, hdr.magic);
    try testing.expectEqual(protocol_version, hdr.version);
    try testing.expectEqual(MsgType.query_req, hdr.msg_type);
    try testing.expectEqual(@as(u16, 0x03), hdr.flags);
    try testing.expectEqual(@as(u32, 42), hdr.request_id);
    try testing.expectEqual(@as(u32, 3), hdr.payload_len);

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);

    const cur = Cursor{
        .database_epoch = 7,
        .partition_id = "acme",
        .revision = 99,
        .query_hash = 0xdeadbeef,
        .security_version = 3,
        .partition_cursors = &.{
            .{ .partition_id = "acme#b0", .revision = 11 },
            .{ .partition_id = "acme#b1", .revision = 12 },
        },
    };
    try encodeCursor(&buf, testing.allocator, cur);
    var pos: usize = 0;
    const cur_dec = try decodeCursor(buf.items, &pos, testing.allocator);
    defer cur_dec.deinit(testing.allocator);
    try testing.expectEqual(buf.items.len, pos);
    try testing.expectEqual(@as(u64, 7), cur_dec.database_epoch);
    try testing.expectEqualStrings("acme", cur_dec.partition_id);
    try testing.expectEqual(@as(usize, 2), cur_dec.partition_cursors.len);
    try testing.expectEqualStrings("acme#b1", cur_dec.partition_cursors[1].partition_id);

    buf.clearRetainingCapacity();
    const pc = PageCursor{
        .database_epoch = 7,
        .query_hash = 123,
        .security_version = 4,
        .snapshot_revision = 50,
        .last_sort_tuple = &.{ .{ .int64 = 10 }, .{ .string = "hi" } },
        .last_path = try Path.parse("/orgs/acme/posts/p9"),
    };
    try encodePageCursor(&buf, testing.allocator, pc);
    pos = 0;
    const pc_dec = try decodePageCursor(buf.items, &pos, testing.allocator);
    defer pc_dec.deinit(testing.allocator);
    try testing.expectEqual(buf.items.len, pos);
    try testing.expectEqualStrings("/orgs/acme/posts/p9", pc_dec.last_path.bytes);
    try testing.expectEqual(@as(i64, 10), pc_dec.last_sort_tuple[0].int64);
}

test "WireCodec rejects truncated untrusted u32 counts before allocating" {
    const testing = std.testing;
    // Value.array with count = 0xFFFFFFFF
    const bad_arr = [_]u8{ @backingInt(ValueTag.array), 0xFF, 0xFF, 0xFF, 0xFF };
    var pos: usize = 0;
    try testing.expectError(error.InvalidEncoding, decodeValue(&bad_arr, &pos, testing.allocator));

    // Value.array with count = 1000 on 5-byte input -> UnexpectedEof
    const trunc_arr = [_]u8{ @backingInt(ValueTag.array), 0xE8, 0x03, 0x00, 0x00 };
    pos = 0;
    try testing.expectError(error.UnexpectedEof, decodeValue(&trunc_arr, &pos, testing.allocator));

    // Value.object with count = 1000 on 5-byte input -> UnexpectedEof
    const trunc_obj = [_]u8{ @backingInt(ValueTag.object), 0xE8, 0x03, 0x00, 0x00 };
    pos = 0;
    try testing.expectError(error.UnexpectedEof, decodeValue(&trunc_obj, &pos, testing.allocator));

    // Cursor with vec_len = 0xFFFFFFFF
    var bad_cur: [8 + 4 + 8 + 8 + 8 + 4]u8 = @splat(0);
    @memset(bad_cur[36..40], 0xFF);
    pos = 0;
    try testing.expectError(error.InvalidEncoding, decodeCursor(&bad_cur, &pos, testing.allocator));

    // PageCursor with tup_len = 100 on truncated buffer
    var bad_pc: [36]u8 = @splat(0);
    bad_pc[32] = 100;
    pos = 0;
    try testing.expectError(error.UnexpectedEof, decodePageCursor(&bad_pc, &pos, testing.allocator));
}
