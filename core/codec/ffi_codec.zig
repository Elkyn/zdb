const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const wire = @import("wire_codec.zig");

/// C-ABI compatible flat buffer descriptor.
/// Mirrors `ZdbBuffer` in `ffi/include/zdb.h`.
pub const ZdbBuffer = extern struct {
    ptr: ?[*]u8 = null,
    len: usize = 0,
    cap: usize = 0,
    arena_handle: ?*anyopaque = null,

    pub fn fromSliceOwned(allocator: Allocator, slice: []u8) ZdbBuffer {
        _ = allocator;
        return .{
            .ptr = if (slice.len > 0) slice.ptr else null,
            .len = slice.len,
            .cap = slice.len,
            .arena_handle = null,
        };
    }

    pub fn asSlice(self: ZdbBuffer) []const u8 {
        const p = self.ptr orelse return &.{};
        return p[0..self.len];
    }

    pub fn freeOwned(self: *ZdbBuffer, allocator: Allocator) void {
        if (self.ptr) |p| {
            if (self.cap > 0) {
                allocator.free(p[0..self.cap]);
            }
        }
        self.* = .{};
    }
};

/// Arena-backed allocator wrapper for coarse-grained FFI outputs.
pub const FfiBufferArena = struct {
    backing: Allocator,
    arena: std.heap.ArenaAllocator,

    pub fn create(backing: Allocator) Allocator.Error!*FfiBufferArena {
        const self = try backing.create(FfiBufferArena);
        self.* = .{
            .backing = backing,
            .arena = std.heap.ArenaAllocator.init(backing),
        };
        return self;
    }

    pub fn allocBuffer(self: *FfiBufferArena, bytes: []const u8) Allocator.Error!ZdbBuffer {
        const a = self.arena.allocator();
        const dup = try a.dupe(u8, bytes);
        return .{
            .ptr = if (dup.len > 0) dup.ptr else null,
            .len = dup.len,
            .cap = dup.len,
            .arena_handle = self,
        };
    }

    pub fn destroy(self: *FfiBufferArena) void {
        const backing = self.backing;
        self.arena.deinit();
        backing.destroy(self);
    }
};

pub fn freeZdbBuffer(buf: *ZdbBuffer, fallback_allocator: ?Allocator) void {
    if (buf.arena_handle) |h| {
        const arena: *FfiBufferArena = @ptrCast(@alignCast(h));
        arena.destroy();
        buf.* = .{};
        return;
    }
    if (fallback_allocator) |alloc| {
        buf.freeOwned(alloc);
    }
}

/// Packs `(out_ptr << 32) | out_len` for wasm32 linear memory command returns.
pub inline fn packWasmResult(ptr: u32, len: u32) u64 {
    return (@as(u64, ptr) << 32) | @as(u64, len);
}

pub inline fn unpackWasmPtr(packed_val: u64) u32 {
    return @intCast(packed_val >> 32);
}

pub inline fn unpackWasmLen(packed_val: u64) u32 {
    return @intCast(packed_val & 0xFFFF_FFFF);
}

pub const FfiResultView = struct {
    status: ErrorCode,
    payload: []const u8,
};

/// Encodes `[u32_le status | payload]` for wasm32 / C-ABI flat result buffers.
pub fn encodeFfiResult(allocator: Allocator, status: ErrorCode, payload: []const u8) Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, 4 + payload.len);
    std.mem.writeInt(u32, out[0..4], @intFromEnum(status), .little);
    if (payload.len > 0) {
        @memcpy(out[4..], payload);
    }
    return out;
}

pub fn decodeFfiResult(bytes: []const u8) error{ UnexpectedEof, InvalidEncoding }!FfiResultView {
    if (bytes.len < 4) return error.UnexpectedEof;
    const raw_status = std.mem.readInt(u32, bytes[0..4], .little);
    if (raw_status > std.math.maxInt(u16)) return error.InvalidEncoding;
    const code = std.enums.fromInt(ErrorCode, @as(u16, @intCast(raw_status))) orelse return error.InvalidEncoding;
    return .{
        .status = code,
        .payload = bytes[4..],
    };
}

/// Encodes a Value into a canonical flat FFI byte buffer (reusing canonical Wire Value format).
pub fn encodeFfiValue(allocator: Allocator, val: Value) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try wire.encodeValue(&buf, allocator, val);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeFfiValue(allocator: Allocator, bytes: []const u8) wire.WireError!Value {
    var pos: usize = 0;
    const val = try wire.decodeValue(bytes, &pos, allocator);
    errdefer val.deinit(allocator);
    if (pos != bytes.len) return error.InvalidEncoding;
    return val;
}

/// Encodes a batch of RecordEnvelopes into a flat FFI binary buffer.
pub fn encodeRecordBatch(allocator: Allocator, records: []const RecordEnvelope) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try wire.writeU32Le(&buf, allocator, @intCast(records.len));
    for (records) |rec| {
        try wire.writeBytes(&buf, allocator, rec.partition_id);
        try wire.writeBytes(&buf, allocator, rec.path.bytes);
        try wire.writeU64Le(&buf, allocator, rec.revision);
        try wire.writeU64Le(&buf, allocator, rec.generation);
        try buf.append(allocator, @intFromBool(rec.deleted));
        try wire.encodeValue(&buf, allocator, rec.payload);
    }
    return buf.toOwnedSlice(allocator);
}

pub fn decodeRecordBatch(allocator: Allocator, bytes: []const u8) wire.WireError![]RecordEnvelope {
    var pos: usize = 0;
    const count = try wire.readU32Le(bytes, &pos);
    if (count > wire.max_decode_elements) return error.InvalidEncoding;
    const needed = @as(u64, count) * 26;
    if (needed > bytes.len - pos) return error.UnexpectedEof;
    const out = try allocator.alloc(RecordEnvelope, count);
    var init_count: usize = 0;
    errdefer {
        for (out[0..init_count]) |rec| rec.deinit(allocator);
        allocator.free(out);
    }

    for (0..count) |i| {
        const pid = try wire.readBytesDup(bytes, &pos, allocator);
        errdefer allocator.free(pid);
        const raw_path = try wire.readBytesDup(bytes, &pos, allocator);
        errdefer allocator.free(raw_path);
        const path = model.Path.parse(raw_path) catch return error.InvalidPath;
        const rev = try wire.readU64Le(bytes, &pos);
        const gen = try wire.readU64Le(bytes, &pos);
        if (pos >= bytes.len) return error.UnexpectedEof;
        const deleted = switch (bytes[pos]) {
            0 => false,
            1 => true,
            else => return error.InvalidEncoding,
        };
        pos += 1;
        const payload = try wire.decodeValue(bytes, &pos, allocator);
        out[i] = .{
            .partition_id = pid,
            .path = path,
            .revision = rev,
            .generation = gen,
            .deleted = deleted,
            .payload = payload,
        };
        init_count += 1;
    }
    return out;
}

test "FfiCodec buffer arena, wasm packing, and record batch roundtrip" {
    const testing = std.testing;
    const arena = try FfiBufferArena.create(testing.allocator);
    const res = try encodeFfiResult(testing.allocator, .ok, "hello");
    defer testing.allocator.free(res);

    var buf = try arena.allocBuffer(res);
    try testing.expectEqual(@as(usize, 9), buf.len);
    const decoded = try decodeFfiResult(buf.asSlice());
    try testing.expectEqual(ErrorCode.ok, decoded.status);
    try testing.expectEqualStrings("hello", decoded.payload);
    freeZdbBuffer(&buf, null);

    const packed_u64 = packWasmResult(0x1234_5678, 0x0000_0042);
    try testing.expectEqual(@as(u32, 0x1234_5678), unpackWasmPtr(packed_u64));
    try testing.expectEqual(@as(u32, 0x42), unpackWasmLen(packed_u64));

    const payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 99 } },
    });
    defer payload.deinit(testing.allocator);

    const recs = [_]RecordEnvelope{.{
        .partition_id = "acme",
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .revision = 5,
        .generation = 2,
        .deleted = false,
        .payload = payload,
    }};
    const batch_bytes = try encodeRecordBatch(testing.allocator, &recs);
    defer testing.allocator.free(batch_bytes);

    const dec_recs = try decodeRecordBatch(testing.allocator, batch_bytes);
    defer {
        for (dec_recs) |r| r.deinit(testing.allocator);
        testing.allocator.free(dec_recs);
    }
    try testing.expectEqual(@as(usize, 1), dec_recs.len);
    try testing.expectEqualStrings("acme", dec_recs[0].partition_id);
    try testing.expectEqual(@as(i64, 99), dec_recs[0].payload.getField("score").int64);
}

test "FfiCodec rejects truncated untrusted u32 count before allocating" {
    const testing = std.testing;
    const bad_max = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF };
    try testing.expectError(error.InvalidEncoding, decodeRecordBatch(testing.allocator, &bad_max));

    const bad_trunc = [_]u8{ 0x10, 0x00, 0x00, 0x00 };
    try testing.expectError(error.UnexpectedEof, decodeRecordBatch(testing.allocator, &bad_trunc));
}
