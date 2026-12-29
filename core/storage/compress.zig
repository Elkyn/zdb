const std = @import("std");
const Allocator = std.mem.Allocator;

pub const CompressError = error{
    CorruptInput,
    OutputTooLarge,
    OutOfMemory,
};

const hash_log: u6 = 12;
const hash_shift: u5 = @intCast(32 - hash_log);
const hash_size: usize = @as(usize, 1) << hash_log;
const min_match: usize = 4;
const last_literals_guard: usize = 5;
const mf_limit: usize = 12;
const skip_strength: u32 = 6;

const Mode = enum(u8) {
    raw = 0x00,
    lz4 = 0x01,
};

inline fn readU32Unaligned(ptr: [*]const u8) u32 {
    return std.mem.readInt(u32, ptr[0..4], .little);
}

inline fn hash4(v: u32) u32 {
    return (v *% 2654435761) >> hash_shift;
}

/// Pure-Zig LZ4-style fast block compression.
/// Wire format: `[mode: u8 (0=raw, 1=lz4)][uncompressed_len: u32 LE][payload...]`
/// Falls back to raw storage if compression does not reduce size.
pub fn compress(allocator: Allocator, src: []const u8) Allocator.Error![]u8 {
    // Upper bound for compressed payload: header (5 bytes) + worst-case raw size + small margin
    const max_cap = 5 + src.len + (src.len / 255) + 16;
    const out = try allocator.alloc(u8, max_cap);
    errdefer allocator.free(out);

    std.mem.writeInt(u32, out[1..5], @intCast(src.len), .little);

    if (src.len < mf_limit) {
        out[0] = @backingInt(Mode.raw);
        @memcpy(out[5 .. 5 + src.len], src);
        return allocator.realloc(out, 5 + src.len);
    }

    const comp_len = compressLz4Block(src, out[5..]) orelse {
        out[0] = @backingInt(Mode.raw);
        @memcpy(out[5 .. 5 + src.len], src);
        return allocator.realloc(out, 5 + src.len);
    };

    if (comp_len >= src.len) {
        out[0] = @backingInt(Mode.raw);
        @memcpy(out[5 .. 5 + src.len], src);
        return allocator.realloc(out, 5 + src.len);
    }

    out[0] = @backingInt(Mode.lz4);
    return allocator.realloc(out, 5 + comp_len);
}

/// Decompresses a block produced by `compress`.
/// Strictly validates bounds, offsets, and exact output/input lengths.
pub fn decompress(allocator: Allocator, src: []const u8, max_out_len: usize) CompressError![]u8 {
    if (src.len < 5) return error.CorruptInput;
    const mode_raw = src[0];
    const uncomp_len: usize = std.mem.readInt(u32, src[1..5], .little);
    if (uncomp_len > max_out_len) return error.OutputTooLarge;

    const payload = src[5..];
    const mode = std.enums.fromInt(Mode, mode_raw) orelse return error.CorruptInput;

    const out = try allocator.alloc(u8, uncomp_len);
    errdefer allocator.free(out);

    switch (mode) {
        .raw => {
            if (payload.len != uncomp_len) return error.CorruptInput;
            @memcpy(out, payload);
        },
        .lz4 => {
            try decompressLz4Block(payload, out);
        },
    }
    return out;
}

fn writeExtLen(dst: []u8, pos: *usize, len: usize) bool {
    var rem = len;
    while (rem >= 255) {
        if (pos.* >= dst.len) return false;
        dst[pos.*] = 255;
        pos.* += 1;
        rem -= 255;
    }
    if (pos.* >= dst.len) return false;
    dst[pos.*] = @intCast(rem);
    pos.* += 1;
    return true;
}

fn compressLz4Block(src: []const u8, dst: []u8) ?usize {
    var table: [hash_size]u32 = @splat(0);
    var ip: usize = 0;
    var anchor: usize = 0;
    var op: usize = 0;
    const mflimit_pos = src.len - mf_limit;
    const match_limit = src.len - last_literals_guard;

    if (src.len < mf_limit) return null;

    // Seed first position
    table[hash4(readU32Unaligned(src.ptr))] = 0;
    ip = 1;

    while (ip <= mflimit_pos) {
        var forward_ip = ip;
        var step: usize = 1;
        var search_match_nb: u32 = 1 << skip_strength;
        var match_pos: usize = 0;
        var found = false;

        while (true) {
            ip = forward_ip;
            forward_ip += step;
            step = search_match_nb >> skip_strength;
            search_match_nb += 1;

            if (forward_ip > mflimit_pos) break;

            const h = hash4(readU32Unaligned(src.ptr + ip));
            const cand: usize = table[h];
            table[h] = @intCast(ip);

            if (cand < ip and ip - cand <= 65535) {
                if (readU32Unaligned(src.ptr + cand) == readU32Unaligned(src.ptr + ip)) {
                    match_pos = cand;
                    found = true;
                    break;
                }
            }
        }

        if (!found) break;

        // Backtrack while bytes match before anchor
        while (ip > anchor and match_pos > 0 and src[ip - 1] == src[match_pos - 1]) {
            ip -= 1;
            match_pos -= 1;
        }

        // Encode literal length
        const lit_len = ip - anchor;
        if (op >= dst.len) return null;
        const token_idx = op;
        op += 1;
        if (lit_len >= 15) {
            dst[token_idx] = 15 << 4;
            if (!writeExtLen(dst, &op, lit_len - 15)) return null;
        } else {
            dst[token_idx] = @as(u8, @intCast(lit_len)) << 4;
        }

        // Copy literals
        if (op + lit_len > dst.len) return null;
        @memcpy(dst[op .. op + lit_len], src[anchor .. anchor + lit_len]);
        op += lit_len;

        // Loop to encode match + chained matches
        while (true) {
            const offset: u16 = @intCast(ip - match_pos);
            if (op + 2 > dst.len) return null;
            std.mem.writeInt(u16, dst[op..][0..2], offset, .little);
            op += 2;

            // Extend match forward
            var m_ip = ip + min_match;
            var m_ref = match_pos + min_match;
            while (m_ip < match_limit and src[m_ip] == src[m_ref]) {
                m_ip += 1;
                m_ref += 1;
            }
            const match_len_minus_4 = m_ip - ip - min_match;
            if (match_len_minus_4 >= 15) {
                dst[token_idx] |= 15;
                if (!writeExtLen(dst, &op, match_len_minus_4 - 15)) return null;
            } else {
                dst[token_idx] |= @intCast(match_len_minus_4);
            }

            ip = m_ip;
            anchor = ip;

            if (ip > mflimit_pos) break;

            // Update hash table at ip - 2
            table[hash4(readU32Unaligned(src.ptr + ip - 2))] = @intCast(ip - 2);

            // Check immediate next match
            const h2 = hash4(readU32Unaligned(src.ptr + ip));
            const cand2: usize = table[h2];
            table[h2] = @intCast(ip);

            if (cand2 < ip and ip - cand2 <= 65535 and readU32Unaligned(src.ptr + cand2) == readU32Unaligned(src.ptr + ip)) {
                match_pos = cand2;
                if (op >= dst.len) return null;
                // New token with 0 literals
                dst[op] = 0;
                op += 1;
                // Wait: token_idx needs to point to this new token!
                // Handle cleanly by breaking or updating token_idx? Cannot reassign const token_idx, so break to outer loop!
                // Rewind op & don't consume cand2 as zero-literal chained match, let outer loop pick it up cleanly at ip!
                op -= 1;
                break;
            } else {
                break;
            }
        }
    }

    // Encode trailing literals
    const last_lits = src.len - anchor;
    if (op >= dst.len) return null;
    const last_tok = op;
    op += 1;
    if (last_lits >= 15) {
        dst[last_tok] = 15 << 4;
        if (!writeExtLen(dst, &op, last_lits - 15)) return null;
    } else {
        dst[last_tok] = @as(u8, @intCast(last_lits)) << 4;
    }
    if (op + last_lits > dst.len) return null;
    @memcpy(dst[op .. op + last_lits], src[anchor..src.len]);
    op += last_lits;

    return op;
}

fn readExtLen(src: []const u8, ip: *usize, base: usize, max_remaining: usize) CompressError!usize {
    if (base > max_remaining) return error.CorruptInput;
    var total = base;
    if (base == 15) {
        while (true) {
            if (ip.* >= src.len) return error.CorruptInput;
            const s: usize = src[ip.*];
            ip.* += 1;
            if (s > max_remaining - total) return error.CorruptInput;
            total += s;
            if (s != 255) break;
        }
    }
    return total;
}

fn decompressLz4Block(src: []const u8, dst: []u8) CompressError!void {
    if (dst.len == 0) {
        return if (src.len == 0) {} else error.CorruptInput;
    }

    var ip: usize = 0;
    var op: usize = 0;

    while (ip < src.len) {
        const token = src[ip];
        ip += 1;

        const lit_base: usize = token >> 4;
        const lit_len = try readExtLen(src, &ip, lit_base, dst.len - op);

        if (lit_len > src.len - ip) return error.CorruptInput;
        if (lit_len > dst.len - op) return error.CorruptInput;

        @memcpy(dst[op .. op + lit_len], src[ip .. ip + lit_len]);
        ip += lit_len;
        op += lit_len;

        // If we've reached end of input, this was the final literal run.
        if (ip == src.len) break;

        // Read 2-byte match offset
        if (src.len - ip < 2) return error.CorruptInput;
        const offset: usize = std.mem.readInt(u16, src[ip..][0..2], .little);
        ip += 2;
        if (offset == 0 or offset > op) return error.CorruptInput;

        const match_base: usize = token & 0x0F;
        if (dst.len - op < min_match) return error.CorruptInput;
        const extra_match = try readExtLen(src, &ip, match_base, dst.len - op - min_match);
        const match_len = min_match + extra_match;

        if (match_len > dst.len - op) return error.CorruptInput;

        // Byte-by-byte copy handles overlapping RLE matches (offset < match_len) safely
        var m_src = op - offset;
        var m_dst = op;
        const m_end = op + match_len;
        while (m_dst < m_end) : ({
            m_dst += 1;
            m_src += 1;
        }) {
            dst[m_dst] = dst[m_src];
        }
        op = m_end;
    }

    if (op != dst.len) return error.CorruptInput;
}

test "compress and decompress roundtrip across empty, compressible, incompressible, and RLE data" {
    const testing = std.testing;

    // 1. Empty
    {
        const c = try compress(testing.allocator, "");
        defer testing.allocator.free(c);
        const d = try decompress(testing.allocator, c, 1024);
        defer testing.allocator.free(d);
        try testing.expectEqualStrings("", d);
    }

    // 2. Highly compressible repetitive key/value block
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        for (0..200) |i| {
            var tmp: [64]u8 = undefined;
            const s = try std.fmt.bufPrint(&tmp, "/orgs/acme/posts/post-{d:0>4}=value-{d};", .{ i, i % 10 });
            try buf.appendSlice(testing.allocator, s);
        }
        const c = try compress(testing.allocator, buf.items);
        defer testing.allocator.free(c);
        try testing.expect(c.len < buf.items.len / 2);

        const d = try decompress(testing.allocator, c, buf.items.len);
        defer testing.allocator.free(d);
        try testing.expectEqualStrings(buf.items, d);
    }

    // 3. RLE run (overlapping match offset = 1)
    {
        const rle = try testing.allocator.alloc(u8, 4096);
        defer testing.allocator.free(rle);
        @memset(rle, 'A');
        const c = try compress(testing.allocator, rle);
        defer testing.allocator.free(c);
        try testing.expect(c.len < 64);

        const d = try decompress(testing.allocator, c, 4096);
        defer testing.allocator.free(d);
        try testing.expectEqualSlices(u8, rle, d);
    }

    // 4. Random incompressible data
    {
        var prng = std.Random.DefaultPrng.init(12345);
        const rand = prng.random();
        const raw = try testing.allocator.alloc(u8, 2048);
        defer testing.allocator.free(raw);
        rand.bytes(raw);
        const c = try compress(testing.allocator, raw);
        defer testing.allocator.free(c);
        const d = try decompress(testing.allocator, c, 4096);
        defer testing.allocator.free(d);
        try testing.expectEqualSlices(u8, raw, d);
    }
}

test "decompress rejects corrupt, truncated, zero-offset, and oversized inputs" {
    const testing = std.testing;

    try testing.expectError(error.CorruptInput, decompress(testing.allocator, &.{ 0x01, 0, 0 }, 100));
    try testing.expectError(error.CorruptInput, decompress(testing.allocator, &.{ 0xFF, 0, 0, 0, 0 }, 100));

    // OutputTooLarge
    const c = try compress(testing.allocator, "hello world hello world hello world");
    defer testing.allocator.free(c);
    try testing.expectError(error.OutputTooLarge, decompress(testing.allocator, c, 4));

    // Corrupt offset = 0 in LZ4 stream
    const bad_offset = [_]u8{
        0x01, // mode = lz4
        10, 0, 0, 0, // uncomp_len = 10
        0x10, // token: 1 literal, match 4
        'a',
        0, 0, // offset = 0 (invalid!)
    };
    try testing.expectError(error.CorruptInput, decompress(testing.allocator, &bad_offset, 100));

    // Truncated stream
    try testing.expectError(error.CorruptInput, decompress(testing.allocator, c[0 .. c.len - 1], 1024));
}

test "decompress returns CorruptInput on extended-length 255 when fewer than 255 output bytes remain" {
    const testing = std.testing;

    // 1. Literal extended-length byte 255 with uncomp_len = 20 (< 255)
    const bad_lit_ext = [_]u8{
        0x01, // mode = lz4
        20, 0, 0, 0, // uncomp_len = 20
        0xF0, // token: lit_base = 15, match_base = 0
        255, // ext_len = 255 (> remaining 5 bytes!)
        0,
    };
    try testing.expectError(error.CorruptInput, decompress(testing.allocator, &bad_lit_ext, 1024));

    // 2. Match extended-length byte 255 with small remaining output buffer
    const bad_match_ext = [_]u8{
        0x01, // mode = lz4
        20, 0, 0, 0, // uncomp_len = 20
        0x2F, // token: lit_base = 2, match_base = 15
        'a',
        'b',
        1, 0, // offset = 1
        255, // match ext_len = 255 (> remaining 14 bytes!)
        0,
    };
    try testing.expectError(error.CorruptInput, decompress(testing.allocator, &bad_match_ext, 1024));

    // 3. Base 15 literal run when uncomp_len = 10 (< 15)
    const bad_lit_base = [_]u8{
        0x01, // mode = lz4
        10, 0, 0, 0, // uncomp_len = 10
        0xF0, // lit_base = 15 > 10
        0,
    };
    try testing.expectError(error.CorruptInput, decompress(testing.allocator, &bad_lit_base, 1024));
}
