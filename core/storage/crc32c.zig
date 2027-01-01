//! Hardware-accelerated Castagnoli CRC-32C (iSCSI, polynomial `0x82f63b78`).
//!
//! Backends:
//! - `aarch64` little-endian with ARMv8 `.crc`: 3-way interleaved `crc32cx` + `crc32cw`/`crc32ch`/`crc32cb` tail
//! - `x86_64` with `.crc32`/`.sse4_2`: Zig stdlib SSE4.2 3-way interleaved `std.hash.crc.@"CRC-32/ISCSI"`
//! - Fallback (wasm32, non-CRC targets): comptime-generated slicing-by-8 (`[8][256]u32`)

const std = @import("std");
const builtin = @import("builtin");

const poly: u32 = 0x82f63b78;

const use_aarch64_hw = builtin.cpu.arch == .aarch64 and
    builtin.cpu.arch.endian() == .little and
    builtin.cpu.has(.aarch64, .crc);

const use_x86_hw = builtin.cpu.arch == .x86_64 and
    builtin.cpu.hasAll(.x86, &.{ .@"64bit", .crc32 });

const long_chunk_bytes: usize = 4096;
const short_chunk_bytes: usize = 256;

const long_shift_table: [4][256]u32 = if (use_aarch64_hw) genShiftTable(long_chunk_bytes) else undefined;
const short_shift_table: [4][256]u32 = if (use_aarch64_hw) genShiftTable(short_chunk_bytes) else undefined;

const slicing_table: [8][256]u32 = if (!use_aarch64_hw and !use_x86_hw or builtin.is_test)
    genSlicingBy8Table()
else
    undefined;

pub const Crc32c = struct {
    state: if (use_x86_hw) std.hash.crc.@"CRC-32/ISCSI" else u32 =
        if (use_x86_hw) std.hash.crc.@"CRC-32/ISCSI".init() else 0,

    pub fn init() Crc32c {
        return .{};
    }

    pub fn update(self: *Crc32c, input: []const u8) void {
        if (comptime use_aarch64_hw) {
            self.state = updateAarch64(self.state, input);
        } else if (comptime use_x86_hw) {
            self.state.update(input);
        } else {
            self.state = updateSlicingBy8(self.state, input);
        }
    }

    pub fn final(self: *const Crc32c) u32 {
        if (comptime use_x86_hw) {
            return self.state.final();
        } else {
            return self.state;
        }
    }

    pub fn hash(input: []const u8) u32 {
        var h = init();
        h.update(input);
        return h.final();
    }
};

// --- ARMv8 AArch64 Hardware CRC32C Backend ---

inline fn crc32cb(crc: u32, byte: u8) u32 {
    return asm ("crc32cb %[out:w], %[in:w], %[val:w]"
        : [out] "=r" (-> u32),
        : [in] "r" (crc),
          [val] "r" (@as(u32, byte)),
    );
}

inline fn crc32ch(crc: u32, half: u16) u32 {
    return asm ("crc32ch %[out:w], %[in:w], %[val:w]"
        : [out] "=r" (-> u32),
        : [in] "r" (crc),
          [val] "r" (@as(u32, half)),
    );
}

inline fn crc32cw(crc: u32, word: u32) u32 {
    return asm ("crc32cw %[out:w], %[in:w], %[val:w]"
        : [out] "=r" (-> u32),
        : [in] "r" (crc),
          [val] "r" (word),
    );
}

inline fn crc32cx(crc: u32, dword: u64) u32 {
    return asm ("crc32cx %[out:w], %[in:w], %[val:x]"
        : [out] "=r" (-> u32),
        : [in] "r" (crc),
          [val] "r" (dword),
    );
}

fn gf2MatrixTimes(mat: *const [32]u32, vec: u32) u32 {
    var sum: u32 = 0;
    var v = vec;
    var i: usize = 0;
    while (v != 0) {
        if ((v & 1) != 0) sum ^= mat[i];
        v >>= 1;
        i += 1;
    }
    return sum;
}

fn gf2MatrixSquare(dst: *[32]u32, src: *const [32]u32) void {
    for (dst, src) |*d, s| {
        d.* = gf2MatrixTimes(src, s);
    }
}

/// Comptime-generates the 4x256 lookup table advancing a raw CRC-32C state by `length` zero bytes.
/// `length` must be a non-zero power of two.
fn genShiftTable(comptime length: usize) [4][256]u32 {
    @setEvalBranchQuota(250_000);
    comptime std.debug.assert(length > 0 and std.math.isPowerOfTwo(length));

    var even: [32]u32 = undefined;
    var odd: [32]u32 = undefined;

    odd[0] = poly;
    var row: u32 = 1;
    for (1..32) |n| {
        odd[n] = row;
        row <<= 1;
    }

    gf2MatrixSquare(&even, &odd); // x^2
    gf2MatrixSquare(&odd, &even); // x^4

    var len = length;
    var use_even = false;
    while (true) {
        gf2MatrixSquare(&even, &odd);
        len >>= 1;
        if (len == 0) {
            use_even = true;
            break;
        }
        gf2MatrixSquare(&odd, &even);
        len >>= 1;
        if (len == 0) break;
    }

    const op = if (use_even) &even else &odd;
    var table: [4][256]u32 = undefined;
    for (0..256) |n| {
        const v: u32 = @intCast(n);
        table[0][n] = gf2MatrixTimes(op, v);
        table[1][n] = gf2MatrixTimes(op, v << 8);
        table[2][n] = gf2MatrixTimes(op, v << 16);
        table[3][n] = gf2MatrixTimes(op, v << 24);
    }
    return table;
}

inline fn shiftCrc(table: *const [4][256]u32, crc: u32) u32 {
    return table[0][crc & 0xFF] ^
        table[1][(crc >> 8) & 0xFF] ^
        table[2][(crc >> 16) & 0xFF] ^
        table[3][crc >> 24];
}

fn updateAarch64(crc: u32, input: []const u8) u32 {
    var c0: u32 = ~crc;
    var next = input;

    // Align pointer to 8-byte boundary for aligned u64 loads.
    while (next.len > 0 and (@intFromPtr(next.ptr) & 7) != 0) {
        c0 = crc32cb(c0, next[0]);
        next = next[1..];
    }

    // 3-way interleaved long chunks (3 * 4096 = 12 KiB) to saturate Apple Silicon / ARMv8 CRC pipes.
    while (next.len >= long_chunk_bytes * 3) {
        var c1: u32 = 0;
        var c2: u32 = 0;
        const words: [*]const u64 = @ptrCast(@alignCast(next.ptr));
        const stride = long_chunk_bytes / 8;
        var i: usize = 0;
        while (i < stride) : (i += 1) {
            c0 = crc32cx(c0, words[i]);
            c1 = crc32cx(c1, words[stride + i]);
            c2 = crc32cx(c2, words[2 * stride + i]);
        }
        c0 = shiftCrc(&long_shift_table, c0) ^ c1;
        c0 = shiftCrc(&long_shift_table, c0) ^ c2;
        next = next[long_chunk_bytes * 3 ..];
    }

    // 3-way interleaved short chunks (3 * 256 = 768 B) for typical 1 KiB–8 KiB WAL/SSTable blocks.
    while (next.len >= short_chunk_bytes * 3) {
        var c1: u32 = 0;
        var c2: u32 = 0;
        const words: [*]const u64 = @ptrCast(@alignCast(next.ptr));
        const stride = short_chunk_bytes / 8;
        var i: usize = 0;
        while (i < stride) : (i += 1) {
            c0 = crc32cx(c0, words[i]);
            c1 = crc32cx(c1, words[stride + i]);
            c2 = crc32cx(c2, words[2 * stride + i]);
        }
        c0 = shiftCrc(&short_shift_table, c0) ^ c1;
        c0 = shiftCrc(&short_shift_table, c0) ^ c2;
        next = next[short_chunk_bytes * 3 ..];
    }

    // 8-byte loop (pointer is 8-byte aligned).
    while (next.len >= 8) {
        const w: *const u64 = @ptrCast(@alignCast(next.ptr));
        c0 = crc32cx(c0, w.*);
        next = next[8..];
    }

    // 4-byte, 2-byte, 1-byte tail.
    if (next.len >= 4) {
        c0 = crc32cw(c0, std.mem.readInt(u32, next[0..4], .little));
        next = next[4..];
    }
    if (next.len >= 2) {
        c0 = crc32ch(c0, std.mem.readInt(u16, next[0..2], .little));
        next = next[2..];
    }
    if (next.len >= 1) {
        c0 = crc32cb(c0, next[0]);
    }

    return ~c0;
}

// --- Portable Slicing-by-8 Fallback Backend ---

fn genSlicingBy8Table() [8][256]u32 {
    @setEvalBranchQuota(200_000);
    var table: [8][256]u32 = undefined;
    for (0..256) |i| {
        var c: u32 = @intCast(i);
        for (0..8) |_| {
            c = if ((c & 1) != 0) (c >> 1) ^ poly else (c >> 1);
        }
        table[0][i] = c;
    }
    for (1..8) |t| {
        for (0..256) |i| {
            const prev = table[t - 1][i];
            table[t][i] = (prev >> 8) ^ table[0][prev & 0xFF];
        }
    }
    return table;
}

pub fn updateSlicingBy8(crc: u32, input: []const u8) u32 {
    var c: u32 = ~crc;
    var rest = input;

    while (rest.len >= 8) {
        const lo = std.mem.readInt(u32, rest[0..4], .little) ^ c;
        const hi = std.mem.readInt(u32, rest[4..8], .little);
        c = slicing_table[7][lo & 0xFF] ^
            slicing_table[6][(lo >> 8) & 0xFF] ^
            slicing_table[5][(lo >> 16) & 0xFF] ^
            slicing_table[4][lo >> 24] ^
            slicing_table[3][hi & 0xFF] ^
            slicing_table[2][(hi >> 8) & 0xFF] ^
            slicing_table[1][(hi >> 16) & 0xFF] ^
            slicing_table[0][hi >> 24];
        rest = rest[8..];
    }

    for (rest) |b| {
        c = (c >> 8) ^ slicing_table[0][(c ^ b) & 0xFF];
    }

    return ~c;
}

// --- Unit & Differential Tests ---

test "Crc32c known check vector (123456789)" {
    const testing = std.testing;
    const expected: u32 = 0xe3069283;
    try testing.expectEqual(expected, Crc32c.hash("123456789"));
    try testing.expectEqual(expected, updateSlicingBy8(0, "123456789"));
    try testing.expectEqual(expected, std.hash.crc.@"CRC-32/ISCSI".hash("123456789"));
}

test "Crc32c differential parity vs std ISCSI for lengths 0..512, 4096, 8192, 65537" {
    const testing = std.testing;
    const Ref = std.hash.crc.@"CRC-32/ISCSI";

    const max_len: usize = 65537;
    const buf = try testing.allocator.alloc(u8, max_len + 16);
    defer testing.allocator.free(buf);

    var prng = std.Random.DefaultPrng.init(0x5A44_4233_3243_0001);
    prng.random().bytes(buf);

    // Every length 0..512
    for (0..513) |len| {
        const slice = buf[0..len];
        const expected = Ref.hash(slice);
        try testing.expectEqual(expected, Crc32c.hash(slice));
        try testing.expectEqual(expected, updateSlicingBy8(0, slice));
    }

    // Large and boundary lengths (including 3-way short/long chunk boundaries)
    const special_lens = [_]usize{
        767,   768,   769,
        1024,  1535,  1536,
        1537,  4095,  4096,
        4097,  8191,  8192,
        8193,  12287, 12288,
        12289, 16384, 24576,
        24577, 65536, 65537,
    };
    for (special_lens) |len| {
        const slice = buf[0..len];
        const expected = Ref.hash(slice);
        try testing.expectEqual(expected, Crc32c.hash(slice));
        try testing.expectEqual(expected, updateSlicingBy8(0, slice));
    }

    // Unaligned slices at every alignment offset 0..15 across small, medium, and large lengths
    const unaligned_lens = [_]usize{ 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 31, 63, 255, 768, 769, 4096, 12288, 13000 };
    for (0..16) |off| {
        for (unaligned_lens) |len| {
            const slice = buf[off .. off + len];
            const expected = Ref.hash(slice);
            try testing.expectEqual(expected, Crc32c.hash(slice));
            try testing.expectEqual(expected, updateSlicingBy8(0, slice));
        }
    }
}

test "Crc32c incremental init/update/final parity across chunking patterns" {
    const testing = std.testing;
    const Ref = std.hash.crc.@"CRC-32/ISCSI";

    const data = try testing.allocator.alloc(u8, 25_000);
    defer testing.allocator.free(data);

    var prng = std.Random.DefaultPrng.init(0xCAFE_BABE_1234_5678);
    prng.random().bytes(data);

    const expected = Ref.hash(data);
    try testing.expectEqual(expected, Crc32c.hash(data));

    // Variable chunk sizes mixing 0-byte, unaligned tiny, medium, and 3-way-triggering chunks
    const chunk_sizes = [_]usize{ 0, 1, 3, 7, 8, 13, 64, 255, 777, 1024, 4097, 12300, 19, 2 };
    var fast_hasher = Crc32c.init();
    var sw_crc: u32 = 0;
    var ref_hasher = Ref.init();

    var pos: usize = 0;
    var step: usize = 0;
    while (pos < data.len) {
        const want = chunk_sizes[step % chunk_sizes.len];
        const end = @min(data.len, pos + want);
        const chunk = data[pos..end];
        fast_hasher.update(chunk);
        sw_crc = updateSlicingBy8(sw_crc, chunk);
        ref_hasher.update(chunk);
        pos = end;
        step += 1;
    }

    try testing.expectEqual(expected, ref_hasher.final());
    try testing.expectEqual(expected, fast_hasher.final());
    try testing.expectEqual(expected, sw_crc);

    // Calling final() on a fresh init() value must match empty input hash (0)
    try testing.expectEqual(Ref.hash(&.{}), Crc32c.init().final());
}
