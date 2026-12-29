const std = @import("std");
const Allocator = std.mem.Allocator;

pub const BloomError = error{
    CorruptBloom,
    OutOfMemory,
};

pub const default_bits_per_key: u8 = 14;

/// Space-efficient Bloom filter using Kirsch-Mitzenmacher double hashing with Wyhash.
pub const BloomFilter = struct {
    bits: []u64 = &.{},
    bit_count: u32 = 0,
    num_hashes: u8 = 0,

    pub fn init(allocator: Allocator, expected_keys: usize, bits_per_key: u8) Allocator.Error!BloomFilter {
        if (expected_keys == 0) {
            return .{};
        }
        const bpk: usize = @max(@as(usize, bits_per_key), 4);
        const raw_bits = @max(expected_keys * bpk, 64);
        const word_count = (raw_bits + 63) / 64;
        const bit_count: u32 = @intCast(@min(word_count * 64, std.math.maxInt(u32)));
        const words = try allocator.alloc(u64, word_count);
        @memset(words, 0);

        // Optimal k ~= bits_per_key * ln(2) ~= bits_per_key * 0.693
        const k_calc = (@as(usize, bpk) * 69) / 100;
        const k: u8 = @intCast(std.math.clamp(k_calc, 1, 30));

        return .{
            .bits = words,
            .bit_count = bit_count,
            .num_hashes = k,
        };
    }

    pub fn deinit(self: *BloomFilter, allocator: Allocator) void {
        if (self.bits.len > 0) {
            allocator.free(self.bits);
        }
        self.* = .{};
    }

    inline fn hashPair(key: []const u8) struct { h1: u32, h2: u32 } {
        const h = std.hash.Wyhash.hash(0x243f6a8885a308d3, key);
        const h1: u32 = @truncate(h);
        const h2: u32 = @as(u32, @truncate(h >> 32)) | 1;
        return .{ .h1 = h1, .h2 = h2 };
    }

    inline fn fastRange32(hash_val: u32, bound: u32) usize {
        return @intCast((@as(u64, hash_val) * @as(u64, bound)) >> 32);
    }

    pub fn add(self: *BloomFilter, key: []const u8) void {
        if (self.bit_count == 0 or self.num_hashes == 0) return;
        const hp = hashPair(key);
        const m = self.bit_count;
        var acc: u32 = hp.h1;

        var i: u8 = 0;
        while (i < self.num_hashes) : (i += 1) {
            const bit_pos = fastRange32(acc, m);
            self.bits[bit_pos >> 6] |= (@as(u64, 1) << @as(u6, @intCast(bit_pos & 63)));
            acc +%= hp.h2;
        }
    }

    pub fn mayContain(self: *const BloomFilter, key: []const u8) bool {
        if (self.bit_count == 0 or self.num_hashes == 0) return false;
        const hp = hashPair(key);
        const m = self.bit_count;
        var acc: u32 = hp.h1;

        var i: u8 = 0;
        while (i < self.num_hashes) : (i += 1) {
            const bit_pos = fastRange32(acc, m);
            if ((self.bits[bit_pos >> 6] & (@as(u64, 1) << @as(u6, @intCast(bit_pos & 63)))) == 0) {
                return false;
            }
            acc +%= hp.h2;
        }
        return true;
    }

    /// Format: `[bit_count: u32 LE][num_hashes: u8][word_count: u32 LE][words: word_count * u64 LE]`
    pub fn serialize(self: *const BloomFilter, buf: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
        var hdr: [9]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], self.bit_count, .little);
        hdr[4] = self.num_hashes;
        std.mem.writeInt(u32, hdr[5..9], @intCast(self.bits.len), .little);
        try buf.appendSlice(allocator, &hdr);

        for (self.bits) |w| {
            var wb: [8]u8 = undefined;
            std.mem.writeInt(u64, &wb, w, .little);
            try buf.appendSlice(allocator, &wb);
        }
    }

    pub fn deserialize(allocator: Allocator, raw: []const u8) BloomError!BloomFilter {
        if (raw.len < 9) return error.CorruptBloom;
        const bit_count = std.mem.readInt(u32, raw[0..4], .little);
        const num_hashes = raw[4];
        const word_count = std.mem.readInt(u32, raw[5..9], .little);
        if (raw.len != 9 + @as(usize, word_count) * 8) return error.CorruptBloom;
        if (bit_count == 0 and word_count == 0) return .{};
        if (word_count == 0 or @as(u64, word_count) * 64 < bit_count) return error.CorruptBloom;

        const words = try allocator.alloc(u64, word_count);
        errdefer allocator.free(words);
        for (0..word_count) |i| {
            words[i] = std.mem.readInt(u64, raw[9 + i * 8 ..][0..8], .little);
        }
        return .{
            .bits = words,
            .bit_count = bit_count,
            .num_hashes = num_hashes,
        };
    }
};

/// Scans an `enc_bytes` (`0x00, 0xFF` escaped, `0x00, 0x00` terminated) slice starting at `start_pos`.
/// Returns the index immediately after the `0x00, 0x00` terminator, or `null` if invalid/incomplete.
fn findEncodedBytesEnd(key: []const u8, start_pos: usize) ?usize {
    var pos = start_pos;
    while (pos < key.len) {
        if (key[pos] == 0x00) {
            if (pos + 1 >= key.len) return null;
            if (key[pos + 1] == 0x00) {
                return pos + 2;
            } else if (key[pos + 1] == 0xFF) {
                pos += 2;
            } else {
                return null;
            }
        } else {
            pos += 1;
        }
    }
    return null;
}

/// Extracts canonical prefix for prefix Bloom filtering:
/// - `0x01 | enc_bytes(partition_id)` -> `(0x01 | partition_id)`
/// - `0x02 | enc_bytes(partition_id) | index_id (u32 BE)` -> `(0x02 | partition_id | index_id)`
/// Returns `null` for keys from other families or malformed keys.
pub fn extractKeyPrefix(key: []const u8) ?[]const u8 {
    if (key.len < 3) return null;
    switch (key[0]) {
        0x01 => {
            const pid_end = findEncodedBytesEnd(key, 1) orelse return null;
            return key[0..pid_end];
        },
        0x02 => {
            const pid_end = findEncodedBytesEnd(key, 1) orelse return null;
            if (pid_end + 4 > key.len) return null;
            return key[0 .. pid_end + 4];
        },
        else => return null,
    }
}

test "BloomFilter membership, false positive rate, and serialization" {
    const testing = std.testing;
    const n: usize = 500;
    var bf = try BloomFilter.init(testing.allocator, n, 10);
    defer bf.deinit(testing.allocator);

    var key_buf: [32]u8 = undefined;
    for (0..n) |i| {
        const k = try std.fmt.bufPrint(&key_buf, "key-{d:0>6}", .{i});
        bf.add(k);
    }

    // 0% false negatives
    for (0..n) |i| {
        const k = try std.fmt.bufPrint(&key_buf, "key-{d:0>6}", .{i});
        try testing.expect(bf.mayContain(k));
    }

    // Check FP rate on 1000 absent keys (should be < 5%)
    var fps: usize = 0;
    for (n..n + 1000) |i| {
        const k = try std.fmt.bufPrint(&key_buf, "key-{d:0>6}", .{i});
        if (bf.mayContain(k)) fps += 1;
    }
    try testing.expect(fps < 50);

    // Serialize + deserialize roundtrip
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(testing.allocator);
    try bf.serialize(&raw, testing.allocator);

    var bf2 = try BloomFilter.deserialize(testing.allocator, raw.items);
    defer bf2.deinit(testing.allocator);

    for (0..n) |i| {
        const k = try std.fmt.bufPrint(&key_buf, "key-{d:0>6}", .{i});
        try testing.expect(bf2.mayContain(k));
    }

    try testing.expectError(error.CorruptBloom, BloomFilter.deserialize(testing.allocator, raw.items[0..4]));
}

test "extractKeyPrefix for 0x01 record keys and 0x02 index keys" {
    const testing = std.testing;
    const codec = @import("../codec/mod.zig").storage_codec;
    const Path = @import("../model/mod.zig").Path;

    const p = try Path.parse("/orgs/acme/posts/p1");
    const rec_key = try codec.encodeRecordKey(testing.allocator, "acme\x00part", p);
    defer testing.allocator.free(rec_key);

    const rec_pfx = extractKeyPrefix(rec_key).?;
    // 0x01 + "acme" (4) + "\x00\xFF" (2) + "part" (4) + "\x00\x00" (2) = 13 bytes
    try testing.expectEqual(@as(usize, 13), rec_pfx.len);

    const idx_key = try codec.encodeIndexKey(
        testing.allocator,
        "acme",
        42,
        &.{.{ .value = .{ .int64 = 100 } }},
        p,
    );
    defer testing.allocator.free(idx_key);

    const idx_pfx = extractKeyPrefix(idx_key).?;
    // 0x02 + "acme" (4) + "\x00\x00" (2) + index_id (4) = 11 bytes
    try testing.expectEqual(@as(usize, 11), idx_pfx.len);
    try testing.expectEqual(@as(u32, 42), std.mem.readInt(u32, idx_pfx[7..11], .big));
}
