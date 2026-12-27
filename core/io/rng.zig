const std = @import("std");

/// Deterministic SplitMix64 PRNG for DST.
/// Every failure logs `seed` so any bug can be replayed 100% identically.
pub const Rng = struct {
    seed: u64,
    state: u64,

    pub fn init(seed: u64) Rng {
        return .{
            .seed = seed,
            .state = seed,
        };
    }

    pub fn nextU64(self: *Rng) u64 {
        self.state +%= 0x9e3779b97f4a7c15;
        var z = self.state;
        z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
        z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
        return z ^ (z >> 31);
    }

    pub fn nextU32(self: *Rng) u32 {
        return @truncate(self.nextU64() >> 32);
    }

    pub fn nextBool(self: *Rng) bool {
        return (self.nextU64() & 1) == 1;
    }

    /// Returns a value in `[0, bound)` when `bound > 0`.
    pub fn uintLessThan(self: *Rng, comptime T: type, bound: T) T {
        std.debug.assert(bound > 0);
        if (@typeInfo(T).int.bits <= 32) {
            // Lemire's fast range
            const x: u64 = @as(u64, self.nextU32()) * @as(u64, @intCast(bound));
            return @intCast(x >> 32);
        }
        return @intCast(self.nextU64() % @as(u64, @intCast(bound)));
    }

    /// Returns true with probability `ppm / 1_000_000`.
    pub fn chancePpm(self: *Rng, ppm: u32) bool {
        if (ppm == 0) return false;
        if (ppm >= 1_000_000) return true;
        return self.uintLessThan(u32, 1_000_000) < ppm;
    }

    pub fn intRange(self: *Rng, comptime T: type, min_inclusive: T, max_inclusive: T) T {
        std.debug.assert(min_inclusive <= max_inclusive);
        const span: u64 = @intCast(@as(i128, max_inclusive) - @as(i128, min_inclusive) + 1);
        const offset: i128 = @intCast(self.nextU64() % span);
        return @intCast(@as(i128, min_inclusive) + offset);
    }

    pub fn fillBytes(self: *Rng, out: []u8) void {
        var i: usize = 0;
        while (i < out.len) {
            var r = self.nextU64();
            const take = @min(8, out.len - i);
            for (0..take) |j| {
                out[i + j] = @truncate(r);
                r >>= 8;
            }
            i += take;
        }
    }

    pub fn wyhash(seed: u64, bytes: []const u8) u64 {
        return std.hash.Wyhash.hash(seed, bytes);
    }
};

test "Rng determinism across identical seeds" {
    const testing = std.testing;
    var r1 = Rng.init(0x123456789abcdef0);
    var r2 = Rng.init(0x123456789abcdef0);
    for (0..100) |_| {
        try testing.expectEqual(r1.nextU64(), r2.nextU64());
    }
}
