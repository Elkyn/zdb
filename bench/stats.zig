const std = @import("std");
const Allocator = std.mem.Allocator;

/// Wrapping allocator that tracks live heap bytes, peak heap bytes, and allocation counts
/// for exact memory footprint measurement (e.g. Workload 6: bytes_per_connection) and leak checks.
pub const TrackingAllocator = struct {
    child: Allocator,
    live_bytes: usize = 0,
    peak_bytes: usize = 0,
    total_allocated_bytes: u64 = 0,
    alloc_count: u64 = 0,
    free_count: u64 = 0,

    pub fn init(child: Allocator) TrackingAllocator {
        return .{ .child = child };
    }

    pub fn allocator(self: *TrackingAllocator) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocImpl,
                .resize = resizeImpl,
                .remap = remapImpl,
                .free = freeImpl,
            },
        };
    }

    fn recordIncrease(self: *TrackingAllocator, delta: usize) void {
        self.live_bytes += delta;
        self.total_allocated_bytes +|= delta;
        if (self.live_bytes > self.peak_bytes) {
            self.peak_bytes = self.live_bytes;
        }
    }

    fn allocImpl(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.alloc_count += 1;
        self.recordIncrease(len);
        return ptr;
    }

    fn resizeImpl(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            self.recordIncrease(new_len - memory.len);
        } else {
            self.live_bytes -|= (memory.len - new_len);
        }
        return true;
    }

    fn remapImpl(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            self.recordIncrease(new_len - memory.len);
        } else {
            self.live_bytes -|= (memory.len - new_len);
        }
        return ptr;
    }

    fn freeImpl(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *TrackingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
        self.free_count += 1;
        self.live_bytes -|= memory.len;
    }
};

pub const PercentileSummary = struct {
    count: u64 = 0,
    min_us: f64 = 0.0,
    max_us: f64 = 0.0,
    mean_us: f64 = 0.0,
    p50_us: f64 = 0.0,
    p95_us: f64 = 0.0,
    p99_us: f64 = 0.0,
    p999_us: f64 = 0.0,
    p50_ns: u64 = 0,
    p95_ns: u64 = 0,
    p99_ns: u64 = 0,
    p999_ns: u64 = 0,
};

/// Fixed-memory, zero-heap-growth HDR-style log-linear histogram for nanosecond latencies.
///
/// Resolution & range:
/// - Exact 1 ns bins for `0 .. 127 ns` (128 linear sub-buckets).
/// - 32 power-of-2 octaves (`2^7 .. 2^39 - 1 ns` = `128 ns .. ~549.75 s`), each divided into
///   `128` linear sub-buckets (`mantissa_bits = 7`), giving <= 0.39% worst-case relative error
///   across > 9 orders of magnitude.
/// - 1 overflow bucket for samples >= 2^39 ns (~549.75 s).
/// - Constant memory footprint: `4,225 * 8 + 40 = 33,840` bytes (~33 KiB), independent of sample count.
pub const HdrHistogram = struct {
    pub const mantissa_bits: u6 = 7;
    pub const sub_buckets: usize = @as(usize, 1) << mantissa_bits; // 128
    pub const num_octaves: usize = 32;
    pub const overflow_bucket: usize = (num_octaves + 1) * sub_buckets; // 4,224
    pub const num_buckets: usize = overflow_bucket + 1; // 4,225

    buckets: [num_buckets]u64 = @splat(0),
    sample_count: u64 = 0,
    total_ns: u128 = 0,
    min_ns: u64 = std.math.maxInt(u64),
    max_ns: u64 = 0,

    pub fn valueToBucket(ns: u64) usize {
        if (ns < sub_buckets) return @intCast(ns);
        const msb: usize = 63 - @as(usize, @clz(ns));
        const octave: usize = msb - mantissa_bits;
        if (octave >= num_octaves) return overflow_bucket;
        const shift: u6 = @intCast(octave);
        const sub: usize = @intCast((ns >> shift) - sub_buckets);
        return (octave + 1) * sub_buckets + sub;
    }

    pub fn bucketRepresentativeNs(bucket: usize, min_ns: u64, max_ns: u64) u64 {
        const raw: u64 = blk: {
            if (bucket < sub_buckets) break :blk @intCast(bucket);
            if (bucket >= overflow_bucket) break :blk max_ns;
            const octave: u6 = @intCast((bucket / sub_buckets) - 1);
            const sub: u64 = @intCast(bucket % sub_buckets);
            const lo: u64 = (@as(u64, sub_buckets) + sub) << octave;
            if (octave == 0) break :blk lo;
            break :blk lo + (@as(u64, 1) << (octave - 1));
        };
        return std.math.clamp(raw, min_ns, max_ns);
    }

    pub fn record(self: *HdrHistogram, ns: u64) void {
        self.buckets[valueToBucket(ns)] += 1;
        self.sample_count += 1;
        self.total_ns += ns;
        if (ns < self.min_ns) self.min_ns = ns;
        if (ns > self.max_ns) self.max_ns = ns;
    }

    pub fn merge(self: *HdrHistogram, other: *const HdrHistogram) void {
        if (other.sample_count == 0) return;
        for (&self.buckets, other.buckets) |*dst, src| {
            dst.* += src;
        }
        self.sample_count += other.sample_count;
        self.total_ns += other.total_ns;
        if (other.min_ns < self.min_ns) self.min_ns = other.min_ns;
        if (other.max_ns > self.max_ns) self.max_ns = other.max_ns;
    }

    pub fn reset(self: *HdrHistogram) void {
        @memset(&self.buckets, 0);
        self.sample_count = 0;
        self.total_ns = 0;
        self.min_ns = std.math.maxInt(u64);
        self.max_ns = 0;
    }

    pub fn summarize(self: *const HdrHistogram) PercentileSummary {
        const n = self.sample_count;
        if (n == 0) return .{};

        const r50 = targetRank(n, 500);
        const r95 = targetRank(n, 950);
        const r99 = targetRank(n, 990);
        const r999 = targetRank(n, 999);

        var p50: u64 = self.max_ns;
        var p95: u64 = self.max_ns;
        var p99: u64 = self.max_ns;
        var p999: u64 = self.max_ns;
        var found50 = false;
        var found95 = false;
        var found99 = false;
        var found999 = false;

        var cum: u64 = 0;
        for (self.buckets, 0..) |cnt, b| {
            if (cnt == 0) continue;
            cum += cnt;
            if (!found50 and cum >= r50) {
                p50 = bucketRepresentativeNs(b, self.min_ns, self.max_ns);
                found50 = true;
            }
            if (!found95 and cum >= r95) {
                p95 = bucketRepresentativeNs(b, self.min_ns, self.max_ns);
                found95 = true;
            }
            if (!found99 and cum >= r99) {
                p99 = bucketRepresentativeNs(b, self.min_ns, self.max_ns);
                found99 = true;
            }
            if (!found999 and cum >= r999) {
                p999 = bucketRepresentativeNs(b, self.min_ns, self.max_ns);
                found999 = true;
                break;
            }
        }

        const mean_ns: f64 = @as(f64, @floatFromInt(self.total_ns)) / @as(f64, @floatFromInt(n));

        return .{
            .count = n,
            .min_us = @as(f64, @floatFromInt(self.min_ns)) / 1000.0,
            .max_us = @as(f64, @floatFromInt(self.max_ns)) / 1000.0,
            .mean_us = mean_ns / 1000.0,
            .p50_us = @as(f64, @floatFromInt(p50)) / 1000.0,
            .p95_us = @as(f64, @floatFromInt(p95)) / 1000.0,
            .p99_us = @as(f64, @floatFromInt(p99)) / 1000.0,
            .p999_us = @as(f64, @floatFromInt(p999)) / 1000.0,
            .p50_ns = p50,
            .p95_ns = p95,
            .p99_ns = p99,
            .p999_ns = p999,
        };
    }

    fn targetRank(n: u64, permille: u64) u64 {
        const idx: u128 = ((@as(u128, n - 1) * permille) + 999) / 1000;
        return @intCast(@min(idx + 1, n));
    }
};

/// Bounded-memory O(1) HDR log-linear nanosecond latency recorder for benchmark percentiles
/// (p50, p95, p99, p99.9). Heap-allocates a single fixed-size `HdrHistogram` (~33 KiB) once in
/// `init`/`initCapacity` and performs zero heap allocations during `recordNs()` / `record()`.
pub const LatencyRecorder = struct {
    allocator: Allocator,
    hist: ?*HdrHistogram = null,

    pub fn memoryBytes() usize {
        return @sizeOf(HdrHistogram);
    }

    pub fn allocatedBytes(self: *const LatencyRecorder) usize {
        return if (self.hist != null) @sizeOf(HdrHistogram) else 0;
    }

    pub fn init(allocator: Allocator) LatencyRecorder {
        const hist = allocator.create(HdrHistogram) catch null;
        if (hist) |h| h.* = .{};
        return .{
            .allocator = allocator,
            .hist = hist,
        };
    }

    pub fn initCapacity(allocator: Allocator, _: usize) Allocator.Error!LatencyRecorder {
        const hist = try allocator.create(HdrHistogram);
        hist.* = .{};
        return .{
            .allocator = allocator,
            .hist = hist,
        };
    }

    pub fn deinit(self: *LatencyRecorder) void {
        if (self.hist) |h| {
            self.allocator.destroy(h);
            self.hist = null;
        }
    }

    fn ensureHistogram(self: *LatencyRecorder) Allocator.Error!*HdrHistogram {
        if (self.hist) |h| return h;
        const h = try self.allocator.create(HdrHistogram);
        h.* = .{};
        self.hist = h;
        return h;
    }

    pub fn recordNs(self: *LatencyRecorder, delta_ns: u64) Allocator.Error!void {
        const h = try self.ensureHistogram();
        h.record(delta_ns);
    }

    pub fn record(self: *LatencyRecorder, delta_ns: u64) Allocator.Error!void {
        return self.recordNs(delta_ns);
    }

    pub fn count(self: *const LatencyRecorder) u64 {
        return if (self.hist) |h| h.sample_count else 0;
    }

    pub fn merge(self: *LatencyRecorder, other: *const LatencyRecorder) Allocator.Error!void {
        const oh = other.hist orelse return;
        if (oh.sample_count == 0) return;
        const h = try self.ensureHistogram();
        h.merge(oh);
    }

    pub fn reset(self: *LatencyRecorder) void {
        if (self.hist) |h| {
            h.reset();
        }
    }

    pub fn summarize(self: *const LatencyRecorder) PercentileSummary {
        const h = self.hist orelse return .{};
        return h.summarize();
    }
};

pub const IndexSweepPoint = struct {
    index_count: u32,
    ops: u64,
    ops_per_sec: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
    write_amplification: f64,
    index_entries_per_write: f64,
};

pub const WorkloadReport = struct {
    id: u8,
    name: []const u8,
    durability_tier: []const u8,
    security_tier: []const u8,
    ops: u64,
    elapsed_ms: f64,
    ops_per_sec: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    p999_us: f64,
    detail: []u8,
    // Optional structured compaction / GC / stability fields (Workloads 11 & 12)
    compact_steps: ?u64 = null,
    storage_before_bytes: ?u64 = null,
    storage_after_bytes: ?u64 = null,
    reclaimed_bytes: ?i64 = null,
    compactions: ?u64 = null,
    stalls: ?u64 = null,
    gc_sweeps: ?u64 = null,
    ssts: ?u64 = null,
    storage_bytes: ?u64 = null,
    recorder_mem_bytes: ?usize = null,
    p99_ratio: ?f64 = null,

    pub fn deinit(self: WorkloadReport, allocator: Allocator) void {
        allocator.free(self.detail);
    }
};

/// All 15 mandatory observability metrics from SPEC.md §4.2 and architecture_plan.md §10.2.
pub const MandatoryMetrics = struct {
    commit_latency_p50: u64 = 0,
    commit_latency_p95: u64 = 0,
    commit_latency_p99: u64 = 0,
    commit_latency_p999: u64 = 0,
    write_amplification: f64 = 1.0,
    index_entries_per_write: f64 = 0.0,
    records_scanned_per_result: f64 = 1.0,
    subscription_candidates_per_write: f64 = 0.0,
    subscription_fanout: f64 = 0.0,
    changefeed_lag: u64 = 0,
    pending_socket_bytes: u64 = 0,
    offline_replay_latency: u64 = 0,
    transaction_conflict_rate: f64 = 0.0,
    cache_hit_ratio: f64 = 0.0,
    storage_bytes_per_record: f64 = 0.0,
};

pub const BenchSummary = struct {
    smoke: bool,
    io_mode: []const u8,
    total_elapsed_ms: f64,
    reports: []WorkloadReport,
    index_sweep: []IndexSweepPoint,
    metrics: MandatoryMetrics,

    pub fn deinit(self: BenchSummary, allocator: Allocator) void {
        for (self.reports) |r| r.deinit(allocator);
        allocator.free(self.reports);
        allocator.free(self.index_sweep);
    }
};

pub fn calcThroughput(ops: u64, elapsed_ns: u64) f64 {
    if (elapsed_ns == 0) return @floatFromInt(ops);
    return @as(f64, @floatFromInt(ops)) / (@as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0);
}

fn exactPercentile(sorted: []const u64, permille: usize) u64 {
    const idx = ((sorted.len - 1) * permille + 999) / 1000;
    return sorted[@min(idx, sorted.len - 1)];
}

fn assertWithinRelTol(actual: f64, expected: f64, max_rel_err: f64) !void {
    if (expected == 0.0) {
        try std.testing.expectEqual(@as(f64, 0.0), actual);
        return;
    }
    const rel_err = @abs(actual - expected) / expected;
    try std.testing.expect(rel_err <= max_rel_err);
}

test "LatencyRecorder HDR histogram accuracy across nanoseconds to seconds" {
    const allocator = std.testing.allocator;

    // 1. Exact resolution in [0..255 ns]
    {
        var rec = LatencyRecorder.init(allocator);
        defer rec.deinit();
        var exact = try allocator.alloc(u64, 256);
        defer allocator.free(exact);
        for (0..256) |i| {
            const v: u64 = @intCast(i);
            exact[i] = v;
            try rec.recordNs(v);
        }
        const s = rec.summarize();
        try std.testing.expectEqual(@as(u64, 256), s.count);
        try std.testing.expectEqual(@as(u64, exactPercentile(exact, 500)), s.p50_ns);
        try std.testing.expectEqual(@as(u64, exactPercentile(exact, 950)), s.p95_ns);
        try std.testing.expectEqual(@as(u64, exactPercentile(exact, 990)), s.p99_ns);
        try std.testing.expectEqual(@as(u64, exactPercentile(exact, 999)), s.p999_ns);
    }

    // 2. Multi-scale synthetic distribution spanning 50 ns to 2.5 seconds (bimodal + heavy tail)
    {
        const n: usize = 20_000;
        var exact = try allocator.alloc(u64, n);
        defer allocator.free(exact);

        var rec = try LatencyRecorder.initCapacity(allocator, n);
        defer rec.deinit();

        var total: u128 = 0;
        var state: u64 = 0x9E37_79B9_7F4A_7C15;
        for (0..n) |i| {
            // Deterministic xorshift64* PRNG
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            const r = state *% 2685821657736338717;
            const pct = i % 1000;
            const sample_ns: u64 = if (pct < 500)
                50 + (r % 950) // 50 ns .. 1 us
            else if (pct < 900)
                1_000 + (r % 99_000) // 1 us .. 100 us
            else if (pct < 985)
                100_000 + (r % 9_900_000) // 100 us .. 10 ms
            else if (pct < 998)
                10_000_000 + (r % 240_000_000) // 10 ms .. 250 ms
            else
                250_000_000 + (r % 2_250_000_000); // 250 ms .. 2.5 s

            exact[i] = sample_ns;
            total += sample_ns;
            try rec.recordNs(sample_ns);
        }

        std.mem.sort(u64, exact, {}, std.sort.asc(u64));
        const s = rec.summarize();

        const exp_min = @as(f64, @floatFromInt(exact[0])) / 1000.0;
        const exp_max = @as(f64, @floatFromInt(exact[n - 1])) / 1000.0;
        const exp_mean = (@as(f64, @floatFromInt(total)) / @as(f64, @floatFromInt(n))) / 1000.0;
        const exp_p50 = @as(f64, @floatFromInt(exactPercentile(exact, 500))) / 1000.0;
        const exp_p95 = @as(f64, @floatFromInt(exactPercentile(exact, 950))) / 1000.0;
        const exp_p99 = @as(f64, @floatFromInt(exactPercentile(exact, 990))) / 1000.0;
        const exp_p999 = @as(f64, @floatFromInt(exactPercentile(exact, 999))) / 1000.0;

        try std.testing.expectEqual(@as(u64, n), s.count);
        try std.testing.expectApproxEqAbs(exp_min, s.min_us, 1e-9);
        try std.testing.expectApproxEqAbs(exp_max, s.max_us, 1e-9);
        try std.testing.expectApproxEqAbs(exp_mean, s.mean_us, 1e-6);

        // HDR precision is <= 0.39% per bucket; verify comfortably within <= 1.5% tolerance.
        try assertWithinRelTol(s.p50_us, exp_p50, 0.015);
        try assertWithinRelTol(s.p95_us, exp_p95, 0.015);
        try assertWithinRelTol(s.p99_us, exp_p99, 0.015);
        try assertWithinRelTol(s.p999_us, exp_p999, 0.015);

        try std.testing.expect(s.min_us <= s.p50_us);
        try std.testing.expect(s.p50_us <= s.p95_us);
        try std.testing.expect(s.p95_us <= s.p99_us);
        try std.testing.expect(s.p99_us <= s.p999_us);
        try std.testing.expect(s.p999_us <= s.max_us);
    }

    // 3. Overflow bucket handling (>= 2^39 ns) and merge accuracy
    {
        var a = LatencyRecorder.init(allocator);
        defer a.deinit();
        var b = LatencyRecorder.init(allocator);
        defer b.deinit();

        try a.recordNs(500);
        try a.recordNs(5_000);
        try b.recordNs(50_000);
        try b.recordNs((@as(u64, 1) << 40) + 123);

        try a.merge(&b);
        const s = a.summarize();
        try std.testing.expectEqual(@as(u64, 4), s.count);
        try std.testing.expectApproxEqAbs(@as(f64, 0.5), s.min_us, 1e-9);
        try std.testing.expectEqual((@as(u64, 1) << 40) + 123, s.p999_ns);
    }
}

test "LatencyRecorder zero heap growth across 100,000 recordNs calls" {
    var tracker = TrackingAllocator.init(std.testing.allocator);
    const alloc = tracker.allocator();

    const expected_bytes = LatencyRecorder.memoryBytes();
    // Bounded constant footprint (~33 KiB, strictly < 64 KiB)
    try std.testing.expect(expected_bytes > 0 and expected_bytes <= 64 * 1024);

    {
        var rec = LatencyRecorder.init(alloc);
        defer rec.deinit();

        try std.testing.expectEqual(@as(u64, 1), tracker.alloc_count);
        try std.testing.expectEqual(expected_bytes, tracker.live_bytes);
        try std.testing.expectEqual(expected_bytes, rec.allocatedBytes());

        const allocs_before = tracker.alloc_count;
        const peak_before = tracker.peak_bytes;

        for (0..100_000) |i| {
            // Sweep nanosecond to multi-second latencies
            const shift: u6 = @intCast(i % 34);
            const ns: u64 = (@as(u64, 1) << shift) + (i % 1023);
            try rec.recordNs(ns);
        }

        // Strict O(1) memory proof: ZERO additional heap allocations after init!
        try std.testing.expectEqual(allocs_before, tracker.alloc_count);
        try std.testing.expectEqual(expected_bytes, tracker.live_bytes);
        try std.testing.expectEqual(peak_before, tracker.peak_bytes);
        try std.testing.expectEqual(@as(u64, 100_000), rec.count());

        const sum = rec.summarize();
        try std.testing.expectEqual(@as(u64, 100_000), sum.count);
        try std.testing.expect(sum.p50_ns > 0);
        try std.testing.expect(sum.p99_ns >= sum.p50_ns);
        try std.testing.expect(sum.p999_ns >= sum.p99_ns);

        // Reset and re-record also performs zero allocations
        rec.reset();
        try std.testing.expectEqual(@as(u64, 0), rec.count());
        try rec.record(42_000);
        try std.testing.expectEqual(allocs_before, tracker.alloc_count);
        try std.testing.expectEqual(@as(u64, 1), rec.count());
    }

    // Complete deallocation with zero leaks
    try std.testing.expectEqual(@as(usize, 0), tracker.live_bytes);
    try std.testing.expectEqual(@as(u64, 1), tracker.free_count);
}
