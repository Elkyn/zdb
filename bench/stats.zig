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

/// Exact sample-based nanosecond latency recorder for benchmark percentiles (p50, p95, p99, p99.9).
pub const LatencyRecorder = struct {
    allocator: Allocator,
    samples_ns: std.ArrayList(u64) = .empty,
    total_ns: u128 = 0,

    pub fn init(allocator: Allocator) LatencyRecorder {
        return .{ .allocator = allocator };
    }

    pub fn initCapacity(allocator: Allocator, cap: usize) Allocator.Error!LatencyRecorder {
        var list: std.ArrayList(u64) = .empty;
        try list.ensureTotalCapacity(allocator, cap);
        return .{
            .allocator = allocator,
            .samples_ns = list,
        };
    }

    pub fn deinit(self: *LatencyRecorder) void {
        self.samples_ns.deinit(self.allocator);
    }

    pub fn recordNs(self: *LatencyRecorder, delta_ns: u64) Allocator.Error!void {
        try self.samples_ns.append(self.allocator, delta_ns);
        self.total_ns += delta_ns;
    }

    pub fn reset(self: *LatencyRecorder) void {
        self.samples_ns.clearRetainingCapacity();
        self.total_ns = 0;
    }

    pub fn summarize(self: *LatencyRecorder) PercentileSummary {
        const n = self.samples_ns.items.len;
        if (n == 0) return .{};

        std.mem.sort(u64, self.samples_ns.items, {}, std.sort.asc(u64));
        const items = self.samples_ns.items;

        const p50 = percentileVal(items, 500);
        const p95 = percentileVal(items, 950);
        const p99 = percentileVal(items, 990);
        const p999 = percentileVal(items, 999);
        const mean_ns: f64 = @as(f64, @floatFromInt(self.total_ns)) / @as(f64, @floatFromInt(n));

        return .{
            .count = @intCast(n),
            .min_us = @as(f64, @floatFromInt(items[0])) / 1000.0,
            .max_us = @as(f64, @floatFromInt(items[n - 1])) / 1000.0,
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

    fn percentileVal(sorted: []const u64, permille: usize) u64 {
        if (sorted.len == 0) return 0;
        const idx = ((sorted.len - 1) * permille + 999) / 1000;
        return sorted[@min(idx, sorted.len - 1)];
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
