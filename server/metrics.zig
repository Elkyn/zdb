const std = @import("std");
const Allocator = std.mem.Allocator;

/// Logarithmic-bucket HDR-style latency histogram (values in microseconds).
/// Covers `[0, 60_000_000]` us (0 us to 60 s) with fine granularity at low latencies
/// and logarithmic precision across 64 buckets.
pub const HdrHistogram = struct {
    // Bucket 0: 0 us
    // Bucket b (1..63): [2^(b-1), 2^b - 1] us; wait: let's also subdivide each power-of-2 into 4 sub-buckets!
    // Sub-bucket scheme: 24 powers of 2 * 4 sub-buckets = 96 buckets + 1 zero bucket + 1 overflow bucket = 98 buckets.
    pub const num_buckets: usize = 128;

    // Separate read-mostly min/max bounds onto their own cache line so hot bucket increments
    // never cause false sharing on min_us/max_us fast-path loads.
    min_us: std.atomic.Value(u64) align(64) = .init(std.math.maxInt(u64)),
    max_us: std.atomic.Value(u64) = .init(0),
    total_sum_us: std.atomic.Value(u64) align(64) = .init(0),
    counts: [num_buckets]std.atomic.Value(u64) align(64) = @splat(std.atomic.Value(u64).init(0)),

    pub fn record(self: *HdrHistogram, value_us: u64) void {
        const idx = bucketIndex(value_us);
        const cur_min = self.min_us.load(.monotonic);
        if (value_us < cur_min) {
            _ = self.min_us.fetchMin(value_us, .monotonic);
        }
        const cur_max = self.max_us.load(.monotonic);
        if (value_us > cur_max) {
            _ = self.max_us.fetchMax(value_us, .monotonic);
            // Release-pair with percentile()'s acquire load on the rare new-maximum path
            // so a fresh histogram's non-zero bucket is never observed with a stale max_us == 0.
            _ = self.counts[idx].fetchAdd(1, .release);
        } else {
            _ = self.counts[idx].fetchAdd(1, .monotonic);
        }
        _ = self.total_sum_us.fetchAdd(value_us, .monotonic);
    }

    pub fn totalCount(self: *const HdrHistogram) u64 {
        var total: u64 = 0;
        for (0..num_buckets) |i| {
            total += self.counts[i].load(.monotonic);
        }
        return total;
    }

    pub fn percentile(self: *const HdrHistogram, permille: u64) u64 {
        var snap_counts: [num_buckets]u64 = undefined;
        var total: u64 = 0;
        for (0..num_buckets) |i| {
            const c = self.counts[i].load(.acquire);
            snap_counts[i] = c;
            total += c;
        }
        if (total == 0) return 0;
        const max_v = self.max_us.load(.acquire);
        const target = ((total * permille) + 999) / 1000;
        const clamped_target = @max(@as(u64, 1), @min(target, total));

        var cumulative: u64 = 0;
        for (snap_counts, 0..) |c, idx| {
            if (c == 0) continue;
            cumulative += c;
            if (cumulative >= clamped_target) {
                const upper = bucketUpperBound(idx);
                if (idx > 0) {
                    const lower = bucketLowerBound(idx);
                    if (max_v < lower) {
                        return if (idx >= num_buckets - 1) lower else upper;
                    }
                }
                return @min(upper, max_v);
            }
        }
        return max_v;
    }

    fn bucketIndex(value_us: u64) usize {
        if (value_us < 16) return @intCast(value_us);
        // Bit position of MSB (>= 4)
        const msb: usize = 63 - @as(usize, @clz(value_us));
        const sub = @as(usize, @intCast((value_us >> @intCast(msb - 2)) & 0x3));
        const idx = 16 + ((msb - 4) * 4) + sub;
        return @min(idx, num_buckets - 1);
    }

    fn bucketLowerBound(idx: usize) u64 {
        if (idx < 16) return @intCast(idx);
        const rel = idx - 16;
        const msb: u6 = @intCast(4 + (rel / 4));
        const sub: u64 = @intCast(rel % 4);
        return (@as(u64, 1) << msb) | (sub << (msb - 2));
    }

    fn bucketUpperBound(idx: usize) u64 {
        if (idx < 16) return @intCast(idx);
        if (idx >= num_buckets - 1) return std.math.maxInt(u64);
        const rel = idx - 16;
        const msb: u6 = @intCast(4 + (rel / 4));
        const sub: u64 = @intCast(rel % 4);
        const base: u64 = (@as(u64, 1) << msb) | (sub << (msb - 2));
        const step: u64 = @as(u64, 1) << (msb - 2);
        return base + step - 1;
    }
};

pub const MetricsSnapshot = struct {
    commit_latency_p50: u64,
    commit_latency_p95: u64,
    commit_latency_p99: u64,
    commit_latency_p999: u64,
    write_amplification: f64,
    index_entries_per_write: f64,
    records_scanned_per_result: f64,
    subscription_candidates_per_write: f64,
    subscription_fanout: f64,
    changefeed_lag: u64,
    pending_socket_bytes: u64,
    offline_replay_latency: u64,
    transaction_conflict_rate: f64,
    cache_hit_ratio: f64,
    storage_bytes_per_record: f64,

    // Additional operational counters
    commits_total: u64,
    queries_total: u64,
    active_ws_connections: u64,
    active_subscriptions: u64,
    query_latency_p50: u64 = 0,
    query_latency_p95: u64 = 0,
    query_latency_p99: u64 = 0,
    backup_success_total: u64 = 0,
    backup_failures_total: u64 = 0,
    fulltext_catchup_errors_total: u64 = 0,
    realtime_delivery_errors_total: u64 = 0,
};

/// Thread-safe server & engine observability metrics registry (SPEC §4.2 / §10.2).
pub const MetricsRegistry = struct {
    mutex: std.Io.Mutex = .init,
    commit_hist: HdrHistogram = .{},
    query_hist: HdrHistogram = .{},
    offline_replay_hist: HdrHistogram = .{},

    commits_total: std.atomic.Value(u64) = .init(0),
    queries_total: std.atomic.Value(u64) = .init(0),
    backup_success_total: std.atomic.Value(u64) = .init(0),
    backup_failures_total: std.atomic.Value(u64) = .init(0),
    fulltext_catchup_errors_total: std.atomic.Value(u64) = .init(0),
    engine_fulltext_catchup_errors: std.atomic.Value(u64) = .init(0),
    realtime_delivery_errors_total: std.atomic.Value(u64) = .init(0),
    total_records_scanned: std.atomic.Value(u64) = .init(0),
    total_query_results: std.atomic.Value(u64) = .init(0),
    total_sub_candidates: std.atomic.Value(u64) = .init(0),
    total_sub_fanout_deliveries: std.atomic.Value(u64) = .init(0),
    total_sub_writes: std.atomic.Value(u64) = .init(0),
    pending_socket_bytes: std.atomic.Value(i64) = .init(0),
    cache_hits: std.atomic.Value(u64) = .init(0),
    cache_misses: std.atomic.Value(u64) = .init(0),

    write_amplification: f64 = 1.0,
    index_entries_per_write: f64 = 0.0,
    changefeed_lag: u64 = 0,
    transaction_conflict_rate: f64 = 0.0,
    storage_bytes: u64 = 0,
    approx_record_count: u64 = 0,
    active_ws_connections: u64 = 0,
    active_subscriptions: u64 = 0,

    pub fn recordCommit(self: *MetricsRegistry, io: std.Io, latency_us: u64) void {
        _ = io;
        self.commit_hist.record(latency_us);
        _ = self.commits_total.fetchAdd(1, .monotonic);
    }

    pub fn recordQuery(self: *MetricsRegistry, io: std.Io, records_scanned: u64, results_returned: u64) void {
        _ = io;
        _ = self.queries_total.fetchAdd(1, .monotonic);
        _ = self.total_records_scanned.fetchAdd(records_scanned, .monotonic);
        _ = self.total_query_results.fetchAdd(results_returned, .monotonic);
    }

    pub fn recordQueryWithLatency(
        self: *MetricsRegistry,
        io: std.Io,
        latency_us: u64,
        records_scanned: u64,
        results_returned: u64,
    ) void {
        _ = io;
        self.query_hist.record(latency_us);
        _ = self.queries_total.fetchAdd(1, .monotonic);
        _ = self.total_records_scanned.fetchAdd(records_scanned, .monotonic);
        _ = self.total_query_results.fetchAdd(results_returned, .monotonic);
    }

    pub fn recordBackupSuccess(self: *MetricsRegistry, io: std.Io) void {
        _ = io;
        _ = self.backup_success_total.fetchAdd(1, .monotonic);
    }

    pub fn recordBackupFailure(self: *MetricsRegistry, io: std.Io) void {
        _ = io;
        _ = self.backup_failures_total.fetchAdd(1, .monotonic);
    }

    pub fn recordSubscriptionDispatch(self: *MetricsRegistry, io: std.Io, candidates: u64, fanout_delivered: u64) void {
        _ = io;
        _ = self.total_sub_writes.fetchAdd(1, .monotonic);
        _ = self.total_sub_candidates.fetchAdd(candidates, .monotonic);
        _ = self.total_sub_fanout_deliveries.fetchAdd(fanout_delivered, .monotonic);
    }

    pub fn recordOfflineReplay(self: *MetricsRegistry, io: std.Io, latency_us: u64) void {
        _ = io;
        self.offline_replay_hist.record(latency_us);
    }

    pub fn recordFulltextCatchupError(self: *MetricsRegistry, io: std.Io) void {
        _ = io;
        _ = self.fulltext_catchup_errors_total.fetchAdd(1, .monotonic);
    }

    pub fn setEngineFulltextCatchupErrors(self: *MetricsRegistry, count: u64) void {
        self.engine_fulltext_catchup_errors.store(count, .monotonic);
    }

    pub fn recordRealtimeDeliveryError(self: *MetricsRegistry, io: std.Io) void {
        _ = io;
        _ = self.realtime_delivery_errors_total.fetchAdd(1, .monotonic);
    }

    pub fn recordCacheLookup(self: *MetricsRegistry, io: std.Io, hit: bool) void {
        _ = io;
        if (hit) {
            _ = self.cache_hits.fetchAdd(1, .monotonic);
        } else {
            _ = self.cache_misses.fetchAdd(1, .monotonic);
        }
    }

    pub fn setCacheStats(self: *MetricsRegistry, hits: u64, misses: u64) void {
        self.cache_hits.store(hits, .monotonic);
        self.cache_misses.store(misses, .monotonic);
    }

    pub fn addPendingSocketBytes(self: *MetricsRegistry, io: std.Io, delta: i64) void {
        _ = io;
        if (delta == 0) return;
        _ = self.pending_socket_bytes.fetchAdd(delta, .monotonic);
    }

    pub fn setConnectionCounts(self: *MetricsRegistry, io: std.Io, ws_conns: u64, subs: u64) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.active_ws_connections = ws_conns;
        self.active_subscriptions = subs;
    }

    pub fn updateEngineGauges(
        self: *MetricsRegistry,
        io: std.Io,
        write_amplification: f64,
        index_entries_per_write: f64,
        transaction_conflict_rate: f64,
        storage_bytes: u64,
        approx_record_count: u64,
        changefeed_lag: u64,
    ) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.write_amplification = write_amplification;
        self.index_entries_per_write = index_entries_per_write;
        self.transaction_conflict_rate = transaction_conflict_rate;
        self.storage_bytes = storage_bytes;
        self.approx_record_count = approx_record_count;
        self.changefeed_lag = changefeed_lag;
    }

    pub fn snapshot(self: *MetricsRegistry, io: std.Io) MetricsSnapshot {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const total_scanned = self.total_records_scanned.load(.monotonic);
        const total_results = self.total_query_results.load(.monotonic);
        const total_sub_w = self.total_sub_writes.load(.monotonic);
        const total_sub_c = self.total_sub_candidates.load(.monotonic);
        const total_sub_f = self.total_sub_fanout_deliveries.load(.monotonic);

        const scanned_per_res: f64 = if (total_results == 0)
            @floatFromInt(total_scanned)
        else
            @as(f64, @floatFromInt(total_scanned)) / @as(f64, @floatFromInt(total_results));

        const sub_cands: f64 = if (total_sub_w == 0)
            0.0
        else
            @as(f64, @floatFromInt(total_sub_c)) / @as(f64, @floatFromInt(total_sub_w));

        const sub_fanout: f64 = if (total_sub_w == 0)
            0.0
        else
            @as(f64, @floatFromInt(total_sub_f)) / @as(f64, @floatFromInt(total_sub_w));

        const cache_hits = self.cache_hits.load(.monotonic);
        const cache_misses = self.cache_misses.load(.monotonic);
        const total_cache = cache_hits +| cache_misses;
        const cache_ratio: f64 = if (total_cache == 0)
            1.0
        else
            @as(f64, @floatFromInt(cache_hits)) / @as(f64, @floatFromInt(total_cache));

        const pending_raw = self.pending_socket_bytes.load(.monotonic);
        const pending_socket_bytes: u64 = if (pending_raw > 0) @intCast(pending_raw) else 0;

        const bytes_per_rec: f64 = if (self.approx_record_count == 0)
            0.0
        else
            @as(f64, @floatFromInt(self.storage_bytes)) / @as(f64, @floatFromInt(self.approx_record_count));

        return .{
            .commit_latency_p50 = self.commit_hist.percentile(500),
            .commit_latency_p95 = self.commit_hist.percentile(950),
            .commit_latency_p99 = self.commit_hist.percentile(990),
            .commit_latency_p999 = self.commit_hist.percentile(999),
            .write_amplification = self.write_amplification,
            .index_entries_per_write = self.index_entries_per_write,
            .records_scanned_per_result = scanned_per_res,
            .subscription_candidates_per_write = sub_cands,
            .subscription_fanout = sub_fanout,
            .changefeed_lag = self.changefeed_lag,
            .pending_socket_bytes = pending_socket_bytes,
            .offline_replay_latency = self.offline_replay_hist.percentile(950),
            .transaction_conflict_rate = self.transaction_conflict_rate,
            .cache_hit_ratio = cache_ratio,
            .storage_bytes_per_record = bytes_per_rec,
            .commits_total = self.commits_total.load(.monotonic),
            .queries_total = self.queries_total.load(.monotonic),
            .active_ws_connections = self.active_ws_connections,
            .active_subscriptions = self.active_subscriptions,
            .query_latency_p50 = self.query_hist.percentile(500),
            .query_latency_p95 = self.query_hist.percentile(950),
            .query_latency_p99 = self.query_hist.percentile(990),
            .backup_success_total = self.backup_success_total.load(.monotonic),
            .backup_failures_total = self.backup_failures_total.load(.monotonic),
            .fulltext_catchup_errors_total = self.fulltext_catchup_errors_total.load(.monotonic) +| self.engine_fulltext_catchup_errors.load(.monotonic),
            .realtime_delivery_errors_total = self.realtime_delivery_errors_total.load(.monotonic),
        };
    }

    pub fn renderPrometheusAlloc(self: *MetricsRegistry, io: std.Io, allocator: Allocator) Allocator.Error![]u8 {
        const s = self.snapshot(io);
        return std.fmt.allocPrint(
            allocator,
            \\# TYPE commit_latency_p50 gauge
            \\commit_latency_p50 {d}
            \\# TYPE commit_latency_p95 gauge
            \\commit_latency_p95 {d}
            \\# TYPE commit_latency_p99 gauge
            \\commit_latency_p99 {d}
            \\# TYPE commit_latency_p999 gauge
            \\commit_latency_p999 {d}
            \\# TYPE query_latency_p50 gauge
            \\query_latency_p50 {d}
            \\# TYPE query_latency_p95 gauge
            \\query_latency_p95 {d}
            \\# TYPE query_latency_p99 gauge
            \\query_latency_p99 {d}
            \\# TYPE write_amplification gauge
            \\write_amplification {d:.4}
            \\# TYPE index_entries_per_write gauge
            \\index_entries_per_write {d:.4}
            \\# TYPE records_scanned_per_result gauge
            \\records_scanned_per_result {d:.4}
            \\# TYPE subscription_candidates_per_write gauge
            \\subscription_candidates_per_write {d:.4}
            \\# TYPE subscription_fanout gauge
            \\subscription_fanout {d:.4}
            \\# TYPE changefeed_lag gauge
            \\changefeed_lag {d}
            \\# TYPE pending_socket_bytes gauge
            \\pending_socket_bytes {d}
            \\# TYPE offline_replay_latency gauge
            \\offline_replay_latency {d}
            \\# TYPE transaction_conflict_rate gauge
            \\transaction_conflict_rate {d:.6}
            \\# TYPE cache_hit_ratio gauge
            \\cache_hit_ratio {d:.4}
            \\# TYPE storage_bytes_per_record gauge
            \\storage_bytes_per_record {d:.4}
            \\# TYPE zdb_commits_total counter
            \\zdb_commits_total {d}
            \\# TYPE zdb_queries_total counter
            \\zdb_queries_total {d}
            \\# TYPE zdb_active_ws_connections gauge
            \\zdb_active_ws_connections {d}
            \\# TYPE zdb_active_subscriptions gauge
            \\zdb_active_subscriptions {d}
            \\# TYPE zdb_backup_success_total counter
            \\zdb_backup_success_total {d}
            \\# TYPE zdb_backup_failures_total counter
            \\zdb_backup_failures_total {d}
            \\# TYPE zdb_fulltext_catchup_errors_total counter
            \\zdb_fulltext_catchup_errors_total {d}
            \\# TYPE zdb_realtime_delivery_errors_total counter
            \\zdb_realtime_delivery_errors_total {d}
            \\
        ,
            .{
                s.commit_latency_p50,
                s.commit_latency_p95,
                s.commit_latency_p99,
                s.commit_latency_p999,
                s.query_latency_p50,
                s.query_latency_p95,
                s.query_latency_p99,
                s.write_amplification,
                s.index_entries_per_write,
                s.records_scanned_per_result,
                s.subscription_candidates_per_write,
                s.subscription_fanout,
                s.changefeed_lag,
                s.pending_socket_bytes,
                s.offline_replay_latency,
                s.transaction_conflict_rate,
                s.cache_hit_ratio,
                s.storage_bytes_per_record,
                s.commits_total,
                s.queries_total,
                s.active_ws_connections,
                s.active_subscriptions,
                s.backup_success_total,
                s.backup_failures_total,
                s.fulltext_catchup_errors_total,
                s.realtime_delivery_errors_total,
            },
        );
    }

    pub fn renderJsonAlloc(self: *MetricsRegistry, io: std.Io, allocator: Allocator) Allocator.Error![]u8 {
        const s = self.snapshot(io);
        return std.fmt.allocPrint(
            allocator,
            "{{\"commit_latency_p50\":{d},\"commit_latency_p95\":{d},\"commit_latency_p99\":{d},\"commit_latency_p999\":{d},\"query_latency_p50\":{d},\"query_latency_p95\":{d},\"query_latency_p99\":{d},\"write_amplification\":{d:.4},\"index_entries_per_write\":{d:.4},\"records_scanned_per_result\":{d:.4},\"subscription_candidates_per_write\":{d:.4},\"subscription_fanout\":{d:.4},\"changefeed_lag\":{d},\"pending_socket_bytes\":{d},\"offline_replay_latency\":{d},\"transaction_conflict_rate\":{d:.6},\"cache_hit_ratio\":{d:.4},\"storage_bytes_per_record\":{d:.4},\"commits_total\":{d},\"queries_total\":{d},\"active_ws_connections\":{d},\"active_subscriptions\":{d},\"backup_success_total\":{d},\"backup_failures_total\":{d},\"fulltext_catchup_errors_total\":{d},\"realtime_delivery_errors_total\":{d}}}",
            .{
                s.commit_latency_p50,
                s.commit_latency_p95,
                s.commit_latency_p99,
                s.commit_latency_p999,
                s.query_latency_p50,
                s.query_latency_p95,
                s.query_latency_p99,
                s.write_amplification,
                s.index_entries_per_write,
                s.records_scanned_per_result,
                s.subscription_candidates_per_write,
                s.subscription_fanout,
                s.changefeed_lag,
                s.pending_socket_bytes,
                s.offline_replay_latency,
                s.transaction_conflict_rate,
                s.cache_hit_ratio,
                s.storage_bytes_per_record,
                s.commits_total,
                s.queries_total,
                s.active_ws_connections,
                s.active_subscriptions,
                s.backup_success_total,
                s.backup_failures_total,
                s.fulltext_catchup_errors_total,
                s.realtime_delivery_errors_total,
            },
        );
    }
};

test "MetricsRegistry records query latency and backup success/failure counters" {
    const testing = std.testing;
    var reg: MetricsRegistry = .{};

    reg.recordQueryWithLatency(testing.io, 120, 15, 5);
    reg.recordQueryWithLatency(testing.io, 450, 25, 10);
    reg.recordBackupSuccess(testing.io);
    reg.recordBackupSuccess(testing.io);
    reg.recordBackupFailure(testing.io);
    reg.recordFulltextCatchupError(testing.io);
    reg.setEngineFulltextCatchupErrors(3);
    reg.setEngineFulltextCatchupErrors(3); // idempotent refresh must not double-count

    const snap = reg.snapshot(testing.io);
    try testing.expectEqual(@as(u64, 2), snap.queries_total);
    try testing.expect(snap.query_latency_p50 >= 110 and snap.query_latency_p50 <= 160);
    try testing.expect(snap.query_latency_p99 >= 400 and snap.query_latency_p99 <= 520);
    try testing.expectEqual(@as(u64, 2), snap.backup_success_total);
    try testing.expectEqual(@as(u64, 1), snap.backup_failures_total);
    try testing.expectEqual(@as(u64, 4), snap.fulltext_catchup_errors_total);

    const json = try reg.renderJsonAlloc(testing.io, testing.allocator);
    defer testing.allocator.free(json);
    try testing.expect(std.mem.find(u8, json, "\"backup_success_total\":2") != null);
    try testing.expect(std.mem.find(u8, json, "\"backup_failures_total\":1") != null);
    try testing.expect(std.mem.find(u8, json, "\"fulltext_catchup_errors_total\":4") != null);
    try testing.expect(std.mem.find(u8, json, "\"query_latency_p99\":") != null);

    const prom = try reg.renderPrometheusAlloc(testing.io, testing.allocator);
    defer testing.allocator.free(prom);
    try testing.expect(std.mem.find(u8, prom, "zdb_backup_success_total 2") != null);
    try testing.expect(std.mem.find(u8, prom, "zdb_backup_failures_total 1") != null);
    try testing.expect(std.mem.find(u8, prom, "zdb_fulltext_catchup_errors_total 4") != null);
    try testing.expect(std.mem.find(u8, prom, "query_latency_p99") != null);
}

test "HdrHistogram concurrent record/percentile release-acquire ordering and minInt(i64) pending bytes safety" {
    const testing = std.testing;

    // 1. addPendingSocketBytes(std.math.minInt(i64)) must not panic on signed negation overflow
    var reg: MetricsRegistry = .{};
    reg.addPendingSocketBytes(testing.io, 1024);
    try testing.expectEqual(@as(u64, 1024), reg.snapshot(testing.io).pending_socket_bytes);
    reg.addPendingSocketBytes(testing.io, std.math.minInt(i64));
    try testing.expectEqual(@as(u64, 0), reg.snapshot(testing.io).pending_socket_bytes);

    // 2. Concurrent record/percentile on fresh histograms must never return 0 once a non-zero bucket is visible
    const sample_us: u64 = 1000;
    const sample_idx = HdrHistogram.bucketIndex(sample_us);

    const Shared = struct {
        hist: HdrHistogram = .{},
        sample_idx: usize,
        start: std.atomic.Value(bool) = .init(false),
        done: std.atomic.Value(bool) = .init(false),
        saw_zero: std.atomic.Value(bool) = .init(false),
    };

    const Reader = struct {
        fn run(s: *Shared) void {
            while (!s.start.load(.acquire)) {
                std.atomic.spinLoopHint();
            }
            while (!s.done.load(.acquire)) {
                const visible = s.hist.counts[s.sample_idx].load(.acquire) > 0;
                const p = s.hist.percentile(990);
                if (visible and p == 0) {
                    s.saw_zero.store(true, .release);
                    return;
                }
            }
        }
    };

    for (0..64) |_| {
        var shared: Shared = .{ .sample_idx = sample_idx };
        const reader = try std.Thread.spawn(.{}, Reader.run, .{&shared});
        shared.start.store(true, .release);
        for (0..64) |i| {
            shared.hist.record(sample_us + i);
        }
        shared.done.store(true, .release);
        reader.join();

        try testing.expect(!shared.saw_zero.load(.acquire));
        try testing.expect(shared.hist.percentile(500) > 0);
        try testing.expect(shared.hist.percentile(990) >= sample_us);
        try testing.expectEqual(@as(u64, 64), shared.hist.totalCount());
    }

    // 3. Lock-free pending_socket_bytes concurrent +/- and atomic cache stats
    var reg2: MetricsRegistry = .{};
    reg2.addPendingSocketBytes(testing.io, -500);
    try testing.expectEqual(@as(u64, 0), reg2.snapshot(testing.io).pending_socket_bytes);
    reg2.addPendingSocketBytes(testing.io, 750);
    try testing.expectEqual(@as(u64, 250), reg2.snapshot(testing.io).pending_socket_bytes);
    reg2.addPendingSocketBytes(testing.io, -250);
    try testing.expectEqual(@as(u64, 0), reg2.snapshot(testing.io).pending_socket_bytes);

    reg2.recordCacheLookup(testing.io, true);
    reg2.recordCacheLookup(testing.io, true);
    reg2.recordCacheLookup(testing.io, false);
    reg2.recordCacheLookup(testing.io, false);
    try testing.expectApproxEqAbs(@as(f64, 0.5), reg2.snapshot(testing.io).cache_hit_ratio, 1e-6);
    reg2.setCacheStats(3, 1);
    try testing.expectApproxEqAbs(@as(f64, 0.75), reg2.snapshot(testing.io).cache_hit_ratio, 1e-6);
}
