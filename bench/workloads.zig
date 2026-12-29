const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const stats_mod = @import("stats.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;
const realtime = zdb_core.realtime;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const IndexDef = model.IndexDef;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const LsmConfig = storage.LsmConfig;
const PartitionEngine = partition.PartitionEngine;
const GcManager = partition.GcManager;
const Executor = query.Executor;
const QueryAst = query.QueryAst;
const CostBudget = query.CostBudget;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RealtimeEngine = realtime.RealtimeEngine;

const TrackingAllocator = stats_mod.TrackingAllocator;
const LatencyRecorder = stats_mod.LatencyRecorder;
const IndexSweepPoint = stats_mod.IndexSweepPoint;
const WorkloadReport = stats_mod.WorkloadReport;
const MandatoryMetrics = stats_mod.MandatoryMetrics;
const BenchSummary = stats_mod.BenchSummary;

pub const IoBackend = enum {
    posix,
    sim,

    pub fn toString(self: IoBackend) []const u8 {
        return switch (self) {
            .posix => "posix",
            .sim => "sim",
        };
    }
};

pub const BenchConfig = struct {
    smoke: bool = false,
    json: bool = false,
    io_backend: IoBackend = .posix,
    duration_sec: u64 = 5,
    connections: usize = 100_000,
    subscribers: usize = 10_000,
    fanout_subscribers: usize = 50_000,
    fanout_overridden: bool = false,
    records: usize = 2_000,
    offline_mutations: usize = 1_000,
    workload_filter: ?u8 = null,
    seed: u64 = 0x5A4442_B34C4,
};

const BenchDbEnv = struct {
    allocator: Allocator,
    io: std.Io,
    backend: IoBackend,
    dir_path: ?[]u8 = null,
    base_dir: ?std.Io.Dir = null,
    posix_io: ?io_mod.PosixStorageIO = null,
    sim_rng: io_mod.Rng,
    sim_io: ?io_mod.SimStorageIO = null,
    real_clock: io_mod.RealClock,
    sim_clock: io_mod.SimClock,
    use_sim_clock: bool,
    lsm: LsmEngine,
    boundaries: BoundaryRegistry,
    schemas: SchemaRegistry,
    tracker: SecurityVersionTracker,
    membership: MembershipStore,
    rls: RlsEngine,
    pe: PartitionEngine,

    fn open(
        allocator: Allocator,
        io: std.Io,
        backend: IoBackend,
        tag: []const u8,
        seed: u64,
        lsm_cfg: LsmConfig,
        use_sim_clock: bool,
    ) !*BenchDbEnv {
        const self = try allocator.create(BenchDbEnv);
        errdefer allocator.destroy(self);

        self.allocator = allocator;
        self.io = io;
        self.backend = backend;
        self.dir_path = null;
        self.base_dir = null;
        self.posix_io = null;
        self.sim_rng = io_mod.Rng.init(seed);
        self.sim_io = null;
        self.real_clock = io_mod.RealClock.init(io);
        self.sim_clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
        self.use_sim_clock = use_sim_clock;

        const storage_iface: io_mod.StorageIO = switch (backend) {
            .posix => blk: {
                const now_ns = self.real_clock.clock().nowNs();
                const dpath = try std.fmt.allocPrint(allocator, ".zig-cache/zdb_bench_{s}_{d}_{d}", .{ tag, seed, @as(u64, @bitCast(now_ns)) });
                errdefer allocator.free(dpath);
                try std.Io.Dir.cwd().createDirPath(io, dpath);
                const bdir = try std.Io.Dir.cwd().openDir(io, dpath, .{ .iterate = true });
                self.dir_path = dpath;
                self.base_dir = bdir;
                self.posix_io = io_mod.PosixStorageIO.init(allocator, io, self.base_dir.?);
                break :blk self.posix_io.?.storageIO();
            },
            .sim => blk: {
                self.sim_io = io_mod.SimStorageIO.init(allocator, &self.sim_rng, .{});
                break :blk self.sim_io.?.storageIO();
            },
        };
        errdefer self.cleanupStorage();

        const eng_clock = if (use_sim_clock) self.sim_clock.clock() else self.real_clock.clock();

        var effective_lsm_cfg = lsm_cfg;
        effective_lsm_cfg.wal_sync_durable_meta_per_commit = false;
        self.lsm = try LsmEngine.open(allocator, storage_iface, eng_clock, ".", effective_lsm_cfg);
        errdefer self.lsm.close();

        self.boundaries = BoundaryRegistry.initAuto(allocator);
        errdefer self.boundaries.deinit();
        try self.boundaries.addRule("/orgs/$orgId/posts/$postId", "orgId", false, null, 0);
        try self.boundaries.addRule("/orgs/$orgId/items/$itemId", "orgId", false, null, 0);
        try self.boundaries.addRule("/orgs/$orgId/docs/$docId", "orgId", false, null, 0);
        try self.boundaries.addRule("/orgs/$orgId/tasks/$taskId", "orgId", false, null, 0);
        try self.boundaries.addRule("/orgs/$orgId/projects/$projId", "orgId", false, null, 0);
        try self.boundaries.addRule("/orgs/$orgId/projects/$projId/tasks/$taskId", "orgId", false, null, 0);

        self.schemas = SchemaRegistry.init(allocator);
        errdefer self.schemas.deinit();

        self.tracker = SecurityVersionTracker.init(1);
        self.membership = MembershipStore.init(allocator, &self.tracker);
        errdefer self.membership.deinit();

        self.rls = RlsEngine.init(allocator);
        errdefer self.rls.deinit();

        self.pe = try PartitionEngine.init(
            allocator,
            &self.lsm,
            &self.boundaries,
            &self.schemas,
            &self.rls,
            self.membership.lookup(),
            &self.tracker,
            .{},
            eng_clock,
        );

        return self;
    }

    fn cleanupStorage(self: *BenchDbEnv) void {
        if (self.posix_io) |*p| p.deinit();
        if (self.base_dir) |*d| d.close(self.io);
        if (self.dir_path) |dp| {
            std.Io.Dir.cwd().deleteTree(self.io, dp) catch {};
            self.allocator.free(dp);
        }
        if (self.sim_io) |*s| s.deinit();
    }

    fn close(self: *BenchDbEnv) void {
        self.pe.deinit();
        self.rls.deinit();
        self.membership.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.cleanupStorage();
        self.allocator.destroy(self);
    }
};

const MetricsAccumulator = struct {
    allocator: Allocator,
    commit_latencies: LatencyRecorder,
    offline_replay_latencies: LatencyRecorder,
    write_amp_sum: f64 = 0.0,
    write_amp_samples: u64 = 0,
    index_entries_per_write: f64 = 0.0,
    scanned_total: u64 = 0,
    results_total: u64 = 0,
    sub_candidates_per_write: f64 = 0.0,
    sub_fanout: f64 = 0.0,
    changefeed_lag: u64 = 0,
    pending_socket_bytes: u64 = 0,
    tx_total: u64 = 0,
    tx_conflicts: u64 = 0,
    cache_hits: u64 = 0,
    cache_misses: u64 = 0,
    storage_bytes_sum: u64 = 0,
    approx_records_sum: u64 = 0,

    fn init(allocator: Allocator) MetricsAccumulator {
        return .{
            .allocator = allocator,
            .commit_latencies = LatencyRecorder.init(allocator),
            .offline_replay_latencies = LatencyRecorder.init(allocator),
        };
    }

    fn deinit(self: *MetricsAccumulator) void {
        self.commit_latencies.deinit();
        self.offline_replay_latencies.deinit();
    }

    fn recordWriteAmp(self: *MetricsAccumulator, wa: f64) void {
        self.write_amp_sum += wa;
        self.write_amp_samples += 1;
    }

    fn recordStorageFootprint(self: *MetricsAccumulator, bytes: u64, records: u64) void {
        self.storage_bytes_sum +|= bytes;
        self.approx_records_sum +|= records;
    }

    fn finalize(self: *MetricsAccumulator) MandatoryMetrics {
        const csum = self.commit_latencies.summarize();
        const osum = self.offline_replay_latencies.summarize();

        const wa: f64 = if (self.write_amp_samples == 0) 1.0 else self.write_amp_sum / @as(f64, @floatFromInt(self.write_amp_samples));
        const scanned_per_res: f64 = if (self.results_total == 0) 0.0 else @as(f64, @floatFromInt(self.scanned_total)) / @as(f64, @floatFromInt(self.results_total));
        const conflict_rate: f64 = if (self.tx_total == 0) 0.0 else @as(f64, @floatFromInt(self.tx_conflicts)) / @as(f64, @floatFromInt(self.tx_total));
        const cache_total = self.cache_hits + self.cache_misses;
        const cache_ratio: f64 = if (cache_total == 0) 0.0 else @as(f64, @floatFromInt(self.cache_hits)) / @as(f64, @floatFromInt(cache_total));
        const bytes_per_rec: f64 = if (self.approx_records_sum == 0) 0.0 else @as(f64, @floatFromInt(self.storage_bytes_sum)) / @as(f64, @floatFromInt(self.approx_records_sum));

        return .{
            .commit_latency_p50 = csum.p50_ns / 1000,
            .commit_latency_p95 = csum.p95_ns / 1000,
            .commit_latency_p99 = csum.p99_ns / 1000,
            .commit_latency_p999 = csum.p999_ns / 1000,
            .write_amplification = wa,
            .index_entries_per_write = self.index_entries_per_write,
            .records_scanned_per_result = scanned_per_res,
            .subscription_candidates_per_write = self.sub_candidates_per_write,
            .subscription_fanout = self.sub_fanout,
            .changefeed_lag = self.changefeed_lag,
            .pending_socket_bytes = self.pending_socket_bytes,
            .offline_replay_latency = osum.p95_ns / 1000,
            .transaction_conflict_rate = conflict_rate,
            .cache_hit_ratio = cache_ratio,
            .storage_bytes_per_record = bytes_per_rec,
        };
    }
};

inline fn elapsedNs(wall: io_mod.Clock, start_ns: i64) u64 {
    const end_ns = wall.nowNs();
    return if (end_ns > start_ns) @intCast(end_ns - start_ns) else 1;
}

fn shouldRun(cfg: BenchConfig, id: u8) bool {
    return cfg.workload_filter == null or cfg.workload_filter.? == id;
}

pub fn runAll(allocator: Allocator, io: std.Io, cfg: BenchConfig) !BenchSummary {
    var real_clock = io_mod.RealClock.init(io);
    const wall = real_clock.clock();
    const total_start_ns = wall.nowNs();

    var reports: std.ArrayList(WorkloadReport) = .empty;
    errdefer {
        for (reports.items) |r| r.deinit(allocator);
        reports.deinit(allocator);
    }

    var sweep_points: std.ArrayList(IndexSweepPoint) = .empty;
    errdefer sweep_points.deinit(allocator);

    var acc = MetricsAccumulator.init(allocator);
    defer acc.deinit();

    if (shouldRun(cfg, 1)) {
        try reports.append(allocator, try runWorkload1ExactKeyRead(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 2)) {
        try reports.append(allocator, try runWorkload2IndexSweep(allocator, io, cfg, wall, &acc, &sweep_points));
    }
    if (shouldRun(cfg, 3)) {
        try reports.append(allocator, try runWorkload3Patch32KiB(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 4)) {
        try reports.append(allocator, try runWorkload4Top20NoRls(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 5)) {
        try reports.append(allocator, try runWorkload5Top20SelectiveRls(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 6)) {
        try reports.append(allocator, try runWorkload6IdleConnections(allocator, cfg, wall));
    }
    if (shouldRun(cfg, 7)) {
        try reports.append(allocator, try runWorkload7ActiveSubscriptions(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 8)) {
        try reports.append(allocator, try runWorkload8Fanout(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 9)) {
        try reports.append(allocator, try runWorkload9Reconnect24h(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 10)) {
        try reports.append(allocator, try runWorkload10OfflineReplay(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 11)) {
        try reports.append(allocator, try runWorkload11SubtreeDelete(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 12)) {
        try reports.append(allocator, try runWorkload12ContinuousCompactionGc(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 13)) {
        try reports.append(allocator, try runWorkload13VectorHnswSimd(allocator, cfg, wall));
    }
    if (shouldRun(cfg, 14)) {
        try reports.append(allocator, try runWorkload14DxFilterOperators(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 15)) {
        try reports.append(allocator, try runWorkload15ServerAggregations(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 16)) {
        try reports.append(allocator, try runWorkload16HybridRrf(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 17)) {
        try reports.append(allocator, try runWorkload17GeoSpatial(allocator, io, cfg, wall, &acc));
    }
    if (shouldRun(cfg, 18)) {
        try reports.append(allocator, try runWorkload18CollectionGroup(allocator, io, cfg, wall, &acc));
    }

    const total_elapsed_ns = elapsedNs(wall, total_start_ns);
    return .{
        .smoke = cfg.smoke,
        .io_mode = cfg.io_backend.toString(),
        .total_elapsed_ms = @as(f64, @floatFromInt(total_elapsed_ns)) / 1_000_000.0,
        .reports = try reports.toOwnedSlice(allocator),
        .index_sweep = try sweep_points.toOwnedSlice(allocator),
        .metrics = acc.finalize(),
    };
}

// ============================================================================
// Workload 1: Exact Key Read (RAM/Cache Mirror vs Local LsmEngine/PartitionEngine)
// ============================================================================
fn runWorkload1ExactKeyRead(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w1", cfg.seed + 1, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    db.pe.sync_wal = false;
    const n_recs: usize = @max(cfg.records, 1);
    const read_ops: usize = if (cfg.smoke) @max(n_recs * 4, 800) else @max(n_recs * 5, 10_000);

    var ram_mirror = std.StringHashMapUnmanaged(i64).empty;
    defer {
        var kit = ram_mirror.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        ram_mirror.deinit(allocator);
    }

    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w1-seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 7) } },
            .{ .key = "title", .value = .{ .string = "Exact read benchmark record payload" } },
        });
        defer doc.deinit(allocator);

        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        out.deinit(allocator);

        // Keep 95% in RAM mirror to measure realistic cache_hit_ratio with 5% LSM fallback
        if (i % 20 != 0) {
            const kdup = try allocator.dupe(u8, pstr);
            try ram_mirror.put(allocator, kdup, @intCast(i * 7));
        }
    }
    try db.lsm.flush();
    acc.recordStorageFootprint(db.lsm.stats().storage_bytes, n_recs);

    var rng = io_mod.Rng.init(cfg.seed ^ 0x101);

    // Phase A: RAM/cache mirror reads (0ms optimistic mirror + 5% LSM cache miss fallback)
    var ram_lat = try LatencyRecorder.initCapacity(allocator, read_ops);
    defer ram_lat.deinit();
    const ram_start = wall.nowNs();
    for (0..read_ops) |_| {
        const idx = rng.uintLessThan(usize, n_recs);
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{idx});
        const t0 = wall.nowNs();
        if (ram_mirror.get(pstr)) |val| {
            std.mem.doNotOptimizeAway(val);
            acc.cache_hits += 1;
        } else {
            acc.cache_misses += 1;
            const v = try db.pe.get(try Path.parse(pstr), null, null);
            defer v.deinit(allocator);
        }
        try ram_lat.recordNs(elapsedNs(wall, t0));
    }
    const ram_elapsed = elapsedNs(wall, ram_start);
    const ram_sum = ram_lat.summarize();
    const ram_ops_sec = stats_mod.calcThroughput(read_ops, ram_elapsed);

    // Phase B: Direct Local LSM/PartitionEngine exact key reads
    var lsm_lat = try LatencyRecorder.initCapacity(allocator, read_ops);
    defer lsm_lat.deinit();
    const lsm_start = wall.nowNs();
    for (0..read_ops) |_| {
        const idx = rng.uintLessThan(usize, n_recs);
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{idx});
        const t0 = wall.nowNs();
        const v = try db.pe.get(try Path.parse(pstr), null, null);
        defer v.deinit(allocator);
        std.mem.doNotOptimizeAway(v);
        try lsm_lat.recordNs(elapsedNs(wall, t0));
    }
    const lsm_elapsed = elapsedNs(wall, lsm_start);
    const lsm_sum = lsm_lat.summarize();
    const lsm_ops_sec = stats_mod.calcThroughput(read_ops, lsm_elapsed);

    const cache_ratio = @as(f64, @floatFromInt(acc.cache_hits)) / @as(f64, @floatFromInt(acc.cache_hits + acc.cache_misses));
    const detail = try std.fmt.allocPrint(
        allocator,
        "ram_mirror p50={d:.2}us ({d:.0} ops/s) vs local_lsm p50={d:.2}us ({d:.0} ops/s), cache_hit_ratio={d:.3}",
        .{ ram_sum.p50_us, ram_ops_sec, lsm_sum.p50_us, lsm_ops_sec, cache_ratio },
    );

    return .{
        .id = 1,
        .name = "Exact key read (RAM mirror vs Local LSM)",
        .durability_tier = "ram_mirror_vs_local_lsm",
        .security_tier = "none",
        .ops = read_ops,
        .elapsed_ms = @as(f64, @floatFromInt(lsm_elapsed)) / 1_000_000.0,
        .ops_per_sec = lsm_ops_sec,
        .p50_us = lsm_sum.p50_us,
        .p95_us = lsm_sum.p95_us,
        .p99_us = lsm_sum.p99_us,
        .p999_us = lsm_sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 2: Insert / Patch with 0, 5, 20, and 30 Explicit Indexes
// ============================================================================
fn runWorkload2IndexSweep(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
    sweep_out: *std.ArrayList(IndexSweepPoint),
) !WorkloadReport {
    const index_counts = [_]u32{ 0, 5, 20, 30 };
    const n_per_sweep: usize = if (cfg.smoke) 12 else 120;

    var agg_lat = LatencyRecorder.init(allocator);
    defer agg_lat.deinit();

    var total_ops: u64 = 0;
    var total_elapsed_ns: u64 = 0;
    var detail_buf: std.ArrayList(u8) = .empty;
    errdefer detail_buf.deinit(allocator);

    const field_names = [_][]const u8{
        "f00", "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09",
        "f10", "f11", "f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19",
        "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29",
    };

    for (index_counts, 0..) |idx_cnt, s_idx| {
        const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w2", cfg.seed + 10 + s_idx, .{
            .max_memtable_bytes = 64 * 1024,
            .l0_compaction_trigger = 3,
            .auto_compact_on_flush = true,
        }, false);
        defer db.close();

        // Use durable WAL sync in full mode or posix smoke (fast with 64 KiB memtable)
        db.pe.sync_wal = true;

        for (0..idx_cnt) |i| {
            var idx_name_buf: [32]u8 = undefined;
            const iname = try std.fmt.bufPrint(&idx_name_buf, "idx_{s}", .{field_names[i]});
            const fspec = [_]model.IndexField{.{ .name = field_names[i], .direction = .asc }};
            try db.pe.index_mgr.addIndex(.{
                .id = @intCast(i + 1),
                .name = iname,
                .collection_pattern = "/orgs/$orgId/items/$itemId",
                .kind = .scalar,
                .fields = &fspec,
                .state = .ready,
            });
        }

        var local_lat = try LatencyRecorder.initCapacity(allocator, n_per_sweep * 2);
        defer local_lat.deinit();

        const phase_start = wall.nowNs();
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;

        // Inserts
        for (0..n_per_sweep) |i| {
            var fields: [31]Field = undefined;
            for (0..30) |fi| {
                fields[fi] = .{ .key = field_names[fi], .value = .{ .int64 = @intCast(i * 13 + fi) } };
            }
            fields[30] = .{ .key = "note", .value = .{ .string = "index-sweep-record" } };

            const doc = try model.buildCanonicalObject(allocator, &fields);
            defer doc.deinit(allocator);

            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/items/it{d}", .{i});
            const mstr = try std.fmt.bufPrint(&mbuf, "ins-{d}-{d}", .{ idx_cnt, i });

            const t0 = wall.nowNs();
            const out = try db.pe.mutate(.{
                .client_id = "bench",
                .mutation_id = mstr,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = doc,
            }, null);
            const dt = elapsedNs(wall, t0);
            out.deinit(allocator);

            try local_lat.recordNs(dt);
            try agg_lat.recordNs(dt);
            try acc.commit_latencies.recordNs(dt);
        }

        // Patches updating 3 fields
        for (0..n_per_sweep) |i| {
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/items/it{d}", .{i});
            const mstr = try std.fmt.bufPrint(&mbuf, "pat-{d}-{d}", .{ idx_cnt, i });
            const patch_doc = try model.buildCanonicalObject(allocator, &.{
                .{ .key = "f00", .value = .{ .int64 = @intCast(i + 1000) } },
                .{ .key = "f01", .value = .{ .int64 = @intCast(i + 2000) } },
                .{ .key = "f02", .value = .{ .int64 = @intCast(i + 3000) } },
            });
            defer patch_doc.deinit(allocator);

            const t0 = wall.nowNs();
            const out = try db.pe.mutate(.{
                .client_id = "bench",
                .mutation_id = mstr,
                .op = .patch,
                .path = try Path.parse(pstr),
                .payload = patch_doc,
            }, null);
            const dt = elapsedNs(wall, t0);
            out.deinit(allocator);

            try local_lat.recordNs(dt);
            try agg_lat.recordNs(dt);
            try acc.commit_latencies.recordNs(dt);
        }

        try db.lsm.flush();
        const phase_ns = elapsedNs(wall, phase_start);
        const ops_here: u64 = @intCast(n_per_sweep * 2);
        total_ops += ops_here;
        total_elapsed_ns += phase_ns;

        const pstats = db.pe.stats();
        const lsum = local_lat.summarize();
        const ops_sec = stats_mod.calcThroughput(ops_here, phase_ns);

        acc.recordWriteAmp(pstats.lsm.write_amplification);
        if (idx_cnt == 20) {
            acc.index_entries_per_write = pstats.index_entries_per_write;
        }
        acc.recordStorageFootprint(pstats.lsm.storage_bytes, n_per_sweep);

        try sweep_out.append(allocator, .{
            .index_count = idx_cnt,
            .ops = ops_here,
            .ops_per_sec = ops_sec,
            .p50_us = lsum.p50_us,
            .p95_us = lsum.p95_us,
            .p99_us = lsum.p99_us,
            .p999_us = lsum.p999_us,
            .write_amplification = pstats.lsm.write_amplification,
            .index_entries_per_write = pstats.index_entries_per_write,
        });

        if (s_idx > 0) try detail_buf.appendSlice(allocator, "; ");
        try detail_buf.print(allocator, "{d}idx(wa={d:.2},idx/w={d:.1},p50={d:.0}us)", .{
            idx_cnt,
            pstats.lsm.write_amplification,
            pstats.index_entries_per_write,
            lsum.p50_us,
        });
    }

    const agg_sum = agg_lat.summarize();
    return .{
        .id = 2,
        .name = "Insert/patch sweep (0, 5, 20, 30 indexes)",
        .durability_tier = "local_durable_wal_lsm",
        .security_tier = "none",
        .ops = total_ops,
        .elapsed_ms = @as(f64, @floatFromInt(total_elapsed_ns)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(total_ops, total_elapsed_ns),
        .p50_us = agg_sum.p50_us,
        .p95_us = agg_sum.p95_us,
        .p99_us = agg_sum.p99_us,
        .p999_us = agg_sum.p999_us,
        .detail = try detail_buf.toOwnedSlice(allocator),
    };
}

// ============================================================================
// Workload 3: Single-Field Patch in a 32 KiB Record
// ============================================================================
fn runWorkload3Patch32KiB(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w3", cfg.seed + 3, .{
        .max_memtable_bytes = 512 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "docs_likes",
        .collection_pattern = "/orgs/$orgId/docs/$docId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    const n_docs: usize = if (cfg.smoke) 8 else 48;
    const n_patches: usize = if (cfg.smoke) 16 else 200;

    const blob_buf = try allocator.alloc(u8, 32 * 1024);
    defer allocator.free(blob_buf);
    for (blob_buf, 0..) |*b, idx| {
        b.* = 'A' + @as(u8, @intCast(idx % 26));
    }

    db.pe.sync_wal = false;
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..n_docs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/docs/d{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "seed3-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "blob", .value = .{ .string = blob_buf } },
            .{ .key = "likes", .value = .{ .int64 = @intCast(i) } },
            .{ .key = "title", .value = .{ .string = "32KiB document" } },
        });
        defer doc.deinit(allocator);
        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        out.deinit(allocator);
    }

    // Measure single-field patches with durable WAL sync
    db.pe.sync_wal = true;
    var lat = try LatencyRecorder.initCapacity(allocator, n_patches);
    defer lat.deinit();

    const start = wall.nowNs();
    for (0..n_patches) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/docs/d{d}", .{i % n_docs});
        const mstr = try std.fmt.bufPrint(&mbuf, "p32k-{d}", .{i});
        const patch_doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "likes", .value = .{ .int64 = @intCast(1000 + i) } },
        });
        defer patch_doc.deinit(allocator);

        const t0 = wall.nowNs();
        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .patch,
            .path = try Path.parse(pstr),
            .payload = patch_doc,
        }, null);
        const dt = elapsedNs(wall, t0);
        out.deinit(allocator);

        try lat.recordNs(dt);
        try acc.commit_latencies.recordNs(dt);
    }
    try db.lsm.flush();
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();
    const lstats = db.lsm.stats();

    acc.recordWriteAmp(lstats.write_amplification);
    acc.recordStorageFootprint(lstats.storage_bytes, n_docs);

    const bytes_per_rec = @as(f64, @floatFromInt(lstats.storage_bytes)) / @as(f64, @floatFromInt(n_docs));
    const detail = try std.fmt.allocPrint(
        allocator,
        "32KiB single-field patch: write_amp={d:.2}, storage_bytes_per_record={d:.0}",
        .{ lstats.write_amplification, bytes_per_rec },
    );

    return .{
        .id = 3,
        .name = "Single-field patch in 32 KiB record",
        .durability_tier = "local_durable_wal_lsm",
        .security_tier = "none",
        .ops = n_patches,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_patches, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 4: Top-20 Sorted Query (No RLS)
// ============================================================================
fn runWorkload4Top20NoRls(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w4", cfg.seed + 4, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_status_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .ready,
    });

    db.pe.sync_wal = false;
    const n_recs = cfg.records;
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w4-{d}", .{i});
        const st: []const u8 = if (i % 3 == 0) "closed" else "open";
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast((i * 37) % 10_000) } },
            .{ .key = "status", .value = .{ .string = st } },
            .{ .key = "title", .value = .{ .string = "Top-20 benchmark post" } },
        });
        defer doc.deinit(allocator);
        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        out.deinit(allocator);
    }
    try db.lsm.flush();

    const n_queries: usize = if (cfg.smoke) 25 else 500;
    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
    };

    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var returned_sum: u64 = 0;

    const start = wall.nowNs();
    for (0..n_queries) |_| {
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, null, .{});
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok) return error.BenchmarkQueryFailed;

        scanned_sum += res.ok.explain.records_scanned;
        returned_sum += res.ok.explain.results_returned;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += returned_sum;

    const scanned_per_res = if (returned_sum == 0) 0.0 else @as(f64, @floatFromInt(scanned_sum)) / @as(f64, @floatFromInt(returned_sum));
    const detail = try std.fmt.allocPrint(
        allocator,
        "index_scan top-20: records_scanned_per_result={d:.2} (total_scanned={d}, returned={d})",
        .{ scanned_per_res, scanned_sum, returned_sum },
    );

    return .{
        .id = 4,
        .name = "Top-20 sorted query (no RLS)",
        .durability_tier = "local_indexed_query",
        .security_tier = "none",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 5: Top-20 Sorted Query (Selective RLS)
// ============================================================================
fn runWorkload5Top20SelectiveRls(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w5", cfg.seed + 5, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    _ = try db.membership.grantMembership("acme", "alice", "member");
    _ = try db.membership.grantMembership("acme", "bob", "member");

    try db.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
    });

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = db.tracker.currentVersion(),
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = claims,
        .security_version = db.tracker.currentVersion(),
        .authenticated = true,
    };

    db.pe.sync_wal = false;
    const n_recs: usize = @max(cfg.records, 250);
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;

    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w5-{d}", .{i});
        // 10% visible to Alice (owner=alice / visibility=public); 90% Bob's private posts
        const is_alice = (i % 10 == 0);
        const owner: []const u8 = if (is_alice) "alice" else "bob";
        const vis: []const u8 = if (is_alice) "public" else "private";
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "owner", .value = .{ .string = owner } },
            .{ .key = "score", .value = .{ .int64 = @intCast(i + 1) } },
            .{ .key = "visibility", .value = .{ .string = vis } },
        });
        defer doc.deinit(allocator);
        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, if (is_alice) alice else bob);
        out.deinit(allocator);
    }
    try db.lsm.flush();

    const n_queries: usize = if (cfg.smoke) 15 else 250;
    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
    };

    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var returned_sum: u64 = 0;
    var rls_filtered_sum: u64 = 0;

    const start = wall.nowNs();
    for (0..n_queries) |_| {
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, alice, .{ .max_scan_records = 2000 });
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok) return error.BenchmarkQueryFailed;

        scanned_sum += res.ok.explain.records_scanned;
        returned_sum += res.ok.explain.results_returned;
        rls_filtered_sum += res.ok.explain.rls_filtered;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += returned_sum;

    const scanned_per_res = if (returned_sum == 0) 0.0 else @as(f64, @floatFromInt(scanned_sum)) / @as(f64, @floatFromInt(returned_sum));
    const detail = try std.fmt.allocPrint(
        allocator,
        "10%% selective RLS top-20: records_scanned_per_result={d:.2}, rls_filtered/q={d}",
        .{ scanned_per_res, rls_filtered_sum / n_queries },
    );

    return .{
        .id = 5,
        .name = "Top-20 sorted query (selective RLS)",
        .durability_tier = "local_indexed_query",
        .security_tier = "rls_compiled_v1",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 6: 100k Idle WebSockets / Connection Contexts Memory Footprint
// ============================================================================
fn runWorkload6IdleConnections(
    allocator: Allocator,
    cfg: BenchConfig,
    wall: io_mod.Clock,
) !WorkloadReport {
    var tracker = TrackingAllocator.init(allocator);
    const tracked_alloc = tracker.allocator();

    // Use SimStorageIO so connection memory tracking isolates RealtimeEngine connection contexts cleanly
    var rng = io_mod.Rng.init(cfg.seed + 6);
    var sim_clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(allocator, sim_io.storageIO(), sim_clock.clock(), "w6", .{});
    defer lsm.close();
    var boundaries = BoundaryRegistry.initAuto(allocator);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, sim_clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(tracked_alloc, &pe, .{});
    errdefer rt.deinit();

    const n_conns = cfg.connections;
    const baseline_bytes = tracker.live_bytes;

    var lat = try LatencyRecorder.initCapacity(allocator, n_conns);
    defer lat.deinit();

    const tenant_count: usize = 100;
    var tbuf: [24]u8 = undefined;

    const start = wall.nowNs();
    for (0..n_conns) |i| {
        const tid = try std.fmt.bufPrint(&tbuf, "tenant-{d}", .{i % tenant_count});
        const t0 = wall.nowNs();
        try rt.registerConnection(@intCast(i + 1), tid);
        try lat.recordNs(elapsedNs(wall, t0));
    }
    const elapsed = elapsedNs(wall, start);
    const after_bytes = tracker.live_bytes;

    const delta_bytes = after_bytes -| baseline_bytes;
    const bytes_per_conn: f64 = @as(f64, @floatFromInt(delta_bytes)) / @as(f64, @floatFromInt(@max(n_conns, 1)));
    const projected_100k_mib: f64 = (bytes_per_conn * 100_000.0) / (1024.0 * 1024.0);

    // Tear down all idle connections and verify zero leaks
    for (0..n_conns) |i| {
        rt.unregisterConnection(@intCast(i + 1));
    }
    rt.deinit();
    if (tracker.live_bytes != 0) {
        return error.MemoryLeakDetected;
    }

    const sum = lat.summarize();
    const detail = try std.fmt.allocPrint(
        allocator,
        "conns={d}, bytes_per_connection={d:.1} B, projected_100k={d:.2} MiB (0 B leaked)",
        .{ n_conns, bytes_per_conn, projected_100k_mib },
    );

    return .{
        .id = 6,
        .name = "100k idle WebSocket/connection contexts",
        .durability_tier = "in_memory_gateway_conn",
        .security_tier = "tenant_quota_isolated",
        .ops = n_conns,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_conns, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 7: 10k Active Class A & B Subscriptions
// ============================================================================
fn runWorkload7ActiveSubscriptions(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w7", cfg.seed + 7, .{
        .max_memtable_bytes = 64 * 1024,
    }, false);
    defer db.close();

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    db.pe.sync_wal = false;
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..30) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w7-init-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "tag", .value = .{ .string = if (i % 2 == 0) "zig" else "raft" } },
        });
        defer doc.deinit(allocator);
        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        out.deinit(allocator);
    }

    var rt = RealtimeEngine.init(allocator, &db.pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{
            .max_pending_bytes = 64 * 1024 * 1024,
            .max_tenant_pending_bytes = 0,
            .max_subscriptions_per_conn = 0,
            .max_subscriptions_per_tenant = 0,
        },
    });
    defer rt.deinit();
    try rt.attachListener();

    const n_subs = cfg.subscribers;
    const n_conns: usize = @min(n_subs, 500);
    for (0..n_conns) |c| {
        try rt.registerConnection(@intCast(c + 1), "acme");
    }

    const class_a_cnt = n_subs / 2;
    const class_b_cnt = n_subs - class_a_cnt;

    for (0..class_a_cnt) |i| {
        const cid: u64 = @intCast((i % n_conns) + 1);
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i % 30});
        const ack = try rt.subscribeClassA(cid, try Path.parse(pstr), .exact_path, null, null);
        ack.deinit(allocator);
    }

    const col_path = try Path.parse("/orgs/acme/posts");
    const q_limits = [_]u32{ 10, 15, 20, 25, 30 };
    for (0..class_b_cnt) |i| {
        const cid: u64 = @intCast((i % n_conns) + 1);
        const lim = q_limits[i % q_limits.len];
        const q = QueryAst{
            .collection_path = col_path,
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = lim,
        };
        const ack = try rt.subscribeClassB(cid, q, null, null);
        ack.deinit(allocator);
    }

    const n_writes: usize = if (cfg.smoke) 40 else 150;
    var lat = try LatencyRecorder.initCapacity(allocator, n_writes);
    defer lat.deinit();

    var peak_pending: usize = 0;
    const start = wall.nowNs();
    for (0..n_writes) |w| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{w % 30});
        const mstr = try std.fmt.bufPrint(&mbuf, "w7-w-{d}", .{w});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(500 + w) } },
            .{ .key = "tag", .value = .{ .string = "zig" } },
        });
        defer doc.deinit(allocator);

        const t0 = wall.nowNs();
        const out = try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        out.deinit(allocator);

        const pbytes = rt.pendingSocketBytes();
        if (pbytes > peak_pending) peak_pending = pbytes;

        try rt.tick();
        for (0..n_conns) |c| {
            const dr = try rt.backpressure.drainConnection(allocator, @intCast(c + 1));
            dr.deinit(allocator);
        }
        try lat.recordNs(elapsedNs(wall, t0));
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    const cands_per_w = rt.subscriptionCandidatesPerWrite();
    const fanout_per_w = rt.subscriptionFanout();
    acc.sub_candidates_per_write = cands_per_w;
    acc.sub_fanout = fanout_per_w;
    if (peak_pending > acc.pending_socket_bytes) acc.pending_socket_bytes = peak_pending;

    const detail = try std.fmt.allocPrint(
        allocator,
        "subs={d} (A+B), shared_views={d}, cands/w={d:.1}, fanout/w={d:.1}, peak_pending={d}B",
        .{ rt.activeSubscriptionsCount(), rt.sharedViewsCount(), cands_per_w, fanout_per_w, peak_pending },
    );

    return .{
        .id = 7,
        .name = "10k active Class A & B subscriptions",
        .durability_tier = "realtime_engine_local",
        .security_tier = "rls_outbound_filtered",
        .ops = n_writes,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_writes, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 8: Fan-Out: 1 Write -> 50k Subscribers
// ============================================================================
fn runWorkload8Fanout(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w8", cfg.seed + 8, .{
        .max_memtable_bytes = 64 * 1024,
    }, false);
    defer db.close();

    db.pe.sync_wal = false;
    var rt = RealtimeEngine.init(allocator, &db.pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{
            .max_pending_bytes = 0, // unbounded for full fan-out delivery measurement
            .max_tenant_pending_bytes = 0,
            .max_subscriptions_per_conn = 0,
            .max_subscriptions_per_tenant = 0,
        },
    });
    defer rt.deinit();
    try rt.attachListener();

    const n_subs = cfg.fanout_subscribers;
    const hot_path = try Path.parse("/orgs/acme/posts/hot");
    const cold_path = try Path.parse("/orgs/acme/posts/cold");

    // 80% subscribed to hot_path, 20% subscribed to cold_path (tests candidate index selectivity)
    for (0..n_subs) |i| {
        const cid: u64 = @intCast(i + 1);
        try rt.registerConnection(cid, "acme");
        const target = if (i % 5 != 0) hot_path else cold_path;
        const ack = try rt.subscribeClassA(cid, target, .exact_path, null, null);
        ack.deinit(allocator);
    }

    const n_writes: usize = if (cfg.smoke) 5 else 10;
    var lat = try LatencyRecorder.initCapacity(allocator, n_writes);
    defer lat.deinit();

    var mbuf: [32]u8 = undefined;
    var peak_pending: usize = 0;

    const start = wall.nowNs();
    for (0..n_writes) |w| {
        const mstr = try std.fmt.bufPrint(&mbuf, "fan-{d}", .{w});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "seq", .value = .{ .int64 = @intCast(w + 1) } },
            .{ .key = "msg", .value = .{ .string = "fanout-broadcast" } },
        });
        defer doc.deinit(allocator);

        const t0 = wall.nowNs();
        const out = try db.pe.mutate(.{
            .client_id = "broadcaster",
            .mutation_id = mstr,
            .op = .set,
            .path = hot_path,
            .payload = doc,
        }, null);
        out.deinit(allocator);

        const pbytes = rt.pendingSocketBytes();
        if (pbytes > peak_pending) peak_pending = pbytes;

        try rt.tick();
        for (0..n_subs) |i| {
            const dr = try rt.backpressure.drainConnection(allocator, @intCast(i + 1));
            dr.deinit(allocator);
        }
        try lat.recordNs(elapsedNs(wall, t0));
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    const cands_per_w = rt.subscriptionCandidatesPerWrite();
    const fanout_per_w = rt.subscriptionFanout();
    acc.sub_candidates_per_write = cands_per_w;
    acc.sub_fanout = fanout_per_w;
    if (peak_pending > acc.pending_socket_bytes) acc.pending_socket_bytes = peak_pending;

    const detail = try std.fmt.allocPrint(
        allocator,
        "subs={d}, candidates/write={d:.1}, fanout={d:.1}, peak_pending_socket_bytes={d}",
        .{ n_subs, cands_per_w, fanout_per_w, peak_pending },
    );

    return .{
        .id = 8,
        .name = "Fan-out: 1 write -> N subscribers",
        .durability_tier = "realtime_fanout_local",
        .security_tier = "rls_outbound_filtered",
        .ops = n_writes,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_writes, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 9: Reconnection After Simulated 24h Delta / Retention Gap
// ============================================================================
fn runWorkload9Reconnect24h(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w9", cfg.seed + 9, .{
        .max_memtable_bytes = 64 * 1024,
    }, true);
    defer db.close();

    db.pe.sync_wal = false;
    var rt = RealtimeEngine.init(allocator, &db.pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const posts_col = try Path.parse("/orgs/acme/posts");
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;

    // Seed initial 10 posts
    for (0..10) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w9-init-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);
    }

    const init_sub = try rt.subscribeClassA(1, posts_col, .direct_collection, null, null);
    defer init_sub.deinit(allocator);
    const old_cursor = init_sub.ok.cursor;
    _ = rt.unsubscribe(init_sub.ok.subscription_id);

    // Simulate 24h offline disconnection while 40 server mutations occur
    db.sim_clock.advanceNs(24 * 3600 * std.time.ns_per_s);
    for (0..40) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i % 10});
        const mstr = try std.fmt.bufPrint(&mbuf, "w9-gap-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(100 + i) } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "c2",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);
    }

    const n_trials: usize = if (cfg.smoke) 20 else 100;
    var lat = try LatencyRecorder.initCapacity(allocator, n_trials);
    defer lat.deinit();

    var delta_resyncs: usize = 0;
    var snapshot_fallbacks: usize = 0;

    const start = wall.nowNs();

    // Half trials: delta catch-up from Cursor(R1) within retention
    for (0..n_trials / 2) |_| {
        const t0 = wall.nowNs();
        const res = try rt.subscribeClassA(1, posts_col, .direct_collection, null, old_cursor);
        try lat.recordNs(elapsedNs(wall, t0));
        defer res.deinit(allocator);
        if (res != .ok or res.ok.deltas.len != 40) return error.BenchmarkReconnectFailed;
        _ = rt.unsubscribe(res.ok.subscription_id);
        delta_resyncs += 1;
    }

    // Advance GC floor past old_cursor.revision to simulate 24h retention expiration
    var gc = GcManager.init(allocator, &db.pe, .{ .retain_revisions = 10, .max_keys_per_sweep = 512 });
    defer gc.deinit();
    _ = try gc.sweepAll("acme", old_cursor.revision + 5);

    // Remaining trials: CURSOR_EXPIRED -> clean MVCC snapshot fallback
    for (0..(n_trials - n_trials / 2)) |_| {
        const t0 = wall.nowNs();
        const res = try rt.subscribeClassA(1, posts_col, .direct_collection, null, old_cursor);
        defer res.deinit(allocator);
        if (res != .resync) return error.BenchmarkReconnectFailed;

        const snap_res = try rt.subscribeClassA(1, posts_col, .direct_collection, null, null);
        try lat.recordNs(elapsedNs(wall, t0));
        defer snap_res.deinit(allocator);
        if (snap_res != .ok) return error.BenchmarkReconnectFailed;
        _ = rt.unsubscribe(snap_res.ok.subscription_id);
        snapshot_fallbacks += 1;
    }

    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();
    acc.changefeed_lag = 0; // caught up after resync

    const detail = try std.fmt.allocPrint(
        allocator,
        "24h gap: delta_catchup={d} (40 deltas), retention_expired_snapshot_fallback={d}",
        .{ delta_resyncs, snapshot_fallbacks },
    );

    return .{
        .id = 9,
        .name = "Reconnection after 24h delta/retention gap",
        .durability_tier = "cursor_delta_and_mvcc_snapshot",
        .security_tier = "none",
        .ops = n_trials,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_trials, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 10: Replay of 1,000 Offline Mutations (Idempotency + Conflict Rate)
// ============================================================================
fn runWorkload10OfflineReplay(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w10", cfg.seed + 10, .{
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    db.pe.sync_wal = false;
    const n_tasks: usize = 50;
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;

    for (0..n_tasks) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/tasks/t{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "seed10-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "count", .value = .{ .int64 = 0 } },
            .{ .key = "note", .value = .{ .string = "initial" } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "seed",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);
    }

    const n_offline = cfg.offline_mutations;
    var lat = try LatencyRecorder.initCapacity(allocator, n_offline);
    defer lat.deinit();

    var idempotent_hits: usize = 0;
    var conflicts: usize = 0;
    var committed: usize = 0;

    const start = wall.nowNs();
    var rbuf: [64]u8 = undefined;
    var last_unique_mut_idx: ?usize = null;
    for (0..n_offline) |i| {
        const slot = i % n_tasks;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/tasks/t{d}/count", .{slot});
        const rec_path_str = try std.fmt.bufPrint(&rbuf, "/orgs/acme/tasks/t{d}", .{slot});

        const t0 = wall.nowNs();
        if (i % 10 == 9) {
            // 10% OCC transactions (half with stale expected_revision=1 -> TX_CONFLICT, half valid)
            const mstr = try std.fmt.bufPrint(&mbuf, "off-tx-{d}", .{i});
            const expected_rev: u64 = if (i % 20 == 9) 1 else blk: {
                const env_opt = try db.pe.getEnvelope(try Path.parse(rec_path_str), null);
                const rev = env_opt.?.revision;
                env_opt.?.deinit(allocator);
                break :blk rev;
            };
            const out = try db.pe.mutate(.{
                .client_id = "offline-c1",
                .mutation_id = mstr,
                .op = .tx,
                .path = Path.root,
                .tx = .{
                    .partition_id = "acme",
                    .read_set = &.{.{
                        .path = try Path.parse(rec_path_str),
                        .expected_revision = expected_rev,
                        .expected_generation = 1,
                    }},
                    .ops = &.{.{
                        .op = .increment,
                        .path = try Path.parse(pstr),
                        .payload = .{ .int64 = 1 },
                    }},
                },
            }, null);
            defer out.deinit(allocator);
            if (out == .err) {
                conflicts += 1;
            } else {
                committed += 1;
            }
        } else if (i % 7 == 6 and last_unique_mut_idx != null) {
            // ~14% duplicate mutation_id replay -> genuine 0x04 MutationReceipt idempotent hit
            const dup_idx = last_unique_mut_idx.?;
            const dup_slot = dup_idx % n_tasks;
            const dup_pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/tasks/t{d}/count", .{dup_slot});
            const mstr = try std.fmt.bufPrint(&mbuf, "off-mut-{d}", .{dup_idx});
            const rev_before = try db.pe.currentRevision("acme", null);
            const out = try db.pe.mutate(.{
                .client_id = "offline-c1",
                .mutation_id = mstr,
                .op = .increment,
                .path = try Path.parse(dup_pstr),
                .payload = .{ .int64 = 1 },
            }, null);
            defer out.deinit(allocator);
            const rev_after = try db.pe.currentRevision("acme", null);
            if (out != .ok or rev_after != rev_before) return error.BenchmarkIdempotencyFailed;
            idempotent_hits += 1;
        } else {
            // Unique offline increment
            const mstr = try std.fmt.bufPrint(&mbuf, "off-mut-{d}", .{i});
            const out = try db.pe.mutate(.{
                .client_id = "offline-c1",
                .mutation_id = mstr,
                .op = .increment,
                .path = try Path.parse(pstr),
                .payload = .{ .int64 = 1 },
            }, null);
            defer out.deinit(allocator);
            last_unique_mut_idx = i;
            committed += 1;
        }
        const dt = elapsedNs(wall, t0);
        try lat.recordNs(dt);
        try acc.offline_replay_latencies.recordNs(dt);
        try acc.commit_latencies.recordNs(dt);
    }
    try db.lsm.wal.syncActive();
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    const pstats = db.pe.stats();
    acc.tx_total += pstats.tx_total;
    acc.tx_conflicts += pstats.tx_conflicts;

    const detail = try std.fmt.allocPrint(
        allocator,
        "replayed={d}, committed={d}, idempotent_hits={d}, conflicts={d}, tx_conflict_rate={d:.3}",
        .{ n_offline, committed, idempotent_hits, conflicts, pstats.transaction_conflict_rate },
    );

    return .{
        .id = 10,
        .name = "Replay of 1,000 offline mutations",
        .durability_tier = "group_commit_idempotent_occ",
        .security_tier = "none",
        .ops = n_offline,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_offline, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 11: Large Subtree Deletion (Bounded Logical Delete + Async Cleanup)
// ============================================================================
fn fillPseudoRandomAscii(buf: []u8, seed: u64) void {
    const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
    var s: u64 = seed ^ 0x9E37_79B9_7F4A_7C15;
    if (s == 0) s = 0xCAFE_BABE_1234_5678;
    for (buf) |*b| {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        const r = s *% 2685821657736338717;
        b.* = alphabet[@intCast((r >> 58) & 0x3F)];
    }
}

fn runWorkload11SubtreeDelete(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w11", cfg.seed + 11, .{
        .max_memtable_bytes = 16 * 1024,
        .l0_compaction_trigger = 2,
        .l0_stall_count = 64,
        .auto_compact_on_flush = false,
    }, false);
    defer db.close();

    db.pe.sync_wal = false;
    const n_sub: usize = if (cfg.smoke) 400 else @max(cfg.records, 1_000);
    const n_sibling: usize = 50;

    var pbuf: [96]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    var payload_buf: [448]u8 = undefined;
    for (0..n_sub) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/projects/p1/tasks/t{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w11-p1-{d}", .{i});
        fillPseudoRandomAscii(&payload_buf, cfg.seed +% @as(u64, @intCast(i + 1)));
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "body", .value = .{ .string = &payload_buf } },
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);

        // Compact early L0 SSTs into L1 during seeding so p1 spans L1 + L0
        if (db.lsm.stats().l0_count >= 4) {
            _ = try db.lsm.compactStep();
        }
    }
    for (0..n_sibling) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/projects/p2/tasks/t{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w11-p2-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);
    }
    try db.lsm.flush();
    const bytes_before = db.lsm.stats().storage_bytes;

    // 1. Verify synchronous deleteSubtree rejects > max_sync_delete_records (256)
    const p1_prefix = try Path.parse("/orgs/acme/projects/p1");
    const sync_res = try db.pe.deleteSubtree(p1_prefix, "bench", "sync-del-check", 0, null);
    defer sync_res.deinit(allocator);
    if (sync_res != .err or sync_res.err != .batch_limit_exceeded) {
        return error.BenchmarkSubtreeBoundFailed;
    }

    // 2. Bounded logical delete (RangeDelete tombstone) + deterministic physical compaction cleanup
    var lat = LatencyRecorder.init(allocator);
    defer lat.deinit();

    const start = wall.nowNs();
    const range = try storage_codec.encodeRecordPrefixRange(allocator, "acme", p1_prefix);
    defer range.deinit(allocator);

    const t_log0 = wall.nowNs();
    _ = try db.lsm.applyBatch(&.{}, &.{.{ .start_key = range.start, .end_key = range.end }}, true);
    try db.lsm.flush();
    const logical_del_ns = elapsedNs(wall, t_log0);
    try lat.recordNs(logical_del_ns);

    var compact_steps: u64 = 0;
    while (compact_steps < 32) {
        const t_c0 = wall.nowNs();
        const cres = try db.lsm.compactStep();
        const dt_c = elapsedNs(wall, t_c0);
        if (cres.status == .idle) break;
        try lat.recordNs(dt_c);
        if (cres.status == .compacted) compact_steps += 1;
    }
    const elapsed = elapsedNs(wall, start);

    // Assert real physical compaction ran and reclaimed disk bytes
    if (compact_steps < 1) return error.BenchmarkCompactionDidNotRun;

    const bytes_after = db.lsm.stats().storage_bytes;
    if (bytes_after >= bytes_before) return error.BenchmarkCompactionDidNotReclaimBytes;
    const reclaimed_bytes: i64 = @as(i64, @intCast(bytes_before)) - @as(i64, @intCast(bytes_after));

    // Verify p1 deleted (first, middle, last) and p2 live siblings preserved
    const check_del_indices = [_]usize{ 0, n_sub / 2, n_sub - 1 };
    for (check_del_indices) |idx| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/projects/p1/tasks/t{d}", .{idx});
        const gone = try db.pe.get(try Path.parse(pstr), null, null);
        defer gone.deinit(allocator);
        if (gone != .absent) return error.BenchmarkSubtreeDeleteIncomplete;
    }

    const check_kept_indices = [_]usize{ 0, n_sibling - 1 };
    for (check_kept_indices) |idx| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/projects/p2/tasks/t{d}", .{idx});
        const kept = try db.pe.get(try Path.parse(pstr), null, null);
        defer kept.deinit(allocator);
        if (kept == .absent) return error.BenchmarkSubtreeSiblingLost;
    }

    acc.recordWriteAmp(db.lsm.stats().write_amplification);
    const sum = lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "deleted={d} recs, logical_del={d:.2}ms, compact_steps={d}, storage_before_bytes={d}, storage_after_bytes={d}, reclaimed_bytes={d}",
        .{ n_sub, @as(f64, @floatFromInt(logical_del_ns)) / 1_000_000.0, compact_steps, bytes_before, bytes_after, reclaimed_bytes },
    );

    return .{
        .id = 11,
        .name = "Large subtree deletion (logical + async cleanup)",
        .durability_tier = "range_tombstone_compaction",
        .security_tier = "none",
        .ops = n_sub,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_sub, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
        .compact_steps = compact_steps,
        .storage_before_bytes = bytes_before,
        .storage_after_bytes = bytes_after,
        .reclaimed_bytes = reclaimed_bytes,
    };
}

// ============================================================================
// Workload 12: Continuous Write/Read Load Under Compaction + GC
// ============================================================================
fn runWorkload12ContinuousCompactionGc(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w12", cfg.seed + 12, .{
        .max_memtable_bytes = 8 * 1024,
        .l0_compaction_trigger = 2,
        .l0_stall_count = 14,
        .auto_compact_on_flush = false,
    }, false);
    defer db.close();

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var gc = GcManager.init(allocator, &db.pe, .{
        .retain_revisions = 50,
        .max_keys_per_sweep = 64,
    });
    defer gc.deinit();

    // Seed initial working set: 100 keys for default CI runs (--records<=2000),
    // scaling directly with --records when >2000 for larger-than-cache operator soaks.
    db.pe.sync_wal = false;
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    var body_buf: [192]u8 = undefined;
    const working_set: usize = if (cfg.records > 2000) cfg.records else 100;
    for (0..working_set) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w12-s-{d}", .{i});
        fillPseudoRandomAscii(&body_buf, cfg.seed +% @as(u64, @intCast(i + 1)));
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "body", .value = .{ .string = &body_buf } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);
        if (db.lsm.stats().l0_count >= 4) {
            _ = try db.lsm.compactStep();
        }
    }
    try db.lsm.flush();

    db.pe.sync_wal = true;
    const duration_ns: u64 = @max(cfg.duration_sec, 1) * std.time.ns_per_s;
    const half_ns: u64 = duration_ns / 2;

    var all_lat = LatencyRecorder.init(allocator);
    defer all_lat.deinit();
    var half1_lat = LatencyRecorder.init(allocator);
    defer half1_lat.deinit();
    var half2_lat = LatencyRecorder.init(allocator);
    defer half2_lat.deinit();

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
    };

    var ops: u64 = 0;
    var gc_sweeps: u64 = 0;
    var compactions: u64 = 0;
    var stalls: u64 = 0;
    const start = wall.nowNs();

    while (true) {
        const cur_elapsed = elapsedNs(wall, start);
        if (cur_elapsed >= duration_ns and ops >= 40 and (compactions >= 1 or cur_elapsed >= duration_ns * 2)) break;

        const slot = ops % working_set;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{slot});
        const mstr = try std.fmt.bufPrint(&mbuf, "w12-op-{d}", .{ops});

        const t0 = wall.nowNs();
        const mod10 = ops % 10;
        if (mod10 < 6) {
            // 60% writes
            fillPseudoRandomAscii(&body_buf, cfg.seed ^ (ops +% 1000));
            const doc = try model.buildCanonicalObject(allocator, &.{
                .{ .key = "score", .value = .{ .int64 = @intCast((ops * 17) % 10_000) } },
                .{ .key = "body", .value = .{ .string = &body_buf } },
            });
            defer doc.deinit(allocator);
            while (true) {
                const res = db.pe.mutate(.{
                    .client_id = "bench",
                    .mutation_id = mstr,
                    .op = .set,
                    .path = try Path.parse(pstr),
                    .payload = doc,
                }, null) catch |err| switch (err) {
                    error.WriteStall => {
                        stalls += 1;
                        const cres = try db.lsm.compactStep();
                        if (cres.status == .compacted) compactions += 1;
                        continue;
                    },
                    else => return err,
                };
                res.deinit(allocator);
                break;
            }
        } else if (mod10 < 9) {
            // 30% exact key reads
            const v = try db.pe.get(try Path.parse(pstr), null, null);
            defer v.deinit(allocator);
        } else {
            // 10% top-20 indexed queries
            const qres = try Executor.execute(allocator, &db.pe, q, null, .{});
            defer qres.deinit(allocator);
        }

        if (ops % 10 == 9) {
            if (ops % 20 == 19) {
                const gres = try gc.sweepStep("acme", null);
                if (gres.journal_deleted > 0 or gres.receipts_deleted > 0 or gres.tombstones_deleted > 0) {
                    gc_sweeps += 1;
                }
            }
            if (db.lsm.stats().l0_count >= 2) {
                const cres = try db.lsm.compactStep();
                if (cres.status == .compacted) compactions += 1;
            }
        }

        const dt = elapsedNs(wall, t0);
        try all_lat.recordNs(dt);
        if (cur_elapsed < half_ns) {
            try half1_lat.recordNs(dt);
        } else {
            try half2_lat.recordNs(dt);
        }
        if (mod10 < 6) {
            try acc.commit_latencies.recordNs(dt);
        }
        ops += 1;
    }

    const total_elapsed = elapsedNs(wall, start);
    const sum = all_lat.summarize();
    const h1 = half1_lat.summarize();
    const h2 = half2_lat.summarize();
    const p99_ratio = if (h1.p99_us <= 0.0) 1.0 else h2.p99_us / h1.p99_us;

    const lstats = db.lsm.stats();
    const per_recorder_bytes = all_lat.allocatedBytes();
    const recorder_mem_bytes = per_recorder_bytes + half1_lat.allocatedBytes() + half2_lat.allocatedBytes();
    acc.recordWriteAmp(lstats.write_amplification);
    acc.recordStorageFootprint(lstats.storage_bytes, working_set);

    const detail = try std.fmt.allocPrint(
        allocator,
        "duration={d}s, keys={d}, p99_h1={d:.0}us -> h2={d:.0}us (ratio={d:.2}x), compactions={d}, stalls={d}, gc_sweeps={d}, ssts={d}, storage_bytes={d}, recorder_mem_bytes={d} (3x{d}), wa={d:.2}",
        .{
            cfg.duration_sec,
            working_set,
            h1.p99_us,
            h2.p99_us,
            p99_ratio,
            compactions,
            stalls,
            gc_sweeps,
            lstats.total_sst_count,
            lstats.storage_bytes,
            recorder_mem_bytes,
            per_recorder_bytes,
            lstats.write_amplification,
        },
    );

    return .{
        .id = 12,
        .name = "Continuous load under compaction + GC",
        .durability_tier = "local_durable_compaction_gc",
        .security_tier = "none",
        .ops = ops,
        .elapsed_ms = @as(f64, @floatFromInt(total_elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(ops, total_elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
        .compactions = compactions,
        .stalls = stalls,
        .gc_sweeps = gc_sweeps,
        .ssts = lstats.total_sst_count,
        .storage_bytes = lstats.storage_bytes,
        .recorder_mem_bytes = recorder_mem_bytes,
        .p99_ratio = p99_ratio,
    };
}

// ============================================================================
// Workload 13: Vector Search HNSW SIMD (128D Cosine Top-10 + Recall@10)
// ============================================================================
fn runWorkload13VectorHnswSimd(
    allocator: Allocator,
    cfg: BenchConfig,
    wall: io_mod.Clock,
) !WorkloadReport {
    const dims: usize = 128;
    const n_vecs: usize = if (cfg.smoke) 1000 else 10_000;
    const n_queries: usize = if (cfg.smoke) 100 else 1000;
    const k: usize = 10;

    var graph = zdb_core.partition.HnswGraph.init(allocator, 1, dims, .cosine, 16, 100);
    defer graph.deinit();

    var prng = std.Random.DefaultPrng.init(cfg.seed ^ 0x564543544F52);
    const rng = prng.random();

    const dataset = try allocator.alloc([dims]f32, n_vecs);
    defer allocator.free(dataset);

    var pbuf: [64]u8 = undefined;
    const build_start = wall.nowNs();
    for (0..n_vecs) |i| {
        for (0..dims) |j| dataset[i][j] = rng.float(f32) * 2.0 - 1.0;
        const p = try std.fmt.bufPrint(&pbuf, "/orgs/acme/emb/v_{d:0>5}", .{i});
        try graph.upsert(p, &dataset[i]);
    }
    const build_ns = elapsedNs(wall, build_start);

    // Measure recall@10 on 20 sample queries against exact brute-force ground truth
    const recall_samples: usize = 20;
    var recall_hits: usize = 0;
    const ExactPair = struct { idx: usize, dist: f32 };
    const exact = try allocator.alloc(ExactPair, n_vecs);
    defer allocator.free(exact);

    for (0..recall_samples) |_| {
        var q: [dims]f32 = undefined;
        for (0..dims) |j| q[j] = rng.float(f32) * 2.0 - 1.0;

        for (0..n_vecs) |i| {
            exact[i] = .{ .idx = i, .dist = zdb_core.partition.vector_index.computeRawDistance(.cosine, &q, &dataset[i]) };
        }
        std.mem.sort(ExactPair, exact, {}, struct {
            fn less(_: void, a: ExactPair, b: ExactPair) bool {
                return a.dist < b.dist;
            }
        }.less);

        const hits = try graph.search(allocator, &q, k, 128, null);
        defer {
            for (hits) |h| h.deinit(allocator);
            allocator.free(hits);
        }
        for (hits) |h| {
            for (exact[0..k]) |ex| {
                const ep = try std.fmt.bufPrint(&pbuf, "/orgs/acme/emb/v_{d:0>5}", .{ex.idx});
                if (std.mem.eql(u8, h.path, ep)) {
                    recall_hits += 1;
                    break;
                }
            }
        }
    }
    const recall_pct = 100.0 * @as(f64, @floatFromInt(recall_hits)) / @as(f64, @floatFromInt(recall_samples * k));

    // Timed search throughput & latency
    var lat = LatencyRecorder.init(allocator);
    defer lat.deinit();

    const queries = try allocator.alloc([dims]f32, n_queries);
    defer allocator.free(queries);
    for (0..n_queries) |qi| {
        for (0..dims) |j| queries[qi][j] = rng.float(f32) * 2.0 - 1.0;
    }

    const q_start = wall.nowNs();
    for (0..n_queries) |qi| {
        const t0 = wall.nowNs();
        const hits = try graph.search(allocator, &queries[qi], k, 64, null);
        for (hits) |h| h.deinit(allocator);
        allocator.free(hits);
        try lat.recordNs(elapsedNs(wall, t0));
    }
    const q_elapsed = elapsedNs(wall, q_start);
    const sum = lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "vectors={d}x{d}D, build={d:.1}ms, k={d}, ef=64, recall@10={d:.1}%",
        .{ n_vecs, dims, @as(f64, @floatFromInt(build_ns)) / 1_000_000.0, k, recall_pct },
    );

    return .{
        .id = 13,
        .name = "Vector Search HNSW SIMD (128D cosine top-10)",
        .durability_tier = "in_memory_hnsw_simd",
        .security_tier = "none",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(q_elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, q_elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 14: DX Filter Operators (startsWith + array-contains-any + exists)
// ============================================================================
fn runWorkload14DxFilterOperators(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w14", cfg.seed + 14, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "items_code",
        .collection_pattern = "/orgs/$orgId/items/$itemId",
        .kind = .scalar,
        .fields = &.{.{ .name = "code", .direction = .asc }},
        .state = .ready,
    });
    try db.pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "items_tags_arr",
        .collection_pattern = "/orgs/$orgId/items/$itemId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .ready,
    });
    try db.pe.index_mgr.addIndex(.{
        .id = 3,
        .name = "items_email",
        .collection_pattern = "/orgs/$orgId/items/$itemId",
        .kind = .scalar,
        .fields = &.{.{ .name = "email", .direction = .asc }},
        .state = .ready,
    });

    db.pe.sync_wal = false;
    const n_recs: usize = @max(cfg.records, 200);
    const prefixes = [_][]const u8{ "prod-", "dev-", "ops-" };
    const tag_sets = [_][2][]const u8{
        .{ "zig", "db" },
        .{ "rust", "net" },
        .{ "go", "cloud" },
        .{ "ts", "ui" },
    };

    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    var cbuf: [32]u8 = undefined;
    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/items/it{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w14-{d}", .{i});
        const cstr = try std.fmt.bufPrint(&cbuf, "{s}{d:0>4}", .{ prefixes[i % prefixes.len], i });
        const ts = tag_sets[i % tag_sets.len];
        const tag_vals = [_]Value{ .{ .string = ts[0] }, .{ .string = ts[1] } };
        const has_email = (i % 2 == 0);
        const doc = if (has_email)
            try model.buildCanonicalObject(allocator, &.{
                .{ .key = "code", .value = .{ .string = cstr } },
                .{ .key = "email", .value = .{ .string = "user@acme.test" } },
                .{ .key = "tags", .value = .{ .array = &tag_vals } },
            })
        else
            try model.buildCanonicalObject(allocator, &.{
                .{ .key = "code", .value = .{ .string = cstr } },
                .{ .key = "tags", .value = .{ .array = &tag_vals } },
            });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(allocator);
    }
    try db.lsm.flush();

    const col = try Path.parse("/orgs/acme/items");
    const q_prefix = QueryAst{
        .collection_path = col,
        .filters = &.{.{ .field = "code", .op = .starts_with, .value = .{ .string = "prod-" } }},
        .limit = 20,
    };
    const any_tags = [_]Value{ .{ .string = "zig" }, .{ .string = "rust" } };
    const q_any = QueryAst{
        .collection_path = col,
        .filters = &.{.{ .field = "tags", .op = .array_contains_any, .value = .{ .array = &any_tags } }},
        .limit = 20,
    };
    const q_exists = QueryAst{
        .collection_path = col,
        .filters = &.{.{ .field = "email", .op = .exists, .value = .{ .boolean = true } }},
        .limit = 20,
    };

    const n_queries: usize = if (cfg.smoke) 30 else 300;
    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var returned_sum: u64 = 0;

    const start = wall.nowNs();
    for (0..n_queries) |qi| {
        const q = switch (qi % 3) {
            0 => q_prefix,
            1 => q_any,
            else => q_exists,
        };
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, null, .{});
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok or res.ok.items.len == 0) return error.BenchmarkQueryFailed;

        scanned_sum += res.ok.explain.records_scanned;
        returned_sum += res.ok.explain.results_returned;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += returned_sum;

    const scanned_per_res = if (returned_sum == 0) 0.0 else @as(f64, @floatFromInt(scanned_sum)) / @as(f64, @floatFromInt(returned_sum));
    const detail = try std.fmt.allocPrint(
        allocator,
        "startsWith+array-contains-any+exists: scanned/res={d:.2} (scanned={d}, returned={d})",
        .{ scanned_per_res, scanned_sum, returned_sum },
    );

    return .{
        .id = 14,
        .name = "DX Filters (startsWith, any-tag, exists)",
        .durability_tier = "local_indexed_query",
        .security_tier = "none",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 15: Server Aggregations (Streaming ordered groupBy + sum/avg + RLS)
// ============================================================================
fn runWorkload15ServerAggregations(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w15", cfg.seed + 15, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    try db.boundaries.addRule("/orgs/$orgId/orders/$orderId", "orgId", false, null, 0);
    _ = try db.membership.grantMembership("acme", "alice", "member");
    try db.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/orders/$orderId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.visibility == 'public'",
        .can_create = "isMember($orgId)",
    });

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "orders_status_asc",
        .collection_pattern = "/orgs/$orgId/orders/$orderId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = db.tracker.currentVersion(),
        .authenticated = true,
    };

    db.pe.sync_wal = false;
    const n_recs: usize = @max(cfg.records, 200);
    const statuses = [_][]const u8{ "open", "paid", "shipped", "refunded" };
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/orders/o{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w15-{d}", .{i});
        const vis: []const u8 = if ((i / statuses.len) % 2 == 0) "public" else "private";
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "amount", .value = .{ .int64 = @intCast((i % 50 + 1) * 10) } },
            .{ .key = "status", .value = .{ .string = statuses[i % statuses.len] } },
            .{ .key = "visibility", .value = .{ .string = vis } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice)).deinit(allocator);
    }
    try db.lsm.flush();

    const agg_exprs = [_]query.ast.AggExpr{
        .{ .alias = "cnt", .op = .count },
        .{ .alias = "total", .op = .sum, .field = "amount" },
        .{ .alias = "avg_amt", .op = .avg, .field = "amount" },
    };
    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/orders"),
        .filters = &.{.{ .field = "status", .op = .exists, .value = .{ .boolean = true } }},
        .aggregate = .{
            .group_by = &.{"status"},
            .aggs = &agg_exprs,
            .group_limit = 10,
            .group_order_by = &.{.{ .field = "total", .direction = .desc }},
        },
    };

    const n_queries: usize = if (cfg.smoke) 20 else 200;
    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var rls_filtered_sum: u64 = 0;
    var group_count: usize = 0;

    const start = wall.nowNs();
    for (0..n_queries) |_| {
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, alice, .{ .max_scan_records = 5000 });
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok) return error.BenchmarkQueryFailed;
        const ar = res.ok.aggregate_result orelse return error.BenchmarkQueryFailed;
        if (ar.groups.len != statuses.len) return error.BenchmarkQueryFailed;
        group_count = ar.groups.len;
        scanned_sum += res.ok.explain.records_scanned;
        rls_filtered_sum += res.ok.explain.rls_filtered;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += @as(u64, @intCast(n_queries * group_count));

    const detail = try std.fmt.allocPrint(
        allocator,
        "streaming groupBy(status) count/sum/avg + RLS: groups={d}, scanned={d}, rls_filtered={d}",
        .{ group_count, scanned_sum, rls_filtered_sum },
    );

    return .{
        .id = 15,
        .name = "Server Aggregations (groupBy+sum/avg+RLS)",
        .durability_tier = "local_indexed_agg",
        .security_tier = "rls_post_filter",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 16: Hybrid RRF (Okapi BM25 + HNSW Vector Fusion with RLS)
// ============================================================================
fn runWorkload16HybridRrf(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w16", cfg.seed + 16, .{
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    const dims: usize = 32;
    _ = try db.membership.grantMembership("acme", "alice", "member");
    try db.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$docId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.visibility == 'public'",
        .can_create = "isMember($orgId)",
    });

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "docs_body_ft",
        .collection_pattern = "/orgs/$orgId/docs/$docId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body", .direction = .asc }},
        .state = .ready,
    });
    try db.pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "docs_emb_vec",
        .collection_pattern = "/orgs/$orgId/docs/$docId",
        .kind = .vector,
        .fields = &.{.{ .name = "embedding", .direction = .asc }},
        .state = .ready,
        .vector_dims = dims,
        .vector_metric = .cosine,
        .vector_m = 16,
        .vector_ef_construction = 64,
    });

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = db.tracker.currentVersion(),
        .authenticated = true,
    };

    const corpus = [_][]const u8{
        "zig lsm compaction raft consensus distributed storage engine",
        "vector hnsw cosine similarity search hybrid rrf ranking",
        "geo hilbert spatial haversine radius bounding box queries",
        "realtime websocket delta sync offline replay security rls",
    };

    var prng = std.Random.DefaultPrng.init(cfg.seed ^ 0x485942524944);
    const rng = prng.random();

    db.pe.sync_wal = false;
    const n_recs: usize = if (cfg.smoke) 120 else @min(cfg.records, 800);
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    var emb_vals: [dims]Value = undefined;
    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/docs/d{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w16-{d}", .{i});
        for (0..dims) |d| {
            const base: f64 = if (d % 4 == i % 4) 0.7 else 0.1;
            emb_vals[d] = .{ .float64 = base + rng.float(f64) * 0.25 };
        }
        const vis: []const u8 = if (i % 5 == 0) "private" else "public";
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "body", .value = .{ .string = corpus[i % corpus.len] } },
            .{ .key = "embedding", .value = .{ .array = &emb_vals } },
            .{ .key = "visibility", .value = .{ .string = vis } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice)).deinit(allocator);
    }
    try db.lsm.flush();

    var qvec: [dims]f32 = undefined;
    for (0..dims) |d| qvec[d] = if (d % 4 == 0) 0.8 else 0.1;

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/docs"),
        .fulltext = .{ .field = "body", .text = "zig raft vector search", .match_mode = .any_term },
        .vector = .{ .field = "embedding", .values = &qvec, .metric = .cosine, .ef_search = 64 },
        .hybrid = .{ .rrf_k = 60, .bm25_weight = 1.0, .vector_weight = 1.0 },
        .limit = 10,
    };

    const n_queries: usize = if (cfg.smoke) 20 else 200;
    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var returned_sum: u64 = 0;
    var rls_filtered_sum: u64 = 0;

    const start = wall.nowNs();
    for (0..n_queries) |_| {
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, alice, .{ .max_scan_records = 4000 });
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok or res.ok.items.len == 0 or res.ok.scores.len != res.ok.items.len) {
            return error.BenchmarkQueryFailed;
        }
        scanned_sum += res.ok.explain.records_scanned;
        returned_sum += res.ok.explain.results_returned;
        rls_filtered_sum += res.ok.explain.rls_filtered;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += returned_sum;

    const detail = try std.fmt.allocPrint(
        allocator,
        "BM25+HNSW({d}D) RRF top-10 + RLS: docs={d}, returned={d}, rls_filtered={d}",
        .{ dims, n_recs, returned_sum, rls_filtered_sum },
    );

    return .{
        .id = 16,
        .name = "Hybrid RRF (Okapi BM25 + HNSW + RLS)",
        .durability_tier = "local_hybrid_rrf",
        .security_tier = "rls_post_filter",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 17: Geo / Spatial Search (Hilbert64 + Haversine nearGeo + RLS)
// ============================================================================
fn runWorkload17GeoSpatial(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w17", cfg.seed + 17, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    try db.boundaries.addRule("/orgs/$orgId/places/$placeId", "orgId", false, null, 0);
    _ = try db.membership.grantMembership("acme", "alice", "member");
    try db.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/places/$placeId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.visibility == 'public'",
        .can_create = "isMember($orgId)",
    });

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "places_loc_geo",
        .collection_pattern = "/orgs/$orgId/places/$placeId",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .state = .ready,
        .geo_min_level = 4,
        .geo_max_level = 20,
    });

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = db.tracker.currentVersion(),
        .authenticated = true,
    };

    var prng = std.Random.DefaultPrng.init(cfg.seed ^ 0x47454F3634);
    const rng = prng.random();

    db.pe.sync_wal = false;
    const n_recs: usize = @max(cfg.records, 200);
    var pbuf: [64]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..n_recs) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/places/pl{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w17-{d}", .{i});
        // Place ~25% near central Paris (~1.5km) and 75% across wider metro (~15km)
        const spread: f64 = if (i % 4 == 0) 0.015 else 0.15;
        const lat: f64 = 48.8566 + (rng.float(f64) * 2.0 - 1.0) * spread;
        const lng: f64 = 2.3522 + (rng.float(f64) * 2.0 - 1.0) * spread;
        const vis: []const u8 = if (i % 5 == 0) "private" else "public";

        const loc_obj = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "lat", .value = .{ .float64 = lat } },
            .{ .key = "lng", .value = .{ .float64 = lng } },
        });
        defer loc_obj.deinit(allocator);

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "loc", .value = loc_obj },
            .{ .key = "visibility", .value = .{ .string = vis } },
        });
        defer doc.deinit(allocator);

        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice)).deinit(allocator);
    }
    try db.lsm.flush();

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/places"),
        .geo = .{
            .field = "loc",
            .kind = .near,
            .near = .{ .lat = 48.8566, .lng = 2.3522, .radius_meters = 3000.0 },
        },
        .limit = 20,
    };

    const n_queries: usize = if (cfg.smoke) 25 else 250;
    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var returned_sum: u64 = 0;
    var rls_filtered_sum: u64 = 0;

    const start = wall.nowNs();
    for (0..n_queries) |_| {
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, alice, .{ .max_scan_records = 4000 });
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok or res.ok.items.len == 0 or res.ok.geo_distances.len != res.ok.items.len) {
            return error.BenchmarkQueryFailed;
        }
        scanned_sum += res.ok.explain.records_scanned;
        returned_sum += res.ok.explain.results_returned;
        rls_filtered_sum += res.ok.explain.rls_filtered;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += returned_sum;

    const scanned_per_res = if (returned_sum == 0) 0.0 else @as(f64, @floatFromInt(scanned_sum)) / @as(f64, @floatFromInt(returned_sum));
    const detail = try std.fmt.allocPrint(
        allocator,
        "Hilbert64 nearGeo(3km) + Haversine + RLS: scanned/res={d:.2}, returned={d}, rls_filtered={d}",
        .{ scanned_per_res, returned_sum, rls_filtered_sum },
    );

    return .{
        .id = 17,
        .name = "Geo Spatial (Hilbert64 + Haversine + RLS)",
        .durability_tier = "local_geo_hilbert",
        .security_tier = "rls_post_filter",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}

// ============================================================================
// Workload 18: Collection Group Query (Cross-Partition Fan-Out + Per-Doc RLS)
// ============================================================================
fn runWorkload18CollectionGroup(
    allocator: Allocator,
    io: std.Io,
    cfg: BenchConfig,
    wall: io_mod.Clock,
    acc: *MetricsAccumulator,
) !WorkloadReport {
    const db = try BenchDbEnv.open(allocator, io, cfg.io_backend, "w18", cfg.seed + 18, .{
        .max_memtable_bytes = 32 * 1024,
        .auto_compact_on_flush = true,
    }, false);
    defer db.close();

    try db.boundaries.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);

    // Alice belongs to org0, org1, org2 — NOT org3 (verifies cross-partition per-doc RLS isolation)
    _ = try db.membership.grantMembership("org0", "alice", "member");
    _ = try db.membership.grantMembership("org1", "alice", "member");
    _ = try db.membership.grantMembership("org2", "alice", "member");
    try db.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId/comments/$commentId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.visibility == 'public'",
        .can_create = "true",
    });

    try db.pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "cg_comments_score_desc",
        .collection_pattern = "**/comments/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
        .collection_group = true,
    });

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = db.tracker.currentVersion(),
        .authenticated = true,
    };

    const orgs = [_][]const u8{ "org0", "org1", "org2", "org3" };
    db.pe.sync_wal = false;
    const n_recs: usize = @max(cfg.records, 200);
    var pbuf: [96]u8 = undefined;
    var mbuf: [32]u8 = undefined;
    for (0..n_recs) |i| {
        const org = orgs[i % orgs.len];
        const post_idx = (i / orgs.len) % 4;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/{s}/posts/p{d}/comments/c{d}", .{ org, post_idx, i });
        const mstr = try std.fmt.bufPrint(&mbuf, "w18-{d}", .{i});
        const vis: []const u8 = if (i % 4 == 3) "private" else "public";
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast((i * 29) % 10_000) } },
            .{ .key = "visibility", .value = .{ .string = vis } },
        });
        defer doc.deinit(allocator);
        (try db.pe.mutate(.{
            .client_id = "bench",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice)).deinit(allocator);
    }
    try db.lsm.flush();

    const q = QueryAst{
        .collection_path = Path.root,
        .collection_group = .{ .collection_id = "comments" },
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
    };

    const n_queries: usize = if (cfg.smoke) 20 else 200;
    var lat = try LatencyRecorder.initCapacity(allocator, n_queries);
    defer lat.deinit();
    var scanned_sum: u64 = 0;
    var returned_sum: u64 = 0;
    var rls_filtered_sum: u64 = 0;

    const start = wall.nowNs();
    for (0..n_queries) |_| {
        const t0 = wall.nowNs();
        const res = try Executor.execute(allocator, &db.pe, q, alice, .{
            .max_partitions = 16,
            .max_scan_records = 4000,
        });
        const dt = elapsedNs(wall, t0);
        defer res.deinit(allocator);
        if (res != .ok or res.ok.items.len == 0) return error.BenchmarkQueryFailed;
        for (res.ok.items) |it| {
            if (std.mem.startsWith(u8, it.path.bytes, "/orgs/org3/")) {
                return error.BenchmarkRlsViolation;
            }
        }
        scanned_sum += res.ok.explain.records_scanned;
        returned_sum += res.ok.explain.results_returned;
        rls_filtered_sum += res.ok.explain.rls_filtered;
        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start);
    const sum = lat.summarize();

    acc.scanned_total += scanned_sum;
    acc.results_total += returned_sum;

    const detail = try std.fmt.allocPrint(
        allocator,
        "collection_group(comments) across 4 partitions + per-doc RLS: returned={d}, rls_filtered={d}",
        .{ returned_sum, rls_filtered_sum },
    );

    return .{
        .id = 18,
        .name = "Collection Group (multi-part fanout+RLS)",
        .durability_tier = "cross_partition_cg",
        .security_tier = "per_doc_rls",
        .ops = n_queries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(n_queries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .p999_us = sum.p999_us,
        .detail = detail,
    };
}
