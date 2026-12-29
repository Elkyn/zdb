const std = @import("std");
const Allocator = std.mem.Allocator;
const stats_mod = @import("stats.zig");
const workloads = @import("workloads.zig");
const e2e_bench = @import("e2e_server_bench.zig");

const BenchConfig = workloads.BenchConfig;
const IoBackend = workloads.IoBackend;
const BenchSummary = stats_mod.BenchSummary;
const E2eConfig = e2e_bench.E2eConfig;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    const cfg = parseArgs(init.minimal.args) catch |err| {
        std.debug.print("zdb-bench argument error: {s}\n", .{@errorName(err)});
        printUsage();
        return err;
    };

    if (cfg.show_help) {
        printUsage();
        return;
    }

    {
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(allocator);

        if (cfg.run_embedded) {
            const summary = try workloads.runAll(allocator, io, cfg.bench);
            defer summary.deinit(allocator);

            try renderHumanReport(&out_buf, allocator, cfg.bench, summary);
            if (cfg.bench.json) {
                try out_buf.appendSlice(allocator, "\n=== JSON SUMMARY ===\n");
                try renderJsonReport(&out_buf, allocator, cfg.bench, summary);
                try out_buf.appendSlice(allocator, "\n=== END JSON SUMMARY ===\n");
            }
        }

        if (cfg.run_e2e) {
            const e2e_summary = try e2e_bench.runE2eSuite(allocator, io, cfg.e2e);
            defer e2e_summary.deinit(allocator);

            try e2e_bench.renderHumanReport(&out_buf, allocator, e2e_summary);
            if (cfg.bench.json) {
                try out_buf.appendSlice(allocator, "\n=== E2E JSON SUMMARY ===\n");
                try e2e_bench.renderJsonReport(&out_buf, allocator, e2e_summary);
                try out_buf.appendSlice(allocator, "\n=== END E2E JSON SUMMARY ===\n");
            }
        }

        var wbuf: [4096]u8 = undefined;
        var w = std.Io.File.stdout().writer(io, &wbuf);
        try w.interface.writeAll(out_buf.items);
        try w.interface.flush();
    }
}

const ParsedCli = struct {
    bench: BenchConfig = .{},
    e2e: E2eConfig = .{},
    run_embedded: bool = true,
    run_e2e: bool = false,
    show_help: bool = false,
};

fn parseArgs(args: std.process.Args) !ParsedCli {
    var out = ParsedCli{};
    var it = args.iterate();
    _ = it.next(); // skip argv[0]

    var smoke_set = false;
    var duration_set = false;
    var conns_set = false;
    var subs_set = false;
    var recs_set = false;
    var e2e_only = false;
    var run_all = false;

    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            out.show_help = true;
            return out;
        } else if (std.mem.eql(u8, arg, "--e2e")) {
            e2e_only = true;
        } else if (std.mem.eql(u8, arg, "--all")) {
            run_all = true;
        } else if (std.mem.startsWith(u8, arg, "--server-url=")) {
            out.e2e.server_url = arg["--server-url=".len..];
        } else if (std.mem.eql(u8, arg, "--server-url")) {
            out.e2e.server_url = it.next() orelse return error.MissingServerUrl;
        } else if (std.mem.startsWith(u8, arg, "--server-bin=")) {
            out.e2e.server_bin = arg["--server-bin=".len..];
        } else if (std.mem.startsWith(u8, arg, "--e2e-clients=")) {
            const c = try std.fmt.parseInt(usize, arg["--e2e-clients=".len..], 10);
            out.e2e.read_clients = c;
            out.e2e.write_clients = c;
        } else if (std.mem.startsWith(u8, arg, "--e2e-subscribers=")) {
            out.e2e.subscribers = try std.fmt.parseInt(usize, arg["--e2e-subscribers=".len..], 10);
        } else if (std.mem.eql(u8, arg, "--smoke")) {
            out.bench.smoke = true;
            out.e2e.smoke = true;
            smoke_set = true;
        } else if (std.mem.eql(u8, arg, "--json")) {
            out.bench.json = true;
            out.e2e.json = true;
        } else if (std.mem.startsWith(u8, arg, "--duration=")) {
            out.bench.duration_sec = try parseDurationSeconds(arg["--duration=".len..]);
            duration_set = true;
        } else if (std.mem.startsWith(u8, arg, "--connections=")) {
            out.bench.connections = try std.fmt.parseInt(usize, arg["--connections=".len..], 10);
            conns_set = true;
        } else if (std.mem.startsWith(u8, arg, "--subscribers=")) {
            const s = try std.fmt.parseInt(usize, arg["--subscribers=".len..], 10);
            out.bench.subscribers = s;
            out.bench.fanout_subscribers = s;
            out.bench.fanout_overridden = true;
            subs_set = true;
        } else if (std.mem.startsWith(u8, arg, "--records=")) {
            const r = try std.fmt.parseInt(usize, arg["--records=".len..], 10);
            out.bench.records = r;
            out.e2e.seed_docs = r;
            recs_set = true;
        } else if (std.mem.startsWith(u8, arg, "--offline-mutations=")) {
            out.bench.offline_mutations = try std.fmt.parseInt(usize, arg["--offline-mutations=".len..], 10);
        } else if (std.mem.startsWith(u8, arg, "--workload=")) {
            const val = arg["--workload=".len..];
            if (std.mem.eql(u8, val, "all")) {
                out.bench.workload_filter = null;
            } else {
                const wid = try std.fmt.parseInt(u8, val, 10);
                if (wid < 1 or wid > 12) return error.InvalidWorkloadId;
                out.bench.workload_filter = wid;
            }
        } else if (std.mem.startsWith(u8, arg, "--io=")) {
            const val = arg["--io=".len..];
            if (std.mem.eql(u8, val, "posix")) {
                out.bench.io_backend = .posix;
            } else if (std.mem.eql(u8, val, "sim")) {
                out.bench.io_backend = .sim;
            } else {
                return error.InvalidIoBackend;
            }
        } else if (std.mem.startsWith(u8, arg, "--seed=")) {
            const s = try std.fmt.parseInt(u64, arg["--seed=".len..], 10);
            out.bench.seed = s;
            out.e2e.seed = s;
        } else {
            return error.UnknownFlag;
        }
    }

    if (run_all) {
        out.run_embedded = true;
        out.run_e2e = true;
    } else if (e2e_only) {
        out.run_embedded = false;
        out.run_e2e = true;
    }

    if (smoke_set) {
        if (!duration_set) out.bench.duration_sec = 1;
        if (!conns_set) out.bench.connections = 1_000;
        if (!subs_set) {
            out.bench.subscribers = 500;
            out.bench.fanout_subscribers = 1_000;
        }
        if (!recs_set) out.bench.records = 200;
    }

    return out;
}

fn parseDurationSeconds(raw: []const u8) !u64 {
    if (raw.len == 0) return error.InvalidDuration;
    const last = raw[raw.len - 1];
    if (last == 's' or last == 'S') {
        return std.fmt.parseInt(u64, raw[0 .. raw.len - 1], 10);
    } else if (last == 'm' or last == 'M') {
        const mins = try std.fmt.parseInt(u64, raw[0 .. raw.len - 1], 10);
        return mins * 60;
    } else if (last == 'h' or last == 'H') {
        const hrs = try std.fmt.parseInt(u64, raw[0 .. raw.len - 1], 10);
        return hrs * 3600;
    }
    return std.fmt.parseInt(u64, raw, 10);
}

fn printUsage() void {
    std.debug.print(
        \\Usage: zdb-bench [options]
        \\  --smoke                    Fast deterministic CI mode running all 12 workloads
        \\  --e2e                      Run real live-server TCP+WebSocket E2E benchmark suite
        \\  --all                      Run both embedded 12-workload suite and live-server E2E suite
        \\  --server-url=<ws://...>    Connect E2E suite to an existing live zdb-server (else auto-spawns)
        \\  --server-bin=<path>        Server binary path for E2E auto-spawn (default: ./zig-out/bin/zdb-server)
        \\  --e2e-clients=<N>          Concurrent WS client count for E2E point-get & write benchmarks
        \\  --e2e-subscribers=<N>      Active WS subscriber count for E2E realtime fan-out benchmark
        \\  --json                     Emit structured JSON summary block alongside human table
        \\  --duration=<N|Ns|Nm|Nh>    Continuous load duration for workload 12 (default: 5s, smoke: 1s)
        \\  --connections=<N>          Idle connection count for workload 6 (default: 100000, smoke: 1000)
        \\  --subscribers=<N>          Active subscriber count for workloads 7 & 8 (default: 10000/50000, smoke: 500/1000)
        \\  --records=<N>              Base record count for read/query workloads (default: 2000, smoke: 200)
        \\  --offline-mutations=<N>    Offline replay count for workload 10 (default: 1000)
        \\  --workload=<all|1..12>     Run all workloads or a single workload ID
        \\  --io=<posix|sim>           StorageIO backend (default: posix)
        \\  --seed=<u64>               Deterministic PRNG seed
        \\
    , .{});
}

fn renderHumanReport(buf: *std.ArrayList(u8), allocator: Allocator, cfg: BenchConfig, s: BenchSummary) !void {
    try buf.print(
        allocator,
        "====================================================================================================================\n" ++
            "ZDB Benchmark Suite | mode={s} | io={s} | duration={d}s | conns={d} | subs={d} | recs={d} | total={d:.1} ms\n" ++
            "====================================================================================================================\n",
        .{
            if (s.smoke) "smoke" else "full",
            s.io_mode,
            cfg.duration_sec,
            cfg.connections,
            cfg.subscribers,
            cfg.records,
            s.total_elapsed_ms,
        },
    );

    try buf.print(
        allocator,
        "{s:<3} | {s:<45} | {s:<26} | {s:>7} | {s:>10} | {s:>9} | {s:>9} | {s:>9} | {s:>9}\n",
        .{ "ID", "Workload", "Durability/Security Tier", "Ops", "Ops/sec", "p50 (us)", "p95 (us)", "p99 (us)", "p99.9(us)" },
    );
    try buf.appendSlice(allocator, "----+-----------------------------------------------+----------------------------+---------+------------+-----------+-----------+-----------+----------\n");

    for (s.reports) |r| {
        try buf.print(
            allocator,
            "{d:>3} | {s:<45} | {s:<26} | {d:>7} | {d:>10.1} | {d:>9.2} | {d:>9.2} | {d:>9.2} | {d:>9.2}\n",
            .{ r.id, r.name, r.durability_tier, r.ops, r.ops_per_sec, r.p50_us, r.p95_us, r.p99_us, r.p999_us },
        );
    }

    try buf.appendSlice(allocator, "\nWorkload Details:\n");
    for (s.reports) |r| {
        try buf.print(allocator, "  [{d:>2}] ({s}/{s}): {s}\n", .{ r.id, r.durability_tier, r.security_tier, r.detail });
    }

    if (s.index_sweep.len > 0) {
        try buf.appendSlice(allocator, "\nWorkload 2 Index Sweep (0, 5, 20, 30 Explicit Indexes):\n");
        try buf.print(
            allocator,
            "  {s:<8} | {s:>7} | {s:>10} | {s:>9} | {s:>9} | {s:>9} | {s:>9} | {s:>10} | {s:>10}\n",
            .{ "Indexes", "Ops", "Ops/sec", "p50 (us)", "p95 (us)", "p99 (us)", "p99.9(us)", "WriteAmp", "IdxEnt/Wr" },
        );
        for (s.index_sweep) |sp| {
            try buf.print(
                allocator,
                "  {d:<8} | {d:>7} | {d:>10.1} | {d:>9.2} | {d:>9.2} | {d:>9.2} | {d:>9.2} | {d:>10.3} | {d:>10.2}\n",
                .{ sp.index_count, sp.ops, sp.ops_per_sec, sp.p50_us, sp.p95_us, sp.p99_us, sp.p999_us, sp.write_amplification, sp.index_entries_per_write },
            );
        }
    }

    const m = s.metrics;
    try buf.print(
        allocator,
        "\nMandatory Observability Metrics (SPEC §4.2):\n" ++
            "  commit_latency_p50              : {d} us\n" ++
            "  commit_latency_p95              : {d} us\n" ++
            "  commit_latency_p99              : {d} us\n" ++
            "  commit_latency_p999             : {d} us\n" ++
            "  write_amplification             : {d:.4}\n" ++
            "  index_entries_per_write         : {d:.4}\n" ++
            "  records_scanned_per_result      : {d:.4}\n" ++
            "  subscription_candidates_per_write: {d:.4}\n" ++
            "  subscription_fanout             : {d:.4}\n" ++
            "  changefeed_lag                  : {d}\n" ++
            "  pending_socket_bytes            : {d}\n" ++
            "  offline_replay_latency          : {d} us\n" ++
            "  transaction_conflict_rate       : {d:.6}\n" ++
            "  cache_hit_ratio                 : {d:.4}\n" ++
            "  storage_bytes_per_record        : {d:.2}\n",
        .{
            m.commit_latency_p50,
            m.commit_latency_p95,
            m.commit_latency_p99,
            m.commit_latency_p999,
            m.write_amplification,
            m.index_entries_per_write,
            m.records_scanned_per_result,
            m.subscription_candidates_per_write,
            m.subscription_fanout,
            m.changefeed_lag,
            m.pending_socket_bytes,
            m.offline_replay_latency,
            m.transaction_conflict_rate,
            m.cache_hit_ratio,
            m.storage_bytes_per_record,
        },
    );
}

fn appendJsonEscaped(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) !void {
    try buf.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            else => try buf.append(allocator, c),
        }
    }
    try buf.append(allocator, '"');
}

fn renderJsonReport(buf: *std.ArrayList(u8), allocator: Allocator, cfg: BenchConfig, s: BenchSummary) !void {
    const m = s.metrics;
    try buf.print(
        allocator,
        "{{\n  \"mode\": \"{s}\",\n  \"io_backend\": \"{s}\",\n  \"total_elapsed_ms\": {d:.3},\n  \"config\": {{\"duration_sec\": {d}, \"connections\": {d}, \"subscribers\": {d}, \"fanout_subscribers\": {d}, \"records\": {d}, \"offline_mutations\": {d}}},\n  \"workloads\": [\n",
        .{
            if (s.smoke) "smoke" else "full",
            s.io_mode,
            s.total_elapsed_ms,
            cfg.duration_sec,
            cfg.connections,
            cfg.subscribers,
            cfg.fanout_subscribers,
            cfg.records,
            cfg.offline_mutations,
        },
    );

    for (s.reports, 0..) |r, idx| {
        if (idx > 0) try buf.appendSlice(allocator, ",\n");
        try buf.print(
            allocator,
            "    {{\"id\": {d}, \"name\": ",
            .{r.id},
        );
        try appendJsonEscaped(buf, allocator, r.name);
        try buf.appendSlice(allocator, ", \"durability_tier\": ");
        try appendJsonEscaped(buf, allocator, r.durability_tier);
        try buf.appendSlice(allocator, ", \"security_tier\": ");
        try appendJsonEscaped(buf, allocator, r.security_tier);
        try buf.print(
            allocator,
            ", \"ops\": {d}, \"elapsed_ms\": {d:.3}, \"ops_per_sec\": {d:.2}, \"p50_us\": {d:.3}, \"p95_us\": {d:.3}, \"p99_us\": {d:.3}, \"p999_us\": {d:.3}, \"detail\": ",
            .{ r.ops, r.elapsed_ms, r.ops_per_sec, r.p50_us, r.p95_us, r.p99_us, r.p999_us },
        );
        try appendJsonEscaped(buf, allocator, r.detail);
        if (r.compact_steps) |v| try buf.print(allocator, ", \"compact_steps\": {d}", .{v});
        if (r.storage_before_bytes) |v| try buf.print(allocator, ", \"storage_before_bytes\": {d}", .{v});
        if (r.storage_after_bytes) |v| try buf.print(allocator, ", \"storage_after_bytes\": {d}", .{v});
        if (r.reclaimed_bytes) |v| try buf.print(allocator, ", \"reclaimed_bytes\": {d}", .{v});
        if (r.compactions) |v| try buf.print(allocator, ", \"compactions\": {d}", .{v});
        if (r.stalls) |v| try buf.print(allocator, ", \"stalls\": {d}", .{v});
        if (r.gc_sweeps) |v| try buf.print(allocator, ", \"gc_sweeps\": {d}", .{v});
        if (r.ssts) |v| try buf.print(allocator, ", \"ssts\": {d}", .{v});
        if (r.storage_bytes) |v| try buf.print(allocator, ", \"storage_bytes\": {d}", .{v});
        if (r.recorder_mem_bytes) |v| try buf.print(allocator, ", \"recorder_mem_bytes\": {d}", .{v});
        if (r.p99_ratio) |v| try buf.print(allocator, ", \"p99_ratio\": {d:.4}", .{v});
        try buf.append(allocator, '}');
    }

    try buf.appendSlice(allocator, "\n  ],\n  \"index_sweep\": [\n");
    for (s.index_sweep, 0..) |sp, idx| {
        if (idx > 0) try buf.appendSlice(allocator, ",\n");
        try buf.print(
            allocator,
            "    {{\"index_count\": {d}, \"ops\": {d}, \"ops_per_sec\": {d:.2}, \"p50_us\": {d:.3}, \"p95_us\": {d:.3}, \"p99_us\": {d:.3}, \"p999_us\": {d:.3}, \"write_amplification\": {d:.4}, \"index_entries_per_write\": {d:.4}}}",
            .{ sp.index_count, sp.ops, sp.ops_per_sec, sp.p50_us, sp.p95_us, sp.p99_us, sp.p999_us, sp.write_amplification, sp.index_entries_per_write },
        );
    }

    try buf.print(
        allocator,
        "\n  ],\n  \"observability_metrics\": {{\n" ++
            "    \"commit_latency_p50\": {d},\n" ++
            "    \"commit_latency_p95\": {d},\n" ++
            "    \"commit_latency_p99\": {d},\n" ++
            "    \"commit_latency_p999\": {d},\n" ++
            "    \"write_amplification\": {d:.4},\n" ++
            "    \"index_entries_per_write\": {d:.4},\n" ++
            "    \"records_scanned_per_result\": {d:.4},\n" ++
            "    \"subscription_candidates_per_write\": {d:.4},\n" ++
            "    \"subscription_fanout\": {d:.4},\n" ++
            "    \"changefeed_lag\": {d},\n" ++
            "    \"pending_socket_bytes\": {d},\n" ++
            "    \"offline_replay_latency\": {d},\n" ++
            "    \"transaction_conflict_rate\": {d:.6},\n" ++
            "    \"cache_hit_ratio\": {d:.4},\n" ++
            "    \"storage_bytes_per_record\": {d:.4}\n" ++
            "  }}\n}}",
        .{
            m.commit_latency_p50,
            m.commit_latency_p95,
            m.commit_latency_p99,
            m.commit_latency_p999,
            m.write_amplification,
            m.index_entries_per_write,
            m.records_scanned_per_result,
            m.subscription_candidates_per_write,
            m.subscription_fanout,
            m.changefeed_lag,
            m.pending_socket_bytes,
            m.offline_replay_latency,
            m.transaction_conflict_rate,
            m.cache_hit_ratio,
            m.storage_bytes_per_record,
        },
    );
}
