const std = @import("std");

const TestSuiteSpec = struct {
    name: []const u8,
    path: []const u8,
    needs_server: bool,
};

const integration_suites = [_]TestSuiteSpec{
    .{ .name = "zdb-model-codec-tests", .path = "tests/model_codec_test.zig", .needs_server = false },
    .{ .name = "zdb-storage-wal-tests", .path = "tests/storage_wal_test.zig", .needs_server = true },
    .{ .name = "zdb-engine-query-tests", .path = "tests/engine_query_test.zig", .needs_server = false },
    .{ .name = "zdb-security-auth-rls-tests", .path = "tests/security_auth_rls_test.zig", .needs_server = true },
    .{ .name = "zdb-realtime-tests", .path = "tests/realtime_test.zig", .needs_server = true },
    .{ .name = "zdb-index-gc-fulltext-tests", .path = "tests/index_gc_fulltext_test.zig", .needs_server = true },
    .{ .name = "zdb-raft-tests", .path = "tests/raft_test.zig", .needs_server = true },
    .{ .name = "zdb-multiraft-tests", .path = "tests/multiraft_test.zig", .needs_server = false },
    .{ .name = "zdb-server-http-ws-tests", .path = "tests/server_http_ws_test.zig", .needs_server = true },
    .{ .name = "zdb-gateway-cluster-tests", .path = "tests/gateway_cluster_test.zig", .needs_server = true },
    .{ .name = "zdb-archive-pitr-tests", .path = "tests/archive_pitr_test.zig", .needs_server = true },
    .{ .name = "zdb-server-e2e-tests", .path = "tests/server_e2e_test.zig", .needs_server = true },
    .{ .name = "zdb-cluster-single-raft-tests", .path = "tests/harness/cluster_single_raft.zig", .needs_server = true },
    .{ .name = "zdb-cluster-multi-raft-tests", .path = "tests/harness/cluster_multi_raft.zig", .needs_server = true },
    .{ .name = "zdb-security-fuzz-tests", .path = "tests/security_fuzz_test.zig", .needs_server = true },
};

const SuiteId = enum(usize) {
    model_codec = 0,
    storage_wal = 1,
    engine_query = 2,
    security_auth_rls = 3,
    realtime = 4,
    index_gc_fulltext = 5,
    raft = 6,
    multiraft = 7,
    server_http_ws = 8,
    gateway_cluster = 9,
    archive_pitr = 10,
    server_e2e = 11,
    cluster_single_raft = 12,
    cluster_multi_raft = 13,
    security_fuzz = 14,
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Core library module: 100% pure Zig, zero external dependencies.
    const core_mod = b.addModule("core", .{
        .root_source_file = b.path("core/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // --- Unit Tests (Core, Server, C-ABI) ---
    const core_tests = b.addTest(.{
        .name = "zdb-core-tests",
        .root_module = core_mod,
    });
    const run_core_tests = b.addRunArtifact(core_tests);

    const core_security_tests = b.addTest(.{
        .name = "zdb-core-security-tests",
        .root_module = core_mod,
        .filters = &.{ "security.", "partition.receipts." },
    });
    const run_core_security_tests = b.addRunArtifact(core_security_tests);

    const server_test_mod = b.createModule(.{
        .root_source_file = b.path("server/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "core", .module = core_mod }},
    });
    const server_tests = b.addTest(.{
        .name = "zdb-server-tests",
        .root_module = server_test_mod,
    });
    const run_server_tests = b.addRunArtifact(server_tests);

    const c_abi_tests = b.addTest(.{
        .name = "zdb-c-abi-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("ffi/c_abi.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_c_abi_tests = b.addRunArtifact(c_abi_tests);

    const bench_stats_tests = b.addTest(.{
        .name = "bench-stats-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/stats.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_bench_stats_tests = b.addRunArtifact(bench_stats_tests);

    // --- Feature-Based Integration & Acceptance Test Suites ---
    const core_only_imports = [_]std.Build.Module.Import{
        .{ .name = "core", .module = core_mod },
    };
    const server_imports = [_]std.Build.Module.Import{
        .{ .name = "core", .module = core_mod },
        .{ .name = "server", .module = server_test_mod },
    };

    var suite_runs: [integration_suites.len]*std.Build.Step.Run = undefined;
    for (integration_suites, 0..) |spec, idx| {
        const test_exe = b.addTest(.{
            .name = spec.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(spec.path),
                .target = target,
                .optimize = optimize,
                .imports = if (spec.needs_server) &server_imports else &core_only_imports,
            }),
        });
        suite_runs[idx] = b.addRunArtifact(test_exe);
    }

    // --- Semantic Test Steps ---
    const test_core_step = b.step("test-core", "Run canonical model, codec, IO, conformance, and core unit tests");
    test_core_step.dependOn(&run_core_tests.step);
    test_core_step.dependOn(&suite_runs[@backingInt(SuiteId.model_codec)].step);

    const test_storage_step = b.step("test-storage", "Run core, server, storage/WAL, engine/query, and security/RLS tests");
    test_storage_step.dependOn(&run_core_tests.step);
    test_storage_step.dependOn(&run_server_tests.step);
    test_storage_step.dependOn(&suite_runs[@backingInt(SuiteId.storage_wal)].step);
    test_storage_step.dependOn(&suite_runs[@backingInt(SuiteId.engine_query)].step);
    test_storage_step.dependOn(&suite_runs[@backingInt(SuiteId.security_auth_rls)].step);

    const test_security_step = b.step("test-security", "Run core security/receipts, server unit, authentication, RLS, HTTP/WS, gateway/cluster, archive/PITR, and C-ABI security tests");
    test_security_step.dependOn(&run_core_security_tests.step);
    test_security_step.dependOn(&run_server_tests.step);
    test_security_step.dependOn(&suite_runs[@backingInt(SuiteId.security_auth_rls)].step);
    test_security_step.dependOn(&suite_runs[@backingInt(SuiteId.gateway_cluster)].step);
    test_security_step.dependOn(&suite_runs[@backingInt(SuiteId.server_http_ws)].step);
    test_security_step.dependOn(&suite_runs[@backingInt(SuiteId.archive_pitr)].step);
    test_security_step.dependOn(&suite_runs[@backingInt(SuiteId.security_fuzz)].step);
    test_security_step.dependOn(&run_c_abi_tests.step);

    const test_realtime_step = b.step("test-realtime", "Run realtime Class A/B/C, revocation, and backpressure tests");
    test_realtime_step.dependOn(&suite_runs[@backingInt(SuiteId.realtime)].step);

    const test_ops_step = b.step("test-ops", "Run online indexing, GC, fulltext, backup, and PITR archive tests");
    test_ops_step.dependOn(&suite_runs[@backingInt(SuiteId.index_gc_fulltext)].step);
    test_ops_step.dependOn(&suite_runs[@backingInt(SuiteId.archive_pitr)].step);

    const test_raft_step = b.step("test-raft", "Run Single-Group Raft consensus and cluster harness tests");
    test_raft_step.dependOn(&suite_runs[@backingInt(SuiteId.raft)].step);
    test_raft_step.dependOn(&suite_runs[@backingInt(SuiteId.cluster_single_raft)].step);

    const test_multiraft_step = b.step("test-multiraft", "Run Multi-Raft routing, migration, scatter-gather, and cluster harness tests");
    test_multiraft_step.dependOn(&suite_runs[@backingInt(SuiteId.multiraft)].step);
    test_multiraft_step.dependOn(&suite_runs[@backingInt(SuiteId.cluster_multi_raft)].step);

    const test_server_step = b.step("test-server", "Run HTTP/WS server, gateway/cluster, and end-to-end server tests");
    test_server_step.dependOn(&suite_runs[@backingInt(SuiteId.server_http_ws)].step);
    test_server_step.dependOn(&suite_runs[@backingInt(SuiteId.gateway_cluster)].step);
    test_server_step.dependOn(&suite_runs[@backingInt(SuiteId.server_e2e)].step);

    // Default `zig build test` runs all unit, integration, and FFI suites.
    const test_all = b.step("test", "Run full ZDB unit, integration, and FFI test suite");
    test_all.dependOn(&run_core_tests.step);
    test_all.dependOn(&run_c_abi_tests.step);
    test_all.dependOn(&run_server_tests.step);
    test_all.dependOn(&run_bench_stats_tests.step);
    for (suite_runs) |run_step| {
        test_all.dependOn(&run_step.step);
    }

    // --- Server Binary ---
    const server_exe = b.addExecutable(.{
        .name = "zdb-server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("server/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const install_server = b.addInstallArtifact(server_exe, .{});
    const server_step = b.step("server", "Build ZDB server binary");
    server_step.dependOn(&install_server.step);

    // --- C-ABI Static & Shared Libraries (`libzdb`) ---
    const c_abi_static = b.addLibrary(.{
        .linkage = .static,
        .name = "zdb",
        .root_module = b.createModule(.{
            .root_source_file = b.path("ffi/c_abi.zig"),
            .target = target,
            .optimize = optimize,
            .pic = true,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const c_abi_shared = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "zdb",
        .root_module = b.createModule(.{
            .root_source_file = b.path("ffi/c_abi.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const install_c_static = b.addInstallArtifact(c_abi_static, .{});
    const install_c_shared = b.addInstallArtifact(c_abi_shared, .{});
    const c_abi_step = b.step("c-abi", "Build static and shared C-ABI libzdb libraries");
    c_abi_step.dependOn(&install_c_static.step);
    c_abi_step.dependOn(&install_c_shared.step);

    // --- Node-API Addon (`zdb_napi.node`) ---
    const napi_lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "zdb_napi",
        .root_module = b.createModule(.{
            .root_source_file = b.path("ffi/napi.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    napi_lib.linker_allow_shlib_undefined = true;
    const install_napi = b.addInstallArtifact(napi_lib, .{
        .dest_dir = .{ .override = .lib },
        .dest_sub_path = "zdb_napi.node",
    });
    const napi_step = b.step("napi", "Build Node-API zdb_napi.node shared addon");
    napi_step.dependOn(&install_napi.step);

    // --- WebAssembly Target (`wasm32-freestanding`) ---
    const wasm_target = b.resolveTargetQuery(.{
        .cpu_arch = .wasm32,
        .os_tag = .freestanding,
    });
    const wasm_optimize: std.builtin.Optimize = if (optimize == .debug) .small else optimize;
    const wasm_core_mod = b.createModule(.{
        .root_source_file = b.path("core/root.zig"),
        .target = wasm_target,
        .optimize = wasm_optimize,
    });
    const wasm_exe = b.addExecutable(.{
        .name = "zdb_wasm",
        .root_module = b.createModule(.{
            .root_source_file = b.path("ffi/wasm32.zig"),
            .target = wasm_target,
            .optimize = wasm_optimize,
            .imports = &.{.{ .name = "core", .module = wasm_core_mod }},
        }),
    });
    wasm_exe.entry = .disabled;
    wasm_exe.rdynamic = true;
    const install_wasm = b.addInstallArtifact(wasm_exe, .{});
    const wasm_step = b.step("wasm", "Build wasm32-freestanding zdb_wasm.wasm binary");
    wasm_step.dependOn(&install_wasm.step);

    // --- Benchmark Runner (`bench`) ---
    const bench_exe = b.addExecutable(.{
        .name = "zdb-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const install_bench = b.addInstallArtifact(bench_exe, .{});
    const run_bench = b.addRunArtifact(bench_exe);
    run_bench.step.dependOn(&install_bench.step);
    run_bench.addPassthruArgs();
    const bench_build_step = b.step("bench-build", "Build ZDB benchmark binary without running it");
    bench_build_step.dependOn(&install_bench.step);
    const bench_step = b.step("bench", "Build and run ZDB benchmark suite");
    bench_step.dependOn(&run_bench.step);

    // Default install installs server + c-abi
    b.getInstallStep().dependOn(&install_server.step);
    b.getInstallStep().dependOn(&install_c_static.step);
}
