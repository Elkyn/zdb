const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Core library module: 100% pure Zig, zero external dependencies.
    const core_mod = b.addModule("core", .{
        .root_source_file = b.path("core/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // --- Jalon 0 Tests (Model, Codecs, I/O, Reference Engine, Conformance, 1,024-seed DST) ---
    const core_tests = b.addTest(.{
        .name = "zdb-core-tests",
        .root_module = core_mod,
    });
    const run_core_tests = b.addRunArtifact(core_tests);

    // --- Black-box Acceptance Tests (`tests/jalon*.zig`) ---
    const jalon0_blackbox_tests = b.addTest(.{
        .name = "zdb-jalon0-blackbox-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon0_blackbox_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon0_blackbox_tests = b.addRunArtifact(jalon0_blackbox_tests);

    const jalon1_storage_sec_tests = b.addTest(.{
        .name = "zdb-jalon1-storage-security-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon1_storage_security_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon1_storage_sec_tests = b.addRunArtifact(jalon1_storage_sec_tests);

    const jalon1_engine_tests = b.addTest(.{
        .name = "zdb-jalon1-engine-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon1_engine_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon1_engine_tests = b.addRunArtifact(jalon1_engine_tests);

    const jalon2_blackbox_tests = b.addTest(.{
        .name = "zdb-jalon2-realtime-wasm-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon2_realtime_wasm_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon2_blackbox_tests = b.addRunArtifact(jalon2_blackbox_tests);

    const jalon3_blackbox_tests = b.addTest(.{
        .name = "zdb-jalon3-ops-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon3_ops_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon3_blackbox_tests = b.addRunArtifact(jalon3_blackbox_tests);

    const jalon4_blackbox_tests = b.addTest(.{
        .name = "zdb-jalon4-raft-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon4_raft_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon4_blackbox_tests = b.addRunArtifact(jalon4_blackbox_tests);

    const jalon5_blackbox_tests = b.addTest(.{
        .name = "zdb-jalon5-multi-raft-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/jalon5_multi_raft_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_jalon5_blackbox_tests = b.addRunArtifact(jalon5_blackbox_tests);

    const test_jalon0 = b.step("test-jalon0", "Run Jalon 0 canonical model, codec, IO, conformance, and DST tests");
    test_jalon0.dependOn(&run_core_tests.step);
    test_jalon0.dependOn(&run_jalon0_blackbox_tests.step);

    // Pre-wired Jalon 1..5 test steps ready for M1-M5 extensions.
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

    const cluster_single_raft_tests = b.addTest(.{
        .name = "zdb-cluster-single-raft-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("server/cluster_single_raft.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_cluster_single_raft_tests = b.addRunArtifact(cluster_single_raft_tests);

    const cluster_multi_raft_tests = b.addTest(.{
        .name = "zdb-cluster-multi-raft-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("server/cluster_multi_raft.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_cluster_multi_raft_tests = b.addRunArtifact(cluster_multi_raft_tests);

    const test_jalon1 = b.step("test-jalon1", "Run Jalon 1 storage, partition, query, RLS, realtime Class A, and server tests");
    test_jalon1.dependOn(&run_core_tests.step);
    test_jalon1.dependOn(&run_server_tests.step);
    test_jalon1.dependOn(&run_jalon1_storage_sec_tests.step);
    test_jalon1.dependOn(&run_jalon1_engine_tests.step);

    const test_jalon2 = b.step("test-jalon2", "Run Jalon 2 realtime Class B/C, revocation, backpressure, and DST tests");
    test_jalon2.dependOn(&run_core_tests.step);
    test_jalon2.dependOn(&run_jalon2_blackbox_tests.step);

    const test_jalon3 = b.step("test-jalon3", "Run Jalon 3 online indexing, GC, fulltext, archive, and Gateway/Core tests");
    test_jalon3.dependOn(&run_core_tests.step);
    test_jalon3.dependOn(&run_server_tests.step);
    test_jalon3.dependOn(&run_jalon3_blackbox_tests.step);

    const test_jalon4 = b.step("test-jalon4", "Run Jalon 4 Single-Group Raft DST and cluster tests");
    test_jalon4.dependOn(&run_core_tests.step);
    test_jalon4.dependOn(&run_cluster_single_raft_tests.step);
    test_jalon4.dependOn(&run_jalon4_blackbox_tests.step);

    const test_jalon5 = b.step("test-jalon5", "Run Jalon 5 Multi-Raft routing, migration, scatter-gather, and global index tests");
    test_jalon5.dependOn(&run_core_tests.step);
    test_jalon5.dependOn(&run_cluster_multi_raft_tests.step);
    test_jalon5.dependOn(&run_jalon5_blackbox_tests.step);

    // Clean subsystem test step aliases
    const test_core_step = b.step("test-core", "Run canonical model, codec, IO, conformance, and DST tests");
    test_core_step.dependOn(test_jalon0);

    const test_storage_step = b.step("test-storage", "Run storage, partition, query, RLS, realtime Class A, and server tests");
    test_storage_step.dependOn(test_jalon1);

    const test_realtime_step = b.step("test-realtime", "Run realtime Class B/C, revocation, backpressure, and DST tests");
    test_realtime_step.dependOn(test_jalon2);

    const test_ops_step = b.step("test-ops", "Run online indexing, GC, fulltext, archive, and Gateway/Core tests");
    test_ops_step.dependOn(test_jalon3);

    const test_raft_step = b.step("test-raft", "Run Single-Group Raft DST and cluster tests");
    test_raft_step.dependOn(test_jalon4);

    const test_multiraft_step = b.step("test-multiraft", "Run Multi-Raft routing, migration, scatter-gather, and global index tests");
    test_multiraft_step.dependOn(test_jalon5);

    const challenger_core_tests = b.addTest(.{
        .name = "zdb-challenger-core-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/challenger_core_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_challenger_core_tests = b.addRunArtifact(challenger_core_tests);

    const challenger_dist_tests = b.addTest(.{
        .name = "zdb-challenger-dist-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/challenger_dist_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core", .module = core_mod },
                .{ .name = "server", .module = server_test_mod },
            },
        }),
    });
    const run_challenger_dist_tests = b.addRunArtifact(challenger_dist_tests);

    const audit_remediation_tests = b.addTest(.{
        .name = "zdb-audit-remediation-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/audit_remediation_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core", .module = core_mod },
                .{ .name = "server", .module = server_test_mod },
            },
        }),
    });
    const run_audit_remediation_tests = b.addRunArtifact(audit_remediation_tests);

    const wave1_core_tests = b.addTest(.{
        .name = "zdb-wave1-core-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/wave1_core_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "core", .module = core_mod }},
        }),
    });
    const run_wave1_core_tests = b.addRunArtifact(wave1_core_tests);

    const wave2_server_tests = b.addTest(.{
        .name = "zdb-wave2-server-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/wave2_server_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core", .module = core_mod },
                .{ .name = "server", .module = server_test_mod },
            },
        }),
    });
    const run_wave2_server_tests = b.addRunArtifact(wave2_server_tests);

    const wave3_scale_tests = b.addTest(.{
        .name = "zdb-wave3-scale-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/wave3_scale_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core", .module = core_mod },
                .{ .name = "server", .module = server_test_mod },
            },
        }),
    });
    const run_wave3_scale_tests = b.addRunArtifact(wave3_scale_tests);

    const wave4_hardening_tests = b.addTest(.{
        .name = "zdb-wave4-hardening-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/wave4_hardening_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core", .module = core_mod },
                .{ .name = "server", .module = server_test_mod },
            },
        }),
    });
    const run_wave4_hardening_tests = b.addRunArtifact(wave4_hardening_tests);

    const wave5_production_tests = b.addTest(.{
        .name = "zdb-wave5-production-tests",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/wave5_production_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "core", .module = core_mod },
                .{ .name = "server", .module = server_test_mod },
            },
        }),
    });
    const run_wave5_production_tests = b.addRunArtifact(wave5_production_tests);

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

    // Default `zig build test` runs Jalon 0+ tests.
    const test_all = b.step("test", "Run ZDB test suite");
    test_all.dependOn(&run_core_tests.step);
    test_all.dependOn(&run_c_abi_tests.step);
    test_all.dependOn(&run_server_tests.step);
    test_all.dependOn(&run_cluster_single_raft_tests.step);
    test_all.dependOn(&run_cluster_multi_raft_tests.step);
    test_all.dependOn(&run_jalon0_blackbox_tests.step);
    test_all.dependOn(&run_jalon1_storage_sec_tests.step);
    test_all.dependOn(&run_jalon1_engine_tests.step);
    test_all.dependOn(&run_jalon2_blackbox_tests.step);
    test_all.dependOn(&run_jalon3_blackbox_tests.step);
    test_all.dependOn(&run_jalon4_blackbox_tests.step);
    test_all.dependOn(&run_jalon5_blackbox_tests.step);
    test_all.dependOn(&run_challenger_core_tests.step);
    test_all.dependOn(&run_challenger_dist_tests.step);
    test_all.dependOn(&run_audit_remediation_tests.step);
    test_all.dependOn(&run_wave1_core_tests.step);
    test_all.dependOn(&run_wave2_server_tests.step);
    test_all.dependOn(&run_wave3_scale_tests.step);
    test_all.dependOn(&run_wave4_hardening_tests.step);
    test_all.dependOn(&run_wave5_production_tests.step);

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
