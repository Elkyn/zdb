const std = @import("std");
const testing = std.testing;
const zdb_core = @import("core");
const zdb_server = @import("server");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;
const consensus = zdb_core.consensus;

const wire = codec.wire_codec;
const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const Executor = query.Executor;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const AuthContext = security.AuthContext;
const RaftNode = consensus.RaftNode;
const RaftSnapshot = consensus.RaftSnapshot;
const raft_snapshot = consensus.raft_snapshot;
const raft_transport = consensus.raft_transport;

const cluster_crypto = zdb_server.cluster_crypto;
const core_rpc = zdb_server.core_rpc;
const http_ws = zdb_server.http_ws;
const gateway_main = zdb_server.gateway_main;
const archive = zdb_server.archive;
const ServerConfig = zdb_server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

// =============================================================================
// WAVE 1 — SECURITY, REMOTE CRASHES & DATA LEAKS
// =============================================================================

test "Wave 1 (P0-F): non-loopback cluster listeners reject empty or short cluster_secret" {
    // Non-loopback without secret -> rejected
    try testing.expectError(
        error.InsecureClusterSecret,
        cluster_crypto.validateClusterSecretForAddress("0.0.0.0:9090", ""),
    );
    try testing.expectError(
        error.InsecureClusterSecret,
        cluster_crypto.validateClusterSecretForAddress(":9100", "too-short-secret"),
    );
    try testing.expectError(
        error.InsecureClusterSecret,
        cluster_crypto.validateClusterSecretForAddress("10.0.0.12:9090", "31-bytes-is-still-under-minimum"),
    );

    // Non-loopback with >= 32 bytes -> allowed
    try cluster_crypto.validateClusterSecretForAddress("0.0.0.0:9090", "0123456789abcdef0123456789abcdef");

    // Loopback -> allowed even without secret for local dev/tests
    try cluster_crypto.validateClusterSecretForAddress("127.0.0.1:9090", "");
    try cluster_crypto.validateClusterSecretForAddress("localhost:9090", "");
    try cluster_crypto.validateClusterSecretForAddress("[::1]:9090", "");

    // CoreRpcServer.bind enforces the check at bind time
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/rpc_sec", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=0.0.0.0:0",
        "--data-dir",
        data_path,
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    try testing.expectError(error.InsecureClusterSecret, core_rpc.CoreRpcServer.bind(rt));
}

test "Wave 1 (P0-H): wire_codec.decodeValue and Value.validate bound recursion depth" {
    // Craft a 100-level nested array (5 bytes per level + null leaf)
    const depth: usize = 100;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    for (0..depth) |_| {
        try buf.append(testing.allocator, @backingInt(model.ValueTag.array));
        try wire.writeU32Le(&buf, testing.allocator, 1);
    }
    try buf.append(testing.allocator, @backingInt(model.ValueTag.null));

    var pos: usize = 0;
    try testing.expectError(
        error.InvalidEncoding,
        wire.decodeValue(buf.items, &pos, testing.allocator),
    );

    // Depth 64 is still accepted cleanly
    buf.clearRetainingCapacity();
    for (0..60) |_| {
        try buf.append(testing.allocator, @backingInt(model.ValueTag.array));
        try wire.writeU32Le(&buf, testing.allocator, 1);
    }
    try buf.append(testing.allocator, @backingInt(model.ValueTag.int64));
    try wire.writeU64Le(&buf, testing.allocator, 7);

    pos = 0;
    const ok_val = try wire.decodeValue(buf.items, &pos, testing.allocator);
    defer ok_val.deinit(testing.allocator);
    try ok_val.validate();
}

test "Wave 1 (P0-H): /admin/query & /admin/boundaries reject u32 overflow cleanly without panic" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/overflow_srv", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    const q_res = try rt.handleAdminSecurity(
        testing.allocator,
        null,
        @backingInt(http_ws.AdminSecurityAction.json_query),
        "{\"collection\":\"/orgs/acme/posts\",\"limit\":5000000000}",
    );
    defer testing.allocator.free(q_res.body);
    try testing.expectEqual(@as(u16, 400), q_res.status_code);

    const b_res = try rt.handleAdminSecurity(
        testing.allocator,
        null,
        @backingInt(http_ws.AdminSecurityAction.register_boundary),
        "{\"pattern\":\"/x/$id\",\"partition_source\":\"id\",\"bucket_count\":5000000000}",
    );
    defer testing.allocator.free(b_res.body);
    try testing.expectEqual(@as(u16, 400), b_res.status_code);
}

test "Wave 1 (P0-H): linear patch merge handles large objects and field deletions accurately" {
    var rng = io_mod.Rng.init(11);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "patch_db", .{});
    defer lsm.close();
    var bounds = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer bounds.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &bounds, &schemas, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    // Build a 120-field doc
    var fields = try testing.allocator.alloc(Field, 120);
    defer {
        for (fields) |f| testing.allocator.free(f.key);
        testing.allocator.free(fields);
    }
    for (0..120) |i| {
        fields[i] = .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .{ .int64 = @intCast(i) },
        };
    }
    const init_doc = try model.buildCanonicalObject(testing.allocator, fields);
    defer init_doc.deinit(testing.allocator);

    const set_out = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-init",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/big1"),
        .payload = init_doc,
    }, null);
    defer set_out.deinit(testing.allocator);
    try testing.expect(set_out == .ok);

    // Patch 60 existing fields (update), 20 deletions (.absent), 20 new fields
    var pfields: std.ArrayList(Field) = .empty;
    defer {
        for (pfields.items) |f| testing.allocator.free(f.key);
        pfields.deinit(testing.allocator);
    }
    for (0..60) |i| {
        try pfields.append(testing.allocator, .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .{ .int64 = @intCast(i + 1000) },
        });
    }
    for (60..80) |i| {
        try pfields.append(testing.allocator, .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .absent,
        });
    }
    for (200..220) |i| {
        try pfields.append(testing.allocator, .{
            .key = try std.fmt.allocPrint(testing.allocator, "k_{d:0>3}", .{i}),
            .value = .{ .int64 = @intCast(i) },
        });
    }

    const patch_out = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-patch",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/big1"),
        .payload = .{ .object = pfields.items },
    }, null);
    defer patch_out.deinit(testing.allocator);
    try testing.expect(patch_out == .ok);

    const got = try pe.get(try Path.parse("/orgs/acme/posts/big1"), null, null);
    defer got.deinit(testing.allocator);
    try got.validate();
    try testing.expectEqual(@as(usize, 120), got.object.len);
    try testing.expectEqual(@as(i64, 1005), got.getField("k_005").int64);
    try testing.expectEqual(Value.absent, got.getField("k_065"));
    try testing.expectEqual(@as(i64, 90), got.getField("k_090").int64);
    try testing.expectEqual(@as(i64, 210), got.getField("k_210").int64);
}

test "Wave 1 (P0-I & P1-12): index queries never leak cross-collection docs under auto-boundary and COUNT streams" {
    var rng = io_mod.Rng.init(22);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "idx_leak_db", .{});
    defer lsm.close();
    var bounds = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer bounds.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &bounds, &schemas, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    // Register ready scalar index on `/projects/$pid/cards/$cid` (auto-boundary shares partition "projects")
    try pe.index_mgr.addIndex(.{
        .id = 10,
        .name = "cards_status",
        .collection_pattern = "/projects/$pid/cards/$cid",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });

    const doc_open = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
    });
    defer doc_open.deinit(testing.allocator);

    const r1 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse("/projects/p1/cards/c1"), .payload = doc_open }, null);
    defer r1.deinit(testing.allocator);
    try testing.expect(r1 == .ok);
    const r2 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m2", .op = .set, .path = try Path.parse("/projects/p2/cards/c2"), .payload = doc_open }, null);
    defer r2.deinit(testing.allocator);
    try testing.expect(r2 == .ok);

    // Query /projects/p1/cards where status == "open" MUST NOT return /projects/p2/cards/c2
    const q = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/projects/p1/cards"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
    }, null, .{});
    defer q.deinit(testing.allocator);
    try testing.expect(q == .ok);
    try testing.expectEqual(@as(usize, 1), q.ok.items.len);
    try testing.expectEqualStrings("/projects/p1/cards/c1", q.ok.items[0].path.bytes);

    // Streaming count_only query
    const qc = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/projects/p1/cards"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .count_only = true,
    }, null, .{});
    defer qc.deinit(testing.allocator);
    try testing.expect(qc == .ok);
    try testing.expectEqual(@as(usize, 0), qc.ok.items.len);
    try testing.expectEqual(@as(usize, 1), qc.ok.count);
}

test "Wave 1 (P1): RLS ordering comparisons reject cross-type values (null <= 100 is false)" {
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/orders/$id",
        .can_create = "newRecord.amount <= 100",
    });

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const auth = AuthContext{ .uid = "u1", .claims = claims, .security_version = 1, .authenticated = true };
    const p = try Path.parse("/orgs/acme/orders/o1");

    const ok_int = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "amount", .value = .{ .int64 = 50 } }});
    defer ok_int.deinit(testing.allocator);
    try testing.expect(rls.canCreate(p, auth, ok_int, ms.lookup()));

    const ok_flt = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "amount", .value = .{ .float64 = 99.5 } }});
    defer ok_flt.deinit(testing.allocator);
    try testing.expect(rls.canCreate(p, auth, ok_flt, ms.lookup()));

    const bad_null = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "amount", .value = .null }});
    defer bad_null.deinit(testing.allocator);
    try testing.expect(!rls.canCreate(p, auth, bad_null, ms.lookup()));

    const bad_bool = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "amount", .value = .{ .boolean = false } }});
    defer bad_bool.deinit(testing.allocator);
    try testing.expect(!rls.canCreate(p, auth, bad_bool, ms.lookup()));

    const bad_str = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "amount", .value = .{ .string = "10" } }});
    defer bad_str.deinit(testing.allocator);
    try testing.expect(!rls.canCreate(p, auth, bad_str, ms.lookup()));
}

test "Wave 1 (P1 & P0-J): Studio HTML has no dynamic inline onclick XSS & Gateway CoreSubKey isolates endpoints" {
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "onclick=\"selectDocByPath") == null);
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "onclick=\"pickCollection") == null);
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "data-doc-path=") != null);

    // Gateway multi-Core subscription keys for same sub_id=1 on distinct Cores never collide
    const k1 = gateway_main.CoreSubKey{
        .endpoint_hash = gateway_main.hashCoreEndpoint("127.0.0.1:9090"),
        .sub_id = 1,
    };
    const k2 = gateway_main.CoreSubKey{
        .endpoint_hash = gateway_main.hashCoreEndpoint("127.0.0.1:9091"),
        .sub_id = 1,
    };
    try testing.expect(k1.endpoint_hash != k2.endpoint_hash);
}

// =============================================================================
// WAVE 2 — STORAGE DURABILITY, BACKUP/RESTORE & WAL RECOVERY
// =============================================================================

test "Wave 2 (P0-G): Backup includes .log WALs and post-restore synced writes survive reopen when wal_min_segment > 1" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const src_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/bak_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_path);
    const arch_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/bak_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_path);
    const dst_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/bak_dst", .{&tmp.sub_path});
    defer testing.allocator.free(dst_path);

    try std.Io.Dir.cwd().createDirPath(testing.io, src_path);
    var src_dir = try std.Io.Dir.cwd().openDir(testing.io, src_path, .{ .iterate = true });
    defer src_dir.close(testing.io);

    var src_io = io_mod.PosixStorageIO.init(testing.allocator, testing.io, src_dir);
    defer src_io.deinit();
    var clock = io_mod.RealClock.init(testing.io);

    // Small WAL/memtable to rotate segments and advance manifest.wal_min_segment > 1
    const small_cfg = storage.LsmConfig{
        .max_memtable_bytes = 256,
        .wal_segment_bytes = 256,
    };

    {
        var lsm = try LsmEngine.open(testing.allocator, src_io.storageIO(), clock.clock(), ".", small_cfg);
        defer lsm.close();

        for (0..12) |i| {
            const k = try std.fmt.allocPrint(testing.allocator, "\x01p1\x00\x00/k/{d:0>3}\x00\x00", .{i});
            defer testing.allocator.free(k);
            const v = "payload-value-to-trigger-wal-rotation-and-flush-segments";
            _ = try lsm.applyBatch(&.{.{ .key = k, .value = v }}, &.{}, true);
        }
        try testing.expect(lsm.manifest.wal_min_segment > 1);

        var obj = try archive.ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_path, "test-bak");
        defer obj.deinit();
        const bsum = try archive.BackupManager.backupToStore(testing.allocator, &lsm, &obj, "snap-wal-min");
        defer bsum.deinit(testing.allocator);
        try testing.expect(bsum.wal_count >= 1);
    }

    // Restore into fresh directory
    {
        var obj = try archive.ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_path, "test-bak");
        defer obj.deinit();
        const rsum = try archive.BackupManager.restoreFromStore(testing.allocator, testing.io, &obj, "snap-wal-min", dst_path);
        defer rsum.deinit(testing.allocator);
        try testing.expect(rsum.wal_count >= 1);
    }

    // Open restored DB, write a NEW synced key, close WITHOUT flushing memtable, and REOPEN
    var dst_dir = try std.Io.Dir.cwd().openDir(testing.io, dst_path, .{ .iterate = true });
    defer dst_dir.close(testing.io);
    var dst_io = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dst_dir);
    defer dst_io.deinit();

    {
        var lsm = try LsmEngine.open(testing.allocator, dst_io.storageIO(), clock.clock(), ".", .{});
        defer lsm.close();
        try testing.expect(lsm.wal.active_segment_id >= lsm.manifest.wal_min_segment);
        _ = try lsm.applyBatch(&.{.{ .key = "\x01p1\x00\x00/k/post_restore\x00\x00", .value = "MUST-SURVIVE" }}, &.{}, true);
    }

    // Reopen and verify post-restore synced write survived!
    {
        var lsm = try LsmEngine.open(testing.allocator, dst_io.storageIO(), clock.clock(), ".", .{});
        defer lsm.close();
        const got = try lsm.get("\x01p1\x00\x00/k/post_restore\x00\x00", null);
        try testing.expect(got != null);
        defer testing.allocator.free(got.?);
        try testing.expectEqualStrings("MUST-SURVIVE", got.?);
    }
}

test "Wave 2 (P0-M & P1-02): mid-WAL synced CRC corruption returns CorruptWal without truncating commits; syncDir & missing MANIFEST fail-closed" {
    var rng = io_mod.Rng.init(33);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var frame2_offset: u64 = 0;
    {
        var wal = try storage.wal.Wal.open(testing.allocator, sio, "wal_mid/wal", .{ .max_segment_bytes = 64 * 1024 });
        defer wal.close();
        try testing.expect(sim.dir_sync_count >= 1);

        const p1 = try storage.wal.encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        try wal.appendFrame(1, p1, true);
        frame2_offset = wal.active_offset;

        const p2 = try storage.wal.encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2" }}, &.{});
        defer testing.allocator.free(p2);
        try wal.appendFrame(2, p2, true);

        const p3 = try storage.wal.encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "v3" }}, &.{});
        defer testing.allocator.free(p3);
        try wal.appendFrame(3, p3, true);
    }

    // Flip 1 byte in synced frame 2 (mid-segment, before valid frame 3!)
    {
        const h = try sio.open("wal_mid/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, frame2_offset + storage.wal.frame_header_bytes);
        b[0] ^= 0x55;
        try sio.pwriteAll(h, &b, frame2_offset + storage.wal.frame_header_bytes);
        try sio.fsync(h);
    }

    var wal2 = try storage.wal.Wal.open(testing.allocator, sio, "wal_mid/wal", .{ .max_segment_bytes = 64 * 1024 });
    defer wal2.close();
    const orig_size = try sio.fileSize(wal2.active_handle.?);
    var replayed: usize = 0;
    try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &replayed, struct {
        fn onF(c: *usize, _: u64, _: []const u8) !void {
            c.* += 1;
        }
    }.onF));
    // File was NOT silently truncated destroying frame 3!
    try testing.expectEqual(orig_size, try sio.fileSize(wal2.active_handle.?));

    // Missing MANIFEST when sst/*.sst files exist fails closed with CorruptManifest
    try sio.mkdirAll("orphan_db/sst");
    const sh = try sio.open("orphan_db/sst/00000001.sst", .{ .read = true, .write = true, .create = true });
    try sio.pwriteAll(sh, "dummy", 0);
    try sio.fsync(sh);
    sio.close(sh);
    try testing.expectError(error.CorruptManifest, storage.Manifest.loadOrCreate(testing.allocator, sio, "orphan_db"));
}

// =============================================================================
// WAVE 3 — CONSENSUS, MULTI-RAFT ISOLATION, CHUNKED SNAPSHOTS & BACKFILL
// =============================================================================

test "Wave 3 (P0-A & P0-L): Multi-Raft scoped InstallSnapshot never clobbers other groups and commits atomically with HardState" {
    var rng = io_mod.Rng.init(44);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "mr_snap_db", .{});
    defer lsm.close();
    var bounds = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer bounds.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &bounds, &schemas, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    // Find two org IDs that deterministically map to shard 0 and shard 1 under fnv1a64(pid) % 2
    var org_g0: []const u8 = "";
    var org_g1: []const u8 = "";
    const cands = [_][]const u8{ "org0", "org1", "org2", "org3", "org4", "org5", "acme", "beta" };
    for (cands) |c| {
        if (model.fnv1a64(c) % 2 == 0 and org_g0.len == 0) org_g0 = c;
        if (model.fnv1a64(c) % 2 == 1 and org_g1.len == 0) org_g1 = c;
    }
    try testing.expect(org_g0.len > 0 and org_g1.len > 0);

    const p0_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p0", .{org_g0});
    defer testing.allocator.free(p0_str);
    const p1_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p1", .{org_g1});
    defer testing.allocator.free(p1_str);
    const p1_new_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p1_newer", .{org_g1});
    defer testing.allocator.free(p1_new_str);

    const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
    defer doc.deinit(testing.allocator);

    const o0 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m0", .op = .set, .path = try Path.parse(p0_str), .payload = doc }, null);
    defer o0.deinit(testing.allocator);
    const o1 = try pe.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse(p1_str), .payload = doc }, null);
    defer o1.deinit(testing.allocator);

    // Capture scoped snapshot for Group 0 ONLY
    const snap_g0 = try raft_snapshot.captureSnapshotScoped(testing.allocator, &pe, &ms, 10, 2, 0, 2);
    defer snap_g0.deinit(testing.allocator);

    // Advance Group 1 with a NEW committed write AFTER Group 0 snapshot was captured
    const o1_new = try pe.mutate(.{ .client_id = "c", .mutation_id = "m1_new", .op = .set, .path = try Path.parse(p1_new_str), .payload = doc }, null);
    defer o1_new.deinit(testing.allocator);
    try testing.expect(o1_new == .ok);

    // Atomically install Group 0 snapshot + RaftLog compaction in ONE single LSM sequence number
    var g0_log = try consensus.RaftLog.open(testing.allocator, &lsm, "__raft_g0__", true);
    defer g0_log.deinit();
    const seq_before = lsm.next_seq;
    try raft_snapshot.installSnapshotScopedAtomic(
        testing.allocator,
        &pe,
        &rls,
        &ms,
        &tracker,
        &bounds,
        &g0_log,
        &snap_g0,
        true,
        0,
        2,
    );
    // Atomic single WriteBatch committed BOTH data & HardState/applied_index!
    try testing.expectEqual(seq_before + 1, lsm.next_seq);
    try testing.expectEqual(@as(u64, 10), g0_log.snapshotIndex());
    try testing.expectEqual(@as(u64, 10), g0_log.appliedIndex());

    // Group 1's newer committed write MUST STILL BE PRESENT AND UNTOUCHED!
    const got_g1 = try pe.get(try Path.parse(p1_new_str), null, null);
    defer got_g1.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 1), got_g1.getField("v").int64);
}

test "Wave 3 (P1 Pre-vote & P0-K validation & P1-01 chunked InstallSnapshot & P1-04 index backfill)" {
    var rng = io_mod.Rng.init(55);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    const ids = [_]io_mod.NodeId{ 1, 2, 3 };
    const NodeBundle = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: LsmEngine,
        bounds: BoundaryRegistry,
        schemas: SchemaRegistry,
        rls: RlsEngine,
        tracker: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        rng: io_mod.Rng,
        raft: RaftNode,
    };

    var nodes: [3]*NodeBundle = undefined;
    for (0..3) |i| {
        const nb = try testing.allocator.create(NodeBundle);
        nb.rng = io_mod.Rng.init(100 + i);
        nb.sim_io = io_mod.SimStorageIO.init(testing.allocator, &nb.rng, .{});
        nb.lsm = try LsmEngine.open(testing.allocator, nb.sim_io.storageIO(), clock.clock(), "rnode", .{});
        nb.bounds = try BoundaryRegistry.initDefault(testing.allocator, 8);
        nb.schemas = SchemaRegistry.init(testing.allocator);
        nb.rls = RlsEngine.init(testing.allocator);
        nb.tracker = SecurityVersionTracker.init(1);
        nb.ms = MembershipStore.init(testing.allocator, &nb.tracker);
        nb.pe = try PartitionEngine.init(testing.allocator, &nb.lsm, &nb.bounds, &nb.schemas, &nb.rls, nb.ms.lookup(), &nb.tracker, .{}, clock.clock());
        nb.raft = try RaftNode.init(
            testing.allocator,
            ids[i],
            &ids,
            .{
                .group_id = "__raft__",
                .enable_pre_vote = true,
                .snapshot_chunk_bytes = 128, // Force multi-chunk InstallSnapshot!
                .auto_compact_threshold = 0,
            },
            clock.clock(),
            &nb.rng,
            sim_net.networkIO(),
            &nb.pe,
            &nb.rls,
            &nb.ms,
            &nb.tracker,
            null,
        );
        nb.raft.boundaries_mut = &nb.bounds;
        nodes[i] = nb;
    }
    defer {
        for (nodes) |nb| {
            nb.raft.deinit();
            nb.pe.deinit();
            nb.ms.deinit();
            nb.rls.deinit();
            nb.schemas.deinit();
            nb.bounds.deinit();
            nb.lsm.close();
            nb.sim_io.deinit();
            testing.allocator.destroy(nb);
        }
    }

    // Elect a leader
    var leader_idx: ?usize = null;
    for (0..400) |_| {
        clock.advanceMs(10);
        sim_net.networkIO().tick();
        for (nodes, 0..) |nb, idx| {
            try nb.raft.step();
            if (nb.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    try testing.expect(leader_idx != null);
    const lidx = leader_idx.?;
    const follower_idx: usize = (lidx + 1) % 3;

    // 1. Pre-proposal validation rejects invalid add_index (empty fields) BEFORE appending
    try testing.expectError(error.InvalidIndexDef, nodes[lidx].raft.proposeCommand(.{
        .add_index = .{
            .id = 99,
            .name = "bad_idx",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{},
            .state = .ready,
        },
    }));

    // 2. Write existing docs BEFORE creating index, then add_index(.ready) via Raft -> MUST backfill!
    for (0..5) |k| {
        const p = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/hist_{d}", .{k});
        defer testing.allocator.free(p);
        const mid = try std.fmt.allocPrint(testing.allocator, "hist-m-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "published" } },
            .{ .key = "score", .value = .{ .int64 = @intCast(k * 10) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[lidx].raft.proposeMutation(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(p),
            .payload = doc,
        }, null);
    }
    for (0..40) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }

    // Replicate add_index (ready) + register_boundary via Raft
    _ = try nodes[lidx].raft.proposeCommand(.{
        .add_index = .{
            .id = 5,
            .name = "posts_status",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "status", .direction = .asc }},
            .state = .ready,
        },
    });
    _ = try nodes[lidx].raft.proposeCommand(.{
        .register_boundary = .{
            .pattern = "/teams/$teamId/tasks/$taskId",
            .partition_source = "teamId",
            .partition_is_literal = false,
            .bucket_var = null,
            .bucket_count = 0,
        },
    });
    for (0..50) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }

    // Verify historical records were backfilled on BOTH leader AND follower, and boundary replicated!
    for (nodes) |nb| {
        const q = try Executor.execute(testing.allocator, &nb.pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "published" } }},
        }, null, .{});
        defer q.deinit(testing.allocator);
        try testing.expect(q == .ok);
        try testing.expectEqual(@as(usize, 5), q.ok.items.len);
        try testing.expectEqual(query.PlanKind.index_scan, q.ok.explain.plan_kind);

        const rb = try nb.bounds.resolve(testing.allocator, try Path.parse("/teams/alpha/tasks/t1"));
        defer rb.deinit(testing.allocator);
        try testing.expectEqualStrings("alpha", rb.partition_id);
    }

    // 3. Isolate follower_idx across 10 election timeouts -> Pre-vote MUST NOT increment its term!
    try sim_net.isolateNode(ids[follower_idx], &ids, true);
    const term_before_iso = nodes[follower_idx].raft.currentTerm();
    for (0..100) |_| {
        clock.advanceMs(50);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }
    try testing.expectEqual(term_before_iso, nodes[follower_idx].raft.currentTerm());
    try testing.expectEqual(consensus.Role.follower, nodes[follower_idx].raft.role);

    // 4. Write more entries on leader & compact log, then heal follower -> multi-chunk InstallSnapshot (> 128B chunks!)
    for (0..4) |k| {
        const p = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/snap_{d}", .{k});
        defer testing.allocator.free(p);
        const mid = try std.fmt.allocPrint(testing.allocator, "snap-m-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "published" } },
            .{ .key = "body", .value = .{ .string = "chunked-snapshot-payload-data-exceeding-128-bytes-easily" } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[lidx].raft.proposeMutation(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(p),
            .payload = doc,
        }, null);
    }
    for (0..40) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
    }
    try nodes[lidx].raft.compactLog(nodes[lidx].raft.applied_index);

    // Heal partition and drive multi-chunk snapshot catch-up
    sim_net.healAll();
    for (0..200) |_| {
        clock.advanceMs(15);
        sim_net.networkIO().tick();
        for (nodes) |nb| try nb.raft.step();
        if (nodes[follower_idx].raft.snapshots_installed >= 1 and
            nodes[follower_idx].raft.applied_index >= nodes[lidx].raft.applied_index)
        {
            break;
        }
    }
    try testing.expect(nodes[follower_idx].raft.snapshots_installed >= 1);
    try testing.expect(nodes[lidx].raft.snapshots_sent > 1); // Proves multiple chunks were streamed!
    const got_snap_doc = try nodes[follower_idx].pe.get(try Path.parse("/orgs/acme/posts/snap_3"), null, null);
    defer got_snap_doc.deinit(testing.allocator);
    try testing.expectEqualStrings("published", got_snap_doc.getField("status").string);
}

test "Wave 1 (P1): sync_pull redacts before_indexed_fields when caller could not read pre-update private doc" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sync_redact", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    try rt.boundaries.addRule("/orgs/$orgId/docs/$docId", "orgId", false, null, 0);

    // Policy: only readable when `record.public == true`
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$docId",
        .can_get = "record.public == true",
        .can_list = "record.public == true",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = claims, .security_version = 1, .authenticated = true };

    // 1. Alice creates a PRIVATE doc with secret payload
    const priv_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret", .value = .{ .string = "TOP_SECRET_PRIVATE_CONTENT" } },
    });
    defer priv_doc.deinit(testing.allocator);
    const r1 = try rt.partition_engine.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = priv_doc,
    }, alice);
    defer r1.deinit(testing.allocator);
    try testing.expect(r1 == .ok);

    // 2. Alice updates the doc to PUBLIC with scrubbed content
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "PUBLIC_VERSION" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const r2 = try rt.partition_engine.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc,
    }, alice);
    defer r2.deinit(testing.allocator);
    try testing.expect(r2 == .ok);

    // 3. Bob calls SyncPullReq on partition "acme" after_rev=0
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(testing.allocator);
    try wire.writeBytes(&payload, testing.allocator, "acme");
    try wire.writeU64Le(&payload, testing.allocator, 0);
    const req_frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, payload.items);
    defer testing.allocator.free(req_frame);

    const resp_frame = try rt.handleWireFrame(testing.allocator, req_frame, null, bob);
    defer testing.allocator.free(resp_frame);

    // Bob sees the new public version, and MUST NOT see TOP_SECRET_PRIVATE_CONTENT in before_indexed_fields!
    try testing.expect(std.mem.find(u8, resp_frame, "PUBLIC_VERSION") != null);
    try testing.expect(std.mem.find(u8, resp_frame, "TOP_SECRET_PRIVATE_CONTENT") == null);
}

test "Wave 2 (P0-C): applyBatch OOM after WAL append poisons engine and never reuses seq" {
    var rng = io_mod.Rng.init(77);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // Open engine with FailingAllocator that succeeds during setup, then fails inside MemTable.put
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    var lsm = try LsmEngine.open(fa.allocator(), sim.storageIO(), clock.clock(), "oom_db", .{});
    defer lsm.close();

    // Seed 1 batch cleanly
    const seq1 = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
    try testing.expectEqual(@as(u64, 1), seq1);

    // Trigger OOM right after encodeBatchPayload + WAL append (during MemTable.put allocations).
    // Use an 8 KiB value so MemTable's internal ArenaAllocator must request a fresh backing chunk
    // from `fa` inside `active_mem.mem.put(...)`, AFTER `wal.appendFrame` has succeeded.
    const big_val: [8192]u8 = @splat('X');
    var hit_poison = false;
    var delta: usize = 0;
    while (delta < 20) : (delta += 1) {
        fa.fail_index = fa.alloc_index + delta;
        const res = lsm.applyBatch(&.{
            .{ .key = "oom_key_a", .value = &big_val },
            .{ .key = "oom_key_b", .value = &big_val },
        }, &.{}, true);
        if (res) |_| {
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            if (lsm.poisoned) {
                hit_poison = true;
                break;
            }
        }
    }
    fa.fail_index = std.math.maxInt(usize);
    try testing.expect(hit_poison);
    // Sequence number advanced past the durable WAL frame and subsequent writes, reads, scans,
    // flushes, and checkpoints ALL fail-stop with EnginePoisoned (never exposing or flushing a torn batch).
    try testing.expect(lsm.next_seq >= 3);
    try testing.expectError(error.EnginePoisoned, lsm.applyBatch(&.{.{ .key = "k_after", .value = "v" }}, &.{}, true));
    try testing.expectError(error.EnginePoisoned, lsm.get("k1", null));
    try testing.expectError(error.EnginePoisoned, lsm.scan("", "", null, testing.allocator));
    try testing.expectError(error.EnginePoisoned, lsm.flush());
    try testing.expectError(error.EnginePoisoned, lsm.createCheckpoint(testing.allocator));

    // Clean reopen from WAL replays the full atomic batch cleanly without data loss
    var reopened = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "oom_db", .{});
    defer reopened.close();
    const got_a = (try reopened.get("oom_key_a", null)) orelse return error.MissingAfterWalReplay;
    defer testing.allocator.free(got_a);
    const got_b = (try reopened.get("oom_key_b", null)) orelse return error.MissingAfterWalReplay;
    defer testing.allocator.free(got_b);
    try testing.expectEqualSlices(u8, &big_val, got_a);
    try testing.expectEqualSlices(u8, &big_val, got_b);
}

test "Review Fix (P0-M): WAL corruption on unsynced frame before later synced commit fails closed with CorruptWal" {
    var rng = io_mod.Rng.init(99);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // Write 3 frames: frame 1 (sync=false), frame 2 (sync=false), frame 3 (sync=true).
    // Frame 3's fsync makes ALL 3 frames durable on disk!
    {
        var wal = try storage.wal.Wal.open(testing.allocator, sim.storageIO(), "wal_multi", .{});
        defer wal.close();
        try wal.appendFrame(1, "unsynced-frame-one", false);
        try wal.appendFrame(2, "unsynced-frame-two", false);
        try wal.appendFrame(3, "synced-frame-three", true);
    }

    // Corrupt a payload byte inside frame 1 (which itself had sync=false, and frame 2 also had sync=false,
    // while frame 3 at the end WAS synced).
    {
        const seg_path = "wal_multi/wal_00000001.log";
        const h = try sim.storageIO().open(seg_path, .{ .read = true, .write = true });
        defer sim.storageIO().close(h);
        var b: [1]u8 = undefined;
        _ = try sim.storageIO().preadAll(h, &b, storage.wal.wal_header_bytes + storage.wal.frame_header_bytes + 2);
        b[0] ^= 0xFF;
        try sim.storageIO().pwriteAll(h, &b, storage.wal.wal_header_bytes + storage.wal.frame_header_bytes + 2);
        try sim.storageIO().fsync(h);
    }

    // Reopening MUST return CorruptWal rather than silently truncating frames 1, 2, AND durable frame 3!
    var wal2 = try storage.wal.Wal.open(testing.allocator, sim.storageIO(), "wal_multi", .{});
    defer wal2.close();
    const Ctx = struct {
        fn onFrame(_: *@This(), _: u64, _: []const u8) anyerror!void {}
    };
    var ctx = Ctx{};
    try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &ctx, Ctx.onFrame));
}

test "Review Fix (P0-K/D): RaftNode.validateCommand rejects malformed boundary patterns and chunked snapshot tolerates duplicate ACKs" {
    var rng = io_mod.Rng.init(105);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer net.deinit();

    const ids = [_]u32{ 1, 2, 3 };
    const NodeBundle = struct {
        sim: io_mod.SimStorageIO,
        lsm: LsmEngine,
        b: BoundaryRegistry,
        s: SchemaRegistry,
        rls: RlsEngine,
        tr: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        node_rng: io_mod.Rng,
        raft: RaftNode,
    };

    var bundles: [3]NodeBundle = undefined;
    var init_n: usize = 0;
    errdefer {
        for (bundles[0..init_n]) |*nb| {
            nb.raft.deinit();
            nb.pe.deinit();
            nb.ms.deinit();
            nb.rls.deinit();
            nb.s.deinit();
            nb.b.deinit();
            nb.lsm.close();
            nb.sim.deinit();
        }
    }
    for (0..3) |i| {
        const dir = try std.fmt.allocPrint(testing.allocator, "dup_ack_n{d}", .{i + 1});
        defer testing.allocator.free(dir);
        bundles[i].sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        bundles[i].lsm = try LsmEngine.open(testing.allocator, bundles[i].sim.storageIO(), clock.clock(), dir, .{});
        bundles[i].b = try BoundaryRegistry.initDefault(testing.allocator, 8);
        bundles[i].s = SchemaRegistry.init(testing.allocator);
        bundles[i].rls = RlsEngine.init(testing.allocator);
        bundles[i].tr = SecurityVersionTracker.init(1);
        bundles[i].ms = MembershipStore.init(testing.allocator, &bundles[i].tr);
        bundles[i].pe = try PartitionEngine.init(testing.allocator, &bundles[i].lsm, &bundles[i].b, &bundles[i].s, &bundles[i].rls, bundles[i].ms.lookup(), &bundles[i].tr, .{}, clock.clock());
        bundles[i].node_rng = io_mod.Rng.init(200 + i);
        bundles[i].raft = try RaftNode.init(
            testing.allocator,
            ids[i],
            &ids,
            .{
                .group_id = "__raft__",
                .snapshot_chunk_bytes = 1024, // force multi-chunk transfer
                .auto_compact_threshold = 1000,
                .election_timeout_min_ns = 100 * std.time.ns_per_ms,
                .election_timeout_max_ns = 180 * std.time.ns_per_ms,
                .heartbeat_interval_ns = 25 * std.time.ns_per_ms,
            },
            clock.clock(),
            &bundles[i].node_rng,
            net.networkIO(),
            &bundles[i].pe,
            &bundles[i].rls,
            &bundles[i].ms,
            &bundles[i].tr,
            null,
        );
        bundles[i].raft.boundaries_mut = &bundles[i].b;
        init_n += 1;
    }
    defer {
        for (&bundles) |*nb| {
            nb.raft.deinit();
            nb.pe.deinit();
            nb.ms.deinit();
            nb.rls.deinit();
            nb.s.deinit();
            nb.b.deinit();
            nb.lsm.close();
            nb.sim.deinit();
        }
    }

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..80) |_| {
        clock.advanceNs(20 * std.time.ns_per_ms);
        for (&bundles) |*nb| try nb.raft.step();
        for (&bundles, 0..) |*nb, idx| {
            if (nb.raft.role == .leader) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx orelse return error.NoLeaderElected;
    const follower_idx: usize = (li + 1) % 3;

    // 1. Malformed boundary patterns MUST be rejected by validateCommand before entering log
    try testing.expectError(error.InvalidPattern, bundles[li].raft.proposeCommand(.{
        .register_boundary = .{ .pattern = "/a//b", .partition_source = "a", .partition_is_literal = true },
    }));
    try testing.expectError(error.InvalidPattern, bundles[li].raft.proposeCommand(.{
        .register_boundary = .{ .pattern = "/a/$", .partition_source = "a", .partition_is_literal = true },
    }));

    // 2. Partition follower, write ~6 KiB of data on leader, compact log to trigger multi-chunk snapshot
    try net.isolateNode(ids[follower_idx], &ids, true);
    const big_str = try testing.allocator.alloc(u8, 1200);
    defer testing.allocator.free(big_str);
    @memset(big_str, 'Z');

    for (0..5) |k| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/dup_{d}", .{k});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "dup-m-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "blob", .value = .{ .string = big_str } },
        });
        defer doc.deinit(testing.allocator);
        const prop = try bundles[li].raft.proposeMutation(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        try testing.expect(prop == .proposed);
        for (0..15) |_| {
            clock.advanceNs(10 * std.time.ns_per_ms);
            for (&bundles) |*nb| try nb.raft.step();
        }
    }
    try bundles[li].raft.log.compactUpTo(bundles[li].raft.applied_index, bundles[li].raft.log.currentTerm());

    // Heal partition and inject duplicate intermediate chunk ACKs (`done=false, next_offset=1024`)
    net.healAll();
    const target_snap_idx = bundles[li].raft.log.snapshotIndex();
    var injected_dup = false;
    for (0..60) |_| {
        clock.advanceNs(20 * std.time.ns_per_ms);
        for (&bundles) |*nb| try nb.raft.step();
        if (!injected_dup and bundles[li].raft.peer_snap_progress.get(ids[follower_idx]) != null) {
            injected_dup = true;
            // Deliver two duplicate stale intermediate ACKs for offset 1024
            try raft_transport.sendRpc(testing.allocator, net.networkIO(), ids[follower_idx], ids[li], .{
                .install_snapshot_resp = .{
                    .term = bundles[li].raft.currentTerm(),
                    .last_included_index = target_snap_idx,
                    .success = true,
                    .next_offset = 1024,
                    .done = false,
                },
            });
            try raft_transport.sendRpc(testing.allocator, net.networkIO(), ids[follower_idx], ids[li], .{
                .install_snapshot_resp = .{
                    .term = bundles[li].raft.currentTerm(),
                    .last_included_index = target_snap_idx,
                    .success = true,
                    .next_offset = 1024,
                    .done = false,
                },
            });
        }
        if (bundles[follower_idx].raft.snapshots_installed >= 1) break;
    }
    try testing.expect(bundles[follower_idx].raft.snapshots_installed >= 1);
    const got = try bundles[follower_idx].pe.get(try Path.parse("/orgs/acme/posts/dup_4"), null, null);
    defer got.deinit(testing.allocator);
    try testing.expectEqualStrings(big_str, got.getField("blob").string);
}

fn sendAllTcp(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn readUntilHttpEndTcp(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) !usize {
    var tmp: [4096]u8 = undefined;
    while (true) {
        if (std.mem.find(u8, buf.items, "\r\n\r\n")) |idx| return idx + 4;
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try buf.appendSlice(allocator, tmp[0..n]);
    }
}

fn sendMaskedWsBinaryTcp(stream: std.Io.net.Stream, io: std.Io, payload: []const u8) !void {
    var hdr: [14]u8 = undefined;
    var hlen: usize = 0;
    hdr[0] = 0x82; // FIN + binary
    if (payload.len < 126) {
        hdr[1] = 0x80 | @as(u8, @intCast(payload.len));
        hlen = 2;
    } else if (payload.len <= 65535) {
        hdr[1] = 0x80 | 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 0x80 | 127;
        std.mem.writeInt(u64, hdr[2..10], @intCast(payload.len), .big);
        hlen = 10;
    }
    const mask = [4]u8{ 0x11, 0x22, 0x33, 0x44 };
    @memcpy(hdr[hlen .. hlen + 4], &mask);
    hlen += 4;

    const masked = try testing.allocator.alloc(u8, payload.len);
    defer testing.allocator.free(masked);
    for (payload, 0..) |b, i| masked[i] = b ^ mask[i & 3];

    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(hdr[0..hlen]);
    try w.interface.writeAll(masked);
    try w.interface.flush();
}

fn readNextWsPayloadTcp(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var tmp: [4096]u8 = undefined;
    while (true) {
        if (http_ws.parseWsFrame(buf.items)) |parsed| {
            const out = try allocator.dupe(u8, parsed.payload);
            const rem = buf.items.len - parsed.total_len;
            if (rem > 0) std.mem.copyForwards(u8, buf.items[0..rem], buf.items[parsed.total_len..]);
            buf.items.len = rem;
            return out;
        } else |err| switch (err) {
            error.NeedMoreData => {},
            else => return err,
        }
        var fds = [_]std.posix.pollfd{.{ .fd = stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = try std.posix.poll(&fds, 5000);
        if (ready == 0) return error.Timeout;
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try buf.appendSlice(allocator, tmp[0..n]);
    }
}

test "Review Fix (P0-J & Gateway WS Auth): Live 2-Core + 1-Gateway isolates overlapping sub_id=1 and enforces WS auth" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const dir1 = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/gw_core1", .{&tmp.sub_path});
    defer testing.allocator.free(dir1);
    const dir2 = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/gw_core2", .{&tmp.sub_path});
    defer testing.allocator.free(dir2);

    const cluster_secret = "review-e2e-cluster-secret-minimum-32-bytes!";
    const jwt_secret = "review-e2e-jwt-hs256-secret-key-256b";

    // Start Core 1 (standalone)
    var cfg1 = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--cluster-secret",
        cluster_secret,
        "--data-dir",
        dir1,
    }, null);
    defer cfg1.deinit();
    const rt1 = try ServerRuntime.create(testing.allocator, testing.io, cfg1);
    defer rt1.destroy();
    try rt1.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "auth.authenticated == true",
        .can_list = "auth.authenticated == true",
        .can_create = "auth.authenticated == true",
        .can_update = "auth.authenticated == true",
    });
    const core1 = try core_rpc.CoreNode.start(rt1);
    var core1_stopped = false;
    const core1_thread = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core1});
    defer {
        if (!core1_stopped) {
            core1.requestStop();
            core1_thread.join();
            core1.deinit();
        }
    }

    // Start Core 2 (standalone, independent sub_id counter starting at 1!)
    var cfg2 = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--cluster-secret",
        cluster_secret,
        "--data-dir",
        dir2,
    }, null);
    defer cfg2.deinit();
    const rt2 = try ServerRuntime.create(testing.allocator, testing.io, cfg2);
    defer rt2.destroy();
    try rt2.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "auth.authenticated == true",
        .can_list = "auth.authenticated == true",
        .can_create = "auth.authenticated == true",
        .can_update = "auth.authenticated == true",
    });
    const core2 = try core_rpc.CoreNode.start(rt2);
    const core2_thread = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core2});
    defer {
        core2.requestStop();
        core2_thread.join();
        core2.deinit();
    }

    const core_eps = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d},127.0.0.1:{d}", .{ core1.bound_rpc_port, core2.bound_rpc_port });
    defer testing.allocator.free(core_eps);

    // Start Gateway (allow_anonymous_dev = false, JWT required!)
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_eps,
        "--cluster-secret",
        cluster_secret,
        "--jwt-hs256-secret",
        jwt_secret,
    }, null);
    defer gw_cfg.deinit();

    const gw = try gateway_main.GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_thread = try std.Thread.spawn(.{}, gateway_main.GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }

    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);
    const jwt_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(jwt_claims);
    const jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", jwt_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(jwt);

    // Open a single WebSocket client to Gateway
    const ws = try gw_addr.connect(testing.io, .{ .mode = .stream });
    defer ws.close(testing.io);
    try sendAllTcp(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    const hdr_end = try readUntilHttpEndTcp(&rx, testing.allocator, ws, testing.io);
    try testing.expect(std.mem.find(u8, rx.items[0..hdr_end], "101 Switching Protocols") != null);
    const rem0 = rx.items.len - hdr_end;
    if (rem0 > 0) std.mem.copyForwards(u8, rx.items[0..rem0], rx.items[hdr_end..]);
    rx.items.len = rem0;

    // 1. Unauthenticated SubscribeReq over WS MUST be rejected at Gateway edge (fixes WS auth bypass!)
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, "/orgs/alpha/posts");
        try p.append(testing.allocator, 1);
        try p.append(testing.allocator, 0);
        const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 1, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinaryTcp(ws, testing.io, f);
        const resp = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        const err_code = std.mem.readInt(u16, resp[wire.header_size..][0..2], .little);
        try testing.expectEqual(@backingInt(model.ErrorCode.permission_denied), err_code);
    }

    // 2. Authenticate with valid JWT
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, jwt);
        const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, 2, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinaryTcp(ws, testing.io, f);
        const resp = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.auth_resp, hdr.msg_type);
    }

    // 3. Subscribe twice (round-robin hits Core 1 -> core_sub_id=1, then Core 2 -> core_sub_id=1!)
    var gw_sub_1: u64 = 0;
    var gw_sub_2: u64 = 0;
    {
        var p1: std.ArrayList(u8) = .empty;
        defer p1.deinit(testing.allocator);
        try wire.writeBytes(&p1, testing.allocator, "/orgs/alpha/posts");
        try p1.append(testing.allocator, 1);
        try p1.append(testing.allocator, 0);
        const f1 = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 3, p1.items);
        defer testing.allocator.free(f1);
        try sendMaskedWsBinaryTcp(ws, testing.io, f1);
        const r1 = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(r1);
        const h1 = try wire.FrameHeader.decode(r1);
        try testing.expectEqual(wire.MsgType.subscribe_ack, h1.msg_type);
        gw_sub_1 = std.mem.readInt(u64, r1[wire.header_size..][0..8], .little);
    }
    {
        var p2: std.ArrayList(u8) = .empty;
        defer p2.deinit(testing.allocator);
        try wire.writeBytes(&p2, testing.allocator, "/orgs/beta/posts");
        try p2.append(testing.allocator, 1);
        try p2.append(testing.allocator, 0);
        const f2 = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 4, p2.items);
        defer testing.allocator.free(f2);
        try sendMaskedWsBinaryTcp(ws, testing.io, f2);
        const r2 = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(r2);
        const h2 = try wire.FrameHeader.decode(r2);
        try testing.expectEqual(wire.MsgType.subscribe_ack, h2.msg_type);
        gw_sub_2 = std.mem.readInt(u64, r2[wire.header_size..][0..8], .little);
    }

    // Both Cores assigned core_sub_id=1 internally, yet Gateway issued distinct gw_sub_ids!
    try testing.expect(gw_sub_1 > 0 and gw_sub_2 > 0);
    try testing.expect(gw_sub_1 != gw_sub_2);

    // 4. Write directly to Core 1 (/orgs/alpha/posts/a1) and Core 2 (/orgs/beta/posts/b1) and push deltas
    const doc_a = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .string = "from-core-1" } }});
    defer doc_a.deinit(testing.allocator);
    const doc_b = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .string = "from-core-2" } }});
    defer doc_b.deinit(testing.allocator);

    {
        rt1.engine_mutex.lockUncancelable(testing.io);
        const m1 = try rt1.partition_engine.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/alpha/posts/a1"), .payload = doc_a }, null);
        rt1.engine_mutex.unlock(testing.io);
        defer m1.deinit(testing.allocator);
        core1.rpc_srv.broadcastCoreDeltas();
    }
    {
        rt2.engine_mutex.lockUncancelable(testing.io);
        const m2 = try rt2.partition_engine.mutate(.{ .client_id = "c", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/beta/posts/b1"), .payload = doc_b }, null);
        rt2.engine_mutex.unlock(testing.io);
        defer m2.deinit(testing.allocator);
        core2.rpc_srv.broadcastCoreDeltas();
    }

    // Receive both deltas and verify exact sub_id isolation (no cross-talk!)
    var saw_core1_delta = false;
    var saw_core2_delta = false;
    for (0..2) |_| {
        const msg = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(msg);
        const hdr = try wire.FrameHeader.decode(msg);
        try testing.expectEqual(wire.MsgType.subscribe_delta, hdr.msg_type);
        const got_sub = std.mem.readInt(u64, msg[wire.header_size..][0..8], .little);
        if (std.mem.find(u8, msg, "from-core-1") != null) {
            try testing.expectEqual(gw_sub_1, got_sub);
            saw_core1_delta = true;
        } else if (std.mem.find(u8, msg, "from-core-2") != null) {
            try testing.expectEqual(gw_sub_2, got_sub);
            saw_core2_delta = true;
        }
    }
    try testing.expect(saw_core1_delta);
    try testing.expect(saw_core2_delta);

    // 5. Stop Core 1 -> client receives SUBSCRIBE_RESYNC for gw_sub_1 ONLY; Core 2 keeps streaming!
    core1.requestStop();
    core1_thread.join();
    core1.deinit();
    core1_stopped = true;

    const resync_msg = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
    defer testing.allocator.free(resync_msg);
    const rhdr = try wire.FrameHeader.decode(resync_msg);
    try testing.expectEqual(wire.MsgType.subscribe_resync, rhdr.msg_type);
    const resync_sub = std.mem.readInt(u64, resync_msg[wire.header_size..][0..8], .little);
    try testing.expectEqual(gw_sub_1, resync_sub);

    // Write another record on Core 2 -> gw_sub_2 MUST still receive its live delta!
    const doc_b2 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .string = "core-2-still-alive" } }});
    defer doc_b2.deinit(testing.allocator);
    {
        rt2.engine_mutex.lockUncancelable(testing.io);
        const m3 = try rt2.partition_engine.mutate(.{ .client_id = "c", .mutation_id = "m3", .op = .set, .path = try Path.parse("/orgs/beta/posts/b2"), .payload = doc_b2 }, null);
        rt2.engine_mutex.unlock(testing.io);
        defer m3.deinit(testing.allocator);
        core2.rpc_srv.broadcastCoreDeltas();
    }
    const alive_msg = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
    defer testing.allocator.free(alive_msg);
    const ahdr = try wire.FrameHeader.decode(alive_msg);
    try testing.expectEqual(wire.MsgType.subscribe_delta, ahdr.msg_type);
    try testing.expectEqual(gw_sub_2, std.mem.readInt(u64, alive_msg[wire.header_size..][0..8], .little));
    try testing.expect(std.mem.find(u8, alive_msg, "core-2-still-alive") != null);

    // 6. Unsubscribe gw_sub_2 cleanly routes to Core 2 with core_sub_id=1 and echoes gw_sub_2
    {
        var up: [8]u8 = undefined;
        std.mem.writeInt(u64, &up, gw_sub_2, .little);
        const uf = try wire.encodeFrame(testing.allocator, .unsubscribe_req, 0, 5, &up);
        defer testing.allocator.free(uf);
        try sendMaskedWsBinaryTcp(ws, testing.io, uf);
        const uresp = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(uresp);
        const uhdr = try wire.FrameHeader.decode(uresp);
        try testing.expectEqual(wire.MsgType.pong, uhdr.msg_type);
        try testing.expectEqual(gw_sub_2, std.mem.readInt(u64, uresp[wire.header_size..][0..8], .little));
    }
}
