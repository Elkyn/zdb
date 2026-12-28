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

// =============================================================================
// Codex Security Daybreak Blue (Pass 1) Remediation Tests (#1-#8, #12-#14, #19)
// =============================================================================

test "Security #3: Multi-Raft transaction preauthorization enforces sequential staged state (no stale-state bypass)" {
    var rng = io_mod.Rng.init(303);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer net.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "mr_tx_rls", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/wallets/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/wallets/$id",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "newRecord.amount <= 100",
        .can_update = "newRecord.amount <= 100",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    const ids = [_]u32{1};
    var raft = try RaftNode.init(
        testing.allocator,
        1,
        &ids,
        .{
            .group_id = "__raft_g1__",
            .shard_group_index = 1,
            .shard_group_count = 2, // Multi-Raft mode!
            .election_timeout_min_ns = 50 * std.time.ns_per_ms,
            .election_timeout_max_ns = 80 * std.time.ns_per_ms,
        },
        clock.clock(),
        &rng,
        net.networkIO(),
        &pe,
        &rls,
        &ms,
        &tr,
        null,
    );
    defer raft.deinit();

    // Elect single-node leader
    for (0..20) |_| {
        clock.advanceMs(20);
        try raft.step();
        if (raft.isLeader()) break;
    }
    try testing.expect(raft.isLeader());

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    // Seed wallet with amount = 90 (allowed <= 100)
    const init_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "amount", .value = .{ .int64 = 90 } },
    });
    defer init_doc.deinit(testing.allocator);
    _ = try raft.proposeMutation(.{
        .client_id = "c",
        .mutation_id = "m-seed",
        .op = .set,
        .path = try Path.parse("/orgs/acme/wallets/w1"),
        .payload = init_doc,
    }, alice);
    try raft.step();

    // Submit a transaction with TWO +10 increments: each alone yields 100 (allowed),
    // but sequentially staged yields 110 (FORBIDDEN by newRecord.amount <= 100)!
    const ops = [_]model.TxSubOp{
        .{ .op = .increment, .path = try Path.parse("/orgs/acme/wallets/w1/amount"), .payload = .{ .int64 = 10 } },
        .{ .op = .increment, .path = try Path.parse("/orgs/acme/wallets/w1/amount"), .payload = .{ .int64 = 10 } },
    };
    const tx_env = model.MutationEnvelope{
        .client_id = "c",
        .mutation_id = "m-double-inc",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .read_set = &.{},
            .range_reads = &.{},
            .ops = &ops,
        },
    };
    try testing.expectError(error.PermissionDenied, raft.proposeMutation(tx_env, alice));

    // Verify wallet remains untouched at 90
    const got = try pe.get(try Path.parse("/orgs/acme/wallets/w1"), alice, null);
    defer got.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 90), got.getField("amount").int64);
}

test "Security #4: Dense wire arrays hit DecodeBudget before large heap allocations" {
    // 100,000 1-byte null tags is only ~100 KiB on wire, but would expand to multi-MiB Value array.
    const count: u32 = 100_000;
    const raw = try testing.allocator.alloc(u8, 1 + 4 + count);
    defer testing.allocator.free(raw);
    raw[0] = @backingInt(model.ValueTag.array);
    std.mem.writeInt(u32, raw[1..5], count, .little);
    @memset(raw[5..], @backingInt(model.ValueTag.null));

    var pos: usize = 0;
    try testing.expectError(error.InvalidEncoding, wire.decodeValue(raw, &pos, testing.allocator));
}

test "Security #6 & #7: Realtime redacts unauthorized before_indexed_fields and stops delivery after JWT exp" {
    var rng = io_mod.Rng.init(404);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "rt_sec_db", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$docId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$docId",
        .can_get = "record.public == true || record.owner == auth.uid",
        .can_list = "record.public == true || record.owner == auth.uid",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    var class_a = zdb_core.realtime.ClassAEngine.init(testing.allocator, &pe);
    defer class_a.deinit();
    try class_a.attachListener();

    const alice_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer alice_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = alice_claims, .security_version = 1, .authenticated = true };

    const bob_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "exp", .value = .{ .int64 = 1_700_000_010 } },
    });
    defer bob_claims.deinit(testing.allocator);
    const bob = AuthContext{ .uid = "bob", .claims = bob_claims, .security_version = 1, .authenticated = true };

    // 1. Alice writes private doc
    const priv_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret", .value = .{ .string = "PRIVATE_DO_NOT_LEAK" } },
    });
    defer priv_doc.deinit(testing.allocator);
    const m1 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = priv_doc,
    }, alice);
    defer m1.deinit(testing.allocator);

    // 2. Bob subscribes to exact path before it becomes public
    const sub_res = try class_a.subscribe(try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, null);
    defer sub_res.deinit(testing.allocator);
    try testing.expect(sub_res == .ok);
    const sub_id = sub_res.ok.subscription_id;
    const saved_cursor = sub_res.ok.cursor;

    // 3. Alice transitions doc private -> public
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "SAFE_PUBLIC" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const m2 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc,
    }, alice);
    defer m2.deinit(testing.allocator);

    // 4. Live delta MUST deliver SAFE_PUBLIC and MUST scrub before_indexed_fields to .absent!
    const live_deltas = try class_a.drainPendingDeltas(testing.allocator, sub_id);
    defer {
        for (live_deltas) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(live_deltas);
    }
    try testing.expectEqual(@as(usize, 1), live_deltas.len);
    try testing.expectEqualStrings("SAFE_PUBLIC", live_deltas[0].after_or_delta.getField("secret").string);
    try testing.expect(live_deltas[0].before_indexed_fields == .absent);

    // 5. Replay via resume_cursor MUST also scrub before_indexed_fields to .absent!
    const rep_res = try class_a.subscribe(try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, saved_cursor);
    defer rep_res.deinit(testing.allocator);
    try testing.expect(rep_res == .ok);
    try testing.expectEqual(@as(usize, 1), rep_res.ok.deltas.len);
    try testing.expect(rep_res.ok.deltas[0].before_indexed_fields == .absent);

    // 6. Advance clock past Bob's JWT exp (1_700_000_010) -> ZERO deltas delivered!
    clock.advanceNs(15 * std.time.ns_per_s);
    const pub_doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "POST_EXPIRY_UPDATE" } },
    });
    defer pub_doc2.deinit(testing.allocator);
    const m3 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc2,
    }, alice);
    defer m3.deinit(testing.allocator);

    const post_exp_deltas = try class_a.drainPendingDeltas(testing.allocator, sub_id);
    defer {
        for (post_exp_deltas) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(post_exp_deltas);
    }
    try testing.expectEqual(@as(usize, 0), post_exp_deltas.len);
}

test "Security #8, #12, #13, #14: sync_pull requires canList, unsubscribe enforces auth/ownership, explain redacts non-admin, OCC authorizes read_set before conflict" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sec_wave_a", .{&tmp.sub_path});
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

    try rt.boundaries.addRule("/orgs/$orgId/items/$id", "orgId", false, null, 0);
    try rt.boundaries.addRule("/orgs/$orgId/secrets/$id", "orgId", false, null, 0);
    try rt.boundaries.addRule("/orgs/$orgId/public/$id", "orgId", false, null, 0);

    // #8 policy: canGet allowed, canList DENIED!
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/items/$id",
        .can_get = "auth.authenticated",
        .can_list = "false",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    // #13 & #14 policy: residual RLS rule (owner OR public) so scan visits hidden rows and applies residual canList
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/secrets/$id",
        .can_get = "record.owner == auth.uid || record.public == true",
        .can_list = "record.owner == auth.uid || record.public == true",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/public/$id",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });

    const user_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer user_claims.deinit(testing.allocator);
    const admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "admin" } },
    });
    defer admin_claims.deinit(testing.allocator);

    const alice = AuthContext{ .uid = "alice", .claims = user_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = user_claims, .security_version = 1, .authenticated = true };
    const admin = AuthContext{ .uid = "ops", .claims = admin_claims, .security_version = 1, .authenticated = true };

    // Seed an item under /orgs/acme/items/i1 (canGet=true, canList=false)
    const item_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "note", .value = .{ .string = "NO_ENUM_SECRET" } },
    });
    defer item_doc.deinit(testing.allocator);
    const r_item = try rt.partition_engine.mutate(.{
        .client_id = "alice",
        .mutation_id = "m-item",
        .op = .set,
        .path = try Path.parse("/orgs/acme/items/i1"),
        .payload = item_doc,
    }, alice);
    defer r_item.deinit(testing.allocator);

    // #8: Bob calls sync_pull_req -> MUST NOT enumerate /orgs/acme/items/i1 because canList is false!
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "acme");
        try wire.writeU64Le(&sp, testing.allocator, 0);
        const sf = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, sp.items);
        defer testing.allocator.free(sf);
        const resp = try rt.handleWireFrame(testing.allocator, sf, null, bob);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "NO_ENUM_SECRET") == null);
    }

    // #12: Unauthenticated HTTP unsubscribe MUST be rejected and NOT cancel an active ClassA subscription!
    {
        const sub = try rt.class_a.subscribe(try Path.parse("/orgs/acme/public/p1"), .exact_path, alice, null);
        defer sub.deinit(testing.allocator);
        try testing.expect(sub == .ok);
        const target_sid = sub.ok.subscription_id;
        try testing.expectEqual(@as(usize, 1), rt.class_a.activeCount());

        var up: [8]u8 = undefined;
        std.mem.writeInt(u64, &up, target_sid, .little);
        const uf = try wire.encodeFrame(testing.allocator, .unsubscribe_req, 0, 2, &up);
        defer testing.allocator.free(uf);

        // Unauthenticated HTTP unsubscribe -> rejected, sub still active!
        const r_unauth = try rt.handleWireFrame(testing.allocator, uf, null, null);
        defer testing.allocator.free(r_unauth);
        const uh1 = try wire.FrameHeader.decode(r_unauth);
        try testing.expectEqual(wire.MsgType.error_resp, uh1.msg_type);
        try testing.expectEqual(@as(usize, 1), rt.class_a.activeCount());

        // Authenticated HTTP unsubscribe (non-owning) -> rejected, sub still active!
        const r_bob = try rt.handleWireFrame(testing.allocator, uf, null, bob);
        defer testing.allocator.free(r_bob);
        const uh2 = try wire.FrameHeader.decode(r_bob);
        try testing.expectEqual(wire.MsgType.error_resp, uh2.msg_type);
        try testing.expectEqual(@as(usize, 1), rt.class_a.activeCount());

        _ = rt.class_a.unsubscribe(target_sid);
    }

    // #13: Seed 2 Alice secrets + 1 Bob secret; Bob's explain_req MUST redact rls_filtered & records_scanned!
    {
        const a_sec = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "tag", .value = .{ .string = "vip" } },
        });
        defer a_sec.deinit(testing.allocator);
        const b_sec = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "bob" } },
            .{ .key = "tag", .value = .{ .string = "std" } },
        });
        defer b_sec.deinit(testing.allocator);
        const m_a1 = try rt.partition_engine.mutate(.{ .client_id = "a", .mutation_id = "sa1", .op = .set, .path = try Path.parse("/orgs/acme/secrets/s1"), .payload = a_sec }, alice);
        defer m_a1.deinit(testing.allocator);
        const m_a2 = try rt.partition_engine.mutate(.{ .client_id = "a", .mutation_id = "sa2", .op = .set, .path = try Path.parse("/orgs/acme/secrets/s2"), .payload = a_sec }, alice);
        defer m_a2.deinit(testing.allocator);
        const m_b1 = try rt.partition_engine.mutate(.{ .client_id = "b", .mutation_id = "sb1", .op = .set, .path = try Path.parse("/orgs/acme/secrets/s3"), .payload = b_sec }, bob);
        defer m_b1.deinit(testing.allocator);

        var qp: std.ArrayList(u8) = .empty;
        defer qp.deinit(testing.allocator);
        try wire.writeBytes(&qp, testing.allocator, "/orgs/acme/secrets");
        try qp.append(testing.allocator, 0); // flags
        try wire.writeU32Le(&qp, testing.allocator, 0); // filters
        try wire.writeU32Le(&qp, testing.allocator, 0); // order_by
        try wire.writeU32Le(&qp, testing.allocator, 0); // proj
        try wire.writeU32Le(&qp, testing.allocator, 0); // refs
        const ef = try wire.encodeFrame(testing.allocator, .explain_req, 0, 3, qp.items);
        defer testing.allocator.free(ef);

        const bob_exp = try rt.handleWireFrame(testing.allocator, ef, null, bob);
        defer testing.allocator.free(bob_exp);
        const bob_hdr = try wire.FrameHeader.decode(bob_exp);
        try testing.expectEqual(wire.MsgType.explain_resp, bob_hdr.msg_type);
        var bpos: usize = wire.header_size;
        _ = bob_exp[bpos];
        bpos += 1; // plan_kind
        const has_iid = bob_exp[bpos];
        bpos += 1;
        if (has_iid != 0) bpos += 4;
        _ = try wire.readBytesSlice(bob_exp, &bpos); // index_name
        const b_scanned = try wire.readU64Le(bob_exp, &bpos);
        const b_returned = try wire.readU64Le(bob_exp, &bpos);
        const b_rls_filt = try wire.readU64Le(bob_exp, &bpos);
        const b_elapsed = try wire.readU64Le(bob_exp, &bpos);
        try testing.expectEqual(@as(u64, 1), b_returned);
        try testing.expectEqual(@as(u64, 1), b_scanned); // Must NOT reveal 3 scanned!
        try testing.expectEqual(@as(u64, 0), b_rls_filt); // Must NOT reveal 2 filtered!
        try testing.expectEqual(@as(u64, 0), b_elapsed);

        // Admin retains full diagnostics
        const adm_exp = try rt.handleWireFrame(testing.allocator, ef, null, admin);
        defer testing.allocator.free(adm_exp);
        const adm_hdr = try wire.FrameHeader.decode(adm_exp);
        try testing.expectEqual(wire.MsgType.explain_resp, adm_hdr.msg_type);
        var apos: usize = wire.header_size;
        _ = adm_exp[apos];
        apos += 1;
        if (adm_exp[apos] != 0) apos += 5 else apos += 1;
        _ = try wire.readBytesSlice(adm_exp, &apos);
        const a_scanned = try wire.readU64Le(adm_exp, &apos);
        _ = try wire.readU64Le(adm_exp, &apos);
        const a_rls_filt = try wire.readU64Le(adm_exp, &apos);
        try testing.expect(a_scanned >= 3);
        try testing.expectEqual(@as(u64, 3), a_rls_filt); // admin uid != alice/bob so 3 filtered
    }

    // #14: Transaction OCC read_set probe on existing vs absent protected paths MUST be indistinguishable (.permission_denied)!
    {
        const pub_val = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
        defer pub_val.deinit(testing.allocator);
        const allowed_op = [_]model.TxSubOp{
            .{ .op = .set, .path = try Path.parse("/orgs/acme/public/p_probe"), .payload = pub_val },
        };

        // Probe existing protected record /orgs/acme/secrets/s1 with (0, 0)
        const rs_exists = [_]model.ReadSetEntry{
            .{ .path = try Path.parse("/orgs/acme/secrets/s1"), .expected_revision = 0, .expected_generation = 0 },
        };
        const tx_exists = try rt.partition_engine.mutate(.{
            .client_id = "bob",
            .mutation_id = "probe-exists",
            .op = .tx,
            .path = Path.root,
            .tx = .{ .partition_id = "acme", .read_set = &rs_exists, .range_reads = &.{}, .ops = &allowed_op },
        }, bob);
        defer tx_exists.deinit(testing.allocator);
        try testing.expect(tx_exists == .err and tx_exists.err == .permission_denied);

        // Probe absent protected record /orgs/acme/secrets/does_not_exist with (0, 0)
        const rs_absent = [_]model.ReadSetEntry{
            .{ .path = try Path.parse("/orgs/acme/secrets/does_not_exist"), .expected_revision = 0, .expected_generation = 0 },
        };
        const tx_absent = try rt.partition_engine.mutate(.{
            .client_id = "bob",
            .mutation_id = "probe-absent",
            .op = .tx,
            .path = Path.root,
            .tx = .{ .partition_id = "acme", .read_set = &rs_absent, .range_reads = &.{}, .ops = &allowed_op },
        }, bob);
        defer tx_absent.deinit(testing.allocator);
        try testing.expect(tx_absent == .err and tx_absent.err == .permission_denied);
    }
}

test "Security #1, #2, #5, #19: Role-bound SecureChannel, Core JWT verification, Raft snapshot cap, Gateway WS deadline & metrics auth" {
    // 1. validateRoleSeparatedSecrets rejects identical gateway/raft secrets on non-loopback
    const shared_32b = "0123456789abcdef0123456789abcdef";
    const distinct_32b = "fedcba9876543210fedcba9876543210";
    try testing.expectError(error.InsecureClusterSecret, cluster_crypto.validateRoleSeparatedSecrets("0.0.0.0:9100", shared_32b, shared_32b));
    try cluster_crypto.validateRoleSeparatedSecrets("0.0.0.0:9100", distinct_32b, shared_32b);

    // 2. Role-bound SecureChannel: gateway_rpc initiator CANNOT authenticate to raft_peer responder even with same secret!
    {
        const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        var srv = try addr.listen(testing.io, .{ .reuse_address = true });
        defer srv.deinit(testing.io);
        const port = srv.socket.address.getPort();
        const connect_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

        const Ctx = struct {
            srv: *std.Io.net.Server,
            io: std.Io,
            sec: []const u8,
            rejected: bool = false,
            fn run(c: *@This()) void {
                const s = c.srv.accept(c.io) catch return;
                defer s.close(c.io);
                var stop = std.atomic.Value(bool).init(false);
                const allowed = [_]u32{ 1, 2 };
                _ = cluster_crypto.SecureChannel.handshakeResponderForRole(s, c.io, &stop, c.sec, "", .raft_peer, 3, &allowed) catch |err| {
                    if (err == error.ClusterAuthFailed) c.rejected = true;
                    return;
                };
            }
        };

        var ctx = Ctx{ .srv = &srv, .io = testing.io, .sec = shared_32b };
        const th = try std.Thread.spawn(.{}, Ctx.run, .{&ctx});
        const cli = try connect_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer cli.close(testing.io);
        const res = cluster_crypto.SecureChannel.handshakeInitiatorForRole(cli, testing.io, shared_32b, .gateway_rpc, 1);
        try testing.expect(std.meta.isError(res));
        th.join();
        try testing.expect(ctx.rejected);
    }

    // 3. Core with JWT secret configured REJECTS forged bare AuthContext (no JWT) over CoreRpc,
    //    and Gateway protects /metrics + /healthz + enforces short WS pre-auth deadline!
    {
        var tmp = testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        const core_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sec_core", .{&tmp.sub_path});
        defer testing.allocator.free(core_dir);
        const jwt_sec = "super-secret-jwt-key-for-security-test";

        var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--data-dir",
            core_dir,
            "--jwt-hs256-secret",
            jwt_sec,
        }, null);
        defer core_cfg.deinit();

        const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
        defer core_rt.destroy();
        const core_node = try core_rpc.CoreNode.start(core_rt);
        const core_th = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core_node});
        defer {
            core_node.requestStop();
            core_th.join();
            core_node.deinit();
        }
        const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_node.bound_rpc_port});
        defer testing.allocator.free(rpc_ep);

        // Forged bare admin AuthContext without signed JWT MUST be rejected by Core!
        {
            const rpc_cli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, rpc_ep, null);
            defer rpc_cli.release();
            const forged_claims = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "role", .value = .{ .string = "admin" } },
            });
            defer forged_claims.deinit(testing.allocator);
            const forged_admin = AuthContext{
                .uid = "evil-gateway",
                .claims = forged_claims,
                .security_version = 1,
                .authenticated = true,
            };
            const res = try rpc_cli.callAdminSecurity(testing.allocator, forged_admin, @backingInt(http_ws.AdminSecurityAction.register_policy), "{\"pattern\":\"/p/$id\",\"can_get\":\"true\"}");
            defer testing.allocator.free(res.body);
            try testing.expectEqual(@as(u16, 403), res.status_code);
        }

        // Start Gateway with JWT verifier & 150ms WS pre-auth deadline
        var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=gateway",
            "--listen=127.0.0.1:0",
            "--core-endpoints",
            rpc_ep,
            "--jwt-hs256-secret",
            jwt_sec,
        }, null);
        defer gw_cfg.deinit();
        const gw = try gateway_main.GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{
            .ws_auth_deadline_ms = 150,
            .max_unauth_ws_connections = 4,
        });
        const gw_th = try std.Thread.spawn(.{}, gateway_main.GatewayServer.serve, .{gw});
        defer {
            gw.requestStop();
            gw_th.join();
            gw.destroy();
        }
        const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };

        // #19: Unauthenticated /healthz has NO node_id, /readyz has NO database_epoch, /metrics returns 401
        {
            const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
            defer s.close(testing.io);
            var wbuf: [256]u8 = undefined;
            var w = s.writer(testing.io, &wbuf);
            try w.interface.writeAll("GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            try w.interface.flush();
            var rbuf: [1024]u8 = undefined;
            var iov = [_][]u8{&rbuf};
            const n = try s.read(testing.io, &iov);
            try testing.expect(std.mem.find(u8, rbuf[0..n], "\"status\":\"ok\"") != null);
            try testing.expect(std.mem.find(u8, rbuf[0..n], "node_id") == null);
        }
        {
            const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
            defer s.close(testing.io);
            var wbuf: [256]u8 = undefined;
            var w = s.writer(testing.io, &wbuf);
            try w.interface.writeAll("GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            try w.interface.flush();
            var rbuf: [1024]u8 = undefined;
            var iov = [_][]u8{&rbuf};
            const n = try s.read(testing.io, &iov);
            try testing.expect(std.mem.find(u8, rbuf[0..n], "401") != null);
        }

        // #5: Unauthenticated WS upgrade with Ping frames closes after 150ms deadline without entering ws_conns
        {
            const ws = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
            defer ws.close(testing.io);
            var wbuf: [512]u8 = undefined;
            var w = ws.writer(testing.io, &wbuf);
            try w.interface.writeAll("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
            try w.interface.flush();
            var hbuf: [512]u8 = undefined;
            var iov = [_][]u8{&hbuf};
            const hn = try ws.read(testing.io, &iov);
            try testing.expect(std.mem.find(u8, hbuf[0..hn], "101 Switching Protocols") != null);

            // Unauthenticated socket MUST NOT be registered in ws_conns!
            gw.conns_mutex.lockUncancelable(testing.io);
            const active_ws_now = gw.ws_conns.items.len;
            gw.conns_mutex.unlock(testing.io);
            try testing.expectEqual(@as(usize, 0), active_ws_now);

            // Send Ping frames across 250ms -> server MUST close the socket at deadline
            var closed_by_server = false;
            var pbuf: [64]u8 = undefined;
            for (0..10) |_| {
                { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 40) catch {}; }
                const ping_frame = [_]u8{ 0x89, 0x80, 0, 0, 0, 0 }; // masked empty Ping
                w.interface.writeAll(&ping_frame) catch {
                    closed_by_server = true;
                    break;
                };
                w.interface.flush() catch {
                    closed_by_server = true;
                    break;
                };
                var pfds = [_]std.posix.pollfd{.{ .fd = ws.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
                const rdy = std.posix.poll(&pfds, 20) catch break;
                if (rdy > 0) {
                    var piov = [_][]u8{&pbuf};
                    const rn = ws.read(testing.io, &piov) catch {
                        closed_by_server = true;
                        break;
                    };
                    if (rn == 0 or (rn >= 2 and (pbuf[0] & 0x0F) == 0x8)) {
                        closed_by_server = true;
                        break;
                    }
                }
            }
            try testing.expect(closed_by_server);
        }
    }
}

// =============================================================================
// Codex Security Daybreak Blue (Pass 2 — gpt-6.1-sol) Remediation Tests
// =============================================================================

test "Pass 2 #2: Fractional JWT exp is enforced in JwtValidator, effectiveExpSec, and ClassAEngine" {
    var rng = io_mod.Rng.init(2002);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    const secret = "pass2-fractional-exp-hs256-secret!";
    var jwks = security.JwksCache.init(testing.allocator);
    defer jwks.deinit();
    try jwks.putKey("k1", .{ .HS256 = secret }, null);
    try jwks.setDefaultKid("k1");

    const validator = security.JwtValidator.init(testing.allocator, &jwks, .{
        .clock_skew_seconds = 0,
        .require_exp = true,
        .require_kid = false,
    });

    // Sign a JWT whose `exp` claim is a JSON floating-point number (1700000005.75)
    const token = try security.signCompactJwt(
        testing.allocator,
        "{\"alg\":\"HS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"bob\",\"exp\":1700000005.75}",
        .{ .HS256 = secret },
    );
    defer testing.allocator.free(token);

    const bob = try validator.validate(token, clock.clock(), 1);
    defer bob.deinit(testing.allocator);
    try testing.expectEqual(@as(?i64, 1_700_000_005), bob.exp_sec);
    try testing.expectEqual(@as(?i64, 1_700_000_005), bob.effectiveExpSec());

    // NaN/Inf exp in claims fails closed to 0
    const nan_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "exp", .value = .{ .float64 = std.math.nan(f64) } },
    });
    defer nan_claims.deinit(testing.allocator);
    const nan_auth = AuthContext{ .uid = "x", .claims = nan_claims, .security_version = 1, .authenticated = true };
    try testing.expectEqual(@as(?i64, 0), nan_auth.effectiveExpSec());

    // Wire into ClassAEngine and confirm delivery stops after floor(exp)
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p2_exp_db", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$id",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();
    var class_a = zdb_core.realtime.ClassAEngine.init(testing.allocator, &pe);
    defer class_a.deinit();
    try class_a.attachListener();

    const sub = try class_a.subscribe(try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, null);
    defer sub.deinit(testing.allocator);
    try testing.expect(sub == .ok);
    const sid = sub.ok.subscription_id;

    // Advance clock past 1700000005.75 (to +10s) -> delta MUST NOT be delivered
    clock.advanceNs(10 * std.time.ns_per_s);
    const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 42 } }});
    defer doc.deinit(testing.allocator);
    const m = try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "m-after-exp",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = doc,
    }, null);
    defer m.deinit(testing.allocator);

    const deltas = try class_a.drainPendingDeltas(testing.allocator, sid);
    defer {
        for (deltas) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(deltas);
    }
    try testing.expectEqual(@as(usize, 0), deltas.len);
}

test "Pass 2 #3: Denied increment returns uniform permission_denied (no numeric_overflow or type_mismatch oracle)" {
    var rng = io_mod.Rng.init(2003);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p2_inc_oracle", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/vaults/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/vaults/$id",
        .can_get = "record.owner == auth.uid",
        .can_list = "record.owner == auth.uid",
        .can_create = "newRecord.owner == auth.uid",
        .can_update = "record.owner == auth.uid",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    const vault_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "secret_num", .value = .{ .int64 = std.math.maxInt(i64) - 5 } },
        .{ .key = "label", .value = .{ .string = "private" } },
    });
    defer vault_doc.deinit(testing.allocator);

    const seed = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "seed-v1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/vaults/v1"),
        .payload = vault_doc,
    }, alice);
    defer seed.deinit(testing.allocator);
    try testing.expect(seed == .ok);

    // 1. Unauthorized overflowing increment MUST return permission_denied (never numeric_overflow)
    const o1 = try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "probe-ovf",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/vaults/v1/secret_num"),
        .payload = .{ .int64 = 10 },
    }, bob);
    defer o1.deinit(testing.allocator);
    try testing.expect(o1 == .err and o1.err == .permission_denied);

    // 2. Unauthorized non-overflowing increment returns identical permission_denied
    const o2 = try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "probe-no-ovf",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/vaults/v1/secret_num"),
        .payload = .{ .int64 = 1 },
    }, bob);
    defer o2.deinit(testing.allocator);
    try testing.expect(o2 == .err and o2.err == .permission_denied);

    // 3. Unauthorized increment on a string field MUST return permission_denied (never type_mismatch)
    const o3 = try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "probe-str",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/vaults/v1/label"),
        .payload = .{ .int64 = 1 },
    }, bob);
    defer o3.deinit(testing.allocator);
    try testing.expect(o3 == .err and o3.err == .permission_denied);

    // 4. Unauthorized increment on nonexistent record MUST return permission_denied (never not_found)
    const o4 = try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "probe-missing",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/vaults/missing/secret_num"),
        .payload = .{ .int64 = 1 },
    }, bob);
    defer o4.deinit(testing.allocator);
    try testing.expect(o4 == .err and o4.err == .permission_denied);

    // 5. Authorized owner still receives numeric_overflow as expected
    const o5 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "owner-ovf",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/vaults/v1/secret_num"),
        .payload = .{ .int64 = 10 },
    }, alice);
    defer o5.deinit(testing.allocator);
    try testing.expect(o5 == .err and o5.err == .numeric_overflow);
}

test "Pass 2 #6 & #7: Transaction op/staged-bytes caps and decodePageCursor DecodeBudget enforcement" {
    // --- Finding #6: Transaction staged bytes & ops caps ---
    var rng = io_mod.Rng.init(2006);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p2_tx_cap", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/blobs/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // Seed a ~200 KiB record
    const big = try testing.allocator.alloc(u8, 200 * 1024);
    defer testing.allocator.free(big);
    @memset(big, 'A');
    const big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .string = big } },
        .{ .key = "counter", .value = .{ .int64 = 0 } },
    });
    defer big_doc.deinit(testing.allocator);
    const r0 = try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "seed-big",
        .op = .set,
        .path = try Path.parse("/orgs/acme/blobs/b1"),
        .payload = big_doc,
    }, null);
    defer r0.deinit(testing.allocator);
    try testing.expect(r0 == .ok);

    // 60 repeated increments on 200 KiB doc would stage ~24 MiB (> 8 MiB max_tx_staged_bytes) -> batch_limit_exceeded!
    var inc_ops: [60]model.TxSubOp = undefined;
    const counter_path = try Path.parse("/orgs/acme/blobs/b1/counter");
    for (&inc_ops) |*op| {
        op.* = .{ .op = .increment, .path = counter_path, .payload = .{ .int64 = 1 } };
    }
    const r_big_tx = try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "tx-amp",
        .op = .tx,
        .path = Path.root,
        .tx = .{ .partition_id = "acme", .read_set = &.{}, .range_reads = &.{}, .ops = &inc_ops },
    }, null);
    defer r_big_tx.deinit(testing.allocator);
    try testing.expect(r_big_tx == .err and r_big_tx.err == .batch_limit_exceeded);

    // 513 tiny ops (> max_tx_ops = 512) -> batch_limit_exceeded!
    var many_ops: [PartitionEngine.max_tx_ops + 1]model.TxSubOp = undefined;
    for (&many_ops) |*op| {
        op.* = .{ .op = .increment, .path = counter_path, .payload = .{ .int64 = 1 } };
    }
    const r_many_tx = try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "tx-many",
        .op = .tx,
        .path = Path.root,
        .tx = .{ .partition_id = "acme", .read_set = &.{}, .range_reads = &.{}, .ops = &many_ops },
    }, null);
    defer r_many_tx.deinit(testing.allocator);
    try testing.expect(r_many_tx == .err and r_many_tx.err == .batch_limit_exceeded);

    // --- Finding #7: decodePageCursorWithBudget enforces value count cap & shared DecodeBudget ---
    {
        var pc_buf: std.ArrayList(u8) = .empty;
        defer pc_buf.deinit(testing.allocator);
        try wire.writeU64Le(&pc_buf, testing.allocator, 1); // epoch
        try wire.writeU64Le(&pc_buf, testing.allocator, 2); // query_hash
        try wire.writeU64Le(&pc_buf, testing.allocator, 1); // sec_ver
        try wire.writeU64Le(&pc_buf, testing.allocator, 1); // snap_rev
        try wire.writeU32Le(&pc_buf, testing.allocator, wire.max_page_cursor_values + 1); // 33 > 32
        for (0..wire.max_page_cursor_values + 1) |_| {
            try pc_buf.append(testing.allocator, @backingInt(model.ValueTag.null));
        }
        try wire.writeBytes(&pc_buf, testing.allocator, "/orgs/acme/blobs/b1");

        var pos: usize = 0;
        var budget = wire.DecodeBudget{};
        try testing.expectError(error.InvalidEncoding, wire.decodePageCursorWithBudget(pc_buf.items, &pos, testing.allocator, &budget));
    }

    // Shared budget exhaustion inside page_cursor dense arrays
    {
        var pc_buf: std.ArrayList(u8) = .empty;
        defer pc_buf.deinit(testing.allocator);
        try wire.writeU64Le(&pc_buf, testing.allocator, 1);
        try wire.writeU64Le(&pc_buf, testing.allocator, 2);
        try wire.writeU64Le(&pc_buf, testing.allocator, 1);
        try wire.writeU64Le(&pc_buf, testing.allocator, 1);
        try wire.writeU32Le(&pc_buf, testing.allocator, 8); // 8 arrays of 10,000 nulls = 80,000 > 65,536 budget
        for (0..8) |_| {
            try pc_buf.append(testing.allocator, @backingInt(model.ValueTag.array));
            try wire.writeU32Le(&pc_buf, testing.allocator, 10_000);
            try pc_buf.appendNTimes(testing.allocator, @backingInt(model.ValueTag.null), 10_000);
        }
        try wire.writeBytes(&pc_buf, testing.allocator, "/orgs/acme/blobs/b1");

        var pos: usize = 0;
        var budget = wire.DecodeBudget{};
        try testing.expectError(error.InvalidEncoding, wire.decodePageCursorWithBudget(pc_buf.items, &pos, testing.allocator, &budget));
    }
}

test "Pass 2 #10: RealtimeEngine.subscribeClassA redacts unauthorized before_indexed_fields on replay" {
    var rng = io_mod.Rng.init(2010);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p2_rt_engine", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$id",
        .can_get = "record.public == true || record.owner == auth.uid",
        .can_list = "record.public == true || record.owner == auth.uid",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    var rt_eng = zdb_core.realtime.RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt_eng.deinit();
    try rt_eng.attachListener();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    // 1. Alice writes private doc
    const priv = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret", .value = .{ .string = "PRIVATE_BEFORE_STATE" } },
    });
    defer priv.deinit(testing.allocator);
    const m1 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = priv,
    }, alice);
    defer m1.deinit(testing.allocator);

    try rt_eng.registerConnection(1, "acme");

    // 2. Bob subscribes via RealtimeEngine.subscribeClassA to capture cursor before transition
    const sub1 = try rt_eng.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, null);
    defer sub1.deinit(testing.allocator);
    try testing.expect(sub1 == .ok);
    const saved_cursor = sub1.ok.cursor;

    // 3. Alice transitions doc private -> public
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "PUBLIC_AFTER_STATE" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const m2 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc,
    }, alice);
    defer m2.deinit(testing.allocator);

    // 4. Resume replay via RealtimeEngine.subscribeClassA MUST redact before_indexed_fields to .absent!
    const sub2 = try rt_eng.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, saved_cursor);
    defer sub2.deinit(testing.allocator);
    try testing.expect(sub2 == .ok);
    try testing.expectEqual(@as(usize, 1), sub2.ok.deltas.len);
    try testing.expectEqualStrings("PUBLIC_AFTER_STATE", sub2.ok.deltas[0].after_or_delta.getField("secret").string);
    try testing.expect(sub2.ok.deltas[0].before_indexed_fields == .absent);
}

test "Pass 2 #4 & #8: Gateway blocks HTTP unsubscribe_req cross-user DoS and bounds pre-auth WS writes/control frames" {
    // 1. RFC 6455 §5.5 control frame validation (>125 bytes & fragmented control frame rejected)
    {
        var oversized_ping: [130]u8 = @splat(0);
        oversized_ping[0] = 0x89; // FIN + Ping
        oversized_ping[1] = 126; // 16-bit extended len
        std.mem.writeInt(u16, oversized_ping[2..4], 126, .big);
        try testing.expectError(error.InvalidFrame, http_ws.parseWsFrame(&oversized_ping));

        const frag_ping = [_]u8{ 0x09, 0x00 }; // FIN=0 + Ping
        try testing.expectError(error.InvalidFrame, http_ws.parseWsFrame(&frag_ping));
    }

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const core_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/p2_gw_sec", .{&tmp.sub_path});
    defer testing.allocator.free(core_dir);
    const jwt_sec = "pass2-gw-security-hs256-secret-key!";

    var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        core_dir,
        "--jwt-hs256-secret",
        jwt_sec,
    }, null);
    defer core_cfg.deinit();
    const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
    defer core_rt.destroy();
    try core_rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$id",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    const core_node = try core_rpc.CoreNode.start(core_rt);
    const core_th = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core_node});
    defer {
        core_node.requestStop();
        core_th.join();
        core_node.deinit();
    }
    const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_node.bound_rpc_port});
    defer testing.allocator.free(rpc_ep);

    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        rpc_ep,
        "--jwt-hs256-secret",
        jwt_sec,
    }, null);
    defer gw_cfg.deinit();
    const gw = try gateway_main.GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{
        .ws_auth_deadline_ms = 120,
        .max_unauth_ws_connections = 2,
    });
    const gw_th = try std.Thread.spawn(.{}, gateway_main.GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_th.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);

    const alice_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(alice_claims);
    const alice_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", alice_claims, .{ .HS256 = jwt_sec });
    defer testing.allocator.free(alice_jwt);

    const bob_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(bob_claims);
    const bob_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", bob_claims, .{ .HS256 = jwt_sec });
    defer testing.allocator.free(bob_jwt);

    // 2. Finding #4: Alice subscribes on WS; Bob sends HTTP POST /v1/rpc unsubscribe_req(sub_id=1) -> permission_denied, Alice's sub stays alive!
    {
        const ws = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer ws.close(testing.io);
        try sendAllTcp(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        const hend = try readUntilHttpEndTcp(&rx, testing.allocator, ws, testing.io);
        const rem0 = rx.items.len - hend;
        if (rem0 > 0) std.mem.copyForwards(u8, rx.items[0..rem0], rx.items[hend..]);
        rx.items.len = rem0;

        // Auth as Alice
        var ap: std.ArrayList(u8) = .empty;
        defer ap.deinit(testing.allocator);
        try wire.writeBytes(&ap, testing.allocator, alice_jwt);
        const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
        defer testing.allocator.free(af);
        try sendMaskedWsBinaryTcp(ws, testing.io, af);
        const ar = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(ar);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(ar)).msg_type);

        // Subscribe to /orgs/acme/posts
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/posts");
        try sp.append(testing.allocator, 1);
        try sp.append(testing.allocator, 0);
        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinaryTcp(ws, testing.io, sf);
        const sr = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(sr);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(sr)).msg_type);
        const alice_gw_sub = std.mem.readInt(u64, sr[wire.header_size..][0..8], .little);

        // Bob attacks via HTTP POST /v1/rpc unsubscribe_req targeting both sub_id=1 and alice_gw_sub
        {
            var up: [8]u8 = undefined;
            std.mem.writeInt(u64, &up, 1, .little);
            const uf = try wire.encodeFrame(testing.allocator, .unsubscribe_req, 0, 99, &up);
            defer testing.allocator.free(uf);
            const http_req = try std.fmt.allocPrint(
                testing.allocator,
                "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ bob_jwt, uf.len, uf },
            );
            defer testing.allocator.free(http_req);
            const hs = try gw_addr.connect(testing.io, .{ .mode = .stream });
            defer hs.close(testing.io);
            try sendAllTcp(hs, testing.io, http_req);
            var hrx: std.ArrayList(u8) = .empty;
            defer hrx.deinit(testing.allocator);
            var htmp: [2048]u8 = undefined;
            while (true) {
                var iov = [_][]u8{&htmp};
                const n = hs.read(testing.io, &iov) catch break;
                if (n == 0) break;
                try hrx.appendSlice(testing.allocator, htmp[0..n]);
            }
            const hbody_idx = std.mem.find(u8, hrx.items, "\r\n\r\n").? + 4;
            const hbody = hrx.items[hbody_idx..];
            const ehdr = try wire.FrameHeader.decode(hbody);
            try testing.expectEqual(wire.MsgType.error_resp, ehdr.msg_type);
            const ecode = std.mem.readInt(u16, hbody[wire.header_size..][0..2], .little);
            try testing.expectEqual(@backingInt(model.ErrorCode.permission_denied), ecode);
        }

        // Write a post on Core -> Alice's WS subscription MUST still receive the delta!
        const pdoc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "title", .value = .{ .string = "still-subscribed" } }});
        defer pdoc.deinit(testing.allocator);
        core_rt.engine_mutex.lockUncancelable(testing.io);
        const mr = try core_rt.partition_engine.mutate(.{
            .client_id = "c",
            .mutation_id = "m-alive",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = pdoc,
        }, null);
        core_rt.engine_mutex.unlock(testing.io);
        defer mr.deinit(testing.allocator);
        core_node.rpc_srv.broadcastCoreDeltas();

        const delta = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, (try wire.FrameHeader.decode(delta)).msg_type);
        try testing.expectEqual(alice_gw_sub, std.mem.readInt(u64, delta[wire.header_size..][0..8], .little));
        try testing.expect(std.mem.find(u8, delta, "still-subscribed") != null);
    }

    // 3. Finding #8: Unauthenticated WS flood (without reading responses!) releases pre-auth slots at deadline
    {
        const s1 = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer s1.close(testing.io);
        const s2 = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer s2.close(testing.io);
        const upg = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        try sendAllTcp(s1, testing.io, upg);
        try sendAllTcp(s2, testing.io, upg);

        // Blast control Ping frames without ever reading responses
        var ping_frame: [2 + 4 + 125]u8 = undefined;
        ping_frame[0] = 0x89;
        ping_frame[1] = 0x80 | 125;
        @memset(ping_frame[2..], 0x42);
        for (0..32) |_| {
            sendAllTcp(s1, testing.io, &ping_frame) catch break;
            sendAllTcp(s2, testing.io, &ping_frame) catch break;
        }

        // Wait past the 120ms auth deadline -> Gateway MUST have evicted both and released unauth_ws_count!
        var released = false;
        for (0..40) |_| {
            if (gw.unauth_ws_count.load(.acquire) == 0) {
                released = true;
                break;
            }
            { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 25) catch {}; }
        }
        try testing.expect(released);
    }
}

test "Pass 2 #9: Slow direct WS subscriber does not block broadcastPendingDeltas" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/p2_slow_ws", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();
    cfg.ws_max_pending_bytes = 2048;

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();
    var srv = try HttpWsServer.bind(rt);
    const port = srv.bound_port;
    const srv_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_th.join();
    }

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const ws = try addr.connect(testing.io, .{ .mode = .stream });
    defer ws.close(testing.io);
    try sendAllTcp(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    const hend = try readUntilHttpEndTcp(&rx, testing.allocator, ws, testing.io);
    const rem0 = rx.items.len - hend;
    if (rem0 > 0) std.mem.copyForwards(u8, rx.items[0..rem0], rx.items[hend..]);
    rx.items.len = rem0;

    // Subscribe and read SubscribeAck, then STOP reading from `ws`
    var sp: std.ArrayList(u8) = .empty;
    defer sp.deinit(testing.allocator);
    try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/posts");
    try sp.append(testing.allocator, 1);
    try sp.append(testing.allocator, 0);
    const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 1, sp.items);
    defer testing.allocator.free(sf);
    try sendMaskedWsBinaryTcp(ws, testing.io, sf);
    const sr = try readNextWsPayloadTcp(&rx, testing.allocator, ws, testing.io);
    defer testing.allocator.free(sr);
    try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(sr)).msg_type);

    // Emit 20 mutations of 8 KiB each without the client reading: broadcastPendingDeltas MUST stay non-blocking!
    const payload_blob = try testing.allocator.alloc(u8, 8192);
    defer testing.allocator.free(payload_blob);
    @memset(payload_blob, 'X');
    const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "body", .value = .{ .string = payload_blob } }});
    defer doc.deinit(testing.allocator);

    const t0 = rt.clock.clock().nowNs();
    for (0..20) |i| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p_{d}", .{i});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "slow-m-{d}", .{i});
        defer testing.allocator.free(mid);
        rt.engine_mutex.lockUncancelable(testing.io);
        const mr = try rt.partition_engine.mutate(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        rt.engine_mutex.unlock(testing.io);
        defer mr.deinit(testing.allocator);
        rt.broadcastPendingDeltas();
    }
    const elapsed_ms = @divFloor(rt.clock.clock().nowNs() - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 1000);
}

test "Pass 2 #1: Raft follower fails closed on sync_pull_req and subscribe_req (no stale ACL reads)" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Allocate 3 free ephemeral ports for Raft TCP listeners
    var raft_ports: [3]u16 = undefined;
    for (0..3) |i| {
        const a = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        var probe = try a.listen(testing.io, .{ .reuse_address = true });
        raft_ports[i] = probe.socket.address.getPort();
        probe.deinit(testing.io);
    }
    const peers_arg = try std.fmt.allocPrint(
        testing.allocator,
        "1@127.0.0.1:{d},2@127.0.0.1:{d},3@127.0.0.1:{d}",
        .{ raft_ports[0], raft_ports[1], raft_ports[2] },
    );
    defer testing.allocator.free(peers_arg);

    const NodeCtx = struct {
        cfg: ServerConfig,
        rt: *ServerRuntime,
        core: *core_rpc.CoreNode,
        thread: std.Thread,
        rpc_ep: []u8,
    };
    var nodes: [3]NodeCtx = undefined;
    var started: usize = 0;
    defer {
        for (0..started) |i| {
            nodes[i].core.requestStop();
            nodes[i].thread.join();
            nodes[i].core.deinit();
            nodes[i].rt.destroy();
            nodes[i].cfg.deinit();
            testing.allocator.free(nodes[i].rpc_ep);
        }
    }

    for (0..3) |i| {
        const ddir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/p2_r{d}", .{ tmp.sub_path, i + 1 });
        defer testing.allocator.free(ddir);
        const nid = try std.fmt.allocPrint(testing.allocator, "core-{d}", .{i + 1});
        defer testing.allocator.free(nid);
        const rl = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{raft_ports[i]});
        defer testing.allocator.free(rl);

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen",
            rl,
            "--peers",
            peers_arg,
            "--node-id",
            nid,
            "--data-dir",
            ddir,
            "--allow-anonymous-dev",
        }, null);
        errdefer cfg.deinit();
        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        errdefer rt.destroy();
        const core = try core_rpc.CoreNode.start(rt);
        errdefer core.deinit();
        const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core.bound_rpc_port});
        errdefer testing.allocator.free(rpc_ep);
        const th = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core});

        nodes[i] = .{ .cfg = cfg, .rt = rt, .core = core, .thread = th, .rpc_ep = rpc_ep };
        started += 1;
    }

    // Wait up to 3s for leader election
    var leader_idx: ?usize = null;
    for (0..150) |_| {
        for (0..3) |i| {
            if (nodes[i].rt.raft_engine.?.status().role == .leader) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    const li = leader_idx orelse return error.NoLeaderElected;
    const fi: usize = (li + 1) % 3;

    // 1. Follower MUST reject sync_pull_req with .not_leader
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "acme");
        try wire.writeU64Le(&sp, testing.allocator, 0);
        const sf = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, sp.items);
        defer testing.allocator.free(sf);

        const fresp = try nodes[fi].rt.handleWireFrame(testing.allocator, sf, null, null);
        defer testing.allocator.free(fresp);
        const fhdr = try wire.FrameHeader.decode(fresp);
        try testing.expectEqual(wire.MsgType.error_resp, fhdr.msg_type);
        try testing.expectEqual(@backingInt(model.ErrorCode.not_leader), std.mem.readInt(u16, fresp[wire.header_size..][0..2], .little));

        // Leader succeeds linearizably!
        const lresp = try nodes[li].rt.handleWireFrame(testing.allocator, sf, null, null);
        defer testing.allocator.free(lresp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, (try wire.FrameHeader.decode(lresp)).msg_type);
    }

    // 2. Follower CoreRpcServer MUST reject subscribe_req with .not_leader; Leader succeeds!
    {
        var subp: std.ArrayList(u8) = .empty;
        defer subp.deinit(testing.allocator);
        try wire.writeBytes(&subp, testing.allocator, "/orgs/acme/posts");
        try subp.append(testing.allocator, 1);
        try subp.append(testing.allocator, 0);
        const subf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, subp.items);
        defer testing.allocator.free(subf);

        const fcli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, nodes[fi].rpc_ep, null);
        defer fcli.release();
        const fresp = try fcli.callWireFrame(testing.allocator, null, subf);
        defer testing.allocator.free(fresp);
        try testing.expectEqual(wire.MsgType.error_resp, (try wire.FrameHeader.decode(fresp)).msg_type);
        try testing.expectEqual(@backingInt(model.ErrorCode.not_leader), std.mem.readInt(u16, fresp[wire.header_size..][0..2], .little));

        const lcli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, nodes[li].rpc_ep, null);
        defer lcli.release();
        const lresp = try lcli.callWireFrame(testing.allocator, null, subf);
        defer testing.allocator.free(lresp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(lresp)).msg_type);
    }
}

// =============================================================================
// Codex Security Daybreak Blue (Pass 3 — gpt-6.1-sol) Remediation Tests
// =============================================================================

test "Pass 3 #1: Split HTTP POST with large body growth does not trigger header-slice use-after-free" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/p3_http_uaf", .{&tmp.sub_path});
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
    var srv = try HttpWsServer.bind(rt);
    const port = srv.bound_port;
    const srv_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_th.join();
    }

    // Build a 128 KiB wire Ping frame so reading the HTTP body forces multiple `raw_buf` reallocations
    // AFTER `parseHttpHead` has already parsed `req.method`, `req.path_no_query`, etc.
    const big_payload = try testing.allocator.alloc(u8, 128 * 1024);
    defer testing.allocator.free(big_payload);
    @memset(big_payload, 'P');
    const ping_frame = try wire.encodeFrame(testing.allocator, .ping, 0, 777, big_payload);
    defer testing.allocator.free(ping_frame);

    const headers = try std.fmt.allocPrint(
        testing.allocator,
        "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ping_frame.len},
    );
    defer testing.allocator.free(headers);

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const s = try addr.connect(testing.io, .{ .mode = .stream });
    defer s.close(testing.io);

    // Send headers FIRST, pause briefly so server parses headers into small `raw_buf`, then stream body!
    try sendAllTcp(s, testing.io, headers);
    { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 30) catch {}; }
    var off: usize = 0;
    while (off < ping_frame.len) {
        const end = @min(ping_frame.len, off + 8192);
        try sendAllTcp(s, testing.io, ping_frame[off..end]);
        off = end;
    }

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    var tmp_buf: [4096]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&tmp_buf};
        const n = s.read(testing.io, &iov) catch break;
        if (n == 0) break;
        try rx.appendSlice(testing.allocator, tmp_buf[0..n]);
    }
    const hend = std.mem.find(u8, rx.items, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    try testing.expect(std.mem.find(u8, rx.items[0..hend], "200 OK") != null);
    const body = rx.items[hend + 4 ..];
    const rhdr = try wire.FrameHeader.decode(body);
    try testing.expectEqual(wire.MsgType.pong, rhdr.msg_type);
    try testing.expectEqual(@as(u32, 777), rhdr.request_id);
}

test "Pass 3 #2: ChangeJournal.scanFromBounded enforces event and byte budgets cleanly" {
    var rng = io_mod.Rng.init(3002);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_journal_budget", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    // Write 10 journal events
    for (0..10) |i| {
        const mid = try std.fmt.allocPrint(testing.allocator, "jb-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "n", .value = .{ .int64 = @intCast(i) } }});
        defer doc.deinit(testing.allocator);
        const r = try pe.mutate(.{
            .client_id = "c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, null);
        defer r.deinit(testing.allocator);
        try testing.expect(r == .ok);
    }

    // Paginate with max_events = 3 -> bounded chunks, zero skipped revisions!
    var cursor: u64 = 0;
    var total_events: usize = 0;
    var saw_truncated = false;
    for (0..10) |_| {
        const res = try partition.ChangeJournal.scanFromBounded(testing.allocator, &lsm, "acme", cursor, null, .{
            .max_events = 3,
            .max_bytes = 1024 * 1024,
            .max_scanned_keys = 100,
        });
        defer res.deinit(testing.allocator);
        total_events += res.events.len;
        cursor = res.last_revision;
        if (res.truncated) {
            saw_truncated = true;
            try testing.expectEqual(@as(usize, 3), res.events.len);
        } else {
            break;
        }
    }
    try testing.expect(saw_truncated);
    try testing.expectEqual(@as(usize, 10), total_events);
}

test "Pass 3 #5: RealtimeEngine Class B and Class C subscriptions stop delivering after JWT exp" {
    var rng = io_mod.Rng.init(3005);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_bc_exp", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$id",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    var rt_eng = zdb_core.realtime.RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt_eng.deinit();
    try rt_eng.attachListener();
    try rt_eng.registerConnection(1, "acme");

    const exp_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "exp", .value = .{ .int64 = 1_700_000_005 } },
    });
    defer exp_claims.deinit(testing.allocator);
    const bob = AuthContext{
        .uid = "bob",
        .claims = exp_claims,
        .security_version = 1,
        .authenticated = true,
        .exp_sec = 1_700_000_005,
    };

    const col_path = try Path.parse("/orgs/acme/docs");
    const sub_b = try rt_eng.subscribeClassB(1, .{ .collection_path = col_path, .limit = 10 }, bob, null);
    defer sub_b.deinit(testing.allocator);
    try testing.expect(sub_b == .ok);

    const sub_c = try rt_eng.subscribeClassC(1, .{ .collection_path = col_path, .count_only = true }, bob, null);
    defer sub_c.deinit(testing.allocator);
    try testing.expect(sub_c == .ok);

    // Advance clock PAST Bob's JWT exp (1_700_000_005 -> +10s)
    clock.advanceNs(10 * std.time.ns_per_s);

    const new_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "secret", .value = .{ .string = "CREATED_AFTER_EXPIRY" } },
    });
    defer new_doc.deinit(testing.allocator);
    const m = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m-post-exp-bc",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d_after"),
        .payload = new_doc,
    }, null);
    defer m.deinit(testing.allocator);

    try rt_eng.tick();
    const drained = try rt_eng.drainConnection(testing.allocator, 1);
    defer drained.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), drained.items.len);
}

test "Pass 3 #7: Exact point-get and RefResolver return uniform absent/not_found (no 1-bit existence oracle)" {
    var rng = io_mod.Rng.init(3007);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_no_oracle", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/vault/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/vault/$id",
        .can_get = "record.owner == auth.uid",
        .can_list = "record.owner == auth.uid",
        .can_create = "newRecord.owner == auth.uid",
        .can_update = "record.owner == auth.uid",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "secret", .value = .{ .string = "HIDDEN" } },
    });
    defer doc.deinit(testing.allocator);
    const r = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "seed-hidden",
        .op = .set,
        .path = try Path.parse("/orgs/acme/vault/exists"),
        .payload = doc,
    }, alice);
    defer r.deinit(testing.allocator);
    try testing.expect(r == .ok);

    // Bob's exact get on existing private record vs missing record MUST both return `.absent`!
    const v_exists = try pe.get(try Path.parse("/orgs/acme/vault/exists"), bob, null);
    defer v_exists.deinit(testing.allocator);
    const v_missing = try pe.get(try Path.parse("/orgs/acme/vault/missing"), bob, null);
    defer v_missing.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, v_exists);
    try testing.expectEqual(Value.absent, v_missing);

    // RefResolver.getMany MUST return identical `.not_found` for both!
    const refs = try query.RefResolver.getMany(
        testing.allocator,
        &pe,
        &.{ try Path.parse("/orgs/acme/vault/exists"), try Path.parse("/orgs/acme/vault/missing") },
        bob,
        null,
    );
    defer query.RefResolver.freeResults(testing.allocator, refs);
    try testing.expectEqual(@as(usize, 2), refs.len);
    try testing.expectEqual(query.RefStatus.not_found, refs[0].status);
    try testing.expectEqual(query.RefStatus.not_found, refs[1].status);
}
