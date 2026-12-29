const std = @import("std");
const testing = std.testing;
const core = @import("core");
const zdb_core = core;
const server = @import("server");
const zdb_server = server;

const model = core.model;
const codec = core.codec;
const io = core.io;
const io_mod = io;
const storage = core.storage;
const wire = codec.wire_codec;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const LsmEngine = storage.LsmEngine;

const http_ws = server.http_ws;
const config_mod = server.config;
const archive = server.archive;
const ServerConfig = config_mod.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const http_helpers = @import("support/http_helpers.zig");
const sendAll = http_helpers.sendAll;
const readAllHttp = http_helpers.readAllHttp;
const readUntilHttpEnd = http_helpers.readUntilHttpEnd;
const consumeHead = http_helpers.consumeHead;
const sendMaskedWsBinary = http_helpers.sendMaskedWsBinary;
const readNextWsPayload = http_helpers.readNextWsPayload;
const sendHttpJsonWithHost = http_helpers.sendHttpJsonWithHost;

test "archive: LocalObjectStoreServer HTTP backup and restore increments database_epoch and triggers client FORCE_RESYNC" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const store_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/objstore", .{&tmp.sub_path});
    defer testing.allocator.free(store_dir);
    const live_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/live_data", .{&tmp.sub_path});
    defer testing.allocator.free(live_dir);
    const restored_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/restored_data", .{&tmp.sub_path});
    defer testing.allocator.free(restored_dir);

    const obj_srv = try archive.LocalObjectStoreServer.start(testing.allocator, testing.io, store_dir, "127.0.0.1:0");
    const obj_thread = try std.Thread.spawn(.{}, archive.LocalObjectStoreServer.serve, .{obj_srv});
    defer {
        obj_srv.requestStop();
        obj_thread.join();
        obj_srv.destroy();
    }
    const archive_ep = try obj_srv.endpointAlloc(testing.allocator);
    defer testing.allocator.free(archive_ep);

    // Path traversal rejection on LocalObjectStoreServer
    var obj_client = try archive.ObjectStoreClient.initHttp(testing.allocator, testing.io, archive_ep, "zdb-bak");
    defer obj_client.deinit();
    try testing.expectError(error.InvalidPath, obj_client.putObject("../escape", "bad"));

    // Start live server and write pre-backup data
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        live_dir,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();
    const live_rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer live_rt.destroy();

    const pre_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 1 } },
    });
    defer pre_doc.deinit(testing.allocator);
    (try live_rt.partition_engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "pre-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = pre_doc,
    }, null)).deinit(testing.allocator);

    // Client subscribes before backup and captures cursor (epoch=1, rev=1)
    try live_rt.realtime_engine.registerConnection(1, "default");
    defer live_rt.realtime_engine.unsubscribeConnection(1);
    const sub_pre = try live_rt.realtime_engine.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, null);
    defer sub_pre.deinit(testing.allocator);
    try testing.expect(sub_pre == .ok);
    try testing.expectEqual(@as(u64, 1), sub_pre.ok.cursor.database_epoch);

    // Backup to LocalObjectStoreServer over HTTP
    const bsum = try archive.BackupManager.backupToStore(testing.allocator, &live_rt.lsm, &obj_client, "snap-1");
    defer bsum.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), bsum.database_epoch);

    // Write post-backup record (rev=2) on live DB that will be rolled back by restore
    (try live_rt.partition_engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "post-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_after"),
        .payload = pre_doc,
    }, null)).deinit(testing.allocator);

    // Restore into restored_dir -> database_epoch increments 1 -> 2
    const rsum = try archive.BackupManager.restoreFromStore(testing.allocator, testing.io, &obj_client, "snap-1", restored_dir);
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), rsum.previous_epoch);
    try testing.expectEqual(@as(u64, 2), rsum.new_epoch);

    var rest_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        restored_dir,
        "--allow-anonymous-dev",
    }, null);
    defer rest_cfg.deinit();
    const rest_rt = try ServerRuntime.create(testing.allocator, testing.io, rest_cfg);
    defer rest_rt.destroy();

    try testing.expectEqual(@as(u64, 2), rest_rt.partition_engine.databaseEpoch());
    try testing.expectEqual(@as(u64, 2), try rest_rt.partition_engine.readMetaU64("orgs", "database_epoch", 0, null));

    // Pre-backup data intact, post-backup write absent
    const got_p1 = try rest_rt.partition_engine.get(try Path.parse("/orgs/acme/posts/p1/v"), null, null);
    defer got_p1.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 1), got_p1.int64);
    try testing.expectEqual(Value.absent, try rest_rt.partition_engine.get(try Path.parse("/orgs/acme/posts/p_after"), null, null));

    // Client resuming with pre-restore Cursor(epoch=1) receives FORCE_RESYNC (epoch_changed)
    try rest_rt.realtime_engine.registerConnection(1, "default");
    defer rest_rt.realtime_engine.unsubscribeConnection(1);
    const resync_out = try rest_rt.realtime_engine.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, sub_pre.ok.cursor);
    defer resync_out.deinit(testing.allocator);
    try testing.expect(resync_out == .resync);
    try testing.expectEqual(ErrorCode.force_resync, resync_out.resync.code);
    try testing.expectEqual(wire.SubscribeResyncReason.epoch_changed, resync_out.resync.reason);

    // Client SyncPullReq over HttpWsServer with old epoch=1 receives ErrorResp(force_resync)
    var rest_srv = try HttpWsServer.bind(rest_rt);
    const rest_port = rest_srv.bound_port;
    const rest_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&rest_srv});
    defer {
        rest_srv.deinit();
        rest_th.join();
    }
    const rest_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(rest_port) };
    const ws = try rest_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer ws.close(testing.io);
    try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    const hend = try readUntilHttpEnd(&rx, testing.allocator, ws, testing.io);
    consumeHead(&rx, hend);

    var sp_payload: std.ArrayList(u8) = .empty;
    defer sp_payload.deinit(testing.allocator);
    try wire.writeBytes(&sp_payload, testing.allocator, "acme");
    try wire.writeU64Le(&sp_payload, testing.allocator, 1); // after_rev
    try sp_payload.append(testing.allocator, 1); // has_epoch=true
    try wire.writeU64Le(&sp_payload, testing.allocator, 1); // stale epoch=1
    const sp_frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 55, sp_payload.items);
    defer testing.allocator.free(sp_frame);
    try sendMaskedWsBinary(ws, testing.io, sp_frame);

    const sp_resp = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
    defer testing.allocator.free(sp_resp);
    const sp_hdr = try wire.FrameHeader.decode(sp_resp);
    try testing.expectEqual(wire.MsgType.error_resp, sp_hdr.msg_type);
    var epos: usize = wire.header_size;
    const er = try wire.decodeErrorResp(sp_resp, &epos, testing.allocator);
    defer er.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.force_resync, er.code);
}

test "archive: POST /admin/backup streams from pinned checkpoint with source_node_id and lineage_id without blocking traffic" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_backup", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--node-id=prod-node-7",
        "--dev",
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    var srv = try HttpWsServer.bind(rt);
    const th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.requestStop();
        th.join();
        srv.deinit();
    }
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(srv.bound_port) };
    const host = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{srv.bound_port});
    defer testing.allocator.free(host);

    // Seed initial documents so SSTables exist
    for (0..25) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/docs/d{d}\",\"op\":\"set\",\"payload\":{{\"idx\":{d},\"text\":\"streamed checkpoint payload {d}\"}}}}",
            .{ i, i, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/mutate", host, "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // Run concurrent writes + reads while POST /admin/backup streams the checkpoint
    var stop_traffic = std.atomic.Value(bool).init(false);
    var traffic_ok = std.atomic.Value(usize).init(0);
    var traffic_err = std.atomic.Value(usize).init(0);

    const TrafficCtx = struct {
        io: std.Io,
        addr: std.Io.net.IpAddress,
        host: []const u8,
        stop: *std.atomic.Value(bool),
        ok: *std.atomic.Value(usize),
        errs: *std.atomic.Value(usize),
    };
    const trafficFn = struct {
        fn run(ctx: TrafficCtx) void {
            var iter: usize = 0;
            while (!ctx.stop.load(.acquire) and iter < 40) : (iter += 1) {
                var body_buf: [256]u8 = undefined;
                const body = std.fmt.bufPrint(
                    &body_buf,
                    "{{\"path\":\"/docs/conc_{d}\",\"op\":\"set\",\"payload\":{{\"iter\":{d}}}}}",
                    .{ iter, iter },
                ) catch continue;
                const r = sendHttpJsonWithHost(std.heap.page_allocator, ctx.io, ctx.addr, "POST", "/admin/mutate", ctx.host, "", body) catch {
                    _ = ctx.errs.fetchAdd(1, .monotonic);
                    continue;
                };
                defer r.deinit(std.heap.page_allocator);
                if (r.status == 200) {
                    _ = ctx.ok.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.errs.fetchAdd(1, .monotonic);
                }
            }
        }
    }.run;

    const traffic_th = try std.Thread.spawn(.{}, trafficFn, .{TrafficCtx{
        .io = testing.io,
        .addr = addr,
        .host = host,
        .stop = &stop_traffic,
        .ok = &traffic_ok,
        .errs = &traffic_err,
    }});

    const bres = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/backup", host, "", "{}");
    defer bres.deinit(testing.allocator);
    stop_traffic.store(true, .release);
    traffic_th.join();

    try testing.expectEqual(@as(u16, 200), bres.status);
    try testing.expectEqual(@as(usize, 0), traffic_err.load(.acquire));
    try testing.expect(traffic_ok.load(.acquire) > 0);

    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, bres.body, .{});
    defer parsed.deinit();
    const backup_id = parsed.value.object.get("backup_id").?.string;
    try testing.expect(backup_id.len > 0);

    // Inspect backup_meta.json in local archive to confirm source_node_id & lineage_id are embedded
    const meta_json_path = try std.fmt.allocPrint(
        testing.allocator,
        "{s}/archive/zdb-backups/backups/{s}/backup_meta.json",
        .{ data_path, backup_id },
    );
    defer testing.allocator.free(meta_json_path);

    const meta_bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, meta_json_path, testing.allocator, .limited(64 * 1024));
    defer testing.allocator.free(meta_bytes);

    var meta_parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, meta_bytes, .{});
    defer meta_parsed.deinit();
    try testing.expectEqualStrings("prod-node-7", meta_parsed.value.object.get("source_node_id").?.string);
    const lineage_id = meta_parsed.value.object.get("lineage_id").?.string;
    try testing.expect(lineage_id.len > 0);
}

test "archive: explicit invalid archive_endpoint fails closed at ServerRuntime.create rather than silently disabling PITR" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path1 = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_bad_arch1", .{&tmp.sub_path});
    defer testing.allocator.free(data_path1);
    const data_path2 = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_bad_arch2", .{&tmp.sub_path});
    defer testing.allocator.free(data_path2);

    // 5a. Unsupported scheme (ftp://) fails closed with error.InvalidEndpoint
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=single-node",
            "--listen=127.0.0.1:0",
            "--data-dir",
            data_path1,
            "--archive-endpoint=ftp://invalid.archive.example/bucket",
            "--dev",
        }, null);
        defer cfg.deinit();

        const res = ServerRuntime.create(testing.allocator, testing.io, cfg);
        try testing.expectError(error.InvalidEndpoint, res);
    }

    // 5b. Malformed HTTP endpoint (bad port) fails closed
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=single-node",
            "--listen=127.0.0.1:0",
            "--data-dir",
            data_path2,
            "--archive-endpoint=http://127.0.0.1:notaport",
            "--dev",
        }, null);
        defer cfg.deinit();

        const res = ServerRuntime.create(testing.allocator, testing.io, cfg);
        try testing.expectError(error.InvalidEndpoint, res);
    }
}

test "archive: backup includes .log WALs and post-restore synced writes survive reopen when wal_min_segment > 1" {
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

test "restore CLI: --archive-signing-key-file verifies HMAC-signed backup and rejects wrong key file" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const base = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/cli_keyfile", .{&tmp.sub_path});
    defer testing.allocator.free(base);
    const src_path = try std.fmt.allocPrint(testing.allocator, "{s}/src", .{base});
    defer testing.allocator.free(src_path);
    const arch_path = try std.fmt.allocPrint(testing.allocator, "{s}/arch", .{base});
    defer testing.allocator.free(arch_path);
    const dst_ok = try std.fmt.allocPrint(testing.allocator, "{s}/dst_ok", .{base});
    defer testing.allocator.free(dst_ok);
    const dst_bad = try std.fmt.allocPrint(testing.allocator, "{s}/dst_bad", .{base});
    defer testing.allocator.free(dst_bad);
    const good_key_path = try std.fmt.allocPrint(testing.allocator, "{s}/good.key", .{base});
    defer testing.allocator.free(good_key_path);
    const bad_key_path = try std.fmt.allocPrint(testing.allocator, "{s}/bad.key", .{base});
    defer testing.allocator.free(bad_key_path);

    try std.Io.Dir.cwd().createDirPath(testing.io, src_path);

    // Write secret files with trailing CRLF / LF to verify trimming
    const hmac_secret = "restore-cli-hmac-signing-key-0123456789abcdef";
    {
        const f = try std.Io.Dir.cwd().createFile(testing.io, good_key_path, .{ .truncate = true });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, hmac_secret ++ "\r\n", 0);
    }
    {
        const f = try std.Io.Dir.cwd().createFile(testing.io, bad_key_path, .{ .truncate = true });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, "wrong-hmac-key-0123456789abcdef\n", 0);
    }

    // Create source DB and take an HMAC-signed backup
    var clock = io_mod.RealClock.init(testing.io);
    {
        var src_dir = try std.Io.Dir.cwd().openDir(testing.io, src_path, .{ .iterate = true });
        defer src_dir.close(testing.io);
        var src_io = io_mod.PosixStorageIO.init(testing.allocator, testing.io, src_dir);
        defer src_io.deinit();

        var lsm = try LsmEngine.open(testing.allocator, src_io.storageIO(), clock.clock(), ".", .{});
        defer lsm.close();
        _ = try lsm.applyBatch(&.{.{ .key = "\x01p1\x00\x00/k/signed\x00\x00", .value = "VERIFIED-BY-KEYFILE" }}, &.{}, true);

        var obj = try archive.ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_path, "zdb-backups");
        defer obj.deinit();
        try obj.setSigningKey(hmac_secret);
        const bsum = try archive.BackupManager.backupToStore(testing.allocator, &lsm, &obj, "snap-signed-keyfile");
        defer bsum.deinit(testing.allocator);
    }

    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();

    // 1. Wrong signing key file MUST fail closed with InvalidBackupSignature
    try testing.expectError(
        error.InvalidBackupSignature,
        server.restore_cli.runRestoreSubcommand(
            testing.allocator,
            testing.io,
            &.{
                "snap-signed-keyfile",
                "--data-dir",
                dst_bad,
                "--archive-endpoint",
                arch_path,
                "--archive-signing-key-file",
                bad_key_path,
            },
            &env,
        ),
    );

    // 2. Valid --archive-signing-key-file succeeds and restores the verified database
    try server.restore_cli.runRestoreSubcommand(
        testing.allocator,
        testing.io,
        &.{
            "snap-signed-keyfile",
            "--data-dir",
            dst_ok,
            "--archive-endpoint",
            arch_path,
            "--archive-signing-key-file",
            good_key_path,
        },
        &env,
    );

    var dst_dir = try std.Io.Dir.cwd().openDir(testing.io, dst_ok, .{ .iterate = true });
    defer dst_dir.close(testing.io);
    var dst_io = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dst_dir);
    defer dst_io.deinit();
    var lsm_restored = try LsmEngine.open(testing.allocator, dst_io.storageIO(), clock.clock(), ".", .{});
    defer lsm_restored.close();
    const got = (try lsm_restored.get("\x01p1\x00\x00/k/signed\x00\x00", null)).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("VERIFIED-BY-KEYFILE", got);
}
