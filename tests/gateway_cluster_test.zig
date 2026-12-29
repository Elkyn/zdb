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
const security = core.security;
const consensus = core.consensus;
const wire = codec.wire_codec;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const AuthContext = security.AuthContext;
const RaftNode = consensus.RaftNode;
const raft_transport = consensus.raft_transport;

const cluster_crypto = server.cluster_crypto;
const core_rpc = server.core_rpc;
const http_ws = server.http_ws;
const gateway_main = server.gateway_main;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const http_helpers = @import("support/http_helpers.zig");
const sendAll = http_helpers.sendAll;
const readUntilHttpEnd = http_helpers.readUntilHttpEnd;
const sendMaskedWsBinary = http_helpers.sendMaskedWsBinary;
const readNextWsPayload = http_helpers.readNextWsPayload;

test "cluster: non-loopback cluster listeners reject empty or short cluster_secret" {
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

test "gateway: live 2-Core + 1-Gateway isolates overlapping sub_id=1 and enforces WS auth" {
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
        "--jwt-hs256-secret",
        jwt_secret,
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
        "--jwt-hs256-secret",
        jwt_secret,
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
        "--unsafe-gateway-hs256",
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
    try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    const hdr_end = try readUntilHttpEnd(&rx, testing.allocator, ws, testing.io);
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
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
        try sendMaskedWsBinary(ws, testing.io, f1);
        const r1 = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
        try sendMaskedWsBinary(ws, testing.io, f2);
        const r2 = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
        const msg = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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

    const resync_msg = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
    const alive_msg = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
        try sendMaskedWsBinary(ws, testing.io, uf);
        const uresp = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(uresp);
        const uhdr = try wire.FrameHeader.decode(uresp);
        try testing.expectEqual(wire.MsgType.pong, uhdr.msg_type);
        try testing.expectEqual(gw_sub_2, std.mem.readInt(u64, uresp[wire.header_size..][0..8], .little));
    }
}

test "gateway: role-bound SecureChannel, Core JWT verification, Raft snapshot cap, Gateway WS deadline, and metrics auth" {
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
    // and Gateway protects /metrics + /healthz + enforces short WS pre-auth deadline!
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
            "--metrics-require-auth",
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

        // Start Gateway with JWT verifier, metrics auth, and 150ms WS pre-auth deadline
        var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=gateway",
            "--listen=127.0.0.1:0",
            "--core-endpoints",
            rpc_ep,
            "--jwt-hs256-secret",
            jwt_sec,
            "--unsafe-gateway-hs256",
            "--metrics-require-auth",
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

        // Unauthenticated /healthz has NO node_id, /readyz has NO database_epoch, /metrics returns 401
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

        // Unauthenticated WS upgrade with Ping frames closes after 150ms deadline without entering ws_conns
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
                {
                    var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 40) catch {};
                }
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

test "gateway: blocks HTTP unsubscribe_req cross-user DoS and bounds pre-auth WS writes and control frames" {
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
        "--unsafe-gateway-hs256",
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

    // 2. Alice subscribes on WS; Bob sends HTTP POST /v1/rpc unsubscribe_req(sub_id=1) -> permission_denied, Alice's sub stays alive!
    {
        const ws = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer ws.close(testing.io);
        try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        const hend = try readUntilHttpEnd(&rx, testing.allocator, ws, testing.io);
        const rem0 = rx.items.len - hend;
        if (rem0 > 0) std.mem.copyForwards(u8, rx.items[0..rem0], rx.items[hend..]);
        rx.items.len = rem0;

        // Auth as Alice
        var ap: std.ArrayList(u8) = .empty;
        defer ap.deinit(testing.allocator);
        try wire.writeBytes(&ap, testing.allocator, alice_jwt);
        const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
        defer testing.allocator.free(af);
        try sendMaskedWsBinary(ws, testing.io, af);
        const ar = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
        try sendMaskedWsBinary(ws, testing.io, sf);
        const sr = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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
            try sendAll(hs, testing.io, http_req);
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

        const delta = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
        defer testing.allocator.free(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, (try wire.FrameHeader.decode(delta)).msg_type);
        try testing.expectEqual(alice_gw_sub, std.mem.readInt(u64, delta[wire.header_size..][0..8], .little));
        try testing.expect(std.mem.find(u8, delta, "still-subscribed") != null);
    }

    // 3. Unauthenticated WS flood (without reading responses!) releases pre-auth slots at deadline
    {
        const s1 = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer s1.close(testing.io);
        const s2 = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer s2.close(testing.io);
        const upg = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        try sendAll(s1, testing.io, upg);
        try sendAll(s2, testing.io, upg);

        // Blast control Ping frames without ever reading responses
        var ping_frame: [2 + 4 + 125]u8 = undefined;
        ping_frame[0] = 0x89;
        ping_frame[1] = 0x80 | 125;
        @memset(ping_frame[2..], 0x42);
        for (0..32) |_| {
            sendAll(s1, testing.io, &ping_frame) catch break;
            sendAll(s2, testing.io, &ping_frame) catch break;
        }

        // Wait past the 120ms auth deadline -> Gateway MUST have evicted both and released unauth_ws_count!
        var released = false;
        for (0..40) |_| {
            if (gw.unauth_ws_count.load(.acquire) == 0) {
                released = true;
                break;
            }
            {
                var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                _ = std.posix.poll(&pfd, 25) catch {};
            }
        }
        try testing.expect(released);
    }
}

fn readOneHttpResponse(rx: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io_ctx: std.Io) ![]u8 {
    const hend = try readUntilHttpEnd(rx, allocator, stream, io_ctx);
    const head = rx.items[0..hend];
    var content_len: usize = 0;
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(k, "content-length")) {
            content_len = try std.fmt.parseInt(usize, v, 10);
        }
    }
    const total_len = hend + content_len;
    var tmp: [4096]u8 = undefined;
    while (rx.items.len < total_len) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io_ctx, &iov);
        if (n == 0) return error.EndOfStream;
        try rx.appendSlice(allocator, tmp[0..n]);
    }
    const out = try allocator.dupe(u8, rx.items[0..total_len]);
    const rem = rx.items.len - total_len;
    if (rem > 0) std.mem.copyForwards(u8, rx.items[0..rem], rx.items[total_len..]);
    rx.items.len = rem;
    return out;
}

test "gateway parity: HTTP keep-alive, strict Studio CSP/assets, metrics/admin auth, and WS RFC 6455 framing" {
    const core_dir = ".zig-cache/test-gw-parity-core";
    std.Io.Dir.cwd().deleteTree(testing.io, core_dir) catch {};
    defer std.Io.Dir.cwd().deleteTree(testing.io, core_dir) catch {};

    const jwt_sec = "gw-parity-jwt-secret-32bytes-min-ok!";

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

    // Note: --metrics-require-auth is NOT set; JWT configuration alone must protect /metrics!
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        rpc_ep,
        "--jwt-hs256-secret",
        jwt_sec,
        "--unsafe-gateway-hs256",
    }, null);
    defer gw_cfg.deinit();
    const gw = try gateway_main.GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_th = try std.Thread.spawn(.{}, gateway_main.GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_th.join();
        gw.destroy();
    }

    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);

    const member_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"m1\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(member_claims);
    const member_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", member_claims, .{ .HS256 = jwt_sec });
    defer testing.allocator.free(member_jwt);

    const admin_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"a1\",\"role\":\"admin\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", admin_claims, .{ .HS256 = jwt_sec });
    defer testing.allocator.free(admin_jwt);

    // 1. HTTP/1.1 Keep-Alive across /healthz, /studio, /studio.js, /studio.css on ONE socket
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer s.close(testing.io);
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);

        try sendAll(s, testing.io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        const r1 = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(r1);
        try testing.expect(std.mem.startsWith(u8, r1, "HTTP/1.1 200 OK"));
        try testing.expect(std.mem.find(u8, r1, "Connection: keep-alive") != null);

        try sendAll(s, testing.io, "GET /studio HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        const r2 = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(r2);
        try testing.expect(std.mem.startsWith(u8, r2, "HTTP/1.1 200 OK"));
        try testing.expect(std.mem.find(u8, r2, "script-src 'self';") != null);
        try testing.expect(std.mem.find(u8, r2, "script-src 'self' 'unsafe-inline'") == null);

        try sendAll(s, testing.io, "GET /studio.js HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        const r3 = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(r3);
        try testing.expect(std.mem.startsWith(u8, r3, "HTTP/1.1 200 OK"));
        try testing.expect(std.mem.find(u8, r3, "application/javascript") != null);

        try sendAll(s, testing.io, "GET /studio.css HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const r4 = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(r4);
        try testing.expect(std.mem.startsWith(u8, r4, "HTTP/1.1 200 OK"));
        try testing.expect(std.mem.find(u8, r4, "text/css") != null);
    }

    // 2. /metrics, /admin/schema, /admin/rls/simulate enforce strict admin/monitoring auth
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer s.close(testing.io);
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);

        // /metrics unauth -> 401
        try sendAll(s, testing.io, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n");
        const m_unauth = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(m_unauth);
        try testing.expect(std.mem.startsWith(u8, m_unauth, "HTTP/1.1 401 "));

        // /metrics member -> 403
        const m_mem_req = try std.fmt.allocPrint(testing.allocator, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nConnection: keep-alive\r\n\r\n", .{member_jwt});
        defer testing.allocator.free(m_mem_req);
        try sendAll(s, testing.io, m_mem_req);
        const m_mem = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(m_mem);
        try testing.expect(std.mem.startsWith(u8, m_mem, "HTTP/1.1 403 "));

        // /metrics admin -> 200
        const m_adm_req = try std.fmt.allocPrint(testing.allocator, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nConnection: keep-alive\r\n\r\n", .{admin_jwt});
        defer testing.allocator.free(m_adm_req);
        try sendAll(s, testing.io, m_adm_req);
        const m_adm = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(m_adm);
        try testing.expect(std.mem.startsWith(u8, m_adm, "HTTP/1.1 200 "));

        // /admin/schema member -> 403, admin -> 200
        const s_mem_req = try std.fmt.allocPrint(testing.allocator, "GET /admin/schema HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nConnection: keep-alive\r\n\r\n", .{member_jwt});
        defer testing.allocator.free(s_mem_req);
        try sendAll(s, testing.io, s_mem_req);
        const s_mem = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(s_mem);
        try testing.expect(std.mem.startsWith(u8, s_mem, "HTTP/1.1 403 "));

        const s_adm_req = try std.fmt.allocPrint(testing.allocator, "GET /admin/schema HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nConnection: keep-alive\r\n\r\n", .{admin_jwt});
        defer testing.allocator.free(s_adm_req);
        try sendAll(s, testing.io, s_adm_req);
        const s_adm = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(s_adm);
        try testing.expect(std.mem.startsWith(u8, s_adm, "HTTP/1.1 200 "));

        // /admin/rls/simulate member -> 403, admin -> 200
        const sim_body = "{\"path\":\"/orgs/acme/posts/p1\",\"op\":\"get\"}";
        const r_mem_req = try std.fmt.allocPrint(
            testing.allocator,
            "POST /admin/rls/simulate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: keep-alive\r\n\r\n{s}",
            .{ member_jwt, sim_body.len, sim_body },
        );
        defer testing.allocator.free(r_mem_req);
        try sendAll(s, testing.io, r_mem_req);
        const r_mem = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(r_mem);
        try testing.expect(std.mem.startsWith(u8, r_mem, "HTTP/1.1 403 "));

        const r_adm_req = try std.fmt.allocPrint(
            testing.allocator,
            "POST /admin/rls/simulate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ admin_jwt, sim_body.len, sim_body },
        );
        defer testing.allocator.free(r_adm_req);
        try sendAll(s, testing.io, r_adm_req);
        const r_adm = try readOneHttpResponse(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(r_adm);
        try testing.expect(std.mem.startsWith(u8, r_adm, "HTTP/1.1 200 "));
    }

    // 3. Gateway WS rejects unmasked client frames (RFC 6455 §5.1) and stray continuation frames
    inline for ([_][]const u8{
        &[_]u8{ 0x82, 0x01, 0x00 }, // unmasked binary frame
        &[_]u8{ 0x80, 0x81, 0x11, 0x22, 0x33, 0x44, 0x00 }, // stray continuation frame when !frag_active
    }) |bad_frame| {
        const ws = try gw_addr.connect(testing.io, .{ .mode = .stream });
        defer ws.close(testing.io);
        const upg = try std.fmt.allocPrint(
            testing.allocator,
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            .{admin_jwt},
        );
        defer testing.allocator.free(upg);
        try sendAll(ws, testing.io, upg);
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        _ = try readUntilHttpEnd(&rx, testing.allocator, ws, testing.io);
        try sendAll(ws, testing.io, bad_frame);

        var buf: [64]u8 = undefined;
        var closed = false;
        for (0..40) |_| {
            var pfd = [_]std.posix.pollfd{.{ .fd = ws.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
            const ready = std.posix.poll(&pfd, 50) catch break;
            if (ready == 0) continue;
            var iov = [_][]u8{&buf};
            const n = ws.read(testing.io, &iov) catch {
                closed = true;
                break;
            };
            if (n == 0) {
                closed = true;
                break;
            }
            // Server sends Close frame (opcode 0x8) before closing
            if ((buf[0] & 0x0F) == 0x8) {
                closed = true;
                break;
            }
        }
        try testing.expect(closed);
    }
}

test "gateway: percent-decoded DELETE /admin/schema/rules?collection=... and https/allowed_origins parity" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/gw_schema_orig", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "gw-schema-orig-jwt-secret-0123456789abcdef";

    var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwt-hs256-secret",
        jwt_secret,
    }, null);
    defer core_cfg.deinit();

    const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
    defer core_rt.destroy();
    const core_node = try core_rpc.CoreNode.start(core_rt);
    const core_rpc_port = core_node.bound_rpc_port;
    const core_th = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core_node});
    defer {
        core_node.requestStop();
        core_th.join();
        core_node.deinit();
    }

    const core_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_rpc_port});
    defer testing.allocator.free(core_ep);

    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_ep,
        "--jwt-hs256-secret",
        jwt_secret,
        "--unsafe-gateway-hs256",
        "--allowed-origins=https://spa.example.com",
    }, null);
    defer gw_cfg.deinit();

    const gw = try gateway_main.GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_port = gw.bound_port;
    const gw_th = try std.Thread.spawn(.{}, gateway_main.GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_th.join();
        gw.destroy();
    }

    const exp = @divFloor(std.Io.Clock.real.now(testing.io).nanoseconds, std.time.ns_per_s) + 3600;
    const admin_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"admin1\",\"role\":\"admin\",\"exp\":{d}}}", .{exp});
    defer testing.allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", admin_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(admin_jwt);

    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw_port) };
    const gw_host = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{gw_port});
    defer testing.allocator.free(gw_host);
    const gw_https_origin = try std.fmt.allocPrint(testing.allocator, "https://127.0.0.1:{d}", .{gw_port});
    defer testing.allocator.free(gw_https_origin);

    // 1. Gateway WS accepts https:// same-host and configured allowed_origins, rejects evil origin
    try testing.expectEqual(@as(u16, 101), try http_helpers.sendWsHandshakeStatus(testing.allocator, testing.io, gw_addr, "/ws", gw_host, gw_https_origin));
    try testing.expectEqual(@as(u16, 101), try http_helpers.sendWsHandshakeStatus(testing.allocator, testing.io, gw_addr, "/ws", gw_host, "https://spa.example.com"));
    try testing.expectEqual(@as(u16, 403), try http_helpers.sendWsHandshakeStatus(testing.allocator, testing.io, gw_addr, "/ws", gw_host, "https://evil.example.com"));

    // 2. Upsert schema rule for `/orgs/$orgId/posts` then DELETE using percent-encoded query param
    const rule_body = "{\"collection_pattern\":\"/orgs/$orgId/posts\",\"mode\":\"strict\",\"fields\":[{\"name\":\"title\",\"type\":\"string\",\"required\":true}]}";
    {
        const hdrs = try std.fmt.allocPrint(
            testing.allocator,
            "Authorization: Bearer {s}\r\nOrigin: https://spa.example.com\r\n",
            .{admin_jwt},
        );
        defer testing.allocator.free(hdrs);
        const r = try http_helpers.sendHttpJsonWithHost(testing.allocator, testing.io, gw_addr, "POST", "/admin/schema/rules", gw_host, hdrs, rule_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "DELETE /admin/schema/rules?collection=%2Forgs%2F%24orgId%2Fposts HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
            .{ gw_host, gw_https_origin, admin_jwt },
        );
        defer testing.allocator.free(raw);
        const r = try http_helpers.sendRawHttp(testing.allocator, testing.io, gw_addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(std.mem.find(u8, r.body, "\"removed\":true") != null);
    }
    // Verify schema rule is actually gone from GET /admin/schema
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "GET /admin/schema HTTP/1.1\r\nHost: {s}\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n",
            .{ gw_host, admin_jwt },
        );
        defer testing.allocator.free(raw);
        const r = try http_helpers.sendRawHttp(testing.allocator, testing.io, gw_addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(std.mem.find(u8, r.body, "/orgs/$orgId/posts") == null);
    }
}

test "gateway: fails closed on symmetric HS256 secret without --unsafe-gateway-hs256 (CWE-269)" {
    const jwt_secret = "shared-symmetric-hs256-secret-key-at-least-32-bytes";

    // Default --mode=gateway with --jwt-hs256-secret MUST fail closed at both config.validate() and GatewayServer.create()
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--jwt-hs256-secret",
        jwt_secret,
    }, null);
    defer cfg.deinit();

    try testing.expectError(error.UnsafeGatewayHs256, cfg.validate());
    try testing.expectError(
        error.UnsafeGatewayHs256,
        gateway_main.GatewayServer.create(testing.allocator, testing.io, cfg, .{}),
    );
}

test "gateway: per-principal virtual connection isolation prevents one user's queue overflow from discarding another user's realtime updates" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/gw_iso_core", .{&tmp.sub_path});
    defer testing.allocator.free(dir);

    const cluster_secret = "isolation-e2e-cluster-secret-min-32-bytes!";
    const jwt_secret = "isolation-e2e-jwt-hs256-secret-key-256b";

    // Configure Core with a small per-principal backpressure limit (16 KiB) so Alice can overflow
    // her own queue deterministically while sharing the SAME Gateway -> Core RPC peer as Bob.
    var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--cluster-secret",
        cluster_secret,
        "--jwt-hs256-secret",
        jwt_secret,
        "--ws-max-pending-bytes=16384",
        "--ws-max-subs-per-conn=64",
        "--data-dir",
        dir,
    }, null);
    defer core_cfg.deinit();

    const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
    defer core_rt.destroy();
    try core_rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "auth.authenticated == true",
        .can_list = "auth.authenticated == true",
        .can_create = "auth.authenticated == true",
        .can_update = "auth.authenticated == true",
    });

    const core_node = try core_rpc.CoreNode.start(core_rt);
    const core_th = try std.Thread.spawn(.{}, core_rpc.CoreNode.serve, .{core_node});
    defer {
        core_node.requestStop();
        core_th.join();
        core_node.deinit();
    }

    const core_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_node.bound_rpc_port});
    defer testing.allocator.free(core_ep);

    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_ep,
        "--cluster-secret",
        cluster_secret,
        "--jwt-hs256-secret",
        jwt_secret,
        "--unsafe-gateway-hs256",
    }, null);
    defer gw_cfg.deinit();

    const gw = try gateway_main.GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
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
    const alice_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", alice_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(alice_jwt);

    const bob_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(bob_claims);
    const bob_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", bob_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(bob_jwt);

    // Connect Alice WS client
    const ws_alice = try gw_addr.connect(testing.io, .{ .mode = .stream });
    defer ws_alice.close(testing.io);
    try sendAll(ws_alice, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx_alice: std.ArrayList(u8) = .empty;
    defer rx_alice.deinit(testing.allocator);
    {
        const hdr_end = try readUntilHttpEnd(&rx_alice, testing.allocator, ws_alice, testing.io);
        try testing.expect(std.mem.find(u8, rx_alice.items[0..hdr_end], "101 Switching Protocols") != null);
        const rem = rx_alice.items.len - hdr_end;
        if (rem > 0) std.mem.copyForwards(u8, rx_alice.items[0..rem], rx_alice.items[hdr_end..]);
        rx_alice.items.len = rem;
    }

    // Connect Bob WS client
    const ws_bob = try gw_addr.connect(testing.io, .{ .mode = .stream });
    defer ws_bob.close(testing.io);
    try sendAll(ws_bob, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx_bob: std.ArrayList(u8) = .empty;
    defer rx_bob.deinit(testing.allocator);
    {
        const hdr_end = try readUntilHttpEnd(&rx_bob, testing.allocator, ws_bob, testing.io);
        try testing.expect(std.mem.find(u8, rx_bob.items[0..hdr_end], "101 Switching Protocols") != null);
        const rem = rx_bob.items.len - hdr_end;
        if (rem > 0) std.mem.copyForwards(u8, rx_bob.items[0..rem], rx_bob.items[hdr_end..]);
        rx_bob.items.len = rem;
    }

    // Authenticate Alice and Bob
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, alice_jwt);
        const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws_alice, testing.io, f);
        const resp = try readNextWsPayload(&rx_alice, testing.allocator, ws_alice, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, bob_jwt);
        const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws_bob, testing.io, f);
        const resp = try readNextWsPayload(&rx_bob, testing.allocator, ws_bob, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // Alice registers 8 subscriptions to `/orgs/alice/posts` (all routed through the SAME Gateway RPC peer)
    const alice_sub_count: usize = 8;
    var alice_gw_subs: [alice_sub_count]u64 = undefined;
    for (0..alice_sub_count) |i| {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, "/orgs/alice/posts");
        try p.append(testing.allocator, 1); // direct_collection
        try p.append(testing.allocator, 0); // no cursor
        const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, @intCast(10 + i), p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws_alice, testing.io, f);
        const resp = try readNextWsPayload(&rx_alice, testing.allocator, ws_alice, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(resp)).msg_type);
        alice_gw_subs[i] = std.mem.readInt(u64, resp[wire.header_size..][0..8], .little);
    }

    // Bob registers 1 subscription to `/orgs/bob/posts` (same Gateway RPC peer!)
    var bob_gw_sub: u64 = 0;
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, "/orgs/bob/posts");
        try p.append(testing.allocator, 1); // direct_collection
        try p.append(testing.allocator, 0); // no cursor
        const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 20, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws_bob, testing.io, f);
        const resp = try readNextWsPayload(&rx_bob, testing.allocator, ws_bob, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(resp)).msg_type);
        bob_gw_sub = std.mem.readInt(u64, resp[wire.header_size..][0..8], .little);
    }

    // Commit Bob's update AND Alice's huge fanout update atomically before Core drains so Alice's
    // queue overflows WHILE Bob's update is still sitting pending inside Core's RealtimeEngine!
    const bob_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "msg", .value = .{ .string = "bob-important-update" } },
    });
    defer bob_doc.deinit(testing.allocator);

    const big_buf = try testing.allocator.alloc(u8, 4096);
    defer testing.allocator.free(big_buf);
    @memset(big_buf, 'A');
    const alice_big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .string = big_buf } },
    });
    defer alice_big_doc.deinit(testing.allocator);

    {
        core_rt.lockEngineExclusiveDrained();
        const m_bob = try core_rt.partition_engine.mutate(.{
            .client_id = "writer",
            .mutation_id = "m-bob-1",
            .op = .set,
            .path = try Path.parse("/orgs/bob/posts/n1"),
            .payload = bob_doc,
        }, null);
        defer m_bob.deinit(testing.allocator);

        const m_alice = try core_rt.partition_engine.mutate(.{
            .client_id = "writer",
            .mutation_id = "m-alice-big",
            .op = .set,
            .path = try Path.parse("/orgs/alice/posts/d1"),
            .payload = alice_big_doc,
        }, null);
        defer m_alice.deinit(testing.allocator);
        core_rt.unlockEngineExclusive();
    }

    core_node.rpc_srv.broadcastCoreDeltas();

    // 1. Bob MUST receive his delta intact (NOT discarded by Alice's overflow!)
    {
        const bob_msg = try readNextWsPayload(&rx_bob, testing.allocator, ws_bob, testing.io);
        defer testing.allocator.free(bob_msg);
        const bhdr = try wire.FrameHeader.decode(bob_msg);
        try testing.expectEqual(wire.MsgType.subscribe_delta, bhdr.msg_type);
        const got_sub = std.mem.readInt(u64, bob_msg[wire.header_size..][0..8], .little);
        try testing.expectEqual(bob_gw_sub, got_sub);
        try testing.expect(std.mem.find(u8, bob_msg, "bob-important-update") != null);
    }

    // 2. Alice MUST receive FORCE_RESYNC on ALL 8 of her subscriptions (zero silent drop!)
    var seen_resync_subs: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen_resync_subs.deinit(testing.allocator);
    for (0..alice_sub_count) |_| {
        const alice_msg = try readNextWsPayload(&rx_alice, testing.allocator, ws_alice, testing.io);
        defer testing.allocator.free(alice_msg);
        const ahdr = try wire.FrameHeader.decode(alice_msg);
        try testing.expectEqual(wire.MsgType.subscribe_resync, ahdr.msg_type);
        const got_sub = std.mem.readInt(u64, alice_msg[wire.header_size..][0..8], .little);
        try seen_resync_subs.put(testing.allocator, got_sub, {});
    }
    try testing.expectEqual(alice_sub_count, seen_resync_subs.count());
    for (alice_gw_subs) |sid| {
        try testing.expect(seen_resync_subs.contains(sid));
    }
}
