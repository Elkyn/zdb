const std = @import("std");
const testing = std.testing;
const zdb_core = @import("core");
const server = @import("server");

const model = zdb_core.model;
const codec = zdb_core.codec;
const security = zdb_core.security;
const http_ws = server.http_ws;

const Path = model.Path;
const Value = model.Value;
const wire = codec.wire_codec;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

fn sendAllTcp(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

const KeepAliveHttpResp = struct {
    status: u16,
    headers: []u8,
    body: []u8,

    fn deinit(self: KeepAliveHttpResp, allocator: std.mem.Allocator) void {
        allocator.free(self.headers);
        allocator.free(self.body);
    }
};

fn readOneHttpResponse(
    allocator: std.mem.Allocator,
    rx: *std.ArrayList(u8),
    stream: std.Io.net.Stream,
    io: std.Io,
) !KeepAliveHttpResp {
    var tmp: [4096]u8 = undefined;
    var hdr_end: ?usize = std.mem.find(u8, rx.items, "\r\n\r\n");
    while (hdr_end == null) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
        hdr_end = std.mem.find(u8, rx.items, "\r\n\r\n");
    }
    const hend = hdr_end.? + 4;
    const headers_copy = try allocator.dupe(u8, rx.items[0..hend]);
    errdefer allocator.free(headers_copy);

    // Parse status code & Content-Length
    var lines = std.mem.splitSequence(u8, headers_copy, "\r\n");
    const status_line = lines.next() orelse return error.InvalidHttpResponse;
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    _ = parts.next();
    const status_str = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, status_str, 10);

    var content_len: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_len = try std.fmt.parseInt(usize, val, 10);
        }
    }

    while (rx.items.len < hend + content_len) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
    }

    const body_copy = try allocator.dupe(u8, rx.items[hend .. hend + content_len]);
    const total = hend + content_len;
    const rem = rx.items.len - total;
    if (rem > 0) {
        std.mem.copyForwards(u8, rx.items[0..rem], rx.items[total..]);
    }
    rx.items.len = rem;

    return .{
        .status = status,
        .headers = headers_copy,
        .body = body_copy,
    };
}

fn sendHttpJson(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    bearer: ?[]const u8,
    body: []const u8,
) !KeepAliveHttpResp {
    const s = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer s.close(io);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(allocator, "{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n", .{
        method, target, body.len,
    });
    if (bearer) |tok| {
        try req.print(allocator, "Authorization: Bearer {s}\r\n", .{tok});
    }
    try req.appendSlice(allocator, "\r\n");
    try req.appendSlice(allocator, body);
    try sendAllTcp(s, io, req.items);

    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(allocator);
    return readOneHttpResponse(allocator, &rx, s, io);
}

fn sendMaskedWsBinary(stream: std.Io.net.Stream, io: std.Io, payload: []const u8) !void {
    const mask_key = [4]u8{ 0x13, 0x37, 0xCA, 0xFE };
    var hdr: [14]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x82; // FIN + binary
    if (payload.len < 126) {
        hdr[1] = 0x80 | @as(u8, @intCast(payload.len));
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 0x80 | 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 0x80 | 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }
    @memcpy(hdr[hlen..][0..4], &mask_key);
    hlen += 4;

    const masked = try testing.allocator.alloc(u8, payload.len);
    defer testing.allocator.free(masked);
    for (payload, 0..) |b, i| masked[i] = b ^ mask_key[i & 3];

    try sendAllTcp(stream, io, hdr[0..hlen]);
    if (masked.len > 0) try sendAllTcp(stream, io, masked);
}

fn readNextWsPayloadTimeout(
    rx: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    stream: std.Io.net.Stream,
    io: std.Io,
    timeout_ms: i32,
) !?[]u8 {
    var tmp: [4096]u8 = undefined;
    var waited_ms: i32 = 0;
    while (true) {
        if (http_ws.parseWsFrame(rx.items)) |parsed| {
            const copy = try allocator.dupe(u8, parsed.payload);
            const rem = rx.items.len - parsed.total_len;
            if (rem > 0) std.mem.copyForwards(u8, rx.items[0..rem], rx.items[parsed.total_len..]);
            rx.items.len = rem;
            return copy;
        } else |err| switch (err) {
            error.NeedMoreData => {},
            else => return err,
        }

        if (waited_ms >= timeout_ms) return null;
        const step = @min(@as(i32, 20), timeout_ms - waited_ms);
        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&fds, step);
        if (ready == 0) {
            waited_ms += step;
            continue;
        }
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
    }
}

fn connectAndUpgradeWs(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    ws_path: []const u8,
    rx: *std.ArrayList(u8),
) !std.Io.net.Stream {
    const s = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    errdefer s.close(io);
    const req = try std.fmt.allocPrint(
        allocator,
        "GET {s} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        .{ws_path},
    );
    defer allocator.free(req);
    try sendAllTcp(s, io, req);

    var tmp: [1024]u8 = undefined;
    while (std.mem.find(u8, rx.items, "\r\n\r\n") == null) {
        var iov = [_][]u8{&tmp};
        const n = try s.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
    }
    const hend = std.mem.find(u8, rx.items, "\r\n\r\n").? + 4;
    try testing.expect(std.mem.find(u8, rx.items[0..hend], "101 Switching Protocols") != null);
    const rem = rx.items.len - hend;
    if (rem > 0) std.mem.copyForwards(u8, rx.items[0..rem], rx.items[hend..]);
    rx.items.len = rem;
    return s;
}

fn encodeMutateSetFrame(
    allocator: std.mem.Allocator,
    req_id: u32,
    client_id: []const u8,
    mutation_id: []const u8,
    path_str: []const u8,
    payload: Value,
) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    try wire.writeBytes(&buf, allocator, client_id);
    try wire.writeBytes(&buf, allocator, mutation_id);
    try wire.writeU64Le(&buf, allocator, 0); // base_revision
    try buf.append(allocator, 0); // has_gen = 0
    try buf.append(allocator, @backingInt(model.MutationOp.set));
    try wire.writeBytes(&buf, allocator, path_str);
    try wire.encodeValue(&buf, allocator, payload);
    try wire.writeU64Le(&buf, allocator, 0);
    try wire.writeU64Le(&buf, allocator, 0);
    return wire.encodeFrame(allocator, .mutate_req, 0, req_id, buf.items);
}

fn encodeExactGetFrame(allocator: std.mem.Allocator, req_id: u32, path_str: []const u8) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    try wire.writeBytes(&buf, allocator, path_str);
    try buf.append(allocator, 0x20); // exact_get
    try wire.writeU32Le(&buf, allocator, 0); // filters
    try wire.writeU32Le(&buf, allocator, 0); // order_by
    try wire.writeU32Le(&buf, allocator, 0); // projection
    try wire.writeU32Le(&buf, allocator, 0); // include_refs
    return wire.encodeFrame(allocator, .query_req, 0, req_id, buf.items);
}

fn makeJwt(allocator: std.mem.Allocator, secret: []const u8, uid: []const u8, is_admin: bool, exp_sec: i64) ![]u8 {
    const claims = if (is_admin)
        try std.fmt.allocPrint(allocator, "{{\"sub\":\"{s}\",\"role\":\"admin\",\"exp\":{d}}}", .{ uid, exp_sec })
    else
        try std.fmt.allocPrint(allocator, "{{\"sub\":\"{s}\",\"role\":\"user\",\"exp\":{d}}}", .{ uid, exp_sec });
    defer allocator.free(claims);
    return security.signCompactJwt(allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", claims, .{ .HS256 = secret });
}

// ============================================================================
// Test 1: Concurrent multi-thread readers & writers through ServerRuntime
// ============================================================================
test "Wave 3 #1: Concurrent MVCC readers & group-commit writers through ServerRuntime + LsmStats in /metrics" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_conc", .{&tmp.sub_path});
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

    // Seed 32 SSTable records and flush to L0 so readers exercise the shared SLRU BlockCache
    for (0..32) |i| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/s_{d}", .{i});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "idx", .value = .{ .int64 = @intCast(i) } },
            .{ .key = "tag", .value = .{ .string = "seeded-sst-record-payload-for-block-cache" } },
        });
        defer doc.deinit(testing.allocator);
        const frame = try encodeMutateSetFrame(testing.allocator, @intCast(i + 1), "seeder", mid, pstr, doc);
        defer testing.allocator.free(frame);
        const resp = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }
    rt.lockEngineExclusive();
    try rt.lsm.flush();
    rt.unlockEngineExclusive();

    // Launch 4 concurrent writers + 4 concurrent readers through ServerRuntime
    const num_writers = 4;
    const writes_per_thread = 20;
    const num_readers = 4;
    const reads_per_thread = 40;

    var failed_ops = std.atomic.Value(usize).init(0);

    const WriterCtx = struct {
        rt: *ServerRuntime,
        tid: usize,
        failed: *std.atomic.Value(usize),
        fn run(ctx: @This()) void {
            const alloc = std.heap.page_allocator;
            for (0..writes_per_thread) |i| {
                var pbuf: [64]u8 = undefined;
                var mbuf: [64]u8 = undefined;
                const pstr = std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/w{d}_d{d}", .{ ctx.tid, i }) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                const mid = std.fmt.bufPrint(&mbuf, "w{d}-m{d}", .{ ctx.tid, i }) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                const expected_val: i64 = @intCast(ctx.tid * 1000 + i);
                const doc = model.buildCanonicalObject(alloc, &.{
                    .{ .key = "v", .value = .{ .int64 = expected_val } },
                }) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer doc.deinit(alloc);
                const frame = encodeMutateSetFrame(alloc, @intCast(i + 1), "writer", mid, pstr, doc) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(frame);
                const resp = ctx.rt.handleWireFrame(alloc, frame, null, null) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(resp);
                const hdr = wire.FrameHeader.decode(resp) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                if (hdr.msg_type != .mutate_resp) {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                }
            }
        }
    };

    const ReaderCtx = struct {
        rt: *ServerRuntime,
        tid: usize,
        failed: *std.atomic.Value(usize),
        fn run(ctx: @This()) void {
            const alloc = std.heap.page_allocator;
            for (0..reads_per_thread) |i| {
                var pbuf: [64]u8 = undefined;
                const pstr = std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/s_{d}", .{(ctx.tid * 7 + i) % 32}) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                const frame = encodeExactGetFrame(alloc, @intCast(i + 1), pstr) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(frame);
                const resp = ctx.rt.handleWireFrame(alloc, frame, null, null) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(resp);
                const hdr = wire.FrameHeader.decode(resp) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                if (hdr.msg_type != .query_resp) {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                }
            }
        }
    };

    var w_threads: [num_writers]std.Thread = undefined;
    var r_threads: [num_readers]std.Thread = undefined;
    for (0..num_writers) |t| {
        w_threads[t] = try std.Thread.spawn(.{}, WriterCtx.run, .{WriterCtx{ .rt = rt, .tid = t, .failed = &failed_ops }});
    }
    for (0..num_readers) |t| {
        r_threads[t] = try std.Thread.spawn(.{}, ReaderCtx.run, .{ReaderCtx{ .rt = rt, .tid = t, .failed = &failed_ops }});
    }
    for (w_threads) |th| th.join();
    for (r_threads) |th| th.join();

    try testing.expectEqual(@as(usize, 0), failed_ops.load(.acquire));

    // Verify 0 lost writes and 0 data corruption across all 80 concurrent writes
    rt.lockEngineShared();
    for (0..num_writers) |t| {
        for (0..writes_per_thread) |i| {
            var pbuf: [64]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/w{d}_d{d}/v", .{ t, i });
            const val = try rt.partition_engine.get(try Path.parse(pstr), null, null);
            defer val.deinit(testing.allocator);
            try testing.expectEqual(@as(i64, @intCast(t * 1000 + i)), val.int64);
        }
    }
    const lstats = rt.lsm.stats();
    rt.unlockEngineShared();

    try testing.expect(lstats.block_cache_hits > 0);
    try testing.expect(lstats.group_commit_batches >= 32 + num_writers * writes_per_thread);
    try testing.expect(lstats.group_commit_fsyncs > 0);

    // Verify /metrics?format=json and Prometheus /metrics expose all Wave 3 LsmStats fields
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    {
        const mjson = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/metrics?format=json", null, "");
        defer mjson.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), mjson.status);
        try testing.expect(std.mem.find(u8, mjson.body, "\"block_cache_hits\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"block_cache_misses\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"block_cache_evictions\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"block_cache_bytes\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"group_commit_batches\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"group_commit_fsyncs\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"group_commit_max_group_size\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"bg_flushes_completed\":") != null);
        try testing.expect(std.mem.find(u8, mjson.body, "\"bg_compactions_completed\":") != null);
    }
    {
        const mprom = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/metrics", null, "");
        defer mprom.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), mprom.status);
        try testing.expect(std.mem.find(u8, mprom.body, "block_cache_hits ") != null);
        try testing.expect(std.mem.find(u8, mprom.body, "group_commit_batches ") != null);
        try testing.expect(std.mem.find(u8, mprom.body, "bg_flushes_completed ") != null);
        try testing.expect(std.mem.find(u8, mprom.body, "bg_compactions_completed ") != null);
    }
}

// ============================================================================
// Test 2: RealtimeEngine Class B filtered+sorted+limited live subscription
// ============================================================================
test "Wave 3 #2: RealtimeEngine Class B filtered+sorted+limited live subscription with RLS & top-K eviction/promotion" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_rt_classb", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const secret = "wave3-realtime-classb-jwt-secret-256b";
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwt-hs256-secret",
        secret,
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

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const exp_sec: i64 = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s) + 3600;
    const admin_jwt = try makeJwt(testing.allocator, secret, "admin", true, exp_sec);
    defer testing.allocator.free(admin_jwt);
    const alice_jwt = try makeJwt(testing.allocator, secret, "alice", false, exp_sec);
    defer testing.allocator.free(alice_jwt);
    const bob_jwt = try makeJwt(testing.allocator, secret, "bob", false, exp_sec);
    defer testing.allocator.free(bob_jwt);

    // 1. Register RLS policy on /orgs/$orgId/posts/$postId (Alice only sees her own posts) and /orgs/$orgId/users/$userId (idle sub)
    {
        const rls_body =
            \\{"pattern":"/orgs/$orgId/posts/$postId","can_get":"record.owner == auth.uid","can_list":"record.owner == auth.uid","can_create":"auth.authenticated","can_update":"auth.authenticated","can_delete":"auth.authenticated"}
        ;
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/rls", admin_jwt, rls_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        const rls_users =
            \\{"pattern":"/orgs/$orgId/users/$userId","can_get":"auth.authenticated","can_list":"auth.authenticated","can_create":"auth.authenticated","can_update":"auth.authenticated","can_delete":"auth.authenticated"}
        ;
        const r2 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/rls", admin_jwt, rls_users);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);
    }

    // 2. Create ready index on (status ASC, score DESC) for Class B query
    {
        const idx_body =
            \\{"name":"posts_status_score","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"composite","fields":[{"name":"status","direction":"asc"},{"name":"score","direction":"desc"}]}
        ;
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/index", admin_jwt, idx_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 3. Seed 3 Alice open posts (scores 100, 80, 60)
    const seeds = [_]struct { path: []const u8, score: i64 }{
        .{ .path = "/orgs/acme/posts/t1", .score = 100 },
        .{ .path = "/orgs/acme/posts/t2", .score = 80 },
        .{ .path = "/orgs/acme/posts/t3", .score = 60 },
    };
    for (seeds) |s| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"{s}\",\"op\":\"set\",\"payload\":{{\"owner\":\"alice\",\"status\":\"open\",\"score\":{d}}}}}",
            .{ s.path, s.score },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 4. Connect WS1 (Alice, Class B top-2 open posts by score DESC) & WS2 (Alice, idle sub on /orgs/acme/users)
    var rx1: std.ArrayList(u8) = .empty;
    defer rx1.deinit(testing.allocator);
    const ws1 = try connectAndUpgradeWs(testing.allocator, testing.io, addr, "/v1/ws", &rx1);
    defer ws1.close(testing.io);

    var rx2: std.ArrayList(u8) = .empty;
    defer rx2.deinit(testing.allocator);
    const ws2 = try connectAndUpgradeWs(testing.allocator, testing.io, addr, "/ws", &rx2);
    defer ws2.close(testing.io);

    // Authenticate both WS1 and WS2 as Alice
    {
        var ap: std.ArrayList(u8) = .empty;
        defer ap.deinit(testing.allocator);
        try wire.writeBytes(&ap, testing.allocator, alice_jwt);
        const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
        defer testing.allocator.free(af);

        try sendMaskedWsBinary(ws1, testing.io, af);
        const ar1 = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(ar1);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(ar1)).msg_type);

        try sendMaskedWsBinary(ws2, testing.io, af);
        const ar2 = (try readNextWsPayloadTimeout(&rx2, testing.allocator, ws2, testing.io, 1000)).?;
        defer testing.allocator.free(ar2);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(ar2)).msg_type);
    }

    // Subscribe WS1 to Class B: /orgs/acme/posts WHERE status == "open" ORDER BY score DESC LIMIT 2
    var classb_sub_id: u64 = 0;
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/posts");
        try sp.append(testing.allocator, 1); // direct_collection
        try sp.append(testing.allocator, 0); // has_cursor = 0
        try sp.append(testing.allocator, 1); // has_spec = 1
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 filter
        try wire.writeBytes(&sp, testing.allocator, "status");
        try sp.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&sp, testing.allocator, .{ .string = "open" });
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 order_by
        try wire.writeBytes(&sp, testing.allocator, "score");
        try sp.append(testing.allocator, @backingInt(model.SortDirection.desc));
        try sp.append(testing.allocator, 1); // has_limit = 1
        try wire.writeU32Le(&sp, testing.allocator, 2); // limit = 2
        try wire.writeU32Le(&sp, testing.allocator, 0); // 0 or_groups
        try sp.append(testing.allocator, 0); // has_fulltext = 0

        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinary(ws1, testing.io, sf);

        const ack = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(ack);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(ack)).msg_type);
        classb_sub_id = std.mem.readInt(u64, ack[wire.header_size..][0..8], .little);
        try testing.expect(std.mem.find(u8, ack, "/orgs/acme/posts/t1") != null);
        try testing.expect(std.mem.find(u8, ack, "/orgs/acme/posts/t2") != null);
        try testing.expect(std.mem.find(u8, ack, "/orgs/acme/posts/t3") == null);
    }

    // Subscribe WS2 to an unrelated idle collection (/orgs/acme/users)
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/users");
        try sp.append(testing.allocator, 1);
        try sp.append(testing.allocator, 0);
        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinary(ws2, testing.io, sf);
        const ack2 = (try readNextWsPayloadTimeout(&rx2, testing.allocator, ws2, testing.io, 1000)).?;
        defer testing.allocator.free(ack2);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(ack2)).msg_type);
    }

    // 5a. Non-matching write (status="closed", score=500) MUST NOT emit any delta to WS1!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_closed\",\"op\":\"set\",\"payload\":{\"owner\":\"alice\",\"status\":\"closed\",\"score\":500}}";
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        const maybe = try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 80);
        try testing.expect(maybe == null);
    }

    // 5b. RLS-forbidden write (Bob's open post with score=999) MUST NOT emit any delta to Alice's WS1!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_bob_secret\",\"op\":\"set\",\"payload\":{\"owner\":\"bob\",\"status\":\"open\",\"score\":999}}";
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", bob_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        const maybe = try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 80);
        try testing.expect(maybe == null);
    }

    // 5c. Matching top-K write (Alice open post t_top score=200) -> enters top-2 and evicts t2!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_top\",\"op\":\"set\",\"payload\":{\"owner\":\"alice\",\"status\":\"open\",\"score\":200}}";
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        const delta = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, (try wire.FrameHeader.decode(delta)).msg_type);
        try testing.expectEqual(classb_sub_id, std.mem.readInt(u64, delta[wire.header_size..][0..8], .little));
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t_top") != null);
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t2") != null);
    }

    // 5d. Delete t_top -> t2 (score=80) is promoted/refilled back into top-2!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_top\",\"op\":\"delete\"}";
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        const delta = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, (try wire.FrameHeader.decode(delta)).msg_type);
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t_top") != null);
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t2") != null);
    }

    // 5e. Verify idle subscription WS2 received 0 deltas and was NOT scanned (candidates_per_write reflects only dirty subs!)
    {
        const idle_msg = try readNextWsPayloadTimeout(&rx2, testing.allocator, ws2, testing.io, 60);
        try testing.expect(idle_msg == null);
        const snap = rt.metrics.snapshot(testing.io);
        // Only the 1 matching Class B subscription was dirty per matching write, never scanning idle WS2!
        try testing.expect(snap.subscription_candidates_per_write <= 1.01);
    }
}

// ============================================================================
// Test 3: GcManager cycle via POST /admin/gc
// ============================================================================
test "Wave 3 #3: GcManager via POST /admin/gc purges dropped index keys and expired journal entries" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_gc", .{&tmp.sub_path});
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

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. Create a secondary index on default boundary /orgs/$orgId/posts/$postId
    var idx_id: u32 = 0;
    {
        const idx_body =
            \\{"name":"items_cat_gc","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"scalar","fields":[{"name":"cat","direction":"asc"}]}
        ;
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/index", null, idx_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer parsed.deinit();
        idx_id = @intCast(parsed.value.object.get("id").?.integer);
    }

    // 2. Write 8 records (rev 1..8) -> populates 8 journal keys (0x03) and 8 index keys (0x02)
    for (0..8) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/i{d}\",\"op\":\"set\",\"payload\":{{\"cat\":\"cat_{d}\"}}}}",
            .{ i, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 3. Drop the index via DELETE /admin/index?id=<idx_id> (marks it `.dropping`)
    {
        const target = try std.fmt.allocPrint(testing.allocator, "/admin/index?id={d}", .{idx_id});
        defer testing.allocator.free(target);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "DELETE", target, null, "");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 4. Trigger on-demand GC via POST /admin/gc retaining only 2 latest revisions
    {
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/gc", null, "{\"partition_id\":\"acme\",\"retain_revisions\":2}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        try testing.expect(obj.get("journal_deleted").?.integer >= 6);
        try testing.expectEqual(@as(i64, 8), obj.get("dropped_index_keys_deleted").?.integer);
        try testing.expectEqual(@as(i64, 1), obj.get("dropped_indexes_removed").?.integer);
    }

    // 5. Verify zero 0x02 index entries remain in LSM and dropped index is gone from /admin/schema
    {
        rt.lockEngineShared();
        const idx_start = [_]u8{@backingInt(codec.storage_codec.KeyFamily.index)};
        const idx_end = [_]u8{@backingInt(codec.storage_codec.KeyFamily.index) + 1};
        var it = try rt.lsm.iterator(&idx_start, &idx_end, null);
        defer it.deinit();
        var count: usize = 0;
        while (try it.next()) |_| count += 1;
        rt.unlockEngineShared();
        try testing.expectEqual(@as(usize, 0), count);

        const sr = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
        defer sr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sr.status);
        try testing.expect(std.mem.find(u8, sr.body, "items_cat_gc") == null);
    }
}

// ============================================================================
// Test 4: OnlineIndexBuilder async .building -> .ready + index_jobs in /admin/schema
// ============================================================================
test "Wave 3 #4: OnlineIndexBuilder async .building -> .ready background build + index_jobs in GET /admin/schema" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_online_idx", .{&tmp.sub_path});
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

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. Seed 30 posts on default boundary /orgs/$orgId/posts/$postId
    for (0..30) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/a_{d:0>2}\",\"op\":\"set\",\"payload\":{{\"score\":{d},\"title\":\"art-{d}\"}}}}",
            .{ i, (i + 1) * 10, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 2. Create an online index (`"online": true` -> starts as `.building` and runs in background)
    {
        const idx_body =
            \\{"name":"articles_score_online","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"scalar","fields":[{"name":"score","direction":"desc"}],"online":true}
        ;
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/index", null, idx_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(std.mem.find(u8, r.body, "\"state\":\"building\"") != null);
    }

    // 3. Poll GET /admin/schema until background OnlineIndexBuilder promotes the index to `.ready`
    var became_ready = false;
    var saw_index_job = false;
    for (0..100) |_| {
        const sr = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
        defer sr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sr.status);
        if (std.mem.find(u8, sr.body, "\"index_jobs\":[") != null and
            std.mem.find(u8, sr.body, "\"scanned_records\":30") != null and
            std.mem.find(u8, sr.body, "\"indexed_entries\":30") != null)
        {
            saw_index_job = true;
        }
        if (std.mem.find(u8, sr.body, "\"name\":\"articles_score_online\"") != null and
            std.mem.find(u8, sr.body, "\"state\":\"ready\"") != null and
            saw_index_job)
        {
            became_ready = true;
            break;
        }
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    try testing.expect(saw_index_job);
    try testing.expect(became_ready);

    // 4. Verify queries now execute via `index_scan` on `articles_score_online` and return sorted results
    {
        const q_body =
            \\{"collection":"/orgs/acme/posts","order_by":[{"field":"score","direction":"desc"}],"limit":3}
        ;
        const qr = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/query", null, q_body);
        defer qr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), qr.status);
        try testing.expect(std.mem.find(u8, qr.body, "\"plan_kind\":\"index_scan\"") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"index_name\":\"articles_score_online\"") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"score\":300") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"score\":290") != null);
        try testing.expect(std.mem.find(u8, qr.body, "\"score\":280") != null);
    }
}

// ============================================================================
// Test 5: HTTP/1.1 Keep-Alive serving 5 sequential requests over ONE TCP socket
// ============================================================================
test "Wave 3 #5: HTTP/1.1 Keep-Alive serves 5 sequential requests over a single TCP socket and shuts down cleanly" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w3_keepalive", .{&tmp.sub_path});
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

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // Single TCP socket serving 5 sequential HTTP/1.1 requests
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);

        const reqs = [_]struct { raw: []const u8, expect_substr: []const u8, expect_ka: bool }{
            .{ .raw = "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n", .expect_substr = "\"status\":\"ok\"", .expect_ka = true },
            .{ .raw = "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n", .expect_substr = "\"ready\":true", .expect_ka = true },
            .{ .raw = "GET /metrics?format=json HTTP/1.1\r\nHost: localhost\r\n\r\n", .expect_substr = "\"group_commit_batches\":", .expect_ka = true },
            .{ .raw = "GET /admin/schema HTTP/1.1\r\nHost: localhost\r\n\r\n", .expect_substr = "\"index_jobs\":[", .expect_ka = true },
            .{ .raw = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", .expect_substr = "\"status\":\"ok\"", .expect_ka = false },
        };

        for (reqs) |req| {
            try sendAllTcp(s, testing.io, req.raw);
            const resp = try readOneHttpResponse(testing.allocator, &rx, s, testing.io);
            defer resp.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 200), resp.status);
            try testing.expect(std.mem.find(u8, resp.body, req.expect_substr) != null);
            if (req.expect_ka) {
                try testing.expect(std.mem.find(u8, resp.headers, "Connection: keep-alive") != null);
            } else {
                try testing.expect(std.mem.find(u8, resp.headers, "Connection: close") != null);
            }
        }

        // After Connection: close on request #5, server closes socket cleanly (EOF)
        var eof_buf: [16]u8 = undefined;
        var iov = [_][]u8{&eof_buf};
        const n = s.read(testing.io, &iov) catch 0;
        try testing.expectEqual(@as(usize, 0), n);
    }

    // Also open an idle keep-alive socket and verify server shutdown doesn't hang!
    const idle_s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer idle_s.close(testing.io);
    try sendAllTcp(idle_s, testing.io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var idle_rx: std.ArrayList(u8) = .empty;
    defer idle_rx.deinit(testing.allocator);
    const r_idle = try readOneHttpResponse(testing.allocator, &idle_rx, idle_s, testing.io);
    defer r_idle.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), r_idle.status);
    // Defer block will call srv.deinit() while `idle_s` is still open — must exit cleanly without hanging!
}
