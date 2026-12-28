const std = @import("std");
const testing = std.testing;
const zdb_core = @import("core");
const zdb_server = @import("server");

const model = zdb_core.model;
const wire = zdb_core.codec.wire_codec;
const http_ws = zdb_server.http_ws;
const gateway_main = zdb_server.gateway_main;
const core_rpc = zdb_server.core_rpc;
const config_mod = zdb_server.config;
const archive = zdb_server.archive;

const ServerConfig = config_mod.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;
const Path = model.Path;

fn sendAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn readAllRaw(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&buf};
        const n = stream.read(io, &iov) catch break;
        if (n == 0) break;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

const HttpResp = struct {
    raw: []u8,
    status: u16,
    headers: []const u8,
    body: []const u8,

    fn deinit(self: HttpResp, allocator: std.mem.Allocator) void {
        allocator.free(self.raw);
    }
};

fn sendRawHttp(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    raw_req: []const u8,
) !HttpResp {
    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);

    try sendAll(stream, io, raw_req);
    const raw = try readAllRaw(allocator, stream, io);
    errdefer allocator.free(raw);

    const hdr_end = std.mem.find(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const first_crlf = std.mem.find(u8, raw, "\r\n") orelse return error.InvalidHttpResponse;
    const status_line = raw[0..first_crlf];
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    _ = parts.next();
    const code_str = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, code_str, 10);

    return .{
        .raw = raw,
        .status = status,
        .headers = raw[0..hdr_end],
        .body = raw[hdr_end + 4 ..],
    };
}

fn sendHttpJsonWithHost(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    host_hdr: []const u8,
    extra_headers: []const u8,
    body: []const u8,
) !HttpResp {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(
        allocator,
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n{s}\r\n",
        .{ method, target, host_hdr, body.len, extra_headers },
    );
    if (body.len > 0) try req.appendSlice(allocator, body);
    return sendRawHttp(allocator, io, addr, req.items);
}

fn sendWsHandshakeStatus(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    path: []const u8,
    host_hdr: []const u8,
    origin_hdr: ?[]const u8,
) !u16 {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(
        allocator,
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
        .{ path, host_hdr },
    );
    if (origin_hdr) |orig| {
        try req.print(allocator, "Origin: {s}\r\n", .{orig});
    }
    try req.appendSlice(allocator, "\r\n");

    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);
    try sendAll(stream, io, req.items);

    var buf: [1024]u8 = undefined;
    var total: usize = 0;
    while (std.mem.find(u8, buf[0..total], "\r\n\r\n") == null) {
        var iov = [_][]u8{buf[total..]};
        const n = try stream.read(io, &iov);
        if (n == 0) break;
        total += n;
        if (total == buf.len) break;
    }
    const first_crlf = std.mem.find(u8, buf[0..total], "\r\n") orelse return error.InvalidHttpResponse;
    var parts = std.mem.splitScalar(u8, buf[0..first_crlf], ' ');
    _ = parts.next();
    const code_str = parts.next() orelse return error.InvalidHttpResponse;
    return std.fmt.parseInt(u16, code_str, 10);
}

// ============================================================================
// 1. F9: Browser --dev Security — WS Origin Check + Strict Loopback Host Allowlist
// ============================================================================

test "Wave 5 F9: WebSocket cross-origin Origin & DNS-rebinding Host rejected (403) on /ws and /admin/query in --dev mode" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_f9", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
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
    const port = srv.bound_port;
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    const valid_host = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{port});
    defer testing.allocator.free(valid_host);
    const localhost_host = try std.fmt.allocPrint(testing.allocator, "localhost:{d}", .{port});
    defer testing.allocator.free(localhost_host);
    const ipv6_host = try std.fmt.allocPrint(testing.allocator, "[::1]:{d}", .{port});
    defer testing.allocator.free(ipv6_host);
    const evil_host = try std.fmt.allocPrint(testing.allocator, "evil.tld:{d}", .{port});
    defer testing.allocator.free(evil_host);

    const valid_origin = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(valid_origin);
    const localhost_origin = try std.fmt.allocPrint(testing.allocator, "http://localhost:{d}", .{port});
    defer testing.allocator.free(localhost_origin);
    const ipv6_origin = try std.fmt.allocPrint(testing.allocator, "http://[::1]:{d}", .{port});
    defer testing.allocator.free(ipv6_origin);
    const wrong_port: u16 = if (port == 65535) 65534 else port + 1;
    const wrong_port_origin = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{wrong_port});
    defer testing.allocator.free(wrong_port_origin);
    const evil_port_origin = try std.fmt.allocPrint(testing.allocator, "http://evil.tld:{d}", .{port});
    defer testing.allocator.free(evil_port_origin);

    // 1a. WebSocket /ws & /v1/ws reject cross-origin Origin, mismatched port, and DNS-rebinding Host
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, "https://evil.tld"));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/v1/ws", valid_host, "https://evil.tld"));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, evil_port_origin));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, wrong_port_origin));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", evil_host, null));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", evil_host, evil_port_origin));

    // 1b. WebSocket /ws rejects cross-host loopback mismatch (127.0.0.1 vs localhost) and https:// scheme mismatch,
    // while succeeding with exact matching loopback Origin or omitted Origin (CLI/SDK)
    const https_origin = try std.fmt.allocPrint(testing.allocator, "https://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(https_origin);
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, localhost_origin));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, https_origin));
    try testing.expectEqual(@as(u16, 101), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, valid_origin));
    try testing.expectEqual(@as(u16, 101), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", localhost_host, localhost_origin));
    try testing.expectEqual(@as(u16, 101), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", ipv6_host, ipv6_origin));
    try testing.expectEqual(@as(u16, 101), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, null));

    // 1c. /admin/query rejects DNS-rebinding Host and cross-origin / mismatched-port Origin
    {
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", evil_host, "", "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }
    {
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "Origin: https://evil.tld\r\n", "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }
    {
        const orig_hdr = try std.fmt.allocPrint(testing.allocator, "Origin: {s}\r\n", .{wrong_port_origin});
        defer testing.allocator.free(orig_hdr);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, orig_hdr, "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }
    // GET /admin/schema also rejects DNS-rebinding Host
    {
        const raw = try std.fmt.allocPrint(testing.allocator, "GET /admin/schema HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{evil_host});
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }

    // 1d. /admin/query succeeds with valid loopback Host + Origin (127.0.0.1, localhost, [::1])
    {
        const orig_hdr = try std.fmt.allocPrint(testing.allocator, "Origin: {s}\r\n", .{valid_origin});
        defer testing.allocator.free(orig_hdr);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, orig_hdr, "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
    {
        const orig_hdr = try std.fmt.allocPrint(testing.allocator, "Origin: {s}\r\n", .{localhost_origin});
        defer testing.allocator.free(orig_hdr);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", localhost_host, orig_hdr, "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
    {
        const orig_hdr = try std.fmt.allocPrint(testing.allocator, "Origin: {s}\r\n", .{ipv6_origin});
        defer testing.allocator.free(orig_hdr);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", ipv6_host, orig_hdr, "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
}

// ============================================================================
// 2. F10: Studio DELETE Revision CAS (409 on stale revision, 200 on matching)
// ============================================================================

test "Wave 5 F10: Studio DELETE with stale expected_revision returns 409 Conflict and preserves newer doc" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_del_cas", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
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

    // 1. Insert document v1 -> capture rev1, gen1
    var rev1: u64 = 0;
    var gen1: u64 = 0;
    {
        const r = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            host,
            "",
            "{\"path\":\"/items/doc1\",\"op\":\"set\",\"payload\":{\"v\":1}}",
        );
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer p.deinit();
        rev1 = @intCast(p.value.object.get("revision").?.integer);
        gen1 = @intCast(p.value.object.get("generation").?.integer);
    }

    // 2. Concurrent update v2 -> newer revision rev2 > rev1, SAME generation gen1
    var rev2: u64 = 0;
    var gen2: u64 = 0;
    {
        const r = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            host,
            "",
            "{\"path\":\"/items/doc1\",\"op\":\"set\",\"payload\":{\"v\":2}}",
        );
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer p.deinit();
        rev2 = @intCast(p.value.object.get("revision").?.integer);
        gen2 = @intCast(p.value.object.get("generation").?.integer);
        try testing.expect(rev2 > rev1);
        try testing.expectEqual(gen1, gen2);
    }

    // 3. Stale DELETE with (rev1, gen1) -> 409 Conflict (even though gen1 still matches!)
    {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/items/doc1\",\"op\":\"delete\",\"expected_revision\":{d},\"expected_generation\":{d}}}",
            .{ rev1, gen1 },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/mutate", host, "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 409), r.status);
        try testing.expect(std.mem.find(u8, r.body, "cas_conflict") != null);
    }

    // 4. Stale DELETE with only expected_revision = rev1 -> 409 Conflict
    {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/items/doc1\",\"op\":\"delete\",\"expected_revision\":{d}}}",
            .{rev1},
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/mutate", host, "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 409), r.status);
    }

    // 5. Verify newer document v=2 is still intact
    {
        rt.lockEngineShared();
        defer rt.unlockEngineShared();
        const meta = try rt.partition_engine.getWithMetadata(testing.allocator, try Path.parse("/items/doc1"), null, null);
        defer meta.deinit(testing.allocator);
        try testing.expect(meta.found);
        try testing.expectEqual(rev2, meta.revision);
        try testing.expectEqual(@as(i64, 2), meta.value.getField("v").int64);
    }

    // 6. Matching DELETE with (rev2, gen2) -> 200 OK and document is deleted
    {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/items/doc1\",\"op\":\"delete\",\"expected_revision\":{d},\"expected_generation\":{d}}}",
            .{ rev2, gen2 },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/mutate", host, "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
    {
        rt.lockEngineShared();
        defer rt.unlockEngineShared();
        const meta = try rt.partition_engine.getWithMetadata(testing.allocator, try Path.parse("/items/doc1"), null, null);
        defer meta.deinit(testing.allocator);
        try testing.expect(!meta.found);
    }
}

// ============================================================================
// 3. F10 + F5: Streamed Backup Outside Exclusive Lock + source_node_id & lineage_id
// ============================================================================

test "Wave 5 F10/F5: POST /admin/backup streams from pinned checkpoint with source_node_id + lineage_id without blocking traffic" {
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

// ============================================================================
// 4. F7: Online Fulltext Index Build + Multi-Threaded Concurrent Fulltext Queries & Writes
// ============================================================================

test "Wave 5 F7: Online .fulltext index scheduling & concurrent multi-threaded fulltext queries + writes" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_ft_conc", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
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

    // 1. Seed documents BEFORE creating the fulltext index
    for (0..8) |i| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/seed_{d}\",\"op\":\"set\",\"payload\":{{\"body\":\"zig fulltext inverted index seed {d}\"}}}}",
            .{ i, i },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/mutate", host, "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 2. Schedule a .fulltext index with state = "building" -> OnlineIndexBuilder backfills & promotes to READY
    {
        const r = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/index",
            host,
            "",
            "{\"name\":\"posts_ft_online\",\"collection_pattern\":\"/orgs/$orgId/posts/$postId\",\"kind\":\"fulltext\",\"state\":\"building\",\"fields\":[{\"name\":\"body\",\"direction\":\"asc\"}]}",
        );
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // Wait up to 3s for OnlineIndexBuilder background worker to finish building & promote to READY
    var promoted = false;
    for (0..120) |_| {
        rt.lockEngineShared();
        const defs = try rt.partition_engine.index_mgr.listIndexesAlloc(testing.allocator);
        rt.unlockEngineShared();
        defer testing.allocator.free(defs);
        for (defs) |d| {
            if (std.mem.eql(u8, d.name, "posts_ft_online") and d.state == .ready) {
                promoted = true;
                break;
            }
        }
        if (promoted) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 25) catch {}; }
    }
    try testing.expect(promoted);

    // 3. Hammer concurrent writes + fulltext queries across multiple threads through ServerRuntime
    var failed = std.atomic.Value(usize).init(0);
    var queries_ok = std.atomic.Value(usize).init(0);
    var writes_ok = std.atomic.Value(usize).init(0);

    const WorkerCtx = struct {
        rt: *ServerRuntime,
        worker_id: usize,
        failed: *std.atomic.Value(usize),
        queries_ok: *std.atomic.Value(usize),
        writes_ok: *std.atomic.Value(usize),
    };

    const writerFn = struct {
        fn run(ctx: WorkerCtx) void {
            const alloc = std.heap.page_allocator;
            for (0..25) |i| {
                const body = std.fmt.allocPrint(
                    alloc,
                    "{{\"path\":\"/orgs/acme/posts/w{d}_{d}\",\"op\":\"set\",\"payload\":{{\"body\":\"zig concurrent writer {d} item {d}\"}}}}",
                    .{ ctx.worker_id, i, ctx.worker_id, i },
                ) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    return;
                };
                defer alloc.free(body);
                const res = ctx.rt.handleAdminSecurity(alloc, null, @backingInt(http_ws.AdminSecurityAction.json_mutate), body) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(res.body);
                if (res.status_code == 200) {
                    _ = ctx.writes_ok.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                }
            }
        }
    }.run;

    const readerFn = struct {
        fn run(ctx: WorkerCtx) void {
            const alloc = std.heap.page_allocator;
            const qbody = "{\"collection\":\"/orgs/acme/posts\",\"fulltext\":{\"field\":\"body\",\"text\":\"zig\"}}";
            for (0..35) |_| {
                const res = ctx.rt.handleAdminSecurity(alloc, null, @backingInt(http_ws.AdminSecurityAction.json_query), qbody) catch {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                    continue;
                };
                defer alloc.free(res.body);
                if (res.status_code == 200 and std.mem.find(u8, res.body, "fulltext_index_scan") != null) {
                    _ = ctx.queries_ok.fetchAdd(1, .monotonic);
                } else {
                    _ = ctx.failed.fetchAdd(1, .monotonic);
                }
            }
        }
    }.run;

    var writers: [2]std.Thread = undefined;
    var readers: [4]std.Thread = undefined;
    for (&writers, 0..) |*wt, idx| {
        wt.* = try std.Thread.spawn(.{}, writerFn, .{WorkerCtx{
            .rt = rt,
            .worker_id = idx,
            .failed = &failed,
            .queries_ok = &queries_ok,
            .writes_ok = &writes_ok,
        }});
    }
    for (&readers, 0..) |*rth, idx| {
        rth.* = try std.Thread.spawn(.{}, readerFn, .{WorkerCtx{
            .rt = rt,
            .worker_id = idx,
            .failed = &failed,
            .queries_ok = &queries_ok,
            .writes_ok = &writes_ok,
        }});
    }
    for (&writers) |*wt| wt.join();
    for (&readers) |*rth| rth.join();

    try testing.expectEqual(@as(usize, 0), failed.load(.acquire));
    try testing.expectEqual(@as(usize, 50), writes_ok.load(.acquire));
    try testing.expectEqual(@as(usize, 140), queries_ok.load(.acquire));

    // Final query verifies all seeded + written docs are searchable (8 + 50 = 58)
    {
        const q = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            host,
            "",
            "{\"collection\":\"/orgs/acme/posts\",\"fulltext\":{\"field\":\"body\",\"text\":\"zig\"},\"limit\":100}",
        );
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer p.deinit();
        try testing.expectEqual(@as(usize, 58), p.value.object.get("items").?.array.items.len);
    }
}

// ============================================================================
// 5. F5: Fail-Closed Archiver Startup on Explicit Invalid archive_endpoint
// ============================================================================

test "Wave 5 F5: explicit invalid archive_endpoint fails closed at ServerRuntime.create rather than silently disabling PITR" {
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

// ============================================================================
// 6. F10: Atomic lsm.isPoisoned() Health Check (/readyz)
// ============================================================================

test "Wave 5 F10: atomic lsm.isPoisoned() immediately flips /readyz to 503 ready=false" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w5_poison", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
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
    const req = try std.fmt.allocPrint(testing.allocator, "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n\r\n", .{srv.bound_port});
    defer testing.allocator.free(req);

    try testing.expect(!rt.lsm.isPoisoned());
    {
        const r = try sendRawHttp(testing.allocator, testing.io, addr, req);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(std.mem.find(u8, r.body, "\"ready\":true") != null);
    }

    // Atomically poison LSM and verify /readyz immediately reflects unhealthy (503, ready:false)
    rt.lsm.setPoisoned();
    try testing.expect(rt.lsm.isPoisoned());
    {
        const r = try sendRawHttp(testing.allocator, testing.io, addr, req);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 503), r.status);
        try testing.expect(std.mem.find(u8, r.body, "\"ready\":false") != null);
    }

    // Also verify refreshAtomicHealthSnapshotLocked stores ready_atomic = false via isPoisoned()
    rt.lockEngineExclusive();
    rt.refreshAtomicHealthSnapshotLocked();
    rt.unlockEngineExclusive();
    try testing.expect(!rt.ready_atomic.load(.acquire));

    _ = archive;
}

// ============================================================================
// 7. G6: Harden POST /v1/rpc in --dev + Exact Origin Binding + Gateway HTTP/1.1 Host
// ============================================================================

test "Wave 6 G6: POST /v1/rpc in --dev rejects cross-origin, DNS-rebinding Host, and non-binary Content-Type; Gateway HTTP/1.1 rejects missing Host" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w6_g6_rpc", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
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
    const port = srv.bound_port;
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    const valid_host = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{port});
    defer testing.allocator.free(valid_host);
    const evil_host = try std.fmt.allocPrint(testing.allocator, "evil.tld:{d}", .{port});
    defer testing.allocator.free(evil_host);
    const valid_origin = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(valid_origin);
    const localhost_origin = try std.fmt.allocPrint(testing.allocator, "http://localhost:{d}", .{port});
    defer testing.allocator.free(localhost_origin);
    const https_origin = try std.fmt.allocPrint(testing.allocator, "https://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(https_origin);

    const ping_frame = try wire.encodeFrame(testing.allocator, .ping, 0, 42, "g6-ping");
    defer testing.allocator.free(ping_frame);

    // 1. DNS-rebinding Host header rejected with 403 Forbidden
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ evil_host, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }

    // 2. Cross-origin Origin rejected with 403 Forbidden
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nOrigin: https://evil.tld\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ valid_host, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }

    // 3. Mismatched loopback host Origin (localhost vs 127.0.0.1) & https:// scheme mismatch rejected with 403
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ valid_host, localhost_origin, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ valid_host, https_origin, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }

    // 4. Non-binary Content-Type (text/plain) and browser no-cors Blob (Origin present, Content-Type omitted) rejected with 403
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ valid_host, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }
    {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ valid_host, valid_origin, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r.status);
    }

    // 5. Valid loopback POST /v1/rpc with application/octet-stream and application/x-zdb-frame succeeds (200 Pong)
    for ([_][]const u8{ "application/octet-stream", "application/x-zdb-frame" }) |ct| {
        const raw = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: {s}\r\nOrigin: {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ valid_host, valid_origin, ct, ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(raw);
        const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        const hdr = try wire.FrameHeader.decode(r.body);
        try testing.expectEqual(wire.MsgType.pong, hdr.msg_type);
        try testing.expectEqual(@as(u32, 42), hdr.request_id);
    }

    // 6. Gateway HTTP/1.1 parser & live GatewayServer reject missing or empty Host header with 400 Bad Request + close
    try testing.expectError(
        error.InvalidHttp,
        gateway_main.parseHttpHead("GET /healthz HTTP/1.1\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        gateway_main.parseHttpHead("GET /healthz HTTP/1.1\r\nHost:   \r\n\r\n"),
    );
    // HTTP/1.0 without Host remains accepted
    const h10 = try gateway_main.parseHttpHead("GET /healthz HTTP/1.0\r\n\r\n");
    try testing.expectEqualStrings("/healthz", h10.path_no_query);

    // Live GatewayServer test: missing Host returns 400 Bad Request + Connection: close
    {
        const core_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w6_g6_core", .{&tmp.sub_path});
        defer testing.allocator.free(core_dir);
        var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen=127.0.0.1:0",
            "--peers=node1=127.0.0.1:9100",
            "--data-dir",
            core_dir,
            "--node-id=w6-core-node",
            "--allow-anonymous-dev",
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

        var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=gateway",
            "--listen=127.0.0.1:0",
            "--core-endpoints",
            rpc_ep,
            "--allow-anonymous-dev",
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

        const bad_resp = try sendRawHttp(testing.allocator, testing.io, gw_addr, "GET /healthz HTTP/1.1\r\n\r\n");
        defer bad_resp.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), bad_resp.status);
        try testing.expect(std.mem.find(u8, bad_resp.headers, "Connection: close") != null);

        const empty_host_resp = try sendRawHttp(testing.allocator, testing.io, gw_addr, "GET /healthz HTTP/1.1\r\nHost:\r\n\r\n");
        defer empty_host_resp.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), empty_host_resp.status);

        // Also verify G4-corerpc streamed pinned-checkpoint backup works via CoreRpcClient
        var rpc_cli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, rpc_ep, null);
        defer rpc_cli.deinit();
        var bp: std.ArrayList(u8) = .empty;
        defer bp.deinit(testing.allocator);
        try wire.writeBytes(&bp, testing.allocator, "w6-corerpc-snap");
        const bframe = try wire.encodeFrame(testing.allocator, .admin_backup_req, 0, 108, bp.items);
        defer testing.allocator.free(bframe);
        const bresp = try rpc_cli.callWireFrame(testing.allocator, null, bframe);
        defer testing.allocator.free(bresp);
        const bhdr = try wire.FrameHeader.decode(bresp);
        try testing.expectEqual(wire.MsgType.admin_backup_resp, bhdr.msg_type);
        try testing.expectEqual(@as(u8, 1), bresp[wire.header_size]);
    }
}
