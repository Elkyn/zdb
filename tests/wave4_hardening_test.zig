const std = @import("std");
const testing = std.testing;
const zdb_core = @import("core");
const zdb_server = @import("server");

const model = zdb_core.model;
const codec = zdb_core.codec;
const storage = zdb_core.storage;
const wire = codec.wire_codec;

const http_ws = zdb_server.http_ws;
const config_mod = zdb_server.config;
const jwks_mod = zdb_server.jwks_fetcher;
const ServerConfig = config_mod.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const Path = model.Path;
const Value = model.Value;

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

fn sendHttpJson(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    extra_headers: []const u8,
    body: []const u8,
) !HttpResp {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(allocator, "{s} {s} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n{s}\r\n", .{
        method,
        target,
        body.len,
        extra_headers,
    });
    if (body.len > 0) try req.appendSlice(allocator, body);
    return sendRawHttp(allocator, io, addr, req.items);
}

fn readHttpResponseOnStream(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) !HttpResp {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [4096]u8 = undefined;
    var hdr_end: ?usize = null;
    var content_len: usize = 0;

    while (true) {
        var iov = [_][]u8{&buf};
        const n = stream.read(io, &iov) catch break;
        if (n == 0) break;
        try out.appendSlice(allocator, buf[0..n]);
        if (hdr_end == null) {
            if (std.mem.find(u8, out.items, "\r\n\r\n")) |idx| {
                hdr_end = idx + 4;
                var lines = std.mem.splitSequence(u8, out.items[0..idx], "\r\n");
                _ = lines.next();
                while (lines.next()) |ln| {
                    if (std.mem.findScalar(u8, ln, ':')) |c| {
                        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, ln[0..c], " \t"), "content-length")) {
                            content_len = std.fmt.parseInt(usize, std.mem.trim(u8, ln[c + 1 ..], " \t"), 10) catch 0;
                        }
                    }
                }
            }
        }
        if (hdr_end) |he| {
            if (out.items.len >= he + content_len) break;
        }
    }

    const raw = try out.toOwnedSlice(allocator);
    errdefer allocator.free(raw);
    const he = std.mem.find(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const first_crlf = std.mem.find(u8, raw, "\r\n") orelse return error.InvalidHttpResponse;
    var parts = std.mem.splitScalar(u8, raw[0..first_crlf], ' ');
    _ = parts.next();
    const code_str = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, code_str, 10);

    return .{
        .raw = raw,
        .status = status,
        .headers = raw[0..he],
        .body = raw[he + 4 ..],
    };
}

// ============================================================================
// 1. C9: Strict HTTP/1.1 Keep-Alive Request Smuggling Rejection
// ============================================================================
test "Wave 4 C9: HTTP/1.1 parser rejects Transfer-Encoding, duplicate Content-Length, obs-fold, bare LF with 400 + Connection: close" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c9_smuggle", .{&tmp.sub_path});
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

    const smuggle_cases = [_][]const u8{
        // CL.TE / Transfer-Encoding with pipelined second request
        "POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\n0\r\n\r\nGET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        // Duplicate Content-Length
        "POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
        // Identical duplicate Content-Length (still forbidden!)
        "POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
        // Obs-fold continuation header
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n folded: value\r\nConnection: keep-alive\r\n\r\n",
        // Bare LF inside header block
        "GET /healthz HTTP/1.1\nHost: 127.0.0.1\r\n\r\n",
        // Whitespace before colon in header name
        "GET /healthz HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n",
        // Negative / non-digit Content-Length
        "POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -1\r\n\r\n",
    };

    for (smuggle_cases) |bad_req| {
        const stream = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer stream.close(testing.io);

        try sendAll(stream, testing.io, bad_req);
        const raw = try readAllRaw(testing.allocator, stream, testing.io);
        defer testing.allocator.free(raw);

        // Must get 400 Bad Request, Connection: close, and ZERO second response (socket closed by server)
        try testing.expect(std.mem.startsWith(u8, raw, "HTTP/1.1 400 Bad Request\r\n"));
        try testing.expect(std.mem.find(u8, raw, "Connection: close\r\n") != null);
        // Verify only a single HTTP response was ever emitted (pipelined request was NOT processed)
        const second_http = std.mem.findPos(u8, raw, 10, "HTTP/1.1 ");
        try testing.expect(second_http == null);
    }

    // Valid Keep-Alive connection still serves multiple sequential requests cleanly
    {
        const stream = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer stream.close(testing.io);

        try sendAll(stream, testing.io, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        const r1 = try readHttpResponseOnStream(testing.allocator, stream, testing.io);
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r1.status);
        try testing.expect(std.mem.find(u8, r1.headers, "Connection: keep-alive") != null);

        try sendAll(stream, testing.io, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        const r2 = try readHttpResponseOnStream(testing.allocator, stream, testing.io);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);
    }
}

// ============================================================================
// 2. C10: --dev Loopback Enforcement, Admin CSRF, Confined /admin/restore,
//         ZDB_RAFT_ENABLED=false, and HTTPS-Only Remote JWKS
// ============================================================================
test "Wave 4 C10: --dev loopback enforcement, PORT= loopback, ZDB_RAFT_ENABLED=false, Admin CSRF, confined /admin/restore, HTTPS-only JWKS" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const base_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    defer testing.allocator.free(base_dir);
    const data_path = try std.fmt.allocPrint(testing.allocator, "{s}/c10_db", .{base_dir});
    defer testing.allocator.free(data_path);
    const restore_root = try std.fmt.allocPrint(testing.allocator, "{s}/restores", .{base_dir});
    defer testing.allocator.free(restore_root);
    try std.Io.Dir.cwd().createDirPath(testing.io, restore_root);

    // 2a. PORT= with --dev binds 127.0.0.1:<PORT> (not 0.0.0.0)
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("PORT", "8123");
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{"--dev"}, &env);
        defer cfg.deinit();
        try testing.expectEqualStrings("127.0.0.1:8123", cfg.listen);
        try testing.expect(config_mod.isLoopbackListenAddr(cfg.listen));
    }

    // 2b. Non-loopback bind with --dev / allow_anonymous_dev is REFUSED without --unsafe-dev-bind
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--listen=0.0.0.0:7654",
            "--data-dir",
            data_path,
            "--dev",
        }, null);
        defer cfg.deinit();
        try testing.expect(!config_mod.isLoopbackListenAddr(cfg.listen));
        try testing.expectError(error.UnsafeDevBind, cfg.validate());
        try testing.expectError(error.UnsafeDevBind, ServerRuntime.create(testing.allocator, testing.io, cfg));
    }
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--listen=0.0.0.0:7654",
            "--data-dir",
            data_path,
            "--dev",
            "--unsafe-dev-bind",
        }, null);
        defer cfg.deinit();
        try cfg.validate();
    }

    // 2c. ZDB_RAFT_ENABLED=false suppresses Raft even if peers are configured
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("ZDB_RAFT_ENABLED", "false");
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--data-dir",
            data_path,
            "--peers=1=127.0.0.1:19101,2=127.0.0.1:19102",
        }, &env);
        defer cfg.deinit();
        const rt_no_raft = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        defer rt_no_raft.destroy();
        try testing.expect(rt_no_raft.raft_engine == null);
    }

    // 2d. jwks_fetcher rejects non-loopback http:// with error.InsecureJwksScheme
    {
        try testing.expectError(
            error.InsecureJwksScheme,
            jwks_mod.fetchJwksBytes(testing.allocator, testing.io, "http://auth.example.com/.well-known/jwks.json", 4096, 1000),
        );
        try testing.expectError(
            error.InsecureJwksScheme,
            jwks_mod.fetchJwksBytes(testing.allocator, testing.io, "http://192.168.1.50:8080/jwks.json", 4096, 1000),
        );
    }

    // 2e. Admin CSRF protection & /admin/restore disabled without --restore-root
    {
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

        // Cross-origin Origin header rejected with 403
        {
            const r = try sendHttpJson(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/mutate",
                "Origin: https://evil.attacker.example\r\n",
                "{\"path\":\"/notes/csrf1\",\"op\":\"set\",\"payload\":{\"x\":1}}",
            );
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 403), r.status);
            try testing.expect(std.mem.find(u8, r.body, "csrf_rejected") != null);
        }

        // Drive-by text/plain POST to /admin/mutate rejected with 403
        {
            const body = "{\"path\":\"/notes/csrf2\",\"op\":\"set\",\"payload\":{\"x\":2}}";
            const raw = try std.fmt.allocPrint(
                testing.allocator,
                "POST /admin/mutate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
                .{ body.len, body },
            );
            defer testing.allocator.free(raw);
            const r = try sendRawHttp(testing.allocator, testing.io, addr, raw);
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 403), r.status);
            try testing.expect(std.mem.find(u8, r.body, "csrf_rejected") != null);
        }

        // POST /admin/restore disabled when --restore-root is not configured -> 403
        {
            const r = try sendHttpJson(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/restore",
                "",
                "{\"backup_id\":\"auto-1\",\"target_data_dir\":\"/tmp/anywhere\"}",
            );
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 403), r.status);
            try testing.expect(std.mem.find(u8, r.body, "--restore-root") != null);
        }
    }

    // 2f. Confined POST /admin/restore with --restore-root configured
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=single-node",
            "--listen=127.0.0.1:0",
            "--data-dir",
            data_path,
            "--restore-root",
            restore_root,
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

        // Create a backup first
        const bres = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/backup", "", "{}");
        defer bres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), bres.status);
        var bp = try std.json.parseFromSlice(std.json.Value, testing.allocator, bres.body, .{});
        defer bp.deinit();
        const backup_id = bp.value.object.get("backup_id").?.string;

        // Reject `..` path traversal
        {
            const body = try std.fmt.allocPrint(
                testing.allocator,
                "{{\"backup_id\":\"{s}\",\"target_data_dir\":\"{s}/../escaped\"}}",
                .{ backup_id, restore_root },
            );
            defer testing.allocator.free(body);
            const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 400), r.status);
        }

        // Reject path outside restore_root
        {
            const body = try std.fmt.allocPrint(
                testing.allocator,
                "{{\"backup_id\":\"{s}\",\"target_data_dir\":\"{s}/outside_db\"}}",
                .{ backup_id, base_dir },
            );
            defer testing.allocator.free(body);
            const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 403), r.status);
        }

        // Reject caller-supplied archive_endpoint (zero SSRF / local file read)
        {
            const body = try std.fmt.allocPrint(
                testing.allocator,
                "{{\"backup_id\":\"{s}\",\"target_data_dir\":\"{s}/ok_db\",\"archive_endpoint\":\"http://169.254.169.254/latest\"}}",
                .{ backup_id, restore_root },
            );
            defer testing.allocator.free(body);
            const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 403), r.status);
        }

        // Valid target strictly inside restore_root succeeds (200)
        {
            const body = try std.fmt.allocPrint(
                testing.allocator,
                "{{\"backup_id\":\"{s}\",\"target_data_dir\":\"{s}/good_restore\"}}",
                .{ backup_id, restore_root },
            );
            defer testing.allocator.free(body);
            const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 200), r.status);
        }
    }
}

// ============================================================================
// 3. C11 & D7-Studio: Real CAS (expected_revision + expected_generation) +
//                     Lossless $f64 (5.0 stays float64) + >2^53 $ts roundtrip
// ============================================================================
test "Wave 4 C11/D7: Studio CAS (expected_revision + expected_generation -> 409) + lossless $f64 and >2^53 $ts roundtrip" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c11_studio", .{&tmp.sub_path});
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

    // 1. Write integral float64 (5.0), special floats (NaN, Infinity, -Infinity), and >2^53 nanosecond timestamp
    var rev1: i64 = 0;
    var gen1: i64 = 0;
    {
        const body =
            \\{"path":"/studio_docs/d1","op":"set","payload":{
            \\  "exact_float":{"$f64":5.0},
            \\  "nan_val":{"$f64":"NaN"},
            \\  "inf_val":{"$f64":"Infinity"},
            \\  "ninf_val":{"$f64":"-Infinity"},
            \\  "ns_ts":{"$ts":"1735300000123456789"},
            \\  "count":1
            \\}}
        ;
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "X-ZDB-Studio: 1\r\n", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer p.deinit();
        rev1 = p.value.object.get("revision").?.integer;
        gen1 = p.value.object.get("generation").?.integer;
    }

    // 2. Read back via POST /admin/query and verify $f64 wrapper on 5.0 and string $ts on >2^53
    {
        const q = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/query", "", "{\"collection\":\"/studio_docs\",\"limit\":10}");
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer p.deinit();
        const val_obj = p.value.object.get("items").?.array.items[0].object.get("value").?.object;

        // Integral float 5.0 MUST be wrapped in {"$f64": 5} so JS never mutates it into int64!
        const ef = val_obj.get("exact_float").?;
        try testing.expect(ef == .object);
        try testing.expect(ef.object.get("$f64") != null);

        // Special floats preserved losslessly
        try testing.expectEqualStrings("NaN", val_obj.get("nan_val").?.object.get("$f64").?.string);
        try testing.expectEqualStrings("Infinity", val_obj.get("inf_val").?.object.get("$f64").?.string);
        try testing.expectEqualStrings("-Infinity", val_obj.get("ninf_val").?.object.get("$f64").?.string);

        // >2^53 timestamp emitted as decimal string
        try testing.expectEqualStrings("1735300000123456789", val_obj.get("ns_ts").?.object.get("$ts").?.string);
    }

    // 3. Round-trip {"$f64":5} + {"$ts":"1735300000123456789"} with valid CAS (expected_revision + expected_generation)
    var rev2: i64 = 0;
    {
        const cas_ok_body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/studio_docs/d1\",\"op\":\"set\",\"expected_revision\":{d},\"expected_generation\":{d},\"payload\":{{\"exact_float\":{{\"$f64\":5}},\"ns_ts\":{{\"$ts\":\"1735300000123456789\"}},\"count\":2}}}}",
            .{ rev1, gen1 },
        );
        defer testing.allocator.free(cas_ok_body);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", cas_ok_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer p.deinit();
        rev2 = p.value.object.get("revision").?.integer;
        try testing.expect(rev2 > rev1);
    }

    // Verify underlying PartitionEngine stored exact_float as `.float64` (5.0) and ns_ts as `.timestamp` (1735300000123456789)
    {
        rt.lockEngineShared();
        defer rt.unlockEngineShared();
        const stored = try rt.partition_engine.get(try Path.parse("/studio_docs/d1"), null, null);
        defer stored.deinit(testing.allocator);
        const ef = stored.getField("exact_float");
        try testing.expect(ef == .float64);
        try testing.expectEqual(@as(f64, 5.0), ef.float64);
        const ts = stored.getField("ns_ts");
        try testing.expect(ts == .timestamp);
        try testing.expectEqual(@as(i64, 1735300000123456789), ts.timestamp);
    }

    // 4. Concurrent/stale edit using old rev1 MUST return 409 Conflict (for both `set` and `patch`)
    {
        const stale_set = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/studio_docs/d1\",\"op\":\"set\",\"expected_revision\":{d},\"expected_generation\":{d},\"payload\":{{\"count\":99}}}}",
            .{ rev1, gen1 },
        );
        defer testing.allocator.free(stale_set);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", stale_set);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 409), r.status);
        try testing.expect(std.mem.find(u8, r.body, "cas_conflict") != null);
    }
    {
        const stale_patch = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/studio_docs/d1\",\"op\":\"patch\",\"expected_revision\":{d},\"expected_generation\":{d},\"payload\":{{\"count\":100}}}}",
            .{ rev1, gen1 },
        );
        defer testing.allocator.free(stale_patch);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", stale_patch);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 409), r.status);
        try testing.expect(std.mem.find(u8, r.body, "cas_conflict") != null);
    }

    // Matching patch with rev2 succeeds (200)
    {
        const ok_patch = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/studio_docs/d1\",\"op\":\"patch\",\"expected_revision\":{d},\"expected_generation\":{d},\"payload\":{{\"count\":3}}}}",
            .{ rev2, gen1 },
        );
        defer testing.allocator.free(ok_patch);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", ok_patch);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
}

// ============================================================================
// 4. C1: Persisted SchemaRegistry Rules Surviving Full ServerRuntime Restart
// ============================================================================
test "Wave 4 C1: Persisted SchemaRegistry rules survive full ServerRuntime restart and deletion" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c1_schema_restart", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    // Phase 1: Register strict schema rule on /articles and shut down cleanly
    {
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

        const sr = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/schema/rules",
            "",
            "{\"collection_pattern\":\"/articles\",\"mode\":\"strict\",\"fields\":[{\"name\":\"title\",\"type\":\"string\",\"required\":true}]}",
        );
        defer sr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sr.status);
    }

    // Phase 2: Full restart on SAME data_dir -> schema rule still present & strictly enforced!
    {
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

        const gs = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/admin/schema", "", "");
        defer gs.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), gs.status);
        try testing.expect(std.mem.find(u8, gs.body, "\"collection_pattern\":\"/articles\"") != null);

        // Missing required title -> 400
        const bad = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", "{\"path\":\"/articles/a1\",\"op\":\"set\",\"payload\":{\"body\":\"missing title\"}}");
        defer bad.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), bad.status);

        // Valid title -> 200
        const good = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", "{\"path\":\"/articles/a1\",\"op\":\"set\",\"payload\":{\"title\":\"Persisted!\"}}");
        defer good.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), good.status);

        // Delete rule -> persists deletion across next restart
        const del = try sendHttpJson(testing.allocator, testing.io, addr, "DELETE", "/admin/schema/rules?collection=%2Farticles", "", "");
        defer del.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), del.status);
        try testing.expect(std.mem.find(u8, del.body, "\"removed\":true") != null);
    }

    // Phase 3: Third restart -> deleted rule stays deleted!
    {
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

        const gs = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/admin/schema", "", "");
        defer gs.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), gs.status);
        try testing.expect(std.mem.find(u8, gs.body, "\"collection_pattern\":\"/articles\"") == null);
    }
}

// ============================================================================
// 5. C6 + C3: Durable Group Commit WAL Flags + archive_errors_total Metrics
// ============================================================================
test "Wave 4 C6/C3: Group Commit writes durable-flagged WAL frames that fail closed on corruption + exposes archive_errors_total" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c6_wal_gc", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    // 1. Write via binary wire `mutate_req` (uses executeMutateSingleNode with defer_wal_sync + syncWal)
    {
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

        const payload_obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "msg", .value = .{ .string = "durable-group-commit" } },
        });
        defer payload_obj.deinit(testing.allocator);

        // Write 2 mutations via binary wire `mutate_req` (uses executeMutateSingleNode with defer_wal_sync + syncWal)
        const muts = [_]struct { mid: []const u8, path: []const u8 }{
            .{ .mid = "mut-c6-1", .path = "/orgs/acme/posts/p1" },
            .{ .mid = "mut-c6-2", .path = "/orgs/acme/posts/p2" },
        };
        for (muts, 0..) |m, idx| {
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(testing.allocator);
            try wire.writeBytes(&body, testing.allocator, "cli-c6");
            try wire.writeBytes(&body, testing.allocator, m.mid);
            try wire.writeU64Le(&body, testing.allocator, 0); // base_revision
            try body.append(testing.allocator, 0); // has_gen = false
            try body.append(testing.allocator, @backingInt(model.MutationOp.set));
            try wire.writeBytes(&body, testing.allocator, m.path);
            try wire.encodeValue(&body, testing.allocator, payload_obj);
            try wire.writeU64Le(&body, testing.allocator, 0);
            try wire.writeU64Le(&body, testing.allocator, 0);

            const req_frame = try wire.encodeFrame(testing.allocator, .mutate_req, 0, @intCast(idx + 1), body.items);
            defer testing.allocator.free(req_frame);

            const resp = try rt.handleWireFrame(testing.allocator, req_frame, null, null);
            defer testing.allocator.free(resp);
            const rhdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.mutate_resp, rhdr.msg_type);
        }

        const ls = rt.lsm.stats();
        try testing.expect(ls.group_commit_fsyncs >= 2);
        try testing.expect(rt.lsm.durableSeq() >= ls.current_seq);

        // Verify C3 metrics expose archive_errors_total in both JSON and Prometheus formats
        const json_m = try rt.renderMetricsJsonAlloc(testing.allocator);
        defer testing.allocator.free(json_m);
        try testing.expect(std.mem.find(u8, json_m, "\"archive_errors_total\":0") != null);

        const prom_m = try rt.renderMetricsPrometheusAlloc(testing.allocator);
        defer testing.allocator.free(prom_m);
        try testing.expect(std.mem.find(u8, prom_m, "archive_errors_total 0") != null);
    }

    // 2. Verify WAL frame 1 on disk carries `frame_flag_synced` (C6) and corrupting its payload
    //    forces `LsmEngine.open` to FAIL CLOSED with `error.CorruptWal`!
    {
        const wal_path = try std.fmt.allocPrint(testing.allocator, "{s}/wal/wal_00000001.log", .{data_path});
        defer testing.allocator.free(wal_path);
        const wf = try std.Io.Dir.cwd().openFile(testing.io, wal_path, .{ .mode = .read_write });
        defer wf.close(testing.io);
        const sz = try wf.length(testing.io);
        try testing.expect(sz > storage.wal.wal_header_bytes + storage.wal.frame_header_bytes + 4);

        var hdr_bytes: [4]u8 = undefined;
        _ = try wf.readPositionalAll(testing.io, &hdr_bytes, storage.wal.wal_header_bytes);
        const len_and_flags = std.mem.readInt(u32, &hdr_bytes, .little);
        try testing.expect((len_and_flags & storage.wal.frame_flag_synced) != 0);

        const corrupt_off: u64 = storage.wal.wal_header_bytes + storage.wal.frame_header_bytes;
        var b: [1]u8 = undefined;
        _ = try wf.readPositionalAll(testing.io, &b, corrupt_off);
        b[0] ^= 0xFF;
        try wf.writePositionalAll(testing.io, &b, corrupt_off);
    }

    {
        var base_dir = try std.Io.Dir.cwd().openDir(testing.io, data_path, .{ .iterate = true });
        defer base_dir.close(testing.io);
        var sio = zdb_core.io.PosixStorageIO.init(testing.allocator, testing.io, base_dir);
        defer sio.deinit();
        var clk = zdb_core.io.RealClock.init(testing.io);
        const open_res = storage.LsmEngine.open(testing.allocator, sio.storageIO(), clk.clock(), ".", .{});
        try testing.expectError(error.CorruptWal, open_res);
    }
}

// ============================================================================
// 6. C8 + D4: Class C `count_only` Wire Subscription + Real FulltextIndex via ServerRuntime
// ============================================================================
test "Wave 4 C8/D4: Class C count_only wire subscription + FulltextIndex real inverted-index execution via ServerRuntime" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c8_d4_rt", .{&tmp.sub_path});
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

    // 1. D4: Create a .fulltext index on /orgs/$orgId/posts/$postId and insert docs
    {
        const r = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/index",
            "",
            "{\"name\":\"posts_ft\",\"collection_pattern\":\"/orgs/$orgId/posts/$postId\",\"kind\":\"fulltext\",\"fields\":[{\"name\":\"body\",\"direction\":\"asc\"}]}",
        );
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    const seed_docs = [_]struct { id: []const u8, status: []const u8, body: []const u8 }{
        .{ .id = "p1", .status = "open", .body = "zig storage engine inverted index" },
        .{ .id = "p2", .status = "open", .body = "raft consensus replication protocol" },
        .{ .id = "p3", .status = "closed", .body = "zig compiler optimizations" },
    };
    for (seed_docs) |d| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/{s}\",\"op\":\"set\",\"payload\":{{\"status\":\"{s}\",\"body\":\"{s}\"}}}}",
            .{ d.id, d.status, d.body },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // Query fulltext via POST /admin/query -> executes real FulltextIndex and returns matching docs (p1, p3)
    {
        const q = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            "",
            "{\"collection\":\"/orgs/acme/posts\",\"fulltext\":{\"field\":\"body\",\"text\":\"zig\"}}",
        );
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer p.deinit();
        const items = p.value.object.get("items").?.array.items;
        try testing.expectEqual(@as(usize, 2), items.len);
        const explain = p.value.object.get("explain").?.object;
        try testing.expectEqualStrings("fulltext_index_scan", explain.get("plan_kind").?.string);
    }

    // 2. C8: Verify decodeOptionalSubscribeQuerySpec decodes trailing count_only=1 byte
    //    AND handleWireFrame(.subscribe_req) creates a real Class C count_only subscription!
    {
        var sub_payload: std.ArrayList(u8) = .empty;
        defer sub_payload.deinit(testing.allocator);
        try wire.writeBytes(&sub_payload, testing.allocator, "/orgs/acme/posts");
        try sub_payload.append(testing.allocator, @backingInt(zdb_core.realtime.SubscriptionKind.direct_collection));
        try sub_payload.append(testing.allocator, 0); // has_cursor = false
        try sub_payload.append(testing.allocator, 1); // has_query_spec = true
        // 1 filter: status == "open"
        try wire.writeU32Le(&sub_payload, testing.allocator, 1);
        try wire.writeBytes(&sub_payload, testing.allocator, "status");
        try sub_payload.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&sub_payload, testing.allocator, .{ .string = "open" });
        // 0 order_by
        try wire.writeU32Le(&sub_payload, testing.allocator, 0);
        // has_limit = false
        try sub_payload.append(testing.allocator, 0);
        // 0 or_groups
        try wire.writeU32Le(&sub_payload, testing.allocator, 0);
        // has_fulltext = false
        try sub_payload.append(testing.allocator, 0);
        // trailing count_only = 1 (Class C!)
        try sub_payload.append(testing.allocator, 1);

        // Verify wire decoder reads count_only = true cleanly
        var probe_pos: usize = 0;
        _ = try wire.readBytesSlice(sub_payload.items, &probe_pos);
        probe_pos += 2; // kind + has_cursor
        var decoded_spec = (try http_ws.decodeOptionalSubscribeQuerySpec(testing.allocator, sub_payload.items, &probe_pos)).?;
        defer decoded_spec.deinit(testing.allocator);
        try testing.expect(decoded_spec.count_only);
        try testing.expectEqual(@as(usize, 1), decoded_spec.filters.len);

        // Now connect a real WebSocket client and send the SUBSCRIBE_REQ with count_only = 1!
        const ws_stream = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer ws_stream.close(testing.io);
        const ws_upgrade =
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        try sendAll(ws_stream, testing.io, ws_upgrade);

        // Read 101 Switching Protocols response
        var ubuf: [512]u8 = undefined;
        var ulen: usize = 0;
        while (std.mem.find(u8, ubuf[0..ulen], "\r\n\r\n") == null) {
            var iov = [_][]u8{ubuf[ulen..]};
            const n = try ws_stream.read(testing.io, &iov);
            try testing.expect(n > 0);
            ulen += n;
        }
        try testing.expect(std.mem.startsWith(u8, ubuf[0..ulen], "HTTP/1.1 101 "));

        // Send masked binary WS frame containing SUBSCRIBE_REQ
        const sub_frame = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 77, sub_payload.items);
        defer testing.allocator.free(sub_frame);

        var ws_out: std.ArrayList(u8) = .empty;
        defer ws_out.deinit(testing.allocator);
        try ws_out.append(testing.allocator, 0x82); // FIN + binary
        const mask = [4]u8{ 0x11, 0x22, 0x33, 0x44 };
        if (sub_frame.len < 126) {
            try ws_out.append(testing.allocator, 0x80 | @as(u8, @intCast(sub_frame.len)));
        } else {
            try ws_out.append(testing.allocator, 0x80 | 126);
            var len2: [2]u8 = undefined;
            std.mem.writeInt(u16, &len2, @intCast(sub_frame.len), .big);
            try ws_out.appendSlice(testing.allocator, &len2);
        }
        try ws_out.appendSlice(testing.allocator, &mask);
        for (sub_frame, 0..) |b, i| {
            try ws_out.append(testing.allocator, b ^ mask[i & 3]);
        }
        try sendAll(ws_stream, testing.io, ws_out.items);

        // Read WS binary reply (SUBSCRIBE_ACK)
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        var rbuf: [2048]u8 = undefined;
        while (true) {
            if (http_ws.parseWsFrame(rx.items)) |wsf| {
                const ack_hdr = try wire.FrameHeader.decode(wsf.payload);
                try testing.expectEqual(wire.MsgType.subscribe_ack, ack_hdr.msg_type);
                try testing.expectEqual(@as(u32, 77), ack_hdr.request_id);
                // Verify RealtimeEngine registered a Class C count_only view subscription!
                rt.lockEngineShared();
                defer rt.unlockEngineShared();
                try testing.expectEqual(@as(usize, 1), rt.realtime_engine.activeCount());
                var found_count_only = false;
                var sit = rt.realtime_engine.subs.valueIterator();
                while (sit.next()) |sptr| {
                    if (sptr.*.class == .class_c and sptr.*.count_only) {
                        found_count_only = true;
                    }
                }
                try testing.expect(found_count_only);
                break;
            } else |_| {
                var iov = [_][]u8{&rbuf};
                const n = try ws_stream.read(testing.io, &iov);
                try testing.expect(n > 0);
                try rx.appendSlice(testing.allocator, rbuf[0..n]);
            }
        }
    }
}
