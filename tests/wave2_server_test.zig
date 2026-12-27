const std = @import("std");
const testing = std.testing;
const zdb_core = @import("core");
const zdb_server = @import("server");

const model = zdb_core.model;
const codec = zdb_core.codec;
const security = zdb_core.security;
const wire = codec.wire_codec;

const http_ws = zdb_server.http_ws;
const config_mod = zdb_server.config;
const ServerConfig = config_mod.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const AuthContext = security.AuthContext;

fn sendAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn readAllHttp(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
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
    body: []const u8,

    fn deinit(self: HttpResp, allocator: std.mem.Allocator) void {
        allocator.free(self.raw);
    }
};

fn sendHttpJson(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    bearer: ?[]const u8,
    body: []const u8,
) !HttpResp {
    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(allocator, "{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n", .{
        method,
        target,
        body.len,
    });
    if (bearer) |tok| {
        try req.print(allocator, "Authorization: Bearer {s}\r\n", .{tok});
    }
    try req.appendSlice(allocator, "\r\n");
    if (body.len > 0) try req.appendSlice(allocator, body);

    try sendAll(stream, io, req.items);
    const raw = try readAllHttp(allocator, stream, io);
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
        .body = raw[hdr_end + 4 ..],
    };
}

fn decodeChangeEventWire(payload: []const u8, pos: *usize, allocator: std.mem.Allocator) !struct {
    revision: u64,
    ordinal: u32,
    path: []u8,
} {
    const pid = try wire.readBytesSlice(payload, pos);
    _ = pid;
    const rev = try wire.readU64Le(payload, pos);
    const ord = try wire.readU32Le(payload, pos);
    _ = try wire.readU64Le(payload, pos); // tx_id
    _ = try wire.readBytesSlice(payload, pos); // mutation_id
    const rpath = try wire.readBytesDup(payload, pos, allocator);
    errdefer allocator.free(rpath);
    if (pos.* >= payload.len) return error.UnexpectedEof;
    pos.* += 1; // op
    const cf_count = try wire.readU32Le(payload, pos);
    for (0..cf_count) |_| {
        _ = try wire.readBytesSlice(payload, pos);
    }
    const before_val = try wire.decodeValue(payload, pos, allocator);
    before_val.deinit(allocator);
    const after_val = try wire.decodeValue(payload, pos, allocator);
    after_val.deinit(allocator);
    return .{ .revision = rev, .ordinal = ord, .path = rpath };
}

test "P0-1: sync_pull wire trailing (after_ordinal, has_more, last_ordinal) pagination" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sync_ord", .{&tmp.sub_path});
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

    // Execute a single multi-op transaction creating 3 records in the SAME revision (ordinals 0, 1, 2)
    const p1 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "n", .value = .{ .int64 = 1 } }});
    defer p1.deinit(testing.allocator);
    const p2 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "n", .value = .{ .int64 = 2 } }});
    defer p2.deinit(testing.allocator);
    const p3 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "n", .value = .{ .int64 = 3 } }});
    defer p3.deinit(testing.allocator);

    const tx_res = try rt.partition_engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx1",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = p1 },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = p2 },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = p3 },
            },
        },
    }, null);
    defer tx_res.deinit(testing.allocator);
    try testing.expect(tx_res == .ok);
    const tx_rev = tx_res.ok.revision;

    // 1. Pull from after_rev=0 (no ordinal) -> all 3 events + trailing has_more=0, last_ordinal=maxInt(u32)
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(testing.allocator);
        try wire.writeBytes(&req, testing.allocator, "acme");
        try wire.writeU64Le(&req, testing.allocator, 0);
        try req.append(testing.allocator, 0); // has_expected_epoch = 0
        const frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, req.items);
        defer testing.allocator.free(frame);

        const resp = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, hdr.msg_type);

        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(resp, &pos); // epoch
        const resp_rev = try wire.readU64Le(resp, &pos);
        _ = try wire.readU64Le(resp, &pos); // gc_floor
        _ = try wire.readU64Le(resp, &pos); // sec_ver
        const count = try wire.readU32Le(resp, &pos);
        try testing.expectEqual(tx_rev, resp_rev);
        try testing.expectEqual(@as(u32, 3), count);

        for (0..count) |i| {
            const ev = try decodeChangeEventWire(resp, &pos, testing.allocator);
            defer testing.allocator.free(ev.path);
            try testing.expectEqual(tx_rev, ev.revision);
            try testing.expectEqual(@as(u32, @intCast(i)), ev.ordinal);
        }
        try testing.expectEqual(@as(usize, 5), resp.len - pos);
        const has_more = resp[pos];
        pos += 1;
        const last_ord = try wire.readU32Le(resp, &pos);
        try testing.expectEqual(@as(u8, 0), has_more);
        try testing.expectEqual(std.math.maxInt(u32), last_ord);
    }

    // 2. Pull with after_rev=tx_rev and after_ordinal=0 -> resumes at ordinal 1 and 2 ONLY!
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(testing.allocator);
        try wire.writeBytes(&req, testing.allocator, "acme");
        try wire.writeU64Le(&req, testing.allocator, tx_rev);
        try req.append(testing.allocator, 0); // has_expected_epoch = 0
        try req.append(testing.allocator, 1); // has_after_ordinal = 1
        try wire.writeU32Le(&req, testing.allocator, 0); // after_ordinal = 0
        const frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 2, req.items);
        defer testing.allocator.free(frame);

        const resp = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, hdr.msg_type);

        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(resp, &pos); // epoch
        _ = try wire.readU64Le(resp, &pos); // rev
        _ = try wire.readU64Le(resp, &pos); // gc_floor
        _ = try wire.readU64Le(resp, &pos); // sec_ver
        const count = try wire.readU32Le(resp, &pos);
        try testing.expectEqual(@as(u32, 2), count);

        const ev1 = try decodeChangeEventWire(resp, &pos, testing.allocator);
        defer testing.allocator.free(ev1.path);
        try testing.expectEqual(@as(u32, 1), ev1.ordinal);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", ev1.path);

        const ev2 = try decodeChangeEventWire(resp, &pos, testing.allocator);
        defer testing.allocator.free(ev2.path);
        try testing.expectEqual(@as(u32, 2), ev2.ordinal);
        try testing.expectEqualStrings("/orgs/acme/posts/p3", ev2.path);

        const has_more = resp[pos];
        pos += 1;
        const last_ord = try wire.readU32Le(resp, &pos);
        try testing.expectEqual(@as(u8, 0), has_more);
        try testing.expectEqual(std.math.maxInt(u32), last_ord);
    }
}

test "Studio v2: lossless typed JSON roundtrip + CAS 409 conflict + /admin/query filters, cursor, suggested_index.kind, impersonate" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/studio_v2", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "wave2-studio-test-secret-key-256";
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwt-hs256-secret",
        jwt_secret,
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

    const now_sec: i64 = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s);
    const admin_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"admin1\",\"role\":\"admin\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", admin_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(admin_jwt);

    const bob_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(bob_claims);
    const bob_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", bob_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(bob_jwt);

    // Register RLS policies for test collections (ZDB is default-deny for authenticated callers)
    {
        const p1 = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/rls",
            admin_jwt,
            "{\"pattern\":\"/typed/$id\",\"can_get\":\"true\",\"can_list\":\"true\",\"can_create\":\"true\",\"can_update\":\"true\",\"can_delete\":\"true\"}",
        );
        defer p1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), p1.status);

        const p2 = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/rls",
            admin_jwt,
            "{\"pattern\":\"/orgs/$orgId/posts/$postId\",\"can_get\":\"true\",\"can_list\":\"true\",\"can_create\":\"true\",\"can_update\":\"true\",\"can_delete\":\"true\"}",
        );
        defer p2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), p2.status);
    }

    // 1. Lossless typed JSON roundtrip ($ts, $ref, $bytes, $i64 > 2^53, safe int)
    {
        const mut_body =
            \\{"path":"/typed/doc1","op":"set","payload":{
            \\  "created_at":{"$ts":1735300000123456},
            \\  "author":{"$ref":"/users/alice"},
            \\  "blob":{"$bytes":"AQIDBA=="},
            \\  "big_id":{"$i64":"9007199254740993"},
            \\  "small_num":42,
            \\  "score":{"$f64":3.5}
            \\}}
        ;
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", admin_jwt, mut_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    {
        const q = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/query", admin_jwt, "{\"collection\":\"/typed\",\"limit\":10}");
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer parsed.deinit();
        const item_val = parsed.value.object.get("items").?.array.items[0].object.get("value").?.object;
        try testing.expectEqual(@as(i64, 1735300000123456), item_val.get("created_at").?.object.get("$ts").?.integer);
        try testing.expectEqualStrings("/users/alice", item_val.get("author").?.object.get("$ref").?.string);
        try testing.expectEqualStrings("AQIDBA==", item_val.get("blob").?.object.get("$bytes").?.string);
        try testing.expectEqualStrings("9007199254740993", item_val.get("big_id").?.object.get("$i64").?.string);
        try testing.expectEqual(@as(i64, 42), item_val.get("small_num").?.integer);
    }

    // 2. CAS conflict (409) via POST /admin/mutate with stale expected_generation
    {
        // Matching generation=1 succeeds
        const ok_res = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            admin_jwt,
            "{\"path\":\"/typed/doc1\",\"op\":\"set\",\"expected_generation\":1,\"payload\":{\"v\":2}}",
        );
        defer ok_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), ok_res.status);

        // Stale generation=99 fails with HTTP 409 cas_conflict
        const cas_res = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            admin_jwt,
            "{\"path\":\"/typed/doc1\",\"op\":\"set\",\"expected_generation\":99,\"payload\":{\"v\":3}}",
        );
        defer cas_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 409), cas_res.status);
        try testing.expect(std.mem.find(u8, cas_res.body, "\"error\":\"cas_conflict\"") != null);
    }

    // 3. Seed records in /items for filter/order_by/cursor/suggested_index/impersonate tests
    const docs = [_]struct { id: []const u8, owner: []const u8, priority: i64 }{
        .{ .id = "i1", .owner = "alice", .priority = 10 },
        .{ .id = "i2", .owner = "alice", .priority = 20 },
        .{ .id = "i3", .owner = "bob", .priority = 30 },
    };
    for (docs) |d| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"/orgs/acme/posts/{s}\",\"op\":\"set\",\"payload\":{{\"owner\":\"{s}\",\"priority\":{d}}}}}",
            .{ d.id, d.owner, d.priority },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", admin_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 4. Query with filter & order_by BEFORE index -> 400 INDEX_REQUIRED with suggested_index.kind!
    {
        const q = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            admin_jwt,
            "{\"collection\":\"/orgs/acme/posts\",\"filters\":[{\"field\":\"owner\",\"op\":\"==\",\"value\":\"alice\"}],\"order_by\":[{\"field\":\"priority\",\"direction\":\"desc\"}],\"limit\":1}",
        );
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), q.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer parsed.deinit();
        try testing.expectEqualStrings("INDEX_REQUIRED", parsed.value.object.get("error").?.string);
        const si = parsed.value.object.get("suggested_index").?.object;
        try testing.expectEqualStrings("composite", si.get("kind").?.string);
        try testing.expectEqualStrings("/orgs/$orgId/posts/$postId", si.get("collection_pattern").?.string);
    }

    // 5. Create index via POST /admin/index with auto-ID (id omitted / 0) + idempotency check!
    var created_idx_id: i64 = 0;
    {
        const idx_body =
            \\{"collection_pattern":"/orgs/$orgId/posts/$postId","kind":"composite","fields":[{"name":"owner","direction":"asc"},{"name":"priority","direction":"desc"}]}
        ;
        const r1 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/index", admin_jwt, idx_body);
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r1.status);
        var p1 = try std.json.parseFromSlice(std.json.Value, testing.allocator, r1.body, .{});
        defer p1.deinit();
        created_idx_id = p1.value.object.get("id").?.integer;
        try testing.expect(created_idx_id > 0);
        try testing.expectEqual(true, p1.value.object.get("created").?.bool);

        // Second call with identical definition -> idempotent! Same ID, created=false
        const r2 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/index", admin_jwt, idx_body);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);
        var p2 = try std.json.parseFromSlice(std.json.Value, testing.allocator, r2.body, .{});
        defer p2.deinit();
        try testing.expectEqual(created_idx_id, p2.value.object.get("id").?.integer);
        try testing.expectEqual(false, p2.value.object.get("created").?.bool);
    }

    // 6. Now paginated query with filter + order_by + next_cursor works across 2 pages!
    {
        const q1 = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            admin_jwt,
            "{\"collection\":\"/orgs/acme/posts\",\"filters\":[{\"field\":\"owner\",\"op\":\"==\",\"value\":\"alice\"}],\"order_by\":[{\"field\":\"priority\",\"direction\":\"desc\"}],\"limit\":1}",
        );
        defer q1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q1.status);
        var p1 = try std.json.parseFromSlice(std.json.Value, testing.allocator, q1.body, .{});
        defer p1.deinit();
        const items1 = p1.value.object.get("items").?.array.items;
        try testing.expectEqual(@as(usize, 1), items1.len);
        try testing.expectEqualStrings("/orgs/acme/posts/i2", items1[0].object.get("path").?.string);
        const next_cursor = p1.value.object.get("next_cursor").?.string;
        try testing.expect(next_cursor.len > 0);

        const q2_body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"collection\":\"/orgs/acme/posts\",\"filters\":[{{\"field\":\"owner\",\"op\":\"==\",\"value\":\"alice\"}}],\"order_by\":[{{\"field\":\"priority\",\"direction\":\"desc\"}}],\"limit\":1,\"page_cursor\":\"{s}\"}}",
            .{next_cursor},
        );
        defer testing.allocator.free(q2_body);
        const q2 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/query", admin_jwt, q2_body);
        defer q2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q2.status);
        var p2 = try std.json.parseFromSlice(std.json.Value, testing.allocator, q2.body, .{});
        defer p2.deinit();
        const items2 = p2.value.object.get("items").?.array.items;
        try testing.expectEqual(@as(usize, 1), items2.len);
        try testing.expectEqualStrings("/orgs/acme/posts/i1", items2[0].object.get("path").?.string);
    }

    // 7. RLS Simulator `impersonate`: register RLS policy `record.owner == auth.uid`
    {
        const rls_res = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/rls",
            admin_jwt,
            "{\"pattern\":\"/orgs/$orgId/posts/$postId\",\"can_get\":\"record.owner == auth.uid\",\"can_list\":\"record.owner == auth.uid\"}",
        );
        defer rls_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), rls_res.status);

        // Admin impersonating bob sees ONLY bob's post (i3) and gets impersonated_uid="bob"
        const sim_res = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            admin_jwt,
            "{\"collection\":\"/orgs/acme/posts\",\"impersonate\":{\"uid\":\"bob\",\"roles\":[\"member\"]}}",
        );
        defer sim_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sim_res.status);
        var sp = try std.json.parseFromSlice(std.json.Value, testing.allocator, sim_res.body, .{});
        defer sp.deinit();
        try testing.expectEqualStrings("bob", sp.value.object.get("impersonated_uid").?.string);
        const sitems = sp.value.object.get("items").?.array.items;
        try testing.expectEqual(@as(usize, 1), sitems.len);
        try testing.expectEqualStrings("/orgs/acme/posts/i3", sitems[0].object.get("path").?.string);

        // Non-admin user attempting impersonate -> 403 permission_denied!
        const deny_res = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            bob_jwt,
            "{\"collection\":\"/orgs/acme/posts\",\"impersonate\":{\"uid\":\"alice\"}}",
        );
        defer deny_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), deny_res.status);
    }

    // 8. Drop index via DELETE /admin/index?id=<id>
    {
        const del_target = try std.fmt.allocPrint(testing.allocator, "/admin/index?id={d}", .{created_idx_id});
        defer testing.allocator.free(del_target);
        const dr = try sendHttpJson(testing.allocator, testing.io, addr, "DELETE", del_target, admin_jwt, "");
        defer dr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), dr.status);
    }
}

test "Auto-boundary discovery in /admin/schema + SchemaRegistry strict/warn/delete + lock-free /readyz + /admin/backup & restore" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/schema_readyz", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);
    const restore_root = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    defer testing.allocator.free(restore_root);
    const restore_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/restored_db", .{&tmp.sub_path});
    defer testing.allocator.free(restore_path);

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

    // 1. Write auto-boundary docs into /notes and /projects/p1/cards
    {
        const r1 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n1\",\"op\":\"set\",\"payload\":{\"title\":\"Hello\"}}");
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r1.status);

        const r2 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n2\",\"op\":\"set\",\"payload\":{\"title\":\"World\"}}");
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);

        const r3 = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/projects/p1/cards/c1\",\"op\":\"set\",\"payload\":{\"name\":\"Card 1\"}}");
        defer r3.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r3.status);
    }

    // 2. Register strict schema rule on /notes -> missing required `title` rejected, valid accepted
    {
        const sr = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/schema/rules",
            null,
            "{\"collection_pattern\":\"/notes\",\"mode\":\"strict\",\"fields\":[{\"name\":\"title\",\"type\":\"string\",\"required\":true}]}",
        );
        defer sr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sr.status);

        // Invalid payload (missing required title) -> rejected with 400!
        const bad = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n3\",\"op\":\"set\",\"payload\":{\"body\":\"no title\"}}");
        defer bad.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), bad.status);

        // Valid payload -> accepted!
        const good = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n3\",\"op\":\"set\",\"payload\":{\"title\":\"Valid\"}}");
        defer good.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), good.status);
    }

    // 3. GET /admin/schema exposes discovered `collections`, `schemas`, `dev_mode`, `unindexed_scan_threshold`
    {
        const sres = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
        defer sres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), sres.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, sres.body, .{});
        defer parsed.deinit();
        try testing.expectEqual(true, parsed.value.object.get("dev_mode").?.bool);
        try testing.expectEqual(@as(i64, 1000), parsed.value.object.get("unindexed_scan_threshold").?.integer);

        const cols = parsed.value.object.get("collections").?.array.items;
        var found_notes = false;
        var found_cards = false;
        for (cols) |c| {
            const p = c.object.get("path").?.string;
            const cnt = c.object.get("count").?.integer;
            if (std.mem.eql(u8, p, "/notes") and cnt == 3) found_notes = true;
            if (std.mem.eql(u8, p, "/projects/p1/cards") and cnt == 1) found_cards = true;
        }
        try testing.expect(found_notes);
        try testing.expect(found_cards);

        const schemas = parsed.value.object.get("schemas").?.array.items;
        try testing.expectEqual(@as(usize, 1), schemas.len);
        try testing.expectEqualStrings("/notes", schemas[0].object.get("collection_pattern").?.string);
        try testing.expectEqualStrings("strict", schemas[0].object.get("mode").?.string);
    }

    // 4. DELETE /admin/schema/rules?collection=%2Fnotes removes strict rule
    {
        const dr = try sendHttpJson(testing.allocator, testing.io, addr, "DELETE", "/admin/schema/rules?collection=%2Fnotes", null, "");
        defer dr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), dr.status);
        try testing.expect(std.mem.find(u8, dr.body, "\"removed\":true") != null);

        // Now writing without title succeeds!
        const ok = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n4\",\"op\":\"set\",\"payload\":{\"body\":\"relaxed\"}}");
        defer ok.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), ok.status);
    }

    // 5. Dev mode unindexed query returns 200 + unindexed_scan_warning=true!
    {
        const q = try sendHttpJson(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            null,
            "{\"collection\":\"/notes\",\"filters\":[{\"field\":\"title\",\"op\":\"==\",\"value\":\"Hello\"}]}",
        );
        defer q.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), q.status);
        var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, q.body, .{});
        defer parsed.deinit();
        try testing.expectEqual(true, parsed.value.object.get("unindexed_scan_warning").?.bool);
        try testing.expectEqual(@as(usize, 1), parsed.value.object.get("items").?.array.items.len);
    }

    // 6. Lock-free /readyz responds instantaneously EVEN WHILE `rt.engine_mutex` IS HELD!
    {
        rt.engine_mutex.lockUncancelable(testing.io);
        defer rt.engine_mutex.unlock(testing.io);

        const ready_res = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/readyz", null, "");
        defer ready_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), ready_res.status);
        try testing.expect(std.mem.find(u8, ready_res.body, "\"ready\":true") != null);
        try testing.expect(std.mem.find(u8, ready_res.body, "\"current_seq\":") != null);
    }

    // 7. POST /admin/backup returns immutable auto-{epoch}-{ts}-{seq} ID + POST /admin/restore bumps epoch
    {
        const bres = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/backup", null, "{}");
        defer bres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), bres.status);
        var bp = try std.json.parseFromSlice(std.json.Value, testing.allocator, bres.body, .{});
        defer bp.deinit();
        const backup_id = bp.value.object.get("backup_id").?.string;
        try testing.expect(std.mem.startsWith(u8, backup_id, "auto-"));

        // Verify /metrics?format=json reports backup_success_total=1 and latency fields
        const mres = try sendHttpJson(testing.allocator, testing.io, addr, "GET", "/metrics?format=json", null, "");
        defer mres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), mres.status);
        try testing.expect(std.mem.find(u8, mres.body, "\"backup_success_total\":1") != null);
        try testing.expect(std.mem.find(u8, mres.body, "\"commit_latency_p50\":") != null);
        try testing.expect(std.mem.find(u8, mres.body, "\"commit_latency_p95\":") != null);
        try testing.expect(std.mem.find(u8, mres.body, "\"commit_latency_p99\":") != null);

        // Restore into a separate directory via POST /admin/restore
        const rbody = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"backup_id\":\"{s}\",\"target_data_dir\":\"{s}\"}}",
            .{ backup_id, restore_path },
        );
        defer testing.allocator.free(rbody);
        const rres = try sendHttpJson(testing.allocator, testing.io, addr, "POST", "/admin/restore", null, rbody);
        defer rres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), rres.status);
        var rp = try std.json.parseFromSlice(std.json.Value, testing.allocator, rres.body, .{});
        defer rp.deinit();
        try testing.expectEqual(rp.value.object.get("previous_epoch").?.integer + 1, rp.value.object.get("new_epoch").?.integer);
    }
}

test "Binary wire: auto-ID admin_index_req ensureIndex + OR/fulltext query flags + single-lookup exact_get + subscribe trailing query spec" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/wire_ext", .{&tmp.sub_path});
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

    // Seed 2 docs
    const d1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
        .{ .key = "body", .value = .{ .string = "zig database engine rocks" } },
    });
    defer d1.deinit(testing.allocator);
    const d2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "closed" } },
        .{ .key = "body", .value = .{ .string = "archived report" } },
    });
    defer d2.deinit(testing.allocator);

    (try rt.partition_engine.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = d1 }, null)).deinit(testing.allocator);
    (try rt.partition_engine.mutate(.{ .client_id = "c", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = d2 }, null)).deinit(testing.allocator);

    // 1. Binary admin_index_req with id=0 (auto-ID) called twice -> idempotent!
    {
        var pl: std.ArrayList(u8) = .empty;
        defer pl.deinit(testing.allocator);
        try pl.append(testing.allocator, 0); // action = add
        try wire.writeU32Le(&pl, testing.allocator, 0); // id = 0 (auto)
        try wire.writeBytes(&pl, testing.allocator, ""); // auto-name
        try wire.writeBytes(&pl, testing.allocator, "/orgs/$orgId/posts/$postId");
        try pl.append(testing.allocator, @backingInt(model.IndexKind.scalar));
        try pl.append(testing.allocator, @backingInt(model.IndexState.ready));
        try wire.writeU32Le(&pl, testing.allocator, 64);
        try wire.writeU32Le(&pl, testing.allocator, 1);
        try wire.writeBytes(&pl, testing.allocator, "status");
        try pl.append(testing.allocator, @backingInt(model.SortDirection.asc));

        const frame = try wire.encodeFrame(testing.allocator, .admin_index_req, 0, 10, pl.items);
        defer testing.allocator.free(frame);

        const r1 = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(r1);
        try testing.expectEqual(wire.MsgType.admin_index_resp, (try wire.FrameHeader.decode(r1)).msg_type);
        var p1: usize = wire.header_size + 1;
        const cnt1 = try wire.readU32Le(r1, &p1);
        try testing.expectEqual(@as(u32, 1), cnt1);

        // Call again -> still count=1 (idempotent!)
        const r2 = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(r2);
        var p2: usize = wire.header_size + 1;
        const cnt2 = try wire.readU32Le(r2, &p2);
        try testing.expectEqual(@as(u32, 1), cnt2);
    }

    // 2. Binary query_req with flags 0x40 (or_groups) + 0x80 (fulltext)
    {
        var pl: std.ArrayList(u8) = .empty;
        defer pl.deinit(testing.allocator);
        try wire.writeBytes(&pl, testing.allocator, "/orgs/acme/posts");
        try pl.append(testing.allocator, 0x40 | 0x80); // has_or_groups | has_fulltext
        try wire.writeU32Le(&pl, testing.allocator, 0); // filters
        try wire.writeU32Le(&pl, testing.allocator, 0); // order_by
        try wire.writeU32Le(&pl, testing.allocator, 0); // projection
        try wire.writeU32Le(&pl, testing.allocator, 0); // include_refs
        // or_groups: 2 branches (status == "open") OR (status == "closed")
        try wire.writeU32Le(&pl, testing.allocator, 2);
        try wire.writeU32Le(&pl, testing.allocator, 1);
        try wire.writeBytes(&pl, testing.allocator, "status");
        try pl.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&pl, testing.allocator, .{ .string = "open" });
        try wire.writeU32Le(&pl, testing.allocator, 1);
        try wire.writeBytes(&pl, testing.allocator, "status");
        try pl.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&pl, testing.allocator, .{ .string = "closed" });
        // fulltext: field="body", query="zig engine"
        try wire.writeBytes(&pl, testing.allocator, "body");
        try wire.writeBytes(&pl, testing.allocator, "zig engine");

        const frame = try wire.encodeFrame(testing.allocator, .query_req, 0, 11, pl.items);
        defer testing.allocator.free(frame);

        const resp = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.query_resp, (try wire.FrameHeader.decode(resp)).msg_type);
        var pos: usize = wire.header_size + 16; // skip snap_rev + epoch
        const count = try wire.readU64Le(resp, &pos);
        try testing.expectEqual(@as(u64, 1), count);
    }

    // 3. Binary exact_get single-lookup (getWithMetadata)
    {
        var pl: std.ArrayList(u8) = .empty;
        defer pl.deinit(testing.allocator);
        try wire.writeBytes(&pl, testing.allocator, "/orgs/acme/posts/p1");
        try pl.append(testing.allocator, 0x20); // exact_get
        try wire.writeU32Le(&pl, testing.allocator, 0);
        try wire.writeU32Le(&pl, testing.allocator, 0);
        try wire.writeU32Le(&pl, testing.allocator, 0);
        try wire.writeU32Le(&pl, testing.allocator, 0);

        const frame = try wire.encodeFrame(testing.allocator, .query_req, 0, 12, pl.items);
        defer testing.allocator.free(frame);

        const resp = try rt.handleWireFrame(testing.allocator, frame, null, null);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.query_resp, (try wire.FrameHeader.decode(resp)).msg_type);
        var pos: usize = wire.header_size + 16;
        const count = try wire.readU64Le(resp, &pos);
        try testing.expectEqual(@as(u64, 1), count);
    }

    // 4. Optional trailing subscribe query spec decoder roundtrip (matching TS/Swift/Kotlin wire format)
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try sp.append(testing.allocator, 1); // has_spec = 1
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 filter
        try wire.writeBytes(&sp, testing.allocator, "status");
        try sp.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&sp, testing.allocator, .{ .string = "open" });
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 orderBy
        try wire.writeBytes(&sp, testing.allocator, "priority");
        try sp.append(testing.allocator, @backingInt(model.SortDirection.desc));
        try sp.append(testing.allocator, 1); // has_limit = 1
        try wire.writeU32Le(&sp, testing.allocator, 25);
        try wire.writeU32Le(&sp, testing.allocator, 0); // 0 orGroups
        try sp.append(testing.allocator, 1); // has_fulltext = 1
        try wire.writeBytes(&sp, testing.allocator, "body");
        try wire.writeBytes(&sp, testing.allocator, "zig");

        var pos: usize = 0;
        var spec = (try http_ws.decodeOptionalSubscribeQuerySpec(testing.allocator, sp.items, &pos)).?;
        defer spec.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), spec.filters.len);
        try testing.expectEqual(@as(usize, 1), spec.order_by.len);
        try testing.expectEqual(@as(?u32, 25), spec.limit);
        try testing.expectEqualStrings("zig", spec.fulltext.?.text);
    }
}
