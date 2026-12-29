const std = @import("std");
const testing = std.testing;
const core = @import("core");
const zdb_core = core;
const server = @import("server");
const zdb_server = server;

const model = core.model;
const codec = core.codec;
const storage = core.storage;
const security = core.security;
const wire = codec.wire_codec;

const http_ws = server.http_ws;
const gateway_main = server.gateway_main;
const core_rpc = server.core_rpc;
const config_mod = server.config;
const jwks_mod = server.jwks_fetcher;
const archive = server.archive;
const ServerConfig = config_mod.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const AuthContext = security.AuthContext;

const http_helpers = @import("support/http_helpers.zig");
const sendAll = http_helpers.sendAll;
const readAllRaw = http_helpers.readAllRaw;
const readAllHttp = http_helpers.readAllHttp;
const readUntilHttpEnd = http_helpers.readUntilHttpEnd;
const consumeHead = http_helpers.consumeHead;
const HttpResp = http_helpers.HttpResp;
const KeepAliveHttpResp = http_helpers.KeepAliveHttpResp;
const sendRawHttp = http_helpers.sendRawHttp;
const sendHttpJsonBearer = http_helpers.sendHttpJsonBearer;
const sendHttpJsonHeaders = http_helpers.sendHttpJsonHeaders;
const sendHttpJsonWithHost = http_helpers.sendHttpJsonWithHost;
const readOneHttpResponse = http_helpers.readOneHttpResponse;
const readHttpResponseOnStream = http_helpers.readHttpResponseOnStream;
const sendWsHandshakeStatus = http_helpers.sendWsHandshakeStatus;
const sendMaskedWsBinary = http_helpers.sendMaskedWsBinary;
const readNextWsPayload = http_helpers.readNextWsPayload;
const encodeMutateSetFrame = http_helpers.encodeMutateSetFrame;
const encodeExactGetFrame = http_helpers.encodeExactGetFrame;
const decodeChangeEventWire = http_helpers.decodeChangeEventWire;

test "server: sync_pull wire trailing pagination with after_ordinal, has_more, and last_ordinal" {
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
            .partition_id = "orgs",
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
        try wire.writeBytes(&req, testing.allocator, "orgs");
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
        try wire.writeBytes(&req, testing.allocator, "orgs");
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

test "server: Studio lossless typed JSON roundtrip, CAS 409 conflict, and /admin/query filters, cursor, suggested_index.kind, and impersonate" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/studio_v2", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "test-studio-auth-secret-key-256b";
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
        const p1 = try sendHttpJsonBearer(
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

        const p2 = try sendHttpJsonBearer(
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
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", admin_jwt, mut_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    {
        const q = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/query", admin_jwt, "{\"collection\":\"/typed\",\"limit\":10}");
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
        const ok_res = try sendHttpJsonBearer(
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
        const cas_res = try sendHttpJsonBearer(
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
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", admin_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 4. Query with filter & order_by BEFORE index -> 400 INDEX_REQUIRED with suggested_index.kind!
    {
        const q = try sendHttpJsonBearer(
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
        try testing.expectEqualStrings("/orgs/acme/posts/$docId", si.get("collection_pattern").?.string);
    }

    // 5. Create index via POST /admin/index with auto-ID (id omitted / 0) + idempotency check!
    var created_idx_id: i64 = 0;
    {
        const idx_body =
            \\{"collection_pattern":"/orgs/$orgId/posts/$postId","kind":"composite","fields":[{"name":"owner","direction":"asc"},{"name":"priority","direction":"desc"}]}
        ;
        const r1 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/index", admin_jwt, idx_body);
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r1.status);
        var p1 = try std.json.parseFromSlice(std.json.Value, testing.allocator, r1.body, .{});
        defer p1.deinit();
        created_idx_id = p1.value.object.get("id").?.integer;
        try testing.expect(created_idx_id > 0);
        try testing.expectEqual(true, p1.value.object.get("created").?.bool);

        // Second call with identical definition -> idempotent! Same ID, created=false
        const r2 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/index", admin_jwt, idx_body);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);
        var p2 = try std.json.parseFromSlice(std.json.Value, testing.allocator, r2.body, .{});
        defer p2.deinit();
        try testing.expectEqual(created_idx_id, p2.value.object.get("id").?.integer);
        try testing.expectEqual(false, p2.value.object.get("created").?.bool);
    }

    // 6. Now paginated query with filter + order_by + next_cursor works across 2 pages!
    {
        const q1 = try sendHttpJsonBearer(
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
        const q2 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/query", admin_jwt, q2_body);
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
        const rls_res = try sendHttpJsonBearer(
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
        const sim_res = try sendHttpJsonBearer(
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
        const deny_res = try sendHttpJsonBearer(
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
        const dr = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "DELETE", del_target, admin_jwt, "");
        defer dr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), dr.status);
    }
}

test "server: auto-boundary discovery in /admin/schema, SchemaRegistry strict/warn/delete, lock-free /readyz, and /admin/backup restore" {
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
        const r1 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n1\",\"op\":\"set\",\"payload\":{\"title\":\"Hello\"}}");
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r1.status);

        const r2 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n2\",\"op\":\"set\",\"payload\":{\"title\":\"World\"}}");
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);

        const r3 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/projects/p1/cards/c1\",\"op\":\"set\",\"payload\":{\"name\":\"Card 1\"}}");
        defer r3.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r3.status);
    }

    // 2. Register strict schema rule on /notes -> missing required `title` rejected, valid accepted
    {
        const sr = try sendHttpJsonBearer(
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
        const bad = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n3\",\"op\":\"set\",\"payload\":{\"body\":\"no title\"}}");
        defer bad.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), bad.status);

        // Valid payload -> accepted!
        const good = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n3\",\"op\":\"set\",\"payload\":{\"title\":\"Valid\"}}");
        defer good.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), good.status);
    }

    // 3. GET /admin/schema exposes discovered `collections`, `schemas`, `dev_mode`, `unindexed_scan_threshold`
    {
        const sres = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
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
        const dr = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "DELETE", "/admin/schema/rules?collection=%2Fnotes", null, "");
        defer dr.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), dr.status);
        try testing.expect(std.mem.find(u8, dr.body, "\"removed\":true") != null);

        // Now writing without title succeeds!
        const ok = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", null, "{\"path\":\"/notes/n4\",\"op\":\"set\",\"payload\":{\"body\":\"relaxed\"}}");
        defer ok.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), ok.status);
    }

    // 5. Dev mode unindexed query returns 200 + unindexed_scan_warning=true!
    {
        const q = try sendHttpJsonBearer(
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

        const ready_res = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", null, "");
        defer ready_res.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), ready_res.status);
        try testing.expect(std.mem.find(u8, ready_res.body, "\"ready\":true") != null);
        try testing.expect(std.mem.find(u8, ready_res.body, "\"current_seq\":") != null);
    }

    // 7. POST /admin/backup returns immutable auto-{epoch}-{ts}-{seq} ID + POST /admin/restore bumps epoch
    {
        const bres = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/backup", null, "{}");
        defer bres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), bres.status);
        var bp = try std.json.parseFromSlice(std.json.Value, testing.allocator, bres.body, .{});
        defer bp.deinit();
        const backup_id = bp.value.object.get("backup_id").?.string;
        try testing.expect(std.mem.startsWith(u8, backup_id, "auto-"));

        // Verify /metrics?format=json reports backup_success_total=1 and latency fields
        const mres = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/metrics?format=json", null, "");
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
        const rres = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/restore", null, rbody);
        defer rres.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), rres.status);
        var rp = try std.json.parseFromSlice(std.json.Value, testing.allocator, rres.body, .{});
        defer rp.deinit();
        try testing.expectEqual(rp.value.object.get("previous_epoch").?.integer + 1, rp.value.object.get("new_epoch").?.integer);
    }
}

test "server: binary wire auto-ID admin_index_req ensureIndex, OR/fulltext query flags, single-lookup exact_get, and subscribe trailing query spec" {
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

test "server: concurrent MVCC readers and group-commit writers through ServerRuntime with LsmStats in /metrics" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/conc_rpc", .{&tmp.sub_path});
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

    // Verify /metrics?format=json and Prometheus /metrics expose all fields
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    {
        const mjson = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/metrics?format=json", null, "");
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
        const mprom = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/metrics", null, "");
        defer mprom.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), mprom.status);
        try testing.expect(std.mem.find(u8, mprom.body, "block_cache_hits ") != null);
        try testing.expect(std.mem.find(u8, mprom.body, "group_commit_batches ") != null);
        try testing.expect(std.mem.find(u8, mprom.body, "bg_flushes_completed ") != null);
        try testing.expect(std.mem.find(u8, mprom.body, "bg_compactions_completed ") != null);
    }
}

test "server: HTTP/1.1 Keep-Alive serves 5 sequential requests over a single TCP socket and shuts down cleanly" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/http_keepalive", .{&tmp.sub_path});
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
            try sendAll(s, testing.io, req.raw);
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
    try sendAll(idle_s, testing.io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var idle_rx: std.ArrayList(u8) = .empty;
    defer idle_rx.deinit(testing.allocator);
    const r_idle = try readOneHttpResponse(testing.allocator, &idle_rx, idle_s, testing.io);
    defer r_idle.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 200), r_idle.status);
    // Defer block will call srv.deinit() while `idle_s` is still open — must exit cleanly without hanging!
}

test "http: parser rejects Transfer-Encoding, duplicate Content-Length, obs-fold, and bare LF with 400 and Connection: close" {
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

test "server: dev loopback enforcement, PORT loopback, ZDB_RAFT_ENABLED=false, Admin CSRF, confined /admin/restore, and HTTPS-only JWKS" {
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
            const r = try sendHttpJsonHeaders(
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
            const r = try sendHttpJsonHeaders(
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
        const bres = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/backup", "", "{}");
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
            const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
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
            const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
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
            const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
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
            const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/restore", "", body);
            defer r.deinit(testing.allocator);
            try testing.expectEqual(@as(u16, 200), r.status);
        }
    }
}

test "server: Studio CAS expected_revision and expected_generation return 409 with lossless $f64 and >2^53 $ts roundtrip" {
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
        const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "X-ZDB-Studio: 1\r\n", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        var p = try std.json.parseFromSlice(std.json.Value, testing.allocator, r.body, .{});
        defer p.deinit();
        rev1 = p.value.object.get("revision").?.integer;
        gen1 = p.value.object.get("generation").?.integer;
    }

    // 2. Read back via POST /admin/query and verify $f64 wrapper on 5.0 and string $ts on >2^53
    {
        const q = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/query", "", "{\"collection\":\"/studio_docs\",\"limit\":10}");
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
        const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", cas_ok_body);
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
        const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", stale_set);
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
        const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", stale_patch);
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
        const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", ok_patch);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
}

test "server: persisted SchemaRegistry rules survive full ServerRuntime restart and deletion" {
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

        const sr = try sendHttpJsonHeaders(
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

        const gs = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "GET", "/admin/schema", "", "");
        defer gs.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), gs.status);
        try testing.expect(std.mem.find(u8, gs.body, "\"collection_pattern\":\"/articles\"") != null);

        // Missing required title -> 400
        const bad = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", "{\"path\":\"/articles/a1\",\"op\":\"set\",\"payload\":{\"body\":\"missing title\"}}");
        defer bad.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), bad.status);

        // Valid title -> 200
        const good = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", "{\"path\":\"/articles/a1\",\"op\":\"set\",\"payload\":{\"title\":\"Persisted!\"}}");
        defer good.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), good.status);

        // Delete rule -> persists deletion across next restart
        const del = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "DELETE", "/admin/schema/rules?collection=%2Farticles", "", "");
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

        const gs = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "GET", "/admin/schema", "", "");
        defer gs.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), gs.status);
        try testing.expect(std.mem.find(u8, gs.body, "\"collection_pattern\":\"/articles\"") == null);
    }
}

test "server: Class C count_only wire subscription and FulltextIndex inverted-index execution via ServerRuntime" {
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
        const r = try sendHttpJsonHeaders(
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
        const r = try sendHttpJsonHeaders(testing.allocator, testing.io, addr, "POST", "/admin/mutate", "", body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // Query fulltext via POST /admin/query -> executes real FulltextIndex and returns matching docs (p1, p3)
    {
        const q = try sendHttpJsonHeaders(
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

    // 2. Verify decodeOptionalSubscribeQuerySpec decodes trailing count_only=1 byte
    // AND handleWireFrame(.subscribe_req) creates a real Class C count_only subscription!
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

test "http: WebSocket cross-origin Origin and DNS-rebinding Host rejected with 403 on /ws and /admin/query in dev mode" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/schema_cas", .{&tmp.sub_path});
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

    // 1b. WebSocket /ws rejects cross-host loopback mismatch (127.0.0.1 vs localhost),
    // while accepting https:// same-host (TLS reverse proxy), exact matching http:// loopback Origin, or omitted Origin (CLI/SDK)
    const https_origin = try std.fmt.allocPrint(testing.allocator, "https://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(https_origin);
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, localhost_origin));
    try testing.expectEqual(@as(u16, 101), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, https_origin));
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

    // 1d. /admin/query succeeds with valid loopback Host + Origin (http & https same-host, 127.0.0.1, localhost, [::1])
    {
        const orig_hdr = try std.fmt.allocPrint(testing.allocator, "Origin: {s}\r\n", .{https_origin});
        defer testing.allocator.free(orig_hdr);
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, orig_hdr, "{\"collection\":\"/items\"}");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }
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

test "server: Studio DELETE with stale expected_revision returns 409 Conflict and preserves newer doc" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/del_cas", .{&tmp.sub_path});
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

test "server: atomic lsm.isPoisoned immediately flips /readyz to 503 ready=false" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/wal_poison", .{&tmp.sub_path});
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

test "http: POST /v1/rpc in dev rejects cross-origin, DNS-rebinding Host, and non-binary Content-Type; Gateway HTTP/1.1 rejects missing Host" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/rpc_guard", .{&tmp.sub_path});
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

    const ping_frame = try wire.encodeFrame(testing.allocator, .ping, 0, 42, "rpc-ping");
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

    // 3. Mismatched loopback host Origin (localhost vs 127.0.0.1) rejected with 403;
    //    same-host https:// Origin (TLS reverse proxy) accepted with 200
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
        try testing.expectEqual(@as(u16, 200), r.status);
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
        const core_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/gw_host_core", .{&tmp.sub_path});
        defer testing.allocator.free(core_dir);
        var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen=127.0.0.1:0",
            "--peers=node1=127.0.0.1:9100",
            "--data-dir",
            core_dir,
            "--node-id=test-core-node",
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

        // Also verify CoreRPC streamed pinned-checkpoint backup works via CoreRpcClient
        var rpc_cli = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, rpc_ep, null);
        defer rpc_cli.deinit();
        var bp: std.ArrayList(u8) = .empty;
        defer bp.deinit(testing.allocator);
        try wire.writeBytes(&bp, testing.allocator, "corerpc-snap");
        const bframe = try wire.encodeFrame(testing.allocator, .admin_backup_req, 0, 108, bp.items);
        defer testing.allocator.free(bframe);
        const bresp = try rpc_cli.callWireFrame(testing.allocator, null, bframe);
        defer testing.allocator.free(bresp);
        const bhdr = try wire.FrameHeader.decode(bresp);
        try testing.expectEqual(wire.MsgType.admin_backup_resp, bhdr.msg_type);
        try testing.expectEqual(@as(u8, 1), bresp[wire.header_size]);
    }
}

test "ws: malformed and truncated WebSocket and Wire FrameHeader inputs cause zero crash and leave HttpWsServer healthy" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/srv_fuzz", .{&tmp.sub_path});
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
    const srv_thread = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_thread.join();
    }

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. Send malformed/truncated Wire FrameHeaders inside valid WS binary frames -> expect clean error_resp
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        const hend = try readUntilHttpEnd(&rx, testing.allocator, s, testing.io);
        consumeHead(&rx, hend);

        const bad_frames = [_][]const u8{
            &.{}, // 0 bytes
            &.{0x44}, // 1 byte
            &.{ 0x44, 0x5A, 1, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, // 15 bytes (truncated 16B FrameHeader)
            &.{ 0xDE, 0xAD, 1, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, // bad magic
            &.{ 0x44, 0x5A, 99, 22, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, // bad version
            &.{ 0x44, 0x5A, 1, 200, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 }, // unknown msg_type
            &.{ 0x44, 0x5A, 1, 22, 0, 0, 0, 0, 7, 0, 0, 0, 200, 0, 0, 0, 1, 2 }, // payload_len=200 > actual=2
        };

        for (bad_frames) |bf| {
            try sendMaskedWsBinary(s, testing.io, bf);
            const resp = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        }

        // Connection still alive: valid Ping -> Pong
        const ping_f = try wire.encodeFrame(testing.allocator, .ping, 0, 4242, "alive");
        defer testing.allocator.free(ping_f);
        try sendMaskedWsBinary(s, testing.io, ping_f);
        const pong_r = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(pong_r);
        const phdr = try wire.FrameHeader.decode(pong_r);
        try testing.expectEqual(wire.MsgType.pong, phdr.msg_type);
        try testing.expectEqual(@as(u32, 4242), phdr.request_id);
    }

    // 2. Send malformed/truncated/oversized RFC 6455 WS frame headers -> server closes cleanly without panic/DoS
    const bad_ws_raws = [_][]const u8{
        &.{ 0x82, 0xFE, 0x00 }, // truncated 16-bit extended length
        &.{ 0x82, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }, // > max_ws_frame_bytes
        &.{ 0x82, 0x85, 0x11, 0x22 }, // truncated mask key
        &.{ 0x83, 0x80, 0x00, 0x00, 0x00, 0x00 }, // unsupported WS opcode 0x3
    };
    for (bad_ws_raws) |raw_ws| {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);
        const hend = try readUntilHttpEnd(&rx, testing.allocator, s, testing.io);
        consumeHead(&rx, hend);
        try sendAll(s, testing.io, raw_ws);
    }

    // 3. Verify server remains completely healthy on /healthz after all malformed inputs
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
    }
}

test "http: /admin/query and /admin/boundaries reject u32 overflow cleanly without panic" {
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

test "server: Studio HTML has no dynamic inline onclick XSS and Gateway CoreSubKey isolates endpoints" {
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "onclick=\"selectDocByPath") == null);
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "onclick=\"pickCollection") == null);
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "src=\"/studio.js\"") != null);
    try testing.expect(std.mem.find(u8, http_ws.studio_html, "href=\"/studio.css\"") != null);
    try testing.expect(std.mem.find(u8, http_ws.studio_js, "data-doc-path=") != null);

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

test "ws: slow direct WS subscriber does not block broadcastPendingDeltas" {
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
    try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx: std.ArrayList(u8) = .empty;
    defer rx.deinit(testing.allocator);
    const hend = try readUntilHttpEnd(&rx, testing.allocator, ws, testing.io);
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
    try sendMaskedWsBinary(ws, testing.io, sf);
    const sr = try readNextWsPayload(&rx, testing.allocator, ws, testing.io);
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

test "http: split HTTP POST with large body growth does not trigger header-slice use-after-free" {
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
    try sendAll(s, testing.io, headers);
    {
        var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
        _ = std.posix.poll(&pfd, 30) catch {};
    }
    var off: usize = 0;
    while (off < ping_frame.len) {
        const end = @min(ping_frame.len, off + 8192);
        try sendAll(s, testing.io, ping_frame[off..end]);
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
    // Wire Ping payloads > 1024 bytes are rejected with invalid_argument (while the 128 KiB HTTP body
    // still exercises raw_buf reallocation without header-slice UAF).
    try testing.expectEqual(wire.MsgType.error_resp, rhdr.msg_type);
    try testing.expectEqual(@as(u32, 777), rhdr.request_id);
    var epos: usize = wire.header_size;
    const err_code_u16 = try wire.readU16Le(body, &epos);
    try testing.expectEqual(@backingInt(ErrorCode.invalid_argument), err_code_u16);

    // Verify 1024-byte Ping succeeds with Pong while 1025-byte Ping is rejected with invalid_argument.
    {
        var ok_buf: [1024]u8 = @splat('K');
        const ok_ping = try wire.encodeFrame(testing.allocator, .ping, 0, 778, &ok_buf);
        defer testing.allocator.free(ok_ping);
        const ok_resp = try rt.handleWireFrame(testing.allocator, ok_ping, null, null);
        defer testing.allocator.free(ok_resp);
        const ok_hdr = try wire.FrameHeader.decode(ok_resp);
        try testing.expectEqual(wire.MsgType.pong, ok_hdr.msg_type);
        try testing.expectEqual(@as(u32, 778), ok_hdr.request_id);
        try testing.expectEqual(@as(u32, 1024), ok_hdr.payload_len);

        var big_buf: [1025]u8 = @splat('X');
        const big_ping = try wire.encodeFrame(testing.allocator, .ping, 0, 779, &big_buf);
        defer testing.allocator.free(big_ping);
        const big_resp = try rt.handleWireFrame(testing.allocator, big_ping, null, null);
        defer testing.allocator.free(big_resp);
        const big_hdr = try wire.FrameHeader.decode(big_resp);
        try testing.expectEqual(wire.MsgType.error_resp, big_hdr.msg_type);
        try testing.expectEqual(@as(u32, 779), big_hdr.request_id);
    }
}

test "http: allowed_origins permits configured cross-origin SPA while rejecting evil origins, and /admin/query enforces clause caps" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/allowed_orig_caps", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--dev",
        "--allowed-origins=https://spa.example.com",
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
    const valid_host = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{port});
    defer testing.allocator.free(valid_host);

    // 1. Unit check for reverse-proxy https:// same-host vs cross-host
    try testing.expect(server.http_codec.isOriginAllowed("https://zdb.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!server.http_codec.isOriginAllowed("https://evil.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));

    // 2. Live HTTP/WS server allows configured SPA origin and rejects evil origin
    try testing.expectEqual(@as(u16, 101), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, "https://spa.example.com"));
    try testing.expectEqual(@as(u16, 403), try sendWsHandshakeStatus(testing.allocator, testing.io, addr, "/ws", valid_host, "https://evil.example.com"));
    {
        const r_ok = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "Origin: https://spa.example.com\r\n", "{\"collection\":\"/items\"}");
        defer r_ok.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r_ok.status);

        const r_bad = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "Origin: https://evil.example.com\r\n", "{\"collection\":\"/items\"}");
        defer r_bad.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 403), r_bad.status);
    }

    // 3. POST /admin/query enforces caps: max_query_filters=64, max_query_order_by=16, max_query_or_groups=16, max_query_includes=16
    {
        // 65 filters -> 400
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.appendSlice(testing.allocator, "{\"collection\":\"/items\",\"filters\":[");
        for (0..65) |i| {
            if (i > 0) try buf.append(testing.allocator, ',');
            try buf.print(testing.allocator, "{{\"field\":\"f{d}\",\"op\":\"eq\",\"value\":{d}}}", .{ i, i });
        }
        try buf.appendSlice(testing.allocator, "]}");
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "", buf.items);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r.status);
    }
    {
        // 17 order_by -> 400
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.appendSlice(testing.allocator, "{\"collection\":\"/items\",\"order_by\":[");
        for (0..17) |i| {
            if (i > 0) try buf.append(testing.allocator, ',');
            try buf.print(testing.allocator, "{{\"field\":\"f{d}\",\"direction\":\"asc\"}}", .{i});
        }
        try buf.appendSlice(testing.allocator, "]}");
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "", buf.items);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r.status);
    }
    {
        // 17 or_groups -> 400
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.appendSlice(testing.allocator, "{\"collection\":\"/items\",\"or_groups\":[");
        for (0..17) |i| {
            if (i > 0) try buf.append(testing.allocator, ',');
            try buf.print(testing.allocator, "[{{\"field\":\"f{d}\",\"op\":\"eq\",\"value\":1}}]", .{i});
        }
        try buf.appendSlice(testing.allocator, "]}");
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "", buf.items);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r.status);
    }
    {
        // 17 includes -> 400
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(testing.allocator);
        try buf.appendSlice(testing.allocator, "{\"collection\":\"/items\",\"includes\":[");
        for (0..17) |i| {
            if (i > 0) try buf.append(testing.allocator, ',');
            try buf.print(testing.allocator, "\"ref_{d}\"", .{i});
        }
        try buf.appendSlice(testing.allocator, "]}");
        const r = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "", buf.items);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r.status);
    }

    // 4. Regression (CWE-401/CWE-400): malformed `or_groups` and `impersonate` HTTP 400 parse errors must leak 0 bytes
    {
        var large_str: [4096]u8 = undefined;
        @memset(&large_str, 'A');

        // 4a. Single or_group: first filter allocates 4 KiB string, second filter `{}` is malformed -> HTTP 400, 0 leaks
        const body1 = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"collection\":\"/orgs/acme/posts\",\"or_groups\":[[{{\"field\":\"x\",\"op\":\"==\",\"value\":\"{s}\"}},{{}}]]}}",
            .{&large_str},
        );
        defer testing.allocator.free(body1);
        const r1 = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "", body1);
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r1.status);
        try testing.expect(std.mem.find(u8, r1.body, "malformed or_groups filter") != null);

        // 4b. Valid first or_group + malformed second or_group -> HTTP 400, 0 leaks
        const body2 = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"collection\":\"/orgs/acme/posts\",\"or_groups\":[[{{\"field\":\"ok\",\"op\":\"==\",\"value\":\"{s}\"}}],[{{\"field\":\"x\",\"op\":\"==\",\"value\":\"{s}\"}},{{}}]]}}",
            .{ &large_str, &large_str },
        );
        defer testing.allocator.free(body2);
        const r2 = try sendHttpJsonWithHost(testing.allocator, testing.io, addr, "POST", "/admin/query", valid_host, "", body2);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r2.status);
        try testing.expect(std.mem.find(u8, r2.body, "malformed or_groups filter") != null);

        // 4c. Malformed `impersonate` claims & roles (`$ref` invalid path) -> HTTP 400, 0 leaks (imp_uid_dup freed)
        const r3 = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            valid_host,
            "",
            "{\"collection\":\"/orgs/acme/posts\",\"impersonate\":{\"uid\":\"impersonated-user-with-heap-dup\",\"claims\":{\"bad\":{\"$ref\":\"not-a-path\"}}}}",
        );
        defer r3.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r3.status);
        try testing.expect(std.mem.find(u8, r3.body, "invalid impersonate claims") != null);

        const r4 = try sendHttpJsonWithHost(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            valid_host,
            "",
            "{\"collection\":\"/orgs/acme/posts\",\"impersonate\":{\"uid\":\"impersonated-user-with-heap-dup\",\"roles\":[{\"$ref\":\"not-a-path\"}]}}",
        );
        defer r4.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r4.status);
        try testing.expect(std.mem.find(u8, r4.body, "invalid impersonate roles") != null);
    }
}

test "http_ws: sameAuthIdentity preserves subscriptions on ephemeral JWT refresh and revokes on same-sub claim downgrade" {
    // 1. Unit checks on sameAuthIdentity
    {
        const c1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "exp", .value = .{ .int64 = 1000 } },
            .{ .key = "iat", .value = .{ .int64 = 900 } },
            .{ .key = "jti", .value = .{ .string = "tok-1" } },
            .{ .key = "role", .value = .{ .string = "reader" } },
            .{ .key = "tenant_id", .value = .{ .string = "acme" } },
        });
        defer c1.deinit(testing.allocator);

        const c2_refresh = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "auth_time", .value = .{ .int64 = 950 } },
            .{ .key = "exp", .value = .{ .int64 = 2000 } },
            .{ .key = "iat", .value = .{ .int64 = 1100 } },
            .{ .key = "jti", .value = .{ .string = "tok-2" } },
            .{ .key = "nbf", .value = .{ .int64 = 1099 } },
            .{ .key = "role", .value = .{ .string = "reader" } },
            .{ .key = "tenant_id", .value = .{ .string = "acme" } },
        });
        defer c2_refresh.deinit(testing.allocator);

        const c3_downgrade = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "exp", .value = .{ .int64 = 2000 } },
            .{ .key = "iat", .value = .{ .int64 = 1100 } },
            .{ .key = "jti", .value = .{ .string = "tok-3" } },
            .{ .key = "role", .value = .{ .string = "guest" } },
            .{ .key = "tenant_id", .value = .{ .string = "acme" } },
        });
        defer c3_downgrade.deinit(testing.allocator);

        const a1 = AuthContext{ .uid = "alice", .claims = c1, .security_version = 1, .authenticated = true };
        const a2 = AuthContext{ .uid = "alice", .claims = c2_refresh, .security_version = 1, .authenticated = true };
        const a3 = AuthContext{ .uid = "alice", .claims = c3_downgrade, .security_version = 1, .authenticated = true };

        try testing.expect(http_ws.sameAuthIdentity(a1, a2));
        try testing.expect(!http_ws.sameAuthIdentity(a1, a3));
    }

    // 2. End-to-end WS Class B subscription test:
    //    (a) normal JWT refresh with same role & newer exp preserves subscription and delivers deltas,
    //    (b) same-sub JWT downgrade (role: "reader" -> "guest") revokes subscription so zero future
    //        view_exit or private-path deltas leak!
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/ws_claim_downgrade", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "zdb-ws-claim-downgrade-fence-secret-32b";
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

    const reader_claims_1 = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"role\":\"reader\",\"iat\":{d},\"jti\":\"r1\",\"exp\":{d}}}", .{ now_sec, now_sec + 600 });
    defer testing.allocator.free(reader_claims_1);
    const reader_jwt_1 = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", reader_claims_1, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(reader_jwt_1);

    const reader_claims_2 = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"role\":\"reader\",\"iat\":{d},\"jti\":\"r2\",\"auth_time\":{d},\"exp\":{d}}}", .{ now_sec + 5, now_sec, now_sec + 1800 });
    defer testing.allocator.free(reader_claims_2);
    const reader_jwt_2 = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", reader_claims_2, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(reader_jwt_2);

    const guest_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"role\":\"guest\",\"iat\":{d},\"jti\":\"g1\",\"exp\":{d}}}", .{ now_sec + 10, now_sec + 2400 });
    defer testing.allocator.free(guest_claims);
    const guest_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", guest_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(guest_jwt);

    // Register RLS policy granting read/list to `role == 'reader'` or `role == 'admin'`,
    // plus a secondary index on `status` so production-mode Class B filtered queries execute indexed.
    {
        const p = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/rls",
            admin_jwt,
            "{\"pattern\":\"/orgs/$orgId/secret/$id\",\"can_get\":\"auth.claims.role == 'reader' || auth.claims.role == 'admin'\",\"can_list\":\"auth.claims.role == 'reader' || auth.claims.role == 'admin'\",\"can_create\":\"auth.claims.role == 'admin'\",\"can_update\":\"auth.claims.role == 'admin'\",\"can_delete\":\"auth.claims.role == 'admin'\"}",
        );
        defer p.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), p.status);

        const idx = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/index",
            admin_jwt,
            "{\"name\":\"secret_status_idx\",\"collection_pattern\":\"/orgs/$orgId/secret/$id\",\"fields\":[{\"name\":\"status\",\"direction\":\"asc\"}]}",
        );
        defer idx.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), idx.status);
    }

    // Seed initial matching record `/orgs/acme/secret/d1`
    {
        const m = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/secret/d1\",\"op\":\"set\",\"payload\":{\"status\":\"active\",\"secret\":\"s1\"}}",
        );
        defer m.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), m.status);
    }

    // Open WebSocket connection
    const ws_stream = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer ws_stream.close(testing.io);
    const ws_req = try std.fmt.allocPrint(
        testing.allocator,
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        .{srv.bound_port},
    );
    defer testing.allocator.free(ws_req);
    try sendAll(ws_stream, testing.io, ws_req);

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(testing.allocator);
    {
        var tmp_b: [1024]u8 = undefined;
        while (std.mem.find(u8, rx_buf.items, "\r\n\r\n") == null) {
            var iov = [_][]u8{&tmp_b};
            const n = try ws_stream.read(testing.io, &iov);
            try testing.expect(n > 0);
            try rx_buf.appendSlice(testing.allocator, tmp_b[0..n]);
        }
        const hend = std.mem.find(u8, rx_buf.items, "\r\n\r\n").?;
        try testing.expect(std.mem.find(u8, rx_buf.items[0..hend], "101 Switching Protocols") != null);
        consumeHead(&rx_buf, hend + 4);
    }

    // Helper: send AuthReq over WS and assert AuthResp
    const sendWsAuth = struct {
        fn call(s: std.Io.net.Stream, rx: *std.ArrayList(u8), req_id: u32, tok: []const u8) !void {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, tok);
            const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, req_id, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(s, testing.io, f);
            const resp = try readNextWsPayload(rx, testing.allocator, s, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.auth_resp, hdr.msg_type);
            try testing.expectEqual(req_id, hdr.request_id);
        }
    }.call;

    // Authenticate as alice (role: reader)
    try sendWsAuth(ws_stream, &rx_buf, 1, reader_jwt_1);

    // Subscribe Class B filtered view: status == "active"
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/secret");
        try sp.append(testing.allocator, @backingInt(core.realtime.SubscriptionKind.direct_collection));
        try sp.append(testing.allocator, 0); // has_cursor = false
        try sp.append(testing.allocator, 1); // has_spec = true
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 filter
        try wire.writeBytes(&sp, testing.allocator, "status");
        try sp.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&sp, testing.allocator, .{ .string = "active" });
        try wire.writeU32Le(&sp, testing.allocator, 0); // order_by_len = 0
        try sp.append(testing.allocator, 0); // has_limit = false
        try wire.writeU32Le(&sp, testing.allocator, 0); // or_groups_len = 0
        try sp.append(testing.allocator, 0); // has_fulltext = false
        try sp.append(testing.allocator, 0); // count_only = false

        const sub_f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sub_f);
        try sendMaskedWsBinary(ws_stream, testing.io, sub_f);
        const ack = try readNextWsPayload(&rx_buf, testing.allocator, ws_stream, testing.io);
        defer testing.allocator.free(ack);
        const ahdr = try wire.FrameHeader.decode(ack);
        try testing.expectEqual(wire.MsgType.subscribe_ack, ahdr.msg_type);
    }

    rt.lockEngineShared();
    try testing.expectEqual(@as(usize, 1), rt.realtime_engine.activeCount());
    rt.unlockEngineShared();

    // (a) Normal JWT refresh: same sub & role ("reader"), newer exp/iat/jti -> subscription MUST be preserved!
    try sendWsAuth(ws_stream, &rx_buf, 3, reader_jwt_2);

    rt.lockEngineShared();
    try testing.expectEqual(@as(usize, 1), rt.realtime_engine.activeCount());
    rt.unlockEngineShared();

    // Mutate `/orgs/acme/secret/d2` and confirm the preserved subscription delivers a subscribe_delta!
    {
        const m = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/secret/d2\",\"op\":\"set\",\"payload\":{\"status\":\"active\",\"secret\":\"after-refresh\"}}",
        );
        defer m.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), m.status);
    }
    {
        const delta = try readNextWsPayload(&rx_buf, testing.allocator, ws_stream, testing.io);
        defer testing.allocator.free(delta);
        const dhdr = try wire.FrameHeader.decode(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, dhdr.msg_type);
        try testing.expect(std.mem.find(u8, delta, "after-refresh") != null);
    }

    // (b) Same-sub JWT claim downgrade (`role: "reader"` -> `role: "guest"`):
    //     subscription MUST be immediately revoked so zero future view_exit or private paths leak!
    try sendWsAuth(ws_stream, &rx_buf, 4, guest_jwt);

    rt.lockEngineShared();
    try testing.expectEqual(@as(usize, 0), rt.realtime_engine.activeCount());
    rt.unlockEngineShared();

    // Mutate d1 so it would have caused a Class B `view_exit`, and insert d3 matching the old filter.
    {
        const m1 = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/secret/d1\",\"op\":\"set\",\"payload\":{\"status\":\"archived\",\"secret\":\"leaked-exit\"}}",
        );
        defer m1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), m1.status);

        const m2 = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/mutate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/secret/d3\",\"op\":\"set\",\"payload\":{\"status\":\"active\",\"secret\":\"leaked-insert\"}}",
        );
        defer m2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), m2.status);
    }

    // Barrier Ping: verify the ONLY frame returned is Pong (zero subscribe_delta / view_exit frames!).
    {
        const ping_f = try wire.encodeFrame(testing.allocator, .ping, 0, 99, "barrier");
        defer testing.allocator.free(ping_f);
        try sendMaskedWsBinary(ws_stream, testing.io, ping_f);

        const next_frame = try readNextWsPayload(&rx_buf, testing.allocator, ws_stream, testing.io);
        defer testing.allocator.free(next_frame);
        const nhdr = try wire.FrameHeader.decode(next_frame);
        try testing.expectEqual(wire.MsgType.pong, nhdr.msg_type);
        try testing.expectEqual(@as(u32, 99), nhdr.request_id);
    }
}

test "http_ws: per-principal realtime subscription tenant isolation prevents Alice from exhausting Bob's quota (CWE-863/CWE-770)" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/ws_tenant_iso", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "zdb-ws-tenant-isolation-secret-key-32b";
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

    // Configure a tight per-principal tenant cap (2/conn, 3/tenant) so Alice can saturate
    // her entire tenant quota across 2 connections in milliseconds.
    rt.lockEngineExclusiveDrained();
    rt.realtime_engine.backpressure.config.max_subscriptions_per_conn = 2;
    rt.realtime_engine.backpressure.config.max_subscriptions_per_tenant = 3;
    rt.unlockEngineExclusive();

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

    const alice_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(alice_claims);
    const alice_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", alice_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(alice_jwt);

    const bob_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(bob_claims);
    const bob_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", bob_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(bob_jwt);

    // Allow authenticated members to list/get `/orgs/$orgId/items/$id`
    {
        const p = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/rls",
            admin_jwt,
            "{\"pattern\":\"/orgs/$orgId/items/$id\",\"can_get\":\"auth.authenticated\",\"can_list\":\"auth.authenticated\",\"can_create\":\"auth.claims.role == 'admin'\",\"can_update\":\"auth.claims.role == 'admin'\",\"can_delete\":\"auth.claims.role == 'admin'\"}",
        );
        defer p.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), p.status);
    }

    const openWsAndAuth = struct {
        fn call(
            a: std.Io.net.IpAddress,
            port: u16,
            jwt: []const u8,
            rx: *std.ArrayList(u8),
        ) !std.Io.net.Stream {
            const s = try a.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
            errdefer s.close(testing.io);
            const upgrade = try std.fmt.allocPrint(
                testing.allocator,
                "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                .{port},
            );
            defer testing.allocator.free(upgrade);
            try sendAll(s, testing.io, upgrade);
            {
                var tmp_b: [1024]u8 = undefined;
                while (std.mem.find(u8, rx.items, "\r\n\r\n") == null) {
                    var iov = [_][]u8{&tmp_b};
                    const n = try s.read(testing.io, &iov);
                    try testing.expect(n > 0);
                    try rx.appendSlice(testing.allocator, tmp_b[0..n]);
                }
                const hend = std.mem.find(u8, rx.items, "\r\n\r\n").?;
                try testing.expect(std.mem.find(u8, rx.items[0..hend], "101 Switching Protocols") != null);
                consumeHead(rx, hend + 4);
            }

            var ap: std.ArrayList(u8) = .empty;
            defer ap.deinit(testing.allocator);
            try wire.writeBytes(&ap, testing.allocator, jwt);
            const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
            defer testing.allocator.free(af);
            try sendMaskedWsBinary(s, testing.io, af);
            const resp = try readNextWsPayload(rx, testing.allocator, s, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.auth_resp, hdr.msg_type);
            return s;
        }
    }.call;

    const sendClassASub = struct {
        fn call(
            s: std.Io.net.Stream,
            rx: *std.ArrayList(u8),
            req_id: u32,
            path: []const u8,
        ) !wire.MsgType {
            var sp: std.ArrayList(u8) = .empty;
            defer sp.deinit(testing.allocator);
            try wire.writeBytes(&sp, testing.allocator, path);
            try sp.append(testing.allocator, @backingInt(core.realtime.SubscriptionKind.exact_path));
            try sp.append(testing.allocator, 0); // has_cursor = false
            const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, req_id, sp.items);
            defer testing.allocator.free(sf);
            try sendMaskedWsBinary(s, testing.io, sf);
            const resp = try readNextWsPayload(rx, testing.allocator, s, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            return hdr.msg_type;
        }
    }.call;

    var rx_a1: std.ArrayList(u8) = .empty;
    defer rx_a1.deinit(testing.allocator);
    const alice_ws1 = try openWsAndAuth(addr, srv.bound_port, alice_jwt, &rx_a1);
    defer alice_ws1.close(testing.io);

    var rx_a2: std.ArrayList(u8) = .empty;
    defer rx_a2.deinit(testing.allocator);
    const alice_ws2 = try openWsAndAuth(addr, srv.bound_port, alice_jwt, &rx_a2);
    defer alice_ws2.close(testing.io);

    var rx_b1: std.ArrayList(u8) = .empty;
    defer rx_b1.deinit(testing.allocator);
    const bob_ws1 = try openWsAndAuth(addr, srv.bound_port, bob_jwt, &rx_b1);
    defer bob_ws1.close(testing.io);

    // Alice fills her entire tenant quota (3 subscriptions across 2 connections):
    try testing.expectEqual(wire.MsgType.subscribe_ack, try sendClassASub(alice_ws1, &rx_a1, 10, "/orgs/acme/items/i1"));
    try testing.expectEqual(wire.MsgType.subscribe_ack, try sendClassASub(alice_ws1, &rx_a1, 11, "/orgs/acme/items/i2"));
    try testing.expectEqual(wire.MsgType.subscribe_ack, try sendClassASub(alice_ws2, &rx_a2, 12, "/orgs/acme/items/i3"));

    // Alice's 4th subscription MUST be rejected (quota exhausted for u:alice)
    try testing.expectEqual(wire.MsgType.error_resp, try sendClassASub(alice_ws2, &rx_a2, 13, "/orgs/acme/items/i4"));

    // Bob's quota bucket (u:bob) is completely isolated: Bob MUST still subscribe cleanly!
    try testing.expectEqual(wire.MsgType.subscribe_ack, try sendClassASub(bob_ws1, &rx_b1, 20, "/orgs/acme/items/i1"));
    try testing.expectEqual(wire.MsgType.subscribe_ack, try sendClassASub(bob_ws1, &rx_b1, 21, "/orgs/acme/items/i2"));

    // Verify backpressure tenant isolation state directly: zero shared "default" bucket!
    rt.lockEngineShared();
    defer rt.unlockEngineShared();
    try testing.expect(rt.realtime_engine.backpressure.tenants.get("default") == null);
    try testing.expectEqual(@as(usize, 3), rt.realtime_engine.backpressure.tenants.get("u:alice").?.sub_count);
    try testing.expectEqual(@as(usize, 2), rt.realtime_engine.backpressure.tenants.get("u:bob").?.sub_count);
}

test "security: sync_pull redacts truncated unauthorized scans (>2048 events) and suppresses unauthorized cursor_expired probes" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sync_redact_sec", .{&tmp.sub_path});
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

    try rt.boundaries.addRule("/orgs/$orgId/posts/$postId", "orgId", false, null, 0);
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) || record.owner == auth.uid",
        .can_list = "isMember($orgId) || record.owner == auth.uid",
        .can_create = "auth.authenticated",
    });

    _ = try rt.membership_store.grantMembership("victim", "alice", "member");
    _ = try rt.membership_store.grantMembership("other", "bob", "member");

    const user_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer user_claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = user_claims,
        .security_version = rt.security_tracker.currentVersion(),
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = user_claims,
        .security_version = rt.security_tracker.currentVersion(),
        .authenticated = true,
    };

    // Seed 2,400 retained victim events across 12 multi-op transactions (200 ops each, revisions 1..12)
    // so ChangeJournal.scanFromBoundedCursor (default max_events = 2048) MUST truncate!
    const victim_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
    });
    defer victim_doc.deinit(testing.allocator);

    for (0..12) |batch| {
        var ops: [200]model.TxSubOp = undefined;
        var paths: [200][]u8 = undefined;
        var init_paths: usize = 0;
        defer {
            for (paths[0..init_paths]) |ps| testing.allocator.free(ps);
        }
        for (0..200) |j| {
            const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/victim/posts/v{d}_{d}", .{ batch, j });
            paths[j] = ps;
            init_paths += 1;
            ops[j] = .{
                .op = .set,
                .path = try Path.parse(ps),
                .payload = victim_doc,
            };
        }
        const mid = try std.fmt.allocPrint(testing.allocator, "vtx-{d}", .{batch});
        defer testing.allocator.free(mid);
        const res = try rt.partition_engine.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "victim",
                .ops = &ops,
            },
        }, alice);
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
    }

    // Advance gc_floor to 1 so Vector A (after_rev = 1, >2048 retained events follow) has a non-zero gc_floor
    // and Vector B (after_rev = 0 < gc_floor = 1) tests cursor_expired probing!
    try rt.partition_engine.advanceGcFloor("victim", 1);

    const doSyncPull = struct {
        fn call(r: *ServerRuntime, part: []const u8, after_rev: u64, auth: AuthContext) ![]u8 {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(testing.allocator);
            try wire.writeBytes(&req, testing.allocator, part);
            try wire.writeU64Le(&req, testing.allocator, after_rev);
            try req.append(testing.allocator, 0); // has_expected_epoch = 0
            const frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, req.items);
            defer testing.allocator.free(frame);
            return r.handleWireFrame(testing.allocator, frame, null, auth);
        }
    }.call;

    // Vector A: Unauthorized Bob pulls victim after_rev=1 where 2,200 victim events follow (> 2,048 scan budget).
    // MUST return events.len == 0, has_more == false, resp_rev == 1 (after_rev), gc_floor == 0!
    {
        const resp = try doSyncPull(rt, "victim", 1, bob);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, hdr.msg_type);

        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(resp, &pos); // epoch
        const resp_rev = try wire.readU64Le(resp, &pos);
        const gc_floor = try wire.readU64Le(resp, &pos);
        _ = try wire.readU64Le(resp, &pos); // sec_ver
        const count = try wire.readU32Le(resp, &pos);
        const has_more = resp[pos];
        pos += 1;
        const last_ord = try wire.readU32Le(resp, &pos);

        try testing.expectEqual(@as(u32, 0), count);
        try testing.expectEqual(@as(u8, 0), has_more);
        try testing.expectEqual(@as(u64, 1), resp_rev);
        try testing.expectEqual(@as(u64, 0), gc_floor);
        try testing.expectEqual(std.math.maxInt(u32), last_ord);
    }

    // Vector B: Unauthorized Bob probes after_rev=0 (< gc_floor=1) on victim partition.
    // MUST NOT return cursor_expired — returns redacted empty sync_pull_resp!
    {
        const resp = try doSyncPull(rt, "victim", 0, bob);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, hdr.msg_type);

        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(resp, &pos); // epoch
        const resp_rev = try wire.readU64Le(resp, &pos);
        const gc_floor = try wire.readU64Le(resp, &pos);
        _ = try wire.readU64Le(resp, &pos); // sec_ver
        const count = try wire.readU32Le(resp, &pos);
        const has_more = resp[pos];
        pos += 1;
        const last_ord = try wire.readU32Le(resp, &pos);

        try testing.expectEqual(@as(u32, 0), count);
        try testing.expectEqual(@as(u8, 0), has_more);
        try testing.expectEqual(@as(u64, 0), resp_rev);
        try testing.expectEqual(@as(u64, 0), gc_floor);
        try testing.expectEqual(std.math.maxInt(u32), last_ord);
    }

    // Authorized Alice with live/retained records in victim probing after_rev=0 (< gc_floor=1)
    // MUST still receive cursor_expired so legitimate clients resync cleanly!
    {
        const resp = try doSyncPull(rt, "victim", 0, alice);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        var pos: usize = wire.header_size;
        const code_int = try wire.readU16Le(resp, &pos);
        try testing.expectEqual(@backingInt(ErrorCode.cursor_expired), code_int);
    }

    // Now seed 1 Bob-owned record at rev 13 (AFTER >2,048 Alice events):
    // 1. Bob pulling from after_rev=1 advances internally across batch 1 (all Alice events) and finds Bob's event in batch 2!
    // 2. Bob probing after_rev=0 (< gc_floor=1) now HAS authorized scope and receives cursor_expired!
    {
        const bob_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "bob" } },
        });
        defer bob_doc.deinit(testing.allocator);
        const m_bob = try rt.partition_engine.mutate(.{
            .client_id = "bob",
            .mutation_id = "bob-p1",
            .op = .set,
            .path = try Path.parse("/orgs/victim/posts/bob1"),
            .payload = bob_doc,
        }, bob);
        defer m_bob.deinit(testing.allocator);
        try testing.expect(m_bob == .ok);

        const resp = try doSyncPull(rt, "victim", 1, bob);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.sync_pull_resp, hdr.msg_type);

        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(resp, &pos); // epoch
        const resp_rev = try wire.readU64Le(resp, &pos);
        const gc_floor = try wire.readU64Le(resp, &pos);
        _ = try wire.readU64Le(resp, &pos); // sec_ver
        const count = try wire.readU32Le(resp, &pos);
        try testing.expectEqual(@as(u32, 1), count);
        try testing.expectEqual(m_bob.ok.revision, resp_rev);
        try testing.expectEqual(@as(u64, 1), gc_floor);

        const ev = try decodeChangeEventWire(resp, &pos, testing.allocator);
        defer testing.allocator.free(ev.path);
        try testing.expectEqualStrings("/orgs/victim/posts/bob1", ev.path);

        // Authorized Bob with after_rev=0 (< gc_floor=1) now receives cursor_expired
        const exp_resp = try doSyncPull(rt, "victim", 0, bob);
        defer testing.allocator.free(exp_resp);
        const ehdr = try wire.FrameHeader.decode(exp_resp);
        try testing.expectEqual(wire.MsgType.error_resp, ehdr.msg_type);
        var epos: usize = wire.header_size;
        try testing.expectEqual(@backingInt(ErrorCode.cursor_expired), try wire.readU16Le(exp_resp, &epos));
    }
}

test "security: empty authenticated WS subscriptions redact cursor.revision and /admin/query enforces fulltext caps and empty snapshot_revision redaction" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/ws_sub_redact", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "zdb-ws-sub-redact-secret-key-32bytes!";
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

    try rt.boundaries.addRule("/orgs/$orgId/posts/$postId", "orgId", false, null, 0);
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
    });
    _ = try rt.membership_store.grantMembership("victim", "alice", "member");
    _ = try rt.membership_store.grantMembership("other", "bob", "member");

    const now_sec: i64 = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s);
    const alice_claims_json = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(alice_claims_json);
    const alice_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", alice_claims_json, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(alice_jwt);

    const bob_claims_json = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(bob_claims_json);
    const bob_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", bob_claims_json, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(bob_jwt);

    // Seed 3 victim records as Alice (cur_rev = 3 on partition "victim")
    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice_ctx = AuthContext{
        .uid = "alice",
        .claims = empty_claims,
        .security_version = rt.security_tracker.currentVersion(),
        .authenticated = true,
    };
    for (1..4) |i| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/victim/posts/p{d}", .{i});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "am{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
        });
        defer doc.deinit(testing.allocator);
        (try rt.partition_engine.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice_ctx)).deinit(testing.allocator);
    }

    var srv = try HttpWsServer.bind(rt);
    const th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.requestStop();
        th.join();
        srv.deinit();
    }
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(srv.bound_port) };

    // 1. /admin/query fulltext caps: text > 4096 bytes and field > 256 bytes MUST return 400 query_too_expensive!
    {
        const long_text = try testing.allocator.alloc(u8, 4097);
        defer testing.allocator.free(long_text);
        @memset(long_text, 'a');
        const body_text = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"collection\":\"/orgs/other/posts\",\"fulltext\":{{\"text\":\"{s}\"}}}}",
            .{long_text},
        );
        defer testing.allocator.free(body_text);
        const r1 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/query", bob_jwt, body_text);
        defer r1.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r1.status);
        try testing.expect(std.mem.find(u8, r1.body, "query_too_expensive") != null);

        const long_field = try testing.allocator.alloc(u8, 257);
        defer testing.allocator.free(long_field);
        @memset(long_field, 'f');
        const body_field = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"collection\":\"/orgs/other/posts\",\"fulltext\":{{\"field\":\"{s}\",\"text\":\"hello\"}}}}",
            .{long_field},
        );
        defer testing.allocator.free(body_field);
        const r2 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/query", bob_jwt, body_field);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 400), r2.status);
        try testing.expect(std.mem.find(u8, r2.body, "query_too_expensive") != null);
    }

    // 2. /admin/query by non-admin Bob against victim partition returns count=0 AND snapshot_revision=0
    {
        const r = try sendHttpJsonBearer(
            testing.allocator,
            testing.io,
            addr,
            "POST",
            "/admin/query",
            bob_jwt,
            "{\"collection\":\"/orgs/victim/posts\"}",
        );
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expect(std.mem.find(u8, r.body, "\"count\":0,\"snapshot_revision\":0") != null);
    }

    // 3. Authenticated WS SUBSCRIBE_REQ by Bob on victim partition -> SUBSCRIBE_ACK cursor.revision == 0!
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);

        const upgrade = try std.fmt.allocPrint(
            testing.allocator,
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            .{srv.bound_port},
        );
        defer testing.allocator.free(upgrade);
        try sendAll(s, testing.io, upgrade);
        {
            var tmp_b: [1024]u8 = undefined;
            while (std.mem.find(u8, rx.items, "\r\n\r\n") == null) {
                var iov = [_][]u8{&tmp_b};
                const n = try s.read(testing.io, &iov);
                try testing.expect(n > 0);
                try rx.appendSlice(testing.allocator, tmp_b[0..n]);
            }
            const hend = std.mem.find(u8, rx.items, "\r\n\r\n").?;
            consumeHead(&rx, hend + 4);
        }

        // Auth as Bob
        var ap: std.ArrayList(u8) = .empty;
        defer ap.deinit(testing.allocator);
        try wire.writeBytes(&ap, testing.allocator, bob_jwt);
        const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
        defer testing.allocator.free(af);
        try sendMaskedWsBinary(s, testing.io, af);
        const aresp = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(aresp);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(aresp)).msg_type);

        // Fresh exact_path subscribe to victim doc -> cursor.revision == 0!
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/victim/posts/p1");
        try sp.append(testing.allocator, @backingInt(core.realtime.SubscriptionKind.exact_path));
        try sp.append(testing.allocator, 0); // has_cursor = false
        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinary(s, testing.io, sf);

        const sresp = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(sresp);
        const shdr = try wire.FrameHeader.decode(sresp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, shdr.msg_type);
        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(sresp, &pos); // sub_id
        const cur = try wire.decodeCursor(sresp, &pos, testing.allocator);
        defer cur.deinit(testing.allocator);
        const snap_len = try wire.readU32Le(sresp, &pos);
        const delta_len = try wire.readU32Le(sresp, &pos);
        try testing.expectEqual(@as(u32, 0), snap_len);
        try testing.expectEqual(@as(u32, 0), delta_len);
        try testing.expectEqual(@as(u64, 0), cur.revision);
    }

    // 4. Authenticated WS SUBSCRIBE_REQ by Alice on victim partition -> real cursor.revision == 3!
    {
        const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(testing.allocator);

        const upgrade = try std.fmt.allocPrint(
            testing.allocator,
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            .{srv.bound_port},
        );
        defer testing.allocator.free(upgrade);
        try sendAll(s, testing.io, upgrade);
        {
            var tmp_b: [1024]u8 = undefined;
            while (std.mem.find(u8, rx.items, "\r\n\r\n") == null) {
                var iov = [_][]u8{&tmp_b};
                const n = try s.read(testing.io, &iov);
                try testing.expect(n > 0);
                try rx.appendSlice(testing.allocator, tmp_b[0..n]);
            }
            const hend = std.mem.find(u8, rx.items, "\r\n\r\n").?;
            consumeHead(&rx, hend + 4);
        }

        var ap: std.ArrayList(u8) = .empty;
        defer ap.deinit(testing.allocator);
        try wire.writeBytes(&ap, testing.allocator, alice_jwt);
        const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
        defer testing.allocator.free(af);
        try sendMaskedWsBinary(s, testing.io, af);
        const aresp = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(aresp);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(aresp)).msg_type);

        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/victim/posts/p1");
        try sp.append(testing.allocator, @backingInt(core.realtime.SubscriptionKind.exact_path));
        try sp.append(testing.allocator, 0); // has_cursor = false
        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinary(s, testing.io, sf);

        const sresp = try readNextWsPayload(&rx, testing.allocator, s, testing.io);
        defer testing.allocator.free(sresp);
        const shdr = try wire.FrameHeader.decode(sresp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, shdr.msg_type);
        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(sresp, &pos); // sub_id
        const cur = try wire.decodeCursor(sresp, &pos, testing.allocator);
        defer cur.deinit(testing.allocator);
        const snap_len = try wire.readU32Le(sresp, &pos);
        try testing.expectEqual(@as(u32, 1), snap_len);
        try testing.expectEqual(@as(u64, 3), cur.revision);
    }
}

test "security.http: unauthenticated /readyz in auth mode omits epoch/seq/raft metadata while metrics/admin auth sees full details" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/readyz_auth_redact", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "zdb-readyz-redact-secret-key-32bytes!";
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

    const now_sec: i64 = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s);
    const member_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"role\":\"member\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(member_claims);
    const member_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", member_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(member_jwt);

    const metrics_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"prom\",\"role\":\"metrics\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(metrics_claims);
    const metrics_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", metrics_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(metrics_jwt);

    const admin_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"ops\",\"role\":\"admin\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"kid\":\"default\"}", admin_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(admin_jwt);

    var srv = try HttpWsServer.bind(rt);
    const th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.requestStop();
        th.join();
        srv.deinit();
    }
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(srv.bound_port) };

    // 1. Unauthenticated /readyz -> 200 with minimal {"ready":true} ONLY (no epoch/seq/raft metadata)
    {
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", null, "");
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        try testing.expectEqualStrings("{\"ready\":true}", r.body);
        try testing.expect(std.mem.find(u8, r.body, "database_epoch") == null);
        try testing.expect(std.mem.find(u8, r.body, "current_seq") == null);
        try testing.expect(std.mem.find(u8, r.body, "raft_role") == null);
    }

    // 2. Non-privileged member JWT and invalid JWT -> minimal {"ready":true} ONLY
    {
        const r_mem = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", member_jwt, "");
        defer r_mem.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r_mem.status);
        try testing.expectEqualStrings("{\"ready\":true}", r_mem.body);

        const r_bad = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", "invalid.jwt.token", "");
        defer r_bad.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r_bad.status);
        try testing.expectEqualStrings("{\"ready\":true}", r_bad.body);
    }

    // 3. Metrics JWT and Admin JWT -> full readiness details including database_epoch and current_seq
    {
        const r_met = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", metrics_jwt, "");
        defer r_met.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r_met.status);
        try testing.expect(std.mem.find(u8, r_met.body, "\"ready\":true") != null);
        try testing.expect(std.mem.find(u8, r_met.body, "\"database_epoch\":") != null);
        try testing.expect(std.mem.find(u8, r_met.body, "\"current_seq\":") != null);

        const r_adm = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", admin_jwt, "");
        defer r_adm.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r_adm.status);
        try testing.expect(std.mem.find(u8, r_adm.body, "\"ready\":true") != null);
        try testing.expect(std.mem.find(u8, r_adm.body, "\"database_epoch\":") != null);
        try testing.expect(std.mem.find(u8, r_adm.body, "\"current_seq\":") != null);
    }

    // 4. Unhealthy node (poisoned LSM) -> unauthenticated /readyz returns 503 minimal {"ready":false} ONLY
    rt.lsm.setPoisoned();
    {
        const r_unauth_503 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", null, "");
        defer r_unauth_503.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 503), r_unauth_503.status);
        try testing.expectEqualStrings("{\"ready\":false}", r_unauth_503.body);

        const r_admin_503 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "GET", "/readyz", admin_jwt, "");
        defer r_admin_503.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 503), r_admin_503.status);
        try testing.expect(std.mem.find(u8, r_admin_503.body, "\"ready\":false") != null);
        try testing.expect(std.mem.find(u8, r_admin_503.body, "\"database_epoch\":") != null);
    }
}

test "security.http: deterministic OOM allocation-failure sweep across all admin_http ownership sites leaks 0 bytes" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/admin_http_oom_sweep", .{&tmp.sub_path});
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

    // Seed a policy, an author doc, and a post doc with references so every parser + execution + serializer path allocates.
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.owner == auth.uid || 'editor' in auth.claims.roles)",
        .can_list = "isMember($orgId) && (record.owner == auth.uid || 'editor' in auth.claims.roles)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });
    _ = try rt.membership_store.grantMembership("acme", "alice", "editor");

    {
        const author_val = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "name", .value = .{ .string = "Alice Author" } },
        });
        defer author_val.deinit(testing.allocator);
        (try rt.partition_engine.mutate(.{
            .client_id = "seed",
            .mutation_id = "seed-author",
            .op = .set,
            .path = try Path.parse("/orgs/acme/users/alice"),
            .payload = author_val,
        }, null)).deinit(testing.allocator);

        const post_val = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "author_ref", .value = .{ .reference = try Path.parse("/orgs/acme/users/alice") } },
            .{ .key = "body", .value = .{ .string = "hello deterministic oom sweep world" } },
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "score", .value = .{ .int64 = 42 } },
            .{ .key = "status", .value = .{ .string = "open" } },
            .{ .key = "title", .value = .{ .string = "Post One" } },
        });
        defer post_val.deinit(testing.allocator);
        (try rt.partition_engine.mutate(.{
            .client_id = "seed",
            .mutation_id = "seed-post-1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = post_val,
        }, null)).deinit(testing.allocator);
    }

    const admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "admin" } },
    });
    defer admin_claims.deinit(testing.allocator);
    const admin_auth = AuthContext{
        .uid = "ops-admin",
        .claims = admin_claims,
        .security_version = rt.security_tracker.currentVersion(),
        .authenticated = true,
    };

    const admin_http = server.admin_http;
    const Action = http_ws.AdminSecurityAction;

    // Helper: sweeps every allocation index with FailingAllocator until the handler runs without hitting an induced failure.
    // Verifies zero leaks and zero double-frees under `testing.allocator` on EVERY single allocation failure point.
    const SweepHelper = struct {
        fn sweepAdminSecurity(
            runtime: *ServerRuntime,
            auth_opt: ?AuthContext,
            action: Action,
            body: []const u8,
            expected_final_status: u16,
        ) !usize {
            var fail_idx: usize = 0;
            while (fail_idx < 4096) : (fail_idx += 1) {
                var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_idx });
                const fa_alloc = fa.allocator();
                const maybe_res = admin_http.handleAdminSecurity(
                    runtime,
                    fa_alloc,
                    auth_opt,
                    @backingInt(action),
                    body,
                );
                if (maybe_res) |res| {
                    defer fa_alloc.free(res.body);
                    if (!fa.has_induced_failure) {
                        try testing.expectEqual(expected_final_status, res.status_code);
                        return fail_idx;
                    }
                } else |err| {
                    try testing.expectEqual(error.OutOfMemory, err);
                    try testing.expect(fa.has_induced_failure);
                }
            }
            return error.TestUnexpectedResult;
        }
    };

    // 1. `/admin/rls/simulate`: exercises BOTH `auth.claims` and `auth.roles` ownership sites (server/admin_http.zig:585-658),
    //    plus `auth.role`, `record`, `new_record`, `memberships`, and expression simulation.
    {
        const sim_body =
            \\{"path":"/orgs/acme/posts/p1","operation":"update","auth":{"uid":"alice","authenticated":true,"role":"editor","roles":["editor","viewer"],"claims":{"tenant":"acme","dept":"eng","nested":{"tags":["a","b"]}}},"record":{"owner":"alice","title":"old"},"new_record":{"owner":"alice","title":"new"},"memberships":[{"org_id":"acme","uid":"alice","role":"editor"}]}
        ;
        const allocs = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .simulate_rls, sim_body, 200);
        try testing.expect(allocs > 15);

        // Also sweep malformed `auth.claims` and `auth.roles` error paths under OOM
        const sim_bad_claims =
            \\{"path":"/orgs/acme/posts/p1","operation":"get","auth":{"uid":"alice","claims":{"ok":"val","bad":{"$ref":"not-a-path"}}}}
        ;
        _ = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .simulate_rls, sim_bad_claims, 400);

        const sim_bad_roles =
            \\{"path":"/orgs/acme/posts/p1","operation":"get","auth":{"uid":"alice","claims":{"ok":"val"},"roles":[{"$ref":"not-a-path"}]}}
        ;
        _ = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .simulate_rls, sim_bad_roles, 400);
    }

    // 2. `/admin/query`: exercises `filters`, `or_groups` (multi-group), `order_by`, `projection` (with duplicates),
    //    `include_refs`, AND BOTH `impersonate.claims` + `impersonate.roles` ownership sites (server/admin_http.zig:925-1209).
    {
        const query_body =
            \\{"collection":"/orgs/acme/posts","filters":[{"field":"status","op":"==","value":"open"},{"field":"score","op":">=","value":10}],"or_groups":[[{"field":"owner","op":"==","value":"alice"},{"field":"score","op":">","value":1}],[{"field":"title","op":"==","value":"Post One"}]],"order_by":[{"field":"score","direction":"desc"}],"projection":["title","owner","title","score"],"include_refs":["author_ref"],"limit":5,"impersonate":{"uid":"alice","claims":{"tenant":"acme","nested":{"k":["v1","v2"]}},"roles":["editor","viewer"]}}
        ;
        const allocs = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .json_query, query_body, 200);
        try testing.expect(allocs > 25);

        // Also sweep malformed `or_groups`, `impersonate.claims`, and `impersonate.roles` error paths under OOM
        const query_bad_og =
            \\{"collection":"/orgs/acme/posts","or_groups":[[{"field":"owner","op":"==","value":"alice"}],[{"field":"x","op":"==","value":"heap-str"},{}]]}
        ;
        _ = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .json_query, query_bad_og, 400);

        const query_bad_imp_claims =
            \\{"collection":"/orgs/acme/posts","impersonate":{"uid":"alice-heap-dup","claims":{"ok":"yes","bad":{"$ref":"not-a-path"}}}}
        ;
        _ = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .json_query, query_bad_imp_claims, 400);

        const query_bad_imp_roles =
            \\{"collection":"/orgs/acme/posts","impersonate":{"uid":"alice-heap-dup","claims":{"ok":"yes"},"roles":[{"$ref":"not-a-path"}]}}
        ;
        _ = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .json_query, query_bad_imp_roles, 400);
    }

    // 3. `/admin/schema` boundary registration, schema rule upsert, index creation, and GET schema inspection
    {
        const boundary_body =
            \\{"pattern":"/orgs/$orgId/docs/$docId","partition_source":"$orgId","partition_is_literal":false,"bucket_count":4}
        ;
        const b_allocs = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .register_boundary, boundary_body, 200);
        try testing.expect(b_allocs > 5);

        const schema_rule_body =
            \\{"collection_pattern":"/orgs/$orgId/posts/$postId","mode":"strict","strict_fields":false,"fields":[{"name":"title","type":"string","required":true,"nullable":false},{"name":"score","type":"int64","required":false,"nullable":true},{"name":"status","type":"string","required":true,"nullable":false}]}
        ;
        var s_fail_idx: usize = 0;
        while (s_fail_idx < 4096) : (s_fail_idx += 1) {
            var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = s_fail_idx });
            const fa_alloc = fa.allocator();
            const maybe_res = admin_http.handleAdminSchemaRulesHttp(rt, fa_alloc, admin_auth, "POST", "", schema_rule_body);
            if (maybe_res) |res| {
                defer fa_alloc.free(res.body);
                if (!fa.has_induced_failure) {
                    try testing.expectEqual(@as(u16, 200), res.status_code);
                    break;
                }
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expect(fa.has_induced_failure);
            }
        }
        try testing.expect(s_fail_idx > 10 and s_fail_idx < 4096);

        const index_body =
            \\{"id":901,"name":"idx_posts_status_score","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"composite","fields":[{"name":"status","direction":"asc"},{"name":"score","direction":"desc"}]}
        ;
        var i_fail_idx: usize = 0;
        while (i_fail_idx < 4096) : (i_fail_idx += 1) {
            // Reset index 901 between iterations so every fail_idx exercises the full creation + response path deterministically.
            _ = rt.partition_engine.index_mgr.removeIndex(901);
            var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i_fail_idx });
            const fa_alloc = fa.allocator();
            const maybe_res = admin_http.handleAdminIndexHttp(rt, fa_alloc, admin_auth, "POST", "", index_body);
            if (maybe_res) |res| {
                defer fa_alloc.free(res.body);
                if (!fa.has_induced_failure) {
                    try testing.expectEqual(@as(u16, 200), res.status_code);
                    break;
                }
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expect(fa.has_induced_failure);
            }
        }
        try testing.expect(i_fail_idx > 3 and i_fail_idx < 4096);

        const g_allocs = try SweepHelper.sweepAdminSecurity(rt, admin_auth, .get_schema, "", 200);
        try testing.expect(g_allocs > 3);
    }
}
