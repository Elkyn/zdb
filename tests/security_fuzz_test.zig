const std = @import("std");
const testing = std.testing;
const core = @import("core");
const server = @import("server");

const model = core.model;
const codec = core.codec;
const io_mod = core.io;
const query = core.query;
const security = core.security;

const wire = codec.wire_codec;
const wire_payloads = codec.wire_payloads;
const http_codec = server.http_codec;
const json_codec = server.json_codec;

const Path = model.Path;
const Value = model.Value;
const AuthContext = security.AuthContext;
const JwksCache = security.JwksCache;
const JwtValidator = security.JwtValidator;
const rls_parser = security.rls_parser;
const rls_compiler = security.rls_compiler;

/// Deterministic corpus mutator for fast, reproducible fuzzing under `std.testing.allocator`.
fn mutateInto(rng: std.Random, seed: []const u8, out: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
    out.clearRetainingCapacity();
    const strategy = rng.uintLessThan(u8, 10);
    switch (strategy) {
        0 => {
            // Pure random bytes (0..256)
            const n = rng.uintLessThan(usize, 257);
            try out.resize(allocator, n);
            rng.bytes(out.items);
        },
        1 => {
            // Truncate seed at random offset
            if (seed.len == 0) return;
            const cut = rng.uintLessThan(usize, seed.len);
            try out.appendSlice(allocator, seed[0..cut]);
        },
        2 => {
            // Single or multi-bit flips on seed
            try out.appendSlice(allocator, seed);
            if (out.items.len > 0) {
                const flips = 1 + rng.uintLessThan(usize, 6);
                for (0..flips) |_| {
                    const idx = rng.uintLessThan(usize, out.items.len);
                    out.items[idx] ^= (@as(u8, 1) << rng.int(u3));
                }
            }
        },
        3 => {
            // Overwrite 1..4 bytes with adversarial boundary values (0x00, 0xFF, 0x7F, 0x80)
            try out.appendSlice(allocator, seed);
            const adv = [_]u8{ 0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF, '\r', '\n', '.', '"', '\\', '[', '{' };
            if (out.items.len > 0) {
                const count = 1 + rng.uintLessThan(usize, 4);
                for (0..count) |_| {
                    const idx = rng.uintLessThan(usize, out.items.len);
                    out.items[idx] = adv[rng.uintLessThan(usize, adv.len)];
                }
            }
        },
        4 => {
            // Splice / overwrite 4-byte LE length prefix with huge count/length (OOM DoS guard test)
            try out.appendSlice(allocator, seed);
            if (out.items.len >= 4) {
                const idx = rng.uintLessThan(usize, out.items.len - 3);
                const huge_vals = [_]u32{ 0xFFFFFFFF, 0x7FFFFFFF, 0x01000001, 0x00010000, 0x0000FFFF };
                const v = huge_vals[rng.uintLessThan(usize, huge_vals.len)];
                std.mem.writeInt(u32, out.items[idx..][0..4], v, .little);
            }
        },
        5 => {
            // Insert random chunk into middle of seed
            const pos = if (seed.len == 0) 0 else rng.uintLessThan(usize, seed.len + 1);
            try out.appendSlice(allocator, seed[0..pos]);
            var chunk: [32]u8 = undefined;
            const clen = 1 + rng.uintLessThan(usize, chunk.len);
            rng.bytes(chunk[0..clen]);
            try out.appendSlice(allocator, chunk[0..clen]);
            try out.appendSlice(allocator, seed[pos..]);
        },
        6 => {
            // Delete random sub-slice from seed
            if (seed.len <= 1) return;
            const a = rng.uintLessThan(usize, seed.len);
            const b = a + rng.uintLessThan(usize, seed.len - a);
            try out.appendSlice(allocator, seed[0..a]);
            try out.appendSlice(allocator, seed[b..]);
        },
        7 => {
            // Repeat seed slice (tests bounded element/depth caps)
            const reps = 2 + rng.uintLessThan(usize, 5);
            const slice = if (seed.len > 64) seed[0..64] else seed;
            for (0..reps) |_| try out.appendSlice(allocator, slice);
        },
        8 => {
            // Invalid UTF-8 bytes injected into seed
            try out.appendSlice(allocator, seed);
            const bad_utf8 = [_]u8{ 0xC0, 0xAF, 0xE0, 0x80, 0x80, 0xF5, 0xFF, 0x80 };
            if (out.items.len > 0) {
                const pos = rng.uintLessThan(usize, out.items.len);
                const n = @min(bad_utf8.len, out.items.len - pos);
                @memcpy(out.items[pos .. pos + n], bad_utf8[0..n]);
            } else {
                try out.appendSlice(allocator, &bad_utf8);
            }
        },
        else => {
            // Prefix + seed + random suffix
            var pad: [20]u8 = undefined;
            const plen = rng.uintLessThan(usize, pad.len);
            rng.bytes(pad[0..plen]);
            try out.appendSlice(allocator, pad[0..plen]);
            try out.appendSlice(allocator, seed);
        },
    }
}

test "fuzz.wire: binary wire frame header and payload decoders handle 2400+ adversarial inputs with zero leaks" {
    const allocator = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x5A44_0001_F00D_CAFE);
    const rng = prng.random();

    // Build realistic valid wire corpus seeds
    var valid_frame_buf: std.ArrayList(u8) = .empty;
    defer valid_frame_buf.deinit(allocator);
    {
        const frame = try wire.encodeFrame(allocator, .query_req, 0, 7, "payload-body");
        defer allocator.free(frame);
        try valid_frame_buf.appendSlice(allocator, frame);
    }

    var valid_query_buf: std.ArrayList(u8) = .empty;
    defer valid_query_buf.deinit(allocator);
    {
        try wire.writeBytes(&valid_query_buf, allocator, "/orgs/acme/posts");
        try valid_query_buf.append(allocator, 0xC8); // has_limit | has_or_groups | has_fulltext
        try wire.writeU32Le(&valid_query_buf, allocator, 1); // 1 filter
        try wire.writeBytes(&valid_query_buf, allocator, "status");
        try valid_query_buf.append(allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&valid_query_buf, allocator, .{ .string = "open" });
        try wire.writeU32Le(&valid_query_buf, allocator, 1); // 1 order_by
        try wire.writeBytes(&valid_query_buf, allocator, "score");
        try valid_query_buf.append(allocator, @backingInt(model.SortDirection.desc));
        try wire.writeU32Le(&valid_query_buf, allocator, 25); // limit
        try wire.writeU32Le(&valid_query_buf, allocator, 2); // 2 projections
        try wire.writeBytes(&valid_query_buf, allocator, "title");
        try wire.writeBytes(&valid_query_buf, allocator, "score");
        try wire.writeU32Le(&valid_query_buf, allocator, 1); // 1 include_ref
        try wire.writeBytes(&valid_query_buf, allocator, "author_ref");
        // or_groups (1 group of 1 filter)
        try wire.writeU32Le(&valid_query_buf, allocator, 1);
        try wire.writeU32Le(&valid_query_buf, allocator, 1);
        try wire.writeBytes(&valid_query_buf, allocator, "owner");
        try valid_query_buf.append(allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&valid_query_buf, allocator, .{ .string = "alice" });
        // fulltext
        try wire.writeBytes(&valid_query_buf, allocator, "body");
        try wire.writeBytes(&valid_query_buf, allocator, "search terms");
        try valid_query_buf.append(allocator, 0);
    }

    var valid_mut_buf: std.ArrayList(u8) = .empty;
    defer valid_mut_buf.deinit(allocator);
    {
        const obj = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "k", .value = .{ .string = "val" } },
            .{ .key = "n", .value = .{ .int64 = 99 } },
        });
        defer obj.deinit(allocator);
        try wire.encodeMutationEnvelope(&valid_mut_buf, allocator, .{
            .client_id = "c1",
            .mutation_id = "m1",
            .base_revision = 3,
            .record_generation = 1,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = obj,
            .cas_expected_revision = 3,
            .cas_expected_generation = 1,
        });
    }

    var valid_tx_buf: std.ArrayList(u8) = .empty;
    defer valid_tx_buf.deinit(allocator);
    {
        try wire.writeBytes(&valid_tx_buf, allocator, "c1");
        try wire.writeBytes(&valid_tx_buf, allocator, "tx1");
        try wire.writeU64Le(&valid_tx_buf, allocator, 1); // base_rev
        try wire.writeBytes(&valid_tx_buf, allocator, "default"); // partition_id
        try wire.writeU32Le(&valid_tx_buf, allocator, 1); // 1 read_set
        try wire.writeBytes(&valid_tx_buf, allocator, "/orgs/acme/posts/p1");
        try wire.writeU64Le(&valid_tx_buf, allocator, 1);
        try wire.writeU64Le(&valid_tx_buf, allocator, 1);
        try wire.writeU32Le(&valid_tx_buf, allocator, 0); // 0 range_reads
        try wire.writeU32Le(&valid_tx_buf, allocator, 1); // 1 sub-op
        try valid_tx_buf.append(allocator, @backingInt(model.MutationOp.set));
        try wire.writeBytes(&valid_tx_buf, allocator, "/orgs/acme/posts/p1");
        try valid_tx_buf.append(allocator, 0); // has_gen = false
        try wire.encodeValue(&valid_tx_buf, allocator, .{ .int64 = 7 });
        try wire.writeU64Le(&valid_tx_buf, allocator, 0);
        try wire.writeU64Le(&valid_tx_buf, allocator, 0);
    }

    var valid_sub_spec_buf: std.ArrayList(u8) = .empty;
    defer valid_sub_spec_buf.deinit(allocator);
    {
        try valid_sub_spec_buf.append(allocator, 1); // has_spec
        try wire.writeU32Le(&valid_sub_spec_buf, allocator, 1); // 1 filter
        try wire.writeBytes(&valid_sub_spec_buf, allocator, "status");
        try valid_sub_spec_buf.append(allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&valid_sub_spec_buf, allocator, .{ .string = "live" });
        try wire.writeU32Le(&valid_sub_spec_buf, allocator, 1); // 1 order_by
        try wire.writeBytes(&valid_sub_spec_buf, allocator, "ts");
        try valid_sub_spec_buf.append(allocator, @backingInt(model.SortDirection.asc));
        try valid_sub_spec_buf.append(allocator, 1); // has_limit
        try wire.writeU32Le(&valid_sub_spec_buf, allocator, 50);
        try wire.writeU32Le(&valid_sub_spec_buf, allocator, 0); // or_groups
        try valid_sub_spec_buf.append(allocator, 1); // has_ft
        try wire.writeBytes(&valid_sub_spec_buf, allocator, "title");
        try wire.writeBytes(&valid_sub_spec_buf, allocator, "zdb");
        try valid_sub_spec_buf.append(allocator, 0); // count_only
    }

    var valid_auth_buf: std.ArrayList(u8) = .empty;
    defer valid_auth_buf.deinit(allocator);
    try wire.writeBytes(&valid_auth_buf, allocator, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig");

    var valid_cursor_buf: std.ArrayList(u8) = .empty;
    defer valid_cursor_buf.deinit(allocator);
    try wire.encodeCursor(&valid_cursor_buf, allocator, .{
        .database_epoch = 1,
        .partition_id = "p0",
        .revision = 10,
        .query_hash = 42,
        .security_version = 2,
    });

    var valid_pc_buf: std.ArrayList(u8) = .empty;
    defer valid_pc_buf.deinit(allocator);
    try wire.encodePageCursor(&valid_pc_buf, allocator, .{
        .database_epoch = 1,
        .query_hash = 42,
        .security_version = 2,
        .snapshot_revision = 10,
        .last_sort_tuple = &.{.{ .int64 = 5 }},
        .last_path = try Path.parse("/orgs/acme/posts/p1"),
    });

    // Deeply nested value bomb (exceeds max_value_depth = 64)
    var deep_val_buf: std.ArrayList(u8) = .empty;
    defer deep_val_buf.deinit(allocator);
    for (0..80) |_| {
        try deep_val_buf.append(allocator, @backingInt(model.ValueTag.array));
        try wire.writeU32Le(&deep_val_buf, allocator, 1);
    }
    try deep_val_buf.append(allocator, @backingInt(model.ValueTag.null));

    const seeds = [_][]const u8{
        valid_frame_buf.items,
        valid_query_buf.items,
        valid_mut_buf.items,
        valid_tx_buf.items,
        valid_sub_spec_buf.items,
        valid_auth_buf.items,
        valid_cursor_buf.items,
        valid_pc_buf.items,
        deep_val_buf.items,
        "",
    };

    var fuzz_buf: std.ArrayList(u8) = .empty;
    defer fuzz_buf.deinit(allocator);

    // 2,400 deterministic iterations across all wire frame & payload decoders
    const iterations: usize = 2400;
    for (0..iterations) |iter| {
        const seed_idx = iter % seeds.len;
        const seed = seeds[seed_idx];
        if (iter < seeds.len) {
            fuzz_buf.clearRetainingCapacity();
            try fuzz_buf.appendSlice(allocator, seed);
        } else {
            try mutateInto(rng, seed, &fuzz_buf, allocator);
        }
        const data = fuzz_buf.items;

        // 1. FrameHeader & AuthReq slice decoder run on every input
        _ = wire.FrameHeader.decode(data) catch {};
        {
            var pos: usize = 0;
            if (wire.readBytesSlice(data, &pos)) |tok| {
                try testing.expect(tok.len <= data.len);
            } else |_| {}
        }

        // 2. Targeted + cross-protocol decoder dispatch so every decoder sees both mutated
        //    format-valid seeds and completely mismatched adversarial inputs.
        const mode = (iter + seed_idx) % 4;
        switch (mode) {
            0 => {
                if (wire_payloads.decodeQueryPayload(allocator, data)) |q_val| {
                    var q = q_val;
                    q.deinit(allocator);
                } else |_| {}
                var pos: usize = 0;
                if (wire.decodeValue(data, &pos, allocator)) |val| val.deinit(allocator) else |_| {}
            },
            1 => {
                if (wire_payloads.decodeMutationEnvelope(allocator, data)) |env| {
                    wire_payloads.freeDecodedMutationEnvelope(allocator, env);
                } else |_| {}
                var pos: usize = 0;
                if (wire.decodeCursor(data, &pos, allocator)) |cur| cur.deinit(allocator) else |_| {}
                var pos2: usize = 0;
                if (wire.decodeErrorResp(data, &pos2, allocator)) |er| er.deinit(allocator) else |_| {}
            },
            2 => {
                if (wire_payloads.decodeTxReq(allocator, data)) |tx_val| {
                    var tx = tx_val;
                    tx.deinit(allocator);
                } else |_| {}
                var pos: usize = 0;
                if (wire.decodePageCursor(data, &pos, allocator)) |pc| pc.deinit(allocator) else |_| {}
            },
            else => {
                var pos: usize = 0;
                if (wire_payloads.decodeOptionalSubscribeQuerySpec(allocator, data, &pos)) |spec_opt| {
                    if (spec_opt) |s_val| {
                        var s = s_val;
                        s.deinit(allocator);
                    }
                } else |_| {}
                var pos2: usize = 0;
                if (wire.decodeMutationReceipt(data, &pos2, allocator)) |mr| mr.result.deinit(allocator) else |_| {}
            },
        }
    }
}

test "fuzz.http: HTTP head, WS frame, origin/authority, query params, and JSON codec handle 1800+ adversarial inputs" {
    const allocator = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x4854_5450_BEEF_1337);
    const rng = prng.random();

    // Deeply nested JSON bomb (arrays & objects)
    var deep_json: std.ArrayList(u8) = .empty;
    defer deep_json.deinit(allocator);
    for (0..180) |_| try deep_json.append(allocator, '[');
    try deep_json.append(allocator, '1');
    for (0..180) |_| try deep_json.append(allocator, ']');

    const http_seeds = [_][]const u8{
        "POST /admin/query HTTP/1.1\r\nHost: 127.0.0.1:7654\r\nContent-Type: application/json\r\nContent-Length: 42\r\nAuthorization: Bearer tok\r\n\r\n",
        "GET /ws?token=abc%20def&x=1 HTTP/1.1\r\nHost: localhost:7654\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: http://localhost:7654\r\n\r\n",
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:7654\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        "POST /rpc HTTP/1.1\r\nHost: a\r\nHost: b\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "GET /health HTTP/1.0\r\nX-Fold:\r\n continued\r\n\r\n",
        "GET /health HTTP/1.1\nHost: localhost\n\n",
        "\x82\x85\x11\x22\x33\x44hello",
        "\x82\xFE\x00\x04\xAA\xBB\xCC\xDDabcd",
        "\x82\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x01\x02\x03\x04",
        "http://[::1]:7654",
        "https://example.com:8443",
        "collection=%2Forgs%2Facme%2Fposts&id=42&bad=%ZZ%2",
    };

    const json_seeds = [_][]const u8{
        "{\"collection\":\"/orgs/acme/posts\",\"filters\":[{\"field\":\"a\",\"op\":\"==\",\"value\":\"x\"},{\"field\":\"b\",\"op\":\"in\",\"value\":[1,2,3]}]}",
        "[{\"field\":\"ref\",\"op\":\"==\",\"value\":{\"$ref\":\"/orgs/acme/u/1\"}},{\"field\":\"b\",\"op\":\"!=\",\"value\":{\"$bytes\":\"AQID\"}},{\"field\":\"f\",\"op\":\">\",\"value\":{\"$float\":\"NaN\"}},{\"field\":\"t\",\"op\":\"<\",\"value\":{\"$timestamp\":123456}}]",
        "{\"nested\":{\"arr\":[null,true,false,-9223372036854775808,9223372036854775807,1.5e+20,\"esc\\n\\u0041\"]}}",
        deep_json.items,
        "{\"bad_ref\":{\"$ref\":\"not-valid\"}}",
        "",
    };

    var fuzz_buf: std.ArrayList(u8) = .empty;
    defer fuzz_buf.deinit(allocator);

    // 1. 1,000 HTTP / WebSocket / Origin / Authority / QueryParam mutations
    for (0..1000) |iter| {
        const seed = http_seeds[iter % http_seeds.len];
        if (iter < http_seeds.len) {
            fuzz_buf.clearRetainingCapacity();
            try fuzz_buf.appendSlice(allocator, seed);
        } else {
            try mutateInto(rng, seed, &fuzz_buf, allocator);
        }
        const data = fuzz_buf.items;

        _ = http_codec.parseHttpHead(data) catch {};
        _ = http_codec.parseWsFrame(data) catch {};
        _ = http_codec.parseAuthority(data);
        _ = http_codec.isSameOrigin(data, "127.0.0.1:7654", "127.0.0.1:7654", 7654);
        _ = http_codec.isOriginAllowed(data, "localhost:7654", "127.0.0.1:7654", 7654, "https://app.example.com,http://localhost:3000");
        _ = http_codec.isValidHttpHeaderName(data);
        _ = http_codec.isValidHttpHeaderValue(data);
        if (try http_codec.extractQueryParamAlloc(allocator, data, "collection")) |q| {
            allocator.free(q);
        }
        if (try http_codec.extractQueryParamAlloc(allocator, data, "id")) |q| {
            allocator.free(q);
        }
    }

    // 2. 800 JSON + json_codec model value & filter list mutations
    for (0..800) |iter| {
        const seed = json_seeds[iter % json_seeds.len];
        if (iter < json_seeds.len) {
            fuzz_buf.clearRetainingCapacity();
            try fuzz_buf.appendSlice(allocator, seed);
        } else {
            try mutateInto(rng, seed, &fuzz_buf, allocator);
        }
        const data = fuzz_buf.items;

        if (std.json.parseFromSlice(std.json.Value, allocator, data, .{ .max_value_len = 65536 })) |parsed| {
            defer parsed.deinit();
            if (json_codec.jsonValueToModelValue(allocator, parsed.value)) |mv| {
                defer mv.deinit(allocator);
                var ser: std.ArrayList(u8) = .empty;
                defer ser.deinit(allocator);
                try json_codec.writeModelValueJson(&ser, allocator, mv);
            } else |_| {}

            if (parsed.value == .array) {
                var flist: std.ArrayList(wire.QueryFilter) = .empty;
                defer {
                    for (flist.items) |f| {
                        allocator.free(f.field);
                        f.value.deinit(allocator);
                    }
                    flist.deinit(allocator);
                }
                json_codec.parseJsonFilterList(allocator, parsed.value.array, &flist) catch {};
            }
        } else |_| {}
    }
}

test "fuzz.jwt_jwks: JWT validator and JWKS JSON loader handle 1600+ adversarial inputs safely" {
    const allocator = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x4A57_5453_A1B2_C3D4);
    const rng = prng.random();

    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const now_sec: i64 = 1_700_000_000;

    // Seed JwksCache with HS256 + EdDSA + ES256 keys
    var jwks = JwksCache.init(allocator);
    defer jwks.deinit();
    const hs_secret = "zdb-fuzz-hs256-secret-key-32bytes!!";
    try jwks.putKey("k-hs", .{ .HS256 = hs_secret }, null);
    const ed_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x42)) catch unreachable;
    try jwks.putKey("k-ed", .{ .EdDSA = ed_kp.public_key.bytes }, null);
    try jwks.setDefaultKid("k-hs");

    const validator = JwtValidator.init(allocator, &jwks, .{
        .expected_issuer = "https://auth.zdb.dev",
        .expected_audience = "zdb",
        .require_exp = true,
    });

    // Valid HS256 JWT seed
    const valid_claims = try std.fmt.allocPrint(
        allocator,
        "{{\"sub\":\"alice\",\"iss\":\"https://auth.zdb.dev\",\"aud\":\"zdb\",\"exp\":{d},\"nbf\":{d},\"role\":\"member\"}}",
        .{ now_sec + 3600, now_sec - 10 },
    );
    defer allocator.free(valid_claims);
    const valid_hs_jwt = try security.signCompactJwt(allocator, "{\"alg\":\"HS256\",\"kid\":\"k-hs\",\"typ\":\"JWT\"}", valid_claims, .{ .HS256 = hs_secret });
    defer allocator.free(valid_hs_jwt);

    // Explicit alg:none attack token (must ALWAYS be rejected!)
    const alg_none_tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImV4cCI6OTk5OTk5OTk5OX0.";
    try testing.expectError(error.AlgNoneRejected, validator.validate(alg_none_tok, clock.clock(), 1));

    const jwt_seeds = [_][]const u8{
        valid_hs_jwt,
        alg_none_tok,
        "eyJhbGciOiJIUzI1NiIsImtpZCI6ImstZWQifQ.eyJzdWIiOiJib2IiLCJleHAiOjE5MDAwMDAwMDB9.AAAA", // alg confusion (HS256 header with EdDSA kid)
        "eyJhbGciOiJFZERTQSIsImtpZCI6ImstaHMiLCJjcml0IjpbImV4cCJdfQ.e30.AAAA", // crit header + alg mismatch
        "not-a-jwt",
        "a.b",
        "a.b.c.d",
        "..",
        "###.###.###",
        "",
    };

    var fuzz_buf: std.ArrayList(u8) = .empty;
    defer fuzz_buf.deinit(allocator);

    // 1. 900 JWT token mutations
    for (0..900) |iter| {
        const seed = jwt_seeds[iter % jwt_seeds.len];
        if (iter < jwt_seeds.len) {
            fuzz_buf.clearRetainingCapacity();
            try fuzz_buf.appendSlice(allocator, seed);
        } else {
            try mutateInto(rng, seed, &fuzz_buf, allocator);
        }
        const tok = fuzz_buf.items;

        if (validator.validate(tok, clock.clock(), 1)) |auth| {
            defer auth.deinit(allocator);
            // Any accepted token must never be an alg:none token
            try testing.expect(!std.mem.eql(u8, tok, alg_none_tok));
        } else |_| {}
    }

    // 2. 700 JWKS JSON mutations (including symmetric `oct` injection & `alg:none` attacks)
    var ed_x_b64: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&ed_x_b64, &ed_kp.public_key.bytes);
    const valid_jwks = try std.fmt.allocPrint(
        allocator,
        "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"use\":\"sig\",\"kid\":\"ed1\",\"x\":\"{s}\"}}]}}",
        .{&ed_x_b64},
    );
    defer allocator.free(valid_jwks);

    const oct_attack_jwks = "{\"keys\":[{\"kty\":\"oct\",\"alg\":\"HS256\",\"use\":\"sig\",\"kid\":\"sym-attack\",\"k\":\"c2VjcmV0\"}]}";
    {
        var check_cache = JwksCache.init(allocator);
        defer check_cache.deinit();
        try testing.expectError(error.InvalidKeyMaterial, check_cache.loadFromJwksJson(oct_attack_jwks, clock.clock().nowNs(), 60_000_000_000));
        try testing.expectEqual(@as(usize, 0), check_cache.keys.count());
    }

    const jwks_seeds = [_][]const u8{
        valid_jwks,
        oct_attack_jwks,
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"none\",\"kid\":\"bad\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}",
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"alg\":\"ES256\",\"use\":\"sig\",\"kid\":\"ec1\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"y\":\"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\"}]}",
        "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"kid\":\"weak-rsa\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}",
        "{\"keys\":[1,null,{},{\"kid\":\"\"},{\"kid\":\"x\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"!!!\",\"y\":\"???\"}]}",
        "{\"keys\":[]}",
        "",
    };

    for (0..700) |iter| {
        const seed = jwks_seeds[iter % jwks_seeds.len];
        if (iter < jwks_seeds.len) {
            fuzz_buf.clearRetainingCapacity();
            try fuzz_buf.appendSlice(allocator, seed);
        } else {
            try mutateInto(rng, seed, &fuzz_buf, allocator);
        }
        var cache = JwksCache.init(allocator);
        defer cache.deinit();
        if (cache.loadFromJwksJson(fuzz_buf.items, clock.clock().nowNs(), 60_000_000_000)) |_| {
            // Invariant: loadFromJwksJson MUST NEVER import symmetric HS256 ("oct") keys
            var it = cache.keys.valueIterator();
            while (it.next()) |entry| {
                try testing.expect(entry.material != .HS256);
            }
        } else |_| {}
    }
}

test "fuzz.rls: RLS lexer, parser, compiler, constraint extractor, and evaluator handle 1600+ adversarial inputs" {
    const allocator = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x524C_535F_9988_7766);
    const rng = prng.random();

    // Build adversarial deep nesting, node-count bomb, and huge identifier seeds
    var deep_parens: std.ArrayList(u8) = .empty;
    defer deep_parens.deinit(allocator);
    for (0..80) |_| try deep_parens.append(allocator, '(');
    try deep_parens.appendSlice(allocator, "auth.authenticated");
    for (0..80) |_| try deep_parens.append(allocator, ')');

    var wide_and: std.ArrayList(u8) = .empty;
    defer wide_and.deinit(allocator);
    for (0..300) |i| {
        if (i > 0) try wide_and.appendSlice(allocator, " && ");
        try wide_and.appendSlice(allocator, "true");
    }

    var huge_ident: std.ArrayList(u8) = .empty;
    defer huge_ident.deinit(allocator);
    try huge_ident.appendSlice(allocator, "record.");
    for (0..512) |_| try huge_ident.append(allocator, 'a');
    try huge_ident.appendSlice(allocator, " == 'ok'");

    const rls_seeds = [_][]const u8{
        "isMember($orgId) && (record.owner == auth.uid || record.visibility == 'public')",
        "isMember($orgId, ['admin', 'editor']) && !(new_record.role in ['superadmin', 'root'])",
        "auth.authenticated && auth.claims.tenant == $orgId && record.score >= 10 && record.ratio < 3.14",
        "record.meta.nested.flag != null && !false && ($postId == record.id || true)",
        "record.tags in ['a', 'b', 'c'] && // inline comment\n new_record.owner == auth.uid",
        deep_parens.items,
        wide_and.items,
        huge_ident.items,
        "'unterminated string with \\' escape\\",
        "record.a === 'bad' & | ! $ 123.45.67 [] () ,",
        "",
    };

    // Sample evaluation context
    const sample_claims = try model.buildCanonicalObject(allocator, &.{
        .{ .key = "role", .value = .{ .string = "editor" } },
        .{ .key = "tenant", .value = .{ .string = "acme" } },
    });
    defer sample_claims.deinit(allocator);
    const sample_auth = AuthContext{
        .uid = "alice",
        .claims = sample_claims,
        .security_version = 1,
        .authenticated = true,
    };
    const sample_rec = try model.buildCanonicalObject(allocator, &.{
        .{ .key = "id", .value = .{ .string = "p1" } },
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "ratio", .value = .{ .float64 = 1.5 } },
        .{ .key = "score", .value = .{ .int64 = 42 } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer sample_rec.deinit(allocator);
    const path_vars = [_]rls_compiler.PathVar{
        .{ .name = "orgId", .value = "acme" },
        .{ .name = "postId", .value = "p1" },
    };

    var fuzz_buf: std.ArrayList(u8) = .empty;
    defer fuzz_buf.deinit(allocator);

    // 1,600 deterministic iterations across lexer, parser, compiler, constraint extractor, formatter, and evaluator
    for (0..1600) |iter| {
        const seed = rls_seeds[iter % rls_seeds.len];
        if (iter < rls_seeds.len) {
            fuzz_buf.clearRetainingCapacity();
            try fuzz_buf.appendSlice(allocator, seed);
        } else {
            try mutateInto(rng, seed, &fuzz_buf, allocator);
        }
        const src = fuzz_buf.items;

        if (iter < rls_seeds.len) {
            if (rls_parser.parseRule(allocator, src)) |expr| {
                expr.deinit(allocator);
            } else |_| {}
        }

        if (rls_compiler.CompiledRule.compile(allocator, src)) |rule| {
            defer rule.deinit(allocator);
            _ = rule.evaluate(sample_auth, &path_vars, sample_rec, sample_rec, null);
            const constraints = try rule.extractListConstraints(allocator, sample_auth, &path_vars, null);
            constraints.deinit(allocator);
            const rendered = try json_codec.formatRlsExprAlloc(allocator, &rule.root);
            allocator.free(rendered);
        } else |_| {}
    }
}
