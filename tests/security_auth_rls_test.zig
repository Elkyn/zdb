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
const partition = core.partition;
const query = core.query;
const security = core.security;
const consensus = core.consensus;

const wire = codec.wire_codec;
const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const OnlineIndexBuilder = partition.OnlineIndexBuilder;
const Executor = query.Executor;

const JwtValidator = security.JwtValidator;
const JwksCache = security.JwksCache;
const AuthContext = security.AuthContext;
const signCompactJwt = security.signCompactJwt;
const encodeBase64UrlAlloc = security.encodeBase64UrlAlloc;
const parseRule = security.parseRule;
const RlsEngine = security.RlsEngine;
const PredicateOp = security.PredicateOp;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;
const OutboundFilterResult = security.OutboundFilterResult;
const shouldInvalidate = security.shouldInvalidate;
const filterOutboundEvent = security.filterOutboundEvent;

const http_ws = server.http_ws;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const RaftNode = consensus.RaftNode;

fn clonePageCursor(a: std.mem.Allocator, pc: query.PageCursor) !query.PageCursor {
    const tup = try a.alloc(Value, pc.last_sort_tuple.len);
    var n: usize = 0;
    errdefer {
        for (tup[0..n]) |v| v.deinit(a);
        a.free(tup);
    }
    for (pc.last_sort_tuple, 0..) |v, i| {
        tup[i] = try v.clone(a);
        n += 1;
    }
    return .{
        .database_epoch = pc.database_epoch,
        .query_hash = pc.query_hash,
        .security_version = pc.security_version,
        .snapshot_revision = pc.snapshot_revision,
        .last_sort_tuple = tup,
        .last_path = try pc.last_path.clone(a),
    };
}

test "security: JwtValidator and JwksCache HS256 and EdDSA validation with RFC 8725 rejections" {
    var sim_clk = io.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const clk = sim_clk.clock();

    var jwks = JwksCache.init(testing.allocator);
    defer jwks.deinit();

    const hmac_secret = "zdb-blackbox-hmac-secret-key-32b";
    try jwks.putKey("hs-key-1", .{ .HS256 = hmac_secret }, null);

    const ed_kp = std.crypto.sign.Ed25519.KeyPair.generate(testing.io);
    try jwks.putKey("ed-key-1", .{ .EdDSA = ed_kp.public_key.toBytes() }, null);

    const validator = JwtValidator.init(testing.allocator, &jwks, .{
        .expected_issuer = "https://idp.zdb.test",
        .expected_audience = "zdb-cluster",
        .clock_skew_seconds = 0,
        .require_exp = true,
        .require_kid = true,
    });

    // 1. Valid HS256
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","typ":"JWT","kid":"hs-key-1"}
        ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1700000600,"org":"acme"}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 11);
        defer ctx.deinit(testing.allocator);
        try testing.expect(ctx.authenticated);
        try testing.expectEqualStrings("alice", ctx.uid);
        try testing.expectEqual(@as(u64, 11), ctx.security_version);
        try testing.expectEqualStrings("acme", ctx.claims.getField("org").string);
    }

    // 2. Valid EdDSA
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"EdDSA","typ":"JWT","kid":"ed-key-1"}
        ,
            \\{"sub":"bob","iss":"https://idp.zdb.test","aud":["other","zdb-cluster"],"exp":1700000600}
        ,
            .{ .EdDSA = ed_kp },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 12);
        defer ctx.deinit(testing.allocator);
        try testing.expect(ctx.authenticated);
        try testing.expectEqualStrings("bob", ctx.uid);
        try testing.expectEqual(@as(u64, 12), ctx.security_version);
    }

    // 3. Reject alg=none
    {
        const h_b64 = try encodeBase64UrlAlloc(testing.allocator,
            \\{"alg":"none","typ":"JWT","kid":"hs-key-1"}
        );
        defer testing.allocator.free(h_b64);
        const p_b64 = try encodeBase64UrlAlloc(testing.allocator,
            \\{"sub":"mallory","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1700000600}
        );
        defer testing.allocator.free(p_b64);
        const tok = try std.fmt.allocPrint(testing.allocator, "{s}.{s}.", .{ h_b64, p_b64 });
        defer testing.allocator.free(tok);
        try testing.expectError(error.AlgNoneRejected, validator.validate(tok, clk, 1));
    }

    // 4. Reject expired exp
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-key-1"}
        ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1699999990}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.TokenExpired, validator.validate(tok, clk, 1));
    }

    // 5. Reject wrong iss
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"EdDSA","kid":"ed-key-1"}
        ,
            \\{"sub":"bob","iss":"https://wrong.issuer","aud":"zdb-cluster","exp":1700000600}
        ,
            .{ .EdDSA = ed_kp },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.InvalidIssuer, validator.validate(tok, clk, 1));
    }

    // 6. Reject wrong aud
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-key-1"}
        ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"wrong-audience","exp":1700000600}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.InvalidAudience, validator.validate(tok, clk, 1));
    }

    // 7. Reject unknown kid
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"nonexistent-kid"}
        ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1700000600}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.UnknownKeyId, validator.validate(tok, clk, 1));
    }
}

test "security: RlsParser compile-time rejections, predicate extraction, and MembershipStore live revocation" {
    // 1. Compile-time UnsupportedRlsConstruct rejections
    const forbidden = [_][]const u8{
        "get(/orgs/$orgId/users/u1).role == 'admin'",
        "exists(/orgs/$orgId/members/u1)",
        "getAfter(/orgs/$orgId/posts/p1).published == true",
        "record.authorRef.get().name == auth.uid",
        "record.authorRef->name == auth.uid",
        "record.authorRef->orgRef->owner == auth.uid",
        "record.fields[auth.uid] == true",
    };
    for (forbidden) |src| {
        try testing.expectError(error.UnsupportedRlsConstruct, parseRule(testing.allocator, src));
    }

    // 2. RlsEngine indexable predicate extraction (`ownerId == auth.uid`) + residual checks
    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();

    const ev_grant = try store.grantMembership("acme", "alice", "member");
    try testing.expectEqual(@as(u64, 2), ev_grant.new_security_version);

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && record.ownerId == auth.uid",
        .can_list = "isMember($orgId) && record.ownerId == auth.uid",
        .can_create = "isMember($orgId) && newRecord.ownerId == auth.uid",
        .can_update = "isMember($orgId) && record.ownerId == auth.uid",
        .can_delete = "isMember($orgId) && record.ownerId == auth.uid",
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);

    const alice_ver = tracker.currentVersion();
    const alice = AuthContext{
        .uid = "alice",
        .claims = empty_claims,
        .security_version = alice_ver,
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = empty_claims,
        .security_version = alice_ver,
        .authenticated = true,
    };

    const list_path = try Path.parse("/orgs/acme/posts");
    const c_alice = try rls.extractListPredicates(testing.allocator, list_path, alice, store.lookup());
    defer c_alice.deinit(testing.allocator);
    try testing.expect(c_alice.allowed);
    try testing.expect(!c_alice.has_residual);
    try testing.expectEqual(@as(usize, 1), c_alice.predicates.len);
    try testing.expectEqualStrings("ownerId", c_alice.predicates[0].field_name);
    try testing.expectEqual(PredicateOp.eq, c_alice.predicates[0].op);
    try testing.expectEqualStrings("alice", c_alice.predicates[0].value.string);

    const c_bob = try rls.extractListPredicates(testing.allocator, list_path, bob, store.lookup());
    defer c_bob.deinit(testing.allocator);
    try testing.expect(!c_bob.allowed);

    // 3. Live revocation: security_version bumps and filterOutboundEvent drops previously-allowed queued events
    const post_path = try Path.parse("/orgs/acme/posts/p1");
    const post_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "alice" } },
        .{ .key = "title", .value = .{ .string = "Private Note" } },
    });
    defer post_doc.deinit(testing.allocator);

    try testing.expect(rls.canGet(post_path, alice, post_doc, store.lookup()));
    try testing.expect(!shouldInvalidate(alice_ver, tracker.currentVersion()));
    try testing.expectEqual(
        OutboundFilterResult.allow,
        filterOutboundEvent(&rls, post_path, post_doc, alice, alice_ver, tracker.currentVersion(), store.lookup()),
    );

    // Revoke Alice's membership -> bumps security_version to 3
    const ev_revoke = try store.revokeMembership("acme", "alice");
    try testing.expectEqual(@as(u64, 3), ev_revoke.new_security_version);
    try testing.expectEqual(@as(u64, 3), tracker.currentVersion());
    try testing.expect(shouldInvalidate(alice_ver, tracker.currentVersion()));

    // Queued event from before revocation must now be dropped before socket delivery
    try testing.expectEqual(
        OutboundFilterResult.drop_revoked,
        filterOutboundEvent(&rls, post_path, post_doc, alice, alice_ver, tracker.currentVersion(), store.lookup()),
    );

    const drained = try store.drainEvents(testing.allocator);
    defer {
        for (drained) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(drained);
    }
    try testing.expectEqual(@as(usize, 2), drained.len);
    try testing.expectEqual(@as(u64, 3), drained[1].new_security_version);
}

test "security: RLS, JWT algorithm confusion, RefResolver isolation, and BUILDING index exclusion" {
    const alloc = testing.allocator;

    // JWT alg=none, RS256/HS256 confusion, exact exp boundary, ES256 validation
    {
        var clk = io.SimClock.init(1_700_000_000 * std.time.ns_per_s);
        var jwks = JwksCache.init(alloc);
        defer jwks.deinit();

        const rsa_n_arr: [256]u8 = @splat(0xd5);
        const rsa_n: []const u8 = &rsa_n_arr;
        try jwks.putKey("rsa-1", .{ .RS256 = .{ .n = rsa_n, .e = "\x01\x00\x01" } }, null);
        try jwks.putKey("hs-1", .{ .HS256 = "secret-key" }, null);

        const val = JwtValidator.init(alloc, &jwks, .{
            .expected_issuer = "https://idp.test",
            .expected_audience = "zdb",
            .require_exp = true,
            .require_kid = true,
        });

        const conf_tok = try security.signCompactJwt(
            alloc,
            \\{"alg":"HS256","kid":"rsa-1"}
        ,
            \\{"sub":"mallory","iss":"https://idp.test","aud":"zdb","exp":1700000600}
        ,
            .{ .HS256 = rsa_n },
        );
        defer alloc.free(conf_tok);
        try testing.expectError(error.AlgorithmMismatch, val.validate(conf_tok, clk.clock(), 1));

        const h_b64 = try security.encodeBase64UrlAlloc(alloc,
            \\{"alg":"NoNe","kid":"rsa-1"}
        );
        defer alloc.free(h_b64);
        const p_b64 = try security.encodeBase64UrlAlloc(alloc,
            \\{"sub":"mallory","iss":"https://idp.test","aud":"zdb","exp":1700000600}
        );
        defer alloc.free(p_b64);
        const none_tok = try std.fmt.allocPrint(alloc, "{s}.{s}.", .{ h_b64, p_b64 });
        defer alloc.free(none_tok);
        try testing.expectError(error.AlgNoneRejected, val.validate(none_tok, clk.clock(), 1));

        const exp_tok = try security.signCompactJwt(
            alloc,
            \\{"alg":"HS256","kid":"hs-1"}
        ,
            \\{"sub":"alice","iss":"https://idp.test","aud":"zdb","exp":1700000000}
        ,
            .{ .HS256 = "secret-key" },
        );
        defer alloc.free(exp_tok);
        try testing.expectError(error.TokenExpired, val.validate(exp_tok, clk.clock(), 1));
    }

    // RLS compile-time rejections
    const bad_rules = [_][]const u8{
        "get(/orgs/$orgId/users/u1).admin == true",
        "exists(/orgs/$orgId/users/u1)",
        "getAfter(/orgs/$orgId/users/u1).ok",
        "existsAfter(/orgs/$orgId/users/u1)",
        "record.authorRef->secret == auth.uid",
        "record.authorRef.get().uid == auth.uid",
        "record['owner'] == auth.uid",
        "$orgId.len == 4",
        "$orgId() == 'acme'",
        "request.auth.uid == record.owner",
    };
    for (bad_rules) |rule| {
        try testing.expectError(error.UnsupportedRlsConstruct, parseRule(alloc, rule));
    }

    // RLS + LIMIT + PageCursor + RefResolver + BUILDING index
    var rng = io.Rng.init(202);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "sec_probe", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_score_building",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .building,
    });
    try schemas.addIndex(.{
        .id = 2,
        .name = "posts_likes_ready",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.public == true || record.owner == auth.uid",
        .can_list = "record.public == true || record.owner == auth.uid",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .can_get = "$userId == auth.uid",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const u_alice = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Alice" } }});
    defer u_alice.deinit(alloc);
    const u_bob = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "BobSecret" } }});
    defer u_bob.deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "u1", .op = .set, .path = try Path.parse("/orgs/acme/users/alice"), .payload = u_alice }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "u2", .op = .set, .path = try Path.parse("/orgs/acme/users/bob"), .payload = u_bob }, null)).deinit(alloc);

    var expected_alice_count: usize = 0;
    for (0..30) |i| {
        const is_pub = (i % 5 == 0);
        const is_alice = (i % 3 == 0);
        const owner: []const u8 = if (is_alice) "alice" else "bob";
        const ref_path = if (is_alice) try Path.parse("/orgs/acme/users/alice") else try Path.parse("/orgs/acme/users/bob");
        if (is_pub or is_alice) expected_alice_count += 1;

        const doc = try model.buildCanonicalObject(alloc, &.{
            .{ .key = "authorRef", .value = .{ .reference = ref_path } },
            .{ .key = "likes", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "owner", .value = .{ .string = owner } },
            .{ .key = "public", .value = .{ .boolean = is_pub } },
            .{ .key = "score", .value = .{ .int64 = @intCast(100 - i) } },
        });
        defer doc.deinit(alloc);
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "p-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mstr, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(alloc);
    }

    const claims = try model.buildCanonicalObject(alloc, &.{});
    defer claims.deinit(alloc);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const b_res = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 50 } }},
    }, alice, .{});
    defer b_res.deinit(alloc);
    try testing.expect(b_res == .err);
    try testing.expectEqual(model.ErrorCode.index_required, b_res.err.code);

    var total_seen: usize = 0;
    var cursor: ?query.PageCursor = null;
    defer if (cursor) |c| c.deinit(alloc);

    while (true) {
        const qres = try Executor.execute(alloc, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .order_by = &.{.{ .field = "likes", .direction = .asc }},
            .limit = 3,
            .include_refs = &.{"authorRef"},
            .page_cursor = cursor,
        }, alice, .{});
        defer qres.deinit(alloc);
        try testing.expect(qres == .ok);
        for (qres.ok.items) |rec| {
            const is_pub = rec.payload.getField("public").boolean;
            const owner = rec.payload.getField("owner").string;
            try testing.expect(is_pub or std.mem.eql(u8, owner, "alice"));
            total_seen += 1;
        }
        for (qres.ok.included_refs) |rr| {
            if (std.mem.eql(u8, rr.path.bytes, "/orgs/acme/users/bob")) {
                try testing.expectEqual(query.RefStatus.not_found, rr.status);
                try testing.expect(rr.record == null);
            }
        }
        if (cursor) |old| old.deinit(alloc);
        cursor = null;
        if (qres.ok.next_page_cursor) |npc| {
            cursor = try clonePageCursor(alloc, npc);
        } else {
            break;
        }
    }
    try testing.expectEqual(expected_alice_count, total_seen);
}

test "security: RLS ordering comparisons reject cross-type values (null <= 100 is false)" {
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

test "security: Multi-Raft transaction preauthorization enforces sequential staged state" {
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

test "security: sync_pull requires canList, unsubscribe enforces auth/ownership, explain redacts non-admin, and OCC authorizes read_set before conflict" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sec_rls_auth", .{&tmp.sub_path});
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

    // Bob calls sync_pull_req -> MUST NOT enumerate /orgs/acme/items/i1 because canList is false!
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

    // Unauthenticated HTTP unsubscribe MUST be rejected and NOT cancel an active subscription!
    {
        try rt.realtime_engine.registerConnection(99, "default");
        defer rt.realtime_engine.unsubscribeConnection(99);
        const sub = try rt.realtime_engine.subscribeClassA(99, try Path.parse("/orgs/acme/public/p1"), .exact_path, alice, null);
        defer sub.deinit(testing.allocator);
        try testing.expect(sub == .ok);
        const target_sid = sub.ok.subscription_id;
        try testing.expectEqual(@as(usize, 1), rt.realtime_engine.activeCount());

        var up: [8]u8 = undefined;
        std.mem.writeInt(u64, &up, target_sid, .little);
        const uf = try wire.encodeFrame(testing.allocator, .unsubscribe_req, 0, 2, &up);
        defer testing.allocator.free(uf);

        // Unauthenticated HTTP unsubscribe -> rejected, sub still active!
        const r_unauth = try rt.handleWireFrame(testing.allocator, uf, null, null);
        defer testing.allocator.free(r_unauth);
        const uh1 = try wire.FrameHeader.decode(r_unauth);
        try testing.expectEqual(wire.MsgType.error_resp, uh1.msg_type);
        try testing.expectEqual(@as(usize, 1), rt.realtime_engine.activeCount());

        // Authenticated HTTP unsubscribe (non-owning) -> rejected, sub still active!
        const r_bob = try rt.handleWireFrame(testing.allocator, uf, null, bob);
        defer testing.allocator.free(r_bob);
        const uh2 = try wire.FrameHeader.decode(r_bob);
        try testing.expectEqual(wire.MsgType.error_resp, uh2.msg_type);
        try testing.expectEqual(@as(usize, 1), rt.realtime_engine.activeCount());

        _ = rt.realtime_engine.unsubscribe(target_sid);
    }

    // Seed 2 Alice secrets + 1 Bob secret; Bob's explain_req MUST redact rls_filtered & records_scanned!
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

    // Transaction OCC read_set probe on existing vs absent protected paths MUST be indistinguishable (.permission_denied)!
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

test "security: fractional JWT exp is enforced in JwtValidator, effectiveExpSec, and RealtimeEngine" {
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

    // Wire into RealtimeEngine (Class A) and confirm delivery stops after floor(exp)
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
    var rt = zdb_core.realtime.RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const sub = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, null);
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

    const deltas = try rt.drainSubscriptionEvents(testing.allocator, sid);
    defer deltas.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), deltas.events.len);
}

test "security: denied increment returns uniform permission_denied without overflow or type oracle" {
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

test "security: transaction op/staged-bytes caps and decodePageCursor DecodeBudget enforcement" {
    // --- Transaction staged bytes & ops caps ---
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

    // --- decodePageCursorWithBudget enforces value count cap & shared DecodeBudget ---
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

test "security: write-only and immutable-field increment mutations return uniform permission_denied without overflow oracle" {
    var rng = io_mod.Rng.init(2007);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p2_writeonly_inc_oracle", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/writeonly/$id", "orgId", false, null, 0);
    try b.addRule("/orgs/$orgId/accounts/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    // Policy 1: pure write-only (can_get = false, can_update = true)
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/writeonly/$id",
        .can_get = "false",
        .can_list = "false",
        .can_create = "false",
        .can_update = "true",
    });
    // Policy 2: write-only with immutable-field predicate (can_get = false, can_update = newRecord.balance == record.balance)
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/accounts/$id",
        .can_get = "false",
        .can_list = "false",
        .can_create = "false",
        .can_update = "newRecord.balance == record.balance",
    });

    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    const init_balance: i64 = std.math.maxInt(i64) - 5;
    const seed_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "balance", .value = .{ .int64 = init_balance } },
        .{ .key = "note", .value = .{ .string = "hidden" } },
    });
    defer seed_doc.deinit(testing.allocator);

    // Seed both records via internal (null) auth
    {
        const s1 = try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = "seed-wo",
            .op = .set,
            .path = try Path.parse("/orgs/acme/writeonly/w1"),
            .payload = seed_doc,
        }, null);
        defer s1.deinit(testing.allocator);
        try testing.expect(s1 == .ok);

        const s2 = try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = "seed-acct",
            .op = .set,
            .path = try Path.parse("/orgs/acme/accounts/a1"),
            .payload = seed_doc,
        }, null);
        defer s2.deinit(testing.allocator);
        try testing.expect(s2 == .ok);
    }

    // 1. Write-only policy (can_get = false, can_update = true):
    //    overflowing increment (maxInt) & type-mismatch increment MUST return permission_denied (no overflow/type oracle!)
    {
        const wo_ovf = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "wo-ovf-max",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/writeonly/w1/balance"),
            .payload = .{ .int64 = std.math.maxInt(i64) },
        }, bob);
        defer wo_ovf.deinit(testing.allocator);
        try testing.expect(wo_ovf == .err and wo_ovf.err == .permission_denied);

        const wo_type = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "wo-type-probe",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/writeonly/w1/note"),
            .payload = .{ .int64 = 1 },
        }, bob);
        defer wo_type.deinit(testing.allocator);
        try testing.expect(wo_type == .err and wo_type.err == .permission_denied);

        // Rolled-back tx with overflowing increment on write-only record -> permission_denied
        const wo_tx_ovf = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "wo-tx-ovf",
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .increment, .path = try Path.parse("/orgs/acme/writeonly/w1/balance"), .payload = .{ .int64 = std.math.maxInt(i64) } },
                },
            },
        }, bob);
        defer wo_tx_ovf.deinit(testing.allocator);
        try testing.expect(wo_tx_ovf == .err and wo_tx_ovf.err == .permission_denied);

        // Rolled-back tx with non-overflowing (+1) increment on write-only record paired with a denied op -> uniform permission_denied
        const wo_tx_rollback = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "wo-tx-rb",
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .increment, .path = try Path.parse("/orgs/acme/writeonly/w1/balance"), .payload = .{ .int64 = 1 } },
                    .{ .op = .increment, .path = try Path.parse("/orgs/acme/accounts/a1/balance"), .payload = .{ .int64 = 1 } },
                },
            },
        }, bob);
        defer wo_tx_rollback.deinit(testing.allocator);
        try testing.expect(wo_tx_rollback == .err and wo_tx_rollback.err == .permission_denied);
    }

    // 2. Write-only immutable-field policy (can_get = false, can_update = "newRecord.balance == record.balance"):
    //    BOTH overflowing (maxInt) and non-overflowing (+1) increments (standalone AND tx) MUST return uniform permission_denied!
    {
        const acc_ovf = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "acc-ovf-max",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/accounts/a1/balance"),
            .payload = .{ .int64 = std.math.maxInt(i64) },
        }, bob);
        defer acc_ovf.deinit(testing.allocator);
        try testing.expect(acc_ovf == .err and acc_ovf.err == .permission_denied);

        const acc_inc1 = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "acc-inc-1",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/accounts/a1/balance"),
            .payload = .{ .int64 = 1 },
        }, bob);
        defer acc_inc1.deinit(testing.allocator);
        try testing.expect(acc_inc1 == .err and acc_inc1.err == .permission_denied);

        const acc_tx_ovf = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "acc-tx-ovf",
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .increment, .path = try Path.parse("/orgs/acme/accounts/a1/balance"), .payload = .{ .int64 = std.math.maxInt(i64) } },
                },
            },
        }, bob);
        defer acc_tx_ovf.deinit(testing.allocator);
        try testing.expect(acc_tx_ovf == .err and acc_tx_ovf.err == .permission_denied);

        const acc_tx_inc1 = try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "acc-tx-inc1",
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .increment, .path = try Path.parse("/orgs/acme/accounts/a1/balance"), .payload = .{ .int64 = 1 } },
                },
            },
        }, bob);
        defer acc_tx_inc1.deinit(testing.allocator);
        try testing.expect(acc_tx_inc1 == .err and acc_tx_inc1.err == .permission_denied);
    }

    // 3. Verify neither hidden record was mutated by any denied or rolled-back probe
    {
        const w_val = try pe.get(try Path.parse("/orgs/acme/writeonly/w1/balance"), null, null);
        defer w_val.deinit(testing.allocator);
        try testing.expectEqual(init_balance, w_val.int64);

        const a_val = try pe.get(try Path.parse("/orgs/acme/accounts/a1/balance"), null, null);
        defer a_val.deinit(testing.allocator);
        try testing.expectEqual(init_balance, a_val.int64);
    }
}

test "security: unauthorized mutation/tx/deleteSubtree never leaks gc_floor via receipt_expired" {
    var sim_clk = io.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const clk = sim_clk.clock();
    var rng = io.Rng.init(20260401);
    var sim_io = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clk, "sec_gc_floor_oracle", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/private/$docId", "orgId", false, null, 0);
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var tracker = SecurityVersionTracker.init(1);
    var mstore = MembershipStore.init(testing.allocator, &tracker);
    defer mstore.deinit();
    _ = try mstore.grantMembership("acme", "alice", "editor");
    _ = try mstore.grantMembership("acme", "former", "editor");

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });
    // Data-dependent policy where static feasibility passes for any authenticated user
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/private/$docId",
        .can_get = "record.owner == auth.uid",
        .can_list = "record.owner == auth.uid",
        .can_create = "newRecord.owner == auth.uid",
        .can_update = "record.owner == auth.uid",
        .can_delete = "record.owner == auth.uid",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        mstore.lookup(),
        &tracker,
        .{},
        clk,
    );
    defer pe.deinit();

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };
    const former = AuthContext{ .uid = "former", .claims = claims, .security_version = 1, .authenticated = true };
    const mallory = AuthContext{ .uid = "mallory", .claims = claims, .security_version = 1, .authenticated = true };

    // 1. Seed victim partition "acme" with >15 commits (including a commit by `former` before revocation
    //    and a data-dependent record owned by `alice`), then advance gc_floor > 10.
    {
        const priv_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "secret", .value = .{ .int64 = 42 } },
        });
        defer priv_doc.deinit(testing.allocator);
        const r_priv = try pe.mutate(.{
            .client_id = "alice-c",
            .mutation_id = "seed-priv",
            .op = .set,
            .path = try Path.parse("/orgs/acme/private/d1"),
            .payload = priv_doc,
        }, alice);
        defer r_priv.deinit(testing.allocator);
        try testing.expect(r_priv == .ok);
    }
    {
        const former_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "from-former" } },
        });
        defer former_doc.deinit(testing.allocator);
        const r_former = try pe.mutate(.{
            .client_id = "former-c",
            .mutation_id = "former-old-mut",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = former_doc,
        }, former);
        defer r_former.deinit(testing.allocator);
        try testing.expect(r_former == .ok);
    }

    var last_live_rev: u64 = 0;
    for (0..18) |i| {
        var mid_buf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mid_buf, "seed-post-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "v" } },
            .{ .key = "views", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        const res = try pe.mutate(.{
            .client_id = "alice-c",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, alice);
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        last_live_rev = res.ok.revision;
    }

    // Revoke `former` so they are now unauthorized against "acme"
    _ = try mstore.revokeMembership("acme", "former");

    // Advance gc_floor > 10 (leaving recent revisions live)
    var gc_eng = partition.GcManager.init(testing.allocator, &pe, .{
        .retain_revisions = 5,
        .retention_ns = 0,
    });
    defer gc_eng.deinit();
    const gc_stats = try gc_eng.sweepAll("acme", 12);
    const gc_floor = try pe.gcFloorRevision("acme", null);
    try testing.expect(gc_stats.new_gc_floor == gc_floor);
    try testing.expect(gc_floor > 10);
    try testing.expect(last_live_rev > gc_floor);

    // 2. Unauthorized caller (`mallory`) probing base_revision = 0, 5, gc_floor, gc_floor+1, 100
    //    across single-op mutations, transactions, and deleteSubtree MUST ALWAYS get permission_denied!
    const probe_revs = [_]u64{ 0, 5, gc_floor, gc_floor + 1, 100 };
    const mallory_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "probe" } },
    });
    defer mallory_doc.deinit(testing.allocator);
    const mallory_priv_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "secret", .value = .{ .int64 = 99 } },
    });
    defer mallory_priv_doc.deinit(testing.allocator);

    for (probe_revs, 0..) |base_rev, idx| {
        var mid_buf: [32]u8 = undefined;

        // 2a. Single-op .set on existing record (membership policy)
        const m_set_existing = try pe.mutate(.{
            .client_id = "mallory-c",
            .mutation_id = try std.fmt.bufPrint(&mid_buf, "mal-set-ex-{d}", .{idx}),
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = mallory_doc,
            .base_revision = base_rev,
        }, mallory);
        defer m_set_existing.deinit(testing.allocator);
        try testing.expect(m_set_existing == .err and m_set_existing.err == .permission_denied);

        // 2b. Single-op .set on absent record (membership policy)
        const m_set_new = try pe.mutate(.{
            .client_id = "mallory-c",
            .mutation_id = try std.fmt.bufPrint(&mid_buf, "mal-set-new-{d}", .{idx}),
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_new"),
            .payload = mallory_doc,
            .base_revision = base_rev,
        }, mallory);
        defer m_set_new.deinit(testing.allocator);
        try testing.expect(m_set_new == .err and m_set_new.err == .permission_denied);

        // 2c. Single-op .set on existing record with data-dependent policy (record.owner == auth.uid)
        const m_priv = try pe.mutate(.{
            .client_id = "mallory-c",
            .mutation_id = try std.fmt.bufPrint(&mid_buf, "mal-priv-{d}", .{idx}),
            .op = .set,
            .path = try Path.parse("/orgs/acme/private/d1"),
            .payload = mallory_priv_doc,
            .base_revision = base_rev,
        }, mallory);
        defer m_priv.deinit(testing.allocator);
        try testing.expect(m_priv == .err and m_priv.err == .permission_denied);

        // 2d. Multi-op .tx on membership policy
        const m_tx = try pe.mutate(.{
            .client_id = "mallory-c",
            .mutation_id = try std.fmt.bufPrint(&mid_buf, "mal-tx-{d}", .{idx}),
            .op = .tx,
            .path = Path.root,
            .base_revision = base_rev,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = mallory_doc },
                },
            },
        }, mallory);
        defer m_tx.deinit(testing.allocator);
        try testing.expect(m_tx == .err and m_tx.err == .permission_denied);

        // 2e. Multi-op .tx on data-dependent policy (passes static precheck, denied at per-op RLS!)
        const m_tx_priv = try pe.mutate(.{
            .client_id = "mallory-c",
            .mutation_id = try std.fmt.bufPrint(&mid_buf, "mal-tx-priv-{d}", .{idx}),
            .op = .tx,
            .path = Path.root,
            .base_revision = base_rev,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .set, .path = try Path.parse("/orgs/acme/private/d1"), .payload = mallory_priv_doc },
                },
            },
        }, mallory);
        defer m_tx_priv.deinit(testing.allocator);
        try testing.expect(m_tx_priv == .err and m_tx_priv.err == .permission_denied);

        // 2f. deleteSubtree on populated prefix AND empty prefix
        const m_del_pop = try pe.deleteSubtree(
            try Path.parse("/orgs/acme/posts"),
            "mallory-c",
            try std.fmt.bufPrint(&mid_buf, "mal-del-pop-{d}", .{idx}),
            base_rev,
            mallory,
        );
        defer m_del_pop.deinit(testing.allocator);
        try testing.expect(m_del_pop == .err and m_del_pop.err == .permission_denied);

        const m_del_empty = try pe.deleteSubtree(
            try Path.parse("/orgs/acme/posts/nonexistent"),
            "mallory-c",
            try std.fmt.bufPrint(&mid_buf, "mal-del-emp-{d}", .{idx}),
            base_rev,
            mallory,
        );
        defer m_del_empty.deinit(testing.allocator);
        try testing.expect(m_del_empty == .err and m_del_empty.err == .permission_denied);
    }

    // 2g. Revoked former member replaying their own expired mutation_id also gets permission_denied
    {
        const former_retry = try pe.mutate(.{
            .client_id = "former-c",
            .mutation_id = "former-old-mut",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = mallory_doc,
            .base_revision = 5,
        }, former);
        defer former_retry.deinit(testing.allocator);
        try testing.expect(former_retry == .err and former_retry.err == .permission_denied);
    }

    // 3. Authorized writer (`alice`) with base_revision = 5 (< gc_floor) STILL gets receipt_expired
    //    across single-op, tx, and deleteSubtree — without mutating storage!
    const rev_before_alice_expired = try pe.currentRevision("acme", null);
    {
        const alice_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "stale-offline-write" } },
        });
        defer alice_doc.deinit(testing.allocator);

        const a_set_exp = try pe.mutate(.{
            .client_id = "alice-c",
            .mutation_id = "alice-stale-set",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = alice_doc,
            .base_revision = 5,
        }, alice);
        defer a_set_exp.deinit(testing.allocator);
        try testing.expect(a_set_exp == .err and a_set_exp.err == .receipt_expired);

        const a_tx_exp = try pe.mutate(.{
            .client_id = "alice-c",
            .mutation_id = "alice-stale-tx",
            .op = .tx,
            .path = Path.root,
            .base_revision = 5,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{
                    .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = alice_doc },
                },
            },
        }, alice);
        defer a_tx_exp.deinit(testing.allocator);
        try testing.expect(a_tx_exp == .err and a_tx_exp.err == .receipt_expired);

        const a_del_exp = try pe.deleteSubtree(
            try Path.parse("/orgs/acme/posts"),
            "alice-c",
            "alice-stale-del",
            5,
            alice,
        );
        defer a_del_exp.deinit(testing.allocator);
        try testing.expect(a_del_exp == .err and a_del_exp.err == .receipt_expired);

        // Verify none of the expired calls mutated storage or bumped partition revision
        try testing.expectEqual(rev_before_alice_expired, try pe.currentRevision("acme", null));
    }

    // 4. Authorized writer's live idempotent replay (rev > gc_floor) STILL returns cached receipt,
    //    and hash mismatch STILL returns invalid_argument.
    {
        const replay_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "v" } },
            .{ .key = "views", .value = .{ .int64 = 17 } },
        });
        defer replay_doc.deinit(testing.allocator);
        const replay = try pe.mutate(.{
            .client_id = "alice-c",
            .mutation_id = "seed-post-17",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = replay_doc,
            .base_revision = 5,
        }, alice);
        defer replay.deinit(testing.allocator);
        try testing.expect(replay == .ok and replay.ok.revision == last_live_rev);

        const conflict_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "tampered" } },
        });
        defer conflict_doc.deinit(testing.allocator);
        const conflict = try pe.mutate(.{
            .client_id = "alice-c",
            .mutation_id = "seed-post-17",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = conflict_doc,
        }, alice);
        defer conflict.deinit(testing.allocator);
        try testing.expect(conflict == .err and conflict.err == .invalid_argument);
    }
}
