pub const jwt = @import("jwt.zig");
pub const rls_parser = @import("rls_parser.zig");
pub const rls_compiler = @import("rls_compiler.zig");
pub const revocation = @import("revocation.zig");

// Re-exports: JWT / OIDC
pub const JwtError = jwt.JwtError;
pub const Algorithm = jwt.Algorithm;
pub const CustomVerifier = jwt.CustomVerifier;
pub const KeyMaterial = jwt.KeyMaterial;
pub const JwkKey = jwt.JwkKey;
pub const AuthContext = jwt.AuthContext;
pub const isAdminClaims = jwt.isAdminClaims;
pub const isMetricsAuthorized = jwt.isMetricsAuthorized;
pub const JwtValidationConfig = jwt.JwtValidationConfig;
pub const JwksCache = jwt.JwksCache;
pub const JwtValidator = jwt.JwtValidator;
pub const verifySignature = jwt.verifySignature;
pub const encodeBase64UrlAlloc = jwt.encodeBase64UrlAlloc;
pub const decodeBase64UrlAlloc = jwt.decodeBase64UrlAlloc;
pub const signCompactJwt = jwt.signCompactJwt;

// Re-exports: RLS CEL V1 Parser
pub const ParseError = rls_parser.ParseError;
pub const Operation = rls_parser.Operation;
pub const BinaryOp = rls_parser.BinaryOp;
pub const Expr = rls_parser.Expr;
pub const RawPolicy = rls_parser.RawPolicy;
pub const parseRule = rls_parser.parseRule;

// Re-exports: RLS Compiler & Engine
pub const MembershipLookup = rls_compiler.MembershipLookup;
pub const PathVar = rls_compiler.PathVar;
pub const PredicateOp = rls_compiler.PredicateOp;
pub const IndexablePredicate = rls_compiler.IndexablePredicate;
pub const ListPlanConstraint = rls_compiler.ListPlanConstraint;
pub const CompiledRule = rls_compiler.CompiledRule;
pub const CompiledPolicy = rls_compiler.CompiledPolicy;
pub const RlsEngine = rls_compiler.RlsEngine;
pub const extractPathVarsAlloc = rls_compiler.extractPathVarsAlloc;

// Re-exports: Live Revocation & Security Versioning
pub const RevocationEvent = revocation.RevocationEvent;
pub const SecurityVersionTracker = revocation.SecurityVersionTracker;
pub const MembershipStore = revocation.MembershipStore;
pub const OutboundFilterResult = revocation.OutboundFilterResult;
pub const shouldInvalidate = revocation.shouldInvalidate;
pub const filterOutboundEvent = revocation.filterOutboundEvent;
pub const filterOutboundEventForOp = revocation.filterOutboundEventForOp;
pub const sanitizeOutboundChangeEvent = revocation.sanitizeOutboundChangeEvent;

test {
    _ = jwt;
    _ = rls_parser;
    _ = rls_compiler;
    _ = revocation;
}

test "JWT HS256, EdDSA, ES256 validation and RFC 8725 rejections" {
    const std = @import("std");
    const testing = std.testing;
    const crypto = std.crypto;
    const io_mod = @import("../io/mod.zig");

    var sim_clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const clk = sim_clock.clock();

    var jwks = JwksCache.init(testing.allocator);
    defer jwks.deinit();

    // 1. HS256 key
    const hmac_secret = "super-secret-zdb-hmac-key-256-bit";
    try jwks.putKey("hs-k1", .{ .HS256 = hmac_secret }, null);

    // 2. EdDSA (Ed25519) keypair
    const ed_kp = crypto.sign.Ed25519.KeyPair.generate(testing.io);
    try jwks.putKey("ed-k1", .{ .EdDSA = ed_kp.public_key.toBytes() }, null);

    // 3. ES256 (ECDSA P-256) keypair
    const ec_kp = crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generate(testing.io);
    const ec_sec1 = ec_kp.public_key.toUncompressedSec1();
    try jwks.putKey("ec-k1", .{ .ES256 = &ec_sec1 }, null);

    const validator = JwtValidator.init(testing.allocator, &jwks, .{
        .expected_issuer = "https://auth.zdb.local",
        .expected_audience = "zdb-api",
        .clock_skew_seconds = 0,
        .require_exp = true,
        .require_kid = true,
    });

    // Valid HS256
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","typ":"JWT","kid":"hs-k1"}
        ,
            \\{"sub":"user-1","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1700000600,"nbf":1700000000,"role":"admin"}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 7);
        defer ctx.deinit(testing.allocator);
        try testing.expect(ctx.authenticated);
        try testing.expectEqualStrings("user-1", ctx.uid);
        try testing.expectEqual(@as(u64, 7), ctx.security_version);
        try testing.expectEqualStrings("admin", ctx.claims.getField("role").string);
    }

    // Valid EdDSA
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"EdDSA","typ":"JWT","kid":"ed-k1"}
        ,
            \\{"sub":"user-ed","iss":"https://auth.zdb.local","aud":["other","zdb-api"],"exp":1700000600}
        ,
            .{ .EdDSA = ed_kp },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 1);
        defer ctx.deinit(testing.allocator);
        try testing.expectEqualStrings("user-ed", ctx.uid);
    }

    // Valid ES256
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"ES256","typ":"JWT","kid":"ec-k1"}
        ,
            \\{"sub":"user-ec","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1700000600}
        ,
            .{ .ES256 = ec_kp },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 2);
        defer ctx.deinit(testing.allocator);
        try testing.expectEqualStrings("user-ec", ctx.uid);
    }

    // Reject expired JWT
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-k1"}
        ,
            \\{"sub":"user-1","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1699999999}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.TokenExpired, validator.validate(tok, clk, 1));
    }

    // Reject not-yet-valid JWT (nbf in future)
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-k1"}
        ,
            \\{"sub":"user-1","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1700000600,"nbf":1700000100}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.TokenNotYetValid, validator.validate(tok, clk, 1));
    }

    // Reject alg=none
    {
        const h_b64 = try encodeBase64UrlAlloc(testing.allocator,
            \\{"alg":"none","typ":"JWT","kid":"hs-k1"}
        );
        defer testing.allocator.free(h_b64);
        const p_b64 = try encodeBase64UrlAlloc(testing.allocator,
            \\{"sub":"attacker","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1700000600}
        );
        defer testing.allocator.free(p_b64);
        const tok = try std.fmt.allocPrint(testing.allocator, "{s}.{s}.", .{ h_b64, p_b64 });
        defer testing.allocator.free(tok);
        try testing.expectError(error.AlgNoneRejected, validator.validate(tok, clk, 1));
    }

    // Reject algorithm confusion (HS256 token claiming EdDSA kid)
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"ed-k1"}
        ,
            \\{"sub":"attacker","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1700000600}
        ,
            .{ .HS256 = &ed_kp.public_key.toBytes() },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.AlgorithmMismatch, validator.validate(tok, clk, 1));
    }

    // Reject wrong audience
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-k1"}
        ,
            \\{"sub":"user-1","iss":"https://auth.zdb.local","aud":"wrong-aud","exp":1700000600}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.InvalidAudience, validator.validate(tok, clk, 1));
    }

    // Reject wrong issuer
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-k1"}
        ,
            \\{"sub":"user-1","iss":"https://evil.example","aud":"zdb-api","exp":1700000600}
        ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.InvalidIssuer, validator.validate(tok, clk, 1));
    }

    // Reject tampered signature
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"EdDSA","kid":"ed-k1"}
        ,
            \\{"sub":"user-ed","iss":"https://auth.zdb.local","aud":"zdb-api","exp":1700000600}
        ,
            .{ .EdDSA = ed_kp },
        );
        defer testing.allocator.free(tok);
        tok[tok.len - 2] = if (tok[tok.len - 2] == 'A') 'B' else 'A';
        try testing.expectError(error.InvalidSignature, validator.validate(tok, clk, 1));
    }
}

test "JWT RS256 and JWKS JSON loading" {
    const std = @import("std");
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var sim_clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const clk = sim_clock.clock();

    const jwks_json =
        \\{
        \\  "keys": [
        \\    {
        \\      "kty": "RSA",
        \\      "kid": "rsa-k1",
        \\      "alg": "RS256",
        \\      "n": "xcJ78-Phhc3FyIm-O5pcqYsFuRUL9FXDRRKvTwAC-WAr8jFriW5X0EiTZ9v6M9VWs1PblXdTC-bANbvnEa4spD4i09gbkoao-ubul-fbGLL4FoO-BFQPesO2O_n8L7O0TY0uVW9Z9WxoY9J9NB613cmaRgWEzt7hvbtbQ5wZRXMKtdPV_6lLcyf-QdPIgRA72fY9FfhffrhlWxAa2hZLyIpZOU3ErO-dJNZ1HceFvGq6cOwW6Sg6lk7x03mEhuQH5Lv7uWe3LzgCRLqzcjomIsDq7F3PLWXF6wO85X3YgVyQZViPahekQmWFaUGTA1-vKB3cqROwTJ1ixq39X_DoqQ",
        \\      "e": "AQAB"
        \\    }
        \\  ]
        \\}
    ;

    var jwks = JwksCache.init(testing.allocator);
    defer jwks.deinit();

    const count = try jwks.loadFromJwksJson(jwks_json, clk.nowNs(), 3600 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 1), count);

    const validator = JwtValidator.init(testing.allocator, &jwks, .{
        .expected_issuer = "https://auth.zdb.local",
        .expected_audience = "zdb-api",
        .require_kid = true,
    });

    const rsa_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYS1rMSJ9.eyJzdWIiOiJhbGljZSIsImlzcyI6Imh0dHBzOi8vYXV0aC56ZGIubG9jYWwiLCJhdWQiOiJ6ZGItYXBpIiwiZXhwIjoxNzAwMDAxMDAwfQ.mXmNhcEUNRYQ4QUYzWW-bXBJJWBeEEnADrewecRqEcR2vDVhZoXCXFHf6QUbMU_mKk-tqqQ03nOTM5XIYO1tdc8rkuCx3ZhzevuCnsSQgWK1ECYkuUxsJt9aQR5-eDLrIzqdcRKzBhDfKdpYy2Fi8m4m5CkfuGjqvXaEraO5nx7DdNhGIPmSlq5f-Z-6WzKpUJJdZKRGhTdy7Jh_QS-26LAxuTQbx04QZPpZQym1iT1kL9XRgurt-vBO47Hu3OyjmtpQfEj_4ftC74eq22DcJ1qEnDIZBRGSZW6ndESshdVzSRV-po2M9PemVOX4yEXBMs1qYi9kXLhLzD_TSXZUHw";

    const ctx = try validator.validate(rsa_jwt, clk, 10);
    defer ctx.deinit(testing.allocator);
    try testing.expectEqualStrings("alice", ctx.uid);

    // Tampered RS256 signature must fail
    const bad_jwt = try testing.allocator.dupe(u8, rsa_jwt);
    defer testing.allocator.free(bad_jwt);
    bad_jwt[bad_jwt.len - 3] = if (bad_jwt[bad_jwt.len - 3] == 'A') 'B' else 'A';
    try testing.expectError(error.InvalidSignature, validator.validate(bad_jwt, clk, 10));

    // Expired cached JWK must fail after TTL
    sim_clock.advanceNs(3601 * std.time.ns_per_s);
    try testing.expectError(error.KeyExpired, validator.validate(rsa_jwt, clk, 10));
}

test "JWKS RFC 7517/7518/8725 hardening: use=enc skip, unsupported alg skip, oct reject, 1024-bit RSA reject, kty/alg pairing" {
    const std = @import("std");
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var sim_clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const now_ns = sim_clock.clock().nowNs();

    // Valid 2048-bit RSA modulus from RFC test vector above
    const valid_rsa_n = "xcJ78-Phhc3FyIm-O5pcqYsFuRUL9FXDRRKvTwAC-WAr8jFriW5X0EiTZ9v6M9VWs1PblXdTC-bANbvnEa4spD4i09gbkoao-ubul-fbGLL4FoO-BFQPesO2O_n8L7O0TY0uVW9Z9WxoY9J9NB613cmaRgWEzt7hvbtbQ5wZRXMKtdPV_6lLcyf-QdPIgRA72fY9FfhffrhlWxAa2hZLyIpZOU3ErO-dJNZ1HceFvGq6cOwW6Sg6lk7x03mEhuQH5Lv7uWe3LzgCRLqzcjomIsDq7F3PLWXF6wO85X3YgVyQZViPahekQmWFaUGTA1-vKB3cqROwTJ1ixq39X_DoqQ";

    // 1. Mixed JWKS containing use="enc", RS384, PS256, ES384, RSA-OAEP alongside a valid RS256 key:
    //    unsupported / encryption keys MUST be skipped while loading the valid RS256 sibling!
    {
        const mixed_jwks = try std.fmt.allocPrint(testing.allocator,
            \\{{
            \\  "keys": [
            \\    {{"kty":"RSA","kid":"enc-k","use":"enc","alg":"RSA-OAEP","n":"{s}","e":"AQAB"}},
            \\    {{"kty":"RSA","kid":"rs384-k","use":"sig","alg":"RS384","n":"{s}","e":"AQAB"}},
            \\    {{"kty":"RSA","kid":"ps256-k","use":"sig","alg":"PS256","n":"{s}","e":"AQAB"}},
            \\    {{"kty":"EC","kid":"es384-k","use":"sig","alg":"ES384","crv":"P-384","x":"AA","y":"AA"}},
            \\    {{"kty":"RSA","kid":"good-rs256","use":"sig","alg":"RS256","n":"{s}","e":"AQAB"}}
            \\  ]
            \\}}
        , .{ valid_rsa_n, valid_rsa_n, valid_rsa_n, valid_rsa_n });
        defer testing.allocator.free(mixed_jwks);

        var jwks = JwksCache.init(testing.allocator);
        defer jwks.deinit();
        const loaded = try jwks.loadFromJwksJson(mixed_jwks, now_ns, null);
        try testing.expectEqual(@as(usize, 1), loaded);
        _ = try jwks.getKey("good-rs256", now_ns);
        try testing.expectError(error.UnknownKeyId, jwks.getKey("enc-k", now_ns));
        try testing.expectError(error.UnknownKeyId, jwks.getKey("rs384-k", now_ns));
        try testing.expectError(error.UnknownKeyId, jwks.getKey("ps256-k", now_ns));
        try testing.expectError(error.UnknownKeyId, jwks.getKey("es384-k", now_ns));
    }

    // 2. Reject remote symmetric "kty": "oct"
    {
        const oct_jwks =
            \\{"keys":[{"kty":"oct","alg":"HS256","kid":"sym-1","k":"c3VwZXItc2VjcmV0LWtleQ"}]}
        ;
        var jwks = JwksCache.init(testing.allocator);
        defer jwks.deinit();
        try testing.expectError(error.InvalidKeyMaterial, jwks.loadFromJwksJson(oct_jwks, now_ns, null));
    }

    // 3. Reject "alg": "none" in JWKS
    {
        const none_jwks = try std.fmt.allocPrint(testing.allocator,
            \\{{"keys":[{{"kty":"RSA","kid":"bad-none","alg":"none","n":"{s}","e":"AQAB"}}]}}
        , .{valid_rsa_n});
        defer testing.allocator.free(none_jwks);
        var jwks = JwksCache.init(testing.allocator);
        defer jwks.deinit();
        try testing.expectError(error.AlgNoneRejected, jwks.loadFromJwksJson(none_jwks, now_ns, null));
    }

    // 4. Reject 1024-bit RSA modulus in BOTH loadFromJwksJson AND verifySignature
    {
        const n_1024: [128]u8 = @splat(0xab);
        const n_1024_b64 = try encodeBase64UrlAlloc(testing.allocator, &n_1024);
        defer testing.allocator.free(n_1024_b64);

        const weak_rsa_jwks = try std.fmt.allocPrint(testing.allocator,
            \\{{"keys":[{{"kty":"RSA","kid":"weak-1024","alg":"RS256","n":"{s}","e":"AQAB"}}]}}
        , .{n_1024_b64});
        defer testing.allocator.free(weak_rsa_jwks);

        var jwks = JwksCache.init(testing.allocator);
        defer jwks.deinit();
        try testing.expectError(error.InvalidKeyMaterial, jwks.loadFromJwksJson(weak_rsa_jwks, now_ns, null));

        const dummy_sig: [128]u8 = @splat(0x11);
        try testing.expectError(
            error.InvalidKeyMaterial,
            verifySignature(.RS256, .{ .RS256 = .{ .n = &n_1024, .e = "\x01\x00\x01" } }, "hdr.pay", &dummy_sig),
        );
    }

    // 5. Enforce strict kty/alg pairing (RSA<->RS256, EC<->ES256, OKP<->EdDSA)
    {
        var jwks = JwksCache.init(testing.allocator);
        defer jwks.deinit();

        const rsa_with_es256 = try std.fmt.allocPrint(testing.allocator,
            \\{{"keys":[{{"kty":"RSA","kid":"bad-pair-1","alg":"ES256","n":"{s}","e":"AQAB"}}]}}
        , .{valid_rsa_n});
        defer testing.allocator.free(rsa_with_es256);
        try testing.expectError(error.AlgorithmMismatch, jwks.loadFromJwksJson(rsa_with_es256, now_ns, null));

        const ec_with_rs256 =
            \\{"keys":[{"kty":"EC","kid":"bad-pair-2","alg":"RS256","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}
        ;
        try testing.expectError(error.AlgorithmMismatch, jwks.loadFromJwksJson(ec_with_rs256, now_ns, null));

        const okp_with_rs256 =
            \\{"keys":[{"kty":"OKP","kid":"bad-pair-3","alg":"RS256","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}
        ;
        try testing.expectError(error.AlgorithmMismatch, jwks.loadFromJwksJson(okp_with_rs256, now_ns, null));
    }

    // 6. Atomic JWKS load skips individual bad keys (oct, weak 1024-bit RSA, alg mismatch)
    //    while loading valid sibling keys, and leaves existing cache untouched on alg:none abort.
    {
        const n_1024: [128]u8 = @splat(0xcd);
        const n_1024_b64 = try encodeBase64UrlAlloc(testing.allocator, &n_1024);
        defer testing.allocator.free(n_1024_b64);

        const mixed_jwks = try std.fmt.allocPrint(testing.allocator,
            \\{{"keys":[
            \\  {{"kty":"oct","kid":"bad-oct","alg":"HS256","k":"c2VjcmV0"}},
            \\  {{"kty":"RSA","kid":"bad-1024","alg":"RS256","n":"{s}","e":"AQAB"}},
            \\  {{"kty":"RSA","kid":"bad-mismatch","alg":"ES256","n":"{s}","e":"AQAB"}},
            \\  {{"kty":"RSA","kid":"good-rs256","alg":"RS256","n":"{s}","e":"AQAB"}}
            \\]}}
        , .{ n_1024_b64, valid_rsa_n, valid_rsa_n });
        defer testing.allocator.free(mixed_jwks);

        var jwks = JwksCache.init(testing.allocator);
        defer jwks.deinit();

        const loaded = try jwks.loadFromJwksJson(mixed_jwks, now_ns, null);
        try testing.expectEqual(@as(usize, 1), loaded);
        try testing.expectError(error.UnknownKeyId, jwks.getKey("bad-oct", now_ns));
        try testing.expectError(error.UnknownKeyId, jwks.getKey("bad-1024", now_ns));
        try testing.expectError(error.UnknownKeyId, jwks.getKey("bad-mismatch", now_ns));
        const good = try jwks.getKey("good-rs256", now_ns);
        try testing.expectEqual(Algorithm.RS256, good.algorithm());

        // Atomic rollback: a subsequent JWKS with a valid key + an alg:none key MUST fail without
        // mutating `jwks.keys` (neither adding the new valid key nor removing existing ones).
        const poisoned_jwks = try std.fmt.allocPrint(testing.allocator,
            \\{{"keys":[
            \\  {{"kty":"RSA","kid":"should-not-commit","alg":"RS256","n":"{s}","e":"AQAB"}},
            \\  {{"kty":"RSA","kid":"none-poison","alg":"none","n":"{s}","e":"AQAB"}}
            \\]}}
        , .{ valid_rsa_n, valid_rsa_n });
        defer testing.allocator.free(poisoned_jwks);

        try testing.expectError(error.AlgNoneRejected, jwks.loadFromJwksJson(poisoned_jwks, now_ns, null));
        try testing.expectError(error.UnknownKeyId, jwks.getKey("should-not-commit", now_ns));
        _ = try jwks.getKey("good-rs256", now_ns);
    }
}

test "RLS CEL V1 compile-time rejection of get(), loops, user functions, multi-hop traversals" {
    const std = @import("std");
    const testing = std.testing;

    const forbidden_rules = [_][]const u8{
        "get(/orgs/$orgId/users/u1).role == 'admin'",
        "exists(/orgs/$orgId/members/u1)",
        "getAfter(/orgs/$orgId/posts/p1).published == true",
        "record.authorRef.get().name == auth.uid",
        "record.authorRef->name == auth.uid",
        "customCheck(record.ownerId, auth.uid)",
        "record.tags.exists(t, t == 'public')",
        "record.tags.all(t, t != 'banned')",
        "for (x in record.tags) { true }",
        "record.fields[auth.uid] == true",
        "record.likes + 1 > 10",
    };

    for (forbidden_rules) |rule_src| {
        try testing.expectError(error.UnsupportedRlsConstruct, parseRule(testing.allocator, rule_src));
    }

    // Valid V1 CEL expressions parse cleanly
    const valid_rules = [_][]const u8{
        "auth != null && record.ownerId == auth.uid",
        "isMember($orgId, ['admin', 'editor']) && record.status in ['draft', 'review']",
        "record.orgId == $orgId && (record.visibility == 'public' || auth.uid in record.members)",
        "newRecord.ownerId == auth.uid && auth.claims.verified == true && newRecord.likes >= 0",
        "!(record.locked == true) && record.deletedAt == null",
    };

    for (valid_rules) |rule_src| {
        const expr = try parseRule(testing.allocator, rule_src);
        expr.deinit(testing.allocator);
    }
}

test "RLS compiler IndexablePredicate extraction and evaluation" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");

    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();

    _ = try store.grantMembership("acme", "alice", "editor");

    var engine = RlsEngine.init(testing.allocator);
    defer engine.deinit();

    try engine.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.ownerId == auth.uid)",
        .can_list = "isMember($orgId) && record.ownerId == auth.uid && record.status in ['open', 'active']",
        .can_create = "isMember($orgId, ['admin', 'editor']) && newRecord.ownerId == auth.uid",
        .can_update = "record.ownerId == auth.uid && newRecord.ownerId == record.ownerId",
        .can_delete = "isMember($orgId, 'admin') || record.ownerId == auth.uid",
    });

    const alice_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "sub", .value = .{ .string = "alice" } },
    });
    defer alice_claims.deinit(testing.allocator);

    const alice = AuthContext{
        .uid = "alice",
        .claims = alice_claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = alice_claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };
    const anon = AuthContext.anonymous(tracker.currentVersion());

    // 1. Planner predicate extraction for Alice on /orgs/acme/posts
    const col_path = try model.Path.parse("/orgs/acme/posts");
    const c_alice = try engine.extractListPredicates(testing.allocator, col_path, alice, store.lookup());
    defer c_alice.deinit(testing.allocator);

    try testing.expect(c_alice.allowed);
    try testing.expect(!c_alice.has_residual);
    try testing.expectEqual(@as(usize, 2), c_alice.predicates.len);
    try testing.expectEqualStrings("ownerId", c_alice.predicates[0].field_name);
    try testing.expectEqual(PredicateOp.eq, c_alice.predicates[0].op);
    try testing.expectEqualStrings("alice", c_alice.predicates[0].value.string);
    try testing.expectEqualStrings("status", c_alice.predicates[1].field_name);
    try testing.expectEqual(PredicateOp.in_list, c_alice.predicates[1].op);

    // 2. Non-member Bob short-circuits immediately in planner
    const c_bob = try engine.extractListPredicates(testing.allocator, col_path, bob, store.lookup());
    defer c_bob.deinit(testing.allocator);
    try testing.expect(!c_bob.allowed);

    // 3. Unauthenticated user short-circuits immediately
    const c_anon = try engine.extractListPredicates(testing.allocator, col_path, anon, store.lookup());
    defer c_anon.deinit(testing.allocator);
    try testing.expect(!c_anon.allowed);

    // 4. Residual evaluations for create/update/delete + absent semantics
    const post_path = try model.Path.parse("/orgs/acme/posts/p1");
    const old_post = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "alice" } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer old_post.deinit(testing.allocator);

    const valid_new_post = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "alice" } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer valid_new_post.deinit(testing.allocator);

    const hijack_new_post = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "bob" } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer hijack_new_post.deinit(testing.allocator);

    try testing.expect(engine.canCreate(post_path, alice, valid_new_post, store.lookup()));
    try testing.expect(!engine.canCreate(post_path, bob, valid_new_post, store.lookup()));
    try testing.expect(engine.canUpdate(post_path, alice, old_post, valid_new_post, store.lookup()));
    try testing.expect(!engine.canUpdate(post_path, alice, old_post, hijack_new_post, store.lookup()));
    try testing.expect(engine.canDelete(post_path, alice, old_post, store.lookup()));
    try testing.expect(!engine.canDelete(post_path, bob, old_post, store.lookup()));
}

test "Live ACL revocation bumps security_version and blocks queued outbound events" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");

    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();

    const grant_ev = try store.grantMembership("acme", "alice", "member");
    try testing.expectEqual(@as(u64, 2), grant_ev.new_security_version);

    var engine = RlsEngine.init(testing.allocator);
    defer engine.deinit();
    try engine.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
    });

    const alice_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer alice_claims.deinit(testing.allocator);

    const alice_sub_ver = tracker.currentVersion();
    const alice_auth = AuthContext{
        .uid = "alice",
        .claims = alice_claims,
        .security_version = alice_sub_ver,
        .authenticated = true,
    };

    const post_path = try model.Path.parse("/orgs/acme/posts/p99");
    const post_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "Secret Roadmap" } },
    });
    defer post_doc.deinit(testing.allocator);

    // Before revocation: outbound event is allowed
    try testing.expect(!shouldInvalidate(alice_sub_ver, tracker.currentVersion()));
    try testing.expectEqual(
        OutboundFilterResult.allow,
        filterOutboundEvent(&engine, post_path, post_doc, alice_auth, alice_sub_ver, tracker.currentVersion(), store.lookup()),
    );

    // Revoke Alice's membership: atomically bumps security_version & emits RevocationEvent
    const rev_ev = try store.revokeMembership("acme", "alice");
    try testing.expectEqualStrings("acme", rev_ev.org_id);
    try testing.expectEqualStrings("alice", rev_ev.uid);
    try testing.expectEqual(@as(u64, 3), rev_ev.new_security_version);

    // Queued/in-flight outbound event created before revocation MUST now be dropped!
    try testing.expect(shouldInvalidate(alice_sub_ver, tracker.currentVersion()));
    try testing.expectEqual(
        OutboundFilterResult.drop_revoked,
        filterOutboundEvent(&engine, post_path, post_doc, alice_auth, alice_sub_ver, tracker.currentVersion(), store.lookup()),
    );

    const drained = try store.drainEvents(testing.allocator);
    defer {
        for (drained) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(drained);
    }
    try testing.expectEqual(@as(usize, 2), drained.len);
    try testing.expectEqual(@as(u64, 2), drained[0].new_security_version);
    try testing.expectEqual(@as(u64, 3), drained[1].new_security_version);
}
