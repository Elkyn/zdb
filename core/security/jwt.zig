const std = @import("std");
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const model = @import("../model/mod.zig");
const io_mod = @import("../io/mod.zig");

const Value = model.Value;
const Field = model.Field;
const Clock = io_mod.Clock;

pub const JwtError = error{
    MalformedToken,
    InvalidBase64,
    InvalidJson,
    InvalidHeader,
    InvalidClaims,
    AlgNoneRejected,
    UnsupportedAlgorithm,
    UnsupportedCriticalHeader,
    AlgorithmMismatch,
    UnknownKeyId,
    KeyExpired,
    InvalidKeyMaterial,
    InvalidSignature,
    TokenExpired,
    TokenNotYetValid,
    InvalidIssuer,
    InvalidAudience,
    MissingSubject,
    OutOfMemory,
};

/// RFC 8725 strict algorithm allowlist. `none` is explicitly forbidden.
pub const Algorithm = enum {
    HS256,
    RS256,
    ES256,
    EdDSA,

    pub fn fromString(s: []const u8) JwtError!Algorithm {
        if (std.ascii.eqlIgnoreCase(s, "none")) return error.AlgNoneRejected;
        if (std.mem.eql(u8, s, "HS256")) return .HS256;
        if (std.mem.eql(u8, s, "RS256")) return .RS256;
        if (std.mem.eql(u8, s, "ES256")) return .ES256;
        if (std.mem.eql(u8, s, "EdDSA")) return .EdDSA;
        return error.UnsupportedAlgorithm;
    }

    pub fn toString(self: Algorithm) []const u8 {
        return switch (self) {
            .HS256 => "HS256",
            .RS256 => "RS256",
            .ES256 => "ES256",
            .EdDSA => "EdDSA",
        };
    }
};

/// Optional custom verifier hook for externally managed keys / HSMs.
pub const CustomVerifier = struct {
    ptr: *anyopaque,
    verifyFn: *const fn (ptr: *anyopaque, alg: Algorithm, signing_input: []const u8, signature: []const u8) bool,
};

pub const KeyMaterial = union(enum) {
    HS256: []const u8,
    RS256: struct {
        n: []const u8, // big-endian unsigned modulus
        e: []const u8, // big-endian unsigned exponent
    },
    ES256: []const u8, // SEC-1 encoded P-256 public key (33 compressed or 65 uncompressed)
    EdDSA: [32]u8, // Ed25519 raw 32-byte public key
    custom: struct {
        alg: Algorithm,
        verifier: CustomVerifier,
    },

    pub fn algorithm(self: KeyMaterial) Algorithm {
        return switch (self) {
            .HS256 => .HS256,
            .RS256 => .RS256,
            .ES256 => .ES256,
            .EdDSA => .EdDSA,
            .custom => |c| c.alg,
        };
    }

    pub fn clone(self: KeyMaterial, allocator: Allocator) Allocator.Error!KeyMaterial {
        return switch (self) {
            .HS256 => |secret| .{ .HS256 = try allocator.dupe(u8, secret) },
            .RS256 => |rsa| blk: {
                const n = try allocator.dupe(u8, rsa.n);
                errdefer allocator.free(n);
                const e = try allocator.dupe(u8, rsa.e);
                break :blk .{ .RS256 = .{ .n = n, .e = e } };
            },
            .ES256 => |sec1| .{ .ES256 = try allocator.dupe(u8, sec1) },
            .EdDSA => |pk| .{ .EdDSA = pk },
            .custom => |c| .{ .custom = c },
        };
    }

    pub fn deinit(self: KeyMaterial, allocator: Allocator) void {
        switch (self) {
            .HS256 => |secret| {
                crypto.secureZero(u8, @constCast(secret));
                allocator.free(secret);
            },
            .RS256 => |rsa| {
                allocator.free(rsa.n);
                allocator.free(rsa.e);
            },
            .ES256 => |sec1| allocator.free(sec1),
            .EdDSA, .custom => {},
        }
    }
};

pub const JwkKey = struct {
    kid: []const u8,
    material: KeyMaterial,
    expires_at_ns: ?i64 = null,

    pub fn deinit(self: JwkKey, allocator: Allocator) void {
        allocator.free(self.kid);
        self.material.deinit(allocator);
    }
};

/// Authenticated identity context produced by JWT validation and passed into RLS/Realtime.
pub const AuthContext = struct {
    uid: []const u8,
    claims: Value, // canonical .object
    security_version: u64 = 0,
    authenticated: bool = true,
    exp_sec: ?i64 = null,

    pub fn anonymous(security_version: u64) AuthContext {
        return .{
            .uid = "",
            .claims = .{ .object = &.{} },
            .security_version = security_version,
            .authenticated = false,
            .exp_sec = null,
        };
    }

    /// Returns the normalized integer expiration timestamp (seconds since Unix epoch),
    /// handling both pre-normalized `exp_sec` and integer/fractional NumericDate `exp` claims.
    pub fn effectiveExpSec(self: AuthContext) ?i64 {
        if (self.exp_sec) |e| return e;
        if (self.claims != .object) return null;
        return switch (self.claims.getField("exp")) {
            .int64 => |i| i,
            .float64 => |f| blk: {
                if (!std.math.isFinite(f)) break :blk 0; // fail-closed on non-finite exp
                const fl = @floor(f);
                if (fl <= @as(f64, @floatFromInt(std.math.minInt(i64)))) break :blk std.math.minInt(i64);
                if (fl >= @as(f64, @floatFromInt(std.math.maxInt(i64)))) break :blk std.math.maxInt(i64);
                break :blk @intFromFloat(fl);
            },
            else => null,
        };
    }

    pub fn clone(self: AuthContext, allocator: Allocator) Allocator.Error!AuthContext {
        const uid_copy = try allocator.dupe(u8, self.uid);
        errdefer allocator.free(uid_copy);
        const claims_copy = try self.claims.clone(allocator);
        return .{
            .uid = uid_copy,
            .claims = claims_copy,
            .security_version = self.security_version,
            .authenticated = self.authenticated,
            .exp_sec = self.exp_sec,
        };
    }

    pub fn deinit(self: AuthContext, allocator: Allocator) void {
        if (self.uid.len > 0) {
            allocator.free(self.uid);
        }
        if (self.claims == .object and self.claims.object.len > 0) {
            self.claims.deinit(allocator);
        }
    }
};

/// Canonical admin claim check shared across Single-Node, Core, CoreRPC, Gateway, and C-ABI:
/// requires an authenticated context whose claims contain `role: "admin"` or `admin: true`.
pub fn isAdminClaims(auth: AuthContext) bool {
    if (!auth.authenticated) return false;
    if (auth.claims != .object) return false;
    const role = auth.claims.getField("role");
    if (role == .string and std.mem.eql(u8, role.string, "admin")) return true;
    const admin = auth.claims.getField("admin");
    if (admin == .boolean and admin.boolean) return true;
    return false;
}

/// Canonical monitoring/metrics claim check shared across Single-Node, Core, and Gateway:
/// requires an authenticated context with admin privileges or `role: "metrics"`.
pub fn isMetricsAuthorized(auth: AuthContext) bool {
    if (isAdminClaims(auth)) return true;
    if (!auth.authenticated) return false;
    if (auth.claims != .object) return false;
    const role = auth.claims.getField("role");
    return role == .string and std.mem.eql(u8, role.string, "metrics");
}

pub const JwtValidationConfig = struct {
    expected_issuer: ?[]const u8 = null,
    expected_audience: ?[]const u8 = null,
    clock_skew_seconds: i64 = 0,
    require_exp: bool = true,
    uid_claim: []const u8 = "sub",
    require_kid: bool = false,
};

/// Thread-compatible JWKS `kid` lookup cache with optional per-key expiration timestamps.
pub const JwksCache = struct {
    allocator: Allocator,
    keys: std.StringHashMapUnmanaged(JwkKey),
    default_kid: ?[]const u8 = null,

    pub fn init(allocator: Allocator) JwksCache {
        return .{
            .allocator = allocator,
            .keys = .empty,
            .default_kid = null,
        };
    }

    pub fn deinit(self: *JwksCache) void {
        var it = self.keys.valueIterator();
        while (it.next()) |entry| {
            entry.deinit(self.allocator);
        }
        self.keys.deinit(self.allocator);
        if (self.default_kid) |dk| self.allocator.free(dk);
    }

    pub fn putKey(
        self: *JwksCache,
        kid: []const u8,
        material: KeyMaterial,
        expires_at_ns: ?i64,
    ) Allocator.Error!void {
        const kid_copy = try self.allocator.dupe(u8, kid);
        errdefer self.allocator.free(kid_copy);
        const mat_copy = try material.clone(self.allocator);
        errdefer mat_copy.deinit(self.allocator);

        if (self.keys.fetchRemove(kid)) |old| {
            old.value.deinit(self.allocator);
        }
        try self.keys.put(self.allocator, kid_copy, .{
            .kid = kid_copy,
            .material = mat_copy,
            .expires_at_ns = expires_at_ns,
        });
    }

    pub fn setDefaultKid(self: *JwksCache, kid: []const u8) Allocator.Error!void {
        const copy = try self.allocator.dupe(u8, kid);
        if (self.default_kid) |old| self.allocator.free(old);
        self.default_kid = copy;
    }

    pub fn removeKey(self: *JwksCache, kid: []const u8) bool {
        if (self.keys.fetchRemove(kid)) |old| {
            old.value.deinit(self.allocator);
            return true;
        }
        return false;
    }

    pub fn getKey(self: *const JwksCache, kid: []const u8, now_ns: i64) JwtError!KeyMaterial {
        const entry = self.keys.get(kid) orelse return error.UnknownKeyId;
        if (entry.expires_at_ns) |exp_ns| {
            if (now_ns >= exp_ns) return error.KeyExpired;
        }
        return entry.material;
    }

    pub fn resolveKey(self: *const JwksCache, kid_opt: ?[]const u8, alg: Algorithm, now_ns: i64, require_kid: bool) JwtError!KeyMaterial {
        if (kid_opt) |kid| {
            if (kid.len == 0) return error.UnknownKeyId;
            return self.getKey(kid, now_ns);
        }
        if (require_kid) return error.UnknownKeyId;
        if (self.default_kid) |dk| {
            return self.getKey(dk, now_ns);
        }
        if (self.keys.count() == 1) {
            var it = self.keys.valueIterator();
            const entry = it.next().?;
            if (entry.expires_at_ns) |exp_ns| {
                if (now_ns >= exp_ns) return error.KeyExpired;
            }
            if (entry.material.algorithm() != alg) return error.AlgorithmMismatch;
            return entry.material;
        }
        return error.UnknownKeyId;
    }

    /// Loads standard OIDC JWKS JSON `{"keys": [...]}` into the cache.
    /// Hardened per RFC 7517 / RFC 7518 / RFC 8725:
    /// - Rejects symmetric `"oct"` keys from remote JWKS (only asymmetric `OKP`/`EC`/`RSA` allowed).
    /// - Skips keys with `"use"` present and `!= "sig"` (e.g. `"enc"` encryption keys).
    /// - Rejects `"alg":"none"`, skips unsupported algorithms (e.g. `RS384`, `PS256`, `ES384`),
    ///   and enforces strict `kty`/`alg` pairing (`RSA`↔`RS256`, `EC`+`P-256`↔`ES256`, `OKP`+`Ed25519`↔`EdDSA`).
    /// - Requires `>= 2048`-bit RSA moduli.
    pub fn loadFromJwksJson(
        self: *JwksCache,
        jwks_json: []const u8,
        now_ns: i64,
        ttl_ns: ?i64,
    ) JwtError!usize {
        @setRuntimeSafety(true);
        var parsed = std.json.parseFromSlice(std.json.Value, self.allocator, jwks_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
        defer parsed.deinit();

        if (parsed.value != .object) return error.InvalidJson;
        const keys_val = parsed.value.object.get("keys") orelse return error.InvalidJson;
        if (keys_val != .array) return error.InvalidJson;

        const expires_at: ?i64 = if (ttl_ns) |ttl| now_ns +| ttl else null;
        var staged: std.StringHashMapUnmanaged(JwkKey) = .empty;
        defer {
            var sit = staged.valueIterator();
            while (sit.next()) |entry| entry.deinit(self.allocator);
            staged.deinit(self.allocator);
        }

        var first_reject_err: ?JwtError = null;
        const recordReject = struct {
            fn set(slot: *?JwtError, err: JwtError) void {
                if (slot.* == null) slot.* = err;
            }
        }.set;

        for (keys_val.array.items) |item| {
            if (item != .object) continue;
            const obj = item.object;
            const kid_val = obj.get("kid") orelse continue;
            if (kid_val != .string or kid_val.string.len == 0) continue;
            const kid = kid_val.string;

            // RFC 7517 §4.2: skip non-signature keys (e.g. "use": "enc").
            if (obj.get("use")) |use_val| {
                if (use_val != .string or !std.mem.eql(u8, use_val.string, "sig")) continue;
            }

            const kty_val = obj.get("kty") orelse continue;
            if (kty_val != .string) continue;
            const kty = kty_val.string;

            // Never import symmetric shared secrets ("oct") from remote JWKS; skip key.
            if (std.mem.eql(u8, kty, "oct")) {
                recordReject(&first_reject_err, error.InvalidKeyMaterial);
                continue;
            }

            var alg_opt: ?Algorithm = null;
            if (obj.get("alg")) |alg_val| {
                if (alg_val != .string) {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                }
                alg_opt = Algorithm.fromString(alg_val.string) catch |err| switch (err) {
                    error.AlgNoneRejected => return error.AlgNoneRejected,
                    error.UnsupportedAlgorithm => continue,
                    else => {
                        recordReject(&first_reject_err, err);
                        continue;
                    },
                };
            }

            var mat_opt: ?KeyMaterial = null;
            if (std.mem.eql(u8, kty, "OKP")) {
                if (alg_opt) |a| {
                    if (a != .EdDSA) {
                        recordReject(&first_reject_err, error.AlgorithmMismatch);
                        continue;
                    }
                }
                const crv = getJsonString(obj, "crv") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                if (!std.mem.eql(u8, crv, "Ed25519")) continue;
                const x_str = getJsonString(obj, "x") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                const x_bytes = decodeBase64UrlAlloc(self.allocator, x_str) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        recordReject(&first_reject_err, error.InvalidBase64);
                        continue;
                    },
                };
                defer self.allocator.free(x_bytes);
                if (x_bytes.len != 32) {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                }
                mat_opt = .{ .EdDSA = x_bytes[0..32].* };
            } else if (std.mem.eql(u8, kty, "EC")) {
                if (alg_opt) |a| {
                    if (a != .ES256) {
                        recordReject(&first_reject_err, error.AlgorithmMismatch);
                        continue;
                    }
                }
                const crv = getJsonString(obj, "crv") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                if (!std.mem.eql(u8, crv, "P-256")) continue;
                const x_str = getJsonString(obj, "x") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                const y_str = getJsonString(obj, "y") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                const x_bytes = decodeBase64UrlAlloc(self.allocator, x_str) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        recordReject(&first_reject_err, error.InvalidBase64);
                        continue;
                    },
                };
                defer self.allocator.free(x_bytes);
                const y_bytes = decodeBase64UrlAlloc(self.allocator, y_str) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        recordReject(&first_reject_err, error.InvalidBase64);
                        continue;
                    },
                };
                defer self.allocator.free(y_bytes);
                if (x_bytes.len != 32 or y_bytes.len != 32) {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                }
                const sec1 = try self.allocator.alloc(u8, 65);
                sec1[0] = 0x04;
                @memcpy(sec1[1..33], x_bytes);
                @memcpy(sec1[33..65], y_bytes);
                mat_opt = .{ .ES256 = sec1 };
            } else if (std.mem.eql(u8, kty, "RSA")) {
                if (alg_opt) |a| {
                    if (a != .RS256) {
                        recordReject(&first_reject_err, error.AlgorithmMismatch);
                        continue;
                    }
                }
                const n_str = getJsonString(obj, "n") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                const e_str = getJsonString(obj, "e") orelse {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                };
                const n_bytes = decodeBase64UrlAlloc(self.allocator, n_str) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        recordReject(&first_reject_err, error.InvalidBase64);
                        continue;
                    },
                };
                defer self.allocator.free(n_bytes);
                const e_bytes = decodeBase64UrlAlloc(self.allocator, e_str) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        recordReject(&first_reject_err, error.InvalidBase64);
                        continue;
                    },
                };
                defer self.allocator.free(e_bytes);
                const n_trimmed = trimLeadingZeros(n_bytes);
                const e_trimmed = trimLeadingZeros(e_bytes);
                // RFC 7518 §3.3: enforce >= 2048-bit RSA modulus (256..512 bytes).
                if (n_trimmed.len < 256 or n_trimmed.len > 512 or e_trimmed.len == 0) {
                    recordReject(&first_reject_err, error.InvalidKeyMaterial);
                    continue;
                }
                const n_copy = try self.allocator.dupe(u8, n_trimmed);
                errdefer self.allocator.free(n_copy);
                const e_copy = try self.allocator.dupe(u8, e_trimmed);
                mat_opt = .{ .RS256 = .{ .n = n_copy, .e = e_copy } };
            }

            if (mat_opt) |mat| {
                errdefer mat.deinit(self.allocator);
                const kid_copy = try self.allocator.dupe(u8, kid);
                errdefer self.allocator.free(kid_copy);
                if (staged.fetchRemove(kid)) |old| {
                    old.value.deinit(self.allocator);
                }
                try staged.put(self.allocator, kid_copy, .{
                    .kid = kid_copy,
                    .material = mat,
                    .expires_at_ns = expires_at,
                });
            }
        }

        const loaded: usize = staged.count();
        if (loaded == 0) {
            if (first_reject_err) |err| return err;
            return 0;
        }

        // Atomically commit staged keys into `self.keys` (pre-reserve so no partial update on OOM).
        try self.keys.ensureUnusedCapacity(self.allocator, @intCast(loaded));
        var commit_it = staged.iterator();
        while (commit_it.next()) |kv| {
            const entry = kv.value_ptr.*;
            if (self.keys.fetchRemove(entry.kid)) |old| {
                old.value.deinit(self.allocator);
            }
            self.keys.putAssumeCapacity(entry.kid, entry);
        }
        staged.clearRetainingCapacity();
        return loaded;
    }
};

pub const JwtValidator = struct {
    allocator: Allocator,
    jwks: *const JwksCache,
    config: JwtValidationConfig,

    pub fn init(allocator: Allocator, jwks: *const JwksCache, config: JwtValidationConfig) JwtValidator {
        return .{
            .allocator = allocator,
            .jwks = jwks,
            .config = config,
        };
    }

    /// Validates a compact JWS JWT (`header.payload.signature`) per RFC 8725.
    /// Caller owns the returned `AuthContext` and must call `deinit(allocator)`.
    pub fn validate(
        self: *const JwtValidator,
        token: []const u8,
        clock: Clock,
        security_version: u64,
    ) JwtError!AuthContext {
        @setRuntimeSafety(true);
        const dot1 = std.mem.findScalar(u8, token, '.') orelse return error.MalformedToken;
        const rest = token[dot1 + 1 ..];
        const dot2_rel = std.mem.findScalar(u8, rest, '.') orelse return error.MalformedToken;
        const dot2 = dot1 + 1 + dot2_rel;

        const header_b64 = token[0..dot1];
        const payload_b64 = token[dot1 + 1 .. dot2];
        const sig_b64 = token[dot2 + 1 ..];
        if (header_b64.len == 0 or payload_b64.len == 0) return error.MalformedToken;
        if (std.mem.findScalar(u8, sig_b64, '.') != null) return error.MalformedToken;

        const header_json = try decodeBase64UrlAlloc(self.allocator, header_b64);
        defer self.allocator.free(header_json);

        var header_parsed = std.json.parseFromSlice(std.json.Value, self.allocator, header_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
        defer header_parsed.deinit();

        if (header_parsed.value != .object) return error.InvalidHeader;
        const hdr_obj = header_parsed.value.object;

        // RFC 7515 §4.1.11: reject any unsupported critical header extensions.
        if (hdr_obj.get("crit")) |crit_val| {
            if (crit_val != .array or crit_val.array.items.len > 0) {
                return error.UnsupportedCriticalHeader;
            }
        }

        const alg_val = hdr_obj.get("alg") orelse return error.InvalidHeader;
        if (alg_val != .string) return error.InvalidHeader;
        const alg = try Algorithm.fromString(alg_val.string);

        const kid_opt: ?[]const u8 = if (hdr_obj.get("kid")) |kv| blk: {
            if (kv != .string) return error.InvalidHeader;
            break :blk kv.string;
        } else null;

        if (sig_b64.len == 0) return error.InvalidSignature;
        const sig_bytes = try decodeBase64UrlAlloc(self.allocator, sig_b64);
        defer self.allocator.free(sig_bytes);

        const now_ns = clock.nowNs();
        const key_mat = try self.jwks.resolveKey(kid_opt, alg, now_ns, self.config.require_kid);
        if (key_mat.algorithm() != alg) return error.AlgorithmMismatch;

        const signing_input = token[0..dot2];
        try verifySignature(alg, key_mat, signing_input, sig_bytes);

        // Parse & validate payload claims only AFTER signature verification succeeds.
        const payload_json = try decodeBase64UrlAlloc(self.allocator, payload_b64);
        defer self.allocator.free(payload_json);

        var claims_parsed = std.json.parseFromSlice(std.json.Value, self.allocator, payload_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
        defer claims_parsed.deinit();

        if (claims_parsed.value != .object) return error.InvalidClaims;
        const claims_obj = claims_parsed.value.object;

        const now_sec: i64 = @divFloor(now_ns, std.time.ns_per_s);
        const skew = self.config.clock_skew_seconds;

        // exp validation
        var validated_exp_sec: ?i64 = null;
        if (claims_obj.get("exp")) |exp_val| {
            const exp_sec = try jsonNumericToI64(exp_val);
            if (now_sec >= exp_sec +| skew) return error.TokenExpired;
            validated_exp_sec = exp_sec;
        } else if (self.config.require_exp) {
            return error.TokenExpired;
        }

        // nbf validation
        if (claims_obj.get("nbf")) |nbf_val| {
            const nbf_sec = try jsonNumericToI64(nbf_val);
            if (now_sec +| skew < nbf_sec) return error.TokenNotYetValid;
        }

        // iat sanity check
        if (claims_obj.get("iat")) |iat_val| {
            _ = try jsonNumericToI64(iat_val);
        }

        // iss validation
        if (self.config.expected_issuer) |expected_iss| {
            const iss_val = claims_obj.get("iss") orelse return error.InvalidIssuer;
            if (iss_val != .string or !std.mem.eql(u8, iss_val.string, expected_iss)) {
                return error.InvalidIssuer;
            }
        }

        // aud validation (string or array of strings per RFC 7519 §4.1.3)
        if (self.config.expected_audience) |expected_aud| {
            const aud_val = claims_obj.get("aud") orelse return error.InvalidAudience;
            switch (aud_val) {
                .string => |s| {
                    if (!std.mem.eql(u8, s, expected_aud)) return error.InvalidAudience;
                },
                .array => |arr| {
                    var matched = false;
                    for (arr.items) |elem| {
                        if (elem == .string and std.mem.eql(u8, elem.string, expected_aud)) {
                            matched = true;
                            break;
                        }
                    }
                    if (!matched) return error.InvalidAudience;
                },
                else => return error.InvalidAudience,
            }
        }

        // Subject / UID extraction
        const uid_val = claims_obj.get(self.config.uid_claim) orelse return error.MissingSubject;
        if (uid_val != .string or uid_val.string.len == 0) return error.MissingSubject;

        const canonical_claims = try jsonValueToModelValue(self.allocator, claims_parsed.value);
        errdefer canonical_claims.deinit(self.allocator);

        const uid_copy = try self.allocator.dupe(u8, uid_val.string);
        return .{
            .uid = uid_copy,
            .claims = canonical_claims,
            .security_version = security_version,
            .authenticated = true,
            .exp_sec = validated_exp_sec,
        };
    }
};

pub fn verifySignature(
    alg: Algorithm,
    key: KeyMaterial,
    signing_input: []const u8,
    signature: []const u8,
) JwtError!void {
    @setRuntimeSafety(true);
    if (key == .custom) {
        const c = key.custom;
        if (c.alg != alg) return error.AlgorithmMismatch;
        if (!c.verifier.verifyFn(c.verifier.ptr, alg, signing_input, signature)) {
            return error.InvalidSignature;
        }
        return;
    }

    switch (alg) {
        .HS256 => {
            if (key != .HS256) return error.AlgorithmMismatch;
            const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
            if (signature.len != HmacSha256.mac_length) return error.InvalidSignature;
            var expected: [HmacSha256.mac_length]u8 = undefined;
            defer crypto.secureZero(u8, &expected);
            HmacSha256.create(&expected, signing_input, key.HS256);
            if (!crypto.timing_safe.eql([HmacSha256.mac_length]u8, expected, signature[0..HmacSha256.mac_length].*)) {
                return error.InvalidSignature;
            }
        },
        .EdDSA => {
            if (key != .EdDSA) return error.AlgorithmMismatch;
            const Ed25519 = crypto.sign.Ed25519;
            if (signature.len != Ed25519.Signature.encoded_length) return error.InvalidSignature;
            const pk = Ed25519.PublicKey.fromBytes(key.EdDSA) catch return error.InvalidKeyMaterial;
            const sig = Ed25519.Signature.fromBytes(signature[0..Ed25519.Signature.encoded_length].*);
            sig.verify(signing_input, pk) catch return error.InvalidSignature;
        },
        .ES256 => {
            if (key != .ES256) return error.AlgorithmMismatch;
            const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
            if (signature.len != EcdsaP256.Signature.encoded_length) return error.InvalidSignature;
            const pk = EcdsaP256.PublicKey.fromSec1(key.ES256) catch return error.InvalidKeyMaterial;
            const sig = EcdsaP256.Signature.fromBytes(signature[0..EcdsaP256.Signature.encoded_length].*);
            sig.verify(signing_input, pk) catch return error.InvalidSignature;
        },
        .RS256 => {
            if (key != .RS256) return error.AlgorithmMismatch;
            const rsa = crypto.Certificate.rsa;
            const n = trimLeadingZeros(key.RS256.n);
            const e = trimLeadingZeros(key.RS256.e);
            // RFC 7518 §3.3: enforce >= 2048-bit RSA modulus (rejects 1024-bit and smaller keys).
            if (n.len < 256 or e.len == 0) return error.InvalidKeyMaterial;

            const public_key = rsa.PublicKey.fromBytes(e, n) catch return error.InvalidKeyMaterial;
            switch (signature.len) {
                inline 256, 384, 512 => |modulus_len| {
                    if (n.len > modulus_len or n.len + 1 < modulus_len) {
                        return error.InvalidSignature;
                    }
                    rsa.PKCS1v1_5Signature.verify(
                        modulus_len,
                        signature[0..modulus_len],
                        signing_input,
                        public_key,
                        crypto.hash.sha2.Sha256,
                    ) catch return error.InvalidSignature;
                },
                else => return error.InvalidSignature,
            }
        },
    }
}

/// Encodes `bytes` using unpadded base64url (RFC 4648 §5 / RFC 7515).
pub fn encodeBase64UrlAlloc(allocator: Allocator, bytes: []const u8) Allocator.Error![]u8 {
    const codec = std.base64.url_safe_no_pad;
    const len = codec.Encoder.calcSize(bytes.len);
    const out = try allocator.alloc(u8, len);
    _ = codec.Encoder.encode(out, bytes);
    return out;
}

/// Decodes unpadded base64url into an owned slice.
pub fn decodeBase64UrlAlloc(allocator: Allocator, encoded: []const u8) (Allocator.Error || error{InvalidBase64})![]u8 {
    @setRuntimeSafety(true);
    const codec = std.base64.url_safe_no_pad;
    const size = codec.Decoder.calcSizeForSlice(encoded) catch return error.InvalidBase64;
    const out = try allocator.alloc(u8, size);
    errdefer allocator.free(out);
    codec.Decoder.decode(out, encoded) catch return error.InvalidBase64;
    return out;
}

/// Helper for tests and token issuers to create signed compact JWTs (`HS256`, `EdDSA`, `ES256`).
pub fn signCompactJwt(
    allocator: Allocator,
    header_json: []const u8,
    payload_json: []const u8,
    signer: union(enum) {
        HS256: []const u8,
        EdDSA: crypto.sign.Ed25519.KeyPair,
        ES256: crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    },
) ![]u8 {
    const h_b64 = try encodeBase64UrlAlloc(allocator, header_json);
    defer allocator.free(h_b64);
    const p_b64 = try encodeBase64UrlAlloc(allocator, payload_json);
    defer allocator.free(p_b64);

    const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ h_b64, p_b64 });
    defer allocator.free(signing_input);

    const sig_b64 = switch (signer) {
        .HS256 => |secret| blk: {
            var mac: [crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
            crypto.auth.hmac.sha2.HmacSha256.create(&mac, signing_input, secret);
            break :blk try encodeBase64UrlAlloc(allocator, &mac);
        },
        .EdDSA => |kp| blk: {
            const sig = try kp.sign(signing_input, null);
            const raw = sig.toBytes();
            break :blk try encodeBase64UrlAlloc(allocator, &raw);
        },
        .ES256 => |kp| blk: {
            const sig = try kp.sign(signing_input, null);
            const raw = sig.toBytes();
            break :blk try encodeBase64UrlAlloc(allocator, &raw);
        },
    };
    defer allocator.free(sig_b64);

    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
}

fn trimLeadingZeros(bytes: []const u8) []const u8 {
    var i: usize = 0;
    while (i < bytes.len and bytes[i] == 0) : (i += 1) {}
    return bytes[i..];
}

fn getJsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

fn jsonNumericToI64(val: std.json.Value) JwtError!i64 {
    return switch (val) {
        .integer => |i| i,
        .float => |f| blk: {
            if (std.math.isNan(f) or std.math.isInf(f)) return error.InvalidClaims;
            if (f < -9223372036854775808.0 or f >= 9223372036854775808.0) return error.InvalidClaims;
            break :blk @intFromFloat(@trunc(f));
        },
        else => error.InvalidClaims,
    };
}

fn jsonValueToModelValue(allocator: Allocator, jv: std.json.Value) JwtError!Value {
    @setRuntimeSafety(true);
    return switch (jv) {
        .null => .null,
        .bool => |b| .{ .boolean = b },
        .integer => |i| .{ .int64 = i },
        .float => |f| .{ .float64 = f },
        .number_string => |s| blk: {
            if (std.fmt.parseInt(i64, s, 10)) |i| {
                break :blk .{ .int64 = i };
            } else |_| {
                const f = std.fmt.parseFloat(f64, s) catch return error.InvalidClaims;
                break :blk .{ .float64 = f };
            }
        },
        .string => |s| .{ .string = try allocator.dupe(u8, s) },
        .array => |arr| blk: {
            const out = try allocator.alloc(Value, arr.items.len);
            var init_count: usize = 0;
            errdefer {
                for (out[0..init_count]) |item| item.deinit(allocator);
                allocator.free(out);
            }
            for (arr.items, 0..) |item, i| {
                out[i] = try jsonValueToModelValue(allocator, item);
                init_count += 1;
            }
            break :blk .{ .array = out };
        },
        .object => |obj| blk: {
            var fields = try allocator.alloc(Field, obj.count());
            var init_count: usize = 0;
            defer {
                for (fields[0..init_count]) |f| {
                    allocator.free(f.key);
                    f.value.deinit(allocator);
                }
                allocator.free(fields);
            }
            var it = obj.iterator();
            while (it.next()) |entry| {
                const k = try allocator.dupe(u8, entry.key_ptr.*);
                errdefer allocator.free(k);
                const v = try jsonValueToModelValue(allocator, entry.value_ptr.*);
                fields[init_count] = .{ .key = k, .value = v };
                init_count += 1;
            }
            break :blk model.buildCanonicalObject(allocator, fields[0..init_count]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidClaims,
            };
        },
    };
}
