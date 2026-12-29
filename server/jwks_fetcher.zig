const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const net_util = @import("net_util.zig");
const security = zdb_core.security;
const io_mod = zdb_core.io;

const JwksCache = security.JwksCache;
const JwtValidator = security.JwtValidator;
const JwtValidationConfig = security.JwtValidationConfig;
const JwtError = security.JwtError;
const AuthContext = security.AuthContext;
const KeyMaterial = security.KeyMaterial;
const Clock = io_mod.Clock;

pub const default_ttl_ns: i64 = 5 * 60 * std.time.ns_per_s; // 5 minutes
pub const default_refresh_cooldown_ns: i64 = 10 * std.time.ns_per_s; // 10 seconds anti-DoS cooldown
pub const default_max_jwks_bytes: usize = 256 * 1024; // 256 KiB hard response cap
pub const default_max_header_bytes: usize = 16 * 1024; // 16 KiB HTTP header cap
pub const default_timeout_ms: u32 = 10_000; // 10 seconds
pub const max_verified_token_cache_entries: usize = 4096;

const CachedAuthEntry = struct {
    auth: AuthContext,
    exp_sec: i64,
    nbf_sec: ?i64,
    jwks_gen: u64,
    key_expires_at_ns: ?i64,

    fn deinit(self: CachedAuthEntry, allocator: Allocator) void {
        self.auth.deinit(allocator);
    }
};

fn computeTokenCacheKey(token: []const u8, cfg: JwtValidationConfig) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var len_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_buf, token.len, .little);
    h.update(&len_buf);
    h.update(token);

    if (cfg.expected_issuer) |iss| {
        h.update(&[_]u8{1});
        std.mem.writeInt(u64, &len_buf, iss.len, .little);
        h.update(&len_buf);
        h.update(iss);
    } else {
        h.update(&[_]u8{0});
    }

    if (cfg.expected_audience) |aud| {
        h.update(&[_]u8{1});
        std.mem.writeInt(u64, &len_buf, aud.len, .little);
        h.update(&len_buf);
        h.update(aud);
    } else {
        h.update(&[_]u8{0});
    }

    std.mem.writeInt(u64, &len_buf, cfg.uid_claim.len, .little);
    h.update(&len_buf);
    h.update(cfg.uid_claim);

    std.mem.writeInt(i64, &len_buf, cfg.clock_skew_seconds, .little);
    h.update(&len_buf);
    h.update(&[_]u8{ @intFromBool(cfg.require_exp), @intFromBool(cfg.require_kid) });

    var digest: [32]u8 = undefined;
    h.final(&digest);
    return digest;
}

fn extractNbfSec(auth: AuthContext) ?i64 {
    if (auth.claims != .object) return null;
    return switch (auth.claims.getField("nbf")) {
        .int64 => |i| i,
        .float64 => |f| blk: {
            if (!std.math.isFinite(f)) break :blk std.math.maxInt(i64);
            const fl = @floor(f);
            if (fl <= @as(f64, @floatFromInt(std.math.minInt(i64)))) break :blk std.math.minInt(i64);
            if (fl >= @as(f64, @floatFromInt(std.math.maxInt(i64)))) break :blk std.math.maxInt(i64);
            break :blk @intFromFloat(fl);
        },
        else => null,
    };
}

pub const FetchError = error{
    InvalidUrl,
    UnsupportedScheme,
    InsecureJwksScheme,
    HttpError,
    TlsFailed,
    ResponseTooLarge,
    HeadersTooLarge,
    RequestTimedOut,
    DeadlineUnavailable,
    UnexpectedEof,
    FileReadFailed,
    JwksParseFailed,
    OutOfMemory,
};

pub const JwksFetcherConfig = struct {
    url: []const u8 = "",
    ttl_ns: i64 = default_ttl_ns,
    refresh_cooldown_ns: i64 = default_refresh_cooldown_ns,
    max_bytes: usize = default_max_jwks_bytes,
    timeout_ms: u32 = default_timeout_ms,
};

/// Immutable reference-counted JWKS snapshot swapped atomically on refresh.
/// Readers acquire a reference in O(1) under `JwksFetcher.mutex` with zero key cloning
/// and verify JWT signatures completely lock-free.
pub const JwksSnapshot = struct {
    ref_count: std.atomic.Value(usize) = .init(1),
    jwks: JwksCache,
    generation: u64,
    min_key_exp_ns: ?i64,

    pub fn retain(self: *JwksSnapshot) void {
        const prev = self.ref_count.fetchAdd(1, .monotonic);
        std.debug.assert(prev > 0);
    }

    pub fn release(self: *JwksSnapshot, allocator: Allocator) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            self.jwks.deinit();
            allocator.destroy(self);
        }
    }
};

fn computeMinKeyExp(jwks: *const JwksCache) ?i64 {
    var min_exp: ?i64 = null;
    var it = jwks.keys.valueIterator();
    while (it.next()) |entry| {
        if (entry.expires_at_ns) |exp| {
            min_exp = if (min_exp) |cur| @min(cur, exp) else exp;
        }
    }
    return min_exp;
}

fn copyStaticKeysInto(dst: *JwksCache, static_src: *const JwksCache) Allocator.Error!void {
    var it = static_src.keys.valueIterator();
    while (it.next()) |entry| {
        try dst.putKey(entry.kid, entry.material, entry.expires_at_ns);
    }
    if (static_src.default_kid) |dk| {
        try dst.setDefaultKid(dk);
    }
}

/// Thread-safe JWKS loader & validator with immutable refcounted snapshots,
/// non-blocking TTL refresh, rate-limited refresh on unknown `kid`, and O(1) FIFO token cache eviction.
/// Supports local files (`file://...` or filesystem path), `http://`, and `https://` via Zig's `std.http.Client`.
pub const JwksFetcher = struct {
    allocator: Allocator,
    io: std.Io,
    url: []u8,
    ttl_ns: i64,
    refresh_cooldown_ns: i64,
    max_bytes: usize,
    timeout_ms: u32,

    mutex: std.Io.Mutex = .init,
    static_jwks: JwksCache,
    current_snapshot: ?*JwksSnapshot = null,
    jwks_generation: u64 = 1,
    refresh_in_flight: bool = false,
    last_fetch_ns: i64 = 0,
    last_attempt_ns: i64 = 0,
    fetch_count: u64 = 0,

    token_cache_mutex: std.Io.Mutex = .init,
    verified_cache: std.AutoHashMapUnmanaged([32]u8, CachedAuthEntry) = .empty,
    evict_ring: [][32]u8,
    evict_head: usize = 0,
    evict_len: usize = 0,

    pub fn init(allocator: Allocator, io: std.Io, cfg: JwksFetcherConfig) Allocator.Error!JwksFetcher {
        const url_dup = try allocator.dupe(u8, cfg.url);
        errdefer allocator.free(url_dup);
        const evict_ring = try allocator.alloc([32]u8, max_verified_token_cache_entries);
        errdefer allocator.free(evict_ring);
        return .{
            .allocator = allocator,
            .io = io,
            .url = url_dup,
            .ttl_ns = if (cfg.ttl_ns > 0) cfg.ttl_ns else default_ttl_ns,
            .refresh_cooldown_ns = if (cfg.refresh_cooldown_ns > 0) cfg.refresh_cooldown_ns else default_refresh_cooldown_ns,
            .max_bytes = if (cfg.max_bytes > 0) cfg.max_bytes else default_max_jwks_bytes,
            .timeout_ms = if (cfg.timeout_ms > 0) cfg.timeout_ms else default_timeout_ms,
            .static_jwks = JwksCache.init(allocator),
            .evict_ring = evict_ring,
        };
    }

    pub fn deinit(self: *JwksFetcher) void {
        var cit = self.verified_cache.valueIterator();
        while (cit.next()) |e| e.deinit(self.allocator);
        self.verified_cache.deinit(self.allocator);
        self.allocator.free(self.evict_ring);
        if (self.current_snapshot) |snap| snap.release(self.allocator);
        self.static_jwks.deinit();
        self.allocator.free(self.url);
    }

    fn publishSnapshotLocked(self: *JwksFetcher, jwks_owned: JwksCache) Allocator.Error!?*JwksSnapshot {
        var jwks_local = jwks_owned;
        errdefer jwks_local.deinit();
        const min_exp = computeMinKeyExp(&jwks_local);
        const new_gen = self.jwks_generation +% 1;
        const snap = try self.allocator.create(JwksSnapshot);
        snap.* = .{
            .ref_count = .init(1),
            .jwks = jwks_local,
            .generation = new_gen,
            .min_key_exp_ns = min_exp,
        };
        const old = self.current_snapshot;
        self.current_snapshot = snap;
        self.jwks_generation = new_gen;
        return old;
    }

    fn rebuildSnapshotFromStaticLocked(self: *JwksFetcher) Allocator.Error!?*JwksSnapshot {
        var merged = JwksCache.init(self.allocator);
        errdefer merged.deinit();
        if (self.current_snapshot) |cur| {
            var it = cur.jwks.keys.valueIterator();
            while (it.next()) |entry| {
                try merged.putKey(entry.kid, entry.material, entry.expires_at_ns);
            }
            if (cur.jwks.default_kid) |dk| {
                try merged.setDefaultKid(dk);
            }
        }
        try copyStaticKeysInto(&merged, &self.static_jwks);
        return try self.publishSnapshotLocked(merged);
    }

    /// Inserts a static key (e.g. configured HS256 secret) that does not expire with JWKS TTL.
    pub fn putStaticKey(self: *JwksFetcher, kid: []const u8, material: KeyMaterial) Allocator.Error!void {
        self.mutex.lockUncancelable(self.io);
        const old = blk: {
            defer self.mutex.unlock(self.io);
            try self.static_jwks.putKey(kid, material, null);
            break :blk try self.rebuildSnapshotFromStaticLocked();
        };
        if (old) |o| o.release(self.allocator);
    }

    pub fn setDefaultKid(self: *JwksFetcher, kid: []const u8) Allocator.Error!void {
        self.mutex.lockUncancelable(self.io);
        const old = blk: {
            defer self.mutex.unlock(self.io);
            try self.static_jwks.setDefaultKid(kid);
            break :blk try self.rebuildSnapshotFromStaticLocked();
        };
        if (old) |o| o.release(self.allocator);
    }

    pub fn keyCount(self: *JwksFetcher) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.current_snapshot) |s| return s.jwks.keys.count();
        return self.static_jwks.keys.count();
    }

    pub fn fetchCount(self: *JwksFetcher) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.fetch_count;
    }

    pub fn verifiedCacheCount(self: *JwksFetcher) usize {
        self.token_cache_mutex.lockUncancelable(self.io);
        defer self.token_cache_mutex.unlock(self.io);
        return self.verified_cache.count();
    }

    /// Fetches JWKS JSON bytes and parses keys OUTSIDE `self.mutex`, then atomically swaps the immutable snapshot.
    pub fn loadFromUrl(self: *JwksFetcher, url: []const u8, now_ns: i64, ttl_ns: ?i64) FetchError!usize {
        const raw = try fetchJwksBytes(self.allocator, self.io, url, self.max_bytes, self.timeout_ms);
        defer self.allocator.free(raw);

        var parsed = JwksCache.init(self.allocator);
        errdefer parsed.deinit();
        const loaded = parsed.loadFromJwksJson(raw, now_ns, ttl_ns) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.JwksParseFailed,
        };

        self.mutex.lockUncancelable(self.io);
        const old = blk: {
            defer self.mutex.unlock(self.io);
            // Preserve previously loaded non-overwritten keys + static keys
            if (self.current_snapshot) |cur| {
                var it = cur.jwks.keys.valueIterator();
                while (it.next()) |entry| {
                    if (!parsed.keys.contains(entry.kid)) {
                        try parsed.putKey(entry.kid, entry.material, entry.expires_at_ns);
                    }
                }
            }
            try copyStaticKeysInto(&parsed, &self.static_jwks);
            break :blk try self.publishSnapshotLocked(parsed);
        };
        if (old) |o| o.release(self.allocator);
        return loaded;
    }

    /// Forces an immediate fetch from `self.url` and atomically swaps in a fresh immutable `JwksSnapshot`.
    pub fn refreshNow(self: *JwksFetcher, now_ns: i64) FetchError!usize {
        if (self.url.len == 0) return 0;

        self.mutex.lockUncancelable(self.io);
        self.last_attempt_ns = now_ns;
        self.mutex.unlock(self.io);

        const raw = try fetchJwksBytes(self.allocator, self.io, self.url, self.max_bytes, self.timeout_ms);
        defer self.allocator.free(raw);

        var parsed = JwksCache.init(self.allocator);
        errdefer parsed.deinit();
        const loaded = parsed.loadFromJwksJson(raw, now_ns, self.ttl_ns) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.JwksParseFailed,
        };

        self.mutex.lockUncancelable(self.io);
        const old = blk: {
            defer self.mutex.unlock(self.io);
            try copyStaticKeysInto(&parsed, &self.static_jwks);
            const prev = try self.publishSnapshotLocked(parsed);
            self.last_fetch_ns = now_ns;
            self.fetch_count += 1;
            break :blk prev;
        };
        if (old) |o| o.release(self.allocator);
        return loaded;
    }

    /// Refreshes if TTL has elapsed (or `force_on_miss`) and the anti-DoS cooldown allows it.
    /// Uses `refresh_in_flight` so at most one thread fetches while concurrent readers keep verifying
    /// against the existing immutable `JwksSnapshot` without blocking on a 10s HTTP timeout!
    fn maybeRefresh(self: *JwksFetcher, now_ns: i64, force_on_miss: bool) bool {
        if (self.url.len == 0) return false;

        self.mutex.lockUncancelable(self.io);
        const ttl_expired = self.last_fetch_ns == 0 or (now_ns - self.last_fetch_ns) >= self.ttl_ns;
        const should_try = force_on_miss or ttl_expired;
        const cooldown_ok = self.last_attempt_ns == 0 or (now_ns - self.last_attempt_ns) >= self.refresh_cooldown_ns;
        if (!should_try or !cooldown_ok or self.refresh_in_flight) {
            self.mutex.unlock(self.io);
            return false;
        }
        // Reserve single-flight & cooldown window BEFORE releasing mutex so concurrent readers do not block.
        self.refresh_in_flight = true;
        self.last_attempt_ns = now_ns;
        self.mutex.unlock(self.io);

        var in_flight_cleared = false;
        defer if (!in_flight_cleared) {
            self.mutex.lockUncancelable(self.io);
            self.refresh_in_flight = false;
            self.mutex.unlock(self.io);
        };

        const raw = fetchJwksBytes(self.allocator, self.io, self.url, self.max_bytes, self.timeout_ms) catch return false;
        defer self.allocator.free(raw);

        var parsed = JwksCache.init(self.allocator);
        var parsed_owned = true;
        defer if (parsed_owned) parsed.deinit();
        _ = parsed.loadFromJwksJson(raw, now_ns, self.ttl_ns) catch return false;

        self.mutex.lockUncancelable(self.io);
        copyStaticKeysInto(&parsed, &self.static_jwks) catch {
            self.refresh_in_flight = false;
            in_flight_cleared = true;
            self.mutex.unlock(self.io);
            return false;
        };
        parsed_owned = false;
        const old = self.publishSnapshotLocked(parsed) catch {
            self.refresh_in_flight = false;
            in_flight_cleared = true;
            self.mutex.unlock(self.io);
            return false;
        };
        self.last_fetch_ns = now_ns;
        self.fetch_count += 1;
        self.refresh_in_flight = false;
        in_flight_cleared = true;
        self.mutex.unlock(self.io);

        if (old) |o| o.release(self.allocator);
        return true;
    }

    /// Acquires a reference to the current immutable `JwksSnapshot` in O(1) with ZERO heap cloning.
    pub fn acquireSnapshot(self: *JwksFetcher) ?*JwksSnapshot {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.current_snapshot) |snap| {
            snap.retain();
            return snap;
        }
        return null;
    }

    fn currentGeneration(self: *JwksFetcher) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.jwks_generation;
    }

    fn lookupVerifiedCache(
        self: *JwksFetcher,
        cache_key: [32]u8,
        now_ns: i64,
        cur_gen: u64,
        security_version: u64,
    ) Allocator.Error!?AuthContext {
        const now_sec: i64 = @divFloor(now_ns, std.time.ns_per_s);
        self.token_cache_mutex.lockUncancelable(self.io);
        defer self.token_cache_mutex.unlock(self.io);

        if (self.verified_cache.get(cache_key)) |entry| {
            const key_expired = if (entry.key_expires_at_ns) |ke| now_ns >= ke else false;
            const nbf_ok = if (entry.nbf_sec) |nbf| now_sec >= nbf else true;
            if (entry.jwks_gen == cur_gen and !key_expired and now_sec < entry.exp_sec and nbf_ok) {
                var cloned = try entry.auth.clone(self.allocator);
                cloned.security_version = security_version;
                return cloned;
            }
            if (self.verified_cache.fetchRemove(cache_key)) |removed| {
                removed.value.deinit(self.allocator);
            }
        }
        return null;
    }

    /// Stores a verified token entry in strictly O(1) time using a bounded FIFO eviction ring.
    fn storeVerifiedCache(
        self: *JwksFetcher,
        cache_key: [32]u8,
        auth: AuthContext,
        now_ns: i64,
        jwks_gen: u64,
        key_expires_at_ns: ?i64,
    ) void {
        const exp_sec = auth.effectiveExpSec() orelse return;
        const now_sec: i64 = @divFloor(now_ns, std.time.ns_per_s);
        if (now_sec >= exp_sec) return;

        const cloned = auth.clone(self.allocator) catch return;
        const nbf_sec = extractNbfSec(cloned);
        const new_entry = CachedAuthEntry{
            .auth = cloned,
            .exp_sec = exp_sec,
            .nbf_sec = nbf_sec,
            .jwks_gen = jwks_gen,
            .key_expires_at_ns = key_expires_at_ns,
        };

        self.token_cache_mutex.lockUncancelable(self.io);
        defer self.token_cache_mutex.unlock(self.io);

        if (self.verified_cache.getPtr(cache_key)) |existing| {
            existing.deinit(self.allocator);
            existing.* = new_entry;
            return;
        }

        if (self.evict_len == self.evict_ring.len) {
            const oldest_key = self.evict_ring[self.evict_head];
            if (self.verified_cache.fetchRemove(oldest_key)) |rem| {
                rem.value.deinit(self.allocator);
            }
            self.verified_cache.put(self.allocator, cache_key, new_entry) catch {
                new_entry.deinit(self.allocator);
                self.evict_head = (self.evict_head + 1) % self.evict_ring.len;
                self.evict_len -= 1;
                return;
            };
            self.evict_ring[self.evict_head] = cache_key;
            self.evict_head = (self.evict_head + 1) % self.evict_ring.len;
        } else {
            self.verified_cache.put(self.allocator, cache_key, new_entry) catch {
                new_entry.deinit(self.allocator);
                return;
            };
            const tail = (self.evict_head + self.evict_len) % self.evict_ring.len;
            self.evict_ring[tail] = cache_key;
            self.evict_len += 1;
        }
    }

    /// Thread-safely validates a JWT against the cached JWKS without holding the JWKS mutex
    /// during HTTP fetch or RSA/ECDSA/Ed25519 signature verification, using O(1) refcounted
    /// immutable snapshots and an O(1) FIFO-evicted verified-token SHA-256 cache.
    pub fn validateToken(
        self: *JwksFetcher,
        validator_cfg: JwtValidationConfig,
        token: []const u8,
        clock: Clock,
        security_version: u64,
    ) JwtError!AuthContext {
        const now_ns = clock.nowNs();
        _ = self.maybeRefresh(now_ns, false);

        const cache_key = computeTokenCacheKey(token, validator_cfg);
        const cur_gen = self.currentGeneration();
        if (try self.lookupVerifiedCache(cache_key, now_ns, cur_gen, security_version)) |cached_auth| {
            return cached_auth;
        }

        const first_res: JwtError!AuthContext = blk: {
            const snap1 = self.acquireSnapshot() orelse break :blk error.UnknownKeyId;
            defer snap1.release(self.allocator);
            const validator = JwtValidator.init(self.allocator, &snap1.jwks, validator_cfg);
            const auth = validator.validate(token, clock, security_version) catch |err| break :blk err;
            self.storeVerifiedCache(cache_key, auth, now_ns, snap1.generation, snap1.min_key_exp_ns);
            break :blk auth;
        };

        if (first_res) |auth| {
            return auth;
        } else |err| {
            if ((err == error.UnknownKeyId or err == error.KeyExpired) and self.url.len > 0) {
                if (self.maybeRefresh(clock.nowNs(), true)) {
                    const snap2 = self.acquireSnapshot() orelse return err;
                    defer snap2.release(self.allocator);
                    const validator = JwtValidator.init(self.allocator, &snap2.jwks, validator_cfg);
                    const auth2 = try validator.validate(token, clock, security_version);
                    self.storeVerifiedCache(cache_key, auth2, clock.nowNs(), snap2.generation, snap2.min_key_exp_ns);
                    return auth2;
                }
            }
            return err;
        }
    }
};

/// Fetches JWKS JSON bytes from `https://`, `http://`, `file://`, or a local file path and loads them into `jwks`.
pub fn loadJwksIntoCache(
    allocator: Allocator,
    io: std.Io,
    jwks: *JwksCache,
    url: []const u8,
    now_ns: i64,
    ttl_ns: ?i64,
) FetchError!usize {
    const raw = try fetchJwksBytes(allocator, io, url, default_max_jwks_bytes, default_timeout_ms);
    defer allocator.free(raw);
    return jwks.loadFromJwksJson(raw, now_ns, ttl_ns) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.JwksParseFailed,
    };
}

/// Fetches raw JWKS JSON bytes with strict size cap and timeout from:
/// - `https://...` (TLS via `std.http.Client`)
/// - `http://...` (via `std.http.Client`)
/// - `file://...` or bare filesystem path
pub fn fetchJwksBytes(
    allocator: Allocator,
    io: std.Io,
    url: []const u8,
    max_bytes: usize,
    timeout_ms: u32,
) FetchError![]u8 {
    if (url.len == 0) return error.InvalidUrl;
    for (url) |c| {
        if (c == '\r' or c == '\n' or c == 0) return error.InvalidUrl;
    }

    if (std.mem.startsWith(u8, url, "https://") or std.mem.startsWith(u8, url, "http://")) {
        return fetchHttpJwks(allocator, io, url, max_bytes, timeout_ms);
    }

    if (std.mem.startsWith(u8, url, "file://")) {
        return fetchFileJwks(allocator, io, url["file://".len..], max_bytes);
    }

    if (std.mem.find(u8, url, "://") != null) {
        return error.UnsupportedScheme;
    }

    return fetchFileJwks(allocator, io, url, max_bytes);
}

fn fetchFileJwks(
    allocator: Allocator,
    io: std.Io,
    file_path: []const u8,
    max_bytes: usize,
) FetchError![]u8 {
    if (file_path.len == 0) return error.InvalidUrl;
    const f = std.Io.Dir.cwd().openFile(io, file_path, .{ .mode = .read_only }) catch return error.FileReadFailed;
    defer f.close(io);

    const sz = f.length(io) catch return error.FileReadFailed;
    if (sz > max_bytes) return error.ResponseTooLarge;

    const len: usize = @intCast(sz);
    const out = try allocator.alloc(u8, len);
    errdefer allocator.free(out);
    if (len > 0) {
        const n = f.readPositionalAll(io, out, 0) catch return error.FileReadFailed;
        if (n != len) return error.UnexpectedEof;
    }
    return out;
}

fn isLoopbackJwksHost(raw_host: []const u8) bool {
    var host = std.mem.trim(u8, raw_host, " \t\r\n");
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        host = host[1 .. host.len - 1];
    }
    if (host.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(host, "localhost")) return true;
    if (std.mem.eql(u8, host, "::1") or std.mem.eql(u8, host, "127.0.0.1")) return true;
    if (std.Io.net.Ip4Address.parse(host, 0)) |ip4| {
        return ip4.bytes[0] == 127;
    } else |_| {}
    return false;
}

fn fetchHttpJwks(
    allocator: Allocator,
    io: std.Io,
    url: []const u8,
    max_bytes: usize,
    timeout_ms: u32,
) FetchError![]u8 {
    const uri = std.Uri.parse(url) catch return error.InvalidUrl;
    const is_https = std.ascii.eqlIgnoreCase(uri.scheme, "https");
    if (!is_https and !std.ascii.eqlIgnoreCase(uri.scheme, "http")) {
        return error.UnsupportedScheme;
    }
    const host_comp = uri.host orelse return error.InvalidUrl;
    var host_buf: [256]u8 = undefined;
    const host_str = host_comp.toRaw(&host_buf) catch return error.InvalidUrl;
    if (host_str.len == 0) return error.InvalidUrl;
    if (!is_https and !isLoopbackJwksHost(host_str)) {
        return error.InsecureJwksScheme;
    }
    if (is_https and std.http.Client.disable_tls) {
        return error.TlsFailed;
    }

    var http_client: std.http.Client = .{
        .allocator = allocator,
        .io = io,
        .read_buffer_size = default_max_header_bytes,
    };
    defer http_client.deinit();

    // Start deadline timer BEFORE connection establishment so connect + TLS + response share one budget.
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const deadline_ns = start_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;

    var req = blk_req: {
        const ConnectEvent = union(enum) {
            conn: std.http.Client.RequestError!std.http.Client.Request,
            timeout: void,
        };
        const ConnectTask = struct {
            fn run(client: *std.http.Client, target_uri: std.Uri) std.http.Client.RequestError!std.http.Client.Request {
                return client.request(.GET, target_uri, .{
                    .keep_alive = false,
                    .redirect_behavior = .not_allowed,
                    .headers = .{
                        .accept_encoding = .omit,
                    },
                });
            }
            fn sleepTimeout(t_io: std.Io, ms: u32) void {
                t_io.sleep(.fromMilliseconds(ms), .awake) catch {};
            }
        };

        var sel_buf: [2]ConnectEvent = undefined;
        var sel = std.Io.Select(ConnectEvent).init(io, &sel_buf);
        defer {
            while (sel.cancel()) |ev| {
                if (ev == .conn) {
                    if (ev.conn) |r| {
                        var tmp_r = r;
                        if (tmp_r.connection) |c| c.closing = true;
                        tmp_r.deinit();
                    } else |_| {}
                }
            }
        }

        // Fail closed if the deadline timer or timed connect task cannot be scheduled:
        // NEVER fall back to an untimed synchronous connect/TLS handshake.
        sel.concurrent(.timeout, ConnectTask.sleepTimeout, .{ io, timeout_ms }) catch {
            return error.DeadlineUnavailable;
        };
        sel.concurrent(.conn, ConnectTask.run, .{ &http_client, uri }) catch {
            return error.DeadlineUnavailable;
        };

        const first = sel.await() catch return error.RequestTimedOut;
        switch (first) {
            .conn => |res| {
                break :blk_req res catch |err| {
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        error.TlsInitializationFailed,
                        error.CertificateBundleLoadFailure,
                        => error.TlsFailed,
                        else => error.HttpError,
                    };
                };
            },
            .timeout => return error.RequestTimedOut,
        }
    };
    defer {
        if (req.connection) |conn| conn.closing = true;
        req.deinit();
    }

    const after_connect_ns = std.Io.Clock.awake.now(io).nanoseconds;
    if (after_connect_ns >= deadline_ns) return error.RequestTimedOut;
    const rem_ms_i96 = @divTrunc(deadline_ns - after_connect_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
    const rem_timeout_ms: u32 = @intCast(@max(@as(i96, 1), @min(rem_ms_i96, @as(i96, timeout_ms))));

    var watchdog: ?SocketDeadlineWatchdog = if (req.connection) |conn| .{
        .io = io,
        .stream = conn.stream_reader.stream,
        .timeout_ms = rem_timeout_ms,
    } else null;
    if (watchdog) |*wd| try wd.start();
    defer if (watchdog) |*wd| wd.stop();

    req.sendBodiless() catch |err| {
        if (isWatchdogTimedOut(&watchdog)) return error.RequestTimedOut;
        return if (err == error.OutOfMemory) error.OutOfMemory else error.HttpError;
    };

    if (req.connection) |conn| {
        if (conn.stream_reader.interface.bufferedLen() == 0) {
            try waitSocketReadable(conn.stream_reader.stream.socket.handle, deadline_ns, io);
        }
    }

    var response = req.receiveHead(&.{}) catch |err| switch (err) {
        error.HttpHeadersOversize => return error.HeadersTooLarge,
        error.OutOfMemory => return error.OutOfMemory,
        error.ReadFailed => return if (isWatchdogTimedOut(&watchdog) or std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns)
            error.RequestTimedOut
        else
            error.UnexpectedEof,
        else => return if (isWatchdogTimedOut(&watchdog)) error.RequestTimedOut else error.HttpError,
    };

    const status: u16 = @backingInt(response.head.status);
    if (status != 200) {
        if (req.connection) |conn| conn.closing = true;
        return error.HttpError;
    }

    const declared_len: ?u64 = response.head.content_length;
    if (declared_len) |clen| {
        if (clen > max_bytes) {
            if (req.connection) |conn| conn.closing = true;
            return error.ResponseTooLarge;
        }
    }

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    if (declared_len) |clen| {
        if (clen > 0) {
            try list.ensureTotalCapacityPrecise(allocator, @intCast(clen));
        }
    }

    var transfer_buf: [4096]u8 = undefined;
    const body_reader = response.reader(&transfer_buf);
    var chunk: [4096]u8 = undefined;
    var total_read: usize = 0;

    while (true) {
        if (std.Io.Clock.awake.now(io).nanoseconds > deadline_ns) {
            if (req.connection) |conn| conn.closing = true;
            return error.RequestTimedOut;
        }
        const remaining_plus_one: usize = (max_bytes - total_read) +| 1;
        const want: usize = @min(chunk.len, remaining_plus_one);
        const n = body_reader.readSliceShort(chunk[0..want]) catch {
            if (req.connection) |conn| conn.closing = true;
            return if (isWatchdogTimedOut(&watchdog) or std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns)
                error.RequestTimedOut
            else
                error.UnexpectedEof;
        };
        if (n == 0) break;
        if (total_read + n > max_bytes) {
            if (req.connection) |conn| conn.closing = true;
            return error.ResponseTooLarge;
        }
        try list.appendSlice(allocator, chunk[0..n]);
        total_read += n;
        if (n < want) break;
    }

    if (declared_len) |expected| {
        if (total_read != expected) {
            if (req.connection) |conn| conn.closing = true;
            return if (isWatchdogTimedOut(&watchdog)) error.RequestTimedOut else error.UnexpectedEof;
        }
    }

    return list.toOwnedSlice(allocator);
}

const SocketDeadlineWatchdog = net_util.SocketDeadlineWatchdog;
const isWatchdogTimedOut = net_util.isWatchdogTimedOut;
const waitSocketReadable = net_util.waitSocketReadable;

// --- Unit Tests ---

test "JwksFetcher loads file:// JWKS, enforces size cap, and rate-limits unknown-kid refresh" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const jwks_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/jwks.json", .{&tmp.sub_path});
    defer testing.allocator.free(jwks_path);
    const file_url = try std.fmt.allocPrint(testing.allocator, "file://{s}", .{jwks_path});
    defer testing.allocator.free(file_url);

    // Key 1: Ed25519 keypair
    const kp1 = std.crypto.sign.Ed25519.KeyPair.generate(testing.io);
    const kp2 = std.crypto.sign.Ed25519.KeyPair.generate(testing.io);

    var x1_b64: [64]u8 = undefined;
    const x1_enc = std.base64.url_safe_no_pad.Encoder.encode(&x1_b64, &kp1.public_key.bytes);
    var x2_b64: [64]u8 = undefined;
    const x2_enc = std.base64.url_safe_no_pad.Encoder.encode(&x2_b64, &kp2.public_key.bytes);

    const jwks_v1 = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"kid\":\"k1\",\"x\":\"{s}\"}}]}}",
        .{x1_enc},
    );
    defer testing.allocator.free(jwks_v1);

    {
        const f = try std.Io.Dir.cwd().createFile(testing.io, jwks_path, .{ .truncate = true });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, jwks_v1, 0);
    }

    var sim_clock = io_mod.SimClock.init(1_735_300_000 * std.time.ns_per_s);
    var fetcher = try JwksFetcher.init(testing.allocator, testing.io, .{
        .url = file_url,
        .ttl_ns = 300 * std.time.ns_per_s,
        .refresh_cooldown_ns = 10 * std.time.ns_per_s,
        .max_bytes = 256 * 1024,
    });
    defer fetcher.deinit();

    const loaded = try fetcher.refreshNow(sim_clock.clock().nowNs());
    try testing.expectEqual(@as(usize, 1), loaded);
    try testing.expectEqual(@as(u64, 1), fetcher.fetchCount());

    const val_cfg = JwtValidationConfig{
        .expected_issuer = "https://auth.local",
        .expected_audience = "zdb-api",
        .require_exp = true,
        .require_kid = true,
    };

    // Valid token signed with k1
    const claims = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"sub\":\"alice\",\"iss\":\"https://auth.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
        .{1_735_300_000 + 3600},
    );
    defer testing.allocator.free(claims);

    const jwt1 = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"EdDSA","typ":"JWT","kid":"k1"}
    ,
        claims,
        .{ .EdDSA = kp1 },
    );
    defer testing.allocator.free(jwt1);

    const ctx1 = try fetcher.validateToken(val_cfg, jwt1, sim_clock.clock(), 1);
    defer ctx1.deinit(testing.allocator);
    try testing.expectEqualStrings("alice", ctx1.uid);
    try testing.expectEqual(@as(u64, 1), fetcher.fetchCount());

    // Second validation hits verified-token SHA-256 cache and honors caller's security_version
    const ctx1_cached = try fetcher.validateToken(val_cfg, jwt1, sim_clock.clock(), 42);
    defer ctx1_cached.deinit(testing.allocator);
    try testing.expectEqualStrings("alice", ctx1_cached.uid);
    try testing.expectEqual(@as(u64, 42), ctx1_cached.security_version);

    // Rotate JWKS on disk to include k2
    const jwks_v2 = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"kid\":\"k1\",\"x\":\"{s}\"}},{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"kid\":\"k2\",\"x\":\"{s}\"}}]}}",
        .{ x1_enc, x2_enc },
    );
    defer testing.allocator.free(jwks_v2);
    {
        const f = try std.Io.Dir.cwd().createFile(testing.io, jwks_path, .{ .truncate = true });
        defer f.close(testing.io);
        try f.writePositionalAll(testing.io, jwks_v2, 0);
    }

    const jwt2 = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"EdDSA","typ":"JWT","kid":"k2"}
    ,
        claims,
        .{ .EdDSA = kp2 },
    );
    defer testing.allocator.free(jwt2);

    // Within 10s cooldown -> unknown kid must NOT trigger a fetch (anti-DoS rate limit!)
    sim_clock.advanceNs(5 * std.time.ns_per_s);
    try testing.expectError(error.UnknownKeyId, fetcher.validateToken(val_cfg, jwt2, sim_clock.clock(), 1));
    try testing.expectEqual(@as(u64, 1), fetcher.fetchCount());

    // Past 10s cooldown -> unknown kid triggers automatic refresh and succeeds!
    sim_clock.advanceNs(6 * std.time.ns_per_s);
    const ctx2 = try fetcher.validateToken(val_cfg, jwt2, sim_clock.clock(), 1);
    defer ctx2.deinit(testing.allocator);
    try testing.expectEqualStrings("alice", ctx2.uid);
    try testing.expectEqual(@as(u64, 2), fetcher.fetchCount());

    // Unsupported schemes and size cap rejections
    try testing.expectError(error.UnsupportedScheme, fetchJwksBytes(testing.allocator, testing.io, "ftp://example.com/jwks.json", 4096, 1000));
    try testing.expectError(error.ResponseTooLarge, fetchJwksBytes(testing.allocator, testing.io, file_url, 16, 1000));
}

test "JwksFetcher fetches JWKS over HTTP loopback with std.http.Client" {
    const testing = std.testing;

    const kp = std.crypto.sign.Ed25519.KeyPair.generate(testing.io);
    var x_b64: [64]u8 = undefined;
    const x_enc = std.base64.url_safe_no_pad.Encoder.encode(&x_b64, &kp.public_key.bytes);
    const body = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"kid\":\"http-k1\",\"x\":\"{s}\"}}]}}",
        .{x_enc},
    );
    defer testing.allocator.free(body);

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var srv = try addr.listen(testing.io, .{ .reuse_address = true });
    defer srv.deinit(testing.io);
    const port = srv.socket.address.getPort();

    const ServerCtx = struct {
        srv: *std.Io.net.Server,
        io: std.Io,
        body: []const u8,
        fn run(ctx: @This()) void {
            var stream = ctx.srv.accept(ctx.io) catch return;
            defer stream.close(ctx.io);
            var rbuf: [1024]u8 = undefined;
            var iov = [_][]u8{&rbuf};
            _ = stream.read(ctx.io, &iov) catch return;
            var hdr_buf: [256]u8 = undefined;
            const hdr = std.fmt.bufPrint(
                &hdr_buf,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                .{ctx.body.len},
            ) catch return;
            var wbuf: [1024]u8 = undefined;
            var w = stream.writer(ctx.io, &wbuf);
            w.interface.writeAll(hdr) catch return;
            w.interface.writeAll(ctx.body) catch return;
            w.interface.flush() catch {};
        }
    };

    const t = try std.Thread.spawn(.{}, ServerCtx.run, .{ServerCtx{ .srv = &srv, .io = testing.io, .body = body }});
    defer t.join();

    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/.well-known/jwks.json", .{port});
    defer testing.allocator.free(url);

    var fetcher = try JwksFetcher.init(testing.allocator, testing.io, .{ .url = url });
    defer fetcher.deinit();

    const loaded = try fetcher.refreshNow(1_735_300_000 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 1), loaded);
    try testing.expectEqual(@as(usize, 1), fetcher.keyCount());
}

test "JwksFetcher enforces HTTPS for non-loopback, times out stalled HTTP, and fails closed when deadline timer is unavailable" {
    const testing = std.testing;

    // 1. Plaintext http:// to non-loopback hosts must be rejected
    try testing.expectError(
        error.InsecureJwksScheme,
        fetchJwksBytes(testing.allocator, testing.io, "http://auth.example.com/.well-known/jwks.json", 4096, 500),
    );

    // 2. Stalled loopback server must time out within timeout_ms
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var srv = try addr.listen(testing.io, .{ .reuse_address = true });
    defer srv.deinit(testing.io);
    const port = srv.socket.address.getPort();

    var stop_srv = std.atomic.Value(bool).init(false);
    const StallServer = struct {
        srv: *std.Io.net.Server,
        io: std.Io,
        stop: *std.atomic.Value(bool),
        fn run(ctx: @This()) void {
            var stream = ctx.srv.accept(ctx.io) catch return;
            defer stream.close(ctx.io);
            while (!ctx.stop.load(.acquire)) {
                ctx.io.sleep(.fromMilliseconds(10), .awake) catch break;
            }
        }
    };
    const t = try std.Thread.spawn(.{}, StallServer.run, .{StallServer{
        .srv = &srv,
        .io = testing.io,
        .stop = &stop_srv,
    }});
    defer {
        stop_srv.store(true, .release);
        t.join();
    }

    const url = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}/jwks.json", .{port});
    defer testing.allocator.free(url);

    try testing.expectError(
        error.RequestTimedOut,
        fetchJwksBytes(testing.allocator, testing.io, url, 4096, 80),
    );

    // 3. When concurrent timer cannot be scheduled (single-threaded Io), fail closed with DeadlineUnavailable
    var st_io = std.Io.Threaded.init_single_threaded;
    try testing.expectError(
        error.DeadlineUnavailable,
        fetchJwksBytes(testing.allocator, st_io.io(), url, 4096, 80),
    );
}

test "JwksFetcher refcounted snapshot swap, O(1) saturated 4096+ token cache eviction, and concurrent access" {
    const testing = std.testing;

    var fetcher = try JwksFetcher.init(testing.allocator, testing.io, .{
        .url = "",
    });
    defer fetcher.deinit();

    const secret_v1 = "0123456789abcdef0123456789abcdef-v1";
    const secret_v2 = "0123456789abcdef0123456789abcdef-v2";
    try fetcher.putStaticKey("k1", .{ .HS256 = secret_v1 });
    try fetcher.setDefaultKid("k1");

    // 1. Retain snapshot v1 BEFORE swapping in k2; verify v1 stays alive & valid until released
    const snap_v1 = fetcher.acquireSnapshot().?;
    try testing.expectEqual(@as(usize, 2), snap_v1.ref_count.load(.acquire));

    try fetcher.putStaticKey("k2", .{ .HS256 = secret_v2 });
    const snap_v2 = fetcher.acquireSnapshot().?;
    defer snap_v2.release(testing.allocator);
    try testing.expect(snap_v1 != snap_v2);
    try testing.expect(snap_v2.generation > snap_v1.generation);
    // snap_v1 still valid while held by reader even though fetcher moved to snap_v2
    try testing.expectEqual(@as(usize, 1), snap_v1.ref_count.load(.acquire));
    try testing.expect(snap_v1.jwks.keys.contains("k1"));
    try testing.expect(!snap_v1.jwks.keys.contains("k2"));
    snap_v1.release(testing.allocator);

    // 2. O(1) FIFO ring eviction under saturated cache (insert 4200 > 4096 distinct tokens)
    var sim_clock = io_mod.SimClock.init(1_735_300_000 * std.time.ns_per_s);
    const val_cfg = JwtValidationConfig{
        .expected_issuer = "https://auth.local",
        .expected_audience = "zdb-api",
        .require_exp = true,
        .require_kid = true,
    };

    const total_tokens: usize = max_verified_token_cache_entries + 128;
    var first_jwt: ?[]u8 = null;
    defer if (first_jwt) |j| testing.allocator.free(j);
    var last_jwt: ?[]u8 = null;
    defer if (last_jwt) |j| testing.allocator.free(j);

    for (0..total_tokens) |i| {
        const claims = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"sub\":\"user-{d}\",\"iss\":\"https://auth.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
            .{ i, 1_735_300_000 + 3600 },
        );
        defer testing.allocator.free(claims);
        const jwt = try security.signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","typ":"JWT","kid":"k1"}
        ,
            claims,
            .{ .HS256 = secret_v1 },
        );
        defer testing.allocator.free(jwt);

        const ctx = try fetcher.validateToken(val_cfg, jwt, sim_clock.clock(), 1);
        ctx.deinit(testing.allocator);

        if (i == 0) first_jwt = try testing.allocator.dupe(u8, jwt);
        if (i + 1 == total_tokens) last_jwt = try testing.allocator.dupe(u8, jwt);
    }

    try testing.expectEqual(max_verified_token_cache_entries, fetcher.verifiedCacheCount());

    // Oldest entry (i == 0) was FIFO-evicted; newest entry is still cached
    const k_first = computeTokenCacheKey(first_jwt.?, val_cfg);
    const k_last = computeTokenCacheKey(last_jwt.?, val_cfg);
    {
        fetcher.token_cache_mutex.lockUncancelable(testing.io);
        defer fetcher.token_cache_mutex.unlock(testing.io);
        try testing.expect(!fetcher.verified_cache.contains(k_first));
        try testing.expect(fetcher.verified_cache.contains(k_last));
    }

    // 3. Concurrent reader verification across snapshot swaps (zero UAF / zero races)
    const WorkerCtx = struct {
        fetcher: *JwksFetcher,
        cfg: JwtValidationConfig,
        jwt: []const u8,
        clock: Clock,
        allocator: Allocator,
        ok_count: std.atomic.Value(u32) = .init(0),

        fn run(ctx: *@This()) void {
            for (0..64) |_| {
                const a = ctx.fetcher.validateToken(ctx.cfg, ctx.jwt, ctx.clock, 7) catch continue;
                a.deinit(ctx.allocator);
                _ = ctx.ok_count.fetchAdd(1, .monotonic);
            }
        }
    };
    var wctx = WorkerCtx{
        .fetcher = &fetcher,
        .cfg = val_cfg,
        .jwt = last_jwt.?,
        .clock = sim_clock.clock(),
        .allocator = testing.allocator,
    };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, WorkerCtx.run, .{&wctx});
    }
    // Concurrently publish fresh snapshots while 4 reader threads verify tokens
    for (0..16) |k| {
        var kid_buf: [16]u8 = undefined;
        const kid = std.fmt.bufPrint(&kid_buf, "rot-{d}", .{k}) catch unreachable;
        try fetcher.putStaticKey(kid, .{ .HS256 = secret_v2 });
    }
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 4 * 64), wctx.ok_count.load(.acquire));
}
