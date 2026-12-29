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

/// Thread-safe JWKS loader & validator with TTL caching and rate-limited refresh on unknown `kid`.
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
    jwks: JwksCache,
    jwks_generation: u64 = 1,
    last_fetch_ns: i64 = 0,
    last_attempt_ns: i64 = 0,
    fetch_count: u64 = 0,
    token_cache_mutex: std.Io.Mutex = .init,
    verified_cache: std.AutoHashMapUnmanaged([32]u8, CachedAuthEntry) = .empty,

    pub fn init(allocator: Allocator, io: std.Io, cfg: JwksFetcherConfig) Allocator.Error!JwksFetcher {
        const url_dup = try allocator.dupe(u8, cfg.url);
        return .{
            .allocator = allocator,
            .io = io,
            .url = url_dup,
            .ttl_ns = if (cfg.ttl_ns > 0) cfg.ttl_ns else default_ttl_ns,
            .refresh_cooldown_ns = if (cfg.refresh_cooldown_ns > 0) cfg.refresh_cooldown_ns else default_refresh_cooldown_ns,
            .max_bytes = if (cfg.max_bytes > 0) cfg.max_bytes else default_max_jwks_bytes,
            .timeout_ms = if (cfg.timeout_ms > 0) cfg.timeout_ms else default_timeout_ms,
            .jwks = JwksCache.init(allocator),
        };
    }

    pub fn deinit(self: *JwksFetcher) void {
        var cit = self.verified_cache.valueIterator();
        while (cit.next()) |e| e.deinit(self.allocator);
        self.verified_cache.deinit(self.allocator);
        self.jwks.deinit();
        self.allocator.free(self.url);
    }

    /// Inserts a static key (e.g. configured HS256 secret) that does not expire with JWKS TTL.
    pub fn putStaticKey(self: *JwksFetcher, kid: []const u8, material: KeyMaterial) Allocator.Error!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        try self.jwks.putKey(kid, material, null);
        self.jwks_generation +%= 1;
    }

    pub fn setDefaultKid(self: *JwksFetcher, kid: []const u8) Allocator.Error!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        try self.jwks.setDefaultKid(kid);
        self.jwks_generation +%= 1;
    }

    pub fn keyCount(self: *JwksFetcher) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.jwks.keys.count();
    }

    pub fn fetchCount(self: *JwksFetcher) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.fetch_count;
    }

    /// Fetches JWKS JSON bytes from `url` OUTSIDE `self.mutex`, then loads parsed keys under lock.
    pub fn loadFromUrl(self: *JwksFetcher, url: []const u8, now_ns: i64, ttl_ns: ?i64) FetchError!usize {
        const raw = try fetchJwksBytes(self.allocator, self.io, url, self.max_bytes, self.timeout_ms);
        defer self.allocator.free(raw);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const loaded = self.jwks.loadFromJwksJson(raw, now_ns, ttl_ns) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.JwksParseFailed,
        };
        self.jwks_generation +%= 1;
        return loaded;
    }

    /// Forces an immediate fetch from `self.url` and loads keys into the cache.
    pub fn refreshNow(self: *JwksFetcher, now_ns: i64) FetchError!usize {
        if (self.url.len == 0) return 0;

        self.mutex.lockUncancelable(self.io);
        self.last_attempt_ns = now_ns;
        self.mutex.unlock(self.io);

        const raw = try fetchJwksBytes(self.allocator, self.io, self.url, self.max_bytes, self.timeout_ms);
        defer self.allocator.free(raw);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const loaded = self.jwks.loadFromJwksJson(raw, now_ns, self.ttl_ns) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.JwksParseFailed,
        };
        self.last_fetch_ns = now_ns;
        self.fetch_count += 1;
        self.jwks_generation +%= 1;
        return loaded;
    }

    /// Refreshes if TTL has elapsed and the anti-DoS cooldown allows it.
    fn maybeRefresh(self: *JwksFetcher, now_ns: i64, force_on_miss: bool) bool {
        if (self.url.len == 0) return false;

        self.mutex.lockUncancelable(self.io);
        const ttl_expired = self.last_fetch_ns == 0 or (now_ns - self.last_fetch_ns) >= self.ttl_ns;
        const should_try = force_on_miss or ttl_expired;
        const cooldown_ok = self.last_attempt_ns == 0 or (now_ns - self.last_attempt_ns) >= self.refresh_cooldown_ns;
        if (!should_try or !cooldown_ok) {
            self.mutex.unlock(self.io);
            return false;
        }
        // Reserve the cooldown window BEFORE releasing mutex so concurrent misses coalesce to 1 fetch.
        self.last_attempt_ns = now_ns;
        self.mutex.unlock(self.io);

        const raw = fetchJwksBytes(self.allocator, self.io, self.url, self.max_bytes, self.timeout_ms) catch return false;
        defer self.allocator.free(raw);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        _ = self.jwks.loadFromJwksJson(raw, now_ns, self.ttl_ns) catch return false;
        self.last_fetch_ns = now_ns;
        self.fetch_count += 1;
        self.jwks_generation +%= 1;
        return true;
    }

    const JwksSnapshot = struct {
        cache: JwksCache,
        generation: u64,
        min_key_exp_ns: ?i64,

        fn deinit(self: *JwksSnapshot) void {
            self.cache.deinit();
        }
    };

    fn snapshotJwks(self: *JwksFetcher) Allocator.Error!JwksSnapshot {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var snap = JwksCache.init(self.allocator);
        errdefer snap.deinit();
        var min_exp: ?i64 = null;
        var it = self.jwks.keys.valueIterator();
        while (it.next()) |entry| {
            try snap.putKey(entry.kid, entry.material, entry.expires_at_ns);
            if (entry.expires_at_ns) |exp| {
                min_exp = if (min_exp) |cur| @min(cur, exp) else exp;
            }
        }
        if (self.jwks.default_kid) |dk| {
            try snap.setDefaultKid(dk);
        }
        return .{
            .cache = snap,
            .generation = self.jwks_generation,
            .min_key_exp_ns = min_exp,
        };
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

        self.token_cache_mutex.lockUncancelable(self.io);
        defer self.token_cache_mutex.unlock(self.io);

        if (self.verified_cache.fetchRemove(cache_key)) |old| {
            old.value.deinit(self.allocator);
        }

        // Evict expired or stale-generation entries before hitting the hard entry cap.
        if (self.verified_cache.count() >= max_verified_token_cache_entries) {
            var to_evict: [64][32]u8 = undefined;
            var evict_n: usize = 0;
            var it = self.verified_cache.iterator();
            while (it.next()) |kv| {
                const e = kv.value_ptr.*;
                const ke_exp = if (e.key_expires_at_ns) |ke| now_ns >= ke else false;
                if (e.jwks_gen != jwks_gen or ke_exp or now_sec >= e.exp_sec) {
                    to_evict[evict_n] = kv.key_ptr.*;
                    evict_n += 1;
                    if (evict_n == to_evict.len) break;
                }
            }
            for (to_evict[0..evict_n]) |k| {
                if (self.verified_cache.fetchRemove(k)) |rem| rem.value.deinit(self.allocator);
            }
            // If still at cap, evict one arbitrary entry so memory stays strictly bounded.
            if (self.verified_cache.count() >= max_verified_token_cache_entries) {
                var it2 = self.verified_cache.iterator();
                if (it2.next()) |first_kv| {
                    const k = first_kv.key_ptr.*;
                    if (self.verified_cache.fetchRemove(k)) |rem| rem.value.deinit(self.allocator);
                }
            }
        }

        self.verified_cache.put(self.allocator, cache_key, .{
            .auth = cloned,
            .exp_sec = exp_sec,
            .nbf_sec = nbf_sec,
            .jwks_gen = jwks_gen,
            .key_expires_at_ns = key_expires_at_ns,
        }) catch {
            cloned.deinit(self.allocator);
        };
    }

    /// Thread-safely validates a JWT against the cached JWKS without holding the JWKS mutex
    /// during HTTP fetch or RSA/ECDSA/Ed25519 signature verification, using a bounded
    /// verified-token SHA-256 cache evicted at `exp`.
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

        var snap1 = try self.snapshotJwks();
        const first_res: JwtError!AuthContext = blk: {
            defer snap1.deinit();
            const validator = JwtValidator.init(self.allocator, &snap1.cache, validator_cfg);
            break :blk validator.validate(token, clock, security_version);
        };

        if (first_res) |auth| {
            self.storeVerifiedCache(cache_key, auth, now_ns, snap1.generation, snap1.min_key_exp_ns);
            return auth;
        } else |err| {
            if ((err == error.UnknownKeyId or err == error.KeyExpired) and self.url.len > 0) {
                if (self.maybeRefresh(clock.nowNs(), true)) {
                    var snap2 = try self.snapshotJwks();
                    defer snap2.deinit();
                    const validator = JwtValidator.init(self.allocator, &snap2.cache, validator_cfg);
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
