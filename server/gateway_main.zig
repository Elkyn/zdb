const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const config_mod = @import("config.zig");
const metrics_mod = @import("metrics.zig");
const http_ws = @import("http_ws.zig");
const http_codec = @import("http_codec.zig");
const json_codec = @import("json_codec.zig");
const net_util = @import("net_util.zig");
const core_rpc = @import("core_rpc.zig");
const cluster_crypto = @import("cluster_crypto.zig");
const jwks_fetcher_mod = @import("jwks_fetcher.zig");
const logger = @import("logger.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const security = zdb_core.security;

const wire = codec.wire_codec;
const AuthContext = security.AuthContext;
const JwksCache = security.JwksCache;
const JwtValidationConfig = security.JwtValidationConfig;
const JwksFetcher = jwks_fetcher_mod.JwksFetcher;
const ServerConfig = config_mod.ServerConfig;
const MetricsRegistry = metrics_mod.MetricsRegistry;
const CoreRpcClient = core_rpc.CoreRpcClient;

const max_http_header_bytes: usize = 32 * 1024;
const max_http_body_bytes: usize = 4 * 1024 * 1024;
const max_ws_frame_bytes: usize = 8 * 1024 * 1024;
const max_pre_auth_ws_frame_bytes: usize = 64 * 1024;
const http_read_timeout_ms: u32 = 15_000;
const http_keep_alive_timeout_ms: u32 = 5_000;
const http_max_keep_alive_requests: usize = 256;
const ws_write_timeout_ms: i64 = 5_000;

pub const GatewayQuotaConfig = struct {
    max_ws_connections: usize = 10_000,
    max_unauth_ws_connections: usize = 64,
    max_ws_per_source: usize = 128,
    ws_auth_deadline_ms: u32 = 5_000,
    max_subs_per_conn: usize = 256,
    max_pending_bytes_per_conn: usize = 1024 * 1024,
};

pub const CoreSubKey = struct {
    endpoint_hash: u64,
    sub_id: u64,
};

pub fn hashCoreEndpoint(endpoint: []const u8) u64 {
    return std.hash.Wyhash.hash(0x5A44425F53554201, endpoint);
}

pub const GwSubEntry = struct {
    endpoint: []u8,
    endpoint_hash: u64,
    core_sub_id: u64,
    gw_sub_id: u64,
};

pub const SubRoute = struct {
    conn: *GwWsConn,
    gw_sub_id: u64,
    auth_generation: u64 = 0,
};

pub const GwWsConn = struct {
    id: u64,
    stream: std.Io.net.Stream,
    io: std.Io,
    write_mutex: std.Io.Mutex = .init,
    sub_mutex: std.Io.Mutex = .init,
    sub_ids: std.ArrayList(GwSubEntry) = .empty,
    auth: ?AuthContext = null,
    raw_jwt: ?[]u8 = null,
    auth_exp_sec: ?i64 = null,
    has_auth_exp: std.atomic.Value(bool) = .init(false),
    auth_exp_sec_atomic: std.atomic.Value(i64) = .init(0),
    auth_generation: std.atomic.Value(u64) = .init(0),

    outbound_mutex: std.Io.Mutex = .init,
    outbound_cond: std.Io.Condition = .init,
    outbound_queue: std.ArrayList([]u8) = .empty,
    outbound_head: usize = 0,
    queued_bytes: usize = 0,
    inflight_bytes: usize = 0,
    resync_sent: bool = false,

    ref_count: std.atomic.Value(usize) = .init(1),
    closed: std.atomic.Value(bool) = .init(false),

    fn outboundLen(self: *const GwWsConn) usize {
        return self.outbound_queue.items.len - self.outbound_head;
    }

    fn popOutboundLocked(self: *GwWsConn) []u8 {
        const msg = self.outbound_queue.items[self.outbound_head];
        self.outbound_head += 1;
        if (self.outbound_head >= self.outbound_queue.items.len) {
            self.outbound_queue.clearRetainingCapacity();
            self.outbound_head = 0;
        } else if (self.outbound_head >= 64 and self.outbound_head * 2 >= self.outbound_queue.items.len) {
            const rem = self.outbound_queue.items.len - self.outbound_head;
            std.mem.copyForwards([]u8, self.outbound_queue.items[0..rem], self.outbound_queue.items[self.outbound_head..]);
            self.outbound_queue.items.len = rem;
            self.outbound_head = 0;
        }
        return msg;
    }

    fn clearOutboundLocked(self: *GwWsConn, allocator: Allocator) usize {
        var dropped_bytes: usize = 0;
        for (self.outbound_queue.items[self.outbound_head..]) |item| {
            dropped_bytes += item.len;
            allocator.free(item);
        }
        self.outbound_queue.clearRetainingCapacity();
        self.outbound_head = 0;
        self.queued_bytes = 0;
        return dropped_bytes;
    }

    fn clearAuth(self: *GwWsConn, allocator: Allocator) void {
        if (self.auth) |old| old.deinit(allocator);
        if (self.raw_jwt) |j| {
            if (j.len > 0) std.crypto.secureZero(u8, j);
            allocator.free(j);
        }
        self.auth = null;
        self.raw_jwt = null;
        self.setAuthExp(null);
    }

    fn isAuthExpired(self: *const GwWsConn, now_sec: i64) bool {
        if (!self.has_auth_exp.load(.acquire)) return false;
        return now_sec >= self.auth_exp_sec_atomic.load(.acquire);
    }

    fn setAuthExp(self: *GwWsConn, exp_opt: ?i64) void {
        self.auth_exp_sec = exp_opt;
        if (exp_opt) |exp| {
            self.auth_exp_sec_atomic.store(exp, .release);
            self.has_auth_exp.store(true, .release);
        } else {
            self.has_auth_exp.store(false, .release);
            self.auth_exp_sec_atomic.store(0, .release);
        }
    }

    fn tryRetain(self: *GwWsConn) bool {
        while (true) {
            if (self.closed.load(.acquire)) return false;
            const cur = self.ref_count.load(.acquire);
            if (cur == 0) return false;
            if (self.ref_count.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire) == null) return true;
        }
    }

    fn release(self: *GwWsConn, allocator: Allocator) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            self.stream.close(self.io);
            self.deinit(allocator);
            allocator.destroy(self);
        }
    }

    fn deinit(self: *GwWsConn, allocator: Allocator) void {
        for (self.outbound_queue.items[self.outbound_head..]) |item| allocator.free(item);
        self.outbound_queue.deinit(allocator);
        self.outbound_head = 0;
        for (self.sub_ids.items) |s| allocator.free(s.endpoint);
        self.sub_ids.deinit(allocator);
        self.clearAuth(allocator);
    }

    fn subCount(self: *GwWsConn) usize {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        return self.sub_ids.items.len;
    }

    fn addSubId(self: *GwWsConn, allocator: Allocator, endpoint: []const u8, core_sub_id: u64, gw_sub_id: u64) Allocator.Error!void {
        const ep_dup = try allocator.dupe(u8, endpoint);
        errdefer allocator.free(ep_dup);
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        try self.sub_ids.append(allocator, .{
            .endpoint = ep_dup,
            .endpoint_hash = hashCoreEndpoint(endpoint),
            .core_sub_id = core_sub_id,
            .gw_sub_id = gw_sub_id,
        });
    }

    fn popSubByGwId(self: *GwWsConn, gw_sub_id: u64) ?GwSubEntry {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        for (self.sub_ids.items, 0..) |s, idx| {
            if (s.gw_sub_id == gw_sub_id) {
                return self.sub_ids.swapRemove(idx);
            }
        }
        return null;
    }

    fn sendWsBinaryBounded(self: *GwWsConn, payload: []const u8, clock: io_mod.Clock, deadline_ns: i64) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        try http_codec.writeWsFrameBounded(self.stream, 0x2, payload, clock, deadline_ns);
    }

    fn sendWsPongBounded(self: *GwWsConn, payload: []const u8, clock: io_mod.Clock, deadline_ns: i64) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        try http_codec.writeWsFrameBounded(self.stream, 0xA, payload, clock, deadline_ns);
    }

    fn sendWsCloseBounded(self: *GwWsConn, clock: io_mod.Clock, deadline_ns: i64) void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        http_codec.writeWsFrameBounded(self.stream, 0x8, &.{}, clock, deadline_ns) catch {};
    }
};

const WorkerSlot = struct {
    thread: std.Thread,
    done: std.atomic.Value(bool) = .init(false),
};

/// Stateless HTTP/WebSocket edge Gateway (`--mode=gateway`).
/// Validates JWTs locally, enforces connection/subscription/pending-byte quotas,
/// forwards operations over TCP to `--core-endpoints`, and streams pushed deltas to WS clients.
pub const GatewayServer = struct {
    allocator: Allocator,
    io: std.Io,
    config: ServerConfig,
    quotas: GatewayQuotaConfig,
    clock: io_mod.RealClock,

    jwks_fetcher: JwksFetcher,
    jwt_validation_cfg: JwtValidationConfig,
    metrics: MetricsRegistry = .{},

    clients_mutex: std.Io.Mutex = .init,
    core_clients: std.ArrayList(*CoreRpcClient) = .empty,
    rpc_pool: std.ArrayList(*CoreRpcClient) = .empty,
    endpoint_retry_after_ns: std.AutoHashMapUnmanaged(usize, i64) = .empty,
    preferred_leader_ep: ?[]u8 = null,
    route_leaders: std.AutoHashMapUnmanaged(u64, []u8) = .empty,
    rr_counter: std.atomic.Value(usize) = .init(0),

    net_server: std.Io.net.Server,
    bound_port: u16,
    stop_requested: std.atomic.Value(bool) = .init(false),

    conns_mutex: std.Io.Mutex = .init,
    ws_conns: std.ArrayList(*GwWsConn) = .empty,
    ws_per_source: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    unauth_ws_count: std.atomic.Value(usize) = .init(0),
    sub_to_conn: std.AutoHashMapUnmanaged(CoreSubKey, SubRoute) = .empty,
    next_conn_id: std.atomic.Value(u64) = .init(1),
    next_gw_sub_id: std.atomic.Value(u64) = .init(1),

    threads_mutex: std.Io.Mutex = .init,
    conn_threads: std.ArrayList(*WorkerSlot) = .empty,

    pub fn create(
        allocator: Allocator,
        io: std.Io,
        cfg: ServerConfig,
        quotas: GatewayQuotaConfig,
    ) !*GatewayServer {
        cfg.validate() catch |err| {
            switch (err) {
                error.UnsafeDevBind => logger.err(io, "security", "refusing to start gateway with allow_anonymous_dev on non-loopback address without --unsafe-dev-bind", &.{
                    logger.Field.str("listen", cfg.listen),
                }),
                error.UnsafeGatewayHs256 => logger.err(io, "security", "refusing to start stateless gateway with symmetric HS256 JWT secret (compromised gateway could forge Core admin JWTs); use asymmetric --jwks-url (RS256/ES256/EdDSA) or pass --unsafe-gateway-hs256 for dev/testing", &.{}),
                error.MetricsAuthRequiresJwtVerifier => logger.err(io, "security", "refusing to start gateway with metrics_require_auth without a configured JWT verifier (--jwt-hs256-secret or --jwks-url)", &.{}),
                error.WeakJwtSecret => logger.err(io, "security", "refusing to start gateway with HS256 JWT secret shorter than 32 bytes", &.{}),
            }
            return err;
        };
        if (cfg.jwt_hs256_secret.len > 0 and !cfg.unsafe_gateway_hs256) {
            logger.err(io, "security", "refusing to start stateless gateway with symmetric HS256 JWT secret (compromised gateway could forge Core admin JWTs); use asymmetric --jwks-url (RS256/ES256/EdDSA) or pass --unsafe-gateway-hs256 for dev/testing", &.{});
            return error.UnsafeGatewayHs256;
        }

        // Fail closed if any upstream Core endpoint is non-loopback without a >=32B Gateway PSK.
        const endpoints: []const []const u8 = if (cfg.core_endpoints.len > 0)
            cfg.core_endpoints
        else
            &.{cfg.core_rpc_listen};
        for (endpoints) |ep| {
            cluster_crypto.validateClusterSecretForAddress(ep, cfg.effectiveGatewaySecret()) catch |err| {
                logger.err(io, "security", "refusing to connect gateway to non-loopback core endpoint without >=32-byte gateway/cluster secret", &.{
                    logger.Field.str("endpoint", ep),
                });
                return err;
            };
        }

        const self = try allocator.create(GatewayServer);
        errdefer allocator.destroy(self);

        const addr = try net_util.parseListenAddress(cfg.listen);
        var net_server = try addr.listen(io, .{
            .reuse_address = true,
            .kernel_backlog = 128,
        });
        errdefer net_server.deinit(io);

        var clock = io_mod.RealClock.init(io);
        var jwks_fetcher = try JwksFetcher.init(allocator, io, .{
            .url = cfg.jwks_url,
        });
        errdefer jwks_fetcher.deinit();
        if (cfg.jwt_hs256_secret.len > 0) {
            try jwks_fetcher.putStaticKey("default", .{ .HS256 = cfg.jwt_hs256_secret });
            try jwks_fetcher.setDefaultKid("default");
        }
        if (cfg.jwks_url.len > 0) {
            _ = try jwks_fetcher.refreshNow(clock.clock().nowNs());
        }

        self.* = .{
            .allocator = allocator,
            .io = io,
            .config = cfg,
            .quotas = quotas,
            .clock = clock,
            .jwks_fetcher = jwks_fetcher,
            .jwt_validation_cfg = .{
                .expected_issuer = if (cfg.jwt_issuer.len > 0) cfg.jwt_issuer else null,
                .expected_audience = if (cfg.jwt_audience.len > 0) cfg.jwt_audience else null,
                .clock_skew_seconds = 30,
                .require_exp = true,
                .require_kid = false,
            },
            .net_server = net_server,
            .bound_port = net_server.socket.address.getPort(),
        };

        // Connect to configured Core endpoints
        for (endpoints) |ep| {
            const client = CoreRpcClient.connectSecure(
                allocator,
                io,
                ep,
                cfg.effectiveGatewaySecret(),
                .{ .ptr = self, .onDelta = onCorePushDelta },
                .{ .ptr = self, .onDisconnect = onCoreDisconnect },
            ) catch continue;
            try self.core_clients.append(allocator, client);
        }

        return self;
    }

    fn configuredEndpoints(self: *const GatewayServer) []const []const u8 {
        return if (self.config.core_endpoints.len > 0)
            self.config.core_endpoints
        else
            &.{self.config.core_rpc_listen};
    }

    /// Acquires a live, retained `*CoreRpcClient` (caller MUST call `client.release()`).
    /// Automatically prunes dead sockets and reconnects to configured Core endpoints
    /// (with per-endpoint backoff when at least one healthy peer is already connected).
    pub fn acquireClient(self: *GatewayServer) !*CoreRpcClient {
        return self.acquireClientFiltered(false, &.{});
    }

    fn acquireClientFiltered(
        self: *GatewayServer,
        prefer_leader: bool,
        skip_eps: []const []const u8,
    ) !*CoreRpcClient {
        return self.acquireClientForRoute(prefer_leader, null, skip_eps);
    }

    fn acquireClientForRoute(
        self: *GatewayServer,
        prefer_leader: bool,
        route_hash: ?u64,
        skip_eps: []const []const u8,
    ) !*CoreRpcClient {
        var dead_to_release: std.ArrayList(*CoreRpcClient) = .empty;
        defer {
            for (dead_to_release.items) |dc| dc.release();
            dead_to_release.deinit(self.allocator);
        }

        const now_ns = self.clock.clock().nowNs();
        const reconnect_backoff_ns: i64 = 500 * std.time.ns_per_ms;

        self.clients_mutex.lockUncancelable(self.io);
        // 1. Prune disconnected clients
        var i: usize = 0;
        while (i < self.core_clients.items.len) {
            const c = self.core_clients.items[i];
            if (!c.isAlive()) {
                if (self.preferred_leader_ep) |pref| {
                    if (std.mem.eql(u8, pref, c.endpoint)) {
                        self.allocator.free(pref);
                        self.preferred_leader_ep = null;
                    }
                }
                _ = self.core_clients.swapRemove(i);
                dead_to_release.append(self.allocator, c) catch c.release();
            } else {
                i += 1;
            }
        }

        // 2. Collect missing/dead endpoints under lock, then dial OUTSIDE `clients_mutex`
        //    so TCP connect + AEAD handshake never stall healthy concurrent RPCs!
        const DialTarget = struct { ep_idx: usize, ep: []const u8 };
        const DialResult = struct { ep_idx: usize, ep: []const u8, client: ?*CoreRpcClient };
        var to_dial: std.ArrayList(DialTarget) = .empty;
        defer to_dial.deinit(self.allocator);

        const endpoints = self.configuredEndpoints();
        const has_any_live = self.core_clients.items.len > 0;
        if (self.core_clients.items.len < endpoints.len) {
            for (endpoints, 0..) |ep, ep_idx| {
                var already_live = false;
                for (self.core_clients.items) |c| {
                    if (std.mem.eql(u8, c.endpoint, ep) and c.isAlive()) {
                        already_live = true;
                        break;
                    }
                }
                if (already_live) continue;
                if (has_any_live) {
                    if (self.endpoint_retry_after_ns.get(ep_idx)) |retry_after| {
                        if (now_ns < retry_after) continue;
                    }
                }
                to_dial.append(self.allocator, .{ .ep_idx = ep_idx, .ep = ep }) catch break;
            }
        }

        if (to_dial.items.len > 0) {
            self.clients_mutex.unlock(self.io);

            var dial_results: std.ArrayList(DialResult) = .empty;
            defer dial_results.deinit(self.allocator);
            for (to_dial.items) |dt| {
                const dialed: ?*CoreRpcClient = CoreRpcClient.connectSecure(
                    self.allocator,
                    self.io,
                    dt.ep,
                    self.config.effectiveGatewaySecret(),
                    .{ .ptr = self, .onDelta = onCorePushDelta },
                    .{ .ptr = self, .onDisconnect = onCoreDisconnect },
                ) catch null;
                dial_results.append(self.allocator, .{
                    .ep_idx = dt.ep_idx,
                    .ep = dt.ep,
                    .client = dialed,
                }) catch {
                    if (dialed) |dc| dc.release();
                };
            }

            const post_dial_ns = self.clock.clock().nowNs();
            self.clients_mutex.lockUncancelable(self.io);
            for (dial_results.items) |dr| {
                if (dr.client) |client| {
                    var already_live = false;
                    for (self.core_clients.items) |c| {
                        if (std.mem.eql(u8, c.endpoint, dr.ep) and c.isAlive()) {
                            already_live = true;
                            break;
                        }
                    }
                    if (already_live) {
                        dead_to_release.append(self.allocator, client) catch client.release();
                    } else {
                        _ = self.endpoint_retry_after_ns.remove(dr.ep_idx);
                        self.core_clients.append(self.allocator, client) catch {
                            dead_to_release.append(self.allocator, client) catch client.release();
                        };
                    }
                } else {
                    self.endpoint_retry_after_ns.put(self.allocator, dr.ep_idx, post_dial_ns + reconnect_backoff_ns) catch {};
                }
            }
        }

        if (self.core_clients.items.len == 0) {
            self.clients_mutex.unlock(self.io);
            return error.NoCoreEndpointAvailable;
        }

        // 3. Pick route-specific leader (Multi-Raft) or global preferred leader first when requested
        if (prefer_leader) {
            const pref_opt: ?[]const u8 = if (route_hash) |rh|
                (self.route_leaders.get(rh) orelse self.preferred_leader_ep)
            else
                self.preferred_leader_ep;
            if (pref_opt) |pref| {
                if (!sliceContainsEndpoint(skip_eps, pref)) {
                    for (self.core_clients.items) |c| {
                        if (std.mem.eql(u8, c.endpoint, pref)) {
                            c.retain();
                            self.clients_mutex.unlock(self.io);
                            return c;
                        }
                    }
                }
            }
        }

        // 4. Otherwise pick the next non-skipped live client via round-robin
        const n = self.core_clients.items.len;
        const start = self.rr_counter.fetchAdd(1, .monotonic) % n;
        var chosen_opt: ?*CoreRpcClient = null;
        for (0..n) |off| {
            const c = self.core_clients.items[(start + off) % n];
            if (!sliceContainsEndpoint(skip_eps, c.endpoint)) {
                chosen_opt = c;
                break;
            }
        }
        const chosen = chosen_opt orelse {
            self.clients_mutex.unlock(self.io);
            return error.AllEndpointsTried;
        };
        chosen.retain();
        self.clients_mutex.unlock(self.io);
        return chosen;
    }

    const max_rpc_pool_per_endpoint: usize = 16;

    /// Acquires a pooled data-plane/admin `*CoreRpcClient` for the resolved target endpoint.
    /// Subscriptions continue to use the primary `core_clients` (1 per endpoint with `delta_cb` /
    /// `disconnect_cb`), while concurrent RPCs lazily scale up to `max_rpc_pool_per_endpoint` (16)
    /// parallel TCP+AEAD CoreRPC connections per Core node so `CoreNode` handles concurrent writes
    /// in parallel and feeds `CoreRaftEngine`'s Leader-Follower Proposal Batcher at full speed.
    fn acquireRpcClientForRoute(
        self: *GatewayServer,
        prefer_leader: bool,
        route_hash: ?u64,
        skip_eps: []const []const u8,
    ) !*CoreRpcClient {
        const primary = try self.acquireClientForRoute(prefer_leader, route_hash, skip_eps);
        // Fast path: if the primary connection is completely idle (single-client workload), use it directly
        // without opening any extra sockets.
        if (primary.inFlightCount() == 0) {
            return primary;
        }

        const target_ep = self.allocator.dupe(u8, primary.endpoint) catch return primary;
        defer self.allocator.free(target_ep);

        var dead_to_release: std.ArrayList(*CoreRpcClient) = .empty;
        defer {
            for (dead_to_release.items) |dc| dc.release();
            dead_to_release.deinit(self.allocator);
        }

        var best: *CoreRpcClient = primary;
        var best_inflight: usize = primary.inFlightCount();
        var ep_pool_count: usize = 0;

        self.clients_mutex.lockUncancelable(self.io);
        var pi: usize = 0;
        while (pi < self.rpc_pool.items.len) {
            const c = self.rpc_pool.items[pi];
            if (!c.isAlive()) {
                _ = self.rpc_pool.swapRemove(pi);
                dead_to_release.append(self.allocator, c) catch c.release();
                continue;
            }
            if (std.mem.eql(u8, c.endpoint, target_ep)) {
                ep_pool_count += 1;
                const inf = c.inFlightCount();
                if (inf < best_inflight) {
                    best = c;
                    best_inflight = inf;
                }
            }
            pi += 1;
        }
        if (best != primary) {
            best.retain();
        }
        self.clients_mutex.unlock(self.io);

        if (best_inflight == 0 or ep_pool_count >= max_rpc_pool_per_endpoint) {
            if (best != primary) primary.release();
            return best;
        }

        // All existing sockets to `target_ep` are currently busy and pool is below cap:
        // open a fresh stateless CoreRPC socket OUTSIDE `clients_mutex` (no delta/disconnect callbacks).
        if (best != primary) best.release();
        const fresh = CoreRpcClient.connectSecure(
            self.allocator,
            self.io,
            target_ep,
            self.config.effectiveGatewaySecret(),
            null,
            null,
        ) catch return primary;

        self.clients_mutex.lockUncancelable(self.io);
        var cur_ep_count: usize = 0;
        for (self.rpc_pool.items) |c| {
            if (std.mem.eql(u8, c.endpoint, target_ep) and c.isAlive()) cur_ep_count += 1;
        }
        if (cur_ep_count < max_rpc_pool_per_endpoint) {
            if (self.rpc_pool.append(self.allocator, fresh)) |_| {
                fresh.retain(); // Caller gets a retained handle; pool holds the initial ref
            } else |_| {}
        }
        self.clients_mutex.unlock(self.io);
        primary.release();
        return fresh;
    }

    fn setRouteLeader(self: *GatewayServer, route_hash: ?u64, ep: []const u8) void {
        if (route_hash) |rh| {
            self.clients_mutex.lockUncancelable(self.io);
            defer self.clients_mutex.unlock(self.io);
            if (self.route_leaders.get(rh)) |cur| {
                if (std.mem.eql(u8, cur, ep)) return;
                self.allocator.free(cur);
                _ = self.route_leaders.remove(rh);
            }
            if (self.route_leaders.count() >= 2048) {
                var vit = self.route_leaders.valueIterator();
                while (vit.next()) |v| self.allocator.free(v.*);
                self.route_leaders.clearRetainingCapacity();
            }
            if (self.allocator.dupe(u8, ep)) |dup| {
                self.route_leaders.put(self.allocator, rh, dup) catch self.allocator.free(dup);
            } else |_| {}
            return;
        }
        self.setPreferredLeader(ep);
    }

    fn clearRouteLeaderIf(self: *GatewayServer, route_hash: ?u64, ep: []const u8) void {
        if (route_hash) |rh| {
            self.clients_mutex.lockUncancelable(self.io);
            defer self.clients_mutex.unlock(self.io);
            if (self.route_leaders.get(rh)) |cur| {
                if (std.mem.eql(u8, cur, ep)) {
                    self.allocator.free(cur);
                    _ = self.route_leaders.remove(rh);
                }
            }
            return;
        }
        self.clearPreferredLeaderIf(ep);
    }

    fn setPreferredLeader(self: *GatewayServer, ep: []const u8) void {
        self.clients_mutex.lockUncancelable(self.io);
        defer self.clients_mutex.unlock(self.io);
        if (self.preferred_leader_ep) |cur| {
            if (std.mem.eql(u8, cur, ep)) return;
            self.allocator.free(cur);
            self.preferred_leader_ep = null;
        }
        self.preferred_leader_ep = self.allocator.dupe(u8, ep) catch null;
    }

    fn clearPreferredLeaderIf(self: *GatewayServer, ep: []const u8) void {
        self.clients_mutex.lockUncancelable(self.io);
        defer self.clients_mutex.unlock(self.io);
        if (self.preferred_leader_ep) |cur| {
            if (std.mem.eql(u8, cur, ep)) {
                self.allocator.free(cur);
                self.preferred_leader_ep = null;
            }
        }
    }

    pub fn evictClient(self: *GatewayServer, dead: *CoreRpcClient) void {
        dead.markDisconnected();
        var removed: ?*CoreRpcClient = null;
        self.clients_mutex.lockUncancelable(self.io);
        if (self.preferred_leader_ep) |cur| {
            if (std.mem.eql(u8, cur, dead.endpoint)) {
                self.allocator.free(cur);
                self.preferred_leader_ep = null;
            }
        }
        for (self.core_clients.items, 0..) |c, i| {
            if (c == dead) {
                removed = self.core_clients.swapRemove(i);
                break;
            }
        }
        if (removed == null) {
            for (self.rpc_pool.items, 0..) |c, i| {
                if (c == dead) {
                    removed = self.rpc_pool.swapRemove(i);
                    break;
                }
            }
        }
        self.clients_mutex.unlock(self.io);
        if (removed) |r| r.release();
    }

    pub fn ensureConnected(self: *GatewayServer) !*CoreRpcClient {
        const c = try self.acquireClient();
        // Legacy borrowed API: release the extra retain since caller doesn't release.
        // Prefer `acquireClient()` + `defer client.release()` for concurrent reconnect safety.
        c.release();
        return c;
    }

    fn acquireClientByEndpoint(self: *GatewayServer, endpoint: []const u8) ?*CoreRpcClient {
        self.clients_mutex.lockUncancelable(self.io);
        defer self.clients_mutex.unlock(self.io);
        for (self.core_clients.items) |c| {
            if (std.mem.eql(u8, c.endpoint, endpoint) and c.isAlive()) {
                c.retain();
                return c;
            }
        }
        return null;
    }

    fn onCoreDisconnect(ptr: *anyopaque, endpoint: []const u8) void {
        const self: *GatewayServer = @ptrCast(@alignCast(ptr));
        if (self.stop_requested.load(.acquire)) return;

        const ep_hash = hashCoreEndpoint(endpoint);
        // Collect subscriptions belonging ONLY to the disconnected Core endpoint
        const StaleSub = struct {
            key: CoreSubKey,
            gw_sub_id: u64,
            conn: *GwWsConn,
        };
        var stale: std.ArrayList(StaleSub) = .empty;
        defer {
            for (stale.items) |s| s.conn.release(self.allocator);
            stale.deinit(self.allocator);
        }

        self.conns_mutex.lockUncancelable(self.io);
        var it = self.sub_to_conn.iterator();
        while (it.next()) |entry| {
            if (entry.key_ptr.endpoint_hash != ep_hash) continue;
            const route = entry.value_ptr.*;
            if (route.conn.tryRetain()) {
                stale.append(self.allocator, .{
                    .key = entry.key_ptr.*,
                    .gw_sub_id = route.gw_sub_id,
                    .conn = route.conn,
                }) catch {
                    route.conn.release(self.allocator);
                };
            }
        }
        for (stale.items) |s| {
            _ = self.sub_to_conn.remove(s.key);
        }
        const ws_cnt = self.ws_conns.items.len;
        const rem_subs = self.sub_to_conn.count();
        self.conns_mutex.unlock(self.io);
        self.metrics.setConnectionCounts(self.io, ws_cnt, rem_subs);

        for (stale.items) |s| {
            s.conn.sub_mutex.lockUncancelable(self.io);
            for (s.conn.sub_ids.items, 0..) |sub_entry, idx| {
                if (sub_entry.endpoint_hash == s.key.endpoint_hash and sub_entry.core_sub_id == s.key.sub_id) {
                    const removed = s.conn.sub_ids.swapRemove(idx);
                    self.allocator.free(removed.endpoint);
                    break;
                }
            }
            s.conn.sub_mutex.unlock(self.io);

            // Push SUBSCRIBE_RESYNC (partition_moved) using client-visible `gw_sub_id`
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(self.allocator);
            if (wire.writeU64Le(&out, self.allocator, s.gw_sub_id)) |_| {
                if (wire.writeU16Le(&out, self.allocator, @backingInt(model.ErrorCode.force_resync))) |_| {
                    if (out.append(self.allocator, @backingInt(wire.SubscribeResyncReason.partition_moved))) |_| {
                        if (wire.writeBytes(&out, self.allocator, "core connection reset; resync required")) |_| {
                            if (wire.encodeFrame(self.allocator, .subscribe_resync, 0, 0, out.items)) |resync_frame| {
                                s.conn.outbound_mutex.lockUncancelable(self.io);
                                if (!s.conn.closed.load(.acquire)) {
                                    s.conn.outbound_queue.append(self.allocator, resync_frame) catch {
                                        self.allocator.free(resync_frame);
                                        s.conn.outbound_mutex.unlock(self.io);
                                        continue;
                                    };
                                    s.conn.queued_bytes += resync_frame.len;
                                    s.conn.outbound_cond.signal(self.io);
                                    s.conn.outbound_mutex.unlock(self.io);
                                    self.metrics.addPendingSocketBytes(self.io, @intCast(resync_frame.len));
                                } else {
                                    self.allocator.free(resync_frame);
                                    s.conn.outbound_mutex.unlock(self.io);
                                }
                            } else |_| {}
                        } else |_| {}
                    } else |_| {}
                } else |_| {}
            } else |_| {}
        }
    }

    pub fn requestStop(self: *GatewayServer) void {
        self.stop_requested.store(true, .release);
    }

    fn reapFinishedThreads(self: *GatewayServer) void {
        self.threads_mutex.lockUncancelable(self.io);
        defer self.threads_mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.conn_threads.items.len) {
            const slot = self.conn_threads.items[i];
            if (slot.done.load(.acquire)) {
                slot.thread.join();
                self.allocator.destroy(slot);
                _ = self.conn_threads.swapRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn serve(self: *GatewayServer) void {
        var fds = [_]std.posix.pollfd{.{
            .fd = self.net_server.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};

        while (!self.stop_requested.load(.acquire)) {
            self.reapFinishedThreads();
            const ready = std.posix.poll(&fds, 50) catch break;
            if (ready == 0) continue;
            if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;

            const stream = self.net_server.accept(self.io) catch continue;
            net_util.enableTcpNoDelay(stream.socket.handle);
            const max_threads = @max(self.quotas.max_ws_connections, 256);
            const slot = self.allocator.create(WorkerSlot) catch {
                stream.close(self.io);
                continue;
            };
            slot.* = .{ .thread = undefined };
            self.threads_mutex.lockUncancelable(self.io);
            if (self.conn_threads.items.len >= max_threads) {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            }
            self.conn_threads.ensureUnusedCapacity(self.allocator, 1) catch {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            slot.thread = std.Thread.spawn(.{}, connectionWorkerEntry, .{ self, stream, slot }) catch {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            self.conn_threads.appendAssumeCapacity(slot);
            self.threads_mutex.unlock(self.io);
        }
    }

    pub fn destroy(self: *GatewayServer) void {
        self.requestStop();

        self.threads_mutex.lockUncancelable(self.io);
        const slots = self.conn_threads.toOwnedSlice(self.allocator) catch &.{};
        self.threads_mutex.unlock(self.io);
        for (slots) |slot| {
            slot.thread.join();
            self.allocator.destroy(slot);
        }
        if (slots.len > 0) self.allocator.free(slots);

        self.clients_mutex.lockUncancelable(self.io);
        for (self.core_clients.items) |c| c.release();
        self.core_clients.deinit(self.allocator);
        for (self.rpc_pool.items) |c| c.release();
        self.rpc_pool.deinit(self.allocator);
        self.endpoint_retry_after_ns.deinit(self.allocator);
        if (self.preferred_leader_ep) |pref| self.allocator.free(pref);
        var rlit = self.route_leaders.valueIterator();
        while (rlit.next()) |v| self.allocator.free(v.*);
        self.route_leaders.deinit(self.allocator);
        self.clients_mutex.unlock(self.io);

        self.sub_to_conn.deinit(self.allocator);
        self.ws_per_source.deinit(self.allocator);
        self.ws_conns.deinit(self.allocator);
        self.jwks_fetcher.deinit();
        self.net_server.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn onCorePushDelta(ptr: *anyopaque, endpoint: []const u8, sub_id: u64, frame_bytes: []const u8) void {
        const self: *GatewayServer = @ptrCast(@alignCast(ptr));
        const key = CoreSubKey{
            .endpoint_hash = hashCoreEndpoint(endpoint),
            .sub_id = sub_id,
        };

        self.conns_mutex.lockUncancelable(self.io);
        const route = self.sub_to_conn.get(key) orelse {
            self.conns_mutex.unlock(self.io);
            return;
        };
        const conn = route.conn;
        const gw_sub_id = route.gw_sub_id;
        const expected_gen = route.auth_generation;
        if (!conn.tryRetain()) {
            self.conns_mutex.unlock(self.io);
            return;
        }
        self.conns_mutex.unlock(self.io);
        defer conn.release(self.allocator);

        // Enforce auth-session generation & absolute JWT expiry before enqueueing outbound delta
        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
        if (conn.auth_generation.load(.acquire) != expected_gen or conn.isAuthExpired(now_sec)) {
            return;
        }

        conn.outbound_mutex.lockUncancelable(self.io);
        if (conn.closed.load(.acquire) or conn.auth_generation.load(.acquire) != expected_gen or conn.isAuthExpired(now_sec)) {
            conn.outbound_mutex.unlock(self.io);
            return;
        }

        const cur_pending = conn.queued_bytes + conn.inflight_bytes;
        if (self.quotas.max_pending_bytes_per_conn > 0 and
            cur_pending + frame_bytes.len > self.quotas.max_pending_bytes_per_conn)
        {
            const dropped_bytes = conn.clearOutboundLocked(self.allocator);
            if (dropped_bytes > 0) {
                self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
            }

            if (!conn.resync_sent) {
                const resync_frame = http_ws.encodeResyncFrame(
                    self.allocator,
                    0,
                    gw_sub_id,
                    .force_resync,
                    .backpressure,
                    "gateway max_pending_bytes exceeded",
                ) catch null;
                if (resync_frame) |rf| {
                    if (conn.outbound_queue.append(self.allocator, rf)) |_| {
                        conn.resync_sent = true;
                        conn.queued_bytes += rf.len;
                        conn.outbound_cond.signal(self.io);
                        conn.outbound_mutex.unlock(self.io);
                        self.metrics.addPendingSocketBytes(self.io, @intCast(rf.len));
                        return;
                    } else |_| {
                        self.allocator.free(rf);
                    }
                }
                // Failed to encode/enqueue resync: fail closed so client never silently misses deltas!
                conn.closed.store(true, .release);
                conn.outbound_cond.broadcast(self.io);
                conn.outbound_mutex.unlock(self.io);
                conn.stream.shutdown(self.io, .both) catch {};
                self.metrics.recordRealtimeDeliveryError(self.io);
                std.log.warn("gateway backpressure resync delivery failed conn_id={d} gw_sub_id={d}", .{ conn.id, gw_sub_id });
                return;
            }
            conn.outbound_mutex.unlock(self.io);
            return;
        }

        const copy = self.allocator.dupe(u8, frame_bytes) catch {
            self.failGatewayDeltaDeliveryLocked(conn, gw_sub_id, "gateway_delta_dupe_oom");
            return;
        };
        // Translate Core-local `sub_id` in SUBSCRIBE_DELTA payload header to Gateway-unique `gw_sub_id`
        if (copy.len >= wire.header_size + 8) {
            std.mem.writeInt(u64, copy[wire.header_size..][0..8], gw_sub_id, .little);
        }
        conn.outbound_queue.append(self.allocator, copy) catch {
            self.allocator.free(copy);
            self.failGatewayDeltaDeliveryLocked(conn, gw_sub_id, "gateway_outbound_enqueue_oom");
            return;
        };
        conn.queued_bytes += copy.len;
        conn.outbound_cond.signal(self.io);
        conn.outbound_mutex.unlock(self.io);

        self.metrics.addPendingSocketBytes(self.io, @intCast(copy.len));
    }

    fn failGatewayDeltaDeliveryLocked(self: *GatewayServer, conn: *GwWsConn, gw_sub_id: u64, reason_msg: []const u8) void {
        self.metrics.recordRealtimeDeliveryError(self.io);
        std.log.warn("gateway realtime delivery failure conn_id={d} gw_sub_id={d} reason={s}", .{ conn.id, gw_sub_id, reason_msg });

        const dropped_bytes = conn.clearOutboundLocked(self.allocator);
        if (dropped_bytes > 0) {
            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
        }

        if (!conn.resync_sent) {
            if (http_ws.encodeResyncFrame(
                self.allocator,
                0,
                gw_sub_id,
                .force_resync,
                .backpressure,
                reason_msg,
            )) |rf| {
                if (conn.outbound_queue.append(self.allocator, rf)) |_| {
                    conn.resync_sent = true;
                    conn.queued_bytes += rf.len;
                    conn.outbound_cond.signal(self.io);
                    conn.outbound_mutex.unlock(self.io);
                    self.metrics.addPendingSocketBytes(self.io, @intCast(rf.len));
                    return;
                } else |_| {
                    self.allocator.free(rf);
                }
            } else |_| {}
        }

        conn.closed.store(true, .release);
        conn.outbound_cond.broadcast(self.io);
        conn.outbound_mutex.unlock(self.io);
        conn.stream.shutdown(self.io, .both) catch {};
    }

    fn wsWriterWorker(self: *GatewayServer, conn: *GwWsConn) void {
        defer conn.release(self.allocator);

        while (true) {
            conn.outbound_mutex.lockUncancelable(self.io);
            while (conn.outboundLen() == 0 and
                !conn.closed.load(.acquire) and
                !self.stop_requested.load(.acquire))
            {
                conn.outbound_cond.waitUncancelable(self.io, &conn.outbound_mutex);
            }
            if (conn.closed.load(.acquire) or self.stop_requested.load(.acquire)) {
                const rem_bytes = conn.clearOutboundLocked(self.allocator);
                conn.outbound_mutex.unlock(self.io);
                if (rem_bytes > 0) {
                    self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(rem_bytes)));
                }
                return;
            }

            const msg = conn.popOutboundLocked();
            conn.queued_bytes -= msg.len;
            conn.inflight_bytes += msg.len;
            conn.outbound_mutex.unlock(self.io);

            // Re-check JWT expiry immediately before writing outbound WebSocket delta
            const now_ns = self.clock.clock().nowNs();
            const now_sec: i64 = @divFloor(now_ns, std.time.ns_per_s);
            const expired = conn.isAuthExpired(now_sec);
            const send_ok = if (expired) false else (if (conn.sendWsBinaryBounded(msg, self.clock.clock(), now_ns + ws_write_timeout_ms * std.time.ns_per_ms)) true else |_| false);

            conn.outbound_mutex.lockUncancelable(self.io);
            conn.inflight_bytes -= msg.len;
            conn.outbound_mutex.unlock(self.io);

            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(msg.len)));
            self.allocator.free(msg);

            if (!send_ok) {
                conn.closed.store(true, .release);
                conn.stream.shutdown(self.io, .both) catch {};
                return;
            }
            self.metrics.recordSubscriptionDispatch(self.io, 1, 1);
        }
    }

    fn writeResp(
        self: *const GatewayServer,
        stream: std.Io.net.Stream,
        status_code: u16,
        content_type: []const u8,
        body: []const u8,
        keep_alive: bool,
    ) !void {
        return http_codec.writeHttpResponseBounded(
            stream,
            self.io,
            status_code,
            content_type,
            body,
            keep_alive,
            &self.stop_requested,
            http_codec.default_http_write_timeout_ms,
        );
    }

    fn isLoopbackDevGuardActive(self: *const GatewayServer) bool {
        return config_mod.isLoopbackListenAddr(self.config.listen) and
            (self.config.allow_anonymous_dev or self.config.dev_mode);
    }

    fn checkAdminCsrf(self: *const GatewayServer, req: ParsedHttpHead, body: []const u8) ?[]const u8 {
        if (req.origin) |origin| {
            if (!http_codec.isOriginAllowed(origin, req.host, self.config.listen, self.bound_port, self.config.allowed_origins)) {
                return "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin admin request rejected\"}";
            }
        }
        if (req.content_type) |ct| {
            const media = std.mem.trim(u8, if (std.mem.findScalar(u8, ct, ';')) |semi| ct[0..semi] else ct, " \t");
            if (!std.ascii.eqlIgnoreCase(media, "application/json")) {
                return "{\"error\":\"csrf_rejected\",\"message\":\"mutating /admin/* requests require Content-Type: application/json\"}";
            }
        } else {
            const has_non_simple_hdr = (req.x_zdb_studio != null) or (req.bearer_token != null);
            if (body.len > 0 or !has_non_simple_hdr) {
                return "{\"error\":\"csrf_rejected\",\"message\":\"mutating /admin/* requests require Content-Type: application/json\"}";
            }
        }
        return null;
    }

    fn connectionWorkerEntry(self: *GatewayServer, stream: std.Io.net.Stream, slot: *WorkerSlot) void {
        defer slot.done.store(true, .release);
        self.connectionWorker(stream);
    }

    fn connectionWorker(self: *GatewayServer, stream: std.Io.net.Stream) void {
        var owns_stream = true;
        defer if (owns_stream) stream.close(self.io);
        const allocator = self.allocator;

        var raw_buf: std.ArrayList(u8) = .empty;
        defer raw_buf.deinit(allocator);

        var read_tmp: [4096]u8 = undefined;
        var req_count: usize = 0;

        while (req_count < http_max_keep_alive_requests) : (req_count += 1) {
            if (self.stop_requested.load(.acquire)) return;

            var header_end: ?usize = if (std.mem.find(u8, raw_buf.items, "\r\n\r\n")) |idx| idx + 4 else null;
            const timeout_ms: u32 = if (req_count == 0) http_read_timeout_ms else http_keep_alive_timeout_ms;
            const http_deadline_ns: i64 = self.clock.clock().nowNs() + @as(i64, timeout_ms) * std.time.ns_per_ms;

            while (header_end == null) {
                if (self.stop_requested.load(.acquire)) return;
                if (self.clock.clock().nowNs() >= http_deadline_ns) {
                    if (req_count == 0 or raw_buf.items.len > 0) {
                        self.writeResp(stream, 408, "text/plain", "Request Timeout", false) catch {};
                    }
                    return;
                }
                var fds = [_]std.posix.pollfd{.{
                    .fd = stream.socket.handle,
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                }};
                const ready = std.posix.poll(&fds, 50) catch return;
                if (ready == 0) continue;

                var iov = [_][]u8{&read_tmp};
                const n = stream.read(self.io, &iov) catch return;
                if (n == 0) return;
                raw_buf.appendSlice(allocator, read_tmp[0..n]) catch return;
                if (raw_buf.items.len > max_http_header_bytes) {
                    self.writeResp(stream, 431, "text/plain", "Headers Too Large", false) catch {};
                    return;
                }
                if (std.mem.find(u8, raw_buf.items, "\r\n\r\n")) |idx| {
                    header_end = idx + 4;
                } else if (hasInvalidLineEndingInHeader(raw_buf.items)) {
                    self.writeResp(stream, 400, "text/plain", "Bad Request", false) catch {};
                    return;
                }
            }

            const hdr_end = header_end.?;
            // Duplicate the header slice into an owned buffer before reading the body so
            // `raw_buf` growth/reallocation can NEVER invalidate borrowed slices in `req` (CWE-416).
            const head_copy = allocator.dupe(u8, raw_buf.items[0..hdr_end]) catch return;
            defer allocator.free(head_copy);
            const req = parseHttpHead(head_copy) catch {
                self.writeResp(stream, 400, "text/plain", "Bad Request", false) catch {};
                return;
            };

            if ((std.mem.eql(u8, req.path_no_query, "/ws") or std.mem.eql(u8, req.path_no_query, "/v1/ws")) and req.is_websocket) {
                if (self.isLoopbackDevGuardActive() and !http_codec.isAllowedLoopbackHost(req.host)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", false) catch {};
                    return;
                }
                if (req.origin) |origin| {
                    if (!http_codec.isOriginAllowed(origin, req.host, self.config.listen, self.bound_port, self.config.allowed_origins)) {
                        self.writeResp(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin WebSocket upgrade rejected\"}", false) catch {};
                        return;
                    }
                }

                // 1. Optional authentication during HTTP upgrade: if Authorization: Bearer is supplied,
                //    validate BEFORE upgrading so invalid tokens never allocate a WS slot.
                var pre_auth: ?AuthContext = null;
                var pre_raw_jwt: ?[]u8 = null;
                if (req.bearer_token) |tok| {
                    pre_auth = self.jwks_fetcher.validateToken(self.jwt_validation_cfg, tok, self.clock.clock(), 1) catch {
                        self.writeResp(stream, 401, "text/plain", "Unauthorized", false) catch {};
                        return;
                    };
                    pre_raw_jwt = allocator.dupe(u8, tok) catch {
                        if (pre_auth) |a| a.deinit(allocator);
                        return;
                    };
                }

                // 2. Enforce global, per-source, and unauthenticated pre-auth WS quotas BEFORE upgrade
                const src_hash = peerSourceHash(stream.socket.handle);
                self.conns_mutex.lockUncancelable(self.io);
                const active_ws = self.ws_conns.items.len;
                const src_count = self.ws_per_source.get(src_hash) orelse 0;
                if (active_ws >= self.quotas.max_ws_connections or
                    (self.quotas.max_ws_per_source > 0 and src_count >= self.quotas.max_ws_per_source))
                {
                    self.conns_mutex.unlock(self.io);
                    if (pre_auth) |a| a.deinit(allocator);
                    if (pre_raw_jwt) |j| {
                        if (j.len > 0) std.crypto.secureZero(u8, j);
                        allocator.free(j);
                    }
                    self.writeResp(stream, 503, "text/plain", "Connection Quota Exceeded", false) catch {};
                    return;
                }
                const needs_pre_auth_slot = (pre_auth == null and !self.config.allow_anonymous_dev);
                if (needs_pre_auth_slot) {
                    const cur_unauth = self.unauth_ws_count.load(.acquire);
                    if (self.quotas.max_unauth_ws_connections > 0 and cur_unauth >= self.quotas.max_unauth_ws_connections) {
                        self.conns_mutex.unlock(self.io);
                        self.writeResp(stream, 503, "text/plain", "Unauthenticated Connection Quota Exceeded", false) catch {};
                        return;
                    }
                    _ = self.unauth_ws_count.fetchAdd(1, .acq_rel);
                }
                self.ws_per_source.put(allocator, src_hash, src_count + 1) catch {
                    if (needs_pre_auth_slot) _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
                    self.conns_mutex.unlock(self.io);
                    if (pre_auth) |a| a.deinit(allocator);
                    if (pre_raw_jwt) |j| {
                        if (j.len > 0) std.crypto.secureZero(u8, j);
                        allocator.free(j);
                    }
                    return;
                };
                self.conns_mutex.unlock(self.io);

                const ws_key = req.sec_websocket_key orelse {
                    self.releaseSourceSlot(src_hash);
                    if (needs_pre_auth_slot) _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
                    if (pre_auth) |a| a.deinit(allocator);
                    if (pre_raw_jwt) |j| {
                        if (j.len > 0) std.crypto.secureZero(u8, j);
                        allocator.free(j);
                    }
                    self.writeResp(stream, 400, "text/plain", "Missing Sec-WebSocket-Key", false) catch {};
                    return;
                };
                var accept_buf: [28]u8 = undefined;
                http_codec.computeWsAccept(ws_key, &accept_buf);

                var resp_buf: [512]u8 = undefined;
                const resp = std.fmt.bufPrint(
                    &resp_buf,
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept_buf},
                ) catch {
                    self.releaseSourceSlot(src_hash);
                    if (needs_pre_auth_slot) _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
                    if (pre_auth) |a| a.deinit(allocator);
                    if (pre_raw_jwt) |j| {
                        if (j.len > 0) std.crypto.secureZero(u8, j);
                        allocator.free(j);
                    }
                    return;
                };
                const upg_deadline = self.clock.clock().nowNs() + http_codec.default_http_write_timeout_ms * std.time.ns_per_ms;
                http_codec.writeAllBoundedWithStop(stream.socket.handle, resp, self.clock.clock(), upg_deadline, &self.stop_requested) catch {
                    self.releaseSourceSlot(src_hash);
                    if (needs_pre_auth_slot) _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
                    if (pre_auth) |a| a.deinit(allocator);
                    if (pre_raw_jwt) |j| {
                        if (j.len > 0) std.crypto.secureZero(u8, j);
                        allocator.free(j);
                    }
                    return;
                };

                owns_stream = false;
                self.serveWebSocket(stream, raw_buf.items[hdr_end..], pre_auth, pre_raw_jwt, src_hash, needs_pre_auth_slot);
                return;
            }

            if (req.content_length > max_http_body_bytes) {
                self.writeResp(stream, 413, "text/plain", "Payload Too Large", false) catch {};
                return;
            }
            const body_deadline_ns: i64 = self.clock.clock().nowNs() + @as(i64, http_read_timeout_ms) * std.time.ns_per_ms;
            while (raw_buf.items.len < hdr_end + req.content_length) {
                if (self.stop_requested.load(.acquire)) return;
                if (self.clock.clock().nowNs() >= body_deadline_ns) {
                    self.writeResp(stream, 408, "text/plain", "Request Timeout", false) catch {};
                    return;
                }
                var bfds = [_]std.posix.pollfd{.{
                    .fd = stream.socket.handle,
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                }};
                const bready = std.posix.poll(&bfds, 50) catch return;
                if (bready == 0) continue;
                var iov = [_][]u8{&read_tmp};
                const n = stream.read(self.io, &iov) catch return;
                if (n == 0) return;
                raw_buf.appendSlice(allocator, read_tmp[0..n]) catch return;
            }

            const total_req_len = hdr_end + req.content_length;
            const body = raw_buf.items[hdr_end..total_req_len];
            const keep_alive = req.keep_alive and
                (req_count + 1 < http_max_keep_alive_requests) and
                !self.stop_requested.load(.acquire);

            const write_ok = self.dispatchHttpRequest(allocator, stream, req, body, keep_alive);
            consumePrefix(&raw_buf, total_req_len);
            if (!keep_alive or !write_ok) return;
        }
    }

    fn dispatchHttpRequest(
        self: *GatewayServer,
        allocator: Allocator,
        stream: std.Io.net.Stream,
        req: ParsedHttpHead,
        body: []const u8,
        keep_alive: bool,
    ) bool {
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/healthz")) {
            // Coarse unauthenticated liveness only — no node identity or database progress
            self.writeResp(stream, 200, "application/json", "{\"status\":\"ok\"}", keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/readyz")) {
            const max_ping_attempts: usize = @max(self.configuredEndpoints().len + 1, 2);
            const pinfo = blk: {
                for (0..max_ping_attempts) |_| {
                    const client = self.acquireClient() catch continue;
                    if (client.ping()) |info| {
                        client.release();
                        break :blk info;
                    } else |_| {
                        self.evictClient(client);
                        client.release();
                    }
                }
                self.writeResp(stream, 503, "application/json", "{\"ready\":false}", keep_alive) catch return false;
                return true;
            };
            const show_details = self.isMonitoringAuthorized(req.bearer_token);
            if (show_details) {
                var buf: [256]u8 = undefined;
                const json = std.fmt.bufPrint(
                    &buf,
                    "{{\"ready\":true,\"mode\":\"gateway\",\"database_epoch\":{d},\"current_seq\":{d}}}",
                    .{ pinfo.database_epoch, pinfo.current_seq },
                ) catch return false;
                self.writeResp(stream, 200, "application/json", json, keep_alive) catch return false;
            } else {
                self.writeResp(stream, 200, "application/json", "{\"ready\":true}", keep_alive) catch return false;
            }
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/metrics")) {
            const has_jwt_verifier = self.config.jwt_hs256_secret.len > 0 or self.config.jwks_url.len > 0;
            if ((self.config.metrics_require_auth or has_jwt_verifier) and !self.config.allow_anonymous_dev) {
                if (!has_jwt_verifier) {
                    self.writeResp(stream, 503, "application/json", "{\"error\":\"permission_denied\",\"message\":\"metrics auth requires configured JWT verifier\"}", keep_alive) catch return false;
                    return true;
                }
                const tok = req.bearer_token orelse {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"monitoring credentials required\"}", keep_alive) catch return false;
                    return true;
                };
                const auth = self.jwks_fetcher.validateToken(self.jwt_validation_cfg, tok, self.clock.clock(), 1) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
                defer auth.deinit(self.allocator);
                if (!security.isMetricsAuthorized(auth)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"permission_denied\",\"message\":\"monitoring or admin role required\"}", keep_alive) catch return false;
                    return true;
                }
            }
            const want_json = std.mem.find(u8, req.query, "format=json") != null or
                (req.accept != null and std.mem.find(u8, req.accept.?, "application/json") != null);
            if (want_json) {
                const json = self.metrics.renderJsonAlloc(self.io, allocator) catch return false;
                defer allocator.free(json);
                self.writeResp(stream, 200, "application/json", json, keep_alive) catch return false;
            } else {
                const prom = self.metrics.renderPrometheusAlloc(self.io, allocator) catch return false;
                defer allocator.free(prom);
                self.writeResp(stream, 200, "text/plain; version=0.0.4", prom, keep_alive) catch return false;
            }
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/v1/rpc")) {
            if (self.isLoopbackDevGuardActive()) {
                if (!http_codec.isAllowedLoopbackHost(req.host)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", keep_alive) catch return false;
                    return true;
                }
                if (req.origin) |origin| {
                    if (!http_codec.isOriginAllowed(origin, req.host, self.config.listen, self.bound_port, self.config.allowed_origins)) {
                        self.writeResp(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin rpc request rejected\"}", keep_alive) catch return false;
                        return true;
                    }
                }
                const ct_ok = if (req.content_type) |ct|
                    http_codec.isAllowedRpcContentType(ct)
                else blk_ct: {
                    if (req.origin != null) break :blk_ct false;
                    const hdr = wire.FrameHeader.decode(body) catch break :blk_ct false;
                    break :blk_ct hdr.msg_type == .ping;
                };
                if (!ct_ok) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"POST /v1/rpc requires Content-Type: application/octet-stream or application/x-zdb-frame\"}", keep_alive) catch return false;
                    return true;
                }
            }

            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                http_auth = self.jwks_fetcher.validateToken(self.jwt_validation_cfg, tok, self.clock.clock(), 1) catch {
                    const err_frame = http_ws.encodeErrorFrame(allocator, 0, .permission_denied, "invalid bearer token", "") catch return false;
                    defer allocator.free(err_frame);
                    self.writeResp(stream, 401, "application/octet-stream", err_frame, keep_alive) catch return false;
                    return true;
                };
            }

            const resp_frame = self.handleGatewayWireFrame(allocator, body, null, http_auth, req.bearer_token) catch return false;
            defer allocator.free(resp_frame);
            self.writeResp(stream, 200, "application/octet-stream", resp_frame, keep_alive) catch return false;
            return true;
        }

        const is_admin_path = std.mem.startsWith(u8, req.path_no_query, "/admin/") or std.mem.eql(u8, req.path_no_query, "/admin");
        const is_studio_path = std.mem.eql(u8, req.path_no_query, "/studio") or
            std.mem.eql(u8, req.path_no_query, "/studio/") or
            std.mem.eql(u8, req.path_no_query, "/studio.js") or
            std.mem.eql(u8, req.path_no_query, "/studio.css");
        if (is_admin_path or is_studio_path) {
            if (self.isLoopbackDevGuardActive() and !http_codec.isAllowedLoopbackHost(req.host)) {
                self.writeResp(stream, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", keep_alive) catch return false;
                return true;
            }
        }

        if (std.mem.eql(u8, req.method, "GET") and (std.mem.eql(u8, req.path_no_query, "/studio") or std.mem.eql(u8, req.path_no_query, "/studio/"))) {
            self.writeResp(stream, 200, "text/html; charset=utf-8", http_ws.studio_html, keep_alive) catch return false;
            return true;
        }
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/studio.js")) {
            self.writeResp(stream, 200, "application/javascript; charset=utf-8", http_ws.studio_js, keep_alive) catch return false;
            return true;
        }
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/studio.css")) {
            self.writeResp(stream, 200, "text/css; charset=utf-8", http_ws.studio_css, keep_alive) catch return false;
            return true;
        }

        if (is_admin_path) {
            if (req.origin) |origin| {
                if (!http_codec.isOriginAllowed(origin, req.host, self.config.listen, self.bound_port, self.config.allowed_origins)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin admin request rejected\"}", keep_alive) catch return false;
                    return true;
                }
            }
            if (std.mem.eql(u8, req.method, "POST") or std.mem.eql(u8, req.method, "PUT") or std.mem.eql(u8, req.method, "DELETE")) {
                if (self.checkAdminCsrf(req, body)) |csrf_err_json| {
                    self.writeResp(stream, 403, "application/json", csrf_err_json, keep_alive) catch return false;
                    return true;
                }
            }
        }

        const admin_sec_action: ?http_ws.AdminSecurityAction = if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/rls"))
            .register_policy
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/rls/simulate"))
            .simulate_rls
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/memberships"))
            .grant_membership
        else if (std.mem.eql(u8, req.method, "DELETE") and std.mem.eql(u8, req.path_no_query, "/admin/memberships"))
            .revoke_membership
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/boundaries"))
            .register_boundary
        else if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/admin/schema"))
            .get_schema
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/query"))
            .json_query
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/mutate"))
            .json_mutate
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/index"))
            .create_index
        else if (std.mem.eql(u8, req.method, "DELETE") and std.mem.eql(u8, req.path_no_query, "/admin/index"))
            .drop_index
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/schema/rules"))
            .upsert_schema_rule
        else if (std.mem.eql(u8, req.method, "DELETE") and std.mem.eql(u8, req.path_no_query, "/admin/schema/rules"))
            .delete_schema_rule
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/gc"))
            .run_gc
        else if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/backup"))
            .trigger_backup
        else
            null;

        if (admin_sec_action) |act| {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                http_auth = self.jwks_fetcher.validateToken(self.jwt_validation_cfg, tok, self.clock.clock(), 1) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const requires_admin = switch (act) {
                .register_policy,
                .grant_membership,
                .revoke_membership,
                .register_boundary,
                .create_index,
                .drop_index,
                .upsert_schema_rule,
                .delete_schema_rule,
                .run_gc,
                .trigger_backup,
                .get_schema,
                .simulate_rls,
                => true,
                .json_query, .json_mutate => false,
            };
            if (requires_admin and !core_rpc.isAdminAuth(http_auth, self.config.allow_anonymous_dev)) {
                self.writeResp(stream, 403, "application/json", "{\"error\":\"permission_denied\",\"message\":\"admin privileges required\"}", keep_alive) catch return false;
                return true;
            }
            if (!requires_admin and http_auth == null and !self.config.allow_anonymous_dev) {
                self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}", keep_alive) catch return false;
                return true;
            }
            var synth_body: ?[]u8 = null;
            defer if (synth_body) |sb| allocator.free(sb);
            const eff_body: []const u8 = blk_sb: {
                if (body.len > 0 or req.query.len == 0) break :blk_sb body;
                if (act == .drop_index) {
                    if (extractQueryParamGateway(req.query, "id")) |id_s| {
                        if (std.fmt.parseInt(u32, id_s, 10)) |id_val| {
                            synth_body = std.fmt.allocPrint(allocator, "{{\"id\":{d}}}", .{id_val}) catch null;
                            if (synth_body) |sb| break :blk_sb sb;
                        } else |_| {}
                    }
                } else if (act == .delete_schema_rule) {
                    if (http_codec.extractQueryParamAlloc(allocator, req.query, "collection") catch null) |col_s| {
                        defer allocator.free(col_s);
                        var jbuf: std.ArrayList(u8) = .empty;
                        defer jbuf.deinit(allocator);
                        jbuf.appendSlice(allocator, "{\"collection\":") catch break :blk_sb body;
                        json_codec.writeJsonString(&jbuf, allocator, col_s) catch break :blk_sb body;
                        jbuf.append(allocator, '}') catch break :blk_sb body;
                        synth_body = jbuf.toOwnedSlice(allocator) catch null;
                        if (synth_body) |sb| break :blk_sb sb;
                    }
                }
                break :blk_sb body;
            };
            const res = self.handleGatewayAdminSecurity(allocator, http_auth, req.bearer_token, @backingInt(act), eff_body) catch {
                self.writeResp(stream, 503, "application/json", "{\"error\":\"core_rpc_failed\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        self.writeResp(stream, 404, "text/plain", "Not Found", keep_alive) catch return false;
        return true;
    }

    fn isMonitoringAuthorized(self: *GatewayServer, bearer_token: ?[]const u8) bool {
        if (self.config.allow_anonymous_dev) return true;
        const has_jwt_verifier = self.config.jwt_hs256_secret.len > 0 or self.config.jwks_url.len > 0;
        if (!has_jwt_verifier) return !self.config.metrics_require_auth;
        const tok = bearer_token orelse return false;
        const auth = self.jwks_fetcher.validateToken(self.jwt_validation_cfg, tok, self.clock.clock(), 1) catch return false;
        defer auth.deinit(self.allocator);
        return security.isMetricsAuthorized(auth);
    }

    fn releaseSourceSlot(self: *GatewayServer, src_hash: u64) void {
        self.conns_mutex.lockUncancelable(self.io);
        defer self.conns_mutex.unlock(self.io);
        if (self.ws_per_source.getPtr(src_hash)) |cnt| {
            if (cnt.* <= 1) {
                _ = self.ws_per_source.remove(src_hash);
            } else {
                cnt.* -= 1;
            }
        }
    }

    fn revokeAllGwConnSubscriptions(self: *GatewayServer, conn: *GwWsConn) void {
        const allocator = self.allocator;
        conn.sub_mutex.lockUncancelable(self.io);
        const owned_subs = conn.sub_ids.toOwnedSlice(allocator) catch &.{};
        conn.sub_mutex.unlock(self.io);
        defer {
            for (owned_subs) |se| allocator.free(se.endpoint);
            if (owned_subs.len > 0) allocator.free(owned_subs);
        }

        // Flush any already-queued outbound deltas for prior identity/session
        conn.outbound_mutex.lockUncancelable(self.io);
        const dropped_bytes = conn.clearOutboundLocked(allocator);
        conn.outbound_mutex.unlock(self.io);
        if (dropped_bytes > 0) {
            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
        }

        for (owned_subs) |se| {
            self.conns_mutex.lockUncancelable(self.io);
            _ = self.sub_to_conn.remove(.{
                .endpoint_hash = se.endpoint_hash,
                .sub_id = se.core_sub_id,
            });
            const ws_cnt = self.ws_conns.items.len;
            const sub_cnt = self.sub_to_conn.count();
            self.conns_mutex.unlock(self.io);
            self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);

            if (self.acquireClientByEndpoint(se.endpoint)) |client| {
                defer client.release();
                var payload: [8]u8 = undefined;
                std.mem.writeInt(u64, &payload, se.core_sub_id, .little);
                if (wire.encodeFrame(allocator, .unsubscribe_req, 0, 0, &payload)) |f| {
                    defer allocator.free(f);
                    if (client.callWireFrameWithJwt(allocator, conn.auth, conn.raw_jwt, f)) |r| {
                        allocator.free(r);
                    } else |_| {
                        self.evictClient(client);
                    }
                } else |_| {}
            }
        }
    }

    fn serveWebSocket(
        self: *GatewayServer,
        stream: std.Io.net.Stream,
        initial_bytes: []const u8,
        pre_auth: ?AuthContext,
        pre_raw_jwt: ?[]u8,
        src_hash: u64,
        counted_as_unauth: bool,
    ) void {
        const allocator = self.allocator;
        var unauth_slot_held = counted_as_unauth;
        defer {
            if (unauth_slot_held) _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
            self.releaseSourceSlot(src_hash);
        }

        const conn = allocator.create(GwWsConn) catch {
            if (pre_auth) |a| a.deinit(allocator);
            if (pre_raw_jwt) |j| {
                if (j.len > 0) std.crypto.secureZero(u8, j);
                allocator.free(j);
            }
            stream.close(self.io);
            return;
        };
        conn.* = .{
            .id = self.next_conn_id.fetchAdd(1, .monotonic),
            .stream = stream,
            .io = self.io,
            .auth = pre_auth,
            .raw_jwt = pre_raw_jwt,
        };
        if (pre_auth) |a| {
            conn.setAuthExp(a.effectiveExpSec());
        }

        var registered_in_pool = false;
        var writer_thread: ?std.Thread = null;

        // Only register in global ws_conns and spawn dedicated wsWriterWorker once authenticated
        // (or immediately in allow_anonymous_dev mode). Unauthenticated sockets NEVER spawn writer threads.
        if (conn.auth != null or self.config.allow_anonymous_dev) {
            self.conns_mutex.lockUncancelable(self.io);
            self.ws_conns.append(allocator, conn) catch {
                self.conns_mutex.unlock(self.io);
                conn.release(allocator);
                return;
            };
            registered_in_pool = true;
            const ws_cnt = self.ws_conns.items.len;
            const sub_cnt = self.sub_to_conn.count();
            self.conns_mutex.unlock(self.io);
            self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);

            if (conn.tryRetain()) {
                writer_thread = std.Thread.spawn(.{}, wsWriterWorker, .{ self, conn }) catch blk: {
                    conn.release(allocator);
                    break :blk null;
                };
            }
        }

        defer {
            _ = conn.auth_generation.fetchAdd(1, .acq_rel);
            conn.closed.store(true, .release);
            stream.shutdown(self.io, .both) catch {};

            conn.outbound_mutex.lockUncancelable(self.io);
            conn.outbound_cond.broadcast(self.io);
            conn.outbound_mutex.unlock(self.io);

            if (writer_thread) |wt| wt.join();

            self.revokeAllGwConnSubscriptions(conn);

            if (registered_in_pool) {
                self.conns_mutex.lockUncancelable(self.io);
                for (self.ws_conns.items, 0..) |c, i| {
                    if (c == conn) {
                        _ = self.ws_conns.swapRemove(i);
                        break;
                    }
                }
                const rem_ws = self.ws_conns.items.len;
                const rem_subs = self.sub_to_conn.count();
                self.conns_mutex.unlock(self.io);
                self.metrics.setConnectionCounts(self.io, rem_ws, rem_subs);
            }

            conn.release(allocator);
        }

        var rx_buf: std.ArrayList(u8) = .empty;
        defer rx_buf.deinit(allocator);
        if (initial_bytes.len > 0) {
            rx_buf.appendSlice(allocator, initial_bytes) catch return;
        }

        var frag_buf: std.ArrayList(u8) = .empty;
        defer frag_buf.deinit(allocator);
        var frag_active: bool = false;

        const connect_ns: i64 = self.clock.clock().nowNs();
        var last_activity_ns: i64 = connect_ns;
        const effective_deadline_ms: u32 = if (self.quotas.ws_auth_deadline_ms > 0)
            self.quotas.ws_auth_deadline_ms
        else
            self.config.ws_auth_deadline_ms;
        const auth_deadline_ns: i64 = connect_ns + @as(i64, effective_deadline_ms) * std.time.ns_per_ms;

        var tmp: [4096]u8 = undefined;
        while (!self.stop_requested.load(.acquire)) {
            const loop_now_ns = self.clock.clock().nowNs();
            const loop_now_sec = @divFloor(loop_now_ns, std.time.ns_per_s);
            const is_pre_auth = !self.config.allow_anonymous_dev and conn.auth == null;
            if (is_pre_auth and loop_now_ns >= auth_deadline_ns) {
                conn.sendWsCloseBounded(self.clock.clock(), loop_now_ns + 250 * std.time.ns_per_ms);
                return;
            }
            if (conn.auth != null and conn.isAuthExpired(loop_now_sec)) {
                _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                self.revokeAllGwConnSubscriptions(conn);
                conn.clearAuth(allocator);
                conn.sendWsCloseBounded(self.clock.clock(), loop_now_ns + 250 * std.time.ns_per_ms);
                return;
            }

            while (true) {
                const parsed = http_codec.parseWsFrame(rx_buf.items) catch |err| switch (err) {
                    error.NeedMoreData => break,
                    error.FrameTooLarge, error.InvalidFrame => {
                        conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        return;
                    },
                };

                // RFC 6455 §5.1: All client-to-server WebSocket frames MUST be masked.
                if (!parsed.masked) {
                    conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                    return;
                }

                const cur_pre_auth = !self.config.allow_anonymous_dev and conn.auth == null;
                if (cur_pre_auth and parsed.payload.len > max_pre_auth_ws_frame_bytes) {
                    conn.sendWsCloseBounded(self.clock.clock(), @min(auth_deadline_ns, self.clock.clock().nowNs() + 250 * std.time.ns_per_ms));
                    return;
                }

                const payload_offset = @intFromPtr(parsed.payload.ptr) - @intFromPtr(rx_buf.items.ptr);
                const mutable_payload = rx_buf.items[payload_offset .. payload_offset + parsed.payload.len];
                if (mutable_payload.len > 0) {
                    http_codec.unmaskWsPayloadInPlace(mutable_payload, parsed.mask_key);
                }
                const msg_payload: []const u8 = mutable_payload;

                switch (parsed.opcode) {
                    0x8 => {
                        conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        consumePrefix(&rx_buf, parsed.total_len);
                        return;
                    },
                    0x9 => {
                        // Ping frames NEVER extend pre-auth deadline or expired JWT lifetime,
                        // and pre-auth pongs are strictly bounded by `auth_deadline_ns`.
                        const p_now_ns = self.clock.clock().nowNs();
                        const p_now_sec = @divFloor(p_now_ns, std.time.ns_per_s);
                        if (cur_pre_auth and p_now_ns >= auth_deadline_ns) {
                            conn.sendWsCloseBounded(self.clock.clock(), p_now_ns + 250 * std.time.ns_per_ms);
                            return;
                        }
                        if (conn.auth != null and conn.isAuthExpired(p_now_sec)) {
                            _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                            self.revokeAllGwConnSubscriptions(conn);
                            conn.clearAuth(allocator);
                            conn.sendWsCloseBounded(self.clock.clock(), p_now_ns + 250 * std.time.ns_per_ms);
                            return;
                        }
                        const write_deadline = if (cur_pre_auth) auth_deadline_ns else p_now_ns + ws_write_timeout_ms * std.time.ns_per_ms;
                        conn.sendWsPongBounded(msg_payload, self.clock.clock(), write_deadline) catch return;
                    },
                    0xA => {},
                    0x0 => {
                        // RFC 6455 §5.4: Continuation frame MUST only follow an un-terminated data frame.
                        if (!frag_active) {
                            conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                            return;
                        }
                        frag_buf.appendSlice(allocator, msg_payload) catch return;
                        const frag_limit = if (cur_pre_auth) max_pre_auth_ws_frame_bytes else max_ws_frame_bytes;
                        if (frag_buf.items.len > frag_limit) {
                            conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                            return;
                        }
                        if (parsed.fin) {
                            frag_active = false;
                            if (conn.auth != null) {
                                const now_sec = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
                                if (conn.isAuthExpired(now_sec)) {
                                    _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                                    self.revokeAllGwConnSubscriptions(conn);
                                    conn.clearAuth(allocator);
                                }
                            }
                            const resp = self.handleGatewayWireFrame(allocator, frag_buf.items, conn, null, null) catch return;
                            defer allocator.free(resp);
                            frag_buf.clearRetainingCapacity();
                            const post_pre_auth = !self.config.allow_anonymous_dev and conn.auth == null;
                            const write_deadline = if (post_pre_auth) auth_deadline_ns else self.clock.clock().nowNs() + ws_write_timeout_ms * std.time.ns_per_ms;
                            conn.sendWsBinaryBounded(resp, self.clock.clock(), write_deadline) catch return;

                            if (!registered_in_pool and (conn.auth != null or self.config.allow_anonymous_dev)) {
                                if (unauth_slot_held) {
                                    _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
                                    unauth_slot_held = false;
                                }
                                self.conns_mutex.lockUncancelable(self.io);
                                self.ws_conns.append(allocator, conn) catch {
                                    self.conns_mutex.unlock(self.io);
                                    return;
                                };
                                registered_in_pool = true;
                                const ws_cnt = self.ws_conns.items.len;
                                const sub_cnt = self.sub_to_conn.count();
                                self.conns_mutex.unlock(self.io);
                                self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);
                                if (writer_thread == null and conn.tryRetain()) {
                                    writer_thread = std.Thread.spawn(.{}, wsWriterWorker, .{ self, conn }) catch blk: {
                                        conn.release(allocator);
                                        break :blk null;
                                    };
                                }
                            }
                        }
                    },
                    0x1, 0x2 => {
                        // RFC 6455 §5.4: Reject interleaved data frame while fragmentation is active.
                        if (frag_active) {
                            conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                            return;
                        }
                        if (parsed.fin) {
                            if (conn.auth != null) {
                                const now_sec = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
                                if (conn.isAuthExpired(now_sec)) {
                                    _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                                    self.revokeAllGwConnSubscriptions(conn);
                                    conn.clearAuth(allocator);
                                }
                            }
                            const resp = self.handleGatewayWireFrame(allocator, msg_payload, conn, null, null) catch return;
                            defer allocator.free(resp);
                            const post_pre_auth = !self.config.allow_anonymous_dev and conn.auth == null;
                            const write_deadline = if (post_pre_auth) auth_deadline_ns else self.clock.clock().nowNs() + ws_write_timeout_ms * std.time.ns_per_ms;
                            conn.sendWsBinaryBounded(resp, self.clock.clock(), write_deadline) catch return;

                            // Promote connection to full pool & spawn writer thread once authenticated
                            if (!registered_in_pool and (conn.auth != null or self.config.allow_anonymous_dev)) {
                                if (unauth_slot_held) {
                                    _ = self.unauth_ws_count.fetchSub(1, .acq_rel);
                                    unauth_slot_held = false;
                                }
                                self.conns_mutex.lockUncancelable(self.io);
                                self.ws_conns.append(allocator, conn) catch {
                                    self.conns_mutex.unlock(self.io);
                                    return;
                                };
                                registered_in_pool = true;
                                const ws_cnt = self.ws_conns.items.len;
                                const sub_cnt = self.sub_to_conn.count();
                                self.conns_mutex.unlock(self.io);
                                self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);
                                if (writer_thread == null and conn.tryRetain()) {
                                    writer_thread = std.Thread.spawn(.{}, wsWriterWorker, .{ self, conn }) catch blk: {
                                        conn.release(allocator);
                                        break :blk null;
                                    };
                                }
                            }
                        } else {
                            frag_active = true;
                            frag_buf.clearRetainingCapacity();
                            frag_buf.appendSlice(allocator, msg_payload) catch return;
                            const frag_limit = if (cur_pre_auth) max_pre_auth_ws_frame_bytes else max_ws_frame_bytes;
                            if (frag_buf.items.len > frag_limit) {
                                conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                                return;
                            }
                        }
                    },
                    else => {
                        conn.sendWsCloseBounded(self.clock.clock(), self.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        return;
                    },
                }

                consumePrefix(&rx_buf, parsed.total_len);
            }

            var fds = [_]std.posix.pollfd{.{
                .fd = stream.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            const ready = std.posix.poll(&fds, 50) catch return;
            if (ready == 0) {
                const now_ns = self.clock.clock().nowNs();
                const now_sec = @divFloor(now_ns, std.time.ns_per_s);
                if (!self.config.allow_anonymous_dev and conn.auth == null and now_ns >= auth_deadline_ns) {
                    conn.sendWsCloseBounded(self.clock.clock(), now_ns + 250 * std.time.ns_per_ms);
                    return;
                }
                if (conn.auth != null and conn.isAuthExpired(now_sec)) {
                    _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                    self.revokeAllGwConnSubscriptions(conn);
                    conn.clearAuth(allocator);
                    conn.sendWsCloseBounded(self.clock.clock(), now_ns + 250 * std.time.ns_per_ms);
                    return;
                }
                if (self.config.ws_idle_timeout_sec > 0) {
                    const idle_limit_ns: i64 = @intCast(self.config.ws_idle_timeout_sec * std.time.ns_per_s);
                    if (now_ns - last_activity_ns >= idle_limit_ns) {
                        conn.sendWsCloseBounded(self.clock.clock(), now_ns + 250 * std.time.ns_per_ms);
                        return;
                    }
                }
                continue;
            }

            var iov = [_][]u8{&tmp};
            const n = stream.read(self.io, &iov) catch return;
            if (n == 0) return;
            last_activity_ns = self.clock.clock().nowNs();
            if (!self.config.allow_anonymous_dev and conn.auth == null and rx_buf.items.len + n > max_pre_auth_ws_frame_bytes + 16) {
                conn.sendWsCloseBounded(self.clock.clock(), last_activity_ns + 250 * std.time.ns_per_ms);
                return;
            }
            rx_buf.appendSlice(allocator, tmp[0..n]) catch return;
        }
    }

    fn handleGatewayWireFrame(
        self: *GatewayServer,
        allocator: Allocator,
        frame_bytes: []const u8,
        ws_conn: ?*GwWsConn,
        http_auth: ?AuthContext,
        http_raw_jwt: ?[]const u8,
    ) ![]u8 {
        const hdr = wire.FrameHeader.decode(frame_bytes) catch {
            return http_ws.encodeErrorFrame(allocator, 0, .invalid_argument, "invalid wire frame header", "");
        };
        if (wire.header_size + hdr.payload_len > frame_bytes.len) {
            return http_ws.encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "truncated frame payload", "");
        }
        const payload = frame_bytes[wire.header_size .. wire.header_size + hdr.payload_len];

        // 1. Handle Ping locally (unauthenticated WS clients cannot use wire Ping as a pre-auth echo)
        if (hdr.msg_type == .ping) {
            if (ws_conn != null and ws_conn.?.auth == null and !self.config.allow_anonymous_dev) {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "authentication required", "");
            }
            if (payload.len > 1024) {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "ping payload exceeds 1024 bytes", "");
            }
            return wire.encodeFrame(allocator, .pong, 0, hdr.request_id, payload);
        }

        // 2. Handle AuthReq locally at the edge via JwtValidator
        if (hdr.msg_type == .auth_req) {
            return self.handleAuthReq(allocator, hdr.request_id, payload, ws_conn);
        }

        // 3. Enforce authentication & admin authorization
        const auth: ?AuthContext = if (ws_conn) |c|
            c.auth
        else
            http_auth;
        const raw_jwt: ?[]const u8 = if (ws_conn) |c|
            c.raw_jwt
        else
            http_raw_jwt;
        if (auth == null and !self.config.allow_anonymous_dev) {
            return http_ws.encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "authentication required", "");
        }

        if (hdr.msg_type == .admin_index_req or hdr.msg_type == .admin_backup_req) {
            if (!core_rpc.isAdminAuth(auth, self.config.allow_anonymous_dev)) {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "admin privileges required", "");
            }
        }

        // 4. Enforce subscription quota on SubscribeReq
        if (hdr.msg_type == .subscribe_req) {
            const conn = ws_conn orelse {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "subscribe requires WebSocket connection", "");
            };
            if (conn.subCount() >= self.quotas.max_subs_per_conn) {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .query_too_expensive, "max_subscriptions_per_conn exceeded", "");
            }
        }

        if (hdr.msg_type == .unsubscribe_req) {
            const conn = ws_conn orelse {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "unsubscribe requires owning WebSocket connection", "");
            };
            if (payload.len < 8) {
                return http_ws.encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "malformed UnsubscribeReq", "");
            }
            const unsub_gw_id = std.mem.readInt(u64, payload[0..8], .little);
            if (conn.popSubByGwId(unsub_gw_id)) |se| {
                defer allocator.free(se.endpoint);
                self.conns_mutex.lockUncancelable(self.io);
                _ = self.sub_to_conn.remove(.{
                    .endpoint_hash = se.endpoint_hash,
                    .sub_id = se.core_sub_id,
                });
                const ws_cnt = self.ws_conns.items.len;
                const sub_cnt = self.sub_to_conn.count();
                self.conns_mutex.unlock(self.io);
                self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);

                if (self.acquireClientByEndpoint(se.endpoint)) |client| {
                    defer client.release();
                    var core_unsub_payload: [8]u8 = undefined;
                    std.mem.writeInt(u64, &core_unsub_payload, se.core_sub_id, .little);
                    if (wire.encodeFrame(allocator, .unsubscribe_req, 0, hdr.request_id, &core_unsub_payload)) |core_frame| {
                        defer allocator.free(core_frame);
                        if (client.callWireFrameWithJwt(allocator, auth, raw_jwt, core_frame)) |rf| {
                            // Rewrite response payload's sub_id back to client-visible `unsub_gw_id`
                            if (rf.len >= wire.header_size + 8) {
                                std.mem.writeInt(u64, rf[wire.header_size..][0..8], unsub_gw_id, .little);
                            }
                            return rf;
                        } else |_| {
                            self.evictClient(client);
                        }
                    } else |_| {}
                }
            }
            var out_unsub: [8]u8 = undefined;
            std.mem.writeInt(u64, &out_unsub, unsub_gw_id, .little);
            return wire.encodeFrame(allocator, .pong, 0, hdr.request_id, &out_unsub);
        }

        // 5. Forward over TCP to Core endpoint via CoreRpcClient with automatic reconnect,
        //    leader stickiness, AND transparent Raft leader failover (including riding out brief elections).
        const start_ns = self.clock.clock().nowNs();
        const is_leader_op = switch (hdr.msg_type) {
            .mutate_req, .tx_req, .admin_index_req, .admin_backup_req => true,
            else => false,
        };
        const prefer_leader = is_leader_op or hdr.msg_type == .query_req or hdr.msg_type == .sync_pull_req or hdr.msg_type == .subscribe_req;
        const route_hash = extractWireRouteHash(hdr.msg_type, payload);
        const ep_count = @max(self.configuredEndpoints().len, 1);
        const max_rounds: usize = if (ep_count > 1) 40 else 2;

        var resp_frame_opt: ?[]u8 = null;
        var resp_endpoint: ?[]u8 = null;
        defer if (resp_endpoint) |ep| allocator.free(ep);
        var last_not_leader_frame: ?[]u8 = null;
        defer if (last_not_leader_frame) |f| allocator.free(f);

        var tried_not_leader: std.ArrayList([]const u8) = .empty;
        defer {
            for (tried_not_leader.items) |ep| allocator.free(ep);
            tried_not_leader.deinit(allocator);
        }

        var round: usize = 0;
        outer: while (round < max_rounds) : (round += 1) {
            for (tried_not_leader.items) |ep| allocator.free(ep);
            tried_not_leader.clearRetainingCapacity();

            var saw_not_leader_this_round = false;
            var attempts_this_round: usize = 0;
            while (attempts_this_round < ep_count + 1) : (attempts_this_round += 1) {
                const client = (if (hdr.msg_type == .subscribe_req)
                    self.acquireClientForRoute(prefer_leader, route_hash, tried_not_leader.items)
                else
                    self.acquireRpcClientForRoute(prefer_leader, route_hash, tried_not_leader.items)) catch |err| switch (err) {
                    error.AllEndpointsTried => break,
                    else => break,
                };
                if (client.callWireFrameWithJwt(allocator, auth, raw_jwt, frame_bytes)) |rf| {
                    if (isNotLeaderErrorFrame(rf)) {
                        self.clearRouteLeaderIf(route_hash, client.endpoint);
                        if (allocator.dupe(u8, client.endpoint)) |ep_dup| {
                            tried_not_leader.append(allocator, ep_dup) catch allocator.free(ep_dup);
                        } else |_| {}
                        client.release();
                        if (last_not_leader_frame) |old| allocator.free(old);
                        last_not_leader_frame = rf;
                        saw_not_leader_this_round = true;
                        continue;
                    }
                    if (is_leader_op or hdr.msg_type == .subscribe_req) {
                        self.setRouteLeader(route_hash, client.endpoint);
                    }
                    resp_endpoint = allocator.dupe(u8, client.endpoint) catch null;
                    client.release();
                    resp_frame_opt = rf;
                    break :outer;
                } else |_| {
                    self.evictClient(client);
                    client.release();
                }
            }

            if (ep_count == 1) break;
            if (saw_not_leader_this_round or round < 2) {
                // Brief election window backoff (~25ms per round, up to ~1s)
                {
                    var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 25) catch {};
                }
            } else {
                break;
            }
        }

        const resp_frame = resp_frame_opt orelse blk: {
            if (last_not_leader_frame) |nl| {
                last_not_leader_frame = null;
                break :blk nl;
            }
            return http_ws.encodeErrorFrame(allocator, hdr.request_id, .internal_error, "core rpc failed", "");
        };
        errdefer allocator.free(resp_frame);

        const end_ns = self.clock.clock().nowNs();
        const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;

        if (wire.FrameHeader.decode(resp_frame)) |rhdr| {
            if (rhdr.msg_type == .mutate_resp or rhdr.msg_type == .tx_resp) {
                self.metrics.recordCommit(self.io, lat_us);
            } else if (rhdr.msg_type == .query_resp) {
                const qcounts = extractQueryRespCounts(resp_frame);
                self.metrics.recordQueryWithLatency(self.io, lat_us, qcounts.scanned, qcounts.returned);
            } else if (rhdr.msg_type == .subscribe_ack and ws_conn != null) {
                if (resp_frame.len >= wire.header_size + 8) {
                    const core_sub_id = std.mem.readInt(u64, resp_frame[wire.header_size..][0..8], .little);
                    const gw_sub_id = self.next_gw_sub_id.fetchAdd(1, .monotonic);
                    std.mem.writeInt(u64, resp_frame[wire.header_size..][0..8], gw_sub_id, .little);
                    const ep = resp_endpoint orelse "";
                    const conn = ws_conn.?;
                    conn.addSubId(allocator, ep, core_sub_id, gw_sub_id) catch {};
                    self.conns_mutex.lockUncancelable(self.io);
                    self.sub_to_conn.put(allocator, .{
                        .endpoint_hash = hashCoreEndpoint(ep),
                        .sub_id = core_sub_id,
                    }, .{
                        .conn = conn,
                        .gw_sub_id = gw_sub_id,
                        .auth_generation = conn.auth_generation.load(.acquire),
                    }) catch {};
                    const ws_cnt = self.ws_conns.items.len;
                    const sub_cnt = self.sub_to_conn.count();
                    self.conns_mutex.unlock(self.io);
                    self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);
                }
            }
        } else |_| {}

        return resp_frame;
    }

    fn handleGatewayAdminSecurity(
        self: *GatewayServer,
        allocator: Allocator,
        auth: ?AuthContext,
        raw_jwt: ?[]const u8,
        action: u8,
        json_body: []const u8,
    ) !http_ws.AdminHttpResult {
        const ep_count = @max(self.configuredEndpoints().len, 1);
        const max_rounds: usize = if (ep_count > 1) 40 else 2;
        const route_hash = extractJsonAdminRouteHash(action, json_body);

        var last_not_leader: ?http_ws.AdminHttpResult = null;
        defer if (last_not_leader) |nl| allocator.free(nl.body);

        var tried_not_leader: std.ArrayList([]const u8) = .empty;
        defer {
            for (tried_not_leader.items) |ep| allocator.free(ep);
            tried_not_leader.deinit(allocator);
        }

        var round: usize = 0;
        while (round < max_rounds) : (round += 1) {
            for (tried_not_leader.items) |ep| allocator.free(ep);
            tried_not_leader.clearRetainingCapacity();

            var saw_not_leader = false;
            var attempts: usize = 0;
            while (attempts < ep_count + 1) : (attempts += 1) {
                const client = self.acquireRpcClientForRoute(true, route_hash, tried_not_leader.items) catch break;
                if (client.callAdminSecurityWithJwt(allocator, auth, raw_jwt, action, json_body)) |res| {
                    if (res.status_code == 503 and std.mem.find(u8, res.body, "not_leader") != null) {
                        self.clearRouteLeaderIf(route_hash, client.endpoint);
                        if (allocator.dupe(u8, client.endpoint)) |ep_dup| {
                            tried_not_leader.append(allocator, ep_dup) catch allocator.free(ep_dup);
                        } else |_| {}
                        client.release();
                        if (last_not_leader) |old| allocator.free(old.body);
                        last_not_leader = res;
                        saw_not_leader = true;
                        continue;
                    }
                    self.setRouteLeader(route_hash, client.endpoint);
                    client.release();
                    return res;
                } else |_| {
                    self.evictClient(client);
                    client.release();
                }
            }
            if (ep_count == 1) break;
            if (saw_not_leader or round < 2) {
                {
                    var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 25) catch {};
                }
            } else {
                break;
            }
        }

        if (last_not_leader) |nl| {
            last_not_leader = null;
            return nl;
        }
        return error.CoreRpcFailed;
    }

    fn handleAuthReq(
        self: *GatewayServer,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*GwWsConn,
    ) ![]u8 {
        var pos: usize = 0;
        const token = wire.readBytesSlice(payload, &pos) catch {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AuthReq", "");
        };

        if (token.len == 0 and self.config.allow_anonymous_dev) {
            if (ws_conn) |conn| {
                if (conn.auth != null) {
                    _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                    self.revokeAllGwConnSubscriptions(conn);
                    conn.clearAuth(allocator);
                }
            }
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.append(allocator, 0);
            try wire.writeBytes(&out, allocator, "");
            try wire.writeU64Le(&out, allocator, 1);
            return wire.encodeFrame(allocator, .auth_resp, 0, request_id, out.items);
        }

        const auth_ctx = self.jwks_fetcher.validateToken(self.jwt_validation_cfg, token, self.clock.clock(), 1) catch {
            return http_ws.encodeErrorFrame(allocator, request_id, .permission_denied, "JWT validation failed", "");
        };
        defer auth_ctx.deinit(allocator);

        const subject_dup = try allocator.dupe(u8, auth_ctx.uid);
        defer allocator.free(subject_dup);

        if (ws_conn) |conn| {
            const exp_sec: ?i64 = auth_ctx.effectiveExpSec();
            const cloned = try auth_ctx.clone(allocator);
            var cloned_owned = true;
            errdefer if (cloned_owned) cloned.deinit(allocator);
            const jwt_dup = try allocator.dupe(u8, token);

            const had_auth = conn.auth != null;
            const same_identity = if (conn.auth) |old| http_ws.sameAuthIdentity(old, cloned) else false;

            if (had_auth and !same_identity) {
                // Cross-subject/tenant reauthentication: terminate all prior-identity subscriptions
                _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                self.revokeAllGwConnSubscriptions(conn);
            }

            conn.clearAuth(allocator);
            conn.auth = cloned;
            cloned_owned = false;
            conn.raw_jwt = jwt_dup;
            conn.setAuthExp(exp_sec);

            if (had_auth and same_identity) {
                // Same-subject token refresh: explicitly rebind existing subscriptions on Core
                const SubCopy = struct { ep: []u8, core_id: u64, gw_id: u64 };
                conn.sub_mutex.lockUncancelable(self.io);
                const subs_copy: []SubCopy = allocator.alloc(SubCopy, conn.sub_ids.items.len) catch &.{};
                var copy_n: usize = 0;
                if (subs_copy.len > 0) {
                    for (conn.sub_ids.items) |se| {
                        const ep_c = allocator.dupe(u8, se.endpoint) catch break;
                        subs_copy[copy_n] = .{ .ep = ep_c, .core_id = se.core_sub_id, .gw_id = se.gw_sub_id };
                        copy_n += 1;
                    }
                }
                conn.sub_mutex.unlock(self.io);
                defer {
                    for (subs_copy[0..copy_n]) |sc| allocator.free(sc.ep);
                    if (subs_copy.len > 0) allocator.free(subs_copy);
                }
                for (subs_copy[0..copy_n]) |sc| {
                    var ok = false;
                    if (self.acquireClientByEndpoint(sc.ep)) |client| {
                        defer client.release();
                        ok = client.refreshSubAuth(cloned, jwt_dup, sc.core_id) catch false;
                    }
                    if (!ok) {
                        if (conn.popSubByGwId(sc.gw_id)) |rem| {
                            defer allocator.free(rem.endpoint);
                            self.conns_mutex.lockUncancelable(self.io);
                            _ = self.sub_to_conn.remove(.{ .endpoint_hash = rem.endpoint_hash, .sub_id = rem.core_sub_id });
                            self.conns_mutex.unlock(self.io);
                        }
                    }
                }
            }
        }

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.append(allocator, 1);
        try wire.writeBytes(&out, allocator, subject_dup);
        try wire.writeU64Le(&out, allocator, 1);
        return wire.encodeFrame(allocator, .auth_resp, 0, request_id, out.items);
    }
};

// --- HTTP / Frame Helpers ---

fn peerSourceHash(fd: std.posix.fd_t) u64 {
    var addr: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
    var len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    std.posix.getpeername(fd, @ptrCast(&addr), &len) catch return 0;
    const family = addr.family;
    if (family == std.posix.AF.INET) {
        const sin: *const std.posix.sockaddr.in = @ptrCast(@alignCast(&addr));
        return std.hash.Wyhash.hash(0x5A44425F53524301, std.mem.asBytes(&sin.addr));
    } else if (family == std.posix.AF.INET6) {
        const sin6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(&addr));
        return std.hash.Wyhash.hash(0x5A44425F53524302, std.mem.asBytes(&sin6.addr));
    }
    return 0;
}

/// Extracts a deterministic Multi-Raft routing hash from a wire frame's target path or partition_id,
/// allowing the Gateway to maintain per-partition leader stickiness without holding cluster topology state.
fn extractWireRouteHash(msg_type: wire.MsgType, payload: []const u8) ?u64 {
    var pos: usize = 0;
    const raw_key: []const u8 = switch (msg_type) {
        .mutate_req => blk: {
            // client_id, mutation_id, base_rev(8), has_gen(1 + optional 8), op(1), path
            _ = wire.readBytesSlice(payload, &pos) catch return null;
            _ = wire.readBytesSlice(payload, &pos) catch return null;
            if (pos + 9 > payload.len) return null;
            pos += 8;
            const has_gen = payload[pos] != 0;
            pos += 1;
            if (has_gen) {
                if (pos + 8 > payload.len) return null;
                pos += 8;
            }
            if (pos + 1 > payload.len) return null;
            pos += 1; // op
            break :blk wire.readBytesSlice(payload, &pos) catch return null;
        },
        .tx_req => {
            // client_id, mutation_id, base_rev(8), partition_id
            _ = wire.readBytesSlice(payload, &pos) catch return null;
            _ = wire.readBytesSlice(payload, &pos) catch return null;
            if (pos + 8 > payload.len) return null;
            pos += 8;
            const pid = wire.readBytesSlice(payload, &pos) catch return null;
            return model.fnv1a64(pid);
        },
        .query_req, .subscribe_req => wire.readBytesSlice(payload, &pos) catch return null,
        .sync_pull_req => {
            const pid = wire.readBytesSlice(payload, &pos) catch return null;
            return model.fnv1a64(pid);
        },
        else => return null,
    };

    // Hash the first two path segments (e.g. "/orgs/acme") as partition locality key
    if (raw_key.len == 0 or raw_key[0] != '/') return model.fnv1a64(raw_key);
    var slashes: usize = 0;
    var cut: usize = raw_key.len;
    for (raw_key, 0..) |ch, idx| {
        if (ch == '/') {
            slashes += 1;
            if (slashes == 3) {
                cut = idx;
                break;
            }
        }
    }
    return model.fnv1a64(raw_key[0..cut]);
}

fn skipJsonWs(s: []const u8, pos: *usize) void {
    while (pos.* < s.len and (s[pos.*] == ' ' or s[pos.*] == '\t' or s[pos.*] == '\r' or s[pos.*] == '\n')) : (pos.* += 1) {}
}

fn skipJsonString(s: []const u8, pos: *usize) bool {
    if (pos.* >= s.len or s[pos.*] != '"') return false;
    pos.* += 1;
    while (pos.* < s.len) {
        const ch = s[pos.*];
        pos.* += 1;
        if (ch == '\\') {
            if (pos.* >= s.len) return false;
            pos.* += 1;
        } else if (ch == '"') {
            return true;
        }
    }
    return false;
}

fn skipJsonValue(s: []const u8, pos: *usize) bool {
    skipJsonWs(s, pos);
    if (pos.* >= s.len) return false;
    switch (s[pos.*]) {
        '"' => return skipJsonString(s, pos),
        '{', '[' => {
            var depth: usize = 0;
            while (pos.* < s.len) {
                const ch = s[pos.*];
                if (ch == '"') {
                    if (!skipJsonString(s, pos)) return false;
                    continue;
                }
                if (ch == '{' or ch == '[') {
                    depth += 1;
                } else if (ch == '}' or ch == ']') {
                    depth -= 1;
                    pos.* += 1;
                    if (depth == 0) return true;
                    continue;
                }
                pos.* += 1;
            }
            return false;
        },
        else => {
            const start = pos.*;
            while (pos.* < s.len) {
                switch (s[pos.*]) {
                    ',', '}', ']', ' ', '\t', '\r', '\n' => break,
                    else => pos.* += 1,
                }
            }
            return pos.* > start;
        },
    }
}

/// Zero-allocation top-level JSON object field lookup (returns raw value slice).
fn findJsonObjectFieldValue(obj_json: []const u8, target_key: []const u8) ?[]const u8 {
    var pos: usize = 0;
    skipJsonWs(obj_json, &pos);
    if (pos >= obj_json.len or obj_json[pos] != '{') return null;
    pos += 1;
    while (true) {
        skipJsonWs(obj_json, &pos);
        if (pos >= obj_json.len or obj_json[pos] == '}') return null;
        if (obj_json[pos] != '"') return null;
        const key_start = pos + 1;
        if (!skipJsonString(obj_json, &pos)) return null;
        const key_raw = obj_json[key_start .. pos - 1];
        skipJsonWs(obj_json, &pos);
        if (pos >= obj_json.len or obj_json[pos] != ':') return null;
        pos += 1;
        skipJsonWs(obj_json, &pos);
        const val_start = pos;
        if (!skipJsonValue(obj_json, &pos)) return null;
        const val_end = pos;
        if (std.mem.eql(u8, key_raw, target_key)) {
            return obj_json[val_start..val_end];
        }
        skipJsonWs(obj_json, &pos);
        if (pos < obj_json.len and obj_json[pos] == ',') {
            pos += 1;
            continue;
        }
        return null;
    }
}

fn unquoteSimpleJsonString(val_raw: []const u8) ?[]const u8 {
    if (val_raw.len < 2 or val_raw[0] != '"' or val_raw[val_raw.len - 1] != '"') return null;
    const inner = val_raw[1 .. val_raw.len - 1];
    if (inner.len == 0) return null;
    if (std.mem.findScalar(u8, inner, '\\') != null) return null;
    return inner;
}

/// Extracts a zero-allocation partition locality hash from JSON `/admin/mutate` (`"path"`)
/// or `/admin/query` (`"collection"` or `"collection_group"."scope_prefix"`) bodies so Multi-Raft
/// Gateway routes stick straight to the exact shard leader on hop 1 (and pool across up to 16 parallel CoreRPC sockets).
fn extractJsonAdminRouteHash(action_raw: u8, json_body: []const u8) ?u64 {
    const act = std.enums.fromInt(http_ws.AdminSecurityAction, action_raw) orelse return null;
    const is_doc_path = (act == .json_mutate);
    const raw: []const u8 = switch (act) {
        .json_mutate => blk_m: {
            const pv = findJsonObjectFieldValue(json_body, "path") orelse return null;
            break :blk_m unquoteSimpleJsonString(pv) orelse return null;
        },
        .json_query => blk_q: {
            if (findJsonObjectFieldValue(json_body, "collection_group")) |cg_val| {
                // Only extract scope_prefix from inside the top-level collection_group object.
                const sp_val = findJsonObjectFieldValue(cg_val, "scope_prefix") orelse return null;
                break :blk_q unquoteSimpleJsonString(sp_val) orelse return null;
            }
            const col_val = findJsonObjectFieldValue(json_body, "collection") orelse return null;
            break :blk_q unquoteSimpleJsonString(col_val) orelse return null;
        },
        else => return null,
    };
    if (raw[0] != '/') return model.fnv1a64(raw);

    // Count segments: 2-segment doc "/col/id" -> "/col"; 3+-segment "/orgs/acme/..." -> "/orgs/acme"
    var slash_positions: [4]usize = undefined;
    var n_slashes: usize = 0;
    for (raw, 0..) |ch, idx| {
        if (ch == '/' and n_slashes < slash_positions.len) {
            slash_positions[n_slashes] = idx;
            n_slashes += 1;
        }
    }
    const cut: usize = if (n_slashes >= 3)
        slash_positions[2]
    else if (is_doc_path and n_slashes == 2)
        slash_positions[1]
    else
        raw.len;
    return model.fnv1a64(raw[0..cut]);
}

fn sliceContainsEndpoint(list: []const []const u8, ep: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, ep)) return true;
    }
    return false;
}

fn isNotLeaderErrorFrame(frame_bytes: []const u8) bool {
    const hdr = wire.FrameHeader.decode(frame_bytes) catch return false;
    if (hdr.msg_type != .error_resp) return false;
    if (frame_bytes.len < wire.header_size + 2) return false;
    const code = std.mem.readInt(u16, frame_bytes[wire.header_size..][0..2], .little);
    return code == @backingInt(model.ErrorCode.not_leader);
}

pub const ParsedHttpHead = http_codec.ParsedHttpHead;
const hasInvalidLineEndingInHeader = http_codec.hasInvalidLineEndingInHeader;
pub const parseHttpHead = http_codec.parseHttpHead;
const extractQueryParamGateway = http_codec.extractQueryParam;
const consumePrefix = http_codec.consumePrefix;

/// Extracts the returned record count from a wire `QueryResp` frame for Gateway metrics.
/// Wire `QueryResp` layout: `[snapshot_rev: u64][database_epoch: u64][count: u64][items_len: u32]...`
/// Because `QueryResp` does not carry `records_scanned` on the wire, `scanned` is reported truthfully
/// as `0` (authoritative `records_scanned` telemetry is recorded on Core where the query executes)
/// rather than fabricating `scanned == returned`, which would mask scan amplification.
fn extractQueryRespCounts(frame_bytes: []const u8) struct { scanned: u64, returned: u64 } {
    if (frame_bytes.len < wire.header_size + 28) {
        return .{ .scanned = 0, .returned = 0 };
    }
    const base = wire.header_size;
    const count = std.mem.readInt(u64, frame_bytes[base + 16 ..][0..8], .little);
    const items_len = std.mem.readInt(u32, frame_bytes[base + 24 ..][0..4], .little);
    const returned = @max(count, @as(u64, items_len));
    return .{ .scanned = 0, .returned = returned };
}

pub fn loadJwksFromUrl(
    allocator: Allocator,
    io: std.Io,
    jwks: *JwksCache,
    url: []const u8,
    now_ns: i64,
) !void {
    _ = try jwks_fetcher_mod.loadJwksIntoCache(allocator, io, jwks, url, now_ns, jwks_fetcher_mod.default_ttl_ns);
}

test "extractQueryRespCounts reports truthful returned count without fabricating records_scanned" {
    const testing = std.testing;
    var payload: [28]u8 = undefined;
    std.mem.writeInt(u64, payload[0..8], 42, .little); // snapshot_rev
    std.mem.writeInt(u64, payload[8..16], 1, .little); // database_epoch
    std.mem.writeInt(u64, payload[16..24], 7, .little); // count
    std.mem.writeInt(u32, payload[24..28], 7, .little); // items_len

    const frame = try wire.encodeFrame(testing.allocator, .query_resp, 0, 1, &payload);
    defer testing.allocator.free(frame);

    const counts = extractQueryRespCounts(frame);
    try testing.expectEqual(@as(u64, 0), counts.scanned);
    try testing.expectEqual(@as(u64, 7), counts.returned);
}

test "Gateway parseHttpHead strictly rejects Transfer-Encoding, duplicate Content-Length, obs-fold, bare LF/CR, and malformed headers" {
    const testing = std.testing;

    // Valid HTTP/1.1 request with Content-Length and Bearer token
    const ok_req = try parseHttpHead(
        "POST /v1/rpc?foo=bar HTTP/1.1\r\n" ++
            "Host: localhost:7654\r\n" ++
            "Content-Length: 42\r\n" ++
            "Authorization: Bearer tok123\r\n\r\n",
    );
    try testing.expectEqualStrings("POST", ok_req.method);
    try testing.expectEqualStrings("/v1/rpc", ok_req.path_no_query);
    try testing.expectEqualStrings("foo=bar", ok_req.query);
    try testing.expectEqual(@as(usize, 42), ok_req.content_length);
    try testing.expectEqualStrings("tok123", ok_req.bearer_token.?);

    // Reject Transfer-Encoding (CL.TE / TE.CL / TE.TE smuggling)
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\ntransfer-encoding: chunked\r\n\r\n"),
    );

    // Reject duplicate Content-Length (both conflicting and identical)
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"),
    );

    // Reject obs-fold (lines starting with SP or HTAB)
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\r\nHost: localhost\r\n folded-continuation\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\tfolded-tab\r\n\r\n"),
    );

    // Reject bare LF and bare CR
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\nHost: localhost\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\r\nHost: localhost\rX-Bad: 1\r\n\r\n"),
    );
    try testing.expect(hasInvalidLineEndingInHeader("GET /healthz HTTP/1.1\nHost: localhost"));
    try testing.expect(hasInvalidLineEndingInHeader("GET /healthz HTTP/1.1\rHost: localhost"));

    // Reject whitespace before ':', empty header name, missing ':', non-numeric/negative Content-Length
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nContent-Length : 5\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\r\n: empty-name\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\r\nMalformedNoColon\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nContent-Length: -5\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nContent-Length: +5\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nContent-Length: 12abc\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /healthz HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
    );
}

test "GatewayServer.create refuses allow_anonymous_dev on non-loopback address without unsafe_dev_bind" {
    const testing = std.testing;

    // 1. Non-loopback + allow_anonymous_dev without unsafe_dev_bind MUST fail closed
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--dev", "--listen=0.0.0.0:0" },
            null,
        );
        defer cfg.deinit();
        try testing.expectError(
            error.UnsafeDevBind,
            GatewayServer.create(testing.allocator, testing.io, cfg, .{}),
        );
    }

    // 2. Loopback + allow_anonymous_dev succeeds
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--dev", "--listen=127.0.0.1:0" },
            null,
        );
        defer cfg.deinit();
        const gw = try GatewayServer.create(testing.allocator, testing.io, cfg, .{});
        gw.destroy();
    }

    // 3. Explicit --unsafe-dev-bind overrides the guard when intentionally requested
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--dev", "--listen=0.0.0.0:0", "--unsafe-dev-bind" },
            null,
        );
        defer cfg.deinit();
        const gw = try GatewayServer.create(testing.allocator, testing.io, cfg, .{});
        gw.destroy();
    }

    // 4. Non-loopback core_endpoints without >=32B gateway secret MUST fail closed
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--listen=127.0.0.1:0", "--core-endpoints=10.0.0.10:7655" },
            null,
        );
        defer cfg.deinit();
        try testing.expectError(
            error.InsecureClusterSecret,
            GatewayServer.create(testing.allocator, testing.io, cfg, .{}),
        );
    }
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--listen=127.0.0.1:0", "--core-endpoints=10.0.0.10:7655", "--gateway-secret=too-short" },
            null,
        );
        defer cfg.deinit();
        try testing.expectError(
            error.InsecureClusterSecret,
            GatewayServer.create(testing.allocator, testing.io, cfg, .{}),
        );
    }

    // 5. Symmetric HS256 secret on Gateway MUST fail closed without --unsafe-gateway-hs256
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--listen=127.0.0.1:0", "--jwt-hs256-secret=gateway-hs256-secret-at-least-32-bytes" },
            null,
        );
        defer cfg.deinit();
        try testing.expectError(
            error.UnsafeGatewayHs256,
            GatewayServer.create(testing.allocator, testing.io, cfg, .{}),
        );
    }
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--listen=127.0.0.1:0", "--jwt-hs256-secret=gateway-hs256-secret-at-least-32-bytes", "--unsafe-gateway-hs256" },
            null,
        );
        defer cfg.deinit();
        const gw = try GatewayServer.create(testing.allocator, testing.io, cfg, .{});
        gw.destroy();
    }
}

test "extractJsonAdminRouteHash ignores scope_prefix inside filter values and scopes to collection_group" {
    const testing = std.testing;
    const query_act = @backingInt(http_ws.AdminSecurityAction.json_query);

    // Normal collection query with `"scope_prefix"` in a filter string must still route by `"collection"`
    const normal_body =
        \\{"collection":"/orgs/acme/posts","filters":[{"field":"note","op":"==","value":"\"scope_prefix\":\"/orgs/evil\""}]}
    ;
    const h_normal = extractJsonAdminRouteHash(query_act, normal_body);
    try testing.expectEqual(@as(?u64, model.fnv1a64("/orgs/acme")), h_normal);

    // Scoped collection_group query routes by collection_group.scope_prefix
    const cg_scoped =
        \\{"collection_group":{"collection_id":"comments","scope_prefix":"/orgs/beta/projects"}}
    ;
    const h_scoped = extractJsonAdminRouteHash(query_act, cg_scoped);
    try testing.expectEqual(@as(?u64, model.fnv1a64("/orgs/beta")), h_scoped);

    // Unscoped collection_group query with `"scope_prefix"` in a filter value returns null
    const cg_unscoped =
        \\{"collection_group":"comments","filters":[{"field":"scope_prefix","op":"==","value":"/orgs/evil"}]}
    ;
    const h_unscoped = extractJsonAdminRouteHash(query_act, cg_unscoped);
    try testing.expectEqual(@as(?u64, null), h_unscoped);
}
