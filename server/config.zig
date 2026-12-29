const std = @import("std");
const Allocator = std.mem.Allocator;
const logger = @import("logger.zig");

pub const LogFormat = logger.Format;

pub const ServerMode = enum {
    single_node,
    core,
    gateway,

    pub fn fromString(s: []const u8) error{InvalidMode}!ServerMode {
        if (std.mem.eql(u8, s, "single-node") or std.mem.eql(u8, s, "single_node")) return .single_node;
        if (std.mem.eql(u8, s, "core")) return .core;
        if (std.mem.eql(u8, s, "gateway")) return .gateway;
        return error.InvalidMode;
    }

    pub fn toString(self: ServerMode) []const u8 {
        return switch (self) {
            .single_node => "single-node",
            .core => "core",
            .gateway => "gateway",
        };
    }
};

pub const ParseDiagnostic = struct {
    source: enum { flag, env } = .flag,
    name_buf: [128]u8 = @splat(0),
    name_len: usize = 0,
    val_buf: [256]u8 = @splat(0),
    val_len: usize = 0,
    detail_buf: [256]u8 = @splat(0),
    detail_len: usize = 0,

    pub fn set(self: *ParseDiagnostic, source: @TypeOf(self.source), name: []const u8, val: []const u8, detail: []const u8) void {
        self.source = source;
        self.name_len = @min(name.len, self.name_buf.len);
        @memcpy(self.name_buf[0..self.name_len], name[0..self.name_len]);
        self.val_len = @min(val.len, self.val_buf.len);
        @memcpy(self.val_buf[0..self.val_len], val[0..self.val_len]);
        self.detail_len = @min(detail.len, self.detail_buf.len);
        @memcpy(self.detail_buf[0..self.detail_len], detail[0..self.detail_len]);
    }

    pub fn nameSlice(self: *const ParseDiagnostic) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    pub fn valueSlice(self: *const ParseDiagnostic) []const u8 {
        return self.val_buf[0..self.val_len];
    }

    pub fn detailSlice(self: *const ParseDiagnostic) []const u8 {
        return self.detail_buf[0..self.detail_len];
    }

    pub fn formatMessage(self: *const ParseDiagnostic, buf: []u8) []const u8 {
        const src_label: []const u8 = if (self.source == .env) "env var" else "flag";
        if (self.val_len > 0) {
            return std.fmt.bufPrint(
                buf,
                "invalid {s} '{s}' (value='{s}'): {s}",
                .{ src_label, self.nameSlice(), self.valueSlice(), self.detailSlice() },
            ) catch self.detailSlice();
        }
        return std.fmt.bufPrint(
            buf,
            "invalid {s} '{s}': {s}",
            .{ src_label, self.nameSlice(), self.detailSlice() },
        ) catch self.detailSlice();
    }
};

pub const ServerConfig = struct {
    allocator: Allocator,
    mode: ServerMode = .single_node,
    data_dir: []u8,
    listen: []u8,
    core_rpc_listen: []u8,
    raft_listen: []u8,
    archive_endpoint: []u8,
    archive_bucket: []u8,
    archive_signing_key: []u8,
    archive_bearer_token: []u8,
    archive_access_key_id: []u8,
    archive_secret_access_key: []u8,
    archive_region: []u8,
    archive_session_token: []u8,
    restore_root: []u8,
    allowed_origins: []u8,
    jwks_url: []u8,
    jwt_issuer: []u8,
    jwt_audience: []u8,
    jwt_hs256_secret: []u8,
    cluster_secret: []u8,
    cluster_secret_prev: []u8,
    gateway_secret: []u8,
    gateway_secret_prev: []u8,
    raft_secret: []u8,
    raft_secret_prev: []u8,
    node_id: []u8,
    peers: [][]u8,
    core_endpoints: [][]u8,
    raft_groups: u32 = 1,
    raft_enabled: bool = false,
    raft_enabled_explicit: bool = false,
    backup_interval_sec: u64 = 0,
    gc_interval_sec: u64 = 0,
    gc_retention_sec: u64 = 86400,
    allow_anonymous_dev: bool = false,
    unsafe_dev_bind: bool = false,
    unsafe_gateway_hs256: bool = false,
    metrics_require_auth: bool = false,
    dev_mode: bool = false,
    unindexed_scan_threshold: u32 = 0,
    log_format: LogFormat = .json,
    show_help: bool = false,
    ws_max_pending_bytes: usize = 1048576,
    ws_max_subs_per_conn: usize = 256,
    ws_idle_timeout_sec: u64 = 3600,
    ws_auth_deadline_ms: u32 = 5_000,
    block_cache_mb: u32 = 32,

    pub fn effectiveGatewaySecret(self: *const ServerConfig) []const u8 {
        return if (self.gateway_secret.len > 0) self.gateway_secret else self.cluster_secret;
    }

    pub fn effectiveGatewaySecretPrev(self: *const ServerConfig) []const u8 {
        return if (self.gateway_secret_prev.len > 0) self.gateway_secret_prev else self.cluster_secret_prev;
    }

    pub fn effectiveRaftSecret(self: *const ServerConfig) []const u8 {
        return if (self.raft_secret.len > 0) self.raft_secret else self.cluster_secret;
    }

    pub fn effectiveRaftSecretPrev(self: *const ServerConfig) []const u8 {
        return if (self.raft_secret_prev.len > 0) self.raft_secret_prev else self.cluster_secret_prev;
    }

    pub fn initDefault(allocator: Allocator) Allocator.Error!ServerConfig {
        const data_dir = try allocator.dupe(u8, "./zdb_data");
        errdefer allocator.free(data_dir);
        const listen = try allocator.dupe(u8, "127.0.0.1:7654");
        errdefer allocator.free(listen);
        const core_rpc_listen = try allocator.dupe(u8, "127.0.0.1:7655");
        errdefer allocator.free(core_rpc_listen);
        const raft_listen = try allocator.dupe(u8, "127.0.0.1:7656");
        errdefer allocator.free(raft_listen);
        const archive_endpoint = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_endpoint);
        const archive_bucket = try allocator.dupe(u8, "zdb-backups");
        errdefer allocator.free(archive_bucket);
        const archive_signing_key = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_signing_key);
        const archive_bearer_token = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_bearer_token);
        const archive_access_key_id = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_access_key_id);
        const archive_secret_access_key = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_secret_access_key);
        const archive_region = try allocator.dupe(u8, "us-east-1");
        errdefer allocator.free(archive_region);
        const archive_session_token = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_session_token);
        const restore_root = try allocator.dupe(u8, "");
        errdefer allocator.free(restore_root);
        const allowed_origins = try allocator.dupe(u8, "");
        errdefer allocator.free(allowed_origins);
        const jwks_url = try allocator.dupe(u8, "");
        errdefer allocator.free(jwks_url);
        const jwt_issuer = try allocator.dupe(u8, "");
        errdefer allocator.free(jwt_issuer);
        const jwt_audience = try allocator.dupe(u8, "");
        errdefer allocator.free(jwt_audience);
        const jwt_hs256_secret = try allocator.dupe(u8, "");
        errdefer allocator.free(jwt_hs256_secret);
        const cluster_secret = try allocator.dupe(u8, "");
        errdefer allocator.free(cluster_secret);
        const cluster_secret_prev = try allocator.dupe(u8, "");
        errdefer allocator.free(cluster_secret_prev);
        const gateway_secret = try allocator.dupe(u8, "");
        errdefer allocator.free(gateway_secret);
        const gateway_secret_prev = try allocator.dupe(u8, "");
        errdefer allocator.free(gateway_secret_prev);
        const raft_secret = try allocator.dupe(u8, "");
        errdefer allocator.free(raft_secret);
        const raft_secret_prev = try allocator.dupe(u8, "");
        errdefer allocator.free(raft_secret_prev);
        const node_id = try allocator.dupe(u8, "node-1");
        errdefer allocator.free(node_id);

        return .{
            .allocator = allocator,
            .data_dir = data_dir,
            .listen = listen,
            .core_rpc_listen = core_rpc_listen,
            .raft_listen = raft_listen,
            .archive_endpoint = archive_endpoint,
            .archive_bucket = archive_bucket,
            .archive_signing_key = archive_signing_key,
            .archive_bearer_token = archive_bearer_token,
            .archive_access_key_id = archive_access_key_id,
            .archive_secret_access_key = archive_secret_access_key,
            .archive_region = archive_region,
            .archive_session_token = archive_session_token,
            .restore_root = restore_root,
            .allowed_origins = allowed_origins,
            .jwks_url = jwks_url,
            .jwt_issuer = jwt_issuer,
            .jwt_audience = jwt_audience,
            .jwt_hs256_secret = jwt_hs256_secret,
            .cluster_secret = cluster_secret,
            .cluster_secret_prev = cluster_secret_prev,
            .gateway_secret = gateway_secret,
            .gateway_secret_prev = gateway_secret_prev,
            .raft_secret = raft_secret,
            .raft_secret_prev = raft_secret_prev,
            .node_id = node_id,
            .peers = try allocator.alloc([]u8, 0),
            .core_endpoints = try allocator.alloc([]u8, 0),
        };
    }

    pub fn deinit(self: *ServerConfig) void {
        self.allocator.free(self.data_dir);
        self.allocator.free(self.listen);
        self.allocator.free(self.core_rpc_listen);
        self.allocator.free(self.raft_listen);
        self.allocator.free(self.archive_endpoint);
        self.allocator.free(self.archive_bucket);
        if (self.archive_signing_key.len > 0) std.crypto.secureZero(u8, self.archive_signing_key);
        self.allocator.free(self.archive_signing_key);
        if (self.archive_bearer_token.len > 0) std.crypto.secureZero(u8, self.archive_bearer_token);
        self.allocator.free(self.archive_bearer_token);
        if (self.archive_access_key_id.len > 0) std.crypto.secureZero(u8, self.archive_access_key_id);
        self.allocator.free(self.archive_access_key_id);
        if (self.archive_secret_access_key.len > 0) std.crypto.secureZero(u8, self.archive_secret_access_key);
        self.allocator.free(self.archive_secret_access_key);
        self.allocator.free(self.archive_region);
        if (self.archive_session_token.len > 0) std.crypto.secureZero(u8, self.archive_session_token);
        self.allocator.free(self.archive_session_token);
        self.allocator.free(self.restore_root);
        self.allocator.free(self.allowed_origins);
        self.allocator.free(self.jwks_url);
        self.allocator.free(self.jwt_issuer);
        self.allocator.free(self.jwt_audience);
        if (self.jwt_hs256_secret.len > 0) std.crypto.secureZero(u8, self.jwt_hs256_secret);
        self.allocator.free(self.jwt_hs256_secret);
        if (self.cluster_secret.len > 0) std.crypto.secureZero(u8, self.cluster_secret);
        self.allocator.free(self.cluster_secret);
        if (self.cluster_secret_prev.len > 0) std.crypto.secureZero(u8, self.cluster_secret_prev);
        self.allocator.free(self.cluster_secret_prev);
        if (self.gateway_secret.len > 0) std.crypto.secureZero(u8, self.gateway_secret);
        self.allocator.free(self.gateway_secret);
        if (self.gateway_secret_prev.len > 0) std.crypto.secureZero(u8, self.gateway_secret_prev);
        self.allocator.free(self.gateway_secret_prev);
        if (self.raft_secret.len > 0) std.crypto.secureZero(u8, self.raft_secret);
        self.allocator.free(self.raft_secret);
        if (self.raft_secret_prev.len > 0) std.crypto.secureZero(u8, self.raft_secret_prev);
        self.allocator.free(self.raft_secret_prev);
        self.allocator.free(self.node_id);
        freeStringList(self.allocator, self.peers);
        freeStringList(self.allocator, self.core_endpoints);
    }

    pub const ValidationError = error{
        UnsafeDevBind,
        UnsafeGatewayHs256,
        MetricsAuthRequiresJwtVerifier,
        WeakJwtSecret,
    };

    pub fn validate(self: *const ServerConfig) ValidationError!void {
        if (self.allow_anonymous_dev and !self.unsafe_dev_bind and !isLoopbackListenAddr(self.listen)) {
            return error.UnsafeDevBind;
        }
        if (self.mode == .gateway and self.jwt_hs256_secret.len > 0 and !self.unsafe_gateway_hs256) {
            return error.UnsafeGatewayHs256;
        }
        if (self.metrics_require_auth and !self.allow_anonymous_dev and
            self.jwt_hs256_secret.len == 0 and self.jwks_url.len == 0)
        {
            return error.MetricsAuthRequiresJwtVerifier;
        }
        if (!self.allow_anonymous_dev and self.jwt_hs256_secret.len > 0 and self.jwt_hs256_secret.len < 32) {
            return error.WeakJwtSecret;
        }
    }

    pub const ParseError = Allocator.Error || error{
        InvalidMode,
        InvalidFlag,
        MissingFlagValue,
        InvalidPort,
        InvalidNumber,
        InvalidBool,
        InvalidLogFormat,
        SecretFileReadFailed,
    };

    pub const ConfigError = ParseError || ValidationError;

    const ParseState = struct {
        explicit_allow_anon: bool = false,
        explicit_unindexed_threshold: bool = false,
        explicit_log_format: bool = false,
        explicit_listen: bool = false,
        port_from_env: ?u16 = null,
        node_id_explicit: bool = false,
        node_id_from_pod_name: bool = false,
    };

    pub fn parseFromProcess(
        allocator: Allocator,
        args: std.process.Args,
        env_map: *const std.process.Environ.Map,
    ) ParseError!ServerConfig {
        return parseFromProcessWithDiagnostics(allocator, args, env_map, null);
    }

    pub fn parseFromProcessWithDiagnostics(
        allocator: Allocator,
        args: std.process.Args,
        env_map: *const std.process.Environ.Map,
        diag: ?*ParseDiagnostic,
    ) ParseError!ServerConfig {
        var argv_list: std.ArrayList([]const u8) = .empty;
        defer argv_list.deinit(allocator);

        var it = args.iterate();
        // Skip argv[0]
        _ = it.next();
        while (it.next()) |arg| {
            try argv_list.append(allocator, arg);
        }

        return parseSliceWithDiagnostics(allocator, argv_list.items, env_map, diag);
    }

    pub fn parseSlice(
        allocator: Allocator,
        argv: []const []const u8,
        env_map: ?*const std.process.Environ.Map,
    ) ParseError!ServerConfig {
        return parseSliceWithDiagnostics(allocator, argv, env_map, null);
    }

    pub fn parseSliceWithDiagnostics(
        allocator: Allocator,
        argv: []const []const u8,
        env_map: ?*const std.process.Environ.Map,
        diag: ?*ParseDiagnostic,
    ) ParseError!ServerConfig {
        var cfg = try initDefault(allocator);
        errdefer cfg.deinit();

        var state = ParseState{};

        // Quick scan for --help / -h before validating env vars so `--help` always works
        for (argv) |arg| {
            if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
                cfg.show_help = true;
                return cfg;
            }
        }

        if (env_map) |env| {
            try applyEnv(&cfg, env, &state, diag);
        }
        try applyArgs(&cfg, argv, &state, diag);

        // Apply --dev defaults unless explicitly overridden by env or CLI flags
        if (cfg.dev_mode) {
            if (!state.explicit_allow_anon) {
                cfg.allow_anonymous_dev = true;
            }
            if (!state.explicit_unindexed_threshold) {
                cfg.unindexed_scan_threshold = 1000;
            }
            if (!state.explicit_log_format) {
                cfg.log_format = .pretty;
            }
        }

        // Apply PORT= env var after --dev / allow_anonymous_dev resolution so dev mode binds loopback.
        if (state.port_from_env) |port| {
            if (!state.explicit_listen) {
                const bind_host: []const u8 = if (cfg.dev_mode or cfg.allow_anonymous_dev) "127.0.0.1" else "0.0.0.0";
                const new_listen = try std.fmt.allocPrint(cfg.allocator, "{s}:{d}", .{ bind_host, port });
                cfg.allocator.free(cfg.listen);
                cfg.listen = new_listen;
            }
        }

        // Normalize K8s StatefulSet pod names (e.g., `zdb-core-0` -> peer ID `"1"` or 1-based ordinal)
        try resolveStatefulSetNodeId(&cfg, state);

        return cfg;
    }

    fn recordDiag(
        diag: ?*ParseDiagnostic,
        source: enum { flag, env },
        name: []const u8,
        val: []const u8,
        detail: []const u8,
    ) void {
        if (diag) |d| {
            d.set(if (source == .env) .env else .flag, name, val, detail);
        }
    }

    fn applyEnv(
        cfg: *ServerConfig,
        env: *const std.process.Environ.Map,
        state: *ParseState,
        diag: ?*ParseDiagnostic,
    ) ParseError!void {
        if (env.get("ZDB_MODE")) |v| {
            cfg.mode = ServerMode.fromString(v) catch {
                recordDiag(diag, .env, "ZDB_MODE", v, "expected single-node, core, or gateway");
                return error.InvalidMode;
            };
        }
        if (env.get("ZDB_DATA_DIR")) |v| {
            try replaceString(cfg.allocator, &cfg.data_dir, v);
        }
        if (env.get("ZDB_HTTP_ADDR")) |v| {
            try replaceString(cfg.allocator, &cfg.listen, v);
            state.explicit_listen = true;
        }
        if (!state.explicit_listen) {
            if (env.get("PORT")) |port_str| {
                const port = std.fmt.parseInt(u16, port_str, 10) catch {
                    recordDiag(diag, .env, "PORT", port_str, "expected TCP port integer 0..65535");
                    return error.InvalidPort;
                };
                state.port_from_env = port;
            }
        }
        if (env.get("ZDB_CORE_RPC_ADDR")) |v| {
            try replaceString(cfg.allocator, &cfg.core_rpc_listen, v);
        }
        if (env.get("ZDB_RAFT_ADDR")) |v| {
            try replaceString(cfg.allocator, &cfg.raft_listen, v);
        }
        if (env.get("ZDB_NODE_ID")) |v| {
            if (v.len > 0) {
                try replaceString(cfg.allocator, &cfg.node_id, v);
                state.node_id_explicit = true;
            }
        } else if (env.get("ZDB_RAFT_NODE_ID")) |v| {
            if (v.len > 0) {
                try replaceString(cfg.allocator, &cfg.node_id, v);
                state.node_id_explicit = true;
            }
        } else if (env.get("POD_NAME")) |v| {
            if (v.len > 0) {
                try replaceString(cfg.allocator, &cfg.node_id, v);
                state.node_id_from_pod_name = true;
            }
        }
        if (env.get("ZDB_PEERS")) |v| {
            try replaceList(cfg.allocator, &cfg.peers, v);
        }
        if (env.get("ZDB_RAFT_PEERS")) |v| {
            try replaceList(cfg.allocator, &cfg.peers, v);
        }
        if (env.get("ZDB_RAFT_ENABLED")) |v| {
            cfg.raft_enabled = try parseBoolChecked(v, .env, "ZDB_RAFT_ENABLED", diag);
            cfg.raft_enabled_explicit = true;
        }
        if (env.get("ZDB_CORE_ENDPOINTS")) |v| {
            try replaceList(cfg.allocator, &cfg.core_endpoints, v);
        }
        if (env.get("ZDB_ARCHIVE_ENDPOINT")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_endpoint, v);
        }
        if (env.get("ZDB_ARCHIVE_BUCKET")) |v| {
            if (v.len > 0) try replaceString(cfg.allocator, &cfg.archive_bucket, v);
        }
        if (env.get("ZDB_ARCHIVE_SIGNING_KEY")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_signing_key, v);
        }
        if (env.get("ZDB_ARCHIVE_SIGNING_KEY_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.archive_signing_key, v, .env, "ZDB_ARCHIVE_SIGNING_KEY_FILE", diag);
        }
        if (env.get("ZDB_ARCHIVE_BEARER_TOKEN")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_bearer_token, v);
        }
        if (env.get("ZDB_ARCHIVE_ACCESS_KEY_ID") orelse env.get("AWS_ACCESS_KEY_ID")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_access_key_id, v);
        }
        if (env.get("ZDB_ARCHIVE_SECRET_ACCESS_KEY") orelse env.get("AWS_SECRET_ACCESS_KEY")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_secret_access_key, v);
        }
        if (env.get("ZDB_ARCHIVE_REGION") orelse env.get("AWS_REGION")) |v| {
            if (v.len > 0) try replaceString(cfg.allocator, &cfg.archive_region, v);
        }
        if (env.get("ZDB_ARCHIVE_SESSION_TOKEN") orelse env.get("AWS_SESSION_TOKEN")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_session_token, v);
        }
        if (env.get("ZDB_RESTORE_ROOT")) |v| {
            try replaceString(cfg.allocator, &cfg.restore_root, v);
        }
        if (env.get("ZDB_ALLOWED_ORIGINS")) |v| {
            try replaceString(cfg.allocator, &cfg.allowed_origins, v);
        }
        if (env.get("ZDB_JWKS_URL")) |v| {
            try replaceString(cfg.allocator, &cfg.jwks_url, v);
        }
        if (env.get("ZDB_JWT_ISSUER")) |v| {
            try replaceString(cfg.allocator, &cfg.jwt_issuer, v);
        }
        if (env.get("ZDB_JWT_AUDIENCE")) |v| {
            try replaceString(cfg.allocator, &cfg.jwt_audience, v);
        }
        if (env.get("ZDB_JWT_HS256_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.jwt_hs256_secret, v);
        }
        if (env.get("ZDB_JWT_HS256_SECRET_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.jwt_hs256_secret, v, .env, "ZDB_JWT_HS256_SECRET_FILE", diag);
        }
        if (env.get("ZDB_CLUSTER_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.cluster_secret, v);
        }
        if (env.get("ZDB_CLUSTER_SECRET_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.cluster_secret, v, .env, "ZDB_CLUSTER_SECRET_FILE", diag);
        }
        if (env.get("ZDB_CLUSTER_SECRET_PREV")) |v| {
            try replaceString(cfg.allocator, &cfg.cluster_secret_prev, v);
        }
        if (env.get("ZDB_CLUSTER_SECRET_PREV_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.cluster_secret_prev, v, .env, "ZDB_CLUSTER_SECRET_PREV_FILE", diag);
        }
        if (env.get("ZDB_GATEWAY_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.gateway_secret, v);
        }
        if (env.get("ZDB_GATEWAY_SECRET_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.gateway_secret, v, .env, "ZDB_GATEWAY_SECRET_FILE", diag);
        }
        if (env.get("ZDB_GATEWAY_SECRET_PREV")) |v| {
            try replaceString(cfg.allocator, &cfg.gateway_secret_prev, v);
        }
        if (env.get("ZDB_GATEWAY_SECRET_PREV_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.gateway_secret_prev, v, .env, "ZDB_GATEWAY_SECRET_PREV_FILE", diag);
        }
        if (env.get("ZDB_RAFT_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.raft_secret, v);
        }
        if (env.get("ZDB_RAFT_SECRET_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.raft_secret, v, .env, "ZDB_RAFT_SECRET_FILE", diag);
        }
        if (env.get("ZDB_RAFT_SECRET_PREV")) |v| {
            try replaceString(cfg.allocator, &cfg.raft_secret_prev, v);
        }
        if (env.get("ZDB_RAFT_SECRET_PREV_FILE")) |v| {
            try replaceStringFromSecretFile(cfg.allocator, &cfg.raft_secret_prev, v, .env, "ZDB_RAFT_SECRET_PREV_FILE", diag);
        }
        if (env.get("ZDB_WS_AUTH_DEADLINE_MS")) |v| {
            cfg.ws_auth_deadline_ms = std.fmt.parseInt(u32, v, 10) catch {
                recordDiag(diag, .env, "ZDB_WS_AUTH_DEADLINE_MS", v, "expected unsigned 32-bit integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_RAFT_GROUPS")) |v| {
            const g = std.fmt.parseInt(u32, v, 10) catch {
                recordDiag(diag, .env, "ZDB_RAFT_GROUPS", v, "expected unsigned 32-bit integer");
                return error.InvalidNumber;
            };
            cfg.raft_groups = if (g == 0) 1 else g;
        }
        if (env.get("ZDB_BACKUP_INTERVAL_SEC")) |v| {
            cfg.backup_interval_sec = std.fmt.parseInt(u64, v, 10) catch {
                recordDiag(diag, .env, "ZDB_BACKUP_INTERVAL_SEC", v, "expected unsigned 64-bit integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_GC_INTERVAL_SEC")) |v| {
            cfg.gc_interval_sec = std.fmt.parseInt(u64, v, 10) catch {
                recordDiag(diag, .env, "ZDB_GC_INTERVAL_SEC", v, "expected unsigned 64-bit integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_GC_RETENTION_SEC")) |v| {
            cfg.gc_retention_sec = std.fmt.parseInt(u64, v, 10) catch {
                recordDiag(diag, .env, "ZDB_GC_RETENTION_SEC", v, "expected unsigned 64-bit integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_DEV")) |v| {
            cfg.dev_mode = try parseBoolChecked(v, .env, "ZDB_DEV", diag);
        }
        if (env.get("ZDB_ALLOW_ANONYMOUS_DEV")) |v| {
            cfg.allow_anonymous_dev = try parseBoolChecked(v, .env, "ZDB_ALLOW_ANONYMOUS_DEV", diag);
            state.explicit_allow_anon = true;
        }
        if (env.get("ZDB_UNSAFE_DEV_BIND")) |v| {
            cfg.unsafe_dev_bind = try parseBoolChecked(v, .env, "ZDB_UNSAFE_DEV_BIND", diag);
        }
        if (env.get("ZDB_UNSAFE_GATEWAY_HS256")) |v| {
            cfg.unsafe_gateway_hs256 = try parseBoolChecked(v, .env, "ZDB_UNSAFE_GATEWAY_HS256", diag);
        }
        if (env.get("ZDB_METRICS_REQUIRE_AUTH")) |v| {
            cfg.metrics_require_auth = try parseBoolChecked(v, .env, "ZDB_METRICS_REQUIRE_AUTH", diag);
        }
        if (env.get("ZDB_UNINDEXED_SCAN_THRESHOLD")) |v| {
            cfg.unindexed_scan_threshold = std.fmt.parseInt(u32, v, 10) catch {
                recordDiag(diag, .env, "ZDB_UNINDEXED_SCAN_THRESHOLD", v, "expected unsigned 32-bit integer");
                return error.InvalidNumber;
            };
            state.explicit_unindexed_threshold = true;
        }
        if (env.get("ZDB_LOG_FORMAT")) |v| {
            cfg.log_format = LogFormat.fromString(v) catch {
                recordDiag(diag, .env, "ZDB_LOG_FORMAT", v, "expected json or pretty");
                return error.InvalidLogFormat;
            };
            state.explicit_log_format = true;
        }
        if (env.get("ZDB_WS_MAX_PENDING_BYTES")) |v| {
            cfg.ws_max_pending_bytes = std.fmt.parseInt(usize, v, 10) catch {
                recordDiag(diag, .env, "ZDB_WS_MAX_PENDING_BYTES", v, "expected unsigned integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_WS_MAX_SUBS_PER_CONN")) |v| {
            cfg.ws_max_subs_per_conn = std.fmt.parseInt(usize, v, 10) catch {
                recordDiag(diag, .env, "ZDB_WS_MAX_SUBS_PER_CONN", v, "expected unsigned integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_WS_IDLE_TIMEOUT_SEC")) |v| {
            cfg.ws_idle_timeout_sec = std.fmt.parseInt(u64, v, 10) catch {
                recordDiag(diag, .env, "ZDB_WS_IDLE_TIMEOUT_SEC", v, "expected unsigned 64-bit integer");
                return error.InvalidNumber;
            };
        }
        if (env.get("ZDB_BLOCK_CACHE_MB")) |v| {
            cfg.block_cache_mb = std.fmt.parseInt(u32, v, 10) catch {
                recordDiag(diag, .env, "ZDB_BLOCK_CACHE_MB", v, "expected unsigned 32-bit integer");
                return error.InvalidNumber;
            };
        }
    }

    fn applyArgs(
        cfg: *ServerConfig,
        argv: []const []const u8,
        state: *ParseState,
        diag: ?*ParseDiagnostic,
    ) ParseError!void {
        var i: usize = 0;
        while (i < argv.len) : (i += 1) {
            const arg = argv[i];
            if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
                cfg.show_help = true;
                return;
            }
            if (!std.mem.startsWith(u8, arg, "--")) {
                recordDiag(diag, .flag, arg, "", "unexpected positional argument or malformed flag (expected --flag)");
                return error.InvalidFlag;
            }
            const body = arg[2..];
            var key: []const u8 = body;
            var val_opt: ?[]const u8 = null;
            if (std.mem.findScalar(u8, body, '=')) |eq_idx| {
                key = body[0..eq_idx];
                val_opt = body[eq_idx + 1 ..];
            }

            if (std.mem.eql(u8, key, "allow-anonymous-dev")) {
                cfg.allow_anonymous_dev = if (val_opt) |v| try parseBoolChecked(v, .flag, "--allow-anonymous-dev", diag) else true;
                state.explicit_allow_anon = true;
                continue;
            }
            if (std.mem.eql(u8, key, "unsafe-dev-bind")) {
                cfg.unsafe_dev_bind = if (val_opt) |v| try parseBoolChecked(v, .flag, "--unsafe-dev-bind", diag) else true;
                continue;
            }
            if (std.mem.eql(u8, key, "unsafe-gateway-hs256")) {
                cfg.unsafe_gateway_hs256 = if (val_opt) |v| try parseBoolChecked(v, .flag, "--unsafe-gateway-hs256", diag) else true;
                continue;
            }
            if (std.mem.eql(u8, key, "metrics-require-auth")) {
                cfg.metrics_require_auth = if (val_opt) |v| try parseBoolChecked(v, .flag, "--metrics-require-auth", diag) else true;
                continue;
            }
            if (std.mem.eql(u8, key, "dev")) {
                cfg.dev_mode = if (val_opt) |v| try parseBoolChecked(v, .flag, "--dev", diag) else true;
                continue;
            }
            if (std.mem.eql(u8, key, "raft-enabled")) {
                cfg.raft_enabled = if (val_opt) |v| try parseBoolChecked(v, .flag, "--raft-enabled", diag) else true;
                cfg.raft_enabled_explicit = true;
                continue;
            }

            if (!isKnownValueFlag(key)) {
                recordDiag(diag, .flag, arg, "", "unknown CLI flag (run --help for supported flags)");
                return error.InvalidFlag;
            }

            const val = val_opt orelse blk: {
                if (i + 1 >= argv.len) {
                    recordDiag(diag, .flag, arg, "", "flag requires a value");
                    return error.MissingFlagValue;
                }
                i += 1;
                break :blk argv[i];
            };

            if (std.mem.eql(u8, key, "mode")) {
                cfg.mode = ServerMode.fromString(val) catch {
                    recordDiag(diag, .flag, "--mode", val, "expected single-node, core, or gateway");
                    return error.InvalidMode;
                };
            } else if (std.mem.eql(u8, key, "data-dir")) {
                try replaceString(cfg.allocator, &cfg.data_dir, val);
            } else if (std.mem.eql(u8, key, "listen")) {
                try replaceString(cfg.allocator, &cfg.listen, val);
                state.explicit_listen = true;
            } else if (std.mem.eql(u8, key, "core-rpc-listen")) {
                try replaceString(cfg.allocator, &cfg.core_rpc_listen, val);
            } else if (std.mem.eql(u8, key, "raft-listen")) {
                try replaceString(cfg.allocator, &cfg.raft_listen, val);
            } else if (std.mem.eql(u8, key, "archive-endpoint")) {
                try replaceString(cfg.allocator, &cfg.archive_endpoint, val);
            } else if (std.mem.eql(u8, key, "archive-bucket")) {
                if (val.len > 0) try replaceString(cfg.allocator, &cfg.archive_bucket, val);
            } else if (std.mem.eql(u8, key, "archive-signing-key")) {
                try replaceString(cfg.allocator, &cfg.archive_signing_key, val);
            } else if (std.mem.eql(u8, key, "archive-signing-key-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.archive_signing_key, val, .flag, "--archive-signing-key-file", diag);
            } else if (std.mem.eql(u8, key, "archive-bearer-token")) {
                try replaceString(cfg.allocator, &cfg.archive_bearer_token, val);
            } else if (std.mem.eql(u8, key, "archive-access-key-id")) {
                try replaceString(cfg.allocator, &cfg.archive_access_key_id, val);
            } else if (std.mem.eql(u8, key, "archive-secret-access-key")) {
                try replaceString(cfg.allocator, &cfg.archive_secret_access_key, val);
            } else if (std.mem.eql(u8, key, "archive-region")) {
                if (val.len > 0) try replaceString(cfg.allocator, &cfg.archive_region, val);
            } else if (std.mem.eql(u8, key, "archive-session-token")) {
                try replaceString(cfg.allocator, &cfg.archive_session_token, val);
            } else if (std.mem.eql(u8, key, "restore-root")) {
                try replaceString(cfg.allocator, &cfg.restore_root, val);
            } else if (std.mem.eql(u8, key, "allowed-origins")) {
                try replaceString(cfg.allocator, &cfg.allowed_origins, val);
            } else if (std.mem.eql(u8, key, "jwks-url")) {
                try replaceString(cfg.allocator, &cfg.jwks_url, val);
            } else if (std.mem.eql(u8, key, "jwt-issuer")) {
                try replaceString(cfg.allocator, &cfg.jwt_issuer, val);
            } else if (std.mem.eql(u8, key, "jwt-audience")) {
                try replaceString(cfg.allocator, &cfg.jwt_audience, val);
            } else if (std.mem.eql(u8, key, "jwt-hs256-secret")) {
                try replaceString(cfg.allocator, &cfg.jwt_hs256_secret, val);
            } else if (std.mem.eql(u8, key, "jwt-hs256-secret-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.jwt_hs256_secret, val, .flag, "--jwt-hs256-secret-file", diag);
            } else if (std.mem.eql(u8, key, "cluster-secret")) {
                try replaceString(cfg.allocator, &cfg.cluster_secret, val);
            } else if (std.mem.eql(u8, key, "cluster-secret-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.cluster_secret, val, .flag, "--cluster-secret-file", diag);
            } else if (std.mem.eql(u8, key, "cluster-secret-prev")) {
                try replaceString(cfg.allocator, &cfg.cluster_secret_prev, val);
            } else if (std.mem.eql(u8, key, "cluster-secret-prev-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.cluster_secret_prev, val, .flag, "--cluster-secret-prev-file", diag);
            } else if (std.mem.eql(u8, key, "gateway-secret")) {
                try replaceString(cfg.allocator, &cfg.gateway_secret, val);
            } else if (std.mem.eql(u8, key, "gateway-secret-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.gateway_secret, val, .flag, "--gateway-secret-file", diag);
            } else if (std.mem.eql(u8, key, "gateway-secret-prev")) {
                try replaceString(cfg.allocator, &cfg.gateway_secret_prev, val);
            } else if (std.mem.eql(u8, key, "gateway-secret-prev-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.gateway_secret_prev, val, .flag, "--gateway-secret-prev-file", diag);
            } else if (std.mem.eql(u8, key, "raft-secret")) {
                try replaceString(cfg.allocator, &cfg.raft_secret, val);
            } else if (std.mem.eql(u8, key, "raft-secret-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.raft_secret, val, .flag, "--raft-secret-file", diag);
            } else if (std.mem.eql(u8, key, "raft-secret-prev")) {
                try replaceString(cfg.allocator, &cfg.raft_secret_prev, val);
            } else if (std.mem.eql(u8, key, "raft-secret-prev-file")) {
                try replaceStringFromSecretFile(cfg.allocator, &cfg.raft_secret_prev, val, .flag, "--raft-secret-prev-file", diag);
            } else if (std.mem.eql(u8, key, "ws-auth-deadline-ms")) {
                cfg.ws_auth_deadline_ms = std.fmt.parseInt(u32, val, 10) catch {
                    recordDiag(diag, .flag, "--ws-auth-deadline-ms", val, "expected unsigned 32-bit integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "raft-groups")) {
                const g = std.fmt.parseInt(u32, val, 10) catch {
                    recordDiag(diag, .flag, "--raft-groups", val, "expected unsigned 32-bit integer");
                    return error.InvalidNumber;
                };
                cfg.raft_groups = if (g == 0) 1 else g;
            } else if (std.mem.eql(u8, key, "backup-interval-sec")) {
                cfg.backup_interval_sec = std.fmt.parseInt(u64, val, 10) catch {
                    recordDiag(diag, .flag, "--backup-interval-sec", val, "expected unsigned 64-bit integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "gc-interval-sec")) {
                cfg.gc_interval_sec = std.fmt.parseInt(u64, val, 10) catch {
                    recordDiag(diag, .flag, "--gc-interval-sec", val, "expected unsigned 64-bit integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "gc-retention-sec")) {
                cfg.gc_retention_sec = std.fmt.parseInt(u64, val, 10) catch {
                    recordDiag(diag, .flag, "--gc-retention-sec", val, "expected unsigned 64-bit integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "unindexed-scan-threshold")) {
                cfg.unindexed_scan_threshold = std.fmt.parseInt(u32, val, 10) catch {
                    recordDiag(diag, .flag, "--unindexed-scan-threshold", val, "expected unsigned 32-bit integer");
                    return error.InvalidNumber;
                };
                state.explicit_unindexed_threshold = true;
            } else if (std.mem.eql(u8, key, "log-format")) {
                cfg.log_format = LogFormat.fromString(val) catch {
                    recordDiag(diag, .flag, "--log-format", val, "expected json or pretty");
                    return error.InvalidLogFormat;
                };
                state.explicit_log_format = true;
            } else if (std.mem.eql(u8, key, "node-id")) {
                try replaceString(cfg.allocator, &cfg.node_id, val);
                state.node_id_explicit = true;
            } else if (std.mem.eql(u8, key, "peers") or std.mem.eql(u8, key, "raft-peers")) {
                try replaceList(cfg.allocator, &cfg.peers, val);
            } else if (std.mem.eql(u8, key, "core-endpoints")) {
                try replaceList(cfg.allocator, &cfg.core_endpoints, val);
            } else if (std.mem.eql(u8, key, "ws-max-pending-bytes")) {
                cfg.ws_max_pending_bytes = std.fmt.parseInt(usize, val, 10) catch {
                    recordDiag(diag, .flag, "--ws-max-pending-bytes", val, "expected unsigned integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "ws-max-subs-per-conn")) {
                cfg.ws_max_subs_per_conn = std.fmt.parseInt(usize, val, 10) catch {
                    recordDiag(diag, .flag, "--ws-max-subs-per-conn", val, "expected unsigned integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "ws-idle-timeout-sec")) {
                cfg.ws_idle_timeout_sec = std.fmt.parseInt(u64, val, 10) catch {
                    recordDiag(diag, .flag, "--ws-idle-timeout-sec", val, "expected unsigned 64-bit integer");
                    return error.InvalidNumber;
                };
            } else if (std.mem.eql(u8, key, "block-cache-mb")) {
                cfg.block_cache_mb = std.fmt.parseInt(u32, val, 10) catch {
                    recordDiag(diag, .flag, "--block-cache-mb", val, "expected unsigned 32-bit integer");
                    return error.InvalidNumber;
                };
            } else {
                recordDiag(diag, .flag, arg, "", "unknown CLI flag (run --help for supported flags)");
                return error.InvalidFlag;
            }
        }
    }
};

/// Resolves Kubernetes StatefulSet pod names (e.g., `zdb-core-0`, `zdb-core-1`, `zdb-core-2`)
/// into collision-free 1-based Raft node IDs matching `ZDB_RAFT_PEERS` (e.g., `1=zdb-core-0....`).
fn resolveStatefulSetNodeId(cfg: *ServerConfig, state: ServerConfig.ParseState) Allocator.Error!void {
    if (cfg.peers.len > 0) {
        for (cfg.peers) |peer| {
            const sep = std.mem.findScalar(u8, peer, '=') orelse std.mem.findScalar(u8, peer, '@') orelse continue;
            const peer_id = peer[0..sep];
            const ep = peer[sep + 1 ..];
            if (peer_id.len == 0 or ep.len == 0) continue;
            // Extract hostname portion (before :port)
            const host = if (std.mem.findScalarLast(u8, ep, ':')) |c| ep[0..c] else ep;
            const exact_host = std.mem.eql(u8, host, cfg.node_id);
            const fqdn_prefix = host.len > cfg.node_id.len and
                std.mem.startsWith(u8, host, cfg.node_id) and
                host[cfg.node_id.len] == '.';
            if ((exact_host or fqdn_prefix) and !std.mem.eql(u8, peer_id, cfg.node_id)) {
                try replaceString(cfg.allocator, &cfg.node_id, peer_id);
                return;
            }
        }
    }

    // Fallback when POD_NAME was used without peers list: convert 0-based StatefulSet ordinal `-k` -> `k+1`
    if (state.node_id_from_pod_name and !state.node_id_explicit) {
        if (std.mem.findScalarLast(u8, cfg.node_id, '-')) |dash| {
            const suffix = cfg.node_id[dash + 1 ..];
            if (suffix.len > 0) {
                if (std.fmt.parseInt(u32, suffix, 10)) |ordinal| {
                    const one_based = try std.fmt.allocPrint(cfg.allocator, "{d}", .{ordinal + 1});
                    cfg.allocator.free(cfg.node_id);
                    cfg.node_id = one_based;
                } else |_| {}
            }
        }
    }
}

fn isKnownValueFlag(key: []const u8) bool {
    const known = [_][]const u8{
        "mode",
        "data-dir",
        "listen",
        "core-rpc-listen",
        "raft-listen",
        "archive-endpoint",
        "archive-bucket",
        "archive-signing-key",
        "archive-signing-key-file",
        "archive-bearer-token",
        "archive-access-key-id",
        "archive-secret-access-key",
        "archive-region",
        "archive-session-token",
        "restore-root",
        "allowed-origins",
        "jwks-url",
        "jwt-issuer",
        "jwt-audience",
        "jwt-hs256-secret",
        "jwt-hs256-secret-file",
        "cluster-secret",
        "cluster-secret-file",
        "cluster-secret-prev",
        "cluster-secret-prev-file",
        "gateway-secret",
        "gateway-secret-file",
        "gateway-secret-prev",
        "gateway-secret-prev-file",
        "raft-secret",
        "raft-secret-file",
        "raft-secret-prev",
        "raft-secret-prev-file",
        "ws-auth-deadline-ms",
        "raft-groups",
        "backup-interval-sec",
        "gc-interval-sec",
        "gc-retention-sec",
        "unindexed-scan-threshold",
        "log-format",
        "node-id",
        "peers",
        "raft-peers",
        "core-endpoints",
        "ws-max-pending-bytes",
        "ws-max-subs-per-conn",
        "ws-idle-timeout-sec",
        "block-cache-mb",
    };
    for (known) |k| {
        if (std.mem.eql(u8, key, k)) return true;
    }
    return false;
}

/// Returns true if `addr` (e.g. `127.0.0.1:7654`, `localhost:7654`, `[::1]:7654`, `::1:7654`)
/// targets a loopback interface.
pub fn isLoopbackListenAddr(addr: []const u8) bool {
    const trimmed = std.mem.trim(u8, addr, " \t\r\n");
    if (trimmed.len == 0) return false;

    const host: []const u8 = if (std.mem.startsWith(u8, trimmed, "[")) blk: {
        const end = std.mem.findScalar(u8, trimmed, ']') orelse return false;
        break :blk trimmed[1..end];
    } else if (std.mem.startsWith(u8, trimmed, "::1") and (trimmed.len == 3 or trimmed[3] == ':')) blk: {
        break :blk "::1";
    } else if (std.mem.findScalarLast(u8, trimmed, ':')) |colon| blk: {
        // Reject unbracketed non-loopback IPv6 addresses containing multiple colons
        if (std.mem.findScalar(u8, trimmed[0..colon], ':') != null) {
            break :blk trimmed;
        }
        break :blk trimmed[0..colon];
    } else trimmed;

    return isLoopbackHost(host);
}

pub fn isLoopbackHost(raw_host: []const u8) bool {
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

fn parseBoolChecked(
    v: []const u8,
    source: enum { flag, env },
    name: []const u8,
    diag: ?*ParseDiagnostic,
) error{InvalidBool}!bool {
    const trimmed = std.mem.trim(u8, v, " \t\r\n");
    if (std.mem.eql(u8, trimmed, "1") or
        std.ascii.eqlIgnoreCase(trimmed, "true") or
        std.ascii.eqlIgnoreCase(trimmed, "yes") or
        std.ascii.eqlIgnoreCase(trimmed, "on"))
    {
        return true;
    }
    if (trimmed.len == 0 or
        std.mem.eql(u8, trimmed, "0") or
        std.ascii.eqlIgnoreCase(trimmed, "false") or
        std.ascii.eqlIgnoreCase(trimmed, "no") or
        std.ascii.eqlIgnoreCase(trimmed, "off"))
    {
        return false;
    }
    ServerConfig.recordDiag(
        diag,
        if (source == .env) .env else .flag,
        name,
        v,
        "unrecognized boolean value (expected true/false, 1/0, yes/no, on/off)",
    );
    return error.InvalidBool;
}

fn replaceString(allocator: Allocator, slot: *[]u8, val: []const u8) Allocator.Error!void {
    const dup = try allocator.dupe(u8, val);
    if (slot.*.len > 0) std.crypto.secureZero(u8, slot.*);
    allocator.free(slot.*);
    slot.* = dup;
}

const max_secret_file_bytes: usize = 64 * 1024;

fn replaceStringFromSecretFile(
    allocator: Allocator,
    slot: *[]u8,
    path: []const u8,
    source: enum { flag, env },
    name: []const u8,
    diag: ?*ParseDiagnostic,
) ServerConfig.ParseError!void {
    if (path.len == 0) {
        ServerConfig.recordDiag(diag, if (source == .env) .env else .flag, name, path, "secret file path must not be empty");
        return error.SecretFileReadFailed;
    }
    var st_io = std.Io.Threaded.init_single_threaded;
    const io = st_io.io();
    const f = std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch {
        ServerConfig.recordDiag(diag, if (source == .env) .env else .flag, name, path, "failed to open secret file");
        return error.SecretFileReadFailed;
    };
    defer f.close(io);
    const sz = f.length(io) catch {
        ServerConfig.recordDiag(diag, if (source == .env) .env else .flag, name, path, "failed to stat secret file");
        return error.SecretFileReadFailed;
    };
    if (sz > max_secret_file_bytes) {
        ServerConfig.recordDiag(diag, if (source == .env) .env else .flag, name, path, "secret file exceeds 64 KiB limit");
        return error.SecretFileReadFailed;
    }
    const buf = try allocator.alloc(u8, @intCast(sz));
    defer {
        if (buf.len > 0) std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    if (buf.len > 0) {
        const n = f.readPositionalAll(io, buf, 0) catch {
            ServerConfig.recordDiag(diag, if (source == .env) .env else .flag, name, path, "failed to read secret file");
            return error.SecretFileReadFailed;
        };
        if (n != buf.len) {
            ServerConfig.recordDiag(diag, if (source == .env) .env else .flag, name, path, "short read on secret file");
            return error.SecretFileReadFailed;
        }
    }
    const trimmed = std.mem.trimEnd(u8, buf, "\r\n");
    try replaceString(allocator, slot, trimmed);
}

fn replaceList(allocator: Allocator, slot: *[][]u8, csv: []const u8) Allocator.Error!void {
    var list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) continue;
        try list.append(allocator, try allocator.dupe(u8, trimmed));
    }

    const owned = try list.toOwnedSlice(allocator);
    freeStringList(allocator, slot.*);
    slot.* = owned;
}

fn freeStringList(allocator: Allocator, items: [][]u8) void {
    for (items) |s| allocator.free(s);
    allocator.free(items);
}

// --- Unit Tests ---

test "ServerConfig parses cluster/Raft env vars, K8s StatefulSet node IDs, GC, and --dev defaults" {
    const testing = std.testing;

    // 1. K8s StatefulSet pod name resolution against ZDB_RAFT_PEERS
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("ZDB_MODE", "core");
        try env.put("POD_NAME", "zdb-core-0");
        try env.put("ZDB_NODE_ID", "zdb-core-0");
        try env.put("ZDB_RAFT_ENABLED", "true");
        try env.put(
            "ZDB_RAFT_PEERS",
            "1=zdb-core-0.zdb-core-headless.zdb.svc.cluster.local:9100,2=zdb-core-1.zdb-core-headless.zdb.svc.cluster.local:9100,3=zdb-core-2.zdb-core-headless.zdb.svc.cluster.local:9100",
        );
        try env.put("ZDB_GC_INTERVAL_SEC", "60");
        try env.put("ZDB_GC_RETENTION_SEC", "43200");

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{}, &env);
        defer cfg.deinit();

        try testing.expectEqual(ServerMode.core, cfg.mode);
        try testing.expect(cfg.raft_enabled);
        try testing.expectEqualStrings("1", cfg.node_id);
        try testing.expectEqual(@as(usize, 3), cfg.peers.len);
        try testing.expectEqual(@as(u64, 60), cfg.gc_interval_sec);
        try testing.expectEqual(@as(u64, 43200), cfg.gc_retention_sec);
        try testing.expectEqual(LogFormat.json, cfg.log_format);
    }

    // 2. --dev defaults and explicit override precedence
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{"--dev"}, null);
        defer cfg.deinit();
        try testing.expect(cfg.dev_mode);
        try testing.expect(cfg.allow_anonymous_dev);
        try testing.expectEqual(@as(u32, 1000), cfg.unindexed_scan_threshold);
        try testing.expectEqual(LogFormat.pretty, cfg.log_format);
    }
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--dev", "--unindexed-scan-threshold=250", "--log-format=json", "--allow-anonymous-dev=false" },
            null,
        );
        defer cfg.deinit();
        try testing.expect(cfg.dev_mode);
        try testing.expect(!cfg.allow_anonymous_dev);
        try testing.expectEqual(@as(u32, 250), cfg.unindexed_scan_threshold);
        try testing.expectEqual(LogFormat.json, cfg.log_format);
    }

    // 3. --help / -h sets show_help without error
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{"--help"}, null);
        defer cfg.deinit();
        try testing.expect(cfg.show_help);
    }

    // 4. Diagnostics name exact offending flag/env var
    {
        var diag = ParseDiagnostic{};
        try testing.expectError(
            error.InvalidFlag,
            ServerConfig.parseSliceWithDiagnostics(testing.allocator, &.{"--bogus-option"}, null, &diag),
        );
        try testing.expectEqualStrings("--bogus-option", diag.nameSlice());
    }
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("ZDB_GC_INTERVAL_SEC", "not-a-number");
        var diag = ParseDiagnostic{};
        try testing.expectError(
            error.InvalidNumber,
            ServerConfig.parseSliceWithDiagnostics(testing.allocator, &.{}, &env, &diag),
        );
        try testing.expectEqualStrings("ZDB_GC_INTERVAL_SEC", diag.nameSlice());
        try testing.expectEqualStrings("not-a-number", diag.valueSlice());
    }
}

test "ServerConfig parses S3 SigV4 credentials (ZDB_* with AWS_* fallback) and metrics_require_auth" {
    const testing = std.testing;

    // 1. AWS_* fallback env vars
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("AWS_ACCESS_KEY_ID", "AKIAFALLBACK");
        try env.put("AWS_SECRET_ACCESS_KEY", "secret-fallback");
        try env.put("AWS_REGION", "eu-central-1");
        try env.put("AWS_SESSION_TOKEN", "sts-fallback");
        try env.put("ZDB_METRICS_REQUIRE_AUTH", "true");

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{}, &env);
        defer cfg.deinit();

        try testing.expectEqualStrings("AKIAFALLBACK", cfg.archive_access_key_id);
        try testing.expectEqualStrings("secret-fallback", cfg.archive_secret_access_key);
        try testing.expectEqualStrings("eu-central-1", cfg.archive_region);
        try testing.expectEqualStrings("sts-fallback", cfg.archive_session_token);
        try testing.expect(cfg.metrics_require_auth);
    }

    // 2. ZDB_ARCHIVE_* overrides AWS_*, and CLI overrides env
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("AWS_ACCESS_KEY_ID", "AKIAFALLBACK");
        try env.put("ZDB_ARCHIVE_ACCESS_KEY_ID", "AKIAZDB");
        try env.put("AWS_SECRET_ACCESS_KEY", "secret-fallback");
        try env.put("ZDB_ARCHIVE_SECRET_ACCESS_KEY", "secret-zdb");
        try env.put("AWS_REGION", "eu-central-1");
        try env.put("ZDB_ARCHIVE_REGION", "ap-northeast-1");

        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{
                "--archive-region=us-west-2",
                "--archive-session-token=cli-token",
                "--metrics-require-auth",
            },
            &env,
        );
        defer cfg.deinit();

        try testing.expectEqualStrings("AKIAZDB", cfg.archive_access_key_id);
        try testing.expectEqualStrings("secret-zdb", cfg.archive_secret_access_key);
        try testing.expectEqualStrings("us-west-2", cfg.archive_region);
        try testing.expectEqualStrings("cli-token", cfg.archive_session_token);
        try testing.expect(cfg.metrics_require_auth);
    }
}

test "ServerConfig ZDB_HTTP_ADDR overrides invalid PORT, fail-closed InvalidBool, and MetricsAuthRequiresJwtVerifier" {
    const testing = std.testing;

    // 1. ZDB_HTTP_ADDR takes precedence over PORT (even if PORT is invalid) and default archive_bucket is zdb-backups
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("ZDB_HTTP_ADDR", "127.0.0.1:9999");
        try env.put("PORT", "not-a-valid-port");

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{}, &env);
        defer cfg.deinit();
        try testing.expectEqualStrings("127.0.0.1:9999", cfg.listen);
        try testing.expectEqualStrings("zdb-backups", cfg.archive_bucket);
    }

    // 2. Removed --message-buckets flag is rejected as InvalidFlag
    {
        try testing.expectError(
            error.InvalidFlag,
            ServerConfig.parseSlice(testing.allocator, &.{"--message-buckets=16"}, null),
        );
    }

    // 3. Unrecognized boolean fails closed with error.InvalidBool and records diagnostic
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("ZDB_METRICS_REQUIRE_AUTH", "ture");
        var diag = ParseDiagnostic{};
        try testing.expectError(
            error.InvalidBool,
            ServerConfig.parseSliceWithDiagnostics(testing.allocator, &.{}, &env, &diag),
        );
        try testing.expectEqualStrings("ZDB_METRICS_REQUIRE_AUTH", diag.nameSlice());
        try testing.expectEqualStrings("ture", diag.valueSlice());
    }

    // 4. metrics_require_auth without JWT verifier fails closed unless allow_anonymous_dev is set
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{"--metrics-require-auth"}, null);
        defer cfg.deinit();
        try testing.expectError(error.MetricsAuthRequiresJwtVerifier, cfg.validate());
    }
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{ "--metrics-require-auth", "--jwt-hs256-secret=test-secret-key-at-least-32-bytes" }, null);
        defer cfg.deinit();
        try cfg.validate();
    }
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{ "--metrics-require-auth", "--allow-anonymous-dev" }, null);
        defer cfg.deinit();
        try cfg.validate();
    }
    // 5. Weak HS256 secret (<32 bytes) fails closed unless allow_anonymous_dev is enabled
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{"--jwt-hs256-secret=too-short-secret"}, null);
        defer cfg.deinit();
        try testing.expectError(error.WeakJwtSecret, cfg.validate());
    }
    // 6. Secret file flags load and trim trailing newlines
    {
        var tmp = testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        const dir_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
        defer testing.allocator.free(dir_path);

        const files = [_]struct { name: []const u8, body: []const u8 }{
            .{ .name = "jwt.sec", .body = "jwt-file-secret-0123456789abcdef01234567\r\n" },
            .{ .name = "gw.sec", .body = "gw-file-secret-0123456789abcdef012345678\n" },
            .{ .name = "raft.sec", .body = "raft-file-secret-0123456789abcdef0123456\n\n" },
            .{ .name = "arch.sec", .body = "archive-sign-key-0123456789abcdef\r\n" },
        };
        for (files) |f| {
            const fp = try std.fmt.allocPrint(testing.allocator, "{s}/{s}", .{ dir_path, f.name });
            defer testing.allocator.free(fp);
            const fh = try std.Io.Dir.cwd().createFile(testing.io, fp, .{ .truncate = true });
            defer fh.close(testing.io);
            try fh.writePositionalAll(testing.io, f.body, 0);
        }

        const p_jwt = try std.fmt.allocPrint(testing.allocator, "--jwt-hs256-secret-file={s}/jwt.sec", .{dir_path});
        defer testing.allocator.free(p_jwt);
        const p_gw = try std.fmt.allocPrint(testing.allocator, "--gateway-secret-file={s}/gw.sec", .{dir_path});
        defer testing.allocator.free(p_gw);
        const p_raft = try std.fmt.allocPrint(testing.allocator, "--raft-secret-file={s}/raft.sec", .{dir_path});
        defer testing.allocator.free(p_raft);
        const p_arch = try std.fmt.allocPrint(testing.allocator, "--archive-signing-key-file={s}/arch.sec", .{dir_path});
        defer testing.allocator.free(p_arch);

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{ p_jwt, p_gw, p_raft, p_arch }, null);
        defer cfg.deinit();
        try cfg.validate();
        try testing.expectEqualStrings("jwt-file-secret-0123456789abcdef01234567", cfg.jwt_hs256_secret);
        try testing.expectEqualStrings("gw-file-secret-0123456789abcdef012345678", cfg.gateway_secret);
        try testing.expectEqualStrings("raft-file-secret-0123456789abcdef0123456", cfg.raft_secret);
        try testing.expectEqualStrings("archive-sign-key-0123456789abcdef", cfg.archive_signing_key);
    }

    // 7. Complete secret-file parity (--gateway-secret-prev-file, --raft-secret-prev-file, --cluster-secret-file + env) & --allowed-origins
    {
        var tmp = testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        const dir_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
        defer testing.allocator.free(dir_path);

        const files = [_]struct { name: []const u8, body: []const u8 }{
            .{ .name = "gw_prev.sec", .body = "gw-prev-secret-0123456789abcdef012345678\r\n" },
            .{ .name = "raft_prev.sec", .body = "raft-prev-secret-0123456789abcdef0123456\n" },
            .{ .name = "cluster.sec", .body = "cluster-file-secret-0123456789abcdef0123\r\n\n" },
            .{ .name = "cluster_prev.sec", .body = "cluster-prev-secret-0123456789abcdef0123\n" },
        };
        for (files) |f| {
            const fp = try std.fmt.allocPrint(testing.allocator, "{s}/{s}", .{ dir_path, f.name });
            defer testing.allocator.free(fp);
            const fh = try std.Io.Dir.cwd().createFile(testing.io, fp, .{ .truncate = true });
            defer fh.close(testing.io);
            try fh.writePositionalAll(testing.io, f.body, 0);
        }

        // 7a. CLI flags
        const p_gw_prev = try std.fmt.allocPrint(testing.allocator, "--gateway-secret-prev-file={s}/gw_prev.sec", .{dir_path});
        defer testing.allocator.free(p_gw_prev);
        const p_raft_prev = try std.fmt.allocPrint(testing.allocator, "--raft-secret-prev-file={s}/raft_prev.sec", .{dir_path});
        defer testing.allocator.free(p_raft_prev);
        const p_cluster = try std.fmt.allocPrint(testing.allocator, "--cluster-secret-file={s}/cluster.sec", .{dir_path});
        defer testing.allocator.free(p_cluster);
        const p_cluster_prev = try std.fmt.allocPrint(testing.allocator, "--cluster-secret-prev-file={s}/cluster_prev.sec", .{dir_path});
        defer testing.allocator.free(p_cluster_prev);

        var cfg_cli = try ServerConfig.parseSlice(testing.allocator, &.{
            p_gw_prev,
            p_raft_prev,
            p_cluster,
            p_cluster_prev,
            "--allowed-origins=https://app.example.com,https://admin.example.com",
        }, null);
        defer cfg_cli.deinit();
        try testing.expectEqualStrings("gw-prev-secret-0123456789abcdef012345678", cfg_cli.gateway_secret_prev);
        try testing.expectEqualStrings("raft-prev-secret-0123456789abcdef0123456", cfg_cli.raft_secret_prev);
        try testing.expectEqualStrings("cluster-file-secret-0123456789abcdef0123", cfg_cli.cluster_secret);
        try testing.expectEqualStrings("cluster-prev-secret-0123456789abcdef0123", cfg_cli.cluster_secret_prev);
        try testing.expectEqualStrings("https://app.example.com,https://admin.example.com", cfg_cli.allowed_origins);

        // 7b. Environment variables
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        const f_gw_prev = try std.fmt.allocPrint(testing.allocator, "{s}/gw_prev.sec", .{dir_path});
        defer testing.allocator.free(f_gw_prev);
        const f_raft_prev = try std.fmt.allocPrint(testing.allocator, "{s}/raft_prev.sec", .{dir_path});
        defer testing.allocator.free(f_raft_prev);
        const f_cluster = try std.fmt.allocPrint(testing.allocator, "{s}/cluster.sec", .{dir_path});
        defer testing.allocator.free(f_cluster);
        try env.put("ZDB_GATEWAY_SECRET_PREV_FILE", f_gw_prev);
        try env.put("ZDB_RAFT_SECRET_PREV_FILE", f_raft_prev);
        try env.put("ZDB_CLUSTER_SECRET_FILE", f_cluster);
        try env.put("ZDB_ALLOWED_ORIGINS", "https://spa.example.com");

        var cfg_env = try ServerConfig.parseSlice(testing.allocator, &.{}, &env);
        defer cfg_env.deinit();
        try testing.expectEqualStrings("gw-prev-secret-0123456789abcdef012345678", cfg_env.gateway_secret_prev);
        try testing.expectEqualStrings("raft-prev-secret-0123456789abcdef0123456", cfg_env.raft_secret_prev);
        try testing.expectEqualStrings("cluster-file-secret-0123456789abcdef0123", cfg_env.cluster_secret);
        try testing.expectEqualStrings("https://spa.example.com", cfg_env.allowed_origins);
    }

    // 8. Split Gateway refuses symmetric HS256 JWT secret by default (error.UnsafeGatewayHs256)
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--jwt-hs256-secret=gateway-secret-key-at-least-32-bytes" },
            null,
        );
        defer cfg.deinit();
        try testing.expectError(error.UnsafeGatewayHs256, cfg.validate());
    }
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--jwks-url=https://auth.example.com/.well-known/jwks.json" },
            null,
        );
        defer cfg.deinit();
        try cfg.validate();
    }
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--jwt-hs256-secret=gateway-secret-key-at-least-32-bytes", "--unsafe-gateway-hs256" },
            null,
        );
        defer cfg.deinit();
        try testing.expect(cfg.unsafe_gateway_hs256);
        try cfg.validate();
    }
    {
        var env = std.process.Environ.Map.init(testing.allocator);
        defer env.deinit();
        try env.put("ZDB_MODE", "gateway");
        try env.put("ZDB_JWT_HS256_SECRET", "gateway-secret-key-at-least-32-bytes");
        try env.put("ZDB_UNSAFE_GATEWAY_HS256", "true");
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{}, &env);
        defer cfg.deinit();
        try testing.expect(cfg.unsafe_gateway_hs256);
        try cfg.validate();
    }
    {
        var cfg = try ServerConfig.parseSlice(
            testing.allocator,
            &.{ "--mode=gateway", "--jwt-hs256-secret=gateway-secret-key-at-least-32-bytes", "--unsafe-gateway-hs256=false" },
            null,
        );
        defer cfg.deinit();
        try testing.expect(!cfg.unsafe_gateway_hs256);
        try testing.expectError(error.UnsafeGatewayHs256, cfg.validate());
    }
}
