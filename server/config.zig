const std = @import("std");
const Allocator = std.mem.Allocator;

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

pub const ServerConfig = struct {
    allocator: Allocator,
    mode: ServerMode = .single_node,
    data_dir: []u8,
    listen: []u8,
    core_rpc_listen: []u8,
    raft_listen: []u8,
    archive_endpoint: []u8,
    archive_bucket: []u8,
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
    message_buckets: u32 = 8,
    raft_groups: u32 = 1,
    backup_interval_sec: u64 = 0,
    allow_anonymous_dev: bool = false,
    ws_max_pending_bytes: usize = 1048576,
    ws_max_subs_per_conn: usize = 256,
    ws_idle_timeout_sec: u64 = 3600,
    ws_auth_deadline_ms: u32 = 5_000,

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
        const archive_bucket = try allocator.dupe(u8, "");
        errdefer allocator.free(archive_bucket);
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
        self.allocator.free(self.jwks_url);
        self.allocator.free(self.jwt_issuer);
        self.allocator.free(self.jwt_audience);
        self.allocator.free(self.jwt_hs256_secret);
        self.allocator.free(self.cluster_secret);
        self.allocator.free(self.cluster_secret_prev);
        self.allocator.free(self.gateway_secret);
        self.allocator.free(self.gateway_secret_prev);
        self.allocator.free(self.raft_secret);
        self.allocator.free(self.raft_secret_prev);
        self.allocator.free(self.node_id);
        freeStringList(self.allocator, self.peers);
        freeStringList(self.allocator, self.core_endpoints);
    }

    pub const ParseError = Allocator.Error || error{
        InvalidMode,
        InvalidFlag,
        MissingFlagValue,
        InvalidPort,
        InvalidNumber,
    };

    pub fn parseFromProcess(
        allocator: Allocator,
        args: std.process.Args,
        env_map: *const std.process.Environ.Map,
    ) ParseError!ServerConfig {
        var argv_list: std.ArrayList([]const u8) = .empty;
        defer argv_list.deinit(allocator);

        var it = args.iterate();
        // Skip argv[0]
        _ = it.next();
        while (it.next()) |arg| {
            try argv_list.append(allocator, arg);
        }

        return parseSlice(allocator, argv_list.items, env_map);
    }

    pub fn parseSlice(
        allocator: Allocator,
        argv: []const []const u8,
        env_map: ?*const std.process.Environ.Map,
    ) ParseError!ServerConfig {
        var cfg = try initDefault(allocator);
        errdefer cfg.deinit();

        if (env_map) |env| {
            try applyEnv(&cfg, env);
        }
        try applyArgs(&cfg, argv);
        return cfg;
    }

    fn applyEnv(cfg: *ServerConfig, env: *const std.process.Environ.Map) ParseError!void {
        if (env.get("ZDB_MODE")) |v| {
            cfg.mode = try ServerMode.fromString(v);
        }
        if (env.get("ZDB_DATA_DIR")) |v| {
            try replaceString(cfg.allocator, &cfg.data_dir, v);
        }
        if (env.get("ZDB_HTTP_ADDR")) |v| {
            try replaceString(cfg.allocator, &cfg.listen, v);
        }
        if (env.get("PORT")) |port_str| {
            const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidPort;
            const new_listen = try std.fmt.allocPrint(cfg.allocator, "0.0.0.0:{d}", .{port});
            cfg.allocator.free(cfg.listen);
            cfg.listen = new_listen;
        }
        if (env.get("ZDB_CORE_RPC_ADDR")) |v| {
            try replaceString(cfg.allocator, &cfg.core_rpc_listen, v);
        }
        if (env.get("ZDB_RAFT_ADDR")) |v| {
            try replaceString(cfg.allocator, &cfg.raft_listen, v);
        }
        if (env.get("ZDB_CORE_ENDPOINTS")) |v| {
            try replaceList(cfg.allocator, &cfg.core_endpoints, v);
        }
        if (env.get("ZDB_ARCHIVE_ENDPOINT")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_endpoint, v);
        }
        if (env.get("ZDB_ARCHIVE_BUCKET")) |v| {
            try replaceString(cfg.allocator, &cfg.archive_bucket, v);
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
        if (env.get("ZDB_CLUSTER_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.cluster_secret, v);
        }
        if (env.get("ZDB_CLUSTER_SECRET_PREV")) |v| {
            try replaceString(cfg.allocator, &cfg.cluster_secret_prev, v);
        }
        if (env.get("ZDB_GATEWAY_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.gateway_secret, v);
        }
        if (env.get("ZDB_GATEWAY_SECRET_PREV")) |v| {
            try replaceString(cfg.allocator, &cfg.gateway_secret_prev, v);
        }
        if (env.get("ZDB_RAFT_SECRET")) |v| {
            try replaceString(cfg.allocator, &cfg.raft_secret, v);
        }
        if (env.get("ZDB_RAFT_SECRET_PREV")) |v| {
            try replaceString(cfg.allocator, &cfg.raft_secret_prev, v);
        }
        if (env.get("ZDB_WS_AUTH_DEADLINE_MS")) |v| {
            cfg.ws_auth_deadline_ms = std.fmt.parseInt(u32, v, 10) catch return error.InvalidNumber;
        }
        if (env.get("ZDB_RAFT_GROUPS")) |v| {
            const g = std.fmt.parseInt(u32, v, 10) catch return error.InvalidNumber;
            cfg.raft_groups = if (g == 0) 1 else g;
        }
        if (env.get("ZDB_BACKUP_INTERVAL_SEC")) |v| {
            cfg.backup_interval_sec = std.fmt.parseInt(u64, v, 10) catch return error.InvalidNumber;
        }
        if (env.get("ZDB_ALLOW_ANONYMOUS_DEV")) |v| {
            cfg.allow_anonymous_dev = std.mem.eql(u8, v, "1") or std.ascii.eqlIgnoreCase(v, "true");
        }
        if (env.get("ZDB_WS_MAX_PENDING_BYTES")) |v| {
            cfg.ws_max_pending_bytes = std.fmt.parseInt(usize, v, 10) catch return error.InvalidNumber;
        }
        if (env.get("ZDB_WS_MAX_SUBS_PER_CONN")) |v| {
            cfg.ws_max_subs_per_conn = std.fmt.parseInt(usize, v, 10) catch return error.InvalidNumber;
        }
        if (env.get("ZDB_WS_IDLE_TIMEOUT_SEC")) |v| {
            cfg.ws_idle_timeout_sec = std.fmt.parseInt(u64, v, 10) catch return error.InvalidNumber;
        }
    }

    fn applyArgs(cfg: *ServerConfig, argv: []const []const u8) ParseError!void {
        var i: usize = 0;
        while (i < argv.len) : (i += 1) {
            const arg = argv[i];
            if (!std.mem.startsWith(u8, arg, "--")) {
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
                if (val_opt) |v| {
                    cfg.allow_anonymous_dev = std.mem.eql(u8, v, "1") or std.ascii.eqlIgnoreCase(v, "true");
                } else {
                    cfg.allow_anonymous_dev = true;
                }
                continue;
            }

            const val = val_opt orelse blk: {
                if (i + 1 >= argv.len) return error.MissingFlagValue;
                i += 1;
                break :blk argv[i];
            };

            if (std.mem.eql(u8, key, "mode")) {
                cfg.mode = try ServerMode.fromString(val);
            } else if (std.mem.eql(u8, key, "data-dir")) {
                try replaceString(cfg.allocator, &cfg.data_dir, val);
            } else if (std.mem.eql(u8, key, "listen")) {
                try replaceString(cfg.allocator, &cfg.listen, val);
            } else if (std.mem.eql(u8, key, "core-rpc-listen")) {
                try replaceString(cfg.allocator, &cfg.core_rpc_listen, val);
            } else if (std.mem.eql(u8, key, "raft-listen")) {
                try replaceString(cfg.allocator, &cfg.raft_listen, val);
            } else if (std.mem.eql(u8, key, "archive-endpoint")) {
                try replaceString(cfg.allocator, &cfg.archive_endpoint, val);
            } else if (std.mem.eql(u8, key, "archive-bucket")) {
                try replaceString(cfg.allocator, &cfg.archive_bucket, val);
            } else if (std.mem.eql(u8, key, "jwks-url")) {
                try replaceString(cfg.allocator, &cfg.jwks_url, val);
            } else if (std.mem.eql(u8, key, "jwt-issuer")) {
                try replaceString(cfg.allocator, &cfg.jwt_issuer, val);
            } else if (std.mem.eql(u8, key, "jwt-audience")) {
                try replaceString(cfg.allocator, &cfg.jwt_audience, val);
            } else if (std.mem.eql(u8, key, "jwt-hs256-secret")) {
                try replaceString(cfg.allocator, &cfg.jwt_hs256_secret, val);
            } else if (std.mem.eql(u8, key, "cluster-secret")) {
                try replaceString(cfg.allocator, &cfg.cluster_secret, val);
            } else if (std.mem.eql(u8, key, "cluster-secret-prev")) {
                try replaceString(cfg.allocator, &cfg.cluster_secret_prev, val);
            } else if (std.mem.eql(u8, key, "gateway-secret")) {
                try replaceString(cfg.allocator, &cfg.gateway_secret, val);
            } else if (std.mem.eql(u8, key, "gateway-secret-prev")) {
                try replaceString(cfg.allocator, &cfg.gateway_secret_prev, val);
            } else if (std.mem.eql(u8, key, "raft-secret")) {
                try replaceString(cfg.allocator, &cfg.raft_secret, val);
            } else if (std.mem.eql(u8, key, "raft-secret-prev")) {
                try replaceString(cfg.allocator, &cfg.raft_secret_prev, val);
            } else if (std.mem.eql(u8, key, "ws-auth-deadline-ms")) {
                cfg.ws_auth_deadline_ms = std.fmt.parseInt(u32, val, 10) catch return error.InvalidNumber;
            } else if (std.mem.eql(u8, key, "raft-groups")) {
                const g = std.fmt.parseInt(u32, val, 10) catch return error.InvalidNumber;
                cfg.raft_groups = if (g == 0) 1 else g;
            } else if (std.mem.eql(u8, key, "backup-interval-sec")) {
                cfg.backup_interval_sec = std.fmt.parseInt(u64, val, 10) catch return error.InvalidNumber;
            } else if (std.mem.eql(u8, key, "node-id")) {
                try replaceString(cfg.allocator, &cfg.node_id, val);
            } else if (std.mem.eql(u8, key, "peers")) {
                try replaceList(cfg.allocator, &cfg.peers, val);
            } else if (std.mem.eql(u8, key, "core-endpoints")) {
                try replaceList(cfg.allocator, &cfg.core_endpoints, val);
            } else if (std.mem.eql(u8, key, "message-buckets")) {
                cfg.message_buckets = std.fmt.parseInt(u32, val, 10) catch return error.InvalidNumber;
            } else if (std.mem.eql(u8, key, "ws-max-pending-bytes")) {
                cfg.ws_max_pending_bytes = std.fmt.parseInt(usize, val, 10) catch return error.InvalidNumber;
            } else if (std.mem.eql(u8, key, "ws-max-subs-per-conn")) {
                cfg.ws_max_subs_per_conn = std.fmt.parseInt(usize, val, 10) catch return error.InvalidNumber;
            } else if (std.mem.eql(u8, key, "ws-idle-timeout-sec")) {
                cfg.ws_idle_timeout_sec = std.fmt.parseInt(u64, val, 10) catch return error.InvalidNumber;
            } else {
                return error.InvalidFlag;
            }
        }
    }
};

fn extractHost(listen: []const u8) []const u8 {
    if (std.mem.startsWith(u8, listen, "[")) {
        if (std.mem.findScalar(u8, listen, ']')) |end| {
            return listen[0 .. end + 1];
        }
    }
    if (std.mem.findScalarLast(u8, listen, ':')) |colon| {
        return listen[0..colon];
    }
    return "0.0.0.0";
}

fn replaceString(allocator: Allocator, slot: *[]u8, val: []const u8) Allocator.Error!void {
    const dup = try allocator.dupe(u8, val);
    allocator.free(slot.*);
    slot.* = dup;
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
