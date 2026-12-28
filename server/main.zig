const std = @import("std");
const zdb_core = @import("core");
pub const config = @import("config.zig");
pub const logger = @import("logger.zig");
pub const jwks_fetcher = @import("jwks_fetcher.zig");
pub const metrics = @import("metrics.zig");
pub const http_ws = @import("http_ws.zig");
pub const archive = @import("archive/mod.zig");
pub const core_rpc = @import("core_rpc.zig");
pub const gateway_main = @import("gateway_main.zig");
pub const raft_net = @import("raft_net.zig");
pub const cluster_crypto = @import("cluster_crypto.zig");

const ServerConfig = config.ServerConfig;
const ServerMode = config.ServerMode;
const ParseDiagnostic = config.ParseDiagnostic;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;
const CoreNode = core_rpc.CoreNode;
const GatewayServer = gateway_main.GatewayServer;

var g_signal_stop: std.atomic.Value(bool) = .init(false);

fn handleShutdownSignal(_: std.posix.SIG) callconv(.c) void {
    g_signal_stop.store(true, .release);
}

fn installShutdownSignalHandlers() void {
    g_signal_stop.store(false, .release);
    const sa = std.posix.Sigaction{
        .handler = .{ .handler = handleShutdownSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &sa, null);
    std.posix.sigaction(std.posix.SIG.INT, &sa, null);
}

fn spawnSignalWatchdog(comptime T: type, target: *T, stop_watchdog: *std.atomic.Value(bool)) ?std.Thread {
    return std.Thread.spawn(.{}, struct {
        fn run(t: *T, done: *std.atomic.Value(bool)) void {
            while (!done.load(.acquire)) {
                if (g_signal_stop.load(.acquire)) {
                    t.requestStop();
                    return;
                }
                { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 50) catch {}; }
            }
        }
    }.run, .{ target, stop_watchdog }) catch null;
}

fn writeStdout(io: std.Io, text: []const u8) void {
    var wbuf: [4096]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &wbuf);
    w.interface.writeAll(text) catch return;
    w.interface.flush() catch {};
}

fn printUsage(io: std.Io) void {
    writeStdout(io,
        \\ZDB Server — Local-First, Real-Time, Raft-Replicated Database
        \\
        \\USAGE:
        \\  zdb-server [OPTIONS]
        \\  zdb-server restore <backup_id_or_path> --data-dir <dir> [RESTORE OPTIONS]
        \\  zdb-server --help | -h
        \\
        \\MODES & QUICKSTART:
        \\  zdb-server --dev                              Start single-node dev server + Studio UI
        \\  zdb-server --mode=core --peers=...            Start Raft Core node
        \\  zdb-server --mode=gateway --core-endpoints=.. Start stateless HTTP/WS edge Gateway
        \\  zdb-server restore auto-1-... --data-dir ./db Restore verified backup & bump epoch
        \\  zdb-server restore auto-1-... --data-dir ./db --target-time 2026-12-27T18:00:00Z
        \\                                                Point-in-time recovery (PITR) via archived WAL
        \\
        \\OPTIONS (CLI flag / Environment variable):
        \\  --mode <single-node|core|gateway>   ZDB_MODE                     Server role (default: single-node)
        \\  --dev                               ZDB_DEV                      Dev mode (anon access, pretty logs, scan threshold=1000)
        \\  --data-dir <path>                   ZDB_DATA_DIR                 Data directory (default: ./zdb_data)
        \\  --listen <host:port>                ZDB_HTTP_ADDR / PORT         HTTP/WS listen addr (default: 127.0.0.1:7654)
        \\  --core-rpc-listen <host:port>       ZDB_CORE_RPC_ADDR            Internal Core RPC addr (default: 127.0.0.1:7655)
        \\  --raft-listen <host:port>           ZDB_RAFT_ADDR                Raft peer transport addr (default: 127.0.0.1:7656)
        \\  --raft-enabled                      ZDB_RAFT_ENABLED             Enable Raft consensus mode
        \\  --node-id <id>                      ZDB_NODE_ID / POD_NAME       Cluster node ID (default: node-1; also ZDB_RAFT_NODE_ID)
        \\  --peers <csv> / --raft-peers <csv>  ZDB_PEERS / ZDB_RAFT_PEERS   Comma-separated Raft peers (id=host:port,...)
        \\  --raft-groups <N>                   ZDB_RAFT_GROUPS              Number of Multi-Raft groups (default: 1)
        \\  --core-endpoints <csv>              ZDB_CORE_ENDPOINTS           Gateway upstream Core RPC endpoints
        \\  --message-buckets <N>               ZDB_MESSAGE_BUCKETS          Default message hash-bucket count (default: 8)
        \\  --block-cache-mb <MB>               ZDB_BLOCK_CACHE_MB           LSM SSTable block cache size in MiB (default: 32)
        \\  --jwks-url <url|path>               ZDB_JWKS_URL                 OIDC JWKS URL (https://, http://, file://, or path)
        \\  --jwt-issuer <iss>                  ZDB_JWT_ISSUER               Expected JWT issuer claim
        \\  --jwt-audience <aud>                ZDB_JWT_AUDIENCE             Expected JWT audience claim
        \\  --jwt-hs256-secret <secret>         ZDB_JWT_HS256_SECRET         Static HS256 JWT secret
        \\  --gateway-secret <secret>           ZDB_GATEWAY_SECRET           Role-separated Gateway<->Core AEAD PSK (>=32B)
        \\  --gateway-secret-prev <secret>      ZDB_GATEWAY_SECRET_PREV      Previous Gateway<->Core PSK for zero-downtime rotation
        \\  --raft-secret <secret>              ZDB_RAFT_SECRET              Role-separated Core<->Core Raft AEAD PSK (>=32B)
        \\  --raft-secret-prev <secret>         ZDB_RAFT_SECRET_PREV         Previous Raft PSK for zero-downtime rotation
        \\  --cluster-secret <secret>           ZDB_CLUSTER_SECRET           Fallback shared cluster PSK (>=32B)
        \\  --cluster-secret-prev <secret>      ZDB_CLUSTER_SECRET_PREV      Previous fallback cluster PSK for rotation
        \\  --archive-endpoint <url|dir>        ZDB_ARCHIVE_ENDPOINT         S3/GCS/local backup archive endpoint
        \\  --archive-bucket <name>             ZDB_ARCHIVE_BUCKET           Backup bucket name (default: zdb-backups)
        \\  --archive-signing-key <key>         ZDB_ARCHIVE_SIGNING_KEY      HMAC-SHA256 signing key for backup descriptors
        \\  --archive-bearer-token <token>      ZDB_ARCHIVE_BEARER_TOKEN     Static OAuth2/GCS bearer token for archive HTTP requests
        \\  --archive-access-key-id <id>        ZDB_ARCHIVE_ACCESS_KEY_ID    AWS SigV4 access key ID (fallback: AWS_ACCESS_KEY_ID)
        \\  --archive-secret-access-key <key>   ZDB_ARCHIVE_SECRET_ACCESS_KEY AWS SigV4 secret key (fallback: AWS_SECRET_ACCESS_KEY)
        \\  --archive-region <region>           ZDB_ARCHIVE_REGION           AWS SigV4 region (default: us-east-1; fallback: AWS_REGION)
        \\  --archive-session-token <token>     ZDB_ARCHIVE_SESSION_TOKEN    Optional AWS STS session token (fallback: AWS_SESSION_TOKEN)
        \\  --restore-root <dir>                ZDB_RESTORE_ROOT             Allowed root directory for HTTP POST /admin/restore
        \\  --backup-interval-sec <sec>         ZDB_BACKUP_INTERVAL_SEC      Automated periodic backup interval (0=disabled)
        \\  --gc-interval-sec <sec>             ZDB_GC_INTERVAL_SEC          Automated GC sweep interval (0=disabled)
        \\  --gc-retention-sec <sec>            ZDB_GC_RETENTION_SEC         MVCC/journal retention window (default: 86400)
        \\  --unindexed-scan-threshold <N>      ZDB_UNINDEXED_SCAN_THRESHOLD Max rows for unindexed fallback (0=strict, 1000 in --dev)
        \\  --allow-anonymous-dev               ZDB_ALLOW_ANONYMOUS_DEV      Allow unauthenticated access (dev only)
        \\  --unsafe-dev-bind                   ZDB_UNSAFE_DEV_BIND          Override loopback-only guard when anonymous dev is enabled
        \\  --metrics-require-auth              ZDB_METRICS_REQUIRE_AUTH     Require role=metrics or admin JWT on GET /metrics
        \\  --log-format <json|pretty>          ZDB_LOG_FORMAT               Log output format (default: json; pretty in --dev)
        \\  --ws-max-pending-bytes <bytes>      ZDB_WS_MAX_PENDING_BYTES     Per-WS outbound backpressure cap (default: 1048576)
        \\  --ws-max-subs-per-conn <N>          ZDB_WS_MAX_SUBS_PER_CONN     Max subscriptions per WS (default: 256)
        \\  --ws-idle-timeout-sec <sec>         ZDB_WS_IDLE_TIMEOUT_SEC      Idle WebSocket timeout (default: 3600)
        \\  --ws-auth-deadline-ms <ms>          ZDB_WS_AUTH_DEADLINE_MS      Pre-auth WebSocket deadline (default: 5000)
        \\  -h, --help                                                       Show this help message and exit
        \\
        \\RESTORE / PITR OPTIONS (run `zdb-server restore --help` for full details):
        \\  --target-time <ts>                  PITR UTC cutoff (ISO-8601 YYYY-MM-DDTHH:MM:SS[.fff]Z, Unix sec, or Unix ns >1e15)
        \\  --target-seq <u64>                  PITR target WAL sequence number (implies --replay-wal)
        \\  --replay-wal                        Replay archived WAL segments after restoring the base backup
        \\  --node-id <id>                      Override WAL archive source node ID (default: auto-derived from backup)
        \\
    );
}

fn printRestoreUsage(io: std.Io) void {
    writeStdout(io,
        \\USAGE:
        \\  zdb-server restore <backup_id_or_path> --data-dir <dir> [OPTIONS]
        \\
        \\OPTIONS:
        \\  --data-dir <dir>              Target database data directory (env: ZDB_DATA_DIR)
        \\  --archive-endpoint <url|dir>  HTTP/HTTPS S3 endpoint or local archive dir (env: ZDB_ARCHIVE_ENDPOINT)
        \\  --archive-bucket <name>       Archive bucket name (default: zdb-backups, env: ZDB_ARCHIVE_BUCKET)
        \\  --signing-key <key>                Optional HMAC-SHA256 verification key (alias: --archive-signing-key, env: ZDB_ARCHIVE_SIGNING_KEY)
        \\  --archive-bearer-token <tok>       Optional OAuth2/GCS bearer token (env: ZDB_ARCHIVE_BEARER_TOKEN)
        \\  --archive-access-key-id <id>       Optional AWS SigV4 access key ID (env: ZDB_ARCHIVE_ACCESS_KEY_ID / AWS_ACCESS_KEY_ID)
        \\  --archive-secret-access-key <key>  Optional AWS SigV4 secret key (env: ZDB_ARCHIVE_SECRET_ACCESS_KEY / AWS_SECRET_ACCESS_KEY)
        \\  --archive-region <region>          AWS SigV4 region (default: us-east-1, env: ZDB_ARCHIVE_REGION / AWS_REGION)
        \\  --archive-session-token <tok>      Optional AWS STS session token (env: ZDB_ARCHIVE_SESSION_TOKEN / AWS_SESSION_TOKEN)
        \\  --node-id <id>                Override WAL archive node ID (default: auto-derived from backup descriptor)
        \\  --target-time <ts>            PITR target UTC time: ISO-8601 (YYYY-MM-DDTHH:MM:SS[.fff]Z),
        \\                                Unix seconds, or Unix nanoseconds (>1e15); implies --replay-wal
        \\  --target-seq <u64>            PITR target WAL sequence number; implies --replay-wal
        \\  --replay-wal                  Replay archived WAL segments after restoring the base backup
        \\  -h, --help                    Show this help message
        \\
        \\EXAMPLES:
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --archive-endpoint http://127.0.0.1:9000
        \\  zdb-server restore ./archive/zdb-backups/backups/auto-1-1735300000-1 --data-dir ./zdb_data
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --target-time 2026-12-27T18:00:00Z
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --target-seq 4200
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --replay-wal --node-id zdb-core-2
        \\
    );
}

fn isLeapYear(year: u32) bool {
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0);
}

fn daysInMonth(year: u32, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 0,
    };
}

fn parseFixedDigits(slice: []const u8) error{InvalidTargetTime}!u32 {
    if (slice.len == 0) return error.InvalidTargetTime;
    var acc: u32 = 0;
    for (slice) |c| {
        if (c < '0' or c > '9') return error.InvalidTargetTime;
        acc = acc * 10 + @as(u32, c - '0');
    }
    return acc;
}

/// Parses a PITR `--target-time` CLI value into Unix epoch nanoseconds (`i64`).
/// Accepts:
/// - Unix seconds (unsigned integer <= 1e15)
/// - Unix nanoseconds (unsigned integer > 1e15)
/// - ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS.f..fZ`, 1-9 fractional digits)
pub fn parseTargetTimeNs(raw: []const u8) error{InvalidTargetTime}!i64 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return error.InvalidTargetTime;

    var all_digits = true;
    for (s) |c| {
        if (c < '0' or c > '9') {
            all_digits = false;
            break;
        }
    }
    if (all_digits) {
        const v = std.fmt.parseInt(i64, s, 10) catch return error.InvalidTargetTime;
        if (v > 1_000_000_000_000_000) {
            return v;
        }
        return std.math.mul(i64, v, std.time.ns_per_s) catch return error.InvalidTargetTime;
    }

    // ISO-8601 UTC: YYYY-MM-DDTHH:MM:SS[.f...]Z
    if (s.len < 20) return error.InvalidTargetTime;
    if (s[s.len - 1] != 'Z' and s[s.len - 1] != 'z') return error.InvalidTargetTime;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't') or s[13] != ':' or s[16] != ':') {
        return error.InvalidTargetTime;
    }

    const year = try parseFixedDigits(s[0..4]);
    const month = try parseFixedDigits(s[5..7]);
    const day = try parseFixedDigits(s[8..10]);
    const hour = try parseFixedDigits(s[11..13]);
    const minute = try parseFixedDigits(s[14..16]);
    const second = try parseFixedDigits(s[17..19]);

    if (year < 1970 or year > 2262) return error.InvalidTargetTime;
    if (month < 1 or month > 12) return error.InvalidTargetTime;
    if (day < 1 or day > daysInMonth(year, month)) return error.InvalidTargetTime;
    if (hour > 23 or minute > 59 or second > 59) return error.InvalidTargetTime;

    var frac_ns: i64 = 0;
    if (s.len > 20) {
        if (s[19] != '.') return error.InvalidTargetTime;
        const frac = s[20 .. s.len - 1];
        if (frac.len == 0 or frac.len > 9) return error.InvalidTargetTime;
        var scale: i64 = 100_000_000;
        for (frac) |c| {
            if (c < '0' or c > '9') return error.InvalidTargetTime;
            frac_ns += @as(i64, c - '0') * scale;
            scale = @divTrunc(scale, 10);
        }
    }

    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01 UTC).
    const y_adj: i64 = @as(i64, year) - @as(i64, if (month <= 2) 1 else 0);
    const era: i64 = @divFloor(y_adj, 400);
    const yoe: i64 = y_adj - era * 400;
    const m_adj: i64 = @as(i64, month) + (if (month > 2) @as(i64, -3) else @as(i64, 9));
    const doy: i64 = @divTrunc(153 * m_adj + 2, 5) + @as(i64, day) - 1;
    const doe: i64 = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    const days_since_epoch: i64 = era * 146097 + doe - 719468;

    const total_sec: i64 = days_since_epoch * 86400 +
        @as(i64, hour) * 3600 +
        @as(i64, minute) * 60 +
        @as(i64, second);
    const sec_ns = std.math.mul(i64, total_sec, std.time.ns_per_s) catch return error.InvalidTargetTime;
    return std.math.add(i64, sec_ns, frac_ns) catch return error.InvalidTargetTime;
}

const RestoreCliArgs = struct {
    show_help: bool = false,
    backup_id_or_path: ?[]const u8 = null,
    data_dir: []const u8 = "./zdb_data",
    archive_endpoint: []const u8 = "",
    archive_bucket: []const u8 = "zdb-backups",
    signing_key: ?[]const u8 = null,
    bearer_token: ?[]const u8 = null,
    access_key_id: []const u8 = "",
    secret_access_key: []const u8 = "",
    region: []const u8 = "us-east-1",
    session_token: []const u8 = "",
    node_id: []const u8 = "",
    target_time_ns: ?i64 = null,
    target_seq: ?u64 = null,
    replay_wal: bool = false,
};

fn parseRestoreCliArgs(
    io: ?std.Io,
    argv: []const []const u8,
    env_map: ?*const std.process.Environ.Map,
) !RestoreCliArgs {
    var parsed = RestoreCliArgs{
        .data_dir = if (env_map) |em| (em.get("ZDB_DATA_DIR") orelse "./zdb_data") else "./zdb_data",
        .archive_endpoint = if (env_map) |em| (em.get("ZDB_ARCHIVE_ENDPOINT") orelse "") else "",
        .archive_bucket = if (env_map) |em| (em.get("ZDB_ARCHIVE_BUCKET") orelse "zdb-backups") else "zdb-backups",
        .signing_key = if (env_map) |em| em.get("ZDB_ARCHIVE_SIGNING_KEY") else null,
        .bearer_token = if (env_map) |em| em.get("ZDB_ARCHIVE_BEARER_TOKEN") else null,
        .access_key_id = if (env_map) |em| (em.get("ZDB_ARCHIVE_ACCESS_KEY_ID") orelse em.get("AWS_ACCESS_KEY_ID") orelse "") else "",
        .secret_access_key = if (env_map) |em| (em.get("ZDB_ARCHIVE_SECRET_ACCESS_KEY") orelse em.get("AWS_SECRET_ACCESS_KEY") orelse "") else "",
        .region = if (env_map) |em| (em.get("ZDB_ARCHIVE_REGION") orelse em.get("AWS_REGION") orelse "us-east-1") else "us-east-1",
        .session_token = if (env_map) |em| (em.get("ZDB_ARCHIVE_SESSION_TOKEN") orelse em.get("AWS_SESSION_TOKEN") orelse "") else "",
    };

    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            parsed.show_help = true;
            return parsed;
        }
        if (std.mem.startsWith(u8, arg, "--")) {
            const body = arg[2..];
            var key = body;
            var val_opt: ?[]const u8 = null;
            if (std.mem.findScalar(u8, body, '=')) |eq| {
                key = body[0..eq];
                val_opt = body[eq + 1 ..];
            }

            // Boolean flags (must not consume the next positional argument)
            if (std.mem.eql(u8, key, "replay-wal")) {
                if (val_opt) |v| {
                    if (std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1")) {
                        parsed.replay_wal = true;
                    } else if (std.mem.eql(u8, v, "false") or std.mem.eql(u8, v, "0")) {
                        parsed.replay_wal = false;
                    } else {
                        if (io) |live_io| {
                            logger.err(live_io, "restore", "invalid boolean value for --replay-wal", &.{logger.Field.str("value", v)});
                        }
                        return error.InvalidFlagValue;
                    }
                } else {
                    parsed.replay_wal = true;
                }
                continue;
            }

            const val = val_opt orelse blk: {
                if (i + 1 >= argv.len) {
                    if (io) |live_io| {
                        logger.err(live_io, "restore", "missing value for flag", &.{logger.Field.str("flag", arg)});
                    }
                    return error.MissingFlagValue;
                }
                i += 1;
                break :blk argv[i];
            };
            if (std.mem.eql(u8, key, "data-dir")) {
                parsed.data_dir = val;
            } else if (std.mem.eql(u8, key, "archive-endpoint")) {
                parsed.archive_endpoint = val;
            } else if (std.mem.eql(u8, key, "archive-bucket")) {
                parsed.archive_bucket = val;
            } else if (std.mem.eql(u8, key, "signing-key") or std.mem.eql(u8, key, "archive-signing-key")) {
                parsed.signing_key = val;
            } else if (std.mem.eql(u8, key, "archive-bearer-token")) {
                parsed.bearer_token = val;
            } else if (std.mem.eql(u8, key, "archive-access-key-id")) {
                parsed.access_key_id = val;
            } else if (std.mem.eql(u8, key, "archive-secret-access-key")) {
                parsed.secret_access_key = val;
            } else if (std.mem.eql(u8, key, "archive-region")) {
                if (val.len > 0) parsed.region = val;
            } else if (std.mem.eql(u8, key, "archive-session-token")) {
                parsed.session_token = val;
            } else if (std.mem.eql(u8, key, "node-id")) {
                parsed.node_id = val;
            } else if (std.mem.eql(u8, key, "target-time")) {
                parsed.target_time_ns = parseTargetTimeNs(val) catch |err| {
                    if (io) |live_io| {
                        logger.err(live_io, "restore", "invalid --target-time value (expected ISO-8601 UTC YYYY-MM-DDTHH:MM:SS[.fff]Z, Unix sec, or Unix ns)", &.{
                            logger.Field.str("value", val),
                            logger.Field.str("error", @errorName(err)),
                        });
                    }
                    return err;
                };
                parsed.replay_wal = true;
            } else if (std.mem.eql(u8, key, "target-seq")) {
                parsed.target_seq = std.fmt.parseInt(u64, val, 10) catch |err| {
                    if (io) |live_io| {
                        logger.err(live_io, "restore", "invalid --target-seq value (expected unsigned 64-bit integer)", &.{
                            logger.Field.str("value", val),
                            logger.Field.str("error", @errorName(err)),
                        });
                    }
                    return error.InvalidTargetSeq;
                };
                parsed.replay_wal = true;
            } else {
                if (io) |live_io| {
                    logger.err(live_io, "restore", "unknown restore flag", &.{logger.Field.str("flag", arg)});
                }
                return error.InvalidFlag;
            }
        } else if (parsed.backup_id_or_path == null) {
            parsed.backup_id_or_path = arg;
        } else {
            if (io) |live_io| {
                logger.err(live_io, "restore", "unexpected positional argument", &.{logger.Field.str("arg", arg)});
            }
            return error.InvalidFlag;
        }
    }

    if (parsed.target_time_ns != null or parsed.target_seq != null) {
        parsed.replay_wal = true;
    }

    return parsed;
}

fn runRestoreSubcommand(
    allocator: std.mem.Allocator,
    io: std.Io,
    argv: []const []const u8,
    env_map: *const std.process.Environ.Map,
) !void {
    const parsed = try parseRestoreCliArgs(io, argv, env_map);
    if (parsed.show_help) {
        printRestoreUsage(io);
        return;
    }

    const target_backup = parsed.backup_id_or_path orelse {
        printRestoreUsage(io);
        return error.MissingBackupId;
    };

    const use_sigv4 = parsed.access_key_id.len > 0 and
        parsed.secret_access_key.len > 0 and
        (std.mem.startsWith(u8, parsed.archive_endpoint, "http://") or
            std.mem.startsWith(u8, parsed.archive_endpoint, "https://"));

    const summary = (if (use_sigv4) blk_sv4: {
        const bucket = if (parsed.archive_bucket.len > 0) parsed.archive_bucket else "zdb-backups";
        var client = archive.ObjectStoreClient.initHttp(allocator, io, parsed.archive_endpoint, bucket) catch |err| {
            break :blk_sv4 err;
        };
        defer client.deinit();
        if (parsed.signing_key) |sk| {
            if (sk.len > 0) client.setSigningKey(sk) catch |err| break :blk_sv4 err;
        }
        if (parsed.bearer_token) |bt| {
            if (bt.len > 0) client.setBearerToken(bt) catch |err| break :blk_sv4 err;
        }
        client.setSigV4Credentials(.{
            .access_key_id = parsed.access_key_id,
            .secret_access_key = parsed.secret_access_key,
            .region = if (parsed.region.len > 0) parsed.region else "us-east-1",
            .session_token = parsed.session_token,
        }) catch |err| break :blk_sv4 err;
        break :blk_sv4 archive.BackupManager.restoreFromStorePitrForNode(
            allocator,
            io,
            &client,
            target_backup,
            parsed.data_dir,
            archive.backup_restore.default_max_total_backup_bytes,
            parsed.target_time_ns,
            parsed.target_seq,
            parsed.replay_wal,
            parsed.node_id,
        );
    } else archive.BackupManager.restoreFromArchive(allocator, io, .{
        .backup_id_or_path = target_backup,
        .target_data_dir = parsed.data_dir,
        .archive_endpoint = parsed.archive_endpoint,
        .archive_bucket = parsed.archive_bucket,
        .signing_key = parsed.signing_key,
        .bearer_token = parsed.bearer_token,
        .node_id = parsed.node_id,
        .target_time_ns = parsed.target_time_ns,
        .target_seq = parsed.target_seq,
        .replay_wal = parsed.replay_wal,
    })) catch |err| {
        logger.err(io, "restore", "backup restore failed", &.{
            logger.Field.str("backup", target_backup),
            logger.Field.str("data_dir", parsed.data_dir),
            logger.Field.str("error", @errorName(err)),
        });
        return err;
    };
    defer summary.deinit(allocator);

    logger.info(io, "restore", "backup restore complete", &.{
        logger.Field.str("backup", summary.backup_name),
        logger.Field.str("data_dir", parsed.data_dir),
        logger.Field.uint("previous_epoch", summary.previous_epoch),
        logger.Field.uint("new_epoch", summary.new_epoch),
        logger.Field.uint("sst_count", summary.sst_count),
        logger.Field.uint("wal_count", summary.wal_count),
        logger.Field.uint("partitions_updated", summary.partitions_updated),
        logger.Field.uint("wal_segments_replayed", summary.wal_segments_replayed),
        logger.Field.uint("wal_frames_replayed", summary.wal_frames_replayed),
        logger.Field.uint("recovered_max_seq", summary.recovered_max_seq),
    });

    var out_buf: [1024]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &out_buf,
        "Restore complete: backup={s} data_dir={s} epoch={d}->{d} ssts={d} wals={d} partitions_updated={d} wal_segments_replayed={d} wal_frames_replayed={d} recovered_max_seq={d}\n",
        .{
            summary.backup_name,
            parsed.data_dir,
            summary.previous_epoch,
            summary.new_epoch,
            summary.sst_count,
            summary.wal_count,
            summary.partitions_updated,
            summary.wal_segments_replayed,
            summary.wal_frames_replayed,
            summary.recovered_max_seq,
        },
    ) catch "Restore complete.\n";
    writeStdout(io, msg);
}

fn formatDisplayHost(listen: []const u8) []const u8 {
    if (std.mem.startsWith(u8, listen, "0.0.0.0:") or std.mem.startsWith(u8, listen, ":")) {
        return "127.0.0.1";
    }
    if (std.mem.startsWith(u8, listen, "[")) {
        if (std.mem.findScalar(u8, listen, ']')) |end| return listen[0 .. end + 1];
    }
    if (std.mem.findScalarLast(u8, listen, ':')) |c| {
        const host = listen[0..c];
        return if (host.len > 0) host else "127.0.0.1";
    }
    return "127.0.0.1";
}

fn printStartupBanner(
    io: std.Io,
    cfg: *const ServerConfig,
    bound_http_port: u16,
    bound_rpc_port: ?u16,
) void {
    const host = formatDisplayHost(cfg.listen);
    var stack_buf: [2048]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
    const alloc = fba.allocator();
    var out: std.ArrayList(u8) = .empty;

    out.print(alloc,
        \\
        \\  ███████╗██████╗ ██████╗ 
        \\  ╚══███╔╝██╔══██╗██╔══██╗   mode     : {s}
        \\    ███╔╝ ██║  ██║██████╔╝   listen   : http://{s}:{d}
        \\   ███╔╝  ██║  ██║██╔══██╗   studio   : http://{s}:{d}/studio
        \\  ███████╗██████╔╝██████╔╝   health   : http://{s}:{d}/healthz
        \\  ╚══════╝╚═════╝ ╚═════╝
        \\
    , .{
        cfg.mode.toString(),
        host,
        bound_http_port,
        host,
        bound_http_port,
        host,
        bound_http_port,
    }) catch {};

    if (cfg.mode == .core) {
        out.print(alloc, "  node_id : {s}  rpc_port : {d}  raft : {s} (peers={d}, groups={d})\n", .{
            cfg.node_id,
            bound_rpc_port orelse 0,
            cfg.raft_listen,
            cfg.peers.len,
            cfg.raft_groups,
        }) catch {};
    } else if (cfg.mode == .gateway) {
        out.print(alloc, "  node_id : {s}  core_endpoints : {d}  jwks : {s}\n", .{
            cfg.node_id,
            cfg.core_endpoints.len,
            if (cfg.jwks_url.len > 0) cfg.jwks_url else "(static HS256 / none)",
        }) catch {};
    } else {
        out.print(alloc, "  data_dir: {s}\n", .{cfg.data_dir}) catch {};
    }

    if (cfg.dev_mode or cfg.allow_anonymous_dev) {
        out.print(
            alloc,
            "  WARNING : --dev / anonymous access active (unindexed_scan_threshold={d}); DO NOT use in production!\n",
            .{cfg.unindexed_scan_threshold},
        ) catch {};
    }
    out.append(alloc, '\n') catch {};

    logger.writeBannerStderr(io, out.items);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    // Collect CLI arguments once to inspect subcommands (`restore`, `help`) cleanly.
    var argv_list: std.ArrayList([]const u8) = .empty;
    defer argv_list.deinit(allocator);
    {
        var it = init.minimal.args.iterate();
        _ = it.next(); // argv[0]
        while (it.next()) |arg| {
            try argv_list.append(allocator, arg);
        }
    }

    if (argv_list.items.len > 0) {
        const first = argv_list.items[0];
        if (std.mem.eql(u8, first, "help") or std.mem.eql(u8, first, "--help") or std.mem.eql(u8, first, "-h")) {
            printUsage(io);
            return;
        }
        if (std.mem.eql(u8, first, "restore")) {
            try runRestoreSubcommand(allocator, io, argv_list.items[1..], init.environ_map);
            return;
        }
    }

    installShutdownSignalHandlers();

    var diag = ParseDiagnostic{};
    var cfg = ServerConfig.parseSliceWithDiagnostics(allocator, argv_list.items, init.environ_map, &diag) catch |err| {
        var msg_buf: [512]u8 = undefined;
        const detail = diag.formatMessage(&msg_buf);
        logger.err(io, "config", "failed to parse server configuration", &.{
            logger.Field.str("error", @errorName(err)),
            logger.Field.str("detail", detail),
        });
        logger.writeBannerStderr(io, "Hint: run `zdb-server --help` to see all supported flags and environment variables.\n");
        return err;
    };
    defer cfg.deinit();

    if (cfg.show_help) {
        printUsage(io);
        return;
    }

    logger.configureGlobal(cfg.log_format, if (cfg.dev_mode) .debug else .info);

    switch (cfg.mode) {
        .single_node => {
            const runtime = try ServerRuntime.create(allocator, io, cfg);
            defer runtime.destroy();

            var srv = try HttpWsServer.bind(runtime);
            defer srv.deinit();

            var wd_done = std.atomic.Value(bool).init(false);
            const wd = spawnSignalWatchdog(HttpWsServer, &srv, &wd_done);
            defer {
                wd_done.store(true, .release);
                if (wd) |t| t.join();
            }

            if (cfg.log_format == .pretty) {
                printStartupBanner(io, &cfg, srv.bound_port, null);
            }
            logger.info(io, "server", "listening", &.{
                logger.Field.str("mode", cfg.mode.toString()),
                logger.Field.str("listen", cfg.listen),
                logger.Field.uint("port", srv.bound_port),
                logger.Field.str("data_dir", cfg.data_dir),
                logger.Field.boolean("dev", cfg.dev_mode),
            });
            srv.serve();
            // Graceful WAL fsync before exit (respects write_mutex, WAL pipeline drain/quiesce & fail-stop handling)
            var shutdown_sync_err: ?anyerror = null;
            runtime.lockEngineExclusiveDrained();
            if (comptime @hasDecl(@TypeOf(runtime.lsm), "waitForWalPipelineQuiesce")) {
                runtime.lsm.waitForWalPipelineQuiesce();
            }
            runtime.lsm.syncWal(0) catch |err| {
                shutdown_sync_err = err;
                logger.err(io, "server", "graceful WAL sync on shutdown failed", &.{
                    logger.Field.str("mode", cfg.mode.toString()),
                    logger.Field.str("error", @errorName(err)),
                });
            };
            runtime.unlockEngineExclusive();
            if (shutdown_sync_err) |err| return err;
            logger.info(io, "server", "shutdown complete", &.{
                logger.Field.str("mode", cfg.mode.toString()),
            });
        },
        .core => {
            if (cfg.raft_listen.len > 0) {
                const raft_addr = try archive.local_object_store.parseListenAddress(cfg.raft_listen);
                logger.info(io, "core", "starting core node", &.{
                    logger.Field.str("node_id", cfg.node_id),
                    logger.Field.str("listen", cfg.listen),
                    logger.Field.str("core_rpc_listen", cfg.core_rpc_listen),
                    logger.Field.str("raft_listen", cfg.raft_listen),
                    logger.Field.uint("raft_port", raft_addr.getPort()),
                    logger.Field.uint("peers", cfg.peers.len),
                    logger.Field.str("data_dir", cfg.data_dir),
                });
            } else {
                logger.info(io, "core", "starting core node", &.{
                    logger.Field.str("node_id", cfg.node_id),
                    logger.Field.str("listen", cfg.listen),
                    logger.Field.str("core_rpc_listen", cfg.core_rpc_listen),
                    logger.Field.uint("peers", cfg.peers.len),
                    logger.Field.str("data_dir", cfg.data_dir),
                });
            }
            const runtime = try ServerRuntime.create(allocator, io, cfg);
            defer runtime.destroy();

            const core_node = try CoreNode.start(runtime);
            defer core_node.deinit();

            var wd_done = std.atomic.Value(bool).init(false);
            const wd = spawnSignalWatchdog(CoreNode, core_node, &wd_done);
            defer {
                wd_done.store(true, .release);
                if (wd) |t| t.join();
            }

            if (cfg.log_format == .pretty) {
                printStartupBanner(io, &cfg, core_node.bound_http_port, core_node.bound_rpc_port);
            }
            logger.info(io, "core", "listening", &.{
                logger.Field.str("node_id", cfg.node_id),
                logger.Field.str("http", cfg.listen),
                logger.Field.uint("http_port", core_node.bound_http_port),
                logger.Field.str("rpc", cfg.core_rpc_listen),
                logger.Field.uint("rpc_port", core_node.bound_rpc_port),
                logger.Field.str("raft", cfg.raft_listen),
                logger.Field.uint("peers", cfg.peers.len),
                logger.Field.str("data_dir", cfg.data_dir),
            });
            core_node.serve();
            // Graceful WAL fsync before exit (respects write_mutex, WAL pipeline drain/quiesce & fail-stop handling)
            var shutdown_sync_err: ?anyerror = null;
            runtime.lockEngineExclusiveDrained();
            if (comptime @hasDecl(@TypeOf(runtime.lsm), "waitForWalPipelineQuiesce")) {
                runtime.lsm.waitForWalPipelineQuiesce();
            }
            runtime.lsm.syncWal(0) catch |err| {
                shutdown_sync_err = err;
                logger.err(io, "core", "graceful WAL sync on shutdown failed", &.{
                    logger.Field.str("node_id", cfg.node_id),
                    logger.Field.str("error", @errorName(err)),
                });
            };
            runtime.unlockEngineExclusive();
            if (shutdown_sync_err) |err| return err;
            logger.info(io, "core", "shutdown complete", &.{
                logger.Field.str("node_id", cfg.node_id),
            });
        },
        .gateway => {
            logger.info(io, "gateway", "starting gateway", &.{
                logger.Field.str("node_id", cfg.node_id),
                logger.Field.str("listen", cfg.listen),
                logger.Field.uint("core_endpoints", cfg.core_endpoints.len),
                logger.Field.str("jwks_url", cfg.jwks_url),
            });
            const gw = try GatewayServer.create(allocator, io, cfg, .{
                .max_subs_per_conn = cfg.ws_max_subs_per_conn,
                .max_pending_bytes_per_conn = cfg.ws_max_pending_bytes,
            });
            defer gw.destroy();

            var wd_done = std.atomic.Value(bool).init(false);
            const wd = spawnSignalWatchdog(GatewayServer, gw, &wd_done);
            defer {
                wd_done.store(true, .release);
                if (wd) |t| t.join();
            }

            if (cfg.log_format == .pretty) {
                printStartupBanner(io, &cfg, gw.bound_port, null);
            }
            logger.info(io, "gateway", "listening", &.{
                logger.Field.str("node_id", cfg.node_id),
                logger.Field.str("listen", cfg.listen),
                logger.Field.uint("port", gw.bound_port),
                logger.Field.uint("connected_cores", gw.core_clients.items.len),
            });
            gw.serve();
            logger.info(io, "gateway", "shutdown complete", &.{
                logger.Field.str("node_id", cfg.node_id),
            });
        },
    }
}

// --- Unit & Localhost Loopback Integration Tests (`zig build test-jalon1`, `zig build test-jalon3`) ---

test {
    _ = config;
    _ = logger;
    _ = jwks_fetcher;
    _ = metrics;
    _ = http_ws;
    _ = archive;
    _ = core_rpc;
    _ = gateway_main;
}

test "ServerConfig parses CLI flags and environment variables" {
    const testing = std.testing;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();

    try env.put("PORT", "9090");
    try env.put("ZDB_CORE_ENDPOINTS", "127.0.0.1:7655, 127.0.0.1:7665");
    try env.put("ZDB_ARCHIVE_ENDPOINT", "http://127.0.0.1:9000");
    try env.put("ZDB_ARCHIVE_BUCKET", "zdb-backups");
    try env.put("ZDB_JWKS_URL", "http://127.0.0.1:8080/.well-known/jwks.json");
    try env.put("ZDB_JWT_ISSUER", "https://issuer.local");
    try env.put("ZDB_JWT_AUDIENCE", "zdb-api");

    const argv = [_][]const u8{
        "--mode=gateway",
        "--data-dir",
        "/tmp/zdb_cfg_test",
        "--core-rpc-listen=127.0.0.1:7755",
        "--raft-listen=127.0.0.1:7756",
        "--node-id=gw-1",
        "--peers=n1:7756,n2:7757",
    };

    var cfg = try ServerConfig.parseSlice(testing.allocator, &argv, &env);
    defer cfg.deinit();

    try testing.expectEqual(ServerMode.gateway, cfg.mode);
    try testing.expectEqualStrings("0.0.0.0:9090", cfg.listen);
    try testing.expectEqualStrings("/tmp/zdb_cfg_test", cfg.data_dir);
    try testing.expectEqualStrings("127.0.0.1:7755", cfg.core_rpc_listen);
    try testing.expectEqualStrings("127.0.0.1:7756", cfg.raft_listen);
    try testing.expectEqualStrings("http://127.0.0.1:9000", cfg.archive_endpoint);
    try testing.expectEqualStrings("zdb-backups", cfg.archive_bucket);
    try testing.expectEqualStrings("http://127.0.0.1:8080/.well-known/jwks.json", cfg.jwks_url);
    try testing.expectEqualStrings("https://issuer.local", cfg.jwt_issuer);
    try testing.expectEqualStrings("zdb-api", cfg.jwt_audience);
    try testing.expectEqualStrings("gw-1", cfg.node_id);
    try testing.expectEqual(@as(usize, 2), cfg.peers.len);
    try testing.expectEqual(@as(usize, 2), cfg.core_endpoints.len);
}

test "parseTargetTimeNs parses Unix seconds, Unix nanoseconds, and ISO-8601 UTC timestamps" {
    const testing = std.testing;

    // Unix seconds (<= 1e15)
    try testing.expectEqual(@as(i64, 0), try parseTargetTimeNs("0"));
    try testing.expectEqual(@as(i64, 1_735_300_000 * std.time.ns_per_s), try parseTargetTimeNs("1735300000"));
    try testing.expectEqual(@as(i64, 1_798_397_038 * std.time.ns_per_s), try parseTargetTimeNs(" 1798397038 "));

    // Unix nanoseconds (> 1e15)
    try testing.expectEqual(@as(i64, 1_000_000_000_000_001), try parseTargetTimeNs("1000000000000001"));
    try testing.expectEqual(@as(i64, 1_735_300_000_123_456_789), try parseTargetTimeNs("1735300000123456789"));

    // ISO-8601 UTC without fractional seconds
    try testing.expectEqual(@as(i64, 0), try parseTargetTimeNs("1970-01-01T00:00:00Z"));
    // 2000-02-29 (leap day divisible by 400): 11016 days since 1970-01-01
    const leap_2000_sec: i64 = 11016 * 86400 + 12 * 3600 + 34 * 60 + 56;
    try testing.expectEqual(leap_2000_sec * std.time.ns_per_s, try parseTargetTimeNs("2000-02-29T12:34:56Z"));
    // 2026-12-27T18:43:58Z: 20814 days since 1970-01-01
    const dec_2026_sec: i64 = 20814 * 86400 + 18 * 3600 + 43 * 60 + 58;
    try testing.expectEqual(dec_2026_sec * std.time.ns_per_s, try parseTargetTimeNs("2026-12-27T18:43:58Z"));

    // ISO-8601 UTC with fractional seconds (1 to 9 digits, lowercase t/z supported)
    try testing.expectEqual(
        dec_2026_sec * std.time.ns_per_s + 500_000_000,
        try parseTargetTimeNs("2026-12-27T18:43:58.5Z"),
    );
    try testing.expectEqual(
        dec_2026_sec * std.time.ns_per_s + 123_000_000,
        try parseTargetTimeNs("2026-12-27T18:43:58.123Z"),
    );
    try testing.expectEqual(
        dec_2026_sec * std.time.ns_per_s + 123_456_789,
        try parseTargetTimeNs("2026-12-27t18:43:58.123456789z"),
    );

    // Invalid inputs
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs(""));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("-100"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("1000000000000000")); // overflow as sec
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-02-29T00:00:00Z")); // non-leap year
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2100-02-29T00:00:00Z")); // century non-leap
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-04-31T00:00:00Z")); // April has 30 days
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-13-01T00:00:00Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T24:00:00Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:60:00Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:60Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58")); // missing Z
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58+02:00"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58.Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58.1234567890Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("1969-12-31T23:59:59Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("not-a-timestamp"));
}

test "parseRestoreCliArgs parses PITR flags (--target-time, --target-seq, --replay-wal)" {
    const testing = std.testing;

    // --target-time implies replay_wal
    {
        const p = try parseRestoreCliArgs(null, &.{
            "auto-1-1735300000-1",
            "--data-dir",
            "./db",
            "--target-time",
            "2026-12-27T18:43:58.250Z",
        }, null);
        try testing.expectEqualStrings("auto-1-1735300000-1", p.backup_id_or_path.?);
        try testing.expectEqualStrings("./db", p.data_dir);
        try testing.expect(p.replay_wal);
        try testing.expectEqual(@as(?u64, null), p.target_seq);
        const expected_ns: i64 = (20814 * 86400 + 18 * 3600 + 43 * 60 + 58) * std.time.ns_per_s + 250_000_000;
        try testing.expectEqual(@as(?i64, expected_ns), p.target_time_ns);
    }

    // --target-seq implies replay_wal
    {
        const p = try parseRestoreCliArgs(null, &.{
            "auto-1-1735300000-1",
            "--target-seq=4200",
        }, null);
        try testing.expect(p.replay_wal);
        try testing.expectEqual(@as(?u64, 4200), p.target_seq);
        try testing.expectEqual(@as(?i64, null), p.target_time_ns);
    }

    // --replay-wal boolean flag before positional backup ID must not consume backup ID
    {
        const p = try parseRestoreCliArgs(null, &.{
            "--replay-wal",
            "auto-1-1735300000-1",
            "--node-id",
            "zdb-core-2",
        }, null);
        try testing.expect(p.replay_wal);
        try testing.expectEqualStrings("auto-1-1735300000-1", p.backup_id_or_path.?);
        try testing.expectEqualStrings("zdb-core-2", p.node_id);
    }

    // --node-id=VALUE form
    {
        const p = try parseRestoreCliArgs(null, &.{
            "auto-1-1735300000-1",
            "--node-id=zdb-core-3",
        }, null);
        try testing.expectEqualStrings("zdb-core-3", p.node_id);
    }

    // Invalid --target-seq rejected
    try testing.expectError(
        error.InvalidTargetSeq,
        parseRestoreCliArgs(null, &.{ "auto-1", "--target-seq", "notanumber" }, null),
    );
}

test "MetricsRegistry HDR histogram percentiles and Prometheus/JSON rendering" {
    const testing = std.testing;
    var reg: metrics.MetricsRegistry = .{};

    for (1..1001) |i| {
        reg.recordCommit(testing.io, @intCast(i));
    }
    reg.recordQuery(testing.io, 10, 5);
    reg.recordSubscriptionDispatch(testing.io, 4, 2);
    reg.recordOfflineReplay(testing.io, 250);
    reg.recordCacheLookup(testing.io, true);
    reg.recordCacheLookup(testing.io, false);
    reg.updateEngineGauges(testing.io, 1.25, 2.5, 0.01, 4096, 100, 3);

    const snap = reg.snapshot(testing.io);
    try testing.expect(snap.commit_latency_p50 >= 490 and snap.commit_latency_p50 <= 520);
    try testing.expect(snap.commit_latency_p95 >= 940 and snap.commit_latency_p95 <= 1000);
    try testing.expect(snap.commit_latency_p99 >= 980 and snap.commit_latency_p99 <= 1000);
    try testing.expect(snap.commit_latency_p999 >= 990 and snap.commit_latency_p999 <= 1000);

    const prom = try reg.renderPrometheusAlloc(testing.io, testing.allocator);
    defer testing.allocator.free(prom);
    const required_names = [_][]const u8{
        "commit_latency_p50",
        "commit_latency_p95",
        "commit_latency_p99",
        "commit_latency_p999",
        "write_amplification",
        "index_entries_per_write",
        "records_scanned_per_result",
        "subscription_candidates_per_write",
        "subscription_fanout",
        "changefeed_lag",
        "pending_socket_bytes",
        "offline_replay_latency",
        "transaction_conflict_rate",
        "cache_hit_ratio",
        "storage_bytes_per_record",
    };
    for (required_names) |mname| {
        try testing.expect(std.mem.find(u8, prom, mname) != null);
    }

    const json = try reg.renderJsonAlloc(testing.io, testing.allocator);
    defer testing.allocator.free(json);
    for (required_names) |mname| {
        try testing.expect(std.mem.find(u8, json, mname) != null);
    }
}

test "Localhost HTTP + RFC 6455 Binary WebSocket server end-to-end" {
    const testing = std.testing;
    const wire = zdb_core.codec.wire_codec;
    const model = zdb_core.model;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/srv_data", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const hmac_secret = "test-zdb-server-hs256-secret-key";
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwt-hs256-secret",
        hmac_secret,
        "--jwt-issuer",
        "https://auth.zdb.local",
        "--jwt-audience",
        "zdb-api",
    }, null);
    defer cfg.deinit();

    const runtime = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer runtime.destroy();

    // Register RLS policy, membership, and ready index
    _ = try runtime.membership_store.grantMembership("acme", "alice", "editor");
    try runtime.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });
    try runtime.partition_engine.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_status_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .ready,
    });

    var srv = try HttpWsServer.bind(runtime);
    const port = srv.bound_port;
    const srv_thread = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_thread.join();
    }

    const loopback_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    // 1. GET /healthz
    {
        const s = try loopback_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
        try testing.expect(std.mem.find(u8, resp, "\"status\":\"ok\"") != null);
    }

    // 2. GET /readyz and GET /metrics?format=json
    {
        const s = try loopback_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /metrics?format=json HTTP/1.1\r\nHost: localhost\r\n\r\n");
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "commit_latency_p999") != null);
    }

    // 3. POST /v1/rpc Ping -> Pong
    {
        const ping_frame = try wire.encodeFrame(testing.allocator, .ping, 0, 77, "zdb-ping");
        defer testing.allocator.free(ping_frame);
        const http_req = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ ping_frame.len, ping_frame },
        );
        defer testing.allocator.free(http_req);

        const s = try loopback_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, http_req);
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        const body_start = std.mem.find(u8, resp, "\r\n\r\n").? + 4;
        const body = resp[body_start..];
        const hdr = try wire.FrameHeader.decode(body);
        try testing.expectEqual(wire.MsgType.pong, hdr.msg_type);
        try testing.expectEqual(@as(u32, 77), hdr.request_id);
        try testing.expectEqualStrings("zdb-ping", body[wire.header_size..]);
    }

    // 4. WebSocket Upgrade on /ws + AuthReq + SubscribeReq + MutateReq (live SubscribeDelta!) + QueryReq
    {
        const ws = try loopback_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer ws.close(testing.io);

        const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        var expected_accept: [28]u8 = undefined;
        http_ws.computeWsAccept(ws_key, &expected_accept);

        const upgrade_req =
            "GET /ws HTTP/1.1\r\n" ++
            "Host: localhost\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: " ++ ws_key ++ "\r\n" ++
            "Sec-WebSocket-Version: 13\r\n\r\n";
        try sendAll(ws, testing.io, upgrade_req);

        var rx_buf: std.ArrayList(u8) = .empty;
        defer rx_buf.deinit(testing.allocator);
        const hdr_end = try readUntilHttpEnd(&rx_buf, testing.allocator, ws, testing.io);
        const hs_resp = rx_buf.items[0..hdr_end];
        try testing.expect(std.mem.find(u8, hs_resp, "101 Switching Protocols") != null);
        try testing.expect(std.mem.find(u8, hs_resp, &expected_accept) != null);
        consumeHead(&rx_buf, hdr_end);

        // AuthReq with valid HS256 JWT (exp far in future)
        const now_sec: i64 = @divFloor(runtime.clock.clock().nowNs(), std.time.ns_per_s);
        const claims_json = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"sub\":\"alice\",\"iss\":\"https://auth.zdb.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
            .{now_sec + 3600},
        );
        defer testing.allocator.free(claims_json);

        const jwt = try security.signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","typ":"JWT","kid":"default"}
        ,
            claims_json,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(jwt);

        {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, jwt);
            const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }
        {
            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.auth_resp, hdr.msg_type);
            try testing.expectEqual(@as(u8, 1), resp[wire.header_size]);
        }

        // SubscribeReq on /orgs/acme/posts (direct_collection = 1)
        {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, "/orgs/acme/posts");
            try p.append(testing.allocator, 1); // direct_collection
            try p.append(testing.allocator, 0); // has_cursor = false
            const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }
        var sub_id: u64 = 0;
        {
            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.subscribe_ack, hdr.msg_type);
            var pos: usize = wire.header_size;
            sub_id = try wire.readU64Le(resp, &pos);
            try testing.expect(sub_id > 0);
        }

        // MutateReq: set /orgs/acme/posts/p1
        {
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = 42 } },
                .{ .key = "status", .value = .{ .string = "open" } },
            });
            defer doc.deinit(testing.allocator);

            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.encodeMutationEnvelope(&p, testing.allocator, .{
                .client_id = "ws-client-1",
                .mutation_id = "mut-1",
                .op = .set,
                .path = try model.Path.parse("/orgs/acme/posts/p1"),
                .payload = doc,
            });
            const f = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 3, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }

        // Expect both MutateResp AND pushed SubscribeDelta (in either order)
        var got_mutate_resp = false;
        var got_delta = false;
        while (!got_mutate_resp or !got_delta) {
            const msg = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(msg);
            const hdr = try wire.FrameHeader.decode(msg);
            if (hdr.msg_type == .mutate_resp) {
                var pos: usize = wire.header_size;
                const rcpt = try wire.decodeMutationReceipt(msg, &pos, testing.allocator);
                defer rcpt.deinit(testing.allocator);
                try testing.expectEqual(@as(u64, 1), rcpt.revision);
                got_mutate_resp = true;
            } else if (hdr.msg_type == .subscribe_delta) {
                var pos: usize = wire.header_size;
                const d_sub_id = try wire.readU64Le(msg, &pos);
                try testing.expectEqual(sub_id, d_sub_id);
                got_delta = true;
            } else {
                return error.UnexpectedMessageType;
            }
        }

        // QueryReq on /orgs/acme/posts where status == "open" orderBy score DESC
        {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, "/orgs/acme/posts");
            try p.append(testing.allocator, 0x08); // has_limit
            try wire.writeU32Le(&p, testing.allocator, 1); // 1 filter
            try wire.writeBytes(&p, testing.allocator, "status");
            try p.append(testing.allocator, @backingInt(wire.FilterOp.eq));
            try wire.encodeValue(&p, testing.allocator, .{ .string = "open" });
            try wire.writeU32Le(&p, testing.allocator, 1); // 1 order_by
            try wire.writeBytes(&p, testing.allocator, "score");
            try p.append(testing.allocator, @backingInt(model.SortDirection.desc));
            try wire.writeU32Le(&p, testing.allocator, 10); // limit
            try wire.writeU32Le(&p, testing.allocator, 0); // projection
            try wire.writeU32Le(&p, testing.allocator, 0); // include_refs

            const f = try wire.encodeFrame(testing.allocator, .query_req, 0, 4, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }
        {
            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.query_resp, hdr.msg_type);
            var pos: usize = wire.header_size;
            _ = try wire.readU64Le(resp, &pos); // snapshot_rev
            _ = try wire.readU64Le(resp, &pos); // epoch
            const cnt = try wire.readU64Le(resp, &pos);
            try testing.expectEqual(@as(u64, 1), cnt);
        }
    }
}

fn sendAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn readAllHttp(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var tmp: [2048]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) break;
        try out.appendSlice(allocator, tmp[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

fn readUntilHttpEnd(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) !usize {
    var tmp: [1024]u8 = undefined;
    while (true) {
        if (std.mem.find(u8, buf.items, "\r\n\r\n")) |idx| return idx + 4;
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try buf.appendSlice(allocator, tmp[0..n]);
    }
}

fn consumeHead(buf: *std.ArrayList(u8), n: usize) void {
    if (n >= buf.items.len) {
        buf.clearRetainingCapacity();
        return;
    }
    const rem = buf.items.len - n;
    std.mem.copyForwards(u8, buf.items[0..rem], buf.items[n..]);
    buf.items.len = rem;
}

fn sendMaskedWsBinary(stream: std.Io.net.Stream, io: std.Io, payload: []const u8) !void {
    var hdr: [14]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x82; // FIN + binary
    if (payload.len < 126) {
        hdr[1] = 0x80 | @as(u8, @intCast(payload.len));
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 0x80 | 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 0x80 | 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }
    const mask = [4]u8{ 0x12, 0x34, 0x56, 0x78 };
    @memcpy(hdr[hlen .. hlen + 4], &mask);
    hlen += 4;

    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(hdr[0..hlen]);
    for (payload, 0..) |b, i| {
        try w.interface.writeByte(b ^ mask[i & 3]);
    }
    try w.interface.flush();
}

fn readNextWsPayload(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var tmp: [2048]u8 = undefined;
    while (true) {
        const parsed = http_ws.parseWsFrame(buf.items) catch |err| switch (err) {
            error.NeedMoreData => {
                var iov = [_][]u8{&tmp};
                const n = try stream.read(io, &iov);
                if (n == 0) return error.UnexpectedEof;
                try buf.appendSlice(allocator, tmp[0..n]);
                continue;
            },
            else => return err,
        };
        const out = try allocator.dupe(u8, parsed.payload);
        consumeHead(buf, parsed.total_len);
        return out;
    }
}

test "Jalon 3 end-to-end localhost Core <-> Gateway split + LocalObjectStore HTTP backup/restore database_epoch bump" {
    const testing = std.testing;
    const wire = zdb_core.codec.wire_codec;
    const model = zdb_core.model;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const store_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/objstore", .{&tmp.sub_path});
    defer testing.allocator.free(store_dir);
    const core_data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/core_data", .{&tmp.sub_path});
    defer testing.allocator.free(core_data_dir);
    const restored_data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/restored_data", .{&tmp.sub_path});
    defer testing.allocator.free(restored_data_dir);

    // 1. Start local HTTP S3/GCS emulator
    const obj_srv = try archive.LocalObjectStoreServer.start(testing.allocator, testing.io, store_dir, "127.0.0.1:0");
    const obj_thread = try std.Thread.spawn(.{}, archive.LocalObjectStoreServer.serve, .{obj_srv});
    defer {
        obj_srv.requestStop();
        obj_thread.join();
        obj_srv.destroy();
    }
    const archive_ep = try obj_srv.endpointAlloc(testing.allocator);
    defer testing.allocator.free(archive_ep);

    // 2. Start Stateful Core node (`--mode=core`)
    var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        core_data_dir,
        "--archive-endpoint",
        archive_ep,
        "--archive-bucket=zdb-backups",
        "--node-id=core-1",
    }, null);
    defer core_cfg.deinit();

    const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
    defer core_rt.destroy();

    _ = try core_rt.membership_store.grantMembership("acme", "alice", "editor");
    try core_rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });
    try core_rt.partition_engine.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_status_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .ready,
    });

    const core_node = try CoreNode.start(core_rt);
    const core_thread = try std.Thread.spawn(.{}, CoreNode.serve, .{core_node});
    defer {
        core_node.requestStop();
        core_thread.join();
        core_node.deinit();
    }

    const core_rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_node.bound_rpc_port});
    defer testing.allocator.free(core_rpc_ep);

    // Verify Core /healthz and /readyz directly
    {
        const core_http_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(core_node.bound_http_port) };
        const s = try core_http_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
        try testing.expect(std.mem.find(u8, resp, "\"ready\":true") != null);
    }

    // 3. Start Stateless Gateway (`--mode=gateway`) pointing to Core's RPC endpoint
    const hmac_secret = "gw-core-hs256-secret-key-256bits";
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_rpc_ep,
        "--jwt-hs256-secret",
        hmac_secret,
        "--jwt-issuer",
        "https://auth.zdb.local",
        "--jwt-audience",
        "zdb-api",
        "--node-id=gw-1",
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{
        .max_ws_connections = 64,
        .max_subs_per_conn = 2,
        .max_pending_bytes_per_conn = 1024 * 1024,
    });
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }

    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };

    // Verify Gateway /healthz, /readyz, /metrics
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
        try testing.expect(std.mem.find(u8, resp, "\"ready\":true") != null);
    }

    // Build valid JWT for Alice
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);
    const claims_json = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"sub\":\"alice\",\"iss\":\"https://auth.zdb.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
        .{now_sec + 3600},
    );
    defer testing.allocator.free(claims_json);
    const jwt = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"HS256","typ":"JWT","kid":"default"}
    ,
        claims_json,
        .{ .HS256 = hmac_secret },
    );
    defer testing.allocator.free(jwt);

    // 4. WebSocket client -> Gateway -> Core: Auth + Subscribe + Mutate (live SubscribeDelta push!) + Query + Quota check
    var saved_cursor: ?wire.Cursor = null;
    defer if (saved_cursor) |c| c.deinit(testing.allocator);

    {
        const ws = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer ws.close(testing.io);

        const ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        try sendAll(
            ws,
            testing.io,
            "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " ++
                ws_key ++ "\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );

        var rx_buf: std.ArrayList(u8) = .empty;
        defer rx_buf.deinit(testing.allocator);
        const hdr_end = try readUntilHttpEnd(&rx_buf, testing.allocator, ws, testing.io);
        try testing.expect(std.mem.find(u8, rx_buf.items[0..hdr_end], "101 Switching Protocols") != null);
        consumeHead(&rx_buf, hdr_end);

        // AuthReq handled at Gateway edge
        {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, jwt);
            const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }
        {
            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.auth_resp, hdr.msg_type);
            try testing.expectEqual(@as(u8, 1), resp[wire.header_size]);
        }

        // SubscribeReq forwarded Gateway -> Core
        {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, "/orgs/acme/posts");
            try p.append(testing.allocator, 1); // direct_collection
            try p.append(testing.allocator, 0); // has_cursor = false
            const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }
        var sub_id: u64 = 0;
        {
            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.subscribe_ack, hdr.msg_type);
            var pos: usize = wire.header_size;
            sub_id = try wire.readU64Le(resp, &pos);
            saved_cursor = try wire.decodeCursor(resp, &pos, testing.allocator);
            try testing.expect(sub_id > 0);
        }

        // MutateReq via Gateway -> Core -> triggers live SubscribeDelta pushed back through Gateway to WS!
        {
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "score", .value = .{ .int64 = 88 } },
                .{ .key = "status", .value = .{ .string = "open" } },
            });
            defer doc.deinit(testing.allocator);

            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.encodeMutationEnvelope(&p, testing.allocator, .{
                .client_id = "gw-client-1",
                .mutation_id = "gw-mut-1",
                .op = .set,
                .path = try model.Path.parse("/orgs/acme/posts/p1"),
                .payload = doc,
            });
            const f = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 3, p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);
        }

        var got_mut_resp = false;
        var got_delta = false;
        while (!got_mut_resp or !got_delta) {
            const msg = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(msg);
            const hdr = try wire.FrameHeader.decode(msg);
            if (hdr.msg_type == .mutate_resp) {
                var pos: usize = wire.header_size;
                const rcpt = try wire.decodeMutationReceipt(msg, &pos, testing.allocator);
                defer rcpt.deinit(testing.allocator);
                try testing.expectEqual(@as(u64, 1), rcpt.revision);
                got_mut_resp = true;
            } else if (hdr.msg_type == .subscribe_delta) {
                var pos: usize = wire.header_size;
                const d_sub_id = try wire.readU64Le(msg, &pos);
                try testing.expectEqual(sub_id, d_sub_id);
                got_delta = true;
            } else {
                return error.UnexpectedMessageType;
            }
        }

        // Enforce Gateway subscription quota (max_subs_per_conn = 2 -> 3rd subscribe fails!)
        for ([_][]const u8{ "/orgs/acme/posts/p1", "/orgs/acme/posts/p2" }, 0..) |spath, idx| {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(testing.allocator);
            try wire.writeBytes(&p, testing.allocator, spath);
            try p.append(testing.allocator, 0);
            try p.append(testing.allocator, 0);
            const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, @intCast(10 + idx), p.items);
            defer testing.allocator.free(f);
            try sendMaskedWsBinary(ws, testing.io, f);

            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            if (idx == 0) {
                try testing.expectEqual(wire.MsgType.subscribe_ack, hdr.msg_type);
            } else {
                try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
            }
        }
    }

    // 5. Trigger Core backup over RPC to LocalObjectStoreServer HTTP, then restore to new dir & verify database_epoch++
    var rpc_client = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, core_rpc_ep, null);
    defer rpc_client.deinit();

    // Unauthenticated backup RPC must be rejected
    const unauth_bres = try rpc_client.triggerBackup("e2e-snap-unauth");
    try testing.expect(!unauth_bres.ok);

    // Admin-authenticated backup RPC succeeds
    const admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "admin", .value = .{ .boolean = true } },
    });
    defer admin_claims.deinit(testing.allocator);
    const admin_auth = security.AuthContext{
        .uid = "ops-admin",
        .claims = admin_claims,
        .security_version = 1,
        .authenticated = true,
    };
    const bres = try rpc_client.triggerBackupWithAuth(admin_auth, "e2e-snap-1");
    try testing.expect(bres.ok);
    try testing.expectEqual(@as(u64, 1), bres.epoch);
    try testing.expect(bres.sst_count >= 1);

    var obj_client = try archive.ObjectStoreClient.initHttp(testing.allocator, testing.io, archive_ep, "zdb-backups");
    defer obj_client.deinit();
    const rsum = try archive.BackupManager.restoreFromStore(testing.allocator, testing.io, &obj_client, "e2e-snap-1", restored_data_dir);
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), rsum.new_epoch);

    // Start restored Core node and verify cursor with epoch=1 triggers SubscribeResync (epoch_changed)
    var rest_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        restored_data_dir,
        "--node-id=core-restored",
    }, null);
    defer rest_cfg.deinit();

    const rest_rt = try ServerRuntime.create(testing.allocator, testing.io, rest_cfg);
    defer rest_rt.destroy();
    try testing.expectEqual(@as(u64, 2), rest_rt.partition_engine.databaseEpoch());
    try testing.expectEqual(@as(u64, 2), try rest_rt.partition_engine.readMetaU64("acme", "database_epoch", 0, null));

    const resync_out = try rest_rt.class_a.subscribe(
        try model.Path.parse("/orgs/acme/posts"),
        .direct_collection,
        null,
        saved_cursor.?,
    );
    defer resync_out.deinit(testing.allocator);
    try testing.expect(resync_out == .resync);
    try testing.expectEqual(model.ErrorCode.force_resync, resync_out.resync.code);
    try testing.expectEqual(wire.SubscribeResyncReason.epoch_changed, resync_out.resync.reason);
}

test "Wave 2: Gateway & Core enforce admin privileges on admin_index_req and admin_backup_req" {
    const testing = std.testing;
    const wire = zdb_core.codec.wire_codec;
    const model = zdb_core.model;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const store_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/objstore", .{&tmp.sub_path});
    defer testing.allocator.free(store_dir);
    const core_data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/core_data", .{&tmp.sub_path});
    defer testing.allocator.free(core_data_dir);

    const obj_srv = try archive.LocalObjectStoreServer.start(testing.allocator, testing.io, store_dir, "127.0.0.1:0");
    const obj_thread = try std.Thread.spawn(.{}, archive.LocalObjectStoreServer.serve, .{obj_srv});
    defer {
        obj_srv.requestStop();
        obj_thread.join();
        obj_srv.destroy();
    }
    const archive_ep = try obj_srv.endpointAlloc(testing.allocator);
    defer testing.allocator.free(archive_ep);

    var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--raft-listen=127.0.0.1:0",
        "--peers=node1=127.0.0.1:9100",
        "--data-dir",
        core_data_dir,
        "--archive-endpoint",
        archive_ep,
        "--archive-bucket=zdb-backups",
        "--node-id=core-admin-test",
    }, null);
    defer core_cfg.deinit();

    const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
    defer core_rt.destroy();

    const core_node = try CoreNode.start(core_rt);
    const core_thread = try std.Thread.spawn(.{}, CoreNode.serve, .{core_node});
    defer {
        core_node.requestStop();
        core_thread.join();
        core_node.deinit();
    }
    const core_rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_node.bound_rpc_port});
    defer testing.allocator.free(core_rpc_ep);

    const hmac_secret = "wave2-admin-auth-secret-key-256b";
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_rpc_ep,
        "--jwt-hs256-secret",
        hmac_secret,
        "--jwt-issuer",
        "https://auth.zdb.local",
        "--jwt-audience",
        "zdb-api",
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);

    const alice_claims = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"sub\":\"alice\",\"role\":\"editor\",\"iss\":\"https://auth.zdb.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
        .{now_sec + 3600},
    );
    defer testing.allocator.free(alice_claims);
    const alice_jwt = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"HS256","typ":"JWT","kid":"default"}
    ,
        alice_claims,
        .{ .HS256 = hmac_secret },
    );
    defer testing.allocator.free(alice_jwt);

    const admin_claims = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"sub\":\"ops-admin\",\"role\":\"admin\",\"iss\":\"https://auth.zdb.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
        .{now_sec + 3600},
    );
    defer testing.allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"HS256","typ":"JWT","kid":"default"}
    ,
        admin_claims,
        .{ .HS256 = hmac_secret },
    );
    defer testing.allocator.free(admin_jwt);

    // Build admin_backup_req wire frame
    var bp: std.ArrayList(u8) = .empty;
    defer bp.deinit(testing.allocator);
    try wire.writeBytes(&bp, testing.allocator, "admin-auth-snap");
    const backup_frame = try wire.encodeFrame(testing.allocator, .admin_backup_req, 0, 101, bp.items);
    defer testing.allocator.free(backup_frame);

    // 1. Gateway rejects non-admin JWT with permission_denied
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        const http_req = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ alice_jwt, backup_frame.len, backup_frame },
        );
        defer testing.allocator.free(http_req);
        try sendAll(s, testing.io, http_req);
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        const body_start = std.mem.find(u8, resp, "\r\n\r\n").? + 4;
        const body = resp[body_start..];
        const hdr = try wire.FrameHeader.decode(body);
        try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        const code = std.mem.readInt(u16, body[wire.header_size..][0..2], .little);
        try testing.expectEqual(@backingInt(model.ErrorCode.permission_denied), code);
    }

    // 2. Direct CoreRpcServer also rejects non-admin AuthContext
    {
        var rpc_client = try core_rpc.CoreRpcClient.connect(testing.allocator, testing.io, core_rpc_ep, null);
        defer rpc_client.deinit();

        const non_admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "role", .value = .{ .string = "editor" } },
        });
        defer non_admin_claims.deinit(testing.allocator);
        const non_admin_auth = security.AuthContext{
            .uid = "alice",
            .claims = non_admin_claims,
            .security_version = 1,
            .authenticated = true,
        };
        const resp = try rpc_client.callWireFrame(testing.allocator, non_admin_auth, backup_frame);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        const code = std.mem.readInt(u16, resp[wire.header_size..][0..2], .little);
        try testing.expectEqual(@backingInt(model.ErrorCode.permission_denied), code);
    }

    // 3. Gateway allows admin JWT for admin_backup_req
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        const http_req = try std.fmt.allocPrint(
            testing.allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ admin_jwt, backup_frame.len, backup_frame },
        );
        defer testing.allocator.free(http_req);
        try sendAll(s, testing.io, http_req);
        const resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(resp);
        const body_start = std.mem.find(u8, resp, "\r\n\r\n").? + 4;
        const body = resp[body_start..];
        const hdr = try wire.FrameHeader.decode(body);
        try testing.expectEqual(wire.MsgType.admin_backup_resp, hdr.msg_type);
    }
}

test "Wave 2: GatewayServer loads JWKS from file:// jwks_url and enforces backpressure FORCE_RESYNC" {
    const testing = std.testing;
    const wire = zdb_core.codec.wire_codec;
    const model = zdb_core.model;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const core_data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/core_data", .{&tmp.sub_path});
    defer testing.allocator.free(core_data_dir);
    const jwks_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/jwks.json", .{&tmp.sub_path});
    defer testing.allocator.free(jwks_path);

    // Encode HS256 secret as JWK oct key and write to jwks.json
    const secret = "wave2-jwks-file-hs256-secret-key";
    var b64_buf: [128]u8 = undefined;
    const k_b64 = std.base64.url_safe_no_pad.Encoder.encode(&b64_buf, secret);
    const jwks_json = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"keys\":[{{\"kty\":\"oct\",\"alg\":\"HS256\",\"kid\":\"jwks-k1\",\"k\":\"{s}\"}}]}}",
        .{k_b64},
    );
    defer testing.allocator.free(jwks_json);
    {
        const f = try std.Io.Dir.cwd().createFile(testing.io, jwks_path, .{});
        defer f.close(testing.io);
        var wbuf: [1024]u8 = undefined;
        var w = f.writer(testing.io, &wbuf);
        try w.interface.writeAll(jwks_json);
        try w.interface.flush();
    }

    const jwks_url = try std.fmt.allocPrint(testing.allocator, "file://{s}", .{jwks_path});
    defer testing.allocator.free(jwks_url);

    var core_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        core_data_dir,
        "--node-id=core-bp-test",
    }, null);
    defer core_cfg.deinit();

    const core_rt = try ServerRuntime.create(testing.allocator, testing.io, core_cfg);
    defer core_rt.destroy();
    _ = try core_rt.membership_store.grantMembership("acme", "alice", "editor");
    try core_rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });

    const core_node = try CoreNode.start(core_rt);
    const core_thread = try std.Thread.spawn(.{}, CoreNode.serve, .{core_node});
    defer {
        core_node.requestStop();
        core_thread.join();
        core_node.deinit();
    }
    const core_rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core_node.bound_rpc_port});
    defer testing.allocator.free(core_rpc_ep);

    // Configure Gateway with jwks_url ONLY (no --jwt-hs256-secret) and tiny max_pending_bytes_per_conn = 64
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_rpc_ep,
        "--jwks-url",
        jwks_url,
        "--jwt-issuer",
        "https://auth.zdb.local",
        "--jwt-audience",
        "zdb-api",
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{
        .max_ws_connections = 32,
        .max_subs_per_conn = 8,
        .max_pending_bytes_per_conn = 64,
    });
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);

    const claims = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"sub\":\"alice\",\"iss\":\"https://auth.zdb.local\",\"aud\":\"zdb-api\",\"exp\":{d}}}",
        .{now_sec + 3600},
    );
    defer testing.allocator.free(claims);
    const jwt = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"HS256","typ":"JWT","kid":"jwks-k1"}
    ,
        claims,
        .{ .HS256 = secret },
    );
    defer testing.allocator.free(jwt);

    const ws = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer ws.close(testing.io);
    try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");

    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(testing.allocator);
    const hdr_end = try readUntilHttpEnd(&rx_buf, testing.allocator, ws, testing.io);
    consumeHead(&rx_buf, hdr_end);

    // AuthReq validated against JWKS loaded from file:// url
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, jwt);
        const f = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.auth_resp, hdr.msg_type);
        try testing.expectEqual(@as(u8, 1), resp[wire.header_size]);
    }

    // SubscribeReq
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, "/orgs/acme/posts");
        try p.append(testing.allocator, 1); // direct_collection
        try p.append(testing.allocator, 0); // has_cursor = false
        const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, hdr.msg_type);
    }

    // Trigger mutation; delta (>64 bytes) overflows max_pending_bytes_per_conn and emits subscribe_resync (FORCE_RESYNC)
    {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "backpressure-overflow-payload-that-exceeds-64-bytes-quota" } },
        });
        defer doc.deinit(testing.allocator);
        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-bp",
            .mutation_id = "mut-bp-1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/bp1"),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 3, mp.items);
        defer testing.allocator.free(mf);
        try sendMaskedWsBinary(ws, testing.io, mf);

        var got_resync = false;
        var tries: usize = 0;
        while (!got_resync and tries < 4) : (tries += 1) {
            const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
            defer testing.allocator.free(resp);
            const hdr = try wire.FrameHeader.decode(resp);
            if (hdr.msg_type == .subscribe_resync) {
                var pos: usize = wire.header_size;
                _ = try wire.readU64Le(resp, &pos);
                const err_code = try wire.readU16Le(resp, &pos);
                try testing.expectEqual(@backingInt(model.ErrorCode.force_resync), err_code);
                got_resync = true;
            }
        }
        try testing.expect(got_resync);
    }
}

test "Gateway auto-reconnects after Core restart, notifies WS resync, and Core reloads persisted index catalog" {
    const testing = std.testing;
    const model = zdb_core.model;
    const wire = zdb_core.codec.wire_codec;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/core_restart_db", .{tmp.sub_path});
    defer testing.allocator.free(data_dir);

    // 1. Start Core #1 on an ephemeral RPC port, then remember that exact port for Core #2
    var core_cfg1 = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        data_dir,
        "--allow-anonymous-dev",
    }, null);
    defer core_cfg1.deinit();

    const rt1 = try ServerRuntime.create(testing.allocator, testing.io, core_cfg1);
    const core1 = try CoreNode.start(rt1);
    const fixed_rpc_port = core1.bound_rpc_port;
    const core_rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{fixed_rpc_port});
    defer testing.allocator.free(core_rpc_ep);
    const core1_thread = try std.Thread.spawn(.{}, CoreNode.serve, .{core1});

    // 2. Start Gateway pointing at Core #1
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_rpc_ep,
        "--allow-anonymous-dev",
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };

    // Connect a WS client to Gateway, register dynamic index #7, write a record, and subscribe
    const ws = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer ws.close(testing.io);
    try sendAll(ws, testing.io, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var rx_buf: std.ArrayList(u8) = .empty;
    defer rx_buf.deinit(testing.allocator);
    const hdr_end = try readUntilHttpEnd(&rx_buf, testing.allocator, ws, testing.io);
    consumeHead(&rx_buf, hdr_end);

    // Register dynamic index #7 via AdminIndexReq (action=0)
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try p.append(testing.allocator, 0); // add
        try wire.writeU32Le(&p, testing.allocator, 7);
        try wire.writeBytes(&p, testing.allocator, "posts_score_desc");
        try wire.writeBytes(&p, testing.allocator, "/orgs/$orgId/posts/$postId");
        try p.append(testing.allocator, @backingInt(model.IndexKind.scalar));
        try p.append(testing.allocator, @backingInt(model.IndexState.ready));
        try wire.writeU32Le(&p, testing.allocator, 64);
        try wire.writeU32Le(&p, testing.allocator, 1);
        try wire.writeBytes(&p, testing.allocator, "score");
        try p.append(testing.allocator, @backingInt(model.SortDirection.desc));

        const f = try wire.encodeFrame(testing.allocator, .admin_index_req, 0, 10, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.admin_index_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // Write a post
    {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 42 } },
        });
        defer doc.deinit(testing.allocator);
        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-reconn",
            .mutation_id = "mut-reconn-1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 11, mp.items);
        defer testing.allocator.free(mf);
        try sendMaskedWsBinary(ws, testing.io, mf);
        const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // Subscribe so we verify Gateway emits subscribe_resync when Core #1 shuts down
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try wire.writeBytes(&p, testing.allocator, "/orgs/acme/posts");
        try p.append(testing.allocator, 1);
        try p.append(testing.allocator, 0);
        const f = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 12, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // 3. Stop & destroy Core #1 (Gateway stays running!)
    core1.requestStop();
    core1_thread.join();
    core1.deinit();
    rt1.destroy();

    // Live WS subscriber should receive subscribe_resync (partition_moved) automatically
    {
        const resync_msg = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resync_msg);
        const hdr = try wire.FrameHeader.decode(resync_msg);
        try testing.expectEqual(wire.MsgType.subscribe_resync, hdr.msg_type);
    }

    // 4. Restart Core #2 on the SAME data_dir and SAME RPC port
    var core_cfg2 = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen",
        core_rpc_ep,
        "--data-dir",
        data_dir,
        "--allow-anonymous-dev",
    }, null);
    defer core_cfg2.deinit();

    const rt2 = try ServerRuntime.create(testing.allocator, testing.io, core_cfg2);
    defer rt2.destroy();
    const core2 = try CoreNode.start(rt2);
    const core2_thread = try std.Thread.spawn(.{}, CoreNode.serve, .{core2});
    defer {
        core2.requestStop();
        core2_thread.join();
        core2.deinit();
    }

    // 5. Gateway /readyz auto-reconnects to Core #2 WITHOUT restarting Gateway!
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const ready_resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(ready_resp);
        try testing.expect(std.mem.find(u8, ready_resp, "\"ready\":true") != null);
    }

    // 6. Persisted dynamic index #7 was automatically reloaded by Core #2!
    try testing.expect(rt2.partition_engine.index_mgr.getIndex(7) != null);
    try testing.expectEqual(model.IndexState.ready, rt2.partition_engine.index_mgr.getIndex(7).?.state);

    // List indexes via Gateway over the existing WS connection -> auto-reconnect works transparently!
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try p.append(testing.allocator, 3); // list
        try wire.writeU32Le(&p, testing.allocator, 0);
        try wire.writeBytes(&p, testing.allocator, "");
        try wire.writeBytes(&p, testing.allocator, "");
        try p.append(testing.allocator, 0);
        try p.append(testing.allocator, 1);
        try wire.writeU32Le(&p, testing.allocator, 0);
        try wire.writeU32Le(&p, testing.allocator, 0);
        const f = try wire.encodeFrame(testing.allocator, .admin_index_req, 0, 13, p.items);
        defer testing.allocator.free(f);
        try sendMaskedWsBinary(ws, testing.io, f);
        const resp = try readNextWsPayload(&rx_buf, testing.allocator, ws, testing.io);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.admin_index_resp, (try wire.FrameHeader.decode(resp)).msg_type);
        try testing.expect(std.mem.find(u8, resp, "posts_score_desc") != null);
    }
}

test {
    _ = cluster_crypto;
}

fn postGatewayRpc(allocator: std.mem.Allocator, io: std.Io, gw_addr: std.Io.net.IpAddress, frame: []const u8) ![]u8 {
    return postGatewayRpcWithBearer(allocator, io, gw_addr, frame, null);
}

fn postGatewayRpcWithBearer(
    allocator: std.mem.Allocator,
    io: std.Io,
    gw_addr: std.Io.net.IpAddress,
    frame: []const u8,
    bearer: ?[]const u8,
) ![]u8 {
    const s = try gw_addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer s.close(io);
    const http_req = if (bearer) |tok|
        try std.fmt.allocPrint(
            allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ tok, frame.len, frame },
        )
    else
        try std.fmt.allocPrint(
            allocator,
            "POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ frame.len, frame },
        );
    defer allocator.free(http_req);
    try sendAll(s, io, http_req);
    const raw = try readAllHttp(allocator, s, io);
    defer allocator.free(raw);
    const body_start = (std.mem.find(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse) + 4;
    return allocator.dupe(u8, raw[body_start..]);
}

fn sendGatewayAdminHttp(
    allocator: std.mem.Allocator,
    io: std.Io,
    gw_addr: std.Io.net.IpAddress,
    method: []const u8,
    path: []const u8,
    bearer: ?[]const u8,
    json_body: []const u8,
) ![]u8 {
    const s = try gw_addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer s.close(io);
    const http_req = if (bearer) |tok|
        try std.fmt.allocPrint(
            allocator,
            "{s} {s} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ method, path, tok, json_body.len, json_body },
        )
    else
        try std.fmt.allocPrint(
            allocator,
            "{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ method, path, json_body.len, json_body },
        );
    defer allocator.free(http_req);
    try sendAll(s, io, http_req);
    return readAllHttp(allocator, s, io);
}

test "3-node TCP Raft Core cluster + Gateway transparent leader failover with zero lost writes" {
    const testing = std.testing;
    const model = zdb_core.model;
    const wire = zdb_core.codec.wire_codec;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Reserve 3 free local TCP ports for Raft peer listeners
    var raft_ports: [3]u16 = undefined;
    {
        var tmp_srvs: [3]std.Io.net.Server = undefined;
        var opened: usize = 0;
        errdefer {
            for (tmp_srvs[0..opened]) |*srv| srv.deinit(testing.io);
        }
        const loop_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        for (0..3) |i| {
            tmp_srvs[i] = try loop_addr.listen(testing.io, .{ .reuse_address = true });
            raft_ports[i] = tmp_srvs[i].socket.address.getPort();
            opened += 1;
        }
        for (&tmp_srvs) |*srv| srv.deinit(testing.io);
    }

    const peers_arg = try std.fmt.allocPrint(
        testing.allocator,
        "1@127.0.0.1:{d},2@127.0.0.1:{d},3@127.0.0.1:{d}",
        .{ raft_ports[0], raft_ports[1], raft_ports[2] },
    );
    defer testing.allocator.free(peers_arg);

    const NodeSlot = struct {
        cfg: ServerConfig,
        rt: *ServerRuntime,
        core: *CoreNode,
        thread: std.Thread,
        alive: bool = true,
        rpc_ep: []u8,
    };

    var nodes: [3]NodeSlot = undefined;
    var started_nodes: usize = 0;
    defer {
        for (nodes[0..started_nodes]) |*n| {
            if (n.alive) {
                n.core.requestStop();
                n.thread.join();
                n.core.deinit();
                n.rt.destroy();
                n.alive = false;
            }
            testing.allocator.free(n.rpc_ep);
            n.cfg.deinit();
        }
    }

    for (0..3) |i| {
        const data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/raft_node_{d}", .{ tmp.sub_path, i + 1 });
        defer testing.allocator.free(data_dir);
        const node_id_arg = try std.fmt.allocPrint(testing.allocator, "core-{d}", .{i + 1});
        defer testing.allocator.free(node_id_arg);
        const raft_listen_arg = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{raft_ports[i]});
        defer testing.allocator.free(raft_listen_arg);

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen",
            raft_listen_arg,
            "--peers",
            peers_arg,
            "--node-id",
            node_id_arg,
            "--data-dir",
            data_dir,
            "--allow-anonymous-dev",
        }, null);
        errdefer cfg.deinit();

        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        errdefer rt.destroy();
        const core = try CoreNode.start(rt);
        errdefer core.deinit();
        const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core.bound_rpc_port});
        errdefer testing.allocator.free(rpc_ep);
        const th = try std.Thread.spawn(.{}, CoreNode.serve, .{core});

        nodes[i] = .{
            .cfg = cfg,
            .rt = rt,
            .core = core,
            .thread = th,
            .alive = true,
            .rpc_ep = rpc_ep,
        };
        started_nodes += 1;
    }

    // 1. Wait up to 3s for initial Raft leader election over real TCP
    var initial_leader_idx: ?usize = null;
    for (0..150) |_| {
        for (0..3) |i| {
            const st = nodes[i].rt.raft_engine.?.status();
            if (st.role == .leader) {
                initial_leader_idx = i;
                break;
            }
        }
        if (initial_leader_idx != null) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    try testing.expect(initial_leader_idx != null);

    // 2. Start Gateway connected to all 3 Core RPC endpoints
    const core_eps_arg = try std.fmt.allocPrint(
        testing.allocator,
        "{s},{s},{s}",
        .{ nodes[0].rpc_ep, nodes[1].rpc_ep, nodes[2].rpc_ep },
    );
    defer testing.allocator.free(core_eps_arg);

    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_eps_arg,
        "--allow-anonymous-dev",
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };

    // 3. Register index #9 via Gateway (transparently routed to Raft leader)
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(testing.allocator);
        try p.append(testing.allocator, 0); // add
        try wire.writeU32Le(&p, testing.allocator, 9);
        try wire.writeBytes(&p, testing.allocator, "posts_amount_desc");
        try wire.writeBytes(&p, testing.allocator, "/orgs/$orgId/posts/$postId");
        try p.append(testing.allocator, @backingInt(model.IndexKind.scalar));
        try p.append(testing.allocator, @backingInt(model.IndexState.ready));
        try wire.writeU32Le(&p, testing.allocator, 64);
        try wire.writeU32Le(&p, testing.allocator, 1);
        try wire.writeBytes(&p, testing.allocator, "amount");
        try p.append(testing.allocator, @backingInt(model.SortDirection.desc));

        const f = try wire.encodeFrame(testing.allocator, .admin_index_req, 0, 100, p.items);
        defer testing.allocator.free(f);
        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, f);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.admin_index_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // 4. Write pre-failover records o1 and o2 via Gateway
    const pre_ids = [_][]const u8{ "o1", "o2" };
    for (pre_ids, 0..) |oid, idx| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/{s}", .{oid});
        defer testing.allocator.free(path_str);
        const mid = try std.fmt.allocPrint(testing.allocator, "mut-{s}", .{oid});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "amount", .value = .{ .int64 = @intCast((idx + 1) * 100) } },
            .{ .key = "phase", .value = .{ .string = "pre-failover" } },
        });
        defer doc.deinit(testing.allocator);

        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-raft",
            .mutation_id = mid,
            .op = .set,
            .path = try model.Path.parse(path_str),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, @intCast(200 + idx), mp.items);
        defer testing.allocator.free(mf);
        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, mf);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // 5. KILL the current Raft Leader CoreNode!
    var killed_idx = initial_leader_idx.?;
    for (0..3) |i| {
        if (nodes[i].rt.raft_engine.?.status().role == .leader) {
            killed_idx = i;
            break;
        }
    }
    nodes[killed_idx].core.requestStop();
    nodes[killed_idx].thread.join();
    nodes[killed_idx].core.deinit();
    nodes[killed_idx].rt.destroy();
    nodes[killed_idx].alive = false;

    // 6. Immediately write post-failover records o3 and o4 via the SAME running Gateway!
    //    Gateway rides out the live Raft leader election and commits on the new leader.
    const post_ids = [_][]const u8{ "o3", "o4" };
    for (post_ids, 0..) |oid, idx| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/{s}", .{oid});
        defer testing.allocator.free(path_str);
        const mid = try std.fmt.allocPrint(testing.allocator, "mut-{s}", .{oid});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "amount", .value = .{ .int64 = @intCast((idx + 3) * 100) } },
            .{ .key = "phase", .value = .{ .string = "post-failover" } },
        });
        defer doc.deinit(testing.allocator);

        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-raft",
            .mutation_id = mid,
            .op = .set,
            .path = try model.Path.parse(path_str),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, @intCast(300 + idx), mp.items);
        defer testing.allocator.free(mf);
        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, mf);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // 7. Verify Gateway /readyz stays 200 OK with 1 of 3 Core nodes dead
    {
        const s = try gw_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer s.close(testing.io);
        try sendAll(s, testing.io, "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        const ready_resp = try readAllHttp(testing.allocator, s, testing.io);
        defer testing.allocator.free(ready_resp);
        try testing.expect(std.mem.find(u8, ready_resp, "\"ready\":true") != null);
    }

    // 8. Verify ALL 4 records (pre-failover + post-failover) are queryable via Gateway
    const all_ids = [_][]const u8{ "o1", "o2", "o3", "o4" };
    {
        var qp: std.ArrayList(u8) = .empty;
        defer qp.deinit(testing.allocator);
        try wire.writeBytes(&qp, testing.allocator, "/orgs/acme/posts");
        try qp.append(testing.allocator, 0); // flags (no limit/cursor)
        try wire.writeU32Le(&qp, testing.allocator, 0); // filters
        try wire.writeU32Le(&qp, testing.allocator, 1); // order_by = amount DESC (uses Raft-replicated index #9!)
        try wire.writeBytes(&qp, testing.allocator, "amount");
        try qp.append(testing.allocator, @backingInt(model.SortDirection.desc));
        try wire.writeU32Le(&qp, testing.allocator, 0); // projections
        try wire.writeU32Le(&qp, testing.allocator, 0); // ref_includes
        const qf = try wire.encodeFrame(testing.allocator, .query_req, 0, 400, qp.items);
        defer testing.allocator.free(qf);

        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, qf);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.query_resp, (try wire.FrameHeader.decode(resp)).msg_type);
        for (all_ids) |oid| {
            try testing.expect(std.mem.find(u8, resp, oid) != null);
        }
    }

    // 9. Verify BOTH surviving Core nodes converged with all 4 records and index #9
    var leader_applied: u64 = 0;
    for (0..3) |i| {
        if (!nodes[i].alive) continue;
        const st = nodes[i].rt.raft_engine.?.status();
        if (st.role == .leader) leader_applied = st.applied_index;
    }
    try testing.expect(leader_applied >= 5);

    for (0..100) |_| {
        var all_caught_up = true;
        for (0..3) |i| {
            if (!nodes[i].alive) continue;
            if (nodes[i].rt.raft_engine.?.status().applied_index < leader_applied) {
                all_caught_up = false;
            }
        }
        if (all_caught_up) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }

    for (0..3) |i| {
        if (!nodes[i].alive) continue;
        nodes[i].rt.engine_mutex.lockUncancelable(testing.io);
        defer nodes[i].rt.engine_mutex.unlock(testing.io);
        try testing.expect(nodes[i].rt.partition_engine.index_mgr.getIndex(9) != null);
        for (all_ids) |oid| {
            const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/{s}", .{oid});
            defer testing.allocator.free(path_str);
            const val = try nodes[i].rt.partition_engine.get(try model.Path.parse(path_str), null, null);
            defer val.deinit(testing.allocator);
            try testing.expect(val == .object);
        }
    }
}

test "Encrypted 3-node TCP Raft cluster (--cluster-secret) + dynamic Admin RLS/Memberships via Gateway & failover" {
    const testing = std.testing;
    const model = zdb_core.model;
    const wire = zdb_core.codec.wire_codec;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var raft_ports: [3]u16 = undefined;
    {
        var tmp_srvs: [3]std.Io.net.Server = undefined;
        var opened: usize = 0;
        errdefer for (tmp_srvs[0..opened]) |*srv| srv.deinit(testing.io);
        const loop_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        for (0..3) |i| {
            tmp_srvs[i] = try loop_addr.listen(testing.io, .{ .reuse_address = true });
            raft_ports[i] = tmp_srvs[i].socket.address.getPort();
            opened += 1;
        }
        for (&tmp_srvs) |*srv| srv.deinit(testing.io);
    }

    const cluster_secret = "zdb-prod-enc1-cluster-secret-256bit";
    const jwt_secret = "zdb-prod-jwt-hs256-secret-256bit";
    const peers_arg = try std.fmt.allocPrint(
        testing.allocator,
        "1@127.0.0.1:{d},2@127.0.0.1:{d},3@127.0.0.1:{d}",
        .{ raft_ports[0], raft_ports[1], raft_ports[2] },
    );
    defer testing.allocator.free(peers_arg);

    const NodeSlot = struct {
        cfg: ServerConfig,
        rt: *ServerRuntime,
        core: *CoreNode,
        thread: std.Thread,
        alive: bool = true,
        rpc_ep: []u8,
    };

    var nodes: [3]NodeSlot = undefined;
    var started_nodes: usize = 0;
    defer {
        for (nodes[0..started_nodes]) |*n| {
            if (n.alive) {
                n.core.requestStop();
                n.thread.join();
                n.core.deinit();
                n.rt.destroy();
                n.alive = false;
            }
            testing.allocator.free(n.rpc_ep);
            n.cfg.deinit();
        }
    }

    for (0..3) |i| {
        const data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/enc_raft_{d}", .{ tmp.sub_path, i + 1 });
        defer testing.allocator.free(data_dir);
        const node_id_arg = try std.fmt.allocPrint(testing.allocator, "core-{d}", .{i + 1});
        defer testing.allocator.free(node_id_arg);
        const raft_listen_arg = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{raft_ports[i]});
        defer testing.allocator.free(raft_listen_arg);

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen",
            raft_listen_arg,
            "--peers",
            peers_arg,
            "--node-id",
            node_id_arg,
            "--data-dir",
            data_dir,
            "--cluster-secret",
            cluster_secret,
            "--jwt-hs256-secret",
            jwt_secret,
        }, null);
        errdefer cfg.deinit();

        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        errdefer rt.destroy();
        const core = try CoreNode.start(rt);
        errdefer core.deinit();
        const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core.bound_rpc_port});
        errdefer testing.allocator.free(rpc_ep);
        const th = try std.Thread.spawn(.{}, CoreNode.serve, .{core});

        nodes[i] = .{ .cfg = cfg, .rt = rt, .core = core, .thread = th, .alive = true, .rpc_ep = rpc_ep };
        started_nodes += 1;
    }

    // 1. Wait for encrypted TCP Raft cluster to elect a leader
    var leader_idx: ?usize = null;
    for (0..150) |_| {
        for (0..3) |i| {
            if (nodes[i].rt.raft_engine.?.status().role == .leader) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    try testing.expect(leader_idx != null);

    // 2. Verify unauthorized CoreRpcClient with wrong --cluster-secret is rejected immediately
    {
        const bad_res = core_rpc.CoreRpcClient.connectSecure(
            testing.allocator,
            testing.io,
            nodes[0].rpc_ep,
            "attacker-wrong-cluster-secret",
            null,
            null,
        );
        try testing.expect(std.meta.isError(bad_res));
    }

    // 3. Start Gateway with matching --cluster-secret and --jwt-hs256-secret
    const core_eps_arg = try std.fmt.allocPrint(testing.allocator, "{s},{s},{s}", .{ nodes[0].rpc_ep, nodes[1].rpc_ep, nodes[2].rpc_ep });
    defer testing.allocator.free(core_eps_arg);

    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_eps_arg,
        "--cluster-secret",
        cluster_secret,
        "--jwt-hs256-secret",
        jwt_secret,
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };
    const now_sec: i64 = @divFloor(gw.clock.clock().nowNs(), std.time.ns_per_s);

    const admin_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"ops\",\"role\":\"admin\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", admin_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(admin_jwt);

    const alice_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(alice_claims);
    const alice_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", alice_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(alice_jwt);

    const bob_claims = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"bob\",\"exp\":{d}}}", .{now_sec + 3600});
    defer testing.allocator.free(bob_claims);
    const bob_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", bob_claims, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(bob_jwt);

    // 4. Non-admin JWT is rejected with 403 on POST /admin/rls
    {
        const resp = try sendGatewayAdminHttp(testing.allocator, testing.io, gw_addr, "POST", "/admin/rls", alice_jwt, "{\"pattern\":\"/orgs/$orgId/posts/$postId\"}");
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "403 Forbidden") != null);
    }

    // 5. Admin registers RLS policy & grants alice membership via Gateway -> replicated via encrypted Raft!
    {
        const rls_body = "{\"pattern\":\"/orgs/$orgId/posts/$postId\",\"can_get\":\"isMember($orgId)\",\"can_list\":\"isMember($orgId)\",\"can_create\":\"isMember($orgId)\",\"can_update\":\"isMember($orgId)\",\"can_delete\":\"isMember($orgId)\"}";
        const resp = try sendGatewayAdminHttp(testing.allocator, testing.io, gw_addr, "POST", "/admin/rls", admin_jwt, rls_body);
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
        try testing.expect(std.mem.find(u8, resp, "\"ok\":true") != null);
    }
    {
        const resp = try sendGatewayAdminHttp(testing.allocator, testing.io, gw_addr, "POST", "/admin/memberships", admin_jwt, "{\"org_id\":\"acme\",\"uid\":\"alice\",\"role\":\"editor\"}");
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
    }

    // 6. Verify alice can write and bob is denied (permission_denied)
    {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "title", .value = .{ .string = "enc-raft-post" } }});
        defer doc.deinit(testing.allocator);
        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-sec",
            .mutation_id = "m-alice-1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 501, mp.items);
        defer testing.allocator.free(mf);

        const bob_resp = try postGatewayRpcWithBearer(testing.allocator, testing.io, gw_addr, mf, bob_jwt);
        defer testing.allocator.free(bob_resp);
        try testing.expectEqual(wire.MsgType.error_resp, (try wire.FrameHeader.decode(bob_resp)).msg_type);
        const code = std.mem.readInt(u16, bob_resp[wire.header_size..][0..2], .little);
        try testing.expectEqual(@backingInt(model.ErrorCode.permission_denied), code);

        const alice_resp = try postGatewayRpcWithBearer(testing.allocator, testing.io, gw_addr, mf, alice_jwt);
        defer testing.allocator.free(alice_resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(alice_resp)).msg_type);
    }

    // 7. Kill Raft leader! Surviving leader must STILL enforce replicated RLS & allow live revocation!
    var killed = leader_idx.?;
    for (0..3) |i| {
        if (nodes[i].rt.raft_engine.?.status().role == .leader) {
            killed = i;
            break;
        }
    }
    nodes[killed].core.requestStop();
    nodes[killed].thread.join();
    nodes[killed].core.deinit();
    nodes[killed].rt.destroy();
    nodes[killed].alive = false;

    // Revoke alice via DELETE /admin/memberships across failover
    {
        const resp = try sendGatewayAdminHttp(testing.allocator, testing.io, gw_addr, "DELETE", "/admin/memberships", admin_jwt, "{\"org_id\":\"acme\",\"uid\":\"alice\"}");
        defer testing.allocator.free(resp);
        try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
    }

    // Alice is now IMMEDIATELY denied writes after revocation!
    {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "title", .value = .{ .string = "after-revoke" } }});
        defer doc.deinit(testing.allocator);
        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-sec",
            .mutation_id = "m-alice-2",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p2"),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 502, mp.items);
        defer testing.allocator.free(mf);

        const alice_resp = try postGatewayRpcWithBearer(testing.allocator, testing.io, gw_addr, mf, alice_jwt);
        defer testing.allocator.free(alice_resp);
        try testing.expectEqual(wire.MsgType.error_resp, (try wire.FrameHeader.decode(alice_resp)).msg_type);
        const code = std.mem.readInt(u16, alice_resp[wire.header_size..][0..2], .little);
        try testing.expectEqual(@backingInt(model.ErrorCode.permission_denied), code);
    }
}

test "Hot Raft log compaction + InstallSnapshot over encrypted TCP with zero-downtime secret rotation" {
    const testing = std.testing;
    const model = zdb_core.model;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var raft_ports: [3]u16 = undefined;
    {
        var tmp_srvs: [3]std.Io.net.Server = undefined;
        var opened: usize = 0;
        errdefer for (tmp_srvs[0..opened]) |*srv| srv.deinit(testing.io);
        const loop_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        for (0..3) |i| {
            tmp_srvs[i] = try loop_addr.listen(testing.io, .{ .reuse_address = true });
            raft_ports[i] = tmp_srvs[i].socket.address.getPort();
            opened += 1;
        }
        for (&tmp_srvs) |*srv| srv.deinit(testing.io);
    }

    const old_secret = "zdb-rot-secret-v1";
    const new_secret = "zdb-rot-secret-v2";
    const peers_arg = try std.fmt.allocPrint(
        testing.allocator,
        "1@127.0.0.1:{d},2@127.0.0.1:{d},3@127.0.0.1:{d}",
        .{ raft_ports[0], raft_ports[1], raft_ports[2] },
    );
    defer testing.allocator.free(peers_arg);

    const NodeSlot = struct {
        cfg: ServerConfig,
        rt: *ServerRuntime,
        alive: bool = true,
        data_dir: []u8,
        raft_listen: []u8,
        node_id: []u8,
    };

    var nodes: [3]NodeSlot = undefined;
    var started: usize = 0;
    defer {
        for (nodes[0..started]) |*n| {
            if (n.alive) {
                n.rt.destroy();
                n.alive = false;
            }
            n.cfg.deinit();
            testing.allocator.free(n.data_dir);
            testing.allocator.free(n.raft_listen);
            testing.allocator.free(n.node_id);
        }
    }

    // Node 1 & 2 start with old_secret (+ accept new_secret); Node 3 starts with new_secret (+ accept old_secret)
    // simulating an active rolling secret rotation across the 3-node cluster!
    for (0..3) |i| {
        const data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/snap_node_{d}", .{ tmp.sub_path, i + 1 });
        errdefer testing.allocator.free(data_dir);
        const node_id = try std.fmt.allocPrint(testing.allocator, "core-{d}", .{i + 1});
        errdefer testing.allocator.free(node_id);
        const raft_listen = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{raft_ports[i]});
        errdefer testing.allocator.free(raft_listen);

        const primary_sec = if (i == 2) new_secret else old_secret;
        const prev_sec = if (i == 2) old_secret else new_secret;

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen",
            raft_listen,
            "--peers",
            peers_arg,
            "--node-id",
            node_id,
            "--data-dir",
            data_dir,
            "--cluster-secret",
            primary_sec,
            "--cluster-secret-prev",
            prev_sec,
            "--allow-anonymous-dev",
        }, null);
        errdefer cfg.deinit();

        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        nodes[i] = .{
            .cfg = cfg,
            .rt = rt,
            .alive = true,
            .data_dir = data_dir,
            .raft_listen = raft_listen,
            .node_id = node_id,
        };
        started += 1;
    }

    // 1. Wait for leader election across mixed-secret rotating cluster
    var leader_idx: ?usize = null;
    for (0..150) |_| {
        for (0..3) |i| {
            if (nodes[i].rt.raft_engine.?.status().role == .leader) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    try testing.expect(leader_idx != null);

    // 2. Stop one follower completely
    const victim_idx: usize = (leader_idx.? + 1) % 3;
    nodes[victim_idx].rt.destroy();
    nodes[victim_idx].alive = false;

    // 3. Commit 15 writes on the leader while victim is down, then compact the leader's Raft log!
    const l_re = nodes[leader_idx.?].rt.raft_engine.?;
    for (0..15) |k| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/s{d}", .{k});
        defer testing.allocator.free(path_str);
        const mid = try std.fmt.allocPrint(testing.allocator, "snap-mut-{d}", .{k});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "seq", .value = .{ .int64 = @intCast(k) } },
        });
        defer doc.deinit(testing.allocator);

        const res = try l_re.proposeAndAwaitMutation(.{
            .client_id = "cli-snap",
            .mutation_id = mid,
            .op = .set,
            .path = try model.Path.parse(path_str),
            .payload = doc,
        }, null, 5000);
        try testing.expect(res == .committed);
        res.committed.deinit(testing.allocator);
    }

    const snap_idx = try l_re.compactGroupLog(0);
    try testing.expect(snap_idx >= 15);

    // 4. Restart victim on its old data_dir — leader MUST stream InstallSnapshot over encrypted TCP!
    nodes[victim_idx].rt = try ServerRuntime.create(testing.allocator, testing.io, nodes[victim_idx].cfg);
    nodes[victim_idx].alive = true;

    var caught_up = false;
    for (0..200) |_| {
        const vst = nodes[victim_idx].rt.raft_engine.?.status();
        if (vst.applied_index >= snap_idx and vst.snapshots_installed >= 1) {
            caught_up = true;
            break;
        }
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    try testing.expect(caught_up);

    // 5. Verify all 15 records exist on the snapshot-recovered follower
    nodes[victim_idx].rt.engine_mutex.lockUncancelable(testing.io);
    defer nodes[victim_idx].rt.engine_mutex.unlock(testing.io);
    for (0..15) |k| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/s{d}", .{k});
        defer testing.allocator.free(path_str);
        const val = try nodes[victim_idx].rt.partition_engine.get(try model.Path.parse(path_str), null, null);
        defer val.deinit(testing.allocator);
        try testing.expect(val == .object);
    }
}

test "Live Multi-Raft 3-node Core cluster (--raft-groups=4) + Gateway per-partition routing & failover" {
    const testing = std.testing;
    const model = zdb_core.model;
    const wire = zdb_core.codec.wire_codec;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var raft_ports: [3]u16 = undefined;
    {
        var tmp_srvs: [3]std.Io.net.Server = undefined;
        var opened: usize = 0;
        errdefer for (tmp_srvs[0..opened]) |*srv| srv.deinit(testing.io);
        const loop_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
        for (0..3) |i| {
            tmp_srvs[i] = try loop_addr.listen(testing.io, .{ .reuse_address = true });
            raft_ports[i] = tmp_srvs[i].socket.address.getPort();
            opened += 1;
        }
        for (&tmp_srvs) |*srv| srv.deinit(testing.io);
    }

    const cluster_secret = "zdb-multiraft-secret-256b";
    const peers_arg = try std.fmt.allocPrint(
        testing.allocator,
        "1@127.0.0.1:{d},2@127.0.0.1:{d},3@127.0.0.1:{d}",
        .{ raft_ports[0], raft_ports[1], raft_ports[2] },
    );
    defer testing.allocator.free(peers_arg);

    const NodeSlot = struct {
        cfg: ServerConfig,
        rt: *ServerRuntime,
        core: *CoreNode,
        thread: std.Thread,
        alive: bool = true,
        rpc_ep: []u8,
    };

    var nodes: [3]NodeSlot = undefined;
    var started: usize = 0;
    defer {
        for (nodes[0..started]) |*n| {
            if (n.alive) {
                n.core.requestStop();
                n.thread.join();
                n.core.deinit();
                n.rt.destroy();
                n.alive = false;
            }
            testing.allocator.free(n.rpc_ep);
            n.cfg.deinit();
        }
    }

    for (0..3) |i| {
        const data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/mr_node_{d}", .{ tmp.sub_path, i + 1 });
        defer testing.allocator.free(data_dir);
        const node_id = try std.fmt.allocPrint(testing.allocator, "core-{d}", .{i + 1});
        defer testing.allocator.free(node_id);
        const raft_listen = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{raft_ports[i]});
        defer testing.allocator.free(raft_listen);

        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=core",
            "--listen=127.0.0.1:0",
            "--core-rpc-listen=127.0.0.1:0",
            "--raft-listen",
            raft_listen,
            "--peers",
            peers_arg,
            "--raft-groups=4",
            "--node-id",
            node_id,
            "--data-dir",
            data_dir,
            "--cluster-secret",
            cluster_secret,
            "--allow-anonymous-dev",
        }, null);
        errdefer cfg.deinit();

        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        errdefer rt.destroy();
        const core = try CoreNode.start(rt);
        errdefer core.deinit();
        const rpc_ep = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{core.bound_rpc_port});
        errdefer testing.allocator.free(rpc_ep);
        const th = try std.Thread.spawn(.{}, CoreNode.serve, .{core});

        nodes[i] = .{ .cfg = cfg, .rt = rt, .core = core, .thread = th, .alive = true, .rpc_ep = rpc_ep };
        started += 1;
    }

    // 1. Wait until ALL 4 Raft groups elect a leader across the 3 nodes
    var group_leaders = [_]?usize{ null, null, null, null };
    for (0..200) |_| {
        var elected: usize = 0;
        for (0..4) |g| {
            group_leaders[g] = null;
            for (0..3) |n| {
                if (nodes[n].rt.raft_engine.?.groupStatus(@intCast(g)).role == .leader) {
                    group_leaders[g] = n;
                    elected += 1;
                    break;
                }
            }
        }
        if (elected == 4) break;
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 20) catch {}; }
    }
    for (0..4) |g| try testing.expect(group_leaders[g] != null);

    // Verify leaders are distributed across at least 2 distinct Core nodes (horizontal write sharding!)
    var distinct_leader_nodes: usize = 0;
    for (0..3) |n| {
        for (0..4) |g| {
            if (group_leaders[g] == n) {
                distinct_leader_nodes += 1;
                break;
            }
        }
    }
    try testing.expect(distinct_leader_nodes >= 2);

    // 2. Start Gateway pointing at all 3 Core nodes
    const core_eps = try std.fmt.allocPrint(testing.allocator, "{s},{s},{s}", .{ nodes[0].rpc_ep, nodes[1].rpc_ep, nodes[2].rpc_ep });
    defer testing.allocator.free(core_eps);
    var gw_cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=gateway",
        "--listen=127.0.0.1:0",
        "--core-endpoints",
        core_eps,
        "--cluster-secret",
        cluster_secret,
        "--allow-anonymous-dev",
    }, null);
    defer gw_cfg.deinit();

    const gw = try GatewayServer.create(testing.allocator, testing.io, gw_cfg, .{});
    const gw_thread = try std.Thread.spawn(.{}, GatewayServer.serve, .{gw});
    defer {
        gw.requestStop();
        gw_thread.join();
        gw.destroy();
    }
    const gw_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(gw.bound_port) };

    // 3. Write across 6 distinct org partitions (spanning multiple Raft groups)
    const orgs = [_][]const u8{ "org-a", "org-b", "org-c", "org-d", "org-e", "org-f" };
    for (orgs, 0..) |org, idx| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p1", .{org});
        defer testing.allocator.free(path_str);
        const mid = try std.fmt.allocPrint(testing.allocator, "mr-pre-{s}", .{org});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "org", .value = .{ .string = org } }});
        defer doc.deinit(testing.allocator);

        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-mr",
            .mutation_id = mid,
            .op = .set,
            .path = try model.Path.parse(path_str),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, @intCast(600 + idx), mp.items);
        defer testing.allocator.free(mf);
        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, mf);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // 4. Kill Node 0 (which leads at least one Raft group) and write p2 to ALL 6 orgs via the SAME Gateway!
    nodes[0].core.requestStop();
    nodes[0].thread.join();
    nodes[0].core.deinit();
    nodes[0].rt.destroy();
    nodes[0].alive = false;

    for (orgs, 0..) |org, idx| {
        const path_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p2", .{org});
        defer testing.allocator.free(path_str);
        const mid = try std.fmt.allocPrint(testing.allocator, "mr-post-{s}", .{org});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "org", .value = .{ .string = org } }});
        defer doc.deinit(testing.allocator);

        var mp: std.ArrayList(u8) = .empty;
        defer mp.deinit(testing.allocator);
        try wire.encodeMutationEnvelope(&mp, testing.allocator, .{
            .client_id = "cli-mr",
            .mutation_id = mid,
            .op = .set,
            .path = try model.Path.parse(path_str),
            .payload = doc,
        });
        const mf = try wire.encodeFrame(testing.allocator, .mutate_req, 0, @intCast(700 + idx), mp.items);
        defer testing.allocator.free(mf);
        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, mf);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.mutate_resp, (try wire.FrameHeader.decode(resp)).msg_type);
    }

    // 5. Verify ALL 6 orgs have both p1 and p2 queryable via Gateway
    for (orgs, 0..) |org, idx| {
        const col_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts", .{org});
        defer testing.allocator.free(col_str);
        var qp: std.ArrayList(u8) = .empty;
        defer qp.deinit(testing.allocator);
        try wire.writeBytes(&qp, testing.allocator, col_str);
        try qp.append(testing.allocator, 0);
        try wire.writeU32Le(&qp, testing.allocator, 0);
        try wire.writeU32Le(&qp, testing.allocator, 0);
        try wire.writeU32Le(&qp, testing.allocator, 0);
        try wire.writeU32Le(&qp, testing.allocator, 0);
        const qf = try wire.encodeFrame(testing.allocator, .query_req, 0, @intCast(800 + idx), qp.items);
        defer testing.allocator.free(qf);

        const resp = try postGatewayRpc(testing.allocator, testing.io, gw_addr, qf);
        defer testing.allocator.free(resp);
        try testing.expectEqual(wire.MsgType.query_resp, (try wire.FrameHeader.decode(resp)).msg_type);
        try testing.expect(std.mem.find(u8, resp, "p1") != null);
        try testing.expect(std.mem.find(u8, resp, "p2") != null);
    }
}

test "Dynamic boundaries persist across restart + /studio + /admin/schema + /admin/mutate + /admin/query" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/studio_db", .{tmp.sub_path});
    defer testing.allocator.free(data_dir);

    // 1. Start server, register custom boundary /workspaces/$wsId/tasks/$taskId, write task, query with EXPLAIN, fetch /studio
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=single-node",
            "--listen=127.0.0.1:0",
            "--data-dir",
            data_dir,
            "--allow-anonymous-dev",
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

        // GET /studio returns embedded HTML
        {
            const s = try addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
            defer s.close(testing.io);
            try sendAll(s, testing.io, "GET /studio HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            const resp = try readAllHttp(testing.allocator, s, testing.io);
            defer testing.allocator.free(resp);
            try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
            try testing.expect(std.mem.find(u8, resp, "ZDB Studio") != null);
        }

        // POST /admin/boundaries registers dynamic boundary
        {
            const resp = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/boundaries",
                null,
                "{\"pattern\":\"/workspaces/$wsId/tasks/$taskId\",\"partition_source\":\"wsId\",\"partition_is_literal\":false}",
            );
            defer testing.allocator.free(resp);
            try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
            try testing.expect(std.mem.find(u8, resp, "/workspaces/$wsId/tasks/$taskId") != null);
        }

        // POST /admin/mutate writes a document into the new custom collection
        {
            const resp = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/mutate",
                null,
                "{\"path\":\"/workspaces/ws1/tasks/t1\",\"op\":\"set\",\"payload\":{\"title\":\"Ship ZDB\",\"status\":\"doing\",\"priority\":1}}",
            );
            defer testing.allocator.free(resp);
            try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
            try testing.expect(std.mem.find(u8, resp, "\"ok\":true") != null);
        }
    }

    // 2. Restart on SAME data_dir -> dynamic boundary reloaded automatically, /admin/schema & /admin/query work!
    {
        var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
            "--mode=single-node",
            "--listen=127.0.0.1:0",
            "--data-dir",
            data_dir,
            "--allow-anonymous-dev",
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

        // GET /admin/schema shows persisted boundary
        {
            const resp = try sendGatewayAdminHttp(testing.allocator, testing.io, addr, "GET", "/admin/schema", null, "");
            defer testing.allocator.free(resp);
            try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
            try testing.expect(std.mem.find(u8, resp, "/workspaces/$wsId/tasks/$taskId") != null);
        }

        // POST /admin/query returns persisted task t1 + EXPLAIN
        {
            const resp = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/query",
                null,
                "{\"collection\":\"/workspaces/ws1/tasks\",\"limit\":20}",
            );
            defer testing.allocator.free(resp);
            try testing.expect(std.mem.find(u8, resp, "200 OK") != null);
            try testing.expect(std.mem.find(u8, resp, "Ship ZDB") != null);
            try testing.expect(std.mem.find(u8, resp, "\"explain\"") != null);
        }

        // Zero-config schemaless auto-boundary: write & query arbitrary /notes and /projects/p1/cards WITHOUT registering any boundary!
        {
            const r1 = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/mutate",
                null,
                "{\"path\":\"/notes/n1\",\"op\":\"set\",\"payload\":{\"text\":\"zero-config note\"}}",
            );
            defer testing.allocator.free(r1);
            try testing.expect(std.mem.find(u8, r1, "200 OK") != null);

            const r2 = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/mutate",
                null,
                "{\"path\":\"/projects/p1/cards/c1\",\"op\":\"set\",\"payload\":{\"title\":\"nested zero-config card\"}}",
            );
            defer testing.allocator.free(r2);
            try testing.expect(std.mem.find(u8, r2, "200 OK") != null);

            const q1 = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/query",
                null,
                "{\"collection\":\"/notes\",\"limit\":10}",
            );
            defer testing.allocator.free(q1);
            try testing.expect(std.mem.find(u8, q1, "200 OK") != null);
            try testing.expect(std.mem.find(u8, q1, "zero-config note") != null);

            const q2 = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/query",
                null,
                "{\"collection\":\"/projects/p1/cards\",\"limit\":10}",
            );
            defer testing.allocator.free(q2);
            try testing.expect(std.mem.find(u8, q2, "200 OK") != null);
            try testing.expect(std.mem.find(u8, q2, "nested zero-config card") != null);
        }

        // Wave 11: Gateway full admin parity (/admin/index create+drop, /admin/schema/rules, /admin/gc)
        {
            const idx_create = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/index",
                null,
                "{\"collection_pattern\":\"/notes\",\"fields\":[{\"name\":\"text\",\"direction\":\"asc\"}],\"kind\":\"scalar\"}",
            );
            defer testing.allocator.free(idx_create);
            try testing.expect(std.mem.find(u8, idx_create, "200 OK") != null);
            try testing.expect(std.mem.find(u8, idx_create, "\"ok\":true") != null);

            const sch_rule = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/schema/rules",
                null,
                "{\"collection_pattern\":\"/notes\",\"mode\":\"strict\",\"fields\":[{\"name\":\"text\",\"type\":\"string\",\"required\":true}]}",
            );
            defer testing.allocator.free(sch_rule);
            try testing.expect(std.mem.find(u8, sch_rule, "200 OK") != null);

            const gc_resp = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "POST",
                "/admin/gc",
                null,
                "{\"retain_revisions\":5}",
            );
            defer testing.allocator.free(gc_resp);
            try testing.expect(std.mem.find(u8, gc_resp, "200 OK") != null);

            const idx_drop = try sendGatewayAdminHttp(
                testing.allocator,
                testing.io,
                addr,
                "DELETE",
                "/admin/index?id=1",
                null,
                "",
            );
            defer testing.allocator.free(idx_drop);
            try testing.expect(std.mem.find(u8, idx_drop, "200 OK") != null);
        }
    }
}

test "parseRestoreCliArgs parses AWS SigV4 flags and env var fallbacks" {
    const testing = std.testing;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();

    try env.put("AWS_ACCESS_KEY_ID", "AKIARESTOREENV");
    try env.put("AWS_SECRET_ACCESS_KEY", "secret-restore-env");
    try env.put("AWS_REGION", "eu-west-1");
    try env.put("AWS_SESSION_TOKEN", "sts-env");

    const from_env = try parseRestoreCliArgs(null, &.{ "snap-01", "--data-dir", "./db" }, &env);
    try testing.expectEqualStrings("AKIARESTOREENV", from_env.access_key_id);
    try testing.expectEqualStrings("secret-restore-env", from_env.secret_access_key);
    try testing.expectEqualStrings("eu-west-1", from_env.region);
    try testing.expectEqualStrings("sts-env", from_env.session_token);

    const from_cli = try parseRestoreCliArgs(null, &.{
        "snap-01",
        "--data-dir",
        "./db",
        "--archive-access-key-id=AKIACLI",
        "--archive-secret-access-key",
        "secret-cli",
        "--archive-region=ap-southeast-1",
        "--archive-session-token=sts-cli",
        "--archive-signing-key=hmac-k",
    }, &env);
    try testing.expectEqualStrings("AKIACLI", from_cli.access_key_id);
    try testing.expectEqualStrings("secret-cli", from_cli.secret_access_key);
    try testing.expectEqualStrings("ap-southeast-1", from_cli.region);
    try testing.expectEqualStrings("sts-cli", from_cli.session_token);
    try testing.expectEqualStrings("hmac-k", from_cli.signing_key.?);
}
