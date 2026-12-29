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

pub const net_util = @import("net_util.zig");
pub const http_codec = @import("http_codec.zig");
pub const json_codec = @import("json_codec.zig");
pub const background_workers = @import("background_workers.zig");
pub const wire_handlers = @import("wire_handlers.zig");
pub const admin_http = @import("admin_http.zig");
pub const restore_cli = @import("restore_cli.zig");

pub const parseTargetTimeNs = restore_cli.parseTargetTimeNs;
const runRestoreSubcommand = restore_cli.runRestoreSubcommand;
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
    const ign = std.posix.Sigaction{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.PIPE, &ign, null);
}

fn spawnSignalWatchdog(comptime T: type, target: *T, stop_watchdog: *std.atomic.Value(bool)) ?std.Thread {
    return std.Thread.spawn(.{}, struct {
        fn run(t: *T, done: *std.atomic.Value(bool)) void {
            while (!done.load(.acquire)) {
                if (g_signal_stop.load(.acquire)) {
                    t.requestStop();
                    return;
                }
                {
                    var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 50) catch {};
                }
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
        \\  --block-cache-mb <MB>               ZDB_BLOCK_CACHE_MB           LSM SSTable block cache size in MiB (default: 32)
        \\  --jwks-url <url|path>               ZDB_JWKS_URL                 OIDC JWKS URL (https://, http://, file://, or path)
        \\  --jwt-issuer <iss>                  ZDB_JWT_ISSUER               Expected JWT issuer claim
        \\  --jwt-audience <aud>                ZDB_JWT_AUDIENCE             Expected JWT audience claim
        \\  --jwt-hs256-secret <secret>         ZDB_JWT_HS256_SECRET         Static HS256 JWT secret (>=32B)
        \\  --jwt-hs256-secret-file <path>      ZDB_JWT_HS256_SECRET_FILE    File containing HS256 JWT secret
        \\  --gateway-secret <secret>           ZDB_GATEWAY_SECRET           Role-separated Gateway<->Core AEAD PSK (>=32B)
        \\  --gateway-secret-file <path>        ZDB_GATEWAY_SECRET_FILE      File containing Gateway<->Core AEAD PSK
        \\  --gateway-secret-prev <secret>      ZDB_GATEWAY_SECRET_PREV      Previous Gateway<->Core PSK for zero-downtime rotation
        \\  --gateway-secret-prev-file <path>   ZDB_GATEWAY_SECRET_PREV_FILE File containing previous Gateway<->Core PSK
        \\  --raft-secret <secret>              ZDB_RAFT_SECRET              Role-separated Core<->Core Raft AEAD PSK (>=32B)
        \\  --raft-secret-file <path>           ZDB_RAFT_SECRET_FILE         File containing Raft AEAD PSK
        \\  --raft-secret-prev <secret>         ZDB_RAFT_SECRET_PREV         Previous Raft PSK for zero-downtime rotation
        \\  --raft-secret-prev-file <path>      ZDB_RAFT_SECRET_PREV_FILE    File containing previous Raft PSK
        \\  --cluster-secret <secret>           ZDB_CLUSTER_SECRET           Fallback shared cluster PSK (>=32B)
        \\  --cluster-secret-file <path>        ZDB_CLUSTER_SECRET_FILE      File containing fallback cluster PSK
        \\  --cluster-secret-prev <secret>      ZDB_CLUSTER_SECRET_PREV      Previous fallback cluster PSK for rotation
        \\  --cluster-secret-prev-file <path>   ZDB_CLUSTER_SECRET_PREV_FILE File containing previous fallback cluster PSK
        \\  --allowed-origins <csv>             ZDB_ALLOWED_ORIGINS          Comma-separated exact allowed cross-origin SPAs (no '*')
        \\  --archive-endpoint <url|dir>        ZDB_ARCHIVE_ENDPOINT         S3/GCS/local backup archive endpoint
        \\  --archive-bucket <name>             ZDB_ARCHIVE_BUCKET           Backup bucket name (default: zdb-backups)
        \\  --archive-signing-key <key>         ZDB_ARCHIVE_SIGNING_KEY      HMAC-SHA256 signing key for backup & WAL manifests
        \\  --archive-signing-key-file <path>   ZDB_ARCHIVE_SIGNING_KEY_FILE File containing archive HMAC signing key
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
        \\  --unsafe-gateway-hs256              ZDB_UNSAFE_GATEWAY_HS256     Allow symmetric HS256 JWT secret in --mode=gateway (dev/testing only)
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
            runtime.lsm.waitForWalPipelineQuiesce();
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
                const raft_addr = try net_util.parseListenAddress(cfg.raft_listen);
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
            runtime.lsm.waitForWalPipelineQuiesce();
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
                .ws_auth_deadline_ms = cfg.ws_auth_deadline_ms,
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

test {
    _ = config;
    _ = logger;
    _ = jwks_fetcher;
    _ = metrics;
    _ = net_util;
    _ = http_codec;
    _ = json_codec;
    _ = background_workers;
    _ = wire_handlers;
    _ = admin_http;
    _ = http_ws;
    _ = restore_cli;
    _ = archive;
    _ = core_rpc;
    _ = gateway_main;
    _ = raft_net;
    _ = cluster_crypto;
}
