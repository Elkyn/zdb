const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const config_mod = @import("config.zig");
const metrics_mod = @import("metrics.zig");
const raft_net = @import("raft_net.zig");
const archive = @import("archive/mod.zig");
const jwks_fetcher_mod = @import("jwks_fetcher.zig");
const logger = @import("logger.zig");
const net_util = @import("net_util.zig");
const http_codec = @import("http_codec.zig");
const json_codec = @import("json_codec.zig");
const background_workers = @import("background_workers.zig");
const wire_handlers = @import("wire_handlers.zig");
const admin_http = @import("admin_http.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;
const realtime = zdb_core.realtime;

const wire = codec.wire_codec;
const wire_payloads = codec.wire_payloads;
const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const MutationReceipt = model.MutationReceipt;
const TxSubOp = model.TxSubOp;
const TxPayload = model.TxPayload;
const ReadSetEntry = model.ReadSetEntry;
const RangeReadEntry = model.RangeReadEntry;
const ChangeEvent = model.ChangeEvent;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;

const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const Executor = query.Executor;
const QueryAst = query.QueryAst;
const CostBudget = query.CostBudget;
const AuthContext = security.AuthContext;
const JwksCache = security.JwksCache;
const JwtValidator = security.JwtValidator;
const JwtValidationConfig = security.JwtValidationConfig;
const JwksFetcher = jwks_fetcher_mod.JwksFetcher;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RealtimeEngine = realtime.RealtimeEngine;
const SubscriptionKind = realtime.SubscriptionKind;

pub const ServerConfig = config_mod.ServerConfig;
pub const MetricsRegistry = metrics_mod.MetricsRegistry;

const max_http_header_bytes: usize = 32 * 1024;
const max_http_body_bytes: usize = 4 * 1024 * 1024;
const max_ws_frame_bytes: usize = 8 * 1024 * 1024;
const max_pre_auth_ws_frame_bytes: usize = 64 * 1024;
const max_http_connections: usize = 1024;
const http_read_timeout_ms: u32 = 15_000;
const http_keep_alive_timeout_ms: u32 = 5_000;
const http_max_keep_alive_requests: usize = 256;
const ws_write_timeout_ms: i64 = 5_000;
const ws_writer_max_batch_frames: usize = 32;
const ws_writer_max_batch_bytes: usize = 256 * 1024;
const ws_rx_read_chunk: usize = 16 * 1024;
const ws_rx_max_read_chunk: usize = 64 * 1024;
const ws_rx_retain_cap: usize = 64 * 1024;
const ws_rx_compact_min_head: usize = 4096;

pub const WsConnection = struct {
    id: u64,
    stream: std.Io.net.Stream,
    io: std.Io,
    write_mutex: std.Io.Mutex = .init,
    sub_mutex: std.Io.Mutex = .init,
    sub_ids: std.ArrayList(u64) = .empty,
    bound_quota_tenant: ?[]u8 = null,
    auth: ?AuthContext = null,
    auth_exp_sec: ?i64 = null,
    has_auth_exp: std.atomic.Value(bool) = .init(false),
    auth_exp_sec_atomic: std.atomic.Value(i64) = .init(0),
    auth_generation: std.atomic.Value(u64) = .init(0),
    outbound_mutex: std.Io.Mutex = .init,
    outbound_cond: std.Io.Condition = .init,
    outbound_queue: std.ArrayList(OutboundFrame) = .empty,
    outbound_head: usize = 0,
    queued_bytes: usize = 0,
    inflight_bytes: usize = 0,
    resync_sent: bool = false,
    closed: std.atomic.Value(bool) = .init(false),
    ref_count: std.atomic.Value(usize) = .init(1),

    pub const OutboundFrame = struct {
        payload: []u8,
        auth_gen: u64,
    };

    pub const OutboundBatchStatus = enum {
        ok,
        stale_dropped,
        failed,
    };

    pub fn outboundLen(self: *const WsConnection) usize {
        return self.outbound_queue.items.len - self.outbound_head;
    }

    pub fn popOutboundLocked(self: *WsConnection) OutboundFrame {
        const msg = self.outbound_queue.items[self.outbound_head];
        self.outbound_head += 1;
        if (self.outbound_head >= self.outbound_queue.items.len) {
            self.outbound_queue.clearRetainingCapacity();
            self.outbound_head = 0;
        } else if (self.outbound_head >= 64 and self.outbound_head * 2 >= self.outbound_queue.items.len) {
            const rem = self.outbound_queue.items.len - self.outbound_head;
            std.mem.copyForwards(OutboundFrame, self.outbound_queue.items[0..rem], self.outbound_queue.items[self.outbound_head..]);
            self.outbound_queue.items.len = rem;
            self.outbound_head = 0;
        }
        return msg;
    }

    pub fn clearOutboundLocked(self: *WsConnection, allocator: Allocator) usize {
        var dropped_bytes: usize = 0;
        for (self.outbound_queue.items[self.outbound_head..]) |item| {
            dropped_bytes += item.payload.len;
            allocator.free(item.payload);
        }
        self.outbound_queue.clearRetainingCapacity();
        self.outbound_head = 0;
        self.queued_bytes = 0;
        return dropped_bytes;
    }

    pub fn isAuthExpired(self: *const WsConnection, now_sec: i64) bool {
        if (!self.has_auth_exp.load(.acquire)) return false;
        return now_sec >= self.auth_exp_sec_atomic.load(.acquire);
    }

    pub fn setAuthExp(self: *WsConnection, exp_opt: ?i64) void {
        self.auth_exp_sec = exp_opt;
        if (exp_opt) |exp| {
            self.auth_exp_sec_atomic.store(exp, .release);
            self.has_auth_exp.store(true, .release);
        } else {
            self.has_auth_exp.store(false, .release);
            self.auth_exp_sec_atomic.store(0, .release);
        }
    }

    pub fn retain(self: *WsConnection) bool {
        var cur = self.ref_count.load(.monotonic);
        while (cur > 0) {
            if (self.ref_count.cmpxchgWeak(cur, cur + 1, .acq_rel, .monotonic)) |actual| {
                cur = actual;
            } else {
                return true;
            }
        }
        return false;
    }

    pub fn release(self: *WsConnection, allocator: Allocator) void {
        const prev = self.ref_count.fetchSub(1, .acq_rel);
        if (prev == 1) {
            self.stream.close(self.io);
            self.deinit(allocator);
            allocator.destroy(self);
        }
    }

    pub fn deinit(self: *WsConnection, allocator: Allocator) void {
        for (self.outbound_queue.items[self.outbound_head..]) |item| allocator.free(item.payload);
        self.outbound_queue.deinit(allocator);
        self.outbound_head = 0;
        self.sub_ids.deinit(allocator);
        if (self.bound_quota_tenant) |t| {
            allocator.free(t);
            self.bound_quota_tenant = null;
        }
        if (self.auth) |a| a.deinit(allocator);
    }

    pub fn isBoundQuotaTenantEqual(self: *WsConnection, tenant: []const u8) bool {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        const cur = self.bound_quota_tenant orelse return false;
        return std.mem.eql(u8, cur, tenant);
    }

    pub fn clearBoundQuotaTenantLocked(self: *WsConnection, allocator: Allocator) void {
        if (self.bound_quota_tenant) |old| {
            allocator.free(old);
            self.bound_quota_tenant = null;
        }
    }

    pub fn subCount(self: *WsConnection) usize {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        return self.sub_ids.items.len;
    }

    pub fn addSubId(self: *WsConnection, sub_id: u64, allocator: Allocator) Allocator.Error!void {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        try self.sub_ids.append(allocator, sub_id);
    }

    pub fn removeSubId(self: *WsConnection, sub_id: u64) bool {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        for (self.sub_ids.items, 0..) |id, i| {
            if (id == sub_id) {
                _ = self.sub_ids.swapRemove(i);
                return true;
            }
        }
        return false;
    }

    pub fn popAllSubIds(self: *WsConnection, allocator: Allocator) Allocator.Error![]u64 {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        return self.sub_ids.toOwnedSlice(allocator);
    }

    pub fn sendWsBinaryBounded(self: *WsConnection, payload: []const u8, clock: io_mod.Clock, deadline_ns: i64) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        try writeWsFrameBounded(self.stream, 0x2, payload, clock, deadline_ns);
    }

    pub fn sendWsOutboundBatchBounded(
        self: *WsConnection,
        frames: []const OutboundFrame,
        clock: io_mod.Clock,
        deadline_ns: i64,
    ) OutboundBatchStatus {
        if (frames.len == 0) return .ok;
        if (self.closed.load(.acquire)) return .failed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return .failed;

        const now_sec: i64 = @divFloor(clock.nowNs(), std.time.ns_per_s);
        if (self.isAuthExpired(now_sec)) return .failed;

        const cur_gen = self.auth_generation.load(.acquire);
        var valid_payloads: [ws_writer_max_batch_frames][]const u8 = undefined;
        var valid_len: usize = 0;
        for (frames) |frame| {
            if (frame.auth_gen == cur_gen) {
                valid_payloads[valid_len] = frame.payload;
                valid_len += 1;
            }
        }
        if (valid_len == 0) return .stale_dropped;

        writeWsBinaryFramesBoundedGuarded(
            self,
            valid_payloads[0..valid_len],
            cur_gen,
            clock,
            deadline_ns,
        ) catch |err| switch (err) {
            error.AuthGenerationChanged => return .stale_dropped,
            error.WriteTimeout, error.ConnectionClosed => return .failed,
        };
        return .ok;
    }

    pub fn sendWsPongBounded(self: *WsConnection, payload: []const u8, clock: io_mod.Clock, deadline_ns: i64) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        try writeWsFrameBounded(self.stream, 0xA, payload, clock, deadline_ns);
    }

    pub fn sendWsCloseBounded(self: *WsConnection, clock: io_mod.Clock, deadline_ns: i64) void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        writeWsFrameBounded(self.stream, 0x8, &.{}, clock, deadline_ns) catch {};
    }
};

pub const studio_html = @embedFile("studio.html");
pub const studio_js = @embedFile("studio.js");
pub const studio_css = @embedFile("studio.css");

pub const AdminHttpResult = struct {
    status_code: u16,
    body: []u8,
};

pub const AdminSecurityAction = enum(u8) {
    register_policy = 1,
    grant_membership = 2,
    revoke_membership = 3,
    register_boundary = 4,
    get_schema = 5,
    json_query = 6,
    json_mutate = 7,
    create_index = 8,
    drop_index = 9,
    upsert_schema_rule = 10,
    delete_schema_rule = 11,
    run_gc = 12,
    trigger_backup = 13,
    simulate_rls = 14,
};

/// Canonical admin JWT check re-exported from `core/security`:
/// requires an authenticated JWT whose claims contain `role: "admin"` or `admin: true`.
pub const isAdminAuth = security.isAdminClaims;

pub const SchemaValidationMode = enum(u8) {
    off = 0,
    warn = 1,
    strict = 2,

    pub fn fromString(s: []const u8) error{InvalidArgument}!SchemaValidationMode {
        if (std.ascii.eqlIgnoreCase(s, "off") or std.ascii.eqlIgnoreCase(s, "disabled")) return .off;
        if (std.ascii.eqlIgnoreCase(s, "warn") or std.ascii.eqlIgnoreCase(s, "warning")) return .warn;
        if (std.ascii.eqlIgnoreCase(s, "strict") or std.ascii.eqlIgnoreCase(s, "enforce")) return .strict;
        return error.InvalidArgument;
    }

    pub fn toString(self: SchemaValidationMode) []const u8 {
        return switch (self) {
            .off => "off",
            .warn => "warn",
            .strict => "strict",
        };
    }
};

const buildSchemaMatchPatternAlloc = json_codec.buildSchemaMatchPatternAlloc;
const finishWireFrameInPlace = wire_handlers.finishWireFrameInPlace;

pub const MutateWaiter = struct {
    env: MutationEnvelope,
    auth: ?AuthContext,
    start_ns: i64,
    estimated_bytes: usize = 0,
    result: ?(anyerror!partition.MutateOutcome) = null,
    done: bool = false,
    cond: std.Io.Condition = .init,
};

fn resolveBlockCacheBytes(cfg: ServerConfig) usize {
    const min_mb: usize = 1;
    const max_mb: usize = if (@sizeOf(usize) >= 8) 65536 else 1024;
    const mb: usize = std.math.clamp(@as(usize, cfg.block_cache_mb), min_mb, max_mb);
    return mb * 1024 * 1024;
}

const unmaskWsPayloadInPlace = http_codec.unmaskWsPayloadInPlace;

pub const ServerRuntime = struct {
    allocator: Allocator,
    io: std.Io,
    config: ServerConfig,

    base_dir: std.Io.Dir,
    owns_base_dir: bool,
    storage_io: io_mod.PosixStorageIO,
    clock: io_mod.RealClock,
    lsm: LsmEngine,

    boundaries: BoundaryRegistry,
    schema_registry: SchemaRegistry,
    rls: RlsEngine,
    security_tracker: SecurityVersionTracker,
    membership_store: MembershipStore,
    jwks_fetcher: JwksFetcher,
    jwt_validation_cfg: JwtValidationConfig,
    partition_engine: PartitionEngine,
    realtime_engine: RealtimeEngine,
    gc_manager: partition.GcManager,
    online_index_builder: partition.OnlineIndexBuilder,
    raft_engine: ?*raft_net.CoreRaftEngine = null,
    backup_stop: std.atomic.Value(bool) = .init(false),
    backup_thread: ?std.Thread = null,
    gc_thread: ?std.Thread = null,
    index_builder_thread: ?std.Thread = null,
    index_builder_wake_mutex: std.Io.Mutex = .init,
    index_builder_cond: std.Io.Condition = .init,
    index_builder_signaled: bool = false,
    raft_status_thread: ?std.Thread = null,
    realtime_tick_thread: ?std.Thread = null,
    active_ws_conns: std.atomic.Value(usize) = .init(0),
    wal_archive_client: ?*archive.ObjectStoreClient = null,
    wal_archiver: ?*archive.WalArchiver = null,
    manual_backup_seq: std.atomic.Value(u64) = .init(1),

    // Lock-free /readyz atomic snapshot fields (never acquire engine_mutex/engine_rwlock on /readyz)
    ready_atomic: std.atomic.Value(bool) = .init(true),
    cached_epoch_atomic: std.atomic.Value(u64) = .init(0),
    cached_seq_atomic: std.atomic.Value(u64) = .init(0),
    cached_raft_role_atomic: std.atomic.Value(u8) = .init(0),
    cached_raft_term_atomic: std.atomic.Value(u64) = .init(0),
    cached_raft_leader_atomic: std.atomic.Value(u32) = .init(0),
    cached_raft_applied_atomic: std.atomic.Value(u64) = .init(0),
    cached_raft_snapshot_atomic: std.atomic.Value(u64) = .init(0),
    raft_snap_mutex: std.Io.Mutex = .init,
    cached_raft_groups: std.ArrayList(raft_net.RaftStatus) = .empty,

    metrics: MetricsRegistry = .{},
    engine_mutex: std.Io.Mutex = .init,
    engine_rwlock: std.Io.RwLock = .init,
    gc_mutex: std.Io.Mutex = .init,
    gc_cond: std.Io.Condition = .init,
    gc_leader_active: bool = false,
    gc_leader_waiting_coalesce: bool = false,
    gc_prev_batch_len: usize = 0,
    gc_batch_count: u64 = 0,
    gc_last_health_refresh_ns: i64 = 0,
    gc_queue: std.ArrayList(*MutateWaiter) = .empty,
    ws_mutex: std.Io.Mutex = .init,
    ws_conns: std.ArrayList(*WsConnection) = .empty,
    ws_conns_by_id: std.AutoHashMapUnmanaged(u64, *WsConnection) = .empty,
    next_conn_id: std.atomic.Value(u64) = .init(1),
    next_delta_req_id: std.atomic.Value(u32) = .init(1_000_000),
    next_studio_mut_id: std.atomic.Value(u64) = .init(1),

    pub fn lockEngineShared(self: *ServerRuntime) void {
        self.engine_rwlock.lockSharedUncancelable(self.io);
    }

    pub fn unlockEngineShared(self: *ServerRuntime) void {
        self.engine_rwlock.unlockShared(self.io);
    }

    pub fn lockEngineExclusive(self: *ServerRuntime) void {
        self.engine_mutex.lockUncancelable(self.io);
        self.engine_rwlock.lockUncancelable(self.io);
    }

    /// Acquires exclusive engine locks AND drains any in-flight Phase 2 pipelined WAL flush so
    /// `durable_seq == applied_seq` before exclusive writers (GC, online index builder, admin
    /// mutations, shutdown, subscriptions) inspect or modify storage state.
    pub fn lockEngineExclusiveDrained(self: *ServerRuntime) void {
        self.lockEngineExclusive();
        self.lsm.waitForWalPipelineDrain();
    }

    pub fn unlockEngineExclusive(self: *ServerRuntime) void {
        self.engine_rwlock.unlock(self.io);
        self.engine_mutex.unlock(self.io);
    }

    pub fn create(allocator: Allocator, io: std.Io, cfg: ServerConfig) !*ServerRuntime {
        cfg.validate() catch |err| {
            switch (err) {
                error.UnsafeDevBind => logger.err(io, "security", "refusing to start with allow_anonymous_dev on non-loopback address without --unsafe-dev-bind", &.{
                    logger.Field.str("listen", cfg.listen),
                }),
                error.UnsafeGatewayHs256 => logger.err(io, "security", "refusing to start stateless gateway with symmetric HS256 JWT secret (compromised gateway could forge Core admin JWTs); use asymmetric --jwks-url (RS256/ES256/EdDSA) or pass --unsafe-gateway-hs256 for dev/testing", &.{}),
                error.MetricsAuthRequiresJwtVerifier => logger.err(io, "security", "refusing to start with metrics_require_auth without a configured JWT verifier (--jwt-hs256-secret or --jwks-url)", &.{}),
                error.WeakJwtSecret => logger.err(io, "security", "refusing to start with HS256 JWT secret shorter than 32 bytes", &.{}),
            }
            return err;
        };

        const self = try allocator.create(ServerRuntime);
        errdefer allocator.destroy(self);

        try std.Io.Dir.cwd().createDirPath(io, cfg.data_dir);
        var base_dir = try std.Io.Dir.cwd().openDir(io, cfg.data_dir, .{ .iterate = true });
        errdefer base_dir.close(io);

        self.allocator = allocator;
        self.io = io;
        self.config = cfg;
        self.base_dir = base_dir;
        self.owns_base_dir = true;
        self.storage_io = io_mod.PosixStorageIO.init(allocator, io, self.base_dir);
        errdefer self.storage_io.deinit();
        self.clock = io_mod.RealClock.init(io);
        self.lsm = try LsmEngine.open(allocator, self.storage_io.storageIO(), self.clock.clock(), ".", .{
            .enable_group_commit = true,
            .background_compaction = true,
            .block_cache_bytes = resolveBlockCacheBytes(cfg),
            .l1_max_bytes = 64 * 1024 * 1024,
            .max_memtable_bytes = 16 * 1024 * 1024,
            .wal_sync_durable_meta_per_commit = false,
        });
        errdefer self.lsm.close();
        try self.lsm.startBackgroundWorker();

        self.boundaries = BoundaryRegistry.initAuto(allocator);
        errdefer self.boundaries.deinit();
        try partition.SecurityCatalog.loadBoundaries(allocator, &self.lsm, &self.boundaries, null);
        self.schema_registry = SchemaRegistry.init(allocator);
        errdefer self.schema_registry.deinit();
        self.rls = RlsEngine.init(allocator);
        errdefer self.rls.deinit();
        self.security_tracker = SecurityVersionTracker.init(1);
        self.membership_store = MembershipStore.init(allocator, &self.security_tracker);
        errdefer self.membership_store.deinit();
        try partition.SecurityCatalog.loadSecurityCatalog(
            allocator,
            &self.lsm,
            &self.rls,
            &self.membership_store,
            &self.security_tracker,
            null,
        );
        self.jwks_fetcher = try JwksFetcher.init(allocator, io, .{
            .url = cfg.jwks_url,
        });
        errdefer self.jwks_fetcher.deinit();

        if (cfg.jwt_hs256_secret.len > 0) {
            try self.jwks_fetcher.putStaticKey("default", .{ .HS256 = cfg.jwt_hs256_secret });
            try self.jwks_fetcher.setDefaultKid("default");
        }
        if (cfg.jwks_url.len > 0) {
            _ = self.jwks_fetcher.refreshNow(self.clock.clock().nowNs()) catch |err| {
                logger.warn(io, "auth", "initial JWKS fetch failed; will retry on token validation", &.{
                    logger.Field.str("url", cfg.jwks_url),
                    logger.Field.str("error", @errorName(err)),
                });
            };
        }

        self.jwt_validation_cfg = .{
            .expected_issuer = if (cfg.jwt_issuer.len > 0) cfg.jwt_issuer else null,
            .expected_audience = if (cfg.jwt_audience.len > 0) cfg.jwt_audience else null,
            .clock_skew_seconds = 30,
            .require_exp = true,
            .require_kid = false,
        };

        self.partition_engine = try PartitionEngine.init(
            allocator,
            &self.lsm,
            &self.boundaries,
            &self.schema_registry,
            &self.rls,
            self.membership_store.lookup(),
            &self.security_tracker,
            .{},
            self.clock.clock(),
        );
        errdefer self.partition_engine.deinit();

        self.realtime_engine = RealtimeEngine.init(allocator, &self.partition_engine, .{
            .coalesce_window_ns = 0,
            .backpressure = .{
                .max_pending_bytes = if (cfg.ws_max_pending_bytes > 0) cfg.ws_max_pending_bytes else 1024 * 1024,
                .max_subscriptions_per_conn = if (cfg.ws_max_subs_per_conn > 0) cfg.ws_max_subs_per_conn else 256,
                .max_subscriptions_per_tenant = @max(@as(usize, 4096), cfg.ws_max_subs_per_conn *| 16),
            },
            .default_budget = .{
                .unindexed_scan_threshold = cfg.unindexed_scan_threshold,
            },
        });
        errdefer self.realtime_engine.deinit();
        try self.realtime_engine.attachListener();

        self.gc_manager = partition.GcManager.init(allocator, &self.partition_engine, .{
            .retention_ns = cfg.gc_retention_sec *| std.time.ns_per_s,
            .retain_revisions = 10_000,
        });
        errdefer self.gc_manager.deinit();

        self.online_index_builder = partition.OnlineIndexBuilder.init(allocator, &self.partition_engine, .{});
        errdefer self.online_index_builder.deinit();

        self.metrics = .{};
        self.engine_mutex = .init;
        self.engine_rwlock = .init;
        self.gc_mutex = .init;
        self.gc_cond = .init;
        self.gc_leader_active = false;
        self.gc_queue = .empty;
        self.ws_mutex = .init;
        self.ws_conns = .empty;
        self.ws_conns_by_id = .empty;
        self.next_conn_id = .init(1);
        self.next_delta_req_id = .init(1_000_000);
        self.next_studio_mut_id = .init(1);
        self.raft_engine = null;
        self.backup_stop = .init(false);
        self.backup_thread = null;
        self.gc_thread = null;
        self.index_builder_thread = null;
        self.index_builder_wake_mutex = .init;
        self.index_builder_cond = .init;
        self.index_builder_signaled = false;
        self.raft_status_thread = null;
        self.realtime_tick_thread = null;
        self.active_ws_conns = .init(0);
        self.wal_archive_client = null;
        self.wal_archiver = null;
        self.manual_backup_seq = .init(1);
        self.raft_snap_mutex = .init;
        self.cached_raft_groups = .empty;
        self.ready_atomic = .init(true);
        self.cached_epoch_atomic = .init(0);
        self.cached_seq_atomic = .init(0);
        self.cached_raft_role_atomic = .init(0);
        self.cached_raft_term_atomic = .init(0);
        self.cached_raft_leader_atomic = .init(0);
        self.cached_raft_applied_atomic = .init(0);
        self.cached_raft_snapshot_atomic = .init(0);
        self.refreshAtomicHealthSnapshotLocked();

        // Resume any persisted `.building` indexes BEFORE starting Raft so local recovery never races Raft apply
        self.lockEngineExclusiveDrained();
        self.resumePersistedBuildingIndexesLocked();
        if (self.online_index_builder.hasActiveJobs()) {
            self.index_builder_signaled = true;
        }
        self.unlockEngineExclusive();

        // Start continuous WAL archiver BEFORE spawning Raft/background threads so fail-closed
        // startup errors unwind cleanly with zero leaked threads or resources.
        if (cfg.archive_endpoint.len > 0) {
            try self.startWalArchiver();
        } else if (cfg.backup_interval_sec > 0) {
            self.startWalArchiver() catch |err| {
                logger.warn(self.io, "wal_archiver", "failed to start default local WAL archiver", &.{
                    logger.Field.str("error", @errorName(err)),
                });
            };
        }
        errdefer {
            if (self.wal_archiver) |wa| {
                wa.stopBackground();
                wa.deinit();
                self.allocator.destroy(wa);
                self.wal_archiver = null;
            }
            if (self.wal_archive_client) |wc| {
                wc.deinit();
                self.allocator.destroy(wc);
                self.wal_archive_client = null;
            }
        }

        // Enable real multi-node TCP Raft / Multi-Raft consensus when running `--mode=core` with `--peers`
        // unless explicitly disabled via `ZDB_RAFT_ENABLED=false` / `--raft-enabled=false`.
        const should_start_raft = cfg.mode == .core and cfg.peers.len > 0 and
            (cfg.raft_enabled or !cfg.raft_enabled_explicit);
        if (should_start_raft) {
            const raft_listen = if (cfg.raft_listen.len > 0) cfg.raft_listen else "127.0.0.1:0";
            try @import("cluster_crypto.zig").validateRoleSeparatedSecrets(
                raft_listen,
                cfg.effectiveRaftSecret(),
                cfg.gateway_secret,
            );
            const re = try raft_net.CoreRaftEngine.start(
                allocator,
                io,
                &self.engine_mutex,
                &self.engine_rwlock,
                cfg.node_id,
                raft_listen,
                cfg.peers,
                cfg.effectiveRaftSecret(),
                cfg.effectiveRaftSecretPrev(),
                cfg.raft_groups,
                self.clock.clock(),
                &self.partition_engine,
                &self.rls,
                &self.membership_store,
                &self.security_tracker,
                &self.boundaries,
            );
            re.setOnApplyCallback(.{
                .ptr = self,
                .onApply = onRaftApplyBroadcast,
            });
            self.raft_engine = re;
            self.refreshRaftStatusSnapshot();
            self.raft_status_thread = std.Thread.spawn(.{}, raftStatusRefreshLoop, .{self}) catch null;
        }

        // Launch background OnlineIndexBuilder worker
        self.index_builder_thread = std.Thread.spawn(.{}, indexBuilderLoop, .{self}) catch null;

        // Launch lightweight idle-tick worker to flush throttled Class C invalidations during idle periods
        self.realtime_tick_thread = std.Thread.spawn(.{}, realtimeTickLoop, .{self}) catch |err| blk: {
            logger.warn(self.io, "realtime", "failed to spawn background realtime idle-tick thread", &.{
                logger.Field.str("error", @errorName(err)),
            });
            break :blk null;
        };

        if (cfg.gc_interval_sec > 0) {
            self.gc_thread = std.Thread.spawn(.{}, scheduledGcLoop, .{self}) catch null;
        }

        if (cfg.backup_interval_sec > 0) {
            self.backup_thread = std.Thread.spawn(.{}, scheduledBackupLoop, .{self}) catch null;
        }

        return self;
    }

    pub fn openArchiveClient(
        allocator: Allocator,
        io: std.Io,
        cfg: ServerConfig,
        bucket: []const u8,
    ) anyerror!archive.ObjectStoreClient {
        var client = if (cfg.archive_endpoint.len > 0) blk: {
            if (std.mem.startsWith(u8, cfg.archive_endpoint, "http://") or
                std.mem.startsWith(u8, cfg.archive_endpoint, "https://"))
            {
                break :blk try archive.ObjectStoreClient.initHttp(allocator, io, cfg.archive_endpoint, bucket);
            }
            if (std.mem.startsWith(u8, cfg.archive_endpoint, "file://")) {
                const local_root = cfg.archive_endpoint["file://".len..];
                if (local_root.len == 0) return error.InvalidEndpoint;
                var c = try archive.ObjectStoreClient.initLocalDir(allocator, io, local_root, bucket);
                errdefer c.deinit();
                try c.ensureBucket();
                break :blk c;
            }
            if (std.mem.find(u8, cfg.archive_endpoint, "://") != null) {
                return error.InvalidEndpoint;
            }
            var c = try archive.ObjectStoreClient.initLocalDir(allocator, io, cfg.archive_endpoint, bucket);
            errdefer c.deinit();
            try c.ensureBucket();
            break :blk c;
        } else blk: {
            const local_arch = try std.fmt.allocPrint(allocator, "{s}/archive", .{cfg.data_dir});
            defer allocator.free(local_arch);
            break :blk try archive.ObjectStoreClient.initLocalDir(allocator, io, local_arch, bucket);
        };
        errdefer client.deinit();
        if (cfg.archive_signing_key.len > 0) {
            try client.setSigningKey(cfg.archive_signing_key);
        }
        if (cfg.archive_bearer_token.len > 0) {
            try client.setBearerToken(cfg.archive_bearer_token);
        }
        if (cfg.archive_access_key_id.len > 0 and cfg.archive_secret_access_key.len > 0) {
            try client.setSigV4Credentials(.{
                .access_key_id = cfg.archive_access_key_id,
                .secret_access_key = cfg.archive_secret_access_key,
                .region = if (cfg.archive_region.len > 0) cfg.archive_region else "us-east-1",
                .session_token = cfg.archive_session_token,
            });
        }
        return client;
    }

    pub fn startWalArchiver(self: *ServerRuntime) anyerror!void {
        return background_workers.startWalArchiver(self);
    }

    pub fn discoverActivePartitionsLocked(self: *const ServerRuntime, allocator: Allocator) anyerror![][]u8 {
        return background_workers.discoverActivePartitionsLocked(self, allocator);
    }

    pub fn resumePersistedBuildingIndexesLocked(self: *ServerRuntime) void {
        background_workers.resumePersistedBuildingIndexesLocked(self);
    }

    pub fn enqueueOnlineIndexBuildLocked(self: *ServerRuntime, def: IndexDef, explicit_partition_id: ?[]const u8) !void {
        return background_workers.enqueueOnlineIndexBuildLocked(self, def, explicit_partition_id);
    }

    pub fn wakeIndexBuilder(self: *ServerRuntime) void {
        background_workers.wakeIndexBuilder(self);
    }

    fn indexBuilderLoop(self: *ServerRuntime) void {
        background_workers.indexBuilderLoop(self);
    }

    fn scheduledGcLoop(self: *ServerRuntime) void {
        background_workers.scheduledGcLoop(self);
    }

    pub fn refreshAtomicHealthSnapshotLocked(self: *ServerRuntime) void {
        const lstats = self.lsm.stats();
        const lsm_healthy = !self.lsm.isPoisoned();
        self.cached_epoch_atomic.store(lstats.database_epoch, .release);
        self.cached_seq_atomic.store(lstats.current_seq, .release);
        if (self.raft_engine == null) {
            self.ready_atomic.store(lsm_healthy, .release);
        }
    }

    pub fn refreshRaftStatusSnapshot(self: *ServerRuntime) void {
        background_workers.refreshRaftStatusSnapshot(self);
    }

    fn raftStatusRefreshLoop(self: *ServerRuntime) void {
        background_workers.raftStatusRefreshLoop(self);
    }

    fn realtimeTickLoop(self: *ServerRuntime) void {
        background_workers.realtimeTickLoop(self);
    }

    fn scheduledBackupLoop(self: *ServerRuntime) void {
        background_workers.scheduledBackupLoop(self);
    }

    fn onRaftApplyBroadcast(ptr: *anyopaque) void {
        const self: *ServerRuntime = @ptrCast(@alignCast(ptr));
        self.refreshRaftStatusSnapshot();
        self.broadcastPendingDeltas();
    }

    pub fn destroy(self: *ServerRuntime) void {
        self.backup_stop.store(true, .release);
        self.index_builder_wake_mutex.lockUncancelable(self.io);
        self.index_builder_cond.broadcast(self.io);
        self.index_builder_wake_mutex.unlock(self.io);

        if (self.backup_thread) |bt| {
            bt.join();
            self.backup_thread = null;
        }
        if (self.gc_thread) |gt| {
            gt.join();
            self.gc_thread = null;
        }
        if (self.index_builder_thread) |it| {
            it.join();
            self.index_builder_thread = null;
        }
        if (self.raft_status_thread) |rt| {
            rt.join();
            self.raft_status_thread = null;
        }
        if (self.realtime_tick_thread) |rtt| {
            rtt.join();
            self.realtime_tick_thread = null;
        }
        if (self.wal_archiver) |wa| {
            wa.stopBackground();
            wa.deinit();
            self.allocator.destroy(wa);
            self.wal_archiver = null;
        }
        if (self.wal_archive_client) |wc| {
            wc.deinit();
            self.allocator.destroy(wc);
            self.wal_archive_client = null;
        }
        if (self.raft_engine) |re| {
            re.setOnApplyCallback(null);
            re.setOnCoreDeltasCallback(null);
            re.destroy();
            self.raft_engine = null;
        }
        self.cached_raft_groups.deinit(self.allocator);
        self.online_index_builder.deinit();
        self.gc_manager.deinit();
        self.realtime_engine.deinit();
        self.partition_engine.deinit();
        self.jwks_fetcher.deinit();
        self.membership_store.deinit();
        self.rls.deinit();
        self.schema_registry.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.storage_io.deinit();
        if (self.owns_base_dir) {
            self.base_dir.close(self.io);
        }
        self.ws_conns.deinit(self.allocator);
        self.ws_conns_by_id.deinit(self.allocator);
        self.gc_queue.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn registerWsConn(self: *ServerRuntime, conn: *WsConnection) !void {
        var pre_auth_buf: [64]u8 = undefined;
        const pre_auth_tenant = std.fmt.bufPrint(&pre_auth_buf, "unauth:{d}", .{conn.id}) catch "unauth";
        var pre_auth_dup: ?[]u8 = try self.allocator.dupe(u8, pre_auth_tenant);
        errdefer if (pre_auth_dup) |d| self.allocator.free(d);

        self.lockEngineExclusiveDrained();
        self.realtime_engine.registerConnection(conn.id, pre_auth_tenant) catch |err| {
            self.unlockEngineExclusive();
            return err;
        };
        conn.sub_mutex.lockUncancelable(self.io);
        conn.clearBoundQuotaTenantLocked(self.allocator);
        conn.bound_quota_tenant = pre_auth_dup;
        pre_auth_dup = null;
        conn.sub_mutex.unlock(self.io);
        const sub_cnt = self.realtime_engine.activeCount();
        self.unlockEngineExclusive();

        self.ws_mutex.lockUncancelable(self.io);
        errdefer {
            self.ws_mutex.unlock(self.io);
            self.lockEngineExclusiveDrained();
            self.realtime_engine.unsubscribeConnection(conn.id);
            conn.sub_mutex.lockUncancelable(self.io);
            conn.clearBoundQuotaTenantLocked(self.allocator);
            conn.sub_mutex.unlock(self.io);
            self.unlockEngineExclusive();
        }
        try self.ws_conns.append(self.allocator, conn);
        errdefer _ = self.ws_conns.pop();
        try self.ws_conns_by_id.put(self.allocator, conn.id, conn);
        const ws_cnt = self.ws_conns.items.len;
        self.active_ws_conns.store(ws_cnt, .release);
        self.ws_mutex.unlock(self.io);

        self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);
    }

    pub fn unregisterWsConn(self: *ServerRuntime, conn: *WsConnection) void {
        self.lockEngineExclusiveDrained();
        self.realtime_engine.unsubscribeConnection(conn.id);
        conn.sub_mutex.lockUncancelable(self.io);
        conn.sub_ids.clearRetainingCapacity();
        conn.clearBoundQuotaTenantLocked(self.allocator);
        conn.sub_mutex.unlock(self.io);
        const sub_cnt = self.realtime_engine.activeCount();
        self.unlockEngineExclusive();

        self.ws_mutex.lockUncancelable(self.io);
        _ = self.ws_conns_by_id.remove(conn.id);
        for (self.ws_conns.items, 0..) |c, i| {
            if (c == conn) {
                _ = self.ws_conns.swapRemove(i);
                break;
            }
        }
        const ws_cnt = self.ws_conns.items.len;
        self.active_ws_conns.store(ws_cnt, .release);
        self.ws_mutex.unlock(self.io);
        self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);
    }

    pub fn refreshEngineMetrics(self: *ServerRuntime) void {
        self.lockEngineShared();
        const pstats = self.partition_engine.stats();
        const sub_cnt = self.realtime_engine.activeCount();
        const ft_catchup_errs = self.partition_engine.fulltext_catchup_errors;
        self.refreshAtomicHealthSnapshotLocked();
        self.unlockEngineShared();

        self.ws_mutex.lockUncancelable(self.io);
        const ws_cnt = self.ws_conns.items.len;
        self.ws_mutex.unlock(self.io);

        self.metrics.setCacheStats(pstats.lsm.block_cache_hits, pstats.lsm.block_cache_misses);
        self.metrics.setEngineFulltextCatchupErrors(ft_catchup_errs);

        self.metrics.updateEngineGauges(
            self.io,
            pstats.lsm.write_amplification,
            pstats.index_entries_per_write,
            pstats.transaction_conflict_rate,
            pstats.lsm.storage_bytes,
            @max(@as(u64, 1), pstats.commit_count),
            0,
        );
        self.metrics.setConnectionCounts(self.io, ws_cnt, sub_cnt);
    }

    pub fn renderMetricsJsonAlloc(self: *ServerRuntime, allocator: Allocator) Allocator.Error![]u8 {
        self.lockEngineShared();
        const ls = self.lsm.stats();
        const ft_catchup_errs = self.partition_engine.fulltext_catchup_errors;
        self.unlockEngineShared();
        self.metrics.setEngineFulltextCatchupErrors(ft_catchup_errs);

        const base = try self.metrics.renderJsonAlloc(self.io, allocator);
        defer allocator.free(base);

        const archive_errors: u64 = if (self.wal_archiver) |wa| wa.archiveErrorsTotal() else 0;

        const prefix = if (base.len > 0 and base[base.len - 1] == '}') base[0 .. base.len - 1] else base;
        return std.fmt.allocPrint(
            allocator,
            "{s},\"block_cache_hits\":{d},\"block_cache_misses\":{d},\"block_cache_evictions\":{d},\"block_cache_bytes\":{d},\"group_commit_batches\":{d},\"group_commit_fsyncs\":{d},\"group_commit_max_group_size\":{d},\"bg_flushes_completed\":{d},\"bg_compactions_completed\":{d},\"archive_errors_total\":{d}}}",
            .{
                prefix,
                ls.block_cache_hits,
                ls.block_cache_misses,
                ls.block_cache_evictions,
                ls.block_cache_bytes,
                ls.group_commit_batches,
                ls.group_commit_fsyncs,
                ls.group_commit_max_group_size,
                ls.bg_flushes_completed,
                ls.bg_compactions_completed,
                archive_errors,
            },
        );
    }

    pub fn renderMetricsPrometheusAlloc(self: *ServerRuntime, allocator: Allocator) Allocator.Error![]u8 {
        self.lockEngineShared();
        const ls = self.lsm.stats();
        const ft_catchup_errs = self.partition_engine.fulltext_catchup_errors;
        self.unlockEngineShared();
        self.metrics.setEngineFulltextCatchupErrors(ft_catchup_errs);

        const base = try self.metrics.renderPrometheusAlloc(self.io, allocator);
        defer allocator.free(base);

        const archive_errors: u64 = if (self.wal_archiver) |wa| wa.archiveErrorsTotal() else 0;

        return std.fmt.allocPrint(
            allocator,
            \\{s}# TYPE block_cache_hits counter
            \\block_cache_hits {d}
            \\# TYPE block_cache_misses counter
            \\block_cache_misses {d}
            \\# TYPE block_cache_evictions counter
            \\block_cache_evictions {d}
            \\# TYPE block_cache_bytes gauge
            \\block_cache_bytes {d}
            \\# TYPE group_commit_batches counter
            \\group_commit_batches {d}
            \\# TYPE group_commit_fsyncs counter
            \\group_commit_fsyncs {d}
            \\# TYPE group_commit_max_group_size gauge
            \\group_commit_max_group_size {d}
            \\# TYPE bg_flushes_completed counter
            \\bg_flushes_completed {d}
            \\# TYPE bg_compactions_completed counter
            \\bg_compactions_completed {d}
            \\# TYPE archive_errors_total counter
            \\archive_errors_total {d}
            \\
        ,
            .{
                base,
                ls.block_cache_hits,
                ls.block_cache_misses,
                ls.block_cache_evictions,
                ls.block_cache_bytes,
                ls.group_commit_batches,
                ls.group_commit_fsyncs,
                ls.group_commit_max_group_size,
                ls.bg_flushes_completed,
                ls.bg_compactions_completed,
                archive_errors,
            },
        );
    }

    /// Dispatches a single binary Wire Codec request frame (`FrameHeader + payload`)
    /// and returns an owned response frame (`FrameHeader + response payload`).
    pub fn handleWireFrame(
        self: *ServerRuntime,
        allocator: Allocator,
        frame_bytes: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        return wire_handlers.handleWireFrame(self, allocator, frame_bytes, ws_conn, http_auth);
    }

    pub fn executeMutateSingleNode(
        self: *ServerRuntime,
        env: MutationEnvelope,
        auth: ?AuthContext,
        start_ns: i64,
    ) anyerror!partition.MutateOutcome {
        return wire_handlers.executeMutateSingleNode(self, env, auth, start_ns);
    }

    pub fn resolvePartitionForPathAlloc(
        self: *ServerRuntime,
        allocator: Allocator,
        path: Path,
        exact_record: bool,
    ) ?[]u8 {
        self.lockEngineShared();
        defer self.unlockEngineShared();
        if (exact_record) {
            if (self.boundaries.resolve(allocator, path)) |r| {
                defer r.deinit(allocator);
                return allocator.dupe(u8, r.partition_id) catch null;
            } else |_| {}
        }
        return self.boundaries.resolveCollectionPartition(allocator, path) catch null;
    }

    pub fn ensureLinearizableReadForPartition(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        part_id: ?[]const u8,
    ) !?[]u8 {
        const re = self.raft_engine orelse return null;
        const gid: u32 = if (re.groupCount() > 1)
            (if (part_id) |pid| re.groupForPartition(pid) else 0)
        else
            0;
        const barrier = re.awaitLinearizableRead(gid, 3000) catch |err| {
            return try encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
        };
        return switch (barrier) {
            .ready => null,
            .not_leader => |hint| blk: {
                var hbuf: [32]u8 = undefined;
                const hstr = if (hint) |lid| std.fmt.bufPrint(&hbuf, "leader_id={d}", .{lid}) catch "" else "";
                break :blk try encodeErrorFrame(allocator, request_id, .not_leader, "not raft leader", hstr);
            },
            .timeout => try encodeErrorFrame(allocator, request_id, .internal_error, "linearizable read barrier timeout", ""),
        };
    }

    pub fn effectiveAuth(self: *const ServerRuntime, ws_conn: ?*WsConnection, http_auth: ?AuthContext) error{PermissionDenied}!?AuthContext {
        if (ws_conn) |c| {
            if (c.auth) |a| return a;
        }
        if (http_auth) |a| return a;
        if (self.config.allow_anonymous_dev) return null;
        return error.PermissionDenied;
    }

    pub fn loadJwksFromUrl(self: *ServerRuntime, url: []const u8) void {
        _ = self.jwks_fetcher.loadFromUrl(
            url,
            self.clock.clock().nowNs(),
            jwks_fetcher_mod.default_ttl_ns,
        ) catch |err| {
            logger.warn(self.io, "auth", "failed to load JWKS from url", &.{
                logger.Field.str("url", url),
                logger.Field.str("error", @errorName(err)),
            });
        };
    }

    pub fn validateJwt(self: *ServerRuntime, token: []const u8, security_version: u64) security.JwtError!AuthContext {
        return self.jwks_fetcher.validateToken(
            self.jwt_validation_cfg,
            token,
            self.clock.clock(),
            security_version,
        );
    }

    pub fn checkWarnSchemasLocked(self: *ServerRuntime, path: Path, payload: Value) void {
        if (payload != .object) return;
        for (self.partition_engine.owned_schemas.rules.items) |*rule| {
            if (rule.mode != .warn) continue;
            if (!BoundaryRegistry.matchPatternExact(rule.match_pattern, path)) continue;
            rule.asCollectionSchema().validateRecord(payload) catch {
                logger.warn(self.io, "schema", "mutation payload failed schema validation in warn mode", &.{
                    logger.Field.str("path", path.bytes),
                    logger.Field.str("collection_pattern", rule.collection_pattern),
                });
            };
        }
    }

    pub fn handleAdminSecurity(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        action_raw: u8,
        json_body: []const u8,
    ) !AdminHttpResult {
        return admin_http.handleAdminSecurity(self, allocator, auth_opt, action_raw, json_body);
    }

    pub fn handleAdminIndexHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        method: []const u8,
        query_str: []const u8,
        json_body: []const u8,
    ) !AdminHttpResult {
        return admin_http.handleAdminIndexHttp(self, allocator, auth_opt, method, query_str, json_body);
    }

    pub fn handleAdminSchemaRulesHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        method: []const u8,
        query_str: []const u8,
        json_body: []const u8,
    ) !AdminHttpResult {
        return admin_http.handleAdminSchemaRulesHttp(self, allocator, auth_opt, method, query_str, json_body);
    }

    pub fn handleAdminBackupHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        json_body: []const u8,
    ) !AdminHttpResult {
        return admin_http.handleAdminBackupHttp(self, allocator, auth_opt, json_body);
    }

    pub fn handleAdminRestoreHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        json_body: []const u8,
    ) !AdminHttpResult {
        return admin_http.handleAdminRestoreHttp(self, allocator, auth_opt, json_body);
    }

    pub fn handleAdminGcHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        json_body: []const u8,
    ) !AdminHttpResult {
        return admin_http.handleAdminGcHttp(self, allocator, auth_opt, json_body);
    }

    pub fn rebindWsConnTenantLocked(
        self: *ServerRuntime,
        conn: *WsConnection,
        auth: ?AuthContext,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        return self.rebindWsConnTenantConnLocked(conn, auth);
    }

    pub fn rebindWsConnTenantConnLocked(
        self: *ServerRuntime,
        conn: *WsConnection,
        auth: ?AuthContext,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        var stack_buf: [256]u8 = undefined;
        const tenant = try deriveWsQuotaTenantBuf(&stack_buf, self.allocator, auth);
        var owned_slice: ?[]u8 = if (tenant.owned) tenant.owned_buf else null;
        defer if (owned_slice) |s| self.allocator.free(s);

        if (conn.isBoundQuotaTenantEqual(tenant.slice)) return;

        const new_bound: []u8 = if (owned_slice) |s| blk: {
            owned_slice = null;
            break :blk s;
        } else try self.allocator.dupe(u8, tenant.slice);
        errdefer self.allocator.free(new_bound);

        if (self.realtime_engine.backpressure.connections.get(conn.id) == null) {
            try self.realtime_engine.registerConnection(conn.id, new_bound);
        } else {
            try self.realtime_engine.rebindConnectionTenant(conn.id, new_bound);
        }

        conn.sub_mutex.lockUncancelable(self.io);
        const old = conn.bound_quota_tenant;
        conn.bound_quota_tenant = new_bound;
        conn.sub_mutex.unlock(self.io);
        if (old) |o| self.allocator.free(o);
    }

    pub fn rebindWsConnTenantIfChanged(
        self: *ServerRuntime,
        conn: *WsConnection,
        auth: ?AuthContext,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        var stack_buf: [256]u8 = undefined;
        const tenant = try deriveWsQuotaTenantBuf(&stack_buf, self.allocator, auth);
        var owned_slice: ?[]u8 = if (tenant.owned) tenant.owned_buf else null;
        defer if (owned_slice) |s| self.allocator.free(s);

        // Lock-free fast path: skip exclusive engine lock and WAL pipeline drain when
        // this connection is already bound to the exact same backpressure quota tenant.
        if (conn.isBoundQuotaTenantEqual(tenant.slice)) return;

        const new_bound: []u8 = if (owned_slice) |s| blk: {
            owned_slice = null;
            break :blk s;
        } else try self.allocator.dupe(u8, tenant.slice);
        errdefer self.allocator.free(new_bound);

        self.lockEngineExclusiveDrained();
        defer self.unlockEngineExclusive();

        if (conn.isBoundQuotaTenantEqual(new_bound)) {
            self.allocator.free(new_bound);
            return;
        }

        if (self.realtime_engine.backpressure.connections.get(conn.id) == null) {
            try self.realtime_engine.registerConnection(conn.id, new_bound);
        } else {
            try self.realtime_engine.rebindConnectionTenant(conn.id, new_bound);
        }

        conn.sub_mutex.lockUncancelable(self.io);
        const old = conn.bound_quota_tenant;
        conn.bound_quota_tenant = new_bound;
        conn.sub_mutex.unlock(self.io);
        if (old) |o| self.allocator.free(o);
    }

    pub fn rebindWsConnTenant(
        self: *ServerRuntime,
        conn: *WsConnection,
        auth: ?AuthContext,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        return self.rebindWsConnTenantIfChanged(conn, auth);
    }

    pub fn revokeWsConnSubscriptions(self: *ServerRuntime, conn: *WsConnection) void {
        // 1. Remove ALL prior-identity subscriptions and backpressure state under the
        //    exclusive engine lock FIRST (infallible, zero heap allocation). No concurrent
        //    `broadcastPendingDeltas` can observe an old subscription or tag a stale event
        //    with the new `auth_generation` once this section completes.
        self.lockEngineExclusiveDrained();
        conn.sub_mutex.lockUncancelable(self.io);
        conn.sub_ids.clearRetainingCapacity();
        const old_bound = conn.bound_quota_tenant;
        conn.bound_quota_tenant = null;
        conn.sub_mutex.unlock(self.io);
        self.realtime_engine.unsubscribeConnection(conn.id);
        self.unlockEngineExclusive();
        if (old_bound) |ob| self.allocator.free(ob);

        // 2. Now bump `auth_generation`, purge any already-queued frames from prior
        //    dispatches, and barrier against the leaf `write_mutex` so any batch already
        //    popped by `wsWriterWorker` either finishes before this point or observes the
        //    new generation under `write_mutex` and drops cleanly.
        _ = conn.auth_generation.fetchAdd(1, .acq_rel);

        conn.outbound_mutex.lockUncancelable(self.io);
        const dropped_bytes = conn.clearOutboundLocked(self.allocator);
        conn.outbound_mutex.unlock(self.io);
        if (dropped_bytes > 0) {
            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
        }

        // Wait for any in-flight writer batch currently holding `write_mutex` to release.
        conn.write_mutex.lockUncancelable(self.io);
        conn.write_mutex.unlock(self.io);

        self.refreshEngineMetrics();
    }

    pub fn rebindWsConnSubscriptions(self: *ServerRuntime, conn: *WsConnection, new_auth: AuthContext) void {
        conn.sub_mutex.lockUncancelable(self.io);
        const sids = self.allocator.dupe(u64, conn.sub_ids.items) catch {
            conn.sub_mutex.unlock(self.io);
            return;
        };
        conn.sub_mutex.unlock(self.io);
        defer self.allocator.free(sids);
        if (sids.len == 0) return;

        self.lockEngineExclusiveDrained();
        for (sids) |sid| {
            const ok = self.realtime_engine.rebindSubscriptionAuth(sid, new_auth) catch false;
            if (!ok) {
                _ = self.realtime_engine.unsubscribe(sid);
                _ = conn.removeSubId(sid);
            }
        }
        self.unlockEngineExclusive();
        self.refreshEngineMetrics();
    }

    fn wsWriterWorker(self: *ServerRuntime, conn: *WsConnection) void {
        defer conn.release(self.allocator);

        var batch: [ws_writer_max_batch_frames]WsConnection.OutboundFrame = undefined;

        while (true) {
            conn.outbound_mutex.lockUncancelable(self.io);
            while (conn.outboundLen() == 0 and !conn.closed.load(.acquire)) {
                conn.outbound_cond.waitUncancelable(self.io, &conn.outbound_mutex);
            }
            if (conn.closed.load(.acquire)) {
                const rem_bytes = conn.clearOutboundLocked(self.allocator);
                conn.outbound_mutex.unlock(self.io);
                if (rem_bytes > 0) {
                    self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(rem_bytes)));
                }
                return;
            }

            var batch_len: usize = 0;
            var batch_bytes: usize = 0;
            while (batch_len < ws_writer_max_batch_frames and conn.outboundLen() > 0) {
                const next_len = conn.outbound_queue.items[conn.outbound_head].payload.len;
                if (batch_len > 0 and batch_bytes + next_len > ws_writer_max_batch_bytes) break;
                const msg = conn.popOutboundLocked();
                batch[batch_len] = msg;
                batch_len += 1;
                batch_bytes += msg.payload.len;
            }
            conn.queued_bytes -= batch_bytes;
            conn.inflight_bytes += batch_bytes;
            conn.outbound_mutex.unlock(self.io);

            const now_ns = self.clock.clock().nowNs();
            const send_status = conn.sendWsOutboundBatchBounded(
                batch[0..batch_len],
                self.clock.clock(),
                now_ns + ws_write_timeout_ms * std.time.ns_per_ms,
            );
            const failed = send_status == .failed;

            conn.outbound_mutex.lockUncancelable(self.io);
            conn.inflight_bytes -= batch_bytes;
            var dropped_rem: usize = 0;
            if (failed) {
                conn.closed.store(true, .release);
                dropped_rem = conn.clearOutboundLocked(self.allocator);
            }
            conn.outbound_mutex.unlock(self.io);

            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(batch_bytes + dropped_rem)));
            for (batch[0..batch_len]) |msg| {
                self.allocator.free(msg.payload);
            }

            if (failed) {
                conn.stream.shutdown(self.io, .both) catch {};
                return;
            }
        }
    }

    fn handleRealtimeDeliveryFailure(
        self: *ServerRuntime,
        conn: *WsConnection,
        sub_id: u64,
        expected_auth_gen: u64,
        reason_msg: []const u8,
    ) void {
        self.metrics.recordRealtimeDeliveryError(self.io);
        std.log.warn("realtime delivery failure conn_id={d} sub_id={d} reason={s}", .{ conn.id, sub_id, reason_msg });

        conn.outbound_mutex.lockUncancelable(self.io);
        if (conn.closed.load(.acquire) or conn.auth_generation.load(.acquire) != expected_auth_gen) {
            conn.outbound_mutex.unlock(self.io);
            return;
        }
        const dropped_bytes = conn.clearOutboundLocked(self.allocator);
        if (dropped_bytes > 0) {
            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
        }

        if (!conn.resync_sent) {
            const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
            if (encodeResyncFrame(
                self.allocator,
                req_id,
                sub_id,
                .force_resync,
                .backpressure,
                reason_msg,
            )) |resync_frame| {
                if (conn.outbound_queue.append(self.allocator, .{ .payload = resync_frame, .auth_gen = expected_auth_gen })) |_| {
                    conn.resync_sent = true;
                    conn.queued_bytes += resync_frame.len;
                    conn.outbound_cond.signal(self.io);
                    conn.outbound_mutex.unlock(self.io);
                    self.metrics.addPendingSocketBytes(self.io, @intCast(resync_frame.len));
                    return;
                } else |_| {
                    self.allocator.free(resync_frame);
                }
            } else |_| {}
        }

        // Could not deliver delta or SUBSCRIBE_RESYNC: fail closed by closing the connection
        // so the client NEVER silently misses a delta.
        conn.closed.store(true, .release);
        conn.outbound_cond.broadcast(self.io);
        conn.outbound_mutex.unlock(self.io);
        conn.stream.shutdown(self.io, .both) catch {};
    }

    pub fn broadcastPendingDeltas(self: *ServerRuntime) void {
        const GatheredEvent = union(enum) {
            shared_change_event: struct {
                sp: *realtime.backpressure.SharedPayload,
                scrub_before: bool,
            },
            owned: ChangeEvent,

            fn deinit(ev: @This(), allocator: Allocator) void {
                switch (ev) {
                    .shared_change_event => |s| s.sp.release(),
                    .owned => |c| c.deinit(allocator),
                }
            }
        };
        const GatheredDelta = struct {
            conn: *WsConnection,
            sub_id: u64,
            auth_gen: u64,
            first_event: ?GatheredEvent = null,
            extra_events: std.ArrayList(GatheredEvent) = .empty,
            resync: ?realtime.ResyncSignal = null,

            fn appendEvent(gd: *@This(), allocator: Allocator, ev: GatheredEvent) Allocator.Error!void {
                if (gd.first_event == null) {
                    gd.first_event = ev;
                    return;
                }
                try gd.extra_events.append(allocator, ev);
            }

            fn deinit(gd: *@This(), allocator: Allocator) void {
                gd.conn.release(allocator);
                if (gd.first_event) |fe| fe.deinit(allocator);
                for (gd.extra_events.items) |ev| ev.deinit(allocator);
                gd.extra_events.deinit(allocator);
            }
        };
        const FailedDelivery = struct {
            conn: *WsConnection,
            sub_id: u64,
            auth_gen: u64,
            reason: []const u8,
        };

        var gathered: std.ArrayList(GatheredDelta) = .empty;
        defer {
            for (gathered.items) |*g| g.deinit(self.allocator);
            gathered.deinit(self.allocator);
        }

        var failed_deliveries: std.ArrayList(FailedDelivery) = .empty;
        defer {
            for (failed_deliveries.items) |f| f.conn.release(self.allocator);
            failed_deliveries.deinit(self.allocator);
        }

        var total_candidates: u64 = 0;
        var total_fanout: u64 = 0;
        var epoch: u64 = 0;
        var sec_ver: u64 = 0;
        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);

        // Phase 1 (under lock): run ONE `tick()` via `takeDirtySubscriptionIds`, group dirty
        // subscriptions by conn_id, and drain each dirty connection's compact queue in a single
        // O(Q) pass reusing one buffer, retaining `SharedPayload` refs with ZERO deep clones.
        // Zero wire serialization or socket enqueueing happens while engine locks are held.
        self.ws_mutex.lockUncancelable(self.io);
        self.lockEngineExclusiveDrained();
        if (self.lsm.isPoisoned()) {
            self.unlockEngineExclusive();
            self.ws_mutex.unlock(self.io);
            return;
        }

        epoch = self.partition_engine.databaseEpoch();
        sec_ver = self.partition_engine.currentSecurityVersion();

        const dirty_ids = self.realtime_engine.takeDirtySubscriptionIds(self.allocator) catch |err| {
            self.unlockEngineExclusive();
            self.ws_mutex.unlock(self.io);
            self.metrics.recordRealtimeDeliveryError(self.io);
            std.log.warn("realtime takeDirtySubscriptionIds failed: {s}", .{@errorName(err)});
            return;
        };
        defer if (dirty_ids.len > 0) self.allocator.free(dirty_ids);

        if (dirty_ids.len == 0) {
            self.unlockEngineExclusive();
            self.ws_mutex.unlock(self.io);
            return;
        }

        var dirty_conns: std.AutoArrayHashMapUnmanaged(u64, u64) = .empty;
        defer dirty_conns.deinit(self.allocator);

        for (dirty_ids) |sid| {
            total_candidates += 1;
            const cid = self.realtime_engine.getSubscriptionConnId(sid) orelse
                self.realtime_engine.backpressure.sub_to_conn.get(sid) orelse continue;
            if (!dirty_conns.contains(cid)) {
                dirty_conns.put(self.allocator, cid, sid) catch {
                    if (self.ws_conns_by_id.get(cid)) |c| {
                        const ag = c.auth_generation.load(.acquire);
                        if (c.retain()) {
                            failed_deliveries.append(self.allocator, .{
                                .conn = c,
                                .sub_id = sid,
                                .auth_gen = ag,
                                .reason = "dirty_conn_group_oom",
                            }) catch {
                                c.closed.store(true, .release);
                                c.release(self.allocator);
                                self.metrics.recordRealtimeDeliveryError(self.io);
                            };
                        }
                    }
                    continue;
                };
            }
        }

        var drain_entries: std.ArrayList(realtime.backpressure.QueuedEntry) = .empty;
        defer drain_entries.deinit(self.allocator);
        var sub_to_gathered_idx: std.AutoHashMapUnmanaged(u64, usize) = .empty;
        defer sub_to_gathered_idx.deinit(self.allocator);

        // Cache the resolved RLS policy for the last seen `(*SharedPayload, op)` so 1->N
        // authenticated broadcasts resolve policy + path vars once instead of N times.
        var last_get_sp: usize = 0;
        var last_get_policy: RlsEngine.ResolvedEventPolicy = .{};
        var last_list_sp: usize = 0;
        var last_list_policy: RlsEngine.ResolvedEventPolicy = .{};

        var dc_it = dirty_conns.iterator();
        while (dc_it.next()) |dc_entry| {
            const conn_id = dc_entry.key_ptr.*;
            const fallback_sid = dc_entry.value_ptr.*;

            const conn = self.ws_conns_by_id.get(conn_id) orelse continue;
            if (conn.closed.load(.acquire)) continue;
            if (conn.isAuthExpired(now_sec)) {
                _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                conn.sub_mutex.lockUncancelable(self.io);
                conn.sub_ids.clearRetainingCapacity();
                conn.clearBoundQuotaTenantLocked(self.allocator);
                conn.sub_mutex.unlock(self.io);
                self.realtime_engine.unsubscribeConnection(conn.id);
                continue;
            }

            const auth_gen = conn.auth_generation.load(.acquire);
            defer {
                for (drain_entries.items) |de| de.shared.release();
                drain_entries.clearRetainingCapacity();
                last_get_sp = 0;
                last_get_policy = .{};
                last_list_sp = 0;
                last_list_policy = .{};
            }
            const force_resync = self.realtime_engine.drainConnectionEntriesNoTick(
                self.allocator,
                conn_id,
                &drain_entries,
                sec_ver,
                now_sec,
            ) catch {
                if (conn.retain()) {
                    failed_deliveries.append(self.allocator, .{
                        .conn = conn,
                        .sub_id = fallback_sid,
                        .auth_gen = auth_gen,
                        .reason = "drain_connection_oom",
                    }) catch {
                        conn.closed.store(true, .release);
                        conn.release(self.allocator);
                        self.metrics.recordRealtimeDeliveryError(self.io);
                    };
                }
                continue;
            };

            if (force_resync) |sig| {
                if (!conn.retain()) continue;
                gathered.append(self.allocator, .{
                    .conn = conn,
                    .sub_id = fallback_sid,
                    .auth_gen = auth_gen,
                    .resync = sig,
                }) catch {
                    failed_deliveries.append(self.allocator, .{
                        .conn = conn,
                        .sub_id = fallback_sid,
                        .auth_gen = auth_gen,
                        .reason = "gather_resync_oom",
                    }) catch {
                        conn.closed.store(true, .release);
                        conn.release(self.allocator);
                        self.metrics.recordRealtimeDeliveryError(self.io);
                    };
                };
                continue;
            }

            if (drain_entries.items.len == 0) continue;

            sub_to_gathered_idx.clearRetainingCapacity();
            var single_sid: ?u64 = null;
            var single_g_idx: usize = 0;
            var conn_failed = false;

            for (drain_entries.items) |entry| {
                const sid = entry.sub_id;
                const gev_opt: ?GatheredEvent = switch (entry.shared.payload) {
                    .change_event => |ev| blk_ce: {
                        const sub = self.realtime_engine.subs.get(sid) orelse break :blk_ce null;
                        if (sub.auth) |auth| {
                            const op: security.Operation = switch (sub.class_a_kind) {
                                .exact_path => .get,
                                .direct_collection => .list,
                            };
                            if (ev.op == .view_exit or ev.op == .view_invalidate) {
                                const sanitized = security.sanitizeOutboundChangeEvent(
                                    self.allocator,
                                    self.partition_engine.rls,
                                    op,
                                    ev,
                                    auth,
                                    sub.sub_security_version,
                                    sec_ver,
                                    self.partition_engine.membership,
                                    auth.effectiveExpSec(),
                                    now_sec,
                                ) catch {
                                    conn_failed = true;
                                    break :blk_ce null;
                                };
                                break :blk_ce if (sanitized) |s| .{ .owned = s } else null;
                            }

                            if (auth.effectiveExpSec()) |exp| {
                                if (now_sec >= exp) break :blk_ce null;
                            }
                            const sp_addr = @intFromPtr(entry.shared);
                            const resolved_ptr: *const RlsEngine.ResolvedEventPolicy = switch (op) {
                                .get => blk_p: {
                                    if (last_get_sp != sp_addr) {
                                        last_get_policy = self.partition_engine.rls.resolveEventPolicy(.get, ev.record_path);
                                        last_get_sp = sp_addr;
                                    }
                                    break :blk_p &last_get_policy;
                                },
                                else => blk_p: {
                                    if (last_list_sp != sp_addr) {
                                        last_list_policy = self.partition_engine.rls.resolveEventPolicy(.list, ev.record_path);
                                        last_list_sp = sp_addr;
                                    }
                                    break :blk_p &last_list_policy;
                                },
                            };
                            var effective_auth = auth;
                            if (security.shouldInvalidate(sub.sub_security_version, sec_ver)) {
                                effective_auth.security_version = sec_ver;
                            }
                            const doc_opt: ?Value = switch (ev.op) {
                                .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
                                .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
                                .view_exit, .view_invalidate => null,
                            };
                            if (!RlsEngine.evaluateResolvedPolicy(
                                resolved_ptr,
                                effective_auth,
                                doc_opt,
                                null,
                                self.partition_engine.membership,
                            )) {
                                break :blk_ce null;
                            }
                            var scrub_before = false;
                            if (ev.op == .update and ev.before_indexed_fields == .object) {
                                if (!RlsEngine.evaluateResolvedPolicy(
                                    resolved_ptr,
                                    effective_auth,
                                    ev.before_indexed_fields,
                                    null,
                                    self.partition_engine.membership,
                                )) {
                                    scrub_before = true;
                                }
                            }
                            entry.shared.retain();
                            break :blk_ce .{ .shared_change_event = .{
                                .sp = entry.shared,
                                .scrub_before = scrub_before,
                            } };
                        }
                        entry.shared.retain();
                        break :blk_ce .{ .shared_change_event = .{
                            .sp = entry.shared,
                            .scrub_before = false,
                        } };
                    },
                    .view_delta => |vd| blk_vd: {
                        const ev = self.realtime_engine.sanitizeViewDeltaToChangeEvent(self.allocator, sid, vd) catch {
                            conn_failed = true;
                            break :blk_vd null;
                        };
                        break :blk_vd if (ev) |e| .{ .owned = e } else null;
                    },
                    .invalidate => |sig| blk_inv: {
                        const sub = self.realtime_engine.subs.get(sid) orelse break :blk_inv null;
                        const ev = realtime.engine.invalidateToChangeEvent(
                            self.allocator,
                            sig,
                            sub.target_path,
                            sub.partition_id,
                        ) catch {
                            conn_failed = true;
                            break :blk_inv null;
                        };
                        break :blk_inv .{ .owned = ev };
                    },
                };

                if (conn_failed) break;
                const gev = gev_opt orelse continue;

                const g_idx: usize = blk_gidx: {
                    if (single_sid) |s| {
                        if (s == sid) break :blk_gidx single_g_idx;
                        if (sub_to_gathered_idx.count() == 0) {
                            sub_to_gathered_idx.put(self.allocator, s, single_g_idx) catch {
                                gev.deinit(self.allocator);
                                conn_failed = true;
                                break;
                            };
                        }
                        if (sub_to_gathered_idx.get(sid)) |existing| break :blk_gidx existing;
                    }
                    if (!conn.retain()) {
                        gev.deinit(self.allocator);
                        continue;
                    }
                    const new_idx = gathered.items.len;
                    gathered.append(self.allocator, .{
                        .conn = conn,
                        .sub_id = sid,
                        .auth_gen = auth_gen,
                    }) catch {
                        conn.release(self.allocator);
                        gev.deinit(self.allocator);
                        conn_failed = true;
                        break;
                    };
                    if (single_sid == null) {
                        single_sid = sid;
                        single_g_idx = new_idx;
                    } else {
                        sub_to_gathered_idx.put(self.allocator, sid, new_idx) catch {
                            gev.deinit(self.allocator);
                            conn_failed = true;
                            break;
                        };
                    }
                    break :blk_gidx new_idx;
                };
                if (conn_failed) break;

                gathered.items[g_idx].appendEvent(self.allocator, gev) catch {
                    gev.deinit(self.allocator);
                    conn_failed = true;
                    break;
                };
            }

            if (conn_failed) {
                if (conn.retain()) {
                    failed_deliveries.append(self.allocator, .{
                        .conn = conn,
                        .sub_id = fallback_sid,
                        .auth_gen = auth_gen,
                        .reason = "sanitize_or_gather_oom",
                    }) catch {
                        conn.closed.store(true, .release);
                        conn.release(self.allocator);
                        self.metrics.recordRealtimeDeliveryError(self.io);
                    };
                }
            }
        }

        self.unlockEngineExclusive();
        self.ws_mutex.unlock(self.io);

        // Phase 2 (completely OFF-LOCK): surface Phase 1 failures cleanly, encode each unique
        // `(SharedPayload, scrub_before)` event body ONCE across all subscribers, assemble per-sub
        // delta frames directly in one allocation, and non-blockingly enqueue onto each WsConnection.
        for (failed_deliveries.items) |f| {
            self.handleRealtimeDeliveryFailure(f.conn, f.sub_id, f.auth_gen, f.reason);
        }

        const EncodedEventKey = struct {
            sp_ptr: usize,
            scrub_before: bool,
        };
        var encoded_cache: std.AutoHashMapUnmanaged(EncodedEventKey, []u8) = .empty;
        defer {
            var eit = encoded_cache.valueIterator();
            while (eit.next()) |bytes| self.allocator.free(bytes.*);
            encoded_cache.deinit(self.allocator);
        }
        var scratch_bodies: std.ArrayList(u8) = .empty;
        defer scratch_bodies.deinit(self.allocator);

        for (gathered.items) |g| {
            const conn = g.conn;
            const sid = g.sub_id;

            // Auth-generation revocation fence before encoding
            if (conn.closed.load(.acquire) or conn.auth_generation.load(.acquire) != g.auth_gen or conn.isAuthExpired(now_sec)) {
                continue;
            }

            const frame: []u8 = if (g.resync) |sig| blk_rs: {
                const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
                break :blk_rs encodeResyncFrame(
                    self.allocator,
                    req_id,
                    sid,
                    sig.code,
                    sig.reason,
                    sig.message,
                ) catch {
                    self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "resync_encode_oom");
                    continue;
                };
            } else if (g.first_event) |first_ev| blk_dl: {
                const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
                if (g.extra_events.items.len == 0 and first_ev == .shared_change_event) {
                    const s = first_ev.shared_change_event;
                    const key = EncodedEventKey{ .sp_ptr = @intFromPtr(s.sp), .scrub_before = s.scrub_before };
                    const body: []const u8 = encoded_cache.get(key) orelse blk_enc: {
                        var tmp: std.ArrayList(u8) = .empty;
                        var ev = s.sp.payload.change_event;
                        if (s.scrub_before) ev.before_indexed_fields = .absent;
                        encodeWireChangeEvent(&tmp, self.allocator, ev) catch {
                            tmp.deinit(self.allocator);
                            self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "delta_encode_oom");
                            continue;
                        };
                        const owned = tmp.toOwnedSlice(self.allocator) catch {
                            tmp.deinit(self.allocator);
                            self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "delta_encode_oom");
                            continue;
                        };
                        encoded_cache.put(self.allocator, key, owned) catch {
                            self.allocator.free(owned);
                            self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "delta_encode_oom");
                            continue;
                        };
                        break :blk_enc owned;
                    };
                    break :blk_dl encodeDeltaFrameFromBody(
                        self.allocator,
                        req_id,
                        sid,
                        epoch,
                        sec_ver,
                        1,
                        body,
                    ) catch {
                        self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "delta_encode_oom");
                        continue;
                    };
                }

                scratch_bodies.clearRetainingCapacity();
                var enc_ok = true;
                const total_events: usize = 1 + g.extra_events.items.len;
                for (0..total_events) |idx| {
                    const gev = if (idx == 0) first_ev else g.extra_events.items[idx - 1];
                    switch (gev) {
                        .shared_change_event => |s| {
                            const key = EncodedEventKey{ .sp_ptr = @intFromPtr(s.sp), .scrub_before = s.scrub_before };
                            const body: []const u8 = encoded_cache.get(key) orelse blk_enc: {
                                var tmp: std.ArrayList(u8) = .empty;
                                var ev = s.sp.payload.change_event;
                                if (s.scrub_before) ev.before_indexed_fields = .absent;
                                encodeWireChangeEvent(&tmp, self.allocator, ev) catch {
                                    tmp.deinit(self.allocator);
                                    enc_ok = false;
                                    break;
                                };
                                const owned = tmp.toOwnedSlice(self.allocator) catch {
                                    tmp.deinit(self.allocator);
                                    enc_ok = false;
                                    break;
                                };
                                encoded_cache.put(self.allocator, key, owned) catch {
                                    self.allocator.free(owned);
                                    enc_ok = false;
                                    break;
                                };
                                break :blk_enc owned;
                            };
                            scratch_bodies.appendSlice(self.allocator, body) catch {
                                enc_ok = false;
                                break;
                            };
                        },
                        .owned => |ev| {
                            encodeWireChangeEvent(&scratch_bodies, self.allocator, ev) catch {
                                enc_ok = false;
                                break;
                            };
                        },
                    }
                }
                if (!enc_ok) {
                    self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "delta_encode_oom");
                    continue;
                }
                break :blk_dl encodeDeltaFrameFromBody(
                    self.allocator,
                    req_id,
                    sid,
                    epoch,
                    sec_ver,
                    @intCast(total_events),
                    scratch_bodies.items,
                ) catch {
                    self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "delta_encode_oom");
                    continue;
                };
            } else continue;

            total_fanout += 1;

            conn.outbound_mutex.lockUncancelable(self.io);
            // Re-check auth-generation revocation fence right before enqueueing onto conn.outbound_queue!
            if (conn.closed.load(.acquire) or conn.auth_generation.load(.acquire) != g.auth_gen or conn.isAuthExpired(now_sec)) {
                conn.outbound_mutex.unlock(self.io);
                self.allocator.free(frame);
                continue;
            }

            const cur_pending = conn.queued_bytes + conn.inflight_bytes;
            if (self.config.ws_max_pending_bytes > 0 and
                cur_pending + frame.len > self.config.ws_max_pending_bytes)
            {
                self.allocator.free(frame);
                const dropped_bytes = conn.clearOutboundLocked(self.allocator);
                if (dropped_bytes > 0) {
                    self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
                }

                if (!conn.resync_sent) {
                    const resync_frame = encodeResyncFrame(
                        self.allocator,
                        0,
                        sid,
                        .force_resync,
                        .backpressure,
                        "ws max_pending_bytes exceeded",
                    ) catch null;
                    if (resync_frame) |rf| {
                        if (conn.outbound_queue.append(self.allocator, .{ .payload = rf, .auth_gen = g.auth_gen })) |_| {
                            conn.resync_sent = true;
                            conn.queued_bytes += rf.len;
                            conn.outbound_cond.signal(self.io);
                            conn.outbound_mutex.unlock(self.io);
                            self.metrics.addPendingSocketBytes(self.io, @intCast(rf.len));
                            continue;
                        } else |_| {
                            self.allocator.free(rf);
                        }
                    }
                    // Failed to encode/enqueue resync under backpressure: fail closed!
                    conn.closed.store(true, .release);
                    conn.outbound_cond.broadcast(self.io);
                    conn.outbound_mutex.unlock(self.io);
                    conn.stream.shutdown(self.io, .both) catch {};
                    self.metrics.recordRealtimeDeliveryError(self.io);
                    std.log.warn("realtime backpressure resync delivery failed conn_id={d} sub_id={d}", .{ conn.id, sid });
                } else {
                    // Already notified of backpressure and still stalled: disconnect slow client.
                    conn.closed.store(true, .release);
                    conn.outbound_cond.broadcast(self.io);
                    conn.outbound_mutex.unlock(self.io);
                    conn.stream.shutdown(self.io, .both) catch {};
                }
                continue;
            }

            conn.outbound_queue.append(self.allocator, .{ .payload = frame, .auth_gen = g.auth_gen }) catch {
                conn.outbound_mutex.unlock(self.io);
                self.allocator.free(frame);
                self.handleRealtimeDeliveryFailure(conn, sid, g.auth_gen, "outbound_enqueue_oom");
                continue;
            };
            conn.queued_bytes += frame.len;
            conn.outbound_cond.signal(self.io);
            conn.outbound_mutex.unlock(self.io);
            self.metrics.addPendingSocketBytes(self.io, @intCast(frame.len));
        }

        if (total_candidates > 0) {
            self.metrics.recordSubscriptionDispatch(self.io, total_candidates, total_fanout);
        }
    }
};

// --- HTTP/1.1 + RFC 6455 WebSocket Server ---

const ConnThread = struct {
    thread: std.Thread,
    done: std.atomic.Value(bool) = .init(false),
};

pub const HttpWsServer = struct {
    runtime: *ServerRuntime,
    io: std.Io,
    net_server: std.Io.net.Server,
    bound_port: u16,
    stop_requested: std.atomic.Value(bool) = .init(false),
    threads_mutex: std.Io.Mutex = .init,
    conn_threads: std.ArrayList(*ConnThread) = .empty,

    pub fn bind(runtime: *ServerRuntime) !HttpWsServer {
        const addr = try parseListenAddress(runtime.config.listen);
        const net_server = try addr.listen(runtime.io, .{
            .reuse_address = true,
            .kernel_backlog = 128,
        });
        return .{
            .runtime = runtime,
            .io = runtime.io,
            .net_server = net_server,
            .bound_port = net_server.socket.address.getPort(),
        };
    }

    pub fn reapFinishedThreads(self: *HttpWsServer) void {
        self.threads_mutex.lockUncancelable(self.io);
        var i: usize = 0;
        var reaped: std.ArrayList(*ConnThread) = .empty;
        while (i < self.conn_threads.items.len) {
            const ct = self.conn_threads.items[i];
            if (ct.done.load(.acquire)) {
                _ = self.conn_threads.swapRemove(i);
                reaped.append(self.runtime.allocator, ct) catch {
                    // If OOM collecting, join directly here (cannot re-insert cleanly)
                    ct.thread.join();
                    self.runtime.allocator.destroy(ct);
                    continue;
                };
            } else {
                i += 1;
            }
        }
        self.threads_mutex.unlock(self.io);

        for (reaped.items) |ct| {
            ct.thread.join();
            self.runtime.allocator.destroy(ct);
        }
        reaped.deinit(self.runtime.allocator);
    }

    pub fn deinit(self: *HttpWsServer) void {
        self.requestStop();
        self.threads_mutex.lockUncancelable(self.io);
        const threads = self.conn_threads.toOwnedSlice(self.runtime.allocator) catch &.{};
        self.threads_mutex.unlock(self.io);

        for (threads) |ct| {
            ct.thread.join();
            self.runtime.allocator.destroy(ct);
        }
        if (threads.len > 0) {
            self.runtime.allocator.free(threads);
        }
        self.net_server.deinit(self.io);
    }

    pub fn requestStop(self: *HttpWsServer) void {
        self.stop_requested.store(true, .release);
    }

    pub fn serve(self: *HttpWsServer) void {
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
            enableTcpNoDelay(stream.socket.handle);
            const ct = self.runtime.allocator.create(ConnThread) catch {
                stream.close(self.io);
                continue;
            };
            ct.* = .{ .thread = undefined, .done = .init(false) };
            self.threads_mutex.lockUncancelable(self.io);
            if (self.conn_threads.items.len >= max_http_connections) {
                self.threads_mutex.unlock(self.io);
                self.runtime.allocator.destroy(ct);
                stream.close(self.io);
                continue;
            }
            self.conn_threads.ensureUnusedCapacity(self.runtime.allocator, 1) catch {
                self.threads_mutex.unlock(self.io);
                self.runtime.allocator.destroy(ct);
                stream.close(self.io);
                continue;
            };
            ct.thread = std.Thread.spawn(.{}, connectionWorker, .{ self, stream, ct }) catch {
                self.threads_mutex.unlock(self.io);
                self.runtime.allocator.destroy(ct);
                stream.close(self.io);
                continue;
            };
            self.conn_threads.appendAssumeCapacity(ct);
            self.threads_mutex.unlock(self.io);
        }
    }

    fn writeResp(
        self: *const HttpWsServer,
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

    fn writeRespClose(
        self: *const HttpWsServer,
        stream: std.Io.net.Stream,
        status_code: u16,
        content_type: []const u8,
        body: []const u8,
    ) !void {
        return self.writeResp(stream, status_code, content_type, body, false);
    }

    fn connectionWorker(self: *HttpWsServer, stream: std.Io.net.Stream, ct: *ConnThread) void {
        defer ct.done.store(true, .release);
        var owns_stream = true;
        defer if (owns_stream) stream.close(self.io);
        const allocator = self.runtime.allocator;

        var raw_buf: std.ArrayList(u8) = .empty;
        defer raw_buf.deinit(allocator);

        var read_tmp: [4096]u8 = undefined;
        var req_count: usize = 0;

        while (req_count < http_max_keep_alive_requests) : (req_count += 1) {
            if (self.stop_requested.load(.acquire)) return;

            var header_end: ?usize = if (std.mem.find(u8, raw_buf.items, "\r\n\r\n")) |idx| idx + 4 else null;
            const timeout_ms: u32 = if (req_count == 0) http_read_timeout_ms else http_keep_alive_timeout_ms;
            const http_deadline_ns: i64 = self.runtime.clock.clock().nowNs() + @as(i64, timeout_ms) * std.time.ns_per_ms;

            while (header_end == null) {
                if (self.stop_requested.load(.acquire)) return;
                if (self.runtime.clock.clock().nowNs() >= http_deadline_ns) {
                    if (req_count == 0 or raw_buf.items.len > 0) {
                        self.writeRespClose(stream, 408, "text/plain", "Request Timeout") catch {};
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
                    self.writeRespClose(stream, 431, "text/plain", "Headers Too Large") catch {};
                    return;
                }
                if (std.mem.find(u8, raw_buf.items, "\r\n\r\n")) |idx| {
                    header_end = idx + 4;
                } else if (hasInvalidLineEndingInHeader(raw_buf.items)) {
                    self.writeRespClose(stream, 400, "text/plain", "Bad Request") catch {};
                    return;
                }
            }

            const hdr_end = header_end.?;
            // Duplicate the header bytes before reading the HTTP body so `raw_buf` growth/reallocation
            // can NEVER invalidate borrowed header slices in `req` (CWE-416).
            const head_copy = allocator.dupe(u8, raw_buf.items[0..hdr_end]) catch return;
            defer allocator.free(head_copy);
            const req = parseHttpHead(head_copy) catch {
                self.writeRespClose(stream, 400, "text/plain", "Bad Request") catch {};
                return;
            };

            // Check WebSocket upgrade on /ws or /v1/ws
            if ((std.mem.eql(u8, req.path_no_query, "/ws") or std.mem.eql(u8, req.path_no_query, "/v1/ws")) and req.is_websocket) {
                if (self.isLoopbackDevGuardActive() and !isAllowedLoopbackHost(req.host)) {
                    self.writeRespClose(stream, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}") catch {};
                    return;
                }
                if (req.origin) |origin| {
                    if (!isOriginAllowed(origin, req.host, self.runtime.config.listen, self.bound_port, self.runtime.config.allowed_origins)) {
                        self.writeRespClose(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin WebSocket upgrade rejected\"}") catch {};
                        return;
                    }
                }
                const ws_key = req.sec_websocket_key orelse {
                    self.writeRespClose(stream, 400, "text/plain", "Missing Sec-WebSocket-Key") catch {};
                    return;
                };
                var accept_buf: [28]u8 = undefined;
                computeWsAccept(ws_key, &accept_buf);

                var resp_buf: [512]u8 = undefined;
                const resp = std.fmt.bufPrint(
                    &resp_buf,
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                    .{accept_buf},
                ) catch return;
                const upg_deadline = self.runtime.clock.clock().nowNs() + http_codec.default_http_write_timeout_ms * std.time.ns_per_ms;
                http_codec.writeAllBoundedWithStop(stream.socket.handle, resp, self.runtime.clock.clock(), upg_deadline, &self.stop_requested) catch return;

                owns_stream = false;
                self.serveWebSocket(stream, raw_buf.items[hdr_end..]);
                return;
            }

            // Read HTTP body if Content-Length specified
            if (req.content_length > max_http_body_bytes) {
                self.writeRespClose(stream, 413, "text/plain", "Payload Too Large") catch {};
                return;
            }
            const body_deadline_ns: i64 = self.runtime.clock.clock().nowNs() + @as(i64, http_read_timeout_ms) * std.time.ns_per_ms;
            while (raw_buf.items.len < hdr_end + req.content_length) {
                if (self.stop_requested.load(.acquire)) return;
                if (self.runtime.clock.clock().nowNs() >= body_deadline_ns) {
                    self.writeRespClose(stream, 408, "text/plain", "Request Timeout") catch {};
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

    fn isReadyzDetailsAuthorized(self: *HttpWsServer, bearer_token: ?[]const u8) bool {
        if (self.runtime.config.allow_anonymous_dev) return true;
        const has_jwt_verifier = self.runtime.config.jwt_hs256_secret.len > 0 or self.runtime.config.jwks_url.len > 0;
        if (!has_jwt_verifier) return false;
        const tok = bearer_token orelse return false;
        const sec_ver = self.runtime.security_tracker.currentVersion();
        const auth = self.runtime.validateJwt(tok, sec_ver) catch return false;
        defer auth.deinit(self.runtime.allocator);
        return security.isMetricsAuthorized(auth);
    }

    fn dispatchHttpRequest(
        self: *HttpWsServer,
        allocator: Allocator,
        stream: std.Io.net.Stream,
        req: ParsedHttpHead,
        body: []const u8,
        keep_alive: bool,
    ) bool {
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/healthz")) {
            var buf: [256]u8 = undefined;
            const json = std.fmt.bufPrint(
                &buf,
                "{{\"status\":\"ok\",\"mode\":\"{s}\",\"node_id\":\"{s}\"}}",
                .{ self.runtime.config.mode.toString(), self.runtime.config.node_id },
            ) catch return false;
            self.writeResp(stream, 200, "application/json", json, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/readyz")) {
            // Lock-free /readyz: NEVER acquires `engine_mutex` / `engine_rwlock` so readiness probes respond
            // instantaneously even under heavy write or index backfill load.
            const ready = self.runtime.ready_atomic.load(.acquire) and !self.runtime.lsm.isPoisoned();
            if (!self.isReadyzDetailsAuthorized(req.bearer_token)) {
                self.writeResp(
                    stream,
                    if (ready) 200 else 503,
                    "application/json",
                    if (ready) "{\"ready\":true}" else "{\"ready\":false}",
                    keep_alive,
                ) catch return false;
                return true;
            }

            const epoch = self.runtime.cached_epoch_atomic.load(.acquire);
            const cur_seq = self.runtime.cached_seq_atomic.load(.acquire);

            if (self.runtime.raft_engine != null) {
                const role = std.enums.fromInt(zdb_core.consensus.Role, self.runtime.cached_raft_role_atomic.load(.acquire)) orelse .follower;
                const term = self.runtime.cached_raft_term_atomic.load(.acquire);
                const lid = self.runtime.cached_raft_leader_atomic.load(.acquire);
                const applied = self.runtime.cached_raft_applied_atomic.load(.acquire);
                const snap_idx = self.runtime.cached_raft_snapshot_atomic.load(.acquire);

                self.runtime.raft_snap_mutex.lockUncancelable(self.io);
                const groups = allocator.dupe(raft_net.RaftStatus, self.runtime.cached_raft_groups.items) catch {
                    self.runtime.raft_snap_mutex.unlock(self.io);
                    return false;
                };
                self.runtime.raft_snap_mutex.unlock(self.io);
                defer allocator.free(groups);

                var jbuf: std.ArrayList(u8) = .empty;
                defer jbuf.deinit(allocator);
                jbuf.print(
                    allocator,
                    "{{\"ready\":{s},\"database_epoch\":{d},\"current_seq\":{d},\"raft_role\":\"{s}\",\"raft_term\":{d},\"leader_id\":{d},\"applied_index\":{d},\"snapshot_index\":{d},\"raft_groups\":[",
                    .{ if (ready) "true" else "false", epoch, cur_seq, @tagName(role), term, lid, applied, snap_idx },
                ) catch return false;
                for (groups, 0..) |g, gi| {
                    if (gi > 0) jbuf.append(allocator, ',') catch return false;
                    jbuf.print(
                        allocator,
                        "{{\"group_id\":{d},\"role\":\"{s}\",\"term\":{d},\"leader_id\":{d},\"applied_index\":{d},\"snapshot_index\":{d},\"healthy\":{s}}}",
                        .{ g.group_id, @tagName(g.role), g.term, g.leader_id orelse 0, g.applied_index, g.snapshot_index, if (g.healthy) "true" else "false" },
                    ) catch return false;
                }
                jbuf.appendSlice(allocator, "]}") catch return false;
                self.writeResp(stream, if (ready) 200 else 503, "application/json", jbuf.items, keep_alive) catch return false;
            } else {
                var buf: [256]u8 = undefined;
                const json = std.fmt.bufPrint(
                    &buf,
                    "{{\"ready\":{s},\"database_epoch\":{d},\"current_seq\":{d}}}",
                    .{ if (ready) "true" else "false", epoch, cur_seq },
                ) catch return false;
                self.writeResp(stream, if (ready) 200 else 503, "application/json", json, keep_alive) catch return false;
            }
            return true;
        }

        const is_admin_path = std.mem.startsWith(u8, req.path_no_query, "/admin/") or std.mem.eql(u8, req.path_no_query, "/admin");
        const is_studio_path = std.mem.eql(u8, req.path_no_query, "/studio") or
            std.mem.eql(u8, req.path_no_query, "/studio/") or
            std.mem.eql(u8, req.path_no_query, "/studio.js") or
            std.mem.eql(u8, req.path_no_query, "/studio.css");
        if (is_admin_path or is_studio_path) {
            if (self.isLoopbackDevGuardActive() and !isAllowedLoopbackHost(req.host)) {
                self.writeResp(stream, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", keep_alive) catch return false;
                return true;
            }
        }
        if (is_admin_path) {
            if (req.origin) |origin| {
                if (!isOriginAllowed(origin, req.host, self.runtime.config.listen, self.bound_port, self.runtime.config.allowed_origins)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin admin request rejected\"}", keep_alive) catch return false;
                    return true;
                }
            }
        }

        if (is_admin_path and
            (std.mem.eql(u8, req.method, "POST") or std.mem.eql(u8, req.method, "PUT") or std.mem.eql(u8, req.method, "DELETE")))
        {
            if (self.checkAdminCsrf(req, body)) |csrf_err_json| {
                self.writeResp(stream, 403, "application/json", csrf_err_json, keep_alive) catch return false;
                return true;
            }
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/raft/compact")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const allowed = if (http_auth) |a| isAdminAuth(a) else self.runtime.config.allow_anonymous_dev;
            if (!allowed) {
                self.writeResp(stream, 403, "application/json", "{\"error\":\"permission_denied\"}", keep_alive) catch return false;
                return true;
            }
            if (self.runtime.raft_engine) |re| {
                var compacted: u32 = 0;
                var last_snap: u64 = 0;
                for (0..re.groupCount()) |gi| {
                    const snap = re.compactGroupLog(@intCast(gi)) catch continue;
                    last_snap = snap;
                    compacted += 1;
                }
                var buf: [160]u8 = undefined;
                const json = std.fmt.bufPrint(
                    &buf,
                    "{{\"ok\":true,\"compacted_groups\":{d},\"snapshot_index\":{d}}}",
                    .{ compacted, last_snap },
                ) catch return false;
                self.writeResp(stream, 200, "application/json", json, keep_alive) catch return false;
            } else {
                self.writeResp(stream, 400, "application/json", "{\"error\":\"raft_not_enabled\"}", keep_alive) catch return false;
            }
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/metrics")) {
            if (self.runtime.config.metrics_require_auth and !self.runtime.config.allow_anonymous_dev) {
                const has_jwt_verifier = self.runtime.config.jwt_hs256_secret.len > 0 or self.runtime.config.jwks_url.len > 0;
                if (!has_jwt_verifier) {
                    self.writeResp(stream, 503, "application/json", "{\"error\":\"permission_denied\",\"message\":\"metrics auth requires configured JWT verifier\"}", keep_alive) catch return false;
                    return true;
                }
                const tok = req.bearer_token orelse {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"monitoring credentials required\"}", keep_alive) catch return false;
                    return true;
                };
                const sec_ver = self.runtime.security_tracker.currentVersion();
                const auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
                defer auth.deinit(self.runtime.allocator);
                if (!security.isMetricsAuthorized(auth)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"permission_denied\",\"message\":\"monitoring or admin role required\"}", keep_alive) catch return false;
                    return true;
                }
            }
            self.runtime.refreshEngineMetrics();
            const want_json = std.mem.find(u8, req.query, "format=json") != null or
                (req.accept != null and std.mem.find(u8, req.accept.?, "application/json") != null);
            if (want_json) {
                const json = self.runtime.renderMetricsJsonAlloc(allocator) catch return false;
                defer allocator.free(json);
                self.writeResp(stream, 200, "application/json", json, keep_alive) catch return false;
            } else {
                const prom = self.runtime.renderMetricsPrometheusAlloc(allocator) catch return false;
                defer allocator.free(prom);
                self.writeResp(stream, 200, "text/plain; version=0.0.4", prom, keep_alive) catch return false;
            }
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/v1/rpc")) {
            if (self.isLoopbackDevGuardActive()) {
                if (!isAllowedLoopbackHost(req.host)) {
                    self.writeResp(stream, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", keep_alive) catch return false;
                    return true;
                }
                if (req.origin) |origin| {
                    if (!isOriginAllowed(origin, req.host, self.runtime.config.listen, self.bound_port, self.runtime.config.allowed_origins)) {
                        self.writeResp(stream, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin rpc request rejected\"}", keep_alive) catch return false;
                        return true;
                    }
                }
                const ct_ok = if (req.content_type) |ct|
                    isAllowedRpcContentType(ct)
                else blk_ct: {
                    // Reject browser requests (Origin present) or any non-ping RPC missing an
                    // explicit binary Content-Type so no-preflight `fetch(..., {mode:'no-cors', body: Blob})`
                    // from arbitrary web pages is always blocked.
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
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    const err_frame = encodeErrorFrame(allocator, 0, .permission_denied, "invalid bearer token", "") catch return false;
                    defer allocator.free(err_frame);
                    self.writeResp(stream, 401, "application/octet-stream", err_frame, keep_alive) catch return false;
                    return true;
                };
            }

            const resp_frame = self.runtime.handleWireFrame(allocator, body, null, http_auth) catch return false;
            defer allocator.free(resp_frame);
            self.writeResp(stream, 200, "application/octet-stream", resp_frame, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and (std.mem.eql(u8, req.path_no_query, "/studio") or std.mem.eql(u8, req.path_no_query, "/studio/"))) {
            self.writeResp(stream, 200, "text/html; charset=utf-8", studio_html, keep_alive) catch return false;
            return true;
        }
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/studio.js")) {
            self.writeResp(stream, 200, "application/javascript; charset=utf-8", studio_js, keep_alive) catch return false;
            return true;
        }
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/studio.css")) {
            self.writeResp(stream, 200, "text/css; charset=utf-8", studio_css, keep_alive) catch return false;
            return true;
        }

        const admin_sec_action: ?AdminSecurityAction = if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/rls"))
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
        else
            null;

        if (admin_sec_action) |act| {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }

            const res = self.runtime.handleAdminSecurity(allocator, http_auth, @backingInt(act), body) catch {
                self.writeResp(stream, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if ((std.mem.eql(u8, req.method, "POST") or std.mem.eql(u8, req.method, "DELETE")) and
            std.mem.eql(u8, req.path_no_query, "/admin/index"))
        {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminIndexHttp(allocator, http_auth, req.method, req.query, body) catch {
                self.writeResp(stream, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if ((std.mem.eql(u8, req.method, "POST") or std.mem.eql(u8, req.method, "DELETE")) and
            std.mem.eql(u8, req.path_no_query, "/admin/schema/rules"))
        {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminSchemaRulesHttp(allocator, http_auth, req.method, req.query, body) catch {
                self.writeResp(stream, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/gc")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminGcHttp(allocator, http_auth, body) catch {
                self.writeResp(stream, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/backup")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminBackupHttp(allocator, http_auth, body) catch {
                self.writeResp(stream, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/restore")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    self.writeResp(stream, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminRestoreHttp(allocator, http_auth, body) catch {
                self.writeResp(stream, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            self.writeResp(stream, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        self.writeResp(stream, 404, "text/plain", "Not Found", keep_alive) catch return false;
        return true;
    }

    fn isLoopbackDevGuardActive(self: *const HttpWsServer) bool {
        return config_mod.isLoopbackListenAddr(self.runtime.config.listen) and
            (self.runtime.config.allow_anonymous_dev or self.runtime.config.dev_mode);
    }

    fn checkAdminCsrf(self: *const HttpWsServer, req: ParsedHttpHead, body: []const u8) ?[]const u8 {
        if (req.origin) |origin| {
            if (!isOriginAllowed(origin, req.host, self.runtime.config.listen, self.bound_port, self.runtime.config.allowed_origins)) {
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

    fn serveWebSocket(self: *HttpWsServer, stream: std.Io.net.Stream, initial_bytes: []const u8) void {
        const allocator = self.runtime.allocator;
        const conn = allocator.create(WsConnection) catch {
            stream.close(self.io);
            return;
        };
        conn.* = .{
            .id = self.runtime.next_conn_id.fetchAdd(1, .monotonic),
            .stream = stream,
            .io = self.io,
        };
        self.runtime.registerWsConn(conn) catch {
            conn.release(allocator);
            return;
        };
        var writer_thread: ?std.Thread = null;
        if (self.runtime.config.allow_anonymous_dev and conn.retain()) {
            writer_thread = std.Thread.spawn(.{}, ServerRuntime.wsWriterWorker, .{ self.runtime, conn }) catch blk: {
                conn.release(allocator);
                break :blk null;
            };
        }
        defer {
            _ = conn.auth_generation.fetchAdd(1, .acq_rel);
            conn.closed.store(true, .release);
            stream.shutdown(self.io, .both) catch {};
            conn.outbound_mutex.lockUncancelable(self.io);
            conn.outbound_cond.broadcast(self.io);
            conn.outbound_mutex.unlock(self.io);
            if (writer_thread) |wt| wt.join();
            self.runtime.unregisterWsConn(conn);
            conn.release(allocator);
        }

        var rx_buf: std.ArrayList(u8) = .empty;
        defer rx_buf.deinit(allocator);
        var rx_head: usize = 0;
        if (initial_bytes.len > 0) {
            rx_buf.appendSlice(allocator, initial_bytes) catch return;
        }

        var frag_buf: std.ArrayList(u8) = .empty;
        defer frag_buf.deinit(allocator);
        var frag_active: bool = false;

        const connect_ns = self.runtime.clock.clock().nowNs();
        var last_activity_ns = connect_ns;
        const idle_timeout_ns: i64 = @as(i64, @intCast(self.runtime.config.ws_idle_timeout_sec)) *| std.time.ns_per_s;
        const auth_deadline_ns: i64 = connect_ns + @as(i64, self.runtime.config.ws_auth_deadline_ms) * std.time.ns_per_ms;

        rx_loop: while (!self.stop_requested.load(.acquire) and !conn.closed.load(.acquire)) {
            const loop_now_ns = self.runtime.clock.clock().nowNs();
            const loop_now_sec = @divFloor(loop_now_ns, std.time.ns_per_s);
            if (!self.runtime.config.allow_anonymous_dev and conn.auth == null and loop_now_ns >= auth_deadline_ns) {
                conn.sendWsCloseBounded(self.runtime.clock.clock(), loop_now_ns + 250 * std.time.ns_per_ms);
                return;
            }
            if (conn.auth != null and conn.isAuthExpired(loop_now_sec)) {
                _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                self.runtime.revokeWsConnSubscriptions(conn);
                if (conn.auth) |old| old.deinit(self.runtime.allocator);
                conn.auth = null;
                conn.setAuthExp(null);
                conn.sendWsCloseBounded(self.runtime.clock.clock(), loop_now_ns + 250 * std.time.ns_per_ms);
                return;
            }

            // Try parsing complete WS frames already in rx_buf[rx_head..] without per-frame memmove
            while (true) {
                const parsed = parseWsFrame(rx_buf.items[rx_head..]) catch |err| switch (err) {
                    error.NeedMoreData => break,
                    error.FrameTooLarge, error.InvalidFrame => {
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        return;
                    },
                };

                // RFC 6455 §5.1: All client-to-server WebSocket frames MUST be masked.
                if (!parsed.masked) {
                    conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                    return;
                }

                const cur_pre_auth = !self.runtime.config.allow_anonymous_dev and conn.auth == null;
                if (cur_pre_auth and parsed.payload.len > max_pre_auth_ws_frame_bytes) {
                    conn.sendWsCloseBounded(self.runtime.clock.clock(), @min(auth_deadline_ns, self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms));
                    return;
                }

                const payload_offset = @intFromPtr(parsed.payload.ptr) - @intFromPtr(rx_buf.items.ptr);
                const mutable_payload = rx_buf.items[payload_offset .. payload_offset + parsed.payload.len];
                if (mutable_payload.len > 0) {
                    unmaskWsPayloadInPlace(mutable_payload, parsed.mask_key);
                }
                const msg_payload: []const u8 = mutable_payload;

                switch (parsed.opcode) {
                    0x8 => { // Close
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        rx_head += parsed.total_len;
                        return;
                    },
                    0x9 => { // Ping — never extends pre-auth deadline or expired JWT
                        const p_now_ns = self.runtime.clock.clock().nowNs();
                        const p_now_sec = @divFloor(p_now_ns, std.time.ns_per_s);
                        if (cur_pre_auth and p_now_ns >= auth_deadline_ns) {
                            conn.sendWsCloseBounded(self.runtime.clock.clock(), p_now_ns + 250 * std.time.ns_per_ms);
                            return;
                        }
                        if (conn.auth != null and conn.isAuthExpired(p_now_sec)) {
                            self.runtime.revokeWsConnSubscriptions(conn);
                            if (conn.auth) |old| old.deinit(self.runtime.allocator);
                            conn.auth = null;
                            conn.setAuthExp(null);
                            conn.sendWsCloseBounded(self.runtime.clock.clock(), p_now_ns + 250 * std.time.ns_per_ms);
                            return;
                        }
                        const write_deadline = if (cur_pre_auth) auth_deadline_ns else p_now_ns + ws_write_timeout_ms * std.time.ns_per_ms;
                        conn.sendWsPongBounded(msg_payload, self.runtime.clock.clock(), write_deadline) catch return;
                    },
                    0xA => {}, // Pong
                    0x0 => {
                        // RFC 6455 §5.4: Continuation frame MUST only follow an un-terminated data frame.
                        if (!frag_active) {
                            conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                            return;
                        }
                        frag_buf.appendSlice(allocator, msg_payload) catch return;
                        const frag_limit = if (cur_pre_auth) max_pre_auth_ws_frame_bytes else max_ws_frame_bytes;
                        if (frag_buf.items.len > frag_limit) {
                            conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                            return;
                        }
                        if (parsed.fin) {
                            frag_active = false;
                            if (conn.auth != null) {
                                const now_sec = @divFloor(self.runtime.clock.clock().nowNs(), std.time.ns_per_s);
                                if (conn.isAuthExpired(now_sec)) {
                                    self.runtime.revokeWsConnSubscriptions(conn);
                                    if (conn.auth) |old| old.deinit(self.runtime.allocator);
                                    conn.auth = null;
                                    conn.setAuthExp(null);
                                }
                            }
                            const resp = self.runtime.handleWireFrame(allocator, frag_buf.items, conn, null) catch return;
                            defer allocator.free(resp);
                            if (frag_buf.capacity > ws_rx_retain_cap) {
                                frag_buf.shrinkAndFree(allocator, 0);
                            } else {
                                frag_buf.clearRetainingCapacity();
                            }
                            const post_pre_auth = !self.runtime.config.allow_anonymous_dev and conn.auth == null;
                            const write_deadline = if (post_pre_auth) auth_deadline_ns else self.runtime.clock.clock().nowNs() + ws_write_timeout_ms * std.time.ns_per_ms;
                            conn.sendWsBinaryBounded(resp, self.runtime.clock.clock(), write_deadline) catch return;
                            if (writer_thread == null and (conn.auth != null or self.runtime.config.allow_anonymous_dev) and conn.retain()) {
                                writer_thread = std.Thread.spawn(.{}, ServerRuntime.wsWriterWorker, .{ self.runtime, conn }) catch blk: {
                                    conn.release(allocator);
                                    break :blk null;
                                };
                            }
                        }
                    },
                    0x1, 0x2 => {
                        // RFC 6455 §5.4: Reject interleaved data frame while fragmentation is active.
                        if (frag_active) {
                            conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                            return;
                        }
                        if (parsed.fin) {
                            // Re-verify JWT expiration on long-lived WebSocket sessions before non-auth frames
                            if (conn.auth != null) {
                                const now_sec = @divFloor(self.runtime.clock.clock().nowNs(), std.time.ns_per_s);
                                if (conn.isAuthExpired(now_sec)) {
                                    self.runtime.revokeWsConnSubscriptions(conn);
                                    if (conn.auth) |old| old.deinit(self.runtime.allocator);
                                    conn.auth = null;
                                    conn.setAuthExp(null);
                                }
                            }
                            const resp = self.runtime.handleWireFrame(allocator, msg_payload, conn, null) catch return;
                            defer allocator.free(resp);
                            const post_pre_auth = !self.runtime.config.allow_anonymous_dev and conn.auth == null;
                            const write_deadline = if (post_pre_auth) auth_deadline_ns else self.runtime.clock.clock().nowNs() + ws_write_timeout_ms * std.time.ns_per_ms;
                            conn.sendWsBinaryBounded(resp, self.runtime.clock.clock(), write_deadline) catch return;
                            if (writer_thread == null and (conn.auth != null or self.runtime.config.allow_anonymous_dev) and conn.retain()) {
                                writer_thread = std.Thread.spawn(.{}, ServerRuntime.wsWriterWorker, .{ self.runtime, conn }) catch blk: {
                                    conn.release(allocator);
                                    break :blk null;
                                };
                            }
                        } else {
                            frag_active = true;
                            frag_buf.clearRetainingCapacity();
                            frag_buf.appendSlice(allocator, msg_payload) catch return;
                            const frag_limit = if (cur_pre_auth) max_pre_auth_ws_frame_bytes else max_ws_frame_bytes;
                            if (frag_buf.items.len > frag_limit) {
                                conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                                return;
                            }
                        }
                    },
                    else => {
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        return;
                    },
                }

                rx_head += parsed.total_len;
            }

            // Reset or compact rx_buf once per read batch (zero memmove when fully drained)
            if (rx_head >= rx_buf.items.len) {
                rx_head = 0;
                if (rx_buf.capacity > ws_rx_retain_cap) {
                    rx_buf.shrinkAndFree(allocator, 0);
                } else {
                    rx_buf.clearRetainingCapacity();
                }
            } else if (rx_head > 0 and (rx_head >= ws_rx_compact_min_head or rx_head * 2 >= rx_buf.items.len)) {
                const rem = rx_buf.items.len - rx_head;
                std.mem.copyForwards(u8, rx_buf.items[0..rem], rx_buf.items[rx_head..]);
                rx_buf.items.len = rem;
                rx_head = 0;
            }

            const unread_len = rx_buf.items.len - rx_head;
            const pre_auth = !self.runtime.config.allow_anonymous_dev and conn.auth == null;
            const pre_auth_max_buf: usize = max_pre_auth_ws_frame_bytes + 16;
            if (pre_auth and unread_len > pre_auth_max_buf) {
                conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                return;
            }

            const read_reserve: usize = if (pre_auth)
                @min(ws_rx_read_chunk, (pre_auth_max_buf - unread_len) + 1)
            else
                ws_rx_read_chunk;

            if (rx_head > 0 and (rx_buf.capacity - rx_buf.items.len) < read_reserve) {
                const rem = rx_buf.items.len - rx_head;
                std.mem.copyForwards(u8, rx_buf.items[0..rem], rx_buf.items[rx_head..]);
                rx_buf.items.len = rem;
                rx_head = 0;
            }
            rx_buf.ensureUnusedCapacity(allocator, read_reserve) catch return;
            const spare = rx_buf.unusedCapacitySlice();
            const max_read: usize = if (pre_auth)
                @min(spare.len, (pre_auth_max_buf - unread_len) + 1)
            else
                @min(spare.len, ws_rx_max_read_chunk);
            const dst = spare[0..max_read];

            // Fast path: attempt non-blocking recvfrom(MSG_DONTWAIT) directly into rx_buf spare
            // capacity before falling back to poll() on EAGAIN (eliminates 1 syscall per RPC).
            var got_bytes: usize = 0;
            var need_poll = false;
            while (true) {
                const rc = std.posix.system.recvfrom(
                    stream.socket.handle,
                    @ptrCast(dst.ptr),
                    dst.len,
                    std.posix.MSG.DONTWAIT,
                    null,
                    null,
                );
                switch (std.posix.errno(rc)) {
                    .SUCCESS => {
                        got_bytes = @intCast(rc);
                        if (got_bytes == 0) return;
                        break;
                    },
                    .AGAIN => {
                        need_poll = true;
                        break;
                    },
                    .INTR => continue,
                    else => return,
                }
            }

            if (need_poll) {
                var fds = [_]std.posix.pollfd{.{
                    .fd = stream.socket.handle,
                    .events = std.posix.POLL.IN,
                    .revents = 0,
                }};
                const ready = std.posix.poll(&fds, 50) catch return;
                if (ready == 0) {
                    const idle_now_ns = self.runtime.clock.clock().nowNs();
                    const idle_now_sec = @divFloor(idle_now_ns, std.time.ns_per_s);
                    if (!self.runtime.config.allow_anonymous_dev and conn.auth == null and idle_now_ns >= auth_deadline_ns) {
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), idle_now_ns + 250 * std.time.ns_per_ms);
                        return;
                    }
                    if (conn.auth != null and conn.isAuthExpired(idle_now_sec)) {
                        self.runtime.revokeWsConnSubscriptions(conn);
                        if (conn.auth) |old| old.deinit(self.runtime.allocator);
                        conn.auth = null;
                        conn.setAuthExp(null);
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), idle_now_ns + 250 * std.time.ns_per_ms);
                        return;
                    }
                    if (idle_timeout_ns > 0 and (idle_now_ns - last_activity_ns) >= idle_timeout_ns) {
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), idle_now_ns + 250 * std.time.ns_per_ms);
                        return;
                    }
                    continue :rx_loop;
                }

                while (true) {
                    const rc = std.posix.system.recvfrom(
                        stream.socket.handle,
                        @ptrCast(dst.ptr),
                        dst.len,
                        std.posix.MSG.DONTWAIT,
                        null,
                        null,
                    );
                    switch (std.posix.errno(rc)) {
                        .SUCCESS => {
                            got_bytes = @intCast(rc);
                            if (got_bytes == 0) return;
                            break;
                        },
                        .AGAIN => {
                            if ((fds[0].revents & (std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL)) != 0) {
                                return;
                            }
                            continue :rx_loop;
                        },
                        .INTR => continue,
                        else => return,
                    }
                }
            }

            rx_buf.items.len += got_bytes;
            last_activity_ns = self.runtime.clock.clock().nowNs();
            if (!self.runtime.config.allow_anonymous_dev and conn.auth == null and (rx_buf.items.len - rx_head) > max_pre_auth_ws_frame_bytes + 16) {
                conn.sendWsCloseBounded(self.runtime.clock.clock(), last_activity_ns + 250 * std.time.ns_per_ms);
                return;
            }
        }
    }
};

// --- Helpers: Socket / HTTP / WebSocket Framing ---

fn isEphemeralJwtClaim(key: []const u8) bool {
    return std.mem.eql(u8, key, "exp") or
        std.mem.eql(u8, key, "iat") or
        std.mem.eql(u8, key, "nbf") or
        std.mem.eql(u8, key, "jti") or
        std.mem.eql(u8, key, "auth_time");
}

const DerivedQuotaTenant = struct {
    slice: []const u8,
    owned: bool,
    owned_buf: []u8 = &.{},
};

fn deriveWsQuotaTenantBuf(stack_buf: []u8, allocator: Allocator, auth: ?AuthContext) Allocator.Error!DerivedQuotaTenant {
    if (auth) |ctx| {
        if (ctx.authenticated) {
            if (ctx.claims == .object) {
                const tenant_claim_keys = [_][]const u8{ "tenant", "tenant_id", "org_id", "org" };
                for (tenant_claim_keys) |k| {
                    const v = ctx.claims.getField(k);
                    if (v == .string and v.string.len > 0) {
                        if (std.fmt.bufPrint(stack_buf, "t:{d}:{s}:u:{s}", .{ v.string.len, v.string, ctx.uid })) |s| {
                            return .{ .slice = s, .owned = false };
                        } else |_| {
                            const alloc = try std.fmt.allocPrint(allocator, "t:{d}:{s}:u:{s}", .{ v.string.len, v.string, ctx.uid });
                            return .{ .slice = alloc, .owned = true, .owned_buf = alloc };
                        }
                    }
                }
            }
            if (std.fmt.bufPrint(stack_buf, "u:{s}", .{ctx.uid})) |s| {
                return .{ .slice = s, .owned = false };
            } else |_| {
                const alloc = try std.fmt.allocPrint(allocator, "u:{s}", .{ctx.uid});
                return .{ .slice = alloc, .owned = true, .owned_buf = alloc };
            }
        }
    }
    return .{ .slice = "anon", .owned = false };
}

fn writeWsBinaryFramesBoundedGuarded(
    conn: *const WsConnection,
    payloads: []const []const u8,
    expected_auth_gen: u64,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed, AuthGenerationChanged }!void {
    @setRuntimeSafety(true);
    std.debug.assert(payloads.len <= ws_writer_max_batch_frames);
    var hdrs: [ws_writer_max_batch_frames][10]u8 = undefined;
    var iovs: [ws_writer_max_batch_frames * 2]std.posix.iovec_const = undefined;
    var is_frame_start: [ws_writer_max_batch_frames * 2]bool = @splat(false);
    var count: usize = 0;

    for (payloads, 0..) |payload, i| {
        var hlen: usize = 2;
        hdrs[i][0] = 0x80 | @as(u8, 0x2);
        if (payload.len < 126) {
            hdrs[i][1] = @intCast(payload.len);
        } else if (payload.len <= std.math.maxInt(u16)) {
            hdrs[i][1] = 126;
            std.mem.writeInt(u16, hdrs[i][2..4], @intCast(payload.len), .big);
            hlen = 4;
        } else {
            hdrs[i][1] = 127;
            std.mem.writeInt(u64, hdrs[i][2..10], payload.len, .big);
            hlen = 10;
        }
        is_frame_start[count] = true;
        iovs[count] = .{ .base = &hdrs[i], .len = hlen };
        count += 1;
        if (payload.len > 0) {
            iovs[count] = .{ .base = payload.ptr, .len = payload.len };
            count += 1;
        }
    }
    if (count == 0) return;

    const fd = conn.stream.socket.handle;
    var idx: usize = 0;
    var in_partial_iov = false;
    var need_poll = false;
    while (idx < count) {
        const now_ns = clock.nowNs();
        const now_sec: i64 = @divFloor(now_ns, std.time.ns_per_s);
        if (conn.closed.load(.acquire) or conn.isAuthExpired(now_sec)) {
            return error.ConnectionClosed;
        }
        if (conn.auth_generation.load(.acquire) != expected_auth_gen) {
            const at_frame_boundary = !in_partial_iov and is_frame_start[idx];
            return if (at_frame_boundary) error.AuthGenerationChanged else error.ConnectionClosed;
        }
        if (now_ns >= deadline_ns) return error.WriteTimeout;
        if (need_poll) {
            const rem_ns = deadline_ns - now_ns;
            const rem_ms: i32 = @intCast(@min(@max(@divFloor(rem_ns, std.time.ns_per_ms), 1), 100));
            var fds = [_]std.posix.pollfd{.{
                .fd = fd,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};
            const ready = std.posix.poll(&fds, rem_ms) catch return error.ConnectionClosed;
            if (ready == 0) continue;
            if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0 and
                (fds[0].revents & std.posix.POLL.OUT) == 0)
            {
                return error.ConnectionClosed;
            }
            need_poll = false;
            const post_ns = clock.nowNs();
            const post_sec: i64 = @divFloor(post_ns, std.time.ns_per_s);
            if (conn.closed.load(.acquire) or conn.isAuthExpired(post_sec)) {
                return error.ConnectionClosed;
            }
            if (conn.auth_generation.load(.acquire) != expected_auth_gen) {
                const at_frame_boundary = !in_partial_iov and is_frame_start[idx];
                return if (at_frame_boundary) error.AuthGenerationChanged else error.ConnectionClosed;
            }
        }

        const msg: std.posix.msghdr_const = .{
            .name = null,
            .namelen = 0,
            .iov = @ptrCast(&iovs[idx]),
            .iovlen = @intCast(count - idx),
            .control = null,
            .controllen = 0,
            .flags = 0,
        };
        const flags = std.posix.MSG.NOSIGNAL | std.posix.MSG.DONTWAIT;
        const rc = std.posix.system.sendmsg(fd, &msg, flags);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                var n: usize = @intCast(rc);
                if (n == 0) return error.ConnectionClosed;
                while (idx < count and n > 0) {
                    if (n >= iovs[idx].len) {
                        n -= iovs[idx].len;
                        idx += 1;
                        in_partial_iov = false;
                    } else {
                        iovs[idx].base += n;
                        iovs[idx].len -= n;
                        in_partial_iov = true;
                        n = 0;
                    }
                }
                if (idx < count) {
                    need_poll = true;
                }
            },
            .AGAIN => {
                need_poll = true;
            },
            .INTR => continue,
            else => return error.ConnectionClosed,
        }
    }
}

/// Derives a principal-isolated realtime backpressure quota tenant key from `auth`.
/// Authenticated principals each receive an independent bucket (scoped by optional
/// tenant/org claim + `uid`) so one user cannot exhaust another user's subscription
/// or pending-bytes quota; anonymous `--dev` sessions share `"anon"`.
pub fn deriveWsQuotaTenantAlloc(allocator: Allocator, auth: ?AuthContext) Allocator.Error![]u8 {
    if (auth) |ctx| {
        if (ctx.authenticated) {
            if (ctx.claims == .object) {
                const tenant_claim_keys = [_][]const u8{ "tenant", "tenant_id", "org_id", "org" };
                for (tenant_claim_keys) |k| {
                    const v = ctx.claims.getField(k);
                    if (v == .string and v.string.len > 0) {
                        return std.fmt.allocPrint(allocator, "t:{d}:{s}:u:{s}", .{ v.string.len, v.string, ctx.uid });
                    }
                }
            }
            return std.fmt.allocPrint(allocator, "u:{s}", .{ctx.uid});
        }
    }
    return allocator.dupe(u8, "anon");
}

pub fn sameAuthIdentity(a: AuthContext, b: AuthContext) bool {
    if (a.authenticated != b.authenticated) return false;
    if (!std.mem.eql(u8, a.uid, b.uid)) return false;
    if (a.claims != .object or b.claims != .object) {
        return a.claims.eql(b.claims);
    }
    const fa = a.claims.object;
    const fb = b.claims.object;
    var ia: usize = 0;
    var ib: usize = 0;
    while (true) {
        while (ia < fa.len and isEphemeralJwtClaim(fa[ia].key)) ia += 1;
        while (ib < fb.len and isEphemeralJwtClaim(fb[ib].key)) ib += 1;
        if (ia == fa.len and ib == fb.len) return true;
        if (ia == fa.len or ib == fb.len) return false;
        if (!std.mem.eql(u8, fa[ia].key, fb[ib].key)) return false;
        if (!fa[ia].value.eql(fb[ib].value)) return false;
        ia += 1;
        ib += 1;
    }
}

const parseListenAddress = net_util.parseListenAddress;
const writeStreamAll = net_util.writeStreamAll;
const enableTcpNoDelay = net_util.enableTcpNoDelay;

const writeHttpResponse = http_codec.writeHttpResponse;
const writeHttpResponseWithKeepAlive = http_codec.writeHttpResponseWithKeepAlive;
const ParsedHttpHead = http_codec.ParsedHttpHead;
const hasInvalidLineEndingInHeader = http_codec.hasInvalidLineEndingInHeader;
const isAllowedLoopbackHost = http_codec.isAllowedLoopbackHost;
const isAllowedRpcContentType = http_codec.isAllowedRpcContentType;
const isOriginAllowed = http_codec.isOriginAllowed;
const parseHttpHead = http_codec.parseHttpHead;
pub const computeWsAccept = http_codec.computeWsAccept;
pub const parseWsFrame = http_codec.parseWsFrame;
const writeIovecsBounded = http_codec.writeIovecsBounded;
const writeWsFrameBounded = http_codec.writeWsFrameBounded;
const consumePrefix = http_codec.consumePrefix;
const extractQueryParamAlloc = http_codec.extractQueryParamAlloc;

// --- Wire Payload Encoders / Decoders (re-exported from core/codec/wire_payloads.zig) ---

pub const decodeOptionalSubscribeQuerySpec = wire_payloads.decodeOptionalSubscribeQuerySpec;
const checkDecodeCount = wire_payloads.checkDecodeCount;
const decodeQueryPayload = wire_payloads.decodeQueryPayload;
const encodeQueryRespPayload = wire_payloads.encodeQueryRespPayload;
pub const encodeWireRecordEnvelope = wire_payloads.encodeWireRecordEnvelope;
pub const encodeWireChangeEvent = wire_payloads.encodeWireChangeEvent;
const DecodedTxReq = wire_payloads.DecodedTxReq;
const decodeTxReq = wire_payloads.decodeTxReq;
const formatSuggestedIndexJson = wire_payloads.formatSuggestedIndexJson;

pub fn encodeResyncFrame(
    allocator: Allocator,
    request_id: u32,
    sub_id: u64,
    code: ErrorCode,
    reason: wire.SubscribeResyncReason,
    message: []const u8,
) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try wire.writeU64Le(&out, allocator, sub_id);
    try wire.writeU16Le(&out, allocator, @backingInt(code));
    try out.append(allocator, @backingInt(reason));
    try wire.writeBytes(&out, allocator, message);
    return wire.encodeFrame(allocator, .subscribe_resync, 0, request_id, out.items);
}

fn encodeDeltaFrameFromBody(
    allocator: Allocator,
    request_id: u32,
    sub_id: u64,
    epoch: u64,
    sec_ver: u64,
    event_count: u32,
    encoded_events_body: []const u8,
) Allocator.Error![]u8 {
    const payload_len: usize = 8 + 8 + 8 + 4 + encoded_events_body.len;
    const out = try allocator.alloc(u8, wire.header_size + payload_len);
    const hdr = (wire.FrameHeader{
        .msg_type = .subscribe_delta,
        .flags = 0,
        .request_id = request_id,
        .payload_len = @intCast(payload_len),
    }).encode();
    @memcpy(out[0..wire.header_size], &hdr);
    var pos: usize = wire.header_size;
    std.mem.writeInt(u64, out[pos..][0..8], sub_id, .little);
    pos += 8;
    std.mem.writeInt(u64, out[pos..][0..8], epoch, .little);
    pos += 8;
    std.mem.writeInt(u64, out[pos..][0..8], sec_ver, .little);
    pos += 8;
    std.mem.writeInt(u32, out[pos..][0..4], event_count, .little);
    pos += 4;
    if (encoded_events_body.len > 0) {
        @memcpy(out[pos..][0..encoded_events_body.len], encoded_events_body);
    }
    return out;
}

pub fn encodeErrorFrame(
    allocator: Allocator,
    request_id: u32,
    code: ErrorCode,
    message: []const u8,
    detail: []const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    try wire.encodeErrorResp(&buf, allocator, .{
        .code = code,
        .message = message,
        .detail = detail,
    });
    return wire.encodeFrame(allocator, .error_resp, 0, request_id, buf.items);
}

fn splitHttpHostPort(host_port: []const u8) !struct { host: []const u8, port: u16 } {
    if (host_port.len == 0) return error.InvalidEndpoint;
    if (host_port[0] == '[') {
        const close = std.mem.findScalar(u8, host_port, ']') orelse return error.InvalidEndpoint;
        const host = host_port[1..close];
        if (host.len == 0) return error.InvalidEndpoint;
        if (close + 1 == host_port.len) return .{ .host = host, .port = 80 };
        if (host_port[close + 1] != ':') return error.InvalidEndpoint;
        const port = std.fmt.parseInt(u16, host_port[close + 2 ..], 10) catch return error.InvalidEndpoint;
        return .{ .host = host, .port = port };
    }
    if (std.mem.findScalarLast(u8, host_port, ':')) |colon| {
        const host = host_port[0..colon];
        if (host.len == 0) return error.InvalidEndpoint;
        const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch return error.InvalidEndpoint;
        return .{ .host = host, .port = port };
    }
    return .{ .host = host_port, .port = 80 };
}

fn resolveJwksConnectAddress(io: std.Io, host_port: []const u8) !std.Io.net.IpAddress {
    const parsed = try splitHttpHostPort(host_port);
    if (std.ascii.eqlIgnoreCase(parsed.host, "localhost")) {
        return .{ .ip4 = std.Io.net.Ip4Address.loopback(parsed.port) };
    }

    var lit_buf: [160]u8 = undefined;
    const with_port = if (std.mem.findScalar(u8, parsed.host, ':') != null)
        try std.fmt.bufPrint(&lit_buf, "[{s}]:{d}", .{ parsed.host, parsed.port })
    else
        try std.fmt.bufPrint(&lit_buf, "{s}:{d}", .{ parsed.host, parsed.port });

    if (std.Io.net.IpAddress.parseLiteral(with_port)) |ip| {
        return ip;
    } else |_| {}

    if (std.Io.net.IpAddress.resolve(io, parsed.host, parsed.port)) |ip| {
        return ip;
    } else |_| {}

    const hn = try std.Io.net.HostName.init(parsed.host);
    var res_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var res_queue: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&res_buf);
    try hn.lookup(io, &res_queue, .{ .port = parsed.port });

    var fallback: ?std.Io.net.IpAddress = null;
    while (res_queue.getOneUncancelable(io)) |item| {
        switch (item) {
            .address => |ip| {
                if (ip == .ip4) return ip;
                if (fallback == null) fallback = ip;
            },
            .canonical_name => {},
        }
    } else |_| {}

    return fallback orelse error.UnknownHostName;
}

test "http_ws admin_index_req auth/admin check, fcount=0xFFFFFFFF DoS protection, and file:// JWKS" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/hw_sec", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);
    const tmp_abs = try tmp.dir.realPathFileAlloc(testing.io, ".", testing.allocator);
    defer testing.allocator.free(tmp_abs);
    const jwks_path = try std.fmt.allocPrint(testing.allocator, "{s}/jwks.json", .{tmp_abs});
    defer testing.allocator.free(jwks_path);

    const ed_kp = std.crypto.sign.Ed25519.KeyPair.generate(testing.io);
    const x_b64 = try security.encodeBase64UrlAlloc(testing.allocator, &ed_kp.public_key.bytes);
    defer testing.allocator.free(x_b64);
    const jwks_json = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"k1\",\"alg\":\"EdDSA\",\"x\":\"{s}\"}}]}}",
        .{x_b64},
    );
    defer testing.allocator.free(jwks_json);

    {
        const jf = try tmp.dir.createFile(testing.io, "jwks.json", .{});
        defer jf.close(testing.io);
        try jf.writeStreamingAll(testing.io, jwks_json);
    }

    const jwks_url = try std.fmt.allocPrint(testing.allocator, "file://{s}", .{jwks_path});
    defer testing.allocator.free(jwks_url);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwks-url",
        jwks_url,
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();
    try testing.expectEqual(@as(usize, 1), rt.jwks_fetcher.keyCount());

    // Craft a 40-byte admin_index_req payload with fcount = 0xFFFFFFFF
    var bad_payload: [24]u8 = @splat(0);
    bad_payload[0] = 0; // action = add
    // id=1, name="", pat="", kind=0, state=1, max_arr=64, fcount=0xFFFFFFFF
    bad_payload[1] = 1;
    bad_payload[14] = 1; // state=ready
    @memset(bad_payload[19..23], 0xFF); // fcount = 0xFFFFFFFF (truncated & huge)
    const bad_frame = try wire.encodeFrame(testing.allocator, .admin_index_req, 0, 10, &bad_payload);
    defer testing.allocator.free(bad_frame);

    // 1. Unauthenticated request -> permission_denied
    {
        const resp = try rt.handleWireFrame(testing.allocator, bad_frame, null, null);
        defer testing.allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.error_resp, hdr.msg_type);
        var pos: usize = wire.header_size;
        const err = try wire.decodeErrorResp(resp, &pos, testing.allocator);
        defer err.deinit(testing.allocator);
        try testing.expectEqual(ErrorCode.permission_denied, err.code);
    }

    // 2. Non-admin AuthContext -> permission_denied
    {
        const member_claims = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "role", .value = .{ .string = "member" } },
        });
        defer member_claims.deinit(testing.allocator);
        const member_auth = AuthContext{ .uid = "bob", .claims = member_claims, .security_version = 1, .authenticated = true };
        const resp = try rt.handleWireFrame(testing.allocator, bad_frame, null, member_auth);
        defer testing.allocator.free(resp);
        var pos: usize = wire.header_size;
        const err = try wire.decodeErrorResp(resp, &pos, testing.allocator);
        defer err.deinit(testing.allocator);
        try testing.expectEqual(ErrorCode.permission_denied, err.code);
    }

    // 3. Admin JWT loaded via file:// jwks_url + fcount=0xFFFFFFFF -> ErrorResp(.invalid_argument) instantaneously
    const now_sec: i64 = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s);
    const admin_claims_json = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"sub\":\"alice\",\"role\":\"admin\",\"exp\":{d}}}",
        .{now_sec + 3600},
    );
    defer testing.allocator.free(admin_claims_json);
    const admin_jwt = try security.signCompactJwt(
        testing.allocator,
        \\{"alg":"EdDSA","kid":"k1"}
    ,
        admin_claims_json,
        .{ .EdDSA = ed_kp },
    );
    defer testing.allocator.free(admin_jwt);
    const admin_auth = try rt.validateJwt(admin_jwt, 1);
    defer admin_auth.deinit(testing.allocator);

    {
        const resp = try rt.handleWireFrame(testing.allocator, bad_frame, null, admin_auth);
        defer testing.allocator.free(resp);
        var pos: usize = wire.header_size;
        const err = try wire.decodeErrorResp(resp, &pos, testing.allocator);
        defer err.deinit(testing.allocator);
        try testing.expectEqual(ErrorCode.invalid_argument, err.code);
    }

    // 4. Truncated/oversized counts in decodeQueryPayload & decodeTxReq fail before allocating
    var bad_qry = [_]u8{ 1, 0, 0, 0, '/', 0, 0xFF, 0xFF, 0xFF, 0xFF };
    try testing.expectError(error.InvalidEncoding, decodeQueryPayload(testing.allocator, &bad_qry));

    var bad_tx: [24]u8 = @splat(0);
    @memset(bad_tx[20..24], 0xFF); // rs_count = 0xFFFFFFFF
    try testing.expectError(error.InvalidEncoding, decodeTxReq(testing.allocator, &bad_tx));

    // 5. resolveJwksConnectAddress handles IP literals, default port 80, IPv6 brackets, and localhost
    const a1 = try resolveJwksConnectAddress(testing.io, "127.0.0.1:8080");
    try testing.expectEqual(@as(u16, 8080), a1.getPort());
    const a2 = try resolveJwksConnectAddress(testing.io, "127.0.0.1");
    try testing.expectEqual(@as(u16, 80), a2.getPort());
    const a3 = try resolveJwksConnectAddress(testing.io, "localhost:9090");
    try testing.expectEqual(@as(u16, 9090), a3.getPort());
    const a4 = try resolveJwksConnectAddress(testing.io, "[::1]:8443");
    try testing.expectEqual(@as(u16, 8443), a4.getPort());
}

test "unmaskWsPayloadInPlace 64-bit XOR and finishWireFrameInPlace parity" {
    const testing = std.testing;

    // 1. Differential test for unmaskWsPayloadInPlace across lengths 0..64
    const mask = [4]u8{ 0x37, 0xFA, 0x21, 0x9C };
    var raw: [64]u8 = undefined;
    var expected: [64]u8 = undefined;
    for (0..raw.len) |i| {
        raw[i] = @truncate(i * 31 +% 7);
    }
    for (0..raw.len + 1) |len| {
        var buf: [64]u8 = undefined;
        @memcpy(buf[0..len], raw[0..len]);
        for (0..len) |i| {
            expected[i] = raw[i] ^ mask[i & 3];
        }
        unmaskWsPayloadInPlace(buf[0..len], mask);
        try testing.expectEqualSlices(u8, expected[0..len], buf[0..len]);
    }

    // 2. Exact byte-for-byte parity of finishWireFrameInPlace vs wire.encodeFrame
    const payload = "hello-zero-copy-wire-frame-payload";
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(testing.allocator);
    try out.resize(testing.allocator, wire.header_size);
    try out.appendSlice(testing.allocator, payload);
    const fast_frame = try finishWireFrameInPlace(&out, testing.allocator, .query_resp, 0, 12345);
    defer testing.allocator.free(fast_frame);

    const ref_frame = try wire.encodeFrame(testing.allocator, .query_resp, 0, 12345, payload);
    defer testing.allocator.free(ref_frame);
    try testing.expectEqualSlices(u8, ref_frame, fast_frame);
}

test "Pipelined 2-Phase executeMutateSingleNode serializes concurrent writers with linearizable concurrent readers and durable persistence" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w16_pipe_srv", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();

    const num_writers = 6;
    const writes_per_writer = 20;
    const total_writes = num_writers * writes_per_writer;

    {
        const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        defer rt.destroy();

        var stop_readers = std.atomic.Value(bool).init(false);
        var failed = std.atomic.Value(bool).init(false);
        var read_count = std.atomic.Value(usize).init(0);

        const ReaderCtx = struct {
            rt: *ServerRuntime,
            stop: *std.atomic.Value(bool),
            failed: *std.atomic.Value(bool),
            reads: *std.atomic.Value(usize),

            fn run(c: @This()) void {
                const p = Path.parse("/notes/shared") catch {
                    c.failed.store(true, .release);
                    return;
                };
                var last_rev: u64 = 0;
                while (!c.stop.load(.acquire)) {
                    c.rt.lockEngineShared();
                    const snap = c.rt.lsm.latestSeq();
                    const got = c.rt.partition_engine.getWithMetadata(testing.allocator, p, null, snap) catch {
                        c.rt.unlockEngineShared();
                        c.failed.store(true, .release);
                        return;
                    };
                    c.rt.unlockEngineShared();
                    defer got.deinit(testing.allocator);

                    // Observed revisions on `/notes/shared` must be strictly monotonic (never regress)
                    if (got.found) {
                        if (got.revision < last_rev) {
                            c.failed.store(true, .release);
                            return;
                        }
                        last_rev = got.revision;
                    }
                    _ = c.reads.fetchAdd(1, .monotonic);
                }
            }
        };

        const WriterCtx = struct {
            rt: *ServerRuntime,
            tid: usize,
            failed: *std.atomic.Value(bool),

            fn run(c: @This()) void {
                for (0..writes_per_writer) |i| {
                    var cid_buf: [24]u8 = undefined;
                    const cid = std.fmt.bufPrint(&cid_buf, "w{d}", .{c.tid}) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    var pbuf: [32]u8 = undefined;
                    const pstr = std.fmt.bufPrint(&pbuf, "/notes/w{d}_{d}", .{ c.tid, i }) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    const path = Path.parse(pstr) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    const payload = model.buildCanonicalObject(testing.allocator, &.{
                        .{ .key = "tid", .value = .{ .int64 = @intCast(c.tid) } },
                        .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
                    }) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    defer payload.deinit(testing.allocator);

                    var mid_buf: [24]u8 = undefined;
                    const mid = std.fmt.bufPrint(&mid_buf, "m{d}_{d}", .{ c.tid, i + 1 }) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    const outcome = c.rt.executeMutateSingleNode(.{
                        .client_id = cid,
                        .mutation_id = mid,
                        .op = .set,
                        .path = path,
                        .payload = payload,
                    }, null, c.rt.clock.clock().nowNs()) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    defer outcome.deinit(c.rt.allocator);
                    if (outcome != .ok) {
                        c.failed.store(true, .release);
                        return;
                    }

                    // Also serialize updates onto a shared key `/notes/shared`
                    const shared_path = Path.parse("/notes/shared") catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    var smid_buf: [24]u8 = undefined;
                    const smid = std.fmt.bufPrint(&smid_buf, "sm{d}_{d}", .{ c.tid, i + 1 }) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    const shared_out = c.rt.executeMutateSingleNode(.{
                        .client_id = cid,
                        .mutation_id = smid,
                        .op = .set,
                        .path = shared_path,
                        .payload = payload,
                    }, null, c.rt.clock.clock().nowNs()) catch {
                        c.failed.store(true, .release);
                        return;
                    };
                    defer shared_out.deinit(c.rt.allocator);
                    if (shared_out != .ok) {
                        c.failed.store(true, .release);
                        return;
                    }
                }
            }
        };

        var readers: [2]std.Thread = undefined;
        for (&readers) |*r| {
            r.* = try std.Thread.spawn(.{}, ReaderCtx.run, .{ReaderCtx{
                .rt = rt,
                .stop = &stop_readers,
                .failed = &failed,
                .reads = &read_count,
            }});
        }

        var writers: [num_writers]std.Thread = undefined;
        for (&writers, 0..) |*w, tid| {
            w.* = try std.Thread.spawn(.{}, WriterCtx.run, .{WriterCtx{
                .rt = rt,
                .tid = tid,
                .failed = &failed,
            }});
        }
        for (&writers) |*w| w.join();
        stop_readers.store(true, .release);
        for (&readers) |*r| r.join();

        try testing.expect(!failed.load(.acquire));
        try testing.expect(read_count.load(.acquire) > 0);
        try testing.expectEqual(rt.lsm.latestAppliedSeq(), rt.lsm.latestDurableSeq());
        try testing.expect(rt.lsm.stats().group_commit_batches >= total_writes * 2);
    }

    // Reopen ServerRuntime from disk and verify 100% of acknowledged writes persisted!
    {
        const rt2 = try ServerRuntime.create(testing.allocator, testing.io, cfg);
        defer rt2.destroy();

        for (0..num_writers) |tid| {
            for (0..writes_per_writer) |i| {
                var pbuf: [32]u8 = undefined;
                const pstr = try std.fmt.bufPrint(&pbuf, "/notes/w{d}_{d}", .{ tid, i });
                const got = try rt2.partition_engine.getWithMetadata(testing.allocator, try Path.parse(pstr), null, null);
                defer got.deinit(testing.allocator);
                try testing.expect(got.found);
            }
        }
        const shared = try rt2.partition_engine.getWithMetadata(testing.allocator, try Path.parse("/notes/shared"), null, null);
        defer shared.deinit(testing.allocator);
        try testing.expect(shared.found);
    }
}

test "lockEngineExclusiveDrained prevents GC sweep from deleting a freshly re-created tombstoned key during Phase 2" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w17_k1_gc", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();
    cfg.gc_interval_sec = 0;

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    // Aggressive GC retention so any tombstone behind latest revision is immediately eligible for sweep
    rt.gc_manager.config.retain_revisions = 0;
    rt.gc_manager.config.retention_ns = 0;

    const target_path = try Path.parse("/notes/k1_reborn");
    const pad_path = try Path.parse("/notes/k1_pad");

    // Part A: Deterministic proof of the exact Phase 1 -> Phase 2 race window!
    {
        const v1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "ver", .value = .{ .int64 = 1 } },
        });
        defer v1.deinit(testing.allocator);
        const r1 = try rt.executeMutateSingleNode(.{
            .client_id = "k1",
            .mutation_id = "m1",
            .op = .set,
            .path = target_path,
            .payload = v1,
        }, null, rt.clock.clock().nowNs());
        defer r1.deinit(rt.allocator);
        try testing.expect(r1 == .ok);

        const r2 = try rt.executeMutateSingleNode(.{
            .client_id = "k1",
            .mutation_id = "m2",
            .op = .delete,
            .path = target_path,
        }, null, rt.clock.clock().nowNs());
        defer r2.deinit(rt.allocator);
        try testing.expect(r2 == .ok);

        const r3 = try rt.executeMutateSingleNode(.{
            .client_id = "k1",
            .mutation_id = "m3",
            .op = .set,
            .path = pad_path,
            .payload = v1,
        }, null, rt.clock.clock().nowNs());
        defer r3.deinit(rt.allocator);
        try testing.expect(r3 == .ok);

        // Manually execute Phase 1 re-creating `/notes/k1_reborn` and hold Phase 2 ticket in flight!
        const v2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "ver", .value = .{ .int64 = 2 } },
        });
        defer v2.deinit(testing.allocator);

        rt.lockEngineExclusive();
        var ticket: zdb_core.storage.wal.WalFlushTicket = undefined;
        {
            const prev_defer = rt.partition_engine.defer_wal_sync;
            defer rt.partition_engine.defer_wal_sync = prev_defer;
            rt.partition_engine.defer_wal_sync = true;

            const applied_guard = rt.lsm.beginAppliedVisibility();
            defer applied_guard.deinit();

            rt.lsm.beginWalPipelineBatch();
            defer rt.lsm.abortWalPipelineBatch();

            const out = try rt.partition_engine.mutate(.{
                .client_id = "k1",
                .mutation_id = "m4",
                .op = .set,
                .path = target_path,
                .payload = v2,
            }, null);
            defer out.deinit(rt.allocator);
            try testing.expect(out == .ok);

            ticket = try rt.lsm.detachPendingWal(1);
        }
        rt.unlockEngineExclusive();

        // Spawn GC thread calling lockEngineExclusiveDrained() while Phase 2 ticket is still in flight.
        const GcCtx = struct {
            rt: *ServerRuntime,
            entered: *std.atomic.Value(bool),
            failed: *std.atomic.Value(bool),

            fn run(c: @This()) void {
                c.rt.lockEngineExclusiveDrained();
                c.entered.store(true, .release);
                _ = c.rt.gc_manager.runCycleAllPartitions(&.{"notes"}) catch {
                    c.failed.store(true, .release);
                };
                c.rt.unlockEngineExclusive();
            }
        };

        var gc_entered = std.atomic.Value(bool).init(false);
        var gc_failed = std.atomic.Value(bool).init(false);
        const gc_thread = try std.Thread.spawn(.{}, GcCtx.run, .{GcCtx{
            .rt = rt,
            .entered = &gc_entered,
            .failed = &gc_failed,
        }});

        // Give GC thread time to block on waitForWalPipelineDrain()
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 15) catch {};
        }
        try testing.expect(!gc_entered.load(.acquire));

        // Now complete Phase 2 -> GC thread unblocks and sees durable_seq == applied_seq!
        try rt.lsm.syncDetachedWal(&ticket);
        gc_thread.join();

        try testing.expect(gc_entered.load(.acquire));
        try testing.expect(!gc_failed.load(.acquire));

        // Verify the freshly re-created key was NEVER deleted by GC!
        rt.lockEngineShared();
        const got = try rt.partition_engine.getWithMetadata(testing.allocator, target_path, null, null);
        rt.unlockEngineShared();
        defer got.deinit(testing.allocator);
        try testing.expect(got.found);
        try testing.expectEqual(@as(i64, 2), got.value.getField("ver").int64);
    }

    // Part B: Concurrent stress loop racing GC (lockEngineExclusiveDrained) against executeMutateSingleNode delete/re-create!
    {
        var stop_gc = std.atomic.Value(bool).init(false);
        var gc_err = std.atomic.Value(bool).init(false);
        const StressGc = struct {
            rt: *ServerRuntime,
            stop: *std.atomic.Value(bool),
            err: *std.atomic.Value(bool),

            fn run(c: @This()) void {
                while (!c.stop.load(.acquire)) {
                    c.rt.lockEngineExclusiveDrained();
                    _ = c.rt.gc_manager.runCycleAllPartitions(&.{"notes"}) catch {
                        c.err.store(true, .release);
                    };
                    c.rt.unlockEngineExclusive();
                    std.Thread.yield() catch {};
                }
            }
        };

        const gct = try std.Thread.spawn(.{}, StressGc.run, .{StressGc{
            .rt = rt,
            .stop = &stop_gc,
            .err = &gc_err,
        }});

        for (0..30) |round| {
            var mid1_buf: [24]u8 = undefined;
            var mid2_buf: [24]u8 = undefined;
            var mid3_buf: [24]u8 = undefined;
            const mid_del = try std.fmt.bufPrint(&mid1_buf, "sd_{d}", .{round});
            const mid_pad = try std.fmt.bufPrint(&mid2_buf, "sp_{d}", .{round});
            const mid_rec = try std.fmt.bufPrint(&mid3_buf, "sr_{d}", .{round});

            const val = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "round", .value = .{ .int64 = @intCast(round) } },
            });
            defer val.deinit(testing.allocator);

            const o_del = try rt.executeMutateSingleNode(.{
                .client_id = "stress",
                .mutation_id = mid_del,
                .op = .delete,
                .path = target_path,
            }, null, rt.clock.clock().nowNs());
            defer o_del.deinit(rt.allocator);
            try testing.expect(o_del == .ok);

            const o_pad = try rt.executeMutateSingleNode(.{
                .client_id = "stress",
                .mutation_id = mid_pad,
                .op = .set,
                .path = pad_path,
                .payload = val,
            }, null, rt.clock.clock().nowNs());
            defer o_pad.deinit(rt.allocator);
            try testing.expect(o_pad == .ok);

            const o_rec = try rt.executeMutateSingleNode(.{
                .client_id = "stress",
                .mutation_id = mid_rec,
                .op = .set,
                .path = target_path,
                .payload = val,
            }, null, rt.clock.clock().nowNs());
            defer o_rec.deinit(rt.allocator);
            try testing.expect(o_rec == .ok);

            // Key MUST remain present with the exact re-created payload!
            rt.lockEngineShared();
            const got = try rt.partition_engine.getWithMetadata(testing.allocator, target_path, null, null);
            rt.unlockEngineShared();
            defer got.deinit(testing.allocator);
            try testing.expect(got.found);
            try testing.expectEqual(@as(i64, @intCast(round)), got.value.getField("round").int64);
        }

        stop_gc.store(true, .release);
        gct.join();
        try testing.expect(!gc_err.load(.acquire));
    }
}

test "deferred fulltext catchup after Phase 2, block cache clamp, and expired deadline write timeout" {
    const testing = std.testing;

    // 1. resolveBlockCacheBytes clamps out-of-bounds values cleanly
    var cfg_lo = try ServerConfig.parseSlice(testing.allocator, &.{}, null);
    defer cfg_lo.deinit();
    cfg_lo.block_cache_mb = 0;
    try testing.expectEqual(@as(usize, 1 * 1024 * 1024), resolveBlockCacheBytes(cfg_lo));

    var cfg_hi = try ServerConfig.parseSlice(testing.allocator, &.{}, null);
    defer cfg_hi.deinit();
    cfg_hi.block_cache_mb = 1_000_000;
    const expected_max: usize = (if (@sizeOf(usize) >= 8) @as(usize, 65536) else @as(usize, 1024)) * 1024 * 1024;
    try testing.expectEqual(expected_max, resolveBlockCacheBytes(cfg_hi));

    // 2. writeIovecsBounded immediately returns error.WriteTimeout on an already-expired deadline
    var sim_clk = io_mod.SimClock.init(10_000);
    const dummy_iov = [_]std.posix.iovec_const{.{ .base = "hi", .len = 2 }};
    try testing.expectError(
        error.WriteTimeout,
        writeIovecsBounded(-1, &dummy_iov, sim_clk.clock(), 10_000),
    );
    try testing.expectError(
        error.WriteTimeout,
        writeIovecsBounded(-1, &dummy_iov, sim_clk.clock(), 5_000),
    );

    // 3. executeMutateSingleNode defers built-in fulltext catchup until after Phase 2 durability
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/w17_k5_ft", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--allow-anonymous-dev",
    }, null);
    defer cfg.deinit();
    cfg.gc_interval_sec = 0;

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    rt.lockEngineExclusiveDrained();
    try rt.partition_engine.index_mgr.addIndex(.{
        .id = 77,
        .name = "notes_body_ft",
        .collection_pattern = "/notes/$id",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body", .direction = .asc }},
        .state = .ready,
    });
    _ = try rt.partition_engine.syncBuiltInFulltextIndex();
    rt.unlockEngineExclusive();

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "antigravity durability alignment" } },
    });
    defer doc.deinit(testing.allocator);

    const out = try rt.executeMutateSingleNode(.{
        .client_id = "ft1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/notes/ft_doc_1"),
        .payload = doc,
    }, null, rt.clock.clock().nowNs());
    defer out.deinit(rt.allocator);
    try testing.expect(out == .ok);

    // After ACK, built-in fulltext index MUST be caught up and find the document!
    rt.lockEngineShared();
    defer rt.unlockEngineShared();
    const ft = rt.partition_engine.activeFulltextIndex() orelse return error.TestUnexpectedResult;
    const hits = try ft.search("notes", "durability alignment", testing.allocator);
    defer zdb_core.partition.fulltext.FulltextIndex.freeSearchResults(testing.allocator, hits);
    try testing.expectEqual(@as(usize, 1), hits.len);
    try testing.expectEqualStrings("/notes/ft_doc_1", hits[0].bytes);
}

test "isAdminAuth parity, /metrics JWT auth enforcement, and POST /admin/rls/simulate" {
    const testing = std.testing;
    const core_rpc = @import("core_rpc.zig");

    // 1. Admin auth parity between http_ws.isAdminAuth and core_rpc.isAdminAuth
    {
        const role_admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "role", .value = .{ .string = "admin" } },
        });
        defer role_admin_claims.deinit(testing.allocator);
        const role_admin = AuthContext{ .uid = "a1", .claims = role_admin_claims, .security_version = 1, .authenticated = true };
        try testing.expect(isAdminAuth(role_admin));
        try testing.expect(core_rpc.isAdminAuth(role_admin, false));

        const flag_admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "admin", .value = .{ .boolean = true } },
        });
        defer flag_admin_claims.deinit(testing.allocator);
        const flag_admin = AuthContext{ .uid = "a2", .claims = flag_admin_claims, .security_version = 1, .authenticated = true };
        try testing.expect(isAdminAuth(flag_admin));
        try testing.expect(core_rpc.isAdminAuth(flag_admin, false));

        const roles_elem = [_]Value{.{ .string = "admin" }};
        const roles_arr_claims = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "roles", .value = .{ .array = &roles_elem } },
        });
        defer roles_arr_claims.deinit(testing.allocator);
        const roles_only = AuthContext{ .uid = "u1", .claims = roles_arr_claims, .security_version = 1, .authenticated = true };
        try testing.expect(!isAdminAuth(roles_only));
        try testing.expect(!core_rpc.isAdminAuth(roles_only, false));

        const unauth_admin = AuthContext{ .uid = "a3", .claims = role_admin_claims, .security_version = 1, .authenticated = false };
        try testing.expect(!isAdminAuth(unauth_admin));
        try testing.expect(!core_rpc.isAdminAuth(unauth_admin, false));
    }

    // 2. Start single-node server with HS256 JWT + metrics_require_auth=true
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sec_sim_test", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const jwt_secret = "zdb-test-hs256-secret-32-bytes-ok";
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwt-hs256-secret",
        jwt_secret,
        "--metrics-require-auth",
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    // Seed live policy & membership directly on runtime
    const exp_sec = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s) + 600;
    const admin_payload = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"root\",\"role\":\"admin\",\"exp\":{d}}}", .{exp_sec});
    defer testing.allocator.free(admin_payload);
    const admin_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", admin_payload, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(admin_jwt);

    const metrics_payload = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"prom\",\"role\":\"metrics\",\"exp\":{d}}}", .{exp_sec});
    defer testing.allocator.free(metrics_payload);
    const metrics_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", metrics_payload, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(metrics_jwt);

    const member_payload = try std.fmt.allocPrint(testing.allocator, "{{\"sub\":\"alice\",\"role\":\"member\",\"exp\":{d}}}", .{exp_sec});
    defer testing.allocator.free(member_payload);
    const member_jwt = try security.signCompactJwt(testing.allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", member_payload, .{ .HS256 = jwt_secret });
    defer testing.allocator.free(member_jwt);

    var srv = try HttpWsServer.bind(rt);
    defer srv.deinit();
    const srv_thread = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.requestStop();
        srv_thread.join();
    }

    const HttpHelper = struct {
        fn send(
            allocator: Allocator,
            io: std.Io,
            port: u16,
            method: []const u8,
            target: []const u8,
            bearer: ?[]const u8,
            body: []const u8,
        ) !struct { status: u16, body: []u8 } {
            const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
            const stream = try addr.connect(io, .{ .mode = .stream });
            defer stream.close(io);

            var req_buf: std.ArrayList(u8) = .empty;
            defer req_buf.deinit(allocator);
            try req_buf.print(allocator, "{s} {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n", .{ method, target, port });
            if (bearer) |tok| {
                try req_buf.print(allocator, "Authorization: Bearer {s}\r\n", .{tok});
            }
            if (body.len > 0) {
                try req_buf.print(allocator, "Content-Type: application/json\r\nContent-Length: {d}\r\n", .{body.len});
            }
            try req_buf.appendSlice(allocator, "\r\n");
            if (body.len > 0) try req_buf.appendSlice(allocator, body);
            try writeStreamAll(stream, io, req_buf.items);

            var resp: std.ArrayList(u8) = .empty;
            defer resp.deinit(allocator);
            var tmp_buf: [4096]u8 = undefined;
            while (true) {
                var iov = [_][]u8{&tmp_buf};
                const n = stream.read(io, &iov) catch break;
                if (n == 0) break;
                try resp.appendSlice(allocator, tmp_buf[0..n]);
            }
            const sep = std.mem.find(u8, resp.items, "\r\n\r\n") orelse return error.InvalidHttp;
            const first_line_end = std.mem.find(u8, resp.items, "\r\n") orelse sep;
            var parts = std.mem.splitScalar(u8, resp.items[0..first_line_end], ' ');
            _ = parts.next();
            const code_str = parts.next() orelse return error.InvalidHttp;
            const status = try std.fmt.parseInt(u16, code_str, 10);
            return .{
                .status = status,
                .body = try allocator.dupe(u8, resp.items[sep + 4 ..]),
            };
        }
    };

    // 2a. GET /metrics auth checks (both Prometheus and ?format=json)
    {
        const r_unauth = try HttpHelper.send(testing.allocator, testing.io, srv.bound_port, "GET", "/metrics", null, "");
        defer testing.allocator.free(r_unauth.body);
        try testing.expectEqual(@as(u16, 401), r_unauth.status);

        const r_unauth_json = try HttpHelper.send(testing.allocator, testing.io, srv.bound_port, "GET", "/metrics?format=json", null, "");
        defer testing.allocator.free(r_unauth_json.body);
        try testing.expectEqual(@as(u16, 401), r_unauth_json.status);

        const r_member = try HttpHelper.send(testing.allocator, testing.io, srv.bound_port, "GET", "/metrics", member_jwt, "");
        defer testing.allocator.free(r_member.body);
        try testing.expectEqual(@as(u16, 403), r_member.status);

        const r_metrics = try HttpHelper.send(testing.allocator, testing.io, srv.bound_port, "GET", "/metrics", metrics_jwt, "");
        defer testing.allocator.free(r_metrics.body);
        try testing.expectEqual(@as(u16, 200), r_metrics.status);
        try testing.expect(std.mem.find(u8, r_metrics.body, "block_cache_hits") != null);

        const r_admin_json = try HttpHelper.send(testing.allocator, testing.io, srv.bound_port, "GET", "/metrics?format=json", admin_jwt, "");
        defer testing.allocator.free(r_admin_json.body);
        try testing.expectEqual(@as(u16, 200), r_admin_json.status);
        try testing.expect(std.mem.find(u8, r_admin_json.body, "\"block_cache_hits\"") != null);
    }

    // 2b. Register a live RLS policy and membership via admin API
    {
        const r_pol = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls",
            admin_jwt,
            "{\"pattern\":\"/orgs/$orgId/posts/$postId\",\"can_get\":\"isMember($orgId) && (record.public == true || record.ownerId == auth.uid)\",\"can_create\":\"isMember($orgId, ['admin','editor']) && newRecord.ownerId == auth.uid\"}",
        );
        defer testing.allocator.free(r_pol.body);
        try testing.expectEqual(@as(u16, 200), r_pol.status);

        const r_mem = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/memberships",
            admin_jwt,
            "{\"org_id\":\"acme\",\"uid\":\"alice\",\"role\":\"editor\"}",
        );
        defer testing.allocator.free(r_mem.body);
        try testing.expectEqual(@as(u16, 200), r_mem.status);
    }

    const seq_before = rt.lsm.latestSeq();

    // 2c. POST /admin/rls/simulate and GET /admin/schema strictly require admin privileges
    {
        const r_noauth = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            null,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"get\",\"auth\":{\"uid\":\"alice\"}}",
        );
        defer testing.allocator.free(r_noauth.body);
        try testing.expectEqual(@as(u16, 403), r_noauth.status);

        const r_member_sim = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            member_jwt,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"get\",\"auth\":{\"uid\":\"alice\"}}",
        );
        defer testing.allocator.free(r_member_sim.body);
        try testing.expectEqual(@as(u16, 403), r_member_sim.status);

        const r_member_schema = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "GET",
            "/admin/schema",
            member_jwt,
            "",
        );
        defer testing.allocator.free(r_member_schema.body);
        try testing.expectEqual(@as(u16, 403), r_member_schema.status);

        const r_admin_schema = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "GET",
            "/admin/schema",
            admin_jwt,
            "",
        );
        defer testing.allocator.free(r_admin_schema.body);
        try testing.expectEqual(@as(u16, 200), r_admin_schema.status);
    }

    // 2d. Simulate live policy + live membership with admin JWT (alice allowed, bob denied)
    {
        const r_allow = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"get\",\"auth\":{\"uid\":\"alice\",\"role\":\"member\",\"claims\":{}},\"record\":{\"ownerId\":\"alice\",\"public\":false},\"new_record\":null}",
        );
        defer testing.allocator.free(r_allow.body);
        try testing.expectEqual(@as(u16, 200), r_allow.status);
        try testing.expect(std.mem.find(u8, r_allow.body, "\"allowed\":true") != null);
        try testing.expect(std.mem.find(u8, r_allow.body, "\"matched_pattern\":\"/orgs/$orgId/posts/$postId\"") != null);
        try testing.expect(std.mem.find(u8, r_allow.body, "\"error\":null") != null);

        const r_deny = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"get\",\"auth\":{\"uid\":\"bob\",\"role\":\"member\",\"claims\":{}},\"record\":{\"ownerId\":\"bob\",\"public\":true},\"new_record\":null}",
        );
        defer testing.allocator.free(r_deny.body);
        try testing.expectEqual(@as(u16, 200), r_deny.status);
        try testing.expect(std.mem.find(u8, r_deny.body, "\"allowed\":false") != null);
        try testing.expect(std.mem.find(u8, r_deny.body, "\"error\":null") != null);
    }

    // 2e. Simulate inline expression with admin JWT (valid + invalid compile error)
    {
        const r_inline = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"create\",\"auth\":{\"uid\":\"alice\",\"claims\":{\"tier\":\"pro\"}},\"new_record\":{\"ownerId\":\"alice\"},\"expression\":\"auth.claims.tier == 'pro' && newRecord.ownerId == auth.uid\"}",
        );
        defer testing.allocator.free(r_inline.body);
        try testing.expectEqual(@as(u16, 200), r_inline.status);
        try testing.expect(std.mem.find(u8, r_inline.body, "\"allowed\":true") != null);
        try testing.expect(std.mem.find(u8, r_inline.body, "\"error\":null") != null);

        const r_bad_expr = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            admin_jwt,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"get\",\"auth\":{\"uid\":\"alice\"},\"expression\":\"get(/orgs/acme/users/u1).role == 'admin'\"}",
        );
        defer testing.allocator.free(r_bad_expr.body);
        try testing.expectEqual(@as(u16, 200), r_bad_expr.status);
        try testing.expect(std.mem.find(u8, r_bad_expr.body, "\"allowed\":false") != null);
        try testing.expect(std.mem.find(u8, r_bad_expr.body, "\"error\":\"UnsupportedRlsConstruct\"") != null);
    }

    // Verify simulator mutated ZERO storage!
    try testing.expectEqual(seq_before, rt.lsm.latestSeq());
}

test "WsConnection.sendWsOutboundBatchBounded drops stale auth_generation frames without closing" {
    const testing = std.testing;
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var server = try addr.listen(testing.io, .{ .reuse_address = true });
    defer server.deinit(testing.io);

    const client_stream = try server.socket.address.connect(testing.io, .{ .mode = .stream });
    defer client_stream.close(testing.io);
    const server_stream = try server.accept(testing.io);

    var conn = WsConnection{
        .id = 42,
        .stream = server_stream,
        .io = testing.io,
    };
    defer {
        server_stream.close(testing.io);
        conn.deinit(testing.allocator);
    }

    var sim_clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const deadline_ns = sim_clock.clock().nowNs() + 1_000 * std.time.ns_per_ms;

    // Advance auth_generation to 2 (simulating cross-identity re-auth after gen-1 frames were popped).
    conn.auth_generation.store(2, .release);

    const stale_payload = try testing.allocator.dupe(u8, "alice-secret-delta");
    defer testing.allocator.free(stale_payload);
    const fresh_payload = try testing.allocator.dupe(u8, "bob-fresh-delta");
    defer testing.allocator.free(fresh_payload);

    // 1. All-stale batch is dropped silently without writing to the socket or closing `conn`.
    const stale_only = [_]WsConnection.OutboundFrame{
        .{ .payload = stale_payload, .auth_gen = 1 },
    };
    try testing.expectEqual(
        WsConnection.OutboundBatchStatus.stale_dropped,
        conn.sendWsOutboundBatchBounded(&stale_only, sim_clock.clock(), deadline_ns),
    );
    try testing.expect(!conn.closed.load(.acquire));

    // 2. Mixed batch drops gen-1 frame and delivers ONLY gen-2 frame cleanly.
    const mixed = [_]WsConnection.OutboundFrame{
        .{ .payload = stale_payload, .auth_gen = 1 },
        .{ .payload = fresh_payload, .auth_gen = 2 },
    };
    try testing.expectEqual(
        WsConnection.OutboundBatchStatus.ok,
        conn.sendWsOutboundBatchBounded(&mixed, sim_clock.clock(), deadline_ns),
    );

    var buf: [256]u8 = undefined;
    var iov = [_][]u8{&buf};
    const n = try client_stream.read(testing.io, &iov);
    const parsed = try parseWsFrame(buf[0..n]);
    try testing.expectEqual(@as(u4, 0x2), parsed.opcode);
    try testing.expectEqualStrings("bob-fresh-delta", parsed.payload);
    try testing.expectEqual(n, parsed.total_len);
}
