const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const config_mod = @import("config.zig");
const metrics_mod = @import("metrics.zig");
const raft_net = @import("raft_net.zig");
const archive = @import("archive/mod.zig");
const jwks_fetcher_mod = @import("jwks_fetcher.zig");
const logger = @import("logger.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;
const realtime = zdb_core.realtime;

const wire = codec.wire_codec;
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
const ClassAEngine = realtime.ClassAEngine;
const RealtimeEngine = realtime.RealtimeEngine;
const SubscriptionKind = realtime.SubscriptionKind;

pub const ServerConfig = config_mod.ServerConfig;
pub const MetricsRegistry = metrics_mod.MetricsRegistry;

const ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const max_http_header_bytes: usize = 32 * 1024;
const max_http_body_bytes: usize = 4 * 1024 * 1024;
const max_ws_frame_bytes: usize = 8 * 1024 * 1024;
const max_pre_auth_ws_frame_bytes: usize = 64 * 1024;
const max_http_connections: usize = 1024;
const http_read_timeout_ms: u32 = 15_000;
const http_keep_alive_timeout_ms: u32 = 5_000;
const http_max_keep_alive_requests: usize = 256;
const ws_write_timeout_ms: i64 = 5_000;

pub const WsConnection = struct {
    id: u64,
    stream: std.Io.net.Stream,
    io: std.Io,
    write_mutex: std.Io.Mutex = .init,
    sub_mutex: std.Io.Mutex = .init,
    sub_ids: std.ArrayList(u64) = .empty,
    auth: ?AuthContext = null,
    auth_exp_sec: ?i64 = null,
    has_auth_exp: std.atomic.Value(bool) = .init(false),
    auth_exp_sec_atomic: std.atomic.Value(i64) = .init(0),
    auth_generation: std.atomic.Value(u64) = .init(0),
    outbound_mutex: std.Io.Mutex = .init,
    outbound_cond: std.Io.Condition = .init,
    outbound_queue: std.ArrayList([]u8) = .empty,
    queued_bytes: usize = 0,
    inflight_bytes: usize = 0,
    resync_sent: bool = false,
    closed: std.atomic.Value(bool) = .init(false),
    ref_count: std.atomic.Value(usize) = .init(1),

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
        for (self.outbound_queue.items) |item| allocator.free(item);
        self.outbound_queue.deinit(allocator);
        self.sub_ids.deinit(allocator);
        if (self.auth) |a| a.deinit(allocator);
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

    pub fn sendWsBinaryFrame(self: *WsConnection, payload: []const u8) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        try writeWsFrame(self.stream, self.io, 0x2, payload);
    }

    pub fn sendWsBinaryBounded(self: *WsConnection, payload: []const u8, clock: io_mod.Clock, deadline_ns: i64) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        try writeWsFrameBounded(self.stream, 0x2, payload, clock, deadline_ns);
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

    pub fn sendWsClose(self: *WsConnection) void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        writeWsFrame(self.stream, self.io, 0x8, &.{}) catch {};
    }
};

pub const studio_html = @embedFile("studio.html");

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

/// Canonical admin JWT check shared across Single-Node, Core, CoreRPC, and Gateway:
/// requires an authenticated JWT whose claims contain `role: "admin"` or `admin: true`.
pub fn isAdminAuth(auth: AuthContext) bool {
    if (!auth.authenticated) return false;
    if (auth.claims != .object) return false;
    const role = auth.claims.getField("role");
    if (role == .string and std.mem.eql(u8, role.string, "admin")) return true;
    const admin = auth.claims.getField("admin");
    if (admin == .boolean and admin.boolean) return true;
    return false;
}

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

fn buildSchemaMatchPatternAlloc(allocator: Allocator, collection_pattern: []const u8) Allocator.Error![]u8 {
    // Collection paths in ZDB have odd segment counts (e.g. "/notes" or "/orgs/$orgId/posts");
    // boundary record patterns have even segment counts (e.g. "/notes/$id" or "/orgs/$orgId/posts/$postId").
    // Support registering either form by appending "/$id" when an odd-segment collection path is given.
    var seg_count: usize = 0;
    var it = std.mem.splitScalar(u8, collection_pattern[1..], '/');
    var last_seg: []const u8 = "";
    while (it.next()) |seg| {
        if (seg.len > 0) {
            seg_count += 1;
            last_seg = seg;
        }
    }
    if (seg_count > 0 and (seg_count % 2 == 1) and !std.mem.startsWith(u8, last_seg, "$")) {
        return std.fmt.allocPrint(allocator, "{s}/$id", .{collection_pattern});
    }
    return allocator.dupe(u8, collection_pattern);
}

const max_coalesced_batch_bytes: usize = 12 * 1024 * 1024;

fn estimateValuePayloadBytesDepth(val: Value, depth: usize) usize {
    if (depth > codec.storage_codec.max_value_depth) return 1;
    return switch (val) {
        .absent, .null => 1,
        .boolean => 2,
        .int64, .float64, .timestamp => 9,
        .string => |s| 5 + s.len,
        .bytes => |b| 5 + b.len,
        .reference => |p| 5 + p.bytes.len,
        .array => |items| blk: {
            var total: usize = 5;
            for (items) |it| total +|= estimateValuePayloadBytesDepth(it, depth + 1);
            break :blk total;
        },
        .object => |fields| blk: {
            var total: usize = 5;
            for (fields) |f| {
                total +|= 4 + f.key.len + estimateValuePayloadBytesDepth(f.value, depth + 1);
            }
            break :blk total;
        },
    };
}

fn estimateMutationEnvelopeBytes(env: MutationEnvelope) usize {
    // Base overhead covers record envelope + change journal + receipt + meta keys (~512 B).
    var total: usize = 512 + env.client_id.len + env.mutation_id.len + env.path.bytes.len;
    if (env.op == .tx) {
        if (env.tx) |tx| {
            total +|= tx.partition_id.len;
            for (tx.ops) |sub| {
                total +|= 256 + sub.path.bytes.len + estimateValuePayloadBytesDepth(sub.payload, 0);
            }
        }
    } else {
        total +|= estimateValuePayloadBytesDepth(env.payload, 0);
    }
    return total;
}

const MutateWaiter = struct {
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
    if (comptime @hasField(ServerConfig, "block_cache_mb")) {
        const mb: usize = std.math.clamp(@as(usize, cfg.block_cache_mb), min_mb, max_mb);
        return mb * 1024 * 1024;
    }
    if (comptime @import("builtin").link_libc) {
        if (std.c.getenv("ZDB_BLOCK_CACHE_MB")) |raw_ptr| {
            const raw = std.mem.sliceTo(raw_ptr, 0);
            if (std.fmt.parseInt(usize, raw, 10)) |raw_mb| {
                const mb = std.math.clamp(raw_mb, min_mb, max_mb);
                return mb * 1024 * 1024;
            } else |_| {}
        }
    }
    return 32 * 1024 * 1024;
}

fn finishWireFrameInPlace(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    msg_type: wire.MsgType,
    flags: u16,
    request_id: u32,
) Allocator.Error![]u8 {
    const payload_len: u32 = @intCast(out.items.len - wire.header_size);
    const hdr = (wire.FrameHeader{
        .msg_type = msg_type,
        .flags = flags,
        .request_id = request_id,
        .payload_len = payload_len,
    }).encode();
    @memcpy(out.items[0..wire.header_size], &hdr);
    return out.toOwnedSlice(allocator);
}

fn unmaskWsPayloadInPlace(buf: []u8, mask_key: [4]u8) void {
    const m32: u32 = std.mem.readInt(u32, &mask_key, .little);
    const m64: u64 = @as(u64, m32) | (@as(u64, m32) << 32);
    var i: usize = 0;
    while (i + 8 <= buf.len) : (i += 8) {
        const word = std.mem.readInt(u64, buf[i..][0..8], .little) ^ m64;
        std.mem.writeInt(u64, buf[i..][0..8], word, .little);
    }
    while (i < buf.len) : (i += 1) {
        buf[i] ^= mask_key[i & 3];
    }
}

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
    class_a: ClassAEngine,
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
        if (self.raft_engine != null) {
            self.engine_mutex.lockUncancelable(self.io);
        }
        self.engine_rwlock.lockSharedUncancelable(self.io);
    }

    pub fn unlockEngineShared(self: *ServerRuntime) void {
        self.engine_rwlock.unlockShared(self.io);
        if (self.raft_engine != null) {
            self.engine_mutex.unlock(self.io);
        }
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
        if (cfg.allow_anonymous_dev and !cfg.unsafe_dev_bind and !config_mod.isLoopbackListenAddr(cfg.listen)) {
            logger.err(io, "security", "refusing to start with allow_anonymous_dev on non-loopback address without --unsafe-dev-bind", &.{
                logger.Field.str("listen", cfg.listen),
            });
            return error.UnsafeDevBind;
        }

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

        self.boundaries = try BoundaryRegistry.initDefault(allocator, cfg.message_buckets);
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

        self.class_a = ClassAEngine.init(allocator, &self.partition_engine);
        errdefer self.class_a.deinit();
        try self.class_a.attachListener();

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

        // Resume any persisted `.building` indexes BEFORE starting Raft so local recovery never races Raft apply (R2-14)
        self.lockEngineExclusiveDrained();
        self.resumePersistedBuildingIndexesLocked();
        if (self.online_index_builder.hasActiveJobs()) {
            self.index_builder_signaled = true;
        }
        self.unlockEngineExclusive();

        // Start continuous WAL archiver BEFORE spawning Raft/background threads so fail-closed
        // startup errors unwind cleanly with zero leaked threads or resources (F5).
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

        // Launch lightweight idle-tick worker to flush throttled Class C invalidations during idle periods (F10)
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

    fn startWalArchiver(self: *ServerRuntime) anyerror!void {
        const cfg = self.config;
        const bucket = if (cfg.archive_bucket.len > 0) cfg.archive_bucket else "zdb-backups";

        const client = try self.allocator.create(archive.ObjectStoreClient);
        errdefer self.allocator.destroy(client);
        client.* = openArchiveClient(self.allocator, self.io, cfg, bucket) catch |err| {
            logger.err(self.io, "wal_archiver", "failed to initialize archive object store client", &.{
                logger.Field.str("endpoint", cfg.archive_endpoint),
                logger.Field.str("error", @errorName(err)),
            });
            return err;
        };
        errdefer client.deinit();

        const arch = try self.allocator.create(archive.WalArchiver);
        errdefer self.allocator.destroy(arch);
        arch.* = archive.WalArchiver.initWithOptions(
            self.allocator,
            self.io,
            cfg.data_dir,
            client,
            self.lsm.manifest.database_epoch,
            .{
                .node_id = cfg.node_id,
                .lsm = &self.lsm,
            },
        ) catch |err| {
            logger.err(self.io, "wal_archiver", "failed to initialize WAL archiver", &.{
                logger.Field.str("error", @errorName(err)),
            });
            return err;
        };
        errdefer {
            self.lsm.enableWalArchivalPin(false);
            arch.deinit();
        }
        arch.attachLsm(&self.lsm);
        self.lsm.enableWalArchivalPin(true);

        arch.startBackground(1000) catch |err| {
            logger.err(self.io, "wal_archiver", "failed to start WAL archiver background thread", &.{
                logger.Field.str("error", @errorName(err)),
            });
            return err;
        };

        self.wal_archive_client = client;
        self.wal_archiver = arch;
    }

    fn discoverActivePartitionsLocked(self: *const ServerRuntime, allocator: Allocator) anyerror![][]u8 {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |p| allocator.free(p);
            out.deinit(allocator);
        }

        const meta_start = [_]u8{@backingInt(codec.storage_codec.KeyFamily.meta)};
        const meta_end = [_]u8{@backingInt(codec.storage_codec.KeyFamily.meta) + 1};

        var it = try self.lsm.iterator(&meta_start, &meta_end, null);
        defer it.deinit();
        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();
        while (try it.next()) |kv| {
            _ = scratch_arena.reset(.retain_capacity);
            const scratch = scratch_arena.allocator();
            var kpos: usize = 1;
            const pid = codec.storage_codec.decodeBytes(kv.key, &kpos, scratch) catch continue;
            if (pid.len == 0 or std.mem.eql(u8, pid, partition.IndexManager.catalog_partition_id)) continue;
            if (!seen.contains(pid)) {
                const dup = try allocator.dupe(u8, pid);
                errdefer allocator.free(dup);
                try seen.put(allocator, dup, {});
                try out.append(allocator, dup);
            }
        }

        return out.toOwnedSlice(allocator);
    }

    fn resumePersistedBuildingIndexesLocked(self: *ServerRuntime) void {
        const pids = self.discoverActivePartitionsLocked(self.allocator) catch |err| {
            logger.err(self.io, "index_builder", "failed to discover active partitions for index resume", &.{
                logger.Field.str("error", @errorName(err)),
            });
            return;
        };
        defer {
            for (pids) |p| self.allocator.free(p);
            self.allocator.free(pids);
        }
        const defs = self.partition_engine.index_mgr.listIndexesAlloc(self.allocator) catch return;
        defer self.allocator.free(defs);
        for (defs) |d| {
            if (d.state != .building) continue;
            if (pids.len == 0) {
                _ = self.online_index_builder.resumeFromDisk("default", d.id) catch {};
            } else {
                for (pids) |pid| {
                    _ = self.online_index_builder.resumeFromDisk(pid, d.id) catch {};
                }
            }
        }
    }

    fn enqueueOnlineIndexBuildLocked(self: *ServerRuntime, def: IndexDef, explicit_partition_id: ?[]const u8) !void {
        if (explicit_partition_id) |pid| {
            if (pid.len > 0) {
                try self.online_index_builder.startBuild(pid, def);
                return;
            }
        }
        const pids = try self.discoverActivePartitionsLocked(self.allocator);
        defer {
            for (pids) |p| self.allocator.free(p);
            self.allocator.free(pids);
        }
        if (pids.len == 0) {
            try self.online_index_builder.startBuild("default", def);
            return;
        }
        for (pids) |pid| {
            try self.online_index_builder.startBuild(pid, def);
        }
    }

    fn wakeIndexBuilder(self: *ServerRuntime) void {
        self.index_builder_wake_mutex.lockUncancelable(self.io);
        self.index_builder_signaled = true;
        self.index_builder_cond.signal(self.io);
        self.index_builder_wake_mutex.unlock(self.io);
    }

    fn indexBuilderLoop(self: *ServerRuntime) void {
        while (true) {
            self.index_builder_wake_mutex.lockUncancelable(self.io);
            while (!self.backup_stop.load(.acquire) and !self.index_builder_signaled) {
                self.index_builder_cond.waitUncancelable(self.io, &self.index_builder_wake_mutex);
            }
            self.index_builder_signaled = false;
            const stopping = self.backup_stop.load(.acquire);
            self.index_builder_wake_mutex.unlock(self.io);
            if (stopping) return;

            while (!self.backup_stop.load(.acquire)) {
                var raft_promote_index_id: ?u32 = null;
                var raft_promote_name_buf: [128]u8 = undefined;
                var raft_promote_name_len: usize = 0;

                self.lockEngineExclusiveDrained();
                const step_res = self.online_index_builder.runStep(512);
                if (step_res) |maybe_out| {
                    if (maybe_out) |out| {
                        if (out.done and out.phase == .ready) {
                            var any_other_active = false;
                            var any_failed = false;
                            for (self.online_index_builder.jobs.items) |j| {
                                if (j.index_id == out.index_id) {
                                    if (j.phase == .failed) {
                                        any_failed = true;
                                    } else if (j.phase != .ready) {
                                        any_other_active = true;
                                    }
                                }
                            }
                            if (any_other_active or any_failed) {
                                self.partition_engine.index_mgr.setIndexState(out.index_id, .building) catch {};
                            } else if (self.partition_engine.index_mgr.getIndex(out.index_id)) |ready_def| {
                                if (self.raft_engine != null) {
                                    // Keep local catalog state `.building` until Raft commits `.ready` cluster-wide.
                                    self.partition_engine.index_mgr.setIndexState(out.index_id, .building) catch {};
                                    raft_promote_index_id = out.index_id;
                                    raft_promote_name_len = @min(ready_def.name.len, raft_promote_name_buf.len);
                                    @memcpy(raft_promote_name_buf[0..raft_promote_name_len], ready_def.name[0..raft_promote_name_len]);
                                } else {
                                    if (self.partition_engine.index_mgr.persistIndexDef(&self.lsm, ready_def, self.partition_engine.sync_wal)) |_| {
                                        self.refreshAtomicHealthSnapshotLocked();
                                        logger.info(self.io, "index_builder", "online index build completed", &.{
                                            logger.Field.uint("index_id", out.index_id),
                                            logger.Field.str("name", ready_def.name),
                                        });
                                    } else |perr| {
                                        // Never report `.ready` in memory if durable persistence failed!
                                        self.partition_engine.index_mgr.setIndexState(out.index_id, .building) catch {};
                                        logger.err(self.io, "index_builder", "failed to persist READY index state; keeping index in building state", &.{
                                            logger.Field.uint("index_id", out.index_id),
                                            logger.Field.str("name", ready_def.name),
                                            logger.Field.str("error", @errorName(perr)),
                                        });
                                    }
                                }
                            }
                        }
                    }
                } else |err| {
                    logger.err(self.io, "index_builder", "online index build step failed", &.{
                        logger.Field.str("error", @errorName(err)),
                    });
                }
                const still_active = self.online_index_builder.hasActiveJobs();
                self.unlockEngineExclusive();

                if (raft_promote_index_id) |promote_id| {
                    if (self.raft_engine) |re| {
                        const promote_res = re.proposeAndAwaitAdminCommand(.{ .set_index_state = .{
                            .partition_id = partition.IndexManager.catalog_partition_id,
                            .index_id = promote_id,
                            .state = .ready,
                        } }, 5000);
                        if (promote_res) |r| {
                            switch (r) {
                                .applied => {
                                    logger.info(self.io, "index_builder", "replicated online index build READY via Raft", &.{
                                        logger.Field.uint("index_id", promote_id),
                                        logger.Field.str("name", raft_promote_name_buf[0..raft_promote_name_len]),
                                    });
                                },
                                .not_leader => {
                                    logger.info(self.io, "index_builder", "local online index backfill completed on follower; awaiting leader READY commit", &.{
                                        logger.Field.uint("index_id", promote_id),
                                    });
                                },
                                .timeout => {
                                    logger.err(self.io, "index_builder", "Raft proposal timeout promoting online index to READY", &.{
                                        logger.Field.uint("index_id", promote_id),
                                    });
                                },
                            }
                        } else |perr| {
                            logger.err(self.io, "index_builder", "failed to propose Raft READY state for online index", &.{
                                logger.Field.uint("index_id", promote_id),
                                logger.Field.str("error", @errorName(perr)),
                            });
                        }
                    }
                }

                if (!still_active) break;
                std.Thread.yield() catch {};
            }
        }
    }

    fn scheduledGcLoop(self: *ServerRuntime) void {
        const interval_ms: u64 = self.config.gc_interval_sec * 1000;
        var elapsed_ms: u64 = 0;
        while (!self.backup_stop.load(.acquire)) {
            { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 100) catch {}; }
            elapsed_ms += 100;
            if (elapsed_ms < interval_ms) continue;
            elapsed_ms = 0;
            if (self.backup_stop.load(.acquire)) break;

            if (self.raft_engine) |re| {
                self.lockEngineShared();
                const pids = self.discoverActivePartitionsLocked(self.allocator) catch |err| {
                    self.unlockEngineShared();
                    logger.err(self.io, "gc", "background GC partition discovery failed", &.{
                        logger.Field.str("error", @errorName(err)),
                    });
                    continue;
                };
                self.unlockEngineShared();
                defer {
                    for (pids) |p| self.allocator.free(p);
                    self.allocator.free(pids);
                }

                var agg = partition.gc.GcCycleStats{};
                for (pids) |pid| {
                    if (self.backup_stop.load(.acquire)) break;
                    const gid: u32 = if (re.groupCount() > 1) re.groupForPartition(pid) else 0;
                    if (re.groupStatus(gid).role == .leader) {
                        self.lockEngineShared();
                        const cur_floor = self.partition_engine.gcFloorRevision(pid, null) catch 0;
                        const safe_floor = self.gc_manager.computeSafeTargetFloor(pid, null) catch cur_floor;
                        const sweep_pending = zdb_core.consensus.raft.hasReceiptSweepPending(self.allocator, &self.lsm, pid) catch false;
                        self.unlockEngineShared();
                        if (safe_floor > cur_floor or sweep_pending) {
                            _ = re.proposeAndAwaitCommandOnGroup(gid, .{ .advance_gc_floor = .{
                                .partition_id = pid,
                                .new_gc_floor = @max(safe_floor, cur_floor),
                            } }, 5000) catch |perr| {
                                logger.warn(self.io, "gc", "failed to replicate advance_gc_floor via Raft", &.{
                                    logger.Field.str("partition_id", pid),
                                    logger.Field.str("error", @errorName(perr)),
                                });
                            };
                        }
                    }
                    // Physically sweep ONLY up to the Raft-replicated `gc_floor_revision`.
                    self.lockEngineExclusiveDrained();
                    const s_res = self.gc_manager.sweepUpToReplicatedFloor(pid);
                    self.unlockEngineExclusive();
                    if (s_res) |s| {
                        agg.journal_deleted += s.journal_deleted;
                        agg.receipts_deleted += s.receipts_deleted;
                        agg.tombstones_deleted += s.tombstones_deleted;
                        agg.snapshots_expired += s.snapshots_expired;
                        agg.new_gc_floor = @max(agg.new_gc_floor, s.new_gc_floor);
                        if (s.has_more) agg.has_more = true;
                    } else |err| {
                        logger.err(self.io, "gc", "background Raft GC sweep failed", &.{
                            logger.Field.str("partition_id", pid),
                            logger.Field.str("error", @errorName(err)),
                        });
                    }
                }
                self.lockEngineExclusiveDrained();
                if (self.gc_manager.collectDroppedIndexes(null)) |d| {
                    agg.dropped_index_keys_deleted += d.keys_deleted;
                    agg.dropped_indexes_removed += d.indexes_removed;
                    if (d.has_more) agg.has_more = true;
                } else |_| {}
                self.refreshAtomicHealthSnapshotLocked();
                self.unlockEngineExclusive();

                if (agg.journal_deleted > 0 or agg.receipts_deleted > 0 or agg.tombstones_deleted > 0 or
                    agg.dropped_index_keys_deleted > 0 or agg.dropped_indexes_removed > 0 or agg.snapshots_expired > 0)
                {
                    logger.info(self.io, "gc", "background Raft GC cycle completed", &.{
                        logger.Field.uint("journal_deleted", agg.journal_deleted),
                        logger.Field.uint("receipts_deleted", agg.receipts_deleted),
                        logger.Field.uint("tombstones_deleted", agg.tombstones_deleted),
                        logger.Field.uint("dropped_index_keys_deleted", agg.dropped_index_keys_deleted),
                        logger.Field.uint("dropped_indexes_removed", agg.dropped_indexes_removed),
                        logger.Field.uint("snapshots_expired", agg.snapshots_expired),
                    });
                }
                continue;
            }

            self.lockEngineExclusiveDrained();
            const pids = self.discoverActivePartitionsLocked(self.allocator) catch |err| {
                self.unlockEngineExclusive();
                logger.err(self.io, "gc", "background GC partition discovery failed", &.{
                    logger.Field.str("error", @errorName(err)),
                });
                continue;
            };
            const const_pids = self.allocator.alloc([]const u8, pids.len) catch {
                for (pids) |p| self.allocator.free(p);
                self.allocator.free(pids);
                self.unlockEngineExclusive();
                continue;
            };
            for (pids, 0..) |p, i| const_pids[i] = p;

            const stats_res = self.gc_manager.runCycleAllPartitions(const_pids);
            self.refreshAtomicHealthSnapshotLocked();
            self.unlockEngineExclusive();

            self.allocator.free(const_pids);
            for (pids) |p| self.allocator.free(p);
            self.allocator.free(pids);

            if (stats_res) |st| {
                if (st.journal_deleted > 0 or st.receipts_deleted > 0 or st.tombstones_deleted > 0 or
                    st.dropped_index_keys_deleted > 0 or st.dropped_indexes_removed > 0 or st.snapshots_expired > 0)
                {
                    logger.info(self.io, "gc", "background GC cycle completed", &.{
                        logger.Field.uint("journal_deleted", st.journal_deleted),
                        logger.Field.uint("receipts_deleted", st.receipts_deleted),
                        logger.Field.uint("tombstones_deleted", st.tombstones_deleted),
                        logger.Field.uint("dropped_index_keys_deleted", st.dropped_index_keys_deleted),
                        logger.Field.uint("dropped_indexes_removed", st.dropped_indexes_removed),
                        logger.Field.uint("snapshots_expired", st.snapshots_expired),
                    });
                }
            } else |err| {
                logger.err(self.io, "gc", "background GC cycle failed", &.{
                    logger.Field.str("error", @errorName(err)),
                });
            }
        }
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
        const re = self.raft_engine orelse return;
        const groups = re.allGroupStatusesAlloc(self.allocator) catch return;
        defer self.allocator.free(groups);

        self.lockEngineShared();
        const lstats = self.lsm.stats();
        const lsm_healthy = !self.lsm.isPoisoned();
        self.unlockEngineShared();

        var all_healthy = lsm_healthy;
        for (groups) |g| {
            if (!g.healthy) all_healthy = false;
        }

        if (groups.len > 0) {
            const g0 = groups[0];
            self.cached_raft_role_atomic.store(@backingInt(g0.role), .release);
            self.cached_raft_term_atomic.store(g0.term, .release);
            self.cached_raft_leader_atomic.store(g0.leader_id orelse 0, .release);
            self.cached_raft_applied_atomic.store(g0.applied_index, .release);
            self.cached_raft_snapshot_atomic.store(g0.snapshot_index, .release);
        }
        self.cached_epoch_atomic.store(lstats.database_epoch, .release);
        self.cached_seq_atomic.store(lstats.current_seq, .release);
        self.ready_atomic.store(all_healthy, .release);

        self.raft_snap_mutex.lockUncancelable(self.io);
        defer self.raft_snap_mutex.unlock(self.io);
        self.cached_raft_groups.clearRetainingCapacity();
        self.cached_raft_groups.appendSlice(self.allocator, groups) catch {};
    }

    fn raftStatusRefreshLoop(self: *ServerRuntime) void {
        while (!self.backup_stop.load(.acquire)) {
            { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 50) catch {}; }
            if (self.backup_stop.load(.acquire)) break;
            self.refreshRaftStatusSnapshot();
        }
    }

    fn realtimeTickLoop(self: *ServerRuntime) void {
        while (!self.backup_stop.load(.acquire)) {
            { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 25) catch {}; }
            if (self.backup_stop.load(.acquire)) break;
            if (self.active_ws_conns.load(.acquire) == 0) continue;
            if (self.lsm.isWalPipelineActive()) continue;
            self.lockEngineShared();
            const has_subs = self.realtime_engine.activeCount() > 0;
            self.unlockEngineShared();
            if (has_subs) {
                self.broadcastPendingDeltas();
            }
        }
    }

    fn scheduledBackupLoop(self: *ServerRuntime) void {
        const interval_ms: u64 = self.config.backup_interval_sec * 1000;
        var elapsed_ms: u64 = 0;
        var backup_seq: u64 = 1;
        while (!self.backup_stop.load(.acquire)) {
            { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 50) catch {}; }
            elapsed_ms += 50;
            if (elapsed_ms < interval_ms) continue;
            elapsed_ms = 0;
            if (self.backup_stop.load(.acquire)) break;

            // In Raft mode, only the Group 0 leader runs scheduled backups
            if (self.raft_engine) |re| {
                if (re.status().role != .leader) continue;
            }

            const bucket = if (self.config.archive_bucket.len > 0) self.config.archive_bucket else "zdb-backups";
            const epoch = self.cached_epoch_atomic.load(.acquire);
            const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
            const seq = backup_seq;
            backup_seq += 1;

            const name = archive.backup_restore.generateImmutableBackupId(self.allocator, epoch, now_sec, seq) catch |err| {
                logger.err(self.io, "backup", "failed to generate immutable backup id", &.{
                    logger.Field.str("error", @errorName(err)),
                });
                self.metrics.recordBackupFailure(self.io);
                continue;
            };
            defer self.allocator.free(name);

            var client = openArchiveClient(self.allocator, self.io, self.config, bucket) catch |err| {
                logger.err(self.io, "backup", "failed to initialize archive object store client", &.{
                    logger.Field.str("backup_id", name),
                    logger.Field.str("endpoint", self.config.archive_endpoint),
                    logger.Field.str("error", @errorName(err)),
                });
                self.metrics.recordBackupFailure(self.io);
                continue;
            };
            defer client.deinit();

            // Capture pinned MVCC checkpoint under a brief shared lock, then release the engine
            // lock before streaming SSTable/WAL files so concurrent reads & writes never stall (F10).
            self.lockEngineShared();
            const cp = self.lsm.createCheckpoint(self.allocator) catch |err| {
                self.unlockEngineShared();
                logger.err(self.io, "backup", "failed to create pinned backup checkpoint", &.{
                    logger.Field.str("backup_id", name),
                    logger.Field.str("error", @errorName(err)),
                });
                self.metrics.recordBackupFailure(self.io);
                continue;
            };
            self.unlockEngineShared();
            defer cp.deinit(self.allocator);

            const lineage_id = archive.wal_archiver.loadOrCreateLineageId(self.allocator, self.io, self.config.data_dir) catch |err| {
                logger.err(self.io, "backup", "failed to load or create backup lineage id", &.{
                    logger.Field.str("backup_id", name),
                    logger.Field.str("error", @errorName(err)),
                });
                self.metrics.recordBackupFailure(self.io);
                continue;
            };
            defer self.allocator.free(lineage_id);

            const sum = archive.BackupManager.streamBackupFromCheckpointWithOptions(
                self.allocator,
                &self.lsm,
                &cp,
                &client,
                name,
                .{ .node_id = self.config.node_id, .lineage_id = lineage_id },
            ) catch |err| {
                logger.err(self.io, "backup", "failed to stream backup snapshot", &.{
                    logger.Field.str("backup_id", name),
                    logger.Field.str("error", @errorName(err)),
                });
                self.metrics.recordBackupFailure(self.io);
                continue;
            };
            defer sum.deinit(self.allocator);

            self.metrics.recordBackupSuccess(self.io);
            logger.info(self.io, "backup", "scheduled backup completed", &.{
                logger.Field.str("backup_id", sum.backup_name),
                logger.Field.uint("database_epoch", sum.database_epoch),
                logger.Field.uint("sst_count", sum.sst_count),
                logger.Field.uint("bytes", sum.total_bytes_uploaded),
            });
        }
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
        self.class_a.deinit();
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
        self.lockEngineExclusiveDrained();
        self.realtime_engine.registerConnection(conn.id, "default") catch |err| {
            self.unlockEngineExclusive();
            return err;
        };
        const sub_cnt = self.realtime_engine.activeCount() + self.class_a.activeCount();
        self.unlockEngineExclusive();

        self.ws_mutex.lockUncancelable(self.io);
        errdefer {
            self.ws_mutex.unlock(self.io);
            self.lockEngineExclusiveDrained();
            self.realtime_engine.unsubscribeConnection(conn.id);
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
        conn.sub_mutex.unlock(self.io);
        const sub_cnt = self.realtime_engine.activeCount() + self.class_a.activeCount();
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
        const sub_cnt = self.realtime_engine.activeCount() + self.class_a.activeCount();
        self.refreshAtomicHealthSnapshotLocked();
        self.unlockEngineShared();

        self.ws_mutex.lockUncancelable(self.io);
        const ws_cnt = self.ws_conns.items.len;
        self.ws_mutex.unlock(self.io);

        self.metrics.mutex.lockUncancelable(self.io);
        self.metrics.cache_hits = pstats.lsm.block_cache_hits;
        self.metrics.cache_misses = pstats.lsm.block_cache_misses;
        self.metrics.mutex.unlock(self.io);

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
        const base = try self.metrics.renderJsonAlloc(self.io, allocator);
        defer allocator.free(base);

        self.lockEngineShared();
        const ls = self.lsm.stats();
        self.unlockEngineShared();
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
        const base = try self.metrics.renderPrometheusAlloc(self.io, allocator);
        defer allocator.free(base);

        self.lockEngineShared();
        const ls = self.lsm.stats();
        self.unlockEngineShared();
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
        const hdr = wire.FrameHeader.decode(frame_bytes) catch {
            return encodeErrorFrame(allocator, 0, .invalid_argument, "invalid wire frame header", "");
        };
        if (wire.header_size + hdr.payload_len > frame_bytes.len) {
            return encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "truncated frame payload", "");
        }
        const payload = frame_bytes[wire.header_size .. wire.header_size + hdr.payload_len];

        return switch (hdr.msg_type) {
            .ping => blk: {
                if (ws_conn != null and ws_conn.?.auth == null and !self.config.allow_anonymous_dev) {
                    break :blk encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "authentication required", "");
                }
                break :blk wire.encodeFrame(allocator, .pong, 0, hdr.request_id, payload);
            },
            .auth_req => self.handleAuthReq(allocator, hdr.request_id, payload, ws_conn),
            .query_req => self.handleQueryReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .explain_req => self.handleExplainReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .mutate_req => self.handleMutateReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .tx_req => self.handleTxReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .subscribe_req => self.handleSubscribeReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .unsubscribe_req => self.handleUnsubscribeReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .sync_pull_req => self.handleSyncPullReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            .admin_index_req => self.handleAdminIndexReq(allocator, hdr.request_id, payload, ws_conn, http_auth),
            else => encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "unsupported message type", ""),
        };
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

    fn effectiveAuth(self: *const ServerRuntime, ws_conn: ?*WsConnection, http_auth: ?AuthContext) error{PermissionDenied}!?AuthContext {
        if (ws_conn) |c| {
            if (c.auth) |a| return a;
        }
        if (http_auth) |a| return a;
        if (self.config.allow_anonymous_dev) return null;
        return error.PermissionDenied;
    }

    fn writeJsonString(out: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
        try out.append(allocator, '"');
        for (s) |ch| {
            switch (ch) {
                '"' => try out.appendSlice(allocator, "\\\""),
                '\\' => try out.appendSlice(allocator, "\\\\"),
                '\n' => try out.appendSlice(allocator, "\\n"),
                '\r' => try out.appendSlice(allocator, "\\r"),
                '\t' => try out.appendSlice(allocator, "\\t"),
                else => if (ch < 0x20) {
                    try out.print(allocator, "\\u{x:0>4}", .{ch});
                } else {
                    try out.append(allocator, ch);
                },
            }
        }
        try out.append(allocator, '"');
    }

    fn writeModelValueJson(out: *std.ArrayList(u8), allocator: Allocator, val: Value) Allocator.Error!void {
        const js_max_safe_int: i64 = 9007199254740991;
        switch (val) {
            .absent, .null => try out.appendSlice(allocator, "null"),
            .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
            .int64 => |i| {
                if (i > js_max_safe_int or i < -js_max_safe_int) {
                    try out.print(allocator, "{{\"$i64\":\"{d}\"}}", .{i});
                } else {
                    try out.print(allocator, "{d}", .{i});
                }
            },
            .float64 => |f| {
                if (std.math.isNan(f)) {
                    try out.appendSlice(allocator, "{\"$f64\":\"NaN\"}");
                } else if (std.math.isInf(f)) {
                    if (f < 0) {
                        try out.appendSlice(allocator, "{\"$f64\":\"-Infinity\"}");
                    } else {
                        try out.appendSlice(allocator, "{\"$f64\":\"Infinity\"}");
                    }
                } else if (@trunc(f) == f) {
                    try out.print(allocator, "{{\"$f64\":{d}}}", .{f});
                } else {
                    try out.print(allocator, "{d}", .{f});
                }
            },
            .timestamp => |ts| {
                if (ts > js_max_safe_int or ts < -js_max_safe_int) {
                    try out.print(allocator, "{{\"$ts\":\"{d}\"}}", .{ts});
                } else {
                    try out.print(allocator, "{{\"$ts\":{d}}}", .{ts});
                }
            },
            .string => |s| try writeJsonString(out, allocator, s),
            .bytes => |b| {
                const enc_len = std.base64.standard.Encoder.calcSize(b.len);
                const b64_buf = try allocator.alloc(u8, enc_len);
                defer allocator.free(b64_buf);
                const encoded = std.base64.standard.Encoder.encode(b64_buf, b);
                try out.appendSlice(allocator, "{\"$bytes\":");
                try writeJsonString(out, allocator, encoded);
                try out.append(allocator, '}');
            },
            .reference => |p| {
                try out.appendSlice(allocator, "{\"$ref\":");
                try writeJsonString(out, allocator, p.bytes);
                try out.append(allocator, '}');
            },
            .array => |arr| {
                try out.append(allocator, '[');
                for (arr, 0..) |item, i| {
                    if (i > 0) try out.append(allocator, ',');
                    try writeModelValueJson(out, allocator, item);
                }
                try out.append(allocator, ']');
            },
            .object => |fields| {
                try out.append(allocator, '{');
                for (fields, 0..) |f, i| {
                    if (i > 0) try out.append(allocator, ',');
                    try writeJsonString(out, allocator, f.key);
                    try out.append(allocator, ':');
                    try writeModelValueJson(out, allocator, f.value);
                }
                try out.append(allocator, '}');
            },
        }
    }

    fn jsonValueToModelValue(allocator: Allocator, jv: std.json.Value) !Value {
        return jsonValueToModelValueDepth(allocator, jv, 0);
    }

    fn jsonValueToModelValueDepth(allocator: Allocator, jv: std.json.Value, depth: usize) !Value {
        if (depth > model.max_value_depth) return error.InvalidArgument;
        return switch (jv) {
            .null => .null,
            .bool => |b| .{ .boolean = b },
            .integer => |i| .{ .int64 = i },
            .float => |f| .{ .float64 = f },
            .number_string => |s| blk: {
                if (std.fmt.parseInt(i64, s, 10)) |iv| break :blk .{ .int64 = iv } else |_| {}
                if (std.fmt.parseFloat(f64, s)) |fv| break :blk .{ .float64 = fv } else |_| {}
                return error.InvalidArgument;
            },
            .string => |s| .{ .string = try allocator.dupe(u8, s) },
            .array => |arr| blk: {
                const elems = try allocator.alloc(Value, arr.items.len);
                var init_len: usize = 0;
                errdefer {
                    for (elems[0..init_len]) |el| el.deinit(allocator);
                    allocator.free(elems);
                }
                for (arr.items, 0..) |item, i| {
                    elems[i] = try jsonValueToModelValueDepth(allocator, item, depth + 1);
                    init_len += 1;
                }
                break :blk .{ .array = elems };
            },
            .object => |obj| blk: {
                // Decode lossless typed JSON wrappers when a single reserved `$` key is present.
                if (obj.count() == 1) {
                    if (obj.get("$ts")) |tv| {
                        const ts: i64 = switch (tv) {
                            .integer => |i| i,
                            .string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                            .number_string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                            else => return error.InvalidArgument,
                        };
                        break :blk .{ .timestamp = ts };
                    }
                    if (obj.get("$ref")) |rv| {
                        if (rv != .string) return error.InvalidArgument;
                        _ = Path.parse(rv.string) catch return error.InvalidArgument;
                        const dup = try allocator.dupe(u8, rv.string);
                        break :blk .{ .reference = .{ .bytes = dup } };
                    }
                    if (obj.get("$bytes")) |bv| {
                        if (bv != .string) return error.InvalidArgument;
                        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(bv.string) catch return error.InvalidArgument;
                        const out_bytes = try allocator.alloc(u8, dec_len);
                        errdefer allocator.free(out_bytes);
                        std.base64.standard.Decoder.decode(out_bytes, bv.string) catch return error.InvalidArgument;
                        break :blk .{ .bytes = out_bytes };
                    }
                    if (obj.get("$i64")) |iv| {
                        const i64_val: i64 = switch (iv) {
                            .integer => |i| i,
                            .string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                            .number_string => |s| std.fmt.parseInt(i64, s, 10) catch return error.InvalidArgument,
                            else => return error.InvalidArgument,
                        };
                        break :blk .{ .int64 = i64_val };
                    }
                    if (obj.get("$f64")) |fv| {
                        const f64_val: f64 = switch (fv) {
                            .float => |f| f,
                            .integer => |i| @floatFromInt(i),
                            .string => |s| parseSpecialOrFloat64(s) catch return error.InvalidArgument,
                            .number_string => |s| parseSpecialOrFloat64(s) catch return error.InvalidArgument,
                            else => return error.InvalidArgument,
                        };
                        break :blk .{ .float64 = f64_val };
                    }
                }

                const kvs = try allocator.alloc(Field, obj.count());
                var init_len: usize = 0;
                errdefer {
                    for (kvs[0..init_len]) |kv| {
                        allocator.free(kv.key);
                        kv.value.deinit(allocator);
                    }
                    allocator.free(kvs);
                }
                var it = obj.iterator();
                var idx: usize = 0;
                while (it.next()) |entry| {
                    const k = try allocator.dupe(u8, entry.key_ptr.*);
                    errdefer allocator.free(k);
                    const v = try jsonValueToModelValueDepth(allocator, entry.value_ptr.*, depth + 1);
                    kvs[idx] = .{ .key = k, .value = v };
                    idx += 1;
                    init_len += 1;
                }
                const built = try model.buildCanonicalObject(allocator, kvs);
                for (kvs) |kv| {
                    allocator.free(kv.key);
                    kv.value.deinit(allocator);
                }
                allocator.free(kvs);
                break :blk built;
            },
        };
    }

    fn parseSpecialOrFloat64(s: []const u8) error{InvalidArgument}!f64 {
        if (std.ascii.eqlIgnoreCase(s, "nan")) return std.math.nan(f64);
        if (std.ascii.eqlIgnoreCase(s, "infinity") or std.ascii.eqlIgnoreCase(s, "+infinity") or
            std.ascii.eqlIgnoreCase(s, "inf") or std.ascii.eqlIgnoreCase(s, "+inf"))
        {
            return std.math.inf(f64);
        }
        if (std.ascii.eqlIgnoreCase(s, "-infinity") or std.ascii.eqlIgnoreCase(s, "-inf")) {
            return -std.math.inf(f64);
        }
        return std.fmt.parseFloat(f64, s) catch return error.InvalidArgument;
    }

    fn getJsonOptStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
        const v = obj.get(key) orelse return null;
        if (v == .string) return v.string;
        return null;
    }

    // Canonical `isAdminAuth` is defined at module scope (`http_ws.isAdminAuth`).

    pub fn loadJwksFromUrl(self: *ServerRuntime, url: []const u8) void {
        self.jwks_fetcher.mutex.lockUncancelable(self.io);
        defer self.jwks_fetcher.mutex.unlock(self.io);
        _ = jwks_fetcher_mod.loadJwksIntoCache(
            self.allocator,
            self.io,
            &self.jwks_fetcher.jwks,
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

    fn checkWarnSchemasLocked(self: *ServerRuntime, path: Path, payload: Value) void {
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

    fn handleAuthReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
    ) ![]u8 {
        var pos: usize = 0;
        const token = wire.readBytesSlice(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AuthReq", "");
        };

        if (token.len == 0 and self.config.allow_anonymous_dev) {
            if (ws_conn) |conn| {
                self.revokeWsConnSubscriptions(conn);
                if (conn.auth) |old| old.deinit(self.allocator);
                conn.auth = null;
                conn.setAuthExp(null);
                _ = conn.auth_generation.fetchAdd(1, .acq_rel);
            }
            const sec_ver = self.security_tracker.currentVersion();
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(allocator);
            try out.append(allocator, 0);
            try wire.writeBytes(&out, allocator, "");
            try wire.writeU64Le(&out, allocator, sec_ver);
            return wire.encodeFrame(allocator, .auth_resp, 0, request_id, out.items);
        }

        const sec_ver = self.security_tracker.currentVersion();
        const auth_ctx = self.validateJwt(token, sec_ver) catch |err| {
            const msg = @errorName(err);
            return encodeErrorFrame(allocator, request_id, .permission_denied, "JWT validation failed", msg);
        };
        errdefer auth_ctx.deinit(self.allocator);

        const subject_dup = try allocator.dupe(u8, auth_ctx.uid);
        defer allocator.free(subject_dup);

        if (ws_conn) |conn| {
            const exp_sec: ?i64 = auth_ctx.effectiveExpSec();
            const cloned = try auth_ctx.clone(self.allocator);
            auth_ctx.deinit(self.allocator);

            const same_identity = if (conn.auth) |old| sameAuthIdentity(old, cloned) else false;
            if (conn.auth) |old| old.deinit(self.allocator);
            conn.auth = cloned;
            conn.setAuthExp(exp_sec);

            if (!same_identity) {
                // Cross-subject or tenant change: terminate all prior-identity subscriptions.
                _ = conn.auth_generation.fetchAdd(1, .acq_rel);
                self.revokeWsConnSubscriptions(conn);
            } else {
                // Explicit same-subject refresh: rebind active subscriptions with refreshed claims & exp.
                self.rebindWsConnSubscriptions(conn, cloned);
            }
        } else {
            auth_ctx.deinit(self.allocator);
        }

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.append(allocator, 1);
        try wire.writeBytes(&out, allocator, subject_dup);
        try wire.writeU64Le(&out, allocator, sec_ver);
        return wire.encodeFrame(allocator, .auth_resp, 0, request_id, out.items);
    }

    fn handleQueryReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };

        var dec = decodeQueryPayload(allocator, payload) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed QueryReq", "");
        };
        defer dec.deinit(allocator);

        // Linearizable ReadIndex barrier when Raft consensus is active (P0-E)
        if (self.raft_engine) |re| {
            const gid: u32 = if (re.groupCount() > 1) blk_g: {
                self.lockEngineShared();
                const pid_res = if (dec.exact_get) blk_p: {
                    if (self.boundaries.resolve(allocator, dec.ast.collection_path)) |r| {
                        defer r.deinit(allocator);
                        break :blk_p allocator.dupe(u8, r.partition_id) catch null;
                    } else |_| break :blk_p null;
                } else (self.boundaries.resolveCollectionPartition(allocator, dec.ast.collection_path) catch null);
                self.unlockEngineShared();
                if (pid_res) |pid| {
                    defer allocator.free(pid);
                    break :blk_g re.groupForPartition(pid);
                }
                break :blk_g 0;
            } else 0;

            const barrier = re.awaitLinearizableRead(gid, 3000) catch |err| {
                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
            };
            switch (barrier) {
                .ready => {},
                .not_leader => |hint| {
                    var hbuf: [32]u8 = undefined;
                    const hstr = if (hint) |lid| std.fmt.bufPrint(&hbuf, "leader_id={d}", .{lid}) catch "" else "";
                    return encodeErrorFrame(allocator, request_id, .not_leader, "not raft leader", hstr);
                },
                .timeout => return encodeErrorFrame(allocator, request_id, .internal_error, "linearizable read barrier timeout", ""),
            }
        }

        self.lockEngineShared();
        defer self.unlockEngineShared();

        const epoch = self.partition_engine.databaseEpoch();
        const query_budget = CostBudget{
            .unindexed_scan_threshold = self.config.unindexed_scan_threshold,
        };

        if (dec.exact_get) {
            const start_ns = self.clock.clock().nowNs();
            const read_snap_seq = self.lsm.latestSeq();
            const got = self.partition_engine.getWithMetadata(allocator, dec.ast.collection_path, auth, read_snap_seq) catch |err| switch (err) {
                error.PermissionDenied => return encodeErrorFrame(allocator, request_id, .permission_denied, "permission denied", ""),
                error.NoMatchingBoundary => return encodeErrorFrame(allocator, request_id, .invalid_path, "no matching boundary", ""),
                else => return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
            };
            defer got.deinit(allocator);

            const snap_rev = if (got.partition_id.len > 0) (self.partition_engine.currentRevision(got.partition_id, read_snap_seq) catch 0) else 0;

            var items_buf: [1]RecordEnvelope = undefined;
            var items_len: usize = 0;
            if (got.found) {
                items_buf[0] = .{
                    .partition_id = got.partition_id,
                    .path = dec.ast.collection_path,
                    .revision = got.revision,
                    .generation = got.generation,
                    .deleted = false,
                    .payload = got.value,
                };
                items_len = 1;
            }

            const refs = if (items_len == 1 and dec.ast.include_refs.len > 0 and got.value == .object)
                try query.RefResolver.resolveIncludedRefs(allocator, &self.partition_engine, items_buf[0..1], dec.ast.include_refs, auth, read_snap_seq)
            else
                try allocator.alloc(query.RefResult, 0);
            defer query.RefResolver.freeResults(allocator, refs);

            const end_ns = self.clock.clock().nowNs();
            const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            self.metrics.recordQueryWithLatency(self.io, lat_us, 1, items_len);

            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.resize(allocator, wire.header_size);
            try encodeQueryRespPayload(&out, allocator, snap_rev, epoch, items_len, items_buf[0..items_len], null, refs);
            return finishWireFrameInPlace(&out, allocator, .query_resp, 0, request_id);
        }

        const outcome = try Executor.execute(allocator, &self.partition_engine, dec.ast, auth, query_budget);
        defer outcome.deinit(allocator);

        switch (outcome) {
            .err => |fail| {
                const detail = if (fail.suggested_index) |si| try formatSuggestedIndexJson(allocator, si) else try allocator.dupe(u8, "");
                defer allocator.free(detail);
                return encodeErrorFrame(allocator, request_id, fail.code, fail.message, detail);
            },
            .ok => |res| {
                self.metrics.recordQueryWithLatency(self.io, res.explain.elapsed_us, res.explain.records_scanned, res.explain.results_returned);
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.resize(allocator, wire.header_size);
                try encodeQueryRespPayload(
                    &out,
                    allocator,
                    res.snapshot_revision,
                    epoch,
                    res.count,
                    res.items,
                    res.next_page_cursor,
                    res.included_refs,
                );
                return finishWireFrameInPlace(&out, allocator, .query_resp, 0, request_id);
            },
        }
    }

    fn handleExplainReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };

        var dec = decodeQueryPayload(allocator, payload) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed ExplainReq", "");
        };
        defer dec.deinit(allocator);

        if (self.raft_engine != null) {
            const part_opt = self.resolvePartitionForPathAlloc(allocator, dec.ast.collection_path, dec.exact_get);
            defer if (part_opt) |p| allocator.free(p);
            if (try self.ensureLinearizableReadForPartition(allocator, request_id, part_opt)) |err_frame| {
                return err_frame;
            }
        }

        self.lockEngineShared();
        defer self.unlockEngineShared();

        const query_budget = CostBudget{
            .unindexed_scan_threshold = self.config.unindexed_scan_threshold,
        };
        const outcome = try Executor.execute(allocator, &self.partition_engine, dec.ast, auth, query_budget);
        defer outcome.deinit(allocator);

        switch (outcome) {
            .err => |fail| {
                const detail = if (fail.suggested_index) |si| try formatSuggestedIndexJson(allocator, si) else try allocator.dupe(u8, "");
                defer allocator.free(detail);
                return encodeErrorFrame(allocator, request_id, fail.code, fail.message, detail);
            },
            .ok => |res| {
                const caller_is_admin = if (auth) |a| isAdminAuth(a) else self.config.allow_anonymous_dev;
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(allocator);
                if (caller_is_admin) {
                    try out.append(allocator, @backingInt(res.explain.plan_kind));
                    if (res.explain.index_id) |iid| {
                        try out.append(allocator, 1);
                        try wire.writeU32Le(&out, allocator, iid);
                    } else {
                        try out.append(allocator, 0);
                    }
                    try wire.writeBytes(&out, allocator, res.explain.index_name orelse "");
                    try wire.writeU64Le(&out, allocator, res.explain.records_scanned);
                    try wire.writeU64Le(&out, allocator, res.explain.results_returned);
                    try wire.writeU64Le(&out, allocator, res.explain.rls_filtered);
                    try wire.writeU64Le(&out, allocator, res.explain.elapsed_us);
                    try wire.writeU64Le(&out, allocator, res.explain.estimated_cost);
                } else {
                    // Redact forbidden-row-influenced diagnostics for non-admin callers
                    // so hidden records cannot act as an existence/count oracle.
                    try out.append(allocator, @backingInt(query.PlanKind.primary_scan));
                    try out.append(allocator, 0);
                    try wire.writeBytes(&out, allocator, "");
                    try wire.writeU64Le(&out, allocator, res.explain.results_returned);
                    try wire.writeU64Le(&out, allocator, res.explain.results_returned);
                    try wire.writeU64Le(&out, allocator, 0);
                    try wire.writeU64Le(&out, allocator, 0);
                    try wire.writeU64Le(&out, allocator, 0);
                }
                return wire.encodeFrame(allocator, .explain_resp, 0, request_id, out.items);
            },
        }
    }

    /// Executes a single-node mutation using Leader-Follower Group Commit so concurrent
    /// WebSocket writers share a single WAL `fsync` while preserving strict linearizability
    /// and durability (no client receives an ACK until its WAL frame is fsynced).
    fn executeMutateSingleNode(
        self: *ServerRuntime,
        env: MutationEnvelope,
        auth: ?AuthContext,
        start_ns: i64,
    ) anyerror!partition.MutateOutcome {
        var waiter = MutateWaiter{
            .env = env,
            .auth = auth,
            .start_ns = start_ns,
            .estimated_bytes = estimateMutationEnvelopeBytes(env),
        };

        self.gc_mutex.lockUncancelable(self.io);
        self.gc_queue.append(self.allocator, &waiter) catch |err| {
            self.gc_mutex.unlock(self.io);
            return err;
        };
        if (self.gc_leader_waiting_coalesce and self.gc_queue.items.len >= 2) {
            self.gc_cond.signal(self.io);
        }

        while (!waiter.done) {
            if (!self.gc_leader_active and self.gc_queue.items.len > 0 and self.gc_queue.items[0] == &waiter) {
                self.gc_leader_active = true;
                break;
            }
            waiter.cond.waitUncancelable(self.io, &self.gc_mutex);
        }

        if (waiter.done) {
            self.gc_mutex.unlock(self.io);
            return waiter.result.?;
        }

        // Adaptive 0-ns-at-1c coalescing: only wait briefly when the prior batch saw >1 concurrent
        // writers and the queue currently holds only ourselves, breaking early if another writer arrives.
        if (self.gc_queue.items.len == 1 and self.gc_prev_batch_len > 1) {
            self.gc_leader_waiting_coalesce = true;
            self.gc_cond.waitTimeout(self.io, &self.gc_mutex, .{
                .duration = .{
                    .raw = std.Io.Duration.fromNanoseconds(80_000),
                    .clock = .awake,
                },
            }) catch {};
            self.gc_leader_waiting_coalesce = false;
        }

        // We are the elected group-commit leader: drain up to 64 queued waiters bounded by the
        // aggregate payload byte budget (always taking at least 1 writer, including `&waiter`).
        var batch_buf: [64]*MutateWaiter = undefined;
        const max_take = @min(self.gc_queue.items.len, batch_buf.len);
        var batch_len: usize = 0;
        var batch_bytes: usize = 0;
        for (self.gc_queue.items[0..max_take]) |w| {
            if (batch_len > 0 and batch_bytes +| w.estimated_bytes > max_coalesced_batch_bytes) {
                break;
            }
            batch_buf[batch_len] = w;
            batch_len += 1;
            batch_bytes +|= w.estimated_bytes;
        }
        const remaining = self.gc_queue.items.len - batch_len;
        if (remaining > 0) {
            std.mem.copyForwards(*MutateWaiter, self.gc_queue.items[0..remaining], self.gc_queue.items[batch_len..]);
        }
        self.gc_queue.items.len = remaining;
        self.gc_prev_batch_len = batch_len;
        self.gc_mutex.unlock(self.io);

        const batch = batch_buf[0..batch_len];

        // --- PHASE 1 (Apply under exclusive `engine_rwlock`, ZERO `fdatasync`!) ---
        // Serializes in-memory mutations with applied visibility (preserving OCC, receipts, and
        // causal revisions across pipelined batches) and detaches the coalesced WAL buffer.
        self.lockEngineExclusive();
        var committed_count: usize = 0;
        var detach_err: ?anyerror = null;
        var wal_ticket: ?zdb_core.storage.wal.WalFlushTicket = null;
        var has_active_subs = false;
        var ft_pids_buf: [64][]u8 = undefined;
        var ft_pids_len: usize = 0;
        defer {
            for (ft_pids_buf[0..ft_pids_len]) |pid| self.allocator.free(pid);
        }
        {
            const prev_sync = self.partition_engine.sync_wal;
            const prev_defer = self.partition_engine.defer_wal_sync;
            const prev_defer_ft = self.partition_engine.defer_fulltext_catchup;
            defer {
                self.partition_engine.defer_wal_sync = prev_defer;
                self.partition_engine.defer_fulltext_catchup = prev_defer_ft;
            }

            const has_builtin_ft = self.partition_engine.auto_fulltext_enabled and
                self.partition_engine.fulltext_index == null and
                self.partition_engine.hasActiveFulltextDef();

            const applied_guard = self.lsm.beginAppliedVisibility();
            defer applied_guard.deinit();

            if (prev_sync) {
                self.partition_engine.defer_wal_sync = true;
                if (has_builtin_ft) {
                    self.partition_engine.defer_fulltext_catchup = true;
                }
                self.lsm.beginWalPipelineBatch();
            }
            defer if (prev_sync) self.lsm.abortWalPipelineBatch();

            for (batch) |w| {
                if (w.env.op != .delete and w.env.op != .tx) {
                    self.checkWarnSchemasLocked(w.env.path, w.env.payload);
                }
                const prev_commits = self.partition_engine.commit_count;
                w.result = self.partition_engine.mutate(w.env, w.auth);
                if (self.partition_engine.commit_count > prev_commits) {
                    committed_count += 1;
                    if (prev_sync and has_builtin_ft and ft_pids_len < ft_pids_buf.len) {
                        var resolved_opt: ?model.path.ResolvedBoundary = null;
                        defer if (resolved_opt) |r| r.deinit(self.allocator);
                        const pid_slice: ?[]const u8 = if (w.env.op == .tx)
                            (if (w.env.tx) |tx| tx.partition_id else null)
                        else blk_p: {
                            resolved_opt = self.boundaries.resolve(self.allocator, w.env.path) catch null;
                            break :blk_p if (resolved_opt) |r| r.partition_id else null;
                        };
                        if (pid_slice) |pid| {
                            var dup_found = false;
                            for (ft_pids_buf[0..ft_pids_len]) |existing| {
                                if (std.mem.eql(u8, existing, pid)) {
                                    dup_found = true;
                                    break;
                                }
                            }
                            if (!dup_found) {
                                if (self.allocator.dupe(u8, pid)) |owned_pid| {
                                    ft_pids_buf[ft_pids_len] = owned_pid;
                                    ft_pids_len += 1;
                                } else |_| {}
                            }
                        }
                    }
                }
            }

            if (prev_sync and (committed_count > 0 or self.lsm.wal.coalesce_buf.items.len > 0)) {
                if (self.lsm.detachPendingWal(@intCast(committed_count))) |ticket| {
                    wal_ticket = ticket;
                } else |err| {
                    detach_err = err;
                    self.lsm.setPoisoned();
                }
            }

            has_active_subs = self.realtime_engine.activeCount() > 0;
            self.gc_batch_count +%= 1;
        }
        self.unlockEngineExclusive();

        // Note: `engine_rwlock` is released BEFORE Phase 2 `fdatasync` so concurrent readers NEVER
        // stall on disk sync, while `gc_leader_active` remains held through Phase 2 so all writers
        // arriving during the ~0.5 ms `fdatasync` coalesce into ONE full batch instead of spawning
        // N solo 1-write `fdatasync`s behind `wal_io_mutex`.

        // --- PHASE 2 (Durable WAL `pwriteAll + fdatasync`, ZERO `engine_rwlock` held!) ---
        var sync_failed = (detach_err != null);
        if (detach_err) |derr| {
            for (batch) |w| {
                if (w.result) |res| {
                    if (res) |outcome| {
                        if (outcome == .ok) {
                            outcome.deinit(self.allocator);
                            w.result = derr;
                        }
                    } else |_| {}
                }
            }
        } else if (wal_ticket) |*ticket| {
            self.lsm.syncDetachedWal(ticket) catch |sync_err| {
                sync_failed = true;
                self.lsm.setPoisoned();
                for (batch) |w| {
                    if (w.result) |res| {
                        if (res) |outcome| {
                            if (outcome == .ok) {
                                outcome.deinit(self.allocator);
                                w.result = sync_err;
                            }
                        } else |_| {}
                    }
                }
            };
        }

        // Deferred built-in fulltext catch-up strictly AFTER Phase 2 durability succeeds (K5 / Astra F11),
        // so concurrent durable fulltext queries never observe uncommitted Phase 1 state or miss a still-durable doc!
        if (!sync_failed and committed_count > 0 and ft_pids_len > 0) {
            self.lockEngineExclusive();
            defer self.unlockEngineExclusive();
            if (self.partition_engine.auto_fulltext_enabled and
                self.partition_engine.fulltext_index == null and
                self.partition_engine.hasActiveFulltextDef())
            {
                for (ft_pids_buf[0..ft_pids_len]) |pid| {
                    self.partition_engine.catchUpBuiltInFulltext(pid) catch {};
                }
            }
        }

        // Lock-free atomic health snapshot update after Phase 2 completes
        if (sync_failed) {
            self.ready_atomic.store(false, .release);
        } else if (committed_count > 0) {
            const dseq = self.lsm.latestDurableSeq();
            var cur_cached = self.cached_seq_atomic.load(.monotonic);
            while (dseq > cur_cached) {
                cur_cached = self.cached_seq_atomic.cmpxchgWeak(cur_cached, dseq, .release, .monotonic) orelse break;
            }
        }

        // Snapshot per-waiter metric inputs into stack arrays BEFORE waking followers (prevents UAF).
        var ok_starts: [64]i64 = undefined;
        var ok_offline: [64]bool = undefined;
        var ok_count: usize = 0;
        for (batch) |w| {
            if (w.result) |res| {
                if (res) |outcome| {
                    if (outcome == .ok) {
                        ok_starts[ok_count] = w.start_ns;
                        ok_offline[ok_count] = w.env.base_revision > 0;
                        ok_count += 1;
                    }
                } else |_| {}
            }
        }

        // Immediately mark completed waiters done, signal each follower individually, release
        // leadership, and wake the next coalesced batch head BEFORE metrics & realtime broadcast.
        self.gc_mutex.lockUncancelable(self.io);
        for (batch) |w| {
            w.done = true;
            if (w != &waiter) {
                w.cond.signal(self.io);
            }
        }
        self.gc_leader_active = false;
        if (self.gc_queue.items.len > 0) {
            self.gc_queue.items[0].cond.signal(self.io);
        }
        self.gc_mutex.unlock(self.io);

        // Record lock-free commit metrics after waking followers.
        if (ok_count > 0) {
            const end_ns = self.clock.clock().nowNs();
            for (0..ok_count) |i| {
                const lat_us: u64 = if (end_ns > ok_starts[i]) @intCast(@divTrunc(end_ns - ok_starts[i], 1000)) else 0;
                self.metrics.recordCommit(self.io, lat_us);
                if (ok_offline[i]) {
                    self.metrics.recordOfflineReplay(self.io, lat_us);
                }
            }
        }

        // Broadcast pending realtime deltas strictly AFTER Phase 2 fdatasync succeeds!
        if (ok_count > 0 and has_active_subs and !sync_failed) {
            self.broadcastPendingDeltas();
        }

        return waiter.result.?;
    }

    fn handleMutateReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };

        const env = decodeMutationEnvelope(allocator, payload) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed MutateReq", "");
        };
        defer freeDecodedMutationEnvelope(allocator, env);

        const start_ns = self.clock.clock().nowNs();
        const is_raft = self.raft_engine != null;
        const outcome: partition.MutateOutcome = if (self.raft_engine) |re| blk: {
            self.lockEngineShared();
            const min_schema_ver = self.partition_engine.currentSchemaVersion();
            const gid: u32 = if (re.groupCount() > 1) blk_g: {
                const resolved_res = self.boundaries.resolve(allocator, env.path);
                if (resolved_res) |resolved| {
                    defer resolved.deinit(allocator);
                    break :blk_g re.groupForPartition(resolved.partition_id);
                } else |_| break :blk_g 0;
            } else 0;
            self.unlockEngineShared();
            const wait_res = re.proposeAndAwaitCommandOnGroup(gid, .{ .mutate = .{
                .env = env,
                .auth = auth,
                .min_schema_version = min_schema_ver,
            } }, 5000) catch |err| {
                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
            };
            switch (wait_res) {
                .committed => |o| break :blk o,
                .not_leader => |hint| {
                    var hbuf: [32]u8 = undefined;
                    const hstr = if (hint) |lid| std.fmt.bufPrint(&hbuf, "leader_id={d}", .{lid}) catch "" else "";
                    return encodeErrorFrame(allocator, request_id, .not_leader, "not raft leader", hstr);
                },
                .timeout => return encodeErrorFrame(allocator, request_id, .internal_error, "raft proposal timeout", ""),
            }
        } else self.executeMutateSingleNode(env, auth, start_ns) catch |err| {
            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
        };
        defer outcome.deinit(self.allocator);

        switch (outcome) {
            .err => |code| return encodeErrorFrame(allocator, request_id, code, code.name(), ""),
            .ok => |receipt| {
                if (is_raft) {
                    const end_ns = self.clock.clock().nowNs();
                    const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
                    self.metrics.recordCommit(self.io, lat_us);
                    if (env.base_revision > 0) {
                        self.metrics.recordOfflineReplay(self.io, lat_us);
                    }
                    self.broadcastPendingDeltas();
                }

                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.resize(allocator, wire.header_size);
                try wire.encodeMutationReceipt(&out, allocator, receipt);
                return finishWireFrameInPlace(&out, allocator, .mutate_resp, 0, request_id);
            },
        }
    }

    fn handleTxReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };

        var dec = decodeTxReq(allocator, payload) catch |err| switch (err) {
            error.BatchLimitExceeded => return encodeErrorFrame(allocator, request_id, .batch_limit_exceeded, "transaction limit exceeded", ""),
            else => return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed TxReq", ""),
        };
        defer dec.deinit(allocator);

        const start_ns = self.clock.clock().nowNs();
        const is_raft = self.raft_engine != null;
        const outcome: partition.MutateOutcome = if (self.raft_engine) |re| blk: {
            const gid: u32 = if (re.groupCount() > 1 and dec.env.tx != null)
                re.groupForPartition(dec.env.tx.?.partition_id)
            else
                0;
            self.lockEngineShared();
            const min_schema_ver = self.partition_engine.currentSchemaVersion();
            self.unlockEngineShared();
            const wait_res = re.proposeAndAwaitCommandOnGroup(gid, .{ .mutate = .{
                .env = dec.env,
                .auth = auth,
                .min_schema_version = min_schema_ver,
            } }, 5000) catch |err| {
                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
            };
            switch (wait_res) {
                .committed => |o| break :blk o,
                .not_leader => |hint| {
                    var hbuf: [32]u8 = undefined;
                    const hstr = if (hint) |lid| std.fmt.bufPrint(&hbuf, "leader_id={d}", .{lid}) catch "" else "";
                    return encodeErrorFrame(allocator, request_id, .not_leader, "not raft leader", hstr);
                },
                .timeout => return encodeErrorFrame(allocator, request_id, .internal_error, "raft proposal timeout", ""),
            }
        } else self.executeMutateSingleNode(dec.env, auth, start_ns) catch |err| {
            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
        };
        defer outcome.deinit(self.allocator);

        switch (outcome) {
            .err => |code| return encodeErrorFrame(allocator, request_id, code, code.name(), ""),
            .ok => |receipt| {
                if (is_raft) {
                    const end_ns = self.clock.clock().nowNs();
                    const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
                    self.metrics.recordCommit(self.io, lat_us);
                    self.broadcastPendingDeltas();
                }

                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.resize(allocator, wire.header_size);
                try wire.encodeMutationReceipt(&out, allocator, receipt);
                return finishWireFrameInPlace(&out, allocator, .tx_resp, 0, request_id);
            },
        }
    }

    fn handleSubscribeReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const conn = ws_conn orelse {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "subscribe requires WebSocket connection", "");
        };
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };
        if (conn.subCount() >= self.config.ws_max_subs_per_conn) {
            return encodeErrorFrame(allocator, request_id, .batch_limit_exceeded, "max subscriptions per connection exceeded", "");
        }

        var pos: usize = 0;
        const raw_path = wire.readBytesSlice(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SubscribeReq", "");
        };
        const path = Path.parse(raw_path) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_path, "invalid subscription path", "");
        };
        if (pos >= payload.len) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "missing subscription kind", "");
        }
        const kind = std.enums.fromInt(SubscriptionKind, payload[pos]) orelse {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid subscription kind", "");
        };
        pos += 1;

        if (pos >= payload.len) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "missing cursor flag", "");
        }
        const has_cursor = payload[pos] != 0;
        pos += 1;

        var resume_cursor: ?wire.Cursor = null;
        defer if (resume_cursor) |c| c.deinit(allocator);
        if (has_cursor) {
            resume_cursor = wire.decodeCursor(payload, &pos, allocator) catch {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed Cursor", "");
            };
        }
        // Tolerate and validate optional trailing Class B/C query spec (`u8(1)` + filters/orderBy/limit/orGroups/fulltext)
        var sub_query_spec = decodeOptionalSubscribeQuerySpec(allocator, payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SubscribeReq query spec", "");
        };
        defer if (sub_query_spec) |*s| s.deinit(allocator);

        if (self.raft_engine != null) {
            const part_opt = self.resolvePartitionForPathAlloc(allocator, path, kind == .exact_path);
            defer if (part_opt) |p| allocator.free(p);
            if (try self.ensureLinearizableReadForPartition(allocator, request_id, part_opt)) |err_frame| {
                return err_frame;
            }
        }

        const is_query_sub = if (sub_query_spec) |s|
            (s.filters.len > 0 or s.order_by.len > 0 or s.limit != null or s.or_groups.len > 0 or s.fulltext != null or s.count_only)
        else
            false;

        var or_groups_const: std.ArrayList([]const wire.QueryFilter) = .empty;
        defer or_groups_const.deinit(allocator);
        if (sub_query_spec) |s| {
            for (s.or_groups) |grp| {
                try or_groups_const.append(allocator, grp);
            }
        }

        self.lockEngineExclusiveDrained();
        if (self.realtime_engine.backpressure.connections.get(conn.id) == null) {
            self.realtime_engine.registerConnection(conn.id, "default") catch |err| {
                self.unlockEngineExclusive();
                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
            };
        }
        const outcome = (if (is_query_sub) blk_q: {
            const spec = sub_query_spec.?;
            const ast = QueryAst{
                .collection_path = path,
                .filters = spec.filters,
                .or_groups = or_groups_const.items,
                .fulltext = spec.fulltext,
                .order_by = spec.order_by,
                .limit = spec.limit,
                .count_only = spec.count_only,
            };
            break :blk_q self.realtime_engine.subscribeQuery(conn.id, ast, auth, resume_cursor);
        } else self.realtime_engine.subscribeClassA(conn.id, path, kind, auth, resume_cursor)) catch |err| {
            self.unlockEngineExclusive();
            const code: ErrorCode = switch (err) {
                error.IndexRequired => .index_required,
                error.QueryTooExpensive => .query_too_expensive,
                error.TooManyPartitions => .too_many_partitions,
                error.PermissionDenied => .permission_denied,
                error.MaxSubscriptionsExceeded => .batch_limit_exceeded,
                else => .internal_error,
            };
            return encodeErrorFrame(allocator, request_id, code, @errorName(err), "");
        };
        self.unlockEngineExclusive();
        defer outcome.deinit(self.allocator);

        switch (outcome) {
            .resync => |sig| {
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(allocator);
                try wire.writeU64Le(&out, allocator, 0);
                try wire.writeU16Le(&out, allocator, @backingInt(sig.code));
                try out.append(allocator, @backingInt(sig.reason));
                try wire.writeBytes(&out, allocator, sig.message);
                return wire.encodeFrame(allocator, .subscribe_resync, 0, request_id, out.items);
            },
            .ok => |ack| {
                try conn.addSubId(ack.subscription_id, self.allocator);
                self.refreshEngineMetrics();

                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(allocator);
                try wire.writeU64Le(&out, allocator, ack.subscription_id);
                try wire.encodeCursor(&out, allocator, ack.cursor);
                try wire.writeU32Le(&out, allocator, @intCast(ack.snapshot.len));
                for (ack.snapshot) |rec| {
                    try encodeWireRecordEnvelope(&out, allocator, rec);
                }
                const total_deltas = ack.deltas.len + ack.view_deltas.len;
                try wire.writeU32Le(&out, allocator, @intCast(total_deltas));
                for (ack.deltas) |ev| {
                    try encodeWireChangeEvent(&out, allocator, ev);
                }
                for (ack.view_deltas) |vd| {
                    const ev = try realtime.viewDeltaToChangeEvent(allocator, vd, ack.cursor.partition_id);
                    defer ev.deinit(allocator);
                    try encodeWireChangeEvent(&out, allocator, ev);
                }
                return wire.encodeFrame(allocator, .subscribe_ack, 0, request_id, out.items);
            },
        }
    }

    fn handleUnsubscribeReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        _ = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };
        const conn = ws_conn orelse {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "unsubscribe requires owning WebSocket connection", "");
        };
        var pos: usize = 0;
        const sub_id = wire.readU64Le(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed UnsubscribeReq", "");
        };
        if (conn.removeSubId(sub_id)) {
            self.lockEngineExclusiveDrained();
            _ = self.realtime_engine.unsubscribe(sub_id);
            self.unlockEngineExclusive();
            self.refreshEngineMetrics();
        }

        var out: [8]u8 = undefined;
        std.mem.writeInt(u64, &out, sub_id, .little);
        return wire.encodeFrame(allocator, .pong, 0, request_id, &out);
    }

    fn handleSyncPullReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };

        var pos: usize = 0;
        const part_id = wire.readBytesSlice(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SyncPullReq", "");
        };
        const after_rev = wire.readU64Le(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SyncPullReq", "");
        };
        var expected_epoch: ?u64 = null;
        if (pos < payload.len) {
            const has_ep = payload[pos] != 0;
            pos += 1;
            if (has_ep) {
                expected_epoch = wire.readU64Le(payload, &pos) catch {
                    return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SyncPullReq epoch", "");
                };
            }
        }
        var after_ordinal: ?u32 = null;
        if (pos < payload.len) {
            const has_ord = payload[pos] != 0;
            pos += 1;
            if (has_ord) {
                after_ordinal = wire.readU32Le(payload, &pos) catch {
                    return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SyncPullReq ordinal", "");
                };
            }
        }

        if (self.raft_engine != null) {
            if (try self.ensureLinearizableReadForPartition(allocator, request_id, part_id)) |err_frame| {
                return err_frame;
            }
        }

        var filtered: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (filtered.items) |fev| fev.deinit(allocator);
            filtered.deinit(allocator);
        }

        var cur_epoch: u64 = 0;
        var resp_rev: u64 = 0;
        var gc_floor: u64 = 0;
        var cur_sec_ver: u64 = 0;
        var has_more: bool = false;
        var last_ordinal: u32 = std.math.maxInt(u32);

        {
            self.lockEngineShared();
            defer self.unlockEngineShared();

            cur_epoch = self.partition_engine.databaseEpoch();
            if (expected_epoch) |ee| {
                if (ee != cur_epoch) {
                    return encodeErrorFrame(allocator, request_id, .force_resync, "database_epoch changed", "");
                }
            }

            const cur_rev = try self.partition_engine.currentRevision(part_id, null);
            gc_floor = try self.partition_engine.gcFloorRevision(part_id, null);
            cur_sec_ver = self.partition_engine.currentSecurityVersion();

            const scan_res = ChangeJournal.scanFromBoundedCursor(
                allocator,
                &self.lsm,
                part_id,
                after_rev,
                after_ordinal,
                null,
                .{},
            ) catch |err| switch (err) {
                error.CursorExpired => return encodeErrorFrame(allocator, request_id, .cursor_expired, "change journal retention expired", ""),
                else => return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
            };
            defer scan_res.deinit(allocator);

            // When truncated by scan budget, return the highest scanned (revision, ordinal) so the caller can
            // paginate forward without skipping events or holding `engine_mutex` across unbounded history.
            has_more = scan_res.truncated;
            resp_rev = if (scan_res.truncated) scan_res.last_revision else cur_rev;
            last_ordinal = if (scan_res.truncated) scan_res.last_ordinal else std.math.maxInt(u32);

            const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
            for (scan_res.events) |ev| {
                if (auth) |ctx| {
                    const exp_opt: ?i64 = ctx.effectiveExpSec();
                    // sync_pull enumerates partition-wide change history, so it MUST require `.list`
                    // authorization (never `.get`) and independently redact unauthorized `before_indexed_fields`.
                    const sanitized = try security.sanitizeOutboundChangeEvent(
                        allocator,
                        &self.rls,
                        .list,
                        ev,
                        ctx,
                        ctx.security_version,
                        cur_sec_ver,
                        self.membership_store.lookup(),
                        exp_opt,
                        now_sec,
                    ) orelse continue;
                    try filtered.append(allocator, sanitized);
                } else {
                    try filtered.append(allocator, try ev.clone(allocator));
                }
            }
        }

        // Wire serialization runs AFTER releasing `engine_mutex` so slow/large responses do not stall engine commits.
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try wire.writeU64Le(&out, allocator, cur_epoch);
        try wire.writeU64Le(&out, allocator, resp_rev);
        try wire.writeU64Le(&out, allocator, gc_floor);
        try wire.writeU64Le(&out, allocator, cur_sec_ver);
        try wire.writeU32Le(&out, allocator, @intCast(filtered.items.len));
        for (filtered.items) |ev| {
            try encodeWireChangeEvent(&out, allocator, ev);
        }
        try out.append(allocator, if (has_more) 1 else 0);
        try wire.writeU32Le(&out, allocator, last_ordinal);
        return wire.encodeFrame(allocator, .sync_pull_resp, 0, request_id, out.items);
    }

    fn handleAdminIndexReq(
        self: *ServerRuntime,
        allocator: Allocator,
        request_id: u32,
        payload: []const u8,
        ws_conn: ?*WsConnection,
        http_auth: ?AuthContext,
    ) ![]u8 {
        const auth = self.effectiveAuth(ws_conn, http_auth) catch {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        };
        if (auth) |a| {
            if (!isAdminAuth(a)) {
                return encodeErrorFrame(allocator, request_id, .permission_denied, "admin privileges required", "");
            }
        } else if (!self.config.allow_anonymous_dev) {
            return encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        }

        var pos: usize = 0;
        if (pos >= payload.len) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        }
        const action = payload[pos];
        pos += 1;
        const id = wire.readU32Le(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        };
        const name = wire.readBytesSlice(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        };
        const pat = wire.readBytesSlice(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        };
        if (pos + 2 > payload.len) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        }
        const kind = std.enums.fromInt(IndexKind, payload[pos]) orelse {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid IndexKind", "");
        };
        pos += 1;
        const state = std.enums.fromInt(IndexState, payload[pos]) orelse {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid IndexState", "");
        };
        pos += 1;
        const max_arr = wire.readU32Le(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        };
        const fcount = wire.readU32Le(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq", "");
        };
        checkDecodeCount(payload, pos, fcount, 5) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid AdminIndexReq field count", "");
        };

        var fields = try allocator.alloc(IndexField, fcount);
        defer allocator.free(fields);
        for (0..fcount) |i| {
            const fname = wire.readBytesSlice(payload, &pos) catch {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq field", "");
            };
            if (pos >= payload.len) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq dir", "");
            }
            const dir = std.enums.fromInt(SortDirection, payload[pos]) orelse {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid SortDirection", "");
            };
            pos += 1;
            fields[i] = .{ .name = fname, .direction = dir };
        }

        // Pre-validate AdminIndexReq BEFORE proposing to Raft (P0-5)
        if (action == 0) {
            if (pat.len == 0 or (id != 0 and name.len == 0)) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
            if (kind != .fulltext and fields.len == 0) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
            if (kind == .array_contains and fields.len != 1) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
        } else if (action == 1 or action == 2) {
            if (id == 0) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
        } else if (action != 3) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "unknown AdminIndex action", "");
        }

        const eff_max_arr: usize = if (max_arr > 0) max_arr else model.default_max_array_index_elements;
        var resolved_id: u32 = id;
        var auto_name_owned: ?[]u8 = null;
        defer if (auto_name_owned) |an| allocator.free(an);
        var already_exists_idempotent = false;

        if (action == 0 and id == 0 and self.raft_engine == null) {
            self.lockEngineShared();
            const probe_def = IndexDef{
                .id = 0,
                .name = name,
                .collection_pattern = pat,
                .kind = kind,
                .fields = fields,
                .state = state,
                .max_array_index_elements = eff_max_arr,
            };
            if (self.partition_engine.index_mgr.findMatchingIndex(probe_def) != null) {
                already_exists_idempotent = true;
            } else {
                resolved_id = self.partition_engine.index_mgr.nextAutoIndexId();
            }
            self.unlockEngineShared();

            if (!already_exists_idempotent and name.len == 0) {
                auto_name_owned = try std.fmt.allocPrint(allocator, "idx_{d}", .{resolved_id});
            }
        }
        const effective_name: []const u8 = auto_name_owned orelse name;

        // Replicate ALL index admin mutations (add, set_state, drop) via Raft Group 0 (P1-05, D5)
        // When `id == 0` in Raft mode, pass `id = 0` directly into Raft apply so auto-ID allocation is deterministic.
        if (self.raft_engine) |re| {
            if ((action == 0 and !already_exists_idempotent) or action == 1 or action == 2) {
                const cmd: zdb_core.consensus.RaftCommand = switch (action) {
                    0 => .{ .add_index = .{
                        .id = id,
                        .name = name,
                        .collection_pattern = pat,
                        .kind = kind,
                        .fields = fields,
                        .state = state,
                        .max_array_index_elements = eff_max_arr,
                    } },
                    1 => .{ .set_index_state = .{
                        .partition_id = partition.IndexManager.catalog_partition_id,
                        .index_id = resolved_id,
                        .state = state,
                    } },
                    2 => .{ .drop_index = .{ .index_id = resolved_id } },
                    else => unreachable,
                };
                const res = re.proposeAndAwaitAdminCommand(cmd, 5000) catch |err| switch (err) {
                    error.InvalidIndexDef, error.InvalidArgument, error.IndexIdConflict => return encodeErrorFrame(allocator, request_id, .invalid_argument, @errorName(err), ""),
                    error.IndexNotFound => return encodeErrorFrame(allocator, request_id, .not_found, "IndexNotFound", ""),
                    else => return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
                };
                switch (res) {
                    .applied => {},
                    .not_leader => |hint| {
                        var hbuf: [32]u8 = undefined;
                        const hstr = if (hint) |lid| std.fmt.bufPrint(&hbuf, "leader_id={d}", .{lid}) catch "" else "";
                        return encodeErrorFrame(allocator, request_id, .not_leader, "not raft leader", hstr);
                    },
                    .timeout => return encodeErrorFrame(allocator, request_id, .internal_error, "raft proposal timeout", ""),
                }
            }
        }

        var should_wake_builder = false;
        self.lockEngineExclusiveDrained();
        defer {
            self.unlockEngineExclusive();
            if (should_wake_builder) self.wakeIndexBuilder();
        }

        if (self.raft_engine != null and action == 0 and state == .building) {
            const probe_def = IndexDef{
                .id = id,
                .name = name,
                .collection_pattern = pat,
                .kind = kind,
                .fields = fields,
                .state = state,
                .max_array_index_elements = eff_max_arr,
            };
            const applied_def = if (id != 0)
                self.partition_engine.index_mgr.getIndex(id)
            else
                self.partition_engine.index_mgr.findMatchingIndex(probe_def);
            if (applied_def) |def_to_build| {
                if (def_to_build.state == .building) {
                    self.enqueueOnlineIndexBuildLocked(def_to_build, null) catch |err| {
                        return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                    };
                    should_wake_builder = true;
                }
            }
        }

        if (self.raft_engine == null and !already_exists_idempotent) {
            switch (action) {
                0 => {
                    var final_id = resolved_id;
                    var local_auto_name: ?[]u8 = null;
                    defer if (local_auto_name) |lan| allocator.free(lan);
                    if (id == 0) {
                        const probe_def = IndexDef{
                            .id = 0,
                            .name = effective_name,
                            .collection_pattern = pat,
                            .kind = kind,
                            .fields = fields,
                            .state = state,
                            .max_array_index_elements = eff_max_arr,
                        };
                        if (self.partition_engine.index_mgr.findMatchingIndex(probe_def) != null) {
                            already_exists_idempotent = true;
                        } else if (self.partition_engine.index_mgr.getIndex(final_id) != null) {
                            final_id = self.partition_engine.index_mgr.nextAutoIndexId();
                            if (name.len == 0) {
                                local_auto_name = try std.fmt.allocPrint(allocator, "idx_{d}", .{final_id});
                            }
                        }
                    }
                    if (!already_exists_idempotent) {
                        const final_name = local_auto_name orelse effective_name;
                        const new_def = IndexDef{
                            .id = final_id,
                            .name = final_name,
                            .collection_pattern = pat,
                            .kind = kind,
                            .fields = fields,
                            .state = state,
                            .max_array_index_elements = eff_max_arr,
                        };
                        self.partition_engine.index_mgr.addIndex(new_def) catch |err| {
                            return encodeErrorFrame(allocator, request_id, .invalid_argument, @errorName(err), "");
                        };
                        if (state == .ready) {
                            _ = self.partition_engine.backfillIndex(new_def) catch |err| {
                                _ = self.partition_engine.index_mgr.removeIndex(final_id);
                                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                            };
                        }
                        _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, new_def, self.partition_engine.sync_wal) catch |err| {
                            _ = self.partition_engine.index_mgr.removeIndex(final_id);
                            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                        };
                        if (state == .building) {
                            self.enqueueOnlineIndexBuildLocked(new_def, null) catch |err| {
                                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                            };
                            should_wake_builder = true;
                        }
                        self.refreshAtomicHealthSnapshotLocked();
                    }
                },
                1 => {
                    const prev = self.partition_engine.index_mgr.getIndex(resolved_id) orelse {
                        return encodeErrorFrame(allocator, request_id, .not_found, "IndexNotFound", "");
                    };
                    const prev_state = prev.state;
                    if (state == .ready and prev_state != .ready) {
                        var ready_def = prev;
                        ready_def.state = .ready;
                        _ = self.partition_engine.backfillIndex(ready_def) catch |err| {
                            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                        };
                    }
                    self.partition_engine.index_mgr.setIndexState(resolved_id, state) catch |err| {
                        return encodeErrorFrame(allocator, request_id, .not_found, @errorName(err), "");
                    };
                    if (self.partition_engine.index_mgr.getIndex(resolved_id)) |updated| {
                        _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, updated, self.partition_engine.sync_wal) catch |err| {
                            self.partition_engine.index_mgr.setIndexState(resolved_id, prev_state) catch {};
                            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                        };
                    }
                    self.refreshAtomicHealthSnapshotLocked();
                },
                2 => {
                    if (self.partition_engine.index_mgr.getIndex(resolved_id)) |existing| {
                        var dropping_def = existing;
                        dropping_def.state = .dropping;
                        self.partition_engine.index_mgr.setIndexState(resolved_id, .dropping) catch {};
                        _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, dropping_def, self.partition_engine.sync_wal) catch |err| {
                            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
                        };
                    }
                    self.refreshAtomicHealthSnapshotLocked();
                },
                3 => {}, // list only
                else => return encodeErrorFrame(allocator, request_id, .invalid_argument, "unknown AdminIndex action", ""),
            }
        }

        const defs = try self.partition_engine.index_mgr.listIndexesAlloc(allocator);
        defer allocator.free(defs);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        try out.append(allocator, 1);
        try wire.writeU32Le(&out, allocator, @intCast(defs.len));
        for (defs) |d| {
            try wire.writeU32Le(&out, allocator, d.id);
            try wire.writeBytes(&out, allocator, d.name);
            try wire.writeBytes(&out, allocator, d.collection_pattern);
            try out.append(allocator, @backingInt(d.kind));
            try out.append(allocator, @backingInt(d.state));
            try wire.writeU32Le(&out, allocator, @intCast(d.fields.len));
            for (d.fields) |f| {
                try wire.writeBytes(&out, allocator, f.name);
                try out.append(allocator, @backingInt(f.direction));
            }
        }
        return wire.encodeFrame(allocator, .admin_index_resp, 0, request_id, out.items);
    }

    /// Handles dynamic Admin RLS / Membership HTTP endpoints (`POST /admin/rls`,
    /// `POST /admin/memberships`, `DELETE /admin/memberships`).
    /// Replicates via Raft in multi-node Core mode, or persists atomically via `SecurityCatalog` in standalone mode.
    pub fn handleAdminSecurity(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        action_raw: u8,
        json_body: []const u8,
    ) !AdminHttpResult {
        const action = std.enums.fromInt(AdminSecurityAction, action_raw) orelse {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown admin action\"}"),
            };
        };

        const requires_admin = switch (action) {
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
            => true,
            .get_schema, .json_query, .json_mutate, .simulate_rls => false,
        };

        if (requires_admin) {
            if (auth_opt) |a| {
                if (!isAdminAuth(a)) {
                    return .{
                        .status_code = 403,
                        .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"admin privileges required\"}"),
                    };
                }
            } else if (!self.config.allow_anonymous_dev) {
                return .{
                    .status_code = 403,
                    .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}"),
                };
            }
        } else if (auth_opt == null and !self.config.allow_anonymous_dev) {
            return .{
                .status_code = 401,
                .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}"),
            };
        }

        switch (action) {
            .get_schema => return self.handleGetSchemaJson(allocator),
            .create_index => return self.handleAdminIndexHttp(allocator, auth_opt, "POST", "", json_body),
            .drop_index => return self.handleAdminIndexHttp(allocator, auth_opt, "DELETE", "", json_body),
            .upsert_schema_rule => return self.handleAdminSchemaRulesHttp(allocator, auth_opt, "POST", "", json_body),
            .delete_schema_rule => return self.handleAdminSchemaRulesHttp(allocator, auth_opt, "DELETE", "", json_body),
            .run_gc => return self.handleAdminGcHttp(allocator, auth_opt, json_body),
            .trigger_backup => return self.handleAdminBackupHttp(allocator, auth_opt, json_body),
            else => {},
        }

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}"),
            };
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}"),
            };
        }
        const obj = parsed.value.object;

        switch (action) {
            .get_schema, .create_index, .drop_index, .upsert_schema_rule, .delete_schema_rule, .run_gc, .trigger_backup => unreachable,
            .register_boundary => {
                const pat = getJsonOptStr(obj, "pattern") orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing pattern\"}"),
                    };
                };
                const psrc = getJsonOptStr(obj, "partition_source") orelse "default";
                const is_lit = if (obj.get("partition_is_literal")) |v| (v == .bool and v.bool) else false;
                const bvar = getJsonOptStr(obj, "bucket_var");
                const bcount: u32 = if (obj.get("bucket_count")) |v| blk_bc: {
                    if (v != .integer or v.integer < 0) {
                        return .{
                            .status_code = 400,
                            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid bucket_count\"}"),
                        };
                    }
                    break :blk_bc std.math.cast(u32, v.integer) orelse {
                        return .{
                            .status_code = 400,
                            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"bucket_count out of range\"}"),
                        };
                    };
                } else 0;

                // Validate boundary pattern syntax BEFORE replicating/persisting
                if (pat.len < 2 or pat[0] != '/' or pat[pat.len - 1] == '/' or psrc.len == 0) {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid boundary pattern\"}"),
                    };
                }

                // Replicate dynamic boundary via Raft Group 0 when consensus is enabled (P0-D)
                if (self.raft_engine) |re| {
                    const res = re.proposeAndAwaitAdminCommand(.{
                        .register_boundary = .{
                            .pattern = pat,
                            .partition_source = psrc,
                            .partition_is_literal = is_lit,
                            .bucket_var = bvar,
                            .bucket_count = bcount,
                        },
                    }, 5000) catch |err| switch (err) {
                        error.InvalidPattern => return .{
                            .status_code = 400,
                            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid boundary pattern\"}"),
                        },
                        else => return .{
                            .status_code = 500,
                            .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}"),
                        },
                    };
                    switch (res) {
                        .applied => {},
                        .not_leader => return .{
                            .status_code = 503,
                            .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                        },
                        .timeout => return .{
                            .status_code = 504,
                            .body = try allocator.dupe(u8, "{\"error\":\"timeout\",\"message\":\"raft boundary replication timeout\"}"),
                        },
                    }
                } else {
                    self.lockEngineExclusiveDrained();
                    defer self.unlockEngineExclusive();
                    // Validate by parsing in a scratch registry BEFORE persisting to LSM
                    var check_reg = model.BoundaryRegistry.init(allocator);
                    defer check_reg.deinit();
                    check_reg.addRule(pat, psrc, is_lit, bvar, bcount) catch {
                        return .{
                            .status_code = 400,
                            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid boundary pattern\"}"),
                        };
                    };
                    _ = try partition.SecurityCatalog.persistBoundary(
                        allocator,
                        &self.lsm,
                        pat,
                        psrc,
                        is_lit,
                        bvar,
                        bcount,
                        self.partition_engine.sync_wal,
                    );
                    try self.boundaries.addOrReplaceRule(pat, psrc, is_lit, bvar, bcount);
                }
                var jout: std.ArrayList(u8) = .empty;
                defer jout.deinit(allocator);
                try jout.appendSlice(allocator, "{\"ok\":true,\"pattern\":");
                try writeJsonString(&jout, allocator, pat);
                try jout.append(allocator, '}');
                return .{ .status_code = 200, .body = try jout.toOwnedSlice(allocator) };
            },
            .json_query => return self.handleJsonQuery(allocator, auth_opt, obj),
            .json_mutate => return self.handleJsonMutate(allocator, auth_opt, obj),
            .simulate_rls => return self.handleRlsSimulate(allocator, obj),
            .register_policy => {
                const pat = getJsonOptStr(obj, "pattern") orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing pattern\"}"),
                    };
                };
                const raw_pol = security.RawPolicy{
                    .pattern = pat,
                    .can_get = getJsonOptStr(obj, "can_get"),
                    .can_list = getJsonOptStr(obj, "can_list"),
                    .can_create = getJsonOptStr(obj, "can_create"),
                    .can_update = getJsonOptStr(obj, "can_update"),
                    .can_delete = getJsonOptStr(obj, "can_delete"),
                };
                // Validate policy expression syntax before touching Raft or LSM
                var compiled = security.CompiledPolicy.compile(allocator, raw_pol) catch {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid RLS policy expression\"}"),
                    };
                };
                compiled.deinit(allocator);

                if (self.raft_engine) |re| {
                    const res = re.proposeAndAwaitAdminCommand(.{
                        .register_policy = .{
                            .partition_id = "__catalog__",
                            .policy = raw_pol,
                        },
                    }, 5000) catch {
                        return .{
                            .status_code = 500,
                            .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"raft proposal failed\"}"),
                        };
                    };
                    return switch (res) {
                        .applied => .{
                            .status_code = 200,
                            .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{self.security_tracker.currentVersion()}),
                        },
                        .not_leader => .{
                            .status_code = 503,
                            .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                        },
                        .timeout => .{
                            .status_code = 504,
                            .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}"),
                        },
                    };
                }

                self.lockEngineExclusiveDrained();
                self.rls.registerPolicy(raw_pol) catch {
                    self.unlockEngineExclusive();
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"failed to register policy\"}"),
                    };
                };
                const ev = self.membership_store.recordRuleUpdate(pat) catch |err| {
                    self.unlockEngineExclusive();
                    return err;
                };
                _ = partition.SecurityCatalog.persistPolicy(
                    allocator,
                    &self.lsm,
                    raw_pol,
                    ev.new_security_version,
                    self.partition_engine.sync_wal,
                ) catch |err| {
                    self.unlockEngineExclusive();
                    return err;
                };
                self.realtime_engine.onRevocation(ev) catch {};
                self.unlockEngineExclusive();
                self.broadcastPendingDeltas();
                return .{
                    .status_code = 200,
                    .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{ev.new_security_version}),
                };
            },
            .grant_membership => {
                const org_id = getJsonOptStr(obj, "org_id") orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing org_id\"}"),
                    };
                };
                const uid = getJsonOptStr(obj, "uid") orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing uid\"}"),
                    };
                };
                const role = getJsonOptStr(obj, "role") orelse "member";

                if (self.raft_engine) |re| {
                    const res = re.proposeAndAwaitAdminCommand(.{
                        .grant_membership = .{
                            .partition_id = "__catalog__",
                            .org_id = org_id,
                            .uid = uid,
                            .role = role,
                        },
                    }, 5000) catch {
                        return .{
                            .status_code = 500,
                            .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"raft proposal failed\"}"),
                        };
                    };
                    return switch (res) {
                        .applied => .{
                            .status_code = 200,
                            .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{self.security_tracker.currentVersion()}),
                        },
                        .not_leader => .{
                            .status_code = 503,
                            .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                        },
                        .timeout => .{
                            .status_code = 504,
                            .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}"),
                        },
                    };
                }

                self.lockEngineExclusiveDrained();
                const ev = self.membership_store.grantMembership(org_id, uid, role) catch |err| {
                    self.unlockEngineExclusive();
                    return err;
                };
                _ = partition.SecurityCatalog.persistGrantMembership(
                    allocator,
                    &self.lsm,
                    org_id,
                    uid,
                    role,
                    ev.new_security_version,
                    self.partition_engine.sync_wal,
                ) catch |err| {
                    self.unlockEngineExclusive();
                    return err;
                };
                self.realtime_engine.onRevocation(ev) catch {};
                self.unlockEngineExclusive();
                self.broadcastPendingDeltas();
                return .{
                    .status_code = 200,
                    .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{ev.new_security_version}),
                };
            },
            .revoke_membership => {
                const org_id = getJsonOptStr(obj, "org_id") orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing org_id\"}"),
                    };
                };
                const uid = getJsonOptStr(obj, "uid") orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing uid\"}"),
                    };
                };

                if (self.raft_engine) |re| {
                    const res = re.proposeAndAwaitAdminCommand(.{
                        .revoke_membership = .{
                            .partition_id = "__catalog__",
                            .org_id = org_id,
                            .uid = uid,
                        },
                    }, 5000) catch {
                        return .{
                            .status_code = 500,
                            .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"raft proposal failed\"}"),
                        };
                    };
                    return switch (res) {
                        .applied => .{
                            .status_code = 200,
                            .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{self.security_tracker.currentVersion()}),
                        },
                        .not_leader => .{
                            .status_code = 503,
                            .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                        },
                        .timeout => .{
                            .status_code = 504,
                            .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}"),
                        },
                    };
                }

                self.lockEngineExclusiveDrained();
                const ev = self.membership_store.revokeMembership(org_id, uid) catch |err| {
                    self.unlockEngineExclusive();
                    return err;
                };
                _ = partition.SecurityCatalog.persistRevokeMembership(
                    allocator,
                    &self.lsm,
                    org_id,
                    uid,
                    ev.new_security_version,
                    self.partition_engine.sync_wal,
                ) catch |err| {
                    self.unlockEngineExclusive();
                    return err;
                };
                self.realtime_engine.onRevocation(ev) catch {};
                self.unlockEngineExclusive();
                self.broadcastPendingDeltas();
                return .{
                    .status_code = 200,
                    .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{ev.new_security_version}),
                };
            },
        }
    }

    fn appendIndexesJsonLocked(self: *ServerRuntime, out: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
        try out.append(allocator, '[');
        const defs = try self.partition_engine.index_mgr.listIndexesAlloc(allocator);
        defer allocator.free(defs);
        for (defs, 0..) |d, i| {
            if (i > 0) try out.append(allocator, ',');
            try out.print(allocator, "{{\"id\":{d},\"name\":", .{d.id});
            try writeJsonString(out, allocator, d.name);
            try out.appendSlice(allocator, ",\"collection_pattern\":");
            try writeJsonString(out, allocator, d.collection_pattern);
            try out.print(allocator, ",\"kind\":\"{s}\",\"state\":\"{s}\",\"fields\":[", .{ @tagName(d.kind), @tagName(d.state) });
            for (d.fields, 0..) |f, fi| {
                if (fi > 0) try out.append(allocator, ',');
                try out.appendSlice(allocator, "{\"name\":");
                try writeJsonString(out, allocator, f.name);
                try out.print(allocator, ",\"direction\":\"{s}\"}}", .{@tagName(f.direction)});
            }
            try out.appendSlice(allocator, "]}");
        }
        try out.append(allocator, ']');
    }

    fn appendSchemasJsonLocked(self: *ServerRuntime, out: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
        const rules = try self.partition_engine.listSchemaRulesAlloc(allocator);
        defer allocator.free(rules);
        try out.append(allocator, '[');
        for (rules, 0..) |rule, i| {
            if (i > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"collection_pattern\":");
            try writeJsonString(out, allocator, rule.collection_pattern);
            try out.print(allocator, ",\"mode\":\"{s}\",\"strict_fields\":{s},\"fields\":[", .{
                rule.mode.toString(),
                if (rule.strict_fields) "true" else "false",
            });
            for (rule.fields, 0..) |f, fi| {
                if (fi > 0) try out.append(allocator, ',');
                try out.appendSlice(allocator, "{\"name\":");
                try writeJsonString(out, allocator, f.name);
                try out.print(allocator, ",\"type\":\"{s}\",\"required\":{s},\"nullable\":{s}}}", .{
                    @tagName(f.field_type),
                    if (f.required) "true" else "false",
                    if (f.nullable) "true" else "false",
                });
            }
            try out.appendSlice(allocator, "]}");
        }
        try out.append(allocator, ']');
    }

    fn appendIndexJobsJsonLocked(self: *const ServerRuntime, out: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
        try out.append(allocator, '[');
        const jobs = try self.online_index_builder.allJobProgressAlloc(allocator);
        defer allocator.free(jobs);
        for (jobs, 0..) |job, i| {
            if (i > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"partition_id\":");
            try writeJsonString(out, allocator, job.partition_id);
            try out.print(
                allocator,
                ",\"index_id\":{d},\"state\":\"{s}\",\"scanned_records\":{d},\"indexed_entries\":{d},\"replayed_events\":{d},\"snapshot_revision\":{d},\"replay_revision\":{d},\"retries\":{d},\"error_name\":",
                .{
                    job.index_id,
                    @tagName(job.state),
                    job.scanned_records,
                    job.indexed_entries,
                    job.replayed_events,
                    job.snapshot_revision,
                    job.replay_revision,
                    job.retries,
                },
            );
            if (job.error_name) |en| {
                try writeJsonString(out, allocator, en);
            } else {
                try out.appendSlice(allocator, "null");
            }
            try out.append(allocator, '}');
        }
        try out.append(allocator, ']');
    }

    fn parseRlsOperationStr(s: []const u8) error{InvalidArgument}!security.Operation {
        if (std.ascii.eqlIgnoreCase(s, "get")) return .get;
        if (std.ascii.eqlIgnoreCase(s, "list")) return .list;
        if (std.ascii.eqlIgnoreCase(s, "create")) return .create;
        if (std.ascii.eqlIgnoreCase(s, "update")) return .update;
        if (std.ascii.eqlIgnoreCase(s, "delete")) return .delete;
        return error.InvalidArgument;
    }

    fn formatRlsExprBuf(out: *std.ArrayList(u8), allocator: Allocator, expr: *const security.Expr, is_root: bool) Allocator.Error!void {
        switch (expr.*) {
            .literal => |v| switch (v) {
                .absent, .null => try out.appendSlice(allocator, "null"),
                .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
                .int64 => |i| try out.print(allocator, "{d}", .{i}),
                .float64 => |f| try out.print(allocator, "{d}", .{f}),
                .timestamp => |ts| try out.print(allocator, "{d}", .{ts}),
                .string => |s| {
                    try out.append(allocator, '\'');
                    for (s) |c| {
                        if (c == '\'' or c == '\\') try out.append(allocator, '\\');
                        try out.append(allocator, c);
                    }
                    try out.append(allocator, '\'');
                },
                .reference => |p| {
                    try out.append(allocator, '\'');
                    try out.appendSlice(allocator, p.bytes);
                    try out.append(allocator, '\'');
                },
                else => try out.appendSlice(allocator, "null"),
            },
            .auth_obj => try out.appendSlice(allocator, "auth"),
            .auth_uid => try out.appendSlice(allocator, "auth.uid"),
            .auth_authenticated => try out.appendSlice(allocator, "auth.authenticated"),
            .auth_claim => |segs| {
                try out.appendSlice(allocator, "auth.claims");
                for (segs) |seg| {
                    try out.append(allocator, '.');
                    try out.appendSlice(allocator, seg);
                }
            },
            .path_var => |name| {
                try out.append(allocator, '$');
                try out.appendSlice(allocator, name);
            },
            .record_self => try out.appendSlice(allocator, "record"),
            .record_field => |segs| {
                try out.appendSlice(allocator, "record");
                for (segs) |seg| {
                    try out.append(allocator, '.');
                    try out.appendSlice(allocator, seg);
                }
            },
            .new_record_self => try out.appendSlice(allocator, "newRecord"),
            .new_record_field => |segs| {
                try out.appendSlice(allocator, "newRecord");
                for (segs) |seg| {
                    try out.append(allocator, '.');
                    try out.appendSlice(allocator, seg);
                }
            },
            .list => |items| {
                try out.append(allocator, '[');
                for (items, 0..) |*item, i| {
                    if (i > 0) try out.appendSlice(allocator, ", ");
                    try formatRlsExprBuf(out, allocator, item, true);
                }
                try out.append(allocator, ']');
            },
            .is_member => |m| {
                try out.appendSlice(allocator, "isMember(");
                try formatRlsExprBuf(out, allocator, m.org_expr, true);
                if (m.roles.len == 1) {
                    try out.appendSlice(allocator, ", '");
                    try out.appendSlice(allocator, m.roles[0]);
                    try out.append(allocator, '\'');
                } else if (m.roles.len > 1) {
                    try out.appendSlice(allocator, ", [");
                    for (m.roles, 0..) |r, ri| {
                        if (ri > 0) try out.appendSlice(allocator, ", ");
                        try out.append(allocator, '\'');
                        try out.appendSlice(allocator, r);
                        try out.append(allocator, '\'');
                    }
                    try out.append(allocator, ']');
                }
                try out.append(allocator, ')');
            },
            .not => |inner| {
                try out.appendSlice(allocator, "!(");
                try formatRlsExprBuf(out, allocator, inner, true);
                try out.append(allocator, ')');
            },
            .binary => |b| {
                const op_str: []const u8 = switch (b.op) {
                    .eq => "==",
                    .neq => "!=",
                    .lt => "<",
                    .lte => "<=",
                    .gt => ">",
                    .gte => ">=",
                    .in_op => "in",
                    .and_op => "&&",
                    .or_op => "||",
                };
                if (!is_root) try out.append(allocator, '(');
                try formatRlsExprBuf(out, allocator, b.lhs, false);
                try out.append(allocator, ' ');
                try out.appendSlice(allocator, op_str);
                try out.append(allocator, ' ');
                try formatRlsExprBuf(out, allocator, b.rhs, false);
                if (!is_root) try out.append(allocator, ')');
            },
        }
    }

    fn formatRlsExprAlloc(allocator: Allocator, expr: *const security.Expr) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try formatRlsExprBuf(&out, allocator, expr, true);
        return out.toOwnedSlice(allocator);
    }

    fn formatRlsSimulateResp(
        allocator: Allocator,
        allowed: bool,
        matched_pattern: ?[]const u8,
        expression: ?[]const u8,
        err_msg: ?[]const u8,
    ) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"allowed\":{s},\"matched_pattern\":", .{if (allowed) "true" else "false"});
        if (matched_pattern) |mp| {
            try writeJsonString(&out, allocator, mp);
        } else {
            try out.appendSlice(allocator, "null");
        }
        try out.appendSlice(allocator, ",\"expression\":");
        if (expression) |ex| {
            try writeJsonString(&out, allocator, ex);
        } else {
            try out.appendSlice(allocator, "null");
        }
        try out.appendSlice(allocator, ",\"error\":");
        if (err_msg) |em| {
            try writeJsonString(&out, allocator, em);
        } else {
            try out.appendSlice(allocator, "null");
        }
        try out.append(allocator, '}');
        return out.toOwnedSlice(allocator);
    }

    /// Read-only interactive RLS policy simulator (`POST /admin/rls/simulate`).
    /// Runs the real `RlsEngine` / `rls_compiler` without mutating any storage or catalog state.
    fn handleRlsSimulate(self: *ServerRuntime, allocator: Allocator, obj: std.json.ObjectMap) !AdminHttpResult {
        const path_str = getJsonOptStr(obj, "path") orelse {
            return .{
                .status_code = 400,
                .body = try formatRlsSimulateResp(allocator, false, null, null, "missing path"),
            };
        };
        const path = Path.parse(path_str) catch {
            return .{
                .status_code = 400,
                .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid path"),
            };
        };

        const op_str = getJsonOptStr(obj, "operation") orelse "get";
        const op = parseRlsOperationStr(op_str) catch {
            return .{
                .status_code = 400,
                .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid operation (expected get, list, create, update, or delete)"),
            };
        };

        // Parse simulated AuthContext (null or omitted => anonymous)
        const sec_ver = self.security_tracker.currentVersion();
        var sim_auth: AuthContext = AuthContext.anonymous(sec_ver);
        var owns_sim_auth = false;
        defer if (owns_sim_auth) sim_auth.deinit(allocator);

        if (obj.get("auth")) |av| {
            if (av != .null) {
                if (av != .object) {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "auth must be an object or null"),
                    };
                }
                const uid_str = getJsonOptStr(av.object, "uid") orelse "";
                const authenticated = if (av.object.get("authenticated")) |auth_b|
                    (auth_b == .bool and auth_b.bool)
                else
                    (uid_str.len > 0);

                var claim_fields: std.ArrayList(Field) = .empty;
                defer {
                    for (claim_fields.items) |cf| {
                        allocator.free(cf.key);
                        cf.value.deinit(allocator);
                    }
                    claim_fields.deinit(allocator);
                }

                var has_role_claim = false;
                var has_roles_claim = false;
                if (av.object.get("claims")) |cv| {
                    if (cv != .null) {
                        if (cv != .object) {
                            return .{
                                .status_code = 400,
                                .body = try formatRlsSimulateResp(allocator, false, null, null, "auth.claims must be an object"),
                            };
                        }
                        var cit = cv.object.iterator();
                        while (cit.next()) |ce| {
                            if (std.mem.eql(u8, ce.key_ptr.*, "role")) has_role_claim = true;
                            if (std.mem.eql(u8, ce.key_ptr.*, "roles")) has_roles_claim = true;
                            const k = try allocator.dupe(u8, ce.key_ptr.*);
                            errdefer allocator.free(k);
                            const v = jsonValueToModelValue(allocator, ce.value_ptr.*) catch {
                                allocator.free(k);
                                return .{
                                    .status_code = 400,
                                    .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid auth.claims value"),
                                };
                            };
                            try claim_fields.append(allocator, .{ .key = k, .value = v });
                        }
                    }
                }
                if (!has_role_claim) {
                    if (getJsonOptStr(av.object, "role")) |role_str| {
                        const k = try allocator.dupe(u8, "role");
                        errdefer allocator.free(k);
                        const v = Value{ .string = try allocator.dupe(u8, role_str) };
                        errdefer v.deinit(allocator);
                        try claim_fields.append(allocator, .{ .key = k, .value = v });
                    }
                }
                if (!has_roles_claim) {
                    if (av.object.get("roles")) |rv| {
                        if (rv == .array) {
                            const k = try allocator.dupe(u8, "roles");
                            errdefer allocator.free(k);
                            const v = jsonValueToModelValue(allocator, rv) catch {
                                allocator.free(k);
                                return .{
                                    .status_code = 400,
                                    .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid auth.roles value"),
                                };
                            };
                            try claim_fields.append(allocator, .{ .key = k, .value = v });
                        }
                    }
                }

                const uid_dup = try allocator.dupe(u8, uid_str);
                errdefer allocator.free(uid_dup);
                const claims_val = try model.buildCanonicalObject(allocator, claim_fields.items);
                sim_auth = .{
                    .uid = uid_dup,
                    .claims = claims_val,
                    .security_version = sec_ver,
                    .authenticated = authenticated,
                };
                owns_sim_auth = true;
            }
        }

        // Parse optional `record` and `new_record`
        var rec_opt: ?Value = null;
        defer if (rec_opt) |v| v.deinit(allocator);
        if (obj.get("record")) |rv| {
            if (rv != .null) {
                rec_opt = jsonValueToModelValue(allocator, rv) catch {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid record JSON"),
                    };
                };
            }
        }

        var new_rec_opt: ?Value = null;
        defer if (new_rec_opt) |v| v.deinit(allocator);
        if (obj.get("new_record")) |nrv| {
            if (nrv != .null) {
                new_rec_opt = jsonValueToModelValue(allocator, nrv) catch {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid new_record JSON"),
                    };
                };
            }
        }

        // Parse optional ephemeral `memberships` override (zero mutation to live store)
        var temp_tracker = SecurityVersionTracker.init(1);
        var temp_members = MembershipStore.init(allocator, &temp_tracker);
        defer temp_members.deinit();
        var use_override_memberships = false;

        if (obj.get("memberships")) |mv| {
            if (mv != .null) {
                if (mv != .array) {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "memberships must be an array"),
                    };
                }
                use_override_memberships = true;
                for (mv.array.items) |item| {
                    if (item != .object) {
                        return .{
                            .status_code = 400,
                            .body = try formatRlsSimulateResp(allocator, false, null, null, "memberships entries must be objects"),
                        };
                    }
                    const m_org = getJsonOptStr(item.object, "org_id") orelse {
                        return .{
                            .status_code = 400,
                            .body = try formatRlsSimulateResp(allocator, false, null, null, "membership entry missing org_id"),
                        };
                    };
                    const m_uid = getJsonOptStr(item.object, "uid") orelse {
                        return .{
                            .status_code = 400,
                            .body = try formatRlsSimulateResp(allocator, false, null, null, "membership entry missing uid"),
                        };
                    };
                    const m_role = getJsonOptStr(item.object, "role") orelse "member";
                    _ = try temp_members.grantMembership(m_org, m_uid, m_role);
                }
            }
        }

        const old_for_op: ?Value = switch (op) {
            .get, .list, .update, .delete => rec_opt,
            .create => null,
        };
        const new_for_op: ?Value = switch (op) {
            .create, .update => new_rec_opt,
            .get, .list, .delete => null,
        };

        const inline_expr_opt = getJsonOptStr(obj, "expression");
        const explicit_pattern_opt = getJsonOptStr(obj, "pattern");

        self.lockEngineShared();
        defer self.unlockEngineShared();

        const mem_lookup: security.MembershipLookup = if (use_override_memberships)
            temp_members.lookup()
        else
            self.membership_store.lookup();

        // Mode A: Inline CEL expression compiled & evaluated on the fly
        if (inline_expr_opt) |expr_str| {
            if (expr_str.len > 0) {
                var matched_pat_owned: ?[]u8 = null;
                defer if (matched_pat_owned) |mp| allocator.free(mp);
                const resolved_pat: ?[]const u8 = if (explicit_pattern_opt) |ep|
                    (if (ep.len > 0) ep else null)
                else if (if (op == .list) self.rls.findPolicyForList(path) else self.rls.findPolicyForPath(path)) |pol|
                    pol.pattern
                else blk_b: {
                    if (self.boundaries.resolve(allocator, path)) |rb| {
                        defer rb.deinit(allocator);
                        matched_pat_owned = try allocator.dupe(u8, rb.rule_pattern);
                        break :blk_b matched_pat_owned;
                    } else |_| break :blk_b null;
                };

                const compiled = security.CompiledRule.compile(allocator, expr_str) catch |err| {
                    return .{
                        .status_code = 200,
                        .body = try formatRlsSimulateResp(allocator, false, resolved_pat, expr_str, @errorName(err)),
                    };
                };
                defer compiled.deinit(allocator);

                const path_vars = if (resolved_pat) |pat|
                    try security.extractPathVarsAlloc(allocator, pat, path)
                else
                    try allocator.alloc(security.PathVar, 0);
                defer allocator.free(path_vars);

                const allowed = compiled.evaluate(sim_auth, path_vars, old_for_op, new_for_op, mem_lookup);
                return .{
                    .status_code = 200,
                    .body = try formatRlsSimulateResp(allocator, allowed, resolved_pat, expr_str, null),
                };
            }
        }

        // Mode B: Evaluate against the live compiled `RlsEngine` policy
        const policy = (if (op == .list) self.rls.findPolicyForList(path) else self.rls.findPolicyForPath(path)) orelse {
            return .{
                .status_code = 200,
                .body = try formatRlsSimulateResp(allocator, false, null, null, null),
            };
        };
        const rule = policy.ruleFor(op) orelse {
            return .{
                .status_code = 200,
                .body = try formatRlsSimulateResp(allocator, false, policy.pattern, null, null),
            };
        };

        const rendered_expr = try formatRlsExprAlloc(allocator, &rule.root);
        defer allocator.free(rendered_expr);

        const allowed = self.rls.evaluate(op, path, sim_auth, old_for_op, new_for_op, mem_lookup);
        return .{
            .status_code = 200,
            .body = try formatRlsSimulateResp(allocator, allowed, policy.pattern, rendered_expr, null),
        };
    }

    fn handleGetSchemaJson(self: *ServerRuntime, allocator: Allocator) !AdminHttpResult {
        self.lockEngineShared();
        defer self.unlockEngineShared();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"security_version\":{d},\"dev_mode\":{s},\"unindexed_scan_threshold\":{d},\"boundaries\":[", .{
            self.security_tracker.currentVersion(),
            if (self.config.dev_mode) "true" else "false",
            self.config.unindexed_scan_threshold,
        });
        for (self.boundaries.rules.items, 0..) |r, i| {
            if (i > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"pattern\":");
            try writeJsonString(&out, allocator, r.pattern);
            try out.appendSlice(allocator, ",\"partition_source\":");
            try writeJsonString(&out, allocator, r.partition_source);
            try out.print(allocator, ",\"partition_is_literal\":{s},\"bucket_count\":{d}}}", .{
                if (r.partition_is_literal) "true" else "false",
                r.bucket_count,
            });
        }
        try out.appendSlice(allocator, "],\"indexes\":");
        try self.appendIndexesJsonLocked(&out, allocator);

        // Bounded live record scan for auto-boundary collection discovery (max 5000 records, 200 distinct collections)
        const max_discover_records: usize = 5000;
        const max_discover_collections: usize = 200;
        var col_counts: std.StringHashMapUnmanaged(usize) = .empty;
        defer {
            var kit = col_counts.keyIterator();
            while (kit.next()) |k| allocator.free(k.*);
            col_counts.deinit(allocator);
        }

        const rec_start = [_]u8{@backingInt(codec.storage_codec.KeyFamily.record)};
        const rec_end = [_]u8{@backingInt(codec.storage_codec.KeyFamily.record) + 1};
        if (self.lsm.iterator(&rec_start, &rec_end, null)) |it_val| {
            var it = it_val;
            defer it.deinit();
            var scratch_arena = std.heap.ArenaAllocator.init(allocator);
            defer scratch_arena.deinit();
            var scanned: usize = 0;
            while (scanned < max_discover_records) {
                const kv = (it.next() catch break) orelse break;
                scanned += 1;
                _ = scratch_arena.reset(.retain_capacity);
                const scratch = scratch_arena.allocator();
                var kpos: usize = 1;
                const pid = codec.storage_codec.decodeBytes(kv.key, &kpos, scratch) catch continue;
                const raw_path = codec.storage_codec.decodeBytes(kv.key, &kpos, scratch) catch continue;
                const p = Path.parse(raw_path) catch continue;
                const rec = codec.storage_codec.decodeRecordValue(scratch, pid, p, kv.value) catch continue;
                if (rec.deleted) continue;
                const parent = p.parent() orelse continue;
                if (parent.isRoot()) continue;
                if (col_counts.getPtr(parent.bytes)) |cnt| {
                    cnt.* += 1;
                } else if (col_counts.count() < max_discover_collections) {
                    const dup_col = try allocator.dupe(u8, parent.bytes);
                    errdefer allocator.free(dup_col);
                    try col_counts.put(allocator, dup_col, 1);
                }
            }
        } else |_| {}

        const ColEntry = struct { path: []const u8, count: usize };
        var sorted_cols: std.ArrayList(ColEntry) = .empty;
        defer sorted_cols.deinit(allocator);
        {
            var cit = col_counts.iterator();
            while (cit.next()) |entry| {
                try sorted_cols.append(allocator, .{ .path = entry.key_ptr.*, .count = entry.value_ptr.* });
            }
            std.mem.sort(ColEntry, sorted_cols.items, {}, struct {
                fn lessThan(_: void, a: ColEntry, b: ColEntry) bool {
                    return std.mem.order(u8, a.path, b.path) == .lt;
                }
            }.lessThan);
        }

        try out.appendSlice(allocator, ",\"collections\":[");
        for (sorted_cols.items, 0..) |ce, ci| {
            if (ci > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"path\":");
            try writeJsonString(&out, allocator, ce.path);
            try out.print(allocator, ",\"count\":{d}}}", .{ce.count});
        }
        try out.appendSlice(allocator, "],\"schemas\":");
        try self.appendSchemasJsonLocked(&out, allocator);
        try out.appendSlice(allocator, ",\"index_jobs\":");
        try self.appendIndexJobsJsonLocked(&out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    fn parseJsonFilterOp(s: []const u8) error{InvalidArgument}!wire.FilterOp {
        if (std.mem.eql(u8, s, "==") or std.ascii.eqlIgnoreCase(s, "eq")) return .eq;
        if (std.mem.eql(u8, s, "!=") or std.ascii.eqlIgnoreCase(s, "ne")) return .ne;
        if (std.mem.eql(u8, s, "<") or std.ascii.eqlIgnoreCase(s, "lt")) return .lt;
        if (std.mem.eql(u8, s, "<=") or std.ascii.eqlIgnoreCase(s, "le")) return .le;
        if (std.mem.eql(u8, s, ">") or std.ascii.eqlIgnoreCase(s, "gt")) return .gt;
        if (std.mem.eql(u8, s, ">=") or std.ascii.eqlIgnoreCase(s, "ge")) return .ge;
        if (std.ascii.eqlIgnoreCase(s, "in")) return .in;
        if (std.ascii.eqlIgnoreCase(s, "array_contains") or std.ascii.eqlIgnoreCase(s, "array-contains")) return .array_contains;
        return error.InvalidArgument;
    }

    fn parseJsonFilterList(
        allocator: Allocator,
        arr: std.json.Array,
        out: *std.ArrayList(wire.QueryFilter),
    ) !void {
        for (arr.items) |item| {
            if (item != .object) return error.InvalidArgument;
            const field_str = getJsonOptStr(item.object, "field") orelse return error.InvalidArgument;
            const op_str = getJsonOptStr(item.object, "op") orelse return error.InvalidArgument;
            const val_jv = item.object.get("value") orelse return error.InvalidArgument;
            const op = try parseJsonFilterOp(op_str);
            const val = try jsonValueToModelValue(allocator, val_jv);
            errdefer val.deinit(allocator);
            const fname = try allocator.dupe(u8, field_str);
            errdefer allocator.free(fname);
            try out.append(allocator, .{ .field = fname, .op = op, .value = val });
        }
    }

    fn handleJsonQuery(self: *ServerRuntime, allocator: Allocator, auth: ?AuthContext, obj: std.json.ObjectMap) !AdminHttpResult {
        const col_str = getJsonOptStr(obj, "collection") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection\"}") };
        };
        const col_path = Path.parse(col_str) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_path\",\"message\":\"invalid collection path\"}") };
        };

        const caller_is_admin = if (auth) |a| isAdminAuth(a) else self.config.allow_anonymous_dev;

        // Parse filters
        var filter_list: std.ArrayList(wire.QueryFilter) = .empty;
        defer {
            for (filter_list.items) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            filter_list.deinit(allocator);
        }
        if (obj.get("filters")) |fv| {
            if (fv != .null) {
                if (fv != .array) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"filters must be an array\"}") };
                }
                parseJsonFilterList(allocator, fv.array, &filter_list) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"malformed filter entry\"}") };
                };
            }
        }

        // Parse or_groups
        var or_groups_storage: std.ArrayList([]wire.QueryFilter) = .empty;
        defer {
            for (or_groups_storage.items) |grp| {
                for (grp) |f| {
                    allocator.free(f.field);
                    f.value.deinit(allocator);
                }
                allocator.free(grp);
            }
            or_groups_storage.deinit(allocator);
        }
        var or_groups_slices: std.ArrayList([]const wire.QueryFilter) = .empty;
        defer or_groups_slices.deinit(allocator);
        if (obj.get("or_groups")) |ogv| {
            if (ogv != .null) {
                if (ogv != .array) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"or_groups must be an array\"}") };
                }
                for (ogv.array.items) |grp_jv| {
                    if (grp_jv != .array) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"or_groups entries must be filter arrays\"}") };
                    }
                    var g_list: std.ArrayList(wire.QueryFilter) = .empty;
                    errdefer {
                        for (g_list.items) |f| {
                            allocator.free(f.field);
                            f.value.deinit(allocator);
                        }
                        g_list.deinit(allocator);
                    }
                    parseJsonFilterList(allocator, grp_jv.array, &g_list) catch {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"malformed or_groups filter\"}") };
                    };
                    const owned = try g_list.toOwnedSlice(allocator);
                    try or_groups_storage.append(allocator, owned);
                    try or_groups_slices.append(allocator, owned);
                }
            }
        }

        // Parse fulltext
        var fulltext_opt: ?query.ast.FulltextQuery = null;
        if (obj.get("fulltext")) |ftv| {
            if (ftv != .null) {
                if (ftv != .object) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fulltext must be an object\"}") };
                }
                const text_str = getJsonOptStr(ftv.object, "text") orelse getJsonOptStr(ftv.object, "query") orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fulltext requires text\"}") };
                };
                const field_str = getJsonOptStr(ftv.object, "field");
                const mode_str = getJsonOptStr(ftv.object, "match_mode") orelse "all";
                const match_mode: query.ast.FulltextMatchMode = if (std.ascii.eqlIgnoreCase(mode_str, "any") or std.ascii.eqlIgnoreCase(mode_str, "any_term"))
                    .any_term
                else
                    .all_terms;
                fulltext_opt = .{
                    .field = if (field_str) |fs| (if (fs.len > 0) fs else null) else null,
                    .text = text_str,
                    .match_mode = match_mode,
                };
            }
        }

        // Parse order_by
        var order_list: std.ArrayList(wire.QueryOrderBy) = .empty;
        defer order_list.deinit(allocator);
        if (obj.get("order_by")) |obv| {
            if (obv == .array) {
                for (obv.array.items) |item| {
                    if (item != .object) continue;
                    const fname = getJsonOptStr(item.object, "field") orelse continue;
                    const dir_str = getJsonOptStr(item.object, "direction") orelse "asc";
                    const dir: SortDirection = if (std.ascii.eqlIgnoreCase(dir_str, "desc")) .desc else .asc;
                    try order_list.append(allocator, .{ .field = fname, .direction = dir });
                }
            }
        }

        const limit: ?u32 = if (obj.get("limit")) |lv| blk_lim: {
            if (lv == .null) break :blk_lim null;
            if (lv != .integer or lv.integer <= 0) {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"limit must be a positive integer\"}"),
                };
            }
            break :blk_lim std.math.cast(u32, lv.integer) orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"limit out of range\"}"),
                };
            };
        } else null;

        // Parse optional base64 page_cursor
        var page_cursor_opt: ?wire.PageCursor = null;
        defer if (page_cursor_opt) |pc| pc.deinit(allocator);
        if (obj.get("page_cursor")) |pcv| {
            if (pcv != .null) {
                if (pcv != .string) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"page_cursor must be a base64 string\"}") };
                }
                if (pcv.string.len > 0) {
                    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(pcv.string) catch {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid page_cursor base64\"}") };
                    };
                    const raw_pc = try allocator.alloc(u8, dec_len);
                    defer allocator.free(raw_pc);
                    std.base64.standard.Decoder.decode(raw_pc, pcv.string) catch {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid page_cursor base64\"}") };
                    };
                    var pc_pos: usize = 0;
                    page_cursor_opt = wire.decodePageCursor(raw_pc, &pc_pos, allocator) catch {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"malformed page_cursor\"}") };
                    };
                }
            }
        }

        // Parse optional RLS Simulator `impersonate` (STRICTLY admin or allow_anonymous_dev only!)
        var impersonated_auth: ?AuthContext = null;
        defer if (impersonated_auth) |ia| ia.deinit(allocator);
        var impersonated_uid: ?[]const u8 = null;
        if (obj.get("impersonate")) |impv| {
            if (impv != .null) {
                if (!caller_is_admin) {
                    return .{
                        .status_code = 403,
                        .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"impersonate requires admin privileges\"}"),
                    };
                }
                if (impv != .object) {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"impersonate must be an object\"}"),
                    };
                }
                const imp_uid_str = getJsonOptStr(impv.object, "uid") orelse "";
                const imp_uid_dup = try allocator.dupe(u8, imp_uid_str);
                errdefer allocator.free(imp_uid_dup);

                var claim_fields: std.ArrayList(Field) = .empty;
                defer {
                    for (claim_fields.items) |cf| {
                        allocator.free(cf.key);
                        cf.value.deinit(allocator);
                    }
                    claim_fields.deinit(allocator);
                }

                var has_roles_claim = false;
                if (impv.object.get("claims")) |cv| {
                    if (cv == .object) {
                        var cit = cv.object.iterator();
                        while (cit.next()) |ce| {
                            if (std.mem.eql(u8, ce.key_ptr.*, "roles")) has_roles_claim = true;
                            const k = try allocator.dupe(u8, ce.key_ptr.*);
                            errdefer allocator.free(k);
                            const v = jsonValueToModelValue(allocator, ce.value_ptr.*) catch {
                                allocator.free(k);
                                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid impersonate claims\"}") };
                            };
                            try claim_fields.append(allocator, .{ .key = k, .value = v });
                        }
                    }
                }
                if (!has_roles_claim) {
                    if (impv.object.get("roles")) |rv| {
                        if (rv == .array) {
                            const k = try allocator.dupe(u8, "roles");
                            errdefer allocator.free(k);
                            const v = jsonValueToModelValue(allocator, rv) catch {
                                allocator.free(k);
                                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid impersonate roles\"}") };
                            };
                            try claim_fields.append(allocator, .{ .key = k, .value = v });
                        }
                    }
                }
                const claims_obj = try model.buildCanonicalObject(allocator, claim_fields.items);
                impersonated_auth = .{
                    .uid = imp_uid_dup,
                    .claims = claims_obj,
                    .security_version = self.security_tracker.currentVersion(),
                    .authenticated = imp_uid_dup.len > 0,
                };
                impersonated_uid = imp_uid_dup;
            }
        }
        const effective_auth: ?AuthContext = impersonated_auth orelse auth;

        if (self.raft_engine) |re| {
            const gid: u32 = if (re.groupCount() > 1) blk_g: {
                self.lockEngineShared();
                const pid_res = self.boundaries.resolveCollectionPartition(allocator, col_path) catch null;
                self.unlockEngineShared();
                if (pid_res) |pid| {
                    defer allocator.free(pid);
                    break :blk_g re.groupForPartition(pid);
                }
                break :blk_g 0;
            } else 0;
            const barrier = re.awaitLinearizableRead(gid, 3000) catch {
                return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
            };
            switch (barrier) {
                .ready => {},
                .not_leader => return .{
                    .status_code = 503,
                    .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                },
                .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"timeout\"}") },
            }
        }

        self.lockEngineShared();
        defer self.unlockEngineShared();

        const query_budget = CostBudget{
            .unindexed_scan_threshold = self.config.unindexed_scan_threshold,
        };
        const outcome = try Executor.execute(allocator, &self.partition_engine, .{
            .collection_path = col_path,
            .filters = filter_list.items,
            .or_groups = or_groups_slices.items,
            .fulltext = fulltext_opt,
            .order_by = order_list.items,
            .limit = limit,
            .page_cursor = page_cursor_opt,
        }, effective_auth, query_budget);
        defer outcome.deinit(allocator);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        switch (outcome) {
            .err => |fail| {
                const status_code: u16 = if (fail.code == .permission_denied) 403 else 400;
                try out.print(allocator, "{{\"error\":\"{s}\",\"message\":", .{fail.code.name()});
                try writeJsonString(&out, allocator, fail.message);
                if (fail.suggested_index) |si| {
                    const si_json = try formatSuggestedIndexJson(allocator, si);
                    defer allocator.free(si_json);
                    try out.appendSlice(allocator, ",\"suggested_index\":");
                    try out.appendSlice(allocator, si_json);
                }
                try out.append(allocator, '}');
                return .{ .status_code = status_code, .body = try out.toOwnedSlice(allocator) };
            },
            .ok => |res| {
                self.metrics.recordQueryWithLatency(self.io, res.explain.elapsed_us, res.explain.records_scanned, res.explain.results_returned);
                if (caller_is_admin) {
                    try out.print(allocator, "{{\"count\":{d},\"snapshot_revision\":{d},\"unindexed_scan_warning\":{s},\"impersonated_uid\":", .{
                        res.count,
                        res.snapshot_revision,
                        if (res.unindexed_scan_warning) "true" else "false",
                    });
                    if (impersonated_uid) |iuid| {
                        try writeJsonString(&out, allocator, iuid);
                    } else {
                        try out.appendSlice(allocator, "null");
                    }
                    try out.appendSlice(allocator, ",\"next_cursor\":");
                    if (res.next_page_cursor) |npc| {
                        var pc_wire: std.ArrayList(u8) = .empty;
                        defer pc_wire.deinit(allocator);
                        try wire.encodePageCursor(&pc_wire, allocator, npc);
                        const b64_len = std.base64.standard.Encoder.calcSize(pc_wire.items.len);
                        const b64_buf = try allocator.alloc(u8, b64_len);
                        defer allocator.free(b64_buf);
                        const b64_str = std.base64.standard.Encoder.encode(b64_buf, pc_wire.items);
                        try writeJsonString(&out, allocator, b64_str);
                    } else {
                        try out.appendSlice(allocator, "null");
                    }
                    try out.print(allocator, ",\"explain\":{{\"plan_kind\":\"{s}\",\"index_name\":", .{
                        @tagName(res.explain.plan_kind),
                    });
                    if (res.explain.index_name) |iname| {
                        try writeJsonString(&out, allocator, iname);
                    } else {
                        try out.appendSlice(allocator, "null");
                    }
                    try out.print(allocator, ",\"records_scanned\":{d},\"results_returned\":{d},\"rls_filtered\":{d},\"elapsed_us\":{d}}},\"items\":[", .{
                        res.explain.records_scanned,
                        res.explain.results_returned,
                        res.explain.rls_filtered,
                        res.explain.elapsed_us,
                    });
                } else {
                    // Omit/coarsen forbidden-row-influenced explain fields for ordinary users
                    try out.print(allocator, "{{\"count\":{d},\"snapshot_revision\":{d},\"unindexed_scan_warning\":false,\"impersonated_uid\":null,\"next_cursor\":", .{
                        res.count,
                        res.snapshot_revision,
                    });
                    if (res.next_page_cursor) |npc| {
                        var pc_wire: std.ArrayList(u8) = .empty;
                        defer pc_wire.deinit(allocator);
                        try wire.encodePageCursor(&pc_wire, allocator, npc);
                        const b64_len = std.base64.standard.Encoder.calcSize(pc_wire.items.len);
                        const b64_buf = try allocator.alloc(u8, b64_len);
                        defer allocator.free(b64_buf);
                        const b64_str = std.base64.standard.Encoder.encode(b64_buf, pc_wire.items);
                        try writeJsonString(&out, allocator, b64_str);
                    } else {
                        try out.appendSlice(allocator, "null");
                    }
                    try out.print(allocator, ",\"explain\":{{\"plan_kind\":\"primary_scan\",\"index_name\":null,\"records_scanned\":{d},\"results_returned\":{d},\"rls_filtered\":0,\"elapsed_us\":0}},\"items\":[", .{
                        res.explain.results_returned,
                        res.explain.results_returned,
                    });
                }
                for (res.items, 0..) |it, i| {
                    if (i > 0) try out.append(allocator, ',');
                    try out.appendSlice(allocator, "{\"path\":");
                    try writeJsonString(&out, allocator, it.path.bytes);
                    try out.print(allocator, ",\"revision\":{d},\"generation\":{d},\"value\":", .{ it.revision, it.generation });
                    try writeModelValueJson(&out, allocator, it.payload);
                    try out.append(allocator, '}');
                }
                try out.appendSlice(allocator, "]}");
                return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
            },
        }
    }

    fn parseJsonOptU64(obj: std.json.ObjectMap, key: []const u8) error{InvalidArgument}!?u64 {
        const v = obj.get(key) orelse return null;
        return switch (v) {
            .null => null,
            .integer => |i| if (i >= 0) @as(u64, @intCast(i)) else error.InvalidArgument,
            .string => |s| if (s.len == 0) null else (std.fmt.parseInt(u64, s, 10) catch error.InvalidArgument),
            .number_string => |s| std.fmt.parseInt(u64, s, 10) catch error.InvalidArgument,
            else => error.InvalidArgument,
        };
    }

    fn handleJsonMutate(self: *ServerRuntime, allocator: Allocator, auth: ?AuthContext, obj: std.json.ObjectMap) !AdminHttpResult {
        const path_str = getJsonOptStr(obj, "path") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing path\"}") };
        };
        const path = Path.parse(path_str) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_path\",\"message\":\"invalid path\"}") };
        };
        const op_str = getJsonOptStr(obj, "op") orelse "set";
        var op: MutationOp = if (std.ascii.eqlIgnoreCase(op_str, "patch"))
            .patch
        else if (std.ascii.eqlIgnoreCase(op_str, "delete"))
            .delete
        else if (std.ascii.eqlIgnoreCase(op_str, "compare_and_set") or std.ascii.eqlIgnoreCase(op_str, "cas"))
            .compare_and_set
        else
            .set;

        const expected_gen = parseJsonOptU64(obj, "expected_generation") catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid expected_generation\"}") };
        };
        const expected_rev = parseJsonOptU64(obj, "expected_revision") catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid expected_revision\"}") };
        };
        if (expected_rev != null and op == .set) {
            op = .compare_and_set;
        }

        const payload_val: Value = if (op == .delete)
            .null
        else if (obj.get("payload")) |pv|
            jsonValueToModelValue(allocator, pv) catch {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid payload\"}") };
            }
        else
            .null;
        defer payload_val.deinit(allocator);

        const mut_id = if (getJsonOptStr(obj, "mutation_id")) |m|
            try allocator.dupe(u8, m)
        else
            try std.fmt.allocPrint(allocator, "studio-{d}-{d}", .{
                self.clock.clock().nowNs(),
                self.next_studio_mut_id.fetchAdd(1, .monotonic),
            });
        defer allocator.free(mut_id);

        const studio_client_id = if (auth) |a|
            try std.fmt.allocPrint(allocator, "zdb-studio:{s}", .{a.uid})
        else
            try allocator.dupe(u8, "zdb-studio:anon");
        defer allocator.free(studio_client_id);

        var cas_rev: u64 = expected_rev orelse 0;
        var cas_gen: u64 = expected_gen orelse 0;
        var tx_part_id: ?[]u8 = null;
        defer if (tx_part_id) |pp| allocator.free(pp);
        const use_tx_cas = (op == .patch and expected_rev != null) or
            (op == .delete and (expected_rev != null or expected_gen != null));
        if ((expected_rev != null and expected_gen == null and expected_rev.? > 0) or
            (op == .delete and expected_rev == null and expected_gen != null) or
            use_tx_cas)
        {
            self.lockEngineShared();
            if (self.partition_engine.getWithMetadata(allocator, path, auth, null)) |meta| {
                defer meta.deinit(allocator);
                if (expected_rev != null and expected_gen == null and expected_rev.? > 0 and meta.found and meta.revision == expected_rev.?) {
                    cas_gen = meta.generation;
                } else if (op == .delete and expected_rev == null and expected_gen != null and meta.found and meta.generation == expected_gen.?) {
                    cas_rev = meta.revision;
                }
                if (use_tx_cas and meta.partition_id.len > 0) {
                    tx_part_id = allocator.dupe(u8, meta.partition_id) catch null;
                }
            } else |_| {}
            if (use_tx_cas and tx_part_id == null) {
                if (self.boundaries.resolve(allocator, path)) |r| {
                    defer r.deinit(allocator);
                    tx_part_id = allocator.dupe(u8, r.partition_id) catch null;
                } else |_| {}
            }
            self.unlockEngineShared();
        }

        const read_set = [_]model.mutation.ReadSetEntry{.{
            .path = path,
            .expected_revision = cas_rev,
            .expected_generation = cas_gen,
        }};
        const sub_ops = [_]model.TxSubOp{.{
            .op = op,
            .path = path,
            .record_generation = if (op == .delete and cas_gen > 0) cas_gen else expected_gen,
            .payload = payload_val,
        }};

        const env = if (use_tx_cas) MutationEnvelope{
            .client_id = studio_client_id,
            .mutation_id = mut_id,
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = tx_part_id orelse "default",
                .read_set = &read_set,
                .ops = &sub_ops,
            },
        } else MutationEnvelope{
            .client_id = studio_client_id,
            .mutation_id = mut_id,
            .op = op,
            .path = path,
            .record_generation = if (op != .compare_and_set) expected_gen else null,
            .payload = payload_val,
            .cas_expected_revision = cas_rev,
            .cas_expected_generation = cas_gen,
        };

        const start_ns = self.clock.clock().nowNs();
        const outcome: partition.MutateOutcome = if (self.raft_engine) |re| blk: {
            self.lockEngineShared();
            const min_schema_ver = self.partition_engine.currentSchemaVersion();
            const gid: u32 = if (re.groupCount() > 1) blk_g: {
                if (use_tx_cas) {
                    break :blk_g re.groupForPartition(tx_part_id orelse "default");
                }
                const resolved_res = self.boundaries.resolve(allocator, env.path);
                if (resolved_res) |resolved| {
                    defer resolved.deinit(allocator);
                    break :blk_g re.groupForPartition(resolved.partition_id);
                } else |_| break :blk_g 0;
            } else 0;
            self.unlockEngineShared();
            const wait_res = re.proposeAndAwaitCommandOnGroup(gid, .{ .mutate = .{
                .env = env,
                .auth = auth,
                .min_schema_version = min_schema_ver,
            } }, 5000) catch {
                return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
            };
            switch (wait_res) {
                .committed => |o| break :blk o,
                .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
            }
        } else self.executeMutateSingleNode(env, auth, start_ns) catch {
            return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
        };
        defer outcome.deinit(self.allocator);

        const end_ns = self.clock.clock().nowNs();
        const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;

        switch (outcome) {
            .err => |code| {
                const is_cas_err = code == .cas_conflict or
                    code == .tx_conflict or
                    ((expected_gen != null or expected_rev != null) and (code == .generation_mismatch or code == .record_deleted));
                if (is_cas_err) {
                    return .{
                        .status_code = 409,
                        .body = try std.fmt.allocPrint(
                            allocator,
                            "{{\"error\":\"cas_conflict\",\"code\":\"{s}\",\"message\":\"precondition failed: expected_generation or expected_revision did not match current record\"}}",
                            .{code.name()},
                        ),
                    };
                }
                const status_code: u16 = if (code == .permission_denied) 403 else 400;
                return .{
                    .status_code = status_code,
                    .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\",\"message\":\"{s}\"}}", .{ code.name(), code.name() }),
                };
            },
            .ok => |receipt| {
                if (self.raft_engine != null) {
                    self.metrics.recordCommit(self.io, lat_us);
                    self.broadcastPendingDeltas();
                }
                return .{
                    .status_code = 200,
                    .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"revision\":{d},\"generation\":{d}}}", .{ receipt.revision, receipt.generation }),
                };
            },
        }
    }

    fn requireAdminHttp(self: *const ServerRuntime, allocator: Allocator, auth_opt: ?AuthContext) !?AdminHttpResult {
        if (auth_opt) |a| {
            if (!isAdminAuth(a)) {
                return .{
                    .status_code = 403,
                    .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"admin privileges required\"}"),
                };
            }
            return null;
        }
        if (self.config.allow_anonymous_dev) return null;
        return .{
            .status_code = 403,
            .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}"),
        };
    }

    pub fn handleAdminIndexHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        method: []const u8,
        query_str: []const u8,
        json_body: []const u8,
    ) !AdminHttpResult {
        if (try self.requireAdminHttp(allocator, auth_opt)) |denied| return denied;

        const is_delete_method = std.mem.eql(u8, method, "DELETE");
        if (is_delete_method) {
            var drop_id: u32 = 0;
            if (try extractQueryParamAlloc(allocator, query_str, "id")) |id_str| {
                defer allocator.free(id_str);
                drop_id = std.fmt.parseInt(u32, id_str, 10) catch 0;
            }
            if (drop_id == 0 and json_body.len > 0) {
                if (std.json.parseFromSlice(std.json.Value, allocator, json_body, .{})) |parsed| {
                    defer parsed.deinit();
                    if (parsed.value == .object) {
                        if (parsed.value.object.get("id")) |iv| {
                            if (iv == .integer and iv.integer > 0) {
                                drop_id = std.math.cast(u32, iv.integer) orelse 0;
                            }
                        }
                    }
                } else |_| {}
            }
            if (drop_id == 0) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing or invalid index id\"}") };
            }
            return self.dropIndexHttp(allocator, drop_id);
        }

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
        }
        const obj = parsed.value.object;
        const action_str = getJsonOptStr(obj, "action") orelse "create";

        if (std.ascii.eqlIgnoreCase(action_str, "drop")) {
            const drop_id: u32 = if (obj.get("id")) |iv| blk_d: {
                if (iv != .integer or iv.integer <= 0) break :blk_d 0;
                break :blk_d std.math.cast(u32, iv.integer) orelse 0;
            } else 0;
            if (drop_id == 0) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"drop requires positive id\"}") };
            }
            return self.dropIndexHttp(allocator, drop_id);
        }
        if (!std.ascii.eqlIgnoreCase(action_str, "create")) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"action must be create or drop\"}") };
        }

        const pat = getJsonOptStr(obj, "collection_pattern") orelse getJsonOptStr(obj, "pattern") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection_pattern\"}") };
        };
        if (pat.len == 0) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"empty collection_pattern\"}") };
        }

        var fields_list: std.ArrayList(IndexField) = .empty;
        defer fields_list.deinit(allocator);
        if (obj.get("fields")) |fv| {
            if (fv != .null) {
                if (fv != .array) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fields must be an array\"}") };
                }
                for (fv.array.items) |item| {
                    if (item != .object) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field entries must be objects\"}") };
                    }
                    const fname = getJsonOptStr(item.object, "name") orelse getJsonOptStr(item.object, "field") orelse {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field missing name\"}") };
                    };
                    const dir_str = getJsonOptStr(item.object, "direction") orelse "asc";
                    const dir: SortDirection = if (std.ascii.eqlIgnoreCase(dir_str, "desc")) .desc else .asc;
                    try fields_list.append(allocator, .{ .name = fname, .direction = dir });
                }
            }
        }

        const kind: IndexKind = if (getJsonOptStr(obj, "kind")) |ks| blk_k: {
            if (std.ascii.eqlIgnoreCase(ks, "scalar")) break :blk_k .scalar;
            if (std.ascii.eqlIgnoreCase(ks, "composite")) break :blk_k .composite;
            if (std.ascii.eqlIgnoreCase(ks, "array_contains") or std.ascii.eqlIgnoreCase(ks, "array-contains")) break :blk_k .array_contains;
            if (std.ascii.eqlIgnoreCase(ks, "fulltext")) break :blk_k .fulltext;
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown index kind\"}") };
        } else if (fields_list.items.len > 1) .composite else .scalar;

        if (kind != .fulltext and fields_list.items.len == 0) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"index requires at least one field\"}") };
        }
        if (kind == .array_contains and fields_list.items.len != 1) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"array_contains index requires exactly 1 field\"}") };
        }

        const req_id: u32 = if (obj.get("id")) |iv| blk_id: {
            if (iv == .null) break :blk_id 0;
            if (iv != .integer or iv.integer < 0) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid id\"}") };
            }
            break :blk_id std.math.cast(u32, iv.integer) orelse {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"id out of range\"}") };
            };
        } else 0;

        const is_online = if (obj.get("online")) |ov| (ov == .bool and ov.bool) else false;
        const explicit_part_id = getJsonOptStr(obj, "partition_id");
        const state: IndexState = if (is_online)
            .building
        else if (getJsonOptStr(obj, "state")) |ss|
            (if (std.ascii.eqlIgnoreCase(ss, "building")) .building else .ready)
        else
            .ready;
        const max_arr: usize = if (obj.get("max_array_index_elements")) |mv|
            (if (mv == .integer and mv.integer > 0) @as(usize, @intCast(mv.integer)) else model.default_max_array_index_elements)
        else
            model.default_max_array_index_elements;
        const req_name = getJsonOptStr(obj, "name") orelse "";

        var resolved_id: u32 = req_id;
        var created = false;
        var auto_name: ?[]u8 = null;
        defer if (auto_name) |an| allocator.free(an);

        if (self.raft_engine) |re| {
            var already_exists = false;
            const probe = IndexDef{
                .id = req_id,
                .name = req_name,
                .collection_pattern = pat,
                .kind = kind,
                .fields = fields_list.items,
                .state = state,
                .max_array_index_elements = max_arr,
            };
            if (req_id == 0) {
                self.lockEngineShared();
                if (self.partition_engine.index_mgr.findMatchingIndex(probe)) |existing| {
                    resolved_id = existing.id;
                    already_exists = true;
                }
                self.unlockEngineShared();
            }
            if (!already_exists) {
                // Pass `req_id` (0 for auto-ID) directly into Raft apply so ID assignment is deterministic (D5).
                const res = re.proposeAndAwaitAdminCommand(.{ .add_index = .{
                    .id = req_id,
                    .name = req_name,
                    .collection_pattern = pat,
                    .kind = kind,
                    .fields = fields_list.items,
                    .state = state,
                    .max_array_index_elements = max_arr,
                } }, 5000) catch |err| switch (err) {
                    error.IndexIdConflict => return .{ .status_code = 409, .body = try allocator.dupe(u8, "{\"error\":\"index_id_conflict\",\"message\":\"index id already exists with different definition\"}") },
                    else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"failed to add index\"}") },
                };
                switch (res) {
                    .applied => created = true,
                    .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                    .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
                }
            }

            var wake_raft_builder = false;
            self.lockEngineExclusiveDrained();
            defer {
                self.unlockEngineExclusive();
                if (wake_raft_builder) self.wakeIndexBuilder();
            }
            const applied_def = if (req_id != 0)
                self.partition_engine.index_mgr.getIndex(req_id)
            else
                self.partition_engine.index_mgr.findMatchingIndex(probe);
            if (applied_def) |def_applied| {
                resolved_id = def_applied.id;
                if (created and def_applied.state == .building) {
                    self.enqueueOnlineIndexBuildLocked(def_applied, explicit_part_id) catch |err| {
                        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                    };
                    wake_raft_builder = true;
                }
            }
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"created\":{s},\"indexes\":", .{
                resolved_id,
                if (created) "true" else "false",
            });
            try self.appendIndexesJsonLocked(&out, allocator);
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        }

        var should_wake_builder = false;
        self.lockEngineExclusiveDrained();
        defer {
            self.unlockEngineExclusive();
            if (should_wake_builder) self.wakeIndexBuilder();
        }

        if (req_id == 0) {
            const probe = IndexDef{
                .id = 0,
                .name = req_name,
                .collection_pattern = pat,
                .kind = kind,
                .fields = fields_list.items,
                .state = state,
                .max_array_index_elements = max_arr,
            };
            if (self.partition_engine.index_mgr.findMatchingIndex(probe)) |existing| {
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"created\":false,\"indexes\":", .{existing.id});
                try self.appendIndexesJsonLocked(&out, allocator);
                try out.append(allocator, '}');
                return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
            }
            resolved_id = self.partition_engine.index_mgr.nextAutoIndexId();
        }
        if (req_name.len == 0) {
            auto_name = try std.fmt.allocPrint(allocator, "idx_{d}", .{resolved_id});
        }
        const eff_name = auto_name orelse req_name;
        const new_def = IndexDef{
            .id = resolved_id,
            .name = eff_name,
            .collection_pattern = pat,
            .kind = kind,
            .fields = fields_list.items,
            .state = state,
            .max_array_index_elements = max_arr,
        };
        self.partition_engine.index_mgr.addIndex(new_def) catch |err| {
            return .{ .status_code = 400, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"invalid_argument\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        if (state == .ready) {
            _ = self.partition_engine.backfillIndex(new_def) catch |err| {
                _ = self.partition_engine.index_mgr.removeIndex(resolved_id);
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
        }
        _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, new_def, self.partition_engine.sync_wal) catch |err| {
            _ = self.partition_engine.index_mgr.removeIndex(resolved_id);
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        if (state == .building) {
            self.enqueueOnlineIndexBuildLocked(new_def, explicit_part_id) catch |err| {
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
            should_wake_builder = true;
        }
        self.refreshAtomicHealthSnapshotLocked();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"created\":true,\"indexes\":", .{resolved_id});
        try self.appendIndexesJsonLocked(&out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    fn dropIndexHttp(self: *ServerRuntime, allocator: Allocator, index_id: u32) !AdminHttpResult {
        if (self.raft_engine) |re| {
            const res = re.proposeAndAwaitAdminCommand(.{ .drop_index = .{ .index_id = index_id } }, 5000) catch {
                return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
            };
            switch (res) {
                .applied => {},
                .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
            }
        } else {
            self.lockEngineExclusiveDrained();
            defer self.unlockEngineExclusive();
            if (self.partition_engine.index_mgr.getIndex(index_id)) |existing| {
                var dropping_def = existing;
                dropping_def.state = .dropping;
                self.partition_engine.index_mgr.setIndexState(index_id, .dropping) catch {};
                _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, dropping_def, self.partition_engine.sync_wal) catch |err| {
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
            }
            self.refreshAtomicHealthSnapshotLocked();
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"indexes\":", .{index_id});
            try self.appendIndexesJsonLocked(&out, allocator);
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        }

        self.lockEngineShared();
        defer self.unlockEngineShared();
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"indexes\":", .{index_id});
        try self.appendIndexesJsonLocked(&out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    fn parseFieldTypeStr(s: []const u8) error{InvalidArgument}!model.FieldType {
        if (std.ascii.eqlIgnoreCase(s, "any")) return .any;
        if (std.ascii.eqlIgnoreCase(s, "null")) return .null;
        if (std.ascii.eqlIgnoreCase(s, "boolean") or std.ascii.eqlIgnoreCase(s, "bool")) return .boolean;
        if (std.ascii.eqlIgnoreCase(s, "int64") or std.ascii.eqlIgnoreCase(s, "int") or std.ascii.eqlIgnoreCase(s, "integer")) return .int64;
        if (std.ascii.eqlIgnoreCase(s, "float64") or std.ascii.eqlIgnoreCase(s, "float")) return .float64;
        if (std.ascii.eqlIgnoreCase(s, "number")) return .number;
        if (std.ascii.eqlIgnoreCase(s, "timestamp")) return .timestamp;
        if (std.ascii.eqlIgnoreCase(s, "string")) return .string;
        if (std.ascii.eqlIgnoreCase(s, "bytes")) return .bytes;
        if (std.ascii.eqlIgnoreCase(s, "reference") or std.ascii.eqlIgnoreCase(s, "ref")) return .reference;
        if (std.ascii.eqlIgnoreCase(s, "array")) return .array;
        if (std.ascii.eqlIgnoreCase(s, "object")) return .object;
        return error.InvalidArgument;
    }

    pub fn handleAdminSchemaRulesHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        method: []const u8,
        query_str: []const u8,
        json_body: []const u8,
    ) !AdminHttpResult {
        if (try self.requireAdminHttp(allocator, auth_opt)) |denied| return denied;

        if (std.mem.eql(u8, method, "DELETE")) {
            var target_col_owned: ?[]u8 = try extractQueryParamAlloc(allocator, query_str, "collection");
            defer if (target_col_owned) |tc| allocator.free(tc);
            if (target_col_owned == null and json_body.len > 0) {
                if (std.json.parseFromSlice(std.json.Value, allocator, json_body, .{})) |parsed| {
                    defer parsed.deinit();
                    if (parsed.value == .object) {
                        if (getJsonOptStr(parsed.value.object, "collection_pattern") orelse getJsonOptStr(parsed.value.object, "collection")) |s| {
                            target_col_owned = try allocator.dupe(u8, s);
                        }
                    }
                } else |_| {}
            }
            const target_col = target_col_owned orelse {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection query parameter\"}") };
            };

            var removed = false;
            if (self.raft_engine) |re| {
                self.lockEngineShared();
                removed = self.partition_engine.getSchemaRule(target_col) != null;
                self.unlockEngineShared();

                const res = re.proposeAndAwaitAdminCommand(.{ .delete_schema = .{
                    .collection_pattern = target_col,
                } }, 5000) catch {
                    return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"failed to replicate schema deletion\"}") };
                };
                switch (res) {
                    .applied => {},
                    .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                    .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
                }

                self.lockEngineShared();
                defer self.unlockEngineShared();
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(allocator);
                try out.print(allocator, "{{\"ok\":true,\"removed\":{s},\"schemas\":", .{if (removed) "true" else "false"});
                try self.appendSchemasJsonLocked(&out, allocator);
                try out.append(allocator, '}');
                return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
            }

            self.lockEngineExclusiveDrained();
            defer self.unlockEngineExclusive();
            removed = self.partition_engine.deleteSchemaRule(target_col) catch |err| {
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
            self.refreshAtomicHealthSnapshotLocked();

            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.print(allocator, "{{\"ok\":true,\"removed\":{s},\"schemas\":", .{if (removed) "true" else "false"});
            try self.appendSchemasJsonLocked(&out, allocator);
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        }

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
        }
        const obj = parsed.value.object;

        const pat = getJsonOptStr(obj, "collection_pattern") orelse getJsonOptStr(obj, "pattern") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection_pattern\"}") };
        };
        if (pat.len < 2 or pat[0] != '/' or pat[pat.len - 1] == '/') {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid collection_pattern\"}") };
        }

        const mode_str = getJsonOptStr(obj, "mode") orelse "strict";
        const mode = SchemaValidationMode.fromString(mode_str) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"mode must be strict, warn, or off\"}") };
        };
        const model_mode: model.schema.SchemaMode = switch (mode) {
            .off => .off,
            .warn => .warn,
            .strict => .strict,
        };
        const strict_fields = if (obj.get("strict_fields")) |sf| (sf == .bool and sf.bool) else false;

        var rules_list: std.ArrayList(model.FieldRule) = .empty;
        defer {
            for (rules_list.items) |fr| allocator.free(fr.name);
            rules_list.deinit(allocator);
        }

        if (obj.get("fields")) |fv| {
            if (fv != .null) {
                if (fv != .array) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fields must be an array\"}") };
                }
                for (fv.array.items) |item| {
                    if (item != .object) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field entries must be objects\"}") };
                    }
                    const fname = getJsonOptStr(item.object, "name") orelse {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field missing name\"}") };
                    };
                    const type_str = getJsonOptStr(item.object, "type") orelse getJsonOptStr(item.object, "field_type") orelse "any";
                    const ftype = parseFieldTypeStr(type_str) catch {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid field type\"}") };
                    };
                    const req = if (item.object.get("required")) |rv| (rv == .bool and rv.bool) else false;
                    const nullable = if (item.object.get("nullable")) |nv| (nv == .bool and nv.bool) else false;
                    try rules_list.append(allocator, .{
                        .name = try allocator.dupe(u8, fname),
                        .field_type = ftype,
                        .required = req,
                        .nullable = nullable,
                    });
                }
            }
        }

        const match_dup = try buildSchemaMatchPatternAlloc(allocator, pat);
        defer allocator.free(match_dup);

        const schema_rule = model.schema.SchemaRule{
            .collection_pattern = pat,
            .match_pattern = match_dup,
            .mode = model_mode,
            .strict_fields = strict_fields,
            .fields = rules_list.items,
        };

        if (self.raft_engine) |re| {
            const res = re.proposeAndAwaitAdminCommand(.{ .put_schema = schema_rule }, 5000) catch {
                return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"failed to replicate schema rule\"}") };
            };
            switch (res) {
                .applied => {},
                .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
            }

            self.lockEngineShared();
            defer self.unlockEngineShared();
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.appendSlice(allocator, "{\"ok\":true,\"collection_pattern\":");
            try writeJsonString(&out, allocator, pat);
            try out.print(allocator, ",\"mode\":\"{s}\",\"schemas\":", .{mode.toString()});
            try self.appendSchemasJsonLocked(&out, allocator);
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        }

        self.lockEngineExclusiveDrained();
        defer self.unlockEngineExclusive();

        self.partition_engine.putSchemaRule(schema_rule) catch |err| {
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        self.refreshAtomicHealthSnapshotLocked();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"collection_pattern\":");
        try writeJsonString(&out, allocator, pat);
        try out.print(allocator, ",\"mode\":\"{s}\",\"schemas\":", .{mode.toString()});
        try self.appendSchemasJsonLocked(&out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    pub fn handleAdminBackupHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        json_body: []const u8,
    ) !AdminHttpResult {
        if (try self.requireAdminHttp(allocator, auth_opt)) |denied| return denied;

        var custom_name: ?[]u8 = null;
        defer if (custom_name) |cn| allocator.free(cn);
        if (json_body.len > 0) {
            if (std.json.parseFromSlice(std.json.Value, allocator, json_body, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    if (getJsonOptStr(parsed.value.object, "name")) |n| {
                        if (n.len > 0) custom_name = try allocator.dupe(u8, n);
                    }
                }
            } else |_| {}
        }

        const epoch = self.cached_epoch_atomic.load(.acquire);
        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
        const seq = self.manual_backup_seq.fetchAdd(1, .monotonic);
        const backup_id = if (custom_name) |cn|
            try allocator.dupe(u8, cn)
        else
            try archive.backup_restore.generateImmutableBackupId(allocator, epoch, now_sec, seq);
        defer allocator.free(backup_id);

        const bucket = if (self.config.archive_bucket.len > 0) self.config.archive_bucket else "zdb-backups";
        var client = openArchiveClient(allocator, self.io, self.config, bucket) catch |err| {
            logger.err(self.io, "backup", "manual backup client init failed", &.{
                logger.Field.str("backup_id", backup_id),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        defer client.deinit();

        // Capture pinned MVCC checkpoint under a brief shared lock and stream files outside
        // any exclusive engine lock so manual backups never stall concurrent traffic (F10).
        self.lockEngineShared();
        const cp = self.lsm.createCheckpoint(allocator) catch |err| {
            self.unlockEngineShared();
            logger.err(self.io, "backup", "manual backup checkpoint failed", &.{
                logger.Field.str("backup_id", backup_id),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        self.unlockEngineShared();
        defer cp.deinit(allocator);

        const lineage_id = archive.wal_archiver.loadOrCreateLineageId(allocator, self.io, self.config.data_dir) catch |err| {
            logger.err(self.io, "backup", "manual backup lineage id load failed", &.{
                logger.Field.str("backup_id", backup_id),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        defer allocator.free(lineage_id);

        const sum = archive.BackupManager.streamBackupFromCheckpointWithOptions(
            allocator,
            &self.lsm,
            &cp,
            &client,
            backup_id,
            .{ .node_id = self.config.node_id, .lineage_id = lineage_id },
        ) catch |err| {
            logger.err(self.io, "backup", "manual backup stream failed", &.{
                logger.Field.str("backup_id", backup_id),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            const code: u16 = if (err == error.InvalidBackupName or err == error.InvalidNodeId) 400 else 500;
            return .{ .status_code = code, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        defer sum.deinit(allocator);

        self.metrics.recordBackupSuccess(self.io);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"backup_id\":");
        try writeJsonString(&out, allocator, sum.backup_name);
        try out.print(allocator, ",\"database_epoch\":{d},\"checkpoint_seq\":{d},\"sst_count\":{d},\"wal_count\":{d},\"total_bytes_uploaded\":{d}}}", .{
            sum.database_epoch,
            sum.checkpoint_seq,
            sum.sst_count,
            sum.wal_count,
            sum.total_bytes_uploaded,
        });
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    fn hasDotDotSegment(path: []const u8) bool {
        var i: usize = 0;
        while (i < path.len) {
            while (i < path.len and (path[i] == '/' or path[i] == '\\')) : (i += 1) {}
            const start = i;
            while (i < path.len and path[i] != '/' and path[i] != '\\') : (i += 1) {}
            const seg = path[start..i];
            if (std.mem.eql(u8, seg, "..")) return true;
        }
        return false;
    }

    fn canonicalizePathAllowMissingLeafAlloc(io: std.Io, allocator: Allocator, raw_path: []const u8) ![]u8 {
        const trimmed = std.mem.trimEnd(u8, raw_path, "/");
        if (trimmed.len == 0) return error.InvalidPath;
        if (std.Io.Dir.cwd().realPathFileAlloc(io, trimmed, allocator)) |canon| {
            return canon;
        } else |_| {}

        // Walk up ancestors until an existing directory is found, then canonicalize that ancestor
        // and append the verified relative tail (already proven free of `..`).
        var split_idx: usize = trimmed.len;
        while (std.mem.findScalarLast(u8, trimmed[0..split_idx], '/')) |slash| {
            const parent = if (slash == 0) "/" else trimmed[0..slash];
            if (std.Io.Dir.cwd().realPathFileAlloc(io, parent, allocator)) |canon_parent| {
                defer allocator.free(canon_parent);
                const tail = std.mem.trimStart(u8, trimmed[slash + 1 ..], "/");
                const clean_parent = std.mem.trimEnd(u8, canon_parent, "/");
                if (tail.len == 0) return allocator.dupe(u8, if (clean_parent.len == 0) "/" else clean_parent);
                return std.fmt.allocPrint(allocator, "{s}/{s}", .{ clean_parent, tail });
            } else |_| {}
            if (slash == 0) break;
            split_idx = slash;
        }

        // Relative path whose first segment does not yet exist: anchor at canonical cwd.
        if (trimmed[0] != '/') {
            const canon_cwd = try std.Io.Dir.cwd().realPathFileAlloc(io, ".", allocator);
            defer allocator.free(canon_cwd);
            const clean_cwd = std.mem.trimEnd(u8, canon_cwd, "/");
            return std.fmt.allocPrint(allocator, "{s}/{s}", .{ clean_cwd, trimmed });
        }
        return error.FileNotFound;
    }

    fn isPathStrictlyInside(child: []const u8, root: []const u8) bool {
        const clean_child = std.mem.trimEnd(u8, child, "/");
        const clean_root = std.mem.trimEnd(u8, root, "/");
        if (clean_root.len == 0) return clean_child.len > 1 and clean_child[0] == '/';
        if (clean_child.len <= clean_root.len) return false;
        return std.mem.startsWith(u8, clean_child, clean_root) and clean_child[clean_root.len] == '/';
    }

    fn isPathSameOrNested(a: []const u8, b: []const u8) bool {
        const ca = std.mem.trimEnd(u8, a, "/");
        const cb = std.mem.trimEnd(u8, b, "/");
        if (std.mem.eql(u8, ca, cb)) return true;
        return isPathStrictlyInside(ca, cb) or isPathStrictlyInside(cb, ca);
    }

    pub fn handleAdminRestoreHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        json_body: []const u8,
    ) !AdminHttpResult {
        if (try self.requireAdminHttp(allocator, auth_opt)) |denied| return denied;

        if (self.config.restore_root.len == 0) {
            return .{
                .status_code = 403,
                .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"HTTP restore requires --restore-root configuration\"}"),
            };
        }

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
        }
        const obj = parsed.value.object;
        if (obj.get("archive_endpoint")) |ep_v| {
            if (ep_v != .null) {
                return .{
                    .status_code = 403,
                    .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"caller-supplied archive_endpoint is not allowed\"}"),
                };
            }
        }
        const backup_id = getJsonOptStr(obj, "backup_id") orelse getJsonOptStr(obj, "backup") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing backup_id\"}") };
        };
        if (backup_id.len == 0 or std.mem.findScalar(u8, backup_id, '/') != null or std.mem.findScalar(u8, backup_id, '\\') != null or hasDotDotSegment(backup_id)) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid backup_id\"}") };
        }
        const target_dir = getJsonOptStr(obj, "target_data_dir") orelse getJsonOptStr(obj, "data_dir") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing target_data_dir\"}") };
        };
        if (target_dir.len == 0 or std.mem.findScalar(u8, target_dir, 0) != null or hasDotDotSegment(target_dir)) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"target_data_dir contains invalid path traversal\"}") };
        }

        const canon_root = std.Io.Dir.cwd().realPathFileAlloc(self.io, self.config.restore_root, allocator) catch {
            return .{ .status_code = 403, .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"configured restore_root does not exist\"}") };
        };
        defer allocator.free(canon_root);

        const canon_data = std.Io.Dir.cwd().realPathFileAlloc(self.io, self.config.data_dir, allocator) catch {
            return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"failed to canonicalize live data_dir\"}") };
        };
        defer allocator.free(canon_data);

        const canon_target = canonicalizePathAllowMissingLeafAlloc(self.io, allocator, target_dir) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"failed to canonicalize target_data_dir\"}") };
        };
        defer allocator.free(canon_target);

        if (!isPathStrictlyInside(canon_target, canon_root)) {
            return .{
                .status_code = 403,
                .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"target_data_dir must be strictly inside configured restore_root\"}"),
            };
        }
        if (isPathSameOrNested(canon_target, canon_data)) {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"cannot restore directly over live running data_dir\"}"),
            };
        }

        // Always use server-configured archive endpoint and bucket (zero SSRF or arbitrary local path read).
        const archive_bucket = if (self.config.archive_bucket.len > 0) self.config.archive_bucket else "zdb-backups";
        const effective_ep = if (self.config.archive_endpoint.len > 0)
            try allocator.dupe(u8, self.config.archive_endpoint)
        else
            try std.fmt.allocPrint(allocator, "{s}/archive", .{self.config.data_dir});
        defer allocator.free(effective_ep);

        const use_sigv4 = self.config.archive_access_key_id.len > 0 and
            self.config.archive_secret_access_key.len > 0 and
            (std.mem.startsWith(u8, effective_ep, "http://") or std.mem.startsWith(u8, effective_ep, "https://"));

        const rsum = (if (use_sigv4) blk_sv4: {
            var client = openArchiveClient(allocator, self.io, self.config, archive_bucket) catch |err| {
                break :blk_sv4 err;
            };
            defer client.deinit();
            break :blk_sv4 archive.BackupManager.restoreFromStorePitrForNode(
                allocator,
                self.io,
                &client,
                backup_id,
                canon_target,
                archive.backup_restore.default_max_total_backup_bytes,
                null,
                null,
                false,
                self.config.node_id,
            );
        } else archive.BackupManager.restoreFromArchive(allocator, self.io, .{
            .backup_id_or_path = backup_id,
            .target_data_dir = canon_target,
            .archive_endpoint = effective_ep,
            .archive_bucket = archive_bucket,
            .signing_key = if (self.config.archive_signing_key.len > 0) self.config.archive_signing_key else null,
            .bearer_token = if (self.config.archive_bearer_token.len > 0) self.config.archive_bearer_token else null,
            .node_id = self.config.node_id,
        })) catch |err| {
            logger.err(self.io, "backup", "admin restore failed", &.{
                logger.Field.str("backup_id", backup_id),
                logger.Field.str("target_data_dir", target_dir),
                logger.Field.str("error", @errorName(err)),
            });
            return .{ .status_code = 400, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"restore_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        defer rsum.deinit(allocator);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"backup_name\":");
        try writeJsonString(&out, allocator, rsum.backup_name);
        try out.print(allocator, ",\"previous_epoch\":{d},\"new_epoch\":{d},\"sst_count\":{d},\"wal_count\":{d},\"partitions_updated\":{d}}}", .{
            rsum.previous_epoch,
            rsum.new_epoch,
            rsum.sst_count,
            rsum.wal_count,
            rsum.partitions_updated,
        });
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    pub fn handleAdminGcHttp(
        self: *ServerRuntime,
        allocator: Allocator,
        auth_opt: ?AuthContext,
        json_body: []const u8,
    ) !AdminHttpResult {
        if (try self.requireAdminHttp(allocator, auth_opt)) |denied| return denied;

        var target_partition: ?[]u8 = null;
        defer if (target_partition) |tp| allocator.free(tp);
        var explicit_floor: ?u64 = null;
        var retain_override: ?u64 = null;
        var retention_sec_override: ?u64 = null;

        if (json_body.len > 0) {
            const trimmed = std.mem.trim(u8, json_body, " \t\r\n");
            if (trimmed.len > 0) {
                var parsed = std.json.parseFromSlice(std.json.Value, allocator, trimmed, .{}) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
                };
                defer parsed.deinit();
                if (parsed.value != .object) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
                }
                const obj = parsed.value.object;
                if (getJsonOptStr(obj, "partition_id")) |pid| {
                    if (pid.len > 0) target_partition = try allocator.dupe(u8, pid);
                }
                explicit_floor = parseJsonOptU64(obj, "target_floor") catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid target_floor\"}") };
                };
                retain_override = parseJsonOptU64(obj, "retain_revisions") catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid retain_revisions\"}") };
                };
                retention_sec_override = parseJsonOptU64(obj, "retention_sec") catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid retention_sec\"}") };
                };
            }
        }

        if (self.raft_engine) |re| {
            var pids_owned: [][]u8 = &.{};
            defer {
                for (pids_owned) |p| allocator.free(p);
                if (pids_owned.len > 0) allocator.free(pids_owned);
            }
            if (target_partition) |tp| {
                pids_owned = try allocator.alloc([]u8, 1);
                pids_owned[0] = try allocator.dupe(u8, tp);
            } else {
                self.lockEngineShared();
                pids_owned = self.discoverActivePartitionsLocked(allocator) catch |err| {
                    self.unlockEngineShared();
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
                self.unlockEngineShared();
            }

            var stats: partition.gc.GcCycleStats = .{};
            for (pids_owned) |pid| {
                const gid: u32 = if (re.groupCount() > 1) re.groupForPartition(pid) else 0;
                const is_leader = re.groupStatus(gid).role == .leader;
                if (is_leader) {
                    self.lockEngineExclusiveDrained();
                    const saved_retain = self.gc_manager.config.retain_revisions;
                    const saved_ret_ns = self.gc_manager.config.retention_ns;
                    if (retain_override) |ro| {
                        self.gc_manager.config.retain_revisions = ro;
                        if (retention_sec_override == null) self.gc_manager.config.retention_ns = 0;
                    }
                    if (retention_sec_override) |rs| {
                        self.gc_manager.config.retention_ns = rs *| std.time.ns_per_s;
                    }
                    const cur_floor = self.partition_engine.gcFloorRevision(pid, null) catch 0;
                    const safe_floor = self.gc_manager.computeSafeTargetFloor(pid, explicit_floor) catch |err| {
                        self.gc_manager.config.retain_revisions = saved_retain;
                        self.gc_manager.config.retention_ns = saved_ret_ns;
                        self.unlockEngineExclusive();
                        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                    };
                    const sweep_pending = zdb_core.consensus.raft.hasReceiptSweepPending(allocator, &self.lsm, pid) catch false;
                    self.gc_manager.config.retain_revisions = saved_retain;
                    self.gc_manager.config.retention_ns = saved_ret_ns;
                    self.unlockEngineExclusive();

                    if (safe_floor > cur_floor or sweep_pending) {
                        const prop = re.proposeAndAwaitCommandOnGroup(gid, .{ .advance_gc_floor = .{
                            .partition_id = pid,
                            .new_gc_floor = @max(safe_floor, cur_floor),
                        } }, 5000) catch |err| {
                            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                        };
                        switch (prop) {
                            .committed => |o| o.deinit(self.allocator),
                            .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                            .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
                        }
                    }
                } else if (explicit_floor != null) {
                    return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") };
                }

                // Physically sweep ONLY up to the Raft-replicated `gc_floor_revision`.
                self.lockEngineExclusiveDrained();
                const s = self.gc_manager.sweepUpToReplicatedFloor(pid) catch |err| {
                    self.unlockEngineExclusive();
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
                self.unlockEngineExclusive();
                stats.previous_gc_floor = @max(stats.previous_gc_floor, s.previous_gc_floor);
                stats.new_gc_floor = @max(stats.new_gc_floor, s.new_gc_floor);
                stats.journal_deleted += s.journal_deleted;
                stats.receipts_deleted += s.receipts_deleted;
                stats.tombstones_deleted += s.tombstones_deleted;
                stats.snapshots_expired += s.snapshots_expired;
                if (s.has_more) stats.has_more = true;
            }
            self.lockEngineExclusiveDrained();
            const d = self.gc_manager.collectDroppedIndexes(null) catch |err| {
                self.unlockEngineExclusive();
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
            stats.dropped_index_keys_deleted += d.keys_deleted;
            stats.dropped_indexes_removed += d.indexes_removed;
            if (d.has_more) stats.has_more = true;
            self.refreshAtomicHealthSnapshotLocked();
            self.unlockEngineExclusive();

            return .{
                .status_code = 200,
                .body = try std.fmt.allocPrint(
                    allocator,
                    "{{\"ok\":true,\"journal_deleted\":{d},\"receipts_deleted\":{d},\"tombstones_deleted\":{d},\"dropped_index_keys_deleted\":{d},\"dropped_indexes_removed\":{d},\"snapshots_expired\":{d},\"previous_gc_floor\":{d},\"new_gc_floor\":{d},\"has_more\":{s}}}",
                    .{
                        stats.journal_deleted,
                        stats.receipts_deleted,
                        stats.tombstones_deleted,
                        stats.dropped_index_keys_deleted,
                        stats.dropped_indexes_removed,
                        stats.snapshots_expired,
                        stats.previous_gc_floor,
                        stats.new_gc_floor,
                        if (stats.has_more) "true" else "false",
                    },
                ),
            };
        }

        self.lockEngineExclusiveDrained();
        defer self.unlockEngineExclusive();

        const saved_retain = self.gc_manager.config.retain_revisions;
        const saved_retention_ns = self.gc_manager.config.retention_ns;
        if (retain_override) |ro| {
            self.gc_manager.config.retain_revisions = ro;
            if (retention_sec_override == null) {
                self.gc_manager.config.retention_ns = 0;
            }
        }
        if (retention_sec_override) |rs| {
            self.gc_manager.config.retention_ns = rs *| std.time.ns_per_s;
        }
        defer {
            self.gc_manager.config.retain_revisions = saved_retain;
            self.gc_manager.config.retention_ns = saved_retention_ns;
        }

        var stats: partition.gc.GcCycleStats = .{};
        if (target_partition) |pid| {
            stats = self.gc_manager.runCycle(pid, explicit_floor) catch |err| {
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
        } else {
            const pids = try self.discoverActivePartitionsLocked(allocator);
            defer {
                for (pids) |p| allocator.free(p);
                allocator.free(pids);
            }
            if (explicit_floor != null) {
                for (pids) |pid| {
                    const s = self.gc_manager.sweepStep(pid, explicit_floor) catch |err| {
                        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                    };
                    stats.journal_deleted += s.journal_deleted;
                    stats.receipts_deleted += s.receipts_deleted;
                    stats.tombstones_deleted += s.tombstones_deleted;
                    stats.snapshots_expired += s.snapshots_expired;
                    stats.new_gc_floor = @max(stats.new_gc_floor, s.new_gc_floor);
                    if (s.has_more) stats.has_more = true;
                }
                const d = self.gc_manager.collectDroppedIndexes(null) catch |err| {
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
                stats.dropped_index_keys_deleted += d.keys_deleted;
                stats.dropped_indexes_removed += d.indexes_removed;
                if (d.has_more) stats.has_more = true;
            } else {
                const const_pids = try allocator.alloc([]const u8, pids.len);
                defer allocator.free(const_pids);
                for (pids, 0..) |p, i| const_pids[i] = p;
                stats = self.gc_manager.runCycleAllPartitions(const_pids) catch |err| {
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
            }
        }
        self.refreshAtomicHealthSnapshotLocked();

        return .{
            .status_code = 200,
            .body = try std.fmt.allocPrint(
                allocator,
                "{{\"ok\":true,\"journal_deleted\":{d},\"receipts_deleted\":{d},\"tombstones_deleted\":{d},\"dropped_index_keys_deleted\":{d},\"dropped_indexes_removed\":{d},\"snapshots_expired\":{d},\"previous_gc_floor\":{d},\"new_gc_floor\":{d},\"has_more\":{s}}}",
                .{
                    stats.journal_deleted,
                    stats.receipts_deleted,
                    stats.tombstones_deleted,
                    stats.dropped_index_keys_deleted,
                    stats.dropped_indexes_removed,
                    stats.snapshots_expired,
                    stats.previous_gc_floor,
                    stats.new_gc_floor,
                    if (stats.has_more) "true" else "false",
                },
            ),
        };
    }

    fn revokeWsConnSubscriptions(self: *ServerRuntime, conn: *WsConnection) void {
        conn.outbound_mutex.lockUncancelable(self.io);
        var dropped_bytes: usize = 0;
        for (conn.outbound_queue.items) |item| {
            dropped_bytes += item.len;
            self.allocator.free(item);
        }
        conn.outbound_queue.clearRetainingCapacity();
        conn.queued_bytes = 0;
        conn.outbound_mutex.unlock(self.io);
        if (dropped_bytes > 0) {
            self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
        }

        const sids = conn.popAllSubIds(self.allocator) catch return;
        defer self.allocator.free(sids);
        if (sids.len == 0) return;
        self.lockEngineExclusiveDrained();
        for (sids) |sid| {
            _ = self.realtime_engine.unsubscribe(sid);
        }
        self.unlockEngineExclusive();
        self.refreshEngineMetrics();
    }

    fn rebindWsConnSubscriptions(self: *ServerRuntime, conn: *WsConnection, new_auth: AuthContext) void {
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

        while (true) {
            conn.outbound_mutex.lockUncancelable(self.io);
            while (conn.outbound_queue.items.len == 0 and !conn.closed.load(.acquire)) {
                conn.outbound_cond.waitUncancelable(self.io, &conn.outbound_mutex);
            }
            if (conn.closed.load(.acquire)) {
                var rem_bytes: usize = 0;
                for (conn.outbound_queue.items) |item| {
                    rem_bytes += item.len;
                    self.allocator.free(item);
                }
                conn.outbound_queue.clearRetainingCapacity();
                conn.queued_bytes = 0;
                conn.outbound_mutex.unlock(self.io);
                if (rem_bytes > 0) {
                    self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(rem_bytes)));
                }
                return;
            }

            const msg = conn.outbound_queue.orderedRemove(0);
            conn.queued_bytes -= msg.len;
            conn.inflight_bytes += msg.len;
            conn.outbound_mutex.unlock(self.io);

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
        }
    }

    pub fn broadcastPendingDeltas(self: *ServerRuntime) void {
        const PendingMsg = struct {
            conn: *WsConnection,
            sub_id: u64,
            frame: ?[]u8,
        };
        var to_send: std.ArrayList(PendingMsg) = .empty;
        defer {
            for (to_send.items) |m| {
                m.conn.release(self.allocator);
                if (m.frame) |f| self.allocator.free(f);
            }
            to_send.deinit(self.allocator);
        }

        var total_candidates: u64 = 0;
        var total_fanout: u64 = 0;
        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);

        self.ws_mutex.lockUncancelable(self.io);
        // Ensure all in-flight pipelined WAL flushes are durable before emitting ANY realtime event!
        // Safe & deadlock-free: Phase 2 never acquires `engine_rwlock` or `ws_mutex`, and holding
        // `engine_rwlock` exclusively prevents new Phase 1 batches from starting until drain completes.
        self.lockEngineExclusiveDrained();
        if (self.lsm.isPoisoned()) {
            self.unlockEngineExclusive();
            self.ws_mutex.unlock(self.io);
            return;
        }

        const epoch = self.partition_engine.databaseEpoch();
        const sec_ver = self.partition_engine.currentSecurityVersion();

        // O(matching dirty subscriptions): NEVER scan idle connections or idle subscriptions!
        const dirty_ids = self.realtime_engine.takeDirtySubscriptionIds(self.allocator) catch &[_]u64{};
        defer if (dirty_ids.len > 0) self.allocator.free(dirty_ids);

        for (dirty_ids) |sid| {
            total_candidates += 1;
            const batch = self.realtime_engine.drainSubscriptionEvents(self.allocator, sid) catch continue;
            defer batch.deinit(self.allocator);
            if (batch.isEmpty()) continue;

            const conn = self.ws_conns_by_id.get(batch.conn_id) orelse continue;
            if (conn.closed.load(.acquire)) continue;
            if (conn.isAuthExpired(now_sec)) {
                self.realtime_engine.unsubscribeConnection(conn.id);
                conn.sub_mutex.lockUncancelable(self.io);
                conn.sub_ids.clearRetainingCapacity();
                conn.sub_mutex.unlock(self.io);
                continue;
            }

            if (batch.resync) |sig| {
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(self.allocator);
                wire.writeU64Le(&out, self.allocator, sid) catch continue;
                wire.writeU16Le(&out, self.allocator, @backingInt(sig.code)) catch continue;
                out.append(self.allocator, @backingInt(sig.reason)) catch continue;
                wire.writeBytes(&out, self.allocator, sig.message) catch continue;
                const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
                const frame = wire.encodeFrame(self.allocator, .subscribe_resync, 0, req_id, out.items) catch continue;
                if (!conn.retain()) {
                    self.allocator.free(frame);
                    continue;
                }
                to_send.append(self.allocator, .{ .conn = conn, .sub_id = sid, .frame = frame }) catch {
                    conn.release(self.allocator);
                    self.allocator.free(frame);
                    continue;
                };
                total_fanout += 1;
                continue;
            }

            const fallback_pid = self.realtime_engine.getSubscriptionPartitionId(sid) orelse "";
            const wire_events = batch.toWireChangeEvents(self.allocator, fallback_pid) catch continue;
            defer {
                for (wire_events) |ev| ev.deinit(self.allocator);
                self.allocator.free(wire_events);
            }

            if (wire_events.len > 0) {
                var payload: std.ArrayList(u8) = .empty;
                defer payload.deinit(self.allocator);
                wire.writeU64Le(&payload, self.allocator, sid) catch continue;
                wire.writeU64Le(&payload, self.allocator, epoch) catch continue;
                wire.writeU64Le(&payload, self.allocator, sec_ver) catch continue;
                wire.writeU32Le(&payload, self.allocator, @intCast(wire_events.len)) catch continue;
                var ok = true;
                for (wire_events) |ev| {
                    encodeWireChangeEvent(&payload, self.allocator, ev) catch {
                        ok = false;
                        break;
                    };
                }
                if (!ok) continue;

                const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
                const frame = wire.encodeFrame(self.allocator, .subscribe_delta, 0, req_id, payload.items) catch continue;
                if (!conn.retain()) {
                    self.allocator.free(frame);
                    continue;
                }
                to_send.append(self.allocator, .{ .conn = conn, .sub_id = sid, .frame = frame }) catch {
                    conn.release(self.allocator);
                    self.allocator.free(frame);
                    continue;
                };
                total_fanout += 1;
            } else if (batch.invalidates.len > 0) {
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(self.allocator);
                wire.writeU64Le(&out, self.allocator, sid) catch continue;
                wire.writeU16Le(&out, self.allocator, @backingInt(ErrorCode.force_resync)) catch continue;
                out.append(self.allocator, @backingInt(wire.SubscribeResyncReason.backpressure)) catch continue;
                wire.writeBytes(&out, self.allocator, "class_c_invalidate") catch continue;
                const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
                const frame = wire.encodeFrame(self.allocator, .subscribe_resync, 0, req_id, out.items) catch continue;
                if (!conn.retain()) {
                    self.allocator.free(frame);
                    continue;
                }
                to_send.append(self.allocator, .{ .conn = conn, .sub_id = sid, .frame = frame }) catch {
                    conn.release(self.allocator);
                    self.allocator.free(frame);
                    continue;
                };
                total_fanout += 1;
            }
        }

        self.unlockEngineExclusive();
        self.ws_mutex.unlock(self.io);

        if (total_candidates > 0) {
            self.metrics.recordSubscriptionDispatch(self.io, total_candidates, total_fanout);
        }

        // Non-blocking enqueue into each WsConnection's bounded outbound queue so slow/stalled
        // subscribers NEVER block Raft apply ticks or mutation commit threads.
        for (to_send.items) |*msg| {
            const frame = msg.frame orelse continue;
            const conn = msg.conn;

            conn.outbound_mutex.lockUncancelable(self.io);
            if (conn.closed.load(.acquire)) {
                conn.outbound_mutex.unlock(self.io);
                continue;
            }

            const cur_pending = conn.queued_bytes + conn.inflight_bytes;
            if (self.config.ws_max_pending_bytes > 0 and
                cur_pending + frame.len > self.config.ws_max_pending_bytes)
            {
                var dropped_bytes: usize = 0;
                for (conn.outbound_queue.items) |item| {
                    dropped_bytes += item.len;
                    self.allocator.free(item);
                }
                conn.outbound_queue.clearRetainingCapacity();
                conn.queued_bytes = 0;
                if (dropped_bytes > 0) {
                    self.metrics.addPendingSocketBytes(self.io, -@as(i64, @intCast(dropped_bytes)));
                }

                if (!conn.resync_sent) {
                    conn.resync_sent = true;
                    var out: std.ArrayList(u8) = .empty;
                    defer out.deinit(self.allocator);
                    if (wire.writeU64Le(&out, self.allocator, msg.sub_id)) |_| {
                        if (wire.writeU16Le(&out, self.allocator, @backingInt(ErrorCode.force_resync))) |_| {
                            if (out.append(self.allocator, @backingInt(wire.SubscribeResyncReason.backpressure))) |_| {
                                if (wire.writeBytes(&out, self.allocator, "ws max_pending_bytes exceeded")) |_| {
                                    if (wire.encodeFrame(self.allocator, .subscribe_resync, 0, 0, out.items)) |resync_frame| {
                                        conn.outbound_queue.append(self.allocator, resync_frame) catch {
                                            self.allocator.free(resync_frame);
                                        };
                                        if (conn.outbound_queue.items.len > 0) {
                                            conn.queued_bytes += resync_frame.len;
                                            self.metrics.addPendingSocketBytes(self.io, @intCast(resync_frame.len));
                                            conn.outbound_cond.signal(self.io);
                                        }
                                    } else |_| {}
                                } else |_| {}
                            } else |_| {}
                        } else |_| {}
                    } else |_| {}
                    conn.outbound_mutex.unlock(self.io);
                } else {
                    // Already notified of backpressure and still stalled: disconnect slow client.
                    conn.closed.store(true, .release);
                    conn.outbound_cond.broadcast(self.io);
                    conn.outbound_mutex.unlock(self.io);
                    conn.stream.shutdown(self.io, .both) catch {};
                }
                continue;
            }

            conn.outbound_queue.append(self.allocator, frame) catch {
                conn.outbound_mutex.unlock(self.io);
                continue;
            };
            msg.frame = null; // ownership transferred to outbound_queue
            conn.queued_bytes += frame.len;
            conn.outbound_cond.signal(self.io);
            conn.outbound_mutex.unlock(self.io);
            self.metrics.addPendingSocketBytes(self.io, @intCast(frame.len));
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
            self.threads_mutex.lockUncancelable(self.io);
            const active_http = self.conn_threads.items.len;
            self.threads_mutex.unlock(self.io);
            if (active_http >= max_http_connections) {
                stream.close(self.io);
                continue;
            }
            const ct = self.runtime.allocator.create(ConnThread) catch {
                stream.close(self.io);
                continue;
            };
            ct.* = .{ .thread = undefined, .done = .init(false) };
            ct.thread = std.Thread.spawn(.{}, connectionWorker, .{ self, stream, ct }) catch {
                self.runtime.allocator.destroy(ct);
                stream.close(self.io);
                continue;
            };
            self.threads_mutex.lockUncancelable(self.io);
            self.conn_threads.append(self.runtime.allocator, ct) catch {
                ct.thread.detach();
                self.runtime.allocator.destroy(ct);
            };
            self.threads_mutex.unlock(self.io);
        }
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
                        writeHttpResponse(stream, self.io, 408, "text/plain", "Request Timeout") catch {};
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
                    writeHttpResponse(stream, self.io, 431, "text/plain", "Headers Too Large") catch {};
                    return;
                }
                if (std.mem.find(u8, raw_buf.items, "\r\n\r\n")) |idx| {
                    header_end = idx + 4;
                } else if (hasInvalidLineEndingInHeader(raw_buf.items)) {
                    writeHttpResponse(stream, self.io, 400, "text/plain", "Bad Request") catch {};
                    return;
                }
            }

            const hdr_end = header_end.?;
            // Duplicate the header bytes before reading the HTTP body so `raw_buf` growth/reallocation
            // can NEVER invalidate borrowed header slices in `req` (CWE-416).
            const head_copy = allocator.dupe(u8, raw_buf.items[0..hdr_end]) catch return;
            defer allocator.free(head_copy);
            const req = parseHttpHead(head_copy) catch {
                writeHttpResponse(stream, self.io, 400, "text/plain", "Bad Request") catch {};
                return;
            };

            // Check WebSocket upgrade on /ws or /v1/ws
            if ((std.mem.eql(u8, req.path_no_query, "/ws") or std.mem.eql(u8, req.path_no_query, "/v1/ws")) and req.is_websocket) {
                if (self.isLoopbackDevGuardActive() and !isAllowedLoopbackHost(req.host)) {
                    writeHttpResponse(stream, self.io, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}") catch {};
                    return;
                }
                if (req.origin) |origin| {
                    if (!isAllowedAdminOrigin(origin, req.host, self.runtime.config.listen, self.bound_port)) {
                        writeHttpResponse(stream, self.io, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin WebSocket upgrade rejected\"}") catch {};
                        return;
                    }
                }
                const ws_key = req.sec_websocket_key orelse {
                    writeHttpResponse(stream, self.io, 400, "text/plain", "Missing Sec-WebSocket-Key") catch {};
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
                writeStreamAll(stream, self.io, resp) catch return;

                owns_stream = false;
                self.serveWebSocket(stream, raw_buf.items[hdr_end..]);
                return;
            }

            // Read HTTP body if Content-Length specified
            if (req.content_length > max_http_body_bytes) {
                writeHttpResponse(stream, self.io, 413, "text/plain", "Payload Too Large") catch {};
                return;
            }
            const body_deadline_ns: i64 = self.runtime.clock.clock().nowNs() + @as(i64, http_read_timeout_ms) * std.time.ns_per_ms;
            while (raw_buf.items.len < hdr_end + req.content_length) {
                if (self.stop_requested.load(.acquire)) return;
                if (self.runtime.clock.clock().nowNs() >= body_deadline_ns) {
                    writeHttpResponse(stream, self.io, 408, "text/plain", "Request Timeout") catch {};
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
            writeHttpResponseWithKeepAlive(stream, self.io, 200, "application/json", json, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/readyz")) {
            // Lock-free /readyz: NEVER acquires `engine_mutex` / `engine_rwlock` so readiness probes respond
            // instantaneously even under heavy write or index backfill load.
            const ready = self.runtime.ready_atomic.load(.acquire) and !self.runtime.lsm.isPoisoned();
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
                writeHttpResponseWithKeepAlive(stream, self.io, if (ready) 200 else 503, "application/json", jbuf.items, keep_alive) catch return false;
            } else {
                var buf: [256]u8 = undefined;
                const json = std.fmt.bufPrint(
                    &buf,
                    "{{\"ready\":{s},\"database_epoch\":{d},\"current_seq\":{d}}}",
                    .{ if (ready) "true" else "false", epoch, cur_seq },
                ) catch return false;
                writeHttpResponseWithKeepAlive(stream, self.io, if (ready) 200 else 503, "application/json", json, keep_alive) catch return false;
            }
            return true;
        }

        const is_admin_path = std.mem.startsWith(u8, req.path_no_query, "/admin/") or std.mem.eql(u8, req.path_no_query, "/admin");
        const is_studio_path = std.mem.eql(u8, req.path_no_query, "/studio") or std.mem.eql(u8, req.path_no_query, "/studio/");
        if (is_admin_path or is_studio_path) {
            if (self.isLoopbackDevGuardActive() and !isAllowedLoopbackHost(req.host)) {
                writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", keep_alive) catch return false;
                return true;
            }
        }
        if (is_admin_path) {
            if (req.origin) |origin| {
                if (!isAllowedAdminOrigin(origin, req.host, self.runtime.config.listen, self.bound_port)) {
                    writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin admin request rejected\"}", keep_alive) catch return false;
                    return true;
                }
            }
        }

        if (is_admin_path and
            (std.mem.eql(u8, req.method, "POST") or std.mem.eql(u8, req.method, "PUT") or std.mem.eql(u8, req.method, "DELETE")))
        {
            if (self.checkAdminCsrf(req, body)) |csrf_err_json| {
                writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", csrf_err_json, keep_alive) catch return false;
                return true;
            }
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/raft/compact")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const allowed = if (http_auth) |a| isAdminAuth(a) else self.runtime.config.allow_anonymous_dev;
            if (!allowed) {
                writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"permission_denied\"}", keep_alive) catch return false;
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
                writeHttpResponseWithKeepAlive(stream, self.io, 200, "application/json", json, keep_alive) catch return false;
            } else {
                writeHttpResponseWithKeepAlive(stream, self.io, 400, "application/json", "{\"error\":\"raft_not_enabled\"}", keep_alive) catch return false;
            }
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path_no_query, "/metrics")) {
            if (self.runtime.config.metrics_require_auth and !self.runtime.config.allow_anonymous_dev) {
                const has_jwt_verifier = self.runtime.config.jwt_hs256_secret.len > 0 or self.runtime.config.jwks_url.len > 0;
                if (has_jwt_verifier) {
                    const tok = req.bearer_token orelse {
                        writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"monitoring credentials required\"}", keep_alive) catch return false;
                        return true;
                    };
                    const sec_ver = self.runtime.security_tracker.currentVersion();
                    const auth = self.runtime.validateJwt(tok, sec_ver) catch {
                        writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                        return true;
                    };
                    defer auth.deinit(self.runtime.allocator);
                    const is_metrics_role = auth.claims == .object and blk_m: {
                        const role = auth.claims.getField("role");
                        break :blk_m role == .string and std.mem.eql(u8, role.string, "metrics");
                    };
                    if (!isAdminAuth(auth) and !is_metrics_role) {
                        writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"permission_denied\",\"message\":\"monitoring or admin role required\"}", keep_alive) catch return false;
                        return true;
                    }
                }
            }
            self.runtime.refreshEngineMetrics();
            const want_json = std.mem.find(u8, req.query, "format=json") != null or
                (req.accept != null and std.mem.find(u8, req.accept.?, "application/json") != null);
            if (want_json) {
                const json = self.runtime.renderMetricsJsonAlloc(allocator) catch return false;
                defer allocator.free(json);
                writeHttpResponseWithKeepAlive(stream, self.io, 200, "application/json", json, keep_alive) catch return false;
            } else {
                const prom = self.runtime.renderMetricsPrometheusAlloc(allocator) catch return false;
                defer allocator.free(prom);
                writeHttpResponseWithKeepAlive(stream, self.io, 200, "text/plain; version=0.0.4", prom, keep_alive) catch return false;
            }
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/v1/rpc")) {
            if (self.isLoopbackDevGuardActive()) {
                if (!isAllowedLoopbackHost(req.host)) {
                    writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"forbidden\",\"message\":\"non-loopback Host header rejected\"}", keep_alive) catch return false;
                    return true;
                }
                if (req.origin) |origin| {
                    if (!isAllowedAdminOrigin(origin, req.host, self.runtime.config.listen, self.bound_port)) {
                        writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"cross-origin rpc request rejected\"}", keep_alive) catch return false;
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
                    writeHttpResponseWithKeepAlive(stream, self.io, 403, "application/json", "{\"error\":\"csrf_rejected\",\"message\":\"POST /v1/rpc requires Content-Type: application/octet-stream or application/x-zdb-frame\"}", keep_alive) catch return false;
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
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/octet-stream", err_frame, keep_alive) catch return false;
                    return true;
                };
            }

            const resp_frame = self.runtime.handleWireFrame(allocator, body, null, http_auth) catch return false;
            defer allocator.free(resp_frame);
            writeHttpResponseWithKeepAlive(stream, self.io, 200, "application/octet-stream", resp_frame, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "GET") and (std.mem.eql(u8, req.path_no_query, "/studio") or std.mem.eql(u8, req.path_no_query, "/studio/"))) {
            writeHttpResponseWithKeepAlive(stream, self.io, 200, "text/html; charset=utf-8", studio_html, keep_alive) catch return false;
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
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }

            const res = self.runtime.handleAdminSecurity(allocator, http_auth, @backingInt(act), body) catch {
                writeHttpResponseWithKeepAlive(stream, self.io, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            writeHttpResponseWithKeepAlive(stream, self.io, res.status_code, "application/json", res.body, keep_alive) catch return false;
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
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminIndexHttp(allocator, http_auth, req.method, req.query, body) catch {
                writeHttpResponseWithKeepAlive(stream, self.io, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            writeHttpResponseWithKeepAlive(stream, self.io, res.status_code, "application/json", res.body, keep_alive) catch return false;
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
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminSchemaRulesHttp(allocator, http_auth, req.method, req.query, body) catch {
                writeHttpResponseWithKeepAlive(stream, self.io, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            writeHttpResponseWithKeepAlive(stream, self.io, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/gc")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminGcHttp(allocator, http_auth, body) catch {
                writeHttpResponseWithKeepAlive(stream, self.io, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            writeHttpResponseWithKeepAlive(stream, self.io, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/backup")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminBackupHttp(allocator, http_auth, body) catch {
                writeHttpResponseWithKeepAlive(stream, self.io, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            writeHttpResponseWithKeepAlive(stream, self.io, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        if (std.mem.eql(u8, req.method, "POST") and std.mem.eql(u8, req.path_no_query, "/admin/restore")) {
            var http_auth: ?AuthContext = null;
            defer if (http_auth) |a| a.deinit(allocator);
            if (req.bearer_token) |tok| {
                const sec_ver = self.runtime.security_tracker.currentVersion();
                http_auth = self.runtime.validateJwt(tok, sec_ver) catch {
                    writeHttpResponseWithKeepAlive(stream, self.io, 401, "application/json", "{\"error\":\"permission_denied\",\"message\":\"invalid bearer token\"}", keep_alive) catch return false;
                    return true;
                };
            }
            const res = self.runtime.handleAdminRestoreHttp(allocator, http_auth, body) catch {
                writeHttpResponseWithKeepAlive(stream, self.io, 500, "application/json", "{\"error\":\"internal_error\"}", keep_alive) catch return false;
                return true;
            };
            defer allocator.free(res.body);
            writeHttpResponseWithKeepAlive(stream, self.io, res.status_code, "application/json", res.body, keep_alive) catch return false;
            return true;
        }

        writeHttpResponseWithKeepAlive(stream, self.io, 404, "text/plain", "Not Found", keep_alive) catch return false;
        return true;
    }

    fn isLoopbackDevGuardActive(self: *const HttpWsServer) bool {
        return config_mod.isLoopbackListenAddr(self.runtime.config.listen) and
            (self.runtime.config.allow_anonymous_dev or self.runtime.config.dev_mode);
    }

    fn checkAdminCsrf(self: *const HttpWsServer, req: ParsedHttpHead, body: []const u8) ?[]const u8 {
        if (req.origin) |origin| {
            if (!isAllowedAdminOrigin(origin, req.host, self.runtime.config.listen, self.bound_port)) {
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
        if (initial_bytes.len > 0) {
            rx_buf.appendSlice(allocator, initial_bytes) catch return;
        }

        var frag_buf: std.ArrayList(u8) = .empty;
        defer frag_buf.deinit(allocator);

        const connect_ns = self.runtime.clock.clock().nowNs();
        var last_activity_ns = connect_ns;
        const idle_timeout_ns: i64 = @as(i64, @intCast(self.runtime.config.ws_idle_timeout_sec)) *| std.time.ns_per_s;
        const auth_deadline_ns: i64 = connect_ns + @as(i64, self.runtime.config.ws_auth_deadline_ms) * std.time.ns_per_ms;

        var tmp: [4096]u8 = undefined;
        while (!self.stop_requested.load(.acquire) and !conn.closed.load(.acquire)) {
            const loop_now_ns = self.runtime.clock.clock().nowNs();
            const loop_now_sec = @divFloor(loop_now_ns, std.time.ns_per_s);
            if (!self.runtime.config.allow_anonymous_dev and conn.auth == null and loop_now_ns >= auth_deadline_ns) {
                conn.sendWsCloseBounded(self.runtime.clock.clock(), loop_now_ns + 250 * std.time.ns_per_ms);
                return;
            }
            if (conn.auth != null and conn.isAuthExpired(loop_now_sec)) {
                self.runtime.revokeWsConnSubscriptions(conn);
                if (conn.auth) |old| old.deinit(self.runtime.allocator);
                conn.auth = null;
                conn.setAuthExp(null);
                conn.sendWsCloseBounded(self.runtime.clock.clock(), loop_now_ns + 250 * std.time.ns_per_ms);
                return;
            }

            // Try parsing complete WS frames already in rx_buf
            while (true) {
                const parsed = parseWsFrame(rx_buf.items) catch |err| switch (err) {
                    error.NeedMoreData => break,
                    error.FrameTooLarge, error.InvalidFrame => {
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        return;
                    },
                };

                const cur_pre_auth = !self.runtime.config.allow_anonymous_dev and conn.auth == null;
                if (cur_pre_auth and parsed.payload.len > max_pre_auth_ws_frame_bytes) {
                    conn.sendWsCloseBounded(self.runtime.clock.clock(), @min(auth_deadline_ns, self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms));
                    return;
                }

                const payload_offset = @intFromPtr(parsed.payload.ptr) - @intFromPtr(rx_buf.items.ptr);
                const mutable_payload = rx_buf.items[payload_offset .. payload_offset + parsed.payload.len];
                if (parsed.masked and mutable_payload.len > 0) {
                    unmaskWsPayloadInPlace(mutable_payload, parsed.mask_key);
                }
                const msg_payload: []const u8 = mutable_payload;

                switch (parsed.opcode) {
                    0x8 => { // Close
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                        consumePrefix(&rx_buf, parsed.total_len);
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
                    0x1, 0x2, 0x0 => {
                        if (parsed.fin and frag_buf.items.len == 0) {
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
                            frag_buf.appendSlice(allocator, msg_payload) catch return;
                            const frag_limit = if (cur_pre_auth) max_pre_auth_ws_frame_bytes else max_ws_frame_bytes;
                            if (frag_buf.items.len > frag_limit) {
                                conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
                                return;
                            }
                            if (parsed.fin) {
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
                                frag_buf.clearRetainingCapacity();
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
                        }
                    },
                    else => {
                        conn.sendWsCloseBounded(self.runtime.clock.clock(), self.runtime.clock.clock().nowNs() + 250 * std.time.ns_per_ms);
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
                continue;
            }

            var iov = [_][]u8{&tmp};
            const n = stream.read(self.io, &iov) catch return;
            if (n == 0) return;
            last_activity_ns = self.runtime.clock.clock().nowNs();
            if (!self.runtime.config.allow_anonymous_dev and conn.auth == null and rx_buf.items.len + n > max_pre_auth_ws_frame_bytes + 16) {
                conn.sendWsCloseBounded(self.runtime.clock.clock(), last_activity_ns + 250 * std.time.ns_per_ms);
                return;
            }
            rx_buf.appendSlice(allocator, tmp[0..n]) catch return;
        }
    }
};

// --- Helpers: Socket / HTTP / WebSocket Framing ---

pub fn sameAuthIdentity(a: AuthContext, b: AuthContext) bool {
    if (a.authenticated != b.authenticated) return false;
    if (!std.mem.eql(u8, a.uid, b.uid)) return false;
    if (a.claims == .object and b.claims == .object) {
        const keys = [_][]const u8{ "iss", "tenant_id", "tenant", "org_id" };
        for (keys) |k| {
            const va = a.claims.getField(k);
            const vb = b.claims.getField(k);
            if (!va.eql(vb)) return false;
        }
    }
    return true;
}

pub fn parseListenAddress(listen: []const u8) !std.Io.net.IpAddress {
    if (std.mem.startsWith(u8, listen, ":")) {
        const port = try std.fmt.parseInt(u16, listen[1..], 10);
        return .{ .ip4 = std.Io.net.Ip4Address.unspecified(port) };
    }
    return std.Io.net.IpAddress.parseLiteral(listen);
}

fn writeStreamAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn writeHttpResponse(
    stream: std.Io.net.Stream,
    io: std.Io,
    status_code: u16,
    content_type: []const u8,
    body: []const u8,
) !void {
    return writeHttpResponseWithKeepAlive(stream, io, status_code, content_type, body, false);
}

fn writeHttpResponseWithKeepAlive(
    stream: std.Io.net.Stream,
    io: std.Io,
    status_code: u16,
    content_type: []const u8,
    body: []const u8,
    keep_alive: bool,
) !void {
    const reason: []const u8 = switch (status_code) {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        else => "Error",
    };
    const is_html = std.mem.startsWith(u8, content_type, "text/html");
    const conn_hdr: []const u8 = if (keep_alive) "keep-alive" else "close";
    var hdr_buf: [1024]u8 = undefined;
    const hdr = if (is_html)
        try std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\nConnection: {s}\r\n\r\n",
            .{ status_code, reason, content_type, body.len, conn_hdr },
        )
    else
        try std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: {s}\r\n\r\n",
            .{ status_code, reason, content_type, body.len, conn_hdr },
        );
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(hdr);
    if (body.len > 0) {
        try w.interface.writeAll(body);
    }
    try w.interface.flush();
}

const ParsedHttpHead = struct {
    method: []const u8,
    path_no_query: []const u8,
    query: []const u8,
    content_length: usize,
    is_websocket: bool,
    keep_alive: bool,
    sec_websocket_key: ?[]const u8,
    accept: ?[]const u8,
    bearer_token: ?[]const u8,
    host: ?[]const u8 = null,
    origin: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    x_zdb_studio: ?[]const u8 = null,
};

fn isValidHttpHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '!' or c == '#' or c == '$' or c == '%' or c == '&' or
            c == '\'' or c == '*' or c == '+' or c == '-' or c == '.' or
            c == '^' or c == '_' or c == '`' or c == '|' or c == '~';
        if (!ok) return false;
    }
    return true;
}

fn isValidHttpHeaderValue(val: []const u8) bool {
    for (val) |c| {
        if (c == 0 or c == '\r' or c == '\n' or c == 0x7f) return false;
        if (c < 0x20 and c != '\t') return false;
    }
    return true;
}

fn hasInvalidLineEndingInHeader(buf: []const u8) bool {
    for (buf, 0..) |c, i| {
        if (c == '\n') {
            if (i == 0 or buf[i - 1] != '\r') return true;
        } else if (c == '\r') {
            if (i + 1 < buf.len and buf[i + 1] != '\n') return true;
        }
    }
    return false;
}

const ParsedAuthority = struct {
    host: []const u8,
    port: ?u16,
};

fn parseAuthority(raw: []const u8) ?ParsedAuthority {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) return null;
    if (trimmed[0] == '[') {
        const end = std.mem.findScalar(u8, trimmed, ']') orelse return null;
        const host = trimmed[1..end];
        if (host.len == 0) return null;
        const tail = trimmed[end + 1 ..];
        if (tail.len == 0) return .{ .host = host, .port = null };
        if (tail[0] != ':' or tail.len == 1) return null;
        const port = std.fmt.parseInt(u16, tail[1..], 10) catch return null;
        if (port == 0) return null;
        return .{ .host = host, .port = port };
    }
    if (std.mem.findScalarLast(u8, trimmed, ':')) |colon| {
        if (std.mem.findScalar(u8, trimmed[0..colon], ':') != null) return null;
        const host = trimmed[0..colon];
        if (host.len == 0) return null;
        const port_str = trimmed[colon + 1 ..];
        if (port_str.len == 0) return null;
        const port = std.fmt.parseInt(u16, port_str, 10) catch return null;
        if (port == 0) return null;
        return .{ .host = host, .port = port };
    }
    return .{ .host = trimmed, .port = null };
}

fn isStrictLoopbackHostName(host: []const u8) bool {
    return std.mem.eql(u8, host, "127.0.0.1") or
        std.ascii.eqlIgnoreCase(host, "localhost") or
        std.mem.eql(u8, host, "::1");
}

pub fn isAllowedLoopbackHost(host_hdr: ?[]const u8) bool {
    const h = host_hdr orelse return false;
    const parsed = parseAuthority(h) orelse return false;
    return isStrictLoopbackHostName(parsed.host);
}

fn isAllowedRpcContentType(ct: []const u8) bool {
    const media = std.mem.trim(u8, if (std.mem.findScalar(u8, ct, ';')) |semi| ct[0..semi] else ct, " \t");
    return std.ascii.eqlIgnoreCase(media, "application/octet-stream") or
        std.ascii.eqlIgnoreCase(media, "application/x-zdb-frame");
}

pub fn isAllowedAdminOrigin(origin: []const u8, host_hdr: ?[]const u8, listen_addr: []const u8, bound_port: u16) bool {
    const trimmed = std.mem.trim(u8, origin, " \t");
    if (trimmed.len == 0 or std.ascii.eqlIgnoreCase(trimmed, "null")) return false;
    // Plain HTTP server: enforce scheme == "http" (reject "https://" mismatch).
    if (!std.ascii.startsWithIgnoreCase(trimmed, "http://")) return false;
    const default_port: u16 = 80;
    const rest: []const u8 = trimmed["http://".len..];
    // RFC 6454 Origin must contain only scheme://host[:port] — reject path/query/fragment/userinfo
    for (rest) |c| {
        if (c == '/' or c == '?' or c == '#' or c == '@') return false;
    }
    const origin_auth = parseAuthority(rest) orelse return false;
    const origin_port: u16 = origin_auth.port orelse default_port;

    const is_loopback_listener = config_mod.isLoopbackListenAddr(listen_addr);
    const origin_is_loopback = isStrictLoopbackHostName(origin_auth.host);

    if (host_hdr) |h| {
        const host_auth = parseAuthority(h) orelse return false;
        // Enforce exact host match against the Host header (do not conflate 127.0.0.1 vs localhost vs ::1).
        if (!std.ascii.eqlIgnoreCase(origin_auth.host, host_auth.host)) return false;

        if (host_auth.port) |hp| {
            return origin_port == hp;
        }
        // Host header has no explicit port: accept matching implicit default port (e.g. reverse proxy)
        // or the server's exact bound port when loopback/direct.
        if (origin_auth.port == null) return true;
        if (origin_port == default_port) return true;
        if (bound_port != 0 and origin_port == bound_port) return true;
        return false;
    }

    if (is_loopback_listener and origin_is_loopback) {
        const expected_port: ?u16 = if (bound_port != 0)
            bound_port
        else if (parseAuthority(listen_addr)) |la|
            la.port
        else
            null;
        if (expected_port) |ep| {
            return origin_port == ep;
        }
    }
    return false;
}

pub fn parseHttpHead(head: []const u8) !ParsedHttpHead {
    if (head.len < 4 or !std.mem.endsWith(u8, head, "\r\n\r\n")) return error.InvalidHttp;
    if (hasInvalidLineEndingInHeader(head)) return error.InvalidHttp;

    var lines = std.mem.splitSequence(u8, head[0 .. head.len - 4], "\r\n");
    const req_line = lines.next() orelse return error.InvalidHttp;
    if (req_line.len == 0) return error.InvalidHttp;
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.InvalidHttp;
    const target = parts.next() orelse return error.InvalidHttp;
    const version = parts.next() orelse return error.InvalidHttp;
    if (parts.next() != null) return error.InvalidHttp;
    if (!isValidHttpHeaderName(method) or target.len == 0) return error.InvalidHttp;
    for (target) |c| {
        if (c <= 0x20 or c >= 0x7f) return error.InvalidHttp;
    }
    const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
    const is_http10 = std.mem.eql(u8, version, "HTTP/1.0");
    if (!is_http11 and !is_http10) return error.InvalidHttp;

    var path_no_query = target;
    var query_str: []const u8 = "";
    if (std.mem.findScalar(u8, target, '?')) |qidx| {
        path_no_query = target[0..qidx];
        query_str = target[qidx + 1 ..];
    }

    var content_length: usize = 0;
    var seen_content_length = false;
    var has_upgrade_ws = false;
    var has_conn_close = false;
    var has_conn_keep_alive = false;
    var sec_key: ?[]const u8 = null;
    var accept: ?[]const u8 = null;
    var bearer_token: ?[]const u8 = null;
    var host: ?[]const u8 = null;
    var origin: ?[]const u8 = null;
    var content_type: ?[]const u8 = null;
    var x_zdb_studio: ?[]const u8 = null;

    while (lines.next()) |line| {
        if (line.len == 0) return error.InvalidHttp;
        // RFC 9112 §5.2: Reject obsolete line folding (obs-fold)
        if (line[0] == ' ' or line[0] == '\t') return error.InvalidHttp;
        const colon = std.mem.findScalar(u8, line, ':') orelse return error.InvalidHttp;
        // RFC 9112 §5.1: No whitespace allowed between field-name and colon
        const name = line[0..colon];
        if (!isValidHttpHeaderName(name)) return error.InvalidHttp;
        const raw_val = line[colon + 1 ..];
        if (!isValidHttpHeaderValue(raw_val)) return error.InvalidHttp;
        const val = std.mem.trim(u8, raw_val, " \t");

        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            // Strictly reject Transfer-Encoding to eliminate CL.TE / TE.CL / TE.TE request smuggling.
            return error.InvalidHttp;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (seen_content_length) return error.InvalidHttp;
            seen_content_length = true;
            if (val.len == 0) return error.InvalidHttp;
            for (val) |c| {
                if (c < '0' or c > '9') return error.InvalidHttp;
            }
            content_length = std.fmt.parseInt(usize, val, 10) catch return error.InvalidHttp;
        } else if (std.ascii.eqlIgnoreCase(name, "upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
            var toks = std.mem.splitScalar(u8, val, ',');
            while (toks.next()) |raw_tok| {
                const tok = std.mem.trim(u8, raw_tok, " \t");
                if (std.ascii.eqlIgnoreCase(tok, "close")) has_conn_close = true;
                if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) has_conn_keep_alive = true;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "sec-websocket-key")) {
            sec_key = val;
        } else if (std.ascii.eqlIgnoreCase(name, "accept")) {
            accept = val;
        } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            if (val.len > 7 and std.ascii.eqlIgnoreCase(val[0..7], "Bearer ")) {
                bearer_token = std.mem.trim(u8, val[7..], " \t");
            }
        } else if (std.ascii.eqlIgnoreCase(name, "host")) {
            if (host != null) return error.InvalidHttp;
            host = val;
        } else if (std.ascii.eqlIgnoreCase(name, "origin")) {
            if (origin != null) return error.InvalidHttp;
            origin = val;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            content_type = val;
        } else if (std.ascii.eqlIgnoreCase(name, "x-zdb-studio")) {
            x_zdb_studio = val;
        }
    }

    const keep_alive = if (is_http10)
        (has_conn_keep_alive and !has_conn_close)
    else
        !has_conn_close;

    return .{
        .method = method,
        .path_no_query = path_no_query,
        .query = query_str,
        .content_length = content_length,
        .is_websocket = has_upgrade_ws,
        .keep_alive = keep_alive,
        .sec_websocket_key = sec_key,
        .accept = accept,
        .bearer_token = bearer_token,
        .host = host,
        .origin = origin,
        .content_type = content_type,
        .x_zdb_studio = x_zdb_studio,
    };
}

pub fn computeWsAccept(client_key: []const u8, out: *[28]u8) void {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(client_key);
    hasher.update(ws_guid);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    _ = std.base64.standard.Encoder.encode(out, &digest);
}

const ParsedWsFrame = struct {
    fin: bool,
    opcode: u4,
    masked: bool,
    mask_key: [4]u8,
    payload: []const u8,
    total_len: usize,
};

pub fn parseWsFrame(buf: []const u8) error{ NeedMoreData, FrameTooLarge, InvalidFrame }!ParsedWsFrame {
    if (buf.len < 2) return error.NeedMoreData;
    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) != 0;
    const opcode: u4 = @intCast(b0 & 0x0F);
    const masked = (b1 & 0x80) != 0;
    var len: u64 = b1 & 0x7F;
    var pos: usize = 2;

    if (len == 126) {
        if (buf.len < pos + 2) return error.NeedMoreData;
        len = std.mem.readInt(u16, buf[pos..][0..2], .big);
        pos += 2;
    } else if (len == 127) {
        if (buf.len < pos + 8) return error.NeedMoreData;
        len = std.mem.readInt(u64, buf[pos..][0..8], .big);
        pos += 8;
    }
    if (len > max_ws_frame_bytes) return error.FrameTooLarge;
    // RFC 6455 §5.5: Control frames (opcodes 0x8..0xF) MUST NOT be fragmented and MUST have payload <= 125 bytes.
    if (opcode >= 0x8 and (!fin or len > 125)) return error.InvalidFrame;

    var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (buf.len < pos + 4) return error.NeedMoreData;
        @memcpy(&mask_key, buf[pos..][0..4]);
        pos += 4;
    }
    const plen: usize = @intCast(len);
    if (buf.len < pos + plen) return error.NeedMoreData;

    return .{
        .fin = fin,
        .opcode = opcode,
        .masked = masked,
        .mask_key = mask_key,
        .payload = buf[pos .. pos + plen],
        .total_len = pos + plen,
    };
}

fn writeIovecsBounded(
    fd: std.posix.fd_t,
    iovs_in: []const std.posix.iovec_const,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed }!void {
    var iovs: [2]std.posix.iovec_const = undefined;
    std.debug.assert(iovs_in.len <= iovs.len);
    var count: usize = 0;
    for (iovs_in) |v| {
        if (v.len > 0) {
            iovs[count] = v;
            count += 1;
        }
    }
    if (count == 0) return;

    var idx: usize = 0;
    var need_poll = false;
    while (idx < count) {
        const now_ns = clock.nowNs();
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
                    } else {
                        iovs[idx].base += n;
                        iovs[idx].len -= n;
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

pub fn writeAllBounded(
    fd: std.posix.fd_t,
    data: []const u8,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed }!void {
    if (data.len == 0) return;
    const iovs = [_]std.posix.iovec_const{.{
        .base = data.ptr,
        .len = data.len,
    }};
    return writeIovecsBounded(fd, &iovs, clock, deadline_ns);
}

pub fn writeWsFrameBounded(
    stream: std.Io.net.Stream,
    opcode: u4,
    payload: []const u8,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed }!void {
    var hdr: [10]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x80 | @as(u8, opcode);
    if (payload.len < 126) {
        hdr[1] = @intCast(payload.len);
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }
    if (payload.len > 0) {
        const iovs = [_]std.posix.iovec_const{
            .{ .base = &hdr, .len = hlen },
            .{ .base = payload.ptr, .len = payload.len },
        };
        try writeIovecsBounded(stream.socket.handle, &iovs, clock, deadline_ns);
    } else {
        const iovs = [_]std.posix.iovec_const{
            .{ .base = &hdr, .len = hlen },
        };
        try writeIovecsBounded(stream.socket.handle, &iovs, clock, deadline_ns);
    }
}

pub fn enableTcpNoDelay(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

/// Non-blocking TCP connect with a bounded wall-clock timeout (`timeout_ms`).
/// Avoids Zig 0.17.1 `std.Io.Threaded` unimplemented `.timeout` panic AND Linux's ~127s
/// default SYN retransmission stall when connecting to blackholed (`iptables DROP`) peers.
pub fn connectTcpWithTimeout(addr: std.Io.net.IpAddress, timeout_ms: i32) error{ ConnectFailed, ConnectTimeout }!std.Io.net.Stream {
    const posix = std.posix;
    var sa_in: posix.sockaddr.in = undefined;
    var sa_in6: posix.sockaddr.in6 = undefined;
    var family: u32 = undefined;
    var sa_ptr: *const posix.sockaddr = undefined;
    var sa_len: posix.socklen_t = undefined;

    switch (addr) {
        .ip4 => |v4| {
            family = posix.AF.INET;
            sa_in = .{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = @bitCast(v4.bytes),
                .zero = @splat(0),
            };
            sa_ptr = @ptrCast(&sa_in);
            sa_len = @sizeOf(posix.sockaddr.in);
        },
        .ip6 => |v6| {
            family = posix.AF.INET6;
            sa_in6 = .{
                .family = posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, v6.port),
                .flowinfo = v6.flow,
                .addr = v6.bytes,
                .scope_id = v6.interface.index,
            };
            sa_ptr = @ptrCast(&sa_in6);
            sa_len = @sizeOf(posix.sockaddr.in6);
        },
    }

    const sock_rc = posix.system.socket(family, posix.SOCK.STREAM, posix.IPPROTO.TCP);
    if (posix.errno(sock_rc) != .SUCCESS) return error.ConnectFailed;
    const fd: posix.socket_t = @intCast(sock_rc);
    errdefer _ = posix.system.close(fd);

    // Enable O_NONBLOCK for bounded connect()
    const orig_flags_rc = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(orig_flags_rc) != .SUCCESS) return error.ConnectFailed;
    const orig_flags: u32 = @bitCast(@as(i32, @intCast(orig_flags_rc)));
    const nonblock_bit: u32 = @bitCast(posix.O{ .NONBLOCK = true });
    _ = posix.system.fcntl(fd, posix.F.SETFL, @as(usize, orig_flags | nonblock_bit));

    const conn_rc = posix.system.connect(fd, sa_ptr, sa_len);
    switch (posix.errno(conn_rc)) {
        .SUCCESS => {},
        .INPROGRESS, .AGAIN => {
            var pfd = [_]posix.pollfd{.{
                .fd = fd,
                .events = posix.POLL.OUT,
                .revents = 0,
            }};
            const ready = posix.poll(&pfd, timeout_ms) catch return error.ConnectFailed;
            if (ready == 0) return error.ConnectTimeout;
            var so_err: c_int = 0;
            var so_len: posix.socklen_t = @sizeOf(c_int);
            const gso_rc = posix.system.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&so_err), &so_len);
            if (posix.errno(gso_rc) != .SUCCESS or so_err != 0) return error.ConnectFailed;
        },
        else => return error.ConnectFailed,
    }

    // Restore blocking mode so subsequent Stream reads/writes honor SO_SNDTIMEO/SO_RCVTIMEO
    _ = posix.system.fcntl(fd, posix.F.SETFL, @as(usize, orig_flags & ~nonblock_bit));
    return .{ .socket = .{ .handle = fd, .address = addr } };
}

pub fn writeWsFrame(stream: std.Io.net.Stream, io: std.Io, opcode: u4, payload: []const u8) !void {
    var hdr: [10]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x80 | @as(u8, opcode);
    if (payload.len < 126) {
        hdr[1] = @intCast(payload.len);
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }

    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(hdr[0..hlen]);
    if (payload.len > 0) {
        try w.interface.writeAll(payload);
    }
    try w.interface.flush();
}

fn consumePrefix(list: *std.ArrayList(u8), n: usize) void {
    if (n == 0) return;
    if (n >= list.items.len) {
        list.clearRetainingCapacity();
        return;
    }
    const rem = list.items.len - n;
    std.mem.copyForwards(u8, list.items[0..rem], list.items[n..]);
    list.items.len = rem;
}

// --- Wire Payload Encoders / Decoders ---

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

fn extractQueryParamAlloc(allocator: Allocator, query_str: []const u8, key: []const u8) Allocator.Error!?[]u8 {
    if (query_str.len == 0) return null;
    var it = std.mem.splitScalar(u8, query_str, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..eq], key)) continue;
        const raw_val = pair[eq + 1 ..];
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var i: usize = 0;
        while (i < raw_val.len) {
            if (raw_val[i] == '%' and i + 2 < raw_val.len) {
                if (std.fmt.parseInt(u8, raw_val[i + 1 .. i + 3], 16)) |byte| {
                    try out.append(allocator, byte);
                    i += 3;
                    continue;
                } else |_| {}
            }
            try out.append(allocator, raw_val[i]);
            i += 1;
        }
        return try out.toOwnedSlice(allocator);
    }
    return null;
}

const DecodedQueryPayload = struct {
    ast: QueryAst,
    exact_get: bool,
    or_groups_owned: [][]wire.QueryFilter = &.{},

    fn deinit(self: *DecodedQueryPayload, allocator: Allocator) void {
        allocator.free(self.ast.collection_path.bytes);
        for (self.ast.filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(self.ast.filters);
        for (self.or_groups_owned) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (self.or_groups_owned.len > 0) allocator.free(self.or_groups_owned);
        if (self.ast.or_groups.len > 0) allocator.free(self.ast.or_groups);
        if (self.ast.fulltext) |ft| {
            if (ft.field) |fld| allocator.free(fld);
            allocator.free(ft.text);
        }
        for (self.ast.order_by) |ob| allocator.free(ob.field);
        allocator.free(self.ast.order_by);
        if (self.ast.page_cursor) |pc| pc.deinit(allocator);
        for (self.ast.projection) |p| allocator.free(p);
        allocator.free(self.ast.projection);
        for (self.ast.include_refs) |r| allocator.free(r);
        allocator.free(self.ast.include_refs);
    }
};

pub const DecodedSubscribeQuerySpec = struct {
    filters: []wire.QueryFilter = &.{},
    order_by: []wire.QueryOrderBy = &.{},
    limit: ?u32 = null,
    or_groups: [][]wire.QueryFilter = &.{},
    fulltext: ?query.ast.FulltextQuery = null,
    count_only: bool = false,

    pub fn deinit(self: *DecodedSubscribeQuerySpec, allocator: Allocator) void {
        for (self.filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        if (self.filters.len > 0) allocator.free(self.filters);
        for (self.order_by) |ob| allocator.free(ob.field);
        if (self.order_by.len > 0) allocator.free(self.order_by);
        for (self.or_groups) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (self.or_groups.len > 0) allocator.free(self.or_groups);
        if (self.fulltext) |ft| {
            if (ft.field) |fld| allocator.free(fld);
            allocator.free(ft.text);
        }
    }
};

/// Decodes the backwards-compatible trailing Class B/C query spec on `SUBSCRIBE_REQ` frames
/// (`u8(1)` + filters + order_by + has_limit/limit + or_groups + has_fulltext/field/query).
pub fn decodeOptionalSubscribeQuerySpec(
    allocator: Allocator,
    input: []const u8,
    pos: *usize,
) !?DecodedSubscribeQuerySpec {
    if (pos.* >= input.len) return null;
    const has_spec = input[pos.*] != 0;
    pos.* += 1;
    if (!has_spec) return null;

    var budget = wire.DecodeBudget{};

    const fcount = try wire.readU32Le(input, pos);
    try checkDecodeCount(input, pos.*, fcount, 6);
    const filters = try allocator.alloc(wire.QueryFilter, fcount);
    var f_init: usize = 0;
    errdefer {
        for (filters[0..f_init]) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(filters);
    }
    for (0..fcount) |i| {
        const fname = try wire.readBytesDup(input, pos, allocator);
        errdefer allocator.free(fname);
        if (pos.* >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(wire.FilterOp, input[pos.*]) orelse return error.InvalidEncoding;
        pos.* += 1;
        const val = try wire.decodeValueWithBudget(input, pos, allocator, &budget);
        filters[i] = .{ .field = fname, .op = op, .value = val };
        f_init += 1;
    }

    const ob_count = try wire.readU32Le(input, pos);
    try checkDecodeCount(input, pos.*, ob_count, 5);
    const order_by = try allocator.alloc(wire.QueryOrderBy, ob_count);
    var ob_init: usize = 0;
    errdefer {
        for (order_by[0..ob_init]) |ob| allocator.free(ob.field);
        allocator.free(order_by);
    }
    for (0..ob_count) |i| {
        const fname = try wire.readBytesDup(input, pos, allocator);
        errdefer allocator.free(fname);
        if (pos.* >= input.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, input[pos.*]) orelse return error.InvalidEncoding;
        pos.* += 1;
        order_by[i] = .{ .field = fname, .direction = dir };
        ob_init += 1;
    }

    if (pos.* >= input.len) return error.UnexpectedEof;
    const has_limit = input[pos.*] != 0;
    pos.* += 1;
    const limit: ?u32 = if (has_limit) try wire.readU32Le(input, pos) else null;

    const og_count = try wire.readU32Le(input, pos);
    try checkDecodeCount(input, pos.*, og_count, 4);
    const or_groups = try allocator.alloc([]wire.QueryFilter, og_count);
    var og_init: usize = 0;
    errdefer {
        for (or_groups[0..og_init]) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        allocator.free(or_groups);
    }
    for (0..og_count) |gi| {
        const g_len = try wire.readU32Le(input, pos);
        try checkDecodeCount(input, pos.*, g_len, 6);
        const grp = try allocator.alloc(wire.QueryFilter, g_len);
        var g_init: usize = 0;
        errdefer {
            for (grp[0..g_init]) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        for (0..g_len) |fi| {
            const fname = try wire.readBytesDup(input, pos, allocator);
            errdefer allocator.free(fname);
            if (pos.* >= input.len) return error.UnexpectedEof;
            const op = std.enums.fromInt(wire.FilterOp, input[pos.*]) orelse return error.InvalidEncoding;
            pos.* += 1;
            const val = try wire.decodeValueWithBudget(input, pos, allocator, &budget);
            grp[fi] = .{ .field = fname, .op = op, .value = val };
            g_init += 1;
        }
        or_groups[gi] = grp;
        og_init += 1;
    }

    if (pos.* >= input.len) return error.UnexpectedEof;
    const has_ft = input[pos.*] != 0;
    pos.* += 1;
    var fulltext: ?query.ast.FulltextQuery = null;
    if (has_ft) {
        const ft_field_raw = try wire.readBytesDup(input, pos, allocator);
        errdefer allocator.free(ft_field_raw);
        const ft_text = try wire.readBytesDup(input, pos, allocator);
        if (ft_field_raw.len == 0) {
            allocator.free(ft_field_raw);
            fulltext = .{ .field = null, .text = ft_text, .match_mode = .all_terms };
        } else {
            fulltext = .{ .field = ft_field_raw, .text = ft_text, .match_mode = .all_terms };
        }
    }

    var count_only = false;
    if (pos.* < input.len) {
        count_only = input[pos.*] != 0;
        pos.* += 1;
    }

    return .{
        .filters = filters,
        .order_by = order_by,
        .limit = limit,
        .or_groups = or_groups,
        .fulltext = fulltext,
        .count_only = count_only,
    };
}

fn checkDecodeCount(input: []const u8, pos: usize, count: u32, min_bytes_per_elem: usize) !void {
    if (count > wire.max_decode_elements) return error.InvalidEncoding;
    const remaining = input.len - pos;
    const needed = @as(u64, count) * @as(u64, min_bytes_per_elem);
    if (needed > remaining) return error.UnexpectedEof;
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

fn decodeQueryPayload(allocator: Allocator, input: []const u8) !DecodedQueryPayload {
    var budget = wire.DecodeBudget{};
    var pos: usize = 0;
    const raw_path = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(raw_path);
    const path = Path.parse(raw_path) catch return error.InvalidPath;

    if (pos >= input.len) return error.UnexpectedEof;
    const flags = input[pos];
    pos += 1;

    const shallow = (flags & 0x01) != 0;
    const count_only = (flags & 0x02) != 0;
    const has_depth = (flags & 0x04) != 0;
    const has_limit = (flags & 0x08) != 0;
    const has_pc = (flags & 0x10) != 0;
    const exact_get = (flags & 0x20) != 0;
    const has_or_groups = (flags & 0x40) != 0;
    const has_fulltext = (flags & 0x80) != 0;

    const depth: ?u16 = if (has_depth) try wire.readU16Le(input, &pos) else null;

    const fcount = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, fcount, 6);
    const filters = try allocator.alloc(wire.QueryFilter, fcount);
    var f_init: usize = 0;
    errdefer {
        for (filters[0..f_init]) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(filters);
    }
    for (0..fcount) |i| {
        const fname = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(fname);
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(wire.FilterOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const val = try wire.decodeValueWithBudget(input, &pos, allocator, &budget);
        filters[i] = .{ .field = fname, .op = op, .value = val };
        f_init += 1;
    }

    const ob_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ob_count, 5);
    const order_by = try allocator.alloc(wire.QueryOrderBy, ob_count);
    var ob_init: usize = 0;
    errdefer {
        for (order_by[0..ob_init]) |ob| allocator.free(ob.field);
        allocator.free(order_by);
    }
    for (0..ob_count) |i| {
        const fname = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(fname);
        if (pos >= input.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        order_by[i] = .{ .field = fname, .direction = dir };
        ob_init += 1;
    }

    const limit: ?u32 = if (has_limit) try wire.readU32Le(input, &pos) else null;
    const page_cursor: ?wire.PageCursor = if (has_pc) try wire.decodePageCursorWithBudget(input, &pos, allocator, &budget) else null;
    errdefer if (page_cursor) |pc| pc.deinit(allocator);

    const proj_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, proj_count, 4);
    const proj = try allocator.alloc([]const u8, proj_count);
    var p_init: usize = 0;
    errdefer {
        for (proj[0..p_init]) |p| allocator.free(p);
        allocator.free(proj);
    }
    for (0..proj_count) |i| {
        proj[i] = try wire.readBytesDup(input, &pos, allocator);
        p_init += 1;
    }

    const ref_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ref_count, 4);
    const refs = try allocator.alloc([]const u8, ref_count);
    var r_init: usize = 0;
    errdefer {
        for (refs[0..r_init]) |r| allocator.free(r);
        allocator.free(refs);
    }
    for (0..ref_count) |i| {
        refs[i] = try wire.readBytesDup(input, &pos, allocator);
        r_init += 1;
    }

    // Backwards-compatible trailing extensions for OR groups (0x40) & fulltext search (0x80)
    var or_groups_owned: [][]wire.QueryFilter = &.{};
    var or_groups_const: []const []const wire.QueryFilter = &.{};
    var og_init: usize = 0;
    errdefer {
        for (or_groups_owned[0..og_init]) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (or_groups_owned.len > 0) allocator.free(or_groups_owned);
        if (or_groups_const.len > 0) allocator.free(or_groups_const);
    }
    if (has_or_groups) {
        const og_count = try wire.readU32Le(input, &pos);
        try checkDecodeCount(input, pos, og_count, 4);
        if (og_count > 0) {
            or_groups_owned = try allocator.alloc([]wire.QueryFilter, og_count);
            const const_slices = try allocator.alloc([]const wire.QueryFilter, og_count);
            or_groups_const = const_slices;
            for (0..og_count) |gi| {
                const g_len = try wire.readU32Le(input, &pos);
                try checkDecodeCount(input, pos, g_len, 6);
                const grp = try allocator.alloc(wire.QueryFilter, g_len);
                var g_init: usize = 0;
                errdefer {
                    for (grp[0..g_init]) |f| {
                        allocator.free(f.field);
                        f.value.deinit(allocator);
                    }
                    allocator.free(grp);
                }
                for (0..g_len) |fi| {
                    const fname = try wire.readBytesDup(input, &pos, allocator);
                    errdefer allocator.free(fname);
                    if (pos >= input.len) return error.UnexpectedEof;
                    const op = std.enums.fromInt(wire.FilterOp, input[pos]) orelse return error.InvalidEncoding;
                    pos += 1;
                    const val = try wire.decodeValueWithBudget(input, &pos, allocator, &budget);
                    grp[fi] = .{ .field = fname, .op = op, .value = val };
                    g_init += 1;
                }
                or_groups_owned[gi] = grp;
                const_slices[gi] = grp;
                og_init += 1;
            }
        }
    }

    var fulltext: ?query.ast.FulltextQuery = null;
    errdefer if (fulltext) |ft| {
        if (ft.field) |fld| allocator.free(fld);
        allocator.free(ft.text);
    };
    if (has_fulltext) {
        const ft_field_raw = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(ft_field_raw);
        const ft_text = try wire.readBytesDup(input, &pos, allocator);
        if (ft_field_raw.len == 0) {
            allocator.free(ft_field_raw);
            fulltext = .{ .field = null, .text = ft_text, .match_mode = .all_terms };
        } else {
            fulltext = .{ .field = ft_field_raw, .text = ft_text, .match_mode = .all_terms };
        }
    }

    return .{
        .ast = .{
            .collection_path = path,
            .filters = filters,
            .or_groups = or_groups_const,
            .fulltext = fulltext,
            .order_by = order_by,
            .limit = limit,
            .page_cursor = page_cursor,
            .shallow = shallow,
            .depth = depth,
            .projection = proj,
            .count_only = count_only,
            .include_refs = refs,
        },
        .exact_get = exact_get,
        .or_groups_owned = or_groups_owned,
    };
}

fn encodeQueryRespPayload(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    snapshot_revision: u64,
    database_epoch: u64,
    count: usize,
    items: []const RecordEnvelope,
    next_page_cursor: ?wire.PageCursor,
    included_refs: []const query.RefResult,
) !void {
    try wire.writeU64Le(buf, allocator, snapshot_revision);
    try wire.writeU64Le(buf, allocator, database_epoch);
    try wire.writeU64Le(buf, allocator, @intCast(count));
    try wire.writeU32Le(buf, allocator, @intCast(items.len));
    for (items) |rec| {
        try encodeWireRecordEnvelope(buf, allocator, rec);
    }
    if (next_page_cursor) |pc| {
        try buf.append(allocator, 1);
        try wire.encodePageCursor(buf, allocator, pc);
    } else {
        try buf.append(allocator, 0);
    }
    try wire.writeU32Le(buf, allocator, @intCast(included_refs.len));
    for (included_refs) |rr| {
        try wire.writeBytes(buf, allocator, rr.path.bytes);
        try buf.append(allocator, @backingInt(rr.status));
        if (rr.record) |rec| {
            try buf.append(allocator, 1);
            try encodeWireRecordEnvelope(buf, allocator, rec);
        } else {
            try buf.append(allocator, 0);
        }
    }
}

pub fn encodeWireRecordEnvelope(buf: *std.ArrayList(u8), allocator: Allocator, rec: RecordEnvelope) !void {
    try wire.writeBytes(buf, allocator, rec.partition_id);
    try wire.writeBytes(buf, allocator, rec.path.bytes);
    try wire.writeU64Le(buf, allocator, rec.revision);
    try wire.writeU64Le(buf, allocator, rec.generation);
    try buf.append(allocator, @intFromBool(rec.deleted));
    try wire.encodeValue(buf, allocator, rec.payload);
}

pub fn encodeWireChangeEvent(buf: *std.ArrayList(u8), allocator: Allocator, ev: ChangeEvent) !void {
    try wire.writeBytes(buf, allocator, ev.partition_id);
    try wire.writeU64Le(buf, allocator, ev.revision);
    try wire.writeU32Le(buf, allocator, ev.ordinal);
    try wire.writeU64Le(buf, allocator, ev.tx_id);
    try wire.writeBytes(buf, allocator, ev.mutation_id);
    try wire.writeBytes(buf, allocator, ev.record_path.bytes);
    try buf.append(allocator, @backingInt(ev.op));
    try wire.writeU32Le(buf, allocator, @intCast(ev.changed_fields.len));
    for (ev.changed_fields) |cf| {
        try wire.writeBytes(buf, allocator, cf);
    }
    try wire.encodeValue(buf, allocator, ev.before_indexed_fields);
    try wire.encodeValue(buf, allocator, ev.after_or_delta);
}

pub fn decodeMutationEnvelope(allocator: Allocator, input: []const u8) !MutationEnvelope {
    var pos: usize = 0;
    const cid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(cid);
    const mid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(mid);
    const base_rev = try wire.readU64Le(input, &pos);
    if (pos >= input.len) return error.UnexpectedEof;
    const has_gen = input[pos] != 0;
    pos += 1;
    const rec_gen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
    if (pos >= input.len) return error.UnexpectedEof;
    const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
    pos += 1;
    const raw_path = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(raw_path);
    const path = Path.parse(raw_path) catch return error.InvalidPath;
    const payload = try wire.decodeValue(input, &pos, allocator);
    errdefer payload.deinit(allocator);
    const cas_rev = try wire.readU64Le(input, &pos);
    const cas_gen = try wire.readU64Le(input, &pos);
    return .{
        .client_id = cid,
        .mutation_id = mid,
        .base_revision = base_rev,
        .record_generation = rec_gen,
        .op = op,
        .path = path,
        .payload = payload,
        .cas_expected_revision = cas_rev,
        .cas_expected_generation = cas_gen,
    };
}

pub fn freeDecodedMutationEnvelope(allocator: Allocator, env: MutationEnvelope) void {
    allocator.free(env.client_id);
    allocator.free(env.mutation_id);
    allocator.free(env.path.bytes);
    env.payload.deinit(allocator);
}

const DecodedTxReq = struct {
    env: MutationEnvelope,
    read_set: []ReadSetEntry,
    range_reads: []RangeReadEntry,
    ops: []TxSubOp,

    fn deinit(self: *DecodedTxReq, allocator: Allocator) void {
        allocator.free(self.env.client_id);
        allocator.free(self.env.mutation_id);
        if (self.env.tx) |t| allocator.free(t.partition_id);
        for (self.read_set) |rs| allocator.free(rs.path.bytes);
        allocator.free(self.read_set);
        for (self.range_reads) |rr| {
            allocator.free(rr.start_key);
            allocator.free(rr.end_key);
        }
        allocator.free(self.range_reads);
        for (self.ops) |op| {
            allocator.free(op.path.bytes);
            op.payload.deinit(allocator);
        }
        allocator.free(self.ops);
    }
};

fn decodeTxReq(allocator: Allocator, input: []const u8) !DecodedTxReq {
    var budget = wire.DecodeBudget{};
    var pos: usize = 0;
    const cid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(cid);
    const mid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(mid);
    const base_rev = try wire.readU64Le(input, &pos);
    const pid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(pid);

    const rs_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, rs_count, 20);
    if (rs_count > PartitionEngine.max_tx_read_set) return error.BatchLimitExceeded;
    const read_set = try allocator.alloc(ReadSetEntry, rs_count);
    var rs_init: usize = 0;
    errdefer {
        for (read_set[0..rs_init]) |r| allocator.free(r.path.bytes);
        allocator.free(read_set);
    }
    for (0..rs_count) |i| {
        const rp = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(rp);
        const p = Path.parse(rp) catch return error.InvalidPath;
        const rev = try wire.readU64Le(input, &pos);
        const gen = try wire.readU64Le(input, &pos);
        read_set[i] = .{ .path = p, .expected_revision = rev, .expected_generation = gen };
        rs_init += 1;
    }

    const rr_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, rr_count, 20);
    if (rr_count > PartitionEngine.max_tx_range_reads) return error.BatchLimitExceeded;
    const range_reads = try allocator.alloc(RangeReadEntry, rr_count);
    var rr_init: usize = 0;
    errdefer {
        for (range_reads[0..rr_init]) |r| {
            allocator.free(r.start_key);
            allocator.free(r.end_key);
        }
        allocator.free(range_reads);
    }
    for (0..rr_count) |i| {
        const iid = try wire.readU32Le(input, &pos);
        const sk = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(sk);
        const ek = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(ek);
        const srev = try wire.readU64Le(input, &pos);
        range_reads[i] = .{ .index_id = iid, .start_key = sk, .end_key = ek, .snapshot_revision = srev };
        rr_init += 1;
    }

    const ops_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ops_count, 23);
    if (ops_count > PartitionEngine.max_tx_ops) return error.BatchLimitExceeded;
    const ops = try allocator.alloc(TxSubOp, ops_count);
    var ops_init: usize = 0;
    errdefer {
        for (ops[0..ops_init]) |op| {
            allocator.free(op.path.bytes);
            op.payload.deinit(allocator);
        }
        allocator.free(ops);
    }
    for (0..ops_count) |i| {
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const rp = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(rp);
        const p = Path.parse(rp) catch return error.InvalidPath;
        if (pos >= input.len) return error.UnexpectedEof;
        const has_gen = input[pos] != 0;
        pos += 1;
        const rgen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
        const payload = try wire.decodeValueWithBudget(input, &pos, allocator, &budget);
        errdefer payload.deinit(allocator);
        const cas_rev = try wire.readU64Le(input, &pos);
        const cas_gen = try wire.readU64Le(input, &pos);
        ops[i] = .{
            .op = op,
            .path = p,
            .record_generation = rgen,
            .payload = payload,
            .cas_expected_revision = cas_rev,
            .cas_expected_generation = cas_gen,
        };
        ops_init += 1;
    }

    return .{
        .env = .{
            .client_id = cid,
            .mutation_id = mid,
            .base_revision = base_rev,
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = pid,
                .read_set = read_set,
                .range_reads = range_reads,
                .ops = ops,
            },
        },
        .read_set = read_set,
        .range_reads = range_reads,
        .ops = ops,
    };
}

fn formatSuggestedIndexJson(allocator: Allocator, si: query.budgets.SuggestedIndex) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"name\":");
    try ServerRuntime.writeJsonString(&buf, allocator, si.name);
    try buf.appendSlice(allocator, ",\"collection_pattern\":");
    try ServerRuntime.writeJsonString(&buf, allocator, si.collection_pattern);
    try buf.print(allocator, ",\"kind\":\"{s}\",\"fields\":[", .{si.kindStr()});
    for (si.fields, 0..) |f, i| {
        if (i > 0) try buf.append(allocator, ',');
        const dir_str: []const u8 = if (f.direction == .asc) "asc" else "desc";
        try buf.appendSlice(allocator, "{\"name\":");
        try ServerRuntime.writeJsonString(&buf, allocator, f.name);
        try buf.print(allocator, ",\"direction\":\"{s}\"}}", .{dir_str});
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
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

    const hmac_secret = "http-ws-admin-test-secret-key-256";
    const secret_b64 = try security.encodeBase64UrlAlloc(testing.allocator, hmac_secret);
    defer testing.allocator.free(secret_b64);
    const jwks_json = try std.fmt.allocPrint(
        testing.allocator,
        "{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"k1\",\"alg\":\"HS256\",\"k\":\"{s}\"}}]}}",
        .{secret_b64},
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
        \\{"alg":"HS256","kid":"k1"}
    ,
        admin_claims_json,
        .{ .HS256 = hmac_secret },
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

test "Wave 15 P5: unmaskWsPayloadInPlace 64-bit XOR and finishWireFrameInPlace parity" {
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

test "Wave 16: Pipelined 2-Phase executeMutateSingleNode serializes concurrent writers with linearizable concurrent readers and durable persistence" {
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

test "Wave 17 K1: lockEngineExclusiveDrained prevents GC sweep from deleting a freshly re-created tombstoned key during Phase 2" {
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
        { var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }}; _ = std.posix.poll(&pfd, 15) catch {}; }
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

test "Wave 17 K5/K6/K9: deferred fulltext catchup after Phase 2, block cache clamp, and expired deadline write timeout" {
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

    // 3. K5-fulltext: executeMutateSingleNode defers built-in fulltext catchup until after Phase 2 durability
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

    // 2c. POST /admin/rls/simulate requires auth when not --dev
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
        try testing.expectEqual(@as(u16, 401), r_noauth.status);
    }

    // 2d. Simulate live policy + live membership (alice allowed, bob denied)
    {
        const r_allow = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            member_jwt,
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
            member_jwt,
            "{\"path\":\"/orgs/acme/posts/p1\",\"operation\":\"get\",\"auth\":{\"uid\":\"bob\",\"role\":\"member\",\"claims\":{}},\"record\":{\"ownerId\":\"bob\",\"public\":true},\"new_record\":null}",
        );
        defer testing.allocator.free(r_deny.body);
        try testing.expectEqual(@as(u16, 200), r_deny.status);
        try testing.expect(std.mem.find(u8, r_deny.body, "\"allowed\":false") != null);
        try testing.expect(std.mem.find(u8, r_deny.body, "\"error\":null") != null);
    }

    // 2e. Simulate inline expression (valid + invalid compile error)
    {
        const r_inline = try HttpHelper.send(
            testing.allocator,
            testing.io,
            srv.bound_port,
            "POST",
            "/admin/rls/simulate",
            member_jwt,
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
            member_jwt,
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
