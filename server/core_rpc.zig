const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const http_ws = @import("http_ws.zig");
const net_util = @import("net_util.zig");
const archive = @import("archive/mod.zig");
const cluster_crypto = @import("cluster_crypto.zig");
const logger = @import("logger.zig");

const SecureChannel = cluster_crypto.SecureChannel;

const model = zdb_core.model;
const codec = zdb_core.codec;
const query = zdb_core.query;
const security = zdb_core.security;
const realtime = zdb_core.realtime;

const wire = codec.wire_codec;
const Path = model.Path;
const Value = model.Value;
const QueryAst = query.QueryAst;
const AuthContext = security.AuthContext;
const SubscriptionKind = realtime.SubscriptionKind;
const RealtimeEngine = realtime.RealtimeEngine;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

pub const rpc_magic: u32 = 0x5A435250; // "ZCRP"
pub const rpc_header_size: usize = 24;
const max_rpc_packet_bytes: usize = 16 * 1024 * 1024;
const max_rpc_connections: usize = 512;

pub const CoreRpcOp = enum(u8) {
    wire_req = 1,
    wire_resp = 2,
    push_delta = 3,
    ping_req = 4,
    ping_resp = 5,
    admin_backup_req = 6,
    admin_backup_resp = 7,
    admin_security_req = 8,
    admin_security_resp = 9,
    refresh_sub_auth_req = 10,
    refresh_sub_auth_resp = 11,
};

pub const RpcHeader = struct {
    magic: u32 = rpc_magic,
    op: CoreRpcOp,
    flags: u8 = 0,
    reserved: u16 = 0,
    rpc_id: u64,
    auth_len: u32,
    payload_len: u32,

    pub fn encode(self: RpcHeader) [rpc_header_size]u8 {
        var buf: [rpc_header_size]u8 = undefined;
        std.mem.writeInt(u32, buf[0..4], self.magic, .little);
        buf[4] = @backingInt(self.op);
        buf[5] = self.flags;
        std.mem.writeInt(u16, buf[6..8], self.reserved, .little);
        std.mem.writeInt(u64, buf[8..16], self.rpc_id, .little);
        std.mem.writeInt(u32, buf[16..20], self.auth_len, .little);
        std.mem.writeInt(u32, buf[20..24], self.payload_len, .little);
        return buf;
    }

    pub fn decode(bytes: []const u8) !RpcHeader {
        if (bytes.len < rpc_header_size) return error.UnexpectedEof;
        const magic = std.mem.readInt(u32, bytes[0..4], .little);
        if (magic != rpc_magic) return error.InvalidMagic;
        const op = std.enums.fromInt(CoreRpcOp, bytes[4]) orelse return error.UnknownMessageType;
        return .{
            .magic = magic,
            .op = op,
            .flags = bytes[5],
            .reserved = std.mem.readInt(u16, bytes[6..8], .little),
            .rpc_id = std.mem.readInt(u64, bytes[8..16], .little),
            .auth_len = std.mem.readInt(u32, bytes[16..20], .little),
            .payload_len = std.mem.readInt(u32, bytes[20..24], .little),
        };
    }
};

pub fn encodeAuthContextAlloc(allocator: Allocator, auth_opt: ?AuthContext) Allocator.Error![]u8 {
    return encodeAuthWithJwtAlloc(allocator, auth_opt, null);
}

/// Encodes authentication credentials for Gateway→Core RPC.
/// Tag 0: anonymous (no auth)
/// Tag 1: bare AuthContext (only accepted by Core in loopback dev when Core has no JWT verifier)
/// Tag 2: original raw bearer JWT + optional fallback AuthContext (Core independently verifies JWT
///        whenever Core has JWT verification configured or listens on a non-loopback address).
pub fn encodeAuthWithJwtAlloc(
    allocator: Allocator,
    auth_opt: ?AuthContext,
    raw_jwt_opt: ?[]const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    if (raw_jwt_opt) |jwt_tok| {
        if (jwt_tok.len > 0) {
            try buf.append(allocator, 2);
            try wire.writeBytes(&buf, allocator, jwt_tok);
            if (auth_opt) |auth| {
                try buf.append(allocator, 1);
                try buf.append(allocator, @intFromBool(auth.authenticated));
                try wire.writeBytes(&buf, allocator, auth.uid);
                try wire.writeU64Le(&buf, allocator, auth.security_version);
                try wire.encodeValue(&buf, allocator, auth.claims);
            } else {
                try buf.append(allocator, 0);
            }
            return buf.toOwnedSlice(allocator);
        }
    }
    if (auth_opt) |auth| {
        try buf.append(allocator, 1);
        try buf.append(allocator, @intFromBool(auth.authenticated));
        try wire.writeBytes(&buf, allocator, auth.uid);
        try wire.writeU64Le(&buf, allocator, auth.security_version);
        try wire.encodeValue(&buf, allocator, auth.claims);
    } else {
        try buf.append(allocator, 0);
    }
    return buf.toOwnedSlice(allocator);
}

pub fn decodeAuthContext(allocator: Allocator, bytes: []const u8) !?AuthContext {
    if (bytes.len == 0) return null;
    if (bytes[0] == 0) return null;
    var pos: usize = 1;
    if (bytes[0] == 2) {
        // Skip raw JWT prefix and decode trailing fallback AuthContext if present
        _ = try wire.readBytesSlice(bytes, &pos);
        if (pos >= bytes.len or bytes[pos] == 0) return null;
        pos += 1;
    } else if (bytes[0] != 1) {
        return error.InvalidEncoding;
    }
    if (pos >= bytes.len) return error.UnexpectedEof;
    const authenticated = bytes[pos] != 0;
    pos += 1;
    const uid = try wire.readBytesDup(bytes, &pos, allocator);
    errdefer allocator.free(uid);
    const sec_ver = try wire.readU64Le(bytes, &pos);
    const claims = try wire.decodeValue(bytes, &pos, allocator);
    return .{
        .uid = uid,
        .claims = claims,
        .security_version = sec_ver,
        .authenticated = authenticated,
    };
}

/// Core-side authentication resolver: outside explicit `--dev` mode on loopback (or whenever
/// Core has JWT verification configured / binds non-loopback), Core INDEPENDENTLY verifies
/// the original bearer JWT and refuses bare gateway-authored AuthContexts so a compromised
/// gateway cannot self-assert admin or cross-tenant claims.
fn resolveCoreRpcAuth(runtime: *ServerRuntime, allocator: Allocator, bytes: []const u8) !?AuthContext {
    const core_verifies_jwt = !runtime.config.allow_anonymous_dev or
        runtime.config.jwt_hs256_secret.len > 0 or
        runtime.config.jwks_url.len > 0 or
        !cluster_crypto.isLoopbackListen(runtime.config.core_rpc_listen);

    if (bytes.len == 0 or bytes[0] == 0) return null;
    if (bytes[0] == 2) {
        var pos: usize = 1;
        const jwt_tok = try wire.readBytesSlice(bytes, &pos);
        if (core_verifies_jwt) {
            const sec_ver = runtime.security_tracker.currentVersion();
            const ctx = try runtime.validateJwt(jwt_tok, sec_ver);
            defer ctx.deinit(runtime.allocator);
            return try ctx.clone(allocator);
        }
        return try decodeAuthContext(allocator, bytes);
    }
    if (bytes[0] == 1) {
        // Bare AuthContext without JWT: reject whenever Core has JWT verification configured
        // (prevents a compromised gateway from forging admin claims).
        if (core_verifies_jwt) {
            return error.PermissionDenied;
        }
        return try decodeAuthContext(allocator, bytes);
    }
    return error.InvalidEncoding;
}

const rpc_write_timeout_ms: u32 = 2_000;
const rpc_push_write_timeout_ms: u32 = 500;

fn sendRpcPacket(
    allocator: Allocator,
    stream: std.Io.net.Stream,
    io: std.Io,
    write_mutex: *std.Io.Mutex,
    channel: *SecureChannel,
    op: CoreRpcOp,
    rpc_id: u64,
    auth_bytes: []const u8,
    payload: []const u8,
    timeout_ms: u32,
    stop: ?*const std.atomic.Value(bool),
    peer_closed: ?*const std.atomic.Value(bool),
) !void {
    const hdr = (RpcHeader{
        .op = op,
        .rpc_id = rpc_id,
        .auth_len = @intCast(auth_bytes.len),
        .payload_len = @intCast(payload.len),
    }).encode();

    const deadline_ns: i96 = std.Io.Clock.awake.now(io).nanoseconds +
        @as(i96, timeout_ms) * std.time.ns_per_ms;

    while (!write_mutex.tryLock()) {
        if (stop) |s| {
            if (s.load(.acquire)) return error.ConnectionClosed;
        }
        if (peer_closed) |c| {
            if (c.load(.acquire)) return error.ConnectionClosed;
        }
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return error.WriteTimeout;
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    defer write_mutex.unlock(io);

    if (stop) |s| {
        if (s.load(.acquire)) return error.ConnectionClosed;
    }
    if (peer_closed) |c| {
        if (c.load(.acquire)) return error.ConnectionClosed;
    }

    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    if (now_ns >= deadline_ns) return error.WriteTimeout;
    const rem_ms_i96 = @divTrunc(deadline_ns - now_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
    const rem_ms: u32 = @intCast(@min(@max(rem_ms_i96, @as(i96, 1)), @as(i96, timeout_ms)));

    if (channel.enabled) {
        const total = rpc_header_size + auth_bytes.len + payload.len;
        var stack_buf: [4096]u8 = undefined;
        const heap_buf: ?[]u8 = if (total > stack_buf.len) try allocator.alloc(u8, total) else null;
        defer if (heap_buf) |hb| allocator.free(hb);
        const buf: []u8 = heap_buf orelse stack_buf[0..total];
        @memcpy(buf[0..rpc_header_size], &hdr);
        if (auth_bytes.len > 0) @memcpy(buf[rpc_header_size .. rpc_header_size + auth_bytes.len], auth_bytes);
        if (payload.len > 0) @memcpy(buf[rpc_header_size + auth_bytes.len ..], payload);
        try channel.sendRecordInPlaceBounded(stream, io, buf, rem_ms, stop);
        return;
    }

    const iovs = [_]std.posix.iovec_const{
        .{ .base = &hdr, .len = hdr.len },
        .{ .base = auth_bytes.ptr, .len = auth_bytes.len },
        .{ .base = payload.ptr, .len = payload.len },
    };
    try net_util.writeIovecsBoundedWithStop(stream.socket.handle, io, &iovs, rem_ms, stop);
}

const RecvPacket = struct {
    hdr: RpcHeader,
    auth_bytes: []u8,
    payload: []u8,

    fn deinit(self: RecvPacket, allocator: Allocator) void {
        allocator.free(self.auth_bytes);
        allocator.free(self.payload);
    }
};

const readExactPoll = net_util.readExactPoll;

fn recvRpcPacket(
    allocator: Allocator,
    stream: std.Io.net.Stream,
    io: std.Io,
    stop: *const std.atomic.Value(bool),
    channel: *SecureChannel,
) !RecvPacket {
    if (channel.enabled) {
        const plain = try channel.recvRecord(allocator, stream, io, stop, max_rpc_packet_bytes + rpc_header_size);
        defer allocator.free(plain);
        if (plain.len < rpc_header_size) return error.UnexpectedEof;
        const hdr = try RpcHeader.decode(plain[0..rpc_header_size]);
        const total = @as(usize, hdr.auth_len) + @as(usize, hdr.payload_len);
        if (total > max_rpc_packet_bytes or rpc_header_size + total != plain.len) return error.FrameTooLarge;

        const auth_bytes = try allocator.dupe(u8, plain[rpc_header_size .. rpc_header_size + hdr.auth_len]);
        errdefer allocator.free(auth_bytes);
        const payload = try allocator.dupe(u8, plain[rpc_header_size + hdr.auth_len ..]);
        return .{
            .hdr = hdr,
            .auth_bytes = auth_bytes,
            .payload = payload,
        };
    }

    var hdr_buf: [rpc_header_size]u8 = undefined;
    try readExactPoll(stream, io, stop, &hdr_buf);
    const hdr = try RpcHeader.decode(&hdr_buf);
    const total = @as(usize, hdr.auth_len) + @as(usize, hdr.payload_len);
    if (total > max_rpc_packet_bytes) return error.FrameTooLarge;

    const auth_bytes = try allocator.alloc(u8, hdr.auth_len);
    errdefer allocator.free(auth_bytes);
    if (auth_bytes.len > 0) {
        try readExactPoll(stream, io, stop, auth_bytes);
    }

    const payload = try allocator.alloc(u8, hdr.payload_len);
    errdefer allocator.free(payload);
    if (payload.len > 0) {
        try readExactPoll(stream, io, stop, payload);
    }

    return .{
        .hdr = hdr,
        .auth_bytes = auth_bytes,
        .payload = payload,
    };
}

pub fn isAdminAuth(auth_opt: ?AuthContext, allow_anonymous_dev: bool) bool {
    const auth = auth_opt orelse return allow_anonymous_dev;
    return security.isAdminClaims(auth);
}

// --- Core Side: CoreRpcServer & CoreNode ---

const WorkerSlot = struct {
    thread: std.Thread,
    done: std.atomic.Value(bool) = .init(false),
};

const OwnedPeerSub = struct {
    sub_id: u64,
    owner_uid: []u8,
    principal_key: []u8,
    virtual_conn_id: u64,
};

const VirtualConn = struct {
    conn_id: u64,
    active_subs: usize = 0,
};

const CorePeerConn = struct {
    conn_id: u64,
    stream: std.Io.net.Stream,
    io: std.Io,
    channel: SecureChannel = SecureChannel.plaintext(),
    write_mutex: std.Io.Mutex = .init,
    sub_mutex: std.Io.Mutex = .init,
    sub_ids: std.ArrayList(OwnedPeerSub) = .empty,
    principal_conns: std.StringHashMapUnmanaged(VirtualConn) = .empty,
    ref_count: std.atomic.Value(usize) = .init(1),
    closed: std.atomic.Value(bool) = .init(false),

    fn tryRetain(self: *CorePeerConn) bool {
        var cur = self.ref_count.load(.acquire);
        while (cur > 0) {
            if (self.closed.load(.acquire)) return false;
            if (self.ref_count.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire)) |prev| {
                cur = prev;
            } else {
                return true;
            }
        }
        return false;
    }

    fn release(self: *CorePeerConn, allocator: Allocator) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            self.stream.close(self.io);
            self.deinit(allocator);
            allocator.destroy(self);
        }
    }

    fn acquireVirtualConn(
        self: *CorePeerConn,
        allocator: Allocator,
        principal_key: []const u8,
        next_conn_id: *std.atomic.Value(u64),
    ) Allocator.Error!struct { conn_id: u64, created: bool } {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        if (self.principal_conns.getPtr(principal_key)) |vc| {
            vc.active_subs += 1;
            return .{ .conn_id = vc.conn_id, .created = false };
        }
        const key_dup = try allocator.dupe(u8, principal_key);
        errdefer allocator.free(key_dup);
        const vconn_id = next_conn_id.fetchAdd(1, .monotonic);
        try self.principal_conns.put(allocator, key_dup, .{
            .conn_id = vconn_id,
            .active_subs = 1,
        });
        return .{ .conn_id = vconn_id, .created = true };
    }

    fn releaseVirtualConn(self: *CorePeerConn, allocator: Allocator, principal_key: []const u8) ?u64 {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        return self.releaseVirtualConnLocked(allocator, principal_key);
    }

    fn releaseVirtualConnLocked(self: *CorePeerConn, allocator: Allocator, principal_key: []const u8) ?u64 {
        const vc = self.principal_conns.getPtr(principal_key) orelse return null;
        vc.active_subs -|= 1;
        if (vc.active_subs == 0) {
            const vconn_id = vc.conn_id;
            if (self.principal_conns.fetchRemove(principal_key)) |rem| {
                allocator.free(rem.key);
            }
            return vconn_id;
        }
        return null;
    }

    fn addSubIdWithPrincipal(
        self: *CorePeerConn,
        allocator: Allocator,
        sub_id: u64,
        owner_uid: []const u8,
        principal_key: []const u8,
        virtual_conn_id: u64,
    ) Allocator.Error!void {
        const uid_dup = try allocator.dupe(u8, owner_uid);
        errdefer allocator.free(uid_dup);
        const pkey_dup = try allocator.dupe(u8, principal_key);
        errdefer allocator.free(pkey_dup);
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        try self.sub_ids.append(allocator, .{
            .sub_id = sub_id,
            .owner_uid = uid_dup,
            .principal_key = pkey_dup,
            .virtual_conn_id = virtual_conn_id,
        });
    }

    const RemoveSubOutcome = union(enum) {
        removed: struct {
            unregister_vconn_id: ?u64,
        },
        forbidden,
        not_found,
    };

    fn removeSubIdForOwner(self: *CorePeerConn, allocator: Allocator, sub_id: u64, caller_uid: ?[]const u8) RemoveSubOutcome {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        for (self.sub_ids.items, 0..) |entry, i| {
            if (entry.sub_id == sub_id) {
                const allowed = if (caller_uid) |cuid|
                    std.mem.eql(u8, entry.owner_uid, cuid)
                else
                    entry.owner_uid.len == 0;
                if (!allowed) return .forbidden;
                const rem = self.sub_ids.swapRemove(i);
                const expired_vconn = self.releaseVirtualConnLocked(allocator, rem.principal_key);
                allocator.free(rem.owner_uid);
                allocator.free(rem.principal_key);
                return .{ .removed = .{ .unregister_vconn_id = expired_vconn } };
            }
        }
        return .not_found;
    }

    fn ownsSubIdForOwner(self: *CorePeerConn, sub_id: u64, caller_uid: ?[]const u8) bool {
        self.sub_mutex.lockUncancelable(self.io);
        defer self.sub_mutex.unlock(self.io);
        for (self.sub_ids.items) |entry| {
            if (entry.sub_id == sub_id) {
                return if (caller_uid) |cuid|
                    std.mem.eql(u8, entry.owner_uid, cuid)
                else
                    entry.owner_uid.len == 0;
            }
        }
        return false;
    }

    fn deinit(self: *CorePeerConn, allocator: Allocator) void {
        self.channel.deinit();
        for (self.sub_ids.items) |entry| {
            allocator.free(entry.owner_uid);
            allocator.free(entry.principal_key);
        }
        self.sub_ids.deinit(allocator);
        var pit = self.principal_conns.keyIterator();
        while (pit.next()) |k| allocator.free(k.*);
        self.principal_conns.deinit(allocator);
    }
};

/// Internal binary TCP RPC server for `--mode=core`, exposing `LsmEngine`, `PartitionEngine`,
/// `Executor`, unified `RealtimeEngine` (Class A/B/C), and `BackupManager` to stateless Gateways.
pub const CoreRpcServer = struct {
    runtime: *ServerRuntime,
    io: std.Io,
    net_server: std.Io.net.Server,
    bound_port: u16,
    realtime_engine: *RealtimeEngine,
    stop_requested: std.atomic.Value(bool) = .init(false),
    peers_mutex: std.Io.Mutex = .init,
    peers: std.ArrayList(*CorePeerConn) = .empty,
    peers_by_id: std.AutoHashMapUnmanaged(u64, *CorePeerConn) = .empty,
    vconn_to_peer: std.AutoHashMapUnmanaged(u64, *CorePeerConn) = .empty,
    threads_mutex: std.Io.Mutex = .init,
    conn_threads: std.ArrayList(*WorkerSlot) = .empty,
    flush_mutex: std.Io.Mutex = .init,
    flush_cond: std.Io.Condition = .init,
    flush_thread: ?std.Thread = null,
    next_delta_req_id: std.atomic.Value(u32) = .init(2_000_000),

    pub fn bind(runtime: *ServerRuntime) !CoreRpcServer {
        const gw_sec = runtime.config.effectiveGatewaySecret();
        try cluster_crypto.validateRoleSeparatedSecrets(
            runtime.config.core_rpc_listen,
            gw_sec,
            runtime.config.raft_secret,
        );
        const addr = try net_util.parseListenAddress(runtime.config.core_rpc_listen);
        const net_server = try addr.listen(runtime.io, .{
            .reuse_address = true,
            .kernel_backlog = 128,
        });
        errdefer {
            var ns = net_server;
            ns.deinit(runtime.io);
        }

        // Dedicated unified RealtimeEngine (Class A/B/C) attached to `runtime.partition_engine`
        // so Gateway subscriptions receive full filtered Class B views (`view_exit`) and Class C
        // `count_only` invalidations (`view_invalidate`) without colliding with `ServerRuntime.broadcastPendingDeltas()`.
        const rt = try runtime.allocator.create(RealtimeEngine);
        errdefer runtime.allocator.destroy(rt);
        const cfg = runtime.config;
        const per_principal_bytes: usize = if (cfg.ws_max_pending_bytes > 0)
            cfg.ws_max_pending_bytes
        else
            1024 * 1024;
        const per_principal_subs: usize = if (cfg.ws_max_subs_per_conn > 0)
            cfg.ws_max_subs_per_conn
        else
            256;
        rt.* = RealtimeEngine.init(runtime.allocator, &runtime.partition_engine, .{
            .coalesce_window_ns = 0,
            .backpressure = .{
                .max_pending_bytes = per_principal_bytes,
                .max_tenant_pending_bytes = per_principal_bytes *| 4,
                .max_subscriptions_per_conn = per_principal_subs,
                .max_subscriptions_per_tenant = @max(@as(usize, 4096), per_principal_subs *| 16),
            },
            .default_budget = .{
                .unindexed_scan_threshold = cfg.unindexed_scan_threshold,
            },
        });
        errdefer {
            runtime.lockEngineExclusiveDrained();
            rt.deinit();
            runtime.unlockEngineExclusive();
        }
        runtime.lockEngineExclusiveDrained();
        rt.attachListener() catch |err| {
            runtime.unlockEngineExclusive();
            return err;
        };
        runtime.unlockEngineExclusive();

        return .{
            .runtime = runtime,
            .io = runtime.io,
            .net_server = net_server,
            .bound_port = net_server.socket.address.getPort(),
            .realtime_engine = rt,
        };
    }

    pub fn requestStop(self: *CoreRpcServer) void {
        self.stop_requested.store(true, .release);
        self.flush_mutex.lockUncancelable(self.io);
        self.flush_cond.broadcast(self.io);
        self.flush_mutex.unlock(self.io);
    }

    fn joinFlushThread(self: *CoreRpcServer) void {
        self.flush_mutex.lockUncancelable(self.io);
        self.flush_cond.broadcast(self.io);
        const ft = self.flush_thread;
        self.flush_thread = null;
        self.flush_mutex.unlock(self.io);
        if (ft) |t| t.join();
    }

    fn flushLoop(self: *CoreRpcServer) void {
        while (!self.stop_requested.load(.acquire)) {
            self.flush_mutex.lockUncancelable(self.io);
            if (!self.stop_requested.load(.acquire)) {
                self.flush_cond.waitTimeout(self.io, &self.flush_mutex, .{
                    .duration = .{
                        .raw = std.Io.Duration.fromMilliseconds(25),
                        .clock = .awake,
                    },
                }) catch {};
            }
            self.flush_mutex.unlock(self.io);

            if (self.stop_requested.load(.acquire)) break;

            // Fast non-blocking check under shared lock: avoid stalling readers with an exclusive
            // drained lock every 25 ms when no Gateway subscriptions are active.
            self.runtime.lockEngineShared();
            const maybe_active = self.realtime_engine.activeCount() > 0;
            self.runtime.unlockEngineShared();
            if (!maybe_active) continue;

            // Guaranteed idle-time flush for throttled Class C invalidations and any coalesced deltas
            // when at least one Gateway subscription is active.
            self.runtime.lockEngineExclusiveDrained();
            if (self.runtime.lsm.isPoisoned()) {
                self.runtime.unlockEngineExclusive();
                continue;
            }
            const has_active = self.realtime_engine.activeCount() > 0;
            if (has_active) {
                self.realtime_engine.tick() catch {};
            }
            self.runtime.unlockEngineExclusive();

            if (has_active) {
                self.broadcastCoreDeltas();
            }
        }
    }

    pub fn deinit(self: *CoreRpcServer) void {
        self.requestStop();
        self.joinFlushThread();
        self.threads_mutex.lockUncancelable(self.io);
        const slots = self.conn_threads.toOwnedSlice(self.runtime.allocator) catch &.{};
        self.threads_mutex.unlock(self.io);

        for (slots) |slot| {
            slot.thread.join();
            self.runtime.allocator.destroy(slot);
        }
        if (slots.len > 0) self.runtime.allocator.free(slots);

        self.peers.deinit(self.runtime.allocator);
        self.peers_by_id.deinit(self.runtime.allocator);
        self.vconn_to_peer.deinit(self.runtime.allocator);

        self.runtime.lockEngineExclusiveDrained();
        self.realtime_engine.deinit();
        self.runtime.unlockEngineExclusive();
        self.runtime.allocator.destroy(self.realtime_engine);

        self.net_server.deinit(self.io);
    }

    fn reapFinishedThreads(self: *CoreRpcServer) void {
        self.threads_mutex.lockUncancelable(self.io);
        defer self.threads_mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.conn_threads.items.len) {
            const slot = self.conn_threads.items[i];
            if (slot.done.load(.acquire)) {
                slot.thread.join();
                self.runtime.allocator.destroy(slot);
                _ = self.conn_threads.swapRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn serve(self: *CoreRpcServer) void {
        self.flush_mutex.lockUncancelable(self.io);
        if (self.flush_thread == null and !self.stop_requested.load(.acquire)) {
            self.flush_thread = std.Thread.spawn(.{}, flushLoop, .{self}) catch |err| blk: {
                logger.warn(self.io, "core_rpc", "failed to spawn background delta flush thread", &.{
                    logger.Field.str("error", @errorName(err)),
                });
                break :blk null;
            };
        }
        self.flush_mutex.unlock(self.io);
        defer self.joinFlushThread();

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
            const snd_tv = std.posix.timeval{ .sec = 2, .usec = 0 };
            std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&snd_tv)) catch {};
            if (builtin.os.tag == .linux) {
                const TCP_USER_TIMEOUT: u32 = 18;
                const user_timeout_ms: c_uint = 2500;
                std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, TCP_USER_TIMEOUT, std.mem.asBytes(&user_timeout_ms)) catch {};
            }
            self.threads_mutex.lockUncancelable(self.io);
            const active_conns = self.conn_threads.items.len;
            self.threads_mutex.unlock(self.io);
            if (active_conns >= max_rpc_connections) {
                stream.close(self.io);
                continue;
            }
            const slot = self.runtime.allocator.create(WorkerSlot) catch {
                stream.close(self.io);
                continue;
            };
            slot.* = .{ .thread = undefined };
            self.threads_mutex.lockUncancelable(self.io);
            if (self.conn_threads.items.len >= max_rpc_connections) {
                self.threads_mutex.unlock(self.io);
                self.runtime.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            }
            self.conn_threads.ensureUnusedCapacity(self.runtime.allocator, 1) catch {
                self.threads_mutex.unlock(self.io);
                self.runtime.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            slot.thread = std.Thread.spawn(.{}, peerWorker, .{ self, stream, slot }) catch {
                self.threads_mutex.unlock(self.io);
                self.runtime.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            self.conn_threads.appendAssumeCapacity(slot);
            self.threads_mutex.unlock(self.io);
        }
    }

    fn peerWorker(self: *CoreRpcServer, stream: std.Io.net.Stream, slot: *WorkerSlot) void {
        defer slot.done.store(true, .release);
        const allocator = self.runtime.allocator;

        const channel = SecureChannel.handshakeResponderForRole(
            stream,
            self.io,
            &self.stop_requested,
            self.runtime.config.effectiveGatewaySecret(),
            self.runtime.config.effectiveGatewaySecretPrev(),
            .gateway_rpc,
            0,
            null,
        ) catch {
            stream.close(self.io);
            return;
        };

        const peer = allocator.create(CorePeerConn) catch {
            stream.close(self.io);
            return;
        };
        const conn_id = self.runtime.next_conn_id.fetchAdd(1, .monotonic);
        peer.* = .{ .conn_id = conn_id, .stream = stream, .io = self.io, .channel = channel };

        self.peers_mutex.lockUncancelable(self.io);
        self.peers.append(allocator, peer) catch {
            self.peers_mutex.unlock(self.io);
            peer.release(allocator);
            return;
        };
        self.peers_by_id.put(allocator, conn_id, peer) catch {
            _ = self.peers.pop();
            self.peers_mutex.unlock(self.io);
            peer.release(allocator);
            return;
        };
        self.peers_mutex.unlock(self.io);

        defer {
            peer.closed.store(true, .release);
            stream.shutdown(self.io, .both) catch {};

            // Detach peer and all of its per-principal virtual connections from lookup tables
            // before tearing down subscriptions in `RealtimeEngine` (strict lock order:
            // `peers_mutex` -> `engine_rwlock`).
            self.peers_mutex.lockUncancelable(self.io);
            _ = self.peers_by_id.remove(peer.conn_id);
            {
                var vit = peer.principal_conns.valueIterator();
                while (vit.next()) |vc| {
                    _ = self.vconn_to_peer.remove(vc.conn_id);
                }
            }
            for (self.peers.items, 0..) |p, i| {
                if (p == peer) {
                    _ = self.peers.swapRemove(i);
                    break;
                }
            }
            self.peers_mutex.unlock(self.io);

            // Unsubscribe all Class A/B/C subscriptions across every per-principal virtual
            // connection owned by this Gateway peer.
            self.runtime.lockEngineExclusiveDrained();
            self.realtime_engine.unsubscribeConnection(peer.conn_id);
            {
                var vit = peer.principal_conns.valueIterator();
                while (vit.next()) |vc| {
                    self.realtime_engine.unsubscribeConnection(vc.conn_id);
                }
            }
            self.runtime.unlockEngineExclusive();

            peer.release(allocator);
        }

        while (!self.stop_requested.load(.acquire)) {
            const pkt = recvRpcPacket(allocator, stream, self.io, &self.stop_requested, &peer.channel) catch break;
            defer pkt.deinit(allocator);

            switch (pkt.hdr.op) {
                .ping_req => {
                    const epoch = self.runtime.cached_epoch_atomic.load(.acquire);
                    const cur_seq = self.runtime.cached_seq_atomic.load(.acquire);

                    var resp_buf: [16]u8 = undefined;
                    std.mem.writeInt(u64, resp_buf[0..8], epoch, .little);
                    std.mem.writeInt(u64, resp_buf[8..16], cur_seq, .little);
                    sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .ping_resp, pkt.hdr.rpc_id, &.{}, &resp_buf, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                },
                .admin_backup_req => {
                    const auth = resolveCoreRpcAuth(self.runtime, allocator, pkt.auth_bytes) catch {
                        const denied = encodeBackupResp(allocator, false, 0, 0);
                        defer allocator.free(denied);
                        sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .admin_backup_resp, pkt.hdr.rpc_id, &.{}, denied, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                        continue;
                    };
                    defer if (auth) |a| a.deinit(allocator);
                    if (!isAdminAuth(auth, self.runtime.config.allow_anonymous_dev)) {
                        const denied = encodeBackupResp(allocator, false, 0, 0);
                        defer allocator.free(denied);
                        sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .admin_backup_resp, pkt.hdr.rpc_id, &.{}, denied, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                        continue;
                    }
                    var pos: usize = 0;
                    const backup_name = wire.readBytesSlice(pkt.payload, &pos) catch "manual";
                    const resp = self.handleBackupRpc(allocator, backup_name);
                    defer allocator.free(resp);
                    sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .admin_backup_resp, pkt.hdr.rpc_id, &.{}, resp, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                },
                .admin_security_req => {
                    const auth = resolveCoreRpcAuth(self.runtime, allocator, pkt.auth_bytes) catch {
                        var resp_buf: std.ArrayList(u8) = .empty;
                        defer resp_buf.deinit(allocator);
                        wire.writeU16Le(&resp_buf, allocator, 403) catch break;
                        resp_buf.appendSlice(allocator, "{\"error\":\"permission_denied\",\"message\":\"unverified rpc credentials\"}") catch break;
                        sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .admin_security_resp, pkt.hdr.rpc_id, &.{}, resp_buf.items, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                        continue;
                    };
                    defer if (auth) |a| a.deinit(allocator);

                    if (pkt.payload.len < 1) break;
                    const action = pkt.payload[0];
                    const json_body = pkt.payload[1..];
                    const res = self.runtime.handleAdminSecurity(allocator, auth, action, json_body) catch break;
                    defer allocator.free(res.body);

                    if (res.status_code == 200) {
                        if (std.enums.fromInt(http_ws.AdminSecurityAction, action)) |sec_act| {
                            switch (sec_act) {
                                .register_policy, .grant_membership, .revoke_membership => {
                                    self.runtime.lockEngineExclusiveDrained();
                                    self.realtime_engine.onRevocation(null) catch {};
                                    self.runtime.unlockEngineExclusive();
                                },
                                else => {},
                            }
                        }
                    }

                    var resp_buf: std.ArrayList(u8) = .empty;
                    defer resp_buf.deinit(allocator);
                    wire.writeU16Le(&resp_buf, allocator, res.status_code) catch break;
                    resp_buf.appendSlice(allocator, res.body) catch break;
                    sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .admin_security_resp, pkt.hdr.rpc_id, &.{}, resp_buf.items, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                    // Reconcile any Gateway Class B/C subscriptions affected by RLS/membership changes or JSON mutations
                    self.broadcastCoreDeltas();
                },
                .refresh_sub_auth_req => {
                    const auth = resolveCoreRpcAuth(self.runtime, allocator, pkt.auth_bytes) catch {
                        const out = [_]u8{0};
                        sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .refresh_sub_auth_resp, pkt.hdr.rpc_id, &.{}, &out, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                        continue;
                    };
                    defer if (auth) |a| a.deinit(allocator);
                    var ok_byte: u8 = 0;
                    if (auth) |a| {
                        var pos: usize = 0;
                        if (wire.readU64Le(pkt.payload, &pos)) |sub_id| {
                            if (peer.ownsSubIdForOwner(sub_id, a.uid)) {
                                self.runtime.lockEngineExclusiveDrained();
                                const rebound = self.realtime_engine.rebindSubscriptionAuth(sub_id, a) catch false;
                                self.runtime.unlockEngineExclusive();
                                if (rebound) ok_byte = 1;
                            }
                        } else |_| {}
                    }
                    const out = [_]u8{ok_byte};
                    sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .refresh_sub_auth_resp, pkt.hdr.rpc_id, &.{}, &out, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                    if (ok_byte == 1) {
                        self.broadcastCoreDeltas();
                    }
                },
                .wire_req => {
                    const auth = resolveCoreRpcAuth(self.runtime, allocator, pkt.auth_bytes) catch {
                        const req_id: u32 = if (pkt.payload.len >= wire.header_size)
                            (if (wire.FrameHeader.decode(pkt.payload)) |wh| wh.request_id else |_| 0)
                        else
                            0;
                        const err_frame = http_ws.encodeErrorFrame(allocator, req_id, .permission_denied, "invalid or unverified credentials", "") catch break;
                        defer allocator.free(err_frame);
                        sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .wire_resp, pkt.hdr.rpc_id, &.{}, err_frame, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;
                        continue;
                    };
                    defer if (auth) |a| a.deinit(allocator);

                    const resp_frame = self.dispatchCoreWireFrame(allocator, peer, pkt.payload, auth) catch break;
                    defer allocator.free(resp_frame);
                    sendRpcPacket(allocator, stream, self.io, &peer.write_mutex, &peer.channel, .wire_resp, pkt.hdr.rpc_id, &.{}, resp_frame, rpc_write_timeout_ms, &self.stop_requested, &peer.closed) catch break;

                    // If mutation/tx succeeded, push deltas both to direct WS clients and Gateway peers
                    if (pkt.payload.len >= wire.header_size) {
                        if (wire.FrameHeader.decode(pkt.payload)) |whdr| {
                            if (whdr.msg_type == .mutate_req or whdr.msg_type == .tx_req) {
                                self.broadcastCoreDeltas();
                            }
                        } else |_| {}
                    }
                },
                else => {},
            }
        }
    }

    fn dispatchCoreWireFrame(
        self: *CoreRpcServer,
        allocator: Allocator,
        peer: *CorePeerConn,
        frame_bytes: []const u8,
        auth: ?AuthContext,
    ) ![]u8 {
        const hdr = wire.FrameHeader.decode(frame_bytes) catch {
            return http_ws.encodeErrorFrame(allocator, 0, .invalid_argument, "invalid wire frame header", "");
        };
        if (wire.header_size + hdr.payload_len > frame_bytes.len) {
            return http_ws.encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "truncated frame payload", "");
        }
        const payload = frame_bytes[wire.header_size .. wire.header_size + hdr.payload_len];

        return switch (hdr.msg_type) {
            .subscribe_req => self.handleCoreSubscribe(allocator, peer, hdr.request_id, payload, auth),
            .unsubscribe_req => self.handleCoreUnsubscribe(allocator, peer, hdr.request_id, payload, auth),
            .admin_index_req => {
                if (!isAdminAuth(auth, self.runtime.config.allow_anonymous_dev)) {
                    return http_ws.encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "admin privileges required", "");
                }
                return self.runtime.handleWireFrame(allocator, frame_bytes, null, auth);
            },
            .admin_backup_req => {
                if (!isAdminAuth(auth, self.runtime.config.allow_anonymous_dev)) {
                    return http_ws.encodeErrorFrame(allocator, hdr.request_id, .permission_denied, "admin privileges required", "");
                }
                var pos: usize = 0;
                const bname = wire.readBytesSlice(payload, &pos) catch "rpc-backup";
                const resp_p = self.handleBackupRpc(allocator, bname);
                defer allocator.free(resp_p);
                return wire.encodeFrame(allocator, .admin_backup_resp, 0, hdr.request_id, resp_p);
            },
            else => self.runtime.handleWireFrame(allocator, frame_bytes, null, auth),
        };
    }

    fn handleCoreSubscribe(
        self: *CoreRpcServer,
        allocator: Allocator,
        peer: *CorePeerConn,
        request_id: u32,
        payload: []const u8,
        auth: ?AuthContext,
    ) ![]u8 {
        if (auth == null and !self.runtime.config.allow_anonymous_dev) {
            return http_ws.encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        }

        var pos: usize = 0;
        const raw_path = wire.readBytesSlice(payload, &pos) catch {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SubscribeReq", "");
        };
        const path = Path.parse(raw_path) catch {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_path, "invalid subscription path", "");
        };
        if (pos >= payload.len) {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "missing subscription kind", "");
        }
        const kind = std.enums.fromInt(SubscriptionKind, payload[pos]) orelse {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid subscription kind", "");
        };
        pos += 1;

        if (pos >= payload.len) {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "missing cursor flag", "");
        }
        const has_cursor = payload[pos] != 0;
        pos += 1;

        var resume_cursor: ?wire.Cursor = null;
        defer if (resume_cursor) |c| c.deinit(allocator);
        if (has_cursor) {
            resume_cursor = wire.decodeCursor(payload, &pos, allocator) catch {
                return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed Cursor", "");
            };
        }
        var sub_query_spec = http_ws.decodeOptionalSubscribeQuerySpec(allocator, payload, &pos) catch {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed SubscribeReq query spec", "");
        };
        defer if (sub_query_spec) |*s| s.deinit(allocator);

        // Fail closed on Raft followers / partitioned nodes so stale ACL/membership state
        // cannot serve protected snapshots or journal deltas after revocation.
        if (self.runtime.raft_engine != null) {
            const part_opt = self.runtime.resolvePartitionForPathAlloc(allocator, path, kind == .exact_path);
            defer if (part_opt) |p| allocator.free(p);
            if (try self.runtime.ensureLinearizableReadForPartition(allocator, request_id, part_opt)) |err_frame| {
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

        const principal_key = try http_ws.deriveWsQuotaTenantAlloc(self.runtime.allocator, auth);
        defer self.runtime.allocator.free(principal_key);

        const vconn_acq = try peer.acquireVirtualConn(self.runtime.allocator, principal_key, &self.runtime.next_conn_id);
        const vconn_id = vconn_acq.conn_id;
        var vconn_committed = false;
        defer if (!vconn_committed) {
            self.releasePeerVirtualConn(peer, principal_key);
        };

        if (vconn_acq.created) {
            self.peers_mutex.lockUncancelable(self.io);
            const put_res = self.vconn_to_peer.put(self.runtime.allocator, vconn_id, peer);
            self.peers_mutex.unlock(self.io);
            try put_res;
        }

        self.runtime.lockEngineExclusiveDrained();
        if (self.realtime_engine.backpressure.connections.get(vconn_id) == null) {
            self.realtime_engine.registerConnection(vconn_id, principal_key) catch |err| {
                self.runtime.unlockEngineExclusive();
                return http_ws.encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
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
            break :blk_q self.realtime_engine.subscribeQuery(vconn_id, ast, auth, resume_cursor);
        } else self.realtime_engine.subscribeClassA(vconn_id, path, kind, auth, resume_cursor)) catch |err| {
            self.runtime.unlockEngineExclusive();
            const code: model.ErrorCode = switch (err) {
                error.IndexRequired => .index_required,
                error.QueryTooExpensive => .query_too_expensive,
                error.TooManyPartitions => .too_many_partitions,
                error.PermissionDenied => .permission_denied,
                error.MaxSubscriptionsExceeded => .batch_limit_exceeded,
                else => .internal_error,
            };
            return http_ws.encodeErrorFrame(allocator, request_id, code, @errorName(err), "");
        };
        self.runtime.unlockEngineExclusive();
        defer outcome.deinit(self.runtime.allocator);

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
                const owner_uid: []const u8 = if (auth) |a| a.uid else "";
                peer.addSubIdWithPrincipal(self.runtime.allocator, ack.subscription_id, owner_uid, principal_key, vconn_id) catch |err| {
                    self.runtime.lockEngineExclusiveDrained();
                    _ = self.realtime_engine.unsubscribe(ack.subscription_id);
                    self.runtime.unlockEngineExclusive();
                    return err;
                };
                vconn_committed = true;
                self.runtime.refreshEngineMetrics();

                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(allocator);
                try wire.writeU64Le(&out, allocator, ack.subscription_id);
                try wire.encodeCursor(&out, allocator, ack.cursor);
                try wire.writeU32Le(&out, allocator, @intCast(ack.snapshot.len));
                for (ack.snapshot) |rec| {
                    try http_ws.encodeWireRecordEnvelope(&out, allocator, rec);
                }
                const total_deltas = ack.deltas.len + ack.view_deltas.len;
                try wire.writeU32Le(&out, allocator, @intCast(total_deltas));
                for (ack.deltas) |ev| {
                    try http_ws.encodeWireChangeEvent(&out, allocator, ev);
                }
                for (ack.view_deltas) |vd| {
                    const ev = try realtime.viewDeltaToChangeEvent(allocator, vd, ack.cursor.partition_id);
                    defer ev.deinit(allocator);
                    try http_ws.encodeWireChangeEvent(&out, allocator, ev);
                }
                return wire.encodeFrame(allocator, .subscribe_ack, 0, request_id, out.items);
            },
        }
    }

    fn releasePeerVirtualConn(self: *CoreRpcServer, peer: *CorePeerConn, principal_key: []const u8) void {
        if (peer.releaseVirtualConn(self.runtime.allocator, principal_key)) |expired_vconn_id| {
            self.peers_mutex.lockUncancelable(self.io);
            _ = self.vconn_to_peer.remove(expired_vconn_id);
            self.peers_mutex.unlock(self.io);

            self.runtime.lockEngineExclusiveDrained();
            self.realtime_engine.unregisterConnection(expired_vconn_id);
            self.runtime.unlockEngineExclusive();
        }
    }

    fn handleCoreUnsubscribe(
        self: *CoreRpcServer,
        allocator: Allocator,
        peer: *CorePeerConn,
        request_id: u32,
        payload: []const u8,
        auth: ?AuthContext,
    ) ![]u8 {
        if (auth == null and !self.runtime.config.allow_anonymous_dev) {
            return http_ws.encodeErrorFrame(allocator, request_id, .permission_denied, "authentication required", "");
        }
        var pos: usize = 0;
        const sub_id = wire.readU64Le(payload, &pos) catch {
            return http_ws.encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed UnsubscribeReq", "");
        };
        const caller_uid: ?[]const u8 = if (auth) |a| a.uid else null;
        switch (peer.removeSubIdForOwner(self.runtime.allocator, sub_id, caller_uid)) {
            .removed => |info| {
                if (info.unregister_vconn_id) |expired_vconn_id| {
                    self.peers_mutex.lockUncancelable(self.io);
                    _ = self.vconn_to_peer.remove(expired_vconn_id);
                    self.peers_mutex.unlock(self.io);
                }
                self.runtime.lockEngineExclusiveDrained();
                _ = self.realtime_engine.unsubscribe(sub_id);
                if (info.unregister_vconn_id) |expired_vconn_id| {
                    self.realtime_engine.unregisterConnection(expired_vconn_id);
                }
                self.runtime.unlockEngineExclusive();
                self.runtime.refreshEngineMetrics();
            },
            .forbidden => {
                return http_ws.encodeErrorFrame(allocator, request_id, .permission_denied, "cannot unsubscribe another user's subscription", "");
            },
            .not_found => {},
        }

        var out: [8]u8 = undefined;
        std.mem.writeInt(u64, &out, sub_id, .little);
        return wire.encodeFrame(allocator, .pong, 0, request_id, &out);
    }

    fn handleBackupRpc(self: *CoreRpcServer, allocator: Allocator, backup_name: []const u8) []u8 {
        const cfg = self.runtime.config;
        const bucket = cfg.archive_bucket;

        var generated_name: ?[]u8 = null;
        defer if (generated_name) |gn| allocator.free(gn);
        const eff_name: []const u8 = if (backup_name.len > 0) backup_name else blk_id: {
            const epoch = self.runtime.cached_epoch_atomic.load(.acquire);
            const now_sec: i64 = @divFloor(self.runtime.clock.clock().nowNs(), std.time.ns_per_s);
            const seq = self.runtime.manual_backup_seq.fetchAdd(1, .monotonic);
            generated_name = archive.backup_restore.generateImmutableBackupId(allocator, epoch, now_sec, seq) catch |err| {
                logger.err(self.io, "backup", "rpc backup id generation failed", &.{
                    logger.Field.str("error", @errorName(err)),
                });
                self.runtime.metrics.recordBackupFailure(self.io);
                return encodeBackupResp(allocator, false, 0, 0);
            };
            break :blk_id generated_name.?;
        };

        var client = ServerRuntime.openArchiveClient(allocator, self.io, cfg, bucket) catch |err| {
            logger.err(self.io, "backup", "rpc backup archive client init failed", &.{
                logger.Field.str("backup_id", eff_name),
                logger.Field.str("error", @errorName(err)),
            });
            self.runtime.metrics.recordBackupFailure(self.io);
            return encodeBackupResp(allocator, false, 0, 0);
        };
        defer client.deinit();

        // Capture pinned MVCC checkpoint under a brief shared lock, then release immediately
        // so streaming SSTable/WAL files never stalls concurrent reads & writes.
        self.runtime.lockEngineShared();
        const cp = self.runtime.lsm.createCheckpoint(allocator) catch |err| {
            self.runtime.unlockEngineShared();
            logger.err(self.io, "backup", "rpc backup checkpoint failed", &.{
                logger.Field.str("backup_id", eff_name),
                logger.Field.str("error", @errorName(err)),
            });
            self.runtime.metrics.recordBackupFailure(self.io);
            return encodeBackupResp(allocator, false, 0, 0);
        };
        self.runtime.unlockEngineShared();
        defer cp.deinit(allocator);

        const lineage_id = archive.wal_archiver.loadOrCreateLineageId(allocator, self.io, cfg.data_dir) catch |err| {
            logger.err(self.io, "backup", "rpc backup lineage id load failed", &.{
                logger.Field.str("backup_id", eff_name),
                logger.Field.str("error", @errorName(err)),
            });
            self.runtime.metrics.recordBackupFailure(self.io);
            return encodeBackupResp(allocator, false, 0, 0);
        };
        defer allocator.free(lineage_id);

        const sum = archive.BackupManager.streamBackupFromCheckpointWithOptions(
            allocator,
            &self.runtime.lsm,
            &cp,
            &client,
            eff_name,
            .{ .node_id = cfg.node_id, .lineage_id = lineage_id },
        ) catch |err| {
            logger.err(self.io, "backup", "rpc backup stream failed", &.{
                logger.Field.str("backup_id", eff_name),
                logger.Field.str("error", @errorName(err)),
            });
            self.runtime.metrics.recordBackupFailure(self.io);
            return encodeBackupResp(allocator, false, 0, 0);
        };
        defer sum.deinit(allocator);

        self.runtime.metrics.recordBackupSuccess(self.io);
        return encodeBackupResp(allocator, true, sum.database_epoch, @intCast(sum.sst_count));
    }

    /// Drains pending Class A/B/C deltas for all dirty Gateway-owned subscriptions in O(dirty)
    /// and pushes them over TCP (including `ChangeOp.view_exit` for Class B exits and
    /// `ChangeOp.view_invalidate` for Class C invalidations).
    pub fn broadcastCoreDeltas(self: *CoreRpcServer) void {
        const allocator = self.runtime.allocator;
        const PendingPush = struct {
            peer: *CorePeerConn,
            sub_id: u64,
            frame: []u8,
        };
        var to_push: std.ArrayList(PendingPush) = .empty;
        defer {
            for (to_push.items) |p| {
                allocator.free(p.frame);
                p.peer.release(allocator);
            }
            to_push.deinit(allocator);
        }

        self.peers_mutex.lockUncancelable(self.io);
        // Ensure all in-flight pipelined WAL flushes are durable before emitting ANY realtime event!
        // Safe & deadlock-free: Phase 2 never acquires `engine_rwlock` or `peers_mutex`, and holding
        // `engine_rwlock` exclusively prevents new Phase 1 batches from starting until drain completes.
        self.runtime.lockEngineExclusiveDrained();
        if (self.runtime.lsm.isPoisoned()) {
            self.runtime.unlockEngineExclusive();
            self.peers_mutex.unlock(self.io);
            return;
        }

        const epoch = self.runtime.partition_engine.databaseEpoch();
        const sec_ver = self.runtime.partition_engine.currentSecurityVersion();

        const dirty_ids = self.realtime_engine.takeDirtySubscriptionIds(allocator) catch &[_]u64{};
        defer if (dirty_ids.len > 0) allocator.free(dirty_ids);

        for (dirty_ids) |sid| {
            const batch = self.realtime_engine.drainSubscriptionEvents(allocator, sid) catch continue;
            defer batch.deinit(allocator);
            if (batch.isEmpty()) continue;

            const peer = self.vconn_to_peer.get(batch.conn_id) orelse self.peers_by_id.get(batch.conn_id) orelse continue;
            if (peer.closed.load(.acquire)) continue;

            if (batch.resync) |sig| {
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(allocator);
                wire.writeU64Le(&out, allocator, sid) catch continue;
                wire.writeU16Le(&out, allocator, @backingInt(sig.code)) catch continue;
                out.append(allocator, @backingInt(sig.reason)) catch continue;
                wire.writeBytes(&out, allocator, sig.message) catch continue;
                if (!peer.tryRetain()) continue;
                const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
                const frame = wire.encodeFrame(allocator, .subscribe_resync, 0, req_id, out.items) catch {
                    peer.release(allocator);
                    continue;
                };
                to_push.append(allocator, .{ .peer = peer, .sub_id = sid, .frame = frame }) catch {
                    allocator.free(frame);
                    peer.release(allocator);
                    continue;
                };
                continue;
            }

            const fallback_pid = self.realtime_engine.getSubscriptionPartitionId(sid) orelse "";
            const wire_events = batch.toWireChangeEvents(allocator, fallback_pid) catch continue;
            defer {
                for (wire_events) |ev| ev.deinit(allocator);
                allocator.free(wire_events);
            }
            if (wire_events.len == 0) continue;

            var payload: std.ArrayList(u8) = .empty;
            defer payload.deinit(allocator);
            wire.writeU64Le(&payload, allocator, sid) catch continue;
            wire.writeU64Le(&payload, allocator, epoch) catch continue;
            wire.writeU64Le(&payload, allocator, sec_ver) catch continue;
            wire.writeU32Le(&payload, allocator, @intCast(wire_events.len)) catch continue;
            var ok = true;
            for (wire_events) |ev| {
                http_ws.encodeWireChangeEvent(&payload, allocator, ev) catch {
                    ok = false;
                    break;
                };
            }
            if (!ok) continue;

            if (!peer.tryRetain()) continue;
            const req_id = self.next_delta_req_id.fetchAdd(1, .monotonic);
            const frame = wire.encodeFrame(allocator, .subscribe_delta, 0, req_id, payload.items) catch {
                peer.release(allocator);
                continue;
            };
            to_push.append(allocator, .{ .peer = peer, .sub_id = sid, .frame = frame }) catch {
                allocator.free(frame);
                peer.release(allocator);
                continue;
            };
        }

        self.runtime.unlockEngineExclusive();
        self.peers_mutex.unlock(self.io);

        for (to_push.items) |item| {
            if (item.peer.closed.load(.acquire)) continue;
            sendRpcPacket(
                allocator,
                item.peer.stream,
                self.io,
                &item.peer.write_mutex,
                &item.peer.channel,
                .push_delta,
                item.sub_id,
                &.{},
                item.frame,
                rpc_push_write_timeout_ms,
                &self.stop_requested,
                &item.peer.closed,
            ) catch {
                // Immediately isolate stalled or broken Gateway peers so they cannot
                // block the periodic flush thread or healthy peers' delta delivery.
                item.peer.closed.store(true, .release);
                item.peer.stream.shutdown(self.io, .both) catch {};
            };
        }
    }
};

fn encodeBackupResp(allocator: Allocator, ok: bool, epoch: u64, sst_count: u32) []u8 {
    var out = allocator.alloc(u8, 13) catch return &.{};
    out[0] = @intFromBool(ok);
    std.mem.writeInt(u64, out[1..9], epoch, .little);
    std.mem.writeInt(u32, out[9..13], sst_count, .little);
    return out;
}

/// Complete `--mode=core` server runner binding HTTP admin (`/healthz`, `/readyz`, `/metrics`)
/// on `--listen` AND internal binary `CoreRpcServer` on `--core-rpc-listen`.
pub const CoreNode = struct {
    runtime: *ServerRuntime,
    http_srv: HttpWsServer,
    rpc_srv: CoreRpcServer,
    bound_http_port: u16,
    bound_rpc_port: u16,

    pub fn start(runtime: *ServerRuntime) !*CoreNode {
        const node = try runtime.allocator.create(CoreNode);
        errdefer runtime.allocator.destroy(node);

        var http_srv = try HttpWsServer.bind(runtime);
        errdefer http_srv.deinit();
        var rpc_srv = try CoreRpcServer.bind(runtime);
        errdefer rpc_srv.deinit();

        node.* = .{
            .runtime = runtime,
            .http_srv = http_srv,
            .rpc_srv = rpc_srv,
            .bound_http_port = http_srv.bound_port,
            .bound_rpc_port = rpc_srv.bound_port,
        };
        if (runtime.raft_engine) |re| {
            re.setOnCoreDeltasCallback(.{
                .ptr = &node.rpc_srv,
                .onApply = onRaftBroadcastCoreDeltas,
            });
        }
        return node;
    }

    fn onRaftBroadcastCoreDeltas(ptr: *anyopaque) void {
        const srv: *CoreRpcServer = @ptrCast(@alignCast(ptr));
        srv.broadcastCoreDeltas();
    }

    pub fn serve(self: *CoreNode) void {
        const rpc_thread = std.Thread.spawn(.{}, CoreRpcServer.serve, .{&self.rpc_srv}) catch {
            self.http_srv.serve();
            return;
        };
        self.http_srv.serve();
        self.rpc_srv.requestStop();
        rpc_thread.join();
    }

    pub fn requestStop(self: *CoreNode) void {
        self.http_srv.requestStop();
        self.rpc_srv.requestStop();
    }

    pub fn deinit(self: *CoreNode) void {
        const alloc = self.runtime.allocator;
        if (self.runtime.raft_engine) |re| {
            re.setOnCoreDeltasCallback(null);
        }
        self.requestStop();
        self.http_srv.deinit();
        self.rpc_srv.deinit();
        alloc.destroy(self);
    }
};

// --- Gateway Side: CoreRpcClient ---

pub const DeltaCallback = struct {
    ptr: *anyopaque,
    onDelta: *const fn (ptr: *anyopaque, endpoint: []const u8, sub_id: u64, frame_bytes: []const u8) void,
};

pub const DisconnectCallback = struct {
    ptr: *anyopaque,
    onDisconnect: *const fn (ptr: *anyopaque, endpoint: []const u8) void,
};

const PendingCall = struct {
    done: std.Io.Event = .unset,
    resp_op: ?CoreRpcOp = null,
    resp_payload: []u8 = &.{},
    failed: bool = false,
};

pub const PingInfo = struct {
    database_epoch: u64,
    current_seq: u64,
};

/// Thread-safe multiplexed TCP RPC client used by `--mode=gateway` to talk to `--core-endpoints`.
pub const CoreRpcClient = struct {
    allocator: Allocator,
    io: std.Io,
    endpoint: []u8,
    stream: std.Io.net.Stream,
    channel: SecureChannel = SecureChannel.plaintext(),
    write_mutex: std.Io.Mutex = .init,
    pending_mutex: std.Io.Mutex = .init,
    pending: std.AutoHashMapUnmanaged(u64, *PendingCall) = .empty,
    next_rpc_id: std.atomic.Value(u64) = .init(1),
    stop_requested: std.atomic.Value(bool) = .init(false),
    disconnected: std.atomic.Value(bool) = .init(false),
    ref_count: std.atomic.Value(usize) = .init(1),
    in_flight: std.atomic.Value(usize) = .init(0),
    delta_cb: ?DeltaCallback = null,
    disconnect_cb: ?DisconnectCallback = null,
    reader_thread: ?std.Thread = null,

    pub fn connect(
        allocator: Allocator,
        io: std.Io,
        endpoint: []const u8,
        delta_cb: ?DeltaCallback,
    ) !*CoreRpcClient {
        return connectSecure(allocator, io, endpoint, "", delta_cb, null);
    }

    pub fn connectWithCallbacks(
        allocator: Allocator,
        io: std.Io,
        endpoint: []const u8,
        delta_cb: ?DeltaCallback,
        disconnect_cb: ?DisconnectCallback,
    ) !*CoreRpcClient {
        return connectSecure(allocator, io, endpoint, "", delta_cb, disconnect_cb);
    }

    pub fn connectSecure(
        allocator: Allocator,
        io: std.Io,
        endpoint: []const u8,
        cluster_secret: []const u8,
        delta_cb: ?DeltaCallback,
        disconnect_cb: ?DisconnectCallback,
    ) !*CoreRpcClient {
        const addr = try archive.local_object_store.resolveConnectAddress(io, endpoint);
        const stream = try net_util.connectTcpWithTimeout(addr, 1500);
        errdefer stream.close(io);
        net_util.enableTcpNoDelay(stream.socket.handle);
        const tv = std.posix.timeval{ .sec = 2, .usec = 0 };
        std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
        if (builtin.os.tag == .linux) {
            const TCP_USER_TIMEOUT: u32 = 18;
            const user_timeout_ms: c_uint = 2500;
            std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, TCP_USER_TIMEOUT, std.mem.asBytes(&user_timeout_ms)) catch {};
        }

        const channel = try SecureChannel.handshakeInitiatorForRole(stream, io, cluster_secret, .gateway_rpc, 0);

        const ep_dup = try allocator.dupe(u8, endpoint);
        errdefer allocator.free(ep_dup);

        const client = try allocator.create(CoreRpcClient);
        errdefer allocator.destroy(client);
        client.* = .{
            .allocator = allocator,
            .io = io,
            .endpoint = ep_dup,
            .stream = stream,
            .channel = channel,
            .delta_cb = delta_cb,
            .disconnect_cb = disconnect_cb,
        };
        client.reader_thread = try std.Thread.spawn(.{}, readerLoop, .{client});
        return client;
    }

    pub fn retain(self: *CoreRpcClient) void {
        _ = self.ref_count.fetchAdd(1, .acq_rel);
    }

    pub fn release(self: *CoreRpcClient) void {
        if (self.ref_count.fetchSub(1, .acq_rel) == 1) {
            self.deinit();
        }
    }

    pub fn isAlive(self: *const CoreRpcClient) bool {
        return !self.disconnected.load(.acquire) and !self.stop_requested.load(.acquire);
    }

    pub fn inFlightCount(self: *const CoreRpcClient) usize {
        return self.in_flight.load(.monotonic);
    }

    pub fn markDisconnected(self: *CoreRpcClient) void {
        self.pending_mutex.lockUncancelable(self.io);
        self.disconnected.store(true, .release);
        var pit = self.pending.valueIterator();
        while (pit.next()) |cp| {
            cp.*.failed = true;
            cp.*.done.set(self.io);
        }
        self.pending.clearRetainingCapacity();
        self.pending_mutex.unlock(self.io);
        self.stream.shutdown(self.io, .both) catch {};
    }

    pub fn deinit(self: *CoreRpcClient) void {
        self.stop_requested.store(true, .release);
        self.stream.shutdown(self.io, .both) catch {};
        if (self.reader_thread) |t| t.join();

        self.pending_mutex.lockUncancelable(self.io);
        self.disconnected.store(true, .release);
        var pit = self.pending.valueIterator();
        while (pit.next()) |cp| {
            cp.*.failed = true;
            cp.*.done.set(self.io);
        }
        self.pending.deinit(self.allocator);
        self.pending_mutex.unlock(self.io);

        self.channel.deinit();
        self.stream.close(self.io);
        self.allocator.free(self.endpoint);
        self.allocator.destroy(self);
    }

    pub fn callWireFrame(
        self: *CoreRpcClient,
        allocator: Allocator,
        auth: ?AuthContext,
        frame_bytes: []const u8,
    ) ![]u8 {
        return self.callWireFrameWithJwt(allocator, auth, null, frame_bytes);
    }

    pub fn callWireFrameWithJwt(
        self: *CoreRpcClient,
        allocator: Allocator,
        auth: ?AuthContext,
        raw_jwt: ?[]const u8,
        frame_bytes: []const u8,
    ) ![]u8 {
        const auth_bytes = try encodeAuthWithJwtAlloc(self.allocator, auth, raw_jwt);
        defer self.allocator.free(auth_bytes);

        const raw = try self.doRpc(.wire_req, auth_bytes, frame_bytes);
        defer self.allocator.free(raw);
        return allocator.dupe(u8, raw);
    }

    pub fn refreshSubAuth(
        self: *CoreRpcClient,
        auth: ?AuthContext,
        raw_jwt: ?[]const u8,
        core_sub_id: u64,
    ) !bool {
        const auth_bytes = try encodeAuthWithJwtAlloc(self.allocator, auth, raw_jwt);
        defer self.allocator.free(auth_bytes);

        var payload: [8]u8 = undefined;
        std.mem.writeInt(u64, &payload, core_sub_id, .little);
        const raw = try self.doRpc(.refresh_sub_auth_req, auth_bytes, &payload);
        defer self.allocator.free(raw);
        return raw.len > 0 and raw[0] != 0;
    }

    pub fn ping(self: *CoreRpcClient) !PingInfo {
        const raw = try self.doRpc(.ping_req, &.{}, &.{});
        defer self.allocator.free(raw);
        if (raw.len < 16) return error.InvalidResponse;
        return .{
            .database_epoch = std.mem.readInt(u64, raw[0..8], .little),
            .current_seq = std.mem.readInt(u64, raw[8..16], .little),
        };
    }

    pub fn callAdminSecurity(
        self: *CoreRpcClient,
        allocator: Allocator,
        auth: ?AuthContext,
        action: u8,
        json_body: []const u8,
    ) !http_ws.AdminHttpResult {
        return self.callAdminSecurityWithJwt(allocator, auth, null, action, json_body);
    }

    pub fn callAdminSecurityWithJwt(
        self: *CoreRpcClient,
        allocator: Allocator,
        auth: ?AuthContext,
        raw_jwt: ?[]const u8,
        action: u8,
        json_body: []const u8,
    ) !http_ws.AdminHttpResult {
        const auth_bytes = try encodeAuthWithJwtAlloc(self.allocator, auth, raw_jwt);
        defer self.allocator.free(auth_bytes);

        const req_buf = try self.allocator.alloc(u8, 1 + json_body.len);
        defer self.allocator.free(req_buf);
        req_buf[0] = action;
        if (json_body.len > 0) @memcpy(req_buf[1..], json_body);

        const raw = try self.doRpc(.admin_security_req, auth_bytes, req_buf);
        defer self.allocator.free(raw);
        if (raw.len < 2) return error.InvalidResponse;
        const status_code = std.mem.readInt(u16, raw[0..2], .little);
        const body = try allocator.dupe(u8, raw[2..]);
        return .{ .status_code = status_code, .body = body };
    }

    pub const BackupRpcResult = struct { ok: bool, epoch: u64, sst_count: u32 };

    pub fn triggerBackup(self: *CoreRpcClient, backup_name: []const u8) !BackupRpcResult {
        return self.triggerBackupWithAuth(null, backup_name);
    }

    pub fn triggerBackupWithAuth(
        self: *CoreRpcClient,
        auth: ?AuthContext,
        backup_name: []const u8,
    ) !BackupRpcResult {
        const auth_bytes = try encodeAuthContextAlloc(self.allocator, auth);
        defer self.allocator.free(auth_bytes);
        return self.triggerBackupRawAuth(auth_bytes, backup_name);
    }

    pub fn triggerBackupWithJwt(
        self: *CoreRpcClient,
        auth: ?AuthContext,
        raw_jwt: ?[]const u8,
        backup_name: []const u8,
    ) !BackupRpcResult {
        const auth_bytes = try encodeAuthWithJwtAlloc(self.allocator, auth, raw_jwt);
        defer self.allocator.free(auth_bytes);
        return self.triggerBackupRawAuth(auth_bytes, backup_name);
    }

    fn triggerBackupRawAuth(
        self: *CoreRpcClient,
        auth_bytes: []const u8,
        backup_name: []const u8,
    ) !BackupRpcResult {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(self.allocator);
        try wire.writeBytes(&req, self.allocator, backup_name);
        const raw = try self.doRpc(.admin_backup_req, auth_bytes, req.items);
        defer self.allocator.free(raw);
        if (raw.len < 13) return error.InvalidResponse;
        return .{
            .ok = raw[0] != 0,
            .epoch = std.mem.readInt(u64, raw[1..9], .little),
            .sst_count = std.mem.readInt(u32, raw[9..13], .little),
        };
    }

    fn doRpc(
        self: *CoreRpcClient,
        op: CoreRpcOp,
        auth_bytes: []const u8,
        payload: []const u8,
    ) ![]u8 {
        _ = self.in_flight.fetchAdd(1, .monotonic);
        defer _ = self.in_flight.fetchSub(1, .monotonic);

        const rpc_id = self.next_rpc_id.fetchAdd(1, .monotonic);
        var call = PendingCall{};

        self.pending_mutex.lockUncancelable(self.io);
        if (self.disconnected.load(.acquire) or self.stop_requested.load(.acquire)) {
            self.pending_mutex.unlock(self.io);
            return error.CoreRpcFailed;
        }
        try self.pending.put(self.allocator, rpc_id, &call);
        self.pending_mutex.unlock(self.io);

        sendRpcPacket(self.allocator, self.stream, self.io, &self.write_mutex, &self.channel, op, rpc_id, auth_bytes, payload, rpc_write_timeout_ms, &self.stop_requested, &self.disconnected) catch |err| {
            self.pending_mutex.lockUncancelable(self.io);
            _ = self.pending.remove(rpc_id);
            self.pending_mutex.unlock(self.io);
            self.markDisconnected();
            return err;
        };

        call.done.waitUncancelable(self.io);
        if (call.failed) return error.CoreRpcFailed;
        return call.resp_payload;
    }

    fn readerLoop(self: *CoreRpcClient) void {
        while (!self.stop_requested.load(.acquire)) {
            const pkt = recvRpcPacket(self.allocator, self.stream, self.io, &self.stop_requested, &self.channel) catch break;

            if (pkt.hdr.op == .push_delta) {
                if (self.delta_cb) |cb| {
                    cb.onDelta(cb.ptr, self.endpoint, pkt.hdr.rpc_id, pkt.payload);
                }
                pkt.deinit(self.allocator);
                continue;
            }

            self.pending_mutex.lockUncancelable(self.io);
            const kv_opt = self.pending.fetchRemove(pkt.hdr.rpc_id);
            self.pending_mutex.unlock(self.io);

            if (kv_opt) |kv| {
                self.allocator.free(pkt.auth_bytes);
                kv.value.resp_op = pkt.hdr.op;
                kv.value.resp_payload = pkt.payload;
                kv.value.done.set(self.io);
            } else {
                pkt.deinit(self.allocator);
            }
        }

        // Atomically mark disconnected and fail all remaining waiters so doRpc() can never hang
        self.pending_mutex.lockUncancelable(self.io);
        self.disconnected.store(true, .release);
        var pit = self.pending.valueIterator();
        while (pit.next()) |cp| {
            cp.*.failed = true;
            cp.*.done.set(self.io);
        }
        self.pending.clearRetainingCapacity();
        self.pending_mutex.unlock(self.io);

        if (!self.stop_requested.load(.acquire)) {
            if (self.disconnect_cb) |cb| {
                cb.onDisconnect(cb.ptr, self.endpoint);
            }
        }
    }
};

test {
    _ = @import("raft_net.zig");
}

test "CoreRpcServer Class B filtered live query suppresses non-matching writes, emits view_exit, and Class C count_only emits view_invalidate" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const data_dir = dir_buf[0..dir_len];

    var cfg = try http_ws.ServerConfig.parseSlice(alloc, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        data_dir,
        "--dev",
    }, null);
    defer cfg.deinit();
    const rt = try ServerRuntime.create(alloc, io, cfg);
    defer rt.destroy();

    var rpc_srv = try CoreRpcServer.bind(rt);
    defer rpc_srv.deinit();
    const srv_thread = try std.Thread.spawn(.{}, CoreRpcServer.serve, .{&rpc_srv});
    defer {
        rpc_srv.requestStop();
        srv_thread.join();
    }

    const DeltaCollector = struct {
        alloc: Allocator,
        io: std.Io,
        mutex: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        frames: std.ArrayList([]u8) = .empty,

        fn onDelta(ptr: *anyopaque, _: []const u8, _: u64, frame_bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const dup = self.alloc.dupe(u8, frame_bytes) catch return;
            self.mutex.lockUncancelable(self.io);
            self.frames.append(self.alloc, dup) catch {
                self.alloc.free(dup);
                self.mutex.unlock(self.io);
                return;
            };
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
        }

        fn waitForCount(self: *@This(), target: usize, timeout_ms: i64) bool {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            const start = std.Io.Clock.awake.now(self.io).nanoseconds;
            const deadline = start + @as(i96, timeout_ms) * std.time.ns_per_ms;
            while (self.frames.items.len < target) {
                const now = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now >= deadline) return false;
                self.cond.waitTimeout(self.io, &self.mutex, .{
                    .duration = .{
                        .raw = std.Io.Duration.fromNanoseconds(deadline - now),
                        .clock = .awake,
                    },
                }) catch {};
            }
            return true;
        }

        fn count(self: *@This()) usize {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            return self.frames.items.len;
        }

        fn deinit(self: *@This()) void {
            for (self.frames.items) |f| self.alloc.free(f);
            self.frames.deinit(self.alloc);
        }
    };

    var collector = DeltaCollector{ .alloc = alloc, .io = io };
    defer collector.deinit();

    var ep_buf: [64]u8 = undefined;
    const ep = try std.fmt.bufPrint(&ep_buf, "127.0.0.1:{d}", .{rpc_srv.bound_port});
    const client = try CoreRpcClient.connect(alloc, io, ep, .{
        .ptr = &collector,
        .onDelta = DeltaCollector.onDelta,
    });
    defer client.release();

    // Helper to encode a SET mutation wire frame
    const sendSet = struct {
        fn call(c: *CoreRpcClient, a: Allocator, req_id: u32, mid: []const u8, path: []const u8, status: []const u8) !void {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(a);
            try wire.writeBytes(&p, a, "client-1");
            try wire.writeBytes(&p, a, mid);
            try wire.writeU64Le(&p, a, 0); // base_rev
            try p.append(a, 0); // has_gen = false
            try p.append(a, @backingInt(model.MutationOp.set));
            try wire.writeBytes(&p, a, path);
            const fields = [_]model.Field{
                .{ .key = "status", .value = .{ .string = status } },
            };
            try wire.encodeValue(&p, a, .{ .object = &fields });
            try wire.writeU64Le(&p, a, 0); // cas_expected_revision
            try wire.writeU64Le(&p, a, 0); // cas_expected_generation
            const frame = try wire.encodeFrame(a, .mutate_req, 0, req_id, p.items);
            defer a.free(frame);
            const resp = try c.callWireFrame(a, null, frame);
            defer a.free(resp);
            const rh = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.mutate_resp, rh.msg_type);
        }
    }.call;

    // 1. Seed one matching doc ("open") and one non-matching doc ("closed")
    try sendSet(client, alloc, 1, "m1", "/orgs/acme/posts/p1", "open");
    try sendSet(client, alloc, 2, "m2", "/orgs/acme/posts/p2", "closed");

    // 2. Subscribe with Class B filter: status == "open"
    var sub_b_id: u64 = 0;
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(alloc);
        try wire.writeBytes(&p, alloc, "/orgs/acme/posts");
        try p.append(alloc, @backingInt(SubscriptionKind.direct_collection));
        try p.append(alloc, 0); // has_cursor = false
        // SubscribeQuerySpec: has_spec=1, 1 filter (status == "open"), 0 order_by, no limit, 0 or_groups, no fulltext
        try p.append(alloc, 1);
        try wire.writeU32Le(&p, alloc, 1); // 1 filter
        try wire.writeBytes(&p, alloc, "status");
        try p.append(alloc, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&p, alloc, .{ .string = "open" });
        try wire.writeU32Le(&p, alloc, 0); // 0 order_by
        try p.append(alloc, 0); // has_limit = false
        try wire.writeU32Le(&p, alloc, 0); // 0 or_groups
        try p.append(alloc, 0); // has_fulltext = false
        const frame = try wire.encodeFrame(alloc, .subscribe_req, 0, 10, p.items);
        defer alloc.free(frame);
        const resp = try client.callWireFrame(alloc, null, frame);
        defer alloc.free(resp);
        const rh = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, rh.msg_type);

        // Verify snapshot contains ONLY the 1 matching doc ("p1"), NOT "p2"!
        var rpos: usize = wire.header_size;
        sub_b_id = try wire.readU64Le(resp, &rpos);
        const cur = try wire.decodeCursor(resp, &rpos, alloc);
        defer cur.deinit(alloc);
        const snap_len = try wire.readU32Le(resp, &rpos);
        try testing.expectEqual(@as(u32, 1), snap_len);
    }

    // 3. Write a NON-MATCHING doc ("closed") -> Class B subscription MUST suppress it (0 deltas!)
    try sendSet(client, alloc, 3, "m3", "/orgs/acme/posts/p3", "closed");
    io.sleep(std.Io.Duration.fromMilliseconds(25), .awake) catch {};
    try testing.expectEqual(@as(usize, 0), collector.count());

    // 4. Update matching doc p1 from "open" -> "closed" -> MUST emit ChangeOp.view_exit!
    try sendSet(client, alloc, 4, "m4", "/orgs/acme/posts/p1", "closed");
    try testing.expect(collector.waitForCount(1, 2000));

    {
        collector.mutex.lockUncancelable(io);
        defer collector.mutex.unlock(io);
        const delta_frame = collector.frames.items[0];
        const dh = try wire.FrameHeader.decode(delta_frame);
        try testing.expectEqual(wire.MsgType.subscribe_delta, dh.msg_type);
        var dpos: usize = wire.header_size;
        const d_sid = try wire.readU64Le(delta_frame, &dpos);
        try testing.expectEqual(sub_b_id, d_sid);
        _ = try wire.readU64Le(delta_frame, &dpos); // epoch
        _ = try wire.readU64Le(delta_frame, &dpos); // sec_ver
        const ev_len = try wire.readU32Le(delta_frame, &dpos);
        try testing.expectEqual(@as(u32, 1), ev_len);
        // Decode ChangeEvent header: partition_id, rev(8), ord(4), tx_id(8), mutation_id, record_path, op(1)
        _ = try wire.readBytesSlice(delta_frame, &dpos);
        _ = try wire.readU64Le(delta_frame, &dpos);
        _ = try wire.readU32Le(delta_frame, &dpos);
        _ = try wire.readU64Le(delta_frame, &dpos);
        _ = try wire.readBytesSlice(delta_frame, &dpos);
        const rpath = try wire.readBytesSlice(delta_frame, &dpos);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", rpath);
        const op = std.enums.fromInt(model.ChangeOp, delta_frame[dpos]) orelse return error.InvalidEncoding;
        try testing.expectEqual(model.ChangeOp.view_exit, op);
    }

    // 5. Subscribe with trailing `count_only = 1` (Class C) and verify write emits `ChangeOp.view_invalidate`!
    var sub_c_id: u64 = 0;
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(alloc);
        try wire.writeBytes(&p, alloc, "/orgs/acme/posts");
        try p.append(alloc, @backingInt(SubscriptionKind.direct_collection));
        try p.append(alloc, 0); // has_cursor = false
        try p.append(alloc, 1); // has_spec = 1
        try wire.writeU32Le(&p, alloc, 0); // 0 filters
        try wire.writeU32Le(&p, alloc, 0); // 0 order_by
        try p.append(alloc, 0); // has_limit = false
        try wire.writeU32Le(&p, alloc, 0); // 0 or_groups
        try p.append(alloc, 0); // has_fulltext = false
        try p.append(alloc, 1); // trailing count_only = 1
        const frame = try wire.encodeFrame(alloc, .subscribe_req, 0, 11, p.items);
        defer alloc.free(frame);
        const resp = try client.callWireFrame(alloc, null, frame);
        defer alloc.free(resp);
        const rh = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, rh.msg_type);
        var rpos: usize = wire.header_size;
        sub_c_id = try wire.readU64Le(resp, &rpos);
    }

    try sendSet(client, alloc, 5, "m5", "/orgs/acme/posts/p4", "closed");
    try testing.expect(collector.waitForCount(2, 2000));
    {
        collector.mutex.lockUncancelable(io);
        defer collector.mutex.unlock(io);
        const inv_frame = collector.frames.items[1];
        const dh = try wire.FrameHeader.decode(inv_frame);
        try testing.expectEqual(wire.MsgType.subscribe_delta, dh.msg_type);
        var dpos: usize = wire.header_size;
        const d_sid = try wire.readU64Le(inv_frame, &dpos);
        try testing.expectEqual(sub_c_id, d_sid);
        _ = try wire.readU64Le(inv_frame, &dpos);
        _ = try wire.readU64Le(inv_frame, &dpos);
        const ev_len = try wire.readU32Le(inv_frame, &dpos);
        try testing.expectEqual(@as(u32, 1), ev_len);
        _ = try wire.readBytesSlice(inv_frame, &dpos);
        _ = try wire.readU64Le(inv_frame, &dpos);
        _ = try wire.readU32Le(inv_frame, &dpos);
        _ = try wire.readU64Le(inv_frame, &dpos);
        _ = try wire.readBytesSlice(inv_frame, &dpos);
        _ = try wire.readBytesSlice(inv_frame, &dpos);
        const op = std.enums.fromInt(model.ChangeOp, inv_frame[dpos]) orelse return error.InvalidEncoding;
        try testing.expectEqual(model.ChangeOp.view_invalidate, op);
    }
}

test "CoreRpcServer background flush delivers throttled Class C view_invalidate during idle and admin_security_req propagates revocation" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const data_dir = dir_buf[0..dir_len];

    var cfg = try http_ws.ServerConfig.parseSlice(alloc, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        data_dir,
        "--dev",
    }, null);
    defer cfg.deinit();
    const rt = try ServerRuntime.create(alloc, io, cfg);
    defer rt.destroy();

    var rpc_srv = try CoreRpcServer.bind(rt);
    defer rpc_srv.deinit();
    const srv_thread = try std.Thread.spawn(.{}, CoreRpcServer.serve, .{&rpc_srv});
    defer {
        rpc_srv.requestStop();
        srv_thread.join();
    }

    const IdleCollector = struct {
        alloc: Allocator,
        io: std.Io,
        mutex: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        frames: std.ArrayList([]u8) = .empty,

        fn onDelta(ptr: *anyopaque, _: []const u8, _: u64, frame_bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const dup = self.alloc.dupe(u8, frame_bytes) catch return;
            self.mutex.lockUncancelable(self.io);
            self.frames.append(self.alloc, dup) catch {
                self.alloc.free(dup);
                self.mutex.unlock(self.io);
                return;
            };
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
        }

        fn waitForCount(self: *@This(), target: usize, timeout_ms: i64) bool {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            const start = std.Io.Clock.awake.now(self.io).nanoseconds;
            const deadline = start + @as(i96, timeout_ms) * std.time.ns_per_ms;
            while (self.frames.items.len < target) {
                const now = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now >= deadline) return false;
                self.cond.waitTimeout(self.io, &self.mutex, .{
                    .duration = .{
                        .raw = std.Io.Duration.fromNanoseconds(deadline - now),
                        .clock = .awake,
                    },
                }) catch {};
            }
            return true;
        }

        fn deinit(self: *@This()) void {
            for (self.frames.items) |f| self.alloc.free(f);
            self.frames.deinit(self.alloc);
        }
    };

    var collector = IdleCollector{ .alloc = alloc, .io = io };
    defer collector.deinit();

    var ep_buf: [64]u8 = undefined;
    const ep = try std.fmt.bufPrint(&ep_buf, "127.0.0.1:{d}", .{rpc_srv.bound_port});
    const client = try CoreRpcClient.connect(alloc, io, ep, .{
        .ptr = &collector,
        .onDelta = IdleCollector.onDelta,
    });
    defer client.release();

    const sendSet = struct {
        fn call(c: *CoreRpcClient, a: Allocator, req_id: u32, mid: []const u8, path: []const u8, val: []const u8) !void {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(a);
            try wire.writeBytes(&p, a, "client-burst");
            try wire.writeBytes(&p, a, mid);
            try wire.writeU64Le(&p, a, 0);
            try p.append(a, 0);
            try p.append(a, @backingInt(model.MutationOp.set));
            try wire.writeBytes(&p, a, path);
            const fields = [_]model.Field{
                .{ .key = "v", .value = .{ .string = val } },
            };
            try wire.encodeValue(&p, a, .{ .object = &fields });
            try wire.writeU64Le(&p, a, 0);
            try wire.writeU64Le(&p, a, 0);
            const frame = try wire.encodeFrame(a, .mutate_req, 0, req_id, p.items);
            defer a.free(frame);
            const resp = try c.callWireFrame(a, null, frame);
            defer a.free(resp);
            const rh = try wire.FrameHeader.decode(resp);
            try testing.expectEqual(wire.MsgType.mutate_resp, rh.msg_type);
        }
    }.call;

    // 1. Subscribe with Class C count_only = 1 (default 50ms throttle window)
    var sub_c_id: u64 = 0;
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(alloc);
        try wire.writeBytes(&p, alloc, "/orgs/acme/posts");
        try p.append(alloc, @backingInt(SubscriptionKind.direct_collection));
        try p.append(alloc, 0); // has_cursor = false
        try p.append(alloc, 1); // has_spec = 1
        try wire.writeU32Le(&p, alloc, 0); // 0 filters
        try wire.writeU32Le(&p, alloc, 0); // 0 order_by
        try p.append(alloc, 0); // has_limit = false
        try wire.writeU32Le(&p, alloc, 0); // 0 or_groups
        try p.append(alloc, 0); // has_fulltext = false
        try p.append(alloc, 1); // count_only = 1
        const frame = try wire.encodeFrame(alloc, .subscribe_req, 0, 100, p.items);
        defer alloc.free(frame);
        const resp = try client.callWireFrame(alloc, null, frame);
        defer alloc.free(resp);
        const rh = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, rh.msg_type);
        var rpos: usize = wire.header_size;
        sub_c_id = try wire.readU64Le(resp, &rpos);
    }

    // 2. First write emits immediately (outside throttle window)
    try sendSet(client, alloc, 101, "b1", "/orgs/acme/posts/p1", "1");
    try testing.expect(collector.waitForCount(1, 2000));

    // 3. Immediate burst inside the 50ms throttle window gets coalesced/throttled
    try sendSet(client, alloc, 102, "b2", "/orgs/acme/posts/p2", "2");
    try sendSet(client, alloc, 103, "b3", "/orgs/acme/posts/p3", "3");
    try sendSet(client, alloc, 104, "b4", "/orgs/acme/posts/p4", "4");

    // 4. Stop writing completely (database is now idle): background 25ms flush thread MUST
    //    automatically emit the final coalesced Class C `view_invalidate` without any further writes!
    try testing.expect(collector.waitForCount(2, 1000));
    {
        collector.mutex.lockUncancelable(io);
        defer collector.mutex.unlock(io);
        const inv_frame = collector.frames.items[1];
        const dh = try wire.FrameHeader.decode(inv_frame);
        try testing.expectEqual(wire.MsgType.subscribe_delta, dh.msg_type);
        var dpos: usize = wire.header_size;
        const d_sid = try wire.readU64Le(inv_frame, &dpos);
        try testing.expectEqual(sub_c_id, d_sid);
        _ = try wire.readU64Le(inv_frame, &dpos);
        _ = try wire.readU64Le(inv_frame, &dpos);
        const ev_len = try wire.readU32Le(inv_frame, &dpos);
        try testing.expectEqual(@as(u32, 1), ev_len);
        _ = try wire.readBytesSlice(inv_frame, &dpos);
        _ = try wire.readU64Le(inv_frame, &dpos);
        _ = try wire.readU32Le(inv_frame, &dpos);
        _ = try wire.readU64Le(inv_frame, &dpos);
        _ = try wire.readBytesSlice(inv_frame, &dpos);
        _ = try wire.readBytesSlice(inv_frame, &dpos);
        const op = std.enums.fromInt(model.ChangeOp, inv_frame[dpos]) orelse return error.InvalidEncoding;
        try testing.expectEqual(model.ChangeOp.view_invalidate, op);
    }

    // 5. Verify admin_security_req propagates security_version bump via CoreRpcServer.realtime_engine.onRevocation
    const grant_res = try client.callAdminSecurity(
        alloc,
        null,
        @backingInt(http_ws.AdminSecurityAction.grant_membership),
        "{\"org_id\":\"acme\",\"uid\":\"bob\",\"role\":\"member\"}",
    );
    defer alloc.free(grant_res.body);
    try testing.expectEqual(@as(u16, 200), grant_res.status_code);

    const rev_res = try client.callAdminSecurity(
        alloc,
        null,
        @backingInt(http_ws.AdminSecurityAction.revoke_membership),
        "{\"org_id\":\"acme\",\"uid\":\"bob\"}",
    );
    defer alloc.free(rev_res.body);
    try testing.expectEqual(@as(u16, 200), rev_res.status_code);
    rt.lockEngineExclusiveDrained();
    const cur_sec = rt.partition_engine.currentSecurityVersion();
    const rt_seen_sec = rpc_srv.realtime_engine.last_seen_security_version;
    rt.unlockEngineExclusive();
    try testing.expect(cur_sec >= 2);
    try testing.expectEqual(cur_sec, rt_seen_sec);
}

test "CoreRpcServer broadcastCoreDeltas and flushLoop drain Phase 2 and never push uncommitted deltas when poisoned" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const data_dir = dir_buf[0..dir_len];

    var cfg = try http_ws.ServerConfig.parseSlice(alloc, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        data_dir,
        "--dev",
    }, null);
    defer cfg.deinit();
    const rt = try ServerRuntime.create(alloc, io, cfg);
    defer rt.destroy();

    var rpc_srv = try CoreRpcServer.bind(rt);
    defer rpc_srv.deinit();
    const srv_thread = try std.Thread.spawn(.{}, CoreRpcServer.serve, .{&rpc_srv});
    defer {
        rpc_srv.requestStop();
        srv_thread.join();
    }

    const PoisonCollector = struct {
        alloc: Allocator,
        io: std.Io,
        mutex: std.Io.Mutex = .init,
        frames: std.ArrayList([]u8) = .empty,

        fn onDelta(ptr: *anyopaque, _: []const u8, _: u64, frame_bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const dup = self.alloc.dupe(u8, frame_bytes) catch return;
            self.mutex.lockUncancelable(self.io);
            self.frames.append(self.alloc, dup) catch {
                self.alloc.free(dup);
                self.mutex.unlock(self.io);
                return;
            };
            self.mutex.unlock(self.io);
        }

        fn count(self: *@This()) usize {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            return self.frames.items.len;
        }

        fn deinit(self: *@This()) void {
            for (self.frames.items) |f| self.alloc.free(f);
            self.frames.deinit(self.alloc);
        }
    };

    var collector = PoisonCollector{ .alloc = alloc, .io = io };
    defer collector.deinit();

    var ep_buf: [64]u8 = undefined;
    const ep = try std.fmt.bufPrint(&ep_buf, "127.0.0.1:{d}", .{rpc_srv.bound_port});
    const client = try CoreRpcClient.connect(alloc, io, ep, .{
        .ptr = &collector,
        .onDelta = PoisonCollector.onDelta,
    });
    defer client.release();

    // 1. Subscribe Gateway peer to `/orgs/acme/posts` (Class A direct_collection)
    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(alloc);
        try wire.writeBytes(&p, alloc, "/orgs/acme/posts");
        try p.append(alloc, @backingInt(SubscriptionKind.direct_collection));
        try p.append(alloc, 0); // has_cursor = false
        try p.append(alloc, 0); // has_spec = false
        const frame = try wire.encodeFrame(alloc, .subscribe_req, 0, 200, p.items);
        defer alloc.free(frame);
        const resp = try client.callWireFrame(alloc, null, frame);
        defer alloc.free(resp);
        const rh = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, rh.msg_type);
    }

    // 2. Stage a Phase 1 mutation and detach its WAL ticket (holding Phase 2 in-flight!).
    //    `rpc_srv.realtime_engine` receives the listener event and marks the peer subscription dirty.
    const doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "status", .value = .{ .string = "uncommitted" } },
    });
    defer doc.deinit(alloc);

    var ticket: zdb_core.storage.wal.WalFlushTicket = undefined;
    rt.lockEngineExclusiveDrained();
    {
        const prev_defer = rt.partition_engine.defer_wal_sync;
        defer rt.partition_engine.defer_wal_sync = prev_defer;
        rt.partition_engine.defer_wal_sync = true;

        const applied_guard = rt.lsm.beginAppliedVisibility();
        defer applied_guard.deinit();

        rt.lsm.beginWalPipelineBatch();
        defer rt.lsm.abortWalPipelineBatch();

        const out = try rt.partition_engine.mutate(.{
            .client_id = "l2-client",
            .mutation_id = "l2-m1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_uncommitted"),
            .payload = doc,
        }, null);
        defer out.deinit(rt.allocator);
        try testing.expect(out == .ok);

        ticket = try rt.lsm.detachPendingWal(1);
    }
    rt.unlockEngineExclusive();

    // 3. Call broadcastCoreDeltas() from a background thread while Phase 2 is in flight.
    //    It MUST block in lockEngineExclusiveDrained() and NEVER push the uncommitted delta!
    const BroadcastRunner = struct {
        srv: *CoreRpcServer,
        done: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            ctx.srv.broadcastCoreDeltas();
            ctx.done.store(true, .release);
        }
    };
    var broadcast_done = std.atomic.Value(bool).init(false);
    const bt = try std.Thread.spawn(.{}, BroadcastRunner.run, .{BroadcastRunner{
        .srv = &rpc_srv,
        .done = &broadcast_done,
    }});

    // Wait longer than flushLoop's 25ms interval: neither broadcastCoreDeltas nor flushLoop may emit!
    io.sleep(std.Io.Duration.fromMilliseconds(45), .awake) catch {};
    try testing.expect(!broadcast_done.load(.acquire));
    try testing.expectEqual(@as(usize, 0), collector.count());

    // 4. Fail Phase 2 WAL flush -> engine becomes poisoned and inflight drops to 0.
    rt.lsm.wal.io_queue_mutex.lock();
    rt.lsm.wal.flush_poisoned = true;
    rt.lsm.wal.flush_poison_err = error.InputOutput;
    rt.lsm.wal.io_queue_mutex.unlock();

    try testing.expectError(error.InputOutput, rt.lsm.syncDetachedWal(&ticket));
    try testing.expect(rt.lsm.isPoisoned());

    // broadcastCoreDeltas() unblocks, sees lsm.isPoisoned(), and returns WITHOUT draining or pushing!
    bt.join();
    try testing.expect(broadcast_done.load(.acquire));

    // Additional direct broadcast + flushLoop idle cycles while poisoned MUST still push 0 frames!
    rpc_srv.broadcastCoreDeltas();
    io.sleep(std.Io.Duration.fromMilliseconds(45), .awake) catch {};
    try testing.expectEqual(@as(usize, 0), collector.count());

    // Confirm dirty subscription was NOT drained while poisoned
    rt.lockEngineExclusiveDrained();
    const dirty_remaining = rpc_srv.realtime_engine.dirtySubsCount();
    rt.unlockEngineExclusive();
    try testing.expect(dirty_remaining > 0);
}

test "CoreRpcServer isolates stalled peer socket on bounded write timeout without blocking healthy peer" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(io, &dir_buf);
    const data_dir = dir_buf[0..dir_len];

    const cluster_secret = "zdb-stalled-peer-isolation-test-secret-32b";
    var cfg = try http_ws.ServerConfig.parseSlice(alloc, &.{
        "--mode=core",
        "--listen=127.0.0.1:0",
        "--core-rpc-listen=127.0.0.1:0",
        "--data-dir",
        data_dir,
        "--allow-anonymous-dev",
        "--cluster-secret",
        cluster_secret,
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(alloc, io, cfg);
    defer rt.destroy();

    var rpc_srv = try CoreRpcServer.bind(rt);
    const srv_th = try std.Thread.spawn(.{}, CoreRpcServer.serve, .{&rpc_srv});
    defer {
        rpc_srv.requestStop();
        srv_th.join();
        rpc_srv.deinit();
    }

    const DeltaCollector = struct {
        alloc: Allocator,
        io: std.Io,
        mutex: std.Io.Mutex = .init,
        count_val: usize = 0,

        fn onDelta(ptr: *anyopaque, _: []const u8, _: u64, _: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lockUncancelable(self.io);
            self.count_val += 1;
            self.mutex.unlock(self.io);
        }

        fn count(self: *@This()) usize {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            return self.count_val;
        }
    };

    var ep_buf: [64]u8 = undefined;
    const ep = try std.fmt.bufPrint(&ep_buf, "127.0.0.1:{d}", .{rpc_srv.bound_port});

    // 1. Connect stalled peer via raw TCP + SecureChannel handshake, subscribe, read ACK, then STOP reading!
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(rpc_srv.bound_port) };
    const stalled_stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stalled_stream.close(io);
    const small_rcv: c_int = 4096;
    std.posix.setsockopt(stalled_stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&small_rcv)) catch {};

    var stalled_ch = try SecureChannel.handshakeInitiatorForRole(stalled_stream, io, cluster_secret, .gateway_rpc, 0);
    defer stalled_ch.deinit();
    var stalled_wmu: std.Io.Mutex = .init;
    var never_stop = std.atomic.Value(bool).init(false);

    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(alloc);
        try wire.writeBytes(&p, alloc, "/orgs/acme/posts");
        try p.append(alloc, @backingInt(SubscriptionKind.direct_collection));
        try p.append(alloc, 0); // has_cursor = false
        try p.append(alloc, 0); // has_spec = false
        const sub_frame = try wire.encodeFrame(alloc, .subscribe_req, 0, 1, p.items);
        defer alloc.free(sub_frame);

        try sendRpcPacket(alloc, stalled_stream, io, &stalled_wmu, &stalled_ch, .wire_req, 1, &.{}, sub_frame, 2_000, &never_stop, null);
        const ack_pkt = try recvRpcPacket(alloc, stalled_stream, io, &never_stop, &stalled_ch);
        defer ack_pkt.deinit(alloc);
        const rh = try wire.FrameHeader.decode(ack_pkt.payload);
        try testing.expectEqual(wire.MsgType.subscribe_ack, rh.msg_type);
    }
    // From this point on, `stalled_stream` NEVER reads another byte!

    // Shrink server-side SO_SNDBUF on the stalled peer to ensure kernel send buffer fills rapidly & deterministically.
    {
        rpc_srv.peers_mutex.lockUncancelable(io);
        for (rpc_srv.peers.items) |p| {
            const small_snd: c_int = 4096;
            std.posix.setsockopt(p.stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, std.mem.asBytes(&small_snd)) catch {};
        }
        rpc_srv.peers_mutex.unlock(io);
    }

    // 2. Connect healthy Gateway peer and subscribe to the same collection.
    var collector = DeltaCollector{ .alloc = alloc, .io = io };
    const healthy_client = try CoreRpcClient.connectSecure(alloc, io, ep, cluster_secret, .{
        .ptr = &collector,
        .onDelta = DeltaCollector.onDelta,
    }, null);
    defer healthy_client.release();

    {
        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(alloc);
        try wire.writeBytes(&p, alloc, "/orgs/acme/posts");
        try p.append(alloc, @backingInt(SubscriptionKind.direct_collection));
        try p.append(alloc, 0);
        try p.append(alloc, 0);
        const sub_frame = try wire.encodeFrame(alloc, .subscribe_req, 0, 2, p.items);
        defer alloc.free(sub_frame);
        const resp = try healthy_client.callWireFrame(alloc, null, sub_frame);
        defer alloc.free(resp);
        const rh = try wire.FrameHeader.decode(resp);
        try testing.expectEqual(wire.MsgType.subscribe_ack, rh.msg_type);
    }

    // 3. Emit large mutations (64 KiB each) and broadcast until the stalled peer's send buffer fills,
    //    times out in <= 500ms, and gets isolated/evicted without stalling the healthy peer!
    const blob = try alloc.alloc(u8, 64 * 1024);
    defer alloc.free(blob);
    @memset(blob, 'Z');

    const t0_ns = std.Io.Clock.awake.now(io).nanoseconds;
    var evicted = false;
    var expected_deltas: usize = 0;
    for (0..64) |i| {
        var path_buf: [64]u8 = undefined;
        const doc_path = try std.fmt.bufPrint(&path_buf, "/orgs/acme/posts/big_{d}", .{i});
        var mid_buf: [32]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mid_buf, "stall-m-{d}", .{i});

        const doc = try model.buildCanonicalObject(alloc, &.{
            .{ .key = "blob", .value = .{ .string = blob } },
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(alloc);

        rt.lockEngineExclusiveDrained();
        const mres = try rt.partition_engine.mutate(.{
            .client_id = "stall-test",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(doc_path),
            .payload = doc,
        }, null);
        rt.unlockEngineExclusive();
        defer mres.deinit(rt.allocator);
        try testing.expect(mres == .ok);

        expected_deltas += 1;
        rpc_srv.broadcastCoreDeltas();

        // Check if the stalled peer has been marked closed / evicted
        rpc_srv.peers_mutex.lockUncancelable(io);
        var open_peers: usize = 0;
        for (rpc_srv.peers.items) |p| {
            if (!p.closed.load(.acquire)) open_peers += 1;
        }
        rpc_srv.peers_mutex.unlock(io);
        if (open_peers == 1) {
            evicted = true;
            break;
        }
    }
    const elapsed_ms = @divFloor(std.Io.Clock.awake.now(io).nanoseconds - t0_ns, std.time.ns_per_ms);
    try testing.expect(evicted);
    // Bounded write timeout is 500ms; total eviction must complete well under 4 seconds.
    try testing.expect(elapsed_ms < 4_000);

    // 4. Subsequent mutation is delivered to the healthy peer immediately (without any stall).
    {
        const t1_ns = std.Io.Clock.awake.now(io).nanoseconds;
        const small_doc = try model.buildCanonicalObject(alloc, &.{
            .{ .key = "status", .value = .{ .string = "healthy-after-evict" } },
        });
        defer small_doc.deinit(alloc);

        rt.lockEngineExclusiveDrained();
        const mres = try rt.partition_engine.mutate(.{
            .client_id = "stall-test",
            .mutation_id = "after-evict",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/after_evict"),
            .payload = small_doc,
        }, null);
        rt.unlockEngineExclusive();
        defer mres.deinit(rt.allocator);
        try testing.expect(mres == .ok);

        expected_deltas += 1;
        rpc_srv.broadcastCoreDeltas();
        const post_evict_ms = @divFloor(std.Io.Clock.awake.now(io).nanoseconds - t1_ns, std.time.ns_per_ms);
        try testing.expect(post_evict_ms < 500);

        // Wait briefly for healthy_client's reader thread to invoke onDelta
        var waited_ms: usize = 0;
        while (collector.count() < expected_deltas and waited_ms < 1000) : (waited_ms += 10) {
            io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
        }
        try testing.expect(collector.count() >= expected_deltas);
    }
}
