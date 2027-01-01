const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const logger = @import("logger.zig");
const http_ws = @import("http_ws.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;
const realtime = zdb_core.realtime;

const wire = codec.wire_codec;
const wire_payloads = codec.wire_payloads;
const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const BoundaryRegistry = model.BoundaryRegistry;

const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const Executor = query.Executor;
const QueryAst = query.QueryAst;
const CostBudget = query.CostBudget;
const AuthContext = security.AuthContext;
const SubscriptionKind = realtime.SubscriptionKind;

const ServerRuntime = http_ws.ServerRuntime;
const WsConnection = http_ws.WsConnection;
const MutateWaiter = http_ws.MutateWaiter;
const isAdminAuth = http_ws.isAdminAuth;
const encodeErrorFrame = http_ws.encodeErrorFrame;
const sameAuthIdentity = http_ws.sameAuthIdentity;

const checkDecodeCount = wire_payloads.checkDecodeCount;
const decodeQueryPayload = wire_payloads.decodeQueryPayload;
const decodeOptionalSubscribeQuerySpec = wire_payloads.decodeOptionalSubscribeQuerySpec;
const encodeQueryRespPayload = wire_payloads.encodeQueryRespPayload;
const encodeWireRecordEnvelope = wire_payloads.encodeWireRecordEnvelope;
const encodeWireChangeEvent = wire_payloads.encodeWireChangeEvent;
const decodeMutationEnvelope = wire_payloads.decodeMutationEnvelope;
const freeDecodedMutationEnvelope = wire_payloads.freeDecodedMutationEnvelope;
const decodeTxReq = wire_payloads.decodeTxReq;
const formatSuggestedIndexJson = wire_payloads.formatSuggestedIndexJson;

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

pub fn finishWireFrameInPlace(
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
            if (payload.len > 1024) {
                break :blk encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "ping payload exceeds 1024 bytes", "");
            }
            break :blk wire.encodeFrame(allocator, .pong, 0, hdr.request_id, payload);
        },
        .auth_req => handleAuthReq(self, allocator, hdr.request_id, payload, ws_conn),
        .query_req => handleQueryReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .explain_req => handleExplainReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .mutate_req => handleMutateReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .tx_req => handleTxReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .subscribe_req => handleSubscribeReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .unsubscribe_req => handleUnsubscribeReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .sync_pull_req => handleSyncPullReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        .admin_index_req => handleAdminIndexReq(self, allocator, hdr.request_id, payload, ws_conn, http_auth),
        else => encodeErrorFrame(allocator, hdr.request_id, .invalid_argument, "unsupported message type", ""),
    };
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
            // Revoke prior-identity subscriptions (bumping auth_generation + barriering writer)
            // BEFORE clearing `auth_exp` so expired prior-identity batches can never slip through.
            self.revokeWsConnSubscriptions(conn);
            if (conn.auth) |old| old.deinit(self.allocator);
            conn.auth = null;
            conn.setAuthExp(null);
            self.rebindWsConnTenantIfChanged(conn, null) catch |err| {
                return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
            };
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
    const auth_ctx = self.validateJwt(token, sec_ver) catch {
        return encodeErrorFrame(allocator, request_id, .permission_denied, "JWT validation failed", "");
    };
    defer auth_ctx.deinit(self.allocator);

    const subject_dup = try allocator.dupe(u8, auth_ctx.uid);
    defer allocator.free(subject_dup);

    if (ws_conn) |conn| {
        const exp_sec: ?i64 = auth_ctx.effectiveExpSec();
        const cloned = try auth_ctx.clone(self.allocator);
        var cloned_owned = true;
        errdefer if (cloned_owned) cloned.deinit(self.allocator);

        const same_identity = if (conn.auth) |old| sameAuthIdentity(old, cloned) else false;
        if (!same_identity) {
            // Cross-subject or tenant change: remove all prior-identity subscriptions,
            // bump auth_generation, clear outbound queue, and barrier the writer BEFORE
            // rebinding quota and installing new auth/exp.
            self.revokeWsConnSubscriptions(conn);
            if (conn.auth) |old| old.deinit(self.allocator);
            conn.auth = null;
            conn.setAuthExp(null);
        }

        // Bind connection to its principal-isolated realtime backpressure quota bucket
        // BEFORE installing `conn.auth` so an error never leaves auth and quota diverged.
        self.rebindWsConnTenantIfChanged(conn, cloned) catch |err| {
            cloned.deinit(self.allocator);
            cloned_owned = false;
            const code: ErrorCode = if (err == error.QuotaExceeded) .batch_limit_exceeded else .internal_error;
            return encodeErrorFrame(allocator, request_id, code, @errorName(err), "");
        };

        if (conn.auth) |old| old.deinit(self.allocator);
        conn.auth = cloned;
        cloned_owned = false;
        conn.setAuthExp(exp_sec);

        if (same_identity) {
            // Explicit same-subject refresh: rebind active subscriptions with refreshed claims & exp.
            self.rebindWsConnSubscriptions(conn, cloned);
        }
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.append(allocator, 1);
    try wire.writeBytes(&out, allocator, subject_dup);
    try wire.writeU64Le(&out, allocator, sec_ver);
    return wire.encodeFrame(allocator, .auth_resp, 0, request_id, out.items);
}

fn encodeNotLeaderFrame(
    allocator: Allocator,
    request_id: u32,
    leader_hint: ?zdb_core.io.NodeId,
) ![]u8 {
    var hbuf: [32]u8 = undefined;
    const hstr = if (leader_hint) |lid| std.fmt.bufPrint(&hbuf, "leader_id={d}", .{lid}) catch "" else "";
    return encodeErrorFrame(allocator, request_id, .not_leader, "not raft leader", hstr);
}

fn awaitLinearizableReadGroupFrame(
    re: anytype,
    allocator: Allocator,
    request_id: u32,
    gid: u32,
) !?[]u8 {
    const pre = re.groupStatus(gid);
    if (pre.role != .leader) {
        return try encodeNotLeaderFrame(allocator, request_id, pre.leader_id);
    }
    const barrier = re.awaitLinearizableRead(gid, 3000) catch |err| {
        return try encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), "");
    };
    return switch (barrier) {
        .ready => null,
        .not_leader => |hint| try encodeNotLeaderFrame(allocator, request_id, hint),
        .timeout => try encodeErrorFrame(allocator, request_id, .internal_error, "linearizable read barrier timeout", ""),
    };
}

fn ensureLinearizableReadForQuery(
    self: *ServerRuntime,
    allocator: Allocator,
    request_id: u32,
    ast: QueryAst,
    exact_get: bool,
    budget: CostBudget,
) !?[]u8 {
    const re = self.raft_engine orelse return null;
    const gcount = re.groupCount();
    if (gcount <= 1) {
        return awaitLinearizableReadGroupFrame(re, allocator, request_id, 0);
    }

    if (!exact_get) {
        if (ast.collection_group) |cg| {
            self.lockEngineShared();
            const single_pid_opt = if (cg.scope_prefix) |scope|
                query.planner.resolveSinglePartitionForCollectionGroupScope(allocator, &self.boundaries, scope, cg.collection_id) catch |err| {
                    self.unlockEngineShared();
                    return err;
                }
            else
                null;
            self.unlockEngineShared();
            if (single_pid_opt) |spid| {
                defer allocator.free(spid);
                return awaitLinearizableReadGroupFrame(re, allocator, request_id, re.groupForPartition(spid));
            }

            // Multi-partition collection_group fan-out when `gcount > 1`:
            // 1. 0ms upfront in-memory leadership pre-check across ALL `0..gcount` groups
            //    (returning retryable `not_leader` immediately on a follower without scanning local LSM).
            // 2. Bounded discovery fast-fail for `too_many_partitions` under shared engine lock.
            // 3. Linearize ALL `0..gcount` groups (deduplicating Group 0 since `awaitLinearizableRead(gi > 0)`
            //    already linearizes Group 0 internally when this node leads Group 0), guaranteeing a lagging
            //    replica can never miss a newly committed partition on another group.
            var g0_term_before: u64 = 0;
            var gi: u32 = 0;
            while (gi < gcount) : (gi += 1) {
                const st = re.groupStatus(gi);
                if (st.role != .leader) {
                    return try encodeNotLeaderFrame(allocator, request_id, st.leader_id);
                }
                if (gi == 0) {
                    g0_term_before = st.term;
                }
            }

            self.lockEngineShared();
            const pids = self.partition_engine.discoverPartitionsBoundedAlloc(allocator, budget.max_partitions +| 1) catch |err| {
                self.unlockEngineShared();
                return err;
            };
            self.unlockEngineShared();
            defer {
                for (pids) |p| allocator.free(p);
                allocator.free(pids);
            }

            if (pids.len > budget.max_partitions) {
                return try encodeErrorFrame(allocator, request_id, .too_many_partitions, "collection_group exceeds max_partitions", "");
            }

            gi = 1;
            while (gi < gcount) : (gi += 1) {
                if (try awaitLinearizableReadGroupFrame(re, allocator, request_id, gi)) |err_frame| {
                    return err_frame;
                }
            }
            const st0_after = re.groupStatus(0);
            if (st0_after.role != .leader or st0_after.term != g0_term_before) {
                if (try awaitLinearizableReadGroupFrame(re, allocator, request_id, 0)) |err_frame| {
                    return err_frame;
                }
            }
            return null;
        }
    }

    self.lockEngineShared();
    const pid_res = if (exact_get) blk_p: {
        if (self.boundaries.resolve(allocator, ast.collection_path)) |r| {
            defer r.deinit(allocator);
            break :blk_p allocator.dupe(u8, r.partition_id) catch null;
        } else |_| break :blk_p null;
    } else (self.boundaries.resolveCollectionPartition(allocator, ast.collection_path) catch null);
    self.unlockEngineShared();

    const gid: u32 = if (pid_res) |pid| blk_g: {
        defer allocator.free(pid);
        break :blk_g re.groupForPartition(pid);
    } else 0;
    return awaitLinearizableReadGroupFrame(re, allocator, request_id, gid);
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

    const query_budget = CostBudget{
        .max_partitions = if (dec.ast.collection_group != null) query.budgets.default_collection_group_max_partitions else query.budgets.default_max_partitions,
        .unindexed_scan_threshold = self.config.unindexed_scan_threshold,
    };

    // Validate AST BEFORE Raft ReadIndex barriers to eliminate request amplification on invalid queries.
    if (try query.Planner.validateAst(allocator, dec.ast, query_budget)) |fail| {
        defer fail.deinit(allocator);
        const detail = if (fail.suggested_index) |si| try formatSuggestedIndexJson(allocator, si) else try allocator.dupe(u8, "");
        defer allocator.free(detail);
        return encodeErrorFrame(allocator, request_id, fail.code, fail.message, detail);
    }

    var holding_shared_lock = false;
    defer if (holding_shared_lock) self.unlockEngineShared();

    // Linearizable ReadIndex barrier when Raft consensus is active (shortcut for static RLS denial
    // ONLY when Group 0 is leader and linearized, so a partitioned follower returns not_leader).
    if (self.raft_engine) |re| {
        if (!dec.exact_get) {
            if (dec.ast.collection_group) |cg| {
                if (auth) |ctx| {
                    self.lockEngineShared();
                    const static_infeasible = !self.rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, self.membership_store.lookup());
                    self.unlockEngineShared();
                    if (static_infeasible) {
                        const st0 = re.groupStatus(0);
                        if (st0.role != .leader) {
                            return try encodeNotLeaderFrame(allocator, request_id, st0.leader_id);
                        }
                        if (try awaitLinearizableReadGroupFrame(re, allocator, request_id, 0)) |err_frame| {
                            return err_frame;
                        }
                        self.lockEngineShared();
                        if (!self.rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, self.membership_store.lookup())) {
                            holding_shared_lock = true;
                        } else {
                            self.unlockEngineShared();
                        }
                    }
                }
            }
        }
        if (!holding_shared_lock) {
            if (try ensureLinearizableReadForQuery(self, allocator, request_id, dec.ast, dec.exact_get, query_budget)) |err_frame| {
                return err_frame;
            }
        }
    }

    if (!holding_shared_lock) {
        self.lockEngineShared();
        holding_shared_lock = true;
    }

    const epoch = self.partition_engine.databaseEpoch();

    if (dec.exact_get) {
        const start_ns = self.clock.clock().nowNs();
        const read_snap_seq = self.lsm.latestSeq();

        // Fast path: zero-copy borrowed decode + RLS canGet + direct wire encoding inside
        // the pinned callback (zero temporary heap allocations for records fitting in 8 KiB).
        if (dec.ast.include_refs.len == 0) {
            var stack_buf: [8192]u8 = undefined;
            var overflow_arena = std.heap.ArenaAllocator.init(allocator);
            defer overflow_arena.deinit();
            var bfa = std.heap.BufferFirstAllocator.init(&stack_buf, overflow_arena.allocator());
            const scratch = bfa.allocator();

            const resolved = self.partition_engine.boundaries.resolve(scratch, dec.ast.collection_path) catch |err| switch (err) {
                error.OutOfMemory => return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
                else => return encodeErrorFrame(allocator, request_id, .invalid_path, "no matching boundary", ""),
            };

            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.ensureTotalCapacity(allocator, 512);
            try out.resize(allocator, wire.header_size);

            const ExactGetCtx = struct {
                pe: *const PartitionEngine,
                allocator: Allocator,
                auth: ?AuthContext,
                req_path: Path,
                resolved: model.path.ResolvedBoundary,
                epoch: u64,
                out: *std.ArrayList(u8),
                found: bool = false,

                fn onRecord(ctx: *@This(), rec_opt: ?*const RecordEnvelope) anyerror!void {
                    const rec = rec_opt orelse return;
                    if (ctx.auth) |auth_ctx| {
                        if (!ctx.pe.rls.canGet(ctx.resolved.boundary_path, auth_ctx, rec.payload, ctx.pe.membership)) {
                            // CWE-203: unauthorized point-get indistinguishable from missing/deleted record.
                            return;
                        }
                    }
                    const val: Value = if (ctx.resolved.subpath.len == 0)
                        rec.payload
                    else
                        rec.projectSubpath(ctx.resolved.subpath);
                    if (val == .absent) return;

                    const wire_rec = RecordEnvelope{
                        .partition_id = ctx.resolved.partition_id,
                        .path = ctx.req_path,
                        .revision = rec.revision,
                        .generation = rec.generation,
                        .deleted = false,
                        .payload = val,
                    };
                    const items = [_]RecordEnvelope{wire_rec};
                    // Encode with snap_rev = 0 placeholder; patched after callback exits (outside LSM rwlock).
                    try encodeQueryRespPayload(ctx.out, ctx.allocator, 0, ctx.epoch, 1, &items, null, &.{});
                    ctx.found = true;
                }
            };

            var eg_ctx = ExactGetCtx{
                .pe = &self.partition_engine,
                .allocator = allocator,
                .auth = auth,
                .req_path = dec.ast.collection_path,
                .resolved = resolved,
                .epoch = epoch,
                .out = &out,
            };

            self.partition_engine.getRecordBorrowedWithCallback(
                scratch,
                resolved.partition_id,
                resolved.boundary_path,
                read_snap_seq,
                &eg_ctx,
                ExactGetCtx.onRecord,
            ) catch |err| {
                out.deinit(allocator);
                out = .empty;
                return switch (err) {
                    error.PermissionDenied => encodeErrorFrame(allocator, request_id, .permission_denied, "permission denied", ""),
                    error.NoMatchingBoundary => encodeErrorFrame(allocator, request_id, .invalid_path, "no matching boundary", ""),
                    else => encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
                };
            };

            // Outside LSM rwlock: do not disclose private partition revision when an authenticated
            // exact-get returns no authorized record.
            const snap_rev = if ((eg_ctx.found or auth == null) and resolved.partition_id.len > 0)
                (self.partition_engine.currentRevision(resolved.partition_id, read_snap_seq) catch 0)
            else
                0;

            const items_len: usize = if (eg_ctx.found) 1 else 0;
            if (eg_ctx.found) {
                std.mem.writeInt(u64, out.items[wire.header_size..][0..8], snap_rev, .little);
            } else {
                try encodeQueryRespPayload(&out, allocator, snap_rev, epoch, 0, &.{}, null, &.{});
            }

            const end_ns = self.clock.clock().nowNs();
            const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            self.metrics.recordQueryWithLatency(self.io, lat_us, 1, items_len);
            return finishWireFrameInPlace(&out, allocator, .query_resp, 0, request_id);
        }

        const got = self.partition_engine.getWithMetadata(allocator, dec.ast.collection_path, auth, read_snap_seq) catch |err| switch (err) {
            error.PermissionDenied => return encodeErrorFrame(allocator, request_id, .permission_denied, "permission denied", ""),
            error.NoMatchingBoundary => return encodeErrorFrame(allocator, request_id, .invalid_path, "no matching boundary", ""),
            else => return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
        };
        defer got.deinit(allocator);

        // Do not disclose private partition revision when an authenticated exact-get returns no authorized record.
        const snap_rev = if ((got.found or auth == null) and got.partition_id.len > 0)
            (self.partition_engine.currentRevision(got.partition_id, read_snap_seq) catch 0)
        else
            0;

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
            query.RefResolver.resolveIncludedRefs(allocator, &self.partition_engine, items_buf[0..1], dec.ast.include_refs, auth, read_snap_seq) catch |err| switch (err) {
                error.QueryTooExpensive => return encodeErrorFrame(allocator, request_id, .query_too_expensive, "included references budget exceeded", ""),
                else => return err,
            }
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
            const exposed_snap_rev: u64 = if (auth != null and !isAdminAuth(auth.?) and res.count == 0 and res.items.len == 0)
                0
            else
                res.snapshot_revision;
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.resize(allocator, wire.header_size);
            try wire_payloads.encodeQueryRespPayloadWithExt(
                &out,
                allocator,
                exposed_snap_rev,
                epoch,
                res.count,
                res.items,
                res.next_page_cursor,
                res.included_refs,
                .{
                    .distances = res.distances,
                    .scores = res.scores,
                    .bm25_scores = res.bm25_scores,
                    .has_bm25_scores = res.has_bm25_scores,
                    .aggregate_result = res.aggregate_result,
                    .geo_distances = res.geo_distances,
                },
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

    const query_budget = CostBudget{
        .max_partitions = if (dec.ast.collection_group != null) query.budgets.default_collection_group_max_partitions else query.budgets.default_max_partitions,
        .unindexed_scan_threshold = self.config.unindexed_scan_threshold,
    };

    // Validate AST BEFORE Raft ReadIndex barriers to eliminate request amplification on invalid queries.
    if (try query.Planner.validateAst(allocator, dec.ast, query_budget)) |fail| {
        defer fail.deinit(allocator);
        const detail = if (fail.suggested_index) |si| try formatSuggestedIndexJson(allocator, si) else try allocator.dupe(u8, "");
        defer allocator.free(detail);
        return encodeErrorFrame(allocator, request_id, fail.code, fail.message, detail);
    }

    var holding_shared_lock = false;
    defer if (holding_shared_lock) self.unlockEngineShared();

    if (self.raft_engine) |re| {
        if (dec.ast.collection_group) |cg| {
            if (auth) |ctx| {
                self.lockEngineShared();
                const static_infeasible = !self.rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, self.membership_store.lookup());
                self.unlockEngineShared();
                if (static_infeasible) {
                    const st0 = re.groupStatus(0);
                    if (st0.role != .leader) {
                        return try encodeNotLeaderFrame(allocator, request_id, st0.leader_id);
                    }
                    if (try awaitLinearizableReadGroupFrame(re, allocator, request_id, 0)) |err_frame| {
                        return err_frame;
                    }
                    self.lockEngineShared();
                    if (!self.rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, self.membership_store.lookup())) {
                        holding_shared_lock = true;
                    } else {
                        self.unlockEngineShared();
                    }
                }
            }
        }
        if (!holding_shared_lock) {
            if (try ensureLinearizableReadForQuery(self, allocator, request_id, dec.ast, false, query_budget)) |err_frame| {
                return err_frame;
            }
        }
    }

    if (!holding_shared_lock) {
        self.lockEngineShared();
        holding_shared_lock = true;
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
pub fn executeMutateSingleNode(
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
        const has_builtin_vec = self.partition_engine.auto_vector_enabled and
            self.partition_engine.vector_index == null and
            self.partition_engine.hasActiveVectorDef();

        const applied_guard = self.lsm.beginAppliedVisibility();
        defer applied_guard.deinit();

        if (prev_sync) {
            self.partition_engine.defer_wal_sync = true;
            if (has_builtin_ft or has_builtin_vec) {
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
                if (prev_sync and (has_builtin_ft or has_builtin_vec) and ft_pids_len < ft_pids_buf.len) {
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

    // Deferred built-in fulltext catch-up strictly after Phase 2 durability succeeds,
    // so concurrent durable fulltext queries never observe uncommitted Phase 1 state or miss a still-durable doc!
    if (!sync_failed and committed_count > 0 and ft_pids_len > 0) {
        self.lockEngineExclusive();
        defer self.unlockEngineExclusive();
        if (self.partition_engine.auto_fulltext_enabled and
            self.partition_engine.fulltext_index == null and
            self.partition_engine.hasActiveFulltextDef())
        {
            for (ft_pids_buf[0..ft_pids_len]) |pid| {
                self.partition_engine.catchUpBuiltInFulltext(pid) catch |err| {
                    logger.warn(self.io, "fulltext", "deferred built-in fulltext catch-up failed", &.{
                        logger.Field.str("partition_id", pid),
                        logger.Field.str("error", @errorName(err)),
                    });
                    self.metrics.recordFulltextCatchupError(self.io);
                };
            }
        }
        if (self.partition_engine.auto_vector_enabled and
            self.partition_engine.vector_index == null and
            self.partition_engine.hasActiveVectorDef())
        {
            for (ft_pids_buf[0..ft_pids_len]) |pid| {
                self.partition_engine.catchUpBuiltInVector(pid) catch |err| {
                    logger.warn(self.io, "vector", "deferred built-in vector catch-up failed", &.{
                        logger.Field.str("partition_id", pid),
                        logger.Field.str("error", @errorName(err)),
                    });
                };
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
    } else executeMutateSingleNode(self, env, auth, start_ns) catch |err| {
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
    } else executeMutateSingleNode(self, dec.env, auth, start_ns) catch |err| {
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
    self.rebindWsConnTenantConnLocked(conn, auth) catch |err| {
        self.unlockEngineExclusive();
        const code: ErrorCode = if (err == error.QuotaExceeded) .batch_limit_exceeded else .internal_error;
        return encodeErrorFrame(allocator, request_id, code, @errorName(err), "");
    };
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
            error.MaxSubscriptionsExceeded, error.QuotaExceeded => .batch_limit_exceeded,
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

fn callerHasAuthorizedPartitionScopeForSync(
    self: *ServerRuntime,
    allocator: Allocator,
    part_id: []const u8,
    gc_floor: u64,
    cur_sec_ver: u64,
    ctx: AuthContext,
    now_sec: i64,
) !bool {
    const exp_opt: ?i64 = ctx.effectiveExpSec();
    if (exp_opt) |exp| {
        if (now_sec >= exp) return false;
    }

    // 1. Scan a bounded window of retained journal events starting from gc_floor
    if (ChangeJournal.scanFromBoundedCursor(
        allocator,
        &self.lsm,
        part_id,
        gc_floor,
        null,
        null,
        .{
            .max_events = 2048,
            .max_bytes = 4 * 1024 * 1024,
            .max_scanned_keys = 8192,
        },
    )) |probe_scan| {
        defer probe_scan.deinit(allocator);
        for (probe_scan.events) |ev| {
            if (try security.sanitizeOutboundChangeEvent(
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
            )) |sanitized| {
                sanitized.deinit(allocator);
                return true;
            }
        }
    } else |err| switch (err) {
        error.CursorExpired => {},
        else => return err,
    }

    // 2. Scan a bounded window of live records in part_id (up to 512 keys)
    const range = try codec.storage_codec.encodeRecordPrefixRange(allocator, part_id, Path.root);
    defer range.deinit(allocator);
    var it = try self.lsm.iterator(range.start, range.end, null);
    defer it.deinit();

    var scanned: usize = 0;
    const max_probe_records: usize = 512;
    while (scanned < max_probe_records) {
        const kv = (try it.next()) orelse break;
        scanned += 1;
        const parsed = partition.partition_engine.decodeRecordKey(allocator, kv.key) catch continue;
        defer {
            allocator.free(parsed.partition_id);
            parsed.path.deinit(allocator);
        }
        const rec = codec.storage_codec.decodeRecordValue(allocator, parsed.partition_id, parsed.path, kv.value) catch continue;
        defer rec.deinit(allocator);
        if (rec.deleted) continue;
        if (self.rls.canList(rec.path, ctx, rec.payload, self.membership_store.lookup())) {
            return true;
        }
    }
    return false;
}

fn estimateChangeEventBytes(ev: ChangeEvent) usize {
    var total: usize = 128 + ev.partition_id.len + ev.mutation_id.len + ev.record_path.bytes.len;
    for (ev.changed_fields) |cf| total +|= cf.len + 4;
    total +|= estimateValuePayloadBytesDepth(ev.before_indexed_fields, 0);
    total +|= estimateValuePayloadBytesDepth(ev.after_or_delta, 0);
    return total;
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
    if (part_id.len == 0 or part_id.len > 256) {
        return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid partition_id length", "");
    }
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
        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
        const is_restricted_auth = if (auth) |a| !isAdminAuth(a) else false;

        const max_batches: usize = 4;
        const max_total_raw_events: usize = 8192;
        const max_total_raw_bytes: usize = 8 * 1024 * 1024;

        var batch_idx: usize = 0;
        var total_raw_events: usize = 0;
        var total_raw_bytes: usize = 0;
        var cur_after_rev: u64 = after_rev;
        var cur_after_ord: ?u32 = after_ordinal;

        while (true) : (batch_idx += 1) {
            const rem_events = max_total_raw_events -| total_raw_events;
            const rem_bytes = max_total_raw_bytes -| total_raw_bytes;
            const budget = partition.change_journal.ScanBudget{
                .max_events = @min(@as(usize, 2048), @max(@as(usize, 1), rem_events)),
                .max_bytes = @min(@as(usize, 4 * 1024 * 1024), @max(@as(usize, 1), rem_bytes)),
                .max_scanned_keys = 8192,
            };

            const scan_res = ChangeJournal.scanFromBoundedCursor(
                allocator,
                &self.lsm,
                part_id,
                cur_after_rev,
                cur_after_ord,
                null,
                budget,
            ) catch |err| switch (err) {
                error.CursorExpired => {
                    if (batch_idx == 0 and is_restricted_auth) {
                        const has_scope = callerHasAuthorizedPartitionScopeForSync(
                            self,
                            allocator,
                            part_id,
                            gc_floor,
                            cur_sec_ver,
                            auth.?,
                            now_sec,
                        ) catch |probe_err| {
                            return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(probe_err), "");
                        };
                        if (!has_scope) {
                            has_more = false;
                            resp_rev = if (after_rev == std.math.maxInt(u64)) 0 else after_rev;
                            gc_floor = 0;
                            last_ordinal = after_ordinal orelse std.math.maxInt(u32);
                            break;
                        }
                    }
                    return encodeErrorFrame(allocator, request_id, .cursor_expired, "change journal retention expired", "");
                },
                else => return encodeErrorFrame(allocator, request_id, .internal_error, @errorName(err), ""),
            };
            defer scan_res.deinit(allocator);

            // When truncated by scan budget, track the highest scanned (revision, ordinal) so the caller can
            // paginate forward without skipping events or holding `engine_mutex` across unbounded history.
            has_more = scan_res.truncated;
            resp_rev = if (scan_res.truncated) scan_res.last_revision else cur_rev;
            last_ordinal = if (scan_res.truncated) scan_res.last_ordinal else std.math.maxInt(u32);

            total_raw_events +|= scan_res.events.len;
            for (scan_res.events) |ev| {
                total_raw_bytes +|= estimateChangeEventBytes(ev);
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

            // If an authenticated scan was truncated but every event in the batch was filtered out,
            // advance internally within tight batch/event/byte ceilings before returning so private
            // partition pagination cursors and gc_floor are never exposed without authorized data.
            if (auth != null and filtered.items.len == 0 and scan_res.truncated) {
                const prev_ord = cur_after_ord orelse std.math.maxInt(u32);
                const made_progress = scan_res.events.len > 0 and
                    (scan_res.last_revision != cur_after_rev or scan_res.last_ordinal != prev_ord);
                if (!made_progress or
                    batch_idx + 1 >= max_batches or
                    total_raw_events >= max_total_raw_events or
                    total_raw_bytes >= max_total_raw_bytes)
                {
                    break;
                }
                cur_after_rev = scan_res.last_revision;
                cur_after_ord = if (scan_res.last_ordinal < std.math.maxInt(u32)) scan_res.last_ordinal else null;
                continue;
            }
            break;
        }

        // Unconditionally redact history metadata whenever an authenticated sync_pull yields zero authorized events.
        if (auth != null and filtered.items.len == 0) {
            has_more = false;
            resp_rev = if (after_rev == std.math.maxInt(u64)) 0 else after_rev;
            gc_floor = 0;
            last_ordinal = after_ordinal orelse std.math.maxInt(u32);
        }
    }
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

    var vector_dims: u32 = 0;
    var vector_metric: model.VectorMetric = .cosine;
    var vector_m: u16 = model.default_vector_m;
    var vector_ef_c: u16 = model.default_vector_ef_construction;
    var geo_curve: model.GeoCurve = .hilbert64;
    var geo_min_level: u8 = model.default_geo_min_level;
    var geo_max_level: u8 = model.default_geo_max_level;
    var collection_group: bool = false;
    if (kind == .vector and pos < payload.len) {
        vector_dims = wire.readU32Le(payload, &pos) catch {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq vector_dims", "");
        };
        if (pos >= payload.len) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq vector_metric", "");
        }
        vector_metric = std.enums.fromInt(model.VectorMetric, payload[pos]) orelse {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid VectorMetric", "");
        };
        pos += 1;
        if (pos + 4 <= payload.len) {
            vector_m = wire.readU16Le(payload, &pos) catch {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq vector_m", "");
            };
            vector_ef_c = wire.readU16Le(payload, &pos) catch {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq vector_ef_construction", "");
            };
        }
    }
    if (pos < payload.len) {
        const v3_flags = payload[pos];
        pos += 1;
        if ((v3_flags & 0xF9) != 0) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid AdminIndexReq v3_flags", "");
        }
        collection_group = (v3_flags & 0x04) != 0;
        if ((v3_flags & 0x02) != 0) {
            if (pos + 3 > payload.len) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "malformed AdminIndexReq geo metadata", "");
            }
            geo_curve = std.enums.fromInt(model.GeoCurve, payload[pos]) orelse {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "invalid GeoCurve", "");
            };
            geo_min_level = payload[pos + 1];
            geo_max_level = payload[pos + 2];
            pos += 3;
        }
        if (pos != payload.len) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "trailing bytes in AdminIndexReq", "");
        }
    }

    // Pre-validate AdminIndexReq before proposing to Raft (matching IndexManager.addIndex)
    if (action == 0) {
        if (pat.len == 0 or (id != 0 and name.len == 0)) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
        }
        for (fields) |f| {
            if (f.name.len == 0) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
        }
        if (collection_group) {
            if (kind == .vector or kind == .fulltext) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
            if (model.BoundaryRegistry.extractCollectionGroupId(pat) == null) {
                return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
            }
        } else if (std.mem.startsWith(u8, pat, "**/")) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
        }
        if (kind != .fulltext and !(kind == .scalar and collection_group) and fields.len == 0) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
        }
        if (kind == .array_contains and fields.len != 1) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
        }
        if (kind == .vector and (fields.len != 1 or vector_dims == 0 or vector_dims > model.max_vector_dimensions)) {
            return encodeErrorFrame(allocator, request_id, .invalid_argument, "InvalidIndexDef", "");
        }
        if (kind == .geo and (fields.len == 0 or fields.len > 9 or fields[fields.len - 1].direction != .asc or geo_min_level < 1 or geo_max_level > 30 or geo_min_level > geo_max_level)) {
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
            .vector_dims = vector_dims,
            .vector_metric = vector_metric,
            .vector_m = vector_m,
            .vector_ef_construction = vector_ef_c,
            .geo_curve = geo_curve,
            .geo_min_level = geo_min_level,
            .geo_max_level = geo_max_level,
            .collection_group = collection_group,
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

    // Replicate all index admin mutations (add, set_state, drop) via Raft Group 0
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
                    .vector_dims = vector_dims,
                    .vector_metric = vector_metric,
                    .vector_m = vector_m,
                    .vector_ef_construction = vector_ef_c,
                    .geo_curve = geo_curve,
                    .geo_min_level = geo_min_level,
                    .geo_max_level = geo_max_level,
                    .collection_group = collection_group,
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
            .vector_dims = vector_dims,
            .vector_metric = vector_metric,
            .vector_m = vector_m,
            .vector_ef_construction = vector_ef_c,
            .geo_curve = geo_curve,
            .geo_min_level = geo_min_level,
            .geo_max_level = geo_max_level,
            .collection_group = collection_group,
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
                        .vector_dims = vector_dims,
                        .vector_metric = vector_metric,
                        .vector_m = vector_m,
                        .vector_ef_construction = vector_ef_c,
                        .geo_curve = geo_curve,
                        .geo_min_level = geo_min_level,
                        .geo_max_level = geo_max_level,
                        .collection_group = collection_group,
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
                        .vector_dims = vector_dims,
                        .vector_metric = vector_metric,
                        .vector_m = vector_m,
                        .vector_ef_construction = vector_ef_c,
                        .geo_curve = geo_curve,
                        .geo_min_level = geo_min_level,
                        .geo_max_level = geo_max_level,
                        .collection_group = collection_group,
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
    // Trailing v3 metadata extension block (backwards-compatible: legacy decoders stop after base entries)
    try out.append(allocator, 0x01); // ext_version
    for (defs) |d| {
        var meta_flags: u8 = 0;
        if (d.kind == .vector) meta_flags |= 0x01;
        if (d.kind == .geo) meta_flags |= 0x02;
        if (d.collection_group) meta_flags |= 0x04;
        try out.append(allocator, meta_flags);
        if ((meta_flags & 0x01) != 0) {
            try wire.writeU32Le(&out, allocator, d.vector_dims);
            try out.append(allocator, @backingInt(d.vector_metric));
            try wire.writeU16Le(&out, allocator, d.vector_m);
            try wire.writeU16Le(&out, allocator, d.vector_ef_construction);
        }
        if ((meta_flags & 0x02) != 0) {
            try out.append(allocator, @backingInt(d.geo_curve));
            try out.append(allocator, d.geo_min_level);
            try out.append(allocator, d.geo_max_level);
        }
    }
    return wire.encodeFrame(allocator, .admin_index_resp, 0, request_id, out.items);
}
