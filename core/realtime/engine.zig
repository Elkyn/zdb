const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const types = @import("types.zig");
const sub_idx_mod = @import("subscription_index.zig");
const vm_mod = @import("view_maintainer.zig");
const coalescer_mod = @import("coalescer.zig");
const bp_mod = @import("backpressure.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const Clock = io_mod.Clock;
const Cursor = codec.wire_codec.Cursor;
const SubscribeResyncReason = codec.wire_codec.SubscribeResyncReason;
const storage_codec = codec.storage_codec;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const AuthContext = security.AuthContext;
const RevocationEvent = security.RevocationEvent;
const QueryAst = query.QueryAst;
const QueryFilter = query.QueryFilter;
const QueryOrderBy = query.QueryOrderBy;
const CostBudget = query.CostBudget;
const Executor = query.Executor;

pub const SubscriptionKind = types.SubscriptionKind;
pub const ResyncSignal = types.ResyncSignal;
pub const max_replay_events = types.max_replay_events;
pub const max_replay_bytes = types.max_replay_bytes;
pub const max_replay_scanned_keys = types.max_replay_scanned_keys;
pub const max_snapshot_scanned_keys = types.max_snapshot_scanned_keys;
pub const max_snapshot_records = types.max_snapshot_records;
pub const max_snapshot_bytes = types.max_snapshot_bytes;
pub const default_max_view_retained_bytes = types.default_max_view_retained_bytes;
pub const default_max_tenant_view_bytes = types.default_max_tenant_view_bytes;
pub const default_max_total_view_bytes = types.default_max_total_view_bytes;
pub const SubscriptionClass = sub_idx_mod.SubscriptionClass;
pub const SubscriptionIndex = sub_idx_mod.SubscriptionIndex;
pub const ViewMaintainer = vm_mod.ViewMaintainer;
pub const ViewDelta = vm_mod.ViewDelta;
pub const ViewDeltaKind = vm_mod.ViewDeltaKind;
pub const InvalidateSignal = vm_mod.InvalidateSignal;
pub const Coalescer = coalescer_mod.Coalescer;
pub const BackpressureConfig = bp_mod.BackpressureConfig;
pub const BackpressureManager = bp_mod.BackpressureManager;
pub const OutboundItem = bp_mod.OutboundItem;
pub const OutboundPayload = bp_mod.OutboundPayload;
pub const SharedPayload = bp_mod.SharedPayload;
pub const QueuedEntry = bp_mod.QueuedEntry;
pub const DrainResult = bp_mod.DrainResult;

pub const RealtimeConfig = struct {
    coalesce_window_ns: u64 = 0,
    class_c_throttle_ns: u64 = 50 * std.time.ns_per_ms,
    backpressure: BackpressureConfig = .{},
    default_budget: CostBudget = .{},
    max_view_retained_bytes: usize = types.default_max_view_retained_bytes,
    max_tenant_view_bytes: usize = types.default_max_tenant_view_bytes,
    max_total_view_bytes: usize = types.default_max_total_view_bytes,
};

pub const UnifiedSubscribeAck = struct {
    subscription_id: u64,
    class: SubscriptionClass,
    cursor: Cursor,
    snapshot: []RecordEnvelope,
    count: usize = 0,
    deltas: []ChangeEvent,
    view_deltas: []ViewDelta,

    pub fn deinit(self: UnifiedSubscribeAck, allocator: Allocator) void {
        self.cursor.deinit(allocator);
        for (self.snapshot) |r| r.deinit(allocator);
        allocator.free(self.snapshot);
        for (self.deltas) |ev| ev.deinit(allocator);
        allocator.free(self.deltas);
        for (self.view_deltas) |vd| vd.deinit(allocator);
        allocator.free(self.view_deltas);
    }
};

pub const UnifiedSubscribeOutcome = union(enum) {
    ok: UnifiedSubscribeAck,
    resync: ResyncSignal,

    pub fn deinit(self: UnifiedSubscribeOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |ack| ack.deinit(allocator),
            .resync => {},
        }
    }
};

/// Per-subscription outbound batch returned by `RealtimeEngine.drainSubscriptionEvents`.
/// Contains RLS-sanitized `ChangeEvent`s (Class A), `ViewDelta`s (Class B, with internal
/// unprojected `full_payload` stripped), `InvalidateSignal`s (Class C), and any
/// backpressure `ResyncSignal`, tagged with the owning `conn_id`.
pub const DrainedSubBatch = struct {
    sub_id: u64,
    conn_id: u64,
    class: SubscriptionClass,
    events: []ChangeEvent,
    view_deltas: []ViewDelta,
    invalidates: []InvalidateSignal,
    resync: ?ResyncSignal = null,
    target_path: ?Path = null,

    pub fn isEmpty(self: DrainedSubBatch) bool {
        return self.events.len == 0 and
            self.view_deltas.len == 0 and
            self.invalidates.len == 0 and
            self.resync == null;
    }

    pub fn deinit(self: DrainedSubBatch, allocator: Allocator) void {
        for (self.events) |ev| ev.deinit(allocator);
        allocator.free(self.events);
        for (self.view_deltas) |vd| vd.deinit(allocator);
        allocator.free(self.view_deltas);
        for (self.invalidates) |sig| sig.deinit(allocator);
        allocator.free(self.invalidates);
        if (self.target_path) |tp| tp.deinit(allocator);
    }

    /// Converts all pending Class A `events`, Class B `view_deltas`, and Class C `invalidates`
    /// in this batch into wire-ready `ChangeEvent`s for `SUBSCRIBE_DELTA` frame serialization.
    /// Caller owns the returned slice and each `ChangeEvent`.
    pub fn toWireChangeEvents(
        self: DrainedSubBatch,
        allocator: Allocator,
        fallback_partition_id: []const u8,
    ) Allocator.Error![]ChangeEvent {
        const total = self.events.len + self.view_deltas.len + self.invalidates.len;
        if (total == 0) return allocator.alloc(ChangeEvent, 0);

        const out = try allocator.alloc(ChangeEvent, total);
        var init_c: usize = 0;
        errdefer {
            for (out[0..init_c]) |ev| ev.deinit(allocator);
            allocator.free(out);
        }
        for (self.events) |ev| {
            out[init_c] = try ev.clone(allocator);
            init_c += 1;
        }
        for (self.view_deltas) |vd| {
            out[init_c] = try viewDeltaToChangeEvent(allocator, vd, fallback_partition_id);
            init_c += 1;
        }
        for (self.invalidates) |sig| {
            const inv_path = self.target_path orelse sig.trigger_path orelse Path.root;
            out[init_c] = try invalidateToChangeEvent(allocator, sig, inv_path, fallback_partition_id);
            init_c += 1;
        }
        return out;
    }
};

/// Converts a `ViewDelta` (Class B top-K enter/update/exit/refill) into a wire `ChangeEvent`.
/// Uses only `vd.record.?.payload` (projected/sanitized) and never exposes `vd.full_payload`
/// or `before_indexed_fields`. `.exit` deltas always emit `.view_exit` with `.absent` payload
/// so clients remove the record from THAT filtered view without tombstoning it globally.
pub fn viewDeltaToChangeEvent(
    allocator: Allocator,
    vd: ViewDelta,
    fallback_partition_id: []const u8,
) Allocator.Error!ChangeEvent {
    const pid_src: []const u8 = if (vd.record) |r| r.partition_id else fallback_partition_id;
    const pid = try allocator.dupe(u8, pid_src);
    errdefer allocator.free(pid);
    const mid = try allocator.dupe(u8, "");
    errdefer allocator.free(mid);
    const rpath = try vd.record_path.clone(allocator);
    errdefer rpath.deinit(allocator);
    const cf = try allocator.alloc([]const u8, 0);
    errdefer allocator.free(cf);

    const op: model.ChangeOp = switch (vd.kind) {
        .enter, .refill => .insert,
        .update => .update,
        .exit => .view_exit,
    };
    const after_val: Value = if (vd.kind == .exit)
        .absent
    else if (vd.record) |r|
        try r.payload.clone(allocator)
    else
        .absent;

    return .{
        .partition_id = pid,
        .revision = vd.revision,
        .ordinal = vd.ordinal,
        .tx_id = 0,
        .mutation_id = mid,
        .record_path = rpath,
        .op = op,
        .changed_fields = cf,
        .before_indexed_fields = .absent,
        .after_or_delta = after_val,
    };
}

/// Converts a Class C `InvalidateSignal` into a wire `ChangeEvent` with `ChangeOp.view_invalidate`,
/// carrying the subscription's target collection path and `.absent` payload so clients refresh
/// THAT count/aggregate subscription only without resetting `database_epoch`.
pub fn invalidateToChangeEvent(
    allocator: Allocator,
    sig: InvalidateSignal,
    target_path: Path,
    fallback_partition_id: []const u8,
) Allocator.Error!ChangeEvent {
    const pid_src: []const u8 = if (sig.partition_id.len > 0) sig.partition_id else fallback_partition_id;
    const pid = try allocator.dupe(u8, pid_src);
    errdefer allocator.free(pid);
    const mid = try allocator.dupe(u8, "");
    errdefer allocator.free(mid);
    const rpath = try target_path.clone(allocator);
    errdefer rpath.deinit(allocator);
    const cf = try allocator.alloc([]const u8, 0);

    return .{
        .partition_id = pid,
        .revision = sig.revision,
        .ordinal = 0,
        .tx_id = 0,
        .mutation_id = mid,
        .record_path = rpath,
        .op = .view_invalidate,
        .changed_fields = cf,
        .before_indexed_fields = .absent,
        .after_or_delta = .absent,
    };
}

const ActiveSub = struct {
    id: u64,
    conn_id: u64,
    class: SubscriptionClass,
    class_a_kind: SubscriptionKind = .exact_path,
    target_path: Path,
    partition_id: []u8,
    auth: ?AuthContext,
    sub_security_version: u64,
    query_hash: u64,
    shallow: bool = false,
    depth: ?u16 = null,
    count_only: bool = false,
    last_revision: u64 = 0,
    last_ordinal: u32 = std.math.maxInt(u32),
    has_last_event: bool = false,
    delivered_paths: std.StringHashMapUnmanaged(void) = .empty,

    fn deinit(self: *ActiveSub, allocator: Allocator) void {
        self.target_path.deinit(allocator);
        allocator.free(self.partition_id);
        if (self.auth) |a| a.deinit(allocator);
        var dit = self.delivered_paths.keyIterator();
        while (dit.next()) |k| allocator.free(k.*);
        self.delivered_paths.deinit(allocator);
    }

    fn recordDeliveredPath(self: *ActiveSub, allocator: Allocator, path_bytes: []const u8) Allocator.Error!void {
        if (self.delivered_paths.contains(path_bytes)) return;
        const dup = try allocator.dupe(u8, path_bytes);
        errdefer allocator.free(dup);
        try self.delivered_paths.put(allocator, dup, {});
    }

    fn takeDeliveredPath(self: *ActiveSub, allocator: Allocator, path_bytes: []const u8) bool {
        if (self.delivered_paths.fetchRemove(path_bytes)) |kv| {
            allocator.free(kv.key);
            return true;
        }
        return false;
    }

    fn clearDeliveredPaths(self: *ActiveSub, allocator: Allocator) void {
        var dit = self.delivered_paths.keyIterator();
        while (dit.next()) |k| allocator.free(k.*);
        self.delivered_paths.clearRetainingCapacity();
    }

    fn shouldAcceptEvent(self: *const ActiveSub, revision: u64, ordinal: u32) bool {
        if (!self.has_last_event) return true;
        if (revision > self.last_revision) return true;
        if (revision < self.last_revision) return false;
        return ordinal > self.last_ordinal;
    }

    fn markEventSeen(self: *ActiveSub, revision: u64, ordinal: u32) void {
        if (!self.has_last_event or revision > self.last_revision or
            (revision == self.last_revision and ordinal > self.last_ordinal))
        {
            self.last_revision = revision;
            self.last_ordinal = ordinal;
            self.has_last_event = true;
        }
    }
};

/// Unified Real-Time Engine integrating:
/// - `SubscriptionIndex` (inverted candidate routing for Class A, B, C)
/// - `ViewMaintainer` (bounded mutualized Class B top-K views + K+1 refill + Class C throttling)
/// - `Coalescer` (burst coalescing + `(revision, ordinal)` deduplication)
/// - `BackpressureManager` (bounded per-conn/per-tenant queues + `FORCE_RESYNC`)
/// - Live ACL revocation (`security_version` bump -> immediate view invalidation + queued delta filtering)
pub const RealtimeEngine = struct {
    allocator: Allocator,
    partition_engine: *PartitionEngine,
    config: RealtimeConfig,
    next_sub_id: u64 = 1,
    last_seen_security_version: u64,

    subs: std.AutoHashMapUnmanaged(u64, *ActiveSub) = .empty,
    dirty_subs: std.AutoHashMapUnmanaged(u64, void) = .empty,
    sub_index: SubscriptionIndex,
    view_maintainer: ViewMaintainer,
    coalescer: Coalescer,
    backpressure: BackpressureManager,

    listener_attached: bool = false,

    pub fn init(
        allocator: Allocator,
        partition_engine: *PartitionEngine,
        config: RealtimeConfig,
    ) RealtimeEngine {
        var vm = ViewMaintainer.init(allocator, partition_engine);
        vm.max_view_retained_bytes = config.max_view_retained_bytes;
        vm.max_tenant_view_bytes = config.max_tenant_view_bytes;
        vm.max_total_view_bytes = config.max_total_view_bytes;
        return .{
            .allocator = allocator,
            .partition_engine = partition_engine,
            .config = config,
            .last_seen_security_version = partition_engine.currentSecurityVersion(),
            .sub_index = SubscriptionIndex.init(allocator),
            .view_maintainer = vm,
            .coalescer = Coalescer.init(allocator, config.coalesce_window_ns, partition_engine.clock),
            .backpressure = BackpressureManager.init(allocator, config.backpressure),
        };
    }

    pub fn attachListener(self: *RealtimeEngine) Allocator.Error!void {
        if (self.listener_attached) return;
        try self.partition_engine.addListener(.{
            .ptr = self,
            .onEvents = onPartitionEvents,
        });
        self.listener_attached = true;
    }

    pub fn deinit(self: *RealtimeEngine) void {
        if (self.listener_attached) {
            self.partition_engine.removeListener(self);
            self.listener_attached = false;
        }
        var sit = self.subs.valueIterator();
        while (sit.next()) |sp| {
            sp.*.deinit(self.allocator);
            self.allocator.destroy(sp.*);
        }
        self.subs.deinit(self.allocator);
        self.dirty_subs.deinit(self.allocator);
        self.sub_index.deinit();
        self.view_maintainer.deinit();
        self.coalescer.deinit();
        self.backpressure.deinit();
    }

    // --- Connection & Quota Management ---

    pub fn registerConnection(self: *RealtimeEngine, conn_id: u64, tenant_id: []const u8) Allocator.Error!void {
        try self.backpressure.registerConnection(conn_id, tenant_id);
    }

    pub fn rebindConnectionTenant(
        self: *RealtimeEngine,
        conn_id: u64,
        new_tenant_id: []const u8,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        const cq = self.backpressure.connections.get(conn_id) orelse return error.ConnectionNotFound;
        if (std.mem.eql(u8, cq.tenant_id, new_tenant_id)) return;

        if (!try self.view_maintainer.canRebindSubsTenant(cq.sub_ids.items, new_tenant_id)) {
            return error.QuotaExceeded;
        }
        const old_tenant_dup = try self.allocator.dupe(u8, cq.tenant_id);
        defer self.allocator.free(old_tenant_dup);

        try self.backpressure.rebindConnectionTenant(conn_id, new_tenant_id);
        errdefer self.backpressure.rebindConnectionTenant(conn_id, old_tenant_dup) catch {};

        try self.view_maintainer.rebindSubsTenant(cq.sub_ids.items, new_tenant_id);
    }

    pub fn unregisterConnection(self: *RealtimeEngine, conn_id: u64) void {
        if (self.backpressure.connections.get(conn_id)) |cq| {
            // O(subs on conn_id) cleanup instead of scanning all subscriptions globally
            while (cq.sub_ids.items.len > 0) {
                const sid = cq.sub_ids.items[cq.sub_ids.items.len - 1];
                if (!self.unsubscribe(sid)) {
                    _ = cq.sub_ids.pop();
                    _ = self.dirty_subs.remove(sid);
                }
            }
        } else {
            var to_remove: std.ArrayList(u64) = .empty;
            defer to_remove.deinit(self.allocator);

            var sit = self.subs.valueIterator();
            while (sit.next()) |sp| {
                if (sp.*.conn_id == conn_id) {
                    to_remove.append(self.allocator, sp.*.id) catch {};
                }
            }
            for (to_remove.items) |sid| {
                _ = self.unsubscribe(sid);
            }
        }
        self.backpressure.unregisterConnection(conn_id);
    }

    /// Cleans up all Class A, B, and C subscriptions, `SubscriptionIndex` entries,
    /// `ViewMaintainer` views/throttles, `Coalescer` buffers, `BackpressureManager` state,
    /// and `dirty_subs` entries owned by `conn_id`.
    pub fn unsubscribeConnection(self: *RealtimeEngine, conn_id: u64) void {
        self.unregisterConnection(conn_id);
    }

    /// Unified live query subscription helper routing `count_only` queries to Class C and
    /// filtered/sorted/limited queries (`filters`, `order_by`, `limit`, `or_groups`, `fulltext`)
    /// to Class B backed by `ViewMaintainer`.
    pub fn subscribeQuery(
        self: *RealtimeEngine,
        conn_id: u64,
        ast: QueryAst,
        auth: ?AuthContext,
        resume_cursor: ?Cursor,
    ) anyerror!UnifiedSubscribeOutcome {
        if (ast.count_only) {
            return self.subscribeClassC(conn_id, ast, auth, resume_cursor);
        }
        return self.subscribeClassB(conn_id, ast, auth, resume_cursor);
    }

    // --- Subscriptions (Class A, B, C) ---

    pub fn subscribeClassA(
        self: *RealtimeEngine,
        conn_id: u64,
        target_path: Path,
        kind: SubscriptionKind,
        auth: ?AuthContext,
        resume_cursor: ?Cursor,
    ) anyerror!UnifiedSubscribeOutcome {
        const part_id = self.resolveTargetPartition(target_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .resync = .{
                .code = .invalid_path,
                .reason = .partition_moved,
                .message = "cannot resolve partition for subscription path",
            } },
        };
        defer self.allocator.free(part_id);

        const cur_epoch = self.partition_engine.databaseEpoch();
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const qhash = computeClassAHash(target_path, kind);

        if (resume_cursor) |cur| {
            const cur_rev = try self.partition_engine.currentRevision(part_id, null);
            const is_restricted_auth = if (auth) |a| !security.isAdminClaims(a) else false;
            switch (try self.validateResumeCursor(cur, part_id, target_path, kind == .exact_path, cur_epoch, cur_sec_ver, false, auth)) {
                .resync => |resync| return .{ .resync = resync },
                .redacted_empty => {
                    const sub_id = try self.registerActiveSub(
                        conn_id,
                        .class_a,
                        kind,
                        target_path,
                        part_id,
                        auth,
                        cur_sec_ver,
                        qhash,
                        cur_rev,
                        kind == .direct_collection,
                        null,
                        false,
                        &.{},
                    );
                    errdefer _ = self.unsubscribe(sub_id);
                    try self.coalescer.registerSub(sub_id, cur_rev);
                    return .{ .ok = .{
                        .subscription_id = sub_id,
                        .class = .class_a,
                        .cursor = .{
                            .database_epoch = cur_epoch,
                            .partition_id = try self.allocator.dupe(u8, part_id),
                            .revision = cur.revision,
                            .query_hash = qhash,
                            .security_version = cur_sec_ver,
                        },
                        .snapshot = try self.allocator.alloc(RecordEnvelope, 0),
                        .deltas = try self.allocator.alloc(ChangeEvent, 0),
                        .view_deltas = try self.allocator.alloc(ViewDelta, 0),
                    } };
                },
                .ok => {},
            }

            const scan_res = ChangeJournal.scanFromBounded(
                self.allocator,
                self.partition_engine.lsm,
                part_id,
                cur.revision,
                null,
                .{
                    .max_events = types.max_replay_events,
                    .max_bytes = types.max_replay_bytes,
                    .max_scanned_keys = types.max_replay_scanned_keys,
                },
            ) catch |err| switch (err) {
                error.CursorExpired => {
                    if (is_restricted_auth) {
                        const gc_floor = try self.partition_engine.gcFloorRevision(part_id, null);
                        if (!try self.hasAuthorizedVisibilityForResume(part_id, target_path, kind == .exact_path, gc_floor, cur_sec_ver, auth.?)) {
                            const sub_id = try self.registerActiveSub(
                                conn_id,
                                .class_a,
                                kind,
                                target_path,
                                part_id,
                                auth,
                                cur_sec_ver,
                                qhash,
                                cur_rev,
                                kind == .direct_collection,
                                null,
                                false,
                                &.{},
                            );
                            errdefer _ = self.unsubscribe(sub_id);
                            try self.coalescer.registerSub(sub_id, cur_rev);
                            return .{ .ok = .{
                                .subscription_id = sub_id,
                                .class = .class_a,
                                .cursor = .{
                                    .database_epoch = cur_epoch,
                                    .partition_id = try self.allocator.dupe(u8, part_id),
                                    .revision = cur.revision,
                                    .query_hash = qhash,
                                    .security_version = cur_sec_ver,
                                },
                                .snapshot = try self.allocator.alloc(RecordEnvelope, 0),
                                .deltas = try self.allocator.alloc(ChangeEvent, 0),
                                .view_deltas = try self.allocator.alloc(ViewDelta, 0),
                            } };
                        }
                    }
                    return .{ .resync = .{
                        .code = .cursor_expired,
                        .reason = .cursor_expired,
                        .message = "change journal retention expired",
                    } };
                },
                else => return err,
            };
            var consumed_raw: usize = 0;
            defer {
                for (scan_res.events[consumed_raw..]) |ev| ev.deinit(self.allocator);
                self.allocator.free(scan_res.events);
            }
            if (scan_res.truncated) {
                if (is_restricted_auth) {
                    const gc_floor = try self.partition_engine.gcFloorRevision(part_id, null);
                    if (!try self.hasAuthorizedVisibilityForResume(part_id, target_path, kind == .exact_path, gc_floor, cur_sec_ver, auth.?)) {
                        const sub_id = try self.registerActiveSub(
                            conn_id,
                            .class_a,
                            kind,
                            target_path,
                            part_id,
                            auth,
                            cur_sec_ver,
                            qhash,
                            cur_rev,
                            kind == .direct_collection,
                            null,
                            false,
                            &.{},
                        );
                        errdefer _ = self.unsubscribe(sub_id);
                        try self.coalescer.registerSub(sub_id, cur_rev);
                        return .{ .ok = .{
                            .subscription_id = sub_id,
                            .class = .class_a,
                            .cursor = .{
                                .database_epoch = cur_epoch,
                                .partition_id = try self.allocator.dupe(u8, part_id),
                                .revision = cur.revision,
                                .query_hash = qhash,
                                .security_version = cur_sec_ver,
                            },
                            .snapshot = try self.allocator.alloc(RecordEnvelope, 0),
                            .deltas = try self.allocator.alloc(ChangeEvent, 0),
                            .view_deltas = try self.allocator.alloc(ViewDelta, 0),
                        } };
                    }
                }
                return .{ .resync = .{
                    .code = .force_resync,
                    .reason = .backpressure,
                    .message = "change journal replay budget exceeded; full resync required",
                } };
            }
            const raw_events = scan_res.events;

            const sub_id = try self.registerActiveSub(
                conn_id,
                .class_a,
                kind,
                target_path,
                part_id,
                auth,
                cur_sec_ver,
                qhash,
                cur.revision,
                kind == .direct_collection,
                null,
                false,
                &.{},
            );
            errdefer _ = self.unsubscribe(sub_id);

            const sub = self.subs.get(sub_id).?;
            var deltas: std.ArrayList(ChangeEvent) = .empty;
            errdefer {
                for (deltas.items) |ev| ev.deinit(self.allocator);
                deltas.deinit(self.allocator);
            }

            var latest_rev = @max(cur.revision, cur_rev);
            const replay_now_sec: i64 = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
            for (raw_events) |ev| {
                if (!matchesClassATarget(sub.target_path, sub.class_a_kind, ev.record_path) or
                    !sub.shouldAcceptEvent(ev.revision, ev.ordinal))
                {
                    ev.deinit(self.allocator);
                    consumed_raw += 1;
                    continue;
                }
                sub.markEventSeen(ev.revision, ev.ordinal);
                if (sub.auth == null) {
                    // Ownership transfer: move already-owned replay event directly into `deltas`
                    // without deep cloning and immediately destroying the original.
                    try deltas.ensureUnusedCapacity(self.allocator, 1);
                    if (ev.revision > latest_rev) latest_rev = ev.revision;
                    deltas.appendAssumeCapacity(ev);
                    consumed_raw += 1;
                } else {
                    if (try self.sanitizeEventForClassASubAt(self.allocator, sub, ev, cur_sec_ver, replay_now_sec)) |sanitized| {
                        errdefer sanitized.deinit(self.allocator);
                        if (ev.revision > latest_rev) latest_rev = ev.revision;
                        try deltas.append(self.allocator, sanitized);
                    } else if (try self.buildVisibilityRevokedDeleteIfNeededAt(sub, ev, cur_sec_ver, replay_now_sec)) |del_ev| {
                        errdefer del_ev.deinit(self.allocator);
                        if (ev.revision > latest_rev) latest_rev = ev.revision;
                        try deltas.append(self.allocator, del_ev);
                    }
                    ev.deinit(self.allocator);
                    consumed_raw += 1;
                }
            }

            try self.coalescer.registerSub(sub_id, latest_rev);
            if (latest_rev > sub.last_revision or (latest_rev == sub.last_revision and sub.last_ordinal < std.math.maxInt(u32))) {
                sub.last_revision = latest_rev;
                sub.last_ordinal = std.math.maxInt(u32);
                sub.has_last_event = latest_rev > 0;
            }

            // Do not advance caller-visible cursor revision to private partition activity when zero authorized deltas were delivered.
            const ack_rev: u64 = if (auth != null and deltas.items.len == 0) cur.revision else latest_rev;

            return .{ .ok = .{
                .subscription_id = sub_id,
                .class = .class_a,
                .cursor = .{
                    .database_epoch = cur_epoch,
                    .partition_id = try self.allocator.dupe(u8, part_id),
                    .revision = ack_rev,
                    .query_hash = qhash,
                    .security_version = cur_sec_ver,
                },
                .snapshot = try self.allocator.alloc(RecordEnvelope, 0),
                .deltas = try deltas.toOwnedSlice(self.allocator),
                .view_deltas = try self.allocator.alloc(ViewDelta, 0),
            } };
        }

        // Fresh Class A subscribe: MVCC snapshot R -> retention check -> snapshot -> replay R+1..live
        const snap = try self.partition_engine.openSnapshot();
        defer self.partition_engine.releaseSnapshot(snap);

        const snap_rev = try self.partition_engine.currentRevision(part_id, snap.seq);
        const gc_floor = try self.partition_engine.gcFloorRevision(part_id, snap.seq);
        if (snap_rev < gc_floor) {
            return .{ .resync = .{
                .code = .cursor_expired,
                .reason = .cursor_expired,
                .message = "snapshot revision behind journal retention floor",
            } };
        }

        var snapshot_items: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (snapshot_items.items) |r| r.deinit(self.allocator);
            snapshot_items.deinit(self.allocator);
        }

        switch (kind) {
            .exact_path => {
                if (try self.partition_engine.getEnvelopeDirect(part_id, target_path, snap.seq)) |rec| {
                    var owned = true;
                    errdefer if (owned) rec.deinit(self.allocator);
                    if (!rec.deleted and (auth == null or self.partition_engine.rls.canGet(rec.path, auth.?, rec.payload, self.partition_engine.membership))) {
                        try snapshot_items.append(self.allocator, rec);
                        owned = false;
                    } else {
                        rec.deinit(self.allocator);
                        owned = false;
                    }
                }
            },
            .direct_collection => {
                const range = try storage_codec.encodeRecordPrefixRange(self.allocator, part_id, target_path);
                defer range.deinit(self.allocator);
                var it = try self.partition_engine.lsm.iterator(range.start, range.end, snap.seq);
                defer it.deinit();

                var scanned_keys: usize = 0;
                var snap_bytes: usize = 0;
                while (try it.next()) |kv| {
                    if (scanned_keys >= types.max_snapshot_scanned_keys or snapshot_items.items.len >= types.max_snapshot_records) {
                        for (snapshot_items.items) |r| r.deinit(self.allocator);
                        snapshot_items.deinit(self.allocator);
                        return .{ .resync = .{
                            .code = .query_too_expensive,
                            .reason = .backpressure,
                            .message = "subscription snapshot scan budget exceeded; narrow path or paginate",
                        } };
                    }
                    const entry_bytes = kv.key.len + kv.value.len;
                    if (snapshot_items.items.len > 0 and (entry_bytes > types.max_snapshot_bytes or snap_bytes > types.max_snapshot_bytes - entry_bytes)) {
                        for (snapshot_items.items) |r| r.deinit(self.allocator);
                        snapshot_items.deinit(self.allocator);
                        return .{ .resync = .{
                            .code = .query_too_expensive,
                            .reason = .backpressure,
                            .message = "subscription snapshot byte budget exceeded; narrow path or paginate",
                        } };
                    }
                    scanned_keys += 1;

                    const parsed = try partition.partition_engine.decodeRecordKey(self.allocator, kv.key);
                    defer {
                        self.allocator.free(parsed.partition_id);
                        parsed.path.deinit(self.allocator);
                    }
                    if (!parsed.path.isDirectChildOf(target_path)) continue;
                    const rec = try storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value);
                    var owned = true;
                    errdefer if (owned) rec.deinit(self.allocator);
                    if (rec.deleted) {
                        rec.deinit(self.allocator);
                        owned = false;
                        continue;
                    }
                    if (auth) |ctx| {
                        if (!self.partition_engine.rls.canList(rec.path, ctx, rec.payload, self.partition_engine.membership)) {
                            rec.deinit(self.allocator);
                            owned = false;
                            continue;
                        }
                    }
                    snap_bytes +|= entry_bytes;
                    try snapshot_items.append(self.allocator, rec);
                    owned = false;
                }
            },
        }

        const sub_id = try self.registerActiveSub(
            conn_id,
            .class_a,
            kind,
            target_path,
            part_id,
            auth,
            cur_sec_ver,
            qhash,
            snap_rev,
            kind == .direct_collection,
            null,
            false,
            &.{},
        );
        errdefer _ = self.unsubscribe(sub_id);

        const sub = self.subs.get(sub_id).?;
        const replay_scan = ChangeJournal.scanFromBounded(
            self.allocator,
            self.partition_engine.lsm,
            part_id,
            snap_rev,
            null,
            .{
                .max_events = types.max_replay_events,
                .max_bytes = types.max_replay_bytes,
                .max_scanned_keys = types.max_replay_scanned_keys,
            },
        ) catch |err| switch (err) {
            error.CursorExpired => {
                _ = self.unsubscribe(sub_id);
                for (snapshot_items.items) |r| r.deinit(self.allocator);
                snapshot_items.deinit(self.allocator);
                return .{ .resync = .{
                    .code = .cursor_expired,
                    .reason = .cursor_expired,
                    .message = "change journal expired during replay",
                } };
            },
            else => return err,
        };
        var consumed_replay: usize = 0;
        defer {
            for (replay_scan.events[consumed_replay..]) |ev| ev.deinit(self.allocator);
            self.allocator.free(replay_scan.events);
        }
        if (replay_scan.truncated) {
            _ = self.unsubscribe(sub_id);
            for (snapshot_items.items) |r| r.deinit(self.allocator);
            snapshot_items.deinit(self.allocator);
            return .{ .resync = .{
                .code = .force_resync,
                .reason = .backpressure,
                .message = "change journal replay budget exceeded during subscribe",
            } };
        }
        const replay_raw = replay_scan.events;

        var deltas: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (deltas.items) |ev| ev.deinit(self.allocator);
            deltas.deinit(self.allocator);
        }

        var cursor_rev = snap_rev;
        const fresh_replay_now_sec: i64 = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        for (replay_raw) |ev| {
            if (!matchesClassATarget(sub.target_path, sub.class_a_kind, ev.record_path) or
                !sub.shouldAcceptEvent(ev.revision, ev.ordinal))
            {
                ev.deinit(self.allocator);
                consumed_replay += 1;
                continue;
            }
            sub.markEventSeen(ev.revision, ev.ordinal);
            if (sub.auth == null) {
                try deltas.ensureUnusedCapacity(self.allocator, 1);
                if (ev.revision > cursor_rev) cursor_rev = ev.revision;
                deltas.appendAssumeCapacity(ev);
                consumed_replay += 1;
            } else {
                if (try self.sanitizeEventForClassASubAt(self.allocator, sub, ev, cur_sec_ver, fresh_replay_now_sec)) |sanitized| {
                    errdefer sanitized.deinit(self.allocator);
                    if (ev.revision > cursor_rev) cursor_rev = ev.revision;
                    try deltas.append(self.allocator, sanitized);
                } else if (try self.buildVisibilityRevokedDeleteIfNeededAt(sub, ev, cur_sec_ver, fresh_replay_now_sec)) |del_ev| {
                    errdefer del_ev.deinit(self.allocator);
                    if (ev.revision > cursor_rev) cursor_rev = ev.revision;
                    try deltas.append(self.allocator, del_ev);
                }
                ev.deinit(self.allocator);
                consumed_replay += 1;
            }
        }

        try self.coalescer.registerSub(sub_id, cursor_rev);
        if (cursor_rev > sub.last_revision or (cursor_rev == sub.last_revision and sub.last_ordinal < std.math.maxInt(u32))) {
            sub.last_revision = cursor_rev;
            sub.last_ordinal = std.math.maxInt(u32);
            sub.has_last_event = cursor_rev > 0;
        }

        // Do not disclose private partition revision when an authenticated fresh subscribe returns zero authorized data.
        const has_authorized_data = snapshot_items.items.len > 0 or deltas.items.len > 0;
        const ack_rev: u64 = if (auth != null and !has_authorized_data) 0 else cursor_rev;

        return .{ .ok = .{
            .subscription_id = sub_id,
            .class = .class_a,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = try self.allocator.dupe(u8, part_id),
                .revision = ack_rev,
                .query_hash = qhash,
                .security_version = cur_sec_ver,
            },
            .snapshot = try snapshot_items.toOwnedSlice(self.allocator),
            .deltas = try deltas.toOwnedSlice(self.allocator),
            .view_deltas = try self.allocator.alloc(ViewDelta, 0),
        } };
    }

    pub fn subscribeClassB(
        self: *RealtimeEngine,
        conn_id: u64,
        ast: QueryAst,
        auth: ?AuthContext,
        resume_cursor: ?Cursor,
    ) anyerror!UnifiedSubscribeOutcome {
        const part_id = self.resolveTargetPartition(ast.collection_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .resync = .{
                .code = .invalid_path,
                .reason = .partition_moved,
                .message = "cannot resolve partition for Class B subscription",
            } },
        };
        defer self.allocator.free(part_id);

        const cur_epoch = self.partition_engine.databaseEpoch();
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const qhash = query.queryHash(ast);

        if (resume_cursor) |cur| {
            if (cur.query_hash != qhash) {
                return .{ .resync = .{
                    .code = .force_resync,
                    .reason = .epoch_changed,
                    .message = "cursor query_hash mismatch",
                } };
            }
            switch (try self.validateResumeCursor(cur, part_id, ast.collection_path, false, cur_epoch, cur_sec_ver, true, auth)) {
                .resync => |resync| return .{ .resync = resync },
                .ok, .redacted_empty => {},
            }
        }

        const pre_attach_rev = try self.partition_engine.currentRevision(part_id, null);

        const sub_id = try self.registerActiveSub(
            conn_id,
            .class_b,
            .direct_collection,
            ast.collection_path,
            part_id,
            auth,
            cur_sec_ver,
            qhash,
            0,
            ast.shallow,
            ast.depth,
            false,
            ast.filters,
        );
        errdefer _ = self.unsubscribe(sub_id);

        const tenant_key: []const u8 = if (self.backpressure.connections.get(conn_id)) |cq| cq.tenant_id else "anon";

        const attachment = self.view_maintainer.attachClassB(
            sub_id,
            tenant_key,
            part_id,
            ast,
            auth,
            self.config.default_budget,
        ) catch |err| switch (err) {
            error.ViewMemoryBudgetExceeded => {
                _ = self.unsubscribe(sub_id);
                return .{ .resync = .{
                    .code = .query_too_expensive,
                    .reason = .backpressure,
                    .message = "live query view memory budget exceeded",
                } };
            },
            else => return err,
        };
        var att_owned = true;
        errdefer if (att_owned) attachment.deinit(self.allocator);

        const replay_from_rev: u64 = if (attachment.snapshot_revision > 0) attachment.snapshot_revision else pre_attach_rev;

        const sub = self.subs.get(sub_id).?;
        sub.last_revision = replay_from_rev;
        sub.has_last_event = replay_from_rev > 0;
        for (attachment.snapshot_items) |rec| {
            try sub.recordDeliveredPath(self.allocator, rec.path.bytes);
        }

        // Replay R+1..live that committed concurrently with snapshot (bounded)
        const replay_scan = ChangeJournal.scanFromBounded(
            self.allocator,
            self.partition_engine.lsm,
            part_id,
            replay_from_rev,
            null,
            .{
                .max_events = types.max_replay_events,
                .max_bytes = types.max_replay_bytes,
                .max_scanned_keys = types.max_replay_scanned_keys,
            },
        ) catch |err| switch (err) {
            error.CursorExpired => {
                attachment.deinit(self.allocator);
                att_owned = false;
                _ = self.unsubscribe(sub_id);
                return .{ .resync = .{
                    .code = .cursor_expired,
                    .reason = .cursor_expired,
                    .message = "change journal expired during Class B replay",
                } };
            },
            else => return err,
        };
        defer replay_scan.deinit(self.allocator);
        if (replay_scan.truncated) {
            attachment.deinit(self.allocator);
            att_owned = false;
            _ = self.unsubscribe(sub_id);
            return .{ .resync = .{
                .code = .force_resync,
                .reason = .backpressure,
                .message = "change journal replay budget exceeded during Class B subscribe",
            } };
        }
        const replay_raw = replay_scan.events;

        var view_deltas: std.ArrayList(ViewDelta) = .empty;
        errdefer {
            for (view_deltas.items) |vd| vd.deinit(self.allocator);
            view_deltas.deinit(self.allocator);
        }

        var cursor_rev = replay_from_rev;
        for (replay_raw) |ev| {
            if (ev.revision > cursor_rev) cursor_rev = ev.revision;
            if (self.view_maintainer.applyEventToViewForSub(self.allocator, sub_id, ev) catch |err| switch (err) {
                error.ViewMemoryBudgetExceeded => {
                    attachment.deinit(self.allocator);
                    att_owned = false;
                    try self.forceResyncViewSubscribersExcept(sub_id, .backpressure, "live query view memory budget exceeded; resync required");
                    _ = self.unsubscribe(sub_id);
                    return .{ .resync = .{
                        .code = .query_too_expensive,
                        .reason = .backpressure,
                        .message = "live query view memory budget exceeded",
                    } };
                },
                error.ViewAccessRevoked => {
                    attachment.deinit(self.allocator);
                    att_owned = false;
                    try self.forceResyncViewSubscribersExcept(sub_id, .security_revoked, "live query access revoked; resync required");
                    _ = self.unsubscribe(sub_id);
                    return .{ .resync = .{
                        .code = .force_resync,
                        .reason = .security_revoked,
                        .message = "live query access revoked; resync required",
                    } };
                },
                else => return err,
            }) |eval_out| {
                defer eval_out.deinit(self.allocator);
                for (eval_out.deltas) |vd| {
                    if (vd.kind == .exit) {
                        if (!sub.takeDeliveredPath(self.allocator, vd.record_path.bytes)) continue;
                    } else {
                        if (!self.passesViewDeltaRls(sub, vd, cur_sec_ver)) continue;
                        try sub.recordDeliveredPath(self.allocator, vd.record_path.bytes);
                    }
                    try view_deltas.append(self.allocator, try vd.clone(self.allocator));
                }
            }
            sub.markEventSeen(ev.revision, ev.ordinal);
        }

        const snap_items = attachment.snapshot_items;
        att_owned = false; // snapshot_items ownership transferred to UnifiedSubscribeAck

        const has_authorized_data = snap_items.len > 0 or view_deltas.items.len > 0;
        const ack_rev: u64 = if (auth != null and !has_authorized_data)
            (if (resume_cursor) |cur| cur.revision else 0)
        else
            cursor_rev;

        return .{ .ok = .{
            .subscription_id = sub_id,
            .class = .class_b,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = try self.allocator.dupe(u8, part_id),
                .revision = ack_rev,
                .query_hash = qhash,
                .security_version = cur_sec_ver,
            },
            .snapshot = snap_items,
            .count = snap_items.len,
            .deltas = try self.allocator.alloc(ChangeEvent, 0),
            .view_deltas = try view_deltas.toOwnedSlice(self.allocator),
        } };
    }

    pub fn subscribeClassC(
        self: *RealtimeEngine,
        conn_id: u64,
        ast: QueryAst,
        auth: ?AuthContext,
        resume_cursor: ?Cursor,
    ) anyerror!UnifiedSubscribeOutcome {
        const part_id = self.resolveTargetPartition(ast.collection_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .resync = .{
                .code = .invalid_path,
                .reason = .partition_moved,
                .message = "cannot resolve partition for Class C subscription",
            } },
        };
        defer self.allocator.free(part_id);

        const cur_epoch = self.partition_engine.databaseEpoch();
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const qhash = query.queryHash(ast);

        if (resume_cursor) |cur| {
            switch (try self.validateResumeCursor(cur, part_id, ast.collection_path, false, cur_epoch, cur_sec_ver, true, auth)) {
                .resync => |resync| return .{ .resync = resync },
                .ok, .redacted_empty => {},
            }
        }

        const out = try Executor.execute(
            self.allocator,
            self.partition_engine,
            ast,
            auth,
            self.config.default_budget,
        );
        defer out.deinit(self.allocator);

        const cur_part_rev: u64 = try self.partition_engine.currentRevision(part_id, null);
        var snap_rev: u64 = cur_part_rev;
        var snap_count: usize = 0;
        var snap_items: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (snap_items.items) |r| r.deinit(self.allocator);
            snap_items.deinit(self.allocator);
        }

        switch (out) {
            .ok => |res| {
                snap_rev = res.snapshot_revision;
                snap_count = res.count;
                for (res.items) |r| {
                    try snap_items.append(self.allocator, try r.clone(self.allocator));
                }
            },
            .err => |fail| {
                return switch (fail.code) {
                    .permission_denied => .{ .resync = .{
                        .code = .permission_denied,
                        .reason = .security_revoked,
                        .message = "permission denied for Class C subscription",
                    } },
                    .cursor_expired => .{ .resync = .{
                        .code = .cursor_expired,
                        .reason = .cursor_expired,
                        .message = "cursor expired for Class C subscription",
                    } },
                    .force_resync => .{ .resync = .{
                        .code = .force_resync,
                        .reason = .epoch_changed,
                        .message = "force resync required for Class C subscription",
                    } },
                    .index_required => error.IndexRequired,
                    .query_too_expensive => error.QueryTooExpensive,
                    .too_many_partitions => error.TooManyPartitions,
                    else => error.QueryExecutionFailed,
                };
            },
        }

        const internal_rev: u64 = if (snap_rev > 0) snap_rev else cur_part_rev;
        const sub_id = try self.registerActiveSub(
            conn_id,
            .class_c,
            .direct_collection,
            ast.collection_path,
            part_id,
            auth,
            cur_sec_ver,
            qhash,
            internal_rev,
            ast.shallow,
            ast.depth,
            ast.count_only,
            ast.filters,
        );
        errdefer _ = self.unsubscribe(sub_id);

        try self.view_maintainer.registerClassC(sub_id, part_id, self.config.class_c_throttle_ns);

        const has_authorized_data = snap_items.items.len > 0 or snap_count > 0;
        const ack_rev: u64 = if (auth != null and !has_authorized_data)
            (if (resume_cursor) |cur| cur.revision else 0)
        else
            snap_rev;

        return .{ .ok = .{
            .subscription_id = sub_id,
            .class = .class_c,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = try self.allocator.dupe(u8, part_id),
                .revision = ack_rev,
                .query_hash = qhash,
                .security_version = cur_sec_ver,
            },
            .snapshot = try snap_items.toOwnedSlice(self.allocator),
            .count = snap_count,
            .deltas = try self.allocator.alloc(ChangeEvent, 0),
            .view_deltas = try self.allocator.alloc(ViewDelta, 0),
        } };
    }

    pub fn unsubscribe(self: *RealtimeEngine, sub_id: u64) bool {
        _ = self.dirty_subs.remove(sub_id);
        const kv = self.subs.fetchRemove(sub_id) orelse return false;
        const sub = kv.value;

        _ = self.sub_index.unregisterSubscription(sub_id);
        switch (sub.class) {
            .class_a => self.coalescer.unregisterSub(sub_id),
            .class_b => _ = self.view_maintainer.detachClassB(sub_id),
            .class_c => _ = self.view_maintainer.unregisterClassC(sub_id),
        }
        self.backpressure.removeSubscription(sub_id);

        sub.deinit(self.allocator);
        self.allocator.destroy(sub);
        return true;
    }

    /// Returns true iff `a_opt` and `b_opt` represent identical authorization identity and claims,
    /// ignoring ONLY standard ephemeral JWT timestamp/token-ID fields (`exp`, `iat`, `nbf`, `jti`,
    /// `auth_time`). Every role, tenant, org, scope, or custom claim MUST match identically.
    pub fn authClaimsEquivalent(a_opt: ?AuthContext, b_opt: ?AuthContext) bool {
        if (a_opt == null and b_opt == null) return true;
        const a = a_opt orelse return false;
        const b = b_opt orelse return false;
        if (a.authenticated != b.authenticated) return false;
        if (!std.mem.eql(u8, a.uid, b.uid)) return false;
        if (a.claims != .object or b.claims != .object) {
            return Value.eql(a.claims, b.claims);
        }
        for (a.claims.object) |af| {
            if (isEphemeralJwtClaim(af.key)) continue;
            var matched = false;
            for (b.claims.object) |bf| {
                if (std.mem.eql(u8, af.key, bf.key)) {
                    if (!Value.eql(af.value, bf.value)) return false;
                    matched = true;
                    break;
                }
            }
            if (!matched) return false;
        }
        for (b.claims.object) |bf| {
            if (isEphemeralJwtClaim(bf.key)) continue;
            var matched = false;
            for (a.claims.object) |af| {
                if (std.mem.eql(u8, af.key, bf.key)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) return false;
        }
        return true;
    }

    fn isEphemeralJwtClaim(key: []const u8) bool {
        return std.mem.eql(u8, key, "exp") or
            std.mem.eql(u8, key, "iat") or
            std.mem.eql(u8, key, "nbf") or
            std.mem.eql(u8, key, "jti") or
            std.mem.eql(u8, key, "auth_time");
    }

    fn ephemeralClaimValueChanged(old_auth: AuthContext, new_auth: AuthContext, claim_name: []const u8) bool {
        if (std.mem.eql(u8, claim_name, "exp")) {
            if (old_auth.effectiveExpSec() != new_auth.effectiveExpSec()) return true;
        }
        const old_val: Value = if (old_auth.claims == .object) old_auth.claims.getField(claim_name) else .absent;
        const new_val: Value = if (new_auth.claims == .object) new_auth.claims.getField(claim_name) else .absent;
        return !Value.eql(old_val, new_val);
    }

    fn rlsReferencedEphemeralClaimChanged(
        self: *const RealtimeEngine,
        target_path: Path,
        old_opt: ?AuthContext,
        new_auth: AuthContext,
    ) bool {
        const old_auth = old_opt orelse return false;
        const ephemeral_keys = [_][]const u8{ "exp", "iat", "nbf", "jti", "auth_time" };
        for (ephemeral_keys) |k| {
            if (ephemeralClaimValueChanged(old_auth, new_auth, k) and
                self.partition_engine.rls.readPoliciesReferenceClaim(target_path, k))
            {
                return true;
            }
        }
        return false;
    }

    /// Updates an active subscription's `AuthContext` on explicit same-subject JWT refresh.
    /// Returns `false` if `sub_id` does not exist or the authenticated subject differs.
    /// When authorization claims change (or when an ephemeral JWT claim such as `jti`/`exp`
    /// referenced by the collection's RLS policy changes), Class B subscriptions are
    /// immediately detached from their stale `SharedView` (whose cloned `view.auth` still
    /// carries the old claims) and marked for mandatory `FORCE_RESYNC` (`security_revoked`)
    /// so future private records can never leak via `view_exit`.
    pub fn rebindSubscriptionAuth(self: *RealtimeEngine, sub_id: u64, new_auth: AuthContext) Allocator.Error!bool {
        const sub = self.subs.get(sub_id) orelse return false;
        if (sub.auth) |old| {
            if (!std.mem.eql(u8, old.uid, new_auth.uid)) return false;
        }
        const claims_equiv = authClaimsEquivalent(sub.auth, new_auth) and
            !self.rlsReferencedEphemeralClaimChanged(sub.target_path, sub.auth, new_auth);
        const cloned = try new_auth.clone(self.allocator);
        if (sub.auth) |old| old.deinit(self.allocator);
        sub.auth = cloned;
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        sub.sub_security_version = cur_sec_ver;

        if (!claims_equiv) {
            switch (sub.class) {
                .class_b => {
                    _ = self.view_maintainer.detachClassB(sub_id);
                    sub.clearDeliveredPaths(self.allocator);
                    _ = self.sub_index.unregisterSubscription(sub_id);
                    _ = try self.backpressure.markForceResyncForSub(sub_id, .{
                        .code = .force_resync,
                        .reason = .security_revoked,
                        .message = "subscription authorization claims changed; resync required",
                    });
                    try self.dirty_subs.put(self.allocator, sub_id, {});
                },
                .class_a => {
                    const CoalCtx = struct {
                        engine: *const RealtimeEngine,
                        sub: *const ActiveSub,
                        sec_ver: u64,
                        fn keep(ctx_ptr: *anyopaque, ev: ChangeEvent) bool {
                            const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                            return ctx.engine.passesOutboundRls(ctx.sub, ev, ctx.sec_ver);
                        }
                    };
                    var cctx = CoalCtx{ .engine = self, .sub = sub, .sec_ver = cur_sec_ver };
                    self.coalescer.filterPending(sub_id, &cctx, CoalCtx.keep);

                    const BpCtx = struct {
                        engine: *const RealtimeEngine,
                        sec_ver: u64,
                        fn keep(ctx_ptr: *anyopaque, item: OutboundItem) bool {
                            const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                            return ctx.engine.passesOutboundItemRls(item, ctx.sec_ver);
                        }
                    };
                    var bctx = BpCtx{ .engine = self, .sec_ver = cur_sec_ver };
                    self.backpressure.filterConnectionQueued(sub.conn_id, &bctx, BpCtx.keep);
                },
                .class_c => {
                    const BpCtx = struct {
                        engine: *const RealtimeEngine,
                        sec_ver: u64,
                        fn keep(ctx_ptr: *anyopaque, item: OutboundItem) bool {
                            const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                            return ctx.engine.passesOutboundItemRls(item, ctx.sec_ver);
                        }
                    };
                    var bctx = BpCtx{ .engine = self, .sec_ver = cur_sec_ver };
                    self.backpressure.filterConnectionQueued(sub.conn_id, &bctx, BpCtx.keep);
                },
            }
        } else if (sub.class == .class_b) {
            self.view_maintainer.refreshViewAuthExpiry(sub_id, new_auth);
        }

        return true;
    }

    pub fn isSubscriptionExpired(self: *const RealtimeEngine, sub_id: u64) bool {
        const sub = self.subs.get(sub_id) orelse return true;
        const auth = sub.auth orelse return false;
        return self.isAuthExpired(auth);
    }

    pub fn getSubscriptionConnId(self: *const RealtimeEngine, sub_id: u64) ?u64 {
        const sub = self.subs.get(sub_id) orelse return null;
        return sub.conn_id;
    }

    pub fn getSubscriptionPartitionId(self: *const RealtimeEngine, sub_id: u64) ?[]const u8 {
        const sub = self.subs.get(sub_id) orelse return null;
        return sub.partition_id;
    }

    // --- Event Ingestion, Coalescing Tick, Revocation & Drain ---

    /// Server-friendly alias for `ingestEvents`.
    pub fn onCommittedEvents(self: *RealtimeEngine, events: []const ChangeEvent) anyerror!void {
        try self.ingestEvents(events);
    }

    pub fn ingestEvents(self: *RealtimeEngine, events: []const ChangeEvent) anyerror!void {
        try self.syncSecurityVersionIfNeeded();
        const cur_sec_ver = self.last_seen_security_version;
        const now_ns = self.partition_engine.clock.nowNs();
        const now_sec: i64 = @divFloor(now_ns, std.time.ns_per_s);

        for (events) |ev| {
            const cands = try self.sub_index.lookupCandidates(self.allocator, ev);
            defer self.allocator.free(cands);
            if (cands.len == 0) continue;

            var evaluated_views: std.AutoHashMapUnmanaged(u64, void) = .empty;
            defer evaluated_views.deinit(self.allocator);

            // Lazily allocated shared immutable payloads for 1->N Class A fan-out (zero deep-clone per subscriber)
            var shared_ev: ?*SharedPayload = null;
            defer if (shared_ev) |sp| sp.release();
            var shared_ev_bytes: usize = 0;

            var shared_scrubbed_ev: ?*SharedPayload = null;
            defer if (shared_scrubbed_ev) |sp| sp.release();
            var shared_scrubbed_bytes: usize = 0;

            // Pre-extract document payload & lazily resolve `(policy, rule, path_vars)` ONCE per event
            // (policy selection depends ONLY on `(op, ev.record_path)`, independent of subscriber `auth`).
            const ev_doc_opt: ?Value = switch (ev.op) {
                .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
                .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
                .view_exit, .view_invalidate => null,
            };
            var resolved_get: ?security.RlsEngine.ResolvedEventPolicy = null;
            var resolved_list: ?security.RlsEngine.ResolvedEventPolicy = null;

            for (cands) |sid| {
                const sub = self.subs.get(sid) orelse continue;
                if (!std.mem.eql(u8, sub.partition_id, ev.partition_id)) continue;

                switch (sub.class) {
                    .class_a => {
                        if (!matchesClassATarget(sub.target_path, sub.class_a_kind, ev.record_path)) continue;
                        if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
                        sub.markEventSeen(ev.revision, ev.ordinal);

                        var resolved_ptr: ?*const security.RlsEngine.ResolvedEventPolicy = null;
                        if (sub.auth != null) {
                            resolved_ptr = switch (sub.class_a_kind) {
                                .exact_path => blk: {
                                    if (resolved_get == null) {
                                        resolved_get = self.partition_engine.rls.resolveEventPolicy(.get, ev.record_path);
                                    }
                                    break :blk &resolved_get.?;
                                },
                                .direct_collection => blk: {
                                    if (resolved_list == null) {
                                        resolved_list = self.partition_engine.rls.resolveEventPolicy(.list, ev.record_path);
                                    }
                                    break :blk &resolved_list.?;
                                },
                            };
                            if (!self.evalResolvedOutboundDoc(sub, resolved_ptr.?, ev_doc_opt, cur_sec_ver, now_sec)) {
                                const purged = self.purgeCoalescedPath(sid, ev.record_path);
                                if (!(purged.found and purged.was_insert)) {
                                    if (try self.buildVisibilityRevokedDeleteIfNeededResolved(sub, ev, resolved_ptr.?, cur_sec_ver, now_sec)) |del_ev| {
                                        defer del_ev.deinit(self.allocator);
                                        _ = try self.coalescer.pushEvent(sid, del_ev);
                                        try self.flushSubCoalescerToBackpressure(sid);
                                    }
                                }
                                continue;
                            }
                        }

                        const need_before_scrub = ev.op == .update and
                            ev.before_indexed_fields == .object and
                            resolved_ptr != null and
                            !self.evalResolvedOutboundDoc(sub, resolved_ptr.?, ev.before_indexed_fields, cur_sec_ver, now_sec);

                        const coalescer_empty_bypass = (self.coalescer.window_ns == 0 and self.coalescer.total_buffered == 0);
                        if (coalescer_empty_bypass or (self.coalescer.window_ns == 0 and self.coalescer.bufferedCount(sid) == 0)) {
                            const accepted = if (coalescer_empty_bypass)
                                true
                            else
                                try self.coalescer.markSeenDirect(sid, ev.revision, ev.ordinal);
                            if (accepted) {
                                if (need_before_scrub) {
                                    if (shared_scrubbed_ev == null) {
                                        var ev_no_before = ev;
                                        ev_no_before.before_indexed_fields = .absent;
                                        const scrubbed = try ev_no_before.clone(self.backpressure.allocator);
                                        errdefer scrubbed.deinit(self.backpressure.allocator);
                                        shared_scrubbed_bytes = bp_mod.estimateEventBytes(scrubbed);
                                        shared_scrubbed_ev = try SharedPayload.create(self.backpressure.allocator, .{ .change_event = scrubbed });
                                    }
                                    const status = try self.backpressure.enqueueSharedPayloadForConn(sub.conn_id, sid, shared_scrubbed_bytes, shared_scrubbed_ev.?);
                                    try self.markSubDirty(sid, status);
                                    if (status == .enqueued) self.sub_index.recordFanout(1);
                                } else {
                                    if (shared_ev == null) {
                                        shared_ev_bytes = bp_mod.estimateEventBytes(ev);
                                        const cloned = try ev.clone(self.backpressure.allocator);
                                        errdefer cloned.deinit(self.backpressure.allocator);
                                        shared_ev = try SharedPayload.create(self.backpressure.allocator, .{ .change_event = cloned });
                                    }
                                    const status = try self.backpressure.enqueueSharedPayloadForConn(sub.conn_id, sid, shared_ev_bytes, shared_ev.?);
                                    try self.markSubDirty(sid, status);
                                    if (status == .enqueued) {
                                        self.sub_index.recordFanout(1);
                                    }
                                }
                            }
                        } else {
                            if (need_before_scrub) {
                                var scrubbed_ev = ev;
                                scrubbed_ev.before_indexed_fields = .absent;
                                _ = try self.coalescer.pushEvent(sid, scrubbed_ev);
                            } else {
                                _ = try self.coalescer.pushEvent(sid, ev);
                            }
                            try self.flushSubCoalescerToBackpressure(sid);
                        }
                    },
                    .class_b => {
                        if (self.view_maintainer.getViewForSub(sid)) |view| {
                            if (evaluated_views.contains(view.view_id)) continue;
                            try evaluated_views.put(self.allocator, view.view_id, {});
                        }
                        const eval_out = (self.view_maintainer.applyEventToViewForSub(self.allocator, sid, ev) catch |err| switch (err) {
                            error.ViewMemoryBudgetExceeded => {
                                try self.forceResyncViewSubscribers(sid, .backpressure, "live query view memory budget exceeded; resync required");
                                continue;
                            },
                            error.ViewAccessRevoked => {
                                try self.forceResyncViewSubscribers(sid, .security_revoked, "live query access revoked; resync required");
                                continue;
                            },
                            else => return err,
                        }) orelse continue;
                        defer eval_out.deinit(self.allocator);

                        for (eval_out.deltas) |vd| {
                            var shared_vd: ?*SharedPayload = null;
                            defer if (shared_vd) |sp| sp.release();
                            var vd_bytes: usize = 0;
                            var resolved_vd_list: ?security.RlsEngine.ResolvedEventPolicy = null;
                            const vd_doc_opt: ?Value = if (vd.full_payload) |fp|
                                fp
                            else if (vd.record) |r|
                                r.payload
                            else
                                null;

                            for (eval_out.subscriber_ids) |target_sid| {
                                const target_sub = self.subs.get(target_sid) orelse continue;
                                if (vd.kind == .exit) {
                                    if (!self.canEnqueueViewExitForSubAt(target_sub, vd.record_path.bytes, now_sec)) continue;
                                } else if (target_sub.auth != null) {
                                    if (resolved_vd_list == null) {
                                        resolved_vd_list = self.partition_engine.rls.resolveEventPolicy(.list, vd.record_path);
                                    }
                                    if (!self.evalResolvedOutboundDoc(target_sub, &resolved_vd_list.?, vd_doc_opt, cur_sec_ver, now_sec)) continue;
                                }
                                if (shared_vd == null) {
                                    vd_bytes = bp_mod.estimateViewDeltaBytes(vd);
                                    const cloned = try vd.clone(self.backpressure.allocator);
                                    errdefer cloned.deinit(self.backpressure.allocator);
                                    shared_vd = try SharedPayload.create(self.backpressure.allocator, .{ .view_delta = cloned });
                                }
                                const status = try self.backpressure.enqueueSharedPayloadForConn(target_sub.conn_id, target_sid, vd_bytes, shared_vd.?);
                                try self.markSubDirty(target_sid, status);
                                if (status == .enqueued) {
                                    self.sub_index.recordFanout(1);
                                }
                            }
                        }
                        for (eval_out.subscriber_ids) |target_sid| {
                            if (self.subs.get(target_sid)) |target_sub| {
                                target_sub.markEventSeen(ev.revision, ev.ordinal);
                            }
                        }
                    },
                    .class_c => {
                        if (!matchesClassCTarget(sub, ev.record_path)) continue;
                        if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
                        sub.markEventSeen(ev.revision, ev.ordinal);
                        if (sub.auth != null) {
                            if (resolved_list == null) {
                                resolved_list = self.partition_engine.rls.resolveEventPolicy(.list, ev.record_path);
                            }
                            if (!self.evalResolvedOutboundDoc(sub, &resolved_list.?, ev_doc_opt, cur_sec_ver, now_sec)) continue;
                        }

                        // Class C RLS has already been verified on the triggering event above, and
                        // wire `VIEW_INVALIDATE` never transmits document payloads; pass `null` for
                        // `trigger_doc` so large documents are never cloned across Class C fan-out.
                        if (try self.view_maintainer.recordClassCInvalidationForEvent(
                            self.allocator,
                            sid,
                            ev.revision,
                            ev.record_path,
                            null,
                            now_ns,
                        )) |sig| {
                            defer sig.deinit(self.allocator);
                            const status = try self.backpressure.enqueueInvalidate(sig);
                            try self.markSubDirty(sid, status);
                            if (status == .enqueued) {
                                self.sub_index.recordFanout(1);
                            }
                        }
                    },
                }
            }
        }
    }

    /// Flushes any elapsed burst-coalesced deltas and Class C throttled signals into `BackpressureManager`.
    /// Runs in O(buffered coalescer subs + pending Class C subs) — never scans idle subscriptions.
    pub fn tick(self: *RealtimeEngine) anyerror!void {
        try self.syncSecurityVersionIfNeeded();

        if (self.coalescer.total_buffered > 0) {
            const buffered_ids = try self.coalescer.bufferedSubIdsAlloc(self.allocator);
            defer self.allocator.free(buffered_ids);
            for (buffered_ids) |sid| {
                try self.flushSubCoalescerToBackpressure(sid);
            }
        }

        const now_ns = self.partition_engine.clock.nowNs();
        const signals = try self.view_maintainer.flushClassCSignals(self.allocator, now_ns);
        defer {
            for (signals) |s| s.deinit(self.allocator);
            self.allocator.free(signals);
        }
        for (signals) |sig| {
            const status = try self.backpressure.enqueueInvalidate(sig);
            try self.markSubDirty(sig.sub_id, status);
            if (status == .enqueued) {
                self.sub_index.recordFanout(1);
            }
        }
    }

    /// Server-friendly alias for `tick`.
    pub fn flushCoalesced(self: *RealtimeEngine) anyerror!void {
        try self.tick();
    }

    /// Returns and clears the set of subscription IDs that currently have newly enqueued
    /// outbound deltas, view deltas, invalidations, or backpressure resync signals.
    /// Runs in O(dirty subscriptions) — NEVER iterates idle connections or subscriptions.
    /// Caller owns the returned slice (`allocator.free`).
    pub fn takeDirtySubscriptionIds(self: *RealtimeEngine, allocator: Allocator) anyerror![]u64 {
        try self.syncSecurityVersionIfNeeded();
        try self.tick();

        const count = self.dirty_subs.count();
        if (count == 0) return allocator.alloc(u64, 0);

        const out = try allocator.alloc(u64, count);
        var i: usize = 0;
        var it = self.dirty_subs.keyIterator();
        while (it.next()) |k| {
            out[i] = k.*;
            i += 1;
        }
        self.dirty_subs.clearRetainingCapacity();
        return out;
    }

    /// Returns and clears the deduplicated set of `conn_id`s that currently have newly enqueued
    /// outbound deltas, view deltas, invalidations, or backpressure resync signals.
    /// Runs in O(dirty subscriptions) so callers can drain each dirty connection once in O(M)
    /// via `drainConnectionEvents` instead of O(dirty_subs * conn_queue_len).
    /// Caller owns the returned slice (`allocator.free`).
    pub fn drainDirtyConnections(self: *RealtimeEngine, allocator: Allocator) anyerror![]u64 {
        try self.syncSecurityVersionIfNeeded();
        try self.tick();

        if (self.dirty_subs.count() == 0) return allocator.alloc(u64, 0);

        var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer seen.deinit(allocator);
        try seen.ensureTotalCapacity(allocator, @intCast(@min(self.dirty_subs.count(), self.backpressure.connections.count() + 1)));

        var out: std.ArrayList(u64) = .empty;
        errdefer out.deinit(allocator);

        var it = self.dirty_subs.keyIterator();
        while (it.next()) |sid_ptr| {
            const sub = self.subs.get(sid_ptr.*) orelse continue;
            const gop = try seen.getOrPut(allocator, sub.conn_id);
            if (!gop.found_existing) {
                try out.append(allocator, sub.conn_id);
            }
        }
        self.dirty_subs.clearRetainingCapacity();
        return out.toOwnedSlice(allocator);
    }

    /// Returns true if `sub_id` currently has a pending `FORCE_RESYNC`.
    pub fn subNeedsResync(self: *const RealtimeEngine, sub_id: u64) bool {
        if (!self.subs.contains(sub_id)) return false;
        return self.backpressure.isSubForceResyncPending(sub_id);
    }

    /// Clears any pending `FORCE_RESYNC` flag for `sub_id` without clearing sibling subscriptions.
    pub fn clearSubResync(self: *RealtimeEngine, sub_id: u64) void {
        if (!self.subs.contains(sub_id)) return;
        self.backpressure.clearSubForceResync(sub_id);
    }

    /// Single-pass O(M) connection-grouped drain returning one RLS-sanitized `DrainedSubBatch`
    /// per active subscription on `conn_id` that has deliverable items or a pending `FORCE_RESYNC`.
    /// Resets the connection's queued bytes and decrements tenant/global pending byte quotas in O(1).
    /// Caller owns the returned slice and must `deinit(allocator)` each batch then `allocator.free(slice)`.
    pub fn drainConnectionEvents(
        self: *RealtimeEngine,
        allocator: Allocator,
        conn_id: u64,
    ) anyerror![]DrainedSubBatch {
        try self.syncSecurityVersionIfNeeded();
        try self.tick();

        const cq = self.backpressure.connections.get(conn_id) orelse return allocator.alloc(DrainedSubBatch, 0);
        for (cq.sub_ids.items) |sid| {
            _ = self.dirty_subs.remove(sid);
        }

        var out: std.ArrayList(DrainedSubBatch) = .empty;
        errdefer {
            for (out.items) |b| b.deinit(allocator);
            out.deinit(allocator);
        }

        if (cq.force_resync_pending or cq.resync_subs.count() > 0) {
            const default_sig = cq.force_resync_signal orelse ResyncSignal{
                .code = .force_resync,
                .reason = .backpressure,
                .message = "outbound queue exceeded max_pending_bytes; resync required",
            };
            const was_conn_wide = cq.force_resync_pending and cq.resync_subs.count() == 0;
            for (cq.sub_ids.items) |sid| {
                const sig_opt: ?ResyncSignal = cq.resync_subs.get(sid) orelse (if (was_conn_wide) default_sig else null);
                if (sig_opt) |resync_sig| {
                    const sub = self.subs.get(sid) orelse continue;
                    sub.clearDeliveredPaths(self.allocator);
                    try out.append(allocator, .{
                        .sub_id = sid,
                        .conn_id = conn_id,
                        .class = sub.class,
                        .events = try allocator.alloc(ChangeEvent, 0),
                        .view_deltas = try allocator.alloc(ViewDelta, 0),
                        .invalidates = try allocator.alloc(InvalidateSignal, 0),
                        .resync = resync_sig,
                        .target_path = null,
                    });
                }
            }
            cq.resync_subs.clearRetainingCapacity();
            cq.force_resync_pending = false;
            cq.force_resync_signal = null;
        }

        var drained_entries: std.ArrayList(QueuedEntry) = .empty;
        defer {
            for (drained_entries.items) |e| e.deinit();
            drained_entries.deinit(self.backpressure.allocator);
        }
        _ = try self.backpressure.drainConnectionEntriesInto(self.backpressure.allocator, conn_id, &drained_entries);

        if (drained_entries.items.len == 0) {
            return out.toOwnedSlice(allocator);
        }

        const SubBuilder = struct {
            sub_id: u64,
            sub: *ActiveSub,
            events: std.ArrayList(ChangeEvent) = .empty,
            view_deltas: std.ArrayList(ViewDelta) = .empty,
            invalidates: std.ArrayList(InvalidateSignal) = .empty,

            fn deinit(b: *@This(), alloc: Allocator) void {
                for (b.events.items) |ev| ev.deinit(alloc);
                b.events.deinit(alloc);
                for (b.view_deltas.items) |vd| vd.deinit(alloc);
                b.view_deltas.deinit(alloc);
                for (b.invalidates.items) |sig| sig.deinit(alloc);
                b.invalidates.deinit(alloc);
            }
        };

        var builders: std.ArrayList(SubBuilder) = .empty;
        defer {
            for (builders.items) |*b| b.deinit(allocator);
            builders.deinit(allocator);
        }
        var sub_to_idx: std.AutoHashMapUnmanaged(u64, usize) = .empty;
        defer sub_to_idx.deinit(allocator);

        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const drain_now_sec: i64 = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        for (drained_entries.items) |it| {
            const sub = self.subs.get(it.sub_id) orelse continue;
            const b_idx: usize = if (sub_to_idx.get(it.sub_id)) |existing|
                existing
            else blk: {
                const idx = builders.items.len;
                try builders.append(allocator, .{ .sub_id = it.sub_id, .sub = sub });
                try sub_to_idx.put(allocator, it.sub_id, idx);
                break :blk idx;
            };
            const b = &builders.items[b_idx];

            switch (it.shared.payload) {
                .change_event => |ev| {
                    if (try self.sanitizeEventForClassASubAt(allocator, sub, ev, cur_sec_ver, drain_now_sec)) |sanitized| {
                        try b.events.append(allocator, sanitized);
                    }
                },
                .view_delta => |vd| {
                    if (try self.deliverViewDeltaForSub(allocator, sub, vd, cur_sec_ver)) |sanitized_vd| {
                        try b.view_deltas.append(allocator, sanitized_vd);
                    }
                },
                .invalidate => |sig| {
                    if (self.passesInvalidateRlsAt(sub, sig, cur_sec_ver, drain_now_sec)) {
                        var sanitized_sig = try sig.clone(allocator);
                        if (sanitized_sig.trigger_doc) |d| {
                            d.deinit(allocator);
                            sanitized_sig.trigger_doc = null;
                        }
                        try b.invalidates.append(allocator, sanitized_sig);
                    }
                },
            }
        }

        for (builders.items) |*b| {
            if (b.events.items.len == 0 and b.view_deltas.items.len == 0 and b.invalidates.items.len == 0) {
                continue;
            }
            const tp = try b.sub.target_path.clone(allocator);
            errdefer tp.deinit(allocator);
            const evs = try b.events.toOwnedSlice(allocator);
            errdefer {
                for (evs) |ev| ev.deinit(allocator);
                allocator.free(evs);
            }
            const vds = try b.view_deltas.toOwnedSlice(allocator);
            errdefer {
                for (vds) |vd| vd.deinit(allocator);
                allocator.free(vds);
            }
            const invs = try b.invalidates.toOwnedSlice(allocator);
            try out.append(allocator, .{
                .sub_id = b.sub_id,
                .conn_id = conn_id,
                .class = b.sub.class,
                .events = evs,
                .view_deltas = vds,
                .invalidates = invs,
                .resync = null,
                .target_path = tp,
            });
        }
        return out.toOwnedSlice(allocator);
    }

    /// Drains all pending outbound events, view deltas, invalidation signals, and/or
    /// backpressure `ResyncSignal` for `sub_id`, with `conn_id` attached.
    /// Always re-runs centralized RLS sanitization (`sanitizeOutboundChangeEvent`) and JWT
    /// expiry checks at the latest `security_version` right before delivery, and strips any
    /// internal unprojected `full_payload` / `trigger_doc` so zero unauthorized fields leak.
    pub fn drainSubscriptionEvents(
        self: *RealtimeEngine,
        allocator: Allocator,
        sub_id: u64,
    ) anyerror!DrainedSubBatch {
        try self.syncSecurityVersionIfNeeded();
        try self.tick();
        _ = self.dirty_subs.remove(sub_id);

        const sub = self.subs.get(sub_id) orelse return .{
            .sub_id = sub_id,
            .conn_id = 0,
            .class = .class_a,
            .events = try allocator.alloc(ChangeEvent, 0),
            .view_deltas = try allocator.alloc(ViewDelta, 0),
            .invalidates = try allocator.alloc(InvalidateSignal, 0),
            .resync = null,
        };

        const cq = self.backpressure.connections.get(sub.conn_id) orelse return .{
            .sub_id = sub_id,
            .conn_id = sub.conn_id,
            .class = sub.class,
            .events = try allocator.alloc(ChangeEvent, 0),
            .view_deltas = try allocator.alloc(ViewDelta, 0),
            .invalidates = try allocator.alloc(InvalidateSignal, 0),
            .resync = null,
        };

        if (self.backpressure.takeSubForceResync(sub_id)) |sig| {
            sub.clearDeliveredPaths(self.allocator);
            return .{
                .sub_id = sub_id,
                .conn_id = sub.conn_id,
                .class = sub.class,
                .events = try allocator.alloc(ChangeEvent, 0),
                .view_deltas = try allocator.alloc(ViewDelta, 0),
                .invalidates = try allocator.alloc(InvalidateSignal, 0),
                .resync = sig,
            };
        }

        // Partition out only items belonging to `sub_id` from `cq.queue`
        var extracted: std.ArrayList(QueuedEntry) = .empty;
        defer {
            for (extracted.items) |it| it.deinit();
            extracted.deinit(self.allocator);
        }

        if (cq.queue.items.len > 0) {
            var w: usize = 0;
            var freed_bytes: usize = 0;
            var i: usize = 0;
            while (i < cq.queue.items.len) : (i += 1) {
                const it = cq.queue.items[i];
                if (it.sub_id == sub_id) {
                    extracted.append(self.allocator, it) catch |err| {
                        // Preserve remaining items before propagating OOM
                        while (i < cq.queue.items.len) : (i += 1) {
                            cq.queue.items[w] = cq.queue.items[i];
                            w += 1;
                        }
                        cq.queue.items.len = w;
                        self.releaseBackpressureBytes(cq, freed_bytes);
                        return err;
                    };
                    freed_bytes += it.byte_size;
                } else {
                    cq.queue.items[w] = it;
                    w += 1;
                }
            }
            cq.queue.items.len = w;
            self.releaseBackpressureBytes(cq, freed_bytes);
        }

        var events_out: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (events_out.items) |ev| ev.deinit(allocator);
            events_out.deinit(allocator);
        }
        var vd_out: std.ArrayList(ViewDelta) = .empty;
        errdefer {
            for (vd_out.items) |vd| vd.deinit(allocator);
            vd_out.deinit(allocator);
        }
        var inv_out: std.ArrayList(InvalidateSignal) = .empty;
        errdefer {
            for (inv_out.items) |sig| sig.deinit(allocator);
            inv_out.deinit(allocator);
        }

        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const sub_now_sec: i64 = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        for (extracted.items) |it| {
            switch (it.shared.payload) {
                .change_event => |ev| {
                    if (try self.sanitizeEventForClassASubAt(allocator, sub, ev, cur_sec_ver, sub_now_sec)) |sanitized| {
                        try events_out.append(allocator, sanitized);
                    }
                },
                .view_delta => |vd| {
                    if (try self.deliverViewDeltaForSub(allocator, sub, vd, cur_sec_ver)) |sanitized_vd| {
                        try vd_out.append(allocator, sanitized_vd);
                    }
                },
                .invalidate => |sig| {
                    if (self.passesInvalidateRlsAt(sub, sig, cur_sec_ver, sub_now_sec)) {
                        var sanitized_sig = try sig.clone(allocator);
                        if (sanitized_sig.trigger_doc) |d| {
                            d.deinit(allocator);
                            sanitized_sig.trigger_doc = null;
                        }
                        try inv_out.append(allocator, sanitized_sig);
                    }
                },
            }
        }

        const target_path_copy = try sub.target_path.clone(allocator);
        errdefer target_path_copy.deinit(allocator);

        return .{
            .sub_id = sub_id,
            .conn_id = sub.conn_id,
            .class = sub.class,
            .events = try events_out.toOwnedSlice(allocator),
            .view_deltas = try vd_out.toOwnedSlice(allocator),
            .invalidates = try inv_out.toOwnedSlice(allocator),
            .resync = null,
            .target_path = target_path_copy,
        };
    }

    /// Converts a Class B `ViewDelta` into an RLS-sanitized wire `ChangeEvent` via
    /// `security.sanitizeOutboundChangeEvent`. Returns `null` if revoked/forbidden/expired.
    pub fn sanitizeViewDeltaToChangeEvent(
        self: *const RealtimeEngine,
        allocator: Allocator,
        sub_id: u64,
        vd: ViewDelta,
    ) Allocator.Error!?ChangeEvent {
        const sub = self.subs.get(sub_id) orelse return null;
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const sanitized_vd = (try self.sanitizeViewDeltaForSub(allocator, sub, vd, cur_sec_ver)) orelse return null;
        defer sanitized_vd.deinit(allocator);
        return try viewDeltaToChangeEvent(allocator, sanitized_vd, sub.partition_id);
    }

    /// Immediately responds to a `RevocationEvent` / `security_version` bump:
    /// 1. Filters/drops any forbidden buffered deltas in `Coalescer` and `BackpressureManager`.
    /// 2. Re-evaluates affected active Class B shared views in `ViewMaintainer`.
    pub fn onRevocation(self: *RealtimeEngine, rev_event: ?RevocationEvent) anyerror!void {
        const cur_sec_ver = if (rev_event) |ev|
            @max(self.partition_engine.currentSecurityVersion(), ev.new_security_version)
        else
            self.partition_engine.currentSecurityVersion();

        try self.applySecurityVersionChange(cur_sec_ver);
    }

    fn filterAndPrepareDrain(self: *RealtimeEngine, conn_id: u64, cur_sec_ver: u64, now_sec: i64) void {
        // Final defense-in-depth outbound filter pass right before socket write,
        // including per-subscription Class B delivered-path tracking so an unseen
        // private record's `view_exit` can never be disclosed.
        const FilterCtx = struct {
            engine: *RealtimeEngine,
            sec_ver: u64,
            now_sec: i64,
            oom_sub_ids: [16]u64 = undefined,
            oom_sub_count: usize = 0,
            oom_overflow: bool = false,

            fn recordOomSub(ctx: *@This(), sub_id: u64) void {
                for (ctx.oom_sub_ids[0..ctx.oom_sub_count]) |existing| {
                    if (existing == sub_id) return;
                }
                if (ctx.oom_sub_count < ctx.oom_sub_ids.len) {
                    ctx.oom_sub_ids[ctx.oom_sub_count] = sub_id;
                    ctx.oom_sub_count += 1;
                } else {
                    ctx.oom_overflow = true;
                }
            }

            fn keep(ctx_ptr: *anyopaque, entry: QueuedEntry) bool {
                const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                const sub = ctx.engine.subs.get(entry.sub_id) orelse return false;
                return switch (entry.shared.payload) {
                    .change_event => |ev| ctx.engine.passesOutboundRlsAt(sub, ev, ctx.sec_ver, ctx.now_sec),
                    .view_delta => |vd| blk: {
                        if (vd.kind == .exit) {
                            if (sub.auth) |auth| {
                                if (isAuthExpiredAt(auth, ctx.now_sec)) break :blk false;
                            }
                            break :blk sub.takeDeliveredPath(ctx.engine.allocator, vd.record_path.bytes);
                        }
                        if (!ctx.engine.passesViewDeltaRlsAt(sub, vd, ctx.sec_ver, ctx.now_sec)) break :blk false;
                        sub.recordDeliveredPath(ctx.engine.allocator, vd.record_path.bytes) catch {
                            ctx.recordOomSub(sub.id);
                            break :blk false;
                        };
                        break :blk true;
                    },
                    .invalidate => |sig| ctx.engine.passesInvalidateRlsAt(sub, sig, ctx.sec_ver, ctx.now_sec),
                };
            }
        };
        var fctx = FilterCtx{ .engine = self, .sec_ver = cur_sec_ver, .now_sec = now_sec };
        self.backpressure.filterConnectionEntries(conn_id, &fctx, FilterCtx.keep);

        if (fctx.oom_sub_count > 0 or fctx.oom_overflow) {
            const oom_sig = ResyncSignal{
                .code = .force_resync,
                .reason = .backpressure,
                .message = "failed to track delivered view path under memory pressure; resync required",
            };
            var need_conn_fallback = fctx.oom_overflow;
            for (fctx.oom_sub_ids[0..fctx.oom_sub_count]) |sid| {
                _ = self.backpressure.markForceResyncForSub(sid, oom_sig) catch {
                    need_conn_fallback = true;
                };
            }
            if (need_conn_fallback) {
                self.backpressure.forceResyncConnection(conn_id, .backpressure);
            }
        }

        if (self.backpressure.connections.get(conn_id)) |cq| {
            for (cq.sub_ids.items) |sid| {
                _ = self.dirty_subs.remove(sid);
            }
        }
    }

    /// Zero-tick, allocation-reusing connection drain for batched server broadcasts where
    /// `takeDirtySubscriptionIds` has ALREADY run `syncSecurityVersionIfNeeded()` + `tick()`
    /// once for the batch under the exclusive engine lock.
    /// Runs the full defense-in-depth outbound filter pass (including Class B delivered-path tracking).
    /// Transfers ownership of each `entry.shared` refcount into `out_entries`.
    pub fn drainConnectionEntriesNoTick(
        self: *RealtimeEngine,
        allocator: Allocator,
        conn_id: u64,
        out_entries: *std.ArrayList(QueuedEntry),
        cur_sec_ver: u64,
        now_sec: i64,
    ) Allocator.Error!?ResyncSignal {
        self.filterAndPrepareDrain(conn_id, cur_sec_ver, now_sec);
        const resync = try self.backpressure.drainConnectionEntriesInto(allocator, conn_id, out_entries);
        if (resync != null) {
            if (self.backpressure.connections.get(conn_id)) |cq| {
                for (cq.sub_ids.items) |sid| {
                    if (self.subs.get(sid)) |sub| {
                        sub.clearDeliveredPaths(self.allocator);
                    }
                }
            }
        }
        return resync;
    }

    /// Drains outbound events or `FORCE_RESYNC` signal for `conn_id`.
    /// Always checks latest `security_version` right before delivery so zero newly forbidden
    /// events can ever leak even if queued prior to revocation.
    pub fn drainConnection(self: *RealtimeEngine, allocator: Allocator, conn_id: u64) anyerror!DrainResult {
        try self.syncSecurityVersionIfNeeded();
        try self.tick();

        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const now_sec: i64 = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        self.filterAndPrepareDrain(conn_id, cur_sec_ver, now_sec);

        const drained = try self.backpressure.drainConnection(allocator, conn_id);
        if (drained.force_resync != null) {
            if (self.backpressure.connections.get(conn_id)) |cq| {
                for (cq.sub_ids.items) |sid| {
                    if (self.subs.get(sid)) |sub| {
                        sub.clearDeliveredPaths(self.allocator);
                    }
                }
            }
        }
        return drained;
    }

    // --- Metrics ---

    pub fn activeSubscriptionsCount(self: *const RealtimeEngine) usize {
        return self.subs.count();
    }

    pub fn activeCount(self: *const RealtimeEngine) usize {
        return self.subs.count();
    }

    pub fn dirtySubsCount(self: *const RealtimeEngine) usize {
        return self.dirty_subs.count();
    }

    pub fn sharedViewsCount(self: *const RealtimeEngine) usize {
        return self.view_maintainer.sharedViewCount();
    }

    pub fn retainedViewBytes(self: *const RealtimeEngine) usize {
        return self.view_maintainer.totalRetainedBytes();
    }

    pub fn tenantRetainedViewBytes(self: *const RealtimeEngine, tenant_id: []const u8) usize {
        return self.view_maintainer.tenantRetainedBytes(tenant_id);
    }

    pub fn pendingSocketBytes(self: *const RealtimeEngine) usize {
        return self.backpressure.pendingSocketBytes();
    }

    pub fn subscriptionCandidatesPerWrite(self: *const RealtimeEngine) f64 {
        return self.sub_index.subscriptionCandidatesPerWrite();
    }

    pub fn subscriptionFanout(self: *const RealtimeEngine) f64 {
        return self.sub_index.subscriptionFanout();
    }

    // --- Internal Helpers ---

    fn syncSecurityVersionIfNeeded(self: *RealtimeEngine) anyerror!void {
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        if (cur_sec_ver > self.last_seen_security_version) {
            try self.applySecurityVersionChange(cur_sec_ver);
        }
    }

    fn applySecurityVersionChange(self: *RealtimeEngine, new_sec_ver: u64) anyerror!void {
        // 1. Filter Coalescer buffers for Class A subscriptions
        var sit = self.subs.valueIterator();
        while (sit.next()) |sp| {
            const sub = sp.*;
            if (sub.class != .class_a) continue;
            const CoalCtx = struct {
                engine: *const RealtimeEngine,
                sub: *const ActiveSub,
                sec_ver: u64,
                fn keep(ctx_ptr: *anyopaque, ev: ChangeEvent) bool {
                    const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                    return ctx.engine.passesOutboundRls(ctx.sub, ev, ctx.sec_ver);
                }
            };
            var cctx = CoalCtx{ .engine = self, .sub = sub, .sec_ver = new_sec_ver };
            self.coalescer.filterPending(sub.id, &cctx, CoalCtx.keep);
        }

        // 2. Filter already-queued outbound items in BackpressureManager
        const BpCtx = struct {
            engine: *const RealtimeEngine,
            sec_ver: u64,
            fn keep(ctx_ptr: *anyopaque, item: OutboundItem) bool {
                const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                return ctx.engine.passesOutboundItemRls(item, ctx.sec_ver);
            }
        };
        var bctx = BpCtx{ .engine = self, .sec_ver = new_sec_ver };
        self.backpressure.filterAllQueued(&bctx, BpCtx.keep);

        // 3. Re-evaluate shared Class B views affected by security_version bump
        const view_outputs = try self.view_maintainer.reconcileSecurityVersion(self.allocator, new_sec_ver);
        defer {
            for (view_outputs) |o| o.deinit(self.allocator);
            self.allocator.free(view_outputs);
        }
        for (view_outputs) |vo| {
            if (vo.revoked) {
                try self.forceResyncViewSubscribersByViewId(
                    vo.view_id,
                    .security_revoked,
                    "live query access revoked; resync required",
                );
                continue;
            }
            if (vo.budget_exceeded) {
                try self.forceResyncViewSubscribersByViewId(
                    vo.view_id,
                    .backpressure,
                    "live query view memory budget exceeded; resync required",
                );
                continue;
            }
            for (vo.subscriber_ids) |sid| {
                const target_sub = self.subs.get(sid) orelse continue;
                for (vo.deltas) |vd| {
                    if (vd.kind == .exit) {
                        if (!self.canEnqueueViewExitForSub(target_sub, vd.record_path.bytes)) continue;
                    } else {
                        if (!self.passesViewDeltaRls(target_sub, vd, new_sec_ver)) continue;
                    }
                    const status = try self.backpressure.enqueueViewDelta(sid, vd);
                    try self.markSubDirty(sid, status);
                }
            }
        }

        // 4. Advance subscription security watermarks
        var sit2 = self.subs.valueIterator();
        while (sit2.next()) |sp| {
            sp.*.sub_security_version = new_sec_ver;
        }
        self.last_seen_security_version = new_sec_ver;
    }

    fn flushSubCoalescerToBackpressure(self: *RealtimeEngine, sub_id: u64) Allocator.Error!void {
        const sub = self.subs.get(sub_id) orelse return;
        const ready = try self.coalescer.flushReady(self.allocator, sub_id);
        defer {
            for (ready) |ev| ev.deinit(self.allocator);
            self.allocator.free(ready);
        }
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        for (ready) |ev| {
            const sanitized = try self.sanitizeEventForClassASub(self.allocator, sub, ev, cur_sec_ver) orelse continue;
            defer sanitized.deinit(self.allocator);
            const status = try self.backpressure.enqueueChangeEvent(sub_id, sanitized);
            try self.markSubDirty(sub_id, status);
            if (status == .enqueued) {
                self.sub_index.recordFanout(1);
            }
        }
    }

    fn markSubDirty(self: *RealtimeEngine, sub_id: u64, status: bp_mod.EnqueueStatus) Allocator.Error!void {
        switch (status) {
            .enqueued => try self.dirty_subs.put(self.allocator, sub_id, {}),
            .dropped_force_resync => {
                try self.dirty_subs.put(self.allocator, sub_id, {});
                if (self.subs.get(sub_id)) |sub| {
                    if (self.backpressure.connections.get(sub.conn_id)) |cq| {
                        var rit = cq.resync_subs.keyIterator();
                        while (rit.next()) |rsid| {
                            try self.dirty_subs.put(self.allocator, rsid.*, {});
                        }
                    }
                }
            },
            .connection_not_found => {},
        }
    }

    fn hasQueuedNonExitViewDelta(self: *const RealtimeEngine, conn_id: u64, sub_id: u64, path_bytes: []const u8) bool {
        const cq = self.backpressure.connections.get(conn_id) orelse return false;
        for (cq.queue.items) |it| {
            if (it.sub_id != sub_id) continue;
            switch (it.shared.payload) {
                .view_delta => |vd| {
                    if (vd.kind != .exit and std.mem.eql(u8, vd.record_path.bytes, path_bytes)) {
                        return true;
                    }
                },
                else => {},
            }
        }
        return false;
    }

    fn canEnqueueViewExitForSubAt(self: *const RealtimeEngine, sub: *const ActiveSub, path_bytes: []const u8, now_sec: i64) bool {
        if (sub.auth) |auth| {
            if (isAuthExpiredAt(auth, now_sec)) return false;
        }
        return sub.delivered_paths.contains(path_bytes) or
            self.hasQueuedNonExitViewDelta(sub.conn_id, sub.id, path_bytes);
    }

    fn canEnqueueViewExitForSub(self: *const RealtimeEngine, sub: *const ActiveSub, path_bytes: []const u8) bool {
        if (sub.auth) |auth| {
            if (self.isAuthExpired(auth)) return false;
        }
        return sub.delivered_paths.contains(path_bytes) or
            self.hasQueuedNonExitViewDelta(sub.conn_id, sub.id, path_bytes);
    }

    fn deliverViewDeltaForSub(
        self: *RealtimeEngine,
        allocator: Allocator,
        sub: *ActiveSub,
        vd: ViewDelta,
        cur_sec_ver: u64,
    ) Allocator.Error!?ViewDelta {
        if (vd.kind == .exit) {
            if (sub.auth) |auth| {
                if (self.isAuthExpired(auth)) return null;
            }
            if (!sub.takeDeliveredPath(self.allocator, vd.record_path.bytes)) return null;
            return .{
                .kind = .exit,
                .record_path = try vd.record_path.clone(allocator),
                .old_rank = vd.old_rank,
                .new_rank = null,
                .record = null,
                .full_payload = null,
                .revision = vd.revision,
                .ordinal = vd.ordinal,
            };
        }
        const sanitized = (try self.sanitizeViewDeltaForSub(allocator, sub, vd, cur_sec_ver)) orelse return null;
        errdefer sanitized.deinit(allocator);
        try sub.recordDeliveredPath(self.allocator, vd.record_path.bytes);
        return sanitized;
    }

    fn releaseBackpressureBytes(self: *RealtimeEngine, cq: anytype, bytes: usize) void {
        if (bytes == 0) return;
        cq.pending_bytes -|= bytes;
        cq.tenant_state.pending_bytes -|= bytes;
        self.backpressure.total_pending_socket_bytes -|= bytes;
    }

    fn sanitizeViewDeltaForSub(
        self: *const RealtimeEngine,
        allocator: Allocator,
        sub: *const ActiveSub,
        vd: ViewDelta,
        cur_sec_ver: u64,
    ) Allocator.Error!?ViewDelta {
        if (vd.kind == .exit) {
            if (sub.auth) |auth| {
                if (self.isAuthExpired(auth)) return null;
            }
            return .{
                .kind = .exit,
                .record_path = try vd.record_path.clone(allocator),
                .old_rank = vd.old_rank,
                .new_rank = null,
                .record = null,
                .full_payload = null,
                .revision = vd.revision,
                .ordinal = vd.ordinal,
            };
        }

        if (sub.auth) |auth| {
            const full_doc: Value = if (vd.full_payload) |fp|
                fp
            else if (vd.record) |r|
                r.payload
            else
                .absent;
            const synthetic_ev = ChangeEvent{
                .partition_id = sub.partition_id,
                .revision = vd.revision,
                .ordinal = vd.ordinal,
                .tx_id = 0,
                .mutation_id = "",
                .record_path = vd.record_path,
                .op = if (vd.kind == .update) .update else .insert,
                .changed_fields = &.{},
                .before_indexed_fields = .absent,
                .after_or_delta = full_doc,
            };
            const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
            const checked = (try security.sanitizeOutboundChangeEvent(
                allocator,
                self.partition_engine.rls,
                .list,
                synthetic_ev,
                auth,
                sub.sub_security_version,
                cur_sec_ver,
                self.partition_engine.membership,
                auth.effectiveExpSec(),
                now_sec,
            )) orelse return null;
            checked.deinit(allocator);
        }

        // Return sanitized ViewDelta with ONLY projected `record` (strip internal `full_payload`)
        const rp = try vd.record_path.clone(allocator);
        errdefer rp.deinit(allocator);
        const rec = if (vd.record) |r| try r.clone(allocator) else null;
        return .{
            .kind = vd.kind,
            .record_path = rp,
            .old_rank = vd.old_rank,
            .new_rank = vd.new_rank,
            .record = rec,
            .full_payload = null,
            .revision = vd.revision,
            .ordinal = vd.ordinal,
        };
    }

    fn passesOutboundItemRls(self: *const RealtimeEngine, item: OutboundItem, cur_sec_ver: u64) bool {
        const sub = self.subs.get(item.sub_id) orelse return false;
        return switch (item.payload) {
            .change_event => |ev| self.passesOutboundRls(sub, ev, cur_sec_ver),
            .view_delta => |vd| self.passesViewDeltaRls(sub, vd, cur_sec_ver),
            .invalidate => |sig| self.passesInvalidateRls(sub, sig, cur_sec_ver),
        };
    }

    fn sanitizeEventForClassASub(
        self: *const RealtimeEngine,
        allocator: Allocator,
        sub: *const ActiveSub,
        ev: ChangeEvent,
        cur_sec_ver: u64,
    ) Allocator.Error!?ChangeEvent {
        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        return self.sanitizeEventForClassASubAt(allocator, sub, ev, cur_sec_ver, now_sec);
    }

    fn sanitizeEventForClassASubAt(
        self: *const RealtimeEngine,
        allocator: Allocator,
        sub: *const ActiveSub,
        ev: ChangeEvent,
        cur_sec_ver: u64,
        now_sec: i64,
    ) Allocator.Error!?ChangeEvent {
        const auth = sub.auth orelse return try ev.clone(allocator);
        const op: security.Operation = switch (sub.class_a_kind) {
            .exact_path => .get,
            .direct_collection => .list,
        };
        return security.sanitizeOutboundChangeEvent(
            allocator,
            self.partition_engine.rls,
            op,
            ev,
            auth,
            sub.sub_security_version,
            cur_sec_ver,
            self.partition_engine.membership,
            auth.effectiveExpSec(),
            now_sec,
        );
    }

    fn isAuthExpiredAt(auth: AuthContext, now_sec: i64) bool {
        if (auth.effectiveExpSec()) |exp| {
            if (now_sec >= exp) return true;
        }
        return false;
    }

    fn isAuthExpired(self: *const RealtimeEngine, auth: AuthContext) bool {
        if (auth.effectiveExpSec()) |exp| {
            const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
            if (now_sec >= exp) return true;
        }
        return false;
    }

    fn evalResolvedOutboundDoc(
        self: *const RealtimeEngine,
        sub: *const ActiveSub,
        resolved: *const security.RlsEngine.ResolvedEventPolicy,
        doc_opt: ?Value,
        cur_sec_ver: u64,
        now_sec: i64,
    ) bool {
        const auth = sub.auth orelse return true;
        if (isAuthExpiredAt(auth, now_sec)) return false;
        var effective_auth = auth;
        if (security.shouldInvalidate(sub.sub_security_version, cur_sec_ver)) {
            effective_auth.security_version = cur_sec_ver;
        }
        return security.RlsEngine.evaluateResolvedPolicy(
            resolved,
            effective_auth,
            doc_opt,
            null,
            self.partition_engine.membership,
        );
    }

    fn passesOutboundRls(self: *const RealtimeEngine, sub: *const ActiveSub, ev: ChangeEvent, cur_sec_ver: u64) bool {
        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        return self.passesOutboundRlsAt(sub, ev, cur_sec_ver, now_sec);
    }

    fn passesOutboundRlsAt(self: *const RealtimeEngine, sub: *const ActiveSub, ev: ChangeEvent, cur_sec_ver: u64, now_sec: i64) bool {
        const auth = sub.auth orelse return true;
        if (isAuthExpiredAt(auth, now_sec)) return false;
        const doc_opt: ?Value = switch (ev.op) {
            .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
            .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
            .view_exit, .view_invalidate => null,
        };
        const res = switch (sub.class_a_kind) {
            .exact_path => security.filterOutboundEvent(
                self.partition_engine.rls,
                ev.record_path,
                doc_opt,
                auth,
                sub.sub_security_version,
                cur_sec_ver,
                self.partition_engine.membership,
            ),
            .direct_collection => security.filterOutboundEventForOp(
                self.partition_engine.rls,
                .list,
                ev.record_path,
                doc_opt,
                auth,
                sub.sub_security_version,
                cur_sec_ver,
                self.partition_engine.membership,
            ),
        };
        return res == .allow;
    }

    fn passesViewDeltaRls(self: *const RealtimeEngine, sub: *const ActiveSub, vd: ViewDelta, cur_sec_ver: u64) bool {
        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        return self.passesViewDeltaRlsAt(sub, vd, cur_sec_ver, now_sec);
    }

    fn passesViewDeltaRlsAt(self: *const RealtimeEngine, sub: *const ActiveSub, vd: ViewDelta, cur_sec_ver: u64, now_sec: i64) bool {
        if (vd.kind == .exit) return true; // exit notification removes item from client view; carries no payload
        const auth = sub.auth orelse return true;
        if (isAuthExpiredAt(auth, now_sec)) return false;
        const doc_opt: ?Value = if (vd.full_payload) |fp|
            fp
        else if (vd.record) |r|
            r.payload
        else
            null;
        const res = security.filterOutboundEventForOp(
            self.partition_engine.rls,
            .list,
            vd.record_path,
            doc_opt,
            auth,
            sub.sub_security_version,
            cur_sec_ver,
            self.partition_engine.membership,
        );
        return res == .allow;
    }

    fn passesInvalidateRls(self: *const RealtimeEngine, sub: *const ActiveSub, sig: InvalidateSignal, cur_sec_ver: u64) bool {
        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        return self.passesInvalidateRlsAt(sub, sig, cur_sec_ver, now_sec);
    }

    fn passesInvalidateRlsAt(self: *const RealtimeEngine, sub: *const ActiveSub, sig: InvalidateSignal, cur_sec_ver: u64, now_sec: i64) bool {
        const auth = sub.auth orelse return true;
        if (isAuthExpiredAt(auth, now_sec)) return false;
        if (sig.trigger_path) |tp| {
            if (sig.trigger_doc != null) {
                const res = security.filterOutboundEventForOp(
                    self.partition_engine.rls,
                    .list,
                    tp,
                    sig.trigger_doc,
                    auth,
                    sub.sub_security_version,
                    cur_sec_ver,
                    self.partition_engine.membership,
                );
                return res == .allow;
            }
        }
        if (self.partition_engine.rls.findPolicyForList(sub.target_path) != null) {
            const constraint = self.partition_engine.rls.extractListPredicates(
                self.allocator,
                sub.target_path,
                auth,
                self.partition_engine.membership,
            ) catch return false;
            defer constraint.deinit(self.allocator);
            return constraint.allowed;
        }
        // Wide-wildcard ancestor subscription where policy lives on descendant paths
        return !sub.shallow and auth.authenticated;
    }

    fn passesOutboundRlsDocAt(
        self: *const RealtimeEngine,
        sub: *const ActiveSub,
        record_path: Path,
        doc_opt: ?Value,
        cur_sec_ver: u64,
        now_sec: i64,
    ) bool {
        const auth = sub.auth orelse return true;
        if (isAuthExpiredAt(auth, now_sec)) return false;
        const res = switch (sub.class_a_kind) {
            .exact_path => security.filterOutboundEvent(
                self.partition_engine.rls,
                record_path,
                doc_opt,
                auth,
                sub.sub_security_version,
                cur_sec_ver,
                self.partition_engine.membership,
            ),
            .direct_collection => security.filterOutboundEventForOp(
                self.partition_engine.rls,
                .list,
                record_path,
                doc_opt,
                auth,
                sub.sub_security_version,
                cur_sec_ver,
                self.partition_engine.membership,
            ),
        };
        return res == .allow;
    }

    fn purgeCoalescedPath(self: *RealtimeEngine, sub_id: u64, target_path: Path) struct { found: bool, was_insert: bool } {
        if (self.coalescer.total_buffered == 0) return .{ .found = false, .was_insert = false };
        const PurgeCtx = struct {
            path: Path,
            found: bool = false,
            was_insert: bool = false,
            fn keep(ctx_ptr: *anyopaque, ev_buf: ChangeEvent) bool {
                const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                if (ev_buf.record_path.eql(ctx.path)) {
                    ctx.found = true;
                    ctx.was_insert = (ev_buf.op == .insert);
                    return false;
                }
                return true;
            }
        };
        var pctx = PurgeCtx{ .path = target_path };
        self.coalescer.filterPending(sub_id, &pctx, PurgeCtx.keep);
        return .{ .found = pctx.found, .was_insert = pctx.was_insert };
    }

    fn buildVisibilityRevokedDeleteIfNeededAt(
        self: *const RealtimeEngine,
        sub: *const ActiveSub,
        ev: ChangeEvent,
        cur_sec_ver: u64,
        now_sec: i64,
    ) Allocator.Error!?ChangeEvent {
        if (ev.op != .update or ev.before_indexed_fields != .object) return null;
        if (!self.passesOutboundRlsDocAt(sub, ev.record_path, ev.before_indexed_fields, cur_sec_ver, now_sec)) return null;
        return try self.cloneVisibilityRevokedDelete(ev);
    }

    fn buildVisibilityRevokedDeleteIfNeededResolved(
        self: *const RealtimeEngine,
        sub: *const ActiveSub,
        ev: ChangeEvent,
        resolved: *const security.RlsEngine.ResolvedEventPolicy,
        cur_sec_ver: u64,
        now_sec: i64,
    ) Allocator.Error!?ChangeEvent {
        if (ev.op != .update or ev.before_indexed_fields != .object) return null;
        if (!self.evalResolvedOutboundDoc(sub, resolved, ev.before_indexed_fields, cur_sec_ver, now_sec)) return null;
        return try self.cloneVisibilityRevokedDelete(ev);
    }

    fn cloneVisibilityRevokedDelete(self: *const RealtimeEngine, ev: ChangeEvent) Allocator.Error!ChangeEvent {
        const cf = try self.allocator.alloc([]const u8, ev.changed_fields.len);
        var cf_init: usize = 0;
        errdefer {
            for (cf[0..cf_init]) |s| self.allocator.free(s);
            self.allocator.free(cf);
        }
        for (ev.changed_fields, 0..) |s, i| {
            cf[i] = try self.allocator.dupe(u8, s);
            cf_init += 1;
        }
        const pid = try self.allocator.dupe(u8, ev.partition_id);
        errdefer self.allocator.free(pid);
        const mid = try self.allocator.dupe(u8, ev.mutation_id);
        errdefer self.allocator.free(mid);
        const rpath = try ev.record_path.clone(self.allocator);
        errdefer rpath.deinit(self.allocator);
        const before = try ev.before_indexed_fields.clone(self.allocator);
        return .{
            .partition_id = pid,
            .revision = ev.revision,
            .ordinal = ev.ordinal,
            .tx_id = ev.tx_id,
            .mutation_id = mid,
            .record_path = rpath,
            .op = .delete,
            .changed_fields = cf,
            .before_indexed_fields = before,
            .after_or_delta = .absent,
        };
    }

    const ResumeValidation = union(enum) {
        ok,
        resync: ResyncSignal,
        redacted_empty,
    };

    fn hasAuthorizedVisibilityForResume(
        self: *const RealtimeEngine,
        part_id: []const u8,
        target_path: Path,
        exact_get_target: bool,
        gc_floor: u64,
        cur_sec_ver: u64,
        ctx: AuthContext,
    ) anyerror!bool {
        if (self.isAuthExpired(ctx)) return false;

        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        const exp_opt = ctx.effectiveExpSec();

        // 0. For exact_path subscriptions, check canGet on the target record itself
        // because a policy may grant canGet without canList.
        if (exact_get_target) {
            if (try self.partition_engine.getEnvelopeDirect(part_id, target_path, null)) |rec| {
                defer rec.deinit(self.allocator);
                if (!rec.deleted and self.partition_engine.rls.canGet(rec.path, ctx, rec.payload, self.partition_engine.membership)) {
                    return true;
                }
            }
        }

        // 1. Scan a bounded window of retained journal events starting from gc_floor.
        if (ChangeJournal.scanFromBoundedCursor(
            self.allocator,
            self.partition_engine.lsm,
            part_id,
            gc_floor,
            null,
            null,
            .{
                .max_events = types.max_replay_events,
                .max_bytes = types.max_replay_bytes,
                .max_scanned_keys = types.max_replay_scanned_keys,
            },
        )) |probe_scan| {
            defer probe_scan.deinit(self.allocator);
            for (probe_scan.events) |ev| {
                const op: security.Operation = if (exact_get_target and ev.record_path.eql(target_path)) .get else .list;
                if (try security.sanitizeOutboundChangeEvent(
                    self.allocator,
                    self.partition_engine.rls,
                    op,
                    ev,
                    ctx,
                    ctx.security_version,
                    cur_sec_ver,
                    self.partition_engine.membership,
                    exp_opt,
                    now_sec,
                )) |sanitized| {
                    sanitized.deinit(self.allocator);
                    return true;
                }
            }
        } else |err| switch (err) {
            error.CursorExpired => {},
            else => return err,
        }

        // 2. Scan a bounded window of live records in part_id (up to 512 keys).
        const range = try storage_codec.encodeRecordPrefixRange(self.allocator, part_id, Path.root);
        defer range.deinit(self.allocator);
        var it = try self.partition_engine.lsm.iterator(range.start, range.end, null);
        defer it.deinit();

        var scanned: usize = 0;
        const max_probe_records: usize = 512;
        while (scanned < max_probe_records) {
            const kv = (try it.next()) orelse break;
            scanned += 1;
            const parsed = partition.partition_engine.decodeRecordKey(self.allocator, kv.key) catch continue;
            defer {
                self.allocator.free(parsed.partition_id);
                parsed.path.deinit(self.allocator);
            }
            const rec = storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value) catch continue;
            defer rec.deinit(self.allocator);
            if (rec.deleted) continue;
            if (self.partition_engine.rls.canList(rec.path, ctx, rec.payload, self.partition_engine.membership)) {
                return true;
            }
        }
        return false;
    }

    fn validateResumeCursor(
        self: *const RealtimeEngine,
        cur: Cursor,
        part_id: []const u8,
        target_path: Path,
        exact_get_target: bool,
        cur_epoch: u64,
        cur_sec_ver: u64,
        strict_sec_ver: bool,
        auth: ?AuthContext,
    ) anyerror!ResumeValidation {
        if (cur.database_epoch != cur_epoch) {
            return .{ .resync = .{
                .code = .force_resync,
                .reason = .epoch_changed,
                .message = "database_epoch changed; full resync required",
            } };
        }
        if (!std.mem.eql(u8, cur.partition_id, part_id)) {
            return .{ .resync = .{
                .code = .force_resync,
                .reason = .partition_moved,
                .message = "partition_id mismatch",
            } };
        }
        if (strict_sec_ver and cur.security_version < cur_sec_ver) {
            return .{ .resync = .{
                .code = .force_resync,
                .reason = .security_revoked,
                .message = "security_version changed; full resync required",
            } };
        }
        const cur_rev = try self.partition_engine.currentRevision(part_id, null);
        const gc_floor = try self.partition_engine.gcFloorRevision(part_id, null);
        const is_restricted_auth = if (auth) |a| !security.isAdminClaims(a) else false;
        if (cur.revision < gc_floor) {
            if (is_restricted_auth) {
                if (!try self.hasAuthorizedVisibilityForResume(part_id, target_path, exact_get_target, gc_floor, cur_sec_ver, auth.?)) {
                    return .redacted_empty;
                }
            }
            return .{ .resync = .{
                .code = .cursor_expired,
                .reason = .cursor_expired,
                .message = "change journal retention expired for cursor revision",
            } };
        }
        if (cur.revision > cur_rev) {
            if (is_restricted_auth) {
                if (!try self.hasAuthorizedVisibilityForResume(part_id, target_path, exact_get_target, gc_floor, cur_sec_ver, auth.?)) {
                    return .redacted_empty;
                }
            }
            return .{ .resync = .{
                .code = .force_resync,
                .reason = .epoch_changed,
                .message = "cursor revision ahead of partition state",
            } };
        }
        return .ok;
    }

    fn registerActiveSub(
        self: *RealtimeEngine,
        conn_id: u64,
        class: SubscriptionClass,
        class_a_kind: SubscriptionKind,
        target_path: Path,
        partition_id: []const u8,
        auth: ?AuthContext,
        sec_ver: u64,
        qhash: u64,
        start_rev: u64,
        shallow: bool,
        depth: ?u16,
        count_only: bool,
        filters: []const QueryFilter,
    ) anyerror!u64 {
        const sub_id = self.next_sub_id;
        self.next_sub_id += 1;

        try self.backpressure.addSubscription(conn_id, sub_id);
        errdefer self.backpressure.removeSubscription(sub_id);

        const sub = try self.allocator.create(ActiveSub);
        errdefer self.allocator.destroy(sub);

        const pdup = try target_path.clone(self.allocator);
        errdefer pdup.deinit(self.allocator);
        const pid_dup = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(pid_dup);
        const auth_dup = if (auth) |a| try a.clone(self.allocator) else null;
        errdefer if (auth_dup) |a| a.deinit(self.allocator);

        sub.* = .{
            .id = sub_id,
            .conn_id = conn_id,
            .class = class,
            .class_a_kind = class_a_kind,
            .target_path = pdup,
            .partition_id = pid_dup,
            .auth = auth_dup,
            .sub_security_version = sec_ver,
            .query_hash = qhash,
            .shallow = shallow,
            .depth = depth,
            .count_only = count_only,
            .last_revision = start_rev,
            .last_ordinal = std.math.maxInt(u32),
            .has_last_event = start_rev > 0,
        };

        try self.subs.put(self.allocator, sub_id, sub);
        errdefer _ = self.subs.remove(sub_id);

        const col_prefix = if (class == .class_a and class_a_kind == .exact_path)
            (target_path.parent() orelse Path.root)
        else
            target_path;

        try self.sub_index.registerSubscription(.{
            .sub_id = sub_id,
            .class = class,
            .partition_id = partition_id,
            .collection_prefix = col_prefix,
            .exact_path = if (class == .class_a and class_a_kind == .exact_path) target_path else null,
            .is_wide_wildcard = (class == .class_c and !shallow),
            .filters = filters,
        });

        return sub_id;
    }

    fn forceResyncViewSubscribers(self: *RealtimeEngine, sub_id: u64, reason: SubscribeResyncReason, message: []const u8) Allocator.Error!void {
        const view = self.view_maintainer.getViewForSub(sub_id) orelse return;
        try self.forceResyncViewSubscribersByViewId(view.view_id, reason, message);
    }

    fn forceResyncViewSubscribersByViewId(self: *RealtimeEngine, view_id: u64, reason: SubscribeResyncReason, message: []const u8) Allocator.Error!void {
        const view = self.view_maintainer.views.get(view_id) orelse return;
        const sids = try self.allocator.dupe(u64, view.subscribers.items);
        defer self.allocator.free(sids);
        for (sids) |target_sid| {
            _ = self.view_maintainer.detachClassB(target_sid);
            if (self.subs.get(target_sid)) |target_sub| {
                target_sub.clearDeliveredPaths(self.allocator);
            }
            _ = self.sub_index.unregisterSubscription(target_sid);
            _ = try self.backpressure.markForceResyncForSub(target_sid, .{
                .code = .force_resync,
                .reason = reason,
                .message = message,
            });
            try self.dirty_subs.put(self.allocator, target_sid, {});
        }
    }

    fn forceResyncViewSubscribersExcept(self: *RealtimeEngine, excluded_sub_id: u64, reason: SubscribeResyncReason, message: []const u8) Allocator.Error!void {
        const view = self.view_maintainer.getViewForSub(excluded_sub_id) orelse return;
        const sids = try self.allocator.dupe(u64, view.subscribers.items);
        defer self.allocator.free(sids);
        for (sids) |target_sid| {
            if (target_sid == excluded_sub_id) continue;
            _ = self.view_maintainer.detachClassB(target_sid);
            if (self.subs.get(target_sid)) |target_sub| {
                target_sub.clearDeliveredPaths(self.allocator);
            }
            _ = self.sub_index.unregisterSubscription(target_sid);
            _ = try self.backpressure.markForceResyncForSub(target_sid, .{
                .code = .force_resync,
                .reason = reason,
                .message = message,
            });
            try self.dirty_subs.put(self.allocator, target_sid, {});
        }
    }

    fn resolveTargetPartition(self: *const RealtimeEngine, target_path: Path) ![]u8 {
        return self.partition_engine.boundaries.resolveCollectionPartition(self.allocator, target_path);
    }

    fn onPartitionEvents(ptr: *anyopaque, events: []const ChangeEvent) void {
        const self: *RealtimeEngine = @ptrCast(@alignCast(ptr));
        self.ingestEvents(events) catch {};
    }
};

fn matchesClassATarget(target_path: Path, kind: SubscriptionKind, record_path: Path) bool {
    return switch (kind) {
        .exact_path => record_path.eql(target_path),
        .direct_collection => record_path.isDirectChildOf(target_path),
    };
}

fn matchesClassCTarget(sub: *const ActiveSub, record_path: Path) bool {
    if (!record_path.hasPrefix(sub.target_path) or record_path.eql(sub.target_path)) return false;
    const base_depth = sub.target_path.depth();
    if (sub.shallow) {
        return record_path.depth() == base_depth + 1;
    } else if (sub.depth) |md| {
        const d = record_path.depth();
        return d >= base_depth and (d - base_depth) <= md;
    }
    return true;
}

fn computeClassAHash(target_path: Path, kind: SubscriptionKind) u64 {
    var h = std.hash.Wyhash.init(0x5A44425F434C41);
    h.update(&.{@backingInt(kind)});
    h.update(target_path.bytes);
    return h.final();
}

test "RealtimeEngine integrates Class A/B/C, coalescing, revocation, and backpressure" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(909);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_unified", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 10 * std.time.ns_per_ms,
        .class_c_throttle_ns = 50 * std.time.ns_per_ms,
        .backpressure = .{ .max_pending_bytes = 4096 },
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "acme");
    try rt.registerConnection(2, "acme");

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };

    // Conn 1 subscribes to Class B top-2 posts; Conn 2 subscribes to same query (mutualized) + Class C count
    const q_top2 = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };
    const sub_b1 = try rt.subscribeClassB(1, q_top2, alice, null);
    defer sub_b1.deinit(testing.allocator);
    try testing.expect(sub_b1 == .ok);

    const sub_b2 = try rt.subscribeClassB(2, q_top2, alice, null);
    defer sub_b2.deinit(testing.allocator);
    try testing.expect(sub_b2 == .ok);
    try testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());

    const sub_c = try rt.subscribeClassC(2, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .count_only = true,
    }, alice, null);
    defer sub_c.deinit(testing.allocator);
    try testing.expect(sub_c == .ok);

    // Insert 3 posts
    for ([_]i64{ 10, 30, 20 }, 1..) |sc, i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "m-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc,
        }, alice)).deinit(testing.allocator);
    }

    const d1 = try rt.drainConnection(testing.allocator, 1);
    defer d1.deinit(testing.allocator);
    try testing.expect(d1.force_resync == null);
    try testing.expect(d1.items.len >= 3);

    // Enqueue a secret post, then revoke Alice BEFORE drainConnection!
    const secret_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 999 } },
    });
    defer secret_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "sys",
        .mutation_id = "m-sec",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_secret"),
        .payload = secret_doc,
    }, null)).deinit(testing.allocator);

    const rev_ev = try store.revokeMembership("acme", "alice");
    try rt.onRevocation(rev_ev);

    const d1_after = try rt.drainConnection(testing.allocator, 1);
    defer d1_after.deinit(testing.allocator);
    // Zero forbidden p_secret records delivered!
    for (d1_after.items) |it| {
        if (it.payload == .view_delta) {
            try testing.expect(!std.mem.eql(u8, "/orgs/acme/posts/p_secret", it.payload.view_delta.record_path.bytes));
        }
    }
}

test "RealtimeEngine Gate 2 repairs: projected RLS, Class C errors & wide-wildcard, Coalescer public->private" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(910);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_repairs", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");
    _ = try store.grantMembership("acme", "bob", "member");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_list = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_owner_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "owner", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 20 * std.time.ns_per_ms,
        .class_c_throttle_ns = 10 * std.time.ns_per_ms,
        .backpressure = .{ .max_pending_bytes = 16 * 1024 },
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "acme");
    try rt.registerConnection(2, "acme");

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };

    // 1. Seed p_existing (public) before subscribing
    const doc_pub = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "bob" } },
        .{ .key = "score", .value = .{ .int64 = 10 } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer doc_pub.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "seed-pub",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_existing"),
        .payload = doc_pub,
    }, bob)).deinit(testing.allocator);

    // 2. Class B with projection=["score"] (omits "owner" and "visibility"!)
    const sub_b = try rt.subscribeClassB(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "owner", .op = .eq, .value = .{ .string = "alice" } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
        .projection = &.{"score"},
    }, alice, null);
    defer sub_b.deinit(testing.allocator);
    try testing.expect(sub_b == .ok);

    // 3. Class A direct_collection with 20ms coalesce window
    const sub_a = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, alice, null);
    defer sub_a.deinit(testing.allocator);
    try testing.expect(sub_a == .ok);

    // 4. Class C wide-wildcard on /orgs/acme (policy is on child /orgs/$orgId/posts/$postId)
    const sub_c_wide = try rt.subscribeClassC(2, .{
        .collection_path = try Path.parse("/orgs/acme"),
        .shallow = false,
    }, alice, null);
    defer sub_c_wide.deinit(testing.allocator);
    try testing.expect(sub_c_wide == .ok);

    // 5. Class C unindexed query must propagate error.IndexRequired
    try testing.expectError(error.IndexRequired, rt.subscribeClassC(2, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "unindexed_col", .op = .eq, .value = .{ .string = "x" } }},
    }, alice, null));

    // Insert Alice's post -> must pass Class B RLS even though projection=["score"] strips "owner"
    const doc_alice = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "score", .value = .{ .int64 = 77 } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer doc_alice.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "a-post",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_alice"),
        .payload = doc_alice,
    }, alice)).deinit(testing.allocator);

    // Coalescer public -> private within 20ms window:
    // (a) p_burst inserted public at t=0, updated private at t=5ms -> purged cleanly!
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-pub",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_burst"),
        .payload = doc_pub,
    }, bob)).deinit(testing.allocator);

    const doc_priv = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "bob" } },
        .{ .key = "score", .value = .{ .int64 = 10 } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer doc_priv.deinit(testing.allocator);

    clock.advanceMs(5);
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-priv",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_burst"),
        .payload = doc_priv,
    }, bob)).deinit(testing.allocator);

    // (b) p_existing was in snapshot as public, now updated to private -> client receives .delete!
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "ex-priv",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_existing"),
        .payload = doc_priv,
    }, bob)).deinit(testing.allocator);

    clock.advanceMs(25);
    const d1 = try rt.drainConnection(testing.allocator, 1);
    defer d1.deinit(testing.allocator);

    var saw_alice_view_delta = false;
    var saw_p_burst = false;
    var saw_p_existing_delete = false;
    for (d1.items) |it| {
        switch (it.payload) {
            .view_delta => |vd| {
                if (std.mem.eql(u8, vd.record_path.bytes, "/orgs/acme/posts/p_alice")) {
                    saw_alice_view_delta = true;
                    try testing.expectEqual(Value.absent, vd.record.?.payload.getField("owner"));
                    try testing.expectEqual(@as(i64, 77), vd.record.?.payload.getField("score").int64);
                }
            },
            .change_event => |ev| {
                if (std.mem.eql(u8, ev.record_path.bytes, "/orgs/acme/posts/p_burst")) {
                    saw_p_burst = true;
                }
                if (std.mem.eql(u8, ev.record_path.bytes, "/orgs/acme/posts/p_existing")) {
                    try testing.expectEqual(model.ChangeOp.delete, ev.op);
                    try testing.expectEqual(Value.absent, ev.after_or_delta);
                    saw_p_existing_delete = true;
                }
            },
            .invalidate => {},
        }
    }
    try testing.expect(saw_alice_view_delta);
    try testing.expect(!saw_p_burst);
    try testing.expect(saw_p_existing_delete);

    // Wide-wildcard Class C signal delivered while Alice is member
    const d2 = try rt.drainConnection(testing.allocator, 2);
    defer d2.deinit(testing.allocator);
    try testing.expect(d2.items.len >= 1);
    try testing.expect(d2.items[0].payload == .invalidate);

    // Wide-wildcard Class C signal blocked after Alice is revoked
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-pub-2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_new_pub"),
        .payload = doc_pub,
    }, bob)).deinit(testing.allocator);
    _ = try store.revokeMembership("acme", "alice");
    const d2_rev = try rt.drainConnection(testing.allocator, 2);
    defer d2_rev.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), d2_rev.items.len);
}

test "RealtimeEngine O(matching) dirty_subs with 1000 idle subs and zero-leak unsubscribeConnection" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(3101);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_dirty_1k", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_status_prio",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "priority", .direction = .desc },
        },
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{
            .max_subscriptions_per_conn = 2048,
            .max_subscriptions_per_tenant = 4096,
        },
    });
    defer rt.deinit();
    try rt.attachListener();

    // Register 1,000 idle exact-path subscriptions across 10 connections
    for (1..11) |cid| {
        try rt.registerConnection(@intCast(cid), "acme");
    }
    var pbuf: [64]u8 = undefined;
    for (0..1000) |i| {
        const cid: u64 = @intCast((i % 10) + 1);
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/idle_{d}", .{i});
        const ack = try rt.subscribeClassA(cid, try Path.parse(pstr), .exact_path, null, null);
        defer ack.deinit(testing.allocator);
        try testing.expect(ack == .ok);
    }

    // Register 1 matching subscription on conn 99
    try rt.registerConnection(99, "acme");
    const target_ack = try rt.subscribeClassA(99, try Path.parse("/orgs/acme/posts/hot_target"), .exact_path, null, null);
    defer target_ack.deinit(testing.allocator);
    try testing.expect(target_ack == .ok);
    const hot_sub_id = target_ack.ok.subscription_id;

    // Also attach a Class B and Class C sub on conn 99 to test full unsubscribeConnection cleanup
    const b_ack = try rt.subscribeQuery(99, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "rare_tag" } }},
        .order_by = &.{.{ .field = "priority", .direction = .desc }},
        .limit = 5,
    }, null, null);
    defer b_ack.deinit(testing.allocator);
    try testing.expect(b_ack == .ok);

    const c_ack = try rt.subscribeQuery(99, .{
        .collection_path = try Path.parse("/orgs/other/posts"),
        .count_only = true,
    }, null, null);
    defer c_ack.deinit(testing.allocator);
    try testing.expect(c_ack == .ok);

    try testing.expectEqual(@as(usize, 1003), rt.activeCount());

    // Mutate ONLY /orgs/acme/posts/hot_target
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "priority", .value = .{ .int64 = 10 } },
        .{ .key = "status", .value = .{ .string = "active" } },
    });
    defer doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "writer",
        .mutation_id = "m-hot-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/hot_target"),
        .payload = doc,
    }, null)).deinit(testing.allocator);

    // takeDirtySubscriptionIds MUST return ONLY the 1 matching subscription!
    const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
    defer testing.allocator.free(dirty);
    try testing.expectEqual(@as(usize, 1), dirty.len);
    try testing.expectEqual(hot_sub_id, dirty[0]);

    // Subsequent takeDirtySubscriptionIds is empty
    const dirty2 = try rt.takeDirtySubscriptionIds(testing.allocator);
    defer testing.allocator.free(dirty2);
    try testing.expectEqual(@as(usize, 0), dirty2.len);

    // drainSubscriptionEvents returns the delta with conn_id = 99 attached
    const batch = try rt.drainSubscriptionEvents(testing.allocator, hot_sub_id);
    defer batch.deinit(testing.allocator);
    try testing.expectEqual(hot_sub_id, batch.sub_id);
    try testing.expectEqual(@as(u64, 99), batch.conn_id);
    try testing.expectEqual(SubscriptionClass.class_a, batch.class);
    try testing.expectEqual(@as(usize, 1), batch.events.len);
    try testing.expectEqualStrings("/orgs/acme/posts/hot_target", batch.events[0].record_path.bytes);
    try testing.expectEqual(@as(usize, 0), rt.pendingSocketBytes());

    // Mutate hot_target again to populate dirty_subs, then unsubscribeConnection(99) -> 0 leaks & clean removal
    (try pe.mutate(.{
        .client_id = "writer",
        .mutation_id = "m-hot-2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/hot_target"),
        .payload = doc,
    }, null)).deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), rt.dirtySubsCount());

    rt.unsubscribeConnection(99);
    try testing.expectEqual(@as(usize, 0), rt.dirtySubsCount());
    try testing.expectEqual(@as(usize, 1000), rt.activeCount());
    try testing.expectEqual(@as(usize, 0), rt.sharedViewsCount());
    try testing.expectEqual(@as(usize, 0), rt.pendingSocketBytes());
}

test "RealtimeEngine Class B filtered+sorted+limited top-5 live query (insert, update, eviction, promotion, suppression)" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(3102);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_class_b_top5", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_status_prio_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "status", .direction = .asc },
            .{ .name = "priority", .direction = .desc },
        },
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    // Subscribe: where status == "open" orderBy priority desc limit 5
    const sub_res = try rt.subscribeQuery(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .order_by = &.{.{ .field = "priority", .direction = .desc }},
        .limit = 5,
    }, null, null);
    defer sub_res.deinit(testing.allocator);
    try testing.expect(sub_res == .ok);
    const sid = sub_res.ok.subscription_id;
    try testing.expectEqual(SubscriptionClass.class_b, sub_res.ok.class);

    // 1. Insert 5 open items with priorities 10, 20, 30, 40, 50
    for ([_]i64{ 10, 20, 30, 40, 50 }, 1..) |prio, idx| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/t{d}", .{idx});
        const mstr = try std.fmt.bufPrint(&mbuf, "ins-{d}", .{idx});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "priority", .value = .{ .int64 = prio } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "w",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    {
        const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
        defer testing.allocator.free(dirty);
        try testing.expectEqual(@as(usize, 1), dirty.len);
        const batch = try rt.drainSubscriptionEvents(testing.allocator, sid);
        defer batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 5), batch.view_deltas.len);
        for (batch.view_deltas) |vd| try testing.expectEqual(ViewDeltaKind.enter, vd.kind);
    }

    // 2. Non-matching write (status == "closed", priority == 999) MUST be suppressed!
    {
        const closed_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "priority", .value = .{ .int64 = 999 } },
            .{ .key = "status", .value = .{ .string = "closed" } },
        });
        defer closed_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "w",
            .mutation_id = "closed-999",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/t_closed"),
            .payload = closed_doc,
        }, null)).deinit(testing.allocator);

        const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
        defer testing.allocator.free(dirty);
        try testing.expectEqual(@as(usize, 0), dirty.len);
    }

    // 3. Low-priority open item (priority == 5, below min top-5 == 10) MUST be suppressed!
    {
        const low_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "priority", .value = .{ .int64 = 5 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer low_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "w",
            .mutation_id = "open-5",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/t_low"),
            .payload = low_doc,
        }, null)).deinit(testing.allocator);

        const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
        defer testing.allocator.free(dirty);
        try testing.expectEqual(@as(usize, 0), dirty.len);
    }

    // 4. High-priority open item (priority == 60) -> evicts t1 (priority 10) and enters at rank 0!
    {
        const high_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "priority", .value = .{ .int64 = 60 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer high_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "w",
            .mutation_id = "open-60",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/t_high"),
            .payload = high_doc,
        }, null)).deinit(testing.allocator);

        const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
        defer testing.allocator.free(dirty);
        try testing.expectEqual(@as(usize, 1), dirty.len);

        const batch = try rt.drainSubscriptionEvents(testing.allocator, sid);
        defer batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 2), batch.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.exit, batch.view_deltas[0].kind);
        try testing.expectEqualStrings("/orgs/acme/posts/t1", batch.view_deltas[0].record_path.bytes);
        try testing.expectEqual(ViewDeltaKind.enter, batch.view_deltas[1].kind);
        try testing.expectEqualStrings("/orgs/acme/posts/t_high", batch.view_deltas[1].record_path.bytes);
        try testing.expectEqual(@as(?usize, 0), batch.view_deltas[1].new_rank);

        // Verify wire ChangeEvent conversion: exit -> .view_exit (absent payload), enter -> .insert
        const wire_evs = try batch.toWireChangeEvents(testing.allocator, "acme");
        defer {
            for (wire_evs) |ev| ev.deinit(testing.allocator);
            testing.allocator.free(wire_evs);
        }
        try testing.expectEqual(@as(usize, 2), wire_evs.len);
        try testing.expectEqual(model.ChangeOp.view_exit, wire_evs[0].op);
        try testing.expectEqual(Value.absent, wire_evs[0].after_or_delta);
        try testing.expectEqual(model.ChangeOp.insert, wire_evs[1].op);
        try testing.expectEqual(@as(i64, 60), wire_evs[1].after_or_delta.getField("priority").int64);
    }

    // 5. Update t2 (priority 20 -> 55) -> updates in place and moves to rank 1!
    {
        const upd_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "priority", .value = .{ .int64 = 55 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer upd_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "w",
            .mutation_id = "upd-t2",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/t2"),
            .payload = upd_doc,
        }, null)).deinit(testing.allocator);

        const batch = try rt.drainSubscriptionEvents(testing.allocator, sid);
        defer batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), batch.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.update, batch.view_deltas[0].kind);
        try testing.expectEqualStrings("/orgs/acme/posts/t2", batch.view_deltas[0].record_path.bytes);
        try testing.expectEqual(@as(?usize, 1), batch.view_deltas[0].new_rank);
    }

    // 6. Close t_high (status -> "closed") -> t_high exits AND t1 (priority 10) is promoted back into top-5!
    {
        const close_high = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "priority", .value = .{ .int64 = 60 } },
            .{ .key = "status", .value = .{ .string = "closed" } },
        });
        defer close_high.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "w",
            .mutation_id = "close-high",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/t_high"),
            .payload = close_high,
        }, null)).deinit(testing.allocator);

        const batch = try rt.drainSubscriptionEvents(testing.allocator, sid);
        defer batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 2), batch.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.exit, batch.view_deltas[0].kind);
        try testing.expectEqualStrings("/orgs/acme/posts/t_high", batch.view_deltas[0].record_path.bytes);
        try testing.expectEqual(ViewDeltaKind.refill, batch.view_deltas[1].kind);
        try testing.expectEqualStrings("/orgs/acme/posts/t1", batch.view_deltas[1].record_path.bytes);
    }
}

test "RealtimeEngine Class B/C RLS revocation and unauthorized field redaction via drainSubscriptionEvents" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(3103);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_rls_bc", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");
    _ = try store.grantMembership("acme", "bob", "member");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_list = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .class_c_throttle_ns = 0,
    });
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };

    // Class B projected subscription (projection = ["score"] omits internal "secret_note" / "owner" / "visibility")
    const sub_b = try rt.subscribeClassB(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
        .projection = &.{"score"},
    }, alice, null);
    defer sub_b.deinit(testing.allocator);
    try testing.expect(sub_b == .ok);
    const sid_b = sub_b.ok.subscription_id;

    // Class C count_only subscription for Alice
    const sub_c = try rt.subscribeClassC(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .count_only = true,
    }, alice, null);
    defer sub_c.deinit(testing.allocator);
    try testing.expect(sub_c == .ok);
    const sid_c = sub_c.ok.subscription_id;

    // 1. Bob inserts a private post -> Alice MUST NOT receive anything on Class B or Class C!
    const bob_priv = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "bob" } },
        .{ .key = "score", .value = .{ .int64 = 500 } },
        .{ .key = "secret_note", .value = .{ .string = "top-secret-bob" } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer bob_priv.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-priv-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_bob_priv"),
        .payload = bob_priv,
    }, bob)).deinit(testing.allocator);

    {
        const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
        defer testing.allocator.free(dirty);
        try testing.expectEqual(@as(usize, 0), dirty.len);
    }

    // 2. Bob inserts a public post -> Alice receives ONLY projected "score" (no "secret_note", no full_payload!)
    const bob_pub = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "bob" } },
        .{ .key = "score", .value = .{ .int64 = 100 } },
        .{ .key = "secret_note", .value = .{ .string = "unprojected-internal" } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer bob_pub.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-pub-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_bob_pub"),
        .payload = bob_pub,
    }, bob)).deinit(testing.allocator);

    {
        const b_batch = try rt.drainSubscriptionEvents(testing.allocator, sid_b);
        defer b_batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), b_batch.view_deltas.len);
        const vd = b_batch.view_deltas[0];
        try testing.expectEqual(ViewDeltaKind.enter, vd.kind);
        // Internal full_payload MUST be stripped before delivery!
        try testing.expect(vd.full_payload == null);
        // Only projected field "score" present; "secret_note" and "owner" redacted!
        try testing.expectEqual(@as(i64, 100), vd.record.?.payload.getField("score").int64);
        try testing.expectEqual(Value.absent, vd.record.?.payload.getField("secret_note"));
        try testing.expectEqual(Value.absent, vd.record.?.payload.getField("owner"));

        // Wire ChangeEvent conversion also redacts unprojected fields & has absent before_indexed_fields
        const wire_evs = try b_batch.toWireChangeEvents(testing.allocator, "acme");
        defer {
            for (wire_evs) |ev| ev.deinit(testing.allocator);
            testing.allocator.free(wire_evs);
        }
        try testing.expectEqual(@as(usize, 1), wire_evs.len);
        try testing.expectEqual(Value.absent, wire_evs[0].before_indexed_fields);
        try testing.expectEqual(Value.absent, wire_evs[0].after_or_delta.getField("secret_note"));
        try testing.expectEqual(@as(i64, 100), wire_evs[0].after_or_delta.getField("score").int64);

        const c_batch = try rt.drainSubscriptionEvents(testing.allocator, sid_c);
        defer c_batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), c_batch.invalidates.len);
        try testing.expect(c_batch.invalidates[0].trigger_doc == null);
    }

    // 3. Bob flips p_bob_pub from public -> private -> Alice receives .exit / .delete with NO payload!
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-flip-priv",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_bob_pub"),
        .payload = bob_priv,
    }, bob)).deinit(testing.allocator);

    {
        const b_batch = try rt.drainSubscriptionEvents(testing.allocator, sid_b);
        defer b_batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), b_batch.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.exit, b_batch.view_deltas[0].kind);
        try testing.expect(b_batch.view_deltas[0].record == null);
        try testing.expect(b_batch.view_deltas[0].full_payload == null);
    }

    // 4. Enqueue another public post, then REVOKE Alice's membership BEFORE drainSubscriptionEvents!
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-pub-2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_after_revoke"),
        .payload = bob_pub,
    }, bob)).deinit(testing.allocator);

    const rev_ev = try store.revokeMembership("acme", "alice");
    try rt.onRevocation(rev_ev);

    {
        const b_rev = try rt.drainSubscriptionEvents(testing.allocator, sid_b);
        defer b_rev.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), b_rev.view_deltas.len);

        const c_rev = try rt.drainSubscriptionEvents(testing.allocator, sid_c);
        defer c_rev.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), c_rev.invalidates.len);
    }
}

test "RealtimeEngine subscribeQuery supports or_groups and fulltext live Class B views" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(3104);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_or_ft", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    // Allow dev-mode unindexed scan threshold so both or_groups and fulltext can run directly
    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .default_budget = .{ .unindexed_scan_threshold = 1000 },
    });
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const grp1 = [_]QueryFilter{.{ .field = "tag", .op = .eq, .value = .{ .string = "urgent" } }};
    const grp2 = [_]QueryFilter{.{ .field = "tag", .op = .eq, .value = .{ .string = "pinned" } }};
    const or_groups = [_][]const QueryFilter{ &grp1, &grp2 };

    const sub_res = try rt.subscribeQuery(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .or_groups = &or_groups,
        .fulltext = .{ .field = "body", .text = "zig database", .match_mode = .all_terms },
        .order_by = &.{.{ .field = "priority", .direction = .desc }},
        .limit = 5,
    }, null, null);
    defer sub_res.deinit(testing.allocator);
    try testing.expect(sub_res == .ok);
    const sid = sub_res.ok.subscription_id;

    // 1. Matches or_groups ("urgent") AND fulltext ("zig database") -> enters!
    const doc_match = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Building a blazing fast Zig realtime database engine" } },
        .{ .key = "priority", .value = .{ .int64 = 10 } },
        .{ .key = "tag", .value = .{ .string = "urgent" } },
    });
    defer doc_match.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "w",
        .mutation_id = "m-match",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc_match,
    }, null)).deinit(testing.allocator);

    // 2. Matches fulltext but fails or_groups ("normal") -> suppressed!
    const doc_wrong_tag = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Zig database notes" } },
        .{ .key = "priority", .value = .{ .int64 = 99 } },
        .{ .key = "tag", .value = .{ .string = "normal" } },
    });
    defer doc_wrong_tag.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "w",
        .mutation_id = "m-wrong-tag",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = doc_wrong_tag,
    }, null)).deinit(testing.allocator);

    // 3. Matches or_groups ("pinned") but fails fulltext (missing "database") -> suppressed!
    const doc_wrong_ft = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Zig compiler tips" } },
        .{ .key = "priority", .value = .{ .int64 = 88 } },
        .{ .key = "tag", .value = .{ .string = "pinned" } },
    });
    defer doc_wrong_ft.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "w",
        .mutation_id = "m-wrong-ft",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p3"),
        .payload = doc_wrong_ft,
    }, null)).deinit(testing.allocator);

    const batch = try rt.drainSubscriptionEvents(testing.allocator, sid);
    defer batch.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), batch.view_deltas.len);
    try testing.expectEqual(ViewDeltaKind.enter, batch.view_deltas[0].kind);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", batch.view_deltas[0].record_path.bytes);
}

test "ChangeOp.view_exit, ChangeOp.view_invalidate, Class C wire events, and outbound payload stripping" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(4008);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_c8_ops", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "auth != null",
        .can_list = "auth != null",
        .can_create = "auth != null",
        .can_update = "auth != null",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_status",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{ .class_c_throttle_ns = 0 });
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    // Subscribe Class B filtered view (status == "open") and Class C count_only view
    const sub_b = try rt.subscribeQuery(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
        .limit = 10,
    }, null, null);
    defer sub_b.deinit(testing.allocator);
    try testing.expect(sub_b == .ok);

    const sub_c = try rt.subscribeQuery(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .count_only = true,
    }, null, null);
    defer sub_c.deinit(testing.allocator);
    try testing.expect(sub_c == .ok);

    // 1. Insert open post -> Class B gets .insert, Class C gets .view_invalidate targeting /orgs/acme/posts
    const open_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
    });
    defer open_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = open_doc,
    }, null)).deinit(testing.allocator);

    {
        const b_batch = try rt.drainSubscriptionEvents(testing.allocator, sub_b.ok.subscription_id);
        defer b_batch.deinit(testing.allocator);
        const b_wire = try b_batch.toWireChangeEvents(testing.allocator, "acme");
        defer {
            for (b_wire) |ev| ev.deinit(testing.allocator);
            testing.allocator.free(b_wire);
        }
        try testing.expectEqual(@as(usize, 1), b_wire.len);
        try testing.expectEqual(model.ChangeOp.insert, b_wire[0].op);

        const c_batch = try rt.drainSubscriptionEvents(testing.allocator, sub_c.ok.subscription_id);
        defer c_batch.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), c_batch.invalidates.len);
        const c_wire = try c_batch.toWireChangeEvents(testing.allocator, "acme");
        defer {
            for (c_wire) |ev| ev.deinit(testing.allocator);
            testing.allocator.free(c_wire);
        }
        try testing.expectEqual(@as(usize, 1), c_wire.len);
        try testing.expectEqual(model.ChangeOp.view_invalidate, c_wire[0].op);
        try testing.expectEqual(@as(u8, 4), @backingInt(c_wire[0].op));
        try testing.expectEqualStrings("/orgs/acme/posts", c_wire[0].record_path.bytes);
        try testing.expectEqual(Value.absent, c_wire[0].after_or_delta);
        try testing.expectEqual(Value.absent, c_wire[0].before_indexed_fields);
    }

    // 2. Update p1 to status="closed" -> doc still exists, exits Class B view with ChangeOp.view_exit (3), NOT .delete!
    const closed_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "closed" } },
    });
    defer closed_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = closed_doc,
    }, null)).deinit(testing.allocator);

    {
        const b_batch = try rt.drainSubscriptionEvents(testing.allocator, sub_b.ok.subscription_id);
        defer b_batch.deinit(testing.allocator);
        const b_wire = try b_batch.toWireChangeEvents(testing.allocator, "acme");
        defer {
            for (b_wire) |ev| ev.deinit(testing.allocator);
            testing.allocator.free(b_wire);
        }
        try testing.expectEqual(@as(usize, 1), b_wire.len);
        try testing.expectEqual(model.ChangeOp.view_exit, b_wire[0].op);
        try testing.expectEqual(@as(u8, 3), @backingInt(b_wire[0].op));
        try testing.expectEqualStrings("/orgs/acme/posts/p1", b_wire[0].record_path.bytes);
        try testing.expectEqual(Value.absent, b_wire[0].after_or_delta);
    }

    // 3. sanitizeOutboundChangeEvent strips payloads on .view_exit and .view_invalidate
    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };
    const leaky_exit = ChangeEvent{
        .partition_id = "acme",
        .revision = 2,
        .ordinal = 0,
        .tx_id = 0,
        .mutation_id = "",
        .record_path = try Path.parse("/orgs/acme/posts/p1"),
        .op = .view_exit,
        .changed_fields = &.{},
        .before_indexed_fields = open_doc,
        .after_or_delta = closed_doc,
    };
    const sanitized = (try security.sanitizeOutboundChangeEvent(
        testing.allocator,
        &rls,
        .list,
        leaky_exit,
        alice,
        1,
        1,
        null,
        null,
        null,
    )).?;
    defer sanitized.deinit(testing.allocator);
    try testing.expectEqual(model.ChangeOp.view_exit, sanitized.op);
    try testing.expectEqual(Value.absent, sanitized.before_indexed_fields);
    try testing.expectEqual(Value.absent, sanitized.after_or_delta);
}

test "RealtimeEngine O(N) connection-grouped drain for 1000 dirty subs on 1 connection resets byte quotas" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(4242);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_1k_drain", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .backpressure = .{
            .max_pending_bytes = 64 * 1024 * 1024,
            .max_tenant_pending_bytes = 64 * 1024 * 1024,
            .max_subscriptions_per_conn = 2000,
            .max_subscriptions_per_tenant = 2000,
        },
    });
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const col = try Path.parse("/orgs/acme/posts");
    const n_subs: usize = 1000;
    for (0..n_subs) |_| {
        const ack = try rt.subscribeClassA(1, col, .direct_collection, null, null);
        defer ack.deinit(testing.allocator);
        try testing.expect(ack == .ok);
    }

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "fanout-broadcast" } },
    });
    defer doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-1k",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc,
    }, null)).deinit(testing.allocator);

    try testing.expect(rt.pendingSocketBytes() > 0);
    try testing.expect(rt.backpressure.connectionPendingBytes(1) > 0);
    try testing.expect(rt.backpressure.tenantPendingBytes("acme") > 0);

    // 1. drainDirtyConnections deduplicates 1,000 dirty subs down to 1 dirty connection
    const dirty_conns = try rt.drainDirtyConnections(testing.allocator);
    defer testing.allocator.free(dirty_conns);
    try testing.expectEqual(@as(usize, 1), dirty_conns.len);
    try testing.expectEqual(@as(u64, 1), dirty_conns[0]);
    try testing.expectEqual(@as(usize, 0), rt.dirtySubsCount());

    // 2. drainConnectionEvents drains all 1,000 sub batches in a single O(M) pass and resets all byte quotas to 0!
    const batches = try rt.drainConnectionEvents(testing.allocator, 1);
    defer {
        for (batches) |b| b.deinit(testing.allocator);
        testing.allocator.free(batches);
    }
    try testing.expectEqual(n_subs, batches.len);
    for (batches) |b| {
        try testing.expectEqual(@as(u64, 1), b.conn_id);
        try testing.expectEqual(@as(usize, 1), b.events.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", b.events[0].record_path.bytes);
    }

    try testing.expectEqual(@as(usize, 0), rt.pendingSocketBytes());
    try testing.expectEqual(@as(usize, 0), rt.backpressure.connectionPendingBytes(1));
    try testing.expectEqual(@as(usize, 0), rt.backpressure.tenantPendingBytes("acme"));
}

test "RealtimeEngine Class C 16 count subscriptions with 64 KiB docs never bypass memory budget" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(4243);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_class_c_mem", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .class_c_throttle_ns = 0,
        .backpressure = .{
            .max_pending_bytes = 128 * 1024,
            .max_tenant_pending_bytes = 512 * 1024,
            .max_subscriptions_per_conn = 64,
            .max_subscriptions_per_tenant = 64,
        },
    });
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const col = try Path.parse("/orgs/acme/posts");
    for (0..16) |_| {
        const ack = try rt.subscribeClassC(1, .{
            .collection_path = col,
            .count_only = true,
        }, null, null);
        defer ack.deinit(testing.allocator);
        try testing.expect(ack == .ok);
    }

    const blob = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'X');
    const big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "payload", .value = .{ .string = blob } },
    });
    defer big_doc.deinit(testing.allocator);

    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-big-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = big_doc,
    }, null)).deinit(testing.allocator);

    // trigger_doc is NOT retained by Class C invalidations, so pending bytes remain tiny (well below 4 KiB)
    try testing.expect(rt.pendingSocketBytes() > 0);
    try testing.expect(rt.pendingSocketBytes() < 4096);

    const batches = try rt.drainConnectionEvents(testing.allocator, 1);
    defer {
        for (batches) |b| b.deinit(testing.allocator);
        testing.allocator.free(batches);
    }
    try testing.expectEqual(@as(usize, 16), batches.len);
    for (batches) |b| {
        try testing.expectEqual(@as(usize, 1), b.invalidates.len);
        try testing.expect(b.invalidates[0].trigger_doc == null);
    }
    try testing.expectEqual(@as(usize, 0), rt.pendingSocketBytes());
}

test "Downgraded Class B subscription detaches from stale SharedView and never leaks future private view_exit paths" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(4244);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_class_b_downgrade", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    // Only callers with `auth.claims.role == 'reader'` can list/get private posts
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.visibility == 'public' || auth.claims.role == 'reader'",
        .can_list = "record.visibility == 'public' || auth.claims.role == 'reader'",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "true",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");
    try rt.registerConnection(2, "acme");

    const reader_claims_v1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "reader" } },
        .{ .key = "exp", .value = .{ .int64 = 1_700_000_600 } },
        .{ .key = "iat", .value = .{ .int64 = 1_700_000_000 } },
        .{ .key = "jti", .value = .{ .string = "tok-1" } },
    });
    defer reader_claims_v1.deinit(testing.allocator);
    const reader_v1 = AuthContext{ .uid = "alice", .claims = reader_claims_v1, .authenticated = true, .exp_sec = 1_700_000_600 };

    const reader_claims_v2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "reader" } },
        .{ .key = "exp", .value = .{ .int64 = 1_700_001_200 } },
        .{ .key = "iat", .value = .{ .int64 = 1_700_000_600 } },
        .{ .key = "nbf", .value = .{ .int64 = 1_700_000_500 } },
        .{ .key = "jti", .value = .{ .string = "tok-2" } },
        .{ .key = "auth_time", .value = .{ .int64 = 1_700_000_000 } },
    });
    defer reader_claims_v2.deinit(testing.allocator);
    const reader_v2 = AuthContext{ .uid = "alice", .claims = reader_claims_v2, .authenticated = true, .exp_sec = 1_700_001_200 };

    const guest_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "guest" } },
        .{ .key = "exp", .value = .{ .int64 = 1_700_001_800 } },
        .{ .key = "jti", .value = .{ .string = "tok-3" } },
    });
    defer guest_claims.deinit(testing.allocator);
    const guest = AuthContext{ .uid = "alice", .claims = guest_claims, .authenticated = true, .exp_sec = 1_700_001_800 };

    // Sanity check authClaimsEquivalent: ephemeral JWT fields ignored, role change detected
    try testing.expect(RealtimeEngine.authClaimsEquivalent(reader_v1, reader_v2));
    try testing.expect(!RealtimeEngine.authClaimsEquivalent(reader_v1, guest));

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 1,
    };

    // Conn 1 (target) and Conn 2 (sibling keeping the SharedView alive!) both subscribe as role="reader"
    const sub1 = try rt.subscribeClassB(1, q, reader_v1, null);
    defer sub1.deinit(testing.allocator);
    try testing.expect(sub1 == .ok);
    const sid1 = sub1.ok.subscription_id;

    const sub2 = try rt.subscribeClassB(2, q, reader_v1, null);
    defer sub2.deinit(testing.allocator);
    try testing.expect(sub2 == .ok);
    const sid2 = sub2.ok.subscription_id;
    try testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());

    // 1. Routine JWT refresh (only exp/iat/nbf/jti/auth_time changed) MUST keep Class B attached with no resync
    try testing.expect(try rt.rebindSubscriptionAuth(sid1, reader_v2));
    try testing.expect(!rt.subNeedsResync(sid1));
    try testing.expect(rt.view_maintainer.getViewForSub(sid1) != null);

    // 2. Downgrade Conn 1 from role="reader" -> role="guest" (same uid "alice"):
    //    MUST immediately detach sid1 from SharedView and arm FORCE_RESYNC (.security_revoked)!
    try testing.expect(try rt.rebindSubscriptionAuth(sid1, guest));
    try testing.expect(rt.subNeedsResync(sid1));
    try testing.expect(rt.view_maintainer.getViewForSub(sid1) == null);
    // Sibling Conn 2 still keeps the SharedView alive
    try testing.expect(rt.view_maintainer.getViewForSub(sid2) != null);

    // First drain delivers mandatory FORCE_RESYNC (.security_revoked) with zero deltas
    {
        const b1 = try rt.drainSubscriptionEvents(testing.allocator, sid1);
        defer b1.deinit(testing.allocator);
        try testing.expect(b1.resync != null);
        try testing.expectEqual(ErrorCode.force_resync, b1.resync.?.code);
        try testing.expectEqual(SubscribeResyncReason.security_revoked, b1.resync.?.reason);
        try testing.expectEqual(@as(usize, 0), b1.view_deltas.len);
        try testing.expectEqual(@as(usize, 0), b1.events.len);
    }

    // 3. Insert a high-score PRIVATE record (enters the old SharedView) and then delete/evict it
    //    so the old SharedView emits a `view_exit` carrying `/orgs/acme/posts/secret-salary-42`!
    const private_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 999 } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer private_doc.deinit(testing.allocator);

    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-priv-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/secret-salary-42"),
        .payload = private_doc,
    }, null)).deinit(testing.allocator);

    // Evict via higher-scoring public record AND delete private record
    const public_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 2000 } },
        .{ .key = "visibility", .value = .{ .string = "public" } },
    });
    defer public_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-pub-evict",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/pub-top"),
        .payload = public_doc,
    }, null)).deinit(testing.allocator);

    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-priv-del",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/secret-salary-42"),
    }, null)).deinit(testing.allocator);

    // Authorized sibling (sid2, still role="reader") DID see enter + exit on the SharedView
    {
        const b2 = try rt.drainSubscriptionEvents(testing.allocator, sid2);
        defer b2.deinit(testing.allocator);
        try testing.expect(b2.view_deltas.len >= 2);
        var saw_exit = false;
        for (b2.view_deltas) |vd| {
            if (vd.kind == .exit and std.mem.eql(u8, vd.record_path.bytes, "/orgs/acme/posts/secret-salary-42")) {
                saw_exit = true;
            }
        }
        try testing.expect(saw_exit);
    }

    // Downgraded subscriber (sid1, role="guest") MUST receive ZERO view_exit or private record paths!
    {
        const b1_after = try rt.drainSubscriptionEvents(testing.allocator, sid1);
        defer b1_after.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), b1_after.view_deltas.len);
        try testing.expectEqual(@as(usize, 0), b1_after.events.len);
        try testing.expectEqual(@as(usize, 0), b1_after.invalidates.len);
    }
}

test "RealtimeEngine redacts cursor.revision on empty authenticated Class A/B/C subscribes and hardens resume probes while preserving live deltas" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(9911);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_redact", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/posts/$postId", "orgId", false, null, 0);
    try boundaries.addRule("/orgs/$orgId/logs/$logId", "orgId", false, null, 0);

    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("victim", "alice", "member");
    _ = try store.grantMembership("other", "bob", "member");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/logs/$logId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .class_c_throttle_ns = 0,
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "u:alice");
    try rt.registerConnection(2, "u:bob");

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = empty_claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = empty_claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };

    // Seed 5 victim documents (cur_rev = 5 on partition "victim")
    for (1..6) |i| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/victim/posts/p{d}", .{i});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "vm{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice)).deinit(testing.allocator);
    }
    const victim_rev = try pe.currentRevision("victim", null);
    try testing.expectEqual(@as(u64, 5), victim_rev);

    // Advance gc_floor on victim to 3
    try pe.advanceGcFloor("victim", 3);

    // 1. Unauthorized Bob fresh Class A exact_path (existing & nonexistent) -> cursor.revision == 0!
    {
        const s1 = try rt.subscribeClassA(2, try Path.parse("/orgs/victim/posts/p1"), .exact_path, bob, null);
        defer s1.deinit(testing.allocator);
        try testing.expect(s1 == .ok);
        try testing.expectEqual(@as(usize, 0), s1.ok.snapshot.len);
        try testing.expectEqual(@as(usize, 0), s1.ok.deltas.len);
        try testing.expectEqual(@as(u64, 0), s1.ok.cursor.revision);
        _ = rt.unsubscribe(s1.ok.subscription_id);

        const s2 = try rt.subscribeClassA(2, try Path.parse("/orgs/victim/posts/probe"), .exact_path, bob, null);
        defer s2.deinit(testing.allocator);
        try testing.expect(s2 == .ok);
        try testing.expectEqual(@as(usize, 0), s2.ok.snapshot.len);
        try testing.expectEqual(@as(u64, 0), s2.ok.cursor.revision);
        _ = rt.unsubscribe(s2.ok.subscription_id);
    }

    // 2. Unauthorized Bob fresh Class A direct_collection -> cursor.revision == 0!
    {
        const s = try rt.subscribeClassA(2, try Path.parse("/orgs/victim/posts"), .direct_collection, bob, null);
        defer s.deinit(testing.allocator);
        try testing.expect(s == .ok);
        try testing.expectEqual(@as(usize, 0), s.ok.snapshot.len);
        try testing.expectEqual(@as(u64, 0), s.ok.cursor.revision);
        _ = rt.unsubscribe(s.ok.subscription_id);
    }

    // 3. Unauthorized Bob fresh Class B and Class C -> cursor.revision == 0!
    {
        const q_b = QueryAst{
            .collection_path = try Path.parse("/orgs/victim/posts"),
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 3,
        };
        const sb = try rt.subscribeClassB(2, q_b, bob, null);
        defer sb.deinit(testing.allocator);
        try testing.expect(sb == .ok);
        try testing.expectEqual(@as(usize, 0), sb.ok.snapshot.len);
        try testing.expectEqual(@as(usize, 0), sb.ok.view_deltas.len);
        try testing.expectEqual(@as(u64, 0), sb.ok.cursor.revision);
        _ = rt.unsubscribe(sb.ok.subscription_id);

        const q_c = QueryAst{
            .collection_path = try Path.parse("/orgs/victim/posts"),
            .count_only = true,
        };
        const sc = try rt.subscribeClassC(2, q_c, bob, null);
        defer sc.deinit(testing.allocator);
        try testing.expect(sc == .ok);
        try testing.expectEqual(@as(usize, 0), sc.ok.count);
        try testing.expectEqual(@as(u64, 0), sc.ok.cursor.revision);
        _ = rt.unsubscribe(sc.ok.subscription_id);
    }

    // 4. Unauthorized Bob resumed Class A with 0 authorized deltas does NOT advance cursor.revision
    //    and probing cur.revision < gc_floor or > cur_rev does NOT oracle gc_floor/cur_rev!
    {
        const cur_in_window = Cursor{
            .database_epoch = pe.databaseEpoch(),
            .partition_id = "victim",
            .revision = 4,
            .query_hash = 0,
            .security_version = tracker.currentVersion(),
        };
        const r_win = try rt.subscribeClassA(2, try Path.parse("/orgs/victim/posts"), .direct_collection, bob, cur_in_window);
        defer r_win.deinit(testing.allocator);
        try testing.expect(r_win == .ok);
        try testing.expectEqual(@as(usize, 0), r_win.ok.deltas.len);
        try testing.expectEqual(@as(u64, 4), r_win.ok.cursor.revision);
        _ = rt.unsubscribe(r_win.ok.subscription_id);

        const cur_below_gc = Cursor{
            .database_epoch = pe.databaseEpoch(),
            .partition_id = "victim",
            .revision = 0,
            .query_hash = 0,
            .security_version = tracker.currentVersion(),
        };
        const r_low = try rt.subscribeClassA(2, try Path.parse("/orgs/victim/posts"), .direct_collection, bob, cur_below_gc);
        defer r_low.deinit(testing.allocator);
        try testing.expect(r_low == .ok);
        try testing.expectEqual(@as(u64, 0), r_low.ok.cursor.revision);
        _ = rt.unsubscribe(r_low.ok.subscription_id);

        const cur_ahead = Cursor{
            .database_epoch = pe.databaseEpoch(),
            .partition_id = "victim",
            .revision = 999,
            .query_hash = 0,
            .security_version = tracker.currentVersion(),
        };
        const r_high = try rt.subscribeClassA(2, try Path.parse("/orgs/victim/posts"), .direct_collection, bob, cur_ahead);
        defer r_high.deinit(testing.allocator);
        try testing.expect(r_high == .ok);
        try testing.expectEqual(@as(u64, 999), r_high.ok.cursor.revision);
        _ = rt.unsubscribe(r_high.ok.subscription_id);
    }

    // 5. Authorized Alice STILL receives real revision on fresh subscribe and cursor_expired on expired resume!
    {
        const sa = try rt.subscribeClassA(1, try Path.parse("/orgs/victim/posts"), .direct_collection, alice, null);
        defer sa.deinit(testing.allocator);
        try testing.expect(sa == .ok);
        try testing.expectEqual(@as(usize, 5), sa.ok.snapshot.len);
        try testing.expectEqual(victim_rev, sa.ok.cursor.revision);
        _ = rt.unsubscribe(sa.ok.subscription_id);

        const cur_expired = Cursor{
            .database_epoch = pe.databaseEpoch(),
            .partition_id = "victim",
            .revision = 1,
            .query_hash = 0,
            .security_version = tracker.currentVersion(),
        };
        const ra_exp = try rt.subscribeClassA(1, try Path.parse("/orgs/victim/posts"), .direct_collection, alice, cur_expired);
        defer ra_exp.deinit(testing.allocator);
        try testing.expect(ra_exp == .resync);
        try testing.expectEqual(ErrorCode.cursor_expired, ra_exp.resync.code);
    }

    // 6. Empty authorized fresh subscribe returns cursor.revision == 0, yet internal tracking stays at
    //    true snap_rev so future live deltas STILL arrive without replaying older history!
    {
        const log_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "msg", .value = .{ .string = "prior" } },
        });
        defer log_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "blog1",
            .op = .set,
            .path = try Path.parse("/orgs/other/logs/l1"),
            .payload = log_doc,
        }, bob)).deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 1), try pe.currentRevision("other", null));

        const sub_empty = try rt.subscribeClassA(2, try Path.parse("/orgs/other/posts"), .direct_collection, bob, null);
        defer sub_empty.deinit(testing.allocator);
        try testing.expect(sub_empty == .ok);
        try testing.expectEqual(@as(usize, 0), sub_empty.ok.snapshot.len);
        try testing.expectEqual(@as(u64, 0), sub_empty.ok.cursor.revision);

        // Now write a new post in /orgs/other/posts -> MUST arrive live!
        const post_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 77 } },
        });
        defer post_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "bpost1",
            .op = .set,
            .path = try Path.parse("/orgs/other/posts/bp1"),
            .payload = post_doc,
        }, bob)).deinit(testing.allocator);

        const drained = try rt.drainSubscriptionEvents(testing.allocator, sub_empty.ok.subscription_id);
        defer drained.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), drained.events.len);
        try testing.expectEqualStrings("/orgs/other/posts/bp1", drained.events[0].record_path.bytes);
        try testing.expectEqual(@as(u64, 2), drained.events[0].revision);
        _ = rt.unsubscribe(sub_empty.ok.subscription_id);
    }
}

test "Backpressure overflow preserves per-subscription FORCE_RESYNC across individual drainSubscriptionEvents calls" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(7788);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_per_sub_resync", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/a/$id", "orgId", false, null, 0);
    try boundaries.addRule("/orgs/$orgId/b/$id", "orgId", false, null, 0);
    try boundaries.addRule("/orgs/$orgId/c/$id", "orgId", false, null, 0);
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{
            .max_pending_bytes = 4096,
            .max_tenant_pending_bytes = 8192,
            .max_subscriptions_per_conn = 16,
            .max_subscriptions_per_tenant = 32,
        },
    });
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "tenant-a");

    const s1 = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/a"), .direct_collection, null, null);
    defer s1.deinit(testing.allocator);
    const s2 = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/b"), .direct_collection, null, null);
    defer s2.deinit(testing.allocator);
    const s3 = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/c"), .direct_collection, null, null);
    defer s3.deinit(testing.allocator);

    const sid1 = s1.ok.subscription_id;
    const sid2 = s2.ok.subscription_id;
    const sid3 = s3.ok.subscription_id;

    // Enqueue small valid updates for sub 2 and sub 3 first
    const small_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .string = "ok" } },
    });
    defer small_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "m-b1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/b/item1"),
        .payload = small_doc,
    }, null)).deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "m-c1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/c/item1"),
        .payload = small_doc,
    }, null)).deinit(testing.allocator);

    // Now overflow conn 1 via a 6 KiB payload targeting sub 1 -> purges conn 1 queue!
    const big_buf = try testing.allocator.alloc(u8, 6144);
    defer testing.allocator.free(big_buf);
    @memset(big_buf, 'Z');
    const big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .string = big_buf } },
    });
    defer big_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "m-a-big",
        .op = .set,
        .path = try Path.parse("/orgs/acme/a/big1"),
        .payload = big_doc,
    }, null)).deinit(testing.allocator);

    // Every subscription on the overflowed connection MUST be marked needing resync AND dirty!
    try testing.expect(rt.subNeedsResync(sid1));
    try testing.expect(rt.subNeedsResync(sid2));
    try testing.expect(rt.subNeedsResync(sid3));

    const dirty = try rt.takeDirtySubscriptionIds(testing.allocator);
    defer testing.allocator.free(dirty);
    try testing.expectEqual(@as(usize, 3), dirty.len);

    // Draining sub 1 returns FORCE_RESYNC WITHOUT clearing sub 2 or sub 3!
    {
        const b1 = try rt.drainSubscriptionEvents(testing.allocator, sid1);
        defer b1.deinit(testing.allocator);
        try testing.expect(b1.resync != null);
        try testing.expectEqual(ErrorCode.force_resync, b1.resync.?.code);
        try testing.expectEqual(SubscribeResyncReason.backpressure, b1.resync.?.reason);
    }
    try testing.expect(!rt.subNeedsResync(sid1));
    try testing.expect(rt.subNeedsResync(sid2));
    try testing.expect(rt.subNeedsResync(sid3));

    // Draining sub 2 STILL returns FORCE_RESYNC WITHOUT clearing sub 3!
    {
        const b2 = try rt.drainSubscriptionEvents(testing.allocator, sid2);
        defer b2.deinit(testing.allocator);
        try testing.expect(b2.resync != null);
        try testing.expectEqual(ErrorCode.force_resync, b2.resync.?.code);
        try testing.expectEqual(SubscribeResyncReason.backpressure, b2.resync.?.reason);
    }
    try testing.expect(!rt.subNeedsResync(sid2));
    try testing.expect(rt.subNeedsResync(sid3));

    // Draining sub 3 STILL returns FORCE_RESYNC, and only then is the connection resync fully cleared!
    {
        const b3 = try rt.drainSubscriptionEvents(testing.allocator, sid3);
        defer b3.deinit(testing.allocator);
        try testing.expect(b3.resync != null);
        try testing.expectEqual(ErrorCode.force_resync, b3.resync.?.code);
        try testing.expectEqual(SubscribeResyncReason.backpressure, b3.resync.?.reason);
    }
    try testing.expect(!rt.subNeedsResync(sid3));
    try testing.expect(!rt.backpressure.isForceResyncPending(1));
}

test "JWT refresh with RLS-referenced jti detaches Class B view and delivered_paths blocks unseen view_exit paths" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(4249);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_jti_refresh", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/jti_posts/$postId", "orgId", false, null, 0);
    try boundaries.addRule("/orgs/$orgId/role_posts/$postId", "orgId", false, null, 0);
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "jti_posts_score",
        .collection_pattern = "/orgs/$orgId/jti_posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    try schemas.addIndex(.{
        .id = 2,
        .name = "role_posts_score",
        .collection_pattern = "/orgs/$orgId/role_posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    // Policy 1: explicitly references ephemeral JWT claim `auth.claims.jti`
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/jti_posts/$postId",
        .can_get = "record.visibility == 'public' || record.allowedToken == auth.claims.jti",
        .can_list = "record.visibility == 'public' || record.allowedToken == auth.claims.jti",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "true",
    });
    // Policy 2: standard role-based policy (does NOT reference ephemeral claims)
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/role_posts/$postId",
        .can_get = "record.visibility == 'public' || auth.claims.role == 'reader'",
        .can_list = "record.visibility == 'public' || auth.claims.role == 'reader'",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "true",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");
    try rt.registerConnection(2, "acme");
    try rt.registerConnection(3, "acme");
    try rt.registerConnection(4, "acme");

    const tok_a_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "reader" } },
        .{ .key = "jti", .value = .{ .string = "tok-a" } },
        .{ .key = "exp", .value = .{ .int64 = 1_700_000_600 } },
    });
    defer tok_a_claims.deinit(testing.allocator);
    const tok_a = AuthContext{ .uid = "alice", .claims = tok_a_claims, .authenticated = true, .exp_sec = 1_700_000_600 };

    const tok_b_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "reader" } },
        .{ .key = "jti", .value = .{ .string = "tok-b" } },
        .{ .key = "exp", .value = .{ .int64 = 1_700_001_200 } },
    });
    defer tok_b_claims.deinit(testing.allocator);
    const tok_b = AuthContext{ .uid = "alice", .claims = tok_b_claims, .authenticated = true, .exp_sec = 1_700_001_200 };

    // Part A: Policy references `auth.claims.jti` -> refreshing tok-a -> tok-b MUST detach Class B SharedView!
    const q_jti = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/jti_posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };
    const s1 = try rt.subscribeClassB(1, q_jti, tok_a, null);
    defer s1.deinit(testing.allocator);
    const sid1 = s1.ok.subscription_id;
    const s2 = try rt.subscribeClassB(2, q_jti, tok_a, null);
    defer s2.deinit(testing.allocator);
    const sid2 = s2.ok.subscription_id;

    try testing.expect(try rt.rebindSubscriptionAuth(sid1, tok_b));
    try testing.expect(rt.view_maintainer.getViewForSub(sid1) == null);
    try testing.expect(rt.subNeedsResync(sid1));
    // Sibling sid2 stays attached and does NOT get forced to resync
    try testing.expect(rt.view_maintainer.getViewForSub(sid2) != null);
    try testing.expect(!rt.subNeedsResync(sid2));

    {
        const b1 = try rt.drainSubscriptionEvents(testing.allocator, sid1);
        defer b1.deinit(testing.allocator);
        try testing.expect(b1.resync != null);
        try testing.expectEqual(SubscribeResyncReason.security_revoked, b1.resync.?.reason);
    }

    // Insert a tok-a-only private doc and then delete it -> sid2 sees enter+exit, sid1 sees NOTHING!
    const a_only_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 500 } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
        .{ .key = "allowedToken", .value = .{ .string = "tok-a" } },
    });
    defer a_only_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-jti-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/jti_posts/secret-jti-only"),
        .payload = a_only_doc,
    }, null)).deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-jti-del",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/jti_posts/secret-jti-only"),
    }, null)).deinit(testing.allocator);

    {
        const b2 = try rt.drainSubscriptionEvents(testing.allocator, sid2);
        defer b2.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 2), b2.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.enter, b2.view_deltas[0].kind);
        try testing.expectEqual(ViewDeltaKind.exit, b2.view_deltas[1].kind);
    }
    {
        const b1 = try rt.drainSubscriptionEvents(testing.allocator, sid1);
        defer b1.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), b1.view_deltas.len);
    }

    // Part B: Defense-in-depth delivered_paths & view.auth expiry on non-ephemeral policy
    const q_role = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/role_posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };
    const s3 = try rt.subscribeClassB(3, q_role, tok_a, null);
    defer s3.deinit(testing.allocator);
    const sid3 = s3.ok.subscription_id;
    const s4 = try rt.subscribeClassB(4, q_role, tok_a, null);
    defer s4.deinit(testing.allocator);
    const sid4 = s4.ok.subscription_id;

    // Routine refresh on non-ephemeral policy keeps sid3 attached and extends view.auth exp!
    try testing.expect(try rt.rebindSubscriptionAuth(sid3, tok_b));
    try testing.expect(rt.view_maintainer.getViewForSub(sid3) != null);
    try testing.expect(!rt.subNeedsResync(sid3));

    // Defense-in-depth: an unseen `view_exit` for a path never delivered to sid3 MUST be dropped!
    {
        const unseen_exit = ViewDelta{
            .kind = .exit,
            .record_path = try Path.parse("/orgs/acme/role_posts/never-delivered-secret"),
            .old_rank = 0,
            .revision = 99,
            .ordinal = 0,
        };
        _ = try rt.backpressure.enqueueViewDelta(sid3, unseen_exit);
        const b3_unseen = try rt.drainSubscriptionEvents(testing.allocator, sid3);
        defer b3_unseen.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), b3_unseen.view_deltas.len);

        // Same defense-in-depth via `drainConnection` path (used by WS server)!
        _ = try rt.backpressure.enqueueViewDelta(sid3, unseen_exit);
        const d3_unseen = try rt.drainConnection(testing.allocator, 3);
        defer d3_unseen.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), d3_unseen.items.len);
    }

    // Advance clock past tok_a exp (600s) but before tok_b exp (1200s):
    // sid3 (refreshed) STILL receives enter+exit; sid4 (expired) receives NOTHING!
    clock.advanceNs(700 * std.time.ns_per_s);
    const role_priv = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 100 } },
        .{ .key = "visibility", .value = .{ .string = "private" } },
    });
    defer role_priv.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-role-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/role_posts/p1"),
        .payload = role_priv,
    }, null)).deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-role-del",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/role_posts/p1"),
    }, null)).deinit(testing.allocator);

    {
        const b3 = try rt.drainSubscriptionEvents(testing.allocator, sid3);
        defer b3.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 2), b3.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.enter, b3.view_deltas[0].kind);
        try testing.expectEqual(ViewDeltaKind.exit, b3.view_deltas[1].kind);
    }
    {
        const b4 = try rt.drainSubscriptionEvents(testing.allocator, sid4);
        defer b4.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), b4.view_deltas.len);
    }

    // Advance clock past tok_b exp (1200s): view.auth is now expired -> SharedView stops admitting records!
    clock.advanceNs(600 * std.time.ns_per_s);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "m-role-after-exp",
        .op = .set,
        .path = try Path.parse("/orgs/acme/role_posts/p2"),
        .payload = role_priv,
    }, null)).deinit(testing.allocator);

    const view_after_exp = rt.view_maintainer.getViewForSub(sid3).?;
    try testing.expectEqual(@as(usize, 0), view_after_exp.items.items.len);
}

test "Class B retained view memory budgets enforce per-view, per-tenant, global, and live-growth caps cleanly" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(7711);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_view_mem_budget", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/items/$itemId", "orgId", false, null, 0);
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "items_score_desc",
        .collection_pattern = "/orgs/$orgId/items/$itemId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/items/$itemId",
        .can_get = "true",
        .can_list = "true",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "true",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed 4 records of ~7 KiB each -> a top-3 view retains ~22 KiB (< 32 KiB per-view),
    // while a top-4 view retains ~29 KiB and a top-5 view exceeds 32 KiB per-view!
    const blob_7k = try testing.allocator.alloc(u8, 7 * 1024);
    defer testing.allocator.free(blob_7k);
    @memset(blob_7k, 'A');

    for (1..6) |i| {
        const path_s = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/items/i{d}", .{i});
        defer testing.allocator.free(path_s);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-item-{d}", .{i});
        defer testing.allocator.free(mid);
        const obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "blob", .value = .{ .string = blob_7k } },
        });
        defer obj.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = obj,
        }, null)).deinit(testing.allocator);
    }

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .max_view_retained_bytes = 32 * 1024, // 32 KiB per SharedView
        .max_tenant_view_bytes = 64 * 1024, // 64 KiB per tenant
        .max_total_view_bytes = 96 * 1024, // 96 KiB global cap
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "tenant_a");
    try rt.registerConnection(2, "tenant_a");
    try rt.registerConnection(3, "tenant_b");
    try rt.registerConnection(4, "tenant_c");

    const auth_a = AuthContext{ .uid = "alice", .claims = .null, .authenticated = true };
    const auth_b = AuthContext{ .uid = "bob", .claims = .null, .authenticated = true };
    const auth_c = AuthContext{ .uid = "carol", .claims = .null, .authenticated = true };

    // 1. Single oversized view (5 × ~7 KiB > 32 KiB) is rejected cleanly with .resync!
    const q_oversized = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/items"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
    };
    const over_out = try rt.subscribeClassB(1, q_oversized, auth_a, null);
    defer over_out.deinit(testing.allocator);
    try testing.expect(over_out == .resync);
    try testing.expectEqual(ErrorCode.query_too_expensive, over_out.resync.code);
    try testing.expectEqual(SubscribeResyncReason.backpressure, over_out.resync.reason);
    try testing.expectEqual(@as(usize, 0), rt.activeSubscriptionsCount());
    try testing.expectEqual(@as(usize, 0), rt.sharedViewsCount());
    try testing.expectEqual(@as(usize, 0), rt.retainedViewBytes());
    try testing.expectEqual(@as(usize, 0), rt.tenantRetainedViewBytes("tenant_a"));

    // 2. Distinct Class B subscriptions from tenant_a (defeating view deduplication via distinct
    //    always-true predicates: score >= 1, score >= 2, score >= 3) each retain ~22 KiB (limit=3).
    //    2 views = ~44 KiB <= 64 KiB -> succeed; 3rd view = ~66 KiB > 64 KiB -> rejected!
    const q_a1 = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/items"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 1 } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 3,
    };
    const q_a2 = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/items"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 2 } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 3,
    };
    const q_a3 = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/items"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 3 } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 3,
    };

    const s_a1 = try rt.subscribeClassB(1, q_a1, auth_a, null);
    defer s_a1.deinit(testing.allocator);
    try testing.expect(s_a1 == .ok);
    const single_view_bytes = rt.retainedViewBytes();
    try testing.expect(single_view_bytes > 21 * 1024 and single_view_bytes < 32 * 1024);
    try testing.expectEqual(single_view_bytes, rt.tenantRetainedViewBytes("tenant_a"));

    // Mutualized share from conn 2 (same tenant_a, same query+auth) does NOT double-charge bytes!
    const s_a1_dup = try rt.subscribeClassB(2, q_a1, auth_a, null);
    defer s_a1_dup.deinit(testing.allocator);
    try testing.expect(s_a1_dup == .ok);
    try testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());
    try testing.expectEqual(single_view_bytes, rt.retainedViewBytes());
    try testing.expectEqual(single_view_bytes, rt.tenantRetainedViewBytes("tenant_a"));

    const s_a2 = try rt.subscribeClassB(1, q_a2, auth_a, null);
    defer s_a2.deinit(testing.allocator);
    try testing.expect(s_a2 == .ok);
    try testing.expectEqual(@as(usize, 2), rt.sharedViewsCount());
    try testing.expectEqual(single_view_bytes * 2, rt.retainedViewBytes());
    try testing.expectEqual(single_view_bytes * 2, rt.tenantRetainedViewBytes("tenant_a"));

    // 3rd distinct view for tenant_a exceeds max_tenant_view_bytes (64 KiB) -> fails closed!
    const s_a3 = try rt.subscribeClassB(1, q_a3, auth_a, null);
    defer s_a3.deinit(testing.allocator);
    try testing.expect(s_a3 == .resync);
    try testing.expectEqual(ErrorCode.query_too_expensive, s_a3.resync.code);
    try testing.expectEqual(SubscribeResyncReason.backpressure, s_a3.resync.reason);
    try testing.expectEqual(@as(usize, 2), rt.sharedViewsCount());
    try testing.expectEqual(single_view_bytes * 2, rt.tenantRetainedViewBytes("tenant_a"));

    // 3. Independent tenant_b is unaffected by tenant_a hitting max_tenant_view_bytes,
    //    succeeding within max_total_view_bytes (96 KiB): 2 + 2 = 4 views (~88 KiB <= 96 KiB).
    const s_b1 = try rt.subscribeClassB(3, q_a1, auth_b, null);
    defer s_b1.deinit(testing.allocator);
    try testing.expect(s_b1 == .ok);
    const s_b2 = try rt.subscribeClassB(3, q_a2, auth_b, null);
    defer s_b2.deinit(testing.allocator);
    try testing.expect(s_b2 == .ok);
    try testing.expectEqual(single_view_bytes * 2, rt.tenantRetainedViewBytes("tenant_b"));
    try testing.expectEqual(single_view_bytes * 4, rt.retainedViewBytes());

    // 5th distinct view globally (tenant_c) exceeds max_total_view_bytes (96 KiB) -> fails closed!
    const s_c1 = try rt.subscribeClassB(4, q_a1, auth_c, null);
    defer s_c1.deinit(testing.allocator);
    try testing.expect(s_c1 == .resync);
    try testing.expectEqual(ErrorCode.query_too_expensive, s_c1.resync.code);
    try testing.expectEqual(SubscribeResyncReason.backpressure, s_c1.resync.reason);

    // 4. Unsubscribing tenant_a releases tenant_a's bytes back to 0 (and total bytes drop cleanly)
    //    so tenant_a and tenant_c can subscribe again!
    try testing.expect(rt.unsubscribe(s_a1.ok.subscription_id));
    // Conn 2 still holds s_a1_dup, so view 1 stays alive until s_a1_dup unsubscribes!
    try testing.expectEqual(single_view_bytes * 2, rt.tenantRetainedViewBytes("tenant_a"));
    try testing.expect(rt.unsubscribe(s_a1_dup.ok.subscription_id));
    try testing.expectEqual(single_view_bytes, rt.tenantRetainedViewBytes("tenant_a"));
    try testing.expect(rt.unsubscribe(s_a2.ok.subscription_id));
    try testing.expectEqual(@as(usize, 0), rt.tenantRetainedViewBytes("tenant_a"));
    try testing.expectEqual(single_view_bytes * 2, rt.retainedViewBytes());

    const s_a3_retry = try rt.subscribeClassB(1, q_a3, auth_a, null);
    defer s_a3_retry.deinit(testing.allocator);
    try testing.expect(s_a3_retry == .ok);
    try testing.expectEqual(single_view_bytes, rt.tenantRetainedViewBytes("tenant_a"));

    // 5. Live mutation growth that would push an existing view over max_view_retained_bytes (32 KiB)
    //    triggers FORCE_RESYNC (.backpressure) and immediately reclaims the view's memory!
    const q_live_grow = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/items"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 45 } }},
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 4,
    };
    // Initially only i5 (score=50) matches (~7 KiB <= 32 KiB)
    const s_grow = try rt.subscribeClassB(4, q_live_grow, auth_c, null);
    defer s_grow.deinit(testing.allocator);
    try testing.expect(s_grow == .ok);
    const sid_grow = s_grow.ok.subscription_id;
    try testing.expect(rt.tenantRetainedViewBytes("tenant_c") > 7 * 1024);

    // Insert a 28 KiB doc matching score >= 45 -> 7 + 28 = 35 KiB > 32 KiB per-view budget!
    const blob_28k = try testing.allocator.alloc(u8, 28 * 1024);
    defer testing.allocator.free(blob_28k);
    @memset(blob_28k, 'Z');
    const big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 100 } },
        .{ .key = "blob", .value = .{ .string = blob_28k } },
    });
    defer big_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "admin",
        .mutation_id = "grow-oversize",
        .op = .set,
        .path = try Path.parse("/orgs/acme/items/i_huge"),
        .payload = big_doc,
    }, null)).deinit(testing.allocator);

    // View must be detached and reclaimed, and subscriber must receive FORCE_RESYNC (.backpressure)!
    try testing.expect(rt.view_maintainer.getViewForSub(sid_grow) == null);
    try testing.expectEqual(@as(usize, 0), rt.tenantRetainedViewBytes("tenant_c"));
    try testing.expect(rt.subNeedsResync(sid_grow));
    {
        const b_grow = try rt.drainSubscriptionEvents(testing.allocator, sid_grow);
        defer b_grow.deinit(testing.allocator);
        try testing.expect(b_grow.resync != null);
        try testing.expectEqual(SubscribeResyncReason.backpressure, b_grow.resync.?.reason);
    }

    // 6. Unregistering all connections brings global and per-tenant view bytes cleanly back to 0!
    rt.unregisterConnection(1);
    rt.unregisterConnection(2);
    rt.unregisterConnection(3);
    rt.unregisterConnection(4);
    try testing.expectEqual(@as(usize, 0), rt.activeSubscriptionsCount());
    try testing.expectEqual(@as(usize, 0), rt.sharedViewsCount());
    try testing.expectEqual(@as(usize, 0), rt.retainedViewBytes());
    try testing.expectEqual(@as(usize, 0), rt.tenantRetainedViewBytes("tenant_a"));
    try testing.expectEqual(@as(usize, 0), rt.tenantRetainedViewBytes("tenant_b"));
    try testing.expectEqual(@as(usize, 0), rt.tenantRetainedViewBytes("tenant_c"));
}

test "security.realtime.class_b: outright membership revocation fires FORCE_RESYNC and residual RLS emits view_exit" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(9901);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_sec_rev_classb", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/tagged/$itemId", "orgId", false, null, 0);
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var tracker = security.SecurityVersionTracker.init(1);
    var store = security.MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/tagged/$itemId",
        .can_get = "record.tag == \"a\"",
        .can_list = "record.tag == \"a\"",
        .can_create = "true",
        .can_update = "true",
    });

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        store.lookup(),
        &tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    try pe.index_mgr.addIndex(.{
        .id = 2,
        .name = "tagged_score_desc",
        .collection_pattern = "/orgs/$orgId/tagged/$itemId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };

    // Seed 2 posts for Part A (outright membership revocation -> short_circuit_denied)
    for ([_]i64{ 10, 20 }, 1..) |sc, i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-post-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc,
        }, alice)).deinit(testing.allocator);
    }

    // Seed 2 tagged items for Part B (residual RLS tightening -> view_exit deltas)
    {
        const doc_a = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 50 } },
            .{ .key = "tag", .value = .{ .string = "a" } },
        });
        defer doc_a.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = "seed-tag-a",
            .op = .set,
            .path = try Path.parse("/orgs/acme/tagged/t1"),
            .payload = doc_a,
        }, null)).deinit(testing.allocator);

        const doc_b = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 40 } },
            .{ .key = "tag", .value = .{ .string = "b" } },
        });
        defer doc_b.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "admin",
            .mutation_id = "seed-tag-b",
            .op = .set,
            .path = try Path.parse("/orgs/acme/tagged/t2"),
            .payload = doc_b,
        }, null)).deinit(testing.allocator);
    }

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "acme");
    try rt.registerConnection(2, "acme");
    try rt.registerConnection(3, "acme");

    // --- Part A: Outright membership revocation ---
    const q_posts = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
    };
    const s1 = try rt.subscribeClassB(1, q_posts, alice, null);
    defer s1.deinit(testing.allocator);
    try testing.expect(s1 == .ok);
    try testing.expectEqual(@as(usize, 2), s1.ok.snapshot.len);
    const sid1 = s1.ok.subscription_id;

    // Mutualized sibling subscriber on conn 2 sharing the same view
    const s2 = try rt.subscribeClassB(2, q_posts, alice, null);
    defer s2.deinit(testing.allocator);
    try testing.expect(s2 == .ok);
    try testing.expectEqual(@as(usize, 2), s2.ok.snapshot.len);
    const sid2 = s2.ok.subscription_id;

    try testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());
    try testing.expect(rt.retainedViewBytes() > 0);
    try testing.expectEqual(@as(usize, 2), rt.subs.get(sid1).?.delivered_paths.count());
    try testing.expectEqual(@as(usize, 2), rt.subs.get(sid2).?.delivered_paths.count());

    // Revoke Alice's membership outright -> short_circuit_denied on rescan!
    const rev_ev = try store.revokeMembership("acme", "alice");
    try rt.onRevocation(rev_ev);

    // Both subscribers MUST be detached, view destroyed, retained bytes == 0, delivered_paths cleared!
    try testing.expect(rt.view_maintainer.getViewForSub(sid1) == null);
    try testing.expect(rt.view_maintainer.getViewForSub(sid2) == null);
    try testing.expectEqual(@as(usize, 0), rt.sharedViewsCount());
    try testing.expectEqual(@as(usize, 0), rt.retainedViewBytes());
    try testing.expectEqual(@as(usize, 0), rt.subs.get(sid1).?.delivered_paths.count());
    try testing.expectEqual(@as(usize, 0), rt.subs.get(sid2).?.delivered_paths.count());
    try testing.expect(rt.subNeedsResync(sid1));
    try testing.expect(rt.subNeedsResync(sid2));

    // Conn 1 drains via drainSubscriptionEvents -> IMMEDIATELY receives FORCE_RESYNC(.security_revoked)!
    {
        const b1 = try rt.drainSubscriptionEvents(testing.allocator, sid1);
        defer b1.deinit(testing.allocator);
        try testing.expect(b1.resync != null);
        try testing.expectEqual(ErrorCode.force_resync, b1.resync.?.code);
        try testing.expectEqual(SubscribeResyncReason.security_revoked, b1.resync.?.reason);
        try testing.expectEqual(@as(usize, 0), b1.view_deltas.len);
    }

    // Conn 2 drains via drainConnection -> IMMEDIATELY receives FORCE_RESYNC(.security_revoked)!
    {
        const d2 = try rt.drainConnection(testing.allocator, 2);
        defer d2.deinit(testing.allocator);
        try testing.expect(d2.force_resync != null);
        try testing.expectEqual(ErrorCode.force_resync, d2.force_resync.?.code);
        try testing.expectEqual(SubscribeResyncReason.security_revoked, d2.force_resync.?.reason);
        try testing.expectEqual(@as(usize, 0), d2.items.len);
    }

    // --- Part B: Residual RLS policy tightening (tag == "a" -> tag == "b" -> tag == "c") ---
    const q_tagged = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/tagged"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
    };
    const s3 = try rt.subscribeClassB(3, q_tagged, alice, null);
    defer s3.deinit(testing.allocator);
    try testing.expect(s3 == .ok);
    try testing.expectEqual(@as(usize, 1), s3.ok.snapshot.len);
    try testing.expectEqualStrings("/orgs/acme/tagged/t1", s3.ok.snapshot[0].path.bytes);
    const sid3 = s3.ok.subscription_id;

    // Tighten policy from tag == "a" to tag == "b": t1 must exit, t2 refills
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/tagged/$itemId",
        .can_get = "record.tag == \"b\"",
        .can_list = "record.tag == \"b\"",
        .can_create = "true",
        .can_update = "true",
    });
    const rule_rev1 = try store.recordRuleUpdate("/orgs/$orgId/tagged/$itemId");
    try rt.onRevocation(rule_rev1);

    {
        const b3 = try rt.drainSubscriptionEvents(testing.allocator, sid3);
        defer b3.deinit(testing.allocator);
        try testing.expect(b3.resync == null);
        try testing.expectEqual(@as(usize, 2), b3.view_deltas.len);
        var saw_t1_exit = false;
        var saw_t2_refill = false;
        for (b3.view_deltas) |vd| {
            if (vd.kind == .exit and std.mem.eql(u8, vd.record_path.bytes, "/orgs/acme/tagged/t1")) {
                try testing.expect(vd.record == null);
                try testing.expect(vd.full_payload == null);
                saw_t1_exit = true;
            }
            if (vd.kind == .refill and std.mem.eql(u8, vd.record_path.bytes, "/orgs/acme/tagged/t2")) {
                saw_t2_refill = true;
            }
        }
        try testing.expect(saw_t1_exit);
        try testing.expect(saw_t2_refill);
    }

    // Tighten policy further to tag == "c" so ALL remaining rows disappear (new_items.len == 0):
    // t2 MUST still emit view_exit to Alice!
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/tagged/$itemId",
        .can_get = "record.tag == \"c\"",
        .can_list = "record.tag == \"c\"",
        .can_create = "true",
        .can_update = "true",
    });
    const rule_rev2 = try store.recordRuleUpdate("/orgs/$orgId/tagged/$itemId");
    try rt.onRevocation(rule_rev2);

    {
        const b3_empty = try rt.drainSubscriptionEvents(testing.allocator, sid3);
        defer b3_empty.deinit(testing.allocator);
        try testing.expect(b3_empty.resync == null);
        try testing.expectEqual(@as(usize, 1), b3_empty.view_deltas.len);
        try testing.expectEqual(ViewDeltaKind.exit, b3_empty.view_deltas[0].kind);
        try testing.expectEqualStrings("/orgs/acme/tagged/t2", b3_empty.view_deltas[0].record_path.bytes);
        try testing.expect(b3_empty.view_deltas[0].record == null);
        try testing.expect(b3_empty.view_deltas[0].full_payload == null);
    }
}

test "realtime.drainConnection: OOM tracking Class B delivered_paths arms FORCE_RESYNC instead of silent drop" {
    const testing = std.testing;
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(9902);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_oom_deliv_path", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var rt = RealtimeEngine.init(failing.allocator(), &pe, .{});
    defer {
        failing.fail_index = std.math.maxInt(usize);
        rt.deinit();
    }
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
    };
    const sub_res = try rt.subscribeClassB(1, q, null, null);
    defer sub_res.deinit(failing.allocator());
    try testing.expect(sub_res == .ok);

    // Mutate a post so a Class B `enter` delta is queued on conn 1.
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 42 } },
    });
    defer doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-oom-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc,
    }, null)).deinit(testing.allocator);

    // Inject OOM right before drainConnection so `sub.recordDeliveredPath` fails!
    failing.fail_index = failing.alloc_index;
    const drained = try rt.drainConnection(testing.allocator, 1);
    failing.fail_index = std.math.maxInt(usize);
    defer drained.deinit(testing.allocator);

    // Client MUST receive FORCE_RESYNC(.backpressure) instead of a silently dropped delta!
    try testing.expect(drained.force_resync != null);
    try testing.expectEqual(ErrorCode.force_resync, drained.force_resync.?.code);
    try testing.expectEqual(SubscribeResyncReason.backpressure, drained.force_resync.?.reason);
    try testing.expectEqual(@as(usize, 0), drained.items.len);
}
