const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const class_a = @import("class_a.zig");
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

const ClassAEngine = class_a.ClassAEngine;
pub const SubscriptionKind = class_a.SubscriptionKind;
pub const ResyncSignal = class_a.ResyncSignal;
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
pub const DrainResult = bp_mod.DrainResult;

pub const RealtimeConfig = struct {
    coalesce_window_ns: u64 = 0,
    class_c_throttle_ns: u64 = 50 * std.time.ns_per_ms,
    backpressure: BackpressureConfig = .{},
    default_budget: CostBudget = .{},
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

    fn deinit(self: *ActiveSub, allocator: Allocator) void {
        self.target_path.deinit(allocator);
        allocator.free(self.partition_id);
        if (self.auth) |a| a.deinit(allocator);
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
        return .{
            .allocator = allocator,
            .partition_engine = partition_engine,
            .config = config,
            .last_seen_security_version = partition_engine.currentSecurityVersion(),
            .sub_index = SubscriptionIndex.init(allocator),
            .view_maintainer = ViewMaintainer.init(allocator, partition_engine),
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
        self.sub_index.deinit();
        self.view_maintainer.deinit();
        self.coalescer.deinit();
        self.backpressure.deinit();
    }

    // --- Connection & Quota Management ---

    pub fn registerConnection(self: *RealtimeEngine, conn_id: u64, tenant_id: []const u8) Allocator.Error!void {
        try self.backpressure.registerConnection(conn_id, tenant_id);
    }

    pub fn unregisterConnection(self: *RealtimeEngine, conn_id: u64) void {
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
        self.backpressure.unregisterConnection(conn_id);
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
            if (try self.validateResumeCursor(cur, part_id, cur_epoch, cur_sec_ver, false)) |resync| {
                return .{ .resync = resync };
            }

            const scan_res = ChangeJournal.scanFromBounded(
                self.allocator,
                self.partition_engine.lsm,
                part_id,
                cur.revision,
                null,
                .{
                    .max_events = ClassAEngine.max_replay_events,
                    .max_bytes = ClassAEngine.max_replay_bytes,
                    .max_scanned_keys = ClassAEngine.max_replay_scanned_keys,
                },
            ) catch |err| switch (err) {
                error.CursorExpired => return .{ .resync = .{
                    .code = .cursor_expired,
                    .reason = .cursor_expired,
                    .message = "change journal retention expired",
                } },
                else => return err,
            };
            defer scan_res.deinit(self.allocator);
            if (scan_res.truncated) {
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

            const cur_rev = try self.partition_engine.currentRevision(part_id, null);
            var latest_rev = @max(cur.revision, cur_rev);
            for (raw_events) |ev| {
                if (!matchesClassATarget(sub.target_path, sub.class_a_kind, ev.record_path)) continue;
                if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
                sub.markEventSeen(ev.revision, ev.ordinal);
                if (try self.sanitizeEventForClassASub(self.allocator, sub, ev, cur_sec_ver)) |sanitized| {
                    if (ev.revision > latest_rev) latest_rev = ev.revision;
                    try deltas.append(self.allocator, sanitized);
                } else if (try self.buildVisibilityRevokedDeleteIfNeeded(sub, ev, cur_sec_ver)) |del_ev| {
                    if (ev.revision > latest_rev) latest_rev = ev.revision;
                    try deltas.append(self.allocator, del_ev);
                }
            }

            try self.coalescer.registerSub(sub_id, latest_rev);

            return .{ .ok = .{
                .subscription_id = sub_id,
                .class = .class_a,
                .cursor = .{
                    .database_epoch = cur_epoch,
                    .partition_id = try self.allocator.dupe(u8, part_id),
                    .revision = latest_rev,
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
                    if (scanned_keys >= ClassAEngine.max_snapshot_scanned_keys or snapshot_items.items.len >= ClassAEngine.max_snapshot_records) {
                        for (snapshot_items.items) |r| r.deinit(self.allocator);
                        snapshot_items.deinit(self.allocator);
                        return .{ .resync = .{
                            .code = .query_too_expensive,
                            .reason = .backpressure,
                            .message = "subscription snapshot scan budget exceeded; narrow path or paginate",
                        } };
                    }
                    const entry_bytes = kv.key.len + kv.value.len;
                    if (snapshot_items.items.len > 0 and (entry_bytes > ClassAEngine.max_snapshot_bytes or snap_bytes > ClassAEngine.max_snapshot_bytes - entry_bytes)) {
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
                .max_events = ClassAEngine.max_replay_events,
                .max_bytes = ClassAEngine.max_replay_bytes,
                .max_scanned_keys = ClassAEngine.max_replay_scanned_keys,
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
        defer replay_scan.deinit(self.allocator);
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
        for (replay_raw) |ev| {
            if (!matchesClassATarget(sub.target_path, sub.class_a_kind, ev.record_path)) continue;
            if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
            sub.markEventSeen(ev.revision, ev.ordinal);
            if (try self.sanitizeEventForClassASub(self.allocator, sub, ev, cur_sec_ver)) |sanitized| {
                if (ev.revision > cursor_rev) cursor_rev = ev.revision;
                try deltas.append(self.allocator, sanitized);
            } else if (try self.buildVisibilityRevokedDeleteIfNeeded(sub, ev, cur_sec_ver)) |del_ev| {
                if (ev.revision > cursor_rev) cursor_rev = ev.revision;
                try deltas.append(self.allocator, del_ev);
            }
        }

        try self.coalescer.registerSub(sub_id, cursor_rev);

        return .{ .ok = .{
            .subscription_id = sub_id,
            .class = .class_a,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = try self.allocator.dupe(u8, part_id),
                .revision = cursor_rev,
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
            if (try self.validateResumeCursor(cur, part_id, cur_epoch, cur_sec_ver, true)) |resync| {
                return .{ .resync = resync };
            }
            if (cur.query_hash != qhash) {
                return .{ .resync = .{
                    .code = .force_resync,
                    .reason = .epoch_changed,
                    .message = "cursor query_hash mismatch",
                } };
            }
        }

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

        const attachment = try self.view_maintainer.attachClassB(
            sub_id,
            part_id,
            ast,
            auth,
            self.config.default_budget,
        );
        var att_owned = true;
        errdefer if (att_owned) attachment.deinit(self.allocator);

        const sub = self.subs.get(sub_id).?;
        sub.last_revision = attachment.snapshot_revision;
        sub.has_last_event = attachment.snapshot_revision > 0;

        // Replay R+1..live that committed concurrently with snapshot (bounded)
        const replay_scan = ChangeJournal.scanFromBounded(
            self.allocator,
            self.partition_engine.lsm,
            part_id,
            attachment.snapshot_revision,
            null,
            .{
                .max_events = ClassAEngine.max_replay_events,
                .max_bytes = ClassAEngine.max_replay_bytes,
                .max_scanned_keys = ClassAEngine.max_replay_scanned_keys,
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

        var cursor_rev = attachment.snapshot_revision;
        for (replay_raw) |ev| {
            if (ev.revision > cursor_rev) cursor_rev = ev.revision;
            if (try self.view_maintainer.applyEventToViewForSub(self.allocator, sub_id, ev)) |eval_out| {
                defer eval_out.deinit(self.allocator);
                for (eval_out.deltas) |vd| {
                    try view_deltas.append(self.allocator, try vd.clone(self.allocator));
                }
            }
            sub.markEventSeen(ev.revision, ev.ordinal);
        }

        const snap_items = attachment.snapshot_items;
        att_owned = false; // snapshot_items ownership transferred to UnifiedSubscribeAck

        return .{ .ok = .{
            .subscription_id = sub_id,
            .class = .class_b,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = try self.allocator.dupe(u8, part_id),
                .revision = cursor_rev,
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
            if (try self.validateResumeCursor(cur, part_id, cur_epoch, cur_sec_ver, true)) |resync| {
                return .{ .resync = resync };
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

        var snap_rev: u64 = try self.partition_engine.currentRevision(part_id, null);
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

        const sub_id = try self.registerActiveSub(
            conn_id,
            .class_c,
            .direct_collection,
            ast.collection_path,
            part_id,
            auth,
            cur_sec_ver,
            qhash,
            snap_rev,
            ast.shallow,
            ast.depth,
            ast.count_only,
            ast.filters,
        );
        errdefer _ = self.unsubscribe(sub_id);

        try self.view_maintainer.registerClassC(sub_id, part_id, self.config.class_c_throttle_ns);

        return .{ .ok = .{
            .subscription_id = sub_id,
            .class = .class_c,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = try self.allocator.dupe(u8, part_id),
                .revision = snap_rev,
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

    // --- Event Ingestion, Coalescing Tick, Revocation & Drain ---

    pub fn ingestEvents(self: *RealtimeEngine, events: []const ChangeEvent) anyerror!void {
        try self.syncSecurityVersionIfNeeded();
        const cur_sec_ver = self.last_seen_security_version;
        const now_ns = self.partition_engine.clock.nowNs();

        for (events) |ev| {
            const cands = try self.sub_index.lookupCandidates(self.allocator, ev);
            defer self.allocator.free(cands);
            if (cands.len == 0) continue;

            var evaluated_views: std.AutoHashMapUnmanaged(u64, void) = .empty;
            defer evaluated_views.deinit(self.allocator);

            // Lazily allocated shared immutable payload for 1->N Class A fan-out (zero deep-clone per subscriber)
            var shared_ev: ?*SharedPayload = null;
            defer if (shared_ev) |sp| sp.release();
            var shared_ev_bytes: usize = 0;

            for (cands) |sid| {
                const sub = self.subs.get(sid) orelse continue;
                if (!std.mem.eql(u8, sub.partition_id, ev.partition_id)) continue;

                switch (sub.class) {
                    .class_a => {
                        if (!matchesClassATarget(sub.target_path, sub.class_a_kind, ev.record_path)) continue;
                        if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
                        sub.markEventSeen(ev.revision, ev.ordinal);
                        if (!self.passesOutboundRls(sub, ev, cur_sec_ver)) {
                            const purged = self.purgeCoalescedPath(sid, ev.record_path);
                            if (!(purged.found and purged.was_insert)) {
                                if (try self.buildVisibilityRevokedDeleteIfNeeded(sub, ev, cur_sec_ver)) |del_ev| {
                                    defer del_ev.deinit(self.allocator);
                                    _ = try self.coalescer.pushEvent(sid, del_ev);
                                    try self.flushSubCoalescerToBackpressure(sid);
                                }
                            }
                            continue;
                        }

                        const need_before_scrub = ev.op == .update and
                            ev.before_indexed_fields == .object and
                            sub.auth != null and
                            !self.passesOutboundRlsDoc(sub, ev.record_path, ev.before_indexed_fields, cur_sec_ver);

                        if (self.coalescer.window_ns == 0 and self.coalescer.bufferedCount(sid) == 0) {
                            if (try self.coalescer.markSeenDirect(sid, ev.revision, ev.ordinal)) {
                                if (need_before_scrub) {
                                    var scrubbed = try ev.clone(self.backpressure.allocator);
                                    scrubbed.before_indexed_fields.deinit(self.backpressure.allocator);
                                    scrubbed.before_indexed_fields = .absent;
                                    errdefer scrubbed.deinit(self.backpressure.allocator);
                                    const sbytes = bp_mod.estimateEventBytes(scrubbed);
                                    const sp = try SharedPayload.create(self.backpressure.allocator, .{ .change_event = scrubbed });
                                    defer sp.release();
                                    const status = try self.backpressure.enqueueSharedPayload(sid, sbytes, sp);
                                    if (status == .enqueued) self.sub_index.recordFanout(1);
                                } else {
                                    if (shared_ev == null) {
                                        shared_ev_bytes = bp_mod.estimateEventBytes(ev);
                                        const cloned = try ev.clone(self.backpressure.allocator);
                                        errdefer cloned.deinit(self.backpressure.allocator);
                                        shared_ev = try SharedPayload.create(self.backpressure.allocator, .{ .change_event = cloned });
                                    }
                                    const status = try self.backpressure.enqueueSharedPayload(sid, shared_ev_bytes, shared_ev.?);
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
                        const eval_out = (try self.view_maintainer.applyEventToViewForSub(self.allocator, sid, ev)) orelse continue;
                        defer eval_out.deinit(self.allocator);

                        for (eval_out.deltas) |vd| {
                            var shared_vd: ?*SharedPayload = null;
                            defer if (shared_vd) |sp| sp.release();
                            var vd_bytes: usize = 0;

                            for (eval_out.subscriber_ids) |target_sid| {
                                const target_sub = self.subs.get(target_sid) orelse continue;
                                if (!self.passesViewDeltaRls(target_sub, vd, cur_sec_ver)) continue;
                                if (shared_vd == null) {
                                    vd_bytes = bp_mod.estimateViewDeltaBytes(vd);
                                    const cloned = try vd.clone(self.backpressure.allocator);
                                    errdefer cloned.deinit(self.backpressure.allocator);
                                    shared_vd = try SharedPayload.create(self.backpressure.allocator, .{ .view_delta = cloned });
                                }
                                const status = try self.backpressure.enqueueSharedPayload(target_sid, vd_bytes, shared_vd.?);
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
                        if (!self.passesClassCRls(sub, ev, cur_sec_ver)) continue;

                        const trig_doc: ?Value = switch (ev.op) {
                            .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
                            .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
                        };
                        if (try self.view_maintainer.recordClassCInvalidationForEvent(
                            self.allocator,
                            sid,
                            ev.revision,
                            ev.record_path,
                            trig_doc,
                            now_ns,
                        )) |sig| {
                            defer sig.deinit(self.allocator);
                            const status = try self.backpressure.enqueueInvalidate(sig);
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
    pub fn tick(self: *RealtimeEngine) anyerror!void {
        try self.syncSecurityVersionIfNeeded();

        if (self.coalescer.total_buffered > 0) {
            var sit = self.subs.valueIterator();
            while (sit.next()) |sp| {
                const sub = sp.*;
                if (sub.class == .class_a and self.coalescer.bufferedCount(sub.id) > 0) {
                    try self.flushSubCoalescerToBackpressure(sub.id);
                }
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
            if (status == .enqueued) {
                self.sub_index.recordFanout(1);
            }
        }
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

    /// Drains outbound events or `FORCE_RESYNC` signal for `conn_id`.
    /// Always checks latest `security_version` right before delivery so zero newly forbidden
    /// events can ever leak even if queued prior to revocation.
    pub fn drainConnection(self: *RealtimeEngine, allocator: Allocator, conn_id: u64) anyerror!DrainResult {
        try self.syncSecurityVersionIfNeeded();
        try self.tick();

        // Final defense-in-depth outbound filter pass right before socket write
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const FilterCtx = struct {
            engine: *const RealtimeEngine,
            sec_ver: u64,
            fn keep(ctx_ptr: *anyopaque, item: OutboundItem) bool {
                const ctx: *@This() = @ptrCast(@alignCast(ctx_ptr));
                return ctx.engine.passesOutboundItemRls(item, ctx.sec_ver);
            }
        };
        var fctx = FilterCtx{ .engine = self, .sec_ver = cur_sec_ver };
        self.backpressure.filterConnectionQueued(conn_id, &fctx, FilterCtx.keep);

        return self.backpressure.drainConnection(allocator, conn_id);
    }

    // --- Metrics ---

    pub fn activeSubscriptionsCount(self: *const RealtimeEngine) usize {
        return self.subs.count();
    }

    pub fn sharedViewsCount(self: *const RealtimeEngine) usize {
        return self.view_maintainer.sharedViewCount();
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
            for (vo.subscriber_ids) |sid| {
                const target_sub = self.subs.get(sid) orelse continue;
                for (vo.deltas) |vd| {
                    if (!self.passesViewDeltaRls(target_sub, vd, new_sec_ver)) continue;
                    _ = try self.backpressure.enqueueViewDelta(sid, vd);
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
            if (status == .enqueued) {
                self.sub_index.recordFanout(1);
            }
        }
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
        const auth = sub.auth orelse return try ev.clone(allocator);
        const op: security.Operation = switch (sub.class_a_kind) {
            .exact_path => .get,
            .direct_collection => .list,
        };
        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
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

    fn isAuthExpired(self: *const RealtimeEngine, auth: AuthContext) bool {
        if (auth.effectiveExpSec()) |exp| {
            const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
            if (now_sec >= exp) return true;
        }
        return false;
    }

    fn passesOutboundRls(self: *const RealtimeEngine, sub: *const ActiveSub, ev: ChangeEvent, cur_sec_ver: u64) bool {
        const auth = sub.auth orelse return true;
        if (self.isAuthExpired(auth)) return false;
        const doc_opt: ?Value = switch (ev.op) {
            .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
            .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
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
        if (vd.kind == .exit) return true; // exit notification removes item from client view; carries no payload
        const auth = sub.auth orelse return true;
        if (self.isAuthExpired(auth)) return false;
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

    fn passesClassCRls(self: *const RealtimeEngine, sub: *const ActiveSub, ev: ChangeEvent, cur_sec_ver: u64) bool {
        const auth = sub.auth orelse return true;
        if (self.isAuthExpired(auth)) return false;
        const doc_opt: ?Value = switch (ev.op) {
            .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
            .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
        };
        const res = security.filterOutboundEventForOp(
            self.partition_engine.rls,
            .list,
            ev.record_path,
            doc_opt,
            auth,
            sub.sub_security_version,
            cur_sec_ver,
            self.partition_engine.membership,
        );
        return res == .allow;
    }

    fn passesInvalidateRls(self: *const RealtimeEngine, sub: *const ActiveSub, sig: InvalidateSignal, cur_sec_ver: u64) bool {
        const auth = sub.auth orelse return true;
        if (self.isAuthExpired(auth)) return false;
        if (sig.trigger_path) |tp| {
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

    fn passesOutboundRlsDoc(
        self: *const RealtimeEngine,
        sub: *const ActiveSub,
        record_path: Path,
        doc_opt: ?Value,
        cur_sec_ver: u64,
    ) bool {
        const auth = sub.auth orelse return true;
        if (auth.effectiveExpSec()) |exp| {
            const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
            if (now_sec >= exp) return false;
        }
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

    fn buildVisibilityRevokedDeleteIfNeeded(
        self: *const RealtimeEngine,
        sub: *const ActiveSub,
        ev: ChangeEvent,
        cur_sec_ver: u64,
    ) Allocator.Error!?ChangeEvent {
        if (ev.op != .update or ev.before_indexed_fields != .object) return null;
        if (!self.passesOutboundRlsDoc(sub, ev.record_path, ev.before_indexed_fields, cur_sec_ver)) return null;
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

    fn validateResumeCursor(
        self: *const RealtimeEngine,
        cur: Cursor,
        part_id: []const u8,
        cur_epoch: u64,
        cur_sec_ver: u64,
        strict_sec_ver: bool,
    ) anyerror!?ResyncSignal {
        if (cur.database_epoch != cur_epoch) {
            return .{
                .code = .force_resync,
                .reason = .epoch_changed,
                .message = "database_epoch changed; full resync required",
            };
        }
        if (!std.mem.eql(u8, cur.partition_id, part_id)) {
            return .{
                .code = .force_resync,
                .reason = .partition_moved,
                .message = "partition_id mismatch",
            };
        }
        if (strict_sec_ver and cur.security_version < cur_sec_ver) {
            return .{
                .code = .force_resync,
                .reason = .security_revoked,
                .message = "security_version changed; full resync required",
            };
        }
        const cur_rev = try self.partition_engine.currentRevision(part_id, null);
        const gc_floor = try self.partition_engine.gcFloorRevision(part_id, null);
        if (cur.revision < gc_floor) {
            return .{
                .code = .cursor_expired,
                .reason = .cursor_expired,
                .message = "change journal retention expired for cursor revision",
            };
        }
        if (cur.revision > cur_rev) {
            return .{
                .code = .force_resync,
                .reason = .epoch_changed,
                .message = "cursor revision ahead of partition state",
            };
        }
        return null;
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
