const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const Cursor = codec.wire_codec.Cursor;
const SubscribeResyncReason = codec.wire_codec.SubscribeResyncReason;
const storage_codec = codec.storage_codec;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const EventListener = partition.EventListener;
const AuthContext = security.AuthContext;
const OutboundFilterResult = security.OutboundFilterResult;

pub const SubscriptionKind = enum(u8) {
    exact_path = 0,
    direct_collection = 1,
};

pub const ResyncSignal = struct {
    code: ErrorCode,
    reason: SubscribeResyncReason,
    message: []const u8,
};

pub const SubscribeAck = struct {
    subscription_id: u64,
    cursor: Cursor,
    snapshot: []RecordEnvelope,
    deltas: []ChangeEvent,

    pub fn deinit(self: SubscribeAck, allocator: Allocator) void {
        self.cursor.deinit(allocator);
        for (self.snapshot) |r| r.deinit(allocator);
        allocator.free(self.snapshot);
        for (self.deltas) |ev| ev.deinit(allocator);
        allocator.free(self.deltas);
    }
};

pub const SubscribeOutcome = union(enum) {
    ok: SubscribeAck,
    resync: ResyncSignal,

    pub fn deinit(self: SubscribeOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |ack| ack.deinit(allocator),
            .resync => {},
        }
    }
};

const Subscription = struct {
    id: u64,
    kind: SubscriptionKind,
    target_path: Path,
    partition_id: []const u8,
    auth: ?AuthContext,
    auth_exp_sec: ?i64 = null,
    sub_security_version: u64,
    query_hash: u64,
    last_revision: u64,
    last_ordinal: u32,
    has_last_event: bool = false,
    pending_deltas: std.ArrayList(ChangeEvent) = .empty,

    fn deinit(self: *Subscription, allocator: Allocator) void {
        self.target_path.deinit(allocator);
        allocator.free(self.partition_id);
        if (self.auth) |a| a.deinit(allocator);
        for (self.pending_deltas.items) |ev| ev.deinit(allocator);
        self.pending_deltas.deinit(allocator);
    }

    fn shouldAcceptEvent(self: *const Subscription, revision: u64, ordinal: u32) bool {
        if (!self.has_last_event) return true;
        if (revision > self.last_revision) return true;
        if (revision < self.last_revision) return false;
        return ordinal > self.last_ordinal;
    }

    fn markEventSeen(self: *Subscription, revision: u64, ordinal: u32) void {
        if (!self.has_last_event or revision > self.last_revision or
            (revision == self.last_revision and ordinal > self.last_ordinal))
        {
            self.last_revision = revision;
            self.last_ordinal = ordinal;
            self.has_last_event = true;
        }
    }
};

/// Class A O(1) exact-path & direct-collection real-time subscription engine.
/// - O(1) dispatch via hash indexes (`by_exact_path`, `by_collection_path`)
/// - Gap-free snapshot `R` + replay `R+1..live` + `(revision, ordinal)` deduplication
/// - `Cursor` validation against `database_epoch` and `gc_floor_revision`
/// - Live revocation & RLS outbound filtering via `RlsEngine` + `filterOutboundEvent`
pub const ClassAEngine = struct {
    pub const max_replay_events: usize = 2048;
    pub const max_replay_bytes: usize = 4 * 1024 * 1024;
    pub const max_replay_scanned_keys: usize = 8192;
    pub const max_snapshot_scanned_keys: usize = 4096;
    pub const max_snapshot_records: usize = 1024;
    pub const max_snapshot_bytes: usize = 4 * 1024 * 1024;

    allocator: Allocator,
    partition_engine: *PartitionEngine,
    next_sub_id: u64 = 1,

    subscriptions: std.AutoHashMapUnmanaged(u64, *Subscription) = .empty,
    by_exact_path: std.StringHashMapUnmanaged(std.ArrayList(u64)) = .empty,
    by_collection_path: std.StringHashMapUnmanaged(std.ArrayList(u64)) = .empty,

    listener_attached: bool = false,

    pub fn init(allocator: Allocator, partition_engine: *PartitionEngine) ClassAEngine {
        return .{
            .allocator = allocator,
            .partition_engine = partition_engine,
        };
    }

    pub fn attachListener(self: *ClassAEngine) Allocator.Error!void {
        if (self.listener_attached) return;
        try self.partition_engine.addListener(.{
            .ptr = self,
            .onEvents = onPartitionEvents,
        });
        self.listener_attached = true;
    }

    pub fn deinit(self: *ClassAEngine) void {
        if (self.listener_attached) {
            self.partition_engine.removeListener(self);
            self.listener_attached = false;
        }

        var sit = self.subscriptions.valueIterator();
        while (sit.next()) |sub_ptr| {
            sub_ptr.*.deinit(self.allocator);
            self.allocator.destroy(sub_ptr.*);
        }
        self.subscriptions.deinit(self.allocator);

        var eit = self.by_exact_path.iterator();
        while (eit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.by_exact_path.deinit(self.allocator);

        var cit = self.by_collection_path.iterator();
        while (cit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.by_collection_path.deinit(self.allocator);
    }

    pub fn activeCount(self: *const ClassAEngine) usize {
        return self.subscriptions.count();
    }

    /// Subscribes to an exact path or direct collection children.
    /// When `resume_cursor` is null: performs gap-free MVCC snapshot `R` + replay `R+1..live`.
    /// When `resume_cursor` is provided: validates `database_epoch` & journal retention and replays `R+1..live`.
    pub fn subscribe(
        self: *ClassAEngine,
        target_path: Path,
        kind: SubscriptionKind,
        auth: ?AuthContext,
        resume_cursor: ?Cursor,
    ) anyerror!SubscribeOutcome {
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
        const qhash = computeSubHash(target_path, kind);

        if (resume_cursor) |cur| {
            // Validate epoch & journal retention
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
            const cur_rev = try self.partition_engine.currentRevision(part_id, null);
            const gc_floor = try self.partition_engine.gcFloorRevision(part_id, null);
            if (cur.revision < gc_floor) {
                return .{ .resync = .{
                    .code = .cursor_expired,
                    .reason = .cursor_expired,
                    .message = "change journal retention expired for cursor revision",
                } };
            }
            if (cur.revision > cur_rev) {
                return .{ .resync = .{
                    .code = .force_resync,
                    .reason = .epoch_changed,
                    .message = "cursor revision ahead of partition state",
                } };
            }

            // Replay R+1..live from ChangeJournal with strict resource budget
            const scan_res = ChangeJournal.scanFromBounded(
                self.allocator,
                self.partition_engine.lsm,
                part_id,
                cur.revision,
                null,
                .{
                    .max_events = max_replay_events,
                    .max_bytes = max_replay_bytes,
                    .max_scanned_keys = max_replay_scanned_keys,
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

            const sub_id = try self.registerSubscription(
                target_path,
                kind,
                part_id,
                auth,
                cur_sec_ver,
                qhash,
                cur.revision,
            );
            const sub = self.subscriptions.get(sub_id).?;

            var deltas: std.ArrayList(ChangeEvent) = .empty;
            errdefer {
                for (deltas.items) |ev| ev.deinit(self.allocator);
                deltas.deinit(self.allocator);
            }

            var latest_rev = cur.revision;
            for (raw_events) |ev| {
                if (!matchesTarget(target_path, kind, ev.record_path)) continue;
                if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
                sub.markEventSeen(ev.revision, ev.ordinal);
                const sanitized = try self.sanitizeEventForSub(self.allocator, sub, ev, cur_sec_ver) orelse continue;
                if (ev.revision > latest_rev) latest_rev = ev.revision;
                try deltas.append(self.allocator, sanitized);
            }
            if (cur_rev > latest_rev) latest_rev = cur_rev;

            return .{ .ok = .{
                .subscription_id = sub_id,
                .cursor = .{
                    .database_epoch = cur_epoch,
                    .partition_id = try self.allocator.dupe(u8, part_id),
                    .revision = latest_rev,
                    .query_hash = qhash,
                    .security_version = cur_sec_ver,
                },
                .snapshot = try self.allocator.alloc(RecordEnvelope, 0),
                .deltas = try deltas.toOwnedSlice(self.allocator),
            } };
        }

        // Fresh Subscribe: open MVCC snapshot R -> verify retention R+1 -> snapshot -> replay R+1..live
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

        var ack_transferred = false;
        var snapshot_items: std.ArrayList(RecordEnvelope) = .empty;
        defer if (!ack_transferred) {
            for (snapshot_items.items) |r| r.deinit(self.allocator);
            snapshot_items.deinit(self.allocator);
        };

        switch (kind) {
            .exact_path => {
                if (try self.partition_engine.getEnvelopeDirect(part_id, target_path, snap.seq)) |rec| {
                    var rec_owned = true;
                    errdefer if (rec_owned) rec.deinit(self.allocator);
                    if (!rec.deleted and (auth == null or self.partition_engine.rls.canGet(rec.path, auth.?, rec.payload, self.partition_engine.membership))) {
                        try snapshot_items.append(self.allocator, rec);
                        rec_owned = false;
                    } else {
                        rec.deinit(self.allocator);
                        rec_owned = false;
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
                    if (scanned_keys >= max_snapshot_scanned_keys or snapshot_items.items.len >= max_snapshot_records) {
                        return .{ .resync = .{
                            .code = .query_too_expensive,
                            .reason = .backpressure,
                            .message = "subscription snapshot scan budget exceeded; narrow path or paginate",
                        } };
                    }
                    const entry_bytes = kv.key.len + kv.value.len;
                    if (snapshot_items.items.len > 0 and (entry_bytes > max_snapshot_bytes or snap_bytes > max_snapshot_bytes - entry_bytes)) {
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
                    var rec_owned = true;
                    errdefer if (rec_owned) rec.deinit(self.allocator);
                    if (rec.deleted) {
                        rec.deinit(self.allocator);
                        rec_owned = false;
                        continue;
                    }
                    if (auth) |ctx| {
                        if (!self.partition_engine.rls.canList(rec.path, ctx, rec.payload, self.partition_engine.membership)) {
                            rec.deinit(self.allocator);
                            rec_owned = false;
                            continue;
                        }
                    }
                    snap_bytes +|= entry_bytes;
                    try snapshot_items.append(self.allocator, rec);
                    rec_owned = false;
                }
            },
        }

        const sub_id = try self.registerSubscription(
            target_path,
            kind,
            part_id,
            auth,
            cur_sec_ver,
            qhash,
            snap_rev,
        );
        const sub = self.subscriptions.get(sub_id).?;

        // Replay R+1..live that committed between snapshot R and live registration (bounded)
        const replay_scan = ChangeJournal.scanFromBounded(
            self.allocator,
            self.partition_engine.lsm,
            part_id,
            snap_rev,
            null,
            .{
                .max_events = max_replay_events,
                .max_bytes = max_replay_bytes,
                .max_scanned_keys = max_replay_scanned_keys,
            },
        ) catch |err| switch (err) {
            error.CursorExpired => {
                _ = self.unsubscribe(sub_id);
                return .{ .resync = .{
                    .code = .cursor_expired,
                    .reason = .cursor_expired,
                    .message = "change journal expired during replay",
                } };
            },
            else => {
                _ = self.unsubscribe(sub_id);
                return err;
            },
        };
        defer replay_scan.deinit(self.allocator);
        if (replay_scan.truncated) {
            _ = self.unsubscribe(sub_id);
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
            if (!matchesTarget(target_path, kind, ev.record_path)) continue;
            if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) continue;
            sub.markEventSeen(ev.revision, ev.ordinal);
            const sanitized = try self.sanitizeEventForSub(self.allocator, sub, ev, cur_sec_ver) orelse continue;
            if (ev.revision > cursor_rev) cursor_rev = ev.revision;
            try deltas.append(self.allocator, sanitized);
        }

        const snap_slice = try snapshot_items.toOwnedSlice(self.allocator);
        errdefer {
            for (snap_slice) |r| r.deinit(self.allocator);
            self.allocator.free(snap_slice);
        }
        const delta_slice = try deltas.toOwnedSlice(self.allocator);
        errdefer {
            for (delta_slice) |ev| ev.deinit(self.allocator);
            self.allocator.free(delta_slice);
        }
        const pid_dup = try self.allocator.dupe(u8, part_id);
        ack_transferred = true;

        return .{ .ok = .{
            .subscription_id = sub_id,
            .cursor = .{
                .database_epoch = cur_epoch,
                .partition_id = pid_dup,
                .revision = cursor_rev,
                .query_hash = qhash,
                .security_version = cur_sec_ver,
            },
            .snapshot = snap_slice,
            .deltas = delta_slice,
        } };
    }

    pub fn unsubscribe(self: *ClassAEngine, sub_id: u64) bool {
        const kv = self.subscriptions.fetchRemove(sub_id) orelse return false;
        const sub = kv.value;
        const index_map = switch (sub.kind) {
            .exact_path => &self.by_exact_path,
            .direct_collection => &self.by_collection_path,
        };
        if (index_map.getPtr(sub.target_path.bytes)) |list| {
            for (list.items, 0..) |id, i| {
                if (id == sub_id) {
                    _ = list.swapRemove(i);
                    break;
                }
            }
            if (list.items.len == 0) {
                if (index_map.fetchRemove(sub.target_path.bytes)) |removed| {
                    self.allocator.free(removed.key);
                    var rem_list = removed.value;
                    rem_list.deinit(self.allocator);
                }
            }
        }
        sub.deinit(self.allocator);
        self.allocator.destroy(sub);
        return true;
    }

    /// O(1) dispatch of committed `ChangeEvent`s into matching subscriptions.
    /// Deduplicates by `(revision, ordinal)` and applies `filterOutboundEvent` RLS.
    pub fn ingestEvents(self: *ClassAEngine, events: []const ChangeEvent) Allocator.Error!void {
        for (events) |ev| {
            // 1. Exact-path subscribers
            if (self.by_exact_path.get(ev.record_path.bytes)) |sub_ids| {
                for (sub_ids.items) |sid| {
                    if (self.subscriptions.get(sid)) |sub| {
                        try self.deliverToSub(sub, ev);
                    }
                }
            }
            // 2. Direct-collection subscribers
            if (ev.record_path.parent()) |parent| {
                if (self.by_collection_path.get(parent.bytes)) |sub_ids| {
                    for (sub_ids.items) |sid| {
                        if (self.subscriptions.get(sid)) |sub| {
                            try self.deliverToSub(sub, ev);
                        }
                    }
                }
            }
        }
    }

    /// Replays journal events `after_revision..live` into an active subscription (with dedup & RLS).
    pub fn pollAndIngest(self: *ClassAEngine, sub_id: u64) anyerror!void {
        const sub = self.subscriptions.get(sub_id) orelse return;
        const events = try ChangeJournal.scanFrom(
            self.allocator,
            self.partition_engine.lsm,
            sub.partition_id,
            sub.last_revision,
            null,
        );
        defer ChangeJournal.freeEvents(self.allocator, events);

        for (events) |ev| {
            if (!matchesTarget(sub.target_path, sub.kind, ev.record_path)) continue;
            try self.deliverToSub(sub, ev);
        }
    }

    /// Updates an existing subscription's `AuthContext` & absolute JWT expiry on explicit
    /// same-subject token refresh. Returns false if `sub_id` does not exist or subject differs.
    pub fn rebindSubscriptionAuth(self: *ClassAEngine, sub_id: u64, new_auth: AuthContext) Allocator.Error!bool {
        const sub = self.subscriptions.get(sub_id) orelse return false;
        if (sub.auth) |old| {
            if (!std.mem.eql(u8, old.uid, new_auth.uid)) return false;
        }
        const cloned = try new_auth.clone(self.allocator);
        if (sub.auth) |old| old.deinit(self.allocator);
        sub.auth = cloned;
        sub.auth_exp_sec = extractAuthExpSec(cloned);
        sub.sub_security_version = self.partition_engine.currentSecurityVersion();
        return true;
    }

    pub fn isSubscriptionExpired(self: *const ClassAEngine, sub_id: u64) bool {
        const sub = self.subscriptions.get(sub_id) orelse return true;
        if (sub.auth_exp_sec) |exp| {
            const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
            return now_sec >= exp;
        }
        return false;
    }

    /// Drains pending deltas for `sub_id`, re-running centralized RLS sanitization & JWT expiry checks
    /// at the latest `security_version` right before delivery so live ACL revocations, token expiry,
    /// and pre-update redactions block unauthorized payloads.
    pub fn drainPendingDeltas(self: *ClassAEngine, allocator: Allocator, sub_id: u64) Allocator.Error![]ChangeEvent {
        const sub = self.subscriptions.get(sub_id) orelse return try allocator.alloc(ChangeEvent, 0);
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();

        var out: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (out.items) |ev| ev.deinit(allocator);
            out.deinit(allocator);
        }

        for (sub.pending_deltas.items) |ev| {
            if (try self.sanitizeEventForSub(allocator, sub, ev, cur_sec_ver)) |sanitized| {
                try out.append(allocator, sanitized);
            }
            ev.deinit(self.allocator);
        }
        sub.pending_deltas.clearRetainingCapacity();
        sub.sub_security_version = cur_sec_ver;
        return out.toOwnedSlice(allocator);
    }

    fn deliverToSub(self: *ClassAEngine, sub: *Subscription, ev: ChangeEvent) Allocator.Error!void {
        if (!sub.shouldAcceptEvent(ev.revision, ev.ordinal)) return;
        sub.markEventSeen(ev.revision, ev.ordinal);
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        const sanitized = try self.sanitizeEventForSub(self.allocator, sub, ev, cur_sec_ver) orelse return;
        errdefer sanitized.deinit(self.allocator);
        try sub.pending_deltas.append(self.allocator, sanitized);
    }

    fn sanitizeEventForSub(
        self: *const ClassAEngine,
        allocator: Allocator,
        sub: *const Subscription,
        ev: ChangeEvent,
        current_sec_ver: u64,
    ) Allocator.Error!?ChangeEvent {
        const auth = sub.auth orelse return try ev.clone(allocator);
        const op: security.Operation = switch (sub.kind) {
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
            current_sec_ver,
            self.partition_engine.membership,
            sub.auth_exp_sec,
            now_sec,
        );
    }

    fn extractAuthExpSec(auth: AuthContext) ?i64 {
        return auth.effectiveExpSec();
    }

    fn registerSubscription(
        self: *ClassAEngine,
        target_path: Path,
        kind: SubscriptionKind,
        partition_id: []const u8,
        auth: ?AuthContext,
        sec_ver: u64,
        qhash: u64,
        start_rev: u64,
    ) Allocator.Error!u64 {
        const sub_id = self.next_sub_id;
        self.next_sub_id += 1;

        const sub = try self.allocator.create(Subscription);
        errdefer self.allocator.destroy(sub);

        const path_dup = try target_path.clone(self.allocator);
        errdefer path_dup.deinit(self.allocator);
        const pid_dup = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(pid_dup);
        const auth_dup = if (auth) |a| try a.clone(self.allocator) else null;
        errdefer if (auth_dup) |a| a.deinit(self.allocator);
        const exp_sec: ?i64 = if (auth_dup) |a| extractAuthExpSec(a) else null;

        sub.* = .{
            .id = sub_id,
            .kind = kind,
            .target_path = path_dup,
            .partition_id = pid_dup,
            .auth = auth_dup,
            .auth_exp_sec = exp_sec,
            .sub_security_version = sec_ver,
            .query_hash = qhash,
            .last_revision = start_rev,
            .last_ordinal = std.math.maxInt(u32),
            .has_last_event = start_rev > 0,
        };

        try self.subscriptions.put(self.allocator, sub_id, sub);
        errdefer _ = self.subscriptions.remove(sub_id);

        const index_map = switch (kind) {
            .exact_path => &self.by_exact_path,
            .direct_collection => &self.by_collection_path,
        };
        if (index_map.getPtr(target_path.bytes)) |list| {
            try list.append(self.allocator, sub_id);
        } else {
            const key_dup = try self.allocator.dupe(u8, target_path.bytes);
            errdefer self.allocator.free(key_dup);
            var list: std.ArrayList(u64) = .empty;
            errdefer list.deinit(self.allocator);
            try list.append(self.allocator, sub_id);
            try index_map.put(self.allocator, key_dup, list);
        }

        return sub_id;
    }

    fn resolveTargetPartition(self: *const ClassAEngine, target_path: Path) ![]u8 {
        return self.partition_engine.boundaries.resolveCollectionPartition(self.allocator, target_path);
    }

    fn onPartitionEvents(ptr: *anyopaque, events: []const ChangeEvent) void {
        const self: *ClassAEngine = @ptrCast(@alignCast(ptr));
        self.ingestEvents(events) catch {};
    }
};

fn matchesTarget(target_path: Path, kind: SubscriptionKind, record_path: Path) bool {
    return switch (kind) {
        .exact_path => record_path.eql(target_path),
        .direct_collection => record_path.isDirectChildOf(target_path),
    };
}

fn computeSubHash(target_path: Path, kind: SubscriptionKind) u64 {
    var h = std.hash.Wyhash.init(0x5A44425F434C41);
    h.update(&.{@backingInt(kind)});
    h.update(target_path.bytes);
    return h.final();
}
