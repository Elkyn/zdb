const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const types = @import("types.zig");
const view_maintainer = @import("view_maintainer.zig");

const ChangeEvent = model.ChangeEvent;
const ResyncSignal = types.ResyncSignal;
pub const ResyncReason = codec.wire_codec.SubscribeResyncReason;
const ViewDelta = view_maintainer.ViewDelta;
const InvalidateSignal = view_maintainer.InvalidateSignal;

pub const BackpressureConfig = struct {
    max_pending_bytes: usize = 1024 * 1024, // 1 MiB per connection
    max_tenant_pending_bytes: usize = 16 * 1024 * 1024, // 16 MiB per tenant
    max_subscriptions_per_conn: usize = 256,
    max_subscriptions_per_tenant: usize = 4096,
};

pub const OutboundPayload = union(enum) {
    change_event: ChangeEvent,
    view_delta: ViewDelta,
    invalidate: InvalidateSignal,

    pub fn clone(self: OutboundPayload, allocator: Allocator) Allocator.Error!OutboundPayload {
        return switch (self) {
            .change_event => |ev| .{ .change_event = try ev.clone(allocator) },
            .view_delta => |vd| .{ .view_delta = try vd.clone(allocator) },
            .invalidate => |sig| .{ .invalidate = try sig.clone(allocator) },
        };
    }

    pub fn deinit(self: OutboundPayload, allocator: Allocator) void {
        switch (self) {
            .change_event => |ev| ev.deinit(allocator),
            .view_delta => |vd| vd.deinit(allocator),
            .invalidate => |sig| sig.deinit(allocator),
        }
    }
};

/// Thread-safe reference-counted immutable outbound payload for zero-clone 1->N fan-out.
pub const SharedPayload = struct {
    allocator: Allocator,
    refcount: std.atomic.Value(usize),
    payload: OutboundPayload,

    pub fn create(allocator: Allocator, payload: OutboundPayload) Allocator.Error!*SharedPayload {
        const sp = try allocator.create(SharedPayload);
        sp.* = .{
            .allocator = allocator,
            .refcount = std.atomic.Value(usize).init(1),
            .payload = payload,
        };
        return sp;
    }

    pub fn retain(self: *SharedPayload) void {
        _ = self.refcount.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *SharedPayload) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            const alloc = self.allocator;
            self.payload.deinit(alloc);
            alloc.destroy(self);
        }
    }
};

/// Compact 24-byte queued outbound entry stored inside per-connection queues.
/// Avoids copying ~176-byte `OutboundPayload` values per subscriber on enqueue and drain.
pub const QueuedEntry = struct {
    sub_id: u64,
    byte_size: usize,
    shared: *SharedPayload,

    pub fn deinit(self: QueuedEntry) void {
        self.shared.release();
    }

    pub fn toOutboundItem(self: QueuedEntry) OutboundItem {
        return .{
            .sub_id = self.sub_id,
            .byte_size = self.byte_size,
            .payload = self.shared.payload,
            .shared = self.shared,
        };
    }
};

pub const OutboundItem = struct {
    sub_id: u64,
    byte_size: usize,
    payload: OutboundPayload,
    shared: ?*SharedPayload = null,

    pub fn clone(self: OutboundItem, allocator: Allocator) Allocator.Error!OutboundItem {
        if (self.shared) |sp| {
            sp.retain();
            return .{
                .sub_id = self.sub_id,
                .byte_size = self.byte_size,
                .payload = sp.payload,
                .shared = sp,
            };
        }
        return .{
            .sub_id = self.sub_id,
            .byte_size = self.byte_size,
            .payload = try self.payload.clone(allocator),
            .shared = null,
        };
    }

    pub fn deinit(self: OutboundItem, allocator: Allocator) void {
        if (self.shared) |sp| {
            sp.release();
        } else {
            self.payload.deinit(allocator);
        }
    }
};

pub const EnqueueStatus = enum {
    enqueued,
    dropped_force_resync,
    connection_not_found,
};

pub const DrainResult = struct {
    items: []OutboundItem,
    force_resync: ?ResyncSignal,

    pub fn deinit(self: DrainResult, allocator: Allocator) void {
        for (self.items) |it| it.deinit(allocator);
        if (self.items.len > 0) allocator.free(self.items);
    }
};

const TenantState = struct {
    tenant_id: []u8,
    conn_count: usize = 0,
    sub_count: usize = 0,
    pending_bytes: usize = 0,

    fn deinit(self: *TenantState, allocator: Allocator) void {
        allocator.free(self.tenant_id);
    }
};

const default_backpressure_resync = ResyncSignal{
    .code = .force_resync,
    .reason = .backpressure,
    .message = "outbound queue exceeded max_pending_bytes; resync required",
};

const ConnQueue = struct {
    conn_id: u64,
    tenant_id: []u8,
    tenant_state: *TenantState,
    sub_ids: std.ArrayList(u64) = .empty,
    queue: std.ArrayList(QueuedEntry) = .empty,
    pending_bytes: usize = 0,
    force_resync_pending: bool = false,
    force_resync_signal: ?ResyncSignal = null,
    resync_subs: std.AutoHashMapUnmanaged(u64, ResyncSignal) = .empty,

    fn deinit(self: *ConnQueue, allocator: Allocator) void {
        allocator.free(self.tenant_id);
        self.sub_ids.deinit(allocator);
        for (self.queue.items) |it| it.deinit();
        self.queue.deinit(allocator);
        self.resync_subs.deinit(allocator);
    }
};

/// Bounded per-connection and per-tenant outbound queue manager.
/// - Enforces `max_subscriptions_per_conn`, `max_subscriptions_per_tenant`,
///   `max_pending_bytes`, and `max_tenant_pending_bytes`.
/// - Exceeding byte bounds drops queued deltas cleanly, emits `FORCE_RESYNC`,
///   and guarantees bounded memory (`pending_socket_bytes`).
pub const BackpressureManager = struct {
    allocator: Allocator,
    config: BackpressureConfig,
    connections: std.AutoHashMapUnmanaged(u64, *ConnQueue) = .empty,
    tenants: std.StringHashMapUnmanaged(*TenantState) = .empty,
    sub_to_conn: std.AutoHashMapUnmanaged(u64, u64) = .empty,

    total_pending_socket_bytes: usize = 0,
    resync_triggered_count: u64 = 0,
    dropped_events_count: u64 = 0,

    pub fn init(allocator: Allocator, config: BackpressureConfig) BackpressureManager {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *BackpressureManager) void {
        var cit = self.connections.valueIterator();
        while (cit.next()) |cp| {
            cp.*.deinit(self.allocator);
            self.allocator.destroy(cp.*);
        }
        self.connections.deinit(self.allocator);

        var tit = self.tenants.valueIterator();
        while (tit.next()) |tp| {
            tp.*.deinit(self.allocator);
            self.allocator.destroy(tp.*);
        }
        self.tenants.deinit(self.allocator);
        self.sub_to_conn.deinit(self.allocator);
    }

    pub fn pendingSocketBytes(self: *const BackpressureManager) usize {
        return self.total_pending_socket_bytes;
    }

    pub fn connectionPendingBytes(self: *const BackpressureManager, conn_id: u64) usize {
        const conn = self.connections.get(conn_id) orelse return 0;
        return conn.pending_bytes;
    }

    pub fn tenantPendingBytes(self: *const BackpressureManager, tenant_id: []const u8) usize {
        const t = self.tenants.get(tenant_id) orelse return 0;
        return t.pending_bytes;
    }

    pub fn isForceResyncPending(self: *const BackpressureManager, conn_id: u64) bool {
        const conn = self.connections.get(conn_id) orelse return false;
        return conn.force_resync_pending or conn.resync_subs.count() > 0;
    }

    pub fn isSubForceResyncPending(self: *const BackpressureManager, sub_id: u64) bool {
        const conn_id = self.sub_to_conn.get(sub_id) orelse return false;
        const cq = self.connections.get(conn_id) orelse return false;
        return cq.resync_subs.contains(sub_id) or (cq.force_resync_pending and cq.resync_subs.count() == 0);
    }

    /// Consumes and returns any pending `ResyncSignal` for `sub_id` without clearing
    /// sibling subscriptions' pending resync state on the same connection.
    pub fn takeSubForceResync(self: *BackpressureManager, sub_id: u64) ?ResyncSignal {
        const conn_id = self.sub_to_conn.get(sub_id) orelse return null;
        const cq = self.connections.get(conn_id) orelse return null;
        if (cq.resync_subs.fetchRemove(sub_id)) |kv| {
            if (cq.resync_subs.count() == 0) {
                cq.force_resync_pending = false;
                cq.force_resync_signal = null;
            }
            return kv.value;
        }
        if (cq.force_resync_pending and cq.resync_subs.count() == 0) {
            const sig = cq.force_resync_signal orelse default_backpressure_resync;
            cq.force_resync_pending = false;
            cq.force_resync_signal = null;
            return sig;
        }
        return null;
    }

    pub fn clearSubForceResync(self: *BackpressureManager, sub_id: u64) void {
        _ = self.takeSubForceResync(sub_id);
    }

    pub fn clearForceResync(self: *BackpressureManager, conn_id: u64) void {
        const conn = self.connections.get(conn_id) orelse return;
        conn.force_resync_pending = false;
        conn.force_resync_signal = null;
        conn.resync_subs.clearRetainingCapacity();
    }

    /// Infallibly purges all queued outbound items for `conn_id` and marks the entire
    /// connection for mandatory `FORCE_RESYNC` with `reason`.
    pub fn forceResyncConnection(self: *BackpressureManager, conn_id: u64, reason: ResyncReason) void {
        const cq = self.connections.get(conn_id) orelse return;
        var freed_bytes: usize = 0;
        for (cq.queue.items) |it| {
            freed_bytes += it.byte_size;
            it.deinit();
        }
        self.dropped_events_count += @intCast(cq.queue.items.len);
        cq.queue.clearRetainingCapacity();
        self.releaseBytes(cq, freed_bytes);
        cq.resync_subs.clearRetainingCapacity();
        cq.force_resync_pending = true;
        cq.force_resync_signal = .{
            .code = .force_resync,
            .reason = reason,
            .message = switch (reason) {
                .backpressure => default_backpressure_resync.message,
                else => "connection forced to resync",
            },
        };
        self.resync_triggered_count += 1;
    }

    /// Marks `sub_id` for mandatory `FORCE_RESYNC` with an explicit `ResyncSignal`,
    /// immediately purging all queued outbound items belonging to `sub_id` so no stale
    /// pre-downgrade deltas or `view_exit` paths can be delivered without disturbing
    /// unrelated sibling subscriptions on the same connection.
    pub fn markForceResyncForSub(self: *BackpressureManager, sub_id: u64, signal: ResyncSignal) Allocator.Error!bool {
        const conn_id = self.sub_to_conn.get(sub_id) orelse return false;
        const cq = self.connections.get(conn_id) orelse return false;
        if (cq.queue.items.len > 0) {
            var w: usize = 0;
            var freed_bytes: usize = 0;
            var dropped: u64 = 0;
            for (cq.queue.items) |it| {
                if (it.sub_id == sub_id) {
                    freed_bytes += it.byte_size;
                    it.deinit();
                    dropped += 1;
                } else {
                    cq.queue.items[w] = it;
                    w += 1;
                }
            }
            cq.queue.items.len = w;
            self.dropped_events_count += dropped;
            self.releaseBytes(cq, freed_bytes);
        }
        const already = cq.resync_subs.contains(sub_id);
        try cq.resync_subs.put(self.allocator, sub_id, signal);
        if (!already) {
            self.resync_triggered_count += 1;
        }
        return true;
    }

    /// Single-pass O(M) drain of all queued outbound items for `conn_id`.
    /// Alias for `drainConnection` that clears `cq.queue`, resets `cq.pending_bytes`,
    /// decrements tenant `pending_bytes`, and returns owned `OutboundItem`s tagged with `.sub_id`.
    pub fn drainAllForConnection(self: *BackpressureManager, allocator: Allocator, conn_id: u64) Allocator.Error!DrainResult {
        return self.drainConnection(allocator, conn_id);
    }

    pub fn registerConnection(self: *BackpressureManager, conn_id: u64, tenant_id: []const u8) Allocator.Error!void {
        if (self.connections.contains(conn_id)) return;
        const t = try self.getOrCreateTenant(tenant_id);
        errdefer self.pruneTenantIfEmpty(tenant_id);

        const cq = try self.allocator.create(ConnQueue);
        errdefer self.allocator.destroy(cq);
        const tid_copy = try self.allocator.dupe(u8, tenant_id);
        errdefer self.allocator.free(tid_copy);
        cq.* = .{
            .conn_id = conn_id,
            .tenant_id = tid_copy,
            .tenant_state = t,
        };
        try self.connections.put(self.allocator, conn_id, cq);
        t.conn_count += 1;
    }

    /// Atomically moves `conn_id` from its current tenant quota bucket to `new_tenant_id`,
    /// enforcing `max_subscriptions_per_tenant` before mutating state and pruning the old
    /// tenant entry when it becomes empty.
    pub fn rebindConnectionTenant(
        self: *BackpressureManager,
        conn_id: u64,
        new_tenant_id: []const u8,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        const cq = self.connections.get(conn_id) orelse return error.ConnectionNotFound;
        if (std.mem.eql(u8, cq.tenant_id, new_tenant_id)) return;

        const subs_moved = cq.sub_ids.items.len;
        if (subs_moved > 0 and self.config.max_subscriptions_per_tenant > 0) {
            const existing_subs = if (self.tenants.get(new_tenant_id)) |nt| nt.sub_count else 0;
            if (existing_subs +| subs_moved > self.config.max_subscriptions_per_tenant) {
                return error.QuotaExceeded;
            }
        }

        const new_tid_dup = try self.allocator.dupe(u8, new_tenant_id);
        errdefer self.allocator.free(new_tid_dup);
        const new_t = try self.getOrCreateTenant(new_tenant_id);

        // Infallible atomic transfer from old tenant bucket to new tenant bucket.
        const bytes_moved = cq.pending_bytes;
        const old_t = cq.tenant_state;
        const old_tid = cq.tenant_id;
        old_t.sub_count -|= subs_moved;
        old_t.pending_bytes -|= bytes_moved;
        old_t.conn_count -|= 1;
        new_t.sub_count += subs_moved;
        new_t.pending_bytes += bytes_moved;
        new_t.conn_count += 1;

        cq.tenant_state = new_t;
        cq.tenant_id = new_tid_dup;
        self.pruneTenantIfEmpty(old_tid);
        self.allocator.free(old_tid);
    }

    pub fn unregisterConnection(self: *BackpressureManager, conn_id: u64) void {
        const kv = self.connections.fetchRemove(conn_id) orelse return;
        const cq = kv.value;

        const t = cq.tenant_state;
        t.sub_count -|= cq.sub_ids.items.len;
        t.pending_bytes -|= cq.pending_bytes;
        t.conn_count -|= 1;
        self.pruneTenantIfEmpty(cq.tenant_id);
        self.total_pending_socket_bytes -|= cq.pending_bytes;

        for (cq.sub_ids.items) |sid| {
            _ = self.sub_to_conn.remove(sid);
        }

        cq.deinit(self.allocator);
        self.allocator.destroy(cq);
    }

    pub fn addSubscription(
        self: *BackpressureManager,
        conn_id: u64,
        sub_id: u64,
    ) error{ ConnectionNotFound, QuotaExceeded, OutOfMemory }!void {
        const cq = self.connections.get(conn_id) orelse return error.ConnectionNotFound;
        const t = cq.tenant_state;

        if (self.config.max_subscriptions_per_conn > 0 and
            cq.sub_ids.items.len >= self.config.max_subscriptions_per_conn)
        {
            return error.QuotaExceeded;
        }
        if (self.config.max_subscriptions_per_tenant > 0 and
            t.sub_count >= self.config.max_subscriptions_per_tenant)
        {
            return error.QuotaExceeded;
        }

        try cq.sub_ids.append(self.allocator, sub_id);
        errdefer _ = cq.sub_ids.pop();
        try self.sub_to_conn.put(self.allocator, sub_id, conn_id);
        t.sub_count += 1;
    }

    pub fn removeSubscription(self: *BackpressureManager, sub_id: u64) void {
        const kv = self.sub_to_conn.fetchRemove(sub_id) orelse return;
        const conn_id = kv.value;
        const cq = self.connections.get(conn_id) orelse return;

        for (cq.sub_ids.items, 0..) |sid, i| {
            if (sid == sub_id) {
                _ = cq.sub_ids.swapRemove(i);
                cq.tenant_state.sub_count -|= 1;
                break;
            }
        }

        _ = cq.resync_subs.remove(sub_id);
        if (cq.resync_subs.count() == 0 and cq.force_resync_pending) {
            cq.force_resync_pending = false;
            cq.force_resync_signal = null;
        }

        // Drop any queued outbound items belonging to this removed subscription
        var w: usize = 0;
        var freed_bytes: usize = 0;
        for (cq.queue.items) |it| {
            if (it.sub_id == sub_id) {
                freed_bytes += it.byte_size;
                it.deinit();
            } else {
                cq.queue.items[w] = it;
                w += 1;
            }
        }
        cq.queue.items.len = w;
        self.releaseBytes(cq, freed_bytes);
    }

    pub fn enqueueChangeEvent(self: *BackpressureManager, sub_id: u64, ev: ChangeEvent) Allocator.Error!EnqueueStatus {
        const conn_id = self.sub_to_conn.get(sub_id) orelse return .connection_not_found;
        const bytes = estimateEventBytes(ev);
        if (try self.checkAndTripQuota(conn_id, sub_id, bytes)) |status| return status;
        const cloned = try ev.clone(self.allocator);
        return self.enqueuePayload(conn_id, sub_id, bytes, .{ .change_event = cloned });
    }

    pub fn enqueueViewDelta(self: *BackpressureManager, sub_id: u64, vd: ViewDelta) Allocator.Error!EnqueueStatus {
        const conn_id = self.sub_to_conn.get(sub_id) orelse return .connection_not_found;
        const bytes = estimateViewDeltaBytes(vd);
        if (try self.checkAndTripQuota(conn_id, sub_id, bytes)) |status| return status;
        const cloned = try vd.clone(self.allocator);
        return self.enqueuePayload(conn_id, sub_id, bytes, .{ .view_delta = cloned });
    }

    pub fn enqueueInvalidate(self: *BackpressureManager, sig: InvalidateSignal) Allocator.Error!EnqueueStatus {
        const conn_id = self.sub_to_conn.get(sig.sub_id) orelse return .connection_not_found;
        const bytes = estimateInvalidateBytes(sig);
        if (try self.checkAndTripQuota(conn_id, sig.sub_id, bytes)) |status| return status;
        const cloned = try sig.clone(self.allocator);
        return self.enqueuePayload(conn_id, sig.sub_id, bytes, .{ .invalidate = cloned });
    }

    /// Zero-clone enqueue of a ref-counted shared immutable payload (used for 1->N fan-out).
    pub fn enqueueSharedPayload(
        self: *BackpressureManager,
        sub_id: u64,
        byte_size: usize,
        sp: *SharedPayload,
    ) Allocator.Error!EnqueueStatus {
        const conn_id = self.sub_to_conn.get(sub_id) orelse return .connection_not_found;
        return self.enqueueSharedPayloadForConn(conn_id, sub_id, byte_size, sp);
    }

    /// Direct `conn_id` zero-clone enqueue avoiding the `sub_to_conn` HashMap lookup and
    /// `tenants` string-hash lookup on every fan-out subscriber.
    pub fn enqueueSharedPayloadForConn(
        self: *BackpressureManager,
        conn_id: u64,
        sub_id: u64,
        byte_size: usize,
        sp: *SharedPayload,
    ) Allocator.Error!EnqueueStatus {
        const cq = self.connections.get(conn_id) orelse return .connection_not_found;

        const has_resync_subs = cq.resync_subs.count() > 0;
        if ((has_resync_subs and cq.resync_subs.contains(sub_id)) or (cq.force_resync_pending and !has_resync_subs)) {
            self.dropped_events_count += 1;
            return .dropped_force_resync;
        }

        const t = cq.tenant_state;
        const conn_over = self.config.max_pending_bytes > 0 and
            (cq.pending_bytes +| byte_size > self.config.max_pending_bytes);
        const tenant_over = self.config.max_tenant_pending_bytes > 0 and
            (t.pending_bytes +| byte_size > self.config.max_tenant_pending_bytes);

        if (conn_over or tenant_over) {
            try self.tripConnectionOverflow(cq);
            return .dropped_force_resync;
        }

        sp.retain();
        errdefer sp.release();
        try cq.queue.append(self.allocator, .{
            .sub_id = sub_id,
            .byte_size = byte_size,
            .shared = sp,
        });
        cq.pending_bytes += byte_size;
        t.pending_bytes += byte_size;
        self.total_pending_socket_bytes += byte_size;
        return .enqueued;
    }

    /// Filters queued compact entries for a single connection without copying `OutboundPayload`.
    pub fn filterConnectionEntries(
        self: *BackpressureManager,
        conn_id: u64,
        ctx: *anyopaque,
        pred: *const fn (ctx: *anyopaque, entry: QueuedEntry) bool,
    ) void {
        const cq = self.connections.get(conn_id) orelse return;
        if (cq.queue.items.len == 0) return;
        var w: usize = 0;
        var freed_bytes: usize = 0;
        for (cq.queue.items) |it| {
            if (pred(ctx, it)) {
                cq.queue.items[w] = it;
                w += 1;
            } else {
                freed_bytes += it.byte_size;
                it.deinit();
                self.dropped_events_count += 1;
            }
        }
        cq.queue.items.len = w;
        self.releaseBytes(cq, freed_bytes);
    }

    /// Filters queued items for a single connection (O(conn_queue_len) instead of scanning all connections).
    pub fn filterConnectionQueued(
        self: *BackpressureManager,
        conn_id: u64,
        ctx: *anyopaque,
        pred: *const fn (ctx: *anyopaque, item: OutboundItem) bool,
    ) void {
        const cq = self.connections.get(conn_id) orelse return;
        if (cq.queue.items.len == 0) return;
        var w: usize = 0;
        var freed_bytes: usize = 0;
        for (cq.queue.items) |it| {
            if (pred(ctx, it.toOutboundItem())) {
                cq.queue.items[w] = it;
                w += 1;
            } else {
                freed_bytes += it.byte_size;
                it.deinit();
                self.dropped_events_count += 1;
            }
        }
        cq.queue.items.len = w;
        self.releaseBytes(cq, freed_bytes);
    }

    /// Filters all queued compact entries across every connection without copying `OutboundPayload`.
    pub fn filterAllEntries(
        self: *BackpressureManager,
        ctx: *anyopaque,
        pred: *const fn (ctx: *anyopaque, entry: QueuedEntry) bool,
    ) void {
        var cit = self.connections.valueIterator();
        while (cit.next()) |cp| {
            const cq = cp.*;
            if (cq.queue.items.len == 0) continue;
            var w: usize = 0;
            var freed_bytes: usize = 0;
            for (cq.queue.items) |it| {
                if (pred(ctx, it)) {
                    cq.queue.items[w] = it;
                    w += 1;
                } else {
                    freed_bytes += it.byte_size;
                    it.deinit();
                    self.dropped_events_count += 1;
                }
            }
            cq.queue.items.len = w;
            self.releaseBytes(cq, freed_bytes);
        }
    }

    /// Filters all queued items across every connection (used on live ACL revocation).
    /// Any item rejected by `pred` is immediately dropped and its bytes reclaimed.
    pub fn filterAllQueued(
        self: *BackpressureManager,
        ctx: *anyopaque,
        pred: *const fn (ctx: *anyopaque, item: OutboundItem) bool,
    ) void {
        var cit = self.connections.valueIterator();
        while (cit.next()) |cp| {
            const cq = cp.*;
            if (cq.queue.items.len == 0) continue;
            var w: usize = 0;
            var freed_bytes: usize = 0;
            for (cq.queue.items) |it| {
                if (pred(ctx, it.toOutboundItem())) {
                    cq.queue.items[w] = it;
                    w += 1;
                } else {
                    freed_bytes += it.byte_size;
                    it.deinit();
                    self.dropped_events_count += 1;
                }
            }
            cq.queue.items.len = w;
            self.releaseBytes(cq, freed_bytes);
        }
    }

    /// Zero-allocation (when `out` has capacity) drain of compact `QueuedEntry`s for `conn_id`.
    /// Transfers ownership of each `entry.shared` refcount to `out`.
    /// Returns a `ResyncSignal` (and appends nothing) if `FORCE_RESYNC` is pending.
    pub fn drainConnectionEntriesInto(
        self: *BackpressureManager,
        allocator: Allocator,
        conn_id: u64,
        out: *std.ArrayList(QueuedEntry),
    ) Allocator.Error!?ResyncSignal {
        const cq = self.connections.get(conn_id) orelse return null;

        if (cq.force_resync_pending or cq.resync_subs.count() > 0) {
            var sig = cq.force_resync_signal orelse default_backpressure_resync;
            if (!cq.force_resync_pending and cq.resync_subs.count() > 0) {
                var vit = cq.resync_subs.valueIterator();
                if (vit.next()) |s| sig = s.*;
            }
            cq.force_resync_pending = false;
            cq.force_resync_signal = null;
            cq.resync_subs.clearRetainingCapacity();
            return sig;
        }

        if (cq.queue.items.len == 0) return null;

        try out.appendSlice(allocator, cq.queue.items);
        cq.queue.clearRetainingCapacity();
        self.releaseBytes(cq, cq.pending_bytes);
        return null;
    }

    /// Drains outbound items (and any pending `FORCE_RESYNC` signal) for `conn_id`.
    pub fn drainConnection(self: *BackpressureManager, allocator: Allocator, conn_id: u64) Allocator.Error!DrainResult {
        const cq = self.connections.get(conn_id) orelse return .{
            .items = &.{},
            .force_resync = null,
        };

        if (cq.force_resync_pending or cq.resync_subs.count() > 0) {
            var sig = cq.force_resync_signal orelse default_backpressure_resync;
            if (!cq.force_resync_pending and cq.resync_subs.count() > 0) {
                var vit = cq.resync_subs.valueIterator();
                if (vit.next()) |s| sig = s.*;
            }
            cq.force_resync_pending = false;
            cq.force_resync_signal = null;
            cq.resync_subs.clearRetainingCapacity();
            return .{
                .items = &.{},
                .force_resync = sig,
            };
        }

        if (cq.queue.items.len == 0) {
            return .{
                .items = &.{},
                .force_resync = null,
            };
        }

        // Every queued entry owns a ref-counted `*SharedPayload` (freed via `sp.allocator`),
        // so moving entries into `out` never requires deep cloning even across allocators.
        const out = try allocator.alloc(OutboundItem, cq.queue.items.len);
        for (cq.queue.items, 0..) |entry, i| {
            out[i] = entry.toOutboundItem();
        }
        cq.queue.clearRetainingCapacity();
        self.releaseBytes(cq, cq.pending_bytes);
        return .{
            .items = out,
            .force_resync = null,
        };
    }

    fn tripConnectionOverflow(self: *BackpressureManager, cq: *ConnQueue) Allocator.Error!void {
        self.dropped_events_count += @intCast(cq.queue.items.len + 1);
        for (cq.queue.items) |it| it.deinit();
        cq.queue.clearRetainingCapacity();
        self.releaseBytes(cq, cq.pending_bytes);
        cq.force_resync_pending = true;
        if (cq.force_resync_signal == null) {
            cq.force_resync_signal = default_backpressure_resync;
        }
        self.resync_triggered_count += 1;
        // Mark EVERY active subscription on this connection as needing resync so
        // per-subscription draining (`drainSubscriptionEvents`) never silently drops
        // resync signals for sibling subscriptions after the first one drains.
        for (cq.sub_ids.items) |sid| {
            if (!cq.resync_subs.contains(sid)) {
                try cq.resync_subs.put(self.allocator, sid, default_backpressure_resync);
            }
        }
    }

    fn checkAndTripQuota(self: *BackpressureManager, conn_id: u64, sub_id: u64, byte_size: usize) Allocator.Error!?EnqueueStatus {
        const cq = self.connections.get(conn_id) orelse return .connection_not_found;
        const has_resync_subs = cq.resync_subs.count() > 0;
        if ((has_resync_subs and cq.resync_subs.contains(sub_id)) or (cq.force_resync_pending and !has_resync_subs)) {
            self.dropped_events_count += 1;
            return .dropped_force_resync;
        }
        const t = cq.tenant_state;
        const conn_over = self.config.max_pending_bytes > 0 and
            (cq.pending_bytes +| byte_size > self.config.max_pending_bytes);
        const tenant_over = self.config.max_tenant_pending_bytes > 0 and
            (t.pending_bytes +| byte_size > self.config.max_tenant_pending_bytes);
        if (conn_over or tenant_over) {
            try self.tripConnectionOverflow(cq);
            return .dropped_force_resync;
        }
        return null;
    }

    fn enqueuePayload(
        self: *BackpressureManager,
        conn_id: u64,
        sub_id: u64,
        byte_size: usize,
        payload: OutboundPayload,
    ) Allocator.Error!EnqueueStatus {
        const cq = self.connections.get(conn_id) orelse {
            payload.deinit(self.allocator);
            return .connection_not_found;
        };

        const has_resync_subs = cq.resync_subs.count() > 0;
        if ((has_resync_subs and cq.resync_subs.contains(sub_id)) or (cq.force_resync_pending and !has_resync_subs)) {
            payload.deinit(self.allocator);
            self.dropped_events_count += 1;
            return .dropped_force_resync;
        }

        const t = cq.tenant_state;
        const conn_over = self.config.max_pending_bytes > 0 and
            (cq.pending_bytes +| byte_size > self.config.max_pending_bytes);
        const tenant_over = self.config.max_tenant_pending_bytes > 0 and
            (t.pending_bytes +| byte_size > self.config.max_tenant_pending_bytes);

        if (conn_over or tenant_over) {
            // Drop incoming + all queued items cleanly and emit FORCE_RESYNC for all subs on conn
            payload.deinit(self.allocator);
            try self.tripConnectionOverflow(cq);
            return .dropped_force_resync;
        }

        const sp = SharedPayload.create(self.allocator, payload) catch |err| {
            payload.deinit(self.allocator);
            return err;
        };
        errdefer sp.release();
        try cq.queue.append(self.allocator, .{
            .sub_id = sub_id,
            .byte_size = byte_size,
            .shared = sp,
        });
        cq.pending_bytes += byte_size;
        t.pending_bytes += byte_size;
        self.total_pending_socket_bytes += byte_size;
        return .enqueued;
    }

    fn releaseBytes(self: *BackpressureManager, cq: *ConnQueue, bytes: usize) void {
        if (bytes == 0) return;
        cq.pending_bytes -|= bytes;
        cq.tenant_state.pending_bytes -|= bytes;
        self.total_pending_socket_bytes -|= bytes;
    }

    fn getOrCreateTenant(self: *BackpressureManager, tenant_id: []const u8) Allocator.Error!*TenantState {
        if (self.tenants.get(tenant_id)) |t| return t;
        const t = try self.allocator.create(TenantState);
        errdefer self.allocator.destroy(t);
        const tid_dup = try self.allocator.dupe(u8, tenant_id);
        errdefer self.allocator.free(tid_dup);
        t.* = .{ .tenant_id = tid_dup };
        try self.tenants.put(self.allocator, tid_dup, t);
        return t;
    }

    fn pruneTenantIfEmpty(self: *BackpressureManager, tenant_id: []const u8) void {
        const t = self.tenants.get(tenant_id) orelse return;
        if (t.sub_count == 0 and t.pending_bytes == 0 and t.conn_count == 0) {
            if (self.tenants.fetchRemove(tenant_id)) |removed| {
                removed.value.deinit(self.allocator);
                self.allocator.destroy(removed.value);
            }
        }
    }
};

pub fn estimateEventBytes(ev: ChangeEvent) usize {
    var total: usize = 64 + ev.partition_id.len + ev.mutation_id.len + ev.record_path.bytes.len;
    for (ev.changed_fields) |cf| total += 4 + cf.len;
    total += model.estimatePayloadBytes(ev.before_indexed_fields);
    total += model.estimatePayloadBytes(ev.after_or_delta);
    return total;
}

pub fn estimateViewDeltaBytes(vd: ViewDelta) usize {
    var total: usize = 64 + vd.record_path.bytes.len;
    if (vd.record) |r| {
        total += r.partition_id.len + r.path.bytes.len + model.estimatePayloadBytes(r.payload);
    }
    if (vd.full_payload) |fp| {
        total += model.estimatePayloadBytes(fp);
    }
    return total;
}

pub fn estimateInvalidateBytes(sig: InvalidateSignal) usize {
    var total: usize = 32 + sig.partition_id.len;
    if (sig.trigger_path) |tp| {
        total += tp.bytes.len;
    }
    if (sig.trigger_doc) |td| {
        total += model.estimatePayloadBytes(td);
    }
    return total;
}

test "BackpressureManager bounds memory, enforces quotas, and triggers FORCE_RESYNC" {
    const testing = std.testing;
    var bp = BackpressureManager.init(testing.allocator, .{
        .max_pending_bytes = 256,
        .max_tenant_pending_bytes = 512,
        .max_subscriptions_per_conn = 2,
        .max_subscriptions_per_tenant = 3,
    });
    defer bp.deinit();

    try bp.registerConnection(1, "acme");
    try bp.registerConnection(2, "acme");

    try bp.addSubscription(1, 10);
    try bp.addSubscription(1, 11);
    // 3rd sub on conn 1 exceeds max_subscriptions_per_conn = 2
    try testing.expectError(error.QuotaExceeded, bp.addSubscription(1, 12));
    try bp.addSubscription(2, 20);
    // 4th sub on tenant acme exceeds max_subscriptions_per_tenant = 3
    try testing.expectError(error.QuotaExceeded, bp.addSubscription(2, 21));

    const payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "0123456789abcdef0123456789abcdef0123456789abcdef" } },
    });
    defer payload.deinit(testing.allocator);

    const ev = ChangeEvent{
        .partition_id = "acme",
        .revision = 1,
        .ordinal = 0,
        .tx_id = 1,
        .mutation_id = "m1",
        .record_path = try model.Path.parse("/orgs/acme/posts/p1"),
        .op = .insert,
        .changed_fields = &.{"body"},
        .before_indexed_fields = .absent,
        .after_or_delta = payload,
    };

    // Enqueue 1 succeeds (under 256 bytes)
    const s1 = try bp.enqueueChangeEvent(10, ev);
    try testing.expectEqual(EnqueueStatus.enqueued, s1);
    try testing.expect(bp.pendingSocketBytes() > 0);
    try testing.expect(bp.pendingSocketBytes() <= 256);

    // Enqueue 2 exceeds 256 bytes -> drops queue cleanly & sets FORCE_RESYNC
    const s2 = try bp.enqueueChangeEvent(10, ev);
    try testing.expectEqual(EnqueueStatus.dropped_force_resync, s2);
    try testing.expectEqual(@as(usize, 0), bp.pendingSocketBytes());
    try testing.expect(bp.isForceResyncPending(10) == false); // conn_id=1
    try testing.expect(bp.isForceResyncPending(1));

    const drained = try bp.drainConnection(testing.allocator, 1);
    defer drained.deinit(testing.allocator);
    try testing.expect(drained.force_resync != null);
    try testing.expectEqual(model.ErrorCode.force_resync, drained.force_resync.?.code);
    try testing.expectEqual(@as(usize, 0), drained.items.len);
}

test "BackpressureManager charges full recursive trigger_doc bytes on InvalidateSignal (16 subs x 64 KiB vs 128 KiB budget)" {
    const testing = std.testing;
    var bp = BackpressureManager.init(testing.allocator, .{
        .max_pending_bytes = 128 * 1024,
        .max_tenant_pending_bytes = 512 * 1024,
        .max_subscriptions_per_conn = 64,
        .max_subscriptions_per_tenant = 64,
    });
    defer bp.deinit();

    try bp.registerConnection(1, "acme");
    for (1..17) |i| {
        try bp.addSubscription(1, @intCast(i));
    }

    const blob = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(blob);
    @memset(blob, 'A');

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .string = blob } },
    });
    defer doc.deinit(testing.allocator);

    const trig_path = try model.Path.parse("/orgs/acme/posts/p1");
    var enqueued_count: usize = 0;
    var dropped_count: usize = 0;

    for (1..17) |i| {
        const sig = InvalidateSignal{
            .sub_id = @intCast(i),
            .partition_id = "acme",
            .revision = 1,
            .trigger_path = trig_path,
            .trigger_doc = doc,
        };
        try testing.expect(estimateInvalidateBytes(sig) > 64 * 1024);
        const st = try bp.enqueueInvalidate(sig);
        switch (st) {
            .enqueued => enqueued_count += 1,
            .dropped_force_resync => dropped_count += 1,
            .connection_not_found => return error.TestUnexpectedResult,
        }
        try testing.expect(bp.pendingSocketBytes() <= 128 * 1024);
    }

    // With >64 KiB per invalidate signal and 128 KiB budget, at most 1 signal can fit before triggering FORCE_RESYNC
    try testing.expect(enqueued_count <= 1);
    try testing.expect(dropped_count >= 15);
    try testing.expect(bp.isForceResyncPending(1));
    try testing.expectEqual(@as(usize, 0), bp.pendingSocketBytes());

    const drained = try bp.drainConnection(testing.allocator, 1);
    defer drained.deinit(testing.allocator);
    try testing.expect(drained.force_resync != null);
    try testing.expectEqual(model.ErrorCode.force_resync, drained.force_resync.?.code);
}

test "BackpressureManager rebindConnectionTenant isolates principals, transfers counts, enforces quotas, and prunes empty buckets" {
    const testing = std.testing;
    var bp = BackpressureManager.init(testing.allocator, .{
        .max_pending_bytes = 1024,
        .max_tenant_pending_bytes = 2048,
        .max_subscriptions_per_conn = 2,
        .max_subscriptions_per_tenant = 3,
    });
    defer bp.deinit();

    // Register pre-auth connections under isolated per-connection buckets
    try bp.registerConnection(1, "unauth:1");
    try bp.registerConnection(2, "unauth:2");
    try bp.registerConnection(3, "unauth:3");
    try testing.expectEqual(@as(usize, 3), bp.tenants.count());

    // Authenticate conns 1 & 2 as Alice, conn 3 as Bob -> old unauth:* buckets pruned
    try bp.rebindConnectionTenant(1, "u:alice");
    try bp.rebindConnectionTenant(2, "u:alice");
    try bp.rebindConnectionTenant(3, "u:bob");
    try testing.expectEqual(@as(usize, 2), bp.tenants.count());
    try testing.expect(bp.tenants.get("unauth:1") == null);
    try testing.expect(bp.tenants.get("unauth:2") == null);
    try testing.expect(bp.tenants.get("unauth:3") == null);

    // Alice fills her entire tenant quota (3 subs across 2 connections)
    try bp.addSubscription(1, 101);
    try bp.addSubscription(1, 102);
    try bp.addSubscription(2, 103);
    try testing.expectError(error.QuotaExceeded, bp.addSubscription(2, 104));

    // Bob's isolated bucket is completely unaffected by Alice exhausting her quota!
    try bp.addSubscription(3, 201);
    try bp.addSubscription(3, 202);

    // Rebinding conn 3 (2 subs) into full u:alice (3 subs > cap 3) MUST fail atomically without mutating either bucket
    try testing.expectError(error.QuotaExceeded, bp.rebindConnectionTenant(3, "u:alice"));
    try testing.expectEqual(@as(usize, 3), bp.tenants.get("u:alice").?.sub_count);
    try testing.expectEqual(@as(usize, 2), bp.tenants.get("u:bob").?.sub_count);

    // Rebinding conn 3 (2 subs) into fresh u:carol transfers sub_count and prunes empty u:bob
    try bp.rebindConnectionTenant(3, "u:carol");
    try testing.expect(bp.tenants.get("u:bob") == null);
    try testing.expectEqual(@as(usize, 2), bp.tenants.get("u:carol").?.sub_count);
    try testing.expectEqual(@as(usize, 1), bp.tenants.get("u:carol").?.conn_count);

    // Unregistering all connections prunes all tenant buckets cleanly
    bp.unregisterConnection(1);
    bp.unregisterConnection(2);
    bp.unregisterConnection(3);
    try testing.expectEqual(@as(usize, 0), bp.tenants.count());
}
