const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const jwt = @import("jwt.zig");
const rls_parser = @import("rls_parser.zig");
const rls_compiler = @import("rls_compiler.zig");

const Path = model.Path;
const Value = model.Value;
const AuthContext = jwt.AuthContext;
const Operation = rls_parser.Operation;
const RlsEngine = rls_compiler.RlsEngine;
const MembershipLookup = rls_compiler.MembershipLookup;

pub const default_max_buffered_events: usize = 4096;

pub const RevocationEvent = struct {
    org_id: []const u8,
    uid: []const u8,
    new_security_version: u64,

    pub fn clone(self: RevocationEvent, allocator: Allocator) Allocator.Error!RevocationEvent {
        const org_copy = try allocator.dupe(u8, self.org_id);
        errdefer allocator.free(org_copy);
        const uid_copy = try allocator.dupe(u8, self.uid);
        return .{
            .org_id = org_copy,
            .uid = uid_copy,
            .new_security_version = self.new_security_version,
        };
    }

    pub fn deinit(self: RevocationEvent, allocator: Allocator) void {
        allocator.free(self.org_id);
        allocator.free(self.uid);
    }
};

/// Monotonic atomic `security_version` tracker shared across storage metadata,
/// membership mutations, rule updates, and active real-time subscriptions.
pub const SecurityVersionTracker = struct {
    version: std.atomic.Value(u64),

    pub fn init(initial_version: u64) SecurityVersionTracker {
        return .{ .version = std.atomic.Value(u64).init(initial_version) };
    }

    pub fn currentVersion(self: *const SecurityVersionTracker) u64 {
        return self.version.load(.acquire);
    }

    pub fn bump(self: *SecurityVersionTracker) u64 {
        return self.version.fetchAdd(1, .acq_rel) + 1;
    }

    pub fn setVersion(self: *SecurityVersionTracker, new_version: u64) void {
        self.version.store(new_version, .release);
    }
};

/// Returns true when a subscription's observed `sub_security_version` is behind
/// `current_security_version` and must be re-evaluated before delivering events.
pub fn shouldInvalidate(sub_security_version: u64, current_security_version: u64) bool {
    return sub_security_version < current_security_version;
}

const MemberKey = struct {
    org_id: []const u8,
    uid: []const u8,
};

const MemberKeyContext = struct {
    pub fn hash(_: MemberKeyContext, k: MemberKey) u64 {
        var h = std.hash.Wyhash.init(0);
        h.update(k.org_id);
        h.update(&.{0xFF});
        h.update(k.uid);
        return h.final();
    }

    pub fn eql(_: MemberKeyContext, a: MemberKey, b: MemberKey) bool {
        return std.mem.eql(u8, a.org_id, b.org_id) and std.mem.eql(u8, a.uid, b.uid);
    }
};

const MemberEntry = struct {
    key: MemberKey,
    role: []const u8,
};

/// Versioned `(org_id, uid) -> role` membership store.
/// Every grant, revocation, or rule update atomically bumps `SecurityVersionTracker`
/// and emits a bounded `RevocationEvent`.
pub const MembershipStore = struct {
    allocator: Allocator,
    tracker: *SecurityVersionTracker,
    entries: std.HashMapUnmanaged(MemberKey, MemberEntry, MemberKeyContext, 80),
    events: std.ArrayList(RevocationEvent),
    max_buffered_events: usize,

    pub fn init(allocator: Allocator, tracker: *SecurityVersionTracker) MembershipStore {
        return initWithCapacity(allocator, tracker, default_max_buffered_events);
    }

    pub fn initWithCapacity(
        allocator: Allocator,
        tracker: *SecurityVersionTracker,
        max_buffered_events: usize,
    ) MembershipStore {
        return .{
            .allocator = allocator,
            .tracker = tracker,
            .entries = .empty,
            .events = .empty,
            .max_buffered_events = max_buffered_events,
        };
    }

    pub fn deinit(self: *MembershipStore) void {
        var it = self.entries.valueIterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key.org_id);
            self.allocator.free(entry.key.uid);
            self.allocator.free(entry.role);
        }
        self.entries.deinit(self.allocator);

        for (self.events.items) |ev| ev.deinit(self.allocator);
        self.events.deinit(self.allocator);
    }

    pub fn currentVersion(self: *const MembershipStore) u64 {
        return self.tracker.currentVersion();
    }

    /// Inserts or updates a membership without bumping `security_version` or recording a
    /// revocation event (used when reloading persisted catalog state on startup).
    pub fn putMembershipSilent(
        self: *MembershipStore,
        org_id: []const u8,
        uid: []const u8,
        role: []const u8,
    ) Allocator.Error!void {
        const lookup_key = MemberKey{ .org_id = org_id, .uid = uid };
        const role_copy = try self.allocator.dupe(u8, role);
        errdefer self.allocator.free(role_copy);

        if (self.entries.getPtr(lookup_key)) |existing| {
            self.allocator.free(existing.role);
            existing.role = role_copy;
        } else {
            const org_copy = try self.allocator.dupe(u8, org_id);
            errdefer self.allocator.free(org_copy);
            const uid_copy = try self.allocator.dupe(u8, uid);
            errdefer self.allocator.free(uid_copy);
            const owned_key = MemberKey{ .org_id = org_copy, .uid = uid_copy };
            try self.entries.put(self.allocator, owned_key, .{
                .key = owned_key,
                .role = role_copy,
            });
        }
    }

    pub fn grantMembership(
        self: *MembershipStore,
        org_id: []const u8,
        uid: []const u8,
        role: []const u8,
    ) Allocator.Error!RevocationEvent {
        const lookup_key = MemberKey{ .org_id = org_id, .uid = uid };
        const role_copy = try self.allocator.dupe(u8, role);
        var role_owned = true;
        errdefer if (role_owned) self.allocator.free(role_copy);

        if (self.entries.getPtr(lookup_key)) |existing| {
            self.allocator.free(existing.role);
            existing.role = role_copy;
            role_owned = false;
        } else {
            const org_copy = try self.allocator.dupe(u8, org_id);
            errdefer self.allocator.free(org_copy);
            const uid_copy = try self.allocator.dupe(u8, uid);
            errdefer self.allocator.free(uid_copy);
            const owned_key = MemberKey{ .org_id = org_copy, .uid = uid_copy };
            try self.entries.put(self.allocator, owned_key, .{
                .key = owned_key,
                .role = role_copy,
            });
            role_owned = false;
        }

        const new_ver = self.tracker.bump();
        return self.recordEvent(org_id, uid, new_ver);
    }

    pub fn revokeMembership(
        self: *MembershipStore,
        org_id: []const u8,
        uid: []const u8,
    ) Allocator.Error!RevocationEvent {
        const lookup_key = MemberKey{ .org_id = org_id, .uid = uid };
        if (self.entries.fetchRemove(lookup_key)) |removed| {
            self.allocator.free(removed.value.key.org_id);
            self.allocator.free(removed.value.key.uid);
            self.allocator.free(removed.value.role);
            const new_ver = self.tracker.bump();
            return self.recordEvent(org_id, uid, new_ver);
        }
        return .{
            .org_id = org_id,
            .uid = uid,
            .new_security_version = self.tracker.currentVersion(),
        };
    }

    pub fn recordRuleUpdate(self: *MembershipStore, pattern: []const u8) Allocator.Error!RevocationEvent {
        const new_ver = self.tracker.bump();
        return self.recordEvent(pattern, "*", new_ver);
    }

    pub fn hasMembership(self: *const MembershipStore, org_id: []const u8, uid: []const u8) bool {
        return self.entries.contains(.{ .org_id = org_id, .uid = uid });
    }

    pub fn getRole(self: *const MembershipStore, org_id: []const u8, uid: []const u8) ?[]const u8 {
        const entry = self.entries.get(.{ .org_id = org_id, .uid = uid }) orelse return null;
        return entry.role;
    }

    pub fn isMember(self: *const MembershipStore, org_id: []const u8, uid: []const u8, required_role: ?[]const u8) bool {
        const entry = self.entries.get(.{ .org_id = org_id, .uid = uid }) orelse return false;
        if (required_role) |req| {
            return std.mem.eql(u8, entry.role, req);
        }
        return true;
    }

    pub fn lookup(self: *MembershipStore) MembershipLookup {
        return .{
            .ptr = self,
            .vtable = &.{ .isMember = isMemberImpl },
        };
    }

    pub fn pendingEvents(self: *const MembershipStore) []const RevocationEvent {
        return self.events.items;
    }

    /// Transfers ownership of all buffered `RevocationEvent`s to the caller.
    /// Caller must call `deinit` on each event and `allocator.free` on the returned slice.
    pub fn drainEvents(self: *MembershipStore, allocator: Allocator) Allocator.Error![]RevocationEvent {
        const out = try allocator.alloc(RevocationEvent, self.events.items.len);
        var init_count: usize = 0;
        errdefer {
            for (out[0..init_count]) |ev| ev.deinit(allocator);
            allocator.free(out);
        }
        for (self.events.items, 0..) |ev, i| {
            out[i] = try ev.clone(allocator);
            init_count += 1;
        }
        for (self.events.items) |ev| ev.deinit(self.allocator);
        self.events.clearRetainingCapacity();
        return out;
    }

    fn recordEvent(
        self: *MembershipStore,
        org_id: []const u8,
        uid: []const u8,
        new_ver: u64,
    ) Allocator.Error!RevocationEvent {
        if (self.max_buffered_events > 0) {
            if (self.events.items.len >= self.max_buffered_events) {
                const oldest = self.events.orderedRemove(0);
                oldest.deinit(self.allocator);
            }
            const ev = try (RevocationEvent{
                .org_id = org_id,
                .uid = uid,
                .new_security_version = new_ver,
            }).clone(self.allocator);
            errdefer ev.deinit(self.allocator);
            try self.events.append(self.allocator, ev);
        }
        return .{
            .org_id = org_id,
            .uid = uid,
            .new_security_version = new_ver,
        };
    }

    fn isMemberImpl(ptr: *anyopaque, org_id: []const u8, uid: []const u8, required_role: ?[]const u8) bool {
        const self: *const MembershipStore = @ptrCast(@alignCast(ptr));
        return self.isMember(org_id, uid, required_role);
    }
};

pub const OutboundFilterResult = enum {
    allow,
    drop_revoked,
};

/// Filters an outbound subscription/change event BEFORE socket delivery.
/// Blocks any queued or in-flight event that became forbidden after revocation or rule update.
pub fn filterOutboundEvent(
    rls_engine: *const RlsEngine,
    record_path: Path,
    record_payload: ?Value,
    auth: AuthContext,
    sub_security_version: u64,
    current_security_version: u64,
    membership: ?MembershipLookup,
) OutboundFilterResult {
    return filterOutboundEventForOp(
        rls_engine,
        .get,
        record_path,
        record_payload,
        auth,
        sub_security_version,
        current_security_version,
        membership,
    );
}

pub fn filterOutboundEventForOp(
    rls_engine: *const RlsEngine,
    op: Operation,
    record_path: Path,
    record_payload: ?Value,
    auth: AuthContext,
    sub_security_version: u64,
    current_security_version: u64,
    membership: ?MembershipLookup,
) OutboundFilterResult {
    var effective_auth = auth;
    if (shouldInvalidate(sub_security_version, current_security_version)) {
        effective_auth.security_version = current_security_version;
    }
    const permitted = rls_engine.evaluate(
        op,
        record_path,
        effective_auth,
        record_payload,
        null,
        membership,
    );
    return if (permitted) .allow else .drop_revoked;
}

/// Centralized outbound ChangeEvent authorization and redaction sanitizer.
/// - Checks optional JWT expiry (`exp_sec` vs `now_sec`) before authorizing.
/// - Evaluates `op` (`.get` for exact-path subscriptions, `.list` for collection subscriptions and `sync_pull`)
///   against the primary event document (`before_indexed_fields` for `.delete`, `after_or_delta` for `.insert`/`.update`).
/// - For `.update` events, independently authorizes `before_indexed_fields` under the same `op` and replaces
///   any unauthorized pre-update record version with `.absent` so private history is never disclosed.
pub fn sanitizeOutboundChangeEvent(
    allocator: Allocator,
    rls_engine: *const RlsEngine,
    op: Operation,
    ev: model.ChangeEvent,
    auth: AuthContext,
    sub_security_version: u64,
    current_security_version: u64,
    membership: ?MembershipLookup,
    auth_exp_sec: ?i64,
    now_sec: ?i64,
) Allocator.Error!?model.ChangeEvent {
    if (auth_exp_sec) |exp| {
        if (now_sec) |now| {
            if (now >= exp) return null;
        }
    }

    const doc_opt: ?Value = switch (ev.op) {
        .delete => if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null,
        .insert, .update => if (ev.after_or_delta == .object) ev.after_or_delta else null,
        .view_exit, .view_invalidate => null,
    };
    const primary = filterOutboundEventForOp(
        rls_engine,
        op,
        ev.record_path,
        doc_opt,
        auth,
        sub_security_version,
        current_security_version,
        membership,
    );
    if (primary != .allow) return null;

    var scrub_before = false;
    if (ev.op == .update and ev.before_indexed_fields == .object) {
        const before_res = filterOutboundEventForOp(
            rls_engine,
            op,
            ev.record_path,
            ev.before_indexed_fields,
            auth,
            sub_security_version,
            current_security_version,
            membership,
        );
        if (before_res != .allow) {
            scrub_before = true;
        }
    }

    var cloned = try ev.clone(allocator);
    if (scrub_before or ev.op == .view_exit or ev.op == .view_invalidate) {
        cloned.before_indexed_fields.deinit(allocator);
        cloned.before_indexed_fields = .absent;
    }
    if (ev.op == .view_exit or ev.op == .view_invalidate) {
        cloned.after_or_delta.deinit(allocator);
        cloned.after_or_delta = .absent;
    }
    return cloned;
}
