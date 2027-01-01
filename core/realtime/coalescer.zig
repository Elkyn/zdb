const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const io_mod = @import("../io/mod.zig");

const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const Clock = io_mod.Clock;

const CoalescedEntry = struct {
    first_seen_ns: i64,
    event: ChangeEvent,
};

const SubBuffer = struct {
    last_revision: u64 = 0,
    last_ordinal: u32 = 0,
    has_last_event: bool = false,
    // Used when window_ns > 0: one coalesced entry per record_path
    by_path: std.StringHashMapUnmanaged(CoalescedEntry) = .empty,
    // Used when window_ns == 0: pass-through queue preserving every event
    passthrough: std.ArrayList(ChangeEvent) = .empty,

    fn deinit(self: *SubBuffer, allocator: Allocator) void {
        var it = self.by_path.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.event.deinit(allocator);
        }
        self.by_path.deinit(allocator);

        for (self.passthrough.items) |ev| ev.deinit(allocator);
        self.passthrough.deinit(allocator);
    }

    fn shouldAccept(self: *const SubBuffer, revision: u64, ordinal: u32) bool {
        if (!self.has_last_event) return true;
        if (revision > self.last_revision) return true;
        if (revision < self.last_revision) return false;
        return ordinal > self.last_ordinal;
    }

    fn markSeen(self: *SubBuffer, revision: u64, ordinal: u32) void {
        if (!self.has_last_event or revision > self.last_revision or
            (revision == self.last_revision and ordinal > self.last_ordinal))
        {
            self.last_revision = revision;
            self.last_ordinal = ordinal;
            self.has_last_event = true;
        }
    }
};

/// Burst coalescer per `(subscription_id, record_path)` within a configurable `Clock` window,
/// paired with strict `(revision, ordinal)` deduplication.
pub const Coalescer = struct {
    allocator: Allocator,
    window_ns: u64,
    clock: Clock,
    subs: std.AutoHashMapUnmanaged(u64, *SubBuffer) = .empty,
    buffered_subs: std.AutoHashMapUnmanaged(u64, void) = .empty,
    total_buffered: usize = 0,

    pub fn init(allocator: Allocator, window_ns: u64, clock: Clock) Coalescer {
        return .{
            .allocator = allocator,
            .window_ns = window_ns,
            .clock = clock,
        };
    }

    pub fn deinit(self: *Coalescer) void {
        var it = self.subs.valueIterator();
        while (it.next()) |sp| {
            sp.*.deinit(self.allocator);
            self.allocator.destroy(sp.*);
        }
        self.subs.deinit(self.allocator);
        self.buffered_subs.deinit(self.allocator);
    }

    pub fn registerSub(self: *Coalescer, sub_id: u64, start_revision: u64) Allocator.Error!void {
        if (self.subs.get(sub_id)) |existing| {
            if (start_revision > existing.last_revision) {
                existing.last_revision = start_revision;
                existing.last_ordinal = std.math.maxInt(u32);
                existing.has_last_event = true;
            }
            return;
        }
        const buf = try self.allocator.create(SubBuffer);
        errdefer self.allocator.destroy(buf);
        buf.* = .{
            .last_revision = start_revision,
            .last_ordinal = std.math.maxInt(u32),
            .has_last_event = start_revision > 0,
        };
        try self.subs.put(self.allocator, sub_id, buf);
    }

    pub fn unregisterSub(self: *Coalescer, sub_id: u64) void {
        _ = self.buffered_subs.remove(sub_id);
        if (self.subs.fetchRemove(sub_id)) |kv| {
            self.total_buffered -|= kv.value.passthrough.items.len + kv.value.by_path.count();
            kv.value.deinit(self.allocator);
            self.allocator.destroy(kv.value);
        }
    }

    /// Fast-path deduplication watermark update when `window_ns == 0` and bypassing buffer.
    /// Returns `false` if `(revision, ordinal)` was already seen.
    pub fn markSeenDirect(self: *Coalescer, sub_id: u64, revision: u64, ordinal: u32) Allocator.Error!bool {
        const sub = self.subs.get(sub_id) orelse blk: {
            try self.registerSub(sub_id, 0);
            break :blk self.subs.get(sub_id).?;
        };
        if (!sub.shouldAccept(revision, ordinal)) return false;
        sub.markSeen(revision, ordinal);
        return true;
    }

    /// Pushes `ev` into `sub_id`'s coalescer buffer.
    /// Returns `false` if `(ev.revision, ev.ordinal)` was already seen (deduplicated).
    pub fn pushEvent(self: *Coalescer, sub_id: u64, ev: ChangeEvent) Allocator.Error!bool {
        const sub = self.subs.get(sub_id) orelse blk: {
            try self.registerSub(sub_id, 0);
            break :blk self.subs.get(sub_id).?;
        };

        if (!sub.shouldAccept(ev.revision, ev.ordinal)) return false;
        sub.markSeen(ev.revision, ev.ordinal);

        if (self.window_ns == 0) {
            try sub.passthrough.append(self.allocator, try ev.clone(self.allocator));
            try self.buffered_subs.put(self.allocator, sub_id, {});
            self.total_buffered += 1;
            return true;
        }

        const now_ns = self.clock.nowNs();
        if (sub.by_path.getPtr(ev.record_path.bytes)) |entry| {
            const merged = try mergeEvents(self.allocator, entry.event, ev);
            entry.event.deinit(self.allocator);
            entry.event = merged;
        } else {
            const kdup = try self.allocator.dupe(u8, ev.record_path.bytes);
            errdefer self.allocator.free(kdup);
            const ev_dup = try ev.clone(self.allocator);
            errdefer ev_dup.deinit(self.allocator);
            try sub.by_path.put(self.allocator, kdup, .{
                .first_seen_ns = now_ns,
                .event = ev_dup,
            });
            try self.buffered_subs.put(self.allocator, sub_id, {});
            self.total_buffered += 1;
        }
        return true;
    }

    /// Flushes all events whose burst window has elapsed (or all events if `window_ns == 0`),
    /// sorted by `(revision, ordinal)`.
    pub fn flushReady(self: *Coalescer, allocator: Allocator, sub_id: u64) Allocator.Error![]ChangeEvent {
        return self.flushInternal(allocator, sub_id, false);
    }

    /// Flushes all buffered events for `sub_id` regardless of window elapsed, sorted by `(revision, ordinal)`.
    pub fn flushAll(self: *Coalescer, allocator: Allocator, sub_id: u64) Allocator.Error![]ChangeEvent {
        return self.flushInternal(allocator, sub_id, true);
    }

    /// Removes any buffered events for `sub_id` that fail `pred` (e.g. on live ACL revocation).
    pub fn filterPending(
        self: *Coalescer,
        sub_id: u64,
        ctx: *anyopaque,
        pred: *const fn (ctx: *anyopaque, ev: ChangeEvent) bool,
    ) void {
        if (self.total_buffered == 0) return;
        const sub = self.subs.get(sub_id) orelse return;

        // Filter passthrough
        const before_pt = sub.passthrough.items.len;
        var w: usize = 0;
        for (sub.passthrough.items) |ev| {
            if (pred(ctx, ev)) {
                sub.passthrough.items[w] = ev;
                w += 1;
            } else {
                ev.deinit(self.allocator);
            }
        }
        sub.passthrough.items.len = w;
        self.total_buffered -|= (before_pt - w);

        // Filter by_path
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);
        var it = sub.by_path.iterator();
        while (it.next()) |e| {
            if (!pred(ctx, e.value_ptr.event)) {
                to_remove.append(self.allocator, e.key_ptr.*) catch {};
            }
        }
        for (to_remove.items) |k| {
            if (sub.by_path.fetchRemove(k)) |rem| {
                self.allocator.free(rem.key);
                rem.value.event.deinit(self.allocator);
                self.total_buffered -|= 1;
            }
        }
        if (sub.passthrough.items.len == 0 and sub.by_path.count() == 0) {
            _ = self.buffered_subs.remove(sub_id);
        }
    }

    pub fn bufferedCount(self: *const Coalescer, sub_id: u64) usize {
        if (self.total_buffered == 0) return 0;
        const sub = self.subs.get(sub_id) orelse return 0;
        return sub.passthrough.items.len + sub.by_path.count();
    }

    /// Returns subscription IDs that currently have buffered events (O(buffered subs)).
    pub fn bufferedSubIdsAlloc(self: *const Coalescer, allocator: Allocator) Allocator.Error![]u64 {
        const count = self.buffered_subs.count();
        if (count == 0) return allocator.alloc(u64, 0);
        const out = try allocator.alloc(u64, count);
        var i: usize = 0;
        var it = self.buffered_subs.keyIterator();
        while (it.next()) |k| {
            out[i] = k.*;
            i += 1;
        }
        return out;
    }

    fn flushInternal(self: *Coalescer, allocator: Allocator, sub_id: u64, force: bool) Allocator.Error![]ChangeEvent {
        const sub = self.subs.get(sub_id) orelse return try allocator.alloc(ChangeEvent, 0);
        const now_ns = self.clock.nowNs();

        var out: std.ArrayList(ChangeEvent) = .empty;
        errdefer {
            for (out.items) |ev| ev.deinit(allocator);
            out.deinit(allocator);
        }

        if (sub.passthrough.items.len > 0) {
            self.total_buffered -|= sub.passthrough.items.len;
            for (sub.passthrough.items) |ev| {
                try out.append(allocator, try ev.clone(allocator));
                ev.deinit(self.allocator);
            }
            sub.passthrough.clearRetainingCapacity();
        }

        if (sub.by_path.count() > 0) {
            var remove_keys: std.ArrayList([]const u8) = .empty;
            defer remove_keys.deinit(self.allocator);

            var it = sub.by_path.iterator();
            while (it.next()) |e| {
                const elapsed = now_ns - e.value_ptr.first_seen_ns;
                if (force or elapsed >= @as(i64, @intCast(self.window_ns))) {
                    try out.append(allocator, try e.value_ptr.event.clone(allocator));
                    try remove_keys.append(self.allocator, e.key_ptr.*);
                }
            }
            for (remove_keys.items) |k| {
                if (sub.by_path.fetchRemove(k)) |rem| {
                    self.allocator.free(rem.key);
                    rem.value.event.deinit(self.allocator);
                    self.total_buffered -|= 1;
                }
            }
        }
        if (sub.passthrough.items.len == 0 and sub.by_path.count() == 0) {
            _ = self.buffered_subs.remove(sub_id);
        }

        std.mem.sort(ChangeEvent, out.items, {}, struct {
            fn lessThan(_: void, a: ChangeEvent, b: ChangeEvent) bool {
                if (a.revision != b.revision) return a.revision < b.revision;
                return a.ordinal < b.ordinal;
            }
        }.lessThan);

        return out.toOwnedSlice(allocator);
    }
};

fn mergeEvents(allocator: Allocator, prev: ChangeEvent, next: ChangeEvent) Allocator.Error!ChangeEvent {
    const combined_op: ChangeOp = switch (prev.op) {
        .insert => switch (next.op) {
            .insert, .update => .insert,
            .delete => .delete,
            .view_exit, .view_invalidate => next.op,
        },
        .update => switch (next.op) {
            .insert, .update => .update,
            .delete => .delete,
            .view_exit, .view_invalidate => next.op,
        },
        .delete => switch (next.op) {
            .insert, .update => .update,
            .delete => .delete,
            .view_exit, .view_invalidate => next.op,
        },
        .view_exit, .view_invalidate => next.op,
    };

    // Merge changed_fields (union without duplicates)
    var cf_list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (cf_list.items) |s| allocator.free(s);
        cf_list.deinit(allocator);
    }
    for (prev.changed_fields) |f| {
        try appendUniqueField(allocator, &cf_list, f);
    }
    for (next.changed_fields) |f| {
        try appendUniqueField(allocator, &cf_list, f);
    }

    const before_val = if (prev.before_indexed_fields != .absent)
        try prev.before_indexed_fields.clone(allocator)
    else
        try next.before_indexed_fields.clone(allocator);
    errdefer before_val.deinit(allocator);

    const after_val = if (combined_op == .delete or combined_op == .view_exit or combined_op == .view_invalidate)
        model.Value.absent
    else
        try next.after_or_delta.clone(allocator);
    errdefer after_val.deinit(allocator);

    const pid = try allocator.dupe(u8, next.partition_id);
    errdefer allocator.free(pid);
    const mid = try allocator.dupe(u8, next.mutation_id);
    errdefer allocator.free(mid);
    const rpath = try next.record_path.clone(allocator);

    return .{
        .partition_id = pid,
        .revision = next.revision,
        .ordinal = next.ordinal,
        .tx_id = next.tx_id,
        .mutation_id = mid,
        .record_path = rpath,
        .op = combined_op,
        .changed_fields = try cf_list.toOwnedSlice(allocator),
        .before_indexed_fields = before_val,
        .after_or_delta = after_val,
    };
}

fn appendUniqueField(allocator: Allocator, list: *std.ArrayList([]const u8), field: []const u8) Allocator.Error!void {
    for (list.items) |existing| {
        if (std.mem.eql(u8, existing, field)) return;
    }
    try list.append(allocator, try allocator.dupe(u8, field));
}

test "Coalescer burst coalescing and (revision, ordinal) deduplication" {
    const testing = std.testing;
    var clock = io_mod.SimClock.init(1_000_000_000);
    var coalescer = Coalescer.init(testing.allocator, 20 * std.time.ns_per_ms, clock.clock());
    defer coalescer.deinit();

    try coalescer.registerSub(1, 0);

    const p1 = try model.Path.parse("/orgs/acme/posts/p1");
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 1 } },
    });
    defer doc1.deinit(testing.allocator);
    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 2 } },
        .{ .key = "title", .value = .{ .string = "hi" } },
    });
    defer doc2.deinit(testing.allocator);

    const ev1 = ChangeEvent{
        .partition_id = "acme",
        .revision = 1,
        .ordinal = 0,
        .tx_id = 1,
        .mutation_id = "m1",
        .record_path = p1,
        .op = .insert,
        .changed_fields = &.{"likes"},
        .before_indexed_fields = .absent,
        .after_or_delta = doc1,
    };
    const ev2 = ChangeEvent{
        .partition_id = "acme",
        .revision = 2,
        .ordinal = 0,
        .tx_id = 2,
        .mutation_id = "m2",
        .record_path = p1,
        .op = .update,
        .changed_fields = &.{ "likes", "title" },
        .before_indexed_fields = doc1,
        .after_or_delta = doc2,
    };

    try testing.expect(try coalescer.pushEvent(1, ev1));
    // Duplicate (1, 0) rejected
    try testing.expect(!try coalescer.pushEvent(1, ev1));

    clock.advanceMs(5);
    try testing.expect(try coalescer.pushEvent(1, ev2));

    // Not ready yet before 20ms window elapses
    const early = try coalescer.flushReady(testing.allocator, 1);
    defer testing.allocator.free(early);
    try testing.expectEqual(@as(usize, 0), early.len);

    // Advance past 20ms window -> single coalesced .insert with rev=2 and merged fields
    clock.advanceMs(20);
    const ready = try coalescer.flushReady(testing.allocator, 1);
    defer {
        for (ready) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(ready);
    }
    try testing.expectEqual(@as(usize, 1), ready.len);
    try testing.expectEqual(ChangeOp.insert, ready[0].op);
    try testing.expectEqual(@as(u64, 2), ready[0].revision);
    try testing.expectEqual(@as(usize, 2), ready[0].changed_fields.len);
    try testing.expectEqual(@as(i64, 2), ready[0].after_or_delta.getField("likes").int64);
}
