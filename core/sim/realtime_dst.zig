const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const realtime = @import("../realtime/mod.zig");

const Path = model.Path;
const Value = model.Value;
const RecordEnvelope = model.RecordEnvelope;
const Rng = io_mod.Rng;
const SimClock = io_mod.SimClock;
const SimStorageIO = io_mod.SimStorageIO;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const QueryAst = query.QueryAst;
const Executor = query.Executor;
const AuthContext = security.AuthContext;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RlsEngine = security.RlsEngine;
const RealtimeEngine = realtime.RealtimeEngine;
const ViewDelta = realtime.ViewDelta;

pub fn runRealtimeSeed(allocator: Allocator, seed: u64) !void {
    errdefer std.debug.print("REALTIME DST FAILURE seed={d} (0x{x})\n", .{ seed, seed });

    var rng = Rng.init(seed);
    var clock = SimClock.init(1_700_000_000_000_000_000);
    var sim_io = SimStorageIO.init(allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(allocator, sim_io.storageIO(), clock.clock(), "rt_dst", .{
        .wal_segment_bytes = 32 * 1024,
    });
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(allocator);
    defer schemas.deinit();

    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");
    _ = try store.grantMembership("acme", "bob", "member");

    var rls = RlsEngine.init(allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
    });

    var pe = try PartitionEngine.init(
        allocator,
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
    pe.sync_wal = false; // fast in-memory DST

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    const coalesce_ms: u64 = if ((seed & 1) == 0) 0 else 10;
    const max_bp_bytes: usize = 2560;
    var rt = RealtimeEngine.init(allocator, &pe, .{
        .coalesce_window_ns = coalesce_ms * std.time.ns_per_ms,
        .class_c_throttle_ns = 30 * std.time.ns_per_ms,
        .backpressure = .{
            .max_pending_bytes = max_bp_bytes,
            .max_tenant_pending_bytes = 64 * 1024,
            .max_subscriptions_per_conn = 16,
            .max_subscriptions_per_tenant = 64,
        },
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "acme"); // Alice primary
    try rt.registerConnection(2, "acme"); // Alice mutualized + Class C
    try rt.registerConnection(3, "slow_tenant"); // Slow client for backpressure

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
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

    const posts_col = try Path.parse("/orgs/acme/posts");

    // Seed 2 initial posts before subscribing
    for (1..3) |i| {
        const ps = try std.fmt.allocPrint(allocator, "/orgs/acme/posts/p{d}", .{i});
        defer allocator.free(ps);
        const mid = try std.fmt.allocPrint(allocator, "pre-{d}-{d}", .{ seed, i });
        defer allocator.free(mid);
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "pad", .value = .{ .string = "initial-payload" } },
        });
        defer doc.deinit(allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc,
        }, alice)).deinit(allocator);
    }

    // Subscribe Class A direct_collection + Class B top-3 on Conn 1
    const ack_a1 = try rt.subscribeClassA(1, posts_col, .direct_collection, alice, null);
    defer ack_a1.deinit(allocator);
    try std.testing.expect(ack_a1 == .ok);

    const q_top3 = QueryAst{
        .collection_path = posts_col,
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 3,
    };
    const ack_b1 = try rt.subscribeClassB(1, q_top3, alice, null);
    defer ack_b1.deinit(allocator);
    try std.testing.expect(ack_b1 == .ok);

    // Subscribe mutualized Class B top-3 + Class C count on Conn 2
    const ack_b2 = try rt.subscribeClassB(2, q_top3, alice, null);
    defer ack_b2.deinit(allocator);
    try std.testing.expect(ack_b2 == .ok);
    try std.testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());

    const ack_c2 = try rt.subscribeClassC(2, .{
        .collection_path = posts_col,
        .count_only = true,
    }, alice, null);
    defer ack_c2.deinit(allocator);
    try std.testing.expect(ack_c2 == .ok);

    // Subscribe slow client Conn 3 (Bob) to Class A direct_collection without draining
    const ack_slow = try rt.subscribeClassA(3, posts_col, .direct_collection, bob, null);
    defer ack_slow.deinit(allocator);
    try std.testing.expect(ack_slow == .ok);

    // Client mirrors for Conn 1 Class A and Class B
    var mirror_a = std.StringHashMapUnmanaged(i64).empty;
    defer {
        var kit = mirror_a.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        mirror_a.deinit(allocator);
    }
    for (ack_a1.ok.snapshot) |r| {
        const k = try allocator.dupe(u8, r.path.bytes);
        try mirror_a.put(allocator, k, r.payload.getField("score").int64);
    }

    var mirror_b = std.ArrayList(struct { path: []u8, score: i64 }).empty;
    defer {
        for (mirror_b.items) |it| allocator.free(it.path);
        mirror_b.deinit(allocator);
    }
    for (ack_b1.ok.snapshot) |r| {
        try mirror_b.append(allocator, .{
            .path = try allocator.dupe(u8, r.path.bytes),
            .score = r.payload.getField("score").int64,
        });
    }

    var class_c_signals: usize = 0;

    // 1. Randomized mutations testing Class A, Class B top-K enter/exit/refill, Class C throttling, and backpressure
    const post_names = [_][]const u8{ "p1", "p2", "p3", "p4", "p5", "p6" };
    for (0..24) |step| {
        const p_name = post_names[rng.uintLessThan(usize, post_names.len)];
        const ps = try std.fmt.allocPrint(allocator, "/orgs/acme/posts/{s}", .{p_name});
        defer allocator.free(ps);
        const mid = try std.fmt.allocPrint(allocator, "step-{d}-{d}", .{ seed, step });
        defer allocator.free(mid);

        const op_choice = rng.uintLessThan(u32, 4);
        if (op_choice == 0) {
            (try pe.mutate(.{
                .client_id = "alice",
                .mutation_id = mid,
                .op = .delete,
                .path = try Path.parse(ps),
            }, alice)).deinit(allocator);
        } else {
            const sc: i64 = @intCast(rng.intRange(i32, 1, 500));
            const doc = try model.buildCanonicalObject(allocator, &.{
                .{ .key = "pad", .value = .{ .string = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" } },
                .{ .key = "score", .value = .{ .int64 = sc } },
            });
            defer doc.deinit(allocator);
            (try pe.mutate(.{
                .client_id = "alice",
                .mutation_id = mid,
                .op = .set,
                .path = try Path.parse(ps),
                .payload = doc,
            }, alice)).deinit(allocator);
        }

        // Backpressure invariant: pendingSocketBytes is strictly bounded!
        try std.testing.expect(rt.pendingSocketBytes() <= 64 * 1024);

        if (step % 2 == 1) {
            clock.advanceMs(15);
            const dr1 = try rt.drainConnection(allocator, 1);
            defer dr1.deinit(allocator);
            try std.testing.expect(dr1.force_resync == null);
                for (dr1.items) |it| {
                    switch (it.payload) {
                        .change_event => |ev| {
                            if (ev.op == .delete) {
                                if (mirror_a.fetchRemove(ev.record_path.bytes)) |rem| {
                                    allocator.free(rem.key);
                                }
                            } else {
                                const sc = ev.after_or_delta.getField("score").int64;
                                if (mirror_a.getPtr(ev.record_path.bytes)) |ptr| {
                                    ptr.* = sc;
                                } else {
                                    try mirror_a.put(allocator, try allocator.dupe(u8, ev.record_path.bytes), sc);
                                }
                            }
                        },
                        .view_delta => |vd| {
                            // Apply ViewDelta to mirror_b
                            for (mirror_b.items, 0..) |m, idx| {
                                if (std.mem.eql(u8, m.path, vd.record_path.bytes)) {
                                    allocator.free(m.path);
                                    _ = mirror_b.orderedRemove(idx);
                                    break;
                                }
                            }
                            if (vd.kind != .exit) {
                                const rec = vd.record.?;
                                const pos = @min(vd.new_rank orelse mirror_b.items.len, mirror_b.items.len);
                                try mirror_b.insert(allocator, pos, .{
                                    .path = try allocator.dupe(u8, rec.path.bytes),
                                    .score = rec.payload.getField("score").int64,
                                });
                            }
                        },
                        .invalidate => {},
                    }
                }
            const dr2 = try rt.drainConnection(allocator, 2);
            defer dr2.deinit(allocator);
            for (dr2.items) |it| {
                if (it.payload == .invalidate) class_c_signals += 1;
            }
        }
    }

    // Flush final coalesced & throttled state
    clock.advanceMs(50);
    const dr1_final = try rt.drainConnection(allocator, 1);
    defer dr1_final.deinit(allocator);
    for (dr1_final.items) |it| {
        switch (it.payload) {
            .change_event => |ev| {
                if (ev.op == .delete) {
                    if (mirror_a.fetchRemove(ev.record_path.bytes)) |rem| {
                        allocator.free(rem.key);
                    }
                } else {
                    const sc = ev.after_or_delta.getField("score").int64;
                    if (mirror_a.getPtr(ev.record_path.bytes)) |ptr| {
                        ptr.* = sc;
                    } else {
                        try mirror_a.put(allocator, try allocator.dupe(u8, ev.record_path.bytes), sc);
                    }
                }
            },
            .view_delta => |vd| {
                for (mirror_b.items, 0..) |m, idx| {
                    if (std.mem.eql(u8, m.path, vd.record_path.bytes)) {
                        allocator.free(m.path);
                        _ = mirror_b.orderedRemove(idx);
                        break;
                    }
                }
                if (vd.kind != .exit) {
                    const rec = vd.record.?;
                    const pos = @min(vd.new_rank orelse mirror_b.items.len, mirror_b.items.len);
                    try mirror_b.insert(allocator, pos, .{
                        .path = try allocator.dupe(u8, rec.path.bytes),
                        .score = rec.payload.getField("score").int64,
                    });
                }
            },
            .invalidate => {},
        }
    }
    const dr2_final = try rt.drainConnection(allocator, 2);
    defer dr2_final.deinit(allocator);
    for (dr2_final.items) |it| {
        if (it.payload == .invalidate) class_c_signals += 1;
    }

    // Verify Class C emitted at least 1 invalidation signal (and stayed throttled <= 24)
    try std.testing.expect(class_c_signals >= 1 and class_c_signals <= 24);

    // Verify Class B mirror_b matches fresh Executor.execute(q_top3) 100%!
    const fresh_b = try Executor.execute(allocator, &pe, q_top3, alice, .{});
    defer fresh_b.deinit(allocator);
    try std.testing.expect(fresh_b == .ok);
    try std.testing.expectEqual(fresh_b.ok.items.len, mirror_b.items.len);
    for (fresh_b.ok.items, 0..) |expected_rec, idx| {
        try std.testing.expectEqualStrings(expected_rec.path.bytes, mirror_b.items[idx].path);
        try std.testing.expectEqual(expected_rec.payload.getField("score").int64, mirror_b.items[idx].score);
    }

    // Verify Class A mirror_a matches fresh full collection query 100%!
    const fresh_a = try Executor.execute(allocator, &pe, .{ .collection_path = posts_col }, alice, .{});
    defer fresh_a.deinit(allocator);
    try std.testing.expect(fresh_a == .ok);
    try std.testing.expectEqual(fresh_a.ok.items.len, mirror_a.count());
    for (fresh_a.ok.items) |expected_rec| {
        const got_score = mirror_a.get(expected_rec.path.bytes) orelse return error.MissingMirrorRecord;
        try std.testing.expectEqual(expected_rec.payload.getField("score").int64, got_score);
    }

    // Verify slow client Conn 3 triggered FORCE_RESYNC cleanly with bounded memory
    const dr_slow = try rt.drainConnection(allocator, 3);
    defer dr_slow.deinit(allocator);
    try std.testing.expect(dr_slow.force_resync != null);
    try std.testing.expectEqual(model.ErrorCode.force_resync, dr_slow.force_resync.?.code);

    // 2. Live ACL Revocation Invariant:
    // Mutate classified record WHILE Alice is still a member (buffering into outbound queues),
    // then revoke Alice BEFORE drainConnection -> ZERO forbidden events delivered!
    const secret_doc = try model.buildCanonicalObject(allocator, &.{
        .{ .key = "secret", .value = .{ .string = "top-secret-data" } },
        .{ .key = "score", .value = .{ .int64 = 999999 } },
    });
    defer secret_doc.deinit(allocator);
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "classified-mut",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_classified"),
        .payload = secret_doc,
    }, bob)).deinit(allocator);

    const rev_ev = try store.revokeMembership("acme", "alice");
    if ((seed & 2) == 0) {
        try rt.onRevocation(rev_ev);
    }

    // Also mutate after revocation
    const post_rev_doc = try model.buildCanonicalObject(allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 888888 } },
    });
    defer post_rev_doc.deinit(allocator);
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "post-rev-mut",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_after_revoke"),
        .payload = post_rev_doc,
    }, bob)).deinit(allocator);

    clock.advanceMs(50);
    const dr_rev1 = try rt.drainConnection(allocator, 1);
    defer dr_rev1.deinit(allocator);
    for (dr_rev1.items) |it| {
        switch (it.payload) {
            .change_event => |ev| {
                if (std.mem.eql(u8, ev.record_path.bytes, "/orgs/acme/posts/p_classified") or
                    std.mem.eql(u8, ev.record_path.bytes, "/orgs/acme/posts/p_after_revoke"))
                {
                    return error.ForbiddenEventDeliveredAfterRevocation;
                }
            },
            .view_delta => |vd| {
                if (vd.kind != .exit and
                    (std.mem.eql(u8, vd.record_path.bytes, "/orgs/acme/posts/p_classified") or
                        std.mem.eql(u8, vd.record_path.bytes, "/orgs/acme/posts/p_after_revoke")))
                {
                    return error.ForbiddenViewDeltaDeliveredAfterRevocation;
                }
            },
            .invalidate => return error.ForbiddenInvalidateDeliveredAfterRevocation,
        }
    }

    // 3. Cursor resume + database_epoch bump -> FORCE_RESYNC
    _ = try lsm.bumpDatabaseEpoch();
    const resync_epoch = try rt.subscribeClassB(1, q_top3, bob, ack_b1.ok.cursor);
    defer resync_epoch.deinit(allocator);
    try std.testing.expect(resync_epoch == .resync);
    try std.testing.expectEqual(model.ErrorCode.force_resync, resync_epoch.resync.code);
}

pub fn runRealtimeDstSuite(allocator: Allocator, num_seeds: u64) !void {
    for (1..num_seeds + 1) |seed| {
        if (seed <= 16) {
            try runRealtimeSeed(allocator, seed);
        } else {
            var seed_safe = std.heap.SafeAllocator.init(std.heap.page_allocator, .{
                .stack_trace_frames = 0,
                .check_write_after_free = false,
            });
            errdefer _ = seed_safe.deinit();
            try runRealtimeSeed(seed_safe.allocator(), seed);
            try std.testing.expectEqual(@as(usize, 0), seed_safe.deinit());
        }
    }
}

test "Realtime DST suite runs 256 deterministic seeds with zero leaks or ACL violations" {
    try runRealtimeDstSuite(std.testing.allocator, 256);
}
