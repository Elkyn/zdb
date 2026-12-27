const std = @import("std");
const testing = std.testing;
const core = @import("core");

const model = core.model;
const io = core.io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;
const realtime = core.realtime;

const Path = model.Path;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;

const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;

const PartitionEngine = partition.PartitionEngine;
const QueryAst = query.QueryAst;

const RealtimeEngine = realtime.RealtimeEngine;
const ViewDeltaKind = realtime.ViewDeltaKind;

test "Jalon 2 Realtime 1: Class B top-K snapshot+replay, enter, exit+K+1 refill, and view mutualization" {
    var rng = io.Rng.init(2201);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_class_b", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");
    _ = try store.grantMembership("acme", "bob", "member");

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_list = "isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)",
        .can_create = "isMember($orgId)",
        .can_update = "isMember($orgId)",
        .can_delete = "isMember($orgId)",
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
        clk.clock(),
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
        .class_c_throttle_ns = 50 * std.time.ns_per_ms,
        .backpressure = .{ .max_pending_bytes = 64 * 1024 },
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

    // Seed:
    // - p_bob_priv: score=500, private to bob (must be skipped for alice!)
    // - p1: score=30, alice
    // - p2: score=20, alice
    // - p3: score=10, alice
    const seed_docs = [_]struct { path: []const u8, owner: []const u8, score: i64, vis: []const u8 }{
        .{ .path = "/orgs/acme/posts/p_bob_priv", .owner = "bob", .score = 500, .vis = "private" },
        .{ .path = "/orgs/acme/posts/p1", .owner = "alice", .score = 30, .vis = "public" },
        .{ .path = "/orgs/acme/posts/p2", .owner = "alice", .score = 20, .vis = "public" },
        .{ .path = "/orgs/acme/posts/p3", .owner = "alice", .score = 10, .vis = "public" },
    };
    for (seed_docs, 0..) |sd, i| {
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = sd.owner } },
            .{ .key = "score", .value = .{ .int64 = sd.score } },
            .{ .key = "visibility", .value = .{ .string = sd.vis } },
        });
        defer doc.deinit(testing.allocator);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        const a = if (std.mem.eql(u8, sd.owner, "bob")) bob else alice;
        (try pe.mutate(.{
            .client_id = sd.owner,
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(sd.path),
            .payload = doc,
        }, a)).deinit(testing.allocator);
    }

    const q_top2 = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };

    // Conn 1 & Conn 2 both subscribe as Alice -> mutualized into 1 SharedView!
    const ack1 = try rt.subscribeClassB(1, q_top2, alice, null);
    defer ack1.deinit(testing.allocator);
    try testing.expect(ack1 == .ok);
    try testing.expectEqual(@as(usize, 2), ack1.ok.snapshot.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", ack1.ok.snapshot[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", ack1.ok.snapshot[1].path.bytes);
    const snap_cursor = ack1.ok.cursor;

    const ack2 = try rt.subscribeClassB(2, q_top2, alice, null);
    defer ack2.deinit(testing.allocator);
    try testing.expect(ack2 == .ok);
    try testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());

    // Distinct security_context_key (Bob) gets its own SharedView -> sharedViewsCount == 2
    const ack_bob = try rt.subscribeClassB(2, q_top2, bob, null);
    defer ack_bob.deinit(testing.allocator);
    try testing.expect(ack_bob == .ok);
    try testing.expectEqual(@as(usize, 2), rt.sharedViewsCount());
    try testing.expectEqualStrings("/orgs/acme/posts/p_bob_priv", ack_bob.ok.snapshot[0].path.bytes);
    try testing.expect(rt.unsubscribe(ack_bob.ok.subscription_id));
    try testing.expectEqual(@as(usize, 1), rt.sharedViewsCount());

    // 1. New item p4 (score=40) enters top-2 -> evicts p2 (exit) and inserts p4 at rank 0 (enter)
    {
        const doc4 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "score", .value = .{ .int64 = 40 } },
            .{ .key = "visibility", .value = .{ .string = "public" } },
        });
        defer doc4.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = "ins-p4",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p4"),
            .payload = doc4,
        }, alice)).deinit(testing.allocator);
    }

    // Both mutualized subscribers receive exit(p2) + enter(p4, rank 0)
    inline for ([_]u64{ 1, 2 }) |cid| {
        const d = try rt.drainConnection(testing.allocator, cid);
        defer d.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 2), d.items.len);
        try testing.expectEqual(ViewDeltaKind.exit, d.items[0].payload.view_delta.kind);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", d.items[0].payload.view_delta.record_path.bytes);
        try testing.expectEqual(ViewDeltaKind.enter, d.items[1].payload.view_delta.kind);
        try testing.expectEqualStrings("/orgs/acme/posts/p4", d.items[1].payload.view_delta.record_path.bytes);
        try testing.expectEqual(@as(?usize, 0), d.items[1].payload.view_delta.new_rank);
    }

    // 2. Delete p4 -> exits top-2 and triggers bounded K+1 refill of 3rd authorized item (p2)!
    (try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "del-p4",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p4"),
    }, alice)).deinit(testing.allocator);

    const d_refill = try rt.drainConnection(testing.allocator, 1);
    defer d_refill.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), d_refill.items.len);
    try testing.expectEqual(ViewDeltaKind.exit, d_refill.items[0].payload.view_delta.kind);
    try testing.expectEqualStrings("/orgs/acme/posts/p4", d_refill.items[0].payload.view_delta.record_path.bytes);
    try testing.expectEqual(ViewDeltaKind.refill, d_refill.items[1].payload.view_delta.kind);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", d_refill.items[1].payload.view_delta.record_path.bytes);

    // Clear conn 2
    const d2_refill = try rt.drainConnection(testing.allocator, 2);
    defer d2_refill.deinit(testing.allocator);

    // 3. Resume from old snap_cursor (R=4) on a new subscription validates cursor & replays cleanly
    _ = rt.unsubscribe(ack1.ok.subscription_id);
    _ = rt.unsubscribe(ack2.ok.subscription_id);
    try testing.expectEqual(@as(usize, 0), rt.sharedViewsCount());

    const resume_ack = try rt.subscribeClassB(1, q_top2, alice, snap_cursor);
    defer resume_ack.deinit(testing.allocator);
    try testing.expect(resume_ack == .ok);
    try testing.expectEqual(@as(usize, 2), resume_ack.ok.snapshot.len);
    try testing.expect(resume_ack.ok.cursor.revision > snap_cursor.revision);
}

test "Jalon 2 Realtime 2: Class C throttled invalidation debounced across burst writes" {
    var rng = io.Rng.init(2202);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_class_c", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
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
        clk.clock(),
    );
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .class_c_throttle_ns = 50 * std.time.ns_per_ms,
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "acme");

    const sub_c = try rt.subscribeClassC(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .count_only = true,
    }, null, null);
    defer sub_c.deinit(testing.allocator);
    try testing.expect(sub_c == .ok);

    // Burst of 5 writes spaced 5ms apart (total 20ms < 50ms throttle window)
    for (1..6) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}/likes", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "burst-{d}", .{i});
        defer testing.allocator.free(mid);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = .{ .int64 = @intCast(i) },
        }, null)).deinit(testing.allocator);
        clk.advanceMs(5);
    }

    // Drain within throttle window -> only the initial leading-edge InvalidateSignal (rev 1) emitted
    const d1 = try rt.drainConnection(testing.allocator, 1);
    defer d1.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), d1.items.len);
    try testing.expect(d1.items[0].payload == .invalidate);
    try testing.expectEqual(@as(u64, 1), d1.items[0].payload.invalidate.revision);

    // Advance past 50ms throttle window -> single debounced trailing InvalidateSignal for latest rev 5!
    clk.advanceMs(50);
    const d2 = try rt.drainConnection(testing.allocator, 1);
    defer d2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), d2.items.len);
    try testing.expect(d2.items[0].payload == .invalidate);
    try testing.expectEqual(@as(u64, 5), d2.items[0].payload.invalidate.revision);
}

test "Jalon 2 Realtime 3: Live ACL revocation drops buffered deltas in Coalescer and BackpressureManager" {
    var rng = io.Rng.init(2203);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_revoke", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();
    _ = try store.grantMembership("acme", "alice", "member");

    var rls = RlsEngine.init(testing.allocator);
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
        clk.clock(),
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

    // Enable 50ms coalescing window so Class A events sit in Coalescer buffer until window elapses
    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 50 * std.time.ns_per_ms,
        .backpressure = .{ .max_pending_bytes = 64 * 1024 },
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

    const sub_a = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, alice, null);
    defer sub_a.deinit(testing.allocator);
    try testing.expect(sub_a == .ok);

    const sub_b = try rt.subscribeClassB(1, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 5,
    }, alice, null);
    defer sub_b.deinit(testing.allocator);
    try testing.expect(sub_b == .ok);

    // Commit a sensitive post while Alice is still a member:
    // - Class A delta is buffered inside `Coalescer` (window=50ms not elapsed)
    // - Class B ViewDelta is buffered inside `BackpressureManager`
    const secret_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 999 } },
        .{ .key = "secret", .value = .{ .string = "classified" } },
    });
    defer secret_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "sys",
        .mutation_id = "secret-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_secret"),
        .payload = secret_doc,
    }, null)).deinit(testing.allocator);

    try testing.expect(rt.coalescer.bufferedCount(sub_a.ok.subscription_id) == 1);
    try testing.expect(rt.pendingSocketBytes() > 0);

    // Revoke Alice's membership and notify RealtimeEngine BEFORE coalescer window or drain
    const rev_ev = try store.revokeMembership("acme", "alice");
    try rt.onRevocation(rev_ev);

    // Both Coalescer and BackpressureManager MUST have purged the forbidden outbound deltas!
    try testing.expectEqual(@as(usize, 0), rt.coalescer.bufferedCount(sub_a.ok.subscription_id));
    try testing.expectEqual(@as(usize, 0), rt.pendingSocketBytes());

    clk.advanceMs(100);
    const drained = try rt.drainConnection(testing.allocator, 1);
    defer drained.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), drained.items.len);
}

test "Jalon 2 Realtime 4: Slow-client backpressure bounds pending_socket_bytes and emits FORCE_RESYNC" {
    var rng = io.Rng.init(2204);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_bp", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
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
        clk.clock(),
    );
    defer pe.deinit();

    const max_pending: usize = 300;
    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{ .max_pending_bytes = max_pending },
    });
    defer rt.deinit();
    try rt.attachListener();

    try rt.registerConnection(1, "acme");
    const sub_a = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, null);
    defer sub_a.deinit(testing.allocator);
    try testing.expect(sub_a == .ok);

    // Flood slow connection 1 with 15 writes without draining
    var big_text: [128]u8 = undefined;
    @memset(&big_text, 'A');
    for (0..15) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "flood-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &big_text } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        // Memory invariant: pendingSocketBytes NEVER exceeds max_pending_bytes
        try testing.expect(rt.pendingSocketBytes() <= max_pending);
    }

    try testing.expect(rt.backpressure.isForceResyncPending(1));
    try testing.expectEqual(@as(usize, 0), rt.pendingSocketBytes());

    const drained = try rt.drainConnection(testing.allocator, 1);
    defer drained.deinit(testing.allocator);
    try testing.expect(drained.force_resync != null);
    try testing.expectEqual(ErrorCode.force_resync, drained.force_resync.?.code);
    try testing.expectEqual(@as(usize, 0), drained.items.len);
}
