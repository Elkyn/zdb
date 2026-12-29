const std = @import("std");
const testing = std.testing;
const core = @import("core");
const zdb_core = core;
const server = @import("server");
const zdb_server = server;

const model = core.model;
const codec = core.codec;
const io = core.io;
const io_mod = io;
const storage = core.storage;
const security = core.security;
const partition = core.partition;
const query = core.query;
const realtime = core.realtime;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const wire = codec.wire_codec;

const LsmEngine = storage.LsmEngine;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;

const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const QueryAst = query.QueryAst;

const RealtimeEngine = realtime.RealtimeEngine;
const BackpressureManager = realtime.BackpressureManager;
const Coalescer = realtime.Coalescer;
const ViewDeltaKind = realtime.ViewDeltaKind;

const http_ws = server.http_ws;
const ServerConfig = server.config.ServerConfig;
const ServerRuntime = http_ws.ServerRuntime;
const HttpWsServer = http_ws.HttpWsServer;

const http_helpers = @import("support/http_helpers.zig");
const sendHttpJsonBearer = http_helpers.sendHttpJsonBearer;
const sendMaskedWsBinary = http_helpers.sendMaskedWsBinary;
const readNextWsPayloadTimeout = http_helpers.readNextWsPayloadTimeout;
const connectAndUpgradeWs = http_helpers.connectAndUpgradeWs;
const makeJwt = http_helpers.makeJwt;

test "realtime: RealtimeEngine Class A gap-free snapshot and replay, (rev, ordinal) dedup, and CURSOR_EXPIRED" {
    var rng = io.Rng.init(1104);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_e2e", .{});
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

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    // Commit p1 at rev=1
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/title"),
        .payload = .{ .string = "first" },
    }, null)).deinit(testing.allocator);

    // Subscribe to /orgs/acme/posts -> snapshot at R=1
    const sub1 = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, null);
    defer sub1.deinit(testing.allocator);
    try testing.expect(sub1 == .ok);
    try testing.expectEqual(@as(u64, 1), sub1.ok.cursor.revision);
    try testing.expectEqual(@as(usize, 1), sub1.ok.snapshot.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", sub1.ok.snapshot[0].path.bytes);

    // Commit multi-op tx at rev=2 (ordinals 0 and 1) -> listener pushes to active subscription
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2-tx",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2/title"), .payload = .{ .string = "second" } },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p3/title"), .payload = .{ .string = "third" } },
            },
        },
    }, null)).deinit(testing.allocator);

    // Force duplicate replay via ingestEvents -> (revision, ordinal) dedup prevents duplicates
    const dup_evs = try ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 1, null);
    defer ChangeJournal.freeEvents(testing.allocator, dup_evs);
    try rt.ingestEvents(dup_evs);

    const drained = try rt.drainSubscriptionEvents(testing.allocator, sub1.ok.subscription_id);
    defer drained.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), drained.events.len);
    try testing.expectEqual(@as(u64, 2), drained.events[0].revision);
    try testing.expectEqual(@as(u32, 0), drained.events[0].ordinal);
    try testing.expectEqual(@as(u64, 2), drained.events[1].revision);
    try testing.expectEqual(@as(u32, 1), drained.events[1].ordinal);

    // Resume from Cursor(R=1) -> gap-free replay of R+1..live (rev=2 ordinals 0, 1)
    const resume_ack = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, sub1.ok.cursor);
    defer resume_ack.deinit(testing.allocator);
    try testing.expect(resume_ack == .ok);
    try testing.expectEqual(@as(usize, 0), resume_ack.ok.snapshot.len);
    try testing.expectEqual(@as(usize, 2), resume_ack.ok.deltas.len);
    try testing.expectEqual(@as(u64, 2), resume_ack.ok.cursor.revision);

    // Advance gc_floor_revision past R=1 -> resuming with Cursor(R=1) returns CURSOR_EXPIRED
    try pe.advanceGcFloor("acme", 5);
    const expired = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/posts"), .direct_collection, null, sub1.ok.cursor);
    defer expired.deinit(testing.allocator);
    try testing.expect(expired == .resync);
    try testing.expectEqual(ErrorCode.cursor_expired, expired.resync.code);
}

test "realtime: Class B top-K snapshot and replay, enter, exit with K+1 refill, and view mutualization" {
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

test "realtime: Class C throttled invalidation debounced across burst writes" {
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

test "realtime: live ACL revocation drops buffered deltas in Coalescer and BackpressureManager" {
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

test "realtime: slow-client backpressure bounds pending_socket_bytes and emits FORCE_RESYNC" {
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

test "realtime: rapid burst into Coalescer and BackpressureManager with mid-burst revocation leaks zero forbidden deltas" {
    for ([_]u64{ 0, 20 * std.time.ns_per_ms }) |window_ns| {
        for ([_]bool{ true, false }) |explicit_on_revocation| {
            var rng = io.Rng.init(1001 + window_ns);
            var clk = io.SimClock.init(1_700_000_000_000_000_000);
            var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
            defer sim.deinit();

            var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_burst", .{});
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
                .can_get = "isMember($orgId)",
                .can_list = "isMember($orgId)",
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
            pe.sync_wal = false;

            try pe.index_mgr.addIndex(.{
                .id = 1,
                .name = "posts_score_desc",
                .collection_pattern = "/orgs/$orgId/posts/$postId",
                .kind = .scalar,
                .fields = &.{.{ .name = "score", .direction = .desc }},
                .state = .ready,
            });

            var rt = RealtimeEngine.init(testing.allocator, &pe, .{
                .coalesce_window_ns = window_ns,
                .class_c_throttle_ns = 30 * std.time.ns_per_ms,
                .backpressure = .{ .max_pending_bytes = 512 * 1024, .max_tenant_pending_bytes = 2 * 1024 * 1024 },
            });
            defer rt.deinit();
            try rt.attachListener();

            // Conn 1 & 2: Alice (mutualized Class B + Class A + Class C)
            // Conn 3: Bob (healthy control client)
            try rt.registerConnection(1, "acme");
            try rt.registerConnection(2, "acme");
            try rt.registerConnection(3, "acme");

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

            const col = try Path.parse("/orgs/acme/posts");
            const q_top5 = QueryAst{
                .collection_path = col,
                .order_by = &.{.{ .field = "score", .direction = .desc }},
                .limit = 5,
            };

            const a1 = try rt.subscribeClassA(1, col, .direct_collection, alice, null);
            defer a1.deinit(testing.allocator);
            const b1 = try rt.subscribeClassB(1, q_top5, alice, null);
            defer b1.deinit(testing.allocator);
            const b2 = try rt.subscribeClassB(2, q_top5, alice, null);
            defer b2.deinit(testing.allocator);
            const c1 = try rt.subscribeClassC(1, .{ .collection_path = col, .count_only = true }, alice, null);
            defer c1.deinit(testing.allocator);

            const a_bob = try rt.subscribeClassA(3, col, .direct_collection, bob, null);
            defer a_bob.deinit(testing.allocator);
            const b_bob = try rt.subscribeClassB(3, q_top5, bob, null);
            defer b_bob.deinit(testing.allocator);

            // Rapidly burst 30 mutations (Class A + Class B + Class C queued in Coalescer/Backpressure)
            for (0..30) |i| {
                const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i % 8});
                defer testing.allocator.free(ps);
                const mid = try std.fmt.allocPrint(testing.allocator, "burst1-{d}", .{i});
                defer testing.allocator.free(mid);
                const doc = try model.buildCanonicalObject(testing.allocator, &.{
                    .{ .key = "score", .value = .{ .int64 = @intCast(100 + i) } },
                });
                defer doc.deinit(testing.allocator);
                (try pe.mutate(.{
                    .client_id = "bob",
                    .mutation_id = mid,
                    .op = .set,
                    .path = try Path.parse(ps),
                    .payload = doc,
                }, bob)).deinit(testing.allocator);
            }

            // Revoke Alice MID-BURST before coalesce window elapses and before drain!
            const rev_ev = try store.revokeMembership("acme", "alice");
            if (explicit_on_revocation) {
                try rt.onRevocation(rev_ev);
                try testing.expectEqual(@as(usize, 0), rt.coalescer.bufferedCount(a1.ok.subscription_id));
            }

            // Second half of burst AFTER revocation (including secret high-score docs)
            for (30..50) |i| {
                const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p_secret_{d}", .{i});
                defer testing.allocator.free(ps);
                const mid = try std.fmt.allocPrint(testing.allocator, "burst2-{d}", .{i});
                defer testing.allocator.free(mid);
                const doc = try model.buildCanonicalObject(testing.allocator, &.{
                    .{ .key = "score", .value = .{ .int64 = @intCast(10_000 + i) } },
                });
                defer doc.deinit(testing.allocator);
                (try pe.mutate(.{
                    .client_id = "bob",
                    .mutation_id = mid,
                    .op = .set,
                    .path = try Path.parse(ps),
                    .payload = doc,
                }, bob)).deinit(testing.allocator);
            }

            // Advance past coalescer & Class C throttle windows and drain
            clk.advanceMs(50);

            for ([_]u64{ 1, 2 }) |alice_conn| {
                const dr = try rt.drainConnection(testing.allocator, alice_conn);
                defer dr.deinit(testing.allocator);
                for (dr.items) |it| {
                    switch (it.payload) {
                        .change_event => return error.ForbiddenChangeEventLeakedAfterRevocation,
                        .view_delta => |vd| {
                            if (vd.kind != .exit) return error.ForbiddenViewDeltaLeakedAfterRevocation;
                        },
                        .invalidate => return error.ForbiddenInvalidateLeakedAfterRevocation,
                    }
                }
            }

            // Healthy Bob connection MUST still receive all deltas unaffected
            const dr_bob = try rt.drainConnection(testing.allocator, 3);
            defer dr_bob.deinit(testing.allocator);
            try testing.expect(dr_bob.force_resync == null);
            try testing.expect(dr_bob.items.len > 0);
        }
    }
}

test "realtime: slow client overload triggers FORCE_RESYNC with bounded memory while healthy clients continue" {
    var rng = io.Rng.init(1002);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "rt_bp_race", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clk.clock());
    defer pe.deinit();
    pe.sync_wal = false;

    const max_conn_bytes: usize = 512;
    const max_tenant_bytes: usize = 64 * 1024;
    var rt = RealtimeEngine.init(testing.allocator, &pe, .{
        .coalesce_window_ns = 0,
        .backpressure = .{
            .max_pending_bytes = max_conn_bytes,
            .max_tenant_pending_bytes = max_tenant_bytes,
        },
    });
    defer rt.deinit();
    try rt.attachListener();

    // Conn 1: slow client (tenant_a)
    // Conn 2: healthy client (same tenant_a, drains regularly)
    // Conn 3: healthy client (different tenant_b, drains regularly)
    try rt.registerConnection(1, "tenant_a");
    try rt.registerConnection(2, "tenant_a");
    try rt.registerConnection(3, "tenant_b");

    const col = try Path.parse("/orgs/acme/posts");
    const s1 = try rt.subscribeClassA(1, col, .direct_collection, null, null);
    defer s1.deinit(testing.allocator);
    const s2 = try rt.subscribeClassA(2, col, .direct_collection, null, null);
    defer s2.deinit(testing.allocator);
    const s3 = try rt.subscribeClassA(3, col, .direct_collection, null, null);
    defer s3.deinit(testing.allocator);

    var healthy_2_events: usize = 0;
    var healthy_3_events: usize = 0;

    var payload_buf: [192]u8 = undefined;
    @memset(&payload_buf, 'Z');

    for (0..80) |i| {
        const ps = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/item{d}", .{i});
        defer testing.allocator.free(ps);
        const mid = try std.fmt.allocPrint(testing.allocator, "bp-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &payload_buf } },
        });
        defer doc.deinit(testing.allocator);

        (try pe.mutate(.{
            .client_id = "writer",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(ps),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        // Per-connection bound strictly enforced on slow Conn 1 and global pendingSocketBytes bounded!
        try testing.expect(rt.backpressure.connectionPendingBytes(1) <= max_conn_bytes);
        try testing.expect(rt.pendingSocketBytes() <= max_conn_bytes * 3);

        // Healthy clients drain every iteration
        const d2 = try rt.drainConnection(testing.allocator, 2);
        defer d2.deinit(testing.allocator);
        try testing.expect(d2.force_resync == null);
        healthy_2_events += d2.items.len;

        const d3 = try rt.drainConnection(testing.allocator, 3);
        defer d3.deinit(testing.allocator);
        try testing.expect(d3.force_resync == null);
        healthy_3_events += d3.items.len;
    }

    try testing.expectEqual(@as(usize, 80), healthy_2_events);
    try testing.expectEqual(@as(usize, 80), healthy_3_events);

    // Slow Conn 1 must have tripped FORCE_RESYNC with 0 leaked/queued bytes remaining
    try testing.expect(rt.backpressure.isForceResyncPending(1));
    try testing.expectEqual(@as(usize, 0), rt.backpressure.connectionPendingBytes(1));

    const d1 = try rt.drainConnection(testing.allocator, 1);
    defer d1.deinit(testing.allocator);
    try testing.expect(d1.force_resync != null);
    try testing.expectEqual(ErrorCode.force_resync, d1.force_resync.?.code);
    try testing.expectEqual(@as(usize, 0), d1.items.len);
}

test "realtime: Class B filtered, sorted, and limited live subscription with RLS and top-K eviction/promotion" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/rt_classb", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    const secret = "test-realtime-classb-jwt-secret-256b";
    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
        "--jwt-hs256-secret",
        secret,
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    var srv = try HttpWsServer.bind(rt);
    const port = srv.bound_port;
    const srv_th = try std.Thread.spawn(.{}, HttpWsServer.serve, .{&srv});
    defer {
        srv.deinit();
        srv_th.join();
    }

    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    const exp_sec: i64 = @divFloor(rt.clock.clock().nowNs(), std.time.ns_per_s) + 3600;
    const admin_jwt = try makeJwt(testing.allocator, secret, "admin", true, exp_sec);
    defer testing.allocator.free(admin_jwt);
    const alice_jwt = try makeJwt(testing.allocator, secret, "alice", false, exp_sec);
    defer testing.allocator.free(alice_jwt);
    const bob_jwt = try makeJwt(testing.allocator, secret, "bob", false, exp_sec);
    defer testing.allocator.free(bob_jwt);

    // 1. Register RLS policy on /orgs/$orgId/posts/$postId (Alice only sees her own posts) and /orgs/$orgId/users/$userId (idle sub)
    {
        const rls_body =
            \\{"pattern":"/orgs/$orgId/posts/$postId","can_get":"record.owner == auth.uid","can_list":"record.owner == auth.uid","can_create":"auth.authenticated","can_update":"auth.authenticated","can_delete":"auth.authenticated"}
        ;
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/rls", admin_jwt, rls_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        const rls_users =
            \\{"pattern":"/orgs/$orgId/users/$userId","can_get":"auth.authenticated","can_list":"auth.authenticated","can_create":"auth.authenticated","can_update":"auth.authenticated","can_delete":"auth.authenticated"}
        ;
        const r2 = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/rls", admin_jwt, rls_users);
        defer r2.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r2.status);
    }

    // 2. Create ready index on (status ASC, score DESC) for Class B query
    {
        const idx_body =
            \\{"name":"posts_status_score","collection_pattern":"/orgs/$orgId/posts/$postId","kind":"composite","fields":[{"name":"status","direction":"asc"},{"name":"score","direction":"desc"}]}
        ;
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/index", admin_jwt, idx_body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 3. Seed 3 Alice open posts (scores 100, 80, 60)
    const seeds = [_]struct { path: []const u8, score: i64 }{
        .{ .path = "/orgs/acme/posts/t1", .score = 100 },
        .{ .path = "/orgs/acme/posts/t2", .score = 80 },
        .{ .path = "/orgs/acme/posts/t3", .score = 60 },
    };
    for (seeds) |s| {
        const body = try std.fmt.allocPrint(
            testing.allocator,
            "{{\"path\":\"{s}\",\"op\":\"set\",\"payload\":{{\"owner\":\"alice\",\"status\":\"open\",\"score\":{d}}}}}",
            .{ s.path, s.score },
        );
        defer testing.allocator.free(body);
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
    }

    // 4. Connect WS1 (Alice, Class B top-2 open posts by score DESC) & WS2 (Alice, idle sub on /orgs/acme/users)
    var rx1: std.ArrayList(u8) = .empty;
    defer rx1.deinit(testing.allocator);
    const ws1 = try connectAndUpgradeWs(testing.allocator, testing.io, addr, "/v1/ws", &rx1);
    defer ws1.close(testing.io);

    var rx2: std.ArrayList(u8) = .empty;
    defer rx2.deinit(testing.allocator);
    const ws2 = try connectAndUpgradeWs(testing.allocator, testing.io, addr, "/ws", &rx2);
    defer ws2.close(testing.io);

    // Authenticate both WS1 and WS2 as Alice
    {
        var ap: std.ArrayList(u8) = .empty;
        defer ap.deinit(testing.allocator);
        try wire.writeBytes(&ap, testing.allocator, alice_jwt);
        const af = try wire.encodeFrame(testing.allocator, .auth_req, 0, 1, ap.items);
        defer testing.allocator.free(af);

        try sendMaskedWsBinary(ws1, testing.io, af);
        const ar1 = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(ar1);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(ar1)).msg_type);

        try sendMaskedWsBinary(ws2, testing.io, af);
        const ar2 = (try readNextWsPayloadTimeout(&rx2, testing.allocator, ws2, testing.io, 1000)).?;
        defer testing.allocator.free(ar2);
        try testing.expectEqual(wire.MsgType.auth_resp, (try wire.FrameHeader.decode(ar2)).msg_type);
    }

    // Subscribe WS1 to Class B: /orgs/acme/posts WHERE status == "open" ORDER BY score DESC LIMIT 2
    var classb_sub_id: u64 = 0;
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/posts");
        try sp.append(testing.allocator, 1); // direct_collection
        try sp.append(testing.allocator, 0); // has_cursor = 0
        try sp.append(testing.allocator, 1); // has_spec = 1
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 filter
        try wire.writeBytes(&sp, testing.allocator, "status");
        try sp.append(testing.allocator, @backingInt(wire.FilterOp.eq));
        try wire.encodeValue(&sp, testing.allocator, .{ .string = "open" });
        try wire.writeU32Le(&sp, testing.allocator, 1); // 1 order_by
        try wire.writeBytes(&sp, testing.allocator, "score");
        try sp.append(testing.allocator, @backingInt(model.SortDirection.desc));
        try sp.append(testing.allocator, 1); // has_limit = 1
        try wire.writeU32Le(&sp, testing.allocator, 2); // limit = 2
        try wire.writeU32Le(&sp, testing.allocator, 0); // 0 or_groups
        try sp.append(testing.allocator, 0); // has_fulltext = 0

        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinary(ws1, testing.io, sf);

        const ack = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(ack);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(ack)).msg_type);
        classb_sub_id = std.mem.readInt(u64, ack[wire.header_size..][0..8], .little);
        try testing.expect(std.mem.find(u8, ack, "/orgs/acme/posts/t1") != null);
        try testing.expect(std.mem.find(u8, ack, "/orgs/acme/posts/t2") != null);
        try testing.expect(std.mem.find(u8, ack, "/orgs/acme/posts/t3") == null);
    }

    // Subscribe WS2 to an unrelated idle collection (/orgs/acme/users)
    {
        var sp: std.ArrayList(u8) = .empty;
        defer sp.deinit(testing.allocator);
        try wire.writeBytes(&sp, testing.allocator, "/orgs/acme/users");
        try sp.append(testing.allocator, 1);
        try sp.append(testing.allocator, 0);
        const sf = try wire.encodeFrame(testing.allocator, .subscribe_req, 0, 2, sp.items);
        defer testing.allocator.free(sf);
        try sendMaskedWsBinary(ws2, testing.io, sf);
        const ack2 = (try readNextWsPayloadTimeout(&rx2, testing.allocator, ws2, testing.io, 1000)).?;
        defer testing.allocator.free(ack2);
        try testing.expectEqual(wire.MsgType.subscribe_ack, (try wire.FrameHeader.decode(ack2)).msg_type);
    }

    // 5a. Non-matching write (status="closed", score=500) MUST NOT emit any delta to WS1!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_closed\",\"op\":\"set\",\"payload\":{\"owner\":\"alice\",\"status\":\"closed\",\"score\":500}}";
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        const maybe = try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 80);
        try testing.expect(maybe == null);
    }

    // 5b. RLS-forbidden write (Bob's open post with score=999) MUST NOT emit any delta to Alice's WS1!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_bob_secret\",\"op\":\"set\",\"payload\":{\"owner\":\"bob\",\"status\":\"open\",\"score\":999}}";
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", bob_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);
        const maybe = try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 80);
        try testing.expect(maybe == null);
    }

    // 5c. Matching top-K write (Alice open post t_top score=200) -> enters top-2 and evicts t2!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_top\",\"op\":\"set\",\"payload\":{\"owner\":\"alice\",\"status\":\"open\",\"score\":200}}";
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        const delta = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, (try wire.FrameHeader.decode(delta)).msg_type);
        try testing.expectEqual(classb_sub_id, std.mem.readInt(u64, delta[wire.header_size..][0..8], .little));
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t_top") != null);
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t2") != null);
    }

    // 5d. Delete t_top -> t2 (score=80) is promoted/refilled back into top-2!
    {
        const body = "{\"path\":\"/orgs/acme/posts/t_top\",\"op\":\"delete\"}";
        const r = try sendHttpJsonBearer(testing.allocator, testing.io, addr, "POST", "/admin/mutate", alice_jwt, body);
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(u16, 200), r.status);

        const delta = (try readNextWsPayloadTimeout(&rx1, testing.allocator, ws1, testing.io, 1000)).?;
        defer testing.allocator.free(delta);
        try testing.expectEqual(wire.MsgType.subscribe_delta, (try wire.FrameHeader.decode(delta)).msg_type);
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t_top") != null);
        try testing.expect(std.mem.find(u8, delta, "/orgs/acme/posts/t2") != null);
    }

    // 5e. Verify idle subscription WS2 received 0 deltas and was NOT scanned (candidates_per_write reflects only dirty subs!)
    {
        const idle_msg = try readNextWsPayloadTimeout(&rx2, testing.allocator, ws2, testing.io, 60);
        try testing.expect(idle_msg == null);
        const snap = rt.metrics.snapshot(testing.io);
        // Only the 1 matching Class B subscription was dirty per matching write, never scanning idle WS2!
        try testing.expect(snap.subscription_candidates_per_write <= 1.01);
    }
}

test "realtime: sync_pull redacts before_indexed_fields when caller could not read pre-update private doc" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const data_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/sync_redact", .{&tmp.sub_path});
    defer testing.allocator.free(data_path);

    var cfg = try ServerConfig.parseSlice(testing.allocator, &.{
        "--mode=single-node",
        "--listen=127.0.0.1:0",
        "--data-dir",
        data_path,
    }, null);
    defer cfg.deinit();

    const rt = try ServerRuntime.create(testing.allocator, testing.io, cfg);
    defer rt.destroy();

    try rt.boundaries.addRule("/orgs/$orgId/docs/$docId", "orgId", false, null, 0);

    // Policy: only readable when `record.public == true`
    try rt.rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$docId",
        .can_get = "record.public == true",
        .can_list = "record.public == true",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = claims, .security_version = 1, .authenticated = true };

    // 1. Alice creates a PRIVATE doc with secret payload
    const priv_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret", .value = .{ .string = "TOP_SECRET_PRIVATE_CONTENT" } },
    });
    defer priv_doc.deinit(testing.allocator);
    const r1 = try rt.partition_engine.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = priv_doc,
    }, alice);
    defer r1.deinit(testing.allocator);
    try testing.expect(r1 == .ok);

    // 2. Alice updates the doc to PUBLIC with scrubbed content
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "PUBLIC_VERSION" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const r2 = try rt.partition_engine.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc,
    }, alice);
    defer r2.deinit(testing.allocator);
    try testing.expect(r2 == .ok);

    // 3. Bob calls SyncPullReq on partition "acme" after_rev=0
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(testing.allocator);
    try wire.writeBytes(&payload, testing.allocator, "acme");
    try wire.writeU64Le(&payload, testing.allocator, 0);
    const req_frame = try wire.encodeFrame(testing.allocator, .sync_pull_req, 0, 1, payload.items);
    defer testing.allocator.free(req_frame);

    const resp_frame = try rt.handleWireFrame(testing.allocator, req_frame, null, bob);
    defer testing.allocator.free(resp_frame);

    // Bob sees the new public version, and MUST NOT see TOP_SECRET_PRIVATE_CONTENT in before_indexed_fields!
    try testing.expect(std.mem.find(u8, resp_frame, "PUBLIC_VERSION") != null);
    try testing.expect(std.mem.find(u8, resp_frame, "TOP_SECRET_PRIVATE_CONTENT") == null);
}

test "realtime: redacts unauthorized before_indexed_fields and stops delivery after JWT exp" {
    var rng = io_mod.Rng.init(404);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "rt_sec_db", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$docId", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$docId",
        .can_get = "record.public == true || record.owner == auth.uid",
        .can_list = "record.public == true || record.owner == auth.uid",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const alice_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer alice_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = alice_claims, .security_version = 1, .authenticated = true };

    const bob_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "exp", .value = .{ .int64 = 1_700_000_010 } },
    });
    defer bob_claims.deinit(testing.allocator);
    const bob = AuthContext{ .uid = "bob", .claims = bob_claims, .security_version = 1, .authenticated = true };

    // 1. Alice writes private doc
    const priv_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret", .value = .{ .string = "PRIVATE_DO_NOT_LEAK" } },
    });
    defer priv_doc.deinit(testing.allocator);
    const m1 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = priv_doc,
    }, alice);
    defer m1.deinit(testing.allocator);

    // 2. Bob subscribes to exact path before it becomes public
    const sub_res = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, null);
    defer sub_res.deinit(testing.allocator);
    try testing.expect(sub_res == .ok);
    const sub_id = sub_res.ok.subscription_id;
    const saved_cursor = sub_res.ok.cursor;

    // 3. Alice transitions doc private -> public
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "SAFE_PUBLIC" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const m2 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc,
    }, alice);
    defer m2.deinit(testing.allocator);

    // 4. Live delta MUST deliver SAFE_PUBLIC and MUST scrub before_indexed_fields to .absent!
    const live_batch = try rt.drainSubscriptionEvents(testing.allocator, sub_id);
    defer live_batch.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), live_batch.events.len);
    try testing.expectEqualStrings("SAFE_PUBLIC", live_batch.events[0].after_or_delta.getField("secret").string);
    try testing.expect(live_batch.events[0].before_indexed_fields == .absent);

    // 5. Replay via resume_cursor MUST also scrub before_indexed_fields to .absent!
    const rep_res = try rt.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, saved_cursor);
    defer rep_res.deinit(testing.allocator);
    try testing.expect(rep_res == .ok);
    try testing.expectEqual(@as(usize, 1), rep_res.ok.deltas.len);
    try testing.expect(rep_res.ok.deltas[0].before_indexed_fields == .absent);

    // 6. Advance clock past Bob's JWT exp (1_700_000_010) -> ZERO deltas delivered!
    clock.advanceNs(15 * std.time.ns_per_s);
    const pub_doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "POST_EXPIRY_UPDATE" } },
    });
    defer pub_doc2.deinit(testing.allocator);
    const m3 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc2,
    }, alice);
    defer m3.deinit(testing.allocator);

    const post_exp_batch = try rt.drainSubscriptionEvents(testing.allocator, sub_id);
    defer post_exp_batch.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), post_exp_batch.events.len);
}

test "realtime: RealtimeEngine.subscribeClassA redacts unauthorized before_indexed_fields on replay" {
    var rng = io_mod.Rng.init(2010);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p2_rt_engine", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$id",
        .can_get = "record.public == true || record.owner == auth.uid",
        .can_list = "record.public == true || record.owner == auth.uid",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    var rt_eng = zdb_core.realtime.RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt_eng.deinit();
    try rt_eng.attachListener();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    // 1. Alice writes private doc
    const priv = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret", .value = .{ .string = "PRIVATE_BEFORE_STATE" } },
    });
    defer priv.deinit(testing.allocator);
    const m1 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = priv,
    }, alice);
    defer m1.deinit(testing.allocator);

    try rt_eng.registerConnection(1, "acme");

    // 2. Bob subscribes via RealtimeEngine.subscribeClassA to capture cursor before transition
    const sub1 = try rt_eng.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, null);
    defer sub1.deinit(testing.allocator);
    try testing.expect(sub1 == .ok);
    const saved_cursor = sub1.ok.cursor;

    // 3. Alice transitions doc private -> public
    const pub_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "secret", .value = .{ .string = "PUBLIC_AFTER_STATE" } },
    });
    defer pub_doc.deinit(testing.allocator);
    const m2 = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d1"),
        .payload = pub_doc,
    }, alice);
    defer m2.deinit(testing.allocator);

    // 4. Resume replay via RealtimeEngine.subscribeClassA MUST redact before_indexed_fields to .absent!
    const sub2 = try rt_eng.subscribeClassA(1, try Path.parse("/orgs/acme/docs/d1"), .exact_path, bob, saved_cursor);
    defer sub2.deinit(testing.allocator);
    try testing.expect(sub2 == .ok);
    try testing.expectEqual(@as(usize, 1), sub2.ok.deltas.len);
    try testing.expectEqualStrings("PUBLIC_AFTER_STATE", sub2.ok.deltas[0].after_or_delta.getField("secret").string);
    try testing.expect(sub2.ok.deltas[0].before_indexed_fields == .absent);
}

test "realtime: RealtimeEngine Class B and Class C subscriptions stop delivering after JWT exp" {
    var rng = io_mod.Rng.init(3005);
    var clock = io_mod.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "p3_bc_exp", .{});
    defer lsm.close();
    var b = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    try b.addRule("/orgs/$orgId/docs/$id", "orgId", false, null, 0);
    var s = SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/docs/$id",
        .can_get = "auth.authenticated",
        .can_list = "auth.authenticated",
        .can_create = "auth.authenticated",
        .can_update = "auth.authenticated",
    });
    var tr = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tr);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tr, .{}, clock.clock());
    defer pe.deinit();

    var rt_eng = zdb_core.realtime.RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt_eng.deinit();
    try rt_eng.attachListener();
    try rt_eng.registerConnection(1, "acme");

    const exp_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "exp", .value = .{ .int64 = 1_700_000_005 } },
    });
    defer exp_claims.deinit(testing.allocator);
    const bob = AuthContext{
        .uid = "bob",
        .claims = exp_claims,
        .security_version = 1,
        .authenticated = true,
        .exp_sec = 1_700_000_005,
    };

    const col_path = try Path.parse("/orgs/acme/docs");
    const sub_b = try rt_eng.subscribeClassB(1, .{ .collection_path = col_path, .limit = 10 }, bob, null);
    defer sub_b.deinit(testing.allocator);
    try testing.expect(sub_b == .ok);

    const sub_c = try rt_eng.subscribeClassC(1, .{ .collection_path = col_path, .count_only = true }, bob, null);
    defer sub_c.deinit(testing.allocator);
    try testing.expect(sub_c == .ok);

    // Advance clock PAST Bob's JWT exp (1_700_000_005 -> +10s)
    clock.advanceNs(10 * std.time.ns_per_s);

    const new_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "secret", .value = .{ .string = "CREATED_AFTER_EXPIRY" } },
    });
    defer new_doc.deinit(testing.allocator);
    const m = try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m-post-exp-bc",
        .op = .set,
        .path = try Path.parse("/orgs/acme/docs/d_after"),
        .payload = new_doc,
    }, null);
    defer m.deinit(testing.allocator);

    try rt_eng.tick();
    const drained = try rt_eng.drainConnection(testing.allocator, 1);
    defer drained.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), drained.items.len);
}
