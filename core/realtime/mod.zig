pub const types = @import("types.zig");
pub const subscription_index = @import("subscription_index.zig");
pub const view_maintainer = @import("view_maintainer.zig");
pub const coalescer = @import("coalescer.zig");
pub const backpressure = @import("backpressure.zig");
pub const engine = @import("engine.zig");

pub const SubscriptionKind = types.SubscriptionKind;
pub const ResyncSignal = types.ResyncSignal;

pub const SubscriptionClass = subscription_index.SubscriptionClass;
pub const SubscriptionSpec = subscription_index.SubscriptionSpec;
pub const SubscriptionIndex = subscription_index.SubscriptionIndex;

pub const InvalidateSignal = view_maintainer.InvalidateSignal;
pub const ViewDeltaKind = view_maintainer.ViewDeltaKind;
pub const ViewDelta = view_maintainer.ViewDelta;
pub const SharedView = view_maintainer.SharedView;
pub const ViewMaintainer = view_maintainer.ViewMaintainer;

pub const Coalescer = coalescer.Coalescer;

pub const BackpressureConfig = backpressure.BackpressureConfig;
pub const BackpressureManager = backpressure.BackpressureManager;
pub const OutboundPayload = backpressure.OutboundPayload;
pub const OutboundItem = backpressure.OutboundItem;
pub const EnqueueStatus = backpressure.EnqueueStatus;
pub const DrainResult = backpressure.DrainResult;

pub const RealtimeConfig = engine.RealtimeConfig;
pub const UnifiedSubscribeAck = engine.UnifiedSubscribeAck;
pub const UnifiedSubscribeOutcome = engine.UnifiedSubscribeOutcome;
pub const DrainedSubBatch = engine.DrainedSubBatch;
pub const viewDeltaToChangeEvent = engine.viewDeltaToChangeEvent;
pub const invalidateToChangeEvent = engine.invalidateToChangeEvent;
pub const RealtimeEngine = engine.RealtimeEngine;

test {
    _ = types;
    _ = subscription_index;
    _ = view_maintainer;
    _ = coalescer;
    _ = backpressure;
    _ = engine;
    _ = @import("../sim/realtime_dst.zig");
}

test "Realtime Class A gap-free snapshot + replay, deduplication, cursor expiry, and live revocation" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const partition = @import("../partition/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(606);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_class_a", .{});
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
        .can_update = "isMember($orgId)",
    });

    var pe = try partition.PartitionEngine.init(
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

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = security.AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = tracker.currentVersion(),
        .authenticated = true,
    };

    // Seed p1 at revision 1
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "v1" } },
    });
    defer doc1.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, alice)).deinit(testing.allocator);

    // Subscribe to direct collection /orgs/acme/posts -> gets snapshot at R=1
    const sub_res = try rt.subscribeClassA(
        1,
        try model.Path.parse("/orgs/acme/posts"),
        .direct_collection,
        alice,
        null,
    );
    defer sub_res.deinit(testing.allocator);
    try testing.expect(sub_res == .ok);
    const sub_id = sub_res.ok.subscription_id;
    try testing.expectEqual(@as(u64, 1), sub_res.ok.cursor.revision);
    try testing.expectEqual(@as(usize, 1), sub_res.ok.snapshot.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", sub_res.ok.snapshot[0].path.bytes);

    // Write p2 at revision 2 -> live listener pushes delta
    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "v2" } },
    });
    defer doc2.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p2"),
        .payload = doc2,
    }, alice)).deinit(testing.allocator);

    // Duplicate ingest of revision 2 MUST be deduplicated by (revision, ordinal)
    const j_evs = try partition.ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 1, null);
    defer partition.ChangeJournal.freeEvents(testing.allocator, j_evs);
    try rt.ingestEvents(j_evs);

    const batch1 = try rt.drainSubscriptionEvents(testing.allocator, sub_id);
    defer batch1.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), batch1.events.len);
    try testing.expectEqual(@as(u64, 2), batch1.events[0].revision);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", batch1.events[0].record_path.bytes);

    // Resume from Cursor(R=1) -> replays R+1 (rev=2) cleanly
    const resume_res = try rt.subscribeClassA(
        1,
        try model.Path.parse("/orgs/acme/posts"),
        .direct_collection,
        alice,
        sub_res.ok.cursor,
    );
    defer resume_res.deinit(testing.allocator);
    try testing.expect(resume_res == .ok);
    try testing.expectEqual(@as(usize, 1), resume_res.ok.deltas.len);
    try testing.expectEqual(@as(u64, 2), resume_res.ok.deltas[0].revision);

    // Live ACL revocation: enqueue event at rev=3 while member, then revoke Alice BEFORE drain!
    (try pe.mutate(.{
        .client_id = "system",
        .mutation_id = "m3",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p3/secret"),
        .payload = .{ .string = "classified" },
    }, null)).deinit(testing.allocator);

    _ = try store.revokeMembership("acme", "alice");

    // Buffered outbound event MUST be blocked at drain via filterOutboundEvent!
    const batch_after_revoke = try rt.drainSubscriptionEvents(testing.allocator, sub_id);
    defer batch_after_revoke.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), batch_after_revoke.events.len);

    // Cursor validation: GC floor expiration -> CURSOR_EXPIRED
    try pe.advanceGcFloor("acme", 5);
    const expired_res = try rt.subscribeClassA(
        1,
        try model.Path.parse("/orgs/acme/posts"),
        .direct_collection,
        null,
        sub_res.ok.cursor,
    );
    defer expired_res.deinit(testing.allocator);
    try testing.expect(expired_res == .resync);
    try testing.expectEqual(model.ErrorCode.cursor_expired, expired_res.resync.code);

    // Cursor validation: database_epoch bump (backup restore) -> FORCE_RESYNC
    _ = try lsm.bumpDatabaseEpoch();
    const epoch_res = try rt.subscribeClassA(
        1,
        try model.Path.parse("/orgs/acme/posts"),
        .direct_collection,
        null,
        sub_res.ok.cursor,
    );
    defer epoch_res.deinit(testing.allocator);
    try testing.expect(epoch_res == .resync);
    try testing.expectEqual(model.ErrorCode.force_resync, epoch_res.resync.code);
}

test "Realtime Class A exact_path subscription, replay, and unsubscribe" {
    const std = @import("std");
    const testing = std.testing;
    const model = @import("../model/mod.zig");
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const partition = @import("../partition/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(808);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "rt_exact", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try partition.PartitionEngine.init(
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

    var rt = RealtimeEngine.init(testing.allocator, &pe, .{});
    defer rt.deinit();
    try rt.attachListener();
    try rt.registerConnection(1, "acme");

    const target = try model.Path.parse("/orgs/acme/posts/p1");
    const sub_ack = try rt.subscribeClassA(1, target, .exact_path, null, null);
    defer sub_ack.deinit(testing.allocator);
    try testing.expect(sub_ack == .ok);
    try testing.expectEqual(@as(usize, 0), sub_ack.ok.snapshot.len);
    try testing.expectEqual(@as(usize, 1), rt.activeCount());

    // Mutate p1 and an unrelated p2
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p2/likes"),
        .payload = .{ .int64 = 1 },
    }, null)).deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 99 },
    }, null)).deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m3",
        .op = .delete,
        .path = target,
    }, null)).deinit(testing.allocator);

    const batch = try rt.drainSubscriptionEvents(testing.allocator, sub_ack.ok.subscription_id);
    defer batch.deinit(testing.allocator);
    // Only p1's insert + delete arrived (p2 ignored by O(1) exact_path index)
    try testing.expectEqual(@as(usize, 2), batch.events.len);
    try testing.expectEqual(model.ChangeOp.insert, batch.events[0].op);
    try testing.expectEqual(model.ChangeOp.delete, batch.events[1].op);

    try testing.expect(rt.unsubscribe(sub_ack.ok.subscription_id));
    try testing.expectEqual(@as(usize, 0), rt.activeCount());
}
