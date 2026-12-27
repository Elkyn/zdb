const std = @import("std");
const testing = std.testing;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io = @import("../io/mod.zig");
const ref_mod = @import("reference_engine.zig");
const dst = @import("dst.zig");

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const ErrorCode = model.ErrorCode;
const ReferenceEngine = ref_mod.ReferenceEngine;
const RlsSubject = ref_mod.RlsSubject;
const QueryFilter = codec.wire_codec.QueryFilter;
const QueryOrderBy = codec.wire_codec.QueryOrderBy;
const storage_codec = codec.storage_codec;

test "Conformance 1: Total type ordering and exact int64/float64 comparison" {
    const ordered = [_]Value{
        .absent,
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .float64 = -std.math.inf(f64) },
        .{ .int64 = std.math.minInt(i64) },
        .{ .int64 = -9007199254740993 },
        .{ .float64 = -9007199254740992.0 },
        .{ .float64 = -0.5 },
        .{ .int64 = 0 },
        .{ .float64 = 0.5 },
        .{ .int64 = 9007199254740992 },
        .{ .int64 = 9007199254740993 },
        .{ .int64 = std.math.maxInt(i64) },
        .{ .float64 = 9223372036854775808.0 },
        .{ .float64 = std.math.inf(f64) },
        .{ .float64 = std.math.nan(f64) },
        .{ .timestamp = -1 },
        .{ .timestamp = 0 },
        .{ .string = "" },
        .{ .string = "a" },
        .{ .bytes = &.{0x00} },
        .{ .reference = Path.root },
        .{ .array = &.{} },
        .{ .object = &.{} },
    };

    for (0..ordered.len) |i| {
        for (0..ordered.len) |j| {
            const expected = std.math.order(i, j);
            try testing.expectEqual(expected, Value.compare(ordered[i], ordered[j]));
        }
    }

    try testing.expectEqual(std.math.Order.eq, Value.compare(.{ .int64 = 5 }, .{ .float64 = 5.0 }));
    try testing.expectEqual(std.math.Order.eq, Value.compare(.{ .int64 = 0 }, .{ .float64 = -0.0 }));
    try testing.expectEqual(std.math.Order.eq, Value.compare(.{ .float64 = -0.0 }, .{ .float64 = 0.0 }));
    try testing.expectEqual(std.math.Order.eq, Value.compare(.{ .float64 = std.math.nan(f64) }, .{ .float64 = -std.math.nan(f64) }));
}

test "Conformance 2: absent vs null in queries, sorting, and patches" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    // p1: { age: 20 }
    const o1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "age", .value = .{ .int64 = 20 } },
    });
    defer o1.deinit(testing.allocator);
    (try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = o1,
    }, null)).deinit(testing.allocator);

    // p2: { age: null }
    const o2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "age", .value = .null },
    });
    defer o2.deinit(testing.allocator);
    (try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = o2,
    }, null)).deinit(testing.allocator);

    // p3: {} (age is absent)
    const o3 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "no age" } },
    });
    defer o3.deinit(testing.allocator);
    (try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p3"),
        .payload = o3,
    }, null)).deinit(testing.allocator);

    // Filter where("age", "!=", 18) must match p1 (20) and p2 (null), NOT p3 (absent)!
    const ne_res = try engine.queryCollection(
        try Path.parse("/orgs/acme/posts"),
        &.{.{ .field = "age", .op = .ne, .value = .{ .int64 = 18 } }},
        &.{.{ .field = "age", .direction = .asc }},
        10,
        null,
    );
    defer {
        for (ne_res) |r| r.deinit(testing.allocator);
        testing.allocator.free(ne_res);
    }
    try testing.expectEqual(@as(usize, 2), ne_res.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", ne_res[0].path.bytes); // null < 20
    try testing.expectEqualStrings("/orgs/acme/posts/p1", ne_res[1].path.bytes);

    // Filter where("age", "==", null) matches p2 only
    const eq_null = try engine.queryCollection(
        try Path.parse("/orgs/acme/posts"),
        &.{.{ .field = "age", .op = .eq, .value = .null }},
        &.{},
        10,
        null,
    );
    defer {
        for (eq_null) |r| r.deinit(testing.allocator);
        testing.allocator.free(eq_null);
    }
    try testing.expectEqual(@as(usize, 1), eq_null.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", eq_null[0].path.bytes);

    // Patch: absent deletes field, null sets field to Value.null
    const patch_fields = [_]Field{
        .{ .key = "age", .value = .absent },
        .{ .key = "note", .value = .null },
    };
    const p_res = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m4",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &patch_fields },
    }, null);
    defer p_res.deinit(testing.allocator);
    try testing.expect(p_res == .ok);

    const p1_age = try engine.get(try Path.parse("/orgs/acme/posts/p1/age"), null);
    defer p1_age.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, p1_age);

    const p1_note = try engine.get(try Path.parse("/orgs/acme/posts/p1/note"), null);
    defer p1_note.deinit(testing.allocator);
    try testing.expectEqual(Value.null, p1_note);
}

test "Conformance 3: generation resurrection prevention, mutation_id idempotency, and gc_floor_revision" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    // Create /orgs/acme/users/alice with gen=1
    const init_user = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "Alice" } },
    });
    defer init_user.deinit(testing.allocator);
    const r1 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "create-alice",
        .record_generation = 0, // create-only
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = init_user,
    }, null);
    defer r1.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), r1.ok.generation);

    // Duplicate create-only fails with GENERATION_MISMATCH
    const r_dup_create = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "create-alice-2",
        .record_generation = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = init_user,
    }, null);
    defer r_dup_create.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.generation_mismatch, r_dup_create.err);

    // Delete /orgs/acme/users/alice -> tombstone preserves generation=1
    const r_del = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "del-alice",
        .record_generation = 1,
        .op = .delete,
        .path = try Path.parse("/orgs/acme/users/alice"),
    }, null);
    defer r_del.deinit(testing.allocator);
    try testing.expect(r_del == .ok);

    // Offline patch with record_generation=1 or blind patch on tombstone is rejected (zero resurrection)
    const patch_name = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "Alice Edited Offline" } },
    });
    defer patch_name.deinit(testing.allocator);
    const r_offline_patch = try engine.mutate(.{
        .client_id = "c2",
        .mutation_id = "offline-patch",
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = patch_name,
    }, null);
    defer r_offline_patch.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.record_deleted, r_offline_patch.err);

    // Recreate increments generation to 2
    const r_recreate = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "recreate-alice",
        .record_generation = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = init_user,
    }, null);
    defer r_recreate.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), r_recreate.ok.generation);

    // Stale offline write expecting gen=1 now fails with GENERATION_MISMATCH
    const r_stale = try engine.mutate(.{
        .client_id = "c2",
        .mutation_id = "stale-subpath-set",
        .record_generation = 1,
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice/name"),
        .payload = .{ .string = "Ghost" },
    }, null);
    defer r_stale.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.generation_mismatch, r_stale.err);

    // Idempotency via mutation_id on increment
    const inc1 = try engine.mutate(.{
        .client_id = "c3",
        .mutation_id = "inc-10",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/users/alice/score"),
        .payload = .{ .int64 = 10 },
    }, null);
    defer inc1.deinit(testing.allocator);
    try testing.expect(inc1 == .ok);

    const inc_replay = try engine.mutate(.{
        .client_id = "c3",
        .mutation_id = "inc-10",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/users/alice/score"),
        .payload = .{ .int64 = 10 },
    }, null);
    defer inc_replay.deinit(testing.allocator);
    try testing.expectEqual(inc1.ok.revision, inc_replay.ok.revision);

    const score = try engine.get(try Path.parse("/orgs/acme/users/alice/score"), null);
    defer score.deinit(testing.allocator);
    try testing.expectEqual(Value{ .int64 = 10 }, score);

    // GC floor expiration -> RECEIPT_EXPIRED
    try engine.advanceGcFloor("acme", 10);
    const expired = try engine.mutate(.{
        .client_id = "c9",
        .mutation_id = "unseen-old",
        .base_revision = 5,
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice/score"),
        .payload = .{ .int64 = 99 },
    }, null);
    defer expired.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.receipt_expired, expired.err);
}

test "Conformance 4: subpath TYPE_MISMATCH, subpath delete, increment overflow, and CAS" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    // Set subpath creates parent record & intermediate objects
    const s1 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 43 },
    }, null);
    defer s1.deinit(testing.allocator);
    try testing.expect(s1 == .ok);
    try testing.expectEqual(@as(u64, 1), s1.ok.generation);

    // Trying to set nested field under non-object scalar `likes` -> TYPE_MISMATCH
    const bad = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes/sub"),
        .payload = .{ .int64 = 1 },
    }, null);
    defer bad.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.type_mismatch, bad.err);

    // Increment overflow -> NUMERIC_OVERFLOW
    const s_max = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/big"),
        .payload = .{ .int64 = std.math.maxInt(i64) },
    }, null);
    defer s_max.deinit(testing.allocator);

    const ovf = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m4",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/big"),
        .payload = .{ .int64 = 1 },
    }, null);
    defer ovf.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.numeric_overflow, ovf.err);

    // Subpath delete removes only field, preserves record & generation
    const del_sub = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m5",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1/big"),
    }, null);
    defer del_sub.deinit(testing.allocator);
    try testing.expect(del_sub == .ok);
    try testing.expectEqual(@as(u64, 1), del_sub.ok.generation);

    const env_after = (try engine.getEnvelope(try Path.parse("/orgs/acme/posts/p1"))).?;
    defer env_after.deinit(testing.allocator);
    try testing.expect(!env_after.deleted);
    try testing.expectEqual(@as(i64, 43), env_after.projectSubpath("meta/likes").int64);
    try testing.expectEqual(Value.absent, env_after.projectSubpath("big"));

    // CAS mismatch -> CAS_CONFLICT; exact (rev, gen) succeeds
    const cas_fail = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m6",
        .op = .compare_and_set,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 44 },
        .cas_expected_revision = 999,
        .cas_expected_generation = 1,
    }, null);
    defer cas_fail.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cas_conflict, cas_fail.err);

    const cas_ok = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m7",
        .op = .compare_and_set,
        .path = try Path.parse("/orgs/acme/posts/p1/meta/likes"),
        .payload = .{ .int64 = 44 },
        .cas_expected_revision = env_after.revision,
        .cas_expected_generation = env_after.generation,
    }, null);
    defer cas_ok.deinit(testing.allocator);
    try testing.expect(cas_ok == .ok);
}

test "Conformance 5: Single-partition OCC transaction (point, range phantom, cross-partition)" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    // Seed /orgs/acme/posts/p1
    (try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "init-p1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 1 },
    }, null)).deinit(testing.allocator);

    // Cross-partition tx rejected with CROSS_PARTITION_TX_NOT_SUPPORTED
    const cross = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-cross",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/beta/posts/p1/likes"), .payload = .{ .int64 = 2 } },
            },
        },
    }, null);
    defer cross.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cross_partition_tx_not_supported, cross.err);

    // Phantom range read conflict: snapshot_rev = 0, range = ["/orgs/acme/posts/", "/orgs/acme/posts/z"]
    const phantom = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-phantom",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 0,
                .start_key = "/orgs/acme/posts/",
                .end_key = "/orgs/acme/posts/z",
                .snapshot_revision = 0,
            }},
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2/likes"), .payload = .{ .int64 = 5 } },
            },
        },
    }, null);
    defer phantom.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.tx_conflict, phantom.err);

    // Valid OCC tx with current read_set and current snapshot_rev = 1 succeeds
    const valid_tx = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-valid",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .read_set = &.{.{
                .path = try Path.parse("/orgs/acme/posts/p1"),
                .expected_revision = 1,
                .expected_generation = 1,
            }},
            .range_reads = &.{.{
                .index_id = 0,
                .start_key = "/orgs/acme/posts/",
                .end_key = "/orgs/acme/posts/z",
                .snapshot_revision = 1,
            }},
            .ops = &.{
                .{ .op = .increment, .path = try Path.parse("/orgs/acme/posts/p1/likes"), .payload = .{ .int64 = 5 } },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2/likes"), .payload = .{ .int64 = 10 } },
            },
        },
    }, null);
    defer valid_tx.deinit(testing.allocator);
    try testing.expect(valid_tx == .ok);

    const p1_likes = try engine.get(try Path.parse("/orgs/acme/posts/p1/likes"), null);
    defer p1_likes.deinit(testing.allocator);
    try testing.expectEqual(Value{ .int64 = 6 }, p1_likes);
}

test "Conformance 6: RLS before LIMIT and DST 1,024-seed suite" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    try engine.addRlsPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .require_auth = true,
        .require_org_match = true,
        .owner_field = "owner",
    });

    const docs = [_]struct { path: []const u8, owner: []const u8, score: i64 }{
        .{ .path = "/orgs/acme/posts/p1", .owner = "bob", .score = 100 },
        .{ .path = "/orgs/acme/posts/p2", .owner = "alice", .score = 50 },
        .{ .path = "/orgs/acme/posts/p3", .owner = "alice", .score = 25 },
    };
    for (docs, 0..) |d, i| {
        const obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = d.owner } },
            .{ .key = "score", .value = .{ .int64 = d.score } },
        });
        defer obj.deinit(testing.allocator);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        (try engine.mutate(.{
            .client_id = "admin",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(d.path),
            .payload = obj,
        }, .{ .authenticated = true, .subject = "admin", .is_admin = true })).deinit(testing.allocator);
    }

    // Query top 1 as alice: p1 (score 100, owner bob) must be filtered BEFORE LIMIT 1 -> returns p2!
    const alice_res = try engine.queryCollection(
        try Path.parse("/orgs/acme/posts"),
        &.{},
        &.{.{ .field = "score", .direction = .desc }},
        1,
        .{ .authenticated = true, .subject = "alice", .org_id = "acme" },
    );
    defer {
        for (alice_res) |r| r.deinit(testing.allocator);
        testing.allocator.free(alice_res);
    }
    try testing.expectEqual(@as(usize, 1), alice_res.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", alice_res[0].path.bytes);

    // Run 1,024-seed DST suite
    try dst.runSuite(testing.allocator, 1024);
}
