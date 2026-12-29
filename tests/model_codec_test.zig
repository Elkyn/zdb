const std = @import("std");
const math = std.math;
const testing = std.testing;
const core = @import("core");
const zdb_core = core;

const model = core.model;
const codec = core.codec;
const io = core.io;
const io_mod = io;
const sim = core.sim;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationReceipt = model.MutationReceipt;
const ChangeEvent = model.ChangeEvent;
const RecordEnvelope = model.RecordEnvelope;
const SortDirection = model.SortDirection;

const storage_codec = codec.storage_codec;
const wire_codec = codec.wire_codec;
const wire = codec.wire_codec;
const ffi_codec = codec.ffi_codec;

const ReferenceEngine = sim.ReferenceEngine;
const QueryFilter = wire_codec.QueryFilter;
const QueryOrderBy = wire_codec.QueryOrderBy;

fn randomValue(allocator: std.mem.Allocator, rng: *io.Rng, depth: usize) !Value {
    const max_kind: u32 = if (depth >= 2) 7 else 9;
    const kind = rng.uintLessThan(u32, max_kind);
    return switch (kind) {
        0 => .null,
        1 => .{ .boolean = rng.nextBool() },
        2 => blk: {
            const special = rng.uintLessThan(u32, 12);
            const i: i64 = switch (special) {
                0 => math.minInt(i64),
                1 => math.minInt(i64) + 1,
                2 => math.maxInt(i64),
                3 => math.maxInt(i64) - 1,
                4 => 0,
                5 => -1,
                6 => 1,
                7 => (1 << 53) - 1,
                8 => (1 << 53),
                9 => (1 << 53) + 1,
                10 => -((1 << 53) + 1),
                else => @bitCast(rng.nextU64()),
            };
            break :blk .{ .int64 = i };
        },
        3 => blk: {
            const special = rng.uintLessThan(u32, 18);
            const f: f64 = switch (special) {
                0 => -0.0,
                1 => 0.0,
                2 => -math.inf(f64),
                3 => math.inf(f64),
                4 => math.nan(f64),
                5 => -math.nan(f64),
                6 => @bitCast(@as(u64, 0x7ff0_0000_0000_0001)),
                7 => @bitCast(@as(u64, 0xfff0_0000_0000_0001)),
                8 => math.floatMin(f64),
                9 => -math.floatMin(f64),
                10 => math.floatTrueMin(f64),
                11 => -math.floatTrueMin(f64),
                12 => 9007199254740992.0,
                13 => 9007199254740994.0,
                14 => -9223372036854775808.0,
                15 => 9223372036854775808.0,
                16 => 9223372036854774784.0,
                else => @bitCast(rng.nextU64()),
            };
            break :blk .{ .float64 = f };
        },
        4 => .{ .timestamp = @bitCast(rng.nextU64()) },
        5 => blk: {
            const len = rng.intRange(usize, 0, 12);
            const buf = try allocator.alloc(u8, len);
            for (buf) |*b| {
                const choice = rng.uintLessThan(u32, 6);
                b.* = switch (choice) {
                    0 => 0x00,
                    1 => 0x01,
                    2 => 'a',
                    3 => 'b',
                    4 => 'z',
                    else => 0x7f,
                };
            }
            break :blk .{ .string = buf };
        },
        6 => blk: {
            const len = rng.intRange(usize, 0, 10);
            const buf = try allocator.alloc(u8, len);
            for (buf) |*b| {
                b.* = if (rng.uintLessThan(u32, 4) == 0) 0x00 else @intCast(rng.uintLessThan(u32, 256));
            }
            break :blk .{ .bytes = buf };
        },
        7 => blk: {
            const choices = [_][]const u8{ "/", "/a", "/a/b", "/a/b0", "/z" };
            const p = try allocator.dupe(u8, choices[rng.uintLessThan(usize, choices.len)]);
            break :blk .{ .reference = .{ .bytes = p } };
        },
        8 => blk: {
            const n = rng.intRange(usize, 0, 4);
            const arr = try allocator.alloc(Value, n);
            var init_n: usize = 0;
            errdefer {
                for (arr[0..init_n]) |it| it.deinit(allocator);
                allocator.free(arr);
            }
            for (0..n) |i| {
                arr[i] = try randomValue(allocator, rng, depth + 1);
                init_n += 1;
            }
            break :blk .{ .array = arr };
        },
        else => blk: {
            const n = rng.intRange(usize, 0, 4);
            var fields = try allocator.alloc(Field, n);
            var init_n: usize = 0;
            defer {
                for (fields[0..init_n]) |f| {
                    allocator.free(f.key);
                    f.value.deinit(allocator);
                }
                allocator.free(fields);
            }
            const key_pool = [_][]const u8{ "", "\x00", "\x00\x00", "a", "a\x00", "a\x00b", "a\x01", "b", "z" };
            for (0..n) |i| {
                fields[i] = .{
                    .key = try allocator.dupe(u8, key_pool[rng.uintLessThan(usize, key_pool.len)]),
                    .value = try randomValue(allocator, rng, depth + 1),
                };
                init_n += 1;
            }
            break :blk try model.buildCanonicalObject(allocator, fields);
        },
    };
}

fn invertOrder(ord: math.Order) math.Order {
    return switch (ord) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}

test "model: total type ordering and exact int64/float64 comparison" {
    const nan_pos = math.nan(f64);
    const nan_neg = -math.nan(f64);
    const nan_payload: f64 = @bitCast(@as(u64, 0x7ff8_0000_0000_1234));

    // Strictly ascending representatives across every ZDB Value type and numeric boundary
    const ordered = [_]Value{
        .absent,
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .float64 = -math.inf(f64) },
        .{ .float64 = -1e308 },
        .{ .float64 = -9223372036854777856.0 }, // < -2^63
        .{ .int64 = math.minInt(i64) }, // == -9223372036854775808.0
        .{ .int64 = math.minInt(i64) + 1 },
        .{ .int64 = -9007199254740993 }, // -(2^53 + 1)
        .{ .int64 = -9007199254740992 }, // -2^53
        .{ .float64 = -1.5 },
        .{ .int64 = -1 },
        .{ .float64 = -5e-324 }, // negative subnormal
        .{ .int64 = 0 },
        .{ .float64 = 5e-324 }, // positive subnormal
        .{ .float64 = 0.5 },
        .{ .int64 = 1 },
        .{ .int64 = 9007199254740992 }, // 2^53
        .{ .int64 = 9007199254740993 }, // 2^53 + 1
        .{ .float64 = 9007199254740994.0 }, // 2^53 + 2
        .{ .int64 = math.maxInt(i64) }, // 2^63 - 1
        .{ .float64 = 9223372036854775808.0 }, // 2^63
        .{ .float64 = 1e308 },
        .{ .float64 = math.inf(f64) },
        .{ .float64 = nan_pos },
        .{ .timestamp = math.minInt(i64) },
        .{ .timestamp = 0 },
        .{ .timestamp = 1_700_000_000_000_000 },
        .{ .timestamp = math.maxInt(i64) },
        .{ .string = "" },
        .{ .string = "a" },
        .{ .string = "a\x00" },
        .{ .string = "a\x00b" },
        .{ .string = "b" },
        .{ .bytes = "" },
        .{ .bytes = &.{0x00} },
        .{ .bytes = &.{ 0x00, 0x00 } },
        .{ .bytes = &.{ 0x00, 0xff } },
        .{ .bytes = &.{0xff} },
        .{ .reference = Path.root },
        .{ .reference = try Path.parse("/orgs/acme") },
        .{ .reference = try Path.parse("/orgs/acme/posts/p1") },
        .{ .array = &.{} },
        .{ .array = &.{.null} },
        .{ .array = &.{ .{ .int64 = 1 }, .{ .string = "a" } } },
        .{ .array = &.{ .{ .int64 = 1 }, .{ .string = "a" }, .{ .boolean = false } } },
        .{ .object = &.{} },
        .{ .object = &.{.{ .key = "a", .value = .null }} },
        .{ .object = &.{.{ .key = "a", .value = .{ .int64 = 1 } }} },
        .{ .object = &.{ .{ .key = "a", .value = .{ .int64 = 1 } }, .{ .key = "b", .value = .null } } },
    };

    for (0..ordered.len) |i| {
        for (0..ordered.len) |j| {
            try testing.expectEqual(math.order(i, j), Value.compare(ordered[i], ordered[j]));
        }
    }

    // Cross-type numeric exact equivalences
    const two53: i64 = 9007199254740992;
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .int64 = two53 }, .{ .float64 = 9007199254740992.0 }));
    try testing.expectEqual(math.Order.gt, Value.compare(.{ .int64 = two53 + 1 }, .{ .float64 = 9007199254740992.0 }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .float64 = 9007199254740992.0 }, .{ .int64 = two53 + 1 }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .int64 = math.minInt(i64) }, .{ .float64 = -9223372036854775808.0 }));
    try testing.expectEqual(math.Order.gt, Value.compare(.{ .int64 = math.maxInt(i64) }, .{ .float64 = 9223372036854774784.0 }));
    try testing.expectEqual(math.Order.lt, Value.compare(.{ .int64 = math.maxInt(i64) }, .{ .float64 = 9223372036854775808.0 }));

    // Zero & NaN equivalence classes
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .float64 = -0.0 }, .{ .float64 = 0.0 }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .float64 = -0.0 }, .{ .int64 = 0 }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .int64 = 0 }, .{ .float64 = 0.0 }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .float64 = nan_pos }, .{ .float64 = nan_neg }));
    try testing.expectEqual(math.Order.eq, Value.compare(.{ .float64 = nan_pos }, .{ .float64 = nan_payload }));

    // buildCanonicalObject strips absent, sorts keys ascending, deduplicates
    const built = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "z", .value = .{ .boolean = true } },
        .{ .key = "dropped", .value = .absent },
        .{ .key = "a", .value = .null },
        .{ .key = "m", .value = .{ .int64 = 7 } },
    });
    defer built.deinit(testing.allocator);
    try built.validate();
    try testing.expectEqual(@as(usize, 3), built.object.len);
    try testing.expectEqualStrings("a", built.object[0].key);
    try testing.expectEqualStrings("m", built.object[1].key);
    try testing.expectEqualStrings("z", built.object[2].key);
    try testing.expectEqual(Value.absent, built.getField("dropped"));
}

test "model: absent vs null semantics in filters and patch" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    const docs = [_]struct { path: []const u8, fields: []const Field }{
        .{ .path = "/orgs/acme/posts/p_low", .fields = &.{.{ .key = "score", .value = .{ .int64 = 10 } }} },
        .{ .path = "/orgs/acme/posts/p_high", .fields = &.{.{ .key = "score", .value = .{ .int64 = 30 } }} },
        .{ .path = "/orgs/acme/posts/p_float", .fields = &.{.{ .key = "score", .value = .{ .float64 = 20.0 } }} },
        .{ .path = "/orgs/acme/posts/p_null", .fields = &.{.{ .key = "score", .value = .null }} },
        .{ .path = "/orgs/acme/posts/p_absent", .fields = &.{.{ .key = "title", .value = .{ .string = "no score" } }} },
    };

    for (docs, 0..) |d, i| {
        const obj = try model.buildCanonicalObject(testing.allocator, d.fields);
        defer obj.deinit(testing.allocator);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        const res = try engine.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(d.path),
            .payload = obj,
        }, null);
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
    }

    const posts_prefix = try Path.parse("/orgs/acme/posts");

    // 1. where("score", "!=", 20): matches p_low(10), p_high(30), p_null(null); excludes p_float(20.0 == 20) and p_absent!
    const ne_res = try engine.queryCollection(
        posts_prefix,
        &.{.{ .field = "score", .op = .ne, .value = .{ .int64 = 20 } }},
        &.{.{ .field = "score", .direction = .asc }},
        10,
        null,
    );
    defer {
        for (ne_res) |r| r.deinit(testing.allocator);
        testing.allocator.free(ne_res);
    }
    try testing.expectEqual(@as(usize, 3), ne_res.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p_null", ne_res[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p_low", ne_res[1].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p_high", ne_res[2].path.bytes);

    // 2. where("score", "==", null): matches p_null only, NOT p_absent
    const eq_null = try engine.queryCollection(
        posts_prefix,
        &.{.{ .field = "score", .op = .eq, .value = .null }},
        &.{},
        10,
        null,
    );
    defer {
        for (eq_null) |r| r.deinit(testing.allocator);
        testing.allocator.free(eq_null);
    }
    try testing.expectEqual(@as(usize, 1), eq_null.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p_null", eq_null[0].path.bytes);

    // 3. where("score", ">", null): matches p_low, p_float, p_high (numbers > null in total order), NOT p_absent
    const gt_null = try engine.queryCollection(
        posts_prefix,
        &.{.{ .field = "score", .op = .gt, .value = .null }},
        &.{.{ .field = "score", .direction = .asc }},
        10,
        null,
    );
    defer {
        for (gt_null) |r| r.deinit(testing.allocator);
        testing.allocator.free(gt_null);
    }
    try testing.expectEqual(@as(usize, 3), gt_null.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p_low", gt_null[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p_float", gt_null[1].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p_high", gt_null[2].path.bytes);

    // 4. where("score", "==", 20): cross-type matches float64(20.0)
    const eq_20 = try engine.queryCollection(
        posts_prefix,
        &.{.{ .field = "score", .op = .eq, .value = .{ .int64 = 20 } }},
        &.{},
        10,
        null,
    );
    defer {
        for (eq_20) |r| r.deinit(testing.allocator);
        testing.allocator.free(eq_20);
    }
    try testing.expectEqual(@as(usize, 1), eq_20.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p_float", eq_20[0].path.bytes);

    // 5. patch: absent deletes field, null sets explicit Value.null
    const patch_fields = [_]Field{
        .{ .key = "score", .value = .absent },
        .{ .key = "note", .value = .null },
    };
    const p_res = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "patch-1",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p_low"),
        .payload = .{ .object = &patch_fields },
    }, null);
    defer p_res.deinit(testing.allocator);
    try testing.expect(p_res == .ok);

    const score_after = try engine.get(try Path.parse("/orgs/acme/posts/p_low/score"), null);
    defer score_after.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, score_after);

    const note_after = try engine.get(try Path.parse("/orgs/acme/posts/p_low/note"), null);
    defer note_after.deinit(testing.allocator);
    try testing.expectEqual(Value.null, note_after);

    // Now p_low must NOT match where("score", "==", null) or where("score", "!=", 10)
    const eq_null_after = try engine.queryCollection(
        posts_prefix,
        &.{.{ .field = "score", .op = .eq, .value = .null }},
        &.{},
        10,
        null,
    );
    defer {
        for (eq_null_after) |r| r.deinit(testing.allocator);
        testing.allocator.free(eq_null_after);
    }
    try testing.expectEqual(@as(usize, 1), eq_null_after.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p_null", eq_null_after[0].path.bytes);
}

test "codec: StorageCodec byte-order strict equivalence, DESC, and prefix-scan bounds" {
    // .absent is not encodable as a key value
    var tmp_buf: std.ArrayList(u8) = .empty;
    defer tmp_buf.deinit(testing.allocator);
    try testing.expectError(error.AbsentNotEncodable, storage_codec.encodeKeyValue(&tmp_buf, testing.allocator, .absent));

    const smallest_subnormal: f64 = 5e-324;
    const largest_subnormal: f64 = @bitCast(@as(u64, 0x000f_ffff_ffff_ffff));
    const smallest_normal: f64 = @bitCast(@as(u64, 0x0010_0000_0000_0000));

    const samples = [_]Value{
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .float64 = -math.inf(f64) },
        .{ .float64 = -1e308 },
        .{ .int64 = math.minInt(i64) },
        .{ .float64 = -9223372036854775808.0 },
        .{ .int64 = -9007199254740993 },
        .{ .int64 = -9007199254740992 },
        .{ .float64 = -9007199254740992.0 },
        .{ .float64 = -1.5 },
        .{ .int64 = -1 },
        .{ .float64 = -smallest_normal },
        .{ .float64 = -largest_subnormal },
        .{ .float64 = -smallest_subnormal },
        .{ .float64 = -0.0 },
        .{ .int64 = 0 },
        .{ .float64 = 0.0 },
        .{ .float64 = smallest_subnormal },
        .{ .float64 = largest_subnormal },
        .{ .float64 = smallest_normal },
        .{ .float64 = 0.5 },
        .{ .int64 = 5 },
        .{ .float64 = 5.0 },
        .{ .int64 = 9007199254740992 },
        .{ .float64 = 9007199254740992.0 },
        .{ .int64 = 9007199254740993 },
        .{ .int64 = math.maxInt(i64) },
        .{ .float64 = 9223372036854775808.0 },
        .{ .float64 = 1e308 },
        .{ .float64 = math.inf(f64) },
        .{ .float64 = math.nan(f64) },
        .{ .float64 = -math.nan(f64) },
        .{ .timestamp = math.minInt(i64) },
        .{ .timestamp = -1 },
        .{ .timestamp = 0 },
        .{ .timestamp = math.maxInt(i64) },
        .{ .string = "" },
        .{ .string = "a" },
        .{ .string = "a\x00" },
        .{ .string = "a\x00\x00" },
        .{ .string = "a\x00b" },
        .{ .string = "a\x01" },
        .{ .string = "b" },
        .{ .bytes = "" },
        .{ .bytes = &.{0x00} },
        .{ .bytes = &.{ 0x00, 0x00 } },
        .{ .bytes = &.{ 0x00, 0xff } },
        .{ .bytes = &.{0xff} },
        .{ .reference = Path.root },
        .{ .reference = try Path.parse("/a") },
        .{ .reference = try Path.parse("/a/b") },
        .{ .array = &.{} },
        .{ .array = &.{.{ .int64 = 1 }} },
        .{ .array = &.{ .{ .int64 = 1 }, .{ .string = "a\x00b" } } },
        .{ .array = &.{ .{ .int64 = 1 }, .{ .string = "b" } } },
        .{ .object = &.{} },
        .{ .object = &.{.{ .key = "a", .value = .{ .int64 = 1 } }} },
        .{ .object = &.{ .{ .key = "a", .value = .{ .int64 = 1 } }, .{ .key = "b", .value = .null } } },
        .{ .object = &.{ .{ .key = "a", .value = .{ .int64 = 1 } }, .{ .key = "b", .value = .{ .boolean = true } } } },
    };

    // Identical encoding for cross-type equal numbers
    const enc_i5 = try storage_codec.encodeKeyValueAlloc(testing.allocator, .{ .int64 = 5 }, .asc);
    defer testing.allocator.free(enc_i5);
    const enc_f5 = try storage_codec.encodeKeyValueAlloc(testing.allocator, .{ .float64 = 5.0 }, .asc);
    defer testing.allocator.free(enc_f5);
    try testing.expectEqualSlices(u8, enc_i5, enc_f5);

    const enc_i0 = try storage_codec.encodeKeyValueAlloc(testing.allocator, .{ .int64 = 0 }, .asc);
    defer testing.allocator.free(enc_i0);
    const enc_neg0 = try storage_codec.encodeKeyValueAlloc(testing.allocator, .{ .float64 = -0.0 }, .asc);
    defer testing.allocator.free(enc_neg0);
    try testing.expectEqualSlices(u8, enc_i0, enc_neg0);

    for (samples) |a| {
        const asc_a = try storage_codec.encodeKeyValueAlloc(testing.allocator, a, .asc);
        defer testing.allocator.free(asc_a);
        const desc_a = try storage_codec.encodeKeyValueAlloc(testing.allocator, a, .desc);
        defer testing.allocator.free(desc_a);

        // DESC must be exact bitwise complement of ASC
        try testing.expectEqual(asc_a.len, desc_a.len);
        for (asc_a, desc_a) |ba, bd| {
            try testing.expectEqual(ba ^ 0xFF, bd);
        }

        // Round-trip decode preserves Value.compare == .eq
        var pos: usize = 0;
        const dec_a = try storage_codec.decodeKeyValue(asc_a, &pos, testing.allocator);
        defer dec_a.deinit(testing.allocator);
        try testing.expectEqual(asc_a.len, pos);
        try testing.expectEqual(math.Order.eq, Value.compare(a, dec_a));

        for (samples) |b| {
            const asc_b = try storage_codec.encodeKeyValueAlloc(testing.allocator, b, .asc);
            defer testing.allocator.free(asc_b);
            const desc_b = try storage_codec.encodeKeyValueAlloc(testing.allocator, b, .desc);
            defer testing.allocator.free(desc_b);

            const expected = Value.compare(a, b);
            try testing.expectEqual(expected, std.mem.order(u8, asc_a, asc_b));
            const expected_desc: math.Order = switch (expected) {
                .lt => .gt,
                .gt => .lt,
                .eq => .eq,
            };
            try testing.expectEqual(expected_desc, std.mem.order(u8, desc_a, desc_b));
        }
    }

    // 0x01 prefix-scan bounds: strict segment-boundary child range isolation
    const range = try storage_codec.encodeRecordPrefixRange(testing.allocator, "acme", try Path.parse("/orgs/acme/posts"));
    defer range.deinit(testing.allocator);

    const in_child = try storage_codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p1"));
    defer testing.allocator.free(in_child);
    const in_nested = try storage_codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p1/comments/c1"));
    defer testing.allocator.free(in_nested);
    const out_self = try storage_codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts"));
    defer testing.allocator.free(out_self);
    const out_sibling = try storage_codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts2/p1"));
    defer testing.allocator.free(out_sibling);
    const out_other_part = try storage_codec.encodeRecordKey(testing.allocator, "acme2", try Path.parse("/orgs/acme/posts/p1"));
    defer testing.allocator.free(out_other_part);

    try testing.expect(std.mem.order(u8, in_child, range.start) != .lt and std.mem.order(u8, in_child, range.end) == .lt);
    try testing.expect(std.mem.order(u8, in_nested, range.start) != .lt and std.mem.order(u8, in_nested, range.end) == .lt);
    try testing.expect(std.mem.order(u8, out_self, range.start) == .lt);
    try testing.expect(std.mem.order(u8, out_sibling, range.end) != .lt);
    try testing.expect(std.mem.order(u8, out_other_part, range.start) == .lt or std.mem.order(u8, out_other_part, range.end) != .lt);

    // RecordEnvelope, MutationReceipt, ChangeEvent storage value round-trips
    const payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "msg", .value = .{ .string = "hello\x00world" } },
        .{ .key = "ref", .value = .{ .reference = try Path.parse("/orgs/acme/users/u1") } },
    });
    defer payload.deinit(testing.allocator);

    const rec = RecordEnvelope{
        .partition_id = "acme",
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .revision = 42,
        .generation = 3,
        .deleted = false,
        .payload = payload,
    };
    const rec_bytes = try storage_codec.encodeRecordValue(testing.allocator, rec);
    defer testing.allocator.free(rec_bytes);
    const rec_dec = try storage_codec.decodeRecordValue(testing.allocator, "acme", rec.path, rec_bytes);
    defer rec_dec.deinit(testing.allocator);
    try testing.expectEqual(rec.revision, rec_dec.revision);
    try testing.expectEqual(rec.generation, rec_dec.generation);
    try testing.expectEqual(rec.deleted, rec_dec.deleted);
    try testing.expectEqual(math.Order.eq, Value.compare(rec.payload, rec_dec.payload));

    const receipt = MutationReceipt{
        .revision = 42,
        .generation = 3,
        .status = .ok,
        .result = .{ .int64 = 99 },
    };
    const rc_bytes = try storage_codec.encodeReceiptValue(testing.allocator, receipt);
    defer testing.allocator.free(rc_bytes);
    const rc_dec = try storage_codec.decodeReceiptValue(testing.allocator, rc_bytes);
    defer rc_dec.deinit(testing.allocator);
    try testing.expectEqual(receipt.revision, rc_dec.revision);
    try testing.expectEqual(receipt.generation, rc_dec.generation);
    try testing.expectEqual(receipt.status, rc_dec.status);
    try testing.expectEqual(math.Order.eq, Value.compare(receipt.result, rc_dec.result));

    const ev = ChangeEvent{
        .partition_id = "acme",
        .revision = 42,
        .ordinal = 1,
        .tx_id = 7,
        .mutation_id = "mut-42",
        .record_path = rec.path,
        .op = .update,
        .changed_fields = &.{ "msg", "ref" },
        .before_indexed_fields = .absent,
        .after_or_delta = payload,
    };
    const ev_bytes = try storage_codec.encodeChangeEventValue(testing.allocator, ev);
    defer testing.allocator.free(ev_bytes);
    const ev_dec = try storage_codec.decodeChangeEventValue(testing.allocator, "acme", 42, 1, ev_bytes);
    defer ev_dec.deinit(testing.allocator);
    try testing.expectEqual(ev.tx_id, ev_dec.tx_id);
    try testing.expectEqualStrings(ev.mutation_id, ev_dec.mutation_id);
    try testing.expectEqualStrings(ev.record_path.bytes, ev_dec.record_path.bytes);
    try testing.expectEqual(ev.op, ev_dec.op);
    try testing.expectEqual(@as(usize, 2), ev_dec.changed_fields.len);
    try testing.expectEqual(math.Order.eq, Value.compare(ev.after_or_delta, ev_dec.after_or_delta));
}

test "codec: WireCodec round-trips and FNV-1a-64 bucket determinism" {
    // 1. FrameHeader & encodeFrame round-trip + error validation
    const payload_data = "binary-payload-123";
    const frame = try wire_codec.encodeFrame(testing.allocator, .subscribe_delta, 0x0007, 0x12345678, payload_data);
    defer testing.allocator.free(frame);

    try testing.expectEqual(wire_codec.header_size + payload_data.len, frame.len);
    const hdr = try wire_codec.FrameHeader.decode(frame);
    try testing.expectEqual(wire_codec.magic_bytes, hdr.magic);
    try testing.expectEqual(wire_codec.protocol_version, hdr.version);
    try testing.expectEqual(wire_codec.MsgType.subscribe_delta, hdr.msg_type);
    try testing.expectEqual(@as(u16, 0x0007), hdr.flags);
    try testing.expectEqual(@as(u32, 0x12345678), hdr.request_id);
    try testing.expectEqual(@as(u32, payload_data.len), hdr.payload_len);
    try testing.expectEqualStrings(payload_data, frame[wire_codec.header_size..]);

    var bad_magic = frame[0..wire_codec.header_size].*;
    bad_magic[0] = 0x00;
    try testing.expectError(error.InvalidMagic, wire_codec.FrameHeader.decode(&bad_magic));

    var bad_ver = frame[0..wire_codec.header_size].*;
    bad_ver[2] = 99;
    try testing.expectError(error.UnsupportedVersion, wire_codec.FrameHeader.decode(&bad_ver));

    var bad_type = frame[0..wire_codec.header_size].*;
    bad_type[3] = 200;
    try testing.expectError(error.UnknownMessageType, wire_codec.FrameHeader.decode(&bad_type));

    // 2. Cursor round-trip
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);

    const cursor = wire_codec.Cursor{
        .database_epoch = 12,
        .partition_id = "acme#b3",
        .revision = 987654321,
        .query_hash = 0xcafebabe_deadbeef,
        .security_version = 42,
        .partition_cursors = &.{
            .{ .partition_id = "acme#b0", .revision = 100 },
            .{ .partition_id = "acme#b3", .revision = 987654321 },
        },
    };
    try wire_codec.encodeCursor(&buf, testing.allocator, cursor);
    var pos: usize = 0;
    const cursor_dec = try wire_codec.decodeCursor(buf.items, &pos, testing.allocator);
    defer cursor_dec.deinit(testing.allocator);
    try testing.expectEqual(buf.items.len, pos);
    try testing.expectEqual(cursor.database_epoch, cursor_dec.database_epoch);
    try testing.expectEqualStrings(cursor.partition_id, cursor_dec.partition_id);
    try testing.expectEqual(cursor.revision, cursor_dec.revision);
    try testing.expectEqual(cursor.query_hash, cursor_dec.query_hash);
    try testing.expectEqual(cursor.security_version, cursor_dec.security_version);
    try testing.expectEqual(@as(usize, 2), cursor_dec.partition_cursors.len);
    try testing.expectEqualStrings("acme#b0", cursor_dec.partition_cursors[0].partition_id);
    try testing.expectEqual(@as(u64, 100), cursor_dec.partition_cursors[0].revision);

    // 3. PageCursor round-trip
    buf.clearRetainingCapacity();
    const page_cur = wire_codec.PageCursor{
        .database_epoch = 12,
        .query_hash = 0x1122334455667788,
        .security_version = 5,
        .snapshot_revision = 444,
        .last_sort_tuple = &.{ .{ .int64 = -50 }, .{ .string = "tie" }, .null },
        .last_path = try Path.parse("/orgs/acme/posts/p444"),
    };
    try wire_codec.encodePageCursor(&buf, testing.allocator, page_cur);
    pos = 0;
    const pc_dec = try wire_codec.decodePageCursor(buf.items, &pos, testing.allocator);
    defer pc_dec.deinit(testing.allocator);
    try testing.expectEqual(buf.items.len, pos);
    try testing.expectEqual(page_cur.database_epoch, pc_dec.database_epoch);
    try testing.expectEqual(page_cur.query_hash, pc_dec.query_hash);
    try testing.expectEqual(page_cur.security_version, pc_dec.security_version);
    try testing.expectEqual(page_cur.snapshot_revision, pc_dec.snapshot_revision);
    try testing.expectEqual(@as(usize, 3), pc_dec.last_sort_tuple.len);
    try testing.expectEqual(math.Order.eq, Value.compare(page_cur.last_sort_tuple[0], pc_dec.last_sort_tuple[0]));
    try testing.expectEqual(math.Order.eq, Value.compare(page_cur.last_sort_tuple[1], pc_dec.last_sort_tuple[1]));
    try testing.expectEqual(Value.null, pc_dec.last_sort_tuple[2]);
    try testing.expectEqualStrings(page_cur.last_path.bytes, pc_dec.last_path.bytes);

    // 4. ErrorResp, MutationReceipt, and complex Value wire round-trips
    buf.clearRetainingCapacity();
    const err_resp = wire_codec.ErrorResp{
        .code = .index_required,
        .message = "Missing composite index",
        .detail = "posts(author ASC, likes DESC)",
    };
    try wire_codec.encodeErrorResp(&buf, testing.allocator, err_resp);
    pos = 0;
    const err_dec = try wire_codec.decodeErrorResp(buf.items, &pos, testing.allocator);
    defer err_dec.deinit(testing.allocator);
    try testing.expectEqual(buf.items.len, pos);
    try testing.expectEqual(ErrorCode.index_required, err_dec.code);
    try testing.expectEqualStrings(err_resp.message, err_dec.message);
    try testing.expectEqualStrings(err_resp.detail, err_dec.detail);

    buf.clearRetainingCapacity();
    const obj_res = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "bin", .value = .{ .bytes = &.{ 0x00, 0xfe, 0xff } } },
        .{ .key = "ts", .value = .{ .timestamp = -123456 } },
    });
    defer obj_res.deinit(testing.allocator);
    const receipt = MutationReceipt{
        .revision = 88,
        .generation = 2,
        .status = .ok,
        .result = obj_res,
    };
    try wire_codec.encodeMutationReceipt(&buf, testing.allocator, receipt);
    pos = 0;
    const rc_dec = try wire_codec.decodeMutationReceipt(buf.items, &pos, testing.allocator);
    defer rc_dec.deinit(testing.allocator);
    try testing.expectEqual(buf.items.len, pos);
    try testing.expectEqual(receipt.revision, rc_dec.revision);
    try testing.expectEqual(receipt.generation, rc_dec.generation);
    try testing.expectEqual(receipt.status, rc_dec.status);
    try testing.expectEqual(math.Order.eq, Value.compare(receipt.result, rc_dec.result));

    // 5. FNV-1a-64 and bucket(id, N) determinism (canonical spec vectors)
    try testing.expectEqual(@as(u64, 0xcbf29ce484222325), model.fnv1a64(""));
    try testing.expectEqual(@as(u64, 0xaf63dc4c8601ec8c), model.fnv1a64("a"));
    try testing.expectEqual(@as(u64, 0x85944171f73967e8), model.fnv1a64("foobar"));

    const expected_m42_b16: u32 = @intCast(model.fnv1a64("m42") % 16);
    try testing.expectEqual(expected_m42_b16, model.bucket("m42", 16));
    try testing.expectEqual(expected_m42_b16, model.bucket("m42", 16));
    try testing.expectEqual(@as(u32, 0), model.bucket("m42", 1));
    try testing.expectEqual(@as(u32, 0), model.bucket("m42", 0));

    var reg = try BoundaryRegistry.initDefault(testing.allocator, 16);
    defer reg.deinit();
    const res = try reg.resolve(testing.allocator, try Path.parse("/orgs/acme/messages/m42"));
    defer res.deinit(testing.allocator);
    const expected_pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{expected_m42_b16});
    defer testing.allocator.free(expected_pid);
    try testing.expectEqualStrings(expected_pid, res.partition_id);
}

test "model: ReferenceEngine subpath ops, increment, CAS, tombstone generation, idempotency, GC floor, and OCC tx" {
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    // Register secondary index id=1 on posts(likes ASC) for range-read phantom test
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    // 1. Subpath set creates parent RECORD & intermediate objects; scalar intermediate causes TYPE_MISMATCH
    const s1 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "sub-set-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/stats/likes"),
        .payload = .{ .int64 = 43 },
    }, null);
    defer s1.deinit(testing.allocator);
    try testing.expect(s1 == .ok);
    try testing.expectEqual(@as(u64, 1), s1.ok.generation);

    const bad_nested = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "sub-set-bad",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/stats/likes/extra"),
        .payload = .{ .int64 = 1 },
    }, null);
    defer bad_nested.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.type_mismatch, bad_nested.err);

    // 2. Subpath patch & subpath delete (preserves record & generation, bumps revision)
    const sub_patch = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "sub-patch-1",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1/stats"),
        .payload = .{ .object = &.{
            .{ .key = "views", .value = .{ .int64 = 100 } },
        } },
    }, null);
    defer sub_patch.deinit(testing.allocator);
    try testing.expect(sub_patch == .ok);
    try testing.expectEqual(@as(u64, 1), sub_patch.ok.generation);

    const sub_del = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "sub-del-1",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1/stats/views"),
    }, null);
    defer sub_del.deinit(testing.allocator);
    try testing.expect(sub_del == .ok);
    try testing.expectEqual(@as(u64, 1), sub_del.ok.generation);
    try testing.expect(sub_del.ok.revision > sub_patch.ok.revision);

    const views_after = try engine.get(try Path.parse("/orgs/acme/posts/p1/stats/views"), null);
    defer views_after.deinit(testing.allocator);
    try testing.expectEqual(Value.absent, views_after);

    // 3. Increment: absent -> 0+delta, int64->float64 promotion, int64 overflow -> NUMERIC_OVERFLOW
    const inc_absent = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "inc-absent",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/counter"),
        .payload = .{ .int64 = 5 },
    }, null);
    defer inc_absent.deinit(testing.allocator);
    try testing.expect(inc_absent == .ok);

    // Replay same mutation_id -> idempotent, does NOT double-increment!
    const inc_replay = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "inc-absent",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/counter"),
        .payload = .{ .int64 = 5 },
    }, null);
    defer inc_replay.deinit(testing.allocator);
    try testing.expect(inc_replay == .ok);
    try testing.expectEqual(inc_absent.ok.revision, inc_replay.ok.revision);

    // Promote int64(5) + float64(2.5) => float64(7.5)
    const inc_promote = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "inc-promote",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/counter"),
        .payload = .{ .float64 = 2.5 },
    }, null);
    defer inc_promote.deinit(testing.allocator);
    try testing.expect(inc_promote == .ok);

    const counter_val = try engine.get(try Path.parse("/orgs/acme/posts/p1/counter"), null);
    defer counter_val.deinit(testing.allocator);
    try testing.expectEqual(Value{ .float64 = 7.5 }, counter_val);

    // Overflow check
    const set_max = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "set-max",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/max_int"),
        .payload = .{ .int64 = math.maxInt(i64) },
    }, null);
    defer set_max.deinit(testing.allocator);
    const inc_ovf = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "inc-ovf",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/p1/max_int"),
        .payload = .{ .int64 = 1 },
    }, null);
    defer inc_ovf.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.numeric_overflow, inc_ovf.err);

    // 4. compareAndSet
    const env_p1 = (try engine.getEnvelope(try Path.parse("/orgs/acme/posts/p1"))).?;
    defer env_p1.deinit(testing.allocator);

    const cas_bad = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "cas-bad",
        .op = .compare_and_set,
        .path = try Path.parse("/orgs/acme/posts/p1/stats/likes"),
        .payload = .{ .int64 = 44 },
        .cas_expected_revision = env_p1.revision - 1,
        .cas_expected_generation = env_p1.generation,
    }, null);
    defer cas_bad.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.cas_conflict, cas_bad.err);

    const cas_good = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "cas-good",
        .op = .compare_and_set,
        .path = try Path.parse("/orgs/acme/posts/p1/stats/likes"),
        .payload = .{ .int64 = 44 },
        .cas_expected_revision = env_p1.revision,
        .cas_expected_generation = env_p1.generation,
    }, null);
    defer cas_good.deinit(testing.allocator);
    try testing.expect(cas_good == .ok);

    // 5. Tombstone generation prevents offline patch resurrection
    const del_p1 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "del-p1",
        .record_generation = 1,
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1"),
    }, null);
    defer del_p1.deinit(testing.allocator);
    try testing.expect(del_p1 == .ok);

    const offline_patch = try engine.mutate(.{
        .client_id = "offline-client",
        .mutation_id = "offline-patch-p1",
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &.{.{ .key = "title", .value = .{ .string = "Resurrected?" } }} },
    }, null);
    defer offline_patch.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.record_deleted, offline_patch.err);

    const blind_patch_tombstone = try engine.mutate(.{
        .client_id = "offline-client",
        .mutation_id = "blind-patch-p1",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &.{.{ .key = "title", .value = .{ .string = "Still Dead" } }} },
    }, null);
    defer blind_patch_tombstone.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.record_deleted, blind_patch_tombstone.err);

    // Recreate p1 -> generation bumps to 2
    const recreate_p1 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "recreate-p1",
        .record_generation = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &.{.{ .key = "likes", .value = .{ .int64 = 10 } }} },
    }, null);
    defer recreate_p1.deinit(testing.allocator);
    try testing.expect(recreate_p1 == .ok);
    try testing.expectEqual(@as(u64, 2), recreate_p1.ok.generation);

    // Stale offline write with gen=1 rejected
    const stale_gen1 = try engine.mutate(.{
        .client_id = "offline-client",
        .mutation_id = "stale-gen1",
        .record_generation = 1,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 999 },
    }, null);
    defer stale_gen1.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.generation_mismatch, stale_gen1.err);

    // 6. GC floor -> RECEIPT_EXPIRED for unseen mutations with base_revision < gc_floor_revision
    const cur_rev_before_gc = engine.getPartition("acme").?.currentRevision();
    try engine.advanceGcFloor("acme", cur_rev_before_gc);
    const expired = try engine.mutate(.{
        .client_id = "c-old",
        .mutation_id = "old-unseen",
        .base_revision = cur_rev_before_gc - 1,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1/likes"),
        .payload = .{ .int64 = 777 },
    }, null);
    defer expired.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.receipt_expired, expired.err);

    // 7. OCC transaction: secondary index phantom range-read conflict detection
    const snap_rev = engine.getPartition("acme").?.currentRevision();
    const insert_p2 = try engine.mutate(.{
        .client_id = "c2",
        .mutation_id = "insert-p2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = .{ .object = &.{.{ .key = "likes", .value = .{ .int64 = 50 } }} },
    }, null);
    defer insert_p2.deinit(testing.allocator);
    try testing.expect(insert_p2 == .ok);

    // Build secondary index range [likes >= 40, likes < 60) on index_id = 1
    const ikey_start = try storage_codec.encodeIndexKey(
        testing.allocator,
        "acme",
        1,
        &.{.{ .value = .{ .int64 = 40 }, .direction = .asc }},
        Path.root,
    );
    defer testing.allocator.free(ikey_start);
    const ikey_end = try storage_codec.encodeIndexKey(
        testing.allocator,
        "acme",
        1,
        &.{.{ .value = .{ .int64 = 60 }, .direction = .asc }},
        Path.root,
    );
    defer testing.allocator.free(ikey_end);

    const tx_phantom = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-sec-phantom",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 1,
                .start_key = ikey_start,
                .end_key = ikey_end,
                .snapshot_revision = snap_rev,
            }},
            .ops = &.{
                .{
                    .op = .set,
                    .path = try Path.parse("/orgs/acme/posts/p3"),
                    .payload = .{ .object = &.{.{ .key = "likes", .value = .{ .int64 = 55 } }} },
                },
            },
        },
    }, null);
    defer tx_phantom.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.tx_conflict, tx_phantom.err);

    // Same range read at latest revision succeeds atomically
    const latest_rev = engine.getPartition("acme").?.currentRevision();
    const tx_ok = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-sec-ok",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .range_reads = &.{.{
                .index_id = 1,
                .start_key = ikey_start,
                .end_key = ikey_end,
                .snapshot_revision = latest_rev,
            }},
            .ops = &.{
                .{
                    .op = .set,
                    .path = try Path.parse("/orgs/acme/posts/p3"),
                    .payload = .{ .object = &.{.{ .key = "likes", .value = .{ .int64 = 55 } }} },
                },
            },
        },
    }, null);
    defer tx_ok.deinit(testing.allocator);
    try testing.expect(tx_ok == .ok);

    const p3_likes = try engine.get(try Path.parse("/orgs/acme/posts/p3/likes"), null);
    defer p3_likes.deinit(testing.allocator);
    try testing.expectEqual(Value{ .int64 = 55 }, p3_likes);
}

test "io: deterministic clock, rng, SimStorageIO crash/ENOSPC, and SimNetworkIO partition" {
    var clk = io.SimClock.init(1_000_000);
    try testing.expectEqual(@as(i64, 1_000_000), clk.clock().nowNs());
    clk.advanceMs(25);
    try testing.expectEqual(@as(i64, 26_000_000), clk.clock().nowNs());

    var rng_a = io.Rng.init(0xdeadbeef);
    var rng_b = io.Rng.init(0xdeadbeef);
    for (0..32) |_| {
        try testing.expectEqual(rng_a.nextU64(), rng_b.nextU64());
    }

    var sim_disk = io.SimStorageIO.init(testing.allocator, &rng_a, .{ .enospc_after_bytes = 24 });
    defer sim_disk.deinit();
    const sio = sim_disk.storageIO();

    const h = try sio.open("data.wal", .{ .read = true, .write = true, .create = true });
    try sio.pwriteAll(h, "committed", 0);
    try sio.fsync(h);
    try sio.pwriteAll(h, "unflushed", 9);
    try testing.expectError(error.NoSpaceLeft, sio.pwriteAll(h, "exceeds-quota-24", 18));
    try sim_disk.crash();

    const h_after = try sio.open("data.wal", .{ .read = true });
    defer sio.close(h_after);
    try testing.expectEqual(@as(u64, 9), try sio.fileSize(h_after));
    var read_buf: [16]u8 = undefined;
    const n = try sio.pread(h_after, &read_buf, 0);
    try testing.expectEqualStrings("committed", read_buf[0..n]);

    var net = io.SimNetworkIO.init(testing.allocator, &clk, &rng_a, .{ .min_latency_ns = 1_000_000, .max_latency_ns = 1_000_000 });
    defer net.deinit();
    const nio = net.networkIO();
    try net.isolateNode(1, &.{ 1, 2, 3 }, true);
    try nio.send(1, 2, "blocked");
    clk.advanceMs(5);
    try testing.expect((try nio.pollRecv(2, testing.allocator)) == null);
    net.healAll();
    try nio.send(1, 2, "delivered");
    clk.advanceMs(5);
    const pkt = (try nio.pollRecv(2, testing.allocator)).?;
    defer pkt.deinit(testing.allocator);
    try testing.expectEqualStrings("delivered", pkt.payload);
}

test "codec: Value extreme numeric and NUL-key boundaries across 10,000 randomized pairs" {
    const alloc = testing.allocator;

    const two53: i64 = 1 << 53;
    const snan_pos: f64 = @bitCast(@as(u64, 0x7ff0_0000_0000_0001));
    const snan_neg: f64 = @bitCast(@as(u64, 0xfff0_0000_0000_0001));
    const qnan_pos: f64 = math.nan(f64);
    const qnan_neg: f64 = -math.nan(f64);
    const max_subnormal: f64 = @bitCast(@as(u64, 0x000f_ffff_ffff_ffff));
    const min_subnormal: f64 = math.floatTrueMin(f64);

    const boundaries = [_]Value{
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .float64 = -math.inf(f64) },
        .{ .float64 = -1e308 },
        .{ .float64 = -9223372036854777856.0 },
        .{ .int64 = math.minInt(i64) },
        .{ .float64 = -9223372036854775808.0 },
        .{ .int64 = math.minInt(i64) + 1 },
        .{ .int64 = -(two53 + 1) },
        .{ .int64 = -two53 },
        .{ .float64 = -9007199254740992.0 },
        .{ .int64 = -(two53 - 1) },
        .{ .float64 = -1.5 },
        .{ .int64 = -1 },
        .{ .float64 = -math.floatMin(f64) },
        .{ .float64 = -max_subnormal },
        .{ .float64 = -min_subnormal },
        .{ .float64 = -0.0 },
        .{ .int64 = 0 },
        .{ .float64 = 0.0 },
        .{ .float64 = min_subnormal },
        .{ .float64 = max_subnormal },
        .{ .float64 = math.floatMin(f64) },
        .{ .int64 = 1 },
        .{ .float64 = 1.5 },
        .{ .int64 = two53 - 1 },
        .{ .int64 = two53 },
        .{ .float64 = 9007199254740992.0 },
        .{ .int64 = two53 + 1 },
        .{ .float64 = 9007199254740994.0 },
        .{ .float64 = 9223372036854774784.0 },
        .{ .int64 = math.maxInt(i64) - 1 },
        .{ .int64 = math.maxInt(i64) },
        .{ .float64 = 9223372036854775808.0 },
        .{ .float64 = 1e308 },
        .{ .float64 = math.inf(f64) },
        .{ .float64 = qnan_pos },
        .{ .float64 = qnan_neg },
        .{ .float64 = snan_pos },
        .{ .float64 = snan_neg },
        .{ .timestamp = math.minInt(i64) },
        .{ .timestamp = 0 },
        .{ .timestamp = math.maxInt(i64) },
        .{ .string = "" },
        .{ .string = "\x00" },
        .{ .string = "\x00\x00" },
        .{ .string = "a" },
        .{ .string = "a\x00" },
        .{ .string = "a\x00\x00" },
        .{ .string = "a\x01" },
    };

    for (boundaries) |a| {
        const ea = try storage_codec.encodeKeyValueAlloc(alloc, a, .asc);
        defer alloc.free(ea);
        const da = try storage_codec.encodeKeyValueAlloc(alloc, a, .desc);
        defer alloc.free(da);

        var pos: usize = 0;
        const decoded = try storage_codec.decodeKeyValue(ea, &pos, alloc);
        defer decoded.deinit(alloc);
        try testing.expectEqual(ea.len, pos);
        try testing.expectEqual(math.Order.eq, Value.compare(a, decoded));

        for (boundaries) |b| {
            const eb = try storage_codec.encodeKeyValueAlloc(alloc, b, .asc);
            defer alloc.free(eb);
            const db = try storage_codec.encodeKeyValueAlloc(alloc, b, .desc);
            defer alloc.free(db);

            const v_ord = Value.compare(a, b);
            try testing.expectEqual(v_ord, std.mem.order(u8, ea, eb));
            try testing.expectEqual(invertOrder(v_ord), std.mem.order(u8, da, db));
        }
    }

    var rng = io.Rng.init(0x5A4442_0001);
    for (0..10_000) |_| {
        const a = try randomValue(alloc, &rng, 0);
        defer a.deinit(alloc);
        const b = try randomValue(alloc, &rng, 0);
        defer b.deinit(alloc);

        try a.validate();
        try b.validate();

        const ea = try storage_codec.encodeKeyValueAlloc(alloc, a, .asc);
        defer alloc.free(ea);
        const eb = try storage_codec.encodeKeyValueAlloc(alloc, b, .asc);
        defer alloc.free(eb);

        const v_ord = Value.compare(a, b);
        try testing.expectEqual(v_ord, std.mem.order(u8, ea, eb));

        const da = try storage_codec.encodeKeyValueAlloc(alloc, a, .desc);
        defer alloc.free(da);
        const db = try storage_codec.encodeKeyValueAlloc(alloc, b, .desc);
        defer alloc.free(db);
        try testing.expectEqual(invertOrder(v_ord), std.mem.order(u8, da, db));
    }
}

test "codec: wire_codec.decodeValue and Value.validate bound recursion depth" {
    // Craft a 100-level nested array (5 bytes per level + null leaf)
    const depth: usize = 100;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    for (0..depth) |_| {
        try buf.append(testing.allocator, @backingInt(model.ValueTag.array));
        try wire.writeU32Le(&buf, testing.allocator, 1);
    }
    try buf.append(testing.allocator, @backingInt(model.ValueTag.null));

    var pos: usize = 0;
    try testing.expectError(
        error.InvalidEncoding,
        wire.decodeValue(buf.items, &pos, testing.allocator),
    );

    // Depth 64 is still accepted cleanly
    buf.clearRetainingCapacity();
    for (0..60) |_| {
        try buf.append(testing.allocator, @backingInt(model.ValueTag.array));
        try wire.writeU32Le(&buf, testing.allocator, 1);
    }
    try buf.append(testing.allocator, @backingInt(model.ValueTag.int64));
    try wire.writeU64Le(&buf, testing.allocator, 7);

    pos = 0;
    const ok_val = try wire.decodeValue(buf.items, &pos, testing.allocator);
    defer ok_val.deinit(testing.allocator);
    try ok_val.validate();
}

test "codec: dense wire arrays hit DecodeBudget before large heap allocations" {
    // 100,000 1-byte null tags is only ~100 KiB on wire, but would expand to multi-MiB Value array.
    const count: u32 = 100_000;
    const raw = try testing.allocator.alloc(u8, 1 + 4 + count);
    defer testing.allocator.free(raw);
    raw[0] = @backingInt(model.ValueTag.array);
    std.mem.writeInt(u32, raw[1..5], count, .little);
    @memset(raw[5..], @backingInt(model.ValueTag.null));

    var pos: usize = 0;
    try testing.expectError(error.InvalidEncoding, wire.decodeValue(raw, &pos, testing.allocator));
}
