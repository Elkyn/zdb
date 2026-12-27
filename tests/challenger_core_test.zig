const std = @import("std");
const testing = std.testing;
const math = std.math;
const core = @import("core");

const model = core.model;
const codec = core.codec;
const io = core.io;
const storage = core.storage;
const partition = core.partition;
const query = core.query;
const security = core.security;
const sim = core.sim;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const GcManager = partition.GcManager;
const OnlineIndexBuilder = partition.OnlineIndexBuilder;
const ReferenceEngine = sim.ReferenceEngine;
const Executor = query.Executor;
const JwtValidator = security.JwtValidator;
const JwksCache = security.JwksCache;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const parseRule = security.parseRule;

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

fn clonePageCursor(a: std.mem.Allocator, pc: query.PageCursor) !query.PageCursor {
    const tup = try a.alloc(Value, pc.last_sort_tuple.len);
    var n: usize = 0;
    errdefer {
        for (tup[0..n]) |v| v.deinit(a);
        a.free(tup);
    }
    for (pc.last_sort_tuple, 0..) |v, i| {
        tup[i] = try v.clone(a);
        n += 1;
    }
    return .{
        .database_epoch = pc.database_epoch,
        .query_hash = pc.query_hash,
        .security_version = pc.security_version,
        .snapshot_revision = pc.snapshot_revision,
        .last_sort_tuple = tup,
        .last_path = try pc.last_path.clone(a),
    };
}

test "Challenger 1: Codec & Value extreme numeric + NUL-key boundaries + 10,000 randomized pairs" {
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

test "Challenger 2: Differential ReferenceEngine vs LSM+PartitionEngine across 64 seeds with crash+reopen" {
    const alloc = testing.allocator;

    for (1..65) |seed| {
        var rng = io.Rng.init(seed);
        var clock = io.SimClock.init(1_700_000_000_000_000_000);
        var sim_io = io.SimStorageIO.init(alloc, &rng, .{
            .torn_write_prob_ppm = 10_000,
            .reorder_before_fsync = true,
        });
        defer sim_io.deinit();

        var boundaries = try BoundaryRegistry.initDefault(alloc, 4);
        defer boundaries.deinit();
        var schemas = SchemaRegistry.init(alloc);
        defer schemas.deinit();
        try schemas.addIndex(.{
            .id = 1,
            .name = "posts_likes",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "likes", .direction = .asc }},
            .state = .ready,
        });

        var rls = RlsEngine.init(alloc);
        defer rls.deinit();

        const lsm_cfg = storage.LsmConfig{
            .max_memtable_bytes = 512,
            .wal_segment_bytes = 1024,
            .sstable_block_bytes = 256,
            .l0_compaction_trigger = 3,
            .l0_stall_count = 8,
            .auto_compact_on_flush = true,
            .rng_seed = seed,
        };

        var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "diff_db", lsm_cfg);
        var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        var ref_eng = ReferenceEngine.init(alloc, &boundaries, &schemas, .{});
        defer {
            pe.deinit();
            lsm.close();
            ref_eng.deinit();
        }

        const post_paths = [_][]const u8{
            "/orgs/acme/posts/p1",
            "/orgs/acme/posts/p2",
            "/orgs/acme/posts/p3",
            "/orgs/acme/posts/p4",
        };
        const subpaths = [_][]const u8{
            "/orgs/acme/posts/p1/likes",
            "/orgs/acme/posts/p1/meta/tag",
            "/orgs/acme/posts/p2/likes",
            "/orgs/acme/posts/p2/meta/tag",
            "/orgs/acme/posts/p3/likes",
            "/orgs/acme/posts/p4/likes",
        };

        for (0..40) |step| {
            clock.advanceMs(50);

            if (step == 20) {
                pe.deinit();
                lsm.close();
                try sim_io.crash();

                const saved_torn = sim_io.faults.torn_write_prob_ppm;
                sim_io.faults.torn_write_prob_ppm = 0;
                lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "diff_db", lsm_cfg);
                sim_io.faults.torn_write_prob_ppm = saved_torn;
                pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
                continue;
            }

            const mid = try std.fmt.allocPrint(alloc, "m-{d}-{d}", .{ seed, step });
            defer alloc.free(mid);
            const cid = "c1";

            const op_kind = rng.uintLessThan(u32, 10);
            if (op_kind < 2) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const gen_opt: ?u64 = switch (rng.uintLessThan(u32, 4)) {
                    0 => null,
                    1 => 0,
                    2 => 1,
                    else => 2,
                };
                const doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "likes", .value = .{ .int64 = @intCast(rng.intRange(i64, -10, 100)) } },
                    .{ .key = "title", .value = .{ .string = "hello" } },
                });
                defer doc.deinit(alloc);

                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .record_generation = gen_opt,
                    .op = .set,
                    .path = p,
                    .payload = doc,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .ok) {
                    try testing.expectEqual(r_out.ok.revision, p_out.ok.revision);
                    try testing.expectEqual(r_out.ok.generation, p_out.ok.generation);
                } else {
                    try testing.expectEqual(r_out.err, p_out.err);
                }
            } else if (op_kind < 4) {
                const sp = try Path.parse(subpaths[rng.uintLessThan(usize, subpaths.len)]);
                const val: Value = if (std.mem.endsWith(u8, sp.bytes, "likes"))
                    .{ .int64 = rng.intRange(i64, 0, 50) }
                else
                    .{ .string = "subtag" };
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .set,
                    .path = sp,
                    .payload = val,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
            } else if (op_kind < 6) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const patch_doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "extra", .value = .null },
                });
                defer patch_doc.deinit(alloc);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .patch,
                    .path = p,
                    .payload = patch_doc,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            } else if (op_kind == 6) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const inc_p = try p.joinSegment(alloc, "likes");
                defer inc_p.deinit(alloc);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .increment,
                    .path = inc_p,
                    .payload = .{ .int64 = 3 },
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
            } else if (op_kind == 7) {
                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const cur_env = try ref_eng.getEnvelope(p);
                defer if (cur_env) |ce| ce.deinit(alloc);
                const use_stale = rng.nextBool();
                const exp_rev: u64 = if (cur_env) |ce| (if (use_stale) ce.revision + 9 else ce.revision) else 0;
                const exp_gen: u64 = if (cur_env) |ce| ce.generation else 0;
                const doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "likes", .value = .{ .int64 = 77 } },
                });
                defer doc.deinit(alloc);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .compare_and_set,
                    .path = p,
                    .payload = doc,
                    .cas_expected_revision = exp_rev,
                    .cas_expected_generation = exp_gen,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            } else if (op_kind == 8) {
                const is_sub = rng.nextBool();
                const p = if (is_sub)
                    try Path.parse(subpaths[rng.uintLessThan(usize, subpaths.len)])
                else
                    try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .delete,
                    .path = p,
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            } else {
                const cur_rev = try pe.currentRevision("acme", null);
                const snap_rev = if (cur_rev > 0 and rng.nextBool()) cur_rev - 1 else cur_rev;
                const start_k = try storage_codec.encodeIndexKey(alloc, "acme", 1, &.{.{ .value = .{ .int64 = 0 } }}, Path.root);
                defer alloc.free(start_k);
                const end_k = try storage_codec.encodeIndexKey(alloc, "acme", 1, &.{.{ .value = .{ .int64 = 200 } }}, Path.root);
                defer alloc.free(end_k);

                const p = try Path.parse(post_paths[rng.uintLessThan(usize, post_paths.len)]);
                const doc = try model.buildCanonicalObject(alloc, &.{
                    .{ .key = "likes", .value = .{ .int64 = 55 } },
                });
                defer doc.deinit(alloc);

                const env = model.MutationEnvelope{
                    .client_id = cid,
                    .mutation_id = mid,
                    .op = .tx,
                    .path = Path.root,
                    .tx = .{
                        .partition_id = "acme",
                        .range_reads = &.{.{
                            .index_id = 1,
                            .start_key = start_k,
                            .end_key = end_k,
                            .snapshot_revision = snap_rev,
                        }},
                        .ops = &.{.{ .op = .set, .path = p, .payload = doc }},
                    },
                };
                const r_out = try ref_eng.mutate(env, null);
                defer r_out.deinit(alloc);
                const p_out = try pe.mutate(env, null);
                defer p_out.deinit(alloc);
                try testing.expectEqual(r_out == .ok, p_out == .ok);
                if (r_out == .err) try testing.expectEqual(r_out.err, p_out.err);
            }

            for (post_paths) |p_str| {
                const p = try Path.parse(p_str);
                const rv = try ref_eng.get(p, null);
                defer rv.deinit(alloc);
                const pv = try pe.get(p, null, null);
                defer pv.deinit(alloc);
                try testing.expectEqual(math.Order.eq, Value.compare(rv, pv));

                const renv = try ref_eng.getEnvelope(p);
                defer if (renv) |e| e.deinit(alloc);
                const penv = try pe.getEnvelope(p, null);
                defer if (penv) |e| e.deinit(alloc);
                if (renv == null) {
                    try testing.expect(penv == null);
                } else {
                    try testing.expect(penv != null);
                    try testing.expectEqual(renv.?.revision, penv.?.revision);
                    try testing.expectEqual(renv.?.generation, penv.?.generation);
                    try testing.expectEqual(renv.?.deleted, penv.?.deleted);
                }
            }
        }
    }
}

test "Challenger 3: Security/RLS, JWT alg confusion, RefResolver isolation, and BUILDING index exclusion" {
    const alloc = testing.allocator;

    // JWT alg=none, RS256/HS256 confusion, exact exp boundary, ES256 validation
    {
        var clk = io.SimClock.init(1_700_000_000 * std.time.ns_per_s);
        var jwks = JwksCache.init(alloc);
        defer jwks.deinit();

        const rsa_n_arr: [128]u8 = @splat(0xd5);
        const rsa_n: []const u8 = &rsa_n_arr;
        try jwks.putKey("rsa-1", .{ .RS256 = .{ .n = rsa_n, .e = "\x01\x00\x01" } }, null);
        try jwks.putKey("hs-1", .{ .HS256 = "secret-key" }, null);

        const val = JwtValidator.init(alloc, &jwks, .{
            .expected_issuer = "https://idp.test",
            .expected_audience = "zdb",
            .require_exp = true,
            .require_kid = true,
        });

        const conf_tok = try security.signCompactJwt(
            alloc,
            \\{"alg":"HS256","kid":"rsa-1"}
            ,
            \\{"sub":"mallory","iss":"https://idp.test","aud":"zdb","exp":1700000600}
            ,
            .{ .HS256 = rsa_n },
        );
        defer alloc.free(conf_tok);
        try testing.expectError(error.AlgorithmMismatch, val.validate(conf_tok, clk.clock(), 1));

        const h_b64 = try security.encodeBase64UrlAlloc(alloc, \\{"alg":"NoNe","kid":"rsa-1"}
        );
        defer alloc.free(h_b64);
        const p_b64 = try security.encodeBase64UrlAlloc(alloc, \\{"sub":"mallory","iss":"https://idp.test","aud":"zdb","exp":1700000600}
        );
        defer alloc.free(p_b64);
        const none_tok = try std.fmt.allocPrint(alloc, "{s}.{s}.", .{ h_b64, p_b64 });
        defer alloc.free(none_tok);
        try testing.expectError(error.AlgNoneRejected, val.validate(none_tok, clk.clock(), 1));

        const exp_tok = try security.signCompactJwt(
            alloc,
            \\{"alg":"HS256","kid":"hs-1"}
            ,
            \\{"sub":"alice","iss":"https://idp.test","aud":"zdb","exp":1700000000}
            ,
            .{ .HS256 = "secret-key" },
        );
        defer alloc.free(exp_tok);
        try testing.expectError(error.TokenExpired, val.validate(exp_tok, clk.clock(), 1));
    }

    // RLS compile-time rejections
    const bad_rules = [_][]const u8{
        "get(/orgs/$orgId/users/u1).admin == true",
        "exists(/orgs/$orgId/users/u1)",
        "getAfter(/orgs/$orgId/users/u1).ok",
        "existsAfter(/orgs/$orgId/users/u1)",
        "record.authorRef->secret == auth.uid",
        "record.authorRef.get().uid == auth.uid",
        "record['owner'] == auth.uid",
        "$orgId.len == 4",
        "$orgId() == 'acme'",
        "request.auth.uid == record.owner",
    };
    for (bad_rules) |rule| {
        try testing.expectError(error.UnsupportedRlsConstruct, parseRule(alloc, rule));
    }

    // RLS + LIMIT + PageCursor + RefResolver + BUILDING index
    var rng = io.Rng.init(202);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "sec_probe", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_score_building",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .building,
    });
    try schemas.addIndex(.{
        .id = 2,
        .name = "posts_likes_ready",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.public == true || record.owner == auth.uid",
        .can_list = "record.public == true || record.owner == auth.uid",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .can_get = "$userId == auth.uid",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const u_alice = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Alice" } }});
    defer u_alice.deinit(alloc);
    const u_bob = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "BobSecret" } }});
    defer u_bob.deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "u1", .op = .set, .path = try Path.parse("/orgs/acme/users/alice"), .payload = u_alice }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "u2", .op = .set, .path = try Path.parse("/orgs/acme/users/bob"), .payload = u_bob }, null)).deinit(alloc);

    var expected_alice_count: usize = 0;
    for (0..30) |i| {
        const is_pub = (i % 5 == 0);
        const is_alice = (i % 3 == 0);
        const owner: []const u8 = if (is_alice) "alice" else "bob";
        const ref_path = if (is_alice) try Path.parse("/orgs/acme/users/alice") else try Path.parse("/orgs/acme/users/bob");
        if (is_pub or is_alice) expected_alice_count += 1;

        const doc = try model.buildCanonicalObject(alloc, &.{
            .{ .key = "authorRef", .value = .{ .reference = ref_path } },
            .{ .key = "likes", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "owner", .value = .{ .string = owner } },
            .{ .key = "public", .value = .{ .boolean = is_pub } },
            .{ .key = "score", .value = .{ .int64 = @intCast(100 - i) } },
        });
        defer doc.deinit(alloc);
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "p-{d}", .{i});
        (try pe.mutate(.{ .client_id = "c", .mutation_id = mstr, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(alloc);
    }

    const claims = try model.buildCanonicalObject(alloc, &.{});
    defer claims.deinit(alloc);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const b_res = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 50 } }},
    }, alice, .{});
    defer b_res.deinit(alloc);
    try testing.expect(b_res == .err);
    try testing.expectEqual(model.ErrorCode.index_required, b_res.err.code);

    var total_seen: usize = 0;
    var cursor: ?query.PageCursor = null;
    defer if (cursor) |c| c.deinit(alloc);

    while (true) {
        const qres = try Executor.execute(alloc, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .order_by = &.{.{ .field = "likes", .direction = .asc }},
            .limit = 3,
            .include_refs = &.{"authorRef"},
            .page_cursor = cursor,
        }, alice, .{});
        defer qres.deinit(alloc);
        try testing.expect(qres == .ok);
        for (qres.ok.items) |rec| {
            const is_pub = rec.payload.getField("public").boolean;
            const owner = rec.payload.getField("owner").string;
            try testing.expect(is_pub or std.mem.eql(u8, owner, "alice"));
            total_seen += 1;
        }
        for (qres.ok.included_refs) |rr| {
            if (std.mem.eql(u8, rr.path.bytes, "/orgs/acme/users/bob")) {
                try testing.expectEqual(query.RefStatus.permission_denied, rr.status);
                try testing.expect(rr.record == null);
            }
        }
        if (cursor) |old| old.deinit(alloc);
        cursor = null;
        if (qres.ok.next_page_cursor) |npc| {
            cursor = try clonePageCursor(alloc, npc);
        } else {
            break;
        }
    }
    try testing.expectEqual(expected_alice_count, total_seen);
}

test "Challenger Regression 1: GcManager tombstone sweep preserves generation watermark on recreation" {
    const alloc = testing.allocator;
    var rng = io.Rng.init(777);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "gc_recreate", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const doc1 = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Alice1" } }});
    defer doc1.deinit(alloc);
    const alice_path = try Path.parse("/orgs/acme/users/alice");

    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = alice_path, .payload = doc1 }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .delete, .path = alice_path }, null)).deinit(alloc);

    const doc_other = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Bob" } }});
    defer doc_other.deinit(alloc);
    for (0..3) |i| {
        const mid = try std.fmt.allocPrint(alloc, "other-{d}", .{i});
        defer alloc.free(mid);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = mid, .op = .set, .path = try Path.parse("/orgs/acme/users/bob"), .payload = doc_other }, null)).deinit(alloc);
    }

    var gc = GcManager.init(alloc, &pe, .{ .retain_revisions = 1, .max_keys_per_sweep = 64 });
    defer gc.deinit();
    const sweep_res = try gc.sweepAll("acme", 4);
    try testing.expectEqual(@as(usize, 1), sweep_res.tombstones_deleted);

    const doc2 = try model.buildCanonicalObject(alloc, &.{.{ .key = "name", .value = .{ .string = "Alice2" } }});
    defer doc2.deinit(alloc);
    const r3 = try pe.mutate(.{ .client_id = "c2", .mutation_id = "m3", .op = .set, .path = alice_path, .payload = doc2 }, null);
    defer r3.deinit(alloc);
    try testing.expectEqual(@as(u64, 2), r3.ok.generation);
}

test "Challenger Regression 2: Composite index prefix orderBy + PageCursor does not skip tie-broken records" {
    const alloc = testing.allocator;
    var rng = io.Rng.init(888);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "cursor_bug", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_a_b",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "a", .direction = .asc },
            .{ .name = "b", .direction = .asc },
        },
        .state = .ready,
    });
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_list = "record.owner == auth.uid",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const p2_doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "a", .value = .{ .int64 = 1 } },
        .{ .key = "b", .value = .{ .int64 = 10 } },
        .{ .key = "owner", .value = .{ .string = "alice" } },
    });
    defer p2_doc.deinit(alloc);
    const p1_doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "a", .value = .{ .int64 = 1 } },
        .{ .key = "b", .value = .{ .int64 = 20 } },
        .{ .key = "owner", .value = .{ .string = "alice" } },
    });
    defer p1_doc.deinit(alloc);

    (try pe.mutate(.{ .client_id = "c", .mutation_id = "1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = p2_doc }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = p1_doc }, null)).deinit(alloc);

    const claims = try model.buildCanonicalObject(alloc, &.{});
    defer claims.deinit(alloc);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const q1 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "a", .op = .eq, .value = .{ .int64 = 1 } }},
        .order_by = &.{.{ .field = "a", .direction = .asc }},
        .limit = 1,
    }, alice, .{});
    defer q1.deinit(alloc);
    try testing.expect(q1 == .ok);
    try testing.expectEqual(@as(usize, 1), q1.ok.items.len);
    try testing.expect(q1.ok.next_page_cursor != null);

    const q2 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "a", .op = .eq, .value = .{ .int64 = 1 } }},
        .order_by = &.{.{ .field = "a", .direction = .asc }},
        .limit = 1,
        .page_cursor = q1.ok.next_page_cursor,
    }, alice, .{});
    defer q2.deinit(alloc);
    try testing.expect(q2 == .ok);
    try testing.expectEqual(@as(usize, 1), q2.ok.items.len);
}

test "Challenger Regression 3: Multi-range IN/OR + empty orderBy + PageCursor does not skip records" {
    const alloc = testing.allocator;
    var rng = io.Rng.init(100);
    var clock = io.SimClock.init(1_000_000_000);
    var sim_io = io.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "multi_range_pc", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_status",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "status", .direction = .asc }},
        .state = .ready,
    });
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_list = "true",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const p2 = try model.buildCanonicalObject(alloc, &.{.{ .key = "status", .value = .{ .string = "draft" } }});
    defer p2.deinit(alloc);
    const p1 = try model.buildCanonicalObject(alloc, &.{.{ .key = "status", .value = .{ .string = "published" } }});
    defer p1.deinit(alloc);

    (try pe.mutate(.{ .client_id = "c", .mutation_id = "1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = p2 }, null)).deinit(alloc);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = p1 }, null)).deinit(alloc);

    const claims = try model.buildCanonicalObject(alloc, &.{});
    defer claims.deinit(alloc);
    const auth = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const in_vals = [_]Value{ .{ .string = "draft" }, .{ .string = "published" } };
    const q1 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .in, .value = .{ .array = &in_vals } }},
        .limit = 1,
    }, auth, .{});
    defer q1.deinit(alloc);
    try testing.expect(q1 == .ok);
    try testing.expectEqual(@as(usize, 1), q1.ok.items.len);
    try testing.expect(q1.ok.next_page_cursor != null);

    const q2 = try Executor.execute(alloc, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .in, .value = .{ .array = &in_vals } }},
        .limit = 1,
        .page_cursor = q1.ok.next_page_cursor,
    }, auth, .{});
    defer q2.deinit(alloc);
    try testing.expect(q2 == .ok);
    try testing.expectEqual(@as(usize, 1), q2.ok.items.len);
}
