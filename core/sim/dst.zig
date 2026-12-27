const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io = @import("../io/mod.zig");
const ref_mod = @import("reference_engine.zig");

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const ReferenceEngine = ref_mod.ReferenceEngine;
const Rng = io.Rng;
const SimClock = io.SimClock;
const SimStorageIO = io.SimStorageIO;
const SimNetworkIO = io.SimNetworkIO;
const storage_codec = codec.storage_codec;

/// Generates a deterministic random `Value` (never `.absent`) for property-based DST.
pub fn genRandomValue(allocator: Allocator, rng: *Rng, depth: u8) Allocator.Error!Value {
    const max_tag: u32 = if (depth >= 2) 7 else 9;
    const choice = rng.uintLessThan(u32, max_tag);
    return switch (choice) {
        0 => .null,
        1 => .{ .boolean = rng.nextBool() },
        2 => blk: {
            const edge = rng.uintLessThan(u32, 6);
            const i: i64 = switch (edge) {
                0 => 0,
                1 => std.math.minInt(i64),
                2 => std.math.maxInt(i64),
                3 => 9007199254740992 + @as(i64, @intCast(rng.uintLessThan(u32, 5))),
                4 => -9007199254740992 - @as(i64, @intCast(rng.uintLessThan(u32, 5))),
                else => @bitCast(rng.nextU64()),
            };
            break :blk .{ .int64 = i };
        },
        3 => blk: {
            const edge = rng.uintLessThan(u32, 9);
            const f: f64 = switch (edge) {
                0 => -0.0,
                1 => 0.0,
                2 => -std.math.inf(f64),
                3 => std.math.inf(f64),
                4 => std.math.nan(f64),
                5 => 5e-324,
                6 => -5e-324,
                7 => 9007199254740992.0,
                else => blk2: {
                    const mant = @as(f64, @floatFromInt(rng.intRange(i32, -10000, 10000)));
                    const div = @as(f64, @floatFromInt(rng.intRange(i32, 1, 100)));
                    break :blk2 mant / div;
                },
            };
            break :blk .{ .float64 = f };
        },
        4 => .{ .timestamp = @bitCast(rng.nextU64()) },
        5 => blk: {
            const len = rng.uintLessThan(usize, 12);
            const buf = try allocator.alloc(u8, len);
            for (buf) |*c| {
                // Valid ASCII printable or occasional NUL
                c.* = if (rng.uintLessThan(u32, 10) == 0) 0 else @intCast(rng.intRange(u32, 'a', 'z'));
            }
            break :blk .{ .string = buf };
        },
        6 => blk: {
            const len = rng.uintLessThan(usize, 8);
            const buf = try allocator.alloc(u8, len);
            rng.fillBytes(buf);
            break :blk .{ .bytes = buf };
        },
        7 => blk: {
            const paths = [_][]const u8{ "/", "/orgs/acme", "/orgs/acme/posts/p1", "/orgs/beta/users/u2" };
            const p = paths[rng.uintLessThan(usize, paths.len)];
            break :blk .{ .reference = .{ .bytes = try allocator.dupe(u8, p) } };
        },
        8 => blk: {
            const len = rng.uintLessThan(usize, 4);
            const items = try allocator.alloc(Value, len);
            var init_len: usize = 0;
            errdefer {
                for (items[0..init_len]) |it| it.deinit(allocator);
                allocator.free(items);
            }
            for (0..len) |i| {
                items[i] = try genRandomValue(allocator, rng, depth + 1);
                init_len += 1;
            }
            break :blk .{ .array = items };
        },
        else => blk: {
            const len = rng.uintLessThan(usize, 4);
            const raw_fields = try allocator.alloc(Field, len);
            var init_len: usize = 0;
            defer {
                for (raw_fields[0..init_len]) |f| {
                    allocator.free(f.key);
                    f.value.deinit(allocator);
                }
                allocator.free(raw_fields);
            }
            for (0..len) |i| {
                var kbuf: [4]u8 = undefined;
                kbuf[0] = 'k';
                kbuf[1] = @intCast('0' + rng.uintLessThan(u32, 9));
                kbuf[2] = @intCast('a' + rng.uintLessThan(u32, 6));
                kbuf[3] = 0;
                const k = try allocator.dupe(u8, kbuf[0..3]);
                errdefer allocator.free(k);
                const v = try genRandomValue(allocator, rng, depth + 1);
                raw_fields[i] = .{ .key = k, .value = v };
                init_len += 1;
            }
            break :blk model.buildCanonicalObject(allocator, raw_fields[0..init_len]) catch return error.OutOfMemory;
        },
    };
}

pub fn runSeed(allocator: Allocator, seed: u64) !void {
    errdefer std.debug.print("DST FAILURE seed={d} (0x{x})\n", .{ seed, seed });

    var rng = Rng.init(seed);
    var clock = SimClock.init(1_700_000_000_000_000_000);

    // 1. Storage codec vs Value.compare invariant across random Value pairs
    for (0..6) |_| {
        const a = try genRandomValue(allocator, &rng, 0);
        defer a.deinit(allocator);
        const b = try genRandomValue(allocator, &rng, 0);
        defer b.deinit(allocator);

        const enc_a = try storage_codec.encodeKeyValueAlloc(allocator, a, .asc);
        defer allocator.free(enc_a);
        const enc_b = try storage_codec.encodeKeyValueAlloc(allocator, b, .asc);
        defer allocator.free(enc_b);

        const expected = Value.compare(a, b);
        try std.testing.expectEqual(expected, std.mem.order(u8, enc_a, enc_b));

        var pos: usize = 0;
        const dec_a = try storage_codec.decodeKeyValue(enc_a, &pos, allocator);
        defer dec_a.deinit(allocator);
        try std.testing.expectEqual(enc_a.len, pos);
        try std.testing.expectEqual(std.math.Order.eq, Value.compare(a, dec_a));
    }

    // 2. ReferenceEngine + SimStorageIO + SimNetworkIO deterministic mutation/recovery invariants
    var sim_storage = SimStorageIO.init(allocator, &rng, .{ .reorder_before_fsync = true });
    defer sim_storage.deinit();
    var sim_net = SimNetworkIO.init(allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var boundaries = try BoundaryRegistry.initDefault(allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(allocator);
    defer schemas.deinit();
    var engine = ReferenceEngine.init(allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    const doc_paths = [_][]const u8{
        "/orgs/acme/posts/p1",
        "/orgs/acme/posts/p2",
        "/orgs/acme/users/u1",
    };

    var committed_ids: std.ArrayList([]u8) = .empty;
    defer {
        for (committed_ids.items) |id| allocator.free(id);
        committed_ids.deinit(allocator);
    }

    const sio = sim_storage.storageIO();
    const wal_h = try sio.open("sim.wal", .{ .read = true, .write = true, .create = true });
    try sio.pwriteAll(wal_h, "hdr", 0);
    try sio.fsync(wal_h);
    sio.close(wal_h);

    for (0..12) |step| {
        clock.advanceMs(1);
        const path_str = doc_paths[rng.uintLessThan(usize, doc_paths.len)];
        const mid = try std.fmt.allocPrint(allocator, "m-{d}-{d}", .{ seed, step });
        errdefer allocator.free(mid);

        const op_kind = rng.uintLessThan(u32, 5);
        var outcome: ref_mod.MutateOutcome = undefined;

        switch (op_kind) {
            0 => {
                // Set subpath counter or title
                const sub_p = try std.fmt.allocPrint(allocator, "{s}/count", .{path_str});
                defer allocator.free(sub_p);
                outcome = try engine.mutate(.{
                    .client_id = "c1",
                    .mutation_id = mid,
                    .op = .set,
                    .path = try Path.parse(sub_p),
                    .payload = .{ .int64 = @intCast(step) },
                }, null);
            },
            1 => {
                // Increment subpath
                const sub_p = try std.fmt.allocPrint(allocator, "{s}/count", .{path_str});
                defer allocator.free(sub_p);
                outcome = try engine.mutate(.{
                    .client_id = "c1",
                    .mutation_id = mid,
                    .op = .increment,
                    .path = try Path.parse(sub_p),
                    .payload = .{ .int64 = 1 },
                }, null);
            },
            2 => {
                // Patch record (may fail if not found or deleted — valid!)
                const patch_obj = try model.buildCanonicalObject(allocator, &.{
                    .{ .key = "tag", .value = .{ .string = "v" } },
                    .{ .key = "removed", .value = .absent },
                });
                defer patch_obj.deinit(allocator);
                outcome = try engine.mutate(.{
                    .client_id = "c1",
                    .mutation_id = mid,
                    .op = .patch,
                    .path = try Path.parse(path_str),
                    .payload = patch_obj,
                }, null);
            },
            3 => {
                // Delete boundary record
                outcome = try engine.mutate(.{
                    .client_id = "c1",
                    .mutation_id = mid,
                    .op = .delete,
                    .path = try Path.parse(path_str),
                }, null);
            },
            else => {
                // Replay an earlier committed mutation_id to verify idempotency!
                if (committed_ids.items.len > 0) {
                    const prev_mid = committed_ids.items[rng.uintLessThan(usize, committed_ids.items.len)];
                    const prev_part = engine.getPartition("acme").?;
                    const rev_before = prev_part.currentRevision();
                    const sub_p = try std.fmt.allocPrint(allocator, "{s}/count", .{path_str});
                    defer allocator.free(sub_p);
                    const replay = try engine.mutate(.{
                        .client_id = "c1",
                        .mutation_id = prev_mid,
                        .op = .increment,
                        .path = try Path.parse(sub_p),
                        .payload = .{ .int64 = 999 },
                    }, null);
                    defer replay.deinit(allocator);
                    try std.testing.expectEqual(rev_before, prev_part.currentRevision());
                    allocator.free(mid);
                    continue;
                }
                const sub_p = try std.fmt.allocPrint(allocator, "{s}/count", .{path_str});
                defer allocator.free(sub_p);
                outcome = try engine.mutate(.{
                    .client_id = "c1",
                    .mutation_id = mid,
                    .op = .set,
                    .path = try Path.parse(sub_p),
                    .payload = .{ .int64 = 1 },
                }, null);
            },
        }

        const was_ok = outcome == .ok;
        outcome.deinit(allocator);
        if (was_ok) {
            try committed_ids.append(allocator, mid);
        } else {
            allocator.free(mid);
        }
    }

    // Verify partition invariants: monotonic journal revisions, canonical objects, zero absent in stored records
    if (engine.getPartition("acme")) |part| {
        try std.testing.expectEqual(part.currentRevision(), part.journal.items.len);
        for (part.journal.items, 0..) |ev, i| {
            try std.testing.expectEqual(@as(u64, i + 1), ev.revision);
        }
        var rit = part.records.valueIterator();
        while (rit.next()) |rec| {
            try rec.payload.validate();
        }
    }

    // Simulate storage crash and verify durable header survived
    try sim_storage.crash();
    const h2 = try sio.open("sim.wal", .{ .read = true });
    defer sio.close(h2);
    var hdr_buf: [8]u8 = undefined;
    const n = try sio.pread(h2, &hdr_buf, 0);
    try std.testing.expectEqualStrings("hdr", hdr_buf[0..n]);
}

pub fn runSuite(allocator: Allocator, num_seeds: u64) !void {
    for (1..num_seeds + 1) |s| {
        if (s <= 32) {
            try runSeed(allocator, s);
        } else {
            var seed_safe = std.heap.SafeAllocator.init(std.heap.page_allocator, .{
                .stack_trace_frames = 0,
                .check_write_after_free = false,
            });
            var deinit_done = false;
            defer if (!deinit_done) {
                _ = seed_safe.deinit();
            };
            try runSeed(seed_safe.allocator(), s);
            deinit_done = true;
            try std.testing.expectEqual(@as(usize, 0), seed_safe.deinit());
        }
    }
}

test "DST suite runs 1,024 deterministic seeds cleanly" {
    try runSuite(std.testing.allocator, 1024);
}
