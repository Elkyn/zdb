const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const ref_mod = @import("reference_engine.zig");

const Path = model.Path;
const Value = model.Value;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const storage_codec = codec.storage_codec;
const Rng = io.Rng;
const SimClock = io.SimClock;
const SimStorageIO = io.SimStorageIO;
const LsmEngine = storage.LsmEngine;
const LsmConfig = storage.LsmConfig;
const WriteBatch = storage.WriteBatch;
const BatchEntry = storage.BatchEntry;
const RangeDelete = storage.RangeDelete;
const ReferenceEngine = ref_mod.ReferenceEngine;

const OwnedOp = struct {
    entries: []OwnedKv,
    range_deletes: []OwnedRange,

    const OwnedKv = struct {
        key: []u8,
        value: []u8,
        is_tombstone: bool,
    };
    const OwnedRange = struct {
        start_key: []u8,
        end_key: []u8,
    };

    fn deinit(self: OwnedOp, allocator: Allocator) void {
        for (self.entries) |e| {
            allocator.free(e.key);
            allocator.free(e.value);
        }
        allocator.free(self.entries);
        for (self.range_deletes) |r| {
            allocator.free(r.start_key);
            allocator.free(r.end_key);
        }
        allocator.free(self.range_deletes);
    }
};

const OracleState = struct {
    allocator: Allocator,
    map: std.StringHashMapUnmanaged([]u8) = .empty,

    fn init(allocator: Allocator) OracleState {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *OracleState) void {
        var it = self.map.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.map.deinit(self.allocator);
    }

    fn clone(self: *const OracleState, allocator: Allocator) Allocator.Error!OracleState {
        var copy = OracleState.init(allocator);
        errdefer copy.deinit();
        var it = self.map.iterator();
        while (it.next()) |e| {
            const k = try allocator.dupe(u8, e.key_ptr.*);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, e.value_ptr.*);
            try copy.map.put(allocator, k, v);
        }
        return copy;
    }

    fn applyOp(self: *OracleState, op: OwnedOp) Allocator.Error!void {
        for (op.range_deletes) |rd| {
            var to_del: std.ArrayList([]const u8) = .empty;
            defer to_del.deinit(self.allocator);
            var it = self.map.keyIterator();
            while (it.next()) |k| {
                if (std.mem.order(u8, k.*, rd.start_key) != .lt and
                    (rd.end_key.len == 0 or std.mem.order(u8, k.*, rd.end_key) == .lt))
                {
                    try to_del.append(self.allocator, k.*);
                }
            }
            for (to_del.items) |k| {
                if (self.map.fetchRemove(k)) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
            }
        }
        for (op.entries) |e| {
            if (e.is_tombstone) {
                if (self.map.fetchRemove(e.key)) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
            } else {
                const v = try self.allocator.dupe(u8, e.value);
                errdefer self.allocator.free(v);
                if (self.map.getEntry(e.key)) |existing| {
                    self.allocator.free(existing.value_ptr.*);
                    existing.value_ptr.* = v;
                } else {
                    const k = try self.allocator.dupe(u8, e.key);
                    errdefer self.allocator.free(k);
                    try self.map.put(self.allocator, k, v);
                }
            }
        }
    }

    fn sortedKeys(self: *const OracleState, allocator: Allocator) Allocator.Error![][]const u8 {
        var keys: std.ArrayList([]const u8) = .empty;
        errdefer keys.deinit(allocator);
        var it = self.map.keyIterator();
        while (it.next()) |k| {
            try keys.append(allocator, k.*);
        }
        std.mem.sort([]const u8, keys.items, {}, struct {
            fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);
        return keys.toOwnedSlice(allocator);
    }
};

const PinnedOracleSnap = struct {
    snap: storage.Snapshot,
    oracle: OracleState,
};

fn verifyEngineMatchesOracle(
    allocator: Allocator,
    db: *const LsmEngine,
    oracle: *const OracleState,
    snapshot_seq: ?u64,
    universe: []const []const u8,
) !void {
    // 1. Point lookups on full key universe
    for (universe) |k| {
        const got = try db.get(k, snapshot_seq);
        defer if (got) |g| db.allocator.free(g);
        const exp = oracle.map.get(k);
        if (exp) |ev| {
            try std.testing.expect(got != null);
            try std.testing.expectEqualSlices(u8, ev, got.?);
        } else {
            try std.testing.expect(got == null);
        }
    }

    // 2. Full range scan parity
    const scan_res = try db.scan("", "", snapshot_seq, allocator);
    defer storage.freeScanResults(allocator, scan_res);

    const exp_keys = try oracle.sortedKeys(allocator);
    defer allocator.free(exp_keys);

    try std.testing.expectEqual(exp_keys.len, scan_res.len);
    for (exp_keys, 0..) |ek, i| {
        try std.testing.expectEqualSlices(u8, ek, scan_res[i].key);
        try std.testing.expectEqualSlices(u8, oracle.map.get(ek).?, scan_res[i].value);
    }
}

pub fn runLsmSeed(allocator: Allocator, seed: u64) !void {
    errdefer std.debug.print("LSM DST FAILURE seed={d} (0x{x})\n", .{ seed, seed });

    var rng = Rng.init(seed);
    var clock = SimClock.init(1_700_000_000_000_000_000);
    var sim_storage = SimStorageIO.init(allocator, &rng, .{
        .torn_write_prob_ppm = 50_000, // 5% torn writes on non-fsynced or partial writes
        .reorder_before_fsync = true,
    });
    defer sim_storage.deinit();

    // Key universe (ordered keys simulating 0x01..0x05 ZDB families)
    var universe_buf: [24][]u8 = undefined;
    for (0..24) |i| {
        const part = if (i < 12) "acme" else "beta";
        universe_buf[i] = try std.fmt.allocPrint(allocator, "\x01{s}\x00\x00/orgs/{s}/posts/p{d:0>2}\x00\x00", .{ part, part, i });
    }
    defer for (&universe_buf) |u| allocator.free(u);

    const l0_trigger: usize = 3;
    const cfg = LsmConfig{
        .max_memtable_bytes = 384, // small memtable to stress frequent flushes & rotations
        .wal_segment_bytes = 768, // small WAL segments to stress segment rotation & cleanup
        .sstable_block_bytes = 256,
        .sstable_target_file_bytes = 512,
        .l0_compaction_trigger = l0_trigger,
        .l0_stall_count = 6,
        .l1_max_bytes = 1024,
        .level_size_multiplier = 4,
        .compaction_bytes_per_sec = if (seed % 3 == 0) 2048 else 0,
        .auto_compact_on_flush = (seed % 2 == 0),
        .rng_seed = seed,
    };

    var db = try LsmEngine.open(allocator, sim_storage.storageIO(), clock.clock(), "lsm_dst", cfg);
    defer db.close();

    var live_oracle = OracleState.init(allocator);
    defer live_oracle.deinit();

    var durable_oracle = OracleState.init(allocator);
    defer durable_oracle.deinit();

    var pending_unflushed: std.ArrayList(OwnedOp) = .empty;
    defer {
        for (pending_unflushed.items) |op| op.deinit(allocator);
        pending_unflushed.deinit(allocator);
    }

    var pinned_snaps: std.ArrayList(PinnedOracleSnap) = .empty;
    defer {
        for (pinned_snaps.items) |*ps| ps.oracle.deinit();
        pinned_snaps.deinit(allocator);
    }

    const total_steps: usize = 24;
    for (0..total_steps) |step| {
        clock.advanceMs(rng.intRange(i64, 10, 500));

        // Periodically inject ENOSPC and verify clean error + recovery
        if (step == 13 and seed % 5 == 0) {
            const saved_quota = sim_storage.faults.enospc_after_bytes;
            sim_storage.faults.enospc_after_bytes = sim_storage.totalBytesUsed() + 4;
            const k = universe_buf[0];
            const res = db.applyBatch(&.{.{ .key = k, .value = "enospc-should-fail-cleanly-payload" }}, &.{}, true);
            sim_storage.faults.enospc_after_bytes = saved_quota;
            if (res) |_| {
                // Only possible if write fit inside 4 bytes (impossible here, > 30 bytes)
                unreachable;
            } else |err| {
                try std.testing.expect(err == error.NoSpaceLeft or err == error.WriteStall);
            }
            try verifyEngineMatchesOracle(allocator, &db, &live_oracle, null, &universe_buf);
            continue;
        }

        // Periodically simulate abrupt power-loss crash!
        if (step == 8 or step == 18) {
            // Clear pinned snapshots before closing engine for crash
            for (pinned_snaps.items) |*ps| {
                db.releaseSnapshot(ps.snap);
                ps.oracle.deinit();
            }
            pinned_snaps.clearRetainingCapacity();

            // Disable torn_write_prob briefly during recovery verification writes? No, crash() uses torn_write_prob!
            db.close();
            try sim_storage.crash();

            // Reopen after crash (temporarily disable torn writes during recovery truncation)
            const saved_torn = sim_storage.faults.torn_write_prob_ppm;
            sim_storage.faults.torn_write_prob_ppm = 0;
            db = try LsmEngine.open(allocator, sim_storage.storageIO(), clock.clock(), "lsm_dst", cfg);
            sim_storage.faults.torn_write_prob_ppm = saved_torn;

            // Recovered state MUST equal durable_oracle + some prefix 0..k of pending_unflushed (zero partial batches!)
            var matched_prefix: ?usize = null;
            var cand = try durable_oracle.clone(allocator);
            defer cand.deinit();

            const cur_scan = try db.scan("", "", null, allocator);
            defer storage.freeScanResults(allocator, cur_scan);

            for (0..pending_unflushed.items.len + 1) |prefix_len| {
                if (prefix_len > 0) {
                    try cand.applyOp(pending_unflushed.items[prefix_len - 1]);
                }
                const cand_keys = try cand.sortedKeys(allocator);
                defer allocator.free(cand_keys);
                if (cand_keys.len == cur_scan.len) {
                    var all_eq = true;
                    for (cand_keys, 0..) |ck, idx| {
                        if (!std.mem.eql(u8, ck, cur_scan[idx].key) or
                            !std.mem.eql(u8, cand.map.get(ck).?, cur_scan[idx].value))
                        {
                            all_eq = false;
                            break;
                        }
                    }
                    if (all_eq) {
                        matched_prefix = prefix_len;
                    }
                }
            }

            try std.testing.expect(matched_prefix != null);

            // Advance durable_oracle & live_oracle to exact recovered state
            for (0..matched_prefix.?) |idx| {
                try durable_oracle.applyOp(pending_unflushed.items[idx]);
            }
            live_oracle.deinit();
            live_oracle = try durable_oracle.clone(allocator);
            for (pending_unflushed.items) |op| op.deinit(allocator);
            pending_unflushed.clearRetainingCapacity();

            try verifyEngineMatchesOracle(allocator, &db, &live_oracle, null, &universe_buf);
            continue;
        }

        const action = rng.uintLessThan(u32, 10);
        if (action < 6) {
            // Write batch: puts, deletes, and/or range deletes
            const num_entries = rng.intRange(usize, 1, 3);
            const num_rds = if (rng.uintLessThan(u32, 4) == 0) @as(usize, 1) else 0;

            const owned_entries = try allocator.alloc(OwnedOp.OwnedKv, num_entries);
            var ei: usize = 0;
            errdefer {
                for (owned_entries[0..ei]) |e| {
                    allocator.free(e.key);
                    allocator.free(e.value);
                }
                allocator.free(owned_entries);
            }
            const batch_entries = try allocator.alloc(BatchEntry, num_entries);
            defer allocator.free(batch_entries);

            for (0..num_entries) |i| {
                const k = universe_buf[rng.uintLessThan(usize, universe_buf.len)];
                const is_tomb = rng.uintLessThan(u32, 4) == 0;
                const val = if (is_tomb)
                    try allocator.dupe(u8, &.{})
                else
                    try std.fmt.allocPrint(allocator, "val-s{d}-i{d}-r{d}", .{ seed, step, rng.uintLessThan(u32, 1000) });

                owned_entries[i] = .{
                    .key = try allocator.dupe(u8, k),
                    .value = val,
                    .is_tombstone = is_tomb,
                };
                ei += 1;
                batch_entries[i] = .{
                    .key = owned_entries[i].key,
                    .value = owned_entries[i].value,
                    .is_tombstone = is_tomb,
                };
            }

            const owned_rds = try allocator.alloc(OwnedOp.OwnedRange, num_rds);
            var ri: usize = 0;
            errdefer {
                for (owned_rds[0..ri]) |r| {
                    allocator.free(r.start_key);
                    allocator.free(r.end_key);
                }
                allocator.free(owned_rds);
            }
            const batch_rds = try allocator.alloc(RangeDelete, num_rds);
            defer allocator.free(batch_rds);

            for (0..num_rds) |i| {
                const idx1 = rng.uintLessThan(usize, universe_buf.len - 1);
                const idx2 = rng.intRange(usize, idx1 + 1, universe_buf.len - 1);
                owned_rds[i] = .{
                    .start_key = try allocator.dupe(u8, universe_buf[idx1]),
                    .end_key = try allocator.dupe(u8, universe_buf[idx2]),
                };
                ri += 1;
                batch_rds[i] = .{
                    .start_key = owned_rds[i].start_key,
                    .end_key = owned_rds[i].end_key,
                };
            }

            const op = OwnedOp{ .entries = owned_entries, .range_deletes = owned_rds };
            // For sync=false, temporarily disable torn_write_prob? No, SimStorageIO already models torn/reordered dirty writes on crash!
            // Wait: when sync=true, we expect pwriteAll of a single WAL frame to succeed cleanly unless torn_write_prob fires mid-pwriteAll!
            // Notice SimStorageIO.pwriteImpl only writes partial on torn_write_prob; StorageIO.pwriteAll loops until all bytes are written!
            const sync = rng.nextBool();
            const write_res = db.applyBatch(batch_entries, batch_rds, sync);
            if (write_res) |_| {
                try live_oracle.applyOp(op);
                if (sync) {
                    for (pending_unflushed.items) |pop| {
                        try durable_oracle.applyOp(pop);
                        pop.deinit(allocator);
                    }
                    pending_unflushed.clearRetainingCapacity();
                    try durable_oracle.applyOp(op);
                    op.deinit(allocator);
                } else {
                    try pending_unflushed.append(allocator, op);
                }
            } else |err| {
                op.deinit(allocator);
                if (err == error.WriteStall) {
                    // Clear write stall via compaction and continue
                    clock.advanceMs(2000);
                    _ = try db.compactStep();
                } else {
                    return err;
                }
            }
        } else if (action == 6) {
            // Open or verify/release MVCC snapshot
            if (pinned_snaps.items.len < 3 and rng.nextBool()) {
                const snap = try db.openSnapshot();
                const cloned = try live_oracle.clone(allocator);
                try pinned_snaps.append(allocator, .{ .snap = snap, .oracle = cloned });
            } else if (pinned_snaps.items.len > 0) {
                const idx = rng.uintLessThan(usize, pinned_snaps.items.len);
                var ps = pinned_snaps.swapRemove(idx);
                defer ps.oracle.deinit();
                try verifyEngineMatchesOracle(allocator, &db, &ps.oracle, ps.snap.seq, &universe_buf);
                db.releaseSnapshot(ps.snap);
            }
        } else if (action == 7) {
            // Explicit flush makes all active memtable writes durable
            try db.flush();
            for (pending_unflushed.items) |pop| {
                try durable_oracle.applyOp(pop);
                pop.deinit(allocator);
            }
            pending_unflushed.clearRetainingCapacity();
        } else if (action == 8) {
            // Step compaction (possibly throttled)
            _ = try db.compactStep();
        } else {
            // Verify live state + all pinned snapshots
            try verifyEngineMatchesOracle(allocator, &db, &live_oracle, null, &universe_buf);
            for (pinned_snaps.items) |*ps| {
                try verifyEngineMatchesOracle(allocator, &db, &ps.oracle, ps.snap.seq, &universe_buf);
            }
        }
    }

    // Final verification of live + all pinned snapshots
    try verifyEngineMatchesOracle(allocator, &db, &live_oracle, null, &universe_buf);
    for (pinned_snaps.items) |*ps| {
        try verifyEngineMatchesOracle(allocator, &db, &ps.oracle, ps.snap.seq, &universe_buf);
        db.releaseSnapshot(ps.snap);
        ps.oracle.deinit();
    }
    pinned_snaps.clearRetainingCapacity();
}

test "LSM DST runs 256 deterministic seeds with crashes, torn writes, ENOSPC, write-stalls, MVCC, and compaction" {
    const num_seeds: u64 = 256;
    for (1..num_seeds + 1) |s| {
        if (s <= 16) {
            try runLsmSeed(std.testing.allocator, s);
        } else {
            var seed_safe = std.heap.SafeAllocator.init(std.heap.page_allocator, .{
                .stack_trace_frames = 0,
                .check_write_after_free = false,
            });
            var cleaned = false;
            errdefer if (!cleaned) {
                _ = seed_safe.deinit();
            };
            try runLsmSeed(seed_safe.allocator(), s);
            cleaned = true;
            try std.testing.expectEqual(@as(usize, 0), seed_safe.deinit());
        }
    }
}

test "LSM differential check against ReferenceEngine with storage_codec 0x01..0x05 WriteBatches" {
    const testing = std.testing;
    var rng = Rng.init(0xBEEF);
    var clock = SimClock.init(1_700_000_000_000_000_000);
    var sim_storage = SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_storage.deinit();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var ref_eng = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer ref_eng.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_storage.storageIO(), clock.clock(), "ref_parity", .{
        .max_memtable_bytes = 512,
        .l0_compaction_trigger = 2,
    });
    defer lsm.close();

    const paths = [_][]const u8{
        "/orgs/acme/posts/p1",
        "/orgs/acme/posts/p2",
        "/orgs/acme/users/u1",
    };

    for (0..30) |step| {
        const p_str = paths[rng.uintLessThan(usize, paths.len)];
        const mid = try std.fmt.allocPrint(testing.allocator, "m-{d}", .{step});
        defer testing.allocator.free(mid);

        const is_del = rng.uintLessThan(u32, 4) == 0;
        if (is_del) {
            var out = try ref_eng.mutate(.{
                .client_id = "c1",
                .mutation_id = mid,
                .op = .delete,
                .path = try Path.parse(p_str),
            }, null);
            defer out.deinit(testing.allocator);
        } else {
            const obj = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "likes", .value = .{ .int64 = @intCast(step) } },
            });
            defer obj.deinit(testing.allocator);
            var out = try ref_eng.mutate(.{
                .client_id = "c1",
                .mutation_id = mid,
                .op = .set,
                .path = try Path.parse(p_str),
                .payload = obj,
            }, null);
            defer out.deinit(testing.allocator);
        }

        // Mirror latest RecordEnvelope + Receipt into LsmEngine via atomic WriteBatch
        const env_opt = try ref_eng.getEnvelope(try Path.parse(p_str));
        defer if (env_opt) |e| e.deinit(testing.allocator);
        if (env_opt) |env| {
            const rkey = try storage_codec.encodeRecordKey(testing.allocator, env.partition_id, env.path);
            defer testing.allocator.free(rkey);
            const rval = try storage_codec.encodeRecordValue(testing.allocator, env);
            defer testing.allocator.free(rval);
            const rcpt_key = try storage_codec.encodeReceiptKey(testing.allocator, env.partition_id, "c1", mid);
            defer testing.allocator.free(rcpt_key);

            var wb = WriteBatch.init(testing.allocator);
            defer wb.deinit();
            try wb.put(rkey, rval);
            try wb.put(rcpt_key, "ok");
            _ = try lsm.applyWriteBatch(&wb, true);
        }
    }

    try lsm.flush();
    _ = try lsm.compactStep();

    // Verify 100% parity between ReferenceEngine and LsmEngine decoded records
    for (paths) |p_str| {
        const p = try Path.parse(p_str);
        const ref_val = try ref_eng.get(p, null);
        defer ref_val.deinit(testing.allocator);

        const rkey = try storage_codec.encodeRecordKey(testing.allocator, "acme", p);
        defer testing.allocator.free(rkey);
        const lsm_bytes = (try lsm.get(rkey, null)).?;
        defer testing.allocator.free(lsm_bytes);
        const lsm_env = try storage_codec.decodeRecordValue(testing.allocator, "acme", p, lsm_bytes);
        defer lsm_env.deinit(testing.allocator);

        if (ref_val == .absent) {
            try testing.expect(lsm_env.deleted);
        } else {
            try testing.expect(!lsm_env.deleted);
            try testing.expectEqual(std.math.Order.eq, Value.compare(ref_val, lsm_env.payload));
        }
    }
}

test "LSM detects SSTable bit-flip corruption via CRC32C without panicking" {
    const testing = std.testing;
    var rng = Rng.init(0xC0FF);
    var clock = SimClock.init(1_000_000);
    var sim_storage = SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_storage.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_storage.storageIO(), clock.clock(), "bitflip_db", .{});
    _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = "important-durable-value" }}, &.{}, true);
    try lsm.flush();
    lsm.close();

    // Flip a bit in the SSTable's first data block
    const h = try sim_storage.storageIO().open("bitflip_db/sst/sst_00000001.sst", .{ .read = true, .write = true });
    var b: [1]u8 = undefined;
    _ = try sim_storage.storageIO().pread(h, &b, 2);
    b[0] ^= 0x01;
    try sim_storage.storageIO().pwriteAll(h, &b, 2);
    try sim_storage.storageIO().fsync(h);
    sim_storage.storageIO().close(h);

    var lsm2 = try LsmEngine.open(testing.allocator, sim_storage.storageIO(), clock.clock(), "bitflip_db", .{});
    defer lsm2.close();
    try testing.expectError(error.CorruptSstable, lsm2.get("k1", null));
}
