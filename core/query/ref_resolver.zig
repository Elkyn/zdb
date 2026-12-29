const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");

const Path = model.Path;
const Value = model.Value;
const RecordEnvelope = model.RecordEnvelope;
const PartitionEngine = partition.PartitionEngine;
const IndexManager = partition.index_manager;
const AuthContext = security.AuthContext;

pub const max_included_targets: usize = 256;
pub const max_included_bytes: usize = 4 * 1024 * 1024;

pub const RefStatus = enum(u8) {
    ok = 0,
    not_found = 1,
    permission_denied = 2,
};

pub const RefResult = struct {
    path: Path,
    status: RefStatus,
    record: ?RecordEnvelope = null,

    pub fn deinit(self: RefResult, allocator: Allocator) void {
        self.path.deinit(allocator);
        if (self.record) |r| r.deinit(allocator);
    }
};

/// Estimates the decoded in-memory byte footprint of a `Value` (strings, bytes,
/// references, array/object headers, and object field names).
pub fn estimateValueBytes(v: Value) usize {
    return switch (v) {
        .absent, .null => 1,
        .boolean => 1,
        .int64, .float64, .timestamp => 8,
        .string => |s| @sizeOf([]const u8) +| s.len,
        .bytes => |b| @sizeOf([]const u8) +| b.len,
        .reference => |p| @sizeOf(Path) +| p.bytes.len,
        .array => |items| blk: {
            var total: usize = @sizeOf([]const Value) +| (items.len *| @sizeOf(Value));
            for (items) |item| {
                total +|= estimateValueBytes(item);
            }
            break :blk total;
        },
        .object => |fields| blk: {
            var total: usize = @sizeOf([]const model.Field) +| (fields.len *| @sizeOf(model.Field));
            for (fields) |f| {
                total +|= f.key.len;
                total +|= estimateValueBytes(f.value);
            }
            break :blk total;
        },
    };
}

/// Estimates the decoded in-memory byte footprint of a retained `RecordEnvelope`.
pub fn estimateRecordBytes(rec: RecordEnvelope) usize {
    return @sizeOf(RecordEnvelope) +| rec.partition_id.len +| rec.path.bytes.len +| estimateValueBytes(rec.payload);
}

pub fn makeResolvedKey(allocator: Allocator, partition_id: []const u8, boundary_path: []const u8) Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, 4 + partition_id.len + boundary_path.len);
    std.mem.writeInt(u32, out[0..4], @intCast(partition_id.len), .little);
    @memcpy(out[4 .. 4 + partition_id.len], partition_id);
    @memcpy(out[4 + partition_id.len ..], boundary_path);
    return out;
}

fn appendNotFound(allocator: Allocator, out: *std.ArrayList(RefResult), p: Path) Allocator.Error!void {
    const cloned_path = try p.clone(allocator);
    errdefer cloned_path.deinit(allocator);
    try out.append(allocator, .{
        .path = cloned_path,
        .status = .not_found,
        .record = null,
    });
}

/// Depth-1 batch reference resolver (`getMany`):
/// - Enforces strict target count (`max_included_targets`) and cumulative decoded byte (`max_included_bytes`) caps
/// - Deduplicates target paths (preserving first-seen order) and canonical resolved `(partition_id, boundary_path)` targets
/// - Rejects subpath aliases (`p != resolved.boundary_path`) as `.not_found` without loading the parent record
/// - Evaluates `canGet` RLS independently per target
/// - Returns `[]RefResult` with tagged `{ ok, not_found, permission_denied }` status
pub const RefResolver = struct {
    pub fn getMany(
        allocator: Allocator,
        engine: *const PartitionEngine,
        paths: []const Path,
        auth: ?AuthContext,
        snapshot_seq: ?u64,
    ) anyerror![]RefResult {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);

        var seen_resolved: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = seen_resolved.keyIterator();
            while (kit.next()) |k| allocator.free(k.*);
            seen_resolved.deinit(allocator);
        }

        var out: std.ArrayList(RefResult) = .empty;
        errdefer {
            for (out.items) |r| r.deinit(allocator);
            out.deinit(allocator);
        }

        var unique_inputs: usize = 0;
        var total_retained_bytes: usize = 0;

        for (paths) |p| {
            if (seen.contains(p.bytes)) continue;
            if (unique_inputs >= max_included_targets) {
                return error.QueryTooExpensive;
            }
            try seen.put(allocator, p.bytes, {});
            unique_inputs += 1;

            const resolved = engine.boundaries.resolve(allocator, p) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    try appendNotFound(allocator, &out, p);
                    continue;
                },
            };
            defer resolved.deinit(allocator);

            // Reject subpath aliases (e.g., `/a/x/0000` resolving to parent boundary `/a/x`)
            // so a small source document cannot amplify reads of a single large parent record.
            if (!std.mem.eql(u8, resolved.boundary_path.bytes, p.bytes)) {
                try appendNotFound(allocator, &out, p);
                continue;
            }

            // Secondary canonical deduplication by `(partition_id, boundary_path)` so no target
            // record is ever decoded or retained more than once.
            const resolved_key = try makeResolvedKey(allocator, resolved.partition_id, resolved.boundary_path.bytes);
            const gop = seen_resolved.getOrPut(allocator, resolved_key) catch |err| {
                allocator.free(resolved_key);
                return err;
            };
            if (gop.found_existing) {
                allocator.free(resolved_key);
                continue;
            }

            const rec_opt = try engine.getEnvelopeDirect(resolved.partition_id, resolved.boundary_path, snapshot_seq);
            if (rec_opt == null) {
                try appendNotFound(allocator, &out, p);
                continue;
            }
            const rec = rec_opt.?;

            if (rec.deleted) {
                rec.deinit(allocator);
                try appendNotFound(allocator, &out, p);
                continue;
            }

            if (auth) |ctx| {
                if (!engine.rls.canGet(resolved.boundary_path, ctx, rec.payload, engine.membership)) {
                    rec.deinit(allocator);
                    // Report `.not_found` identically to absent/deleted targets so `include_refs`
                    // cannot act as an existence oracle for protected records (CWE-203).
                    try appendNotFound(allocator, &out, p);
                    continue;
                }
            }

            const rec_bytes = estimateRecordBytes(rec);
            const next_total = total_retained_bytes +| rec_bytes;
            if (next_total > max_included_bytes) {
                rec.deinit(allocator);
                return error.QueryTooExpensive;
            }

            const cloned_path = p.clone(allocator) catch |err| {
                rec.deinit(allocator);
                return err;
            };
            out.append(allocator, .{
                .path = cloned_path,
                .status = .ok,
                .record = rec,
            }) catch |err| {
                cloned_path.deinit(allocator);
                rec.deinit(allocator);
                return err;
            };
            total_retained_bytes = next_total;
        }

        return out.toOwnedSlice(allocator);
    }

    pub fn resolveIncludedRefs(
        allocator: Allocator,
        engine: *const PartitionEngine,
        records: []const RecordEnvelope,
        include_fields: []const []const u8,
        auth: ?AuthContext,
        snapshot_seq: ?u64,
    ) anyerror![]RefResult {
        if (include_fields.len == 0 or records.len == 0) {
            return allocator.alloc(RefResult, 0);
        }

        var seen_raw: std.StringHashMapUnmanaged(void) = .empty;
        defer seen_raw.deinit(allocator);

        var target_paths: std.ArrayList(Path) = .empty;
        defer target_paths.deinit(allocator);

        for (records) |rec| {
            for (include_fields) |fname| {
                const fv = partition.index_manager.getFieldByName(rec.payload, fname);
                switch (fv) {
                    .reference => |p| {
                        if (!seen_raw.contains(p.bytes)) {
                            if (target_paths.items.len >= max_included_targets) {
                                return error.QueryTooExpensive;
                            }
                            try seen_raw.put(allocator, p.bytes, {});
                            try target_paths.append(allocator, p);
                        }
                    },
                    .array => |arr| {
                        for (arr) |elem| {
                            if (elem == .reference) {
                                const p = elem.reference;
                                if (!seen_raw.contains(p.bytes)) {
                                    if (target_paths.items.len >= max_included_targets) {
                                        return error.QueryTooExpensive;
                                    }
                                    try seen_raw.put(allocator, p.bytes, {});
                                    try target_paths.append(allocator, p);
                                }
                            }
                        }
                    },
                    else => {},
                }
            }
        }

        return getMany(allocator, engine, target_paths.items, auth, snapshot_seq);
    }

    pub fn freeResults(allocator: Allocator, results: []RefResult) void {
        for (results) |r| r.deinit(allocator);
        allocator.free(results);
    }
};

test "security.ref_resolver: subpath aliases rejected, target cap > 256 and byte cap > 4 MiB return QueryTooExpensive" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(8081);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ref_sec_test", .{});
    defer lsm.close();

    // Auto-boundaries: `/a/x/0000` resolves boundary_path to `/a/x` (depth-2 auto boundary).
    var boundaries = model.BoundaryRegistry.initAuto(testing.allocator);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // 1. Seed a large ~220 KiB record at `/a/x`.
    const big_blob = try testing.allocator.alloc(u8, 220 * 1024);
    defer testing.allocator.free(big_blob);
    @memset(big_blob, 'X');

    const big_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "blob", .value = .{ .string = big_blob } },
    });
    defer big_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-ax",
        .op = .set,
        .path = try Path.parse("/a/x"),
        .payload = big_doc,
    }, null)).deinit(testing.allocator);

    // 1a. Subpath aliases `/a/x/0000`, `/a/x/0001` MUST be rejected as `.not_found` (never loading `/a/x`),
    //     while exact `/a/x` resolves `.ok`.
    {
        const res = try RefResolver.getMany(
            testing.allocator,
            &pe,
            &.{
                try Path.parse("/a/x/0000"),
                try Path.parse("/a/x/0001"),
                try Path.parse("/a/x"),
            },
            null,
            null,
        );
        defer RefResolver.freeResults(testing.allocator, res);
        try testing.expectEqual(@as(usize, 3), res.len);
        try testing.expectEqual(RefStatus.not_found, res[0].status);
        try testing.expect(res[0].record == null);
        try testing.expectEqual(RefStatus.not_found, res[1].status);
        try testing.expect(res[1].record == null);
        try testing.expectEqual(RefStatus.ok, res[2].status);
        try testing.expect(res[2].record != null);
    }

    // 2. Exceeding `max_included_targets` (257 distinct paths) MUST fail immediately with `error.QueryTooExpensive`
    //    in both `getMany` and `resolveIncludedRefs`.
    {
        var path_bufs: [max_included_targets + 1][32]u8 = undefined;
        var raw_paths: [max_included_targets + 1]Path = undefined;
        var ref_vals: [max_included_targets + 1]Value = undefined;
        for (0..max_included_targets + 1) |i| {
            const s = try std.fmt.bufPrint(&path_bufs[i], "/a/x/{d:0>4}", .{i});
            raw_paths[i] = try Path.parse(s);
            ref_vals[i] = .{ .reference = raw_paths[i] };
        }

        try testing.expectError(
            error.QueryTooExpensive,
            RefResolver.getMany(testing.allocator, &pe, &raw_paths, null, null),
        );

        const src_payload = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "links", .value = .{ .array = &ref_vals } },
        });
        defer src_payload.deinit(testing.allocator);
        const src_env = RecordEnvelope{
            .partition_id = "a",
            .path = try Path.parse("/a/src"),
            .revision = 1,
            .generation = 1,
            .deleted = false,
            .payload = src_payload,
        };
        try testing.expectError(
            error.QueryTooExpensive,
            RefResolver.resolveIncludedRefs(testing.allocator, &pe, &.{src_env}, &.{"links"}, null, null),
        );
    }

    // 3. Exceeding `max_included_bytes` (4 MiB) across 20 distinct 220 KiB records (~4.4 MiB)
    //    MUST return `error.QueryTooExpensive` even though 20 <= max_included_targets (256).
    {
        var target_bufs: [20][32]u8 = undefined;
        var target_paths: [20]Path = undefined;
        for (0..20) |i| {
            const pstr = try std.fmt.bufPrint(&target_bufs[i], "/b/doc{d:0>2}", .{i});
            target_paths[i] = try Path.parse(pstr);
            var mbuf: [32]u8 = undefined;
            const mstr = try std.fmt.bufPrint(&mbuf, "seed-b-{d}", .{i});
            (try pe.mutate(.{
                .client_id = "c1",
                .mutation_id = mstr,
                .op = .set,
                .path = target_paths[i],
                .payload = big_doc,
            }, null)).deinit(testing.allocator);
        }

        try testing.expectError(
            error.QueryTooExpensive,
            RefResolver.getMany(testing.allocator, &pe, &target_paths, null, null),
        );
    }
}
