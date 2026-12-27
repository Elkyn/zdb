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

/// Depth-1 batch reference resolver (`getMany`):
/// - Deduplicates target paths (preserving first-seen order)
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

        var out: std.ArrayList(RefResult) = .empty;
        errdefer {
            for (out.items) |r| r.deinit(allocator);
            out.deinit(allocator);
        }

        for (paths) |p| {
            if (seen.contains(p.bytes)) continue;
            try seen.put(allocator, p.bytes, {});

            const cloned_path = try p.clone(allocator);
            errdefer cloned_path.deinit(allocator);

            const resolved = engine.boundaries.resolve(allocator, p) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    try out.append(allocator, .{
                        .path = cloned_path,
                        .status = .not_found,
                        .record = null,
                    });
                    continue;
                },
            };
            defer resolved.deinit(allocator);

            const rec_opt = try engine.getEnvelopeDirect(resolved.partition_id, resolved.boundary_path, snapshot_seq);
            if (rec_opt == null) {
                try out.append(allocator, .{
                    .path = cloned_path,
                    .status = .not_found,
                    .record = null,
                });
                continue;
            }
            const rec = rec_opt.?;
            errdefer rec.deinit(allocator);

            if (rec.deleted) {
                rec.deinit(allocator);
                try out.append(allocator, .{
                    .path = cloned_path,
                    .status = .not_found,
                    .record = null,
                });
                continue;
            }

            if (auth) |ctx| {
                if (!engine.rls.canGet(resolved.boundary_path, ctx, rec.payload, engine.membership)) {
                    rec.deinit(allocator);
                    // Report `.not_found` identically to absent/deleted targets so `include_refs`
                    // cannot act as an existence oracle for protected records (CWE-203).
                    try out.append(allocator, .{
                        .path = cloned_path,
                        .status = .not_found,
                        .record = null,
                    });
                    continue;
                }
            }

            try out.append(allocator, .{
                .path = cloned_path,
                .status = .ok,
                .record = rec,
            });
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

        var target_paths: std.ArrayList(Path) = .empty;
        defer target_paths.deinit(allocator);

        for (records) |rec| {
            for (include_fields) |fname| {
                const fv = partition.index_manager.getFieldByName(rec.payload, fname);
                switch (fv) {
                    .reference => |p| try target_paths.append(allocator, p),
                    .array => |arr| {
                        for (arr) |elem| {
                            if (elem == .reference) {
                                try target_paths.append(allocator, elem.reference);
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
