const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const geo = @import("geo.zig");

const Path = model.Path;
const Value = model.Value;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const storage_codec = codec.storage_codec;
const WriteBatch = storage.WriteBatch;
const LsmEngine = storage.LsmEngine;

pub const IndexManagerError = error{
    DuplicateIndexId,
    InvalidIndexDef,
    IndexNotFound,
    ArrayIndexLimitExceeded,
    TypeMismatch,
    OutOfMemory,
};
pub const IndexError = IndexManagerError;

/// Looks up a field by exact key first, then falls back to `.`-delimited nested object traversal.
pub fn getFieldByName(doc: Value, name: []const u8) Value {
    if (doc != .object) return .absent;
    const direct = doc.getField(name);
    if (direct != .absent) return direct;

    if (std.mem.findScalar(u8, name, '.') == null) return .absent;

    var cur: Value = doc;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |seg| {
        if (cur != .object) return .absent;
        cur = cur.getField(seg);
        if (cur == .absent) return .absent;
    }
    return cur;
}

const OwnedIndexDef = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    kind: IndexKind,
    fields: []IndexField,
    state: IndexState,
    max_array_index_elements: usize,
    vector_dims: u32 = 0,
    vector_metric: model.VectorMetric = .cosine,
    vector_m: u16 = model.default_vector_m,
    vector_ef_construction: u16 = model.default_vector_ef_construction,
    geo_curve: model.GeoCurve = .hilbert64,
    geo_min_level: u8 = model.default_geo_min_level,
    geo_max_level: u8 = model.default_geo_max_level,
    collection_group: bool = false,

    fn fromDef(allocator: Allocator, def: IndexDef) Allocator.Error!OwnedIndexDef {
        const name = try allocator.dupe(u8, def.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, def.collection_pattern);
        errdefer allocator.free(pat);
        const fields = try allocator.alloc(IndexField, def.fields.len);
        var init_count: usize = 0;
        errdefer {
            for (fields[0..init_count]) |f| allocator.free(f.name);
            allocator.free(fields);
        }
        for (def.fields, 0..) |f, i| {
            fields[i] = .{
                .name = try allocator.dupe(u8, f.name),
                .direction = f.direction,
            };
            init_count += 1;
        }
        return .{
            .id = def.id,
            .name = name,
            .collection_pattern = pat,
            .kind = def.kind,
            .fields = fields,
            .state = def.state,
            .max_array_index_elements = def.max_array_index_elements,
            .vector_dims = def.vector_dims,
            .vector_metric = def.vector_metric,
            .vector_m = def.vector_m,
            .vector_ef_construction = def.vector_ef_construction,
            .geo_curve = def.geo_curve,
            .geo_min_level = def.geo_min_level,
            .geo_max_level = def.geo_max_level,
            .collection_group = def.collection_group,
        };
    }

    fn deinit(self: OwnedIndexDef, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }

    pub fn asView(self: *const OwnedIndexDef) IndexDef {
        return .{
            .id = self.id,
            .name = self.name,
            .collection_pattern = self.collection_pattern,
            .kind = self.kind,
            .fields = self.fields,
            .state = self.state,
            .max_array_index_elements = self.max_array_index_elements,
            .vector_dims = self.vector_dims,
            .vector_metric = self.vector_metric,
            .vector_m = self.vector_m,
            .vector_ef_construction = self.vector_ef_construction,
            .geo_curve = self.geo_curve,
            .geo_min_level = self.geo_min_level,
            .geo_max_level = self.geo_max_level,
            .collection_group = self.collection_group,
        };
    }
};

/// Explicit secondary index registry & atomic `0x02` index entry generator.
pub const IndexManager = struct {
    allocator: Allocator,
    indexes: std.ArrayList(OwnedIndexDef) = .empty,
    catalog_generation: u64 = 0,

    // Metrics
    total_writes: u64 = 0,
    total_entries_put: u64 = 0,
    total_entries_deleted: u64 = 0,

    pub fn init(allocator: Allocator) IndexManager {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *IndexManager) void {
        for (self.indexes.items) |idx| idx.deinit(self.allocator);
        self.indexes.deinit(self.allocator);
    }

    pub fn catalogGeneration(self: *const IndexManager) u64 {
        return self.catalog_generation;
    }

    pub fn validateDef(def: IndexDef) IndexError!void {
        if (def.id == 0 or def.name.len == 0 or def.collection_pattern.len == 0) {
            return error.InvalidIndexDef;
        }
        if (def.collection_group) {
            if (def.kind == .vector or def.kind == .fulltext) {
                return error.InvalidIndexDef;
            }
            if (BoundaryRegistry.extractCollectionGroupId(def.collection_pattern) == null) {
                return error.InvalidIndexDef;
            }
        } else {
            if (std.mem.startsWith(u8, def.collection_pattern, "**/")) {
                return error.InvalidIndexDef;
            }
        }
        if (def.kind != .fulltext and !(def.kind == .scalar and def.collection_group) and def.fields.len == 0) {
            return error.InvalidIndexDef;
        }
        for (def.fields) |f| {
            if (f.name.len == 0) return error.InvalidIndexDef;
        }
        if (def.kind == .array_contains and def.fields.len != 1) {
            return error.InvalidIndexDef;
        }
        if (def.kind == .vector) {
            if (def.fields.len != 1 or def.fields[0].name.len == 0) return error.InvalidIndexDef;
            if (def.vector_dims == 0 or def.vector_dims > model.max_vector_dimensions) return error.InvalidIndexDef;
        }
        if (def.kind == .geo) {
            if (def.fields.len == 0 or def.fields.len > 9) return error.InvalidIndexDef;
            if (def.fields[def.fields.len - 1].name.len == 0 or def.fields[def.fields.len - 1].direction != .asc) return error.InvalidIndexDef;
            if (def.geo_min_level < 1 or def.geo_max_level > 30 or def.geo_min_level > def.geo_max_level) return error.InvalidIndexDef;
        }
    }

    pub fn addIndex(self: *IndexManager, def: IndexDef) IndexManagerError!void {
        try validateDef(def);
        for (self.indexes.items) |existing| {
            if (existing.id == def.id) return error.DuplicateIndexId;
        }
        const owned = try OwnedIndexDef.fromDef(self.allocator, def);
        errdefer owned.deinit(self.allocator);
        try self.indexes.append(self.allocator, owned);
        self.catalog_generation += 1;
    }

    pub fn syncFromSchemaRegistry(self: *IndexManager, schemas: *const SchemaRegistry) IndexManagerError!void {
        for (schemas.indexes.items) |def| {
            var found = false;
            for (self.indexes.items) |existing| {
                if (existing.id == def.id) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                try self.addIndex(def);
            }
        }
    }

    pub fn setIndexState(self: *IndexManager, index_id: u32, state: IndexState) error{IndexNotFound}!void {
        for (self.indexes.items) |*idx| {
            if (idx.id == index_id) {
                if (idx.state != state) {
                    idx.state = state;
                    self.catalog_generation += 1;
                }
                return;
            }
        }
        return error.IndexNotFound;
    }

    pub fn removeIndex(self: *IndexManager, index_id: u32) bool {
        for (self.indexes.items, 0..) |idx, i| {
            if (idx.id == index_id) {
                idx.deinit(self.allocator);
                _ = self.indexes.orderedRemove(i);
                self.catalog_generation += 1;
                return true;
            }
        }
        return false;
    }

    pub fn getIndex(self: *const IndexManager, index_id: u32) ?IndexDef {
        for (self.indexes.items) |*idx| {
            if (idx.id == index_id) return idx.asView();
        }
        return null;
    }

    /// Returns a deterministic, monotonic, unused non-zero `u32` index ID.
    pub fn nextAutoIndexId(self: *const IndexManager) u32 {
        var max_id: u32 = 0;
        for (self.indexes.items) |idx| {
            if (idx.id > max_id) max_id = idx.id;
        }
        if (max_id < std.math.maxInt(u32)) {
            return max_id + 1;
        }
        var candidate: u32 = 1;
        while (candidate < std.math.maxInt(u32)) : (candidate += 1) {
            if (self.getIndex(candidate) == null) return candidate;
        }
        return std.math.maxInt(u32);
    }

    /// Finds an active (non-`.dropping`) index structurally matching `def`
    /// (`collection_pattern`, `kind`, and ordered `fields` with directions) so
    /// `ensureIndex` operations can be idempotent regardless of `id` or `name`.
    pub fn findMatchingIndex(self: *const IndexManager, def: IndexDef) ?IndexDef {
        for (self.indexes.items) |*idx| {
            if (idx.state == .dropping) continue;
            if (idx.kind != def.kind) continue;
            if (idx.collection_group != def.collection_group) continue;
            if (!std.mem.eql(u8, idx.collection_pattern, def.collection_pattern)) continue;
            if (idx.fields.len != def.fields.len) continue;
            var all_match = true;
            for (idx.fields, def.fields) |ef, df| {
                if (!std.mem.eql(u8, ef.name, df.name) or ef.direction != df.direction) {
                    all_match = false;
                    break;
                }
            }
            if (!all_match) continue;
            if (idx.kind == .vector) {
                if (idx.vector_dims != def.vector_dims or
                    idx.vector_metric != def.vector_metric or
                    idx.vector_m != def.vector_m or
                    idx.vector_ef_construction != def.vector_ef_construction) continue;
            }
            if (idx.kind == .array_contains) {
                if (idx.max_array_index_elements != def.max_array_index_elements) continue;
            }
            if (idx.kind == .geo) {
                if (idx.geo_curve != def.geo_curve or idx.geo_min_level != def.geo_min_level or idx.geo_max_level != def.geo_max_level) continue;
            }
            return idx.asView();
        }
        return null;
    }

    /// Finds an active (non-`.dropping`) index by exact name.
    pub fn findIndexByName(self: *const IndexManager, name: []const u8) ?IndexDef {
        for (self.indexes.items) |*idx| {
            if (idx.state == .dropping) continue;
            if (std.mem.eql(u8, idx.name, name)) return idx.asView();
        }
        return null;
    }

    pub fn listIndexesAlloc(self: *const IndexManager, allocator: Allocator) Allocator.Error![]IndexDef {
        const out = try allocator.alloc(IndexDef, self.indexes.items.len);
        for (self.indexes.items, 0..) |*idx, i| {
            out[i] = idx.asView();
        }
        return out;
    }

    pub const catalog_partition_id = "__catalog__";
    const index_def_meta_prefix = "index_def:";
    const index_def_meta_end = "index_def;";
    const index_def_codec_version: u8 = 1;
    const index_def_codec_version_v2: u8 = 2;
    const index_def_codec_version_v3: u8 = 3;

    /// Serializes an `IndexDef` into a versioned binary catalog record (`v1`/`v2`/`v3`).
    pub fn encodeIndexDefAlloc(allocator: Allocator, def: IndexDef) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        const use_v3 = (def.kind == .geo) or def.collection_group;
        const ver: u8 = if (use_v3)
            index_def_codec_version_v3
        else if (def.kind == .vector)
            index_def_codec_version_v2
        else
            index_def_codec_version;
        try buf.append(allocator, ver);
        var hdr: [10]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], def.id, .little);
        hdr[4] = @backingInt(def.kind);
        hdr[5] = @backingInt(def.state);
        std.mem.writeInt(u32, hdr[6..10], @intCast(def.max_array_index_elements), .little);
        try buf.appendSlice(allocator, &hdr);

        var len4: [4]u8 = undefined;
        std.mem.writeInt(u32, &len4, @intCast(def.name.len), .little);
        try buf.appendSlice(allocator, &len4);
        try buf.appendSlice(allocator, def.name);

        std.mem.writeInt(u32, &len4, @intCast(def.collection_pattern.len), .little);
        try buf.appendSlice(allocator, &len4);
        try buf.appendSlice(allocator, def.collection_pattern);

        std.mem.writeInt(u32, &len4, @intCast(def.fields.len), .little);
        try buf.appendSlice(allocator, &len4);
        for (def.fields) |f| {
            std.mem.writeInt(u32, &len4, @intCast(f.name.len), .little);
            try buf.appendSlice(allocator, &len4);
            try buf.appendSlice(allocator, f.name);
            try buf.append(allocator, @backingInt(f.direction));
        }

        if (ver == index_def_codec_version_v2) {
            var vmeta: [9]u8 = undefined;
            std.mem.writeInt(u32, vmeta[0..4], def.vector_dims, .little);
            vmeta[4] = @backingInt(def.vector_metric);
            std.mem.writeInt(u16, vmeta[5..7], def.vector_m, .little);
            std.mem.writeInt(u16, vmeta[7..9], def.vector_ef_construction, .little);
            try buf.appendSlice(allocator, &vmeta);
        } else if (ver == index_def_codec_version_v3) {
            var meta_flags: u8 = 0;
            if (def.kind == .vector) meta_flags |= 0x01;
            if (def.kind == .geo) meta_flags |= 0x02;
            if (def.collection_group) meta_flags |= 0x04;
            try buf.append(allocator, meta_flags);
            if ((meta_flags & 0x01) != 0) {
                var vmeta: [9]u8 = undefined;
                std.mem.writeInt(u32, vmeta[0..4], def.vector_dims, .little);
                vmeta[4] = @backingInt(def.vector_metric);
                std.mem.writeInt(u16, vmeta[5..7], def.vector_m, .little);
                std.mem.writeInt(u16, vmeta[7..9], def.vector_ef_construction, .little);
                try buf.appendSlice(allocator, &vmeta);
            }
            if ((meta_flags & 0x02) != 0) {
                try buf.appendSlice(allocator, &.{ @backingInt(def.geo_curve), def.geo_min_level, def.geo_max_level });
            }
        }

        return buf.toOwnedSlice(allocator);
    }

    fn decodeOwnedIndexDef(allocator: Allocator, raw: []const u8) error{ CorruptCatalog, OutOfMemory }!OwnedIndexDef {
        if (raw.len < 1 + 10 + 12) return error.CorruptCatalog;
        const ver = raw[0];
        if (ver != index_def_codec_version and ver != index_def_codec_version_v2 and ver != index_def_codec_version_v3) return error.CorruptCatalog;
        var pos: usize = 1;

        const id = std.mem.readInt(u32, raw[pos..][0..4], .little);
        const kind = std.enums.fromInt(IndexKind, raw[pos + 4]) orelse return error.CorruptCatalog;
        const state = std.enums.fromInt(IndexState, raw[pos + 5]) orelse return error.CorruptCatalog;
        const max_arr = std.mem.readInt(u32, raw[pos + 6 ..][0..4], .little);
        pos += 10;

        if (@as(u64, pos) + 4 > raw.len) return error.CorruptCatalog;
        const name_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (@as(u64, pos) + @as(u64, name_len) > raw.len) return error.CorruptCatalog;
        const name = try allocator.dupe(u8, raw[pos .. pos + name_len]);
        errdefer allocator.free(name);
        pos += name_len;

        if (@as(u64, pos) + 4 > raw.len) return error.CorruptCatalog;
        const pat_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (@as(u64, pos) + @as(u64, pat_len) > raw.len) return error.CorruptCatalog;
        const pat = try allocator.dupe(u8, raw[pos .. pos + pat_len]);
        errdefer allocator.free(pat);
        pos += pat_len;

        if (@as(u64, pos) + 4 > raw.len) return error.CorruptCatalog;
        const fcount = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (@as(u64, fcount) * 5 > raw.len - pos) return error.CorruptCatalog;

        const fields = try allocator.alloc(IndexField, fcount);
        var init_n: usize = 0;
        errdefer {
            for (fields[0..init_n]) |f| allocator.free(f.name);
            allocator.free(fields);
        }

        for (0..fcount) |i| {
            if (@as(u64, pos) + 4 > raw.len) return error.CorruptCatalog;
            const flen = std.mem.readInt(u32, raw[pos..][0..4], .little);
            pos += 4;
            if (@as(u64, pos) + @as(u64, flen) + 1 > raw.len) return error.CorruptCatalog;
            const fname = try allocator.dupe(u8, raw[pos .. pos + flen]);
            pos += flen;
            const dir = std.enums.fromInt(SortDirection, raw[pos]) orelse {
                allocator.free(fname);
                return error.CorruptCatalog;
            };
            pos += 1;
            fields[i] = .{ .name = fname, .direction = dir };
            init_n += 1;
        }

        var vector_dims: u32 = 0;
        var vector_metric: model.VectorMetric = .cosine;
        var vector_m: u16 = model.default_vector_m;
        var vector_ef_construction: u16 = model.default_vector_ef_construction;
        var geo_curve: model.GeoCurve = .hilbert64;
        var geo_min_level: u8 = model.default_geo_min_level;
        var geo_max_level: u8 = model.default_geo_max_level;
        var collection_group: bool = false;
        if (ver == index_def_codec_version_v2) {
            if (@as(u64, pos) + 9 > raw.len) return error.CorruptCatalog;
            vector_dims = std.mem.readInt(u32, raw[pos..][0..4], .little);
            vector_metric = std.enums.fromInt(model.VectorMetric, raw[pos + 4]) orelse return error.CorruptCatalog;
            vector_m = std.mem.readInt(u16, raw[pos + 5 ..][0..2], .little);
            vector_ef_construction = std.mem.readInt(u16, raw[pos + 7 ..][0..2], .little);
            pos += 9;
        } else if (ver == index_def_codec_version_v3) {
            if (pos >= raw.len) return error.CorruptCatalog;
            const meta_flags = raw[pos];
            pos += 1;
            collection_group = (meta_flags & 0x04) != 0;
            if ((meta_flags & 0x01) != 0) {
                if (@as(u64, pos) + 9 > raw.len) return error.CorruptCatalog;
                vector_dims = std.mem.readInt(u32, raw[pos..][0..4], .little);
                vector_metric = std.enums.fromInt(model.VectorMetric, raw[pos + 4]) orelse return error.CorruptCatalog;
                vector_m = std.mem.readInt(u16, raw[pos + 5 ..][0..2], .little);
                vector_ef_construction = std.mem.readInt(u16, raw[pos + 7 ..][0..2], .little);
                pos += 9;
            }
            if ((meta_flags & 0x02) != 0) {
                if (@as(u64, pos) + 3 > raw.len) return error.CorruptCatalog;
                geo_curve = std.enums.fromInt(model.GeoCurve, raw[pos]) orelse return error.CorruptCatalog;
                geo_min_level = raw[pos + 1];
                geo_max_level = raw[pos + 2];
                pos += 3;
            }
        }

        if (pos != raw.len) return error.CorruptCatalog;
        return .{
            .id = id,
            .name = name,
            .collection_pattern = pat,
            .kind = kind,
            .fields = fields,
            .state = state,
            .max_array_index_elements = if (max_arr > 0) max_arr else model.default_max_array_index_elements,
            .vector_dims = vector_dims,
            .vector_metric = vector_metric,
            .vector_m = if (vector_m > 0) vector_m else model.default_vector_m,
            .vector_ef_construction = if (vector_ef_construction > 0) vector_ef_construction else model.default_vector_ef_construction,
            .geo_curve = geo_curve,
            .geo_min_level = if (geo_min_level > 0) geo_min_level else model.default_geo_min_level,
            .geo_max_level = if (geo_max_level > 0) geo_max_level else model.default_geo_max_level,
            .collection_group = collection_group,
        };
    }

    pub fn stageIndexDef(self: *const IndexManager, wb: *WriteBatch, def: IndexDef) Allocator.Error!void {
        _ = self;
        var meta_name_buf: [index_def_meta_prefix.len + 10]u8 = undefined;
        const meta_name = std.fmt.bufPrint(&meta_name_buf, "{s}{d:0>10}", .{ index_def_meta_prefix, def.id }) catch unreachable;
        const key = try storage_codec.encodeMetaKey(wb.allocator, catalog_partition_id, meta_name);
        errdefer wb.allocator.free(key);
        const encoded = try encodeIndexDefAlloc(wb.allocator, def);
        errdefer wb.allocator.free(encoded);
        try wb.putOwned(key, encoded);
    }

    pub fn stageDeleteIndexDef(self: *const IndexManager, wb: *WriteBatch, index_id: u32) Allocator.Error!void {
        _ = self;
        var meta_name_buf: [index_def_meta_prefix.len + 10]u8 = undefined;
        const meta_name = std.fmt.bufPrint(&meta_name_buf, "{s}{d:0>10}", .{ index_def_meta_prefix, index_id }) catch unreachable;
        const key = try storage_codec.encodeMetaKey(wb.allocator, catalog_partition_id, meta_name);
        errdefer wb.allocator.free(key);
        try wb.deleteOwned(key);
    }

    /// Durably persists a full `IndexDef` under `0x05 | "__catalog__" | "index_def:<id>"`
    /// so dynamically registered indexes survive restarts, crashes, and GCS backup/restore.
    pub fn persistIndexDef(
        self: *const IndexManager,
        lsm: *LsmEngine,
        def: IndexDef,
        sync: bool,
    ) anyerror!u64 {
        const meta_name = try std.fmt.allocPrint(self.allocator, "{s}{d:0>10}", .{ index_def_meta_prefix, def.id });
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, catalog_partition_id, meta_name);
        defer self.allocator.free(key);
        const encoded = try encodeIndexDefAlloc(self.allocator, def);
        defer self.allocator.free(encoded);
        return lsm.applyBatch(&.{.{ .key = key, .value = encoded }}, &.{}, sync);
    }

    /// Durably removes a persisted `IndexDef` from the `0x05` catalog.
    pub fn deletePersistedIndexDef(
        self: *const IndexManager,
        lsm: *LsmEngine,
        index_id: u32,
        sync: bool,
    ) anyerror!u64 {
        const meta_name = try std.fmt.allocPrint(self.allocator, "{s}{d:0>10}", .{ index_def_meta_prefix, index_id });
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, catalog_partition_id, meta_name);
        defer self.allocator.free(key);
        return lsm.applyBatch(&.{.{ .key = key, .value = &.{}, .is_tombstone = true }}, &.{}, sync);
    }

    /// Loads all durably persisted `IndexDef` catalog entries from `0x05 | "__catalog__" | "index_def:*"`.
    pub fn loadPersistedIndexes(
        self: *IndexManager,
        lsm: *const LsmEngine,
        snapshot_seq: ?u64,
    ) anyerror!void {
        const start_key = try storage_codec.encodeMetaKey(self.allocator, catalog_partition_id, index_def_meta_prefix);
        defer self.allocator.free(start_key);
        const end_key = try storage_codec.encodeMetaKey(self.allocator, catalog_partition_id, index_def_meta_end);
        defer self.allocator.free(end_key);

        var it = try lsm.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        while (try it.next()) |kv| {
            const owned = decodeOwnedIndexDef(self.allocator, kv.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.CorruptCatalog => {
                    std.log.warn("zdb: skipping corrupt persisted index catalog entry: {s}", .{@errorName(err)});
                    continue;
                },
            };
            validateDef(owned.asView()) catch |err| {
                std.log.warn("zdb: skipping invalid persisted index catalog entry id={d} name='{s}': {s}", .{ owned.id, owned.name, @errorName(err) });
                owned.deinit(self.allocator);
                continue;
            };
            var replaced = false;
            for (self.indexes.items) |*existing| {
                if (existing.id == owned.id) {
                    existing.deinit(self.allocator);
                    existing.* = owned;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                errdefer owned.deinit(self.allocator);
                try self.indexes.append(self.allocator, owned);
            }
            self.catalog_generation += 1;
        }
    }

    /// Persists `index_state:<index_id>` under `0x05 | partition_id | meta_key`.
    pub fn persistIndexState(
        self: *IndexManager,
        lsm: *LsmEngine,
        partition_id: []const u8,
        index_id: u32,
        state: IndexState,
    ) anyerror!u64 {
        try self.setIndexState(index_id, state);
        const meta_name = try std.fmt.allocPrint(self.allocator, "index_state:{d}", .{index_id});
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_name);
        defer self.allocator.free(key);
        const val = [1]u8{@backingInt(state)};
        return lsm.applyBatch(&.{.{ .key = key, .value = &val }}, &.{}, true);
    }

    pub fn loadIndexStates(
        self: *IndexManager,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        snapshot_seq: ?u64,
    ) anyerror!void {
        for (self.indexes.items) |*idx| {
            const meta_name = try std.fmt.allocPrint(self.allocator, "index_state:{d}", .{idx.id});
            defer self.allocator.free(meta_name);
            const key = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_name);
            defer self.allocator.free(key);
            if (try lsm.getWithAllocator(self.allocator, key, snapshot_seq)) |raw| {
                defer self.allocator.free(raw);
                if (raw.len >= 1) {
                    if (std.enums.fromInt(IndexState, raw[0])) |st| {
                        if (idx.state != st) {
                            idx.state = st;
                            self.catalog_generation += 1;
                        }
                    }
                }
            }
        }
    }

    pub fn indexEntriesPerWrite(self: *const IndexManager) f64 {
        if (self.total_writes == 0) return 0.0;
        const total_ops = self.total_entries_put + self.total_entries_deleted;
        return @as(f64, @floatFromInt(total_ops)) / @as(f64, @floatFromInt(self.total_writes));
    }

    /// Generates `0x02` encoded keys for a single record against a single `IndexDef`.
    /// Omits records where any indexed scalar field is `.absent`.
    pub fn buildRecordIndexKeys(
        allocator: Allocator,
        partition_id: []const u8,
        record_path: Path,
        doc_opt: ?Value,
        def: IndexDef,
    ) anyerror![][]u8 {
        const doc = doc_opt orelse return try allocator.alloc([]u8, 0);
        if (doc != .object) return try allocator.alloc([]u8, 0);

        switch (def.kind) {
            .fulltext, .vector => return try allocator.alloc([]u8, 0),
            .scalar, .composite => {
                if (def.fields.len == 0) {
                    if (!def.collection_group) return try allocator.alloc([]u8, 0);
                    // Pure collection-group presence index: 0x02 | pid | index_id | enc_bytes(path)
                    const key = try storage_codec.encodeIndexKey(allocator, partition_id, def.id, &.{}, record_path);
                    errdefer allocator.free(key);
                    const out = try allocator.alloc([]u8, 1);
                    out[0] = key;
                    return out;
                }
                const comps = try allocator.alloc(storage_codec.IndexKeyComponent, def.fields.len);
                defer allocator.free(comps);

                for (def.fields, 0..) |f, i| {
                    const fv = getFieldByName(doc, f.name);
                    if (fv == .absent) {
                        return try allocator.alloc([]u8, 0);
                    }
                    comps[i] = .{ .value = fv, .direction = f.direction };
                }

                const key = try storage_codec.encodeIndexKey(allocator, partition_id, def.id, comps, record_path);
                errdefer allocator.free(key);
                const out = try allocator.alloc([]u8, 1);
                out[0] = key;
                return out;
            },
            .geo => {
                if (def.fields.len == 0) return try allocator.alloc([]u8, 0);
                const prefix_len = def.fields.len - 1;
                const geo_field = def.fields[prefix_len];
                const geo_val = getFieldByName(doc, geo_field.name);
                const pt = geo.extractGeoPoint(geo_val) orelse return try allocator.alloc([]u8, 0);
                const comps = try allocator.alloc(storage_codec.IndexKeyComponent, prefix_len);
                defer allocator.free(comps);
                for (def.fields[0..prefix_len], 0..) |f, i| {
                    const fv = getFieldByName(doc, f.name);
                    if (fv == .absent) return try allocator.alloc([]u8, 0);
                    comps[i] = .{ .value = fv, .direction = f.direction };
                }
                const h64 = geo.hilbert64Encode(pt.lat, pt.lng);
                const key = try storage_codec.encodeGeoIndexKey(allocator, partition_id, def.id, comps, h64, record_path);
                errdefer allocator.free(key);
                const out = try allocator.alloc([]u8, 1);
                out[0] = key;
                return out;
            },
            .array_contains => {
                if (def.fields.len == 0) return try allocator.alloc([]u8, 0);
                const fv = getFieldByName(doc, def.fields[0].name);
                if (fv == .absent or fv == .null) return try allocator.alloc([]u8, 0);

                const elems = try model.extractBoundedArrayElements(allocator, fv, def.max_array_index_elements);
                defer allocator.free(elems);

                const out = try allocator.alloc([]u8, elems.len);
                var init_count: usize = 0;
                errdefer {
                    for (out[0..init_count]) |k| allocator.free(k);
                    allocator.free(out);
                }

                for (elems, 0..) |elem, i| {
                    const comp = [_]storage_codec.IndexKeyComponent{.{
                        .value = elem,
                        .direction = def.fields[0].direction,
                    }};
                    out[i] = try storage_codec.encodeIndexKey(allocator, partition_id, def.id, &comp, record_path);
                    init_count += 1;
                }
                return out;
            },
        }
    }

    /// Computes old-delete + new-insert `0x02` entries for a record transition and adds them to `batch`.
    /// Note: Indexes in `.dropping` state are skipped; `.ready` and `.building` receive live updates.
    pub fn stageRecordIndexUpdates(
        self: *IndexManager,
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        record_path: Path,
        old_doc_opt: ?Value,
        new_doc_opt: ?Value,
    ) anyerror!usize {
        var staged_count: usize = 0;
        var put_count: u64 = 0;
        var del_count: u64 = 0;

        for (self.indexes.items) |*idx| {
            if (idx.state == .dropping or idx.kind == .fulltext or idx.kind == .vector) continue;
            const matched = if (idx.collection_group)
                BoundaryRegistry.matchCollectionGroupPattern(idx.collection_pattern, record_path)
            else
                BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, record_path);
            if (!matched) continue;

            const def = idx.asView();
            const old_keys = try buildRecordIndexKeys(batch.allocator, partition_id, record_path, old_doc_opt, def);
            defer freeKeys(batch.allocator, old_keys);

            const new_keys = try buildRecordIndexKeys(batch.allocator, partition_id, record_path, new_doc_opt, def);
            defer freeKeys(batch.allocator, new_keys);

            if (old_keys.len *| new_keys.len <= 64) {
                for (old_keys, 0..) |ok, i| {
                    if (!containsKey(new_keys, ok)) {
                        try batch.deleteOwned(ok);
                        old_keys[i] = &.{};
                        staged_count += 1;
                        del_count += 1;
                    }
                }
                for (new_keys, 0..) |nk, i| {
                    if (!containsKey(old_keys, nk)) {
                        try batch.putOwned(nk, &.{});
                        new_keys[i] = &.{};
                        staged_count += 1;
                        put_count += 1;
                    }
                }
            } else {
                var new_set: std.StringHashMapUnmanaged(void) = .empty;
                defer new_set.deinit(allocator);
                try new_set.ensureTotalCapacity(allocator, @intCast(new_keys.len));
                for (new_keys) |nk| {
                    new_set.putAssumeCapacity(nk, {});
                }

                for (old_keys, 0..) |ok, i| {
                    if (!new_set.contains(ok)) {
                        try batch.deleteOwned(ok);
                        old_keys[i] = &.{};
                        staged_count += 1;
                        del_count += 1;
                    }
                }

                // Remaining non-empty slices in `old_keys` are exactly the unchanged keys
                // (every deleted `ok` was already absent from `new_keys`).
                var old_set: std.StringHashMapUnmanaged(void) = .empty;
                defer old_set.deinit(allocator);
                var retained_old: usize = 0;
                for (old_keys) |ok| {
                    if (ok.len > 0) retained_old += 1;
                }
                if (retained_old > 0) {
                    try old_set.ensureTotalCapacity(allocator, @intCast(retained_old));
                    for (old_keys) |ok| {
                        if (ok.len > 0) old_set.putAssumeCapacity(ok, {});
                    }
                }

                for (new_keys, 0..) |nk, i| {
                    if (!old_set.contains(nk)) {
                        try batch.putOwned(nk, &.{});
                        new_keys[i] = &.{};
                        staged_count += 1;
                        put_count += 1;
                    }
                }
            }
        }

        self.total_writes += 1;
        self.total_entries_put += put_count;
        self.total_entries_deleted += del_count;
        return staged_count;
    }

    /// Allocation-free skip over an order-preserving `encodeBytes` sequence (`0x00 0x00` terminated,
    /// `0x00 0xFF` escaped), supporting both ASC (`invert = false`) and DESC (`invert = true`, XOR `0xFF`).
    pub fn skipEncodedBytesDirected(
        input: []const u8,
        pos: *usize,
        invert: bool,
    ) storage_codec.StorageCodecError!void {
        const mask: u8 = if (invert) 0xFF else 0x00;
        var i = pos.*;
        while (i < input.len) {
            const rel = std.mem.findScalar(u8, input[i..], mask) orelse return error.UnexpectedEof;
            const found = i + rel;
            if (found + 1 >= input.len) return error.UnexpectedEof;
            const next = input[found + 1] ^ mask;
            if (next == 0x00) {
                pos.* = found + 2;
                return;
            } else if (next == 0xFF) {
                i = found + 2;
            } else {
                return error.InvalidEncoding;
            }
        }
        return error.UnexpectedEof;
    }

    /// Allocation-free skip over a single `storage_codec.encodeKeyValueDirected` component
    /// (supporting all `KeyValueTag` types in both `.asc` and `.desc` directions without XOR copying).
    pub fn skipKeyValueDirected(
        input: []const u8,
        pos: *usize,
        dir: SortDirection,
    ) storage_codec.StorageCodecError!void {
        return skipKeyValueDirectedDepth(input, pos, dir, 0);
    }

    fn skipKeyValueDirectedDepth(
        input: []const u8,
        pos: *usize,
        dir: SortDirection,
        depth: usize,
    ) storage_codec.StorageCodecError!void {
        if (depth > storage_codec.max_value_depth) return error.MaxDepthExceeded;
        const invert = dir == .desc;
        const mask: u8 = if (invert) 0xFF else 0x00;
        if (pos.* >= input.len) return error.UnexpectedEof;
        const tag = input[pos.*] ^ mask;
        pos.* += 1;

        switch (tag) {
            storage_codec.KeyValueTag.null => {},
            storage_codec.KeyValueTag.boolean => {
                if (pos.* >= input.len) return error.UnexpectedEof;
                const b = input[pos.*] ^ mask;
                pos.* += 1;
                if (b != 0x00 and b != 0x01) return error.InvalidEncoding;
            },
            storage_codec.KeyValueTag.number => {
                if (pos.* >= input.len) return error.UnexpectedEof;
                const sub = input[pos.*] ^ mask;
                pos.* += 1;
                switch (sub) {
                    0x00, 0x02, 0x04, 0x05 => {}, // neg_inf, zero, pos_inf, nan
                    0x01, 0x03 => { // neg_finite, pos_finite: u16 exp + u64 mantissa
                        if (pos.* + 10 > input.len) return error.UnexpectedEof;
                        pos.* += 10;
                    },
                    else => return error.InvalidEncoding,
                }
            },
            storage_codec.KeyValueTag.timestamp,
            storage_codec.KeyValueTag.geo_cell,
            => {
                if (pos.* + 8 > input.len) return error.UnexpectedEof;
                pos.* += 8;
            },
            storage_codec.KeyValueTag.string,
            storage_codec.KeyValueTag.bytes,
            storage_codec.KeyValueTag.reference,
            => {
                try skipEncodedBytesDirected(input, pos, invert);
            },
            storage_codec.KeyValueTag.array => {
                while (true) {
                    if (pos.* >= input.len) return error.UnexpectedEof;
                    const marker = input[pos.*] ^ mask;
                    pos.* += 1;
                    if (marker == 0x00) break;
                    if (marker != 0x01) return error.InvalidEncoding;
                    try skipKeyValueDirectedDepth(input, pos, dir, depth + 1);
                }
            },
            storage_codec.KeyValueTag.object => {
                while (true) {
                    if (pos.* >= input.len) return error.UnexpectedEof;
                    const marker = input[pos.*] ^ mask;
                    pos.* += 1;
                    if (marker == 0x00) break;
                    if (marker != 0x01) return error.InvalidEncoding;
                    try skipEncodedBytesDirected(input, pos, invert);
                    try skipKeyValueDirectedDepth(input, pos, dir, depth + 1);
                }
            },
            else => return error.InvalidEncoding,
        }
    }

    /// Zero-allocation extraction of the trailing `record_path` from an encoded `0x02` index key:
    /// `0x02 | enc_bytes(partition_id) | index_id(u32 BE) | ... | enc_bytes(path)`
    /// Returns a borrowed view directly into `key` (`owned = false`) whenever the encoded path
    /// contains no `0x00 0xFF` escape sequence, falling back to `fallback_alloc` (`owned = true`)
    /// only if an escape byte is present.
    pub fn extractIndexKeyPathView(
        key: []const u8,
        index_def: *const IndexDef,
        fallback_alloc: Allocator,
    ) anyerror!struct { path: []const u8, owned: bool } {
        if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.index)) {
            return error.InvalidEncoding;
        }
        var pos: usize = 1;
        try skipEncodedBytesDirected(key, &pos, false);

        if (pos + 4 > key.len) return error.UnexpectedEof;
        pos += 4; // skip index_id

        const comp_count: usize = switch (index_def.kind) {
            .array_contains => 1,
            .scalar, .composite, .geo => index_def.fields.len,
            .fulltext, .vector => return error.InvalidEncoding,
        };
        if (comp_count > index_def.fields.len) return error.InvalidEncoding;

        for (0..comp_count) |i| {
            try skipKeyValueDirected(key, &pos, index_def.fields[i].direction);
        }

        // Trailing enc_bytes(path) is always ascending: scan for first 0x00.
        const path_start = pos;
        const rel = std.mem.findScalar(u8, key[path_start..], 0x00) orelse return error.UnexpectedEof;
        const zero_pos = path_start + rel;
        if (zero_pos + 1 >= key.len) return error.UnexpectedEof;
        const next = key[zero_pos + 1];
        if (next == 0x00) {
            if (zero_pos + 2 != key.len) return error.InvalidEncoding;
            const raw_path = key[path_start..zero_pos];
            _ = Path.parse(raw_path) catch return error.InvalidPath;
            return .{ .path = raw_path, .owned = false };
        } else if (next == 0xFF) {
            const decoded = try storage_codec.decodeBytes(key, &pos, fallback_alloc);
            errdefer fallback_alloc.free(decoded);
            if (pos != key.len) return error.InvalidEncoding;
            _ = Path.parse(decoded) catch return error.InvalidPath;
            return .{ .path = decoded, .owned = true };
        } else {
            return error.InvalidEncoding;
        }
    }

    /// Extracts the `record_path` suffix from an encoded `0x02` index key:
    /// `0x02 | enc_bytes(partition_id) | index_id(u32 BE) | ... | enc_bytes(path)`
    pub fn decodeIndexKeyPath(
        allocator: Allocator,
        key: []const u8,
        def: IndexDef,
    ) anyerror!Path {
        const view = try extractIndexKeyPathView(key, &def, allocator);
        errdefer if (view.owned) allocator.free(view.path);
        _ = Path.parse(view.path) catch return error.InvalidPath;
        if (view.owned) {
            return Path{ .bytes = view.path };
        }
        const dup = try allocator.dupe(u8, view.path);
        return Path{ .bytes = dup };
    }

    /// Decodes all tuple values + trailing `Path` from an encoded `0x02` index key.
    pub fn decodeIndexKeyComponents(
        allocator: Allocator,
        key: []const u8,
        def: IndexDef,
    ) anyerror!struct { values: []Value, path: Path } {
        if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.index)) {
            return error.InvalidEncoding;
        }
        var pos: usize = 1;
        try skipEncodedBytesDirected(key, &pos, false);

        if (pos + 4 > key.len) return error.UnexpectedEof;
        pos += 4; // skip index_id

        const comp_count: usize = switch (def.kind) {
            .array_contains => 1,
            .scalar, .composite => def.fields.len,
            .geo => if (def.fields.len > 0) def.fields.len - 1 else 0,
            .fulltext, .vector => return error.InvalidEncoding,
        };

        const values = try allocator.alloc(Value, comp_count);
        var init_count: usize = 0;
        errdefer {
            for (values[0..init_count]) |v| v.deinit(allocator);
            allocator.free(values);
        }

        for (0..comp_count) |i| {
            values[i] = try decodeDirectedComponent(key, &pos, def.fields[i].direction, allocator);
            init_count += 1;
        }
        if (def.kind == .geo) {
            try skipKeyValueDirected(key, &pos, .asc);
        }

        const raw_path = try storage_codec.decodeBytes(key, &pos, allocator);
        errdefer allocator.free(raw_path);
        if (pos != key.len) return error.InvalidEncoding;
        const p = Path.parse(raw_path) catch return error.InvalidPath;
        return .{ .values = values, .path = p };
    }
};

fn decodeDirectedComponent(
    key: []const u8,
    pos: *usize,
    direction: SortDirection,
    allocator: Allocator,
) anyerror!Value {
    if (direction == .asc) {
        return storage_codec.decodeKeyValue(key, pos, allocator);
    }
    // For DESC, XOR the remaining slice into a temp buffer, decode, and advance `pos`.
    const start = pos.*;
    const rem = key[start..];
    const tmp = try allocator.alloc(u8, rem.len);
    defer allocator.free(tmp);
    for (rem, 0..) |b, idx| {
        tmp[idx] = b ^ 0xFF;
    }
    var sub_pos: usize = 0;
    const val = try storage_codec.decodeKeyValue(tmp, &sub_pos, allocator);
    pos.* = start + sub_pos;
    return val;
}

fn containsKey(haystack: []const []u8, needle: []const u8) bool {
    for (haystack) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

fn freeKeys(allocator: Allocator, keys: [][]u8) void {
    for (keys) |k| {
        if (k.len > 0) allocator.free(k);
    }
    allocator.free(keys);
}

test "IndexManager persists, updates, deletes, and reloads dynamic index catalog across reopen" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(7771);
    var clk = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // 1. Open LSM, register two dynamic indexes, persist them, then update & remove one
    {
        var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "idx_cat_db", .{});
        defer lsm.close();

        var mgr = IndexManager.init(testing.allocator);
        defer mgr.deinit();

        const idx1 = IndexDef{
            .id = 1,
            .name = "posts_status_score",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .composite,
            .fields = &.{
                .{ .name = "status", .direction = .asc },
                .{ .name = "score", .direction = .desc },
            },
            .state = .ready,
        };
        const idx2 = IndexDef{
            .id = 2,
            .name = "posts_tags",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .array_contains,
            .fields = &.{.{ .name = "tags", .direction = .asc }},
            .state = .building,
            .max_array_index_elements = 32,
        };
        try mgr.addIndex(idx1);
        _ = try mgr.persistIndexDef(&lsm, idx1, true);
        try mgr.addIndex(idx2);
        _ = try mgr.persistIndexDef(&lsm, idx2, true);

        // Transition idx2 to ready and delete idx1
        try mgr.setIndexState(2, .ready);
        _ = try mgr.persistIndexDef(&lsm, mgr.getIndex(2).?, true);
        _ = try mgr.deletePersistedIndexDef(&lsm, 1, true);
        _ = mgr.removeIndex(1);
    }

    // 2. Reopen LSM from WAL and verify catalog reloads idx2 (ready, max_arr=32) and NOT deleted idx1
    {
        var lsm2 = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "idx_cat_db", .{});
        defer lsm2.close();

        var mgr2 = IndexManager.init(testing.allocator);
        defer mgr2.deinit();
        try mgr2.loadPersistedIndexes(&lsm2, null);

        try testing.expect(mgr2.getIndex(1) == null);
        const loaded = mgr2.getIndex(2) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("posts_tags", loaded.name);
        try testing.expectEqualStrings("/orgs/$orgId/posts/$postId", loaded.collection_pattern);
        try testing.expectEqual(IndexKind.array_contains, loaded.kind);
        try testing.expectEqual(IndexState.ready, loaded.state);
        try testing.expectEqual(@as(usize, 32), loaded.max_array_index_elements);
        try testing.expectEqual(@as(usize, 1), loaded.fields.len);
        try testing.expectEqualStrings("tags", loaded.fields[0].name);
    }
}

test "extractIndexKeyPathView zero-alloc differential test across all Value types ASC and DESC" {
    const testing = std.testing;
    const alloc = testing.allocator;

    const target_path = try Path.parse("/orgs/acme/posts/p_0042");
    const ref_path = try Path.parse("/orgs/acme/users/u_99");

    const arr_elems = [_]Value{ .{ .int64 = -7 }, .{ .string = "nested" }, .null };
    const obj_fields = [_]model.Field{
        .{ .key = "a", .value = .{ .boolean = true } },
        .{ .key = "b", .value = .{ .float64 = 3.14159 } },
    };

    const test_values = [_]Value{
        .null,
        .{ .boolean = false },
        .{ .boolean = true },
        .{ .int64 = 0 },
        .{ .int64 = 42 },
        .{ .int64 = -42 },
        .{ .int64 = std.math.minInt(i64) },
        .{ .int64 = std.math.maxInt(i64) },
        .{ .float64 = 0.0 },
        .{ .float64 = -123.456 },
        .{ .float64 = 1e-310 }, // subnormal
        .{ .float64 = std.math.inf(f64) },
        .{ .float64 = -std.math.inf(f64) },
        .{ .float64 = std.math.nan(f64) },
        .{ .timestamp = 0 },
        .{ .timestamp = -1_700_000_000_000_000_000 },
        .{ .timestamp = 1_700_000_000_000_000_000 },
        .{ .string = "" },
        .{ .string = "hello-world" },
        .{ .string = "with\x00null\x00bytes" },
        .{ .bytes = &.{ 0x00, 0x01, 0xFF, 0x00, 0xFF } },
        .{ .reference = ref_path },
        .{ .array = &arr_elems },
        .{ .object = &obj_fields },
    };

    const dirs = [_]SortDirection{ .asc, .desc };

    // 1. Single-component scalar index differential check for every Value x SortDirection
    for (test_values) |v| {
        for (dirs) |dir| {
            const fields = [_]IndexField{.{ .name = "f", .direction = dir }};
            const def = IndexDef{
                .id = 7,
                .name = "test_idx",
                .collection_pattern = "/orgs/$orgId/posts/$postId",
                .kind = .scalar,
                .fields = &fields,
                .state = .ready,
            };
            const comps = [_]storage_codec.IndexKeyComponent{.{ .value = v, .direction = dir }};
            const encoded = try storage_codec.encodeIndexKey(alloc, "acme", def.id, &comps, target_path);
            defer alloc.free(encoded);

            // Prove ZERO allocations by passing failing_allocator!
            const view = try IndexManager.extractIndexKeyPathView(encoded, &def, testing.failing_allocator);
            try testing.expect(!view.owned);
            try testing.expectEqualStrings(target_path.bytes, view.path);

            // Differential comparison against full decodeIndexKeyComponents
            const dec = try IndexManager.decodeIndexKeyComponents(alloc, encoded, def);
            defer {
                for (dec.values) |dv| dv.deinit(alloc);
                alloc.free(dec.values);
                dec.path.deinit(alloc);
            }
            try testing.expectEqualStrings(dec.path.bytes, view.path);
        }
    }

    // 2. Multi-field composite index mixing ASC + DESC across diverse types
    {
        const fields = [_]IndexField{
            .{ .name = "status", .direction = .asc },
            .{ .name = "score", .direction = .desc },
            .{ .name = "created_at", .direction = .desc },
            .{ .name = "active", .direction = .asc },
            .{ .name = "author", .direction = .desc },
            .{ .name = "note", .direction = .asc },
        };
        const def = IndexDef{
            .id = 42,
            .name = "comp_mixed",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .composite,
            .fields = &fields,
            .state = .ready,
        };
        const comps = [_]storage_codec.IndexKeyComponent{
            .{ .value = .{ .string = "published" }, .direction = .asc },
            .{ .value = .{ .float64 = -99.5 }, .direction = .desc },
            .{ .value = .{ .timestamp = 1_750_000_000_123_456 }, .direction = .desc },
            .{ .value = .{ .boolean = true }, .direction = .asc },
            .{ .value = .{ .reference = ref_path }, .direction = .desc },
            .{ .value = .null, .direction = .asc },
        };
        const encoded = try storage_codec.encodeIndexKey(alloc, "org\x00escaped", def.id, &comps, target_path);
        defer alloc.free(encoded);

        const view = try IndexManager.extractIndexKeyPathView(encoded, &def, testing.failing_allocator);
        try testing.expect(!view.owned);
        try testing.expectEqualStrings(target_path.bytes, view.path);

        const dup_path = try IndexManager.decodeIndexKeyPath(alloc, encoded, def);
        defer dup_path.deinit(alloc);
        try testing.expectEqualStrings(target_path.bytes, dup_path.bytes);
    }
}

test "extractIndexKeyPathView rejects trailing garbage in both zero-copy and escaped branches" {
    const testing = std.testing;
    const alloc = testing.allocator;

    const fields = [_]IndexField{.{ .name = "score", .direction = .asc }};
    const def = IndexDef{
        .id = 9,
        .name = "score_idx",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &fields,
        .state = .ready,
    };
    const comps = [_]storage_codec.IndexKeyComponent{.{ .value = .{ .int64 = 123 }, .direction = .asc }};
    const encoded = try storage_codec.encodeIndexKey(alloc, "acme", def.id, &comps, try Path.parse("/orgs/acme/posts/p1"));
    defer alloc.free(encoded);

    // 1. Zero-copy branch with trailing garbage bytes after 0x00 0x00 terminator
    var with_garbage = try alloc.alloc(u8, encoded.len + 3);
    defer alloc.free(with_garbage);
    @memcpy(with_garbage[0..encoded.len], encoded);
    with_garbage[encoded.len] = 0xDE;
    with_garbage[encoded.len + 1] = 0xAD;
    with_garbage[encoded.len + 2] = 0xBE;

    try testing.expectError(error.InvalidEncoding, IndexManager.extractIndexKeyPathView(with_garbage, &def, alloc));
    try testing.expectError(error.InvalidEncoding, IndexManager.decodeIndexKeyComponents(alloc, with_garbage, def));

    // 2. Fallback escaped (0x00 0xFF) branch with trailing garbage after 0x00 0x00 terminator
    var esc_buf: std.ArrayList(u8) = .empty;
    defer esc_buf.deinit(alloc);
    try esc_buf.append(alloc, @backingInt(storage_codec.KeyFamily.index));
    try storage_codec.encodeBytes(&esc_buf, alloc, "acme");
    try storage_codec.encodeU32Be(&esc_buf, alloc, def.id);
    try storage_codec.encodeKeyValueDirected(&esc_buf, alloc, .{ .int64 = 123 }, .asc);
    try storage_codec.encodeBytes(&esc_buf, alloc, "/orgs/\x00bad");
    try esc_buf.appendSlice(alloc, &.{ 0x01, 0x02 });

    try testing.expectError(error.InvalidEncoding, IndexManager.extractIndexKeyPathView(esc_buf.items, &def, alloc));
}

test "IndexManager.validateDef and findMatchingIndex cover collection_group and geo parameters" {
    const testing = std.testing;
    var mgr = IndexManager.init(testing.allocator);
    defer mgr.deinit();

    // Reject empty field name
    try testing.expectError(error.InvalidIndexDef, IndexManager.validateDef(.{
        .id = 1,
        .name = "bad_field",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "", .direction = .asc }},
    }));

    // Reject invalid geo levels and DESC geo field
    try testing.expectError(error.InvalidIndexDef, IndexManager.validateDef(.{
        .id = 2,
        .name = "bad_geo_dir",
        .collection_pattern = "/places/$id",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .desc }},
    }));
    try testing.expectError(error.InvalidIndexDef, IndexManager.validateDef(.{
        .id = 3,
        .name = "bad_geo_lvl",
        .collection_pattern = "/places/$id",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .geo_min_level = 20,
        .geo_max_level = 10,
    }));

    // Allow pure collection_group presence scalar index (fields.len == 0)
    const cg_def = IndexDef{
        .id = 4,
        .name = "cg_comments",
        .collection_pattern = "**/comments",
        .kind = .scalar,
        .fields = &.{},
        .collection_group = true,
    };
    try mgr.addIndex(cg_def);
    try testing.expect(mgr.findMatchingIndex(cg_def) != null);
    var non_cg = cg_def;
    non_cg.collection_group = false;
    try testing.expect(mgr.findMatchingIndex(non_cg) == null);

    // Geo findMatchingIndex distinguishes geo_min_level / geo_max_level
    const geo_def = IndexDef{
        .id = 5,
        .name = "places_geo",
        .collection_pattern = "/places/$id",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .geo_min_level = 4,
        .geo_max_level = 16,
    };
    const gen_before = mgr.catalogGeneration();
    try mgr.addIndex(geo_def);
    try testing.expectEqual(gen_before + 1, mgr.catalogGeneration());
    try testing.expect(mgr.findMatchingIndex(geo_def) != null);
    var geo_diff = geo_def;
    geo_diff.geo_max_level = 20;
    try testing.expect(mgr.findMatchingIndex(geo_diff) == null);

    // Reject collection_group == true for .vector and .fulltext
    try testing.expectError(error.InvalidIndexDef, IndexManager.validateDef(.{
        .id = 6,
        .name = "bad_vec_cg",
        .collection_pattern = "**/articles/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .vector_dims = 4,
        .collection_group = true,
    }));
    try testing.expectError(error.InvalidIndexDef, IndexManager.validateDef(.{
        .id = 7,
        .name = "bad_ft_cg",
        .collection_pattern = "**/articles/$id",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body", .direction = .asc }},
        .collection_group = true,
    }));
    // Reject "**/" prefix when !collection_group
    try testing.expectError(error.InvalidIndexDef, IndexManager.validateDef(.{
        .id = 8,
        .name = "bad_prefix_non_cg",
        .collection_pattern = "**/comments/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "author", .direction = .asc }},
        .collection_group = false,
    }));

    // catalogGeneration increments on setIndexState and removeIndex
    const gen_mid = mgr.catalogGeneration();
    try mgr.setIndexState(5, .dropping);
    try testing.expectEqual(gen_mid + 1, mgr.catalogGeneration());
    try testing.expect(mgr.removeIndex(5));
    try testing.expectEqual(gen_mid + 2, mgr.catalogGeneration());
}

test "IndexManager.loadPersistedIndexes validates defs and propagates OutOfMemory" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(7779);
    var clk = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "idx_val_oom", .{});
    defer lsm.close();

    var writer_mgr = IndexManager.init(testing.allocator);
    defer writer_mgr.deinit();

    // Persist 1 valid index + 1 invalid index (vector + collection_group)
    const good_def = IndexDef{
        .id = 10,
        .name = "good_idx",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
    };
    const bad_def = IndexDef{
        .id = 11,
        .name = "bad_vec_cg",
        .collection_pattern = "**/posts/$postId",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .vector_dims = 4,
        .collection_group = true,
        .state = .ready,
    };
    _ = try writer_mgr.persistIndexDef(&lsm, good_def, true);
    _ = try writer_mgr.persistIndexDef(&lsm, bad_def, true);

    // Normal reload skips invalid def (11) and installs valid def (10)
    var reader_mgr = IndexManager.init(testing.allocator);
    defer reader_mgr.deinit();
    try reader_mgr.loadPersistedIndexes(&lsm, null);
    try testing.expect(reader_mgr.getIndex(10) != null);
    try testing.expect(reader_mgr.getIndex(11) == null);
    try testing.expect(reader_mgr.catalogGeneration() >= 1);

    // Failing allocator propagates error.OutOfMemory instead of swallowing it!
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 4 });
    var oom_mgr = IndexManager.init(failing.allocator());
    defer oom_mgr.deinit();
    try testing.expectError(error.OutOfMemory, oom_mgr.loadPersistedIndexes(&lsm, null));
}

test "IndexManager.setIndexState no-op preserves catalog_generation and findMatchingIndex compares vector/array params" {
    const testing = std.testing;
    var mgr = IndexManager.init(testing.allocator);
    defer mgr.deinit();

    const vec_def = IndexDef{
        .id = 20,
        .name = "emb_idx",
        .collection_pattern = "/orgs/$orgId/articles/$id",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .ready,
        .vector_dims = 8,
        .vector_metric = .cosine,
        .vector_m = 16,
        .vector_ef_construction = 128,
    };
    try mgr.addIndex(vec_def);

    // No-op setIndexState (.ready -> .ready) must NOT bump catalog_generation
    const gen_ready = mgr.catalogGeneration();
    try mgr.setIndexState(20, .ready);
    try testing.expectEqual(gen_ready, mgr.catalogGeneration());

    // Actual state transition (.ready -> .building -> .ready) DOES bump catalog_generation
    try mgr.setIndexState(20, .building);
    try testing.expectEqual(gen_ready + 1, mgr.catalogGeneration());
    try mgr.setIndexState(20, .building);
    try testing.expectEqual(gen_ready + 1, mgr.catalogGeneration());
    try mgr.setIndexState(20, .ready);
    try testing.expectEqual(gen_ready + 2, mgr.catalogGeneration());

    // findMatchingIndex distinguishes vector_m and vector_ef_construction
    try testing.expect(mgr.findMatchingIndex(vec_def) != null);
    var vec_diff_m = vec_def;
    vec_diff_m.vector_m = 32;
    try testing.expect(mgr.findMatchingIndex(vec_diff_m) == null);
    var vec_diff_ef = vec_def;
    vec_diff_ef.vector_ef_construction = 256;
    try testing.expect(mgr.findMatchingIndex(vec_diff_ef) == null);

    // findMatchingIndex distinguishes max_array_index_elements for .array_contains
    const arr_def = IndexDef{
        .id = 21,
        .name = "tags_arr",
        .collection_pattern = "/orgs/$orgId/articles/$id",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .ready,
        .max_array_index_elements = 32,
    };
    try mgr.addIndex(arr_def);
    try testing.expect(mgr.findMatchingIndex(arr_def) != null);
    var arr_diff = arr_def;
    arr_diff.max_array_index_elements = 128;
    try testing.expect(mgr.findMatchingIndex(arr_diff) == null);
}

test "IndexManager.stageRecordIndexUpdates large array_contains hash-set diff matches exact semantics" {
    const testing = std.testing;
    const alloc = testing.allocator;

    var mgr = IndexManager.init(alloc);
    defer mgr.deinit();

    try mgr.addIndex(.{
        .id = 30,
        .name = "big_tags",
        .collection_pattern = "/orgs/$orgId/items/$itemId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .ready,
        .max_array_index_elements = 256,
    });

    // Old tags: 0..20 (20 elements); New tags: 10..30 (20 elements) -> 20 * 20 = 400 > 64 (hash-set path)
    // Expect exactly 10 deletes (0..10) and 10 puts (20..30), with 10..20 unchanged.
    var old_arr: [20]Value = undefined;
    for (0..20) |i| old_arr[i] = .{ .int64 = @intCast(i) };
    var new_arr: [20]Value = undefined;
    for (0..20) |i| new_arr[i] = .{ .int64 = @intCast(i + 10) };

    const old_fields = [_]model.Field{.{ .key = "tags", .value = .{ .array = &old_arr } }};
    const new_fields = [_]model.Field{.{ .key = "tags", .value = .{ .array = &new_arr } }};
    const old_doc = Value{ .object = &old_fields };
    const new_doc = Value{ .object = &new_fields };

    var wb = WriteBatch.init(alloc);
    defer wb.deinit();

    const p = try Path.parse("/orgs/acme/items/i1");
    const staged = try mgr.stageRecordIndexUpdates(alloc, &wb, "acme", p, old_doc, new_doc);
    try testing.expectEqual(@as(usize, 20), staged);
    try testing.expectEqual(@as(usize, 20), wb.entries.items.len);

    var dels: usize = 0;
    var puts: usize = 0;
    for (wb.entries.items) |e| {
        if (e.is_tombstone) dels += 1 else puts += 1;
    }
    try testing.expectEqual(@as(usize, 10), dels);
    try testing.expectEqual(@as(usize, 10), puts);
}

test "IndexManager.extractIndexKeyPathView validates unescaped borrowed paths without allocating" {
    const testing = std.testing;
    const alloc = testing.allocator;

    const def = IndexDef{
        .id = 42,
        .name = "idx_score",
        .collection_pattern = "/orgs/$orgId/items/$itemId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
    };

    const makeRawIndexKey = struct {
        fn build(a: Allocator, raw_path: []const u8) ![]u8 {
            const comps = [_]storage_codec.IndexKeyComponent{.{
                .value = .{ .int64 = 7 },
                .direction = .asc,
            }};
            return storage_codec.encodeIndexKey(a, "acme", 42, &comps, Path{ .bytes = raw_path });
        }
    }.build;

    // Valid unescaped path -> zero-copy borrowed view (failing_allocator proves zero allocations)
    {
        const key = try makeRawIndexKey(alloc, "/orgs/acme/items/i1");
        defer alloc.free(key);
        const view = try IndexManager.extractIndexKeyPathView(key, &def, testing.failing_allocator);
        try testing.expect(!view.owned);
        try testing.expectEqualStrings("/orgs/acme/items/i1", view.path);
    }

    // Malformed unescaped paths -> rejected with error.InvalidPath without allocating
    const bad_paths = [_][]const u8{
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/a/\xff/b",
        "/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17/18/19/20/21/22/23/24/25/26/27/28/29/30/31/32/33",
    };
    for (bad_paths) |bad| {
        const key = try makeRawIndexKey(alloc, bad);
        defer alloc.free(key);
        try testing.expectError(
            error.InvalidPath,
            IndexManager.extractIndexKeyPathView(key, &def, testing.failing_allocator),
        );
    }
}
