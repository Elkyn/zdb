const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");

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
        };
    }
};

/// Explicit secondary index registry & atomic `0x02` index entry generator.
pub const IndexManager = struct {
    allocator: Allocator,
    indexes: std.ArrayList(OwnedIndexDef) = .empty,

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

    pub fn addIndex(self: *IndexManager, def: IndexDef) IndexManagerError!void {
        if (def.id == 0 or def.name.len == 0 or def.collection_pattern.len == 0) {
            return error.InvalidIndexDef;
        }
        if (def.kind != .fulltext and def.fields.len == 0) {
            return error.InvalidIndexDef;
        }
        if (def.kind == .array_contains and def.fields.len != 1) {
            return error.InvalidIndexDef;
        }
        for (self.indexes.items) |existing| {
            if (existing.id == def.id) return error.DuplicateIndexId;
        }
        const owned = try OwnedIndexDef.fromDef(self.allocator, def);
        errdefer owned.deinit(self.allocator);
        try self.indexes.append(self.allocator, owned);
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
                idx.state = state;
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
            if (!std.mem.eql(u8, idx.collection_pattern, def.collection_pattern)) continue;
            if (idx.fields.len != def.fields.len) continue;
            var all_match = true;
            for (idx.fields, def.fields) |ef, df| {
                if (!std.mem.eql(u8, ef.name, df.name) or ef.direction != df.direction) {
                    all_match = false;
                    break;
                }
            }
            if (all_match) return idx.asView();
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

    /// Serializes an `IndexDef` into a versioned binary catalog record.
    pub fn encodeIndexDefAlloc(allocator: Allocator, def: IndexDef) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        try buf.append(allocator, index_def_codec_version);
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

        return buf.toOwnedSlice(allocator);
    }

    fn decodeOwnedIndexDef(allocator: Allocator, raw: []const u8) error{ CorruptCatalog, OutOfMemory }!OwnedIndexDef {
        if (raw.len < 1 + 10 + 12) return error.CorruptCatalog;
        if (raw[0] != index_def_codec_version) return error.CorruptCatalog;
        var pos: usize = 1;

        const id = std.mem.readInt(u32, raw[pos..][0..4], .little);
        const kind = std.enums.fromInt(IndexKind, raw[pos + 4]) orelse return error.CorruptCatalog;
        const state = std.enums.fromInt(IndexState, raw[pos + 5]) orelse return error.CorruptCatalog;
        const max_arr = std.mem.readInt(u32, raw[pos + 6 ..][0..4], .little);
        pos += 10;

        if (pos + 4 > raw.len) return error.CorruptCatalog;
        const name_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (pos + name_len > raw.len) return error.CorruptCatalog;
        const name = try allocator.dupe(u8, raw[pos .. pos + name_len]);
        errdefer allocator.free(name);
        pos += name_len;

        if (pos + 4 > raw.len) return error.CorruptCatalog;
        const pat_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
        pos += 4;
        if (pos + pat_len > raw.len) return error.CorruptCatalog;
        const pat = try allocator.dupe(u8, raw[pos .. pos + pat_len]);
        errdefer allocator.free(pat);
        pos += pat_len;

        if (pos + 4 > raw.len) return error.CorruptCatalog;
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
            if (pos + 4 > raw.len) return error.CorruptCatalog;
            const flen = std.mem.readInt(u32, raw[pos..][0..4], .little);
            pos += 4;
            if (pos + flen + 1 > raw.len) return error.CorruptCatalog;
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

        if (pos != raw.len) return error.CorruptCatalog;
        return .{
            .id = id,
            .name = name,
            .collection_pattern = pat,
            .kind = kind,
            .fields = fields,
            .state = state,
            .max_array_index_elements = if (max_arr > 0) max_arr else model.default_max_array_index_elements,
        };
    }

    pub fn stageIndexDef(self: *const IndexManager, wb: *WriteBatch, def: IndexDef) Allocator.Error!void {
        const meta_name = try std.fmt.allocPrint(self.allocator, "{s}{d:0>10}", .{ index_def_meta_prefix, def.id });
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, catalog_partition_id, meta_name);
        defer self.allocator.free(key);
        const encoded = try encodeIndexDefAlloc(self.allocator, def);
        defer self.allocator.free(encoded);
        try wb.put(key, encoded);
    }

    pub fn stageDeleteIndexDef(self: *const IndexManager, wb: *WriteBatch, index_id: u32) Allocator.Error!void {
        const meta_name = try std.fmt.allocPrint(self.allocator, "{s}{d:0>10}", .{ index_def_meta_prefix, index_id });
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, catalog_partition_id, meta_name);
        defer self.allocator.free(key);
        try wb.delete(key);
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
            const owned = decodeOwnedIndexDef(self.allocator, kv.value) catch continue;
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
                        idx.state = st;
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
            .fulltext => return try allocator.alloc([]u8, 0),
            .scalar, .composite => {
                if (def.fields.len == 0) return try allocator.alloc([]u8, 0);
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
            if (idx.state == .dropping or idx.kind == .fulltext) continue;
            if (!BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, record_path)) continue;

            const def = idx.asView();
            const old_keys = try buildRecordIndexKeys(allocator, partition_id, record_path, old_doc_opt, def);
            defer freeKeys(allocator, old_keys);

            const new_keys = try buildRecordIndexKeys(allocator, partition_id, record_path, new_doc_opt, def);
            defer freeKeys(allocator, new_keys);

            for (old_keys) |ok| {
                if (!containsKey(new_keys, ok)) {
                    try batch.delete(ok);
                    staged_count += 1;
                    del_count += 1;
                }
            }
            for (new_keys) |nk| {
                if (!containsKey(old_keys, nk)) {
                    try batch.put(nk, &.{});
                    staged_count += 1;
                    put_count += 1;
                }
            }
        }

        self.total_writes += 1;
        self.total_entries_put += put_count;
        self.total_entries_deleted += del_count;
        return staged_count;
    }

    /// Extracts the `record_path` suffix from an encoded `0x02` index key:
    /// `0x02 | enc_bytes(partition_id) | index_id(u32 BE) | ... | enc_bytes(path)`
    /// Since every path starts with `/` and is terminated by `0x00 0x00`, and `encodeBytes`
    /// escapes `0x00` as `0x00 0xFF`, the final `encodeBytes(path)` starts immediately after
    /// the second-to-last `0x00 0x00`? Wait: `Value` encodings (`DESC` strings, etc.) might
    /// contain arbitrary bytes! Let's decode using the known `IndexDef` component count!
    pub fn decodeIndexKeyPath(
        allocator: Allocator,
        key: []const u8,
        def: IndexDef,
    ) anyerror!Path {
        if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.index)) {
            return error.InvalidEncoding;
        }
        var pos: usize = 1;
        const pid = try storage_codec.decodeBytes(key, &pos, allocator);
        allocator.free(pid);

        if (pos + 4 > key.len) return error.UnexpectedEof;
        pos += 4; // skip index_id

        const comp_count: usize = switch (def.kind) {
            .array_contains => 1,
            .scalar, .composite => def.fields.len,
            .fulltext => return error.InvalidEncoding,
        };

        for (0..comp_count) |i| {
            const dir = def.fields[i].direction;
            const val = try decodeDirectedComponent(key, &pos, dir, allocator);
            val.deinit(allocator);
        }

        const raw_path = try storage_codec.decodeBytes(key, &pos, allocator);
        errdefer allocator.free(raw_path);
        return Path.parse(raw_path) catch return error.InvalidPath;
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
        const pid = try storage_codec.decodeBytes(key, &pos, allocator);
        allocator.free(pid);

        if (pos + 4 > key.len) return error.UnexpectedEof;
        pos += 4; // skip index_id

        const comp_count: usize = switch (def.kind) {
            .array_contains => 1,
            .scalar, .composite => def.fields.len,
            .fulltext => return error.InvalidEncoding,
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

        const raw_path = try storage_codec.decodeBytes(key, &pos, allocator);
        errdefer allocator.free(raw_path);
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
    for (keys) |k| allocator.free(k);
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
