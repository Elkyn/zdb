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

    pub fn listIndexesAlloc(self: *const IndexManager, allocator: Allocator) Allocator.Error![]IndexDef {
        const out = try allocator.alloc(IndexDef, self.indexes.items.len);
        for (self.indexes.items, 0..) |*idx, i| {
            out[i] = idx.asView();
        }
        return out;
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
        const val = [1]u8{@intFromEnum(state)};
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
            if (!BoundaryRegistry.matchPatternExact(idx.collection_pattern, record_path)) continue;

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
        if (key.len == 0 or key[0] != @intFromEnum(storage_codec.KeyFamily.index)) {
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
        if (key.len == 0 or key[0] != @intFromEnum(storage_codec.KeyFamily.index)) {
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
