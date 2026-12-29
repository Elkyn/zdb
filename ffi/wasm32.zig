const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");

const model = zdb_core.model;
const codec = zdb_core.codec;
const query = zdb_core.query;
const partition = zdb_core.partition;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const BoundaryRegistry = model.BoundaryRegistry;
const MutationOp = model.MutationOp;
const SortDirection = model.SortDirection;
const FilterOp = query.FilterOp;
const QueryFilter = query.QueryFilter;
const QueryOrderBy = query.QueryOrderBy;
const wire = codec.wire_codec;
const ffi = codec.ffi_codec;
const storage_codec = codec.storage_codec;

const allocator: Allocator = if (builtin.cpu.arch == .wasm32)
    std.heap.wasm_allocator
else
    std.heap.page_allocator;

pub export fn zdb_wasm_alloc(len: u32) u32 {
    if (len == 0) return 0;
    const slice = allocator.alloc(u8, len) catch return 0;
    return @intFromPtr(slice.ptr);
}

pub export fn zdb_wasm_free(ptr: u32, len: u32) void {
    if (ptr == 0 or len == 0) return;
    const p: [*]u8 = @ptrFromInt(ptr);
    allocator.free(p[0..len]);
}

pub export fn zdb_wasm_version() u32 {
    return 1;
}

/// Input: `wire.encodeValue(a) | wire.encodeValue(b)`
/// Output: packed `(out_ptr << 32) | out_len` containing `[u32_le status | i32_le cmp]`
/// where `cmp` is `-1` (`.lt`), `0` (`.eq`), or `1` (`.gt`).
pub export fn zdb_wasm_value_compare(in_ptr: u32, in_len: u32) u64 {
    const input = inputSlice(in_ptr, in_len) orelse return packError(.invalid_argument, "null input");
    var pos: usize = 0;

    const a = wire.decodeValue(input, &pos, allocator) catch |err| {
        return packError(mapWireError(err), "failed to decode first value");
    };
    defer a.deinit(allocator);

    const b = wire.decodeValue(input, &pos, allocator) catch |err| {
        return packError(mapWireError(err), "failed to decode second value");
    };
    defer b.deinit(allocator);

    const ord = Value.compare(a, b);
    const cmp_i32: i32 = switch (ord) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };

    var payload: [4]u8 = undefined;
    std.mem.writeInt(i32, &payload, cmp_i32, .little);
    return packResult(.ok, &payload);
}

/// Input: `[u32_le num_buckets | u32_le id_len | id_bytes]`
/// Output: packed `(out_ptr << 32) | out_len` containing `[u32_le status | u64_le fnv1a_hash | u32_le bucket_idx]`
pub export fn zdb_wasm_bucket_fnv1a(in_ptr: u32, in_len: u32) u64 {
    const input = inputSlice(in_ptr, in_len) orelse return packError(.invalid_argument, "null input");
    var pos: usize = 0;
    const num_buckets = wire.readU32Le(input, &pos) catch {
        return packError(.invalid_argument, "missing num_buckets");
    };
    const id_bytes = wire.readBytesSlice(input, &pos) catch {
        return packError(.invalid_argument, "missing id bytes");
    };

    const h = model.fnv1a64(id_bytes);
    const b = model.bucket(id_bytes, num_buckets);

    var payload: [12]u8 = undefined;
    std.mem.writeInt(u64, payload[0..8], h, .little);
    std.mem.writeInt(u32, payload[8..12], b, .little);
    return packResult(.ok, &payload);
}

/// Input:
///   - `collection_path`: wire bytes
///   - `shallow`: u8 (0|1)
///   - `has_depth`: u8 (0|1) + [u16_le depth]
///   - `count_only`: u8 (0|1)
///   - `has_limit`: u8 (0|1) + [u32_le limit]
///   - `filter_count`: u32_le + (field: bytes, op: u8, value: wire.Value)*
///   - `order_count`: u32_le + (field: bytes, direction: u8)*
///   - `proj_count`: u32_le + (field: bytes)*
///   - `records`: ffi.encodeRecordBatch
/// Output: `[u32_le status | u32_le count | ffi.encodeRecordBatch(items)]`
pub export fn zdb_wasm_eval_query(in_ptr: u32, in_len: u32) u64 {
    const input = inputSlice(in_ptr, in_len) orelse return packError(.invalid_argument, "null input");
    return evalQueryImpl(input) catch |err| {
        return packError(mapAnyError(err), "eval_query failed");
    };
}

fn evalQueryImpl(input: []const u8) !u64 {
    var pos: usize = 0;

    const raw_col = try wire.readBytesSlice(input, &pos);
    const collection_path = Path.parse(raw_col) catch return packError(.invalid_path, "invalid collection_path");

    if (pos + 2 > input.len) return error.UnexpectedEof;
    const shallow = input[pos] != 0;
    pos += 1;
    const has_depth = input[pos] != 0;
    pos += 1;
    const depth: ?u16 = if (has_depth) try wire.readU16Le(input, &pos) else null;

    if (pos + 2 > input.len) return error.UnexpectedEof;
    const count_only = input[pos] != 0;
    pos += 1;
    const has_limit = input[pos] != 0;
    pos += 1;
    const limit: ?u32 = if (has_limit) try wire.readU32Le(input, &pos) else null;

    // Filters
    const filter_count = try wire.readU32Le(input, &pos);
    if (filter_count > (input.len - pos) / 6) return error.InvalidEncoding;
    const filters = try allocator.alloc(QueryFilter, filter_count);
    var flt_init: usize = 0;
    defer {
        for (filters[0..flt_init]) |f| f.value.deinit(allocator);
        allocator.free(filters);
    }
    for (0..filter_count) |i| {
        const field = try wire.readBytesSlice(input, &pos);
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(FilterOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const val = try wire.decodeValue(input, &pos, allocator);
        errdefer val.deinit(allocator);
        switch (op) {
            .starts_with => {
                if (val != .string or !std.unicode.utf8ValidateSlice(val.string)) return error.InvalidEncoding;
            },
            .exists => {
                if (val != .boolean) return error.InvalidEncoding;
            },
            .array_contains_any, .not_in => {
                if (val != .array or val.array.len > 32) return error.InvalidEncoding;
            },
            else => {},
        }
        filters[i] = .{ .field = field, .op = op, .value = val };
        flt_init += 1;
    }

    // Order by
    const order_count = try wire.readU32Le(input, &pos);
    if (order_count > (input.len - pos) / 5) return error.InvalidEncoding;
    const order_by = try allocator.alloc(QueryOrderBy, order_count);
    defer allocator.free(order_by);
    for (0..order_count) |i| {
        const field = try wire.readBytesSlice(input, &pos);
        if (pos >= input.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        order_by[i] = .{ .field = field, .direction = dir };
    }

    // Projection
    const proj_count = try wire.readU32Le(input, &pos);
    if (proj_count > (input.len - pos) / 4) return error.InvalidEncoding;
    const projection = try allocator.alloc([]const u8, proj_count);
    defer allocator.free(projection);
    for (0..proj_count) |i| {
        projection[i] = try wire.readBytesSlice(input, &pos);
    }

    // Records batch (validate record count before ffi.decodeRecordBatch allocates)
    if (input.len - pos < 4) return error.UnexpectedEof;
    const rec_count_peek = std.mem.readInt(u32, input[pos..][0..4], .little);
    if (rec_count_peek > (input.len - pos - 4) / 26) return error.InvalidEncoding;
    const records = try ffi.decodeRecordBatch(allocator, input[pos..]);
    defer {
        for (records) |r| r.deinit(allocator);
        allocator.free(records);
    }

    const base_depth = collection_path.depth();
    var matched: std.ArrayList(RecordEnvelope) = .empty;
    defer {
        for (matched.items) |r| r.deinit(allocator);
        matched.deinit(allocator);
    }

    for (records) |rec| {
        if (rec.deleted) continue;
        if (!rec.path.hasPrefix(collection_path) or rec.path.eql(collection_path)) continue;
        if (shallow) {
            if (rec.path.depth() != base_depth + 1) continue;
        } else if (depth) |md| {
            const d = rec.path.depth();
            if (d < base_depth or (d - base_depth) > md) continue;
        }
        if (!query.matchesAllFilters(rec.payload, rec.path, filters)) continue;
        try matched.append(allocator, try rec.clone(allocator));
    }

    const total_count: u32 = @intCast(matched.items.len);

    if (count_only) {
        var out_buf: std.ArrayList(u8) = .empty;
        defer out_buf.deinit(allocator);
        try wire.writeU32Le(&out_buf, allocator, total_count);
        try wire.writeU32Le(&out_buf, allocator, 0); // 0 records in batch
        return packResult(.ok, out_buf.items);
    }

    // Sort matching Executor 100% (including deterministic path ASC tie-breaker)
    const SortCtx = struct {
        ob: []const QueryOrderBy,
        fn lessThan(ctx: @This(), a: RecordEnvelope, b: RecordEnvelope) bool {
            return compareRecords(a, b, ctx.ob) == .lt;
        }
    };
    std.mem.sort(RecordEnvelope, matched.items, SortCtx{ .ob = order_by }, SortCtx.lessThan);

    if (limit) |lim| {
        if (matched.items.len > lim) {
            for (matched.items[lim..]) |r| r.deinit(allocator);
            matched.items.len = lim;
        }
    }

    if (projection.len > 0) {
        for (matched.items) |*rec| {
            const projected = try projectPayload(allocator, rec.payload, projection);
            rec.payload.deinit(allocator);
            rec.payload = projected;
        }
    }

    const batch_bytes = try ffi.encodeRecordBatch(allocator, matched.items);
    defer allocator.free(batch_bytes);

    var out_buf: std.ArrayList(u8) = .empty;
    defer out_buf.deinit(allocator);
    try wire.writeU32Le(&out_buf, allocator, @intCast(matched.items.len));
    try out_buf.appendSlice(allocator, batch_bytes);
    return packResult(.ok, out_buf.items);
}

/// Input:
///   - `records`: ffi.encodeRecordBatch
///   - `boundary_rule_count`: u32_le (explicit rules registered on top of auto-boundaries via `initAuto`)
///     - each rule: (pattern: bytes, partition_source: bytes, partition_is_literal: u8, has_bucket: u8, [bucket_var: bytes, bucket_count: u32_le])
///   - `outbox_count`: u32_le + `outbox_count` serialized MutationEnvelopes (matching `wire.encodeMutationEnvelope`)
/// Output: `[u32_le status | ffi.encodeRecordBatch(reconciled) | u32_le op_count | (u16_le op_status)*]`
pub export fn zdb_wasm_reconcile_overlay(in_ptr: u32, in_len: u32) u64 {
    const input = inputSlice(in_ptr, in_len) orelse return packError(.invalid_argument, "null input");
    return reconcileOverlayImpl(input) catch |err| {
        return packError(mapAnyError(err), "reconcile_overlay failed");
    };
}

fn reconcileOverlayImpl(input: []const u8) !u64 {
    var pos: usize = 0;

    // Decode base records
    const rec_count = try wire.readU32Le(input, &pos);
    if (rec_count > (input.len - pos) / 26) return error.InvalidEncoding;
    var rec_map: std.StringHashMapUnmanaged(RecordEnvelope) = .empty;
    defer {
        var it = rec_map.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        rec_map.deinit(allocator);
    }

    for (0..rec_count) |_| {
        const pid = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(pid);
        const raw_path = try wire.readBytesDup(input, &pos, allocator);
        const path = Path.parse(raw_path) catch {
            allocator.free(raw_path);
            return error.InvalidPath;
        };
        errdefer path.deinit(allocator);
        const rev = try wire.readU64Le(input, &pos);
        const gen = try wire.readU64Le(input, &pos);
        if (pos >= input.len) return error.UnexpectedEof;
        const deleted = switch (input[pos]) {
            0 => false,
            1 => true,
            else => return error.InvalidEncoding,
        };
        pos += 1;
        const payload = try wire.decodeValue(input, &pos, allocator);
        errdefer payload.deinit(allocator);

        const kdup = try allocator.dupe(u8, path.bytes);
        errdefer allocator.free(kdup);
        if (rec_map.fetchRemove(kdup)) |old| {
            allocator.free(old.key);
            old.value.deinit(allocator);
        }
        try rec_map.put(allocator, kdup, .{
            .partition_id = pid,
            .path = path,
            .revision = rev,
            .generation = gen,
            .deleted = deleted,
            .payload = payload,
        });
    }

    // Boundary registry: always start with initAuto so mixed custom + auto-boundary paths
    // behave identically to the TS SDK and zdb-server.
    const rule_count = try wire.readU32Le(input, &pos);
    if (rule_count > (input.len - pos) / 10) return error.InvalidEncoding;
    var boundaries = BoundaryRegistry.initAuto(allocator);
    defer boundaries.deinit();

    for (0..rule_count) |_| {
        const pat = try wire.readBytesSlice(input, &pos);
        const psrc = try wire.readBytesSlice(input, &pos);
        if (pos + 2 > input.len) return error.UnexpectedEof;
        const is_lit = input[pos] != 0;
        pos += 1;
        const has_b = input[pos] != 0;
        pos += 1;
        var bvar: ?[]const u8 = null;
        var bcnt: u32 = 0;
        if (has_b) {
            bvar = try wire.readBytesSlice(input, &pos);
            bcnt = try wire.readU32Le(input, &pos);
        }
        try boundaries.addRule(pat, psrc, is_lit, bvar, bcnt);
    }

    // Apply outbox mutations in order
    const outbox_count = try wire.readU32Le(input, &pos);
    if (outbox_count > (input.len - pos) / 39) return error.InvalidEncoding;
    var op_statuses = try allocator.alloc(u16, outbox_count);
    defer allocator.free(op_statuses);

    for (0..outbox_count) |i| {
        const client_id = try wire.readBytesSlice(input, &pos);
        const mutation_id = try wire.readBytesSlice(input, &pos);
        _ = client_id;
        _ = mutation_id;
        _ = try wire.readU64Le(input, &pos); // base_revision
        if (pos >= input.len) return error.UnexpectedEof;
        const has_gen = input[pos] != 0;
        pos += 1;
        const rec_gen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const raw_path = try wire.readBytesSlice(input, &pos);
        const path = Path.parse(raw_path) catch {
            const tmp_val = try wire.decodeValue(input, &pos, allocator);
            tmp_val.deinit(allocator);
            _ = try wire.readU64Le(input, &pos);
            _ = try wire.readU64Le(input, &pos);
            op_statuses[i] = @backingInt(ErrorCode.invalid_path);
            continue;
        };
        const payload = try wire.decodeValue(input, &pos, allocator);
        defer payload.deinit(allocator);
        const cas_rev = try wire.readU64Le(input, &pos);
        const cas_gen = try wire.readU64Le(input, &pos);

        const code = try applyOverlayMutation(
            &rec_map,
            &boundaries,
            op,
            path,
            rec_gen,
            payload,
            cas_rev,
            cas_gen,
        );
        op_statuses[i] = @backingInt(code);
    }

    // Sort reconciled records deterministically by path ASC
    var out_recs: std.ArrayList(RecordEnvelope) = .empty;
    defer out_recs.deinit(allocator);
    var it = rec_map.valueIterator();
    while (it.next()) |rp| {
        try out_recs.append(allocator, rp.*);
    }
    std.mem.sort(RecordEnvelope, out_recs.items, {}, struct {
        fn lessThan(_: void, a: RecordEnvelope, b: RecordEnvelope) bool {
            return std.mem.order(u8, a.path.bytes, b.path.bytes) == .lt;
        }
    }.lessThan);

    const batch_bytes = try ffi.encodeRecordBatch(allocator, out_recs.items);
    defer allocator.free(batch_bytes);

    var out_buf: std.ArrayList(u8) = .empty;
    defer out_buf.deinit(allocator);
    try out_buf.appendSlice(allocator, batch_bytes);
    try wire.writeU32Le(&out_buf, allocator, outbox_count);
    for (op_statuses) |st| {
        try wire.writeU16Le(&out_buf, allocator, st);
    }
    return packResult(.ok, out_buf.items);
}

/// Input:
///   - `mode: u8`
///     - `0`: Value key (`direction: u8 (0=asc,1=desc) | wire.Value`)
///     - `1`: Record key (`partition_id: bytes | path: bytes`)
///     - `2`: Index key (`partition_id: bytes | index_id: u32_le | comp_count: u32_le | (dir: u8, wire.Value)* | path: bytes`)
/// Output: `[u32_le status | encoded_key_bytes]`
pub export fn zdb_wasm_encode_storage_key(in_ptr: u32, in_len: u32) u64 {
    const input = inputSlice(in_ptr, in_len) orelse return packError(.invalid_argument, "null input");
    return encodeStorageKeyImpl(input) catch |err| {
        return packError(mapAnyError(err), "encode_storage_key failed");
    };
}

fn encodeStorageKeyImpl(input: []const u8) !u64 {
    if (input.len == 0) return error.UnexpectedEof;
    var pos: usize = 0;
    const mode = input[pos];
    pos += 1;

    switch (mode) {
        0 => {
            if (pos >= input.len) return error.UnexpectedEof;
            const dir = std.enums.fromInt(SortDirection, input[pos]) orelse return error.InvalidEncoding;
            pos += 1;
            const val = try wire.decodeValue(input, &pos, allocator);
            defer val.deinit(allocator);
            const enc = try storage_codec.encodeKeyValueAlloc(allocator, val, dir);
            defer allocator.free(enc);
            return packResult(.ok, enc);
        },
        1 => {
            const pid = try wire.readBytesSlice(input, &pos);
            const raw_path = try wire.readBytesSlice(input, &pos);
            const p = Path.parse(raw_path) catch return error.InvalidPath;
            const enc = try storage_codec.encodeRecordKey(allocator, pid, p);
            defer allocator.free(enc);
            return packResult(.ok, enc);
        },
        2 => {
            const pid = try wire.readBytesSlice(input, &pos);
            const idx_id = try wire.readU32Le(input, &pos);
            const comp_count = try wire.readU32Le(input, &pos);
            if (comp_count > (input.len - pos) / 2) return error.InvalidEncoding;
            const comps = try allocator.alloc(storage_codec.IndexKeyComponent, comp_count);
            var init_c: usize = 0;
            defer {
                for (comps[0..init_c]) |c| c.value.deinit(allocator);
                allocator.free(comps);
            }
            for (0..comp_count) |i| {
                if (pos >= input.len) return error.UnexpectedEof;
                const dir = std.enums.fromInt(SortDirection, input[pos]) orelse return error.InvalidEncoding;
                pos += 1;
                const val = try wire.decodeValue(input, &pos, allocator);
                comps[i] = .{ .value = val, .direction = dir };
                init_c += 1;
            }
            const raw_path = try wire.readBytesSlice(input, &pos);
            const p = Path.parse(raw_path) catch return error.InvalidPath;
            const enc = try storage_codec.encodeIndexKey(allocator, pid, idx_id, comps, p);
            defer allocator.free(enc);
            return packResult(.ok, enc);
        },
        else => return error.InvalidEncoding,
    }
}

// --- Overlay Mutation Semantics (matching PartitionEngine & ReferenceEngine 100%) ---

fn applyOverlayMutation(
    rec_map: *std.StringHashMapUnmanaged(RecordEnvelope),
    boundaries: *const BoundaryRegistry,
    op: MutationOp,
    path: Path,
    record_generation: ?u64,
    payload: Value,
    cas_expected_rev: u64,
    cas_expected_gen: u64,
) !ErrorCode {
    if (op == .tx) return .invalid_argument;
    const resolved = boundaries.resolve(allocator, path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid_path,
    };
    defer resolved.deinit(allocator);

    const existing_opt = rec_map.get(resolved.boundary_path.bytes);
    const is_boundary = resolved.subpath.len == 0;

    if (op != .compare_and_set) {
        if (record_generation) |expected_gen| {
            if (expected_gen == 0) {
                if (existing_opt) |ex| {
                    if (!ex.deleted) return .generation_mismatch;
                }
            } else {
                const ex = existing_opt orelse return .generation_mismatch;
                if (ex.deleted) {
                    return if (ex.generation == expected_gen) .record_deleted else .generation_mismatch;
                }
                if (ex.generation != expected_gen) return .generation_mismatch;
            }
        }
    }

    const prev_live = existing_opt != null and !existing_opt.?.deleted;
    const prev_payload: Value = if (prev_live) existing_opt.?.payload else Value{ .object = &.{} };

    var new_payload: Value = undefined;
    var new_gen: u64 = undefined;
    var new_deleted: bool = false;

    switch (op) {
        .tx => return .invalid_argument,
        .set => {
            if (is_boundary) {
                if (payload != .object) return .type_mismatch;
                new_payload = model.buildCanonicalObject(allocator, payload.object) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return .invalid_argument,
                };
            } else {
                if (payload != .absent) {
                    payload.validate() catch return .invalid_argument;
                }
                new_payload = setSubpath(allocator, prev_payload, resolved.subpath, payload) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch => return .type_mismatch,
                };
            }
            new_gen = if (existing_opt) |ex| (if (ex.deleted) ex.generation + 1 else ex.generation) else 1;
        },
        .patch => {
            if (payload != .object) return .type_mismatch;
            if (!prev_live) {
                if (existing_opt) |ex| {
                    if (ex.deleted) return .record_deleted;
                }
                return .not_found;
            }
            for (payload.object) |f| {
                if (f.value != .absent) {
                    f.value.validate() catch return .invalid_argument;
                }
            }
            new_payload = patchSubpath(allocator, prev_payload, resolved.subpath, payload.object) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.TypeMismatch => return .type_mismatch,
                error.NotFound => return .not_found,
            };
            new_gen = existing_opt.?.generation;
        },
        .increment => {
            if (is_boundary) return .type_mismatch;
            if (payload != .int64 and payload != .float64) return .type_mismatch;
            new_payload = incrementSubpath(allocator, prev_payload, resolved.subpath, payload) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.TypeMismatch => return .type_mismatch,
                error.NumericOverflow => return .numeric_overflow,
            };
            new_gen = if (existing_opt) |ex| (if (ex.deleted) ex.generation + 1 else ex.generation) else 1;
        },
        .compare_and_set => {
            const cur_rev: u64 = if (existing_opt) |ex| ex.revision else 0;
            const cur_gen: u64 = if (existing_opt) |ex| ex.generation else 0;
            if (cur_rev != cas_expected_rev or cur_gen != cas_expected_gen) return .cas_conflict;
            if (existing_opt) |ex| {
                if (ex.deleted) return .cas_conflict;
            }
            if (is_boundary) {
                if (payload != .object) return .type_mismatch;
                new_payload = model.buildCanonicalObject(allocator, payload.object) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return .invalid_argument,
                };
            } else {
                if (payload != .absent) {
                    payload.validate() catch return .invalid_argument;
                }
                new_payload = setSubpath(allocator, prev_payload, resolved.subpath, payload) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch => return .type_mismatch,
                };
            }
            new_gen = if (existing_opt) |ex| ex.generation else 1;
        },
        .delete => {
            if (is_boundary) {
                new_payload = .{ .object = try allocator.alloc(Field, 0) };
                new_deleted = true;
                new_gen = if (existing_opt) |ex| ex.generation else 0;
            } else {
                if (!prev_live) {
                    if (existing_opt) |ex| {
                        if (ex.deleted) return .record_deleted;
                    }
                    return .not_found;
                }
                new_payload = setSubpath(allocator, prev_payload, resolved.subpath, .absent) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch => return .type_mismatch,
                };
                new_gen = existing_opt.?.generation;
            }
        },
    }
    var payload_owned = true;
    errdefer if (payload_owned) new_payload.deinit(allocator);

    const new_rev: u64 = if (existing_opt) |ex| ex.revision + 1 else 1;
    const pid_dup = try allocator.dupe(u8, resolved.partition_id);
    errdefer allocator.free(pid_dup);
    const path_dup = try resolved.boundary_path.clone(allocator);
    errdefer path_dup.deinit(allocator);
    payload_owned = false;
    const new_rec = RecordEnvelope{
        .partition_id = pid_dup,
        .path = path_dup,
        .revision = new_rev,
        .generation = new_gen,
        .deleted = new_deleted,
        .payload = new_payload,
    };
    errdefer new_rec.deinit(allocator);

    if (rec_map.fetchRemove(resolved.boundary_path.bytes)) |old_kv| {
        allocator.free(old_kv.key);
        old_kv.value.deinit(allocator);
    }
    const kdup = try allocator.dupe(u8, resolved.boundary_path.bytes);
    errdefer allocator.free(kdup);
    try rec_map.put(allocator, kdup, new_rec);
    return .ok;
}

fn setSubpath(alloc: Allocator, root: Value, subpath: []const u8, new_val: Value) error{ TypeMismatch, OutOfMemory }!Value {
    if (subpath.len == 0) return try new_val.clone(alloc);
    if (root != .object) return error.TypeMismatch;

    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    if (tail.len == 0) {
        return replaceFieldInObject(alloc, root.object, head, new_val);
    }

    const existing_child = root.getField(head);
    const child_base: Value = switch (existing_child) {
        .absent => .{ .object = &.{} },
        .object => existing_child,
        else => return error.TypeMismatch,
    };
    const updated_child = try setSubpath(alloc, child_base, tail, new_val);
    defer updated_child.deinit(alloc);
    return replaceFieldInObject(alloc, root.object, head, updated_child);
}

fn patchSubpath(
    alloc: Allocator,
    root: Value,
    subpath: []const u8,
    patch_fields: []const Field,
) error{ TypeMismatch, NotFound, OutOfMemory }!Value {
    if (subpath.len == 0) {
        if (root != .object) return error.TypeMismatch;
        var cur = try root.clone(alloc);
        errdefer cur.deinit(alloc);
        for (patch_fields) |pf| {
            const next = try replaceFieldInObject(alloc, cur.object, pf.key, pf.value);
            cur.deinit(alloc);
            cur = next;
        }
        return cur;
    }
    if (root != .object) return error.TypeMismatch;
    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    const child = root.getField(head);
    if (child == .absent) return error.NotFound;
    if (child != .object) return error.TypeMismatch;

    const updated_child = try patchSubpath(alloc, child, tail, patch_fields);
    defer updated_child.deinit(alloc);
    return replaceFieldInObject(alloc, root.object, head, updated_child);
}

fn incrementSubpath(
    alloc: Allocator,
    root: Value,
    subpath: []const u8,
    delta: Value,
) error{ TypeMismatch, NumericOverflow, OutOfMemory }!Value {
    if (root != .object) return error.TypeMismatch;
    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    if (tail.len == 0) {
        const cur = root.getField(head);
        const next_val: Value = switch (cur) {
            .absent => switch (delta) {
                .int64 => |d| .{ .int64 = d },
                .float64 => |d| .{ .float64 = d },
                else => return error.TypeMismatch,
            },
            .int64 => |ci| switch (delta) {
                .int64 => |di| .{ .int64 = std.math.add(i64, ci, di) catch return error.NumericOverflow },
                .float64 => |df| .{ .float64 = @as(f64, @floatFromInt(ci)) + df },
                else => return error.TypeMismatch,
            },
            .float64 => |cf| switch (delta) {
                .int64 => |di| .{ .float64 = cf + @as(f64, @floatFromInt(di)) },
                .float64 => |df| .{ .float64 = cf + df },
                else => return error.TypeMismatch,
            },
            else => return error.TypeMismatch,
        };
        return replaceFieldInObject(alloc, root.object, head, next_val);
    }

    const existing_child = root.getField(head);
    const child_base: Value = switch (existing_child) {
        .absent => .{ .object = &.{} },
        .object => existing_child,
        else => return error.TypeMismatch,
    };
    const updated_child = try incrementSubpath(alloc, child_base, tail, delta);
    defer updated_child.deinit(alloc);
    return replaceFieldInObject(alloc, root.object, head, updated_child);
}

fn replaceFieldInObject(alloc: Allocator, fields: []const Field, key: []const u8, new_val: Value) Allocator.Error!Value {
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            alloc.free(f.key);
            f.value.deinit(alloc);
        }
        list.deinit(alloc);
    }

    var inserted = false;
    for (fields) |f| {
        const ord = std.mem.order(u8, f.key, key);
        if (ord == .gt and !inserted) {
            if (new_val != .absent) {
                const nk = try alloc.dupe(u8, key);
                errdefer alloc.free(nk);
                const nv = try new_val.clone(alloc);
                try list.append(alloc, .{ .key = nk, .value = nv });
            }
            inserted = true;
        }
        if (ord == .eq) {
            inserted = true;
            if (new_val != .absent) {
                const nk = try alloc.dupe(u8, key);
                errdefer alloc.free(nk);
                const nv = try new_val.clone(alloc);
                try list.append(alloc, .{ .key = nk, .value = nv });
            }
        } else {
            const k = try alloc.dupe(u8, f.key);
            errdefer alloc.free(k);
            const v = try f.value.clone(alloc);
            try list.append(alloc, .{ .key = k, .value = v });
        }
    }

    if (!inserted and new_val != .absent) {
        const nk = try alloc.dupe(u8, key);
        errdefer alloc.free(nk);
        const nv = try new_val.clone(alloc);
        try list.append(alloc, .{ .key = nk, .value = nv });
    }

    return .{ .object = try list.toOwnedSlice(alloc) };
}

fn compareRecords(a: RecordEnvelope, b: RecordEnvelope, ob: []const QueryOrderBy) std.math.Order {
    for (ob) |item| {
        if (std.mem.eql(u8, item.field, "__path__")) {
            const p_ord = std.mem.order(u8, a.path.bytes, b.path.bytes);
            if (p_ord != .eq) {
                return if (item.direction == .asc) p_ord else invertOrder(p_ord);
            }
            continue;
        }
        const va = partition.getFieldByName(a.payload, item.field);
        const vb = partition.getFieldByName(b.payload, item.field);
        const ord = Value.compare(va, vb);
        if (ord != .eq) {
            return if (item.direction == .asc) ord else invertOrder(ord);
        }
    }
    return std.mem.order(u8, a.path.bytes, b.path.bytes);
}

fn invertOrder(ord: std.math.Order) std.math.Order {
    return switch (ord) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}

fn projectPayload(alloc: Allocator, payload: Value, fields: []const []const u8) Allocator.Error!Value {
    if (payload != .object) return payload.clone(alloc);
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            alloc.free(f.key);
            f.value.deinit(alloc);
        }
        list.deinit(alloc);
    }
    for (fields) |fname| {
        const v = payload.getField(fname);
        if (v == .absent) continue;
        var dup = false;
        for (list.items) |existing| {
            if (std.mem.eql(u8, existing.key, fname)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        const k = try alloc.dupe(u8, fname);
        errdefer alloc.free(k);
        const vc = try v.clone(alloc);
        try list.append(alloc, .{ .key = k, .value = vc });
    }
    std.mem.sort(Field, list.items, {}, struct {
        fn lessThan(_: void, a: Field, b: Field) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.lessThan);
    return .{ .object = try list.toOwnedSlice(alloc) };
}

fn inputSlice(ptr: u32, len: u32) ?[]const u8 {
    if (len == 0) return &.{};
    if (ptr == 0) return null;
    const p: [*]const u8 = @ptrFromInt(ptr);
    return p[0..len];
}

fn packResult(status: ErrorCode, payload: []const u8) u64 {
    const out = ffi.encodeFfiResult(allocator, status, payload) catch return 0;
    return ffi.packWasmResult(@intCast(@intFromPtr(out.ptr)), @intCast(out.len));
}

fn packError(status: ErrorCode, msg: []const u8) u64 {
    return packResult(status, msg);
}

fn mapWireError(err: wire.WireError) ErrorCode {
    return switch (err) {
        error.InvalidPath => .invalid_path,
        error.InvalidEncoding, error.InvalidUtf8, error.UnexpectedEof => .invalid_argument,
        else => .internal_error,
    };
}

fn mapAnyError(err: anyerror) ErrorCode {
    return switch (err) {
        error.InvalidPath => .invalid_path,
        error.InvalidEncoding, error.InvalidUtf8, error.UnexpectedEof, error.AbsentNotEncodable => .invalid_argument,
        else => .internal_error,
    };
}
