const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const RecordConfig = model.RecordConfig;
const RecordEnvelope = model.RecordEnvelope;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const MutationReceipt = model.MutationReceipt;
const TxSubOp = model.TxSubOp;
const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const SortDirection = model.SortDirection;
const FilterOp = codec.wire_codec.FilterOp;
const QueryFilter = codec.wire_codec.QueryFilter;
const QueryOrderBy = codec.wire_codec.QueryOrderBy;
const storage_codec = codec.storage_codec;

pub const RlsSubject = struct {
    authenticated: bool = true,
    subject: []const u8 = "anonymous",
    org_id: ?[]const u8 = null,
    is_admin: bool = false,
};

pub const RlsPolicy = struct {
    pattern: []const u8,
    require_auth: bool = true,
    require_org_match: bool = false,
    owner_field: ?[]const u8 = null,
    allow_read: bool = true,
    allow_write: bool = true,
};

pub const MutateOutcome = union(enum) {
    ok: MutationReceipt,
    err: ErrorCode,

    pub fn deinit(self: MutateOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |r| r.deinit(allocator),
            .err => {},
        }
    }
};

pub const PartitionState = struct {
    allocator: Allocator,
    partition_id: []const u8,
    next_revision: u64 = 1,
    gc_floor_revision: u64 = 0,
    database_epoch: u64 = 1,
    security_version: u64 = 1,
    next_tx_id: u64 = 1,
    records: std.StringHashMapUnmanaged(RecordEnvelope) = .empty,
    receipts: std.StringHashMapUnmanaged(MutationReceipt) = .empty,
    journal: std.ArrayList(ChangeEvent) = .empty,

    pub fn init(allocator: Allocator, partition_id: []const u8) Allocator.Error!PartitionState {
        return .{
            .allocator = allocator,
            .partition_id = try allocator.dupe(u8, partition_id),
        };
    }

    pub fn deinit(self: *PartitionState) void {
        var rit = self.records.iterator();
        while (rit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.records.deinit(self.allocator);

        var rcit = self.receipts.iterator();
        while (rcit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(self.allocator);
        }
        self.receipts.deinit(self.allocator);

        for (self.journal.items) |ev| ev.deinit(self.allocator);
        self.journal.deinit(self.allocator);

        self.allocator.free(self.partition_id);
    }

    pub fn currentRevision(self: *const PartitionState) u64 {
        return self.next_revision - 1;
    }
};

/// In-memory Reference Engine implementing canonical ZDB semantics.
/// Acts as the semantic oracle for conformance tests and M1-M5 differential DSTs.
pub const ReferenceEngine = struct {
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    schemas: *const SchemaRegistry,
    record_config: RecordConfig,
    partitions: std.StringHashMapUnmanaged(*PartitionState) = .empty,
    policies: std.ArrayList(RlsPolicy) = .empty,

    pub fn init(
        allocator: Allocator,
        boundaries: *const BoundaryRegistry,
        schemas: *const SchemaRegistry,
        record_config: RecordConfig,
    ) ReferenceEngine {
        return .{
            .allocator = allocator,
            .boundaries = boundaries,
            .schemas = schemas,
            .record_config = record_config,
        };
    }

    pub fn deinit(self: *ReferenceEngine) void {
        var it = self.partitions.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.*.deinit();
            self.allocator.destroy(e.value_ptr.*);
        }
        self.partitions.deinit(self.allocator);
        self.policies.deinit(self.allocator);
    }

    pub fn addRlsPolicy(self: *ReferenceEngine, policy: RlsPolicy) Allocator.Error!void {
        try self.policies.append(self.allocator, policy);
    }

    pub fn getOrCreatePartition(self: *ReferenceEngine, partition_id: []const u8) Allocator.Error!*PartitionState {
        if (self.partitions.get(partition_id)) |p| return p;
        const p = try self.allocator.create(PartitionState);
        errdefer self.allocator.destroy(p);
        p.* = try PartitionState.init(self.allocator, partition_id);
        errdefer p.deinit();
        const k = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(k);
        try self.partitions.put(self.allocator, k, p);
        return p;
    }

    pub fn getPartition(self: *const ReferenceEngine, partition_id: []const u8) ?*PartitionState {
        return self.partitions.get(partition_id);
    }

    pub fn advanceGcFloor(self: *ReferenceEngine, partition_id: []const u8, new_floor: u64) Allocator.Error!void {
        const part = try self.getOrCreatePartition(partition_id);
        if (new_floor > part.gc_floor_revision) {
            part.gc_floor_revision = new_floor;
        }
    }

    pub fn bumpSecurityVersion(self: *ReferenceEngine, partition_id: []const u8) Allocator.Error!u64 {
        const part = try self.getOrCreatePartition(partition_id);
        part.security_version += 1;
        return part.security_version;
    }

    pub fn restoreEpoch(self: *ReferenceEngine, partition_id: []const u8) Allocator.Error!u64 {
        const part = try self.getOrCreatePartition(partition_id);
        part.database_epoch += 1;
        return part.database_epoch;
    }

    /// Reads a path (boundary record or subpath projection).
    /// Returns cloned `Value` (`.absent` if missing or deleted).
    pub fn get(self: *const ReferenceEngine, path: Path, subject: ?RlsSubject) error{ PermissionDenied, NoMatchingBoundary, OutOfMemory }!Value {
        const resolved = self.boundaries.resolve(self.allocator, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NoMatchingBoundary,
        };
        defer resolved.deinit(self.allocator);

        const part = self.getPartition(resolved.partition_id) orelse return .absent;
        const rec = part.records.get(resolved.boundary_path.bytes) orelse return .absent;
        if (rec.deleted) return .absent;

        if (subject) |subj| {
            if (!self.checkRls(resolved.boundary_path, resolved.partition_id, rec.payload, subj, false)) {
                return .absent;
            }
        }

        const projected = rec.projectSubpath(resolved.subpath);
        return try projected.clone(self.allocator);
    }

    pub fn getEnvelope(self: *const ReferenceEngine, boundary_path: Path) Allocator.Error!?RecordEnvelope {
        const resolved = self.boundaries.resolve(self.allocator, boundary_path) catch return null;
        defer resolved.deinit(self.allocator);
        const part = self.getPartition(resolved.partition_id) orelse return null;
        const rec = part.records.get(resolved.boundary_path.bytes) orelse return null;
        return try rec.clone(self.allocator);
    }

    pub fn mutate(self: *ReferenceEngine, env: MutationEnvelope, subject: ?RlsSubject) Allocator.Error!MutateOutcome {
        env.validateEnvelope() catch return .{ .err = .invalid_argument };

        if (env.op == .tx) {
            return self.executeTx(env, subject);
        }

        const resolved = self.boundaries.resolve(self.allocator, env.path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .err = .invalid_path },
        };
        defer resolved.deinit(self.allocator);

        const part = try self.getOrCreatePartition(resolved.partition_id);

        // 1. Idempotency receipt check
        const rkey = try makeReceiptKey(self.allocator, env.client_id, env.mutation_id);
        defer self.allocator.free(rkey);
        if (part.receipts.get(rkey)) |existing| {
            return .{ .ok = try existing.clone(self.allocator) };
        }

        // 2. GC floor check (prevent duplicate or silent resurrection when receipt was evicted)
        if (env.base_revision != 0 and env.base_revision < part.gc_floor_revision) {
            return .{ .err = .receipt_expired };
        }

        const new_rev = part.next_revision;
        const sub = TxSubOp{
            .op = env.op,
            .path = env.path,
            .record_generation = env.record_generation,
            .payload = env.payload,
            .cas_expected_revision = env.cas_expected_revision,
            .cas_expected_generation = env.cas_expected_generation,
        };

        var staged_records: std.StringHashMapUnmanaged(RecordEnvelope) = .empty;
        defer deinitStagedMap(self.allocator, &staged_records);
        var staged_events: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (staged_events.items) |ev| ev.deinit(self.allocator);
            staged_events.deinit(self.allocator);
        }

        const tx_id = part.next_tx_id;
        const step_res = try self.applySingleOp(
            part,
            &staged_records,
            &staged_events,
            sub,
            new_rev,
            tx_id,
            env.mutation_id,
            0,
            subject,
        );

        switch (step_res) {
            .err => |code| return .{ .err = code },
            .ok => |gen| {
                // Commit atomically: records, change events, revision, receipt
                try commitStaged(self.allocator, part, &staged_records, &staged_events);
                part.next_revision = new_rev + 1;
                part.next_tx_id = tx_id + 1;

                const receipt = MutationReceipt{
                    .revision = new_rev,
                    .generation = gen,
                    .status = .ok,
                    .result = .absent,
                };
                const rkey_perm = try self.allocator.dupe(u8, rkey);
                errdefer self.allocator.free(rkey_perm);
                var r_clone = try receipt.clone(self.allocator);
                errdefer r_clone.deinit(self.allocator);
                try part.receipts.put(self.allocator, rkey_perm, r_clone);
                return .{ .ok = receipt };
            },
        }
    }

    fn executeTx(self: *ReferenceEngine, env: MutationEnvelope, subject: ?RlsSubject) Allocator.Error!MutateOutcome {
        const tx = env.tx.?;
        const part = try self.getOrCreatePartition(tx.partition_id);

        // 1. Idempotency receipt check
        const rkey = try makeReceiptKey(self.allocator, env.client_id, env.mutation_id);
        defer self.allocator.free(rkey);
        if (part.receipts.get(rkey)) |existing| {
            return .{ .ok = try existing.clone(self.allocator) };
        }

        // 2. GC floor check
        if (env.base_revision != 0 and env.base_revision < part.gc_floor_revision) {
            return .{ .err = .receipt_expired };
        }

        // 3. Enforce single-partition boundary across read_set and ops
        for (tx.read_set) |rs| {
            const res = self.boundaries.resolve(self.allocator, rs.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .err = .invalid_path },
            };
            defer res.deinit(self.allocator);
            if (!std.mem.eql(u8, res.partition_id, tx.partition_id)) {
                return .{ .err = .cross_partition_tx_not_supported };
            }
        }
        for (tx.ops) |op| {
            const res = self.boundaries.resolve(self.allocator, op.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .err = .invalid_path },
            };
            defer res.deinit(self.allocator);
            if (!std.mem.eql(u8, res.partition_id, tx.partition_id)) {
                return .{ .err = .cross_partition_tx_not_supported };
            }
        }

        // 4. Validate point read_set
        for (tx.read_set) |rs| {
            const res = self.boundaries.resolve(self.allocator, rs.path) catch return .{ .err = .invalid_path };
            defer res.deinit(self.allocator);
            const cur = part.records.get(res.boundary_path.bytes);
            if (cur) |rec| {
                if (rec.revision != rs.expected_revision or rec.generation != rs.expected_generation) {
                    return .{ .err = .tx_conflict };
                }
            } else {
                if (rs.expected_revision != 0 or rs.expected_generation != 0) {
                    return .{ .err = .tx_conflict };
                }
            }
        }

        // 5. Validate range_reads phantom protection via ChangeJournal
        const cur_rev = part.currentRevision();
        for (tx.range_reads) |rr| {
            if (rr.snapshot_revision < part.gc_floor_revision) {
                return .{ .err = .tx_conflict };
            }
            if (rr.snapshot_revision >= cur_rev) continue;
            for (part.journal.items) |ev| {
                if (ev.revision <= rr.snapshot_revision or ev.revision > cur_rev) continue;
                if (self.eventIntersectsRange(ev, rr.index_id, rr.start_key, rr.end_key)) {
                    return .{ .err = .tx_conflict };
                }
            }
        }

        // 6. Stage and validate all ops atomically
        const new_rev = part.next_revision;
        const tx_id = part.next_tx_id;
        var staged_records: std.StringHashMapUnmanaged(RecordEnvelope) = .empty;
        defer deinitStagedMap(self.allocator, &staged_records);
        var staged_events: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (staged_events.items) |ev| ev.deinit(self.allocator);
            staged_events.deinit(self.allocator);
        }

        var last_gen: u64 = 0;
        for (tx.ops, 0..) |sub, idx| {
            const step_res = try self.applySingleOp(
                part,
                &staged_records,
                &staged_events,
                sub,
                new_rev,
                tx_id,
                env.mutation_id,
                @intCast(idx),
                subject,
            );
            switch (step_res) {
                .err => |code| return .{ .err = code },
                .ok => |gen| last_gen = gen,
            }
        }

        try commitStaged(self.allocator, part, &staged_records, &staged_events);
        part.next_revision = new_rev + 1;
        part.next_tx_id = tx_id + 1;

        const receipt = MutationReceipt{
            .revision = new_rev,
            .generation = last_gen,
            .status = .ok,
            .result = .absent,
        };
        const rkey_perm = try self.allocator.dupe(u8, rkey);
        errdefer self.allocator.free(rkey_perm);
        var r_clone = try receipt.clone(self.allocator);
        errdefer r_clone.deinit(self.allocator);
        try part.receipts.put(self.allocator, rkey_perm, r_clone);
        return .{ .ok = receipt };
    }

    fn eventIntersectsRange(
        self: *const ReferenceEngine,
        ev: ChangeEvent,
        index_id: u32,
        start_key: []const u8,
        end_key: []const u8,
    ) bool {
        if (index_id == 0) {
            // Primary path range check (supports raw path bounds or 0x01 encoded keys)
            const in_raw = std.mem.order(u8, ev.record_path.bytes, start_key) != .lt and
                (end_key.len == 0 or std.mem.order(u8, ev.record_path.bytes, end_key) != .gt);
            if (in_raw) return true;

            const rec_key = storage_codec.encodeRecordKey(self.allocator, ev.partition_id, ev.record_path) catch return true;
            defer self.allocator.free(rec_key);
            return std.mem.order(u8, rec_key, start_key) != .lt and
                (end_key.len == 0 or std.mem.order(u8, rec_key, end_key) == .lt);
        }

        // Secondary index check: look up index definition by id and test before & after keys
        for (self.schemas.indexes.items) |idx_def| {
            if (idx_def.id != index_id) continue;
            const matches_pat = if (idx_def.collection_group or std.mem.startsWith(u8, idx_def.collection_pattern, "**/"))
                BoundaryRegistry.matchCollectionGroupPattern(idx_def.collection_pattern, ev.record_path)
            else
                BoundaryRegistry.matchCollectionOrRecordPattern(idx_def.collection_pattern, ev.record_path);
            if (!matches_pat) return false;

            const vals_to_test = [_]Value{ ev.before_indexed_fields, ev.after_or_delta };
            for (vals_to_test) |doc| {
                if (doc != .object) continue;
                var comps_buf: [16]storage_codec.IndexKeyComponent = undefined;
                if (idx_def.fields.len > comps_buf.len) return true;
                var all_present = true;
                for (idx_def.fields, 0..) |f, i| {
                    const fv = model.schema.getFieldByPath(doc, f.name);
                    if (fv == .absent) {
                        all_present = false;
                        break;
                    }
                    comps_buf[i] = .{ .value = fv, .direction = f.direction };
                }
                if (!all_present) continue;
                const ikey = storage_codec.encodeIndexKey(
                    self.allocator,
                    ev.partition_id,
                    index_id,
                    comps_buf[0..idx_def.fields.len],
                    ev.record_path,
                ) catch return true;
                defer self.allocator.free(ikey);
                if (std.mem.order(u8, ikey, start_key) != .lt and
                    (end_key.len == 0 or std.mem.order(u8, ikey, end_key) == .lt))
                {
                    return true;
                }
            }
            return false;
        }
        // Unknown index id conservatively conflicts
        return true;
    }

    const StepResult = union(enum) {
        ok: u64, // resulting generation
        err: ErrorCode,
    };

    fn applySingleOp(
        self: *ReferenceEngine,
        part: *PartitionState,
        staged_records: *std.StringHashMapUnmanaged(RecordEnvelope),
        staged_events: *std.ArrayList(ChangeEvent),
        sub: TxSubOp,
        new_rev: u64,
        tx_id: u64,
        mutation_id: []const u8,
        ordinal: u32,
        subject: ?RlsSubject,
    ) Allocator.Error!StepResult {
        const resolved = self.boundaries.resolve(self.allocator, sub.path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .err = .invalid_path },
        };
        defer resolved.deinit(self.allocator);

        const existing_opt: ?RecordEnvelope = staged_records.get(resolved.boundary_path.bytes) orelse
            part.records.get(resolved.boundary_path.bytes);

        const is_boundary = resolved.subpath.len == 0;

        // Check generation preconditions for set/patch/increment/delete
        if (sub.op != .compare_and_set) {
            if (sub.record_generation) |expected_gen| {
                if (expected_gen == 0) {
                    if (existing_opt) |ex| {
                        if (!ex.deleted) return .{ .err = .generation_mismatch };
                    }
                } else {
                    const ex = existing_opt orelse return .{ .err = .generation_mismatch };
                    if (ex.deleted) {
                        return .{ .err = if (ex.generation == expected_gen) .record_deleted else .generation_mismatch };
                    }
                    if (ex.generation != expected_gen) {
                        return .{ .err = .generation_mismatch };
                    }
                }
            }
        }

        const prev_payload: Value = if (existing_opt) |ex| (if (ex.deleted) Value{ .object = &.{} } else ex.payload) else Value{ .object = &.{} };
        const prev_live = existing_opt != null and !existing_opt.?.deleted;

        var new_payload: Value = undefined;
        var new_gen: u64 = undefined;
        var new_deleted: bool = false;
        var change_op: ChangeOp = undefined;

        switch (sub.op) {
            .tx => return .{ .err = .invalid_argument },
            .set => {
                if (is_boundary) {
                    if (sub.payload != .object) return .{ .err = .type_mismatch };
                    new_payload = model.buildCanonicalObject(self.allocator, sub.payload.object) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return .{ .err = .invalid_argument },
                    };
                } else {
                    if (sub.payload != .absent) {
                        sub.payload.validate() catch return .{ .err = .invalid_argument };
                    }
                    new_payload = setSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TypeMismatch => return .{ .err = .type_mismatch },
                    };
                }
                new_gen = if (existing_opt) |ex| (if (ex.deleted) ex.generation + 1 else ex.generation) else 1;
                change_op = if (prev_live) .update else .insert;
            },
            .patch => {
                if (sub.payload != .object) return .{ .err = .type_mismatch };
                if (!prev_live) {
                    if (existing_opt) |ex| {
                        if (ex.deleted) return .{ .err = .record_deleted };
                    }
                    return .{ .err = .not_found };
                }
                for (sub.payload.object) |f| {
                    if (!std.unicode.utf8ValidateSlice(f.key)) return .{ .err = .invalid_argument };
                    if (f.value != .absent) {
                        f.value.validate() catch return .{ .err = .invalid_argument };
                    }
                }
                new_payload = patchSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload.object) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch => return .{ .err = .type_mismatch },
                    error.NotFound => return .{ .err = .not_found },
                };
                new_gen = existing_opt.?.generation;
                change_op = .update;
            },
            .increment => {
                if (is_boundary) return .{ .err = .type_mismatch };
                if (sub.payload != .int64 and sub.payload != .float64) return .{ .err = .type_mismatch };
                new_payload = incrementSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch => return .{ .err = .type_mismatch },
                    error.NumericOverflow => return .{ .err = .numeric_overflow },
                };
                new_gen = if (existing_opt) |ex| (if (ex.deleted) ex.generation + 1 else ex.generation) else 1;
                change_op = if (prev_live) .update else .insert;
            },
            .compare_and_set => {
                const cur_rev: u64 = if (existing_opt) |ex| ex.revision else 0;
                const cur_gen: u64 = if (existing_opt) |ex| ex.generation else 0;
                if (cur_rev != sub.cas_expected_revision or cur_gen != sub.cas_expected_generation) {
                    return .{ .err = .cas_conflict };
                }
                if (existing_opt) |ex| {
                    if (ex.deleted) return .{ .err = .cas_conflict };
                }
                if (is_boundary) {
                    if (sub.payload != .object) return .{ .err = .type_mismatch };
                    new_payload = model.buildCanonicalObject(self.allocator, sub.payload.object) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return .{ .err = .invalid_argument },
                    };
                } else {
                    if (sub.payload != .absent) {
                        sub.payload.validate() catch return .{ .err = .invalid_argument };
                    }
                    new_payload = setSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TypeMismatch => return .{ .err = .type_mismatch },
                    };
                }
                new_gen = if (existing_opt) |ex| ex.generation else 1;
                change_op = if (prev_live) .update else .insert;
            },
            .delete => {
                if (is_boundary) {
                    new_payload = .{ .object = try self.allocator.alloc(Field, 0) };
                    new_deleted = true;
                    new_gen = if (existing_opt) |ex| ex.generation else 0;
                    change_op = .delete;
                } else {
                    if (!prev_live) {
                        if (existing_opt) |ex| {
                            if (ex.deleted) return .{ .err = .record_deleted };
                        }
                        return .{ .err = .not_found };
                    }
                    new_payload = setSubpath(self.allocator, prev_payload, resolved.subpath, .absent) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TypeMismatch => return .{ .err = .type_mismatch },
                    };
                    new_gen = existing_opt.?.generation;
                    change_op = .update;
                }
            },
        }
        var payload_owned = true;
        errdefer if (payload_owned) new_payload.deinit(self.allocator);

        // Enforce RLS write policy
        if (subject) |subj| {
            const check_doc = if (new_deleted) prev_payload else new_payload;
            if (!self.checkRls(resolved.boundary_path, resolved.partition_id, check_doc, subj, true)) {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return .{ .err = .permission_denied };
            }
        }

        // Enforce payload size limit & optional schemas / bounded arrays on live writes
        if (!new_deleted) {
            model.enforcePayloadLimit(new_payload, self.record_config) catch {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return .{ .err = .record_too_large };
            };
            self.schemas.validateWrite(resolved.boundary_path, new_payload) catch |err| {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return .{ .err = switch (err) {
                    error.SchemaValidationFailed => .schema_validation_failed,
                    error.ArrayIndexLimitExceeded => .array_index_limit_exceeded,
                    error.TypeMismatch => .type_mismatch,
                    error.OutOfMemory => return error.OutOfMemory,
                } };
            };
        }

        const pid_dup = try self.allocator.dupe(u8, resolved.partition_id);
        var pid_owned = true;
        errdefer if (pid_owned) self.allocator.free(pid_dup);

        const path_dup = try resolved.boundary_path.clone(self.allocator);
        var path_owned = true;
        errdefer if (path_owned) path_dup.deinit(self.allocator);

        const skey = try self.allocator.dupe(u8, resolved.boundary_path.bytes);
        var skey_owned = true;
        errdefer if (skey_owned) self.allocator.free(skey);

        try staged_records.ensureUnusedCapacity(self.allocator, 1);

        payload_owned = false;
        pid_owned = false;
        path_owned = false;
        const new_rec = RecordEnvelope{
            .partition_id = pid_dup,
            .path = path_dup,
            .revision = new_rev,
            .generation = new_gen,
            .deleted = new_deleted,
            .payload = new_payload,
        };
        var rec_owned = true;
        errdefer if (rec_owned) new_rec.deinit(self.allocator);

        // Store in staged_records (replacing any prior staged entry for same boundary path)
        if (staged_records.fetchRemove(resolved.boundary_path.bytes)) |old_kv| {
            self.allocator.free(old_kv.key);
            old_kv.value.deinit(self.allocator);
        }
        staged_records.putAssumeCapacity(skey, new_rec);
        skey_owned = false;
        rec_owned = false;

        // Emit ChangeEvent atomically
        const cf = try computeChangedFields(self.allocator, prev_payload, new_payload);
        var cf_owned = true;
        errdefer if (cf_owned) {
            for (cf) |s| self.allocator.free(s);
            self.allocator.free(cf);
        };

        const ev_pid = try self.allocator.dupe(u8, resolved.partition_id);
        var ev_pid_owned = true;
        errdefer if (ev_pid_owned) self.allocator.free(ev_pid);

        const ev_mid = try self.allocator.dupe(u8, mutation_id);
        var ev_mid_owned = true;
        errdefer if (ev_mid_owned) self.allocator.free(ev_mid);

        const ev_rpath = try resolved.boundary_path.clone(self.allocator);
        var ev_rpath_owned = true;
        errdefer if (ev_rpath_owned) ev_rpath.deinit(self.allocator);

        const ev_before = if (prev_live) try prev_payload.clone(self.allocator) else Value.absent;
        var ev_before_owned = true;
        errdefer if (ev_before_owned) ev_before.deinit(self.allocator);

        const ev_after = if (new_deleted) Value.absent else try new_payload.clone(self.allocator);
        var ev_after_owned = true;
        errdefer if (ev_after_owned) ev_after.deinit(self.allocator);

        try staged_events.ensureUnusedCapacity(self.allocator, 1);

        cf_owned = false;
        ev_pid_owned = false;
        ev_mid_owned = false;
        ev_rpath_owned = false;
        ev_before_owned = false;
        ev_after_owned = false;

        const ev = ChangeEvent{
            .partition_id = ev_pid,
            .revision = new_rev,
            .ordinal = ordinal,
            .tx_id = tx_id,
            .mutation_id = ev_mid,
            .record_path = ev_rpath,
            .op = change_op,
            .changed_fields = cf,
            .before_indexed_fields = ev_before,
            .after_or_delta = ev_after,
        };
        staged_events.appendAssumeCapacity(ev);

        return .{ .ok = new_gen };
    }

    pub fn checkRls(
        self: *const ReferenceEngine,
        record_path: Path,
        partition_id: []const u8,
        doc: Value,
        subject: RlsSubject,
        is_write: bool,
    ) bool {
        if (subject.is_admin) return true;
        if (self.policies.items.len == 0) return true;

        var matched_any = false;
        for (self.policies.items) |pol| {
            if (!BoundaryRegistry.matchPatternExact(pol.pattern, record_path)) continue;
            matched_any = true;
            if (pol.require_auth and !subject.authenticated) continue;
            if (is_write and !pol.allow_write) continue;
            if (!is_write and !pol.allow_read) continue;
            if (pol.require_org_match) {
                const org = subject.org_id orelse continue;
                // Handle bucketed partition_id like "acme#b3"
                const base_pid = if (std.mem.findScalar(u8, partition_id, '#')) |hash_idx|
                    partition_id[0..hash_idx]
                else
                    partition_id;
                if (!std.mem.eql(u8, org, base_pid)) continue;
            }
            if (pol.owner_field) |of| {
                const fv = model.schema.getFieldByPath(doc, of);
                if (fv != .string or !std.mem.eql(u8, fv.string, subject.subject)) continue;
            }
            return true;
        }
        return !matched_any;
    }

    /// Evaluates a query over a partition with exact `absent` vs `null` semantics,
    /// RLS applied before `LIMIT`, and deterministic `path ASC` tie-breaking.
    pub fn queryCollection(
        self: *const ReferenceEngine,
        collection_prefix: Path,
        filters: []const QueryFilter,
        order_by: []const QueryOrderBy,
        limit: usize,
        subject: ?RlsSubject,
    ) Allocator.Error![]RecordEnvelope {
        const res = self.boundaries.resolve(self.allocator, collection_prefix) catch {
            // Try direct child path probe for collection prefixes like "/orgs/acme/posts"
            return self.queryByPrefixScan(collection_prefix, filters, order_by, limit, subject);
        };
        defer res.deinit(self.allocator);
        return self.queryByPrefixInPartition(res.partition_id, collection_prefix, filters, order_by, limit, subject);
    }

    fn queryByPrefixScan(
        self: *const ReferenceEngine,
        prefix: Path,
        filters: []const QueryFilter,
        order_by: []const QueryOrderBy,
        limit: usize,
        subject: ?RlsSubject,
    ) Allocator.Error![]RecordEnvelope {
        var matches: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (matches.items) |r| r.deinit(self.allocator);
            matches.deinit(self.allocator);
        }
        var pit = self.partitions.valueIterator();
        while (pit.next()) |part_ptr| {
            try collectMatchingFromPartition(self, part_ptr.*, prefix, filters, subject, &matches);
        }
        return finalizeQueryMatches(self.allocator, &matches, order_by, limit);
    }

    fn queryByPrefixInPartition(
        self: *const ReferenceEngine,
        partition_id: []const u8,
        prefix: Path,
        filters: []const QueryFilter,
        order_by: []const QueryOrderBy,
        limit: usize,
        subject: ?RlsSubject,
    ) Allocator.Error![]RecordEnvelope {
        const part = self.getPartition(partition_id) orelse return self.allocator.alloc(RecordEnvelope, 0);
        var matches: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (matches.items) |r| r.deinit(self.allocator);
            matches.deinit(self.allocator);
        }
        try collectMatchingFromPartition(self, part, prefix, filters, subject, &matches);
        return finalizeQueryMatches(self.allocator, &matches, order_by, limit);
    }
};

fn collectMatchingFromPartition(
    engine: *const ReferenceEngine,
    part: *PartitionState,
    prefix: Path,
    filters: []const QueryFilter,
    subject: ?RlsSubject,
    matches: *std.ArrayList(RecordEnvelope),
) Allocator.Error!void {
    var rit = part.records.valueIterator();
    while (rit.next()) |rec| {
        if (rec.deleted) continue;
        if (!rec.path.hasPrefix(prefix) or rec.path.eql(prefix)) continue;
        if (!matchesAllFilters(rec.payload, filters)) continue;
        if (subject) |subj| {
            if (!engine.checkRls(rec.path, rec.partition_id, rec.payload, subj, false)) continue;
        }
        try matches.append(engine.allocator, try rec.clone(engine.allocator));
    }
}

fn finalizeQueryMatches(
    allocator: Allocator,
    matches: *std.ArrayList(RecordEnvelope),
    order_by: []const QueryOrderBy,
    limit: usize,
) Allocator.Error![]RecordEnvelope {
    const SortCtx = struct {
        ob: []const QueryOrderBy,
        fn lessThan(ctx: @This(), a: RecordEnvelope, b: RecordEnvelope) bool {
            for (ctx.ob) |item| {
                const va = model.schema.getFieldByPath(a.payload, item.field);
                const vb = model.schema.getFieldByPath(b.payload, item.field);
                const ord = Value.compare(va, vb);
                if (ord != .eq) {
                    return if (item.direction == .asc) ord == .lt else ord == .gt;
                }
            }
            return std.mem.order(u8, a.path.bytes, b.path.bytes) == .lt;
        }
    };

    std.mem.sort(RecordEnvelope, matches.items, SortCtx{ .ob = order_by }, SortCtx.lessThan);

    if (matches.items.len > limit) {
        for (matches.items[limit..]) |r| r.deinit(allocator);
        matches.items.len = limit;
    }
    return matches.toOwnedSlice(allocator);
}

/// Evaluates canonical ZDB filter semantics:
/// Any filter (including `!=`) on a field whose value is `.absent` evaluates to `false`.
pub fn matchesAllFilters(doc: Value, filters: []const QueryFilter) bool {
    for (filters) |f| {
        const v = model.schema.getFieldByPath(doc, f.field);
        if (f.op == .exists) {
            if (f.value != .boolean) return false;
            const is_present = (v != .absent);
            if (is_present != f.value.boolean) return false;
            continue;
        }
        if (v == .absent) return false;
        const ok = switch (f.op) {
            .eq => Value.compare(v, f.value) == .eq,
            .ne => Value.compare(v, f.value) != .eq,
            .lt => Value.compare(v, f.value) == .lt,
            .le => Value.compare(v, f.value) != .gt,
            .gt => Value.compare(v, f.value) == .gt,
            .ge => Value.compare(v, f.value) != .lt,
            .in => blk: {
                if (f.value != .array) break :blk false;
                var found = false;
                for (f.value.array) |cand| {
                    if (Value.compare(v, cand) == .eq) {
                        found = true;
                        break;
                    }
                }
                break :blk found;
            },
            .array_contains => blk: {
                if (v != .array) break :blk false;
                var found = false;
                for (v.array) |elem| {
                    if (Value.compare(elem, f.value) == .eq) {
                        found = true;
                        break;
                    }
                }
                break :blk found;
            },
            .starts_with => blk: {
                if (v != .string or f.value != .string) break :blk false;
                break :blk std.mem.startsWith(u8, v.string, f.value.string);
            },
            .array_contains_any => blk: {
                if (v != .array or f.value != .array or f.value.array.len == 0) break :blk false;
                var found = false;
                outer: for (v.array) |elem| {
                    for (f.value.array) |cand| {
                        if (Value.compare(elem, cand) == .eq) {
                            found = true;
                            break :outer;
                        }
                    }
                }
                break :blk found;
            },
            .not_in => blk: {
                if (f.value != .array) break :blk false;
                var matched = false;
                for (f.value.array) |cand| {
                    if (Value.compare(v, cand) == .eq) {
                        matched = true;
                        break;
                    }
                }
                break :blk !matched;
            },
            .exists => unreachable,
        };
        if (!ok) return false;
    }
    return true;
}

// --- Subpath & Object Mutation Helpers ---

fn setSubpath(allocator: Allocator, root: Value, subpath: []const u8, new_val: Value) error{ TypeMismatch, OutOfMemory }!Value {
    if (subpath.len == 0) {
        return try new_val.clone(allocator);
    }
    if (root != .object) return error.TypeMismatch;

    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    if (tail.len == 0) {
        return replaceFieldInObject(allocator, root.object, head, new_val);
    }

    const existing_child = root.getField(head);
    const child_base: Value = switch (existing_child) {
        .absent => .{ .object = &.{} },
        .object => existing_child,
        else => return error.TypeMismatch,
    };
    const updated_child = try setSubpath(allocator, child_base, tail, new_val);
    defer updated_child.deinit(allocator);
    return replaceFieldInObject(allocator, root.object, head, updated_child);
}

fn patchSubpath(
    allocator: Allocator,
    root: Value,
    subpath: []const u8,
    patch_fields: []const Field,
) error{ TypeMismatch, NotFound, OutOfMemory }!Value {
    if (subpath.len == 0) {
        if (root != .object) return error.TypeMismatch;
        var cur = try root.clone(allocator);
        errdefer cur.deinit(allocator);
        for (patch_fields) |pf| {
            const next = try replaceFieldInObject(allocator, cur.object, pf.key, pf.value);
            cur.deinit(allocator);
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

    const updated_child = try patchSubpath(allocator, child, tail, patch_fields);
    defer updated_child.deinit(allocator);
    return replaceFieldInObject(allocator, root.object, head, updated_child);
}

fn incrementSubpath(
    allocator: Allocator,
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
        return replaceFieldInObject(allocator, root.object, head, next_val);
    }

    const existing_child = root.getField(head);
    const child_base: Value = switch (existing_child) {
        .absent => .{ .object = &.{} },
        .object => existing_child,
        else => return error.TypeMismatch,
    };
    const updated_child = try incrementSubpath(allocator, child_base, tail, delta);
    defer updated_child.deinit(allocator);
    return replaceFieldInObject(allocator, root.object, head, updated_child);
}

fn replaceFieldInObject(
    allocator: Allocator,
    fields: []const Field,
    key: []const u8,
    new_val: Value,
) Allocator.Error!Value {
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        list.deinit(allocator);
    }

    var inserted = false;
    for (fields) |f| {
        const ord = std.mem.order(u8, f.key, key);
        if (ord == .gt and !inserted) {
            if (new_val != .absent) {
                const nk = try allocator.dupe(u8, key);
                errdefer allocator.free(nk);
                const nv = try new_val.clone(allocator);
                errdefer nv.deinit(allocator);
                try list.append(allocator, .{ .key = nk, .value = nv });
            }
            inserted = true;
        }
        if (ord == .eq) {
            inserted = true;
            if (new_val != .absent) {
                const nk = try allocator.dupe(u8, key);
                errdefer allocator.free(nk);
                const nv = try new_val.clone(allocator);
                errdefer nv.deinit(allocator);
                try list.append(allocator, .{ .key = nk, .value = nv });
            }
        } else {
            const k = try allocator.dupe(u8, f.key);
            errdefer allocator.free(k);
            const v = try f.value.clone(allocator);
            errdefer v.deinit(allocator);
            try list.append(allocator, .{ .key = k, .value = v });
        }
    }

    if (!inserted and new_val != .absent) {
        const nk = try allocator.dupe(u8, key);
        errdefer allocator.free(nk);
        const nv = try new_val.clone(allocator);
        errdefer nv.deinit(allocator);
        try list.append(allocator, .{ .key = nk, .value = nv });
    }

    return .{ .object = try list.toOwnedSlice(allocator) };
}

fn computeChangedFields(allocator: Allocator, before: Value, after: Value) Allocator.Error![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }
    const bf = if (before == .object) before.object else &[_]Field{};
    const af = if (after == .object) after.object else &[_]Field{};

    for (bf) |f| {
        const av = after.getField(f.key);
        if (av == .absent or Value.compare(f.value, av) != .eq) {
            const k = try allocator.dupe(u8, f.key);
            errdefer allocator.free(k);
            try list.append(allocator, k);
        }
    }
    for (af) |f| {
        if (before.getField(f.key) == .absent) {
            const k = try allocator.dupe(u8, f.key);
            errdefer allocator.free(k);
            try list.append(allocator, k);
        }
    }
    return list.toOwnedSlice(allocator);
}

fn makeReceiptKey(allocator: Allocator, client_id: []const u8, mutation_id: []const u8) Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, client_id.len + 1 + mutation_id.len);
    @memcpy(out[0..client_id.len], client_id);
    out[client_id.len] = 0;
    @memcpy(out[client_id.len + 1 ..], mutation_id);
    return out;
}

fn deinitStagedMap(allocator: Allocator, map: *std.StringHashMapUnmanaged(RecordEnvelope)) void {
    var it = map.iterator();
    while (it.next()) |e| {
        allocator.free(e.key_ptr.*);
        e.value_ptr.deinit(allocator);
    }
    map.deinit(allocator);
}

fn commitStaged(
    allocator: Allocator,
    part: *PartitionState,
    staged_records: *std.StringHashMapUnmanaged(RecordEnvelope),
    staged_events: *std.ArrayList(ChangeEvent),
) Allocator.Error!void {
    try part.records.ensureUnusedCapacity(allocator, staged_records.count());
    try part.journal.ensureUnusedCapacity(allocator, staged_events.items.len);

    var it = staged_records.iterator();
    while (it.next()) |e| {
        const kdup = try allocator.dupe(u8, e.key_ptr.*);
        errdefer allocator.free(kdup);
        const vdup = try e.value_ptr.clone(allocator);
        errdefer vdup.deinit(allocator);
        if (part.records.fetchRemove(e.key_ptr.*)) |old_kv| {
            allocator.free(old_kv.key);
            old_kv.value.deinit(allocator);
        }
        part.records.putAssumeCapacity(kdup, vdup);
    }
    for (staged_events.items) |ev| {
        const ev_dup = try ev.clone(allocator);
        part.journal.appendAssumeCapacity(ev_dup);
    }
}

test "ReferenceEngine OOM safety, nested dot-field resolution, and validation parity" {
    const testing = std.testing;
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();

    try schemas.addIndex(.{
        .id = 1,
        .name = "author_tags",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "author.tags" }},
        .max_array_index_elements = 2,
    });

    // Nested dot-path validation in SchemaRegistry.validateWrite
    var engine = ReferenceEngine.init(testing.allocator, &boundaries, &schemas, .{});
    defer engine.deinit();

    const ok_tags = [_]Value{ .{ .string = "a" }, .{ .string = "b" } };
    const bad_tags = [_]Value{ .{ .string = "a" }, .{ .string = "b" }, .{ .string = "c" } };
    const author_ok = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "tags", .value = .{ .array = &ok_tags } },
    });
    defer author_ok.deinit(testing.allocator);
    const post_ok = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = author_ok },
    });
    defer post_ok.deinit(testing.allocator);

    const r1 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = post_ok,
    }, null);
    defer r1.deinit(testing.allocator);
    try testing.expect(r1 == .ok);

    const author_bad = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "tags", .value = .{ .array = &bad_tags } },
    });
    defer author_bad.deinit(testing.allocator);
    const post_bad = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = author_bad },
    });
    defer post_bad.deinit(testing.allocator);

    const r2 = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = post_bad,
    }, null);
    defer r2.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.array_index_limit_exceeded, r2.err);

    // Nested dot-path filter match
    const qres = try engine.queryCollection(
        try Path.parse("/orgs/acme/posts"),
        &.{.{ .field = "author.tags", .op = .array_contains, .value = .{ .string = "b" } }},
        &.{},
        10,
        null,
    );
    defer {
        for (qres) |r| r.deinit(testing.allocator);
        testing.allocator.free(qres);
    }
    try testing.expectEqual(@as(usize, 1), qres.len);

    // Invalid UTF-8 key in patch rejected cleanly
    const bad_key_fields = [_]Field{.{ .key = "\xFF\xFE", .value = .{ .int64 = 1 } }};
    const r_bad_patch = try engine.mutate(.{
        .client_id = "c1",
        .mutation_id = "m3",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .object = &bad_key_fields },
    }, null);
    defer r_bad_patch.deinit(testing.allocator);
    try testing.expectEqual(ErrorCode.invalid_argument, r_bad_patch.err);

    // OOM fault injection on ReferenceEngine.mutate: zero leaks or double-frees
    const OomCase = struct {
        fn run(alloc: Allocator, b: *const BoundaryRegistry, s: *const SchemaRegistry, doc: Value) !void {
            var eng = ReferenceEngine.init(alloc, b, s, .{});
            defer eng.deinit();
            const out = try eng.mutate(.{
                .client_id = "c1",
                .mutation_id = "m-oom",
                .op = .set,
                .path = try Path.parse("/orgs/acme/posts/p1"),
                .payload = doc,
            }, null);
            out.deinit(alloc);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, OomCase.run, .{ &boundaries, &schemas, post_ok });
}
