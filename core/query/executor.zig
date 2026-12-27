const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const ast_mod = @import("ast.zig");
const budgets_mod = @import("budgets.zig");
const explain_mod = @import("explain.zig");
const planner_mod = @import("planner.zig");
const ref_mod = @import("ref_resolver.zig");

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const PartitionEngine = partition.PartitionEngine;
const IndexManager = partition.IndexManager;
const AuthContext = security.AuthContext;

pub const QueryAst = ast_mod.QueryAst;
pub const FilterOp = ast_mod.FilterOp;
pub const QueryFilter = ast_mod.QueryFilter;
pub const QueryOrderBy = ast_mod.QueryOrderBy;
pub const PageCursor = ast_mod.PageCursor;
pub const CostBudget = budgets_mod.CostBudget;
pub const ExplainReport = explain_mod.ExplainReport;
pub const PlanKind = explain_mod.PlanKind;
pub const Planner = planner_mod.Planner;
pub const PhysicalPlan = planner_mod.PhysicalPlan;
pub const PlanFailure = planner_mod.PlanFailure;
pub const RefResult = ref_mod.RefResult;
pub const RefResolver = ref_mod.RefResolver;

pub const QueryResult = struct {
    items: []RecordEnvelope,
    count: usize,
    next_page_cursor: ?PageCursor,
    snapshot_revision: u64,
    included_refs: []RefResult,
    explain: ExplainReport,

    pub fn deinit(self: QueryResult, allocator: Allocator) void {
        for (self.items) |item| item.deinit(allocator);
        allocator.free(self.items);
        if (self.next_page_cursor) |pc| pc.deinit(allocator);
        RefResolver.freeResults(allocator, self.included_refs);
        self.explain.deinit(allocator);
    }
};

pub const QueryOutcome = union(enum) {
    ok: QueryResult,
    err: PlanFailure,

    pub fn deinit(self: QueryOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |r| r.deinit(allocator),
            .err => |f| f.deinit(allocator),
        }
    }
};

/// Evaluates canonical ZDB filter semantics:
/// Any filter (including `!=`) on a field whose value is `.absent` evaluates to `false`.
pub fn matchesAllFilters(doc: Value, rec_path: Path, filters: []const QueryFilter) bool {
    for (filters) |f| {
        const v: Value = if (std.mem.eql(u8, f.field, "__path__"))
            .{ .string = rec_path.bytes }
        else
            partition.index_manager.getFieldByName(doc, f.field);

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
        };
        if (!ok) return false;
    }
    return true;
}

pub const Executor = struct {
    pub fn execute(
        allocator: Allocator,
        engine: *PartitionEngine,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) anyerror!QueryOutcome {
        const start_ns = engine.clock.nowNs();

        // 1. Plan query (AST normalize, RLS injection, READY index selection, bounds)
        const plan_out = try Planner.plan(
            allocator,
            ast,
            engine.boundaries,
            &engine.index_mgr,
            engine.rls,
            auth,
            engine.membership,
            budget,
        );
        switch (plan_out) {
            .err => |fail| return .{ .err = fail },
            .ok => |plan| {
                defer plan.deinit(allocator);
                return executePlan(allocator, engine, &plan, ast.page_cursor, auth, budget, start_ns);
            },
        }
    }

    pub fn executePlan(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        page_cursor: ?PageCursor,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
    ) anyerror!QueryOutcome {
        const snap = try engine.openSnapshot();
        defer engine.releaseSnapshot(snap);

        const cur_rev = try engine.currentRevision(plan.partition_id, snap.seq);
        const gc_floor = try engine.gcFloorRevision(plan.partition_id, snap.seq);
        const cur_epoch = engine.databaseEpoch();
        const cur_sec_ver = engine.currentSecurityVersion();

        // Validate PageCursor if supplied
        if (page_cursor) |pc| {
            if (pc.database_epoch != cur_epoch) {
                return .{ .err = .{
                    .code = .force_resync,
                    .message = try allocator.dupe(u8, "database_epoch changed"),
                } };
            }
            if (pc.query_hash != plan.query_hash) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "page_cursor query_hash mismatch"),
                } };
            }
            if (pc.security_version < cur_sec_ver) {
                return .{ .err = .{
                    .code = .force_resync,
                    .message = try allocator.dupe(u8, "security_version changed"),
                } };
            }
            if (pc.snapshot_revision < gc_floor) {
                return .{ .err = .{
                    .code = .cursor_expired,
                    .message = try allocator.dupe(u8, "page_cursor snapshot expired"),
                } };
            }
        }

        if (plan.plan_kind == .short_circuit_denied) {
            const end_ns = engine.clock.nowNs();
            const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            return .{ .ok = .{
                .items = try allocator.alloc(RecordEnvelope, 0),
                .count = 0,
                .next_page_cursor = null,
                .snapshot_revision = cur_rev,
                .included_refs = try allocator.alloc(RefResult, 0),
                .explain = .{
                    .plan_kind = .short_circuit_denied,
                    .index_id = null,
                    .index_name = null,
                    .records_scanned = 0,
                    .results_returned = 0,
                    .rls_filtered = 0,
                    .elapsed_us = elapsed_us,
                    .estimated_cost = 0,
                },
            } };
        }

        // Cursor tuple order always matches `(plan.order_by, path ASC)`:
        // - When `needs_in_memory_sort` is true, results are explicitly sorted by `(plan.order_by, path ASC)`.
        // - When `needs_in_memory_sort` is false, the planner guarantees physical scan order equals `(plan.order_by, path ASC)`.
        const eff_sort_fields: []const QueryOrderBy = plan.order_by;

        const eff_limit: usize = @min(plan.limit orelse budget.max_results, budget.max_results);
        const can_early_stop = !plan.needs_in_memory_sort and !plan.count_only;
        const base_depth = plan.collection_path.depth();

        const needs_dedup = blk: {
            if (plan.scan_ranges.len > 1) break :blk true;
            for (plan.scan_ranges) |sr| {
                if (sr.index_def) |idx_meta| {
                    if (idx_meta.kind == .array_contains or idx_meta.kind == .fulltext) break :blk true;
                }
            }
            break :blk false;
        };

        var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = seen_paths.keyIterator();
            while (kit.next()) |k| allocator.free(k.*);
            seen_paths.deinit(allocator);
        }

        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();

        var candidates_owned = true;
        var candidates: std.ArrayList(RecordEnvelope) = .empty;
        defer if (candidates_owned) {
            for (candidates.items) |r| r.deinit(allocator);
            candidates.deinit(allocator);
        };

        var records_scanned: usize = 0;
        var rls_filtered: usize = 0;
        var streamed_count: usize = 0;

        for (plan.scan_ranges) |sr| {
            var it = try engine.lsm.iterator(sr.start_key, sr.end_key, snap.seq);
            defer it.deinit();

            while (try it.next()) |kv| {
                records_scanned += 1;
                if (records_scanned > budget.max_scan_records) {
                    return .{ .err = .{
                        .code = .query_too_expensive,
                        .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                    } };
                }

                _ = scratch_arena.reset(.retain_capacity);
                const scratch = scratch_arena.allocator();

                var rec: RecordEnvelope = undefined;
                if (sr.index_def) |idx_meta| {
                    const path = try IndexManager.decodeIndexKeyPath(scratch, kv.key, idx_meta.asDef());
                    if (!path.hasPrefix(plan.collection_path) or path.eql(plan.collection_path)) {
                        continue;
                    }
                    if (plan.shallow) {
                        if (path.depth() != base_depth + 1) continue;
                    } else if (plan.depth) |md| {
                        const d = path.depth();
                        if (d < base_depth or (d - base_depth) > md) continue;
                    }
                    if (needs_dedup and seen_paths.contains(path.bytes)) continue;

                    const rec_opt = try engine.getEnvelopeDirectWithAllocator(scratch, plan.partition_id, path, snap.seq);
                    rec = rec_opt orelse continue;
                } else {
                    const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                    if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) {
                        continue;
                    }
                    if (plan.shallow) {
                        if (parsed.path.depth() != base_depth + 1) continue;
                    } else if (plan.depth) |md| {
                        const d = parsed.path.depth();
                        if (d < base_depth or (d - base_depth) > md) continue;
                    }
                    rec = try @import("../codec/mod.zig").storage_codec.decodeRecordValue(
                        scratch,
                        parsed.partition_id,
                        parsed.path,
                        kv.value,
                    );
                }

                if (rec.deleted) continue;

                if (needs_dedup) {
                    if (seen_paths.contains(rec.path.bytes)) continue;
                    const path_key = try allocator.dupe(u8, rec.path.bytes);
                    errdefer allocator.free(path_key);
                    try seen_paths.put(allocator, path_key, {});
                }

                if (!matchesAllFilters(rec.payload, rec.path, sr.branch_filters)) {
                    continue;
                }

                // Mandatory residual RLS check BEFORE LIMIT, PageCursor, and count
                if (plan.apply_rls_residual and auth != null) {
                    if (!engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership)) {
                        rls_filtered += 1;
                        continue;
                    }
                }

                if (!plan.needs_in_memory_sort) {
                    if (page_cursor) |pc| {
                        if (compareRecordToCursor(rec, eff_sort_fields, pc) != .gt) {
                            continue;
                        }
                    }
                }

                if (plan.count_only) {
                    if (page_cursor) |pc| {
                        if (compareRecordToCursor(rec, eff_sort_fields, pc) != .gt) {
                            continue;
                        }
                    }
                    streamed_count += 1;
                    continue;
                }

                const owned_rec = try rec.clone(allocator);
                errdefer owned_rec.deinit(allocator);
                try candidates.append(allocator, owned_rec);

                if (can_early_stop and candidates.items.len > eff_limit) {
                    break;
                }
            }

            if (can_early_stop and candidates.items.len > eff_limit) {
                break;
            }
        }

        if (plan.count_only) {
            const end_ns = engine.clock.nowNs();
            const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            return .{ .ok = .{
                .items = try allocator.alloc(RecordEnvelope, 0),
                .count = streamed_count,
                .next_page_cursor = null,
                .snapshot_revision = cur_rev,
                .included_refs = try allocator.alloc(RefResult, 0),
                .explain = .{
                    .plan_kind = plan.plan_kind,
                    .index_id = plan.primary_index_id,
                    .index_name = if (plan.primary_index_name) |n| try allocator.dupe(u8, n) else null,
                    .records_scanned = records_scanned,
                    .results_returned = 0,
                    .rls_filtered = rls_filtered,
                    .elapsed_us = elapsed_us,
                    .estimated_cost = plan.estimated_cost,
                },
            } };
        }

        // In-memory sort + cursor skip if multi-range or array_contains with order_by
        if (plan.needs_in_memory_sort) {
            const SortCtx = struct {
                ob: []const QueryOrderBy,
                fn lessThan(ctx: @This(), a: RecordEnvelope, b: RecordEnvelope) bool {
                    return compareRecords(a, b, ctx.ob) == .lt;
                }
            };
            std.mem.sort(RecordEnvelope, candidates.items, SortCtx{ .ob = plan.order_by }, SortCtx.lessThan);

            if (page_cursor) |pc| {
                var write_idx: usize = 0;
                for (candidates.items) |rec| {
                    if (compareRecordToCursor(rec, eff_sort_fields, pc) == .gt) {
                        candidates.items[write_idx] = rec;
                        write_idx += 1;
                    } else {
                        rec.deinit(allocator);
                    }
                }
                candidates.items.len = write_idx;
            }
        }

        const has_more = candidates.items.len > eff_limit;
        if (candidates.items.len > eff_limit) {
            for (candidates.items[eff_limit..]) |r| r.deinit(allocator);
            candidates.items.len = eff_limit;
        }

        const next_pc: ?PageCursor = if (has_more and candidates.items.len > 0)
            try buildPageCursor(
                allocator,
                cur_epoch,
                plan.query_hash,
                cur_sec_ver,
                cur_rev,
                eff_sort_fields,
                candidates.items[candidates.items.len - 1],
            )
        else
            null;
        errdefer if (next_pc) |pc| pc.deinit(allocator);

        const included_refs = try RefResolver.resolveIncludedRefs(
            allocator,
            engine,
            candidates.items,
            plan.include_refs,
            auth,
            snap.seq,
        );
        errdefer RefResolver.freeResults(allocator, included_refs);

        // Apply projection after resolving include_refs so ref fields aren't stripped prematurely
        if (plan.projection.len > 0) {
            for (candidates.items) |*rec| {
                const projected = try projectPayload(allocator, rec.payload, plan.projection);
                rec.payload.deinit(allocator);
                rec.payload = projected;
            }
        }

        const items = try candidates.toOwnedSlice(allocator);
        candidates_owned = false;
        errdefer {
            for (items) |r| r.deinit(allocator);
            allocator.free(items);
        }
        const end_ns = engine.clock.nowNs();
        const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;

        return .{ .ok = .{
            .items = items,
            .count = items.len,
            .next_page_cursor = next_pc,
            .snapshot_revision = cur_rev,
            .included_refs = included_refs,
            .explain = .{
                .plan_kind = plan.plan_kind,
                .index_id = plan.primary_index_id,
                .index_name = if (plan.primary_index_name) |n| try allocator.dupe(u8, n) else null,
                .records_scanned = records_scanned,
                .results_returned = items.len,
                .rls_filtered = rls_filtered,
                .elapsed_us = elapsed_us,
                .estimated_cost = plan.estimated_cost,
            },
        } };
    }
};

fn compareRecords(a: RecordEnvelope, b: RecordEnvelope, ob: []const QueryOrderBy) std.math.Order {
    for (ob) |item| {
        if (std.mem.eql(u8, item.field, "__path__")) {
            const p_ord = std.mem.order(u8, a.path.bytes, b.path.bytes);
            if (p_ord != .eq) {
                return if (item.direction == .asc) p_ord else invertOrder(p_ord);
            }
            continue;
        }
        const va = partition.index_manager.getFieldByName(a.payload, item.field);
        const vb = partition.index_manager.getFieldByName(b.payload, item.field);
        const ord = Value.compare(va, vb);
        if (ord != .eq) {
            return if (item.direction == .asc) ord else invertOrder(ord);
        }
    }
    return std.mem.order(u8, a.path.bytes, b.path.bytes);
}

fn compareRecordToCursor(rec: RecordEnvelope, ob: []const QueryOrderBy, pc: PageCursor) std.math.Order {
    const len = @min(ob.len, pc.last_sort_tuple.len);
    for (0..len) |i| {
        const item = ob[i];
        const va: Value = if (std.mem.eql(u8, item.field, "__path__"))
            .{ .string = rec.path.bytes }
        else
            partition.index_manager.getFieldByName(rec.payload, item.field);
        const vb = pc.last_sort_tuple[i];
        const ord = Value.compare(va, vb);
        if (ord != .eq) {
            return if (item.direction == .asc) ord else invertOrder(ord);
        }
    }
    return std.mem.order(u8, rec.path.bytes, pc.last_path.bytes);
}

fn buildPageCursor(
    allocator: Allocator,
    epoch: u64,
    qhash: u64,
    sec_ver: u64,
    snap_rev: u64,
    ob: []const QueryOrderBy,
    last_rec: RecordEnvelope,
) Allocator.Error!PageCursor {
    const tuple = try allocator.alloc(Value, ob.len);
    var init_count: usize = 0;
    errdefer {
        for (tuple[0..init_count]) |v| v.deinit(allocator);
        allocator.free(tuple);
    }
    for (ob, 0..) |item, i| {
        const v: Value = if (std.mem.eql(u8, item.field, "__path__"))
            .{ .string = last_rec.path.bytes }
        else
            partition.index_manager.getFieldByName(last_rec.payload, item.field);
        tuple[i] = try v.clone(allocator);
        init_count += 1;
    }
    const last_path = try last_rec.path.clone(allocator);
    return .{
        .database_epoch = epoch,
        .query_hash = qhash,
        .security_version = sec_ver,
        .snapshot_revision = snap_rev,
        .last_sort_tuple = tuple,
        .last_path = last_path,
    };
}

fn projectPayload(allocator: Allocator, payload: Value, fields: []const []const u8) Allocator.Error!Value {
    if (payload != .object) return payload.clone(allocator);
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        list.deinit(allocator);
    }
    for (fields) |fname| {
        const v = payload.getField(fname);
        if (v == .absent) continue;
        // Avoid duplicates
        var dup = false;
        for (list.items) |existing| {
            if (std.mem.eql(u8, existing.key, fname)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        const k = try allocator.dupe(u8, fname);
        errdefer allocator.free(k);
        const vc = try v.clone(allocator);
        try list.append(allocator, .{ .key = k, .value = vc });
    }
    std.mem.sort(Field, list.items, {}, struct {
        fn lessThan(_: void, a: Field, b: Field) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.lessThan);
    return .{ .object = try list.toOwnedSlice(allocator) };
}

fn invertOrder(ord: std.math.Order) std.math.Order {
    return switch (ord) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}
