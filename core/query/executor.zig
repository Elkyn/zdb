const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const partition = @import("../partition/mod.zig");
const storage = @import("../storage/mod.zig");
const security = @import("../security/mod.zig");
const ast_mod = @import("ast.zig");
const agg_mod = @import("aggregate.zig");
const budgets_mod = @import("budgets.zig");
const explain_mod = @import("explain.zig");
const planner_mod = @import("planner.zig");
const projection_mod = @import("projection.zig");
const ref_mod = @import("ref_resolver.zig");
const scatter_mod = @import("scatter_gather.zig");

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const storage_codec = codec.storage_codec;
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
    authorized_scanned: usize = 0,
    unindexed_scan_warning: bool = false,
    distances: []f32 = &.{},
    geo_distances: []f32 = &.{},
    geo_distances_f64: []f64 = &.{},
    scores: []f32 = &.{},
    bm25_scores: []f32 = &.{},
    has_bm25_scores: bool = false,
    aggregate_result: ?agg_mod.AggregateResult = null,
    agg_partials: ?[]agg_mod.AggPartialGroup = null,
    arena: ?*std.heap.ArenaAllocator = null,
    external_arena: bool = false,

    pub fn deinit(self: QueryResult, allocator: Allocator) void {
        if (self.arena) |a| {
            a.deinit();
            allocator.destroy(a);
        } else if (!self.external_arena) {
            for (self.items) |item| item.deinit(allocator);
            allocator.free(self.items);
        }
        if (self.distances.len > 0) allocator.free(self.distances);
        if (self.geo_distances.len > 0) allocator.free(self.geo_distances);
        if (self.geo_distances_f64.len > 0) allocator.free(self.geo_distances_f64);
        if (self.scores.len > 0) allocator.free(self.scores);
        if (self.bm25_scores.len > 0) allocator.free(self.bm25_scores);
        if (self.aggregate_result) |ar| ar.deinit(allocator);
        if (self.agg_partials) |partials| {
            for (partials) |*p| p.deinit(allocator);
            allocator.free(partials);
        }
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

        if (f.op == .exists) {
            if (f.value != .boolean) return false;
            if ((v != .absent) != f.value.boolean) return false;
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
            .starts_with => v == .string and f.value == .string and std.mem.startsWith(u8, v.string, f.value.string),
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
                for (f.value.array) |cand| {
                    if (Value.compare(v, cand) == .eq) break :blk false;
                }
                break :blk true;
            },
            .exists => unreachable,
        };
        if (!ok) return false;
    }
    return true;
}

/// Bounded per-parent fail-closed RLS policy cache for CollectionGroup queries (Mode 5).
/// Resolves each distinct parent collection's `PreparedListPolicy` once per query; literal child
/// overrides or nested-collection fallbacks return `null` from `prepareListPolicy` and fall back
/// to exact per-row `canList`.
const CgParentRlsCache = struct {
    const max_entries = 16;
    const max_parent_bytes = 256;
    const RlsPrecheck = enum(u2) { unknown, denied, allowed };
    const Entry = struct {
        parent_buf: [max_parent_bytes]u8 = undefined,
        parent_len: usize = 0,
        prep: ?security.RlsEngine.PreparedListPolicy = null,
    };
    entries: [max_entries]Entry = undefined,
    len: usize = 0,

    fn lookupOrPrepare(
        self: *@This(),
        rls: *const security.RlsEngine,
        a: security.AuthContext,
        parent: Path,
        membership: ?security.MembershipLookup,
    ) ?*const security.RlsEngine.PreparedListPolicy {
        for (0..self.len) |i| {
            const ent = &self.entries[i];
            if (std.mem.eql(u8, ent.parent_buf[0..ent.parent_len], parent.bytes)) {
                return if (ent.prep) |*p| p else null;
            }
        }
        if (self.len < max_entries and parent.bytes.len <= max_parent_bytes) {
            const ent = &self.entries[self.len];
            @memcpy(ent.parent_buf[0..parent.bytes.len], parent.bytes);
            ent.parent_len = parent.bytes.len;
            const stable_parent = Path{ .bytes = ent.parent_buf[0..ent.parent_len] };
            ent.prep = rls.prepareListPolicy(stable_parent, a, membership);
            self.len += 1;
            return if (ent.prep) |*p| p else null;
        }
        return null;
    }

    /// Pre-fetch static RLS decision for a direct child path under its parent collection.
    /// Returns `false` ONLY when `prepareListPolicy(parent)` proved all direct children of `parent`
    /// are statically denied (with ZERO literal child overrides). Returns `true` when statically
    /// allowed for all direct children, or `null` when record-dependent / override / uncached.
    fn staticDecisionForPath(
        self: *@This(),
        rls: *const security.RlsEngine,
        a: security.AuthContext,
        rec_path: Path,
        membership: ?security.MembershipLookup,
    ) ?bool {
        const parent = rec_path.parent() orelse return null;
        if (self.lookupOrPrepare(rls, a, parent, membership)) |p| {
            return p.static_decision;
        }
        return null;
    }

    fn eval(
        self: *@This(),
        rls: *const security.RlsEngine,
        a: security.AuthContext,
        rec_path: Path,
        rec_payload: model.Value,
        membership: ?security.MembershipLookup,
    ) bool {
        const parent = rec_path.parent() orelse return rls.canList(rec_path, a, rec_payload, membership);
        if (self.lookupOrPrepare(rls, a, parent, membership)) |p| {
            return rls.evalPreparedList(p, a, rec_path, rec_payload, membership);
        }
        return rls.canList(rec_path, a, rec_payload, membership);
    }
};

/// Zero-allocation streaming fulltext tokenizer matching `core/partition/fulltext.zig` rules
/// (ASCII lowercase, `[a-zA-Z0-9_]` + UTF-8 `>= 0x80`, 128-byte token cap, saturating TF/DL).
const StreamingBm25Matcher = struct {
    q_tokens: []const []const u8,
    q_map: ?*const std.StringHashMapUnmanaged(usize),
    min_len: usize,
    max_len: usize,

    fn init(q_tokens: []const []const u8, q_map: ?*const std.StringHashMapUnmanaged(usize)) @This() {
        var min_l: usize = std.math.maxInt(usize);
        var max_l: usize = 0;
        for (q_tokens) |qt| {
            if (qt.len < min_l) min_l = qt.len;
            if (qt.len > max_l) max_l = qt.len;
        }
        return .{
            .q_tokens = q_tokens,
            .q_map = q_map,
            .min_len = min_l,
            .max_len = max_l,
        };
    }

    inline fn recordToken(self: *const @This(), tok: []const u8, tfs: []u32, dl: *u32) void {
        dl.* +|= 1;
        if (tok.len < self.min_len or tok.len > self.max_len) return;
        if (self.q_map) |qm| {
            if (qm.get(tok)) |ti| {
                tfs[ti] +|= 1;
            }
        } else {
            for (self.q_tokens, 0..) |qt, ti| {
                if (tok.len == qt.len and std.mem.eql(u8, tok, qt)) {
                    tfs[ti] +|= 1;
                    return;
                }
            }
        }
    }

    fn scanString(self: *const @This(), text: []const u8, tfs: []u32, dl: *u32) void {
        var tok_buf: [128]u8 = undefined;
        var tok_len: usize = 0;
        for (text) |c| {
            const is_alnum = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c >= 0x80;
            if (is_alnum) {
                const lc = if (c >= 'A' and c <= 'Z') c + 32 else c;
                if (tok_len < 128) {
                    tok_buf[tok_len] = lc;
                    tok_len += 1;
                }
            } else if (tok_len > 0) {
                self.recordToken(tok_buf[0..tok_len], tfs, dl);
                tok_len = 0;
            }
        }
        if (tok_len > 0) {
            self.recordToken(tok_buf[0..tok_len], tfs, dl);
        }
    }

    fn scanValue(self: *const @This(), val: Value, tfs: []u32, dl: *u32) void {
        switch (val) {
            .string => |s| self.scanString(s, tfs, dl),
            .array => |items| {
                for (items) |it| self.scanValue(it, tfs, dl);
            },
            .object => |fields| {
                for (fields) |f| self.scanValue(f.value, tfs, dl);
            },
            else => {},
        }
    }

    /// Streams `doc` (or `field_opt` inside `doc`) into `out_tfs` (length == `q_tokens.len`) with
    /// zero heap allocations. Returns `dl` if matched under `mode`, else `null`.
    fn extractQueryTfs(
        self: *const @This(),
        doc: Value,
        field_opt: ?[]const u8,
        mode: partition.fulltext.MatchMode,
        out_tfs: []u32,
    ) ?u32 {
        const target_val: Value = if (field_opt) |fld|
            (if (fld.len > 0) partition.index_manager.getFieldByName(doc, fld) else doc)
        else
            doc;
        if (target_val == .absent) return null;

        @memset(out_tfs, 0);
        var dl: u32 = 0;
        self.scanValue(target_val, out_tfs, &dl);
        if (dl == 0) return null;

        var matched_any = false;
        for (out_tfs) |tf| {
            if (tf > 0) {
                matched_any = true;
            } else if (mode == .all_terms) {
                return null;
            }
        }
        if (!matched_any) return null;
        return dl;
    }
};

pub const Executor = struct {
    pub fn execute(
        allocator: Allocator,
        engine: *PartitionEngine,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) anyerror!QueryOutcome {
        const start_ns = engine.clock.nowNs();

        // Cross-partition CollectionGroup fan-out on single-node PartitionEngine holding multiple logical partitions
        if (ast.collection_group) |cg| {
            // 1. Validate AST & compatibility matrix BEFORE partition discovery (prevents partition count oracle)
            if (try Planner.validateAst(allocator, ast, budget)) |fail| {
                return .{ .err = fail };
            }

            // 2. Static fail-closed RLS feasibility gate BEFORE partition discovery (zero partition count / revision leak!)
            if (auth) |ctx| {
                if (!engine.rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, engine.membership)) {
                    const empty_agg: ?agg_mod.AggregateResult = if (ast.aggregate) |agg_spec| blk_ea: {
                        const owned_spec = try agg_mod.OwnedAggregateSpec.fromSpec(allocator, agg_spec);
                        defer owned_spec.deinit(allocator);
                        break :blk_ea try agg_mod.buildEmptyAggregateResult(allocator, owned_spec);
                    } else null;
                    errdefer if (empty_agg) |ea| ea.deinit(allocator);
                    const empty_items = try allocator.alloc(RecordEnvelope, 0);
                    errdefer allocator.free(empty_items);
                    const empty_refs = try allocator.alloc(RefResult, 0);
                    const end_ns = engine.clock.nowNs();
                    const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
                    return .{ .ok = .{
                        .items = empty_items,
                        .count = 0,
                        .next_page_cursor = null,
                        .snapshot_revision = 0,
                        .included_refs = empty_refs,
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
                        .aggregate_result = empty_agg,
                    } };
                }
            }

            // 3. Only collapse scope_prefix to a single partition when an explicit non-auto,
            //    non-bucketed boundary rule covers scope_prefix and no deeper rule can route descendants elsewhere.
            const single_pid_opt: ?[]u8 = if (cg.scope_prefix) |scope|
                try planner_mod.resolveSinglePartitionForCollectionGroupScope(allocator, engine.boundaries, scope, cg.collection_id)
            else
                null;
            defer if (single_pid_opt) |p| allocator.free(p);

            const pids: [][]u8 = if (single_pid_opt) |spid| blk_sp: {
                const arr = try allocator.alloc([]u8, 1);
                errdefer allocator.free(arr);
                arr[0] = try allocator.dupe(u8, spid);
                break :blk_sp arr;
            } else try engine.discoverPartitionsBoundedAlloc(allocator, budget.max_partitions +| 1);
            defer {
                for (pids) |p| allocator.free(p);
                allocator.free(pids);
            }

            if (pids.len == 0) {
                // Still run planner so INDEX_REQUIRED / empty AggregateResult execute faithfully
                const has_ft = engine.activeFulltextIndex() != null;
                const has_vec = engine.activeVectorIndex() != null;
                const plan_out = try Planner.planWithIndexes(
                    allocator,
                    ast,
                    engine.boundaries,
                    &engine.index_mgr,
                    engine.rls,
                    auth,
                    engine.membership,
                    budget,
                    has_ft,
                    has_vec,
                );
                switch (plan_out) {
                    .err => |fail| return .{ .err = fail },
                    .ok => |plan| {
                        defer plan.deinit(allocator);
                        return executePlanInternal(allocator, engine, &plan, ast.page_cursor, auth, budget, start_ns, true, false, null);
                    },
                }
            }

            if (pids.len > budget.max_partitions) {
                return .{ .err = .{
                    .code = .too_many_partitions,
                    .message = try allocator.dupe(u8, "collection_group exceeds max_partitions"),
                } };
            }

            var targets_stack: [32]scatter_mod.PartitionTarget = undefined;
            const targets_heap: ?[]scatter_mod.PartitionTarget = if (pids.len > targets_stack.len)
                try allocator.alloc(scatter_mod.PartitionTarget, pids.len)
            else
                null;
            defer if (targets_heap) |th| allocator.free(th);
            const targets: []scatter_mod.PartitionTarget = if (targets_heap) |th| th else targets_stack[0..pids.len];
            for (pids, 0..) |pid, i| {
                targets[i] = .{
                    .partition_id = pid,
                    .storage_partition_id = pid,
                    .engine = engine,
                };
            }
            const sg_out = try scatter_mod.ScatterGatherExecutor.executeTargets(allocator, targets, ast, auth, budget);
            switch (sg_out) {
                .err => |fail| return .{ .err = fail },
                .ok => |sg| {
                    var sg_owned = true;
                    errdefer if (sg_owned) sg.deinit(allocator);
                    // Compute max_rev ONLY over partitions that returned at least 1 authorized item/group/count (0 when 0 results overall)
                    var max_rev: u64 = 0;
                    const any_authorized = sg.items.len > 0 or sg.count > 0 or
                        (if (sg.aggregate_result) |ar| ar.groups.len > 0 else false);
                    if (any_authorized) {
                        for (sg.sync_cursor.partition_cursors, 0..) |pc, pi| {
                            const part_had_results = if (pi < sg.explain.per_partition.len)
                                (sg.explain.per_partition[pi].results_returned > 0 or (ast.count_only and pc.revision > 0))
                            else
                                false;
                            if (part_had_results and pc.revision > max_rev) {
                                max_rev = pc.revision;
                            }
                        }
                    }
                    const primary_pk: PlanKind = if (sg.explain.per_partition.len > 0) sg.explain.per_partition[0].plan_kind else .collection_group_scan;
                    const idx_id: ?u32 = if (sg.explain.per_partition.len > 0) sg.explain.per_partition[0].index_id else null;
                    const idx_name: ?[]const u8 = if (sg.explain.per_partition.len > 0 and sg.explain.per_partition[0].index_name != null)
                        try allocator.dupe(u8, sg.explain.per_partition[0].index_name.?)
                    else
                        null;
                    var warn = false;
                    for (sg.explain.per_partition) |rep| {
                        warn = warn or rep.unindexed_scan_warning;
                    }
                    const res = QueryResult{
                        .items = sg.items,
                        .count = sg.count,
                        .next_page_cursor = sg.next_page_cursor,
                        .snapshot_revision = max_rev,
                        .included_refs = sg.included_refs,
                        .explain = .{
                            .plan_kind = primary_pk,
                            .index_id = idx_id,
                            .index_name = idx_name,
                            .records_scanned = sg.explain.records_scanned,
                            .results_returned = sg.explain.results_returned,
                            .rls_filtered = sg.explain.rls_filtered,
                            .elapsed_us = sg.explain.elapsed_us,
                            .estimated_cost = 0,
                            .unindexed_scan_warning = warn,
                        },
                        .unindexed_scan_warning = warn,
                        .geo_distances = sg.geo_distances,
                        .geo_distances_f64 = sg.geo_distances_f64,
                        .aggregate_result = sg.aggregate_result,
                        .arena = sg.arena,
                    };
                    sg_owned = false;
                    sg.sync_cursor.deinit(allocator);
                    sg.explain.deinit(allocator);
                    return .{ .ok = res };
                },
            }
        }

        // 1. Plan query (AST normalize, RLS injection, READY index selection, bounds)
        // Note: Executor runs strictly read-only under shared read lock; `owned_fulltext`
        // is maintained exclusively on write/init/online-build paths.
        const has_ft = engine.activeFulltextIndex() != null;
        const has_vec = engine.activeVectorIndex() != null;
        const plan_out = try Planner.planWithIndexes(
            allocator,
            ast,
            engine.boundaries,
            &engine.index_mgr,
            engine.rls,
            auth,
            engine.membership,
            budget,
            has_ft,
            has_vec,
        );
        switch (plan_out) {
            .err => |fail| return .{ .err = fail },
            .ok => |plan| {
                defer plan.deinit(allocator);
                return executePlanInternal(allocator, engine, &plan, ast.page_cursor, auth, budget, start_ns, true, false, null);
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
        return executePlanInternal(allocator, engine, plan, page_cursor, auth, budget, start_ns, false, false, null);
    }

    pub fn executePlanIntoArena(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        page_cursor: ?PageCursor,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
        external_result_arena: *std.heap.ArenaAllocator,
    ) anyerror!QueryOutcome {
        return executePlanInternal(allocator, engine, plan, page_cursor, auth, budget, start_ns, false, false, external_result_arena);
    }

    pub fn executePlanAggregatePartials(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
    ) anyerror!QueryOutcome {
        return executePlanInternal(allocator, engine, plan, null, auth, budget, start_ns, false, true, null);
    }

    fn executePlanInternal(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        page_cursor: ?PageCursor,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
        use_result_arena: bool,
        emit_agg_partials: bool,
        external_result_arena: ?*std.heap.ArenaAllocator,
    ) anyerror!QueryOutcome {
        const snap = try engine.openSnapshot();
        defer engine.releaseSnapshot(snap);

        const cur_rev = try engine.currentRevision(plan.partition_id, snap.seq);
        const cur_epoch = engine.databaseEpoch();
        const cur_sec_ver = engine.currentSecurityVersion();

        // Validate PageCursor if supplied (skip gcFloorRevision lookup entirely when page_cursor == null)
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
            const gc_floor = try engine.gcFloorRevision(plan.partition_id, snap.seq);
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
            const empty_agg: ?agg_mod.AggregateResult = if (plan.aggregate) |agg_spec|
                try agg_mod.buildEmptyAggregateResult(allocator, agg_spec)
            else
                null;
            errdefer if (empty_agg) |ea| ea.deinit(allocator);
            const empty_partials: ?[]agg_mod.AggPartialGroup = if (plan.aggregate != null and emit_agg_partials)
                try allocator.alloc(agg_mod.AggPartialGroup, 0)
            else
                null;
            errdefer if (empty_partials) |ep| allocator.free(ep);
            return .{
                .ok = .{
                    .items = if (external_result_arena != null) &.{} else try allocator.alloc(RecordEnvelope, 0),
                    .count = 0,
                    .next_page_cursor = null,
                    // Do not expose private partition activity on statically denied queries.
                    .snapshot_revision = 0,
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
                    .aggregate_result = empty_agg,
                    .agg_partials = empty_partials,
                    .external_arena = external_result_arena != null,
                },
            };
        }

        // Dedicated Server-Side Aggregation path (strict row-level RLS before accumulation, never reads GlobalIndexManager)
        if (plan.aggregate) |agg_spec| {
            return executeAggregatePlan(
                allocator,
                engine,
                plan,
                agg_spec,
                snap.seq,
                cur_rev,
                auth,
                budget,
                start_ns,
                emit_agg_partials,
            );
        }

        // Dedicated RAG / Hybrid RRF (BM25 + HNSW) path (strict post-RLS rank re-indexing & strict_rls_bm25_idf)
        if (plan.hybrid) |hyb_spec| {
            return executeHybridRrfPlan(
                allocator,
                engine,
                plan,
                hyb_spec,
                snap.seq,
                cur_rev,
                cur_epoch,
                cur_sec_ver,
                page_cursor,
                auth,
                budget,
                start_ns,
                use_result_arena,
            );
        }

        // Dedicated Geo / Spatial path (`nearGeo` / `withinBox`, grouped RLS budget, Haversine post-RLS)
        if (plan.geo) |gq| {
            return executeGeoPlan(
                allocator,
                engine,
                plan,
                gq,
                snap.seq,
                cur_rev,
                cur_epoch,
                cur_sec_ver,
                page_cursor,
                auth,
                budget,
                start_ns,
            );
        }

        // Cursor tuple order always matches `(plan.order_by, path ASC)`:
        // - When `needs_in_memory_sort` is true, results are explicitly sorted by `(plan.order_by, path ASC)`.
        // - When `needs_in_memory_sort` is false, the planner guarantees physical scan order equals `(plan.order_by, path ASC)`.
        const eff_sort_fields: []const QueryOrderBy = plan.order_by;

        const eff_limit: usize = @min(plan.limit orelse budget.max_results, budget.max_results);
        const eff_max_scan: usize = if (plan.count_only) @as(usize, budget.max_count_scan_records) else budget.max_scan_records;
        const rls_residual_active = plan.apply_rls_residual and auth != null;
        const eff_max_rls_filtered_per_branch: usize = if (plan.count_only)
            budget.max_count_rls_filtered_per_branch
        else
            budget.max_rls_filtered_per_branch;
        const cg_needs_path_sort = plan.collection_group != null and plan.order_by.len == 0 and blk_cg_ps: {
            if (plan.scan_ranges.len != 1) break :blk_cg_ps true;
            const sr0 = plan.scan_ranges[0];
            const id = sr0.index_def orelse break :blk_cg_ps false;
            if (id.fields.len == 0) break :blk_cg_ps false;
            if (id.kind == .array_contains) {
                var has_ac = false;
                for (sr0.branch_filters) |f| {
                    if (f.op == .array_contains and std.mem.eql(u8, f.field, id.fields[0].name)) {
                        has_ac = true;
                        break;
                    }
                }
                break :blk_cg_ps !has_ac;
            }
            // If ALL fields of the scalar/composite index are fixed by exact `==`,
            // the physical index scan is already in strict `path ASC` order.
            for (id.fields) |idx_f| {
                var eq_bound = false;
                for (sr0.branch_filters) |f| {
                    if (f.op == .eq and std.mem.eql(u8, f.field, idx_f.name)) {
                        eq_bound = true;
                        break;
                    }
                }
                if (!eq_bound) break :blk_cg_ps true;
            }
            break :blk_cg_ps false;
        };
        const eff_needs_sort = plan.needs_in_memory_sort or cg_needs_path_sort;
        const can_early_stop = !eff_needs_sort and !plan.count_only;
        const use_bounded_topk = eff_needs_sort and !plan.count_only;
        const topk_cap: usize = eff_limit +| 1;
        const should_prefetch = engine.lsm.totalSstableBytes() > engine.lsm.blockCacheCapacity();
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

        var result_arena_ptr: ?*std.heap.ArenaAllocator = null;
        var result_arena_owned = false;
        const direct_external_arena = (external_result_arena != null) and !plan.count_only and !use_bounded_topk;
        if (direct_external_arena) {
            result_arena_ptr = external_result_arena;
            result_arena_owned = false;
        } else if (use_result_arena and !plan.count_only and !use_bounded_topk) {
            const ptr = try allocator.create(std.heap.ArenaAllocator);
            ptr.* = std.heap.ArenaAllocator.init(allocator);
            result_arena_ptr = ptr;
            result_arena_owned = true;
        }
        defer if (result_arena_owned) {
            if (result_arena_ptr) |a| {
                a.deinit();
                allocator.destroy(a);
            }
        };
        const item_alloc: Allocator = if (result_arena_ptr) |a| a.allocator() else allocator;

        var candidates_owned = true;
        var candidates: std.ArrayList(RecordEnvelope) = .empty;
        defer if (candidates_owned) {
            if (result_arena_ptr == null) {
                for (candidates.items) |r| r.deinit(allocator);
                candidates.deinit(allocator);
            }
        };

        var records_scanned: usize = 0;
        var authorized_scanned: usize = 0;
        var rls_filtered: usize = 0;
        var streamed_count: usize = 0;
        var early_stop_has_more = false;
        var arena_wasted_decodes: usize = 0;
        const max_arena_wasted_decodes: usize = 8;

        var cg_rls_cache = CgParentRlsCache{};
        const prepared_rls: ?security.RlsEngine.PreparedListPolicy = if (plan.apply_rls_residual and auth != null and plan.collection_group == null)
            engine.rls.prepareListPolicy(plan.collection_path, auth.?, engine.membership)
        else
            null;

        // Pre-validate and pre-tokenize/deduplicate fulltext query ONCE per execution
        // (never re-tokenizing query text per candidate record).
        var ft_query_tokens_owned: ?[][]u8 = null;
        defer if (ft_query_tokens_owned) |toks| partition.fulltext.freeTokenSlice(allocator, toks);
        var ft_query_tokens: []const []const u8 = &.{};
        if (plan.fulltext) |ftq| {
            if (ftq.text.len > ast_mod.max_fulltext_query_bytes) {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "fulltext query text exceeds max_fulltext_query_bytes"),
                } };
            }
            if (ftq.field) |fld| {
                if (fld.len > ast_mod.max_fulltext_field_bytes) {
                    return .{ .err = .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "fulltext field exceeds max_fulltext_field_bytes"),
                    } };
                }
            }
            const toks = try partition.fulltext.tokenizeAlloc(allocator, ftq.text);
            ft_query_tokens_owned = toks;
            if (toks.len > ast_mod.max_fulltext_query_tokens) {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "fulltext query tokens exceed max_fulltext_query_tokens"),
                } };
            }
            ft_query_tokens = toks;
        }

        // Fast path: VectorIndex HNSW lookup or dev-mode SIMD unindexed scan
        const active_vec = engine.activeVectorIndex();
        const used_vector_index = (plan.plan_kind == .vector_index_scan and plan.vector != null and active_vec != null and plan.primary_index_id != null);

        // Fast path: FulltextIndex inverted index lookup when a READY fulltext index is attached or built-in
        const active_ft = engine.activeFulltextIndex();
        const used_fulltext_index = (plan.plan_kind == .fulltext_index_scan and plan.fulltext != null and active_ft != null);
        const reported_plan_kind: PlanKind = if (plan.plan_kind == .vector_index_scan and !used_vector_index)
            .primary_scan
        else if (plan.plan_kind == .fulltext_index_scan and !used_fulltext_index)
            .primary_scan
        else
            plan.plan_kind;

        var vector_distances: []f32 = &.{};
        var vector_distances_owned = true;
        defer if (vector_distances_owned and vector_distances.len > 0) allocator.free(vector_distances);

        if (plan.vector) |vq| {
            const ScoredItem = struct {
                rec: RecordEnvelope,
                dist: f32,
            };
            var scored: std.ArrayList(ScoredItem) = .empty;
            defer {
                if (result_arena_ptr == null) {
                    for (scored.items) |s| s.rec.deinit(item_alloc);
                }
                scored.deinit(allocator);
            }

            if (used_vector_index) {
                const vi = active_vec.?;
                const idx_id = plan.primary_index_id.?;
                const has_post_filters = rls_residual_active or plan.fulltext != null or blk_hf: {
                    for (plan.scan_ranges) |sr| {
                        if (sr.branch_filters.len > 0) break :blk_hf true;
                    }
                    break :blk_hf false;
                };
                const target_k: usize = if (plan.count_only) partition.vector_index.max_vector_k else @min(eff_limit, partition.vector_index.max_vector_k);
                var fetch_k: usize = if (has_post_filters or plan.count_only)
                    @min(@max(target_k * 4, 64), partition.vector_index.max_vector_k)
                else
                    @min(@max(target_k, 1), partition.vector_index.max_vector_k);

                // Deduplicate already-evaluated paths across fetch_k expansion retries so we never
                // re-read LSM records, double-charge scan budgets, or reset RLS filtered counters.
                var seen_vec_paths: std.StringHashMapUnmanaged(void) = .empty;
                defer {
                    var kit = seen_vec_paths.keyIterator();
                    while (kit.next()) |k| allocator.free(k.*);
                    seen_vec_paths.deinit(allocator);
                }
                var branch_rls_filtered: usize = 0;
                var branch_non_visible_skipped: usize = 0;

                var expansion_attempt: usize = 0;
                while (expansion_attempt < 4) : (expansion_attempt += 1) {
                    const hits = vi.searchIndex(
                        allocator,
                        plan.partition_id,
                        idx_id,
                        vq.values,
                        fetch_k,
                        vq.ef_search,
                        vq.max_distance,
                    ) catch |err| switch (err) {
                        error.InvalidVector, error.DimensionMismatch => return .{ .err = .{
                            .code = .invalid_argument,
                            .message = try allocator.dupe(u8, "invalid vector query or dimension mismatch"),
                        } },
                        error.BudgetExceeded => return .{ .err = .{
                            .code = .query_too_expensive,
                            .message = try allocator.dupe(u8, "vector search budget exceeded"),
                        } },
                        error.OutOfMemory => return error.OutOfMemory,
                    };
                    defer {
                        for (hits) |h| h.deinit(allocator);
                        allocator.free(hits);
                    }

                    for (hits) |hit| {
                        if (seen_vec_paths.contains(hit.path)) continue;
                        {
                            const seen_key = try allocator.dupe(u8, hit.path);
                            errdefer allocator.free(seen_key);
                            try seen_vec_paths.put(allocator, seen_key, {});
                        }

                        records_scanned += 1;
                        const cand_path = Path.parse(hit.path) catch continue;
                        if (!cand_path.hasPrefix(plan.collection_path) or cand_path.eql(plan.collection_path)) continue;
                        if (plan.shallow and cand_path.depth() != base_depth + 1) continue;
                        if (plan.depth) |md| {
                            const d = cand_path.depth();
                            if (d < base_depth or (d - base_depth) > md) continue;
                        }

                        _ = scratch_arena.reset(.retain_capacity);
                        const scratch = scratch_arena.allocator();
                        const rec = (try engine.getEnvelopeDirectWithAllocator(scratch, plan.partition_id, cand_path, snap.seq)) orelse {
                            if (rls_residual_active) {
                                branch_non_visible_skipped += 1;
                                if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                            }
                            continue;
                        };
                        if (rec.deleted) continue;

                        if (rls_residual_active) {
                            const allowed = if (prepared_rls) |*prep|
                                engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                            else
                                engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                            if (!allowed) {
                                rls_filtered += 1;
                                branch_rls_filtered += 1;
                                if (branch_rls_filtered > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                                continue;
                            }
                        }
                        authorized_scanned += 1;
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                            } };
                        }

                        if (!matchesAnyBranch(rec.payload, rec.path, plan.scan_ranges)) continue;
                        if (plan.fulltext) |ftq| {
                            if (!try matchesFulltext(scratch, rec.payload, ftq.field, ftq.match_mode, ft_query_tokens)) continue;
                        }

                        // Re-verify live MVCC snapshot vector & exact distance
                        const fval = partition.index_manager.getFieldByName(rec.payload, vq.field);
                        const live_vec = (try partition.vector_index.extractVectorFromValueAlloc(scratch, fval, vq.values.len)) orelse continue;
                        const live_dist = partition.vector_index.computeRawDistance(vq.metric, vq.values, live_vec);
                        if (vq.max_distance) |md| {
                            if (live_dist > md) continue;
                        }

                        if (plan.count_only) {
                            streamed_count += 1;
                            continue;
                        }

                        const owned_rec = try rec.clone(item_alloc);
                        errdefer if (result_arena_ptr == null) owned_rec.deinit(item_alloc);
                        try scored.append(allocator, .{ .rec = owned_rec, .dist = live_dist });
                    }

                    // Stop if we satisfied k, or HNSW returned fewer than fetch_k (no more candidates), or we hit max_vector_k
                    if (plan.count_only or scored.items.len >= target_k or hits.len < fetch_k or fetch_k >= partition.vector_index.max_vector_k) {
                        break;
                    }
                    fetch_k = @min(fetch_k * 4, partition.vector_index.max_vector_k);
                }
            } else {
                // Dev-mode bounded unindexed SIMD scan
                for (plan.scan_ranges) |sr| {
                    var it = try engine.lsm.iterator(sr.start_key, sr.end_key, snap.seq);
                    defer it.deinit();
                    var branch_rls_filtered: usize = 0;
                    while (try it.next()) |kv| {
                        records_scanned += 1;
                        _ = scratch_arena.reset(.retain_capacity);
                        const scratch = scratch_arena.allocator();
                        const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                        if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) continue;
                        if (plan.shallow and parsed.path.depth() != base_depth + 1) continue;
                        if (plan.depth) |md| {
                            const d = parsed.path.depth();
                            if (d < base_depth or (d - base_depth) > md) continue;
                        }
                        const rec = try storage_codec.decodeRecordValue(scratch, parsed.partition_id, parsed.path, kv.value);
                        if (rec.deleted) continue;

                        if (rls_residual_active) {
                            const allowed = if (prepared_rls) |*prep|
                                engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                            else
                                engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                            if (!allowed) {
                                rls_filtered += 1;
                                branch_rls_filtered += 1;
                                if (branch_rls_filtered > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                                continue;
                            }
                        }
                        authorized_scanned += 1;
                        if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                            return .{ .err = .{
                                .code = .index_required,
                                .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                .message = try allocator.dupe(u8, "unindexed vector scan exceeded unindexed_scan_threshold"),
                            } };
                        }
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                            } };
                        }

                        if (!matchesAllFilters(rec.payload, rec.path, sr.branch_filters)) continue;
                        if (plan.fulltext) |ftq| {
                            if (!try matchesFulltext(scratch, rec.payload, ftq.field, ftq.match_mode, ft_query_tokens)) continue;
                        }
                        const fval = partition.index_manager.getFieldByName(rec.payload, vq.field);
                        const live_vec = (try partition.vector_index.extractVectorFromValueAlloc(scratch, fval, vq.values.len)) orelse continue;
                        const live_dist = partition.vector_index.computeRawDistance(vq.metric, vq.values, live_vec);
                        if (vq.max_distance) |md| {
                            if (live_dist > md) continue;
                        }

                        if (needs_dedup) {
                            if (seen_paths.contains(rec.path.bytes)) continue;
                            const path_key = try allocator.dupe(u8, rec.path.bytes);
                            errdefer allocator.free(path_key);
                            try seen_paths.put(allocator, path_key, {});
                        }

                        if (plan.count_only) {
                            streamed_count += 1;
                            continue;
                        }

                        const owned_rec = try rec.clone(item_alloc);
                        errdefer if (result_arena_ptr == null) owned_rec.deinit(item_alloc);
                        try scored.append(allocator, .{ .rec = owned_rec, .dist = live_dist });
                    }
                }
            }

            if (!plan.count_only) {
                std.mem.sort(ScoredItem, scored.items, {}, struct {
                    fn less(_: void, a: ScoredItem, b: ScoredItem) bool {
                        if (a.dist != b.dist) return a.dist < b.dist;
                        return std.mem.lessThan(u8, a.rec.path.bytes, b.rec.path.bytes);
                    }
                }.less);

                const take_n = @min(scored.items.len, eff_limit);
                if (plan.order_by.len > 0 and take_n > 1) {
                    const ObSortCtx = struct {
                        ob: []const QueryOrderBy,
                        fn less(ctx: @This(), a: ScoredItem, b: ScoredItem) bool {
                            return compareRecords(a.rec, b.rec, ctx.ob) == .lt;
                        }
                    };
                    std.mem.sort(ScoredItem, scored.items[0..take_n], ObSortCtx{ .ob = plan.order_by }, ObSortCtx.less);
                }
                vector_distances = try allocator.alloc(f32, take_n);
                try candidates.ensureTotalCapacity(item_alloc, candidates.items.len + take_n);
                for (scored.items[0..take_n], 0..) |s, i| {
                    candidates.appendAssumeCapacity(s.rec);
                    vector_distances[i] = s.dist;
                }
                if (result_arena_ptr == null) {
                    for (scored.items[take_n..]) |s| s.rec.deinit(item_alloc);
                }
                // Ownership of `0..take_n` transferred to `candidates`
                scored.clearRetainingCapacity();
            }
        } else if (used_fulltext_index) {
            const ftq = plan.fulltext.?;
            const ft_eng = active_ft.?;
            const ft_mode: partition.fulltext.MatchMode = switch (ftq.match_mode) {
                .all_terms => .all_terms,
                .any_term => .any_term,
            };

            var ft_arena = std.heap.ArenaAllocator.init(allocator);
            defer ft_arena.deinit();
            const ft_paths = ft_eng.searchWithModeBounded(
                plan.partition_id,
                ftq.text,
                ft_mode,
                partition.fulltext.max_search_candidates,
                ft_arena.allocator(),
            ) catch |err| switch (err) {
                error.BudgetExceeded => return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "fulltext search candidate budget exceeded"),
                } },
                error.OutOfMemory => return error.OutOfMemory,
            };

            // Binary-search past `page_cursor.last_path` when results are naturally ordered by `path ASC`
            var start_idx: usize = 0;
            if (page_cursor) |pc| {
                if (!eff_needs_sort and plan.order_by.len == 0) {
                    var lo: usize = 0;
                    var hi: usize = ft_paths.len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        if (std.mem.order(u8, ft_paths[mid].bytes, pc.last_path.bytes) != .gt) {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    start_idx = lo;
                }
            }

            var branch_rls_filtered: usize = 0;
            var branch_non_visible_skipped: usize = 0;
            for (ft_paths[start_idx..]) |cand_path| {
                records_scanned += 1;
                if (!rls_residual_active) {
                    authorized_scanned += 1;
                    const is_lookahead = can_early_stop and candidates.items.len == eff_limit;
                    const scan_limit: usize = if (is_lookahead) eff_max_scan +| 1 else eff_max_scan;
                    if (authorized_scanned > scan_limit) {
                        return .{ .err = .{
                            .code = .query_too_expensive,
                            .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                        } };
                    }
                }
                const ft_path_excluded = if (plan.collection_group) |cg|
                    !matchesCollectionGroupPath(cg, engine.boundaries, cand_path)
                else
                    (!cand_path.hasPrefix(plan.collection_path) or cand_path.eql(plan.collection_path));
                if (ft_path_excluded) {
                    if (rls_residual_active) {
                        branch_non_visible_skipped += 1;
                        if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                            return .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                            } };
                        }
                    }
                    continue;
                }
                if (plan.collection_group == null and plan.shallow) {
                    if (cand_path.depth() != base_depth + 1) {
                        if (rls_residual_active) {
                            branch_non_visible_skipped += 1;
                            if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                } };
                            }
                        }
                        continue;
                    }
                } else if (plan.collection_group == null and plan.depth != null) {
                    const md = plan.depth.?;
                    const d = cand_path.depth();
                    if (d < base_depth or (d - base_depth) > md) {
                        if (rls_residual_active) {
                            branch_non_visible_skipped += 1;
                            if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                } };
                            }
                        }
                        continue;
                    }
                }

                _ = scratch_arena.reset(.retain_capacity);
                const scratch = scratch_arena.allocator();

                const FtRowCtx = struct {
                    allocator: Allocator,
                    engine: *const PartitionEngine,
                    plan: *const PhysicalPlan,
                    auth: ?AuthContext,
                    prepared_rls: ?*const security.RlsEngine.PreparedListPolicy,
                    rls_residual_active: bool,
                    can_early_stop: bool,
                    eff_limit: usize,
                    eff_max_scan: usize,
                    eff_max_rls_filtered_per_branch: usize,
                    eff_needs_sort: bool,
                    use_bounded_topk: bool,
                    topk_cap: usize,
                    eff_sort_fields: []const QueryOrderBy,
                    page_cursor: ?PageCursor,
                    ftq: planner_mod.OwnedFulltextQuery,
                    ft_query_tokens: []const []const u8,
                    scratch: Allocator,
                    item_alloc: Allocator,
                    result_arena_ptr: ?*std.heap.ArenaAllocator,
                    rls_filtered: *usize,
                    branch_rls_filtered: *usize,
                    branch_non_visible_skipped: *usize,
                    authorized_scanned: *usize,
                    streamed_count: *usize,
                    early_stop_has_more: *bool,
                    candidates: *std.ArrayList(RecordEnvelope),
                    early_outcome: ?QueryOutcome = null,

                    fn onRecord(ctx: *@This(), rec_opt: ?*const RecordEnvelope) anyerror!void {
                        const rec = rec_opt orelse {
                            if (ctx.rls_residual_active) {
                                ctx.branch_non_visible_skipped.* += 1;
                                if (ctx.branch_non_visible_skipped.* > ctx.eff_max_rls_filtered_per_branch) {
                                    ctx.early_outcome = .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try ctx.allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                            }
                            return;
                        };

                        // Mandatory residual RLS check BEFORE charging authorized_scanned, filters, LIMIT, PageCursor, and count
                        // so hidden rows can never flip query_too_expensive on authorized padding.
                        if (ctx.rls_residual_active) {
                            const allowed = if (ctx.prepared_rls) |prep|
                                ctx.engine.rls.evalPreparedList(prep, ctx.auth.?, rec.path, rec.payload, ctx.engine.membership)
                            else
                                ctx.engine.rls.canList(rec.path, ctx.auth.?, rec.payload, ctx.engine.membership);
                            if (!allowed) {
                                ctx.rls_filtered.* += 1;
                                ctx.branch_rls_filtered.* += 1;
                                if (ctx.branch_rls_filtered.* > ctx.eff_max_rls_filtered_per_branch) {
                                    ctx.early_outcome = .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try ctx.allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                                return;
                            }
                            ctx.authorized_scanned.* += 1;
                            const is_lookahead = ctx.can_early_stop and ctx.candidates.items.len == ctx.eff_limit;
                            const scan_limit: usize = if (is_lookahead) ctx.eff_max_scan +| 1 else ctx.eff_max_scan;
                            if (ctx.authorized_scanned.* > scan_limit) {
                                ctx.early_outcome = .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try ctx.allocator.dupe(u8, "max_scan_records budget exceeded"),
                                } };
                                return;
                            }
                        }

                        // Re-verify fulltext match against live snapshot doc (enforces field restriction & guards against async index lag)
                        if (!try matchesFulltext(ctx.scratch, rec.payload, ctx.ftq.field, ctx.ftq.match_mode, ctx.ft_query_tokens)) {
                            return;
                        }
                        if (!matchesAnyBranch(rec.payload, rec.path, ctx.plan.scan_ranges)) {
                            return;
                        }

                        if (!ctx.eff_needs_sort or ctx.use_bounded_topk) {
                            if (ctx.page_cursor) |pc| {
                                if (compareRecordToCursor(rec.*, ctx.eff_sort_fields, pc) != .gt) {
                                    return;
                                }
                            }
                        }

                        if (ctx.plan.count_only) {
                            if (ctx.page_cursor) |pc| {
                                if (compareRecordToCursor(rec.*, ctx.eff_sort_fields, pc) != .gt) {
                                    return;
                                }
                            }
                            ctx.streamed_count.* += 1;
                            return;
                        }

                        if (ctx.can_early_stop and ctx.candidates.items.len == ctx.eff_limit) {
                            ctx.early_stop_has_more.* = true;
                            return;
                        }

                        if (ctx.use_bounded_topk) {
                            try admitTopKCandidate(ctx.allocator, ctx.candidates, rec.*, ctx.eff_sort_fields, ctx.topk_cap);
                        } else {
                            const owned_rec = try rec.clone(ctx.item_alloc);
                            errdefer if (ctx.result_arena_ptr == null) owned_rec.deinit(ctx.item_alloc);
                            try ctx.candidates.append(ctx.item_alloc, owned_rec);
                        }
                    }
                };

                var ft_row_ctx = FtRowCtx{
                    .allocator = allocator,
                    .engine = engine,
                    .plan = plan,
                    .auth = auth,
                    .prepared_rls = if (prepared_rls) |*prep| prep else null,
                    .rls_residual_active = rls_residual_active,
                    .can_early_stop = can_early_stop,
                    .eff_limit = eff_limit,
                    .eff_max_scan = eff_max_scan,
                    .eff_max_rls_filtered_per_branch = eff_max_rls_filtered_per_branch,
                    .eff_needs_sort = eff_needs_sort,
                    .use_bounded_topk = use_bounded_topk,
                    .topk_cap = topk_cap,
                    .eff_sort_fields = eff_sort_fields,
                    .page_cursor = page_cursor,
                    .ftq = ftq,
                    .ft_query_tokens = ft_query_tokens,
                    .scratch = scratch,
                    .item_alloc = item_alloc,
                    .result_arena_ptr = result_arena_ptr,
                    .rls_filtered = &rls_filtered,
                    .branch_rls_filtered = &branch_rls_filtered,
                    .branch_non_visible_skipped = &branch_non_visible_skipped,
                    .authorized_scanned = &authorized_scanned,
                    .streamed_count = &streamed_count,
                    .early_stop_has_more = &early_stop_has_more,
                    .candidates = &candidates,
                };
                try engine.getRecordBorrowedWithCallback(
                    scratch,
                    plan.partition_id,
                    cand_path,
                    snap.seq,
                    &ft_row_ctx,
                    FtRowCtx.onRecord,
                );
                if (ft_row_ctx.early_outcome) |out| return out;
                if (early_stop_has_more) break;
            }
        } else {
            const has_per_row_rls = rls_residual_active and !(prepared_rls != null and prepared_rls.?.static_decision == true);
            var batch_arena = std.heap.ArenaAllocator.init(allocator);
            defer batch_arena.deinit();

            const PrefetchEntry = struct {
                path: []const u8,
                rec_key: []const u8,
                skip_fetch: bool,
                rls_precheck: CgParentRlsCache.RlsPrecheck = .unknown,
            };

            for (plan.scan_ranges) |sr| {
                // Isolate residual-RLS filtered and skipped-entry ceilings per ScanRange (per OR branch)
                // so hidden rows in one OR branch can never interact with counters in sibling branches.
                var branch_rls_filtered: usize = 0;
                var branch_non_visible_skipped: usize = 0;

                // Real physical PageCursor seek for single-range order-preserving primary & secondary index scans:
                // jumps directly past `(last_sort_tuple, last_path)` in O(log N + page_size) instead of scanning prior pages!
                const seek_start_owned: ?[]u8 = if (page_cursor != null and !eff_needs_sort and plan.scan_ranges.len == 1)
                    try computeCursorSeekStartKey(allocator, plan, sr, page_cursor.?)
                else
                    null;
                defer if (seek_start_owned) |sk| allocator.free(sk);

                const eff_start: []const u8 = if (seek_start_owned) |sk|
                    (if (std.mem.order(u8, sk, sr.start_key) == .gt) sk else sr.start_key)
                else
                    sr.start_key;

                if (sr.end_key.len > 0 and std.mem.order(u8, eff_start, sr.end_key) != .lt) {
                    continue;
                }

                var it = try engine.lsm.iterator(eff_start, sr.end_key, snap.seq);
                defer it.deinit();

                if (sr.index_def != null and can_early_stop) {
                    const idx_def = sr.index_def.?.asDef();
                    var entries: [32]PrefetchEntry = undefined;

                    while (!early_stop_has_more) {
                        _ = batch_arena.reset(.retain_capacity);
                        const batch_alloc = batch_arena.allocator();

                        const need = (eff_limit +| 1) -| candidates.items.len;
                        const batch_target: usize = @min(@max(need, 1), entries.len);
                        var entry_count: usize = 0;

                        while (entry_count < batch_target) {
                            const kv = (try it.next()) orelse break;
                            const view = try IndexManager.extractIndexKeyPathView(kv.key, &idx_def, batch_alloc);
                            const path = Path{ .bytes = view.path };
                            var skip = false;
                            if (plan.collection_group) |cg| {
                                if (!matchesCollectionGroupPath(cg, engine.boundaries, path)) skip = true;
                            } else if (!path.hasPrefix(plan.collection_path) or path.eql(plan.collection_path)) {
                                skip = true;
                            } else if (plan.shallow) {
                                if (path.depth() != base_depth + 1) skip = true;
                            } else if (plan.depth) |md| {
                                const d = path.depth();
                                if (d < base_depth or (d - base_depth) > md) skip = true;
                            }
                            if (!skip and needs_dedup and seen_paths.contains(path.bytes)) {
                                skip = true;
                            }
                            if (skip) {
                                entries[entry_count] = .{ .path = &.{}, .rec_key = &.{}, .skip_fetch = true };
                                entry_count += 1;
                                continue;
                            }
                            var rls_precheck: CgParentRlsCache.RlsPrecheck = .unknown;
                            if (rls_residual_active and plan.collection_group != null) {
                                if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, path, engine.membership)) |dec| {
                                    if (!dec) {
                                        entries[entry_count] = .{
                                            .path = &.{},
                                            .rec_key = &.{},
                                            .skip_fetch = true,
                                            .rls_precheck = .denied,
                                        };
                                        entry_count += 1;
                                        continue;
                                    }
                                    rls_precheck = .allowed;
                                }
                            }
                            const owned_path = if (view.owned) view.path else try batch_alloc.dupe(u8, view.path);
                            const rec_key = try storage_codec.encodeRecordKey(batch_alloc, plan.partition_id, Path{ .bytes = owned_path });
                            entries[entry_count] = .{
                                .path = owned_path,
                                .rec_key = rec_key,
                                .skip_fetch = false,
                                .rls_precheck = rls_precheck,
                            };
                            entry_count += 1;
                        }

                        if (entry_count == 0) break;

                        // Issue batched OS page-cache readahead hints on cold-disk scans where
                        // total SSTable bytes exceed BlockCache capacity (zero overhead on hot/MemTable reads).
                        if (should_prefetch and entry_count > 1) {
                            var prefetch_keys: [32][]const u8 = undefined;
                            var pk_len: usize = 0;
                            for (entries[0..entry_count]) |ent| {
                                if (!ent.skip_fetch) {
                                    prefetch_keys[pk_len] = ent.rec_key;
                                    pk_len += 1;
                                }
                            }
                            if (pk_len > 1) {
                                engine.lsm.prefetchKeys(prefetch_keys[0..pk_len], snap.seq);
                            }
                        }

                        for (entries[0..entry_count]) |ent| {
                            records_scanned += 1;
                            if (!rls_residual_active) {
                                authorized_scanned += 1;
                                if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                                    return .{ .err = .{
                                        .code = .index_required,
                                        .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                        .message = try allocator.dupe(u8, "unindexed scan exceeded unindexed_scan_threshold"),
                                    } };
                                }
                                const is_lookahead = can_early_stop and candidates.items.len == eff_limit;
                                const scan_limit: usize = if (is_lookahead) eff_max_scan +| 1 else eff_max_scan;
                                if (authorized_scanned > scan_limit) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                                    } };
                                }
                            }
                            if (ent.rls_precheck == .denied) {
                                rls_filtered += 1;
                                branch_rls_filtered += 1;
                                if (branch_rls_filtered > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                                continue;
                            }
                            if (ent.skip_fetch or (needs_dedup and seen_paths.contains(ent.path))) {
                                if (rls_residual_active) {
                                    branch_non_visible_skipped += 1;
                                    if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                        return .{ .err = .{
                                            .code = .query_too_expensive,
                                            .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                        } };
                                    }
                                }
                                continue;
                            }

                            const row_needs_rls = has_per_row_rls and ent.rls_precheck != .allowed;
                            const direct_to_result = !row_needs_rls and
                                (result_arena_ptr != null) and
                                (candidates.items.len < eff_limit) and
                                (arena_wasted_decodes < max_arena_wasted_decodes);
                            if (!direct_to_result or plan.fulltext != null) {
                                _ = scratch_arena.reset(.retain_capacity);
                            }
                            const scratch = scratch_arena.allocator();

                            if (!direct_to_result) {
                                // Zero-copy borrowed decode path (W5 selective RLS, residual filters, lookahead):
                                // evaluates RLS + residual predicates on zero-copy borrowed slices and ONLY
                                // clones into `item_alloc` when the row passes every check.
                                const BorrowedEarlyStopCtx = struct {
                                    allocator: Allocator,
                                    engine: *const PartitionEngine,
                                    plan: *const PhysicalPlan,
                                    sr: *const planner_mod.ScanRange,
                                    ent: *const PrefetchEntry,
                                    auth: ?AuthContext,
                                    budget: CostBudget,
                                    prepared_rls: ?*const security.RlsEngine.PreparedListPolicy,
                                    cg_rls_cache: *CgParentRlsCache,
                                    rls_residual_active: bool,
                                    can_early_stop: bool,
                                    eff_limit: usize,
                                    eff_max_scan: usize,
                                    eff_max_rls_filtered_per_branch: usize,
                                    eff_sort_fields: []const QueryOrderBy,
                                    page_cursor: ?PageCursor,
                                    needs_dedup: bool,
                                    seen_paths: *std.StringHashMapUnmanaged(void),
                                    ft_query_tokens: []const []const u8,
                                    scratch: Allocator,
                                    item_alloc: Allocator,
                                    result_arena_ptr: ?*std.heap.ArenaAllocator,
                                    rls_filtered: *usize,
                                    branch_rls_filtered: *usize,
                                    branch_non_visible_skipped: *usize,
                                    authorized_scanned: *usize,
                                    early_stop_has_more: *bool,
                                    candidates: *std.ArrayList(RecordEnvelope),
                                    early_outcome: ?QueryOutcome = null,

                                    fn onRecord(ctx: *@This(), rec_opt: ?*const RecordEnvelope) anyerror!void {
                                        const rec = rec_opt orelse {
                                            if (ctx.rls_residual_active) {
                                                ctx.branch_non_visible_skipped.* += 1;
                                                if (ctx.branch_non_visible_skipped.* > ctx.eff_max_rls_filtered_per_branch) {
                                                    ctx.early_outcome = .{ .err = .{
                                                        .code = .query_too_expensive,
                                                        .message = try ctx.allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                                    } };
                                                }
                                            }
                                            return;
                                        };

                                        // Mandatory residual RLS check BEFORE charging authorized_scanned, filters, deduplication, LIMIT, and PageCursor.
                                        if (ctx.rls_residual_active) {
                                            const allowed = if (ctx.ent.rls_precheck == .allowed)
                                                true
                                            else if (ctx.prepared_rls) |prep|
                                                ctx.engine.rls.evalPreparedList(prep, ctx.auth.?, rec.path, rec.payload, ctx.engine.membership)
                                            else if (ctx.plan.collection_group != null)
                                                ctx.cg_rls_cache.eval(ctx.engine.rls, ctx.auth.?, rec.path, rec.payload, ctx.engine.membership)
                                            else
                                                ctx.engine.rls.canList(rec.path, ctx.auth.?, rec.payload, ctx.engine.membership);
                                            if (!allowed) {
                                                ctx.rls_filtered.* += 1;
                                                ctx.branch_rls_filtered.* += 1;
                                                if (ctx.branch_rls_filtered.* > ctx.eff_max_rls_filtered_per_branch) {
                                                    ctx.early_outcome = .{ .err = .{
                                                        .code = .query_too_expensive,
                                                        .message = try ctx.allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                                    } };
                                                }
                                                return;
                                            }
                                            ctx.authorized_scanned.* += 1;
                                            if (ctx.plan.used_unindexed_scan and ctx.budget.unindexed_scan_threshold > 0 and ctx.authorized_scanned.* > ctx.budget.unindexed_scan_threshold) {
                                                ctx.early_outcome = .{ .err = .{
                                                    .code = .index_required,
                                                    .suggested_index = if (ctx.plan.suggested_index) |si| try si.clone(ctx.allocator) else null,
                                                    .message = try ctx.allocator.dupe(u8, "unindexed scan exceeded unindexed_scan_threshold"),
                                                } };
                                                return;
                                            }
                                            const is_lookahead = ctx.can_early_stop and ctx.candidates.items.len == ctx.eff_limit;
                                            const scan_limit: usize = if (is_lookahead) ctx.eff_max_scan +| 1 else ctx.eff_max_scan;
                                            if (ctx.authorized_scanned.* > scan_limit) {
                                                ctx.early_outcome = .{ .err = .{
                                                    .code = .query_too_expensive,
                                                    .message = try ctx.allocator.dupe(u8, "max_scan_records budget exceeded"),
                                                } };
                                                return;
                                            }
                                        }

                                        if (!matchesAllFilters(rec.payload, rec.path, ctx.sr.branch_filters)) {
                                            return;
                                        }

                                        if (ctx.plan.fulltext) |ftq| {
                                            if (!try matchesFulltext(ctx.scratch, rec.payload, ftq.field, ftq.match_mode, ctx.ft_query_tokens)) {
                                                return;
                                            }
                                        }

                                        if (ctx.needs_dedup) {
                                            if (ctx.seen_paths.contains(rec.path.bytes)) {
                                                return;
                                            }
                                            const path_key = try ctx.allocator.dupe(u8, rec.path.bytes);
                                            errdefer ctx.allocator.free(path_key);
                                            try ctx.seen_paths.put(ctx.allocator, path_key, {});
                                        }

                                        if (ctx.page_cursor) |pc| {
                                            if (compareRecordToCursor(rec.*, ctx.eff_sort_fields, pc) != .gt) {
                                                return;
                                            }
                                        }

                                        if (ctx.candidates.items.len == ctx.eff_limit) {
                                            ctx.early_stop_has_more.* = true;
                                            return;
                                        }

                                        const owned_rec = try rec.clone(ctx.item_alloc);
                                        errdefer if (ctx.result_arena_ptr == null) owned_rec.deinit(ctx.item_alloc);
                                        try ctx.candidates.append(ctx.item_alloc, owned_rec);
                                    }
                                };

                                var row_ctx = BorrowedEarlyStopCtx{
                                    .allocator = allocator,
                                    .engine = engine,
                                    .plan = plan,
                                    .sr = &sr,
                                    .ent = &ent,
                                    .auth = auth,
                                    .budget = budget,
                                    .prepared_rls = if (prepared_rls) |*prep| prep else null,
                                    .cg_rls_cache = &cg_rls_cache,
                                    .rls_residual_active = rls_residual_active,
                                    .can_early_stop = can_early_stop,
                                    .eff_limit = eff_limit,
                                    .eff_max_scan = eff_max_scan,
                                    .eff_max_rls_filtered_per_branch = eff_max_rls_filtered_per_branch,
                                    .eff_sort_fields = eff_sort_fields,
                                    .page_cursor = page_cursor,
                                    .needs_dedup = needs_dedup,
                                    .seen_paths = &seen_paths,
                                    .ft_query_tokens = ft_query_tokens,
                                    .scratch = scratch,
                                    .item_alloc = item_alloc,
                                    .result_arena_ptr = result_arena_ptr,
                                    .rls_filtered = &rls_filtered,
                                    .branch_rls_filtered = &branch_rls_filtered,
                                    .branch_non_visible_skipped = &branch_non_visible_skipped,
                                    .authorized_scanned = &authorized_scanned,
                                    .early_stop_has_more = &early_stop_has_more,
                                    .candidates = &candidates,
                                };
                                try engine.getRecordBorrowedByEncodedKeyWithCallback(
                                    scratch,
                                    ent.rec_key,
                                    plan.partition_id,
                                    Path{ .bytes = ent.path },
                                    snap.seq,
                                    &row_ctx,
                                    BorrowedEarlyStopCtx.onRecord,
                                );
                                if (row_ctx.early_outcome) |out| return out;
                                if (early_stop_has_more) break;
                                continue;
                            }

                            const rec = (try engine.getEnvelopeByEncodedKeyWithAllocator(
                                item_alloc,
                                ent.rec_key,
                                plan.partition_id,
                                Path{ .bytes = ent.path },
                                snap.seq,
                            )) orelse {
                                if (rls_residual_active) {
                                    branch_non_visible_skipped += 1;
                                    if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                        return .{ .err = .{
                                            .code = .query_too_expensive,
                                            .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                        } };
                                    }
                                }
                                continue;
                            };
                            if (rec.deleted) {
                                arena_wasted_decodes += 1;
                                if (rls_residual_active) {
                                    branch_non_visible_skipped += 1;
                                    if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                        return .{ .err = .{
                                            .code = .query_too_expensive,
                                            .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                        } };
                                    }
                                }
                                continue;
                            }

                            // Mandatory residual RLS check BEFORE charging authorized_scanned, filters, deduplication, LIMIT, and PageCursor.
                            if (rls_residual_active) {
                                const allowed = if (ent.rls_precheck == .allowed)
                                    true
                                else if (prepared_rls) |*prep|
                                    engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                                else if (plan.collection_group != null)
                                    cg_rls_cache.eval(engine.rls, auth.?, rec.path, rec.payload, engine.membership)
                                else
                                    engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                                if (!allowed) {
                                    arena_wasted_decodes += 1;
                                    rls_filtered += 1;
                                    branch_rls_filtered += 1;
                                    if (branch_rls_filtered > eff_max_rls_filtered_per_branch) {
                                        return .{ .err = .{
                                            .code = .query_too_expensive,
                                            .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                        } };
                                    }
                                    continue;
                                }
                                authorized_scanned += 1;
                                if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                                    return .{ .err = .{
                                        .code = .index_required,
                                        .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                        .message = try allocator.dupe(u8, "unindexed scan exceeded unindexed_scan_threshold"),
                                    } };
                                }
                                const is_lookahead = can_early_stop and candidates.items.len == eff_limit;
                                const scan_limit: usize = if (is_lookahead) eff_max_scan +| 1 else eff_max_scan;
                                if (authorized_scanned > scan_limit) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                                    } };
                                }
                            }

                            if (!matchesAllFilters(rec.payload, rec.path, sr.branch_filters)) {
                                arena_wasted_decodes += 1;
                                continue;
                            }

                            if (plan.fulltext) |ftq| {
                                if (!try matchesFulltext(scratch, rec.payload, ftq.field, ftq.match_mode, ft_query_tokens)) {
                                    arena_wasted_decodes += 1;
                                    continue;
                                }
                            }

                            if (needs_dedup) {
                                if (seen_paths.contains(rec.path.bytes)) {
                                    arena_wasted_decodes += 1;
                                    continue;
                                }
                                const path_key = try allocator.dupe(u8, rec.path.bytes);
                                errdefer allocator.free(path_key);
                                try seen_paths.put(allocator, path_key, {});
                            }

                            if (page_cursor) |pc| {
                                if (compareRecordToCursor(rec, eff_sort_fields, pc) != .gt) {
                                    arena_wasted_decodes += 1;
                                    continue;
                                }
                            }

                            if (candidates.items.len == eff_limit) {
                                early_stop_has_more = true;
                                break;
                            }

                            try candidates.append(item_alloc, rec);
                        }
                    }
                } else {
                    while (try it.next()) |kv| {
                        records_scanned += 1;
                        if (!rls_residual_active) {
                            authorized_scanned += 1;
                            if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                                return .{ .err = .{
                                    .code = .index_required,
                                    .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                    .message = try allocator.dupe(u8, "unindexed scan exceeded unindexed_scan_threshold"),
                                } };
                            }
                            const is_lookahead = can_early_stop and candidates.items.len == eff_limit;
                            const scan_limit: usize = if (is_lookahead) eff_max_scan +| 1 else eff_max_scan;
                            if (authorized_scanned > scan_limit) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                                } };
                            }
                        }

                        _ = scratch_arena.reset(.retain_capacity);
                        const scratch = scratch_arena.allocator();
                        const base_direct_to_result = (result_arena_ptr != null) and
                            !plan.count_only and
                            (!can_early_stop or candidates.items.len < eff_limit) and
                            (arena_wasted_decodes < max_arena_wasted_decodes);

                        var rec: RecordEnvelope = undefined;
                        var skip_non_visible = false;
                        var cg_precheck: CgParentRlsCache.RlsPrecheck = .unknown;
                        var row_direct = false;
                        if (sr.index_def) |idx_meta| {
                            const idx_def = idx_meta.asDef();
                            const view = try IndexManager.extractIndexKeyPathView(kv.key, &idx_def, scratch);
                            const path = Path{ .bytes = view.path };
                            if (plan.collection_group) |cg| {
                                if (!matchesCollectionGroupPath(cg, engine.boundaries, path)) skip_non_visible = true;
                            } else if (!path.hasPrefix(plan.collection_path) or path.eql(plan.collection_path)) {
                                skip_non_visible = true;
                            } else if (plan.shallow) {
                                if (path.depth() != base_depth + 1) skip_non_visible = true;
                            } else if (plan.depth) |md| {
                                const d = path.depth();
                                if (d < base_depth or (d - base_depth) > md) skip_non_visible = true;
                            }
                            if (!skip_non_visible and needs_dedup and seen_paths.contains(path.bytes)) {
                                skip_non_visible = true;
                            }
                            if (!skip_non_visible and rls_residual_active and plan.collection_group != null) {
                                if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, path, engine.membership)) |dec| {
                                    cg_precheck = if (dec) .allowed else .denied;
                                }
                            }
                            if (!skip_non_visible and cg_precheck != .denied) {
                                row_direct = !(has_per_row_rls and cg_precheck != .allowed) and base_direct_to_result;
                                if (!row_direct) {
                                    const BorrowedLoop2Ctx = struct {
                                        allocator: Allocator,
                                        engine: *const PartitionEngine,
                                        plan: *const PhysicalPlan,
                                        sr: *const planner_mod.ScanRange,
                                        auth: ?AuthContext,
                                        budget: CostBudget,
                                        prepared_rls: ?*const security.RlsEngine.PreparedListPolicy,
                                        cg_rls_cache: *CgParentRlsCache,
                                        cg_precheck: CgParentRlsCache.RlsPrecheck,
                                        rls_residual_active: bool,
                                        can_early_stop: bool,
                                        eff_limit: usize,
                                        eff_max_scan: usize,
                                        eff_max_rls_filtered_per_branch: usize,
                                        eff_needs_sort: bool,
                                        use_bounded_topk: bool,
                                        topk_cap: usize,
                                        eff_sort_fields: []const QueryOrderBy,
                                        page_cursor: ?PageCursor,
                                        needs_dedup: bool,
                                        seen_paths: *std.StringHashMapUnmanaged(void),
                                        ft_query_tokens: []const []const u8,
                                        scratch: Allocator,
                                        item_alloc: Allocator,
                                        result_arena_ptr: ?*std.heap.ArenaAllocator,
                                        rls_filtered: *usize,
                                        branch_rls_filtered: *usize,
                                        branch_non_visible_skipped: *usize,
                                        authorized_scanned: *usize,
                                        streamed_count: *usize,
                                        early_stop_has_more: *bool,
                                        candidates: *std.ArrayList(RecordEnvelope),
                                        early_outcome: ?QueryOutcome = null,

                                        fn onRecord(ctx: *@This(), rec_opt: ?*const RecordEnvelope) anyerror!void {
                                            const r = rec_opt orelse {
                                                if (ctx.rls_residual_active) {
                                                    ctx.branch_non_visible_skipped.* += 1;
                                                    if (ctx.branch_non_visible_skipped.* > ctx.eff_max_rls_filtered_per_branch) {
                                                        ctx.early_outcome = .{ .err = .{
                                                            .code = .query_too_expensive,
                                                            .message = try ctx.allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                                        } };
                                                    }
                                                }
                                                return;
                                            };

                                            if (ctx.rls_residual_active) {
                                                const allowed = if (ctx.cg_precheck == .allowed)
                                                    true
                                                else if (ctx.prepared_rls) |prep|
                                                    ctx.engine.rls.evalPreparedList(prep, ctx.auth.?, r.path, r.payload, ctx.engine.membership)
                                                else if (ctx.plan.collection_group != null)
                                                    ctx.cg_rls_cache.eval(ctx.engine.rls, ctx.auth.?, r.path, r.payload, ctx.engine.membership)
                                                else
                                                    ctx.engine.rls.canList(r.path, ctx.auth.?, r.payload, ctx.engine.membership);
                                                if (!allowed) {
                                                    ctx.rls_filtered.* += 1;
                                                    ctx.branch_rls_filtered.* += 1;
                                                    if (ctx.branch_rls_filtered.* > ctx.eff_max_rls_filtered_per_branch) {
                                                        ctx.early_outcome = .{ .err = .{
                                                            .code = .query_too_expensive,
                                                            .message = try ctx.allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                                        } };
                                                    }
                                                    return;
                                                }
                                                ctx.authorized_scanned.* += 1;
                                                if (ctx.plan.used_unindexed_scan and ctx.budget.unindexed_scan_threshold > 0 and ctx.authorized_scanned.* > ctx.budget.unindexed_scan_threshold) {
                                                    ctx.early_outcome = .{ .err = .{
                                                        .code = .index_required,
                                                        .suggested_index = if (ctx.plan.suggested_index) |si| try si.clone(ctx.allocator) else null,
                                                        .message = try ctx.allocator.dupe(u8, "unindexed scan exceeded unindexed_scan_threshold"),
                                                    } };
                                                    return;
                                                }
                                                const is_lookahead = ctx.can_early_stop and ctx.candidates.items.len == ctx.eff_limit;
                                                const scan_limit: usize = if (is_lookahead) ctx.eff_max_scan +| 1 else ctx.eff_max_scan;
                                                if (ctx.authorized_scanned.* > scan_limit) {
                                                    ctx.early_outcome = .{ .err = .{
                                                        .code = .query_too_expensive,
                                                        .message = try ctx.allocator.dupe(u8, "max_scan_records budget exceeded"),
                                                    } };
                                                    return;
                                                }
                                            }

                                            if (!matchesAllFilters(r.payload, r.path, ctx.sr.branch_filters)) return;
                                            if (ctx.plan.fulltext) |ftq| {
                                                if (!try matchesFulltext(ctx.scratch, r.payload, ftq.field, ftq.match_mode, ctx.ft_query_tokens)) return;
                                            }
                                            if (ctx.needs_dedup) {
                                                if (ctx.seen_paths.contains(r.path.bytes)) return;
                                                const path_key = try ctx.allocator.dupe(u8, r.path.bytes);
                                                errdefer ctx.allocator.free(path_key);
                                                try ctx.seen_paths.put(ctx.allocator, path_key, {});
                                            }
                                            if (!ctx.eff_needs_sort or ctx.use_bounded_topk) {
                                                if (ctx.page_cursor) |pc| {
                                                    if (compareRecordToCursor(r.*, ctx.eff_sort_fields, pc) != .gt) return;
                                                }
                                            }
                                            if (ctx.plan.count_only) {
                                                if (ctx.page_cursor) |pc| {
                                                    if (compareRecordToCursor(r.*, ctx.eff_sort_fields, pc) != .gt) return;
                                                }
                                                ctx.streamed_count.* += 1;
                                                return;
                                            }
                                            if (ctx.can_early_stop and ctx.candidates.items.len == ctx.eff_limit) {
                                                ctx.early_stop_has_more.* = true;
                                                return;
                                            }
                                            if (ctx.use_bounded_topk) {
                                                try admitTopKCandidate(ctx.allocator, ctx.candidates, r.*, ctx.eff_sort_fields, ctx.topk_cap);
                                            } else {
                                                const owned_rec = try r.clone(ctx.item_alloc);
                                                errdefer if (ctx.result_arena_ptr == null) owned_rec.deinit(ctx.item_alloc);
                                                try ctx.candidates.append(ctx.item_alloc, owned_rec);
                                            }
                                        }
                                    };

                                    var l2_ctx = BorrowedLoop2Ctx{
                                        .allocator = allocator,
                                        .engine = engine,
                                        .plan = plan,
                                        .sr = &sr,
                                        .auth = auth,
                                        .budget = budget,
                                        .prepared_rls = if (prepared_rls) |*prep| prep else null,
                                        .cg_rls_cache = &cg_rls_cache,
                                        .cg_precheck = cg_precheck,
                                        .rls_residual_active = rls_residual_active,
                                        .can_early_stop = can_early_stop,
                                        .eff_limit = eff_limit,
                                        .eff_max_scan = eff_max_scan,
                                        .eff_max_rls_filtered_per_branch = eff_max_rls_filtered_per_branch,
                                        .eff_needs_sort = eff_needs_sort,
                                        .use_bounded_topk = use_bounded_topk,
                                        .topk_cap = topk_cap,
                                        .eff_sort_fields = eff_sort_fields,
                                        .page_cursor = page_cursor,
                                        .needs_dedup = needs_dedup,
                                        .seen_paths = &seen_paths,
                                        .ft_query_tokens = ft_query_tokens,
                                        .scratch = scratch,
                                        .item_alloc = item_alloc,
                                        .result_arena_ptr = result_arena_ptr,
                                        .rls_filtered = &rls_filtered,
                                        .branch_rls_filtered = &branch_rls_filtered,
                                        .branch_non_visible_skipped = &branch_non_visible_skipped,
                                        .authorized_scanned = &authorized_scanned,
                                        .streamed_count = &streamed_count,
                                        .early_stop_has_more = &early_stop_has_more,
                                        .candidates = &candidates,
                                    };
                                    try engine.getRecordBorrowedWithCallback(
                                        scratch,
                                        plan.partition_id,
                                        path,
                                        snap.seq,
                                        &l2_ctx,
                                        BorrowedLoop2Ctx.onRecord,
                                    );
                                    if (l2_ctx.early_outcome) |out| return out;
                                    if (early_stop_has_more) break;
                                    continue;
                                }
                                const rec_opt = try engine.getEnvelopeDirectWithAllocator(item_alloc, plan.partition_id, path, snap.seq);
                                if (rec_opt) |found| {
                                    rec = found;
                                } else {
                                    skip_non_visible = true;
                                }
                            }
                        } else {
                            const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                            if (plan.collection_group) |cg| {
                                if (!matchesCollectionGroupPath(cg, engine.boundaries, parsed.path)) skip_non_visible = true;
                            } else if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) {
                                skip_non_visible = true;
                            } else if (plan.shallow) {
                                if (parsed.path.depth() != base_depth + 1) skip_non_visible = true;
                            } else if (plan.depth) |md| {
                                const d = parsed.path.depth();
                                if (d < base_depth or (d - base_depth) > md) skip_non_visible = true;
                            }
                            if (!skip_non_visible and needs_dedup and seen_paths.contains(parsed.path.bytes)) {
                                skip_non_visible = true;
                            }
                            if (!skip_non_visible and kv.value.len >= 17 and kv.value[16] == 1) {
                                skip_non_visible = true;
                            }
                            if (!skip_non_visible and rls_residual_active and plan.collection_group != null) {
                                if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, parsed.path, engine.membership)) |dec| {
                                    cg_precheck = if (dec) .allowed else .denied;
                                }
                            }
                            if (!skip_non_visible and cg_precheck != .denied) {
                                row_direct = !(has_per_row_rls and cg_precheck != .allowed) and base_direct_to_result;
                                rec = if (row_direct)
                                    try storage_codec.decodeRecordValueTrusted(
                                        item_alloc,
                                        parsed.partition_id,
                                        parsed.path,
                                        kv.value,
                                    )
                                else
                                    try storage_codec.decodeRecordValueBorrowed(
                                        scratch,
                                        parsed.partition_id,
                                        parsed.path,
                                        kv.value,
                                    );
                            }
                        }

                        if (cg_precheck == .denied) {
                            rls_filtered += 1;
                            branch_rls_filtered += 1;
                            if (branch_rls_filtered > eff_max_rls_filtered_per_branch) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                } };
                            }
                            continue;
                        }

                        if (skip_non_visible) {
                            if (rls_residual_active) {
                                branch_non_visible_skipped += 1;
                                if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                            }
                            continue;
                        }

                        if (rec.deleted) {
                            if (row_direct) arena_wasted_decodes += 1;
                            if (rls_residual_active) {
                                branch_non_visible_skipped += 1;
                                if (branch_non_visible_skipped > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                            }
                            continue;
                        }

                        // Mandatory residual RLS check BEFORE charging authorized_scanned, filters, deduplication, LIMIT, PageCursor, and count
                        // so unauthorized rows in this branch or sibling OR branches can never tip max_scan_records over the limit.
                        if (rls_residual_active) {
                            const allowed = if (cg_precheck == .allowed)
                                true
                            else if (prepared_rls) |*prep|
                                engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                            else if (plan.collection_group != null)
                                cg_rls_cache.eval(engine.rls, auth.?, rec.path, rec.payload, engine.membership)
                            else
                                engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                            if (!allowed) {
                                if (row_direct) arena_wasted_decodes += 1;
                                rls_filtered += 1;
                                branch_rls_filtered += 1;
                                if (branch_rls_filtered > eff_max_rls_filtered_per_branch) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered scan budget exceeded"),
                                    } };
                                }
                                continue;
                            }
                            authorized_scanned += 1;
                            if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                                return .{ .err = .{
                                    .code = .index_required,
                                    .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                    .message = try allocator.dupe(u8, "unindexed scan exceeded unindexed_scan_threshold"),
                                } };
                            }
                            const is_lookahead = can_early_stop and candidates.items.len == eff_limit;
                            const scan_limit: usize = if (is_lookahead) eff_max_scan +| 1 else eff_max_scan;
                            if (authorized_scanned > scan_limit) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "max_scan_records budget exceeded"),
                                } };
                            }
                        }

                        if (!matchesAllFilters(rec.payload, rec.path, sr.branch_filters)) {
                            if (row_direct) arena_wasted_decodes += 1;
                            continue;
                        }

                        if (plan.fulltext) |ftq| {
                            if (!try matchesFulltext(scratch, rec.payload, ftq.field, ftq.match_mode, ft_query_tokens)) {
                                if (row_direct) arena_wasted_decodes += 1;
                                continue;
                            }
                        }

                        // Record accepted path in `seen_paths` AFTER branch filters + fulltext + RLS pass
                        // so a record failing branch 1 can still match branch 2 of an OR query!
                        if (needs_dedup) {
                            if (seen_paths.contains(rec.path.bytes)) {
                                if (row_direct) arena_wasted_decodes += 1;
                                continue;
                            }
                            const path_key = try allocator.dupe(u8, rec.path.bytes);
                            errdefer allocator.free(path_key);
                            try seen_paths.put(allocator, path_key, {});
                        }

                        if (!eff_needs_sort or use_bounded_topk) {
                            if (page_cursor) |pc| {
                                if (compareRecordToCursor(rec, eff_sort_fields, pc) != .gt) {
                                    if (row_direct) arena_wasted_decodes += 1;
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

                        if (can_early_stop and candidates.items.len == eff_limit) {
                            early_stop_has_more = true;
                            break;
                        }

                        if (use_bounded_topk) {
                            try admitTopKCandidate(allocator, &candidates, rec, eff_sort_fields, topk_cap);
                        } else if (row_direct) {
                            try candidates.append(item_alloc, rec);
                        } else {
                            const owned_rec = try rec.clone(item_alloc);
                            errdefer if (result_arena_ptr == null) owned_rec.deinit(item_alloc);
                            try candidates.append(item_alloc, owned_rec);
                        }
                    }
                }

                if (early_stop_has_more) {
                    break;
                }
            }
        }

        if (plan.count_only) {
            const end_ns = engine.clock.nowNs();
            const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            return .{
                .ok = .{
                    .items = try allocator.alloc(RecordEnvelope, 0),
                    .count = streamed_count,
                    .next_page_cursor = null,
                    // Do not expose private partition revision when an authenticated count returns zero visible rows.
                    .snapshot_revision = if (auth != null and streamed_count == 0) 0 else cur_rev,
                    .included_refs = try allocator.alloc(RefResult, 0),
                    .explain = .{
                        .plan_kind = reported_plan_kind,
                        .index_id = if (reported_plan_kind == .primary_scan) null else plan.primary_index_id,
                        .index_name = if (reported_plan_kind == .primary_scan) null else if (plan.primary_index_name) |n| try allocator.dupe(u8, n) else null,
                        .records_scanned = records_scanned,
                        .results_returned = 0,
                        .rls_filtered = rls_filtered,
                        .elapsed_us = elapsed_us,
                        .estimated_cost = plan.estimated_cost,
                        .unindexed_scan_warning = plan.used_unindexed_scan,
                    },
                    .unindexed_scan_warning = plan.used_unindexed_scan,
                    .authorized_scanned = authorized_scanned,
                },
            };
        }

        // In-memory sort + cursor skip if multi-range, array_contains with order_by, or collection_group path ASC
        if (eff_needs_sort and plan.vector == null) {
            try sortRecordsPrecomputed(allocator, candidates.items, plan.order_by);

            if (!use_bounded_topk) {
                if (page_cursor) |pc| {
                    var write_idx: usize = 0;
                    for (candidates.items) |rec| {
                        if (compareRecordToCursor(rec, eff_sort_fields, pc) == .gt) {
                            candidates.items[write_idx] = rec;
                            write_idx += 1;
                        } else if (result_arena_ptr == null) {
                            rec.deinit(allocator);
                        }
                    }
                    candidates.items.len = write_idx;
                }
            }
        }

        const has_more = early_stop_has_more or (candidates.items.len > eff_limit);
        if (candidates.items.len > eff_limit) {
            if (result_arena_ptr == null) {
                for (candidates.items[eff_limit..]) |r| r.deinit(allocator);
            }
            candidates.items.len = eff_limit;
        }

        const included_refs = RefResolver.resolveIncludedRefs(
            allocator,
            engine,
            candidates.items,
            plan.include_refs,
            auth,
            snap.seq,
        ) catch |err| switch (err) {
            error.QueryTooExpensive => return .{ .err = .{
                .code = .query_too_expensive,
                .message = try allocator.dupe(u8, "included references exceeded budget"),
            } },
            else => return err,
        };
        errdefer RefResolver.freeResults(allocator, included_refs);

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

        // Apply projection after resolving include_refs so ref fields aren't stripped prematurely.
        // Deduplicate and sort projection field names ONCE before the per-row loop so `projectPayload`
        // never runs redundant duplicate scans or per-row sorts.
        if (plan.projection.len > 0) {
            var proj_stack: [ast_mod.max_query_projections][]const u8 = undefined;
            const unique_proj = try projection_mod.dedupSortProjectionFields(allocator, plan.projection, &proj_stack);
            defer unique_proj.deinit(allocator);
            for (candidates.items) |*rec| {
                const projected = try projection_mod.projectPayload(item_alloc, rec.payload, unique_proj.items);
                if (result_arena_ptr == null) rec.payload.deinit(allocator);
                rec.payload = projected;
            }
        }

        var items: []RecordEnvelope = undefined;
        const out_in_external_arena = (external_result_arena != null);
        if (external_result_arena != null and result_arena_ptr == null) {
            // Bounded top-k built candidates on `allocator`; transfer only the <= eff_limit winners
            // into the caller-owned external arena so scatter-gather memory ownership stays uniform.
            const ext_alloc = external_result_arena.?.allocator();
            const out_slice = try ext_alloc.alloc(RecordEnvelope, candidates.items.len);
            for (candidates.items, 0..) |r, i| {
                out_slice[i] = try r.clone(ext_alloc);
            }
            for (candidates.items) |r| r.deinit(allocator);
            candidates.deinit(allocator);
            candidates_owned = false;
            items = out_slice;
        } else {
            items = try candidates.toOwnedSlice(item_alloc);
            candidates_owned = false;
        }
        errdefer if (result_arena_ptr == null and !out_in_external_arena) {
            for (items) |r| r.deinit(allocator);
            allocator.free(items);
        };
        const end_ns = engine.clock.nowNs();
        const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
        const idx_name_dup = if (reported_plan_kind == .primary_scan)
            null
        else if (plan.primary_index_name) |n|
            try allocator.dupe(u8, n)
        else
            null;
        const owned_arena_out: ?*std.heap.ArenaAllocator = if (result_arena_owned) result_arena_ptr else null;
        result_arena_owned = false;
        vector_distances_owned = false;

        return .{
            .ok = .{
                .items = items,
                .count = items.len,
                .next_page_cursor = next_pc,
                // Do not expose private partition revision when an authenticated query returns zero visible rows.
                .snapshot_revision = if (auth != null and items.len == 0) 0 else cur_rev,
                .included_refs = included_refs,
                .explain = .{
                    .plan_kind = reported_plan_kind,
                    .index_id = if (reported_plan_kind == .primary_scan) null else plan.primary_index_id,
                    .index_name = idx_name_dup,
                    .records_scanned = records_scanned,
                    .results_returned = items.len,
                    .rls_filtered = rls_filtered,
                    .elapsed_us = elapsed_us,
                    .estimated_cost = plan.estimated_cost,
                    .unindexed_scan_warning = plan.used_unindexed_scan,
                },
                .unindexed_scan_warning = plan.used_unindexed_scan,
                .authorized_scanned = authorized_scanned,
                .distances = vector_distances,
                .arena = owned_arena_out,
                .external_arena = out_in_external_arena,
            },
        };
    }

    fn matchesCollectionGroupPath(
        cg: planner_mod.OwnedCollectionGroupSpec,
        boundaries: *const model.BoundaryRegistry,
        rec_path: Path,
    ) bool {
        const parent = rec_path.parent() orelse return false;
        if (parent.isRoot()) return false;
        if (!std.mem.eql(u8, parent.basename(), cg.collection_id)) return false;
        if (!boundaries.isRecordBoundary(rec_path)) return false;
        if (cg.scope_prefix) |sp| {
            if (!sp.isRoot()) {
                if (!rec_path.hasPrefix(sp) or rec_path.eql(sp)) return false;
            }
        }
        const d: u16 = @intCast(rec_path.depth());
        if (cg.min_depth) |min_d| {
            if (d < min_d) return false;
        }
        if (cg.max_depth) |max_d| {
            if (d > max_d) return false;
        }
        return true;
    }

    fn executeGeoPlan(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        gq: planner_mod.OwnedGeoQuery,
        snap_seq: u64,
        cur_rev: u64,
        cur_epoch: u64,
        cur_sec_ver: u64,
        page_cursor: ?PageCursor,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
    ) anyerror!QueryOutcome {
        const eff_limit: usize = @min(plan.limit orelse budget.max_results, budget.max_results);
        const eff_max_scan: usize = if (plan.count_only) @as(usize, budget.max_count_scan_records) else budget.max_scan_records;
        const rls_residual_active = plan.apply_rls_residual and auth != null;
        const eff_max_rls_per_branch: usize = if (plan.count_only) budget.max_count_rls_filtered_per_branch else budget.max_rls_filtered_per_branch;
        const eff_max_total_rls: usize = if (plan.count_only) budget.max_count_total_rls_filtered else budget.max_total_rls_filtered;
        const base_depth = plan.collection_path.depth();
        const sort_by_distance = (gq.kind == .near and plan.order_by.len == 0);

        // NEVER reuse single-parent PreparedListPolicy for collectionGroup!
        var cg_rls_cache = CgParentRlsCache{};
        const prepared_rls: ?security.RlsEngine.PreparedListPolicy = if (rls_residual_active and plan.collection_group == null)
            engine.rls.prepareListPolicy(plan.collection_path, auth.?, engine.membership)
        else
            null;

        // Skip `seen_paths` dedup when all scan ranges are a single range OR belong to one
        // logical branch of strictly disjoint Hilbert ranges over the same geo index (each doc
        // emits at most 1 Hilbert index entry per geo index).
        const needs_geo_dedup: bool = blk_gd: {
            if (plan.scan_ranges.len <= 1) break :blk_gd false;
            const br0 = plan.scan_ranges[0].logical_branch_id;
            const idx0 = plan.scan_ranges[0].index_def orelse break :blk_gd true;
            for (plan.scan_ranges[1..], 0..) |sr, i| {
                if (sr.logical_branch_id != br0) break :blk_gd true;
                const idx = sr.index_def orelse break :blk_gd true;
                if (idx.id != idx0.id) break :blk_gd true;
                const prev = plan.scan_ranges[i];
                if (prev.end_key.len == 0 or std.mem.order(u8, prev.end_key, sr.start_key) == .gt) {
                    break :blk_gd true;
                }
            }
            break :blk_gd false;
        };

        // Precompute monotonic Haversine squared-sin threshold once per query so out-of-radius
        // candidates fast-reject before `atan2`/`sqrt` while preserving exact radius semantics.
        const NearPrecomp = struct {
            lat: f64,
            lng: f64,
            radius: f64,
            cos_q_lat: f64,
            max_dlat_deg_safe: f64,
            a_reject: f64,
        };
        const near_precomp: ?NearPrecomp = if (gq.kind == .near) blk_np: {
            const gn = gq.near.?;
            const rad = std.math.pi / 180.0;
            const ang_dist = gn.radius_meters / partition.geo.earth_radius_meters;
            const half_ang = ang_dist * 0.5;
            const sin_half = if (half_ang >= std.math.pi * 0.5) 1.0 else @sin(half_ang);
            const a_thresh = sin_half * sin_half;
            break :blk_np .{
                .lat = gn.lat,
                .lng = gn.lng,
                .radius = gn.radius_meters,
                .cos_q_lat = @cos(gn.lat * rad),
                .max_dlat_deg_safe = ang_dist * (180.0 / std.math.pi) + 1e-9,
                .a_reject = a_thresh * (1.0 + 1e-12) + 1e-15,
            };
        } else null;

        var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = seen_paths.keyIterator();
            while (kit.next()) |k| allocator.free(k.*);
            seen_paths.deinit(allocator);
        }

        // Grouped RLS counters per logical OR branch (so <= 32 Hilbert sub-ranges share 1 branch budget!)
        var branch_rls_counts: std.AutoHashMapUnmanaged(u16, usize) = .empty;
        defer branch_rls_counts.deinit(allocator);
        var branch_nonvis_counts: std.AutoHashMapUnmanaged(u16, usize) = .empty;
        defer branch_nonvis_counts.deinit(allocator);

        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();

        const GeoEntry = struct {
            rec: RecordEnvelope,
            dist_f64: f64,
        };
        const GeoCompare = struct {
            fn order(a: GeoEntry, b: GeoEntry, by_dist: bool, ob: []const QueryOrderBy) std.math.Order {
                if (by_dist) {
                    if (a.dist_f64 < b.dist_f64) return .lt;
                    if (a.dist_f64 > b.dist_f64) return .gt;
                    return std.mem.order(u8, a.rec.path.bytes, b.rec.path.bytes);
                }
                return compareRecords(a.rec, b.rec, ob);
            }
            fn siftUp(items: []GeoEntry, start: usize, by_dist: bool, ob: []const QueryOrderBy) void {
                var i = start;
                while (i > 0) {
                    const parent = (i - 1) / 2;
                    if (order(items[i], items[parent], by_dist, ob) == .gt) {
                        std.mem.swap(GeoEntry, &items[i], &items[parent]);
                        i = parent;
                    } else break;
                }
            }
            fn siftDown(items: []GeoEntry, start: usize, by_dist: bool, ob: []const QueryOrderBy) void {
                var i = start;
                const n = items.len;
                while (true) {
                    const left = 2 * i + 1;
                    if (left >= n) break;
                    const right = left + 1;
                    var largest = left;
                    if (right < n and order(items[right], items[left], by_dist, ob) == .gt) {
                        largest = right;
                    }
                    if (order(items[largest], items[i], by_dist, ob) == .gt) {
                        std.mem.swap(GeoEntry, &items[i], &items[largest]);
                        i = largest;
                    } else break;
                }
            }
        };
        const geo_topk_cap: usize = eff_limit +| 1;
        var matches: std.ArrayList(GeoEntry) = .empty;
        defer {
            for (matches.items) |m| m.rec.deinit(allocator);
            matches.deinit(allocator);
        }

        var records_scanned: usize = 0;
        var authorized_scanned: usize = 0;
        var total_rls_filtered: usize = 0;
        var streamed_count: usize = 0;

        var run_start: usize = 0;
        while (run_start < plan.scan_ranges.len) {
            // Group contiguous ascending Hilbert ranges sharing the same logical branch & geo index
            // so ONE SnapshotIterator is reused across up to 32 Hilbert ranges via `reseek`.
            var run_end: usize = run_start + 1;
            if (plan.scan_ranges[run_start].index_def) |idx0| {
                if (plan.scan_ranges[run_start].end_key.len > 0) {
                    const br0 = plan.scan_ranges[run_start].logical_branch_id;
                    while (run_end < plan.scan_ranges.len) : (run_end += 1) {
                        const prev = plan.scan_ranges[run_end - 1];
                        const cur = plan.scan_ranges[run_end];
                        const cidx = cur.index_def orelse break;
                        if (cur.logical_branch_id != br0 or cidx.id != idx0.id) break;
                        if (cur.end_key.len == 0) break;
                        if (std.mem.order(u8, cur.start_key, prev.start_key) == .lt) break;
                        if (std.mem.order(u8, cur.end_key, prev.end_key) == .lt) break;
                    }
                }
            }

            const first_sr = plan.scan_ranges[run_start];
            const last_sr = plan.scan_ranges[run_end - 1];
            var it = try engine.lsm.iterator(first_sr.start_key, last_sr.end_key, snap_seq);
            defer it.deinit();

            for (plan.scan_ranges[run_start..run_end], 0..) |sr, offset| {
                if (run_end - run_start > 1) {
                    if (offset == 0) {
                        try it.setEndKey(sr.end_key);
                    } else {
                        try it.reseek(sr.start_key, sr.end_key);
                    }
                }

                const br_rls_gop = try branch_rls_counts.getOrPut(allocator, sr.logical_branch_id);
                if (!br_rls_gop.found_existing) br_rls_gop.value_ptr.* = 0;
                const br_nv_gop = try branch_nonvis_counts.getOrPut(allocator, sr.logical_branch_id);
                if (!br_nv_gop.found_existing) br_nv_gop.value_ptr.* = 0;

                while (try it.next()) |kv| {
                    records_scanned += 1;
                    if (!rls_residual_active) {
                        authorized_scanned += 1;
                        if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                            return .{ .err = .{
                                .code = .index_required,
                                .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                .message = try allocator.dupe(u8, "unindexed geo scan exceeded unindexed_scan_threshold"),
                            } };
                        }
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                        }
                    }

                    _ = scratch_arena.reset(.retain_capacity);
                    const scratch = scratch_arena.allocator();

                    var rec: RecordEnvelope = undefined;
                    var skip_nv = false;
                    var cg_precheck: CgParentRlsCache.RlsPrecheck = .unknown;
                    if (sr.index_def) |idx_meta| {
                        const idx_def = idx_meta.asDef();
                        const view = try IndexManager.extractIndexKeyPathView(kv.key, &idx_def, scratch);
                        const path = Path{ .bytes = view.path };
                        if (plan.collection_group) |cg| {
                            if (!matchesCollectionGroupPath(cg, engine.boundaries, path)) skip_nv = true;
                        } else if (!path.hasPrefix(plan.collection_path) or path.eql(plan.collection_path)) {
                            skip_nv = true;
                        } else if (plan.shallow and path.depth() != base_depth + 1) {
                            skip_nv = true;
                        } else if (plan.depth) |md| {
                            const d = path.depth();
                            if (d < base_depth or (d - base_depth) > md) skip_nv = true;
                        }
                        if (!skip_nv and needs_geo_dedup and seen_paths.contains(path.bytes)) skip_nv = true;
                        if (!skip_nv and rls_residual_active and plan.collection_group != null) {
                            if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, path, engine.membership)) |dec| {
                                cg_precheck = if (dec) .allowed else .denied;
                            }
                        }
                        if (!skip_nv and cg_precheck != .denied) {
                            if (try engine.getEnvelopeDirectWithAllocator(scratch, plan.partition_id, path, snap_seq)) |found| {
                                rec = found;
                            } else {
                                skip_nv = true;
                            }
                        }
                    } else {
                        const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                        if (plan.collection_group) |cg| {
                            if (!matchesCollectionGroupPath(cg, engine.boundaries, parsed.path)) skip_nv = true;
                        } else if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) {
                            skip_nv = true;
                        } else if (plan.shallow and parsed.path.depth() != base_depth + 1) {
                            skip_nv = true;
                        } else if (plan.depth) |md| {
                            const d = parsed.path.depth();
                            if (d < base_depth or (d - base_depth) > md) skip_nv = true;
                        }
                        if (!skip_nv and needs_geo_dedup and seen_paths.contains(parsed.path.bytes)) skip_nv = true;
                        if (!skip_nv and kv.value.len >= 17 and kv.value[16] == 1) {
                            skip_nv = true;
                        }
                        if (!skip_nv and rls_residual_active and plan.collection_group != null) {
                            if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, parsed.path, engine.membership)) |dec| {
                                cg_precheck = if (dec) .allowed else .denied;
                            }
                        }
                        if (!skip_nv and cg_precheck != .denied) {
                            rec = try storage_codec.decodeRecordValueTrusted(scratch, parsed.partition_id, parsed.path, kv.value);
                        }
                    }

                    if (cg_precheck == .denied) {
                        total_rls_filtered += 1;
                        br_rls_gop.value_ptr.* += 1;
                        if (br_rls_gop.value_ptr.* > eff_max_rls_per_branch or total_rls_filtered > eff_max_total_rls) {
                            return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered geo scan budget exceeded") } };
                        }
                        continue;
                    }

                    if (skip_nv or rec.deleted) {
                        if (rls_residual_active) {
                            br_nv_gop.value_ptr.* += 1;
                            if (br_nv_gop.value_ptr.* > eff_max_rls_per_branch) {
                                return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered geo scan budget exceeded") } };
                            }
                        }
                        continue;
                    }

                    // STRICT RLS BEFORE FILTERS, HAVERSINE, TOP-K, AND LIMIT!
                    if (rls_residual_active) {
                        const allowed = if (cg_precheck == .allowed)
                            true
                        else if (prepared_rls) |*prep|
                            engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                        else if (plan.collection_group != null)
                            cg_rls_cache.eval(engine.rls, auth.?, rec.path, rec.payload, engine.membership)
                        else
                            engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                        if (!allowed) {
                            total_rls_filtered += 1;
                            br_rls_gop.value_ptr.* += 1;
                            if (br_rls_gop.value_ptr.* > eff_max_rls_per_branch or total_rls_filtered > eff_max_total_rls) {
                                return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered geo scan budget exceeded") } };
                            }
                            continue;
                        }
                        authorized_scanned += 1;
                        if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                            return .{ .err = .{
                                .code = .index_required,
                                .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                .message = try allocator.dupe(u8, "unindexed geo scan exceeded unindexed_scan_threshold"),
                            } };
                        }
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                        }
                    }

                    if (!matchesAllFilters(rec.payload, rec.path, sr.branch_filters)) continue;

                    const gval = partition.index_manager.getFieldByName(rec.payload, gq.field);
                    const gpt = partition.geo.extractGeoPoint(gval) orelse continue;
                    var dist_f64: f64 = 0.0;
                    switch (gq.kind) {
                        .within_box => {
                            const gb = gq.box.?;
                            if (!partition.geo.pointInGeoBox(gpt, .{ .min_lat = gb.min_lat, .min_lng = gb.min_lng, .max_lat = gb.max_lat, .max_lng = gb.max_lng })) continue;
                        },
                        .near => {
                            const np = near_precomp.?;
                            if (@abs(gpt.lat - np.lat) > np.max_dlat_deg_safe) continue;
                            const rad = std.math.pi / 180.0;
                            const lat2 = gpt.lat * rad;
                            const dlat = (gpt.lat - np.lat) * rad;
                            const dlng = (gpt.lng - np.lng) * rad;
                            const sin_dlat = @sin(dlat * 0.5);
                            const sin_dlat_sq = sin_dlat * sin_dlat;
                            if (sin_dlat_sq > np.a_reject) continue;
                            const sin_dlng = @sin(dlng * 0.5);
                            const a = sin_dlat_sq + np.cos_q_lat * @cos(lat2) * sin_dlng * sin_dlng;
                            const a_clamped = @min(1.0, @max(0.0, a));
                            if (a_clamped > np.a_reject) continue;
                            const c = 2.0 * std.math.atan2(@sqrt(a_clamped), @sqrt(1.0 - a_clamped));
                            const d_m = partition.geo.earth_radius_meters * c;
                            if (d_m > np.radius) continue;
                            dist_f64 = d_m;
                        },
                    }

                    if (needs_geo_dedup) {
                        if (seen_paths.contains(rec.path.bytes)) continue;
                        const pk = try allocator.dupe(u8, rec.path.bytes);
                        errdefer allocator.free(pk);
                        try seen_paths.put(allocator, pk, {});
                    }

                    if (page_cursor) |pc| {
                        const after_c = if (sort_by_distance) blk_dc: {
                            if (pc.last_sort_tuple.len == 0) break :blk_dc std.mem.order(u8, rec.path.bytes, pc.last_path.bytes) == .gt;
                            const c_dist: f64 = switch (pc.last_sort_tuple[0]) {
                                .float64 => |fl| fl,
                                .int64 => |iv| @floatFromInt(iv),
                                else => break :blk_dc true,
                            };
                            if (dist_f64 > c_dist) break :blk_dc true;
                            if (dist_f64 < c_dist) break :blk_dc false;
                            break :blk_dc std.mem.order(u8, rec.path.bytes, pc.last_path.bytes) == .gt;
                        } else compareRecordToCursor(rec, plan.order_by, pc) == .gt;
                        if (!after_c) continue;
                    }

                    if (plan.count_only) {
                        streamed_count += 1;
                        continue;
                    }

                    // Bounded Top-K max-heap (at most eff_limit + 1 cloned records in RAM)
                    if (matches.items.len < geo_topk_cap) {
                        const owned_rec = try rec.clone(allocator);
                        errdefer owned_rec.deinit(allocator);
                        try matches.append(allocator, .{ .rec = owned_rec, .dist_f64 = dist_f64 });
                        GeoCompare.siftUp(matches.items, matches.items.len - 1, sort_by_distance, plan.order_by);
                    } else if (geo_topk_cap > 0) {
                        const cand_entry = GeoEntry{ .rec = rec, .dist_f64 = dist_f64 };
                        if (GeoCompare.order(cand_entry, matches.items[0], sort_by_distance, plan.order_by) == .lt) {
                            const owned_rec = try rec.clone(allocator);
                            matches.items[0].rec.deinit(allocator);
                            matches.items[0] = .{ .rec = owned_rec, .dist_f64 = dist_f64 };
                            GeoCompare.siftDown(matches.items, 0, sort_by_distance, plan.order_by);
                        }
                    }
                }
            }
            run_start = run_end;
        }

        const end_ns_count = engine.clock.nowNs();
        const elapsed_us_count: u64 = if (end_ns_count > start_ns) @intCast(@divTrunc(end_ns_count - start_ns, 1000)) else 0;
        const reported_pk: PlanKind = if (plan.used_unindexed_scan) .primary_scan else .geo_index_scan;
        const idx_name_dup = if (reported_pk == .primary_scan) null else if (plan.primary_index_name) |n| try allocator.dupe(u8, n) else null;
        var idx_name_owned = true;
        defer if (idx_name_owned) {
            if (idx_name_dup) |n| allocator.free(n);
        };

        if (plan.count_only) {
            const empty_items = try allocator.alloc(RecordEnvelope, 0);
            errdefer allocator.free(empty_items);
            const empty_refs = try allocator.alloc(RefResult, 0);
            idx_name_owned = false;
            return .{ .ok = .{
                .items = empty_items,
                .count = streamed_count,
                .next_page_cursor = null,
                .snapshot_revision = if (auth != null and streamed_count == 0) 0 else cur_rev,
                .included_refs = empty_refs,
                .explain = .{
                    .plan_kind = reported_pk,
                    .index_id = if (reported_pk == .primary_scan) null else plan.primary_index_id,
                    .index_name = idx_name_dup,
                    .records_scanned = records_scanned,
                    .results_returned = 0,
                    .rls_filtered = total_rls_filtered,
                    .elapsed_us = elapsed_us_count,
                    .estimated_cost = plan.estimated_cost,
                    .unindexed_scan_warning = plan.used_unindexed_scan,
                },
                .authorized_scanned = authorized_scanned,
                .unindexed_scan_warning = plan.used_unindexed_scan,
            } };
        }

        // Deterministic sort: (dist_f64 ASC, path ASC) for nearGeo without order_by, else (order_by, path ASC)
        const SortGeoCtx = struct {
            by_dist: bool,
            ob: []const QueryOrderBy,
            fn lessThan(ctx: @This(), a: GeoEntry, b: GeoEntry) bool {
                return GeoCompare.order(a, b, ctx.by_dist, ctx.ob) == .lt;
            }
        };
        std.mem.sort(GeoEntry, matches.items, SortGeoCtx{ .by_dist = sort_by_distance, .ob = plan.order_by }, SortGeoCtx.lessThan);

        const has_more = matches.items.len > eff_limit;
        if (matches.items.len > eff_limit) {
            for (matches.items[eff_limit..]) |m| m.rec.deinit(allocator);
            matches.items.len = eff_limit;
        }

        const last_dist_f64: f64 = if (matches.items.len > 0) matches.items[matches.items.len - 1].dist_f64 else 0.0;

        var transferred = false;
        const items = try allocator.alloc(RecordEnvelope, matches.items.len);
        var items_initialized = false;
        defer if (!transferred) {
            if (items_initialized) {
                for (items) |r| r.deinit(allocator);
            }
            allocator.free(items);
        };
        const geo_dists: []f32 = if (gq.kind == .near and matches.items.len > 0)
            try allocator.alloc(f32, matches.items.len)
        else
            &.{};
        defer if (!transferred and geo_dists.len > 0) allocator.free(geo_dists);
        const geo_dists_f64: []f64 = if (gq.kind == .near and matches.items.len > 0)
            try allocator.alloc(f64, matches.items.len)
        else
            &.{};
        defer if (!transferred and geo_dists_f64.len > 0) allocator.free(geo_dists_f64);

        for (matches.items, 0..) |m, i| {
            items[i] = m.rec;
            if (geo_dists.len > 0) geo_dists[i] = @floatCast(m.dist_f64);
            if (geo_dists_f64.len > 0) geo_dists_f64[i] = m.dist_f64;
        }
        items_initialized = true;
        matches.items.len = 0;

        const included_refs = RefResolver.resolveIncludedRefs(allocator, engine, items, plan.include_refs, auth, snap_seq) catch |err| switch (err) {
            error.QueryTooExpensive => return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "included references exceeded budget") } },
            else => return err,
        };
        defer if (!transferred) RefResolver.freeResults(allocator, included_refs);

        var next_pc: ?PageCursor = null;
        defer if (!transferred) {
            if (next_pc) |pc| pc.deinit(allocator);
        };
        if (has_more and items.len > 0) {
            if (sort_by_distance) {
                const tup = try allocator.alloc(Value, 1);
                errdefer allocator.free(tup);
                tup[0] = .{ .float64 = last_dist_f64 };
                next_pc = .{
                    .database_epoch = cur_epoch,
                    .query_hash = plan.query_hash,
                    .security_version = cur_sec_ver,
                    .snapshot_revision = cur_rev,
                    .last_sort_tuple = tup,
                    .last_path = try items[items.len - 1].path.clone(allocator),
                };
            } else {
                next_pc = try buildPageCursor(allocator, cur_epoch, plan.query_hash, cur_sec_ver, cur_rev, plan.order_by, items[items.len - 1]);
            }
        }

        if (plan.projection.len > 0) {
            var proj_stack: [ast_mod.max_query_projections][]const u8 = undefined;
            const unique_proj = try projection_mod.dedupSortProjectionFields(allocator, plan.projection, &proj_stack);
            defer unique_proj.deinit(allocator);
            for (items) |*rec| {
                const projected = try projection_mod.projectPayload(allocator, rec.payload, unique_proj.items);
                rec.payload.deinit(allocator);
                rec.payload = projected;
            }
        }

        const end_ns = engine.clock.nowNs();
        const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
        transferred = true;
        idx_name_owned = false;
        return .{ .ok = .{
            .items = items,
            .count = items.len,
            .next_page_cursor = next_pc,
            .snapshot_revision = if (auth != null and items.len == 0) 0 else cur_rev,
            .included_refs = included_refs,
            .explain = .{
                .plan_kind = reported_pk,
                .index_id = if (reported_pk == .primary_scan) null else plan.primary_index_id,
                .index_name = idx_name_dup,
                .records_scanned = records_scanned,
                .results_returned = items.len,
                .rls_filtered = total_rls_filtered,
                .elapsed_us = elapsed_us,
                .estimated_cost = plan.estimated_cost,
                .unindexed_scan_warning = plan.used_unindexed_scan,
            },
            .authorized_scanned = authorized_scanned,
            .unindexed_scan_warning = plan.used_unindexed_scan,
            .geo_distances = geo_dists,
            .geo_distances_f64 = geo_dists_f64,
        } };
    }

    fn executeHybridRrfPlan(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        hyb: ast_mod.HybridRrfSpec,
        snap_seq: u64,
        cur_rev: u64,
        cur_epoch: u64,
        cur_sec_ver: u64,
        page_cursor: ?PageCursor,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
        use_result_arena: bool,
    ) anyerror!QueryOutcome {
        const ftq = plan.fulltext.?;
        const eff_limit: usize = @min(plan.limit orelse budget.max_results, @min(budget.max_results, ast_mod.max_hybrid_k));
        const rls_residual_active = plan.apply_rls_residual and auth != null;
        // Strict post-RLS BM25 IDF/avgdl & bm25_score redaction enabled by default under RLS!
        const strict_rls_bm25_idf = rls_residual_active;
        const base_depth = plan.collection_path.depth();
        const eff_max_scan: usize = budget.max_scan_records;
        const eff_max_rls_filtered: usize = budget.max_rls_filtered_per_branch;

        // NEVER reuse single-parent PreparedListPolicy for collectionGroup!
        const prepared_rls: ?security.RlsEngine.PreparedListPolicy = if (rls_residual_active and plan.collection_group == null)
            engine.rls.prepareListPolicy(plan.collection_path, auth.?, engine.membership)
        else
            null;

        const q_tokens = try partition.fulltext.tokenizeAlloc(allocator, ftq.text);
        defer partition.fulltext.freeTokenSlice(allocator, q_tokens);
        if (q_tokens.len > ast_mod.max_fulltext_query_tokens) {
            return .{ .err = .{
                .code = .query_too_expensive,
                .message = try allocator.dupe(u8, "fulltext query tokens exceed max_fulltext_query_tokens"),
            } };
        }

        // Build optional once-per-query lookup table only when query has > 16 unique tokens
        var q_token_map: std.StringHashMapUnmanaged(usize) = .empty;
        defer q_token_map.deinit(allocator);
        if (q_tokens.len > 16) {
            try q_token_map.ensureTotalCapacity(allocator, @intCast(q_tokens.len));
            for (q_tokens, 0..) |qt, ti| {
                q_token_map.putAssumeCapacity(qt, ti);
            }
        }
        const bm25_matcher = StreamingBm25Matcher.init(
            q_tokens,
            if (q_tokens.len > 16) &q_token_map else null,
        );

        // Deterministic leg_k independent of page_cursor so Page 1 -> Page 2 ranking stays 100% stable!
        const leg_k_ft: usize = if (hyb.bm25_k > 0)
            @min(@as(usize, hyb.bm25_k), ast_mod.max_hybrid_k)
        else
            @min(@max(eff_limit *| @as(usize, hyb.candidate_multiplier), 64), ast_mod.max_hybrid_k);
        const leg_k_vec: usize = if (hyb.vector_k > 0)
            @min(@as(usize, hyb.vector_k), ast_mod.max_hybrid_k)
        else
            @min(@max(eff_limit *| @as(usize, hyb.candidate_multiplier), 64), ast_mod.max_hybrid_k);

        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();
        var leg_arena = std.heap.ArenaAllocator.init(allocator);
        defer leg_arena.deinit();
        const leg_alloc = leg_arena.allocator();

        var records_scanned: usize = 0;
        var authorized_scanned: usize = 0;
        var rls_filtered: usize = 0;

        const active_ft = engine.activeFulltextIndex();
        const active_vec = engine.activeVectorIndex();
        const ft_mode: partition.fulltext.MatchMode = if (ftq.match_mode == .any_term) .any_term else .all_terms;

        // Only use FulltextIndex when the planner actually selected a READY fulltext index covering plan.collection_path.
        const ft_idx_id: ?u32 = if (hyb.bm25_only) plan.primary_index_id else plan.secondary_index_id;
        const use_ft_idx = (active_ft != null and ft_idx_id != null);
        const ft_idx_fields_len: usize = blk_fl: {
            const fid = ft_idx_id orelse break :blk_fl 0;
            const idx_def = engine.index_mgr.getIndex(fid) orelse break :blk_fl 0;
            break :blk_fl idx_def.fields.len;
        };
        const ft_use_global_fallback = (ft_idx_fields_len == 0);
        // When querying a specific field against an all-fields fulltext index (fields.len == 0),
        // `by_field` is not populated; collect candidates from the global scope and score per-field live.
        const ft_idx_has_explicit_field: bool = blk_ef: {
            const fld = ftq.field orelse break :blk_ef false;
            if (fld.len == 0) break :blk_ef false;
            const fid = ft_idx_id orelse break :blk_ef false;
            const idx_def = engine.index_mgr.getIndex(fid) orelse break :blk_ef false;
            if (idx_def.fields.len == 0) break :blk_ef false;
            for (idx_def.fields) |f| {
                if (std.mem.eql(u8, f.name, fld)) break :blk_ef true;
            }
            break :blk_ef false;
        };
        const ft_idx_is_field_fallback: bool = (ftq.field != null and ftq.field.?.len > 0 and !ft_idx_has_explicit_field);
        const needs_live_bm25 = (strict_rls_bm25_idf or ft_idx_is_field_fallback or !use_ft_idx);

        // --- Leg A: BM25 Fulltext (strict post-RLS, late materialization — paths & TFs only) ---
        const FtAuthEntry = struct {
            path: []const u8,
            dl: u32,
            tfs_offset: usize,
            bm25_score: f32 = 0.0,
        };
        var ft_list: std.ArrayList(FtAuthEntry) = .empty;
        defer ft_list.deinit(allocator);
        var q_tfs_buf: std.ArrayList(u32) = .empty;
        defer q_tfs_buf.deinit(allocator);
        var tf_stack: [ast_mod.max_fulltext_query_tokens]u32 = undefined;

        if (q_tokens.len > 0) {
            const tf_slice = tf_stack[0..q_tokens.len];
            if (use_ft_idx) {
                const fi = @constCast(active_ft.?);
                const index_field: ?[]const u8 = if (ft_idx_is_field_fallback) null else ftq.field;
                if (strict_rls_bm25_idf or ft_idx_is_field_fallback) {
                    // Collect collection-scoped candidates with a strict DoS bound, then verify live per-field TFs & RLS
                    const cand_paths = fi.collectStrictRlsCandidatesScoped(
                        allocator,
                        plan.partition_id,
                        index_field,
                        q_tokens,
                        ftq.match_mode,
                        plan.collection_path.bytes,
                        plan.shallow,
                        ft_use_global_fallback,
                        budget.max_bm25_rls_candidates,
                        partition.fulltext.max_search_comparisons,
                    ) catch |err| switch (err) {
                        error.BudgetExceeded => return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "bm25 fulltext candidate budget exceeded") } },
                        error.OutOfMemory => return error.OutOfMemory,
                    };
                    defer {
                        for (cand_paths) |p| allocator.free(p);
                        allocator.free(cand_paths);
                    }

                    var branch_rls_filtered: usize = 0;
                    for (cand_paths) |cand_path_bytes| {
                        const cand_path = Path{ .bytes = cand_path_bytes };
                        records_scanned += 1;
                        if (!cand_path.hasPrefix(plan.collection_path) or cand_path.eql(plan.collection_path)) continue;
                        if (plan.shallow and cand_path.depth() != base_depth + 1) continue;
                        if (plan.depth) |md| {
                            const d = cand_path.depth();
                            if (d < base_depth or (d - base_depth) > md) continue;
                        }
                        _ = scratch_arena.reset(.retain_capacity);
                        const scratch = scratch_arena.allocator();
                        const rec = (try engine.getEnvelopeDirectWithAllocator(scratch, plan.partition_id, cand_path, snap_seq)) orelse continue;
                        if (rec.deleted) continue;

                        if (rls_residual_active) {
                            const allowed = if (prepared_rls) |*prep|
                                engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                            else
                                engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                            if (!allowed) {
                                rls_filtered += 1;
                                branch_rls_filtered += 1;
                                if (branch_rls_filtered > eff_max_rls_filtered) {
                                    return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered scan budget exceeded") } };
                                }
                                continue;
                            }
                        }
                        authorized_scanned += 1;
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                        }
                        if (!matchesAnyBranch(rec.payload, rec.path, plan.scan_ranges)) continue;

                        if (bm25_matcher.extractQueryTfs(rec.payload, ftq.field, ft_mode, tf_slice)) |dl| {
                            const path_dup = try leg_alloc.dupe(u8, rec.path.bytes);
                            const off = q_tfs_buf.items.len;
                            try q_tfs_buf.appendSlice(allocator, tf_slice);
                            try ft_list.append(allocator, .{ .path = path_dup, .dl = dl, .tfs_offset = off });
                        }
                    }
                } else {
                    const has_secondary_filters = blk_sf: {
                        for (plan.scan_ranges) |sr| {
                            if (sr.branch_filters.len > 0) break :blk_sf true;
                        }
                        break :blk_sf false;
                    };
                    const max_fetch_ft: usize = @min(ast_mod.max_hybrid_k, eff_max_scan +| 1);
                    var fetch_ft_k: usize = leg_k_ft;
                    var seen_ft_paths: std.StringHashMapUnmanaged(void) = .empty;
                    defer {
                        var kit = seen_ft_paths.keyIterator();
                        while (kit.next()) |k| allocator.free(k.*);
                        seen_ft_paths.deinit(allocator);
                    }

                    const max_ft_attempts: usize = if (has_secondary_filters or plan.depth != null) 3 else 1;
                    var ft_attempt: usize = 0;
                    while (ft_attempt < max_ft_attempts) : (ft_attempt += 1) {
                        const hits = fi.searchBm25BoundedScoped(
                            allocator,
                            plan.partition_id,
                            ftq.field,
                            q_tokens,
                            ftq.match_mode,
                            hyb.bm25_k1,
                            hyb.bm25_b,
                            fetch_ft_k,
                            plan.collection_path.bytes,
                            plan.shallow,
                            ft_use_global_fallback,
                        ) catch |err| switch (err) {
                            error.BudgetExceeded => return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "bm25 fulltext search budget exceeded") } },
                            error.OutOfMemory => return error.OutOfMemory,
                        };
                        defer partition.fulltext.FulltextIndex.freeBm25Hits(allocator, hits);

                        for (hits) |hit| {
                            if (max_ft_attempts > 1) {
                                if (seen_ft_paths.contains(hit.path.bytes)) continue;
                                const seen_key = try allocator.dupe(u8, hit.path.bytes);
                                errdefer allocator.free(seen_key);
                                try seen_ft_paths.put(allocator, seen_key, {});
                            }
                            records_scanned += 1;
                            if (!hit.path.hasPrefix(plan.collection_path) or hit.path.eql(plan.collection_path)) continue;
                            if (plan.shallow and hit.path.depth() != base_depth + 1) continue;
                            if (plan.depth) |md| {
                                const d = hit.path.depth();
                                if (d < base_depth or (d - base_depth) > md) continue;
                            }
                            _ = scratch_arena.reset(.retain_capacity);
                            const scratch = scratch_arena.allocator();
                            const rec = (try engine.getEnvelopeDirectWithAllocator(scratch, plan.partition_id, hit.path, snap_seq)) orelse continue;
                            if (rec.deleted) continue;
                            authorized_scanned += 1;
                            if (authorized_scanned > eff_max_scan) {
                                return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                            }
                            if (!matchesAnyBranch(rec.payload, rec.path, plan.scan_ranges)) continue;
                            if (bm25_matcher.extractQueryTfs(rec.payload, ftq.field, ft_mode, tf_slice)) |dl| {
                                const path_dup = try leg_alloc.dupe(u8, rec.path.bytes);
                                try ft_list.append(allocator, .{ .path = path_dup, .dl = dl, .tfs_offset = 0, .bm25_score = hit.score });
                            }
                        }

                        if (ft_list.items.len >= leg_k_ft or hits.len < fetch_ft_k or fetch_ft_k >= max_fetch_ft) {
                            break;
                        }
                        fetch_ft_k = @min(fetch_ft_k *| 4, max_fetch_ft);
                    }
                }
            } else {
                // Dev-mode unindexed scan for BM25 leg
                const sr0 = plan.scan_ranges[0];
                var it = try engine.lsm.iterator(sr0.start_key, sr0.end_key, snap_seq);
                defer it.deinit();
                var branch_rls_filtered: usize = 0;
                while (try it.next()) |kv| {
                    records_scanned += 1;
                    _ = scratch_arena.reset(.retain_capacity);
                    const scratch = scratch_arena.allocator();
                    const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                    if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) continue;
                    if (plan.shallow and parsed.path.depth() != base_depth + 1) continue;
                    if (plan.depth) |md| {
                        const d = parsed.path.depth();
                        if (d < base_depth or (d - base_depth) > md) continue;
                    }
                    const rec = try storage_codec.decodeRecordValueTrusted(scratch, parsed.partition_id, parsed.path, kv.value);
                    if (rec.deleted) continue;
                    if (rls_residual_active) {
                        const allowed = if (prepared_rls) |*prep|
                            engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                        else
                            engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                        if (!allowed) {
                            rls_filtered += 1;
                            branch_rls_filtered += 1;
                            if (branch_rls_filtered > eff_max_rls_filtered) {
                                return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered scan budget exceeded") } };
                            }
                            continue;
                        }
                    }
                    authorized_scanned += 1;
                    if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                        return .{ .err = .{
                            .code = .index_required,
                            .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                            .message = try allocator.dupe(u8, "unindexed hybrid scan exceeded unindexed_scan_threshold"),
                        } };
                    }
                    if (authorized_scanned > eff_max_scan) {
                        return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                    }
                    if (!matchesAnyBranch(rec.payload, rec.path, plan.scan_ranges)) continue;
                    if (bm25_matcher.extractQueryTfs(rec.payload, ftq.field, ft_mode, tf_slice)) |dl| {
                        const path_dup = try leg_alloc.dupe(u8, rec.path.bytes);
                        const off = q_tfs_buf.items.len;
                        try q_tfs_buf.appendSlice(allocator, tf_slice);
                        try ft_list.append(allocator, .{ .path = path_dup, .dl = dl, .tfs_offset = off });
                    }
                }
            }

            // Compute strictly post-RLS / per-field-fallback / dev-unindexed BM25 scores using
            // precomputed per-query-token IDF (zero `@log` calls inside the per-doc loop).
            if (ft_list.items.len > 0 and needs_live_bm25) {
                var q_dfs_stack: [ast_mod.max_fulltext_query_tokens]u64 = undefined;
                var q_idfs_stack: [ast_mod.max_fulltext_query_tokens]f64 = undefined;
                const q_dfs = q_dfs_stack[0..q_tokens.len];
                const q_idfs = q_idfs_stack[0..q_tokens.len];
                @memset(q_dfs, 0);
                var total_dl: u64 = 0;
                for (ft_list.items) |e| {
                    total_dl += e.dl;
                    const doc_tfs = q_tfs_buf.items[e.tfs_offset .. e.tfs_offset + q_tokens.len];
                    for (doc_tfs, 0..) |tf, ti| {
                        if (tf > 0) q_dfs[ti] += 1;
                    }
                }
                const n_auth: u64 = ft_list.items.len;
                const n_f: f64 = @floatFromInt(n_auth);
                const avgdl_auth: f64 = @as(f64, @floatFromInt(total_dl)) / n_f;
                if (avgdl_auth > 0.0) {
                    for (q_dfs, 0..) |df, ti| {
                        if (df == 0) {
                            q_idfs[ti] = 0.0;
                        } else {
                            const df_f: f64 = @floatFromInt(df);
                            q_idfs[ti] = @log(1.0 + (n_f - df_f + 0.5) / (df_f + 0.5));
                        }
                    }
                    const k1_f: f64 = hyb.bm25_k1;
                    const b_f: f64 = hyb.bm25_b;
                    const k1_plus_1: f64 = k1_f + 1.0;
                    const one_minus_b: f64 = 1.0 - b_f;
                    for (ft_list.items) |*e| {
                        if (e.dl == 0) {
                            e.bm25_score = 0.0;
                            continue;
                        }
                        const dl_f: f64 = @floatFromInt(e.dl);
                        const denom_base = k1_f * (one_minus_b + b_f * (dl_f / avgdl_auth));
                        var score: f64 = 0.0;
                        const doc_tfs = q_tfs_buf.items[e.tfs_offset .. e.tfs_offset + q_tokens.len];
                        for (doc_tfs, q_dfs, q_idfs) |tf, df, idf| {
                            if (tf == 0 or df == 0) continue;
                            const tf_f: f64 = @floatFromInt(tf);
                            score += idf * ((tf_f * k1_plus_1) / (tf_f + denom_base));
                        }
                        e.bm25_score = @floatCast(score);
                    }
                }
            }

            // Sort Leg A deterministically by (bm25_score DESC, path ASC)
            std.mem.sort(FtAuthEntry, ft_list.items, {}, struct {
                fn lessThan(_: void, a: FtAuthEntry, b: FtAuthEntry) bool {
                    if (a.bm25_score != b.bm25_score) return a.bm25_score > b.bm25_score;
                    return std.mem.order(u8, a.path, b.path) == .lt;
                }
            }.lessThan);
            if (ft_list.items.len > leg_k_ft) {
                ft_list.items.len = leg_k_ft;
            }
        }

        // --- Leg B: Vector HNSW (strict post-RLS, late materialization — paths & dist only; skipped when bm25_only) ---
        const VecAuthEntry = struct {
            path: []const u8,
            dist: f32,
        };
        var vec_list: std.ArrayList(VecAuthEntry) = .empty;
        defer vec_list.deinit(allocator);

        if (!hyb.bm25_only) {
            const vq = plan.vector.?;
            const use_vec_idx = (active_vec != null and plan.primary_index_id != null);
            if (use_vec_idx) {
                const vi = active_vec.?;
                const idx_id = plan.primary_index_id.?;
                // Deduplicate already-evaluated paths across fetch_k retries so we never re-fetch LSM records or double-charge budgets!
                var seen_vec_paths: std.StringHashMapUnmanaged(void) = .empty;
                defer {
                    var kit = seen_vec_paths.keyIterator();
                    while (kit.next()) |k| allocator.free(k.*);
                    seen_vec_paths.deinit(allocator);
                }
                var branch_rls_filtered: usize = 0;
                var fetch_k: usize = @min(@max(leg_k_vec, 64), partition.vector_index.max_vector_k);
                var attempt: usize = 0;
                while (attempt < 4) : (attempt += 1) {
                    const hits = vi.searchIndex(
                        allocator,
                        plan.partition_id,
                        idx_id,
                        vq.values,
                        fetch_k,
                        vq.ef_search,
                        vq.max_distance,
                    ) catch |err| switch (err) {
                        error.InvalidVector, error.DimensionMismatch => return .{ .err = .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "invalid vector query or dimension mismatch") } },
                        error.BudgetExceeded => return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "vector search budget exceeded") } },
                        error.OutOfMemory => return error.OutOfMemory,
                    };
                    defer {
                        for (hits) |h| h.deinit(allocator);
                        allocator.free(hits);
                    }

                    for (hits) |hit| {
                        if (seen_vec_paths.contains(hit.path)) continue;
                        {
                            const seen_key = try allocator.dupe(u8, hit.path);
                            errdefer allocator.free(seen_key);
                            try seen_vec_paths.put(allocator, seen_key, {});
                        }

                        records_scanned += 1;
                        const cand_path = Path.parse(hit.path) catch continue;
                        if (!cand_path.hasPrefix(plan.collection_path) or cand_path.eql(plan.collection_path)) continue;
                        if (plan.shallow and cand_path.depth() != base_depth + 1) continue;
                        if (plan.depth) |md| {
                            const d = cand_path.depth();
                            if (d < base_depth or (d - base_depth) > md) continue;
                        }
                        _ = scratch_arena.reset(.retain_capacity);
                        const scratch = scratch_arena.allocator();
                        const rec = (try engine.getEnvelopeDirectWithAllocator(scratch, plan.partition_id, cand_path, snap_seq)) orelse continue;
                        if (rec.deleted) continue;
                        if (rls_residual_active) {
                            const allowed = if (prepared_rls) |*prep|
                                engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                            else
                                engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                            if (!allowed) {
                                rls_filtered += 1;
                                branch_rls_filtered += 1;
                                if (branch_rls_filtered > eff_max_rls_filtered) {
                                    return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered scan budget exceeded") } };
                                }
                                continue;
                            }
                        }
                        authorized_scanned += 1;
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                        }
                        if (!matchesAnyBranch(rec.payload, rec.path, plan.scan_ranges)) continue;
                        const fval = partition.index_manager.getFieldByName(rec.payload, vq.field);
                        const live_vec = (try partition.vector_index.extractVectorFromValueAlloc(scratch, fval, vq.values.len)) orelse continue;
                        const live_dist = partition.vector_index.computeRawDistance(vq.metric, vq.values, live_vec);
                        if (vq.max_distance) |md| {
                            if (live_dist > md) continue;
                        }
                        const path_dup = try leg_alloc.dupe(u8, rec.path.bytes);
                        try vec_list.append(allocator, .{ .path = path_dup, .dist = live_dist });
                    }
                    if (vec_list.items.len >= leg_k_vec or hits.len < fetch_k or fetch_k >= partition.vector_index.max_vector_k) break;
                    fetch_k = @min(fetch_k * 4, partition.vector_index.max_vector_k);
                }
            } else {
                // Dev-mode bounded unindexed SIMD scan
                const sr0 = plan.scan_ranges[0];
                var it = try engine.lsm.iterator(sr0.start_key, sr0.end_key, snap_seq);
                defer it.deinit();
                var branch_rls_filtered: usize = 0;
                while (try it.next()) |kv| {
                    records_scanned += 1;
                    _ = scratch_arena.reset(.retain_capacity);
                    const scratch = scratch_arena.allocator();
                    const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                    if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) continue;
                    if (plan.shallow and parsed.path.depth() != base_depth + 1) continue;
                    if (plan.depth) |md| {
                        const d = parsed.path.depth();
                        if (d < base_depth or (d - base_depth) > md) continue;
                    }
                    const rec = try storage_codec.decodeRecordValueTrusted(scratch, parsed.partition_id, parsed.path, kv.value);
                    if (rec.deleted) continue;
                    if (rls_residual_active) {
                        const allowed = if (prepared_rls) |*prep|
                            engine.rls.evalPreparedList(prep, auth.?, rec.path, rec.payload, engine.membership)
                        else
                            engine.rls.canList(rec.path, auth.?, rec.payload, engine.membership);
                        if (!allowed) {
                            rls_filtered += 1;
                            branch_rls_filtered += 1;
                            if (branch_rls_filtered > eff_max_rls_filtered) {
                                return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "rls filtered scan budget exceeded") } };
                            }
                            continue;
                        }
                    }
                    authorized_scanned += 1;
                    if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                        return .{ .err = .{
                            .code = .index_required,
                            .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                            .message = try allocator.dupe(u8, "unindexed hybrid vector scan exceeded unindexed_scan_threshold"),
                        } };
                    }
                    if (authorized_scanned > eff_max_scan) {
                        return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "max_scan_records budget exceeded") } };
                    }
                    if (!matchesAnyBranch(rec.payload, rec.path, plan.scan_ranges)) continue;
                    const fval = partition.index_manager.getFieldByName(rec.payload, vq.field);
                    const live_vec = (try partition.vector_index.extractVectorFromValueAlloc(scratch, fval, vq.values.len)) orelse continue;
                    const live_dist = partition.vector_index.computeRawDistance(vq.metric, vq.values, live_vec);
                    if (vq.max_distance) |md| {
                        if (live_dist > md) continue;
                    }
                    const path_dup = try leg_alloc.dupe(u8, rec.path.bytes);
                    try vec_list.append(allocator, .{ .path = path_dup, .dist = live_dist });
                }
            }

            // Sort Leg B deterministically by (dist ASC, path ASC)
            std.mem.sort(VecAuthEntry, vec_list.items, {}, struct {
                fn lessThan(_: void, a: VecAuthEntry, b: VecAuthEntry) bool {
                    if (a.dist != b.dist) return a.dist < b.dist;
                    return std.mem.order(u8, a.path, b.path) == .lt;
                }
            }.lessThan);
            if (vec_list.items.len > leg_k_vec) {
                vec_list.items.len = leg_k_vec;
            }
        }

        // --- Post-RLS Dense Rank Assignment & Reciprocal Rank Fusion (lightweight metadata only) ---
        const FusedItem = struct {
            path: []const u8,
            rec: ?RecordEnvelope = null,
            rrf_score: f32,
            bm25_score: f32,
            /// Absent-distance sentinel for lexical-only hybrid hits is `NaN`: wire `distances` requires
            /// one f32 per result slot; `admin_http.zig` omits `!isFinite` values and SDKs map them to `null`.
            dist: f32,
            has_dist: bool,
        };
        var fused: std.ArrayList(FusedItem) = .empty;
        defer {
            for (fused.items) |fi| {
                if (fi.rec) |r| r.deinit(allocator);
            }
            fused.deinit(allocator);
        }
        var path_to_idx: std.StringHashMapUnmanaged(usize) = .empty;
        defer path_to_idx.deinit(allocator);

        const max_fused_len = ft_list.items.len + vec_list.items.len;
        try fused.ensureTotalCapacity(allocator, max_fused_len);
        try path_to_idx.ensureTotalCapacity(allocator, @intCast(max_fused_len));

        const rrf_k_f: f64 = @floatFromInt(hyb.rrf_k);
        const w_ft: f64 = hyb.bm25_weight;
        const w_vec: f64 = hyb.vector_weight;

        for (ft_list.items, 0..) |e, rank0| {
            const rank1: f64 = @floatFromInt(rank0 + 1);
            const rrf_contrib: f32 = @floatCast(w_ft / (rrf_k_f + rank1));
            const idx = fused.items.len;
            fused.appendAssumeCapacity(.{
                .path = e.path,
                .rrf_score = rrf_contrib,
                .bm25_score = e.bm25_score,
                .dist = std.math.nan(f32),
                .has_dist = false,
            });
            path_to_idx.putAssumeCapacity(e.path, idx);
        }

        for (vec_list.items, 0..) |e, rank0| {
            const rank1: f64 = @floatFromInt(rank0 + 1);
            const rrf_contrib: f32 = @floatCast(w_vec / (rrf_k_f + rank1));
            if (path_to_idx.get(e.path)) |idx| {
                fused.items[idx].rrf_score += rrf_contrib;
                fused.items[idx].dist = e.dist;
                fused.items[idx].has_dist = true;
            } else {
                const idx = fused.items.len;
                fused.appendAssumeCapacity(.{
                    .path = e.path,
                    .rrf_score = rrf_contrib,
                    .bm25_score = 0.0,
                    .dist = e.dist,
                    .has_dist = true,
                });
                path_to_idx.putAssumeCapacity(e.path, idx);
            }
        }

        // Deterministic sort: (rrf_score DESC, path ASC) — or plan.order_by if explicitly supplied
        if (plan.order_by.len > 0) {
            // Materialize fused candidates at pinned `snap_seq` only when explicit payload `order_by` is requested
            var mat_write: usize = 0;
            for (fused.items) |fi| {
                if (try engine.getEnvelopeDirectWithAllocator(allocator, plan.partition_id, Path{ .bytes = fi.path }, snap_seq)) |found| {
                    var copy = fi;
                    copy.rec = found;
                    fused.items[mat_write] = copy;
                    mat_write += 1;
                }
            }
            fused.items.len = mat_write;
            const ObCtx = struct {
                ob: []const QueryOrderBy,
                fn lessThan(ctx: @This(), a: FusedItem, b: FusedItem) bool {
                    return compareRecords(a.rec.?, b.rec.?, ctx.ob) == .lt;
                }
            };
            std.mem.sort(FusedItem, fused.items, ObCtx{ .ob = plan.order_by }, ObCtx.lessThan);
        } else {
            std.mem.sort(FusedItem, fused.items, {}, struct {
                fn lessThan(_: void, a: FusedItem, b: FusedItem) bool {
                    if (a.rrf_score != b.rrf_score) return a.rrf_score > b.rrf_score;
                    return std.mem.order(u8, a.path, b.path) == .lt;
                }
            }.lessThan);
        }

        // Optional PageCursor skip on (rrf_score DESC, path ASC) or plan.order_by
        if (page_cursor) |pc| {
            var write_idx: usize = 0;
            for (fused.items) |fi| {
                const after_cursor = if (plan.order_by.len > 0)
                    compareRecordToCursor(fi.rec.?, plan.order_by, pc) == .gt
                else blk_c: {
                    if (pc.last_sort_tuple.len == 0) break :blk_c std.mem.order(u8, fi.path, pc.last_path.bytes) == .gt;
                    const c_score: f64 = switch (pc.last_sort_tuple[0]) {
                        .float64 => |fl| fl,
                        .int64 => |iv| @floatFromInt(iv),
                        else => break :blk_c true,
                    };
                    const item_score: f64 = fi.rrf_score;
                    if (item_score < c_score) break :blk_c true;
                    if (item_score > c_score) break :blk_c false;
                    break :blk_c std.mem.order(u8, fi.path, pc.last_path.bytes) == .gt;
                };
                if (after_cursor) {
                    fused.items[write_idx] = fi;
                    write_idx += 1;
                } else if (fi.rec) |r| {
                    r.deinit(allocator);
                }
            }
            fused.items.len = write_idx;
        }

        const has_more = fused.items.len > eff_limit;
        if (fused.items.len > eff_limit) {
            for (fused.items[eff_limit..]) |fi| {
                if (fi.rec) |r| r.deinit(allocator);
            }
            fused.items.len = eff_limit;
        }

        // Late-materialize ONLY the final <= eff_limit winning records at the exact same `snap_seq`!
        var result_arena_ptr: ?*std.heap.ArenaAllocator = null;
        if (use_result_arena and plan.order_by.len == 0) {
            const ptr = try allocator.create(std.heap.ArenaAllocator);
            ptr.* = std.heap.ArenaAllocator.init(allocator);
            result_arena_ptr = ptr;
        }
        var transferred = false;
        defer if (!transferred) {
            if (result_arena_ptr) |a| {
                a.deinit();
                allocator.destroy(a);
            }
        };
        const item_alloc: Allocator = if (result_arena_ptr) |a| a.allocator() else allocator;

        var items_list: std.ArrayList(RecordEnvelope) = .empty;
        try items_list.ensureTotalCapacity(item_alloc, fused.items.len);
        defer if (result_arena_ptr == null) {
            for (items_list.items) |r| r.deinit(allocator);
            items_list.deinit(allocator);
        };
        var scores_list: std.ArrayList(f32) = .empty;
        try scores_list.ensureTotalCapacity(allocator, fused.items.len);
        defer scores_list.deinit(allocator);
        const expose_bm25 = !strict_rls_bm25_idf;
        var bm25_list: std.ArrayList(f32) = .empty;
        if (expose_bm25 and fused.items.len > 0) try bm25_list.ensureTotalCapacity(allocator, fused.items.len);
        defer bm25_list.deinit(allocator);
        const any_dist = !hyb.bm25_only and fused.items.len > 0;
        var dists_list: std.ArrayList(f32) = .empty;
        if (any_dist) try dists_list.ensureTotalCapacity(allocator, fused.items.len);
        defer dists_list.deinit(allocator);

        for (fused.items) |*fi| {
            const mat_rec: RecordEnvelope = if (fi.rec) |r| blk_r: {
                fi.rec = null; // ownership transferred to `items_list`
                break :blk_r r;
            } else (try engine.getEnvelopeDirectWithAllocator(item_alloc, plan.partition_id, Path{ .bytes = fi.path }, snap_seq)) orelse continue;

            items_list.appendAssumeCapacity(mat_rec);
            scores_list.appendAssumeCapacity(fi.rrf_score);
            if (expose_bm25 and fused.items.len > 0) bm25_list.appendAssumeCapacity(fi.bm25_score);
            if (any_dist) dists_list.appendAssumeCapacity(fi.dist);
        }

        const included_refs = RefResolver.resolveIncludedRefs(
            allocator,
            engine,
            items_list.items,
            plan.include_refs,
            auth,
            snap_seq,
        ) catch |err| switch (err) {
            error.QueryTooExpensive => return .{ .err = .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "included references exceeded budget") } },
            else => return err,
        };
        defer if (!transferred) RefResolver.freeResults(allocator, included_refs);

        var next_pc: ?PageCursor = null;
        defer if (!transferred) {
            if (next_pc) |pc| pc.deinit(allocator);
        };
        if (has_more and items_list.items.len > 0) {
            if (plan.order_by.len > 0) {
                next_pc = try buildPageCursor(allocator, cur_epoch, plan.query_hash, cur_sec_ver, cur_rev, plan.order_by, items_list.items[items_list.items.len - 1]);
            } else {
                const tup = try allocator.alloc(Value, 1);
                errdefer allocator.free(tup);
                tup[0] = .{ .float64 = scores_list.items[items_list.items.len - 1] };
                next_pc = .{
                    .database_epoch = cur_epoch,
                    .query_hash = plan.query_hash,
                    .security_version = cur_sec_ver,
                    .snapshot_revision = cur_rev,
                    .last_sort_tuple = tup,
                    .last_path = try items_list.items[items_list.items.len - 1].path.clone(allocator),
                };
            }
        }

        if (plan.projection.len > 0) {
            var proj_stack: [ast_mod.max_query_projections][]const u8 = undefined;
            const unique_proj = try projection_mod.dedupSortProjectionFields(allocator, plan.projection, &proj_stack);
            defer unique_proj.deinit(allocator);
            for (items_list.items) |*rec| {
                const projected = try projection_mod.projectPayload(item_alloc, rec.payload, unique_proj.items);
                if (result_arena_ptr == null) rec.payload.deinit(allocator);
                rec.payload = projected;
            }
        }

        const end_ns = engine.clock.nowNs();
        const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
        const idx_name_dup = if (plan.primary_index_name) |n| try allocator.dupe(u8, n) else null;
        errdefer if (idx_name_dup) |n| allocator.free(n);

        const items_owned: []RecordEnvelope = if (items_list.items.len > 0) try items_list.toOwnedSlice(item_alloc) else &.{};
        errdefer if (result_arena_ptr == null and items_owned.len > 0) {
            for (items_owned) |r| r.deinit(allocator);
            allocator.free(items_owned);
        };
        const final_scores: []f32 = if (scores_list.items.len > 0) try scores_list.toOwnedSlice(allocator) else &.{};
        errdefer if (final_scores.len > 0) allocator.free(final_scores);
        const final_bm25: []f32 = if (bm25_list.items.len > 0) try bm25_list.toOwnedSlice(allocator) else &.{};
        errdefer if (final_bm25.len > 0) allocator.free(final_bm25);
        const final_dists: []f32 = if (dists_list.items.len > 0) try dists_list.toOwnedSlice(allocator) else &.{};
        errdefer if (final_dists.len > 0) allocator.free(final_dists);

        transferred = true;
        return .{
            .ok = .{
                .items = items_owned,
                .count = items_owned.len,
                .next_page_cursor = next_pc,
                .snapshot_revision = if (auth != null and items_owned.len == 0) 0 else cur_rev,
                .included_refs = included_refs,
                .explain = .{
                    .plan_kind = .hybrid_rrf_scan,
                    .index_id = plan.primary_index_id,
                    .index_name = idx_name_dup,
                    .records_scanned = records_scanned,
                    .results_returned = items_owned.len,
                    .rls_filtered = rls_filtered,
                    .elapsed_us = elapsed_us,
                    .estimated_cost = plan.estimated_cost,
                    .unindexed_scan_warning = plan.used_unindexed_scan,
                },
                .authorized_scanned = authorized_scanned,
                .unindexed_scan_warning = plan.used_unindexed_scan,
                .distances = final_dists,
                .scores = final_scores,
                .bm25_scores = final_bm25,
                .has_bm25_scores = expose_bm25 and final_bm25.len > 0,
                .arena = result_arena_ptr,
            },
        };
    }

    fn executeAggregatePlan(
        allocator: Allocator,
        engine: *PartitionEngine,
        plan: *const PhysicalPlan,
        agg_spec: agg_mod.OwnedAggregateSpec,
        snap_seq: u64,
        cur_rev: u64,
        auth: ?AuthContext,
        budget: CostBudget,
        start_ns: i64,
        emit_partials: bool,
    ) anyerror!QueryOutcome {
        const eff_max_scan: usize = @as(usize, budget.max_agg_scan_records);
        const eff_max_rls_filtered: usize = budget.max_agg_rls_filtered_per_branch;
        const eff_max_total_rls: usize = budget.max_count_total_rls_filtered;
        const eff_max_groups: usize = @min(budget.max_agg_groups, budgets_mod.hard_max_agg_groups);
        const eff_max_mem: usize = budget.max_agg_memory_bytes;
        const rls_residual_active = plan.apply_rls_residual and auth != null;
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

        // NEVER reuse single-parent PreparedListPolicy for collectionGroup!
        var cg_rls_cache = CgParentRlsCache{};
        const prepared_rls: ?security.RlsEngine.PreparedListPolicy = if (rls_residual_active and plan.collection_group == null)
            engine.rls.prepareListPolicy(plan.collection_path, auth.?, engine.membership)
        else
            null;

        var ft_query_tokens_owned: ?[][]u8 = null;
        defer if (ft_query_tokens_owned) |toks| partition.fulltext.freeTokenSlice(allocator, toks);
        var ft_query_tokens: []const []const u8 = &.{};
        if (plan.fulltext) |ftq| {
            const toks = try partition.fulltext.tokenizeAlloc(allocator, ftq.text);
            ft_query_tokens_owned = toks;
            if (toks.len > ast_mod.max_fulltext_query_tokens) {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "fulltext query tokens exceed max_fulltext_query_tokens"),
                } };
            }
            ft_query_tokens = toks;
        }

        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();

        const use_streaming = plan.streaming_ordered_agg and !emit_partials and agg_spec.group_by.len > 0;
        var table = agg_mod.AggTable.init(eff_max_groups, eff_max_mem);
        defer table.deinit(allocator);

        // Streaming Ordered Aggregation state (O(1) active group RAM)
        var stream_groups: std.ArrayList(agg_mod.AggGroupResult) = .empty;
        defer {
            for (stream_groups.items) |g| g.deinit(allocator);
            stream_groups.deinit(allocator);
        }
        var cur_key_bytes: ?[]u8 = null;
        defer if (cur_key_bytes) |k| allocator.free(k);
        var cur_key_vals: ?[]Value = null;
        defer if (cur_key_vals) |kvs| {
            for (kvs) |v| v.deinit(allocator);
            allocator.free(kvs);
        };
        var cur_accs: ?[]agg_mod.AggAccumulator = null;
        defer if (cur_accs) |accs| {
            for (accs) |*a| a.deinit(allocator);
            allocator.free(accs);
        };
        var stream_mem_bytes: usize = 0;

        var records_scanned: usize = 0;
        var authorized_scanned: usize = 0;
        var rls_filtered: usize = 0;
        var total_authorized_rows: usize = 0;

        // Grouped RLS counters per logical OR branch (so <= 32 Hilbert geo sub-ranges share 1 branch budget!)
        var branch_rls_counts: std.AutoHashMapUnmanaged(u16, usize) = .empty;
        defer branch_rls_counts.deinit(allocator);
        var branch_nonvis_counts: std.AutoHashMapUnmanaged(u16, usize) = .empty;
        defer branch_nonvis_counts.deinit(allocator);

        var key_vals_stack: [ast_mod.max_agg_group_by_fields]Value = undefined;
        var key_buf: std.ArrayList(u8) = .empty;
        defer key_buf.deinit(allocator);

        // Precompute field-lookup deduplication across `group_by` and `agg_spec.aggs` so e.g.
        // `SUM(amount), AVG(amount), MIN(amount), MAX(amount)` looks up `"amount"` ONCE per row.
        const AggFieldSource = union(enum) {
            none,
            group_by: u8,
            prev_agg: u8,
            lookup: []const u8,
        };
        var agg_field_sources: [ast_mod.max_agg_expressions]AggFieldSource = undefined;
        for (agg_spec.aggs, 0..) |expr, ai| {
            if (expr.field) |fld| {
                var src: AggFieldSource = .{ .lookup = fld };
                if (!std.mem.eql(u8, fld, "__path__")) {
                    for (agg_spec.group_by, 0..) |gf, gi| {
                        if (std.mem.eql(u8, gf, fld)) {
                            src = .{ .group_by = @intCast(gi) };
                            break;
                        }
                    }
                }
                if (src == .lookup) {
                    for (agg_spec.aggs[0..ai], 0..) |prev_expr, aj| {
                        if (prev_expr.field) |pfld| {
                            if (std.mem.eql(u8, pfld, fld)) {
                                src = .{ .prev_agg = @intCast(aj) };
                                break;
                            }
                        }
                    }
                }
                agg_field_sources[ai] = src;
            } else {
                agg_field_sources[ai] = .none;
            }
        }

        const AggRowCtx = struct {
            allocator: Allocator,
            engine: *const PartitionEngine,
            plan: *const PhysicalPlan,
            agg_spec: agg_mod.OwnedAggregateSpec,
            agg_field_sources: []const AggFieldSource,
            auth: ?AuthContext,
            budget: CostBudget,
            prepared_rls: ?*const security.RlsEngine.PreparedListPolicy,
            cg_rls_cache: *CgParentRlsCache,
            rls_residual_active: bool,
            needs_dedup: bool,
            use_streaming: bool,
            eff_max_scan: usize,
            eff_max_rls_filtered: usize,
            eff_max_total_rls: usize,
            eff_max_groups: usize,
            eff_max_mem: usize,
            ft_query_tokens: []const []const u8,
            seen_paths: *std.StringHashMapUnmanaged(void),
            table: *agg_mod.AggTable,
            stream_groups: *std.ArrayList(agg_mod.AggGroupResult),
            cur_key_bytes: *?[]u8,
            cur_key_vals: *?[]Value,
            cur_accs: *?[]agg_mod.AggAccumulator,
            stream_mem_bytes: *usize,
            key_vals_stack: *[ast_mod.max_agg_group_by_fields]Value,
            key_buf: *std.ArrayList(u8),
            authorized_scanned: *usize,
            rls_filtered: *usize,
            total_authorized_rows: *usize,
            // Per-row dynamic fields:
            scratch: Allocator = undefined,
            branch_filters: []const QueryFilter = &.{},
            cg_precheck: CgParentRlsCache.RlsPrecheck = .unknown,
            is_ft_fast_path: bool = false,
            br_rls_ptr: *usize = undefined,
            br_nv_ptr: *usize = undefined,
            early_outcome: ?QueryOutcome = null,

            fn onRecord(ctx: *@This(), rec_opt: ?*const RecordEnvelope) anyerror!void {
                const rec = rec_opt orelse {
                    if (ctx.rls_residual_active) {
                        ctx.br_nv_ptr.* += 1;
                        if (ctx.br_nv_ptr.* > ctx.eff_max_rls_filtered) {
                            ctx.early_outcome = .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try ctx.allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                            } };
                        }
                    }
                    return;
                };

                // STRICT ROW-LEVEL RLS BEFORE FILTERS, DEDUP, ACCUMULATION, OR TYPE/OVERFLOW CHECKS!
                if (ctx.rls_residual_active) {
                    const allowed = if (ctx.cg_precheck == .allowed)
                        true
                    else if (ctx.prepared_rls) |prep|
                        ctx.engine.rls.evalPreparedList(prep, ctx.auth.?, rec.path, rec.payload, ctx.engine.membership)
                    else if (!ctx.is_ft_fast_path and ctx.plan.collection_group != null)
                        ctx.cg_rls_cache.eval(ctx.engine.rls, ctx.auth.?, rec.path, rec.payload, ctx.engine.membership)
                    else
                        ctx.engine.rls.canList(rec.path, ctx.auth.?, rec.payload, ctx.engine.membership);
                    if (!allowed) {
                        ctx.rls_filtered.* += 1;
                        ctx.br_rls_ptr.* += 1;
                        if (ctx.br_rls_ptr.* > ctx.eff_max_rls_filtered or ctx.rls_filtered.* > ctx.eff_max_total_rls) {
                            ctx.early_outcome = .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try ctx.allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                            } };
                        }
                        return;
                    }
                    ctx.authorized_scanned.* += 1;
                    if (!ctx.is_ft_fast_path and ctx.plan.used_unindexed_scan and ctx.budget.unindexed_scan_threshold > 0 and ctx.authorized_scanned.* > ctx.budget.unindexed_scan_threshold) {
                        ctx.early_outcome = .{ .err = .{
                            .code = .index_required,
                            .suggested_index = if (ctx.plan.suggested_index) |si| try si.clone(ctx.allocator) else null,
                            .message = try ctx.allocator.dupe(u8, "unindexed aggregate scan exceeded unindexed_scan_threshold"),
                        } };
                        return;
                    }
                    if (ctx.authorized_scanned.* > ctx.eff_max_scan) {
                        ctx.early_outcome = .{ .err = .{
                            .code = .query_too_expensive,
                            .message = try ctx.allocator.dupe(u8, "max_agg_scan_records budget exceeded"),
                        } };
                        return;
                    }
                }

                if (ctx.is_ft_fast_path) {
                    if (!matchesAnyBranch(rec.payload, rec.path, ctx.plan.scan_ranges)) return;
                    const ftq = ctx.plan.fulltext.?;
                    if (!try matchesFulltext(ctx.scratch, rec.payload, ftq.field, ftq.match_mode, ctx.ft_query_tokens)) return;
                } else {
                    if (!matchesAllFilters(rec.payload, rec.path, ctx.branch_filters)) return;
                    if (ctx.plan.geo) |gq| {
                        const gval = partition.index_manager.getFieldByName(rec.payload, gq.field);
                        const gpt = partition.geo.extractGeoPoint(gval) orelse return;
                        switch (gq.kind) {
                            .within_box => {
                                const gb = gq.box.?;
                                if (!partition.geo.pointInGeoBox(gpt, .{ .min_lat = gb.min_lat, .min_lng = gb.min_lng, .max_lat = gb.max_lat, .max_lng = gb.max_lng })) return;
                            },
                            .near => {
                                const gn = gq.near.?;
                                if (partition.geo.haversineMeters(gn.lat, gn.lng, gpt.lat, gpt.lng) > gn.radius_meters) return;
                            },
                        }
                    }
                    if (ctx.plan.fulltext) |ftq| {
                        if (!try matchesFulltext(ctx.scratch, rec.payload, ftq.field, ftq.match_mode, ctx.ft_query_tokens)) return;
                    }
                    if (ctx.needs_dedup) {
                        if (ctx.seen_paths.contains(rec.path.bytes)) return;
                        const pk = try ctx.allocator.dupe(u8, rec.path.bytes);
                        errdefer ctx.allocator.free(pk);
                        try ctx.seen_paths.put(ctx.allocator, pk, {});
                    }
                }

                ctx.total_authorized_rows.* += 1;

                for (ctx.agg_spec.group_by, 0..) |gf, gi| {
                    ctx.key_vals_stack[gi] = if (std.mem.eql(u8, gf, "__path__"))
                        .{ .string = rec.path.bytes }
                    else
                        partition.index_manager.getFieldByName(rec.payload, gf);
                }
                const g_vals = ctx.key_vals_stack[0..ctx.agg_spec.group_by.len];

                // Stack-buffered group key encoding (256 B) avoids per-row heap allocation;
                // only duped by AggTable / streaming when inserting a NEW group.
                var key_stack: [256]u8 = undefined;
                var empty_fba = std.heap.FixedBufferAllocator.init(&.{});
                var key_list = std.ArrayList(u8).initBuffer(&key_stack);
                const encoded_key: []const u8 = blk_gk: {
                    if (g_vals.len == 0) break :blk_gk "";
                    if (agg_mod.encodeGroupKey(&key_list, empty_fba.allocator(), g_vals)) |_| {
                        break :blk_gk key_list.items;
                    } else |err| switch (err) {
                        error.OutOfMemory => {
                            ctx.key_buf.clearRetainingCapacity();
                            try agg_mod.encodeGroupKey(ctx.key_buf, ctx.allocator, g_vals);
                            break :blk_gk ctx.key_buf.items;
                        },
                        else => return err,
                    }
                };

                // Extract each distinct aggregate field ONCE per row and reuse across specs (e.g. SUM + AVG).
                var agg_vals_stack: [ast_mod.max_agg_expressions]Value = undefined;
                for (ctx.agg_spec.aggs, 0..) |_, ai| {
                    agg_vals_stack[ai] = switch (ctx.agg_field_sources[ai]) {
                        .none => .null,
                        .group_by => |gi| ctx.key_vals_stack[gi],
                        .prev_agg => |aj| agg_vals_stack[aj],
                        .lookup => |fld| partition.index_manager.getFieldByName(rec.payload, fld),
                    };
                }

                if (ctx.use_streaming and !ctx.is_ft_fast_path) {
                    const is_same_group = if (ctx.cur_key_bytes.*) |ck| std.mem.eql(u8, ck, encoded_key) else false;
                    if (!is_same_group) {
                        if (ctx.cur_accs.*) |accs| {
                            const finalized = finalizeStreamingGroup(ctx.allocator, ctx.agg_spec, ctx.cur_key_vals.*.?, accs) catch |err| {
                                ctx.early_outcome = try mapAggError(ctx.allocator, err);
                                return;
                            };
                            errdefer finalized.deinit(ctx.allocator);
                            try ctx.stream_groups.append(ctx.allocator, finalized);
                            for (accs) |*a| a.deinit(ctx.allocator);
                            ctx.allocator.free(accs);
                            ctx.cur_accs.* = null;
                            for (ctx.cur_key_vals.*.?) |v| v.deinit(ctx.allocator);
                            ctx.allocator.free(ctx.cur_key_vals.*.?);
                            ctx.cur_key_vals.* = null;
                            ctx.allocator.free(ctx.cur_key_bytes.*.?);
                            ctx.cur_key_bytes.* = null;
                        }
                        if (ctx.stream_groups.items.len >= ctx.eff_max_groups) {
                            ctx.early_outcome = .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try ctx.allocator.dupe(u8, "aggregate groups exceeded max_agg_groups"),
                            } };
                            return;
                        }
                        ctx.cur_key_bytes.* = try ctx.allocator.dupe(u8, encoded_key);
                        const kvs = try ctx.allocator.alloc(Value, g_vals.len);
                        var ki: usize = 0;
                        var kvs_owned = true;
                        defer if (kvs_owned) {
                            for (kvs[0..ki]) |v| v.deinit(ctx.allocator);
                            ctx.allocator.free(kvs);
                        };
                        for (g_vals, 0..) |gv, i| {
                            kvs[i] = try gv.clone(ctx.allocator);
                            ctx.stream_mem_bytes.* +|= agg_mod.estimateValueMemBytes(gv);
                            ki += 1;
                        }
                        if (ctx.stream_mem_bytes.* > ctx.eff_max_mem) {
                            ctx.early_outcome = .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try ctx.allocator.dupe(u8, "aggregate memory exceeded max_agg_memory_bytes"),
                            } };
                            return;
                        }
                        ctx.cur_key_vals.* = kvs;
                        kvs_owned = false;
                        const accs = try ctx.allocator.alloc(agg_mod.AggAccumulator, ctx.agg_spec.aggs.len);
                        for (accs) |*a| a.* = .{};
                        ctx.cur_accs.* = accs;
                    }
                    for (ctx.agg_spec.aggs, 0..) |expr, ai| {
                        ctx.cur_accs.*.?.ptr[ai].addValue(ctx.allocator, expr.op, expr.field != null, agg_vals_stack[ai], ctx.stream_mem_bytes, ctx.eff_max_mem) catch |err| {
                            ctx.early_outcome = try mapAggError(ctx.allocator, err);
                            return;
                        };
                    }
                } else {
                    const grp_state = ctx.table.getOrCreateGroup(ctx.allocator, encoded_key, g_vals, ctx.agg_spec.aggs.len) catch |err| {
                        ctx.early_outcome = try mapAggError(ctx.allocator, err);
                        return;
                    };
                    for (ctx.agg_spec.aggs, 0..) |expr, ai| {
                        grp_state.accs[ai].addValue(ctx.allocator, expr.op, expr.field != null, agg_vals_stack[ai], &ctx.table.agg_bytes, ctx.eff_max_mem) catch |err| {
                            ctx.early_outcome = try mapAggError(ctx.allocator, err);
                            return;
                        };
                    }
                }
            }
        };

        var agg_row_ctx = AggRowCtx{
            .allocator = allocator,
            .engine = engine,
            .plan = plan,
            .agg_spec = agg_spec,
            .agg_field_sources = agg_field_sources[0..agg_spec.aggs.len],
            .auth = auth,
            .budget = budget,
            .prepared_rls = if (prepared_rls) |*prep| prep else null,
            .cg_rls_cache = &cg_rls_cache,
            .rls_residual_active = rls_residual_active,
            .needs_dedup = needs_dedup,
            .use_streaming = use_streaming,
            .eff_max_scan = eff_max_scan,
            .eff_max_rls_filtered = eff_max_rls_filtered,
            .eff_max_total_rls = eff_max_total_rls,
            .eff_max_groups = eff_max_groups,
            .eff_max_mem = eff_max_mem,
            .ft_query_tokens = ft_query_tokens,
            .seen_paths = &seen_paths,
            .table = &table,
            .stream_groups = &stream_groups,
            .cur_key_bytes = &cur_key_bytes,
            .cur_key_vals = &cur_key_vals,
            .cur_accs = &cur_accs,
            .stream_mem_bytes = &stream_mem_bytes,
            .key_vals_stack = &key_vals_stack,
            .key_buf = &key_buf,
            .authorized_scanned = &authorized_scanned,
            .rls_filtered = &rls_filtered,
            .total_authorized_rows = &total_authorized_rows,
        };

        // Fast path: when fulltext + aggregate has a READY fulltext index (and no geo),
        // fetch bounded candidate paths from FulltextIndex instead of scanning the entire collection.
        var used_ft_agg_index = false;
        if (plan.fulltext) |ftq| {
            if (plan.primary_index_id != null and plan.geo == null) {
                if (engine.activeFulltextIndex()) |active_ft| {
                    const fi = @constCast(active_ft);
                    const ft_idx_opt: ?model.IndexDef = blk_fi: {
                        const fid = plan.primary_index_id orelse break :blk_fi null;
                        const idx_def = engine.index_mgr.getIndex(fid) orelse break :blk_fi null;
                        if (idx_def.kind != .fulltext) break :blk_fi null;
                        const is_field_restricted = if (ftq.field) |fld| fld.len > 0 else false;
                        // Unrestricted fulltext search across all fields MUST ONLY use an all-fields
                        // fulltext index (`fields.len == 0`), never a declared-field-only index.
                        if (!is_field_restricted and idx_def.fields.len > 0) break :blk_fi null;
                        break :blk_fi idx_def;
                    };
                    const ft_cand_cap = eff_max_scan +| eff_max_rls_filtered +| 1;
                    const ft_cands_opt: ?[]const []u8 = if (ft_idx_opt) |ft_idx_def| blk_fc: {
                        const ft_use_global_fallback = (ft_idx_def.fields.len == 0);
                        break :blk_fc fi.collectStrictRlsCandidatesScoped(
                            allocator,
                            plan.partition_id,
                            if (ft_use_global_fallback) null else ftq.field,
                            ft_query_tokens,
                            ftq.match_mode,
                            plan.collection_path.bytes,
                            plan.shallow,
                            ft_use_global_fallback,
                            ft_cand_cap,
                            partition.fulltext.max_search_comparisons,
                        ) catch |err| switch (err) {
                            error.BudgetExceeded => null,
                            error.OutOfMemory => return error.OutOfMemory,
                        };
                    } else null;
                    if (ft_cands_opt) |ft_cands| {
                        defer {
                            for (ft_cands) |p| allocator.free(p);
                            allocator.free(ft_cands);
                        }
                        used_ft_agg_index = true;
                        var branch_rls_filtered: usize = 0;
                        var branch_non_visible_skipped: usize = 0;
                        agg_row_ctx.is_ft_fast_path = true;
                        agg_row_ctx.cg_precheck = .unknown;
                        agg_row_ctx.br_rls_ptr = &branch_rls_filtered;
                        agg_row_ctx.br_nv_ptr = &branch_non_visible_skipped;
                        for (ft_cands) |cand_path_bytes| {
                            records_scanned += 1;
                            if (!rls_residual_active) {
                                authorized_scanned += 1;
                                if (authorized_scanned > eff_max_scan) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "max_agg_scan_records budget exceeded"),
                                    } };
                                }
                            }
                            const cand_path = Path{ .bytes = cand_path_bytes };
                            var skip_non_visible = false;
                            if (!cand_path.hasPrefix(plan.collection_path) or cand_path.eql(plan.collection_path)) {
                                skip_non_visible = true;
                            } else if (plan.shallow) {
                                if (cand_path.depth() != base_depth + 1) skip_non_visible = true;
                            } else if (plan.depth) |md| {
                                const d = cand_path.depth();
                                if (d < base_depth or (d - base_depth) > md) skip_non_visible = true;
                            }
                            if (skip_non_visible) {
                                if (rls_residual_active) {
                                    branch_non_visible_skipped += 1;
                                    if (branch_non_visible_skipped > eff_max_rls_filtered) {
                                        return .{ .err = .{
                                            .code = .query_too_expensive,
                                            .message = try allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                                        } };
                                    }
                                }
                                continue;
                            }
                            _ = scratch_arena.reset(.retain_capacity);
                            agg_row_ctx.scratch = scratch_arena.allocator();
                            try engine.getRecordBorrowedWithCallback(
                                agg_row_ctx.scratch,
                                plan.partition_id,
                                cand_path,
                                snap_seq,
                                &agg_row_ctx,
                                AggRowCtx.onRecord,
                            );
                            if (agg_row_ctx.early_outcome) |out| return out;
                        }
                    }
                }
            }
        }

        if (!used_ft_agg_index) {
            agg_row_ctx.is_ft_fast_path = false;
            for (plan.scan_ranges) |sr| {
                var it = try engine.lsm.iterator(sr.start_key, sr.end_key, snap_seq);
                defer it.deinit();

                const br_rls_gop = try branch_rls_counts.getOrPut(allocator, sr.logical_branch_id);
                if (!br_rls_gop.found_existing) br_rls_gop.value_ptr.* = 0;
                const br_nv_gop = try branch_nonvis_counts.getOrPut(allocator, sr.logical_branch_id);
                if (!br_nv_gop.found_existing) br_nv_gop.value_ptr.* = 0;

                agg_row_ctx.branch_filters = sr.branch_filters;
                agg_row_ctx.br_rls_ptr = br_rls_gop.value_ptr;
                agg_row_ctx.br_nv_ptr = br_nv_gop.value_ptr;

                while (try it.next()) |kv| {
                    records_scanned += 1;
                    if (!rls_residual_active) {
                        authorized_scanned += 1;
                        if (plan.used_unindexed_scan and budget.unindexed_scan_threshold > 0 and authorized_scanned > budget.unindexed_scan_threshold) {
                            return .{ .err = .{
                                .code = .index_required,
                                .suggested_index = if (plan.suggested_index) |si| try si.clone(allocator) else null,
                                .message = try allocator.dupe(u8, "unindexed aggregate scan exceeded unindexed_scan_threshold"),
                            } };
                        }
                        if (authorized_scanned > eff_max_scan) {
                            return .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try allocator.dupe(u8, "max_agg_scan_records budget exceeded"),
                            } };
                        }
                    }

                    _ = scratch_arena.reset(.retain_capacity);
                    const scratch = scratch_arena.allocator();
                    agg_row_ctx.scratch = scratch;

                    var skip_non_visible = false;
                    var cg_precheck: CgParentRlsCache.RlsPrecheck = .unknown;
                    if (sr.index_def) |idx_meta| {
                        const idx_def = idx_meta.asDef();
                        const view = try IndexManager.extractIndexKeyPathView(kv.key, &idx_def, scratch);
                        const path = Path{ .bytes = view.path };
                        if (plan.collection_group) |cg| {
                            if (!matchesCollectionGroupPath(cg, engine.boundaries, path)) skip_non_visible = true;
                        } else if (!path.hasPrefix(plan.collection_path) or path.eql(plan.collection_path)) {
                            skip_non_visible = true;
                        } else if (plan.shallow) {
                            if (path.depth() != base_depth + 1) skip_non_visible = true;
                        } else if (plan.depth) |md| {
                            const d = path.depth();
                            if (d < base_depth or (d - base_depth) > md) skip_non_visible = true;
                        }
                        if (!skip_non_visible and needs_dedup and seen_paths.contains(path.bytes)) {
                            skip_non_visible = true;
                        }
                        if (!skip_non_visible and rls_residual_active and plan.collection_group != null) {
                            if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, path, engine.membership)) |dec| {
                                cg_precheck = if (dec) .allowed else .denied;
                            }
                        }
                        if (cg_precheck == .denied) {
                            rls_filtered += 1;
                            br_rls_gop.value_ptr.* += 1;
                            if (br_rls_gop.value_ptr.* > eff_max_rls_filtered or rls_filtered > eff_max_total_rls) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                                } };
                            }
                            continue;
                        }
                        if (skip_non_visible) {
                            if (rls_residual_active) {
                                br_nv_gop.value_ptr.* += 1;
                                if (br_nv_gop.value_ptr.* > eff_max_rls_filtered) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                                    } };
                                }
                            }
                            continue;
                        }
                        agg_row_ctx.cg_precheck = cg_precheck;
                        try engine.getRecordBorrowedWithCallback(
                            scratch,
                            plan.partition_id,
                            path,
                            snap_seq,
                            &agg_row_ctx,
                            AggRowCtx.onRecord,
                        );
                        if (agg_row_ctx.early_outcome) |out| return out;
                    } else {
                        const parsed = try partition.partition_engine.decodeRecordKey(scratch, kv.key);
                        if (plan.collection_group) |cg| {
                            if (!matchesCollectionGroupPath(cg, engine.boundaries, parsed.path)) skip_non_visible = true;
                        } else if (!parsed.path.hasPrefix(plan.collection_path) or parsed.path.eql(plan.collection_path)) {
                            skip_non_visible = true;
                        } else if (plan.shallow) {
                            if (parsed.path.depth() != base_depth + 1) skip_non_visible = true;
                        } else if (plan.depth) |md| {
                            const d = parsed.path.depth();
                            if (d < base_depth or (d - base_depth) > md) skip_non_visible = true;
                        }
                        if (!skip_non_visible and needs_dedup and seen_paths.contains(parsed.path.bytes)) {
                            skip_non_visible = true;
                        }
                        if (!skip_non_visible and kv.value.len >= 17 and kv.value[16] == 1) {
                            skip_non_visible = true;
                        }
                        if (!skip_non_visible and rls_residual_active and plan.collection_group != null) {
                            if (cg_rls_cache.staticDecisionForPath(engine.rls, auth.?, parsed.path, engine.membership)) |dec| {
                                cg_precheck = if (dec) .allowed else .denied;
                            }
                        }
                        if (cg_precheck == .denied) {
                            rls_filtered += 1;
                            br_rls_gop.value_ptr.* += 1;
                            if (br_rls_gop.value_ptr.* > eff_max_rls_filtered or rls_filtered > eff_max_total_rls) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                                } };
                            }
                            continue;
                        }
                        if (skip_non_visible) {
                            if (rls_residual_active) {
                                br_nv_gop.value_ptr.* += 1;
                                if (br_nv_gop.value_ptr.* > eff_max_rls_filtered) {
                                    return .{ .err = .{
                                        .code = .query_too_expensive,
                                        .message = try allocator.dupe(u8, "rls filtered aggregate scan budget exceeded"),
                                    } };
                                }
                            }
                            continue;
                        }
                        const rec = try storage_codec.decodeRecordValueBorrowed(scratch, parsed.partition_id, parsed.path, kv.value);
                        agg_row_ctx.cg_precheck = cg_precheck;
                        try AggRowCtx.onRecord(&agg_row_ctx, if (rec.deleted) null else &rec);
                        if (agg_row_ctx.early_outcome) |out| return out;
                    }
                }
            }
        }

        if (use_streaming) {
            if (cur_accs) |accs| {
                const finalized = finalizeStreamingGroup(allocator, agg_spec, cur_key_vals.?, accs) catch |err| return mapAggError(allocator, err);
                errdefer finalized.deinit(allocator);
                try stream_groups.append(allocator, finalized);
                for (accs) |*a| a.deinit(allocator);
                allocator.free(accs);
                cur_accs = null;
                for (cur_key_vals.?) |v| v.deinit(allocator);
                allocator.free(cur_key_vals.?);
                cur_key_vals = null;
                allocator.free(cur_key_bytes.?);
                cur_key_bytes = null;
            }
        }

        const end_ns = engine.clock.nowNs();
        const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
        var transferred = false;
        const idx_name_dup = if (plan.primary_index_name) |n| try allocator.dupe(u8, n) else null;
        defer if (!transferred) {
            if (idx_name_dup) |n| allocator.free(n);
        };

        if (emit_partials) {
            const partials = if (total_authorized_rows == 0)
                try allocator.alloc(agg_mod.AggPartialGroup, 0)
            else
                try table.toPartialGroups(allocator);
            defer if (!transferred) {
                for (partials) |*p| p.deinit(allocator);
                allocator.free(partials);
            };
            const empty_items = try allocator.alloc(RecordEnvelope, 0);
            errdefer allocator.free(empty_items);
            const empty_refs = try allocator.alloc(RefResult, 0);
            transferred = true;
            return .{
                .ok = .{
                    .items = empty_items,
                    .count = total_authorized_rows,
                    .next_page_cursor = null,
                    .snapshot_revision = if (auth != null and total_authorized_rows == 0) 0 else cur_rev,
                    .included_refs = empty_refs,
                    .explain = .{
                        .plan_kind = .aggregate_scan,
                        .index_id = plan.primary_index_id,
                        .index_name = idx_name_dup,
                        .records_scanned = records_scanned,
                        .results_returned = partials.len,
                        .rls_filtered = rls_filtered,
                        .elapsed_us = elapsed_us,
                        .estimated_cost = plan.estimated_cost,
                        .unindexed_scan_warning = plan.used_unindexed_scan,
                    },
                    .authorized_scanned = authorized_scanned,
                    .unindexed_scan_warning = plan.used_unindexed_scan,
                    .agg_partials = partials,
                },
            };
        }

        var agg_res: agg_mod.AggregateResult = undefined;
        if (total_authorized_rows == 0) {
            agg_res = try agg_mod.buildEmptyAggregateResult(allocator, agg_spec);
        } else if (use_streaming) {
            agg_mod.sortAndTruncateGroups(allocator, &stream_groups, agg_spec.group_by, agg_spec.aggs, agg_spec.group_order_by, agg_spec.group_limit);
            const gb = try allocator.alloc([]u8, agg_spec.group_by.len);
            var gbi: usize = 0;
            errdefer {
                for (gb[0..gbi]) |g| allocator.free(g);
                allocator.free(gb);
            }
            for (agg_spec.group_by, 0..) |g, i| {
                gb[i] = try allocator.dupe(u8, g);
                gbi += 1;
            }
            const aliases = try allocator.alloc([]u8, agg_spec.aggs.len);
            var ali: usize = 0;
            errdefer {
                for (aliases[0..ali]) |a| allocator.free(a);
                allocator.free(aliases);
            }
            for (agg_spec.aggs, 0..) |a, i| {
                aliases[i] = try allocator.dupe(u8, a.alias);
                ali += 1;
            }
            agg_res = .{
                .group_by = gb,
                .aliases = aliases,
                .groups = try stream_groups.toOwnedSlice(allocator),
            };
        } else {
            agg_res = table.finalizeResult(allocator, agg_spec) catch |err| return mapAggError(allocator, err);
        }
        defer if (!transferred) agg_res.deinit(allocator);

        const empty_items = try allocator.alloc(RecordEnvelope, 0);
        errdefer allocator.free(empty_items);
        const empty_refs = try allocator.alloc(RefResult, 0);
        transferred = true;
        return .{
            .ok = .{
                .items = empty_items,
                .count = total_authorized_rows,
                .next_page_cursor = null,
                .snapshot_revision = if (auth != null and total_authorized_rows == 0) 0 else cur_rev,
                .included_refs = empty_refs,
                .explain = .{
                    .plan_kind = .aggregate_scan,
                    .index_id = plan.primary_index_id,
                    .index_name = idx_name_dup,
                    .records_scanned = records_scanned,
                    .results_returned = agg_res.groups.len,
                    .rls_filtered = rls_filtered,
                    .elapsed_us = elapsed_us,
                    .estimated_cost = plan.estimated_cost,
                    .unindexed_scan_warning = plan.used_unindexed_scan,
                },
                .authorized_scanned = authorized_scanned,
                .unindexed_scan_warning = plan.used_unindexed_scan,
                .aggregate_result = agg_res,
            },
        };
    }

    fn finalizeStreamingGroup(
        allocator: Allocator,
        spec: agg_mod.OwnedAggregateSpec,
        key_vals: []const Value,
        accs: []const agg_mod.AggAccumulator,
    ) agg_mod.AggError!agg_mod.AggGroupResult {
        const kvs = try allocator.alloc(Value, key_vals.len);
        var ki: usize = 0;
        errdefer {
            for (kvs[0..ki]) |v| v.deinit(allocator);
            allocator.free(kvs);
        }
        for (key_vals, 0..) |kv, i| {
            kvs[i] = try kv.clone(allocator);
            ki += 1;
        }
        const avs = try allocator.alloc(Value, spec.aggs.len);
        var ai: usize = 0;
        errdefer {
            for (avs[0..ai]) |v| v.deinit(allocator);
            allocator.free(avs);
        }
        for (spec.aggs, 0..) |expr, i| {
            avs[i] = try accs[i].finalize(allocator, expr.op);
            ai += 1;
        }
        return .{ .key_values = kvs, .agg_values = avs };
    }

    fn mapAggError(allocator: Allocator, err: agg_mod.AggError) Allocator.Error!QueryOutcome {
        return switch (err) {
            error.TypeMismatch => .{ .err = .{
                .code = .type_mismatch,
                .message = try allocator.dupe(u8, "aggregate encountered non-numeric value for sum/avg"),
            } },
            error.NumericOverflow => .{ .err = .{
                .code = .numeric_overflow,
                .message = try allocator.dupe(u8, "aggregate arithmetic overflow or non-finite float"),
            } },
            error.BudgetExceeded => .{ .err = .{
                .code = .query_too_expensive,
                .message = try allocator.dupe(u8, "aggregate group count or memory budget exceeded"),
            } },
            error.OutOfMemory => error.OutOfMemory,
        };
    }
};

/// Computes the exact exclusive-after LSM seek key (`last_encoded_key ++ 0x00`) from `page_cursor`
/// for order-preserving single-range scans (both `0x01` primary scans and `0x02` scalar/composite
/// index scans in `.asc` and `.desc` directions). Returns `null` if an exact seek key cannot be
/// constructed, allowing safe fallback to `sr.start_key` + `compareRecordToCursor`.
fn computeCursorSeekStartKey(
    allocator: Allocator,
    plan: *const PhysicalPlan,
    sr: planner_mod.ScanRange,
    pc: PageCursor,
) Allocator.Error!?[]u8 {
    if (sr.index_def) |idx_meta| {
        if (idx_meta.kind != .scalar and idx_meta.kind != .composite) return null;
        if (pc.last_sort_tuple.len != plan.order_by.len) return null;
        if (idx_meta.fields.len == 0) {
            // Pure collection-group presence index: `[0x02] || partition || index_id || path`
            if (plan.order_by.len > 1) return null;
            if (plan.order_by.len == 1) {
                if (!std.mem.eql(u8, plan.order_by[0].field, "__path__") or plan.order_by[0].direction != .asc) {
                    return null;
                }
            }
            const base = storage_codec.encodeIndexKey(
                allocator,
                plan.partition_id,
                idx_meta.id,
                &.{},
                pc.last_path,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return null,
            };
            defer allocator.free(base);

            const seek = try allocator.alloc(u8, base.len + 1);
            @memcpy(seek[0..base.len], base);
            seek[base.len] = 0x00;
            return seek;
        }

        const comps = try allocator.alloc(storage_codec.IndexKeyComponent, idx_meta.fields.len);
        defer allocator.free(comps);

        for (idx_meta.fields, 0..) |idx_f, i| {
            var resolved_val: ?Value = null;
            for (plan.order_by, 0..) |ob, ob_i| {
                if (std.mem.eql(u8, ob.field, idx_f.name)) {
                    resolved_val = pc.last_sort_tuple[ob_i];
                    break;
                }
            }
            if (resolved_val == null) {
                for (sr.branch_filters) |f| {
                    if (f.op == .eq and std.mem.eql(u8, f.field, idx_f.name)) {
                        resolved_val = f.value;
                        break;
                    }
                }
            }
            const v = resolved_val orelse return null;
            if (v == .absent) return null;
            comps[i] = .{ .value = v, .direction = idx_f.direction };
        }

        const base = storage_codec.encodeIndexKey(
            allocator,
            plan.partition_id,
            idx_meta.id,
            comps,
            pc.last_path,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer allocator.free(base);

        const seek = try allocator.alloc(u8, base.len + 1);
        @memcpy(seek[0..base.len], base);
        seek[base.len] = 0x00;
        return seek;
    }

    // Primary-path scan (`0x01`): physical key order is `path ASC`.
    if (plan.plan_kind != .primary_scan) return null;
    if (plan.order_by.len > 1) return null;
    if (plan.order_by.len == 1) {
        if (!std.mem.eql(u8, plan.order_by[0].field, "__path__") or plan.order_by[0].direction != .asc) {
            return null;
        }
    }

    const base = try storage_codec.encodeRecordKey(allocator, plan.partition_id, pc.last_path);
    defer allocator.free(base);

    const seek = try allocator.alloc(u8, base.len + 1);
    @memcpy(seek[0..base.len], base);
    seek[base.len] = 0x00;
    return seek;
}

fn matchesAnyBranch(doc: Value, rec_path: Path, ranges: []const planner_mod.ScanRange) bool {
    if (ranges.len == 0) return true;
    for (ranges) |sr| {
        if (matchesAllFilters(doc, rec_path, sr.branch_filters)) return true;
    }
    return false;
}

fn matchesFulltext(
    allocator: Allocator,
    doc: Value,
    field: ?[]const u8,
    match_mode: ast_mod.FulltextMatchMode,
    q_tokens: []const []const u8,
) Allocator.Error!bool {
    _ = allocator;
    if (q_tokens.len == 0) return false;
    var tf_stack: [ast_mod.max_fulltext_query_tokens]u32 = undefined;
    const matcher = StreamingBm25Matcher.init(q_tokens, null);
    const ft_mode: partition.fulltext.MatchMode = if (match_mode == .any_term) .any_term else .all_terms;
    return matcher.extractQueryTfs(doc, field, ft_mode, tf_stack[0..q_tokens.len]) != null;
}

/// Precomputes `order_by` `Value` slices once per record (O(N) field lookups instead of O(N log N))
/// while preserving exact multi-key, `null`/`.absent`, `"__path__"`, and `path ASC` tie-breaking.
fn sortRecordsPrecomputed(
    allocator: Allocator,
    items: []RecordEnvelope,
    ob: []const QueryOrderBy,
) Allocator.Error!void {
    if (items.len <= 1) return;
    if (ob.len == 0) {
        std.mem.sort(RecordEnvelope, items, {}, struct {
            fn lessThan(_: void, a: RecordEnvelope, b: RecordEnvelope) bool {
                return std.mem.order(u8, a.path.bytes, b.path.bytes) == .lt;
            }
        }.lessThan);
        return;
    }
    if (items.len <= 4) {
        const SortCtx = struct {
            ob: []const QueryOrderBy,
            fn lessThan(ctx: @This(), a: RecordEnvelope, b: RecordEnvelope) bool {
                return compareRecords(a, b, ctx.ob) == .lt;
            }
        };
        std.mem.sort(RecordEnvelope, items, SortCtx{ .ob = ob }, SortCtx.lessThan);
        return;
    }

    const SortSlot = struct {
        rec: RecordEnvelope,
        key_off: usize,
    };
    const total_keys = items.len * ob.len;
    var keys_stack: [128]Value = undefined;
    const keys_heap: ?[]Value = if (total_keys > keys_stack.len)
        try allocator.alloc(Value, total_keys)
    else
        null;
    defer if (keys_heap) |kh| allocator.free(kh);
    const keys: []Value = if (keys_heap) |kh| kh else keys_stack[0..total_keys];

    var slots_stack: [64]SortSlot = undefined;
    const slots_heap: ?[]SortSlot = if (items.len > slots_stack.len)
        try allocator.alloc(SortSlot, items.len)
    else
        null;
    defer if (slots_heap) |sh| allocator.free(sh);
    const slots: []SortSlot = if (slots_heap) |sh| sh else slots_stack[0..items.len];

    for (items, 0..) |rec, idx| {
        const off = idx * ob.len;
        for (ob, 0..) |item, k| {
            keys[off + k] = if (std.mem.eql(u8, item.field, "__path__"))
                .{ .string = rec.path.bytes }
            else
                partition.index_manager.getFieldByName(rec.payload, item.field);
        }
        slots[idx] = .{ .rec = rec, .key_off = off };
    }

    const PrecompSortCtx = struct {
        ob: []const QueryOrderBy,
        keys: []const Value,

        fn lessThan(ctx: @This(), a: SortSlot, b: SortSlot) bool {
            for (ctx.ob, 0..) |item, k| {
                const ord = Value.compare(ctx.keys[a.key_off + k], ctx.keys[b.key_off + k]);
                if (ord != .eq) {
                    return (if (item.direction == .asc) ord else invertOrder(ord)) == .lt;
                }
            }
            return std.mem.order(u8, a.rec.path.bytes, b.rec.path.bytes) == .lt;
        }
    };
    std.mem.sort(SortSlot, slots, PrecompSortCtx{ .ob = ob, .keys = keys }, PrecompSortCtx.lessThan);
    for (slots, 0..) |s, i| {
        items[i] = s.rec;
    }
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

fn invertOrder(ord: std.math.Order) std.math.Order {
    return switch (ord) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}

/// Maintains a bounded max-heap of at most `topk_cap` (`eff_limit + 1`) smallest records
/// under `compareRecords(a, b, ob)` (preserving exact `path ASC` tie-breaking).
/// Evicted records are freed immediately so peak memory stays O(K) instead of O(N).
fn admitTopKCandidate(
    allocator: Allocator,
    heap: *std.ArrayList(RecordEnvelope),
    rec: RecordEnvelope,
    ob: []const QueryOrderBy,
    topk_cap: usize,
) Allocator.Error!void {
    if (topk_cap == 0) return;
    if (heap.items.len < topk_cap) {
        const owned = try rec.clone(allocator);
        errdefer owned.deinit(allocator);
        try heap.append(allocator, owned);
        topKHeapSiftUp(heap.items, heap.items.len - 1, ob);
    } else if (compareRecords(rec, heap.items[0], ob) == .lt) {
        const owned = try rec.clone(allocator);
        heap.items[0].deinit(allocator);
        heap.items[0] = owned;
        topKHeapSiftDown(heap.items, 0, ob);
    }
}

fn topKHeapSiftUp(items: []RecordEnvelope, start: usize, ob: []const QueryOrderBy) void {
    var i = start;
    while (i > 0) {
        const parent = (i - 1) / 2;
        if (compareRecords(items[i], items[parent], ob) == .gt) {
            std.mem.swap(RecordEnvelope, &items[i], &items[parent]);
            i = parent;
        } else {
            break;
        }
    }
}

fn topKHeapSiftDown(items: []RecordEnvelope, start: usize, ob: []const QueryOrderBy) void {
    var i = start;
    const n = items.len;
    while (true) {
        const left = 2 * i + 1;
        if (left >= n) break;
        const right = left + 1;
        var largest = left;
        if (right < n and compareRecords(items[right], items[left], ob) == .gt) {
            largest = right;
        }
        if (compareRecords(items[largest], items[i], ob) == .gt) {
            std.mem.swap(RecordEnvelope, &items[i], &items[largest]);
            i = largest;
        } else {
            break;
        }
    }
}

test "auto-maintained FulltextIndex, honest EXPLAIN, count_only > 1000, and limit == max_scan_records lookahead" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(4004);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_d4_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // 1. Register a READY fulltext index WITHOUT manually calling attachFulltextIndex
    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    });

    // Write 1,050 documents (2 matching "antigravity", 1,048 normal)
    for (0..1050) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>4}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "m-{d}", .{i});
        const title: []const u8 = if (i == 42 or i == 1042) "Antigravity Zig Database" else "Regular Document Entry";
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
            .{ .key = "title", .value = .{ .string = title } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    // 1a. Real FulltextIndex auto-maintained on PartitionEngine!
    {
        const ft_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = "antigravity", .match_mode = .all_terms },
        }, null, .{});
        defer ft_res.deinit(testing.allocator);
        try testing.expect(ft_res == .ok);
        try testing.expectEqual(PlanKind.fulltext_index_scan, ft_res.ok.explain.plan_kind);
        try testing.expectEqual(@as(usize, 2), ft_res.ok.items.len);
        // Only 2 candidate docs scanned via inverted index (NOT 1,050!)
        try testing.expectEqual(@as(usize, 2), ft_res.ok.explain.records_scanned);
    }

    // 1b. Honest EXPLAIN when fulltext_index == null (Planner.planWithFulltext(..., false))
    {
        const no_ft_strict = try Planner.planWithFulltext(
            testing.allocator,
            .{
                .collection_path = try Path.parse("/orgs/acme/posts"),
                .fulltext = .{ .text = "antigravity" },
            },
            &boundaries,
            &pe.index_mgr,
            &rls,
            null,
            null,
            .{},
            false,
        );
        defer no_ft_strict.deinit(testing.allocator);
        try testing.expect(no_ft_strict == .err);
        try testing.expectEqual(ErrorCode.index_required, no_ft_strict.err.code);

        const no_ft_dev = try Planner.planWithFulltext(
            testing.allocator,
            .{
                .collection_path = try Path.parse("/orgs/acme/posts"),
                .fulltext = .{ .text = "antigravity" },
            },
            &boundaries,
            &pe.index_mgr,
            &rls,
            null,
            null,
            .{ .unindexed_scan_threshold = 2000 },
            false,
        );
        defer no_ft_dev.deinit(testing.allocator);
        try testing.expect(no_ft_dev == .ok);
        try testing.expectEqual(PlanKind.primary_scan, no_ft_dev.ok.plan_kind);
    }

    // 2. count_only on 1,050 docs succeeds with default CostBudget (max_count_scan_records = 100_000)
    {
        const cnt_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .count_only = true,
        }, null, .{});
        defer cnt_res.deinit(testing.allocator);
        try testing.expect(cnt_res == .ok);
        try testing.expectEqual(@as(usize, 1050), cnt_res.ok.count);
    }

    // 3. limit == max_scan_records (1,000) on 1,050 docs allows the +1 lookahead row cleanly!
    {
        const p1 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .limit = 1000,
        }, null, .{});
        defer p1.deinit(testing.allocator);
        try testing.expect(p1 == .ok);
        try testing.expectEqual(@as(usize, 1000), p1.ok.items.len);
        try testing.expect(p1.ok.next_page_cursor != null);

        const p2 = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .limit = 1000,
            .page_cursor = p1.ok.next_page_cursor,
        }, null, .{});
        defer p2.deinit(testing.allocator);
        try testing.expect(p2 == .ok);
        try testing.expectEqual(@as(usize, 50), p2.ok.items.len);
        try testing.expect(p2.ok.next_page_cursor == null);
    }
}

test "ordered index scan micro-batching, arena QueryResult, and exact lookahead without 21st clone" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(1503);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_cursor_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 10,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    for (0..45) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>3}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "cur-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "tag", .value = .{ .string = if (i % 2 == 0) "even" else "odd" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    // Page 1: limit 20 ordered by score DESC -> 20 items, arena-backed, exact 21 scanned (20 + 1 lookahead)
    const p1 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
    }, null, .{});
    defer p1.deinit(testing.allocator);
    try testing.expect(p1 == .ok);
    try testing.expect(p1.ok.arena != null);
    try testing.expectEqual(@as(usize, 20), p1.ok.items.len);
    try testing.expectEqual(@as(usize, 21), p1.ok.explain.records_scanned);
    try testing.expect(p1.ok.next_page_cursor != null);
    try testing.expectEqual(@as(i64, 440), p1.ok.items[0].payload.getField("score").int64);
    try testing.expectEqual(@as(i64, 250), p1.ok.items[19].payload.getField("score").int64);

    // Page 2 with cursor seek -> 20 items, scores 240..50
    const p2 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
        .page_cursor = p1.ok.next_page_cursor,
    }, null, .{});
    defer p2.deinit(testing.allocator);
    try testing.expect(p2 == .ok);
    try testing.expectEqual(@as(usize, 20), p2.ok.items.len);
    try testing.expect(p2.ok.next_page_cursor != null);
    try testing.expectEqual(@as(i64, 240), p2.ok.items[0].payload.getField("score").int64);
    try testing.expectEqual(@as(i64, 50), p2.ok.items[19].payload.getField("score").int64);

    // Page 3 -> 5 remaining items, scores 40..0, no next cursor
    const p3 = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 20,
        .page_cursor = p2.ok.next_page_cursor,
    }, null, .{});
    defer p3.deinit(testing.allocator);
    try testing.expect(p3 == .ok);
    try testing.expectEqual(@as(usize, 5), p3.ok.items.len);
    try testing.expect(p3.ok.next_page_cursor == null);
    try testing.expectEqual(@as(i64, 40), p3.ok.items[0].payload.getField("score").int64);
    try testing.expectEqual(@as(i64, 0), p3.ok.items[4].payload.getField("score").int64);
}

test "flushed SSTable v2 Range+Sort query with zero-copy pinned-block decode, direct arena decode, and PreparedListPolicy RLS" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(1616);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_sstable_v2_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_list = "record.owner == auth.uid || auth.claims.role == \"admin\"",
        .can_get = "record.owner == auth.uid || auth.claims.role == \"admin\"",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 20,
        .name = "posts_score_desc_v2",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    // Write 80 docs (40 owned by alice, 40 owned by bob) and flush to SSTable v2!
    for (0..80) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>3}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "sst-{d}", .{i});
        const owner: []const u8 = if (i % 2 == 0) "alice" else "bob";
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = owner } },
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 5) } },
            .{ .key = "title", .value = .{ .string = "Pinned Block Zero Copy" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    // Flush active memtable to SSTable v2 on disk so reads exercise v2 restart points + pinned BlockCache!
    try lsm.flush();

    const admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "admin" } },
    });
    defer admin_claims.deinit(testing.allocator);
    const admin_auth = AuthContext{ .authenticated = true, .uid = "admin", .claims = admin_claims };

    const alice_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "member" } },
    });
    defer alice_claims.deinit(testing.allocator);
    const alice_auth = AuthContext{ .authenticated = true, .uid = "alice", .claims = alice_claims };

    // 1. Admin Range+Sort query (static_decision == true fast path + direct arena decode + pinned SSTable v2)
    {
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "score", .op = .ge, .value = .{ .int64 = 100 } }},
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 20,
        }, admin_auth, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 20), res.ok.items.len);
        try testing.expectEqual(@as(usize, 0), res.ok.explain.rls_filtered);
        try testing.expect(res.ok.next_page_cursor != null);
        try testing.expectEqual(@as(i64, 395), res.ok.items[0].payload.getField("score").int64);
        try testing.expectEqual(@as(i64, 300), res.ok.items[19].payload.getField("score").int64);
    }

    // 2. Alice Range+Sort query (per-row PreparedListPolicy filters out Bob's docs cleanly!)
    {
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &.{.{ .field = "score", .op = .ge, .value = .{ .int64 = 100 } }},
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 20,
        }, alice_auth, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 20), res.ok.items.len);
        try testing.expect(res.ok.explain.rls_filtered >= 20);
        for (res.ok.items) |item| {
            try testing.expectEqualStrings("alice", item.payload.getField("owner").string);
        }
        try testing.expectEqual(@as(i64, 390), res.ok.items[0].payload.getField("score").int64);
    }

    // 3. Point-get via getWithMetadata over flushed SSTable v2
    {
        const gm = try pe.getWithMetadata(testing.allocator, try Path.parse("/orgs/acme/posts/p042"), alice_auth, null);
        defer gm.deinit(testing.allocator);
        try testing.expect(gm.found);
        try testing.expectEqualStrings("acme", gm.partition_id);
        try testing.expectEqual(@as(i64, 210), gm.value.getField("score").int64);

        const denied = try pe.getWithMetadata(testing.allocator, try Path.parse("/orgs/acme/posts/p043"), alice_auth, null);
        defer denied.deinit(testing.allocator);
        try testing.expect(!denied.found);
    }
}

test "Bounded Top-K in-memory ORDER BY LIMIT K matches full sort identically with ties, RLS, OR dedup, and pagination" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(2026);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_topk_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_list = "record.visible == true || auth.claims.role == \"admin\"",
        .can_get = "record.visible == true || auth.claims.role == \"admin\"",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Composite index on (cat ASC, score DESC) so an OR query `(cat == "a") OR (cat == "b") ORDER BY score DESC`
    // executes via multi-range index scan + in-memory sort (exercising bounded Top-K + dedup + residual RLS)!
    try pe.index_mgr.addIndex(.{
        .id = 30,
        .name = "posts_cat_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .composite,
        .fields = &.{
            .{ .name = "cat", .direction = .asc },
            .{ .name = "score", .direction = .desc },
        },
        .state = .ready,
    });

    // Seed 90 docs with intentional score ties (score = (i * 7) % 15), mixed visibility, and 3 categories
    for (0..90) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>3}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "tk-{d}", .{i});
        const cat: []const u8 = if (i % 3 == 0) "a" else if (i % 3 == 1) "b" else "c";
        const visible = (i % 4 != 0);
        const score: i64 = @intCast((i * 7) % 15);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "cat", .value = .{ .string = cat } },
            .{ .key = "score", .value = .{ .int64 = score } },
            .{ .key = "visible", .value = .{ .boolean = visible } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    const user_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer user_claims.deinit(testing.allocator);
    const user_auth = AuthContext{ .authenticated = true, .uid = "u1", .claims = user_claims };

    const g1 = [_]QueryFilter{.{ .field = "cat", .op = .eq, .value = .{ .string = "a" } }};
    const g2 = [_]QueryFilter{.{ .field = "cat", .op = .eq, .value = .{ .string = "b" } }};
    const or_groups = [_][]const QueryFilter{ &g1, &g2 };
    const order = [_]QueryOrderBy{.{ .field = "score", .direction = .desc }};

    // Full reference result (limit = 1000 captures all matching docs)
    const full = try Executor.execute(testing.allocator, &pe, .{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .or_groups = &or_groups,
        .order_by = &order,
        .limit = 1000,
    }, user_auth, .{});
    defer full.deinit(testing.allocator);
    try testing.expect(full == .ok);
    try testing.expect(full.ok.items.len > 25);
    try testing.expect(full.ok.next_page_cursor == null);

    // Paginate through the ENTIRE result set in pages of K=7 using bounded Top-K + PageCursor
    // and assert every single path and score matches `full.ok.items` identically!
    var offset: usize = 0;
    var prev_page: ?QueryOutcome = null;
    defer if (prev_page) |p| p.deinit(testing.allocator);

    while (true) {
        const cur_pc: ?PageCursor = if (prev_page) |p| p.ok.next_page_cursor else null;
        const page = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &or_groups,
            .order_by = &order,
            .limit = 7,
            .page_cursor = cur_pc,
        }, user_auth, .{});

        if (prev_page) |old_p| old_p.deinit(testing.allocator);
        prev_page = page;
        try testing.expect(page == .ok);

        for (page.ok.items) |item| {
            try testing.expect(offset < full.ok.items.len);
            try testing.expectEqualStrings(full.ok.items[offset].path.bytes, item.path.bytes);
            try testing.expectEqual(
                full.ok.items[offset].payload.getField("score").int64,
                item.payload.getField("score").int64,
            );
            offset += 1;
        }

        if (page.ok.next_page_cursor == null) break;
    }
    try testing.expectEqual(full.ok.items.len, offset);
}

test "security.executor: fulltext query caps, repeated-token pre-tokenization, include_refs budget, and RLS-empty snapshot_revision 0" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(9191);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_sec_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.owner == auth.uid || record.public == true",
        .can_list = "record.owner == auth.uid || record.public == true",
        .can_create = "auth.authenticated",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_body_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .authenticated = true, .uid = "alice", .claims = empty_claims };
    const bob = AuthContext{ .authenticated = true, .uid = "bob", .claims = empty_claims };

    // Seed 200 Alice-private docs matching token "common" (advancing acme partition revision to 200)
    for (0..200) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>4}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "ft-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "common payload token" } },
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "public", .value = .{ .boolean = false } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice)).deinit(testing.allocator);
    }

    // 1. Oversized fulltext query text (> max_fulltext_query_bytes = 4096) -> query_too_expensive
    {
        const huge_ft = try testing.allocator.alloc(u8, ast_mod.max_fulltext_query_bytes + 1);
        defer testing.allocator.free(huge_ft);
        @memset(huge_ft, 'a');
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = huge_ft },
            .count_only = true,
        }, alice, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, res.err.code);
    }

    // 2. Oversized fulltext field (> max_fulltext_field_bytes = 256) -> invalid_argument
    {
        const huge_field = try testing.allocator.alloc(u8, ast_mod.max_fulltext_field_bytes + 1);
        defer testing.allocator.free(huge_field);
        @memset(huge_field, 'f');
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .field = huge_field, .text = "common" },
        }, alice, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, res.err.code);
    }

    // 3. Too many unique fulltext tokens (> max_fulltext_query_tokens = 64) -> query_too_expensive
    {
        var many_toks: std.ArrayList(u8) = .empty;
        defer many_toks.deinit(testing.allocator);
        for (0..ast_mod.max_fulltext_query_tokens + 1) |i| {
            if (i > 0) try many_toks.append(testing.allocator, ' ');
            try many_toks.print(testing.allocator, "tok{d}", .{i});
        }
        try testing.expect(many_toks.items.len <= ast_mod.max_fulltext_query_bytes);
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = many_toks.items },
            .count_only = true,
        }, alice, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, res.err.code);
    }

    // 4. Repeated-token fulltext count query (within 4096 B, deduplicates to 1 token) succeeds cleanly
    {
        var rep: std.ArrayList(u8) = .empty;
        defer rep.deinit(testing.allocator);
        for (0..500) |i| {
            if (i > 0) try rep.append(testing.allocator, ' ');
            try rep.appendSlice(testing.allocator, "common");
        }
        try testing.expect(rep.items.len <= ast_mod.max_fulltext_query_bytes);
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .fulltext = .{ .text = rep.items },
            .count_only = true,
        }, alice, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 200), res.ok.count);
        try testing.expectEqual(@as(u64, 200), res.ok.snapshot_revision);
    }

    // 5. RLS-filtered empty list AND count queries for Bob MUST return snapshot_revision == 0!
    {
        const list_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
        }, bob, .{});
        defer list_res.deinit(testing.allocator);
        try testing.expect(list_res == .ok);
        try testing.expectEqual(@as(usize, 0), list_res.ok.items.len);
        try testing.expectEqual(@as(u64, 0), list_res.ok.snapshot_revision);

        const cnt_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .count_only = true,
        }, bob, .{});
        defer cnt_res.deinit(testing.allocator);
        try testing.expect(cnt_res == .ok);
        try testing.expectEqual(@as(usize, 0), cnt_res.ok.count);
        try testing.expectEqual(@as(u64, 0), cnt_res.ok.snapshot_revision);

        // Authorized caller (Alice) still gets real snapshot_revision == 200
        const alice_list = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .limit = 5,
        }, alice, .{});
        defer alice_list.deinit(testing.allocator);
        try testing.expect(alice_list == .ok);
        try testing.expectEqual(@as(usize, 5), alice_list.ok.items.len);
        try testing.expectEqual(@as(u64, 200), alice_list.ok.snapshot_revision);
    }

    // 6. Executor converts RefResolver `error.QueryTooExpensive` into clean `.err` (`.query_too_expensive`)
    {
        var ref_bufs: [ref_mod.max_included_targets + 1][48]u8 = undefined;
        var ref_vals: [ref_mod.max_included_targets + 1]Value = undefined;
        for (0..ref_mod.max_included_targets + 1) |i| {
            const s = try std.fmt.bufPrint(&ref_bufs[i], "/orgs/acme/users/u{d:0>4}", .{i});
            ref_vals[i] = .{ .reference = try Path.parse(s) };
        }
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "links", .value = .{ .array = &ref_vals } },
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "public", .value = .{ .boolean = true } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = "seed-many-refs",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_many_refs"),
            .payload = doc,
        }, alice)).deinit(testing.allocator);

        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .include_refs = &.{"links"},
            .limit = 1000,
        }, alice, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, res.err.code);
    }
}

test "security.executor: residual RLS isolates scan budgets from hidden rows across OR branches and same range" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(20301);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_rls_budget_oracle_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.owner == auth.uid || record.public == true",
        .can_list = "record.owner == auth.uid || record.public == true",
        .can_create = "auth.authenticated",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_asc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .authenticated = true, .uid = "alice", .claims = empty_claims };
    const bob = AuthContext{ .authenticated = true, .uid = "bob", .claims = empty_claims };

    // Attacker (Bob) creates exactly 1,000 authorized padding records at score = 10000
    for (0..1000) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/pad_{d:0>4}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "pad-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "bob" } },
            .{ .key = "public", .value = .{ .boolean = false } },
            .{ .key = "score", .value = .{ .int64 = 10_000 } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, bob)).deinit(testing.allocator);
    }

    const probe_branch = [_]QueryFilter{.{ .field = "score", .op = .le, .value = .{ .int64 = 50 } }};
    const pad_branch = [_]QueryFilter{.{ .field = "score", .op = .eq, .value = .{ .int64 = 10_000 } }};
    const or_groups = [_][]const QueryFilter{ &probe_branch, &pad_branch };

    // 1. Baseline WITHOUT victim record: (score <= 50) OR (score == 10000) succeeds with 1,000 authorized records
    {
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &or_groups,
            .limit = 1000,
        }, bob, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 1000), res.ok.items.len);
    }

    // 2. Seed 1 hidden victim record at score = 42 -> exact same OR query MUST STILL succeed (zero CWE-203 oracle!)
    {
        const victim_doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "public", .value = .{ .boolean = false } },
            .{ .key = "score", .value = .{ .int64 = 42 } },
            .{ .key = "secret", .value = .{ .string = "classified" } },
        });
        defer victim_doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = "victim-1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/victim_42"),
            .payload = victim_doc,
        }, alice)).deinit(testing.allocator);

        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &or_groups,
            .limit = 1000,
        }, bob, .{});
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 1000), res.ok.items.len);

        // Even with a failing secondary branch filter on the victim row, residual RLS runs first and does not charge authorized_scanned!
        const probe_filtered = [_]QueryFilter{
            .{ .field = "score", .op = .le, .value = .{ .int64 = 50 } },
            .{ .field = "secret", .op = .eq, .value = .{ .string = "wrong-guess" } },
        };
        const or_groups_filtered = [_][]const QueryFilter{ &probe_filtered, &pad_branch };
        const res_filt = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &or_groups_filtered,
            .limit = 1000,
        }, bob, .{});
        defer res_filt.deinit(testing.allocator);
        try testing.expect(res_filt == .ok);
        try testing.expectEqual(@as(usize, 1000), res_filt.ok.items.len);
    }

    // 3. Same-range padding: 1,000 authorized records + 5 hidden victim records all with score <= 50 MUST succeed!
    {
        for (0..4) |i| {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/victim_extra_{d}", .{i});
            const mstr = try std.fmt.bufPrint(&mbuf, "vextra-{d}", .{i});
            const vdoc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "owner", .value = .{ .string = "alice" } },
                .{ .key = "public", .value = .{ .boolean = false } },
                .{ .key = "score", .value = .{ .int64 = @intCast(10 + i) } },
            });
            defer vdoc.deinit(testing.allocator);
            (try pe.mutate(.{
                .client_id = "alice",
                .mutation_id = mstr,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = vdoc,
            }, alice)).deinit(testing.allocator);
        }

        // Seed 1,000 authorized records in the SAME range (score = 25 <= 50)
        for (0..1000) |i| {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/same_{d:0>4}", .{i});
            const mstr = try std.fmt.bufPrint(&mbuf, "same-{d}", .{i});
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "owner", .value = .{ .string = "bob" } },
                .{ .key = "public", .value = .{ .boolean = false } },
                .{ .key = "score", .value = .{ .int64 = 25 } },
            });
            defer doc.deinit(testing.allocator);
            (try pe.mutate(.{
                .client_id = "bob",
                .mutation_id = mstr,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = doc,
            }, bob)).deinit(testing.allocator);
        }

        const same_range_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &probe_branch,
            .limit = 1000,
        }, bob, .{});
        defer same_range_res.deinit(testing.allocator);
        try testing.expect(same_range_res == .ok);
        try testing.expectEqual(@as(usize, 1000), same_range_res.ok.items.len);

        // Per-branch rls_filtered isolation: 4 hidden rows in score <= 20 + 1 hidden row in score == 42
        // passes max_rls_filtered_per_branch = 4 across two separate OR branches, whereas a single branch
        // spanning all 5 hidden rows (score <= 50) exceeds max_rls_filtered_per_branch = 4!
        const b_lo = [_]QueryFilter{.{ .field = "score", .op = .le, .value = .{ .int64 = 20 } }};
        const b_hi = [_]QueryFilter{.{ .field = "score", .op = .eq, .value = .{ .int64 = 42 } }};
        const split_or = [_][]const QueryFilter{ &b_lo, &b_hi };
        const split_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &split_or,
            .limit = 1000,
        }, bob, .{ .max_rls_filtered_per_branch = 4 });
        defer split_res.deinit(testing.allocator);
        try testing.expect(split_res == .ok);

        const combined_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .filters = &probe_branch,
            .limit = 1000,
        }, bob, .{ .max_rls_filtered_per_branch = 4 });
        defer combined_res.deinit(testing.allocator);
        try testing.expect(combined_res == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, combined_res.err.code);
    }

    // 4. > 1,000 authorized records (1,001 authorized records) MUST still return query_too_expensive!
    {
        const extra_auth = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "bob" } },
            .{ .key = "public", .value = .{ .boolean = false } },
            .{ .key = "score", .value = .{ .int64 = 10_000 } },
        });
        defer extra_auth.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "bob",
            .mutation_id = "pad-1000",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/pad_1000"),
            .payload = extra_auth,
        }, bob)).deinit(testing.allocator);

        // OR query with 1,001 authorized records in score == 10000 (plus 1,000 in score <= 50) hits max_scan_records
        const no_hit_branch = [_]QueryFilter{.{ .field = "score", .op = .eq, .value = .{ .int64 = -999 } }};
        const over_or = [_][]const QueryFilter{ &no_hit_branch, &pad_branch };
        const over_res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = try Path.parse("/orgs/acme/posts"),
            .or_groups = &over_or,
            .limit = 1000,
        }, bob, .{});
        defer over_res.deinit(testing.allocator);
        try testing.expect(over_res == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, over_res.err.code);
    }
}

test "query.executor: collection_group soft-deleted tombstones in statically-denied parent charge non-visible budget not rls_filtered" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(20399);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "exec_cg_tombstone_rls_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    // Path-only rule so CgParentRlsCache.staticDecisionForPath statically denies `/orgs/acme/posts/alice/comments/*` for bob.
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId/comments/$commentId",
        .can_get = "$postId == auth.uid",
        .can_list = "$postId == auth.uid",
        .can_create = "$postId == auth.uid",
        .can_delete = "$postId == auth.uid",
    });

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .authenticated = true, .uid = "alice", .claims = empty_claims };
    const bob = AuthContext{ .authenticated = true, .uid = "bob", .claims = empty_claims };

    const loc_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "lat", .value = .{ .float64 = 37.7749 } },
        .{ .key = "lng", .value = .{ .float64 = -122.4194 } },
    });
    defer loc_doc.deinit(testing.allocator);
    const body_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "loc", .value = loc_doc },
        .{ .key = "text", .value = .{ .string = "hi" } },
    });
    defer body_doc.deinit(testing.allocator);

    // 1 live record under alice's statically-denied parent
    (try pe.mutate(.{
        .client_id = "alice",
        .mutation_id = "a-live-0",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/alice/comments/live_0"),
        .payload = body_doc,
    }, alice)).deinit(testing.allocator);

    // 5 soft-deleted tombstones under alice's statically-denied parent
    for (0..5) |i| {
        var pbuf: [96]u8 = undefined;
        var mbuf1: [32]u8 = undefined;
        var mbuf2: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/alice/comments/del_{d}", .{i});
        const mset = try std.fmt.bufPrint(&mbuf1, "a-set-{d}", .{i});
        const mdel = try std.fmt.bufPrint(&mbuf2, "a-del-{d}", .{i});
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mset,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = body_doc,
        }, alice)).deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "alice",
            .mutation_id = mdel,
            .op = .delete,
            .path = try Path.parse(pstr),
            .payload = .null,
        }, alice)).deinit(testing.allocator);
    }

    // 1 live authorized record under bob's parent
    (try pe.mutate(.{
        .client_id = "bob",
        .mutation_id = "b-live-0",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/bob/comments/b_0"),
        .payload = body_doc,
    }, bob)).deinit(testing.allocator);

    const scope_acme = try Path.parse("/orgs/acme");
    const cg = ast_mod.CollectionGroupSpec{ .collection_id = "comments", .scope_prefix = scope_acme };

    // 1. Primary 0x01 scan: 1 live denied row -> rls_filtered=1; 5 tombstones -> branch_non_visible_skipped=5.
    // With budget=5, BOTH counters (1 <= 5 and 5 <= 5) pass (if tombstones charged rls_filtered, 1+5=6 > 5 would fail!).
    {
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = cg,
            .limit = 10,
        }, bob, .{ .max_rls_filtered_per_branch = 5, .unindexed_scan_threshold = 100 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 1), res.ok.items.len);
        try testing.expectEqual(@as(usize, 1), res.ok.explain.rls_filtered);

        // With budget=4, the 5 tombstones exceed branch_non_visible_skipped (5 > 4) -> query_too_expensive.
        const over = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = cg,
            .limit = 10,
        }, bob, .{ .max_rls_filtered_per_branch = 4, .unindexed_scan_threshold = 100 });
        defer over.deinit(testing.allocator);
        try testing.expect(over == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, over.err.code);
    }

    // 2. Geo primary 0x01 scan: same isolation between rls_filtered (1) and branch_non_visible_skipped (5).
    {
        const geo_q = ast_mod.GeoQuery{
            .field = "loc",
            .kind = .within_box,
            .box = .{ .min_lat = 37.0, .min_lng = -123.0, .max_lat = 38.0, .max_lng = -122.0 },
        };
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = cg,
            .geo = geo_q,
            .limit = 10,
        }, bob, .{ .max_rls_filtered_per_branch = 5, .unindexed_scan_threshold = 100 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 1), res.ok.items.len);
        try testing.expectEqual(@as(usize, 1), res.ok.explain.rls_filtered);

        const over = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = cg,
            .geo = geo_q,
            .limit = 10,
        }, bob, .{ .max_rls_filtered_per_branch = 4, .unindexed_scan_threshold = 100 });
        defer over.deinit(testing.allocator);
        try testing.expect(over == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, over.err.code);
    }

    // 3. Aggregate primary 0x01 scan: same isolation between rls_filtered (1) and branch_non_visible_skipped (5).
    {
        const aggs = [_]ast_mod.AggExpr{.{ .op = .count, .field = null, .alias = "n" }};
        const res = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = cg,
            .aggregate = .{ .aggs = &aggs },
        }, bob, .{ .max_agg_rls_filtered_per_branch = 5, .unindexed_scan_threshold = 100 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 1), res.ok.explain.rls_filtered);
        try testing.expectEqual(Value{ .int64 = 1 }, res.ok.aggregate_result.?.groups[0].agg_values[0]);

        const over = try Executor.execute(testing.allocator, &pe, .{
            .collection_path = Path.root,
            .collection_group = cg,
            .aggregate = .{ .aggs = &aggs },
        }, bob, .{ .max_agg_rls_filtered_per_branch = 4, .unindexed_scan_threshold = 100 });
        defer over.deinit(testing.allocator);
        try testing.expect(over == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, over.err.code);
    }
}
