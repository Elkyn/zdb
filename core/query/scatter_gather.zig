const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const consensus = @import("../consensus/mod.zig");
const ast_mod = @import("ast.zig");
const agg_mod = @import("aggregate.zig");
const budgets_mod = @import("budgets.zig");
const explain_mod = @import("explain.zig");
const planner_mod = @import("planner.zig");
const executor_mod = @import("executor.zig");
const projection_mod = @import("projection.zig");
const ref_mod = @import("ref_resolver.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const BoundaryRegistry = model.BoundaryRegistry;
const PartitionEngine = partition.PartitionEngine;
const AuthContext = security.AuthContext;
const wire = codec.wire_codec;
const storage_codec = codec.storage_codec;
const Cursor = wire.Cursor;
const PartitionRevision = wire.PartitionRevision;

const QueryAst = ast_mod.QueryAst;
const QueryOrderBy = ast_mod.QueryOrderBy;
const PageCursor = ast_mod.PageCursor;
const CostBudget = budgets_mod.CostBudget;
const ExplainReport = explain_mod.ExplainReport;
const PlanKind = explain_mod.PlanKind;
const Planner = planner_mod.Planner;
const PhysicalPlan = planner_mod.PhysicalPlan;
const PlanFailure = planner_mod.PlanFailure;
const Executor = executor_mod.Executor;
const RefStatus = ref_mod.RefStatus;
const RefResult = ref_mod.RefResult;
const RefResolver = ref_mod.RefResolver;

fn mapScatterAggError(allocator: Allocator, err: agg_mod.AggError) Allocator.Error!ScatterGatherOutcome {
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

pub const ExecutionMode = enum(u8) {
    single_partition = 0,
    parallel_range_scan_merge = 1,
};

pub const PartitionTarget = struct {
    partition_id: []const u8,
    storage_partition_id: []const u8,
    engine: *PartitionEngine,
};

pub const ScatterExplainReport = struct {
    execution: ExecutionMode = .parallel_range_scan_merge,
    partitions_scanned: usize = 0,
    records_scanned: usize = 0,
    results_returned: usize = 0,
    rls_filtered: usize = 0,
    elapsed_us: u64 = 0,
    per_partition: []ExplainReport = &.{},

    pub fn deinit(self: ScatterExplainReport, allocator: Allocator) void {
        for (self.per_partition) |rep| rep.deinit(allocator);
        allocator.free(self.per_partition);
    }
};

pub const ScatterGatherResult = struct {
    items: []RecordEnvelope,
    count: usize,
    next_page_cursor: ?PageCursor,
    sync_cursor: Cursor,
    included_refs: []RefResult,
    explain: ScatterExplainReport,
    aggregate_result: ?agg_mod.AggregateResult = null,
    geo_distances: []f32 = &.{},
    geo_distances_f64: []f64 = &.{},
    arena: ?*std.heap.ArenaAllocator = null,

    pub fn deinit(self: ScatterGatherResult, allocator: Allocator) void {
        if (self.arena) |a| {
            a.deinit();
            allocator.destroy(a);
        } else {
            for (self.items) |item| item.deinit(allocator);
            allocator.free(self.items);
        }
        if (self.next_page_cursor) |pc| pc.deinit(allocator);
        self.sync_cursor.deinit(allocator);
        RefResolver.freeResults(allocator, self.included_refs);
        self.explain.deinit(allocator);
        if (self.aggregate_result) |ar| ar.deinit(allocator);
        if (self.geo_distances.len > 0) allocator.free(self.geo_distances);
        if (self.geo_distances_f64.len > 0) allocator.free(self.geo_distances_f64);
    }
};

pub const ScatterGatherOutcome = union(enum) {
    ok: ScatterGatherResult,
    err: PlanFailure,

    pub fn deinit(self: ScatterGatherOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |r| r.deinit(allocator),
            .err => |f| f.deinit(allocator),
        }
    }
};

const PartitionStream = struct {
    partition_id: []const u8,
    items: []RecordEnvelope,
    cursor_idx: usize = 0,
    snapshot_revision: u64,
    had_more: bool,
    explain: ExplainReport,
    geo_distances: []f32 = &.{},
    geo_distances_f64: []f64 = &.{},
    authorized_count: usize = 0,
    items_in_arena: bool = false,

    fn deinit(self: *PartitionStream, allocator: Allocator) void {
        allocator.free(self.partition_id);
        if (!self.items_in_arena) {
            for (self.items[self.cursor_idx..]) |it| it.deinit(allocator);
            allocator.free(self.items);
        }
        self.explain.deinit(allocator);
        if (self.geo_distances.len > 0) allocator.free(self.geo_distances);
        if (self.geo_distances_f64.len > 0) allocator.free(self.geo_distances_f64);
    }
};

/// Bounded Cross-Partition Scatter-Gather Query Executor with deterministic K-way merge-sort
/// (`path ASC` tie-breaker), RLS applied BEFORE `LIMIT`, multi-partition `PageCursor`,
/// multi-partition Sync `Cursor` vector, and `ExplainReport` (`parallel_range_scan_merge`).
pub const ScatterGatherExecutor = struct {
    /// Executes `ast` across an explicit list of `PartitionTarget`s.
    pub fn executeTargets(
        allocator: Allocator,
        targets: []const PartitionTarget,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) anyerror!ScatterGatherOutcome {
        return executeTargetsWithCluster(allocator, targets, null, ast, auth, budget);
    }

    fn executeTargetsWithCluster(
        allocator: Allocator,
        targets: []const PartitionTarget,
        cluster_opt: ?*const consensus.MultiRaftCluster,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) anyerror!ScatterGatherOutcome {
        // Validate aggregate incompatibilities BEFORE stripping projection / include_refs for per-partition fan-out
        if (ast.aggregate != null) {
            if (ast.projection.len > 0) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "aggregate cannot be combined with projection"),
                } };
            }
            if (ast.include_refs.len > 0) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "aggregate cannot be combined with include_refs"),
                } };
            }
        }

        if (budget.max_partitions == 0 or targets.len > budget.max_partitions) {
            return .{ .err = .{
                .code = .too_many_partitions,
                .message = if (ast.collection_group != null)
                    try allocator.dupe(u8, "collection_group exceeds max_partitions")
                else
                    try std.fmt.allocPrint(
                        allocator,
                        "target partitions ({d}) exceed max_partitions budget ({d})",
                        .{ targets.len, budget.max_partitions },
                    ),
            } };
        }

        if (targets.len == 0) {
            const empty_agg: ?agg_mod.AggregateResult = if (ast.aggregate) |agg_spec| blk_ea: {
                if (try Planner.validateAst(allocator, ast, budget)) |fail| {
                    return .{ .err = fail };
                }
                const owned_spec = try agg_mod.OwnedAggregateSpec.fromSpec(allocator, agg_spec);
                defer owned_spec.deinit(allocator);
                break :blk_ea try agg_mod.buildEmptyAggregateResult(allocator, owned_spec);
            } else null;
            errdefer if (empty_agg) |ea| ea.deinit(allocator);
            const empty_items = try allocator.alloc(RecordEnvelope, 0);
            errdefer allocator.free(empty_items);
            const empty_pid = try allocator.dupe(u8, "");
            errdefer allocator.free(empty_pid);
            const empty_refs = try allocator.alloc(RefResult, 0);
            return .{ .ok = .{
                .items = empty_items,
                .count = 0,
                .next_page_cursor = null,
                .sync_cursor = .{
                    .database_epoch = 0,
                    .partition_id = empty_pid,
                    .revision = 0,
                    .query_hash = ast_mod.queryHash(ast),
                    .security_version = 1,
                    .partition_cursors = &.{},
                },
                .included_refs = empty_refs,
                .explain = .{
                    .execution = .parallel_range_scan_merge,
                    .partitions_scanned = 0,
                },
                .aggregate_result = empty_agg,
            } };
        }

        const start_ns = targets[0].engine.clock.nowNs();
        const global_qhash = ast_mod.queryHash(ast);
        const eff_limit: usize = @min(ast.limit orelse budget.max_results, budget.max_results);

        var streams: std.ArrayList(PartitionStream) = .empty;
        defer {
            for (streams.items) |*s| s.deinit(allocator);
            streams.deinit(allocator);
        }

        const eff_max_groups = @min(budget.max_agg_groups, budgets_mod.hard_max_agg_groups);
        const eff_max_mem = budget.max_agg_memory_bytes;
        const agg_owned_spec: ?agg_mod.OwnedAggregateSpec = if (ast.aggregate) |agg_spec|
            try agg_mod.OwnedAggregateSpec.fromSpec(allocator, agg_spec)
        else
            null;
        defer if (agg_owned_spec) |spec| spec.deinit(allocator);
        var global_agg_table = agg_mod.AggTable.init(eff_max_groups, eff_max_mem);
        defer global_agg_table.deinit(allocator);
        var agg_key_buf: std.ArrayList(u8) = .empty;
        defer agg_key_buf.deinit(allocator);

        var total_count: usize = 0;
        var total_scanned: usize = 0;
        var total_authorized_scanned: usize = 0;
        var total_rls_filtered: usize = 0;
        const eff_max_total_scan = budget.max_total_scan_records;
        const eff_max_total_rls = if (ast.count_only or ast.aggregate != null)
            budget.max_count_total_rls_filtered
        else
            budget.max_total_rls_filtered;
        var db_epoch: u64 = 0;
        var max_sec_ver: u64 = 1;

        const use_sg_arena: bool = (!ast.count_only) and
            (ast.aggregate == null) and
            (ast.geo == null) and
            (ast.hybrid == null) and
            (ast.vector == null) and
            ((targets.len *| (eff_limit +| 1)) <= 512);
        var sg_arena_ptr: ?*std.heap.ArenaAllocator = null;
        var sg_arena_owned = false;
        if (use_sg_arena) {
            const ptr = try allocator.create(std.heap.ArenaAllocator);
            ptr.* = std.heap.ArenaAllocator.init(allocator);
            sg_arena_ptr = ptr;
            sg_arena_owned = true;
        }
        defer if (sg_arena_owned) {
            if (sg_arena_ptr) |a| {
                a.deinit();
                allocator.destroy(a);
            }
        };
        const item_alloc: Allocator = if (sg_arena_ptr) |a| a.allocator() else allocator;

        // Reuse one compiled PhysicalPlan across partitions sharing the same PartitionEngine
        // (and identical non-wildcard collection_path, e.g. collection_group or bucketed #bN/#sN),
        // retargeting only the partition key prefix per target instead of re-planning N times.
        var cached_plan: ?PhysicalPlan = null;
        defer if (cached_plan) |p| p.deinit(allocator);
        var cached_engine: ?*PartitionEngine = null;
        var old_enc_buf: std.ArrayList(u8) = .empty;
        defer old_enc_buf.deinit(allocator);
        var new_enc_buf: std.ArrayList(u8) = .empty;
        defer new_enc_buf.deinit(allocator);

        // Fan out per-partition indexed queries
        for (targets) |t| {
            db_epoch = @max(db_epoch, t.engine.databaseEpoch());
            max_sec_ver = @max(max_sec_ver, t.engine.currentSecurityVersion());

            // Resolve concrete collection_path if query contains wildcard '*' (skip for collection_group)
            const concrete_path_owned = if (ast.collection_group == null)
                try instantiateWildcardCollectionPath(
                    allocator,
                    ast.collection_path,
                    t.storage_partition_id,
                )
            else
                null;
            defer if (concrete_path_owned) |cp| cp.deinit(allocator);
            const eff_col_path = concrete_path_owned orelse ast.collection_path;

            var part_ast = ast;
            part_ast.collection_path = eff_col_path;
            // Fetch limit+1 per partition so global has_more is exact, and use global query_hash for PageCursor check
            part_ast.limit = if (ast.limit != null and !ast.count_only) @intCast(@min(eff_limit + 1, std.math.maxInt(u32))) else null;
            // Strip projection & include_refs during fan-out if we need sort fields or post-merge ref resolution;
            // wait: keep projection empty during per-partition scan if order_by fields might be projected out,
            // then project after K-way merge!
            if (ast.projection.len > 0) {
                part_ast.projection = &.{};
            }
            part_ast.include_refs = &.{};

            const rem_total_scan: usize = eff_max_total_scan -| total_authorized_scanned;
            const rem_total_rls: usize = eff_max_total_rls -| total_rls_filtered;
            var part_budget = budget;
            part_budget.max_partitions = std.math.maxInt(usize);
            part_budget.max_results = if (ast.limit != null) eff_limit + 1 else budget.max_results;
            part_budget.max_total_scan_records = rem_total_scan;
            part_budget.max_total_rls_filtered = @min(budget.max_total_rls_filtered, rem_total_rls);
            part_budget.max_count_total_rls_filtered = @min(budget.max_count_total_rls_filtered, rem_total_rls);
            part_budget.max_scan_records = @min(budget.max_scan_records, rem_total_scan);
            part_budget.max_rls_filtered_per_branch = @min(budget.max_rls_filtered_per_branch, rem_total_rls);
            part_budget.max_count_rls_filtered_per_branch = @min(budget.max_count_rls_filtered_per_branch, rem_total_rls);
            part_budget.max_agg_rls_filtered_per_branch = @min(budget.max_agg_rls_filtered_per_branch, rem_total_rls);
            if (ast.collection_group != null) {
                part_budget.max_count_scan_records = @intCast(@min(@as(usize, budget.max_count_scan_records), rem_total_scan));
                part_budget.max_agg_scan_records = @intCast(@min(@as(usize, budget.max_agg_scan_records), rem_total_scan));
            } else {
                const count_rem = @max(eff_max_total_scan, @as(usize, budget.max_count_scan_records)) -| total_authorized_scanned;
                const agg_rem = @max(eff_max_total_scan, @as(usize, budget.max_agg_scan_records)) -| total_authorized_scanned;
                part_budget.max_count_scan_records = @intCast(@min(@as(usize, budget.max_count_scan_records), count_rem));
                part_budget.max_agg_scan_records = @intCast(@min(@as(usize, budget.max_agg_scan_records), agg_rem));
            }

            const can_cache_plan = (concrete_path_owned == null);
            var local_plan: ?PhysicalPlan = null;
            defer if (local_plan) |lp| lp.deinit(allocator);

            const plan_ptr: *PhysicalPlan = blk_plan: {
                if (can_cache_plan and cached_plan != null and cached_engine == t.engine) {
                    const p = &cached_plan.?;
                    if (p.plan_kind != .short_circuit_denied) {
                        p.estimated_cost = if (part_ast.limit) |lim|
                            @min(@as(usize, lim) * @max(@as(usize, 1), p.scan_ranges.len), part_budget.max_scan_records)
                        else
                            part_budget.max_scan_records;
                    }
                    break :blk_plan p;
                }
                const plan_out = try Planner.plan(
                    allocator,
                    part_ast,
                    t.engine.boundaries,
                    &t.engine.index_mgr,
                    t.engine.rls,
                    auth,
                    t.engine.membership,
                    part_budget,
                );
                switch (plan_out) {
                    .err => |fail| return .{ .err = fail },
                    .ok => |new_plan| {
                        if (can_cache_plan) {
                            if (cached_plan) |old_p| old_p.deinit(allocator);
                            cached_plan = new_plan;
                            cached_engine = t.engine;
                            break :blk_plan &cached_plan.?;
                        } else {
                            local_plan = new_plan;
                            break :blk_plan &local_plan.?;
                        }
                    },
                }
            };

            // Override plan.query_hash to match the original scatter-gather AST query_hash
            plan_ptr.query_hash = global_qhash;

            // Retarget partition_id & scan range key prefixes when storage_partition_id differs (e.g. bucketed #bN or collection_group)
            if (!std.mem.eql(u8, plan_ptr.partition_id, t.storage_partition_id)) {
                try retargetPlanPartitionWithBufs(allocator, plan_ptr, t.storage_partition_id, &old_enc_buf, &new_enc_buf);
            }

            const exec_out = if (ast.aggregate != null)
                try Executor.executePlanAggregatePartials(
                    allocator,
                    t.engine,
                    plan_ptr,
                    auth,
                    part_budget,
                    start_ns,
                )
            else if (sg_arena_ptr) |sga|
                try Executor.executePlanIntoArena(
                    allocator,
                    t.engine,
                    plan_ptr,
                    ast.page_cursor,
                    auth,
                    part_budget,
                    start_ns,
                    sga,
                )
            else
                try Executor.executePlan(
                    allocator,
                    t.engine,
                    plan_ptr,
                    ast.page_cursor,
                    auth,
                    part_budget,
                    start_ns,
                );
            switch (exec_out) {
                .err => |fail| return .{ .err = fail },
                .ok => |res| {
                    var mut_res = res;
                    var mut_res_owned = true;
                    defer if (mut_res_owned) mut_res.deinit(allocator);

                    total_scanned += mut_res.explain.records_scanned;
                    total_authorized_scanned += mut_res.authorized_scanned;
                    total_rls_filtered += mut_res.explain.rls_filtered;
                    total_count += mut_res.count;

                    if (ast.collection_group != null and (total_authorized_scanned > eff_max_total_scan or total_rls_filtered > eff_max_total_rls)) {
                        return .{ .err = .{
                            .code = .query_too_expensive,
                            .message = try allocator.dupe(u8, "collection_group cross-partition scan or RLS budget exceeded"),
                        } };
                    }
                    if (ast.collection_group == null) {
                        if ((!ast.count_only and ast.aggregate == null and total_authorized_scanned > eff_max_total_scan) or
                            total_rls_filtered > eff_max_total_rls)
                        {
                            return .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try allocator.dupe(u8, "cross-partition scan or RLS budget exceeded"),
                            } };
                        }
                    }

                    // Stream-merge this partition's aggregate partials directly into global_agg_table
                    // and free them immediately before moving to the next partition.
                    if (mut_res.agg_partials) |partials| {
                        defer {
                            for (partials) |*p| p.deinit(allocator);
                            allocator.free(partials);
                            mut_res.agg_partials = null;
                        }
                        if (agg_owned_spec) |owned_spec| {
                            for (partials) |pg| {
                                agg_key_buf.clearRetainingCapacity();
                                try agg_mod.encodeGroupKey(&agg_key_buf, allocator, pg.key_values);
                                const grp = global_agg_table.getOrCreateGroup(allocator, agg_key_buf.items, pg.key_values, owned_spec.aggs.len) catch |err| {
                                    return mapScatterAggError(allocator, err);
                                };
                                for (owned_spec.aggs, 0..) |expr, ai| {
                                    grp.accs[ai].mergeFrom(allocator, expr.op, pg.accs[ai], &global_agg_table.agg_bytes, eff_max_mem) catch |err| {
                                        return mapScatterAggError(allocator, err);
                                    };
                                }
                            }
                        }
                    }

                    const has_more_part = mut_res.next_page_cursor != null;
                    const part_auth_count: usize = if (ast.count_only or ast.aggregate != null)
                        mut_res.count
                    else
                        mut_res.items.len;

                    if (mut_res.next_page_cursor) |pc| {
                        pc.deinit(allocator);
                        mut_res.next_page_cursor = null;
                    }
                    if (mut_res.aggregate_result) |ar| {
                        ar.deinit(allocator);
                        mut_res.aggregate_result = null;
                    }
                    RefResolver.freeResults(allocator, mut_res.included_refs);
                    mut_res.included_refs = &.{};

                    const pid_dup = try allocator.dupe(u8, t.partition_id);
                    errdefer allocator.free(pid_dup);
                    try streams.append(allocator, .{
                        .partition_id = pid_dup,
                        .items = mut_res.items,
                        .snapshot_revision = mut_res.snapshot_revision,
                        .had_more = has_more_part,
                        .explain = mut_res.explain,
                        .geo_distances = mut_res.geo_distances,
                        .geo_distances_f64 = mut_res.geo_distances_f64,
                        .authorized_count = part_auth_count,
                        .items_in_arena = mut_res.external_arena,
                    });
                    mut_res_owned = false;
                },
            }
        }

        // Build multi-partition Sync Cursor vector & per-partition ExplainReport slice
        const part_cursors = try allocator.alloc(PartitionRevision, streams.items.len);
        var pc_init: usize = 0;
        var part_cursors_owned = true;
        defer if (part_cursors_owned) {
            for (part_cursors[0..pc_init]) |pc| allocator.free(pc.partition_id);
            allocator.free(part_cursors);
        };
        const per_part_explain = try allocator.alloc(ExplainReport, streams.items.len);
        var exp_init: usize = 0;
        var per_part_explain_owned = true;
        defer if (per_part_explain_owned) {
            for (per_part_explain[0..exp_init]) |rep| rep.deinit(allocator);
            allocator.free(per_part_explain);
        };
        for (streams.items, 0..) |*st, i| {
            const eff_part_rev: u64 = if (ast.collection_group != null and st.authorized_count == 0)
                0
            else
                st.snapshot_revision;
            part_cursors[i] = .{
                .partition_id = try allocator.dupe(u8, st.partition_id),
                .revision = eff_part_rev,
            };
            pc_init += 1;
            // Move ExplainReport ownership directly (avoids per-partition `index_name` clone + free)
            per_part_explain[i] = st.explain;
            st.explain.index_name = null;
            exp_init += 1;
        }

        const primary_pid = if (streams.items.len > 0)
            try allocator.dupe(u8, streams.items[0].partition_id)
        else
            try allocator.dupe(u8, "");
        var primary_pid_owned = true;
        defer if (primary_pid_owned) allocator.free(primary_pid);
        const primary_rev: u64 = if (part_cursors.len > 0) part_cursors[0].revision else 0;
        var max_snap_rev: u64 = 0;
        for (part_cursors) |pc| {
            if (pc.revision > max_snap_rev) max_snap_rev = pc.revision;
        }

        var sync_cursor = Cursor{
            .database_epoch = db_epoch,
            .partition_id = primary_pid,
            .revision = primary_rev,
            .query_hash = global_qhash,
            .security_version = max_sec_ver,
            .partition_cursors = part_cursors,
        };
        primary_pid_owned = false;
        part_cursors_owned = false;
        var sync_cursor_owned = true;
        defer if (sync_cursor_owned) sync_cursor.deinit(allocator);

        if (agg_owned_spec) |owned_spec| {
            const agg_res = if (total_count == 0)
                try agg_mod.buildEmptyAggregateResult(allocator, owned_spec)
            else
                global_agg_table.finalizeResult(allocator, owned_spec) catch |err| return mapScatterAggError(allocator, err);
            var agg_res_owned = true;
            defer if (agg_res_owned) agg_res.deinit(allocator);

            if ((auth != null or ast.collection_group != null) and total_count == 0) {
                sync_cursor.revision = 0;
                for (part_cursors) |*pc| pc.revision = 0;
            }
            const end_ns = targets[0].engine.clock.nowNs();
            const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            const empty_items = try allocator.alloc(RecordEnvelope, 0);
            errdefer allocator.free(empty_items);
            const empty_refs = try allocator.alloc(RefResult, 0);

            sync_cursor_owned = false;
            per_part_explain_owned = false;
            agg_res_owned = false;
            return .{ .ok = .{
                .items = empty_items,
                .count = total_count,
                .next_page_cursor = null,
                .sync_cursor = sync_cursor,
                .included_refs = empty_refs,
                .explain = .{
                    .execution = .parallel_range_scan_merge,
                    .partitions_scanned = streams.items.len,
                    .records_scanned = total_scanned,
                    .results_returned = agg_res.groups.len,
                    .rls_filtered = total_rls_filtered,
                    .elapsed_us = elapsed_us,
                    .per_partition = per_part_explain,
                },
                .aggregate_result = agg_res,
            } };
        }

        if (ast.count_only) {
            if ((auth != null or ast.collection_group != null) and total_count == 0) {
                sync_cursor.revision = 0;
                for (part_cursors) |*pc| pc.revision = 0;
            }
            const end_ns = targets[0].engine.clock.nowNs();
            const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;
            const empty_items = try allocator.alloc(RecordEnvelope, 0);
            errdefer allocator.free(empty_items);
            const empty_refs = try allocator.alloc(RefResult, 0);

            sync_cursor_owned = false;
            per_part_explain_owned = false;
            return .{ .ok = .{
                .items = empty_items,
                .count = total_count,
                .next_page_cursor = null,
                .sync_cursor = sync_cursor,
                .included_refs = empty_refs,
                .explain = .{
                    .execution = .parallel_range_scan_merge,
                    .partitions_scanned = streams.items.len,
                    .records_scanned = total_scanned,
                    .results_returned = 0,
                    .rls_filtered = total_rls_filtered,
                    .elapsed_us = elapsed_us,
                    .per_partition = per_part_explain,
                },
            } };
        }

        // Deterministic K-way merge-sort across partition streams (with `path ASC` tie-breaker).
        // Partition execution always emits in `(ast.order_by, path ASC)` (or exact f64 geo distance
        // for `nearGeo` with empty `order_by`), so merge order and PageCursor stay 100% consistent.
        const eff_sort: []const QueryOrderBy = ast.order_by;

        var merged: std.ArrayList(RecordEnvelope) = .empty;
        defer if (sg_arena_ptr == null) {
            for (merged.items) |r| r.deinit(allocator);
            merged.deinit(allocator);
        };
        const merge_geo_dists = (ast.geo != null and ast.geo.?.kind == .near);
        const sort_by_geo_dist = (merge_geo_dists and ast.order_by.len == 0);
        var merged_geo_dists_f64: std.ArrayList(f64) = .empty;
        defer merged_geo_dists_f64.deinit(allocator);

        var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
        defer seen_paths.deinit(allocator);

        var has_more = false;
        for (streams.items) |st| {
            if (st.had_more) {
                has_more = true;
                break;
            }
        }

        // K-way selection loop (min-selection over K heads; K is bounded by max_partitions)
        while (true) {
            var best_stream_idx: ?usize = null;
            for (streams.items, 0..) |st, si| {
                if (st.cursor_idx >= st.items.len) continue;
                if (best_stream_idx) |bsi| {
                    const a = st.items[st.cursor_idx];
                    const b = streams.items[bsi].items[streams.items[bsi].cursor_idx];
                    const is_better = if (sort_by_geo_dist and st.cursor_idx < st.geo_distances_f64.len and streams.items[bsi].cursor_idx < streams.items[bsi].geo_distances_f64.len) blk_gd: {
                        const da = st.geo_distances_f64[st.cursor_idx];
                        const db = streams.items[bsi].geo_distances_f64[streams.items[bsi].cursor_idx];
                        if (da != db) break :blk_gd da < db;
                        break :blk_gd std.mem.order(u8, a.path.bytes, b.path.bytes) == .lt;
                    } else if (sort_by_geo_dist and st.cursor_idx < st.geo_distances.len and streams.items[bsi].cursor_idx < streams.items[bsi].geo_distances.len) blk_gd32: {
                        const da = st.geo_distances[st.cursor_idx];
                        const db = streams.items[bsi].geo_distances[streams.items[bsi].cursor_idx];
                        if (da != db) break :blk_gd32 da < db;
                        break :blk_gd32 std.mem.order(u8, a.path.bytes, b.path.bytes) == .lt;
                    } else compareRecords(a, b, eff_sort) == .lt;
                    if (is_better) {
                        best_stream_idx = si;
                    }
                } else {
                    best_stream_idx = si;
                }
            }

            const chosen_idx = best_stream_idx orelse break;
            const cidx = streams.items[chosen_idx].cursor_idx;
            const rec = streams.items[chosen_idx].items[cidx];
            const rec_gd_f64: f64 = if (cidx < streams.items[chosen_idx].geo_distances_f64.len)
                streams.items[chosen_idx].geo_distances_f64[cidx]
            else if (cidx < streams.items[chosen_idx].geo_distances.len)
                @as(f64, streams.items[chosen_idx].geo_distances[cidx])
            else
                0.0;
            streams.items[chosen_idx].cursor_idx += 1;
            var rec_owned = (sg_arena_ptr == null);
            errdefer if (rec_owned) rec.deinit(allocator);

            if (seen_paths.contains(rec.path.bytes)) {
                if (rec_owned) {
                    rec_owned = false;
                    rec.deinit(allocator);
                }
                continue;
            }

            if (merged.items.len >= eff_limit) {
                // We have at least one more distinct item beyond eff_limit
                if (rec_owned) {
                    rec_owned = false;
                    rec.deinit(allocator);
                }
                has_more = true;
                break;
            }

            try merged.ensureUnusedCapacity(item_alloc, 1);
            if (merge_geo_dists) try merged_geo_dists_f64.ensureUnusedCapacity(allocator, 1);
            try seen_paths.put(allocator, rec.path.bytes, {});
            merged.appendAssumeCapacity(rec);
            rec_owned = false;
            if (merge_geo_dists) merged_geo_dists_f64.appendAssumeCapacity(rec_gd_f64);
        }

        const next_pc: ?PageCursor = if (has_more and merged.items.len > 0) blk_pc: {
            if (sort_by_geo_dist and merged_geo_dists_f64.items.len == merged.items.len) {
                const tup = try allocator.alloc(Value, 1);
                errdefer allocator.free(tup);
                tup[0] = .{ .float64 = merged_geo_dists_f64.items[merged.items.len - 1] };
                break :blk_pc PageCursor{
                    .database_epoch = db_epoch,
                    .query_hash = global_qhash,
                    .security_version = max_sec_ver,
                    .snapshot_revision = max_snap_rev,
                    .last_sort_tuple = tup,
                    .last_path = try merged.items[merged.items.len - 1].path.clone(allocator),
                };
            }
            break :blk_pc try buildPageCursor(
                allocator,
                db_epoch,
                global_qhash,
                max_sec_ver,
                max_snap_rev,
                eff_sort,
                merged.items[merged.items.len - 1],
            );
        } else null;
        var next_pc_owned = true;
        defer if (next_pc_owned) {
            if (next_pc) |pc| pc.deinit(allocator);
        };

        // Resolve include_refs across cluster/target engines before applying projection
        const included_refs = (if (cluster_opt) |cl|
            resolveRefsAcrossCluster(allocator, cl, merged.items, ast.include_refs, auth)
        else
            resolveRefsAcrossTargets(allocator, targets, merged.items, ast.include_refs, auth)) catch |err| switch (err) {
            error.QueryTooExpensive => {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "included references exceeded budget"),
                } };
            },
            else => return err,
        };
        var included_refs_owned = true;
        defer if (included_refs_owned) RefResolver.freeResults(allocator, included_refs);

        if (ast.projection.len > 0) {
            var proj_stack: [ast_mod.max_query_projections][]const u8 = undefined;
            const unique_proj = try projection_mod.dedupSortProjectionFields(allocator, ast.projection, &proj_stack);
            defer unique_proj.deinit(allocator);
            for (merged.items) |*rec| {
                const projected = try projection_mod.projectPayload(item_alloc, rec.payload, unique_proj.items);
                if (sg_arena_ptr == null) rec.payload.deinit(allocator);
                rec.payload = projected;
            }
        }

        const out_items = try merged.toOwnedSlice(item_alloc);
        var out_items_owned = (sg_arena_ptr == null);
        defer if (out_items_owned) {
            for (out_items) |r| r.deinit(allocator);
            allocator.free(out_items);
        };
        const out_geo_dists_f64: []f64 = if (merge_geo_dists and merged_geo_dists_f64.items.len > 0)
            try merged_geo_dists_f64.toOwnedSlice(allocator)
        else
            &.{};
        var out_geo_dists_f64_owned = true;
        defer if (out_geo_dists_f64_owned and out_geo_dists_f64.len > 0) allocator.free(out_geo_dists_f64);
        const out_geo_dists: []f32 = if (out_geo_dists_f64.len > 0) blk_f32: {
            const arr = try allocator.alloc(f32, out_geo_dists_f64.len);
            for (out_geo_dists_f64, 0..) |d, i| arr[i] = @floatCast(d);
            break :blk_f32 arr;
        } else &.{};
        if ((auth != null or ast.collection_group != null) and out_items.len == 0) {
            sync_cursor.revision = 0;
            for (part_cursors) |*pc| pc.revision = 0;
        }
        const end_ns = targets[0].engine.clock.nowNs();
        const elapsed_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;

        out_items_owned = false;
        out_geo_dists_f64_owned = false;
        next_pc_owned = false;
        included_refs_owned = false;
        sync_cursor_owned = false;
        per_part_explain_owned = false;
        sg_arena_owned = false;
        return .{ .ok = .{
            .items = out_items,
            .count = out_items.len,
            .next_page_cursor = next_pc,
            .sync_cursor = sync_cursor,
            .included_refs = included_refs,
            .explain = .{
                .execution = .parallel_range_scan_merge,
                .partitions_scanned = streams.items.len,
                .records_scanned = total_scanned,
                .results_returned = out_items.len,
                .rls_filtered = total_rls_filtered,
                .elapsed_us = elapsed_us,
                .per_partition = per_part_explain,
            },
            .geo_distances = out_geo_dists,
            .geo_distances_f64 = out_geo_dists_f64,
            .arena = sg_arena_ptr,
        } };
    }

    /// Executes `ast` across a `MultiRaftCluster` by resolving target partitions via `PartitionRouter`
    /// and fanning out to each partition group's current leader `PartitionEngine`.
    pub fn executeCluster(
        allocator: Allocator,
        cluster: *const consensus.MultiRaftCluster,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) anyerror!ScatterGatherOutcome {
        const resolved = if (ast.collection_group) |cg| blk_cg: {
            const single_pid_opt: ?[]u8 = if (cg.scope_prefix) |scope|
                try planner_mod.resolveSinglePartitionForCollectionGroupScope(allocator, cluster.boundaries, scope, cg.collection_id)
            else
                null;
            defer if (single_pid_opt) |spid| allocator.free(spid);

            const all_leaf = try cluster.router.resolveCollectionPartitions(allocator, cluster.boundaries, Path.root);
            var all_leaf_owned = true;
            defer if (all_leaf_owned) {
                for (all_leaf) |r| r.deinit(allocator);
                allocator.free(all_leaf);
            };
            if (single_pid_opt == null) {
                // `PartitionRouter.resolveCollectionPartitions(..., Path.root)` already expands
                // every split tree from its root parent and preserves exact root `storage_partition_id`.
                all_leaf_owned = false;
                break :blk_cg all_leaf;
            }
            const spid = single_pid_opt.?;
            const LeafType = @TypeOf(all_leaf[0]);
            var filtered: std.ArrayList(LeafType) = .empty;
            errdefer {
                for (filtered.items) |r| r.deinit(allocator);
                filtered.deinit(allocator);
            }
            for (all_leaf) |r| {
                if (std.mem.eql(u8, r.partition_id, spid) or
                    std.mem.eql(u8, r.storage_partition_id, spid))
                {
                    const pid_dup = try allocator.dupe(u8, r.partition_id);
                    errdefer allocator.free(pid_dup);
                    const spid_dup = try allocator.dupe(u8, r.storage_partition_id);
                    errdefer allocator.free(spid_dup);
                    const gid_dup = try allocator.dupe(u8, r.group_id);
                    errdefer allocator.free(gid_dup);
                    try filtered.append(allocator, .{
                        .partition_id = pid_dup,
                        .storage_partition_id = spid_dup,
                        .group_id = gid_dup,
                        .leader_node_id = r.leader_node_id,
                        .state = r.state,
                    });
                }
            }
            break :blk_cg try filtered.toOwnedSlice(allocator);
        } else try cluster.router.resolveCollectionPartitions(allocator, cluster.boundaries, ast.collection_path);
        defer {
            for (resolved) |r| r.deinit(allocator);
            allocator.free(resolved);
        }

        var targets: std.ArrayList(PartitionTarget) = .empty;
        defer targets.deinit(allocator);

        for (resolved) |r| {
            const leader = cluster.findGroupLeader(r.group_id) orelse return .{ .err = .{
                .code = .not_leader,
                .message = try allocator.dupe(u8, "no leader available for target partition"),
            } };
            try targets.append(allocator, .{
                .partition_id = r.partition_id,
                .storage_partition_id = r.storage_partition_id,
                .engine = &leader.pe,
            });
        }

        return executeTargetsWithCluster(allocator, targets.items, cluster, ast, auth, budget);
    }
};

fn instantiateWildcardCollectionPath(
    allocator: Allocator,
    collection_path: Path,
    storage_pid: []const u8,
) anyerror!?Path {
    if (collection_path.isRoot()) return null;

    var has_wild = false;
    var seg_it = collection_path.segments();
    while (seg_it.next()) |seg| {
        if (std.mem.eql(u8, seg, "*")) {
            has_wild = true;
            break;
        }
    }
    if (!has_wild) return null;

    // Extract base partition name before '#b...' or '#s...'
    const base_pid = if (std.mem.findScalar(u8, storage_pid, '#')) |idx|
        storage_pid[0..idx]
    else
        storage_pid;

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    var it = collection_path.segments();
    while (it.next()) |seg| {
        try buf.append(allocator, '/');
        if (std.mem.eql(u8, seg, "*")) {
            try buf.appendSlice(allocator, base_pid);
        } else {
            try buf.appendSlice(allocator, seg);
        }
    }

    const owned = try buf.toOwnedSlice(allocator);
    return Path.parse(owned) catch {
        allocator.free(owned);
        return null;
    };
}

fn retargetPlanPartitionWithBufs(
    allocator: Allocator,
    plan: *PhysicalPlan,
    new_pid: []const u8,
    old_enc: *std.ArrayList(u8),
    new_enc: *std.ArrayList(u8),
) Allocator.Error!void {
    const old_pid = plan.partition_id;

    old_enc.clearRetainingCapacity();
    try storage_codec.encodeBytes(old_enc, allocator, old_pid);

    new_enc.clearRetainingCapacity();
    try storage_codec.encodeBytes(new_enc, allocator, new_pid);

    for (plan.scan_ranges) |*sr| {
        sr.start_key = try replacePartitionPrefix(allocator, sr.start_key, old_enc.items, new_enc.items);
        sr.end_key = try replacePartitionPrefix(allocator, sr.end_key, old_enc.items, new_enc.items);
    }

    const new_pid_dup = try allocator.dupe(u8, new_pid);
    allocator.free(plan.partition_id);
    plan.partition_id = new_pid_dup;
}

fn replacePartitionPrefix(
    allocator: Allocator,
    key: []u8,
    old_enc_pid: []const u8,
    new_enc_pid: []const u8,
) Allocator.Error![]u8 {
    if (key.len < 1 + old_enc_pid.len) return key;
    if (!std.mem.eql(u8, key[1 .. 1 + old_enc_pid.len], old_enc_pid)) return key;

    const tail = key[1 + old_enc_pid.len ..];
    const out = try allocator.alloc(u8, 1 + new_enc_pid.len + tail.len);
    out[0] = key[0];
    @memcpy(out[1 .. 1 + new_enc_pid.len], new_enc_pid);
    @memcpy(out[1 + new_enc_pid.len ..], tail);
    allocator.free(key);
    return out;
}

fn collectUniqueRefPaths(
    allocator: Allocator,
    items: []const RecordEnvelope,
    include_refs: []const []const u8,
) (Allocator.Error || error{QueryTooExpensive})![]Path {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);

    var ref_paths: std.ArrayList(Path) = .empty;
    errdefer ref_paths.deinit(allocator);

    for (items) |rec| {
        for (include_refs) |field_name| {
            const v = partition.index_manager.getFieldByName(rec.payload, field_name);
            switch (v) {
                .reference => |p| {
                    if (!seen.contains(p.bytes)) {
                        if (ref_paths.items.len >= ref_mod.max_included_targets) {
                            return error.QueryTooExpensive;
                        }
                        try seen.put(allocator, p.bytes, {});
                        try ref_paths.append(allocator, p);
                    }
                },
                .array => |arr| {
                    for (arr) |elem| {
                        if (elem == .reference) {
                            const p = elem.reference;
                            if (!seen.contains(p.bytes)) {
                                if (ref_paths.items.len >= ref_mod.max_included_targets) {
                                    return error.QueryTooExpensive;
                                }
                                try seen.put(allocator, p.bytes, {});
                                try ref_paths.append(allocator, p);
                            }
                        }
                    }
                },
                else => {},
            }
        }
    }
    return ref_paths.toOwnedSlice(allocator);
}

fn resolveRefsAcrossCluster(
    allocator: Allocator,
    cluster: *const consensus.MultiRaftCluster,
    items: []const RecordEnvelope,
    include_refs: []const []const u8,
    auth: ?AuthContext,
) anyerror![]RefResult {
    if (include_refs.len == 0 or items.len == 0) {
        return allocator.alloc(RefResult, 0);
    }

    const ref_paths = try collectUniqueRefPaths(allocator, items, include_refs);
    defer allocator.free(ref_paths);
    if (ref_paths.len == 0) {
        return allocator.alloc(RefResult, 0);
    }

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

    var total_retained_bytes: usize = 0;

    for (ref_paths) |p| {
        const res = (try resolveSingleRefInCluster(allocator, cluster, p, auth, &seen_resolved)) orelse continue;
        if (res.record) |rec| {
            const rec_bytes = ref_mod.estimateRecordBytes(rec);
            const next_total = total_retained_bytes +| rec_bytes;
            if (next_total > ref_mod.max_included_bytes) {
                res.deinit(allocator);
                return error.QueryTooExpensive;
            }
            total_retained_bytes = next_total;
        }
        out.append(allocator, res) catch |err| {
            res.deinit(allocator);
            return err;
        };
    }
    return out.toOwnedSlice(allocator);
}

fn resolveSingleRefInCluster(
    allocator: Allocator,
    cluster: *const consensus.MultiRaftCluster,
    p: Path,
    auth: ?AuthContext,
    seen_resolved: *std.StringHashMapUnmanaged(void),
) anyerror!?RefResult {
    const route = cluster.router.resolvePath(allocator, cluster.boundaries, p) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{
            .path = try p.clone(allocator),
            .status = .not_found,
            .record = null,
        },
    };
    defer route.deinit(allocator);

    if (!std.mem.eql(u8, route.boundary_path.bytes, p.bytes)) {
        return .{
            .path = try p.clone(allocator),
            .status = .not_found,
            .record = null,
        };
    }

    const rkey = try ref_mod.makeResolvedKey(allocator, route.storage_partition_id, route.boundary_path.bytes);
    const gop = seen_resolved.getOrPut(allocator, rkey) catch |err| {
        allocator.free(rkey);
        return err;
    };
    if (gop.found_existing) {
        allocator.free(rkey);
        return null;
    }

    const leader = cluster.findGroupLeader(route.group_id) orelse return .{
        .path = try p.clone(allocator),
        .status = .not_found,
        .record = null,
    };

    const primary = try resolveOnTargetEngine(
        allocator,
        &leader.pe,
        leader.storage_partition_id,
        p,
        route.boundary_path,
        auth,
    );
    if (primary.status != .not_found or std.mem.eql(u8, leader.storage_partition_id, route.storage_partition_id)) {
        return primary;
    }
    primary.deinit(allocator);

    return try resolveOnTargetEngine(
        allocator,
        &leader.pe,
        route.storage_partition_id,
        p,
        route.boundary_path,
        auth,
    );
}

fn resolveRefsAcrossTargets(
    allocator: Allocator,
    targets: []const PartitionTarget,
    items: []const RecordEnvelope,
    include_refs: []const []const u8,
    auth: ?AuthContext,
) anyerror![]RefResult {
    if (include_refs.len == 0 or items.len == 0 or targets.len == 0) {
        return allocator.alloc(RefResult, 0);
    }

    const ref_paths = try collectUniqueRefPaths(allocator, items, include_refs);
    defer allocator.free(ref_paths);
    if (ref_paths.len == 0) {
        return allocator.alloc(RefResult, 0);
    }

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

    var total_retained_bytes: usize = 0;

    for (ref_paths) |p| {
        const res = (try resolveSingleRefAcrossTargets(allocator, targets, p, auth, &seen_resolved)) orelse continue;
        if (res.record) |rec| {
            const rec_bytes = ref_mod.estimateRecordBytes(rec);
            const next_total = total_retained_bytes +| rec_bytes;
            if (next_total > ref_mod.max_included_bytes) {
                res.deinit(allocator);
                return error.QueryTooExpensive;
            }
            total_retained_bytes = next_total;
        }
        out.append(allocator, res) catch |err| {
            res.deinit(allocator);
            return err;
        };
    }

    return out.toOwnedSlice(allocator);
}

fn resolveSingleRefAcrossTargets(
    allocator: Allocator,
    targets: []const PartitionTarget,
    p: Path,
    auth: ?AuthContext,
    seen_resolved: *std.StringHashMapUnmanaged(void),
) anyerror!?RefResult {
    const resolved = targets[0].engine.boundaries.resolve(allocator, p) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{
            .path = try p.clone(allocator),
            .status = .not_found,
            .record = null,
        },
    };
    defer resolved.deinit(allocator);

    if (!std.mem.eql(u8, resolved.boundary_path.bytes, p.bytes)) {
        return .{
            .path = try p.clone(allocator),
            .status = .not_found,
            .record = null,
        };
    }

    const rkey = try ref_mod.makeResolvedKey(allocator, resolved.partition_id, resolved.boundary_path.bytes);
    const gop = seen_resolved.getOrPut(allocator, rkey) catch |err| {
        allocator.free(rkey);
        return err;
    };
    if (gop.found_existing) {
        allocator.free(rkey);
        return null;
    }

    // 1. Exact partition match
    for (targets) |t| {
        if (std.mem.eql(u8, t.storage_partition_id, resolved.partition_id) or
            std.mem.eql(u8, t.partition_id, resolved.partition_id))
        {
            return try resolveOnTargetEngine(allocator, t.engine, t.storage_partition_id, p, resolved.boundary_path, auth);
        }
    }

    // 2. Prefix/split partition match (e.g. "acme#s1" or "acme#b0" for base "acme")
    for (targets) |t| {
        const base_pid = if (std.mem.findScalar(u8, t.storage_partition_id, '#')) |idx|
            t.storage_partition_id[0..idx]
        else
            t.storage_partition_id;
        if (std.mem.eql(u8, base_pid, resolved.partition_id)) {
            const candidate = try resolveOnTargetEngine(allocator, t.engine, t.storage_partition_id, p, resolved.boundary_path, auth);
            if (candidate.status != .not_found) return candidate;
            candidate.deinit(allocator);
        }
    }

    // 3. Fallback to first target engine using standard boundary partition_id
    return try resolveOnTargetEngine(allocator, targets[0].engine, resolved.partition_id, p, resolved.boundary_path, auth);
}

fn resolveOnTargetEngine(
    allocator: Allocator,
    engine: *const PartitionEngine,
    storage_partition_id: []const u8,
    orig_path: Path,
    boundary_path: Path,
    auth: ?AuthContext,
) anyerror!RefResult {
    const cloned_path = try orig_path.clone(allocator);
    errdefer cloned_path.deinit(allocator);

    const rec_opt = try engine.getEnvelopeDirect(storage_partition_id, boundary_path, null);
    if (rec_opt == null) {
        return .{ .path = cloned_path, .status = .not_found, .record = null };
    }
    const rec = rec_opt.?;
    errdefer rec.deinit(allocator);

    if (rec.deleted) {
        rec.deinit(allocator);
        return .{ .path = cloned_path, .status = .not_found, .record = null };
    }

    if (auth) |ctx| {
        if (!engine.rls.canGet(boundary_path, ctx, rec.payload, engine.membership)) {
            rec.deinit(allocator);
            // Report `.not_found` identically to absent/deleted targets so `include_refs`
            // cannot act as an existence oracle for protected records (CWE-203), matching RefResolver.
            return .{ .path = cloned_path, .status = .not_found, .record = null };
        }
    }

    return .{ .path = cloned_path, .status = .ok, .record = rec };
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

fn invertOrder(ord: std.math.Order) std.math.Order {
    return switch (ord) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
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

test "ScatterGatherExecutor K-way merge-sort, RLS before LIMIT, PageCursor, TOO_MANY_PARTITIONS, and ExplainReport" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(999);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "msg_score_desc",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/messages/$messageId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId) && record.visible == true",
        .can_create = "isMember($orgId)",
    });

    var sim_storages: [3]io_mod.SimStorageIO = undefined;
    var node_rngs: [3]io_mod.Rng = undefined;
    for (0..3) |i| {
        node_rngs[i] = io_mod.Rng.init(400 + i);
        sim_storages[i] = io_mod.SimStorageIO.init(testing.allocator, &node_rngs[i], .{});
    }
    defer for (&sim_storages) |*s| s.deinit();

    var cluster = consensus.MultiRaftCluster.init(
        testing.allocator,
        &clock,
        sim_net.networkIO(),
        &boundaries,
        &schemas,
        &rls,
    );
    defer cluster.deinit();

    for (0..3) |i| {
        _ = try cluster.addNode(@intCast(i + 1), sim_storages[i].storageIO(), &node_rngs[i]);
    }

    const reps = [_]io_mod.NodeId{ 1, 2, 3 };
    for (0..4) |b| {
        const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
        defer testing.allocator.free(pid);
        const gid = try std.fmt.allocPrint(testing.allocator, "grp_b{d}", .{b});
        defer testing.allocator.free(gid);
        try cluster.createPartitionGroup(pid, pid, gid, &reps, .{ .auto_compact_threshold = 0 });
    }
    try testing.expect(try cluster.waitForAllLeaders(200, 5));
    for (0..4) |b| {
        const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
        defer testing.allocator.free(pid);
        try cluster.grantMembership(pid, "acme", "alice", "editor");
    }

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 2, .authenticated = true };

    // Seed 8 messages across buckets with some hidden by RLS (visible=false) at highest scores!
    for (1..9) |i| {
        const path_s = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/messages/m{d}", .{i});
        defer testing.allocator.free(path_s);
        const mid = try std.fmt.allocPrint(testing.allocator, "msg-{d}", .{i});
        defer testing.allocator.free(mid);
        const visible = (i % 2 == 0); // even scores visible, odd scores hidden by RLS!
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
            .{ .key = "visible", .value = .{ .boolean = visible } },
        });
        defer doc.deinit(testing.allocator);
        (try cluster.mutate(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = doc,
        }, alice, 8)).deinit(testing.allocator);
    }

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/messages"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };

    // 1. TOO_MANY_PARTITIONS when max_partitions = 2 (< 4)
    const too_many = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, q, alice, .{ .max_partitions = 2 });
    defer too_many.deinit(testing.allocator);
    try testing.expect(too_many == .err);
    try testing.expectEqual(ErrorCode.too_many_partitions, too_many.err.code);

    // 2. Bounded scatter-gather with K-way merge-sort + RLS BEFORE LIMIT -> returns m8 (80), m6 (60)
    const page1 = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, q, alice, .{ .max_partitions = 4 });
    defer page1.deinit(testing.allocator);
    try testing.expect(page1 == .ok);
    try testing.expectEqual(ExecutionMode.parallel_range_scan_merge, page1.ok.explain.execution);
    try testing.expectEqual(@as(usize, 4), page1.ok.explain.partitions_scanned);
    try testing.expectEqual(@as(usize, 4), page1.ok.sync_cursor.partition_cursors.len);
    try testing.expectEqual(@as(usize, 2), page1.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/messages/m8", page1.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/messages/m6", page1.ok.items[1].path.bytes);
    try testing.expect(page1.ok.next_page_cursor != null);

    // 3. Page 2 via PageCursor -> returns m4 (40), m2 (20)
    var q2 = q;
    q2.page_cursor = page1.ok.next_page_cursor;
    const page2 = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, q2, alice, .{ .max_partitions = 4 });
    defer page2.deinit(testing.allocator);
    try testing.expect(page2 == .ok);
    try testing.expectEqual(@as(usize, 2), page2.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/messages/m4", page2.ok.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/messages/m2", page2.ok.items[1].path.bytes);
    try testing.expect(page2.ok.next_page_cursor == null);
    _ = storage;
}

test "ScatterGatherExecutor skewed GC floors with PageCursor and cross-partition include_refs array" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(515);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.visible == true",
        .can_list = "true",
    });

    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try storage.LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "sg_p1", .{});
    defer lsm1.close();
    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe1.deinit();

    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try storage.LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "sg_p2", .{});
    defer lsm2.close();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe2.deinit();

    // Partition acme has only 1 write (rev=1, gc_floor=0)
    const ref_beta_ok = try Path.parse("/orgs/beta/posts/b1");
    const ref_beta_denied = try Path.parse("/orgs/beta/posts/b2");
    const refs_arr = [_]Value{
        .{ .reference = ref_beta_ok },
        .{ .reference = ref_beta_denied },
    };
    const d_acme = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "links", .value = .{ .array = &refs_arr } },
        .{ .key = "score", .value = .{ .int64 = 100 } },
        .{ .key = "visible", .value = .{ .boolean = true } },
    });
    defer d_acme.deinit(testing.allocator);
    (try pe1.mutate(.{
        .client_id = "c1",
        .mutation_id = "a1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/a1"),
        .payload = d_acme,
    }, null)).deinit(testing.allocator);

    // Partition beta has 6 writes + gc_floor advanced to 4 (> acme's rev=1!)
    for (1..7) |i| {
        const pstr = try std.fmt.allocPrint(testing.allocator, "/orgs/beta/posts/b{d}", .{i});
        defer testing.allocator.free(pstr);
        const mid = try std.fmt.allocPrint(testing.allocator, "b-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(50 - i) } },
            .{ .key = "visible", .value = .{ .boolean = (i != 2) } },
        });
        defer doc.deinit(testing.allocator);
        (try pe2.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }
    try pe2.advanceGcFloor("beta", 4);

    const targets = [_]PartitionTarget{
        .{ .partition_id = "acme", .storage_partition_id = "acme", .engine = &pe1 },
        .{ .partition_id = "beta", .storage_partition_id = "beta", .engine = &pe2 },
    };

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const auth = AuthContext{ .uid = "alice", .claims = claims, .security_version = 1, .authenticated = true };

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/*/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 1,
        .include_refs = &.{"links"},
    };

    const p1 = try ScatterGatherExecutor.executeTargets(testing.allocator, &targets, q, auth, .{ .max_partitions = 2 });
    defer p1.deinit(testing.allocator);
    try testing.expect(p1 == .ok);
    try testing.expectEqual(@as(usize, 1), p1.ok.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/a1", p1.ok.items[0].path.bytes);
    // Cross-partition array refs resolved against pe2!
    try testing.expectEqual(@as(usize, 2), p1.ok.included_refs.len);
    try testing.expectEqual(RefStatus.ok, p1.ok.included_refs[0].status);
    // CWE-203 masking parity with RefResolver: RLS-denied target returns .not_found with record == null
    try testing.expectEqual(RefStatus.not_found, p1.ok.included_refs[1].status);
    try testing.expect(p1.ok.included_refs[1].record == null);
    try testing.expect(p1.ok.next_page_cursor != null);

    // Page 2 MUST NOT falsely fail with CURSOR_EXPIRED even though acme rev=1 < beta gc_floor=4!
    var q2 = q;
    q2.page_cursor = p1.ok.next_page_cursor;
    const p2 = try ScatterGatherExecutor.executeTargets(testing.allocator, &targets, q2, auth, .{ .max_partitions = 2 });
    defer p2.deinit(testing.allocator);
    try testing.expect(p2 == .ok);
    try testing.expectEqual(@as(usize, 1), p2.ok.items.len);
    try testing.expectEqualStrings("/orgs/beta/posts/b1", p2.ok.items[0].path.bytes);
}

test "ScatterGatherExecutor executeCluster resolves cross-partition include_refs to non-scanned partition groups with RLS" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(616);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "msg_score_desc",
        .collection_pattern = "/orgs/$orgId/messages/$messageId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/messages/$messageId",
        .can_get = "isMember($orgId)",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId)",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/users/$userId",
        .can_get = "isMember($orgId) && ($userId == auth.uid || record.public == true)",
        .can_create = "isMember($orgId)",
    });

    var sim_storages: [3]io_mod.SimStorageIO = undefined;
    var node_rngs: [3]io_mod.Rng = undefined;
    for (0..3) |i| {
        node_rngs[i] = io_mod.Rng.init(700 + i);
        sim_storages[i] = io_mod.SimStorageIO.init(testing.allocator, &node_rngs[i], .{});
    }
    defer for (&sim_storages) |*s| s.deinit();

    var cluster = consensus.MultiRaftCluster.init(
        testing.allocator,
        &clock,
        sim_net.networkIO(),
        &boundaries,
        &schemas,
        &rls,
    );
    defer cluster.deinit();

    for (0..3) |i| {
        _ = try cluster.addNode(@intCast(i + 1), sim_storages[i].storageIO(), &node_rngs[i]);
    }

    const reps = [_]io_mod.NodeId{ 1, 2, 3 };
    // Create unbucketed "acme" group (hosts /orgs/acme/users/*) AND bucketed "acme#b0..b3" groups (host /orgs/acme/messages/*)
    try cluster.createPartitionGroup("acme", "acme", "grp_acme", &reps, .{ .auto_compact_threshold = 0 });
    for (0..4) |b| {
        const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
        defer testing.allocator.free(pid);
        const gid = try std.fmt.allocPrint(testing.allocator, "grp_b{d}", .{b});
        defer testing.allocator.free(gid);
        try cluster.createPartitionGroup(pid, pid, gid, &reps, .{ .auto_compact_threshold = 0 });
    }
    try testing.expect(try cluster.waitForAllLeaders(200, 5));

    try cluster.grantMembership("acme", "acme", "alice", "editor");
    for (0..4) |b| {
        const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
        defer testing.allocator.free(pid);
        try cluster.grantMembership(pid, "acme", "alice", "editor");
    }

    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = claims, .security_version = 2, .authenticated = true };

    // Seed users in "acme" partition: alice (allowed) and bob (public=false -> permission_denied for alice)
    const u_alice = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "Alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
    });
    defer u_alice.deinit(testing.allocator);
    (try cluster.mutate(.{
        .client_id = "alice",
        .mutation_id = "u-alice",
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/alice"),
        .payload = u_alice,
    }, alice, 8)).deinit(testing.allocator);

    const u_bob = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "BobSecret" } },
        .{ .key = "public", .value = .{ .boolean = false } },
    });
    defer u_bob.deinit(testing.allocator);
    (try cluster.mutate(.{
        .client_id = "alice",
        .mutation_id = "u-bob",
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/bob"),
        .payload = u_bob,
    }, alice, 8)).deinit(testing.allocator);

    // Seed messages in acme#bN pointing to users in "acme" (and a missing user)
    const m1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = .{ .reference = try Path.parse("/orgs/acme/users/alice") } },
        .{ .key = "score", .value = .{ .int64 = 100 } },
    });
    defer m1.deinit(testing.allocator);
    (try cluster.mutate(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/messages/m1"),
        .payload = m1,
    }, alice, 8)).deinit(testing.allocator);

    const m2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = .{ .reference = try Path.parse("/orgs/acme/users/bob") } },
        .{ .key = "score", .value = .{ .int64 = 50 } },
    });
    defer m2.deinit(testing.allocator);
    (try cluster.mutate(.{
        .client_id = "alice",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/messages/m2"),
        .payload = m2,
    }, alice, 8)).deinit(testing.allocator);

    const m3 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "author", .value = .{ .reference = try Path.parse("/orgs/acme/users/missing") } },
        .{ .key = "score", .value = .{ .int64 = 10 } },
    });
    defer m3.deinit(testing.allocator);
    (try cluster.mutate(.{
        .client_id = "alice",
        .mutation_id = "m3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/messages/m3"),
        .payload = m3,
    }, alice, 8)).deinit(testing.allocator);

    // Query /orgs/acme/messages (scans acme#b0..b3) with include_refs = &.{"author"} (resolved against "acme" group!)
    const res = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, .{
        .collection_path = try Path.parse("/orgs/acme/messages"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 10,
        .include_refs = &.{"author"},
        .projection = &.{"score"},
    }, alice, .{ .max_partitions = 4 });
    defer res.deinit(testing.allocator);

    try testing.expect(res == .ok);
    try testing.expectEqual(@as(usize, 3), res.ok.items.len);
    try testing.expectEqual(@as(usize, 3), res.ok.included_refs.len);

    // m1 -> /orgs/acme/users/alice (.ok)
    try testing.expectEqualStrings("/orgs/acme/users/alice", res.ok.included_refs[0].path.bytes);
    try testing.expectEqual(RefStatus.ok, res.ok.included_refs[0].status);
    try testing.expectEqualStrings("Alice", res.ok.included_refs[0].record.?.payload.getField("name").string);

    // m2 -> /orgs/acme/users/bob (RLS-denied, masked as .not_found for CWE-203 parity with RefResolver)
    try testing.expectEqualStrings("/orgs/acme/users/bob", res.ok.included_refs[1].path.bytes);
    try testing.expectEqual(RefStatus.not_found, res.ok.included_refs[1].status);
    try testing.expect(res.ok.included_refs[1].record == null);

    // m3 -> /orgs/acme/users/missing (.not_found)
    try testing.expectEqualStrings("/orgs/acme/users/missing", res.ok.included_refs[2].path.bytes);
    try testing.expectEqual(RefStatus.not_found, res.ok.included_refs[2].status);
}

test "security.scatter_gather: RLS-empty list and count return revision 0 and include_refs enforces target budget" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(9292);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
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

    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try storage.LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "sg_sec_p1", .{});
    defer lsm1.close();
    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe1.deinit();

    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try storage.LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "sg_sec_p2", .{});
    defer lsm2.close();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe2.deinit();

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .security_version = 1, .authenticated = true };
    const bob = AuthContext{ .uid = "bob", .claims = empty_claims, .security_version = 1, .authenticated = true };

    // Seed private Alice docs on both partitions (rev > 0 on both)
    var ref_bufs: [ref_mod.max_included_targets + 1][48]u8 = undefined;
    var ref_vals: [ref_mod.max_included_targets + 1]Value = undefined;
    for (0..ref_mod.max_included_targets + 1) |i| {
        const s = try std.fmt.bufPrint(&ref_bufs[i], "/orgs/beta/posts/r{d:0>4}", .{i});
        ref_vals[i] = .{ .reference = try Path.parse(s) };
    }
    const d1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "links", .value = .{ .array = &ref_vals } },
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
    });
    defer d1.deinit(testing.allocator);
    (try pe1.mutate(.{
        .client_id = "alice",
        .mutation_id = "a1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/a1"),
        .payload = d1,
    }, alice)).deinit(testing.allocator);

    const d2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
    });
    defer d2.deinit(testing.allocator);
    (try pe2.mutate(.{
        .client_id = "alice",
        .mutation_id = "b1",
        .op = .set,
        .path = try Path.parse("/orgs/beta/posts/b1"),
        .payload = d2,
    }, alice)).deinit(testing.allocator);

    const targets = [_]PartitionTarget{
        .{ .partition_id = "acme", .storage_partition_id = "acme", .engine = &pe1 },
        .{ .partition_id = "beta", .storage_partition_id = "beta", .engine = &pe2 },
    };

    // 1. Bob's RLS-filtered empty list query returns revision 0 on sync_cursor AND all partition_cursors
    {
        const res = try ScatterGatherExecutor.executeTargets(testing.allocator, &targets, .{
            .collection_path = try Path.parse("/orgs/*/posts"),
            .limit = 10,
        }, bob, .{ .max_partitions = 2 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 0), res.ok.items.len);
        try testing.expectEqual(@as(u64, 0), res.ok.sync_cursor.revision);
        for (res.ok.sync_cursor.partition_cursors) |pc| {
            try testing.expectEqual(@as(u64, 0), pc.revision);
        }
    }

    // 2. Bob's RLS-filtered empty count_only query returns revision 0 on sync_cursor AND all partition_cursors
    {
        const res = try ScatterGatherExecutor.executeTargets(testing.allocator, &targets, .{
            .collection_path = try Path.parse("/orgs/*/posts"),
            .count_only = true,
        }, bob, .{ .max_partitions = 2 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 0), res.ok.count);
        try testing.expectEqual(@as(u64, 0), res.ok.sync_cursor.revision);
        for (res.ok.sync_cursor.partition_cursors) |pc| {
            try testing.expectEqual(@as(u64, 0), pc.revision);
        }
    }

    // 3. Scatter-gather include_refs exceeding max_included_targets returns clean `.query_too_expensive`
    {
        const res = try ScatterGatherExecutor.executeTargets(testing.allocator, &targets, .{
            .collection_path = try Path.parse("/orgs/*/posts"),
            .limit = 1,
            .include_refs = &.{"links"},
        }, alice, .{ .max_partitions = 2 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .err);
        try testing.expectEqual(ErrorCode.query_too_expensive, res.err.code);
    }
}

test "ScatterGatherExecutor executeCluster unscoped collection_group and wildcard over split partition finds all records" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");

    var rng = io_mod.Rng.init(8088);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "cg_posts_score",
        .collection_pattern = "**/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
        .collection_group = true,
    });
    try schemas.addIndex(.{
        .id = 2,
        .name = "posts_score",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var sim_storages: [3]io_mod.SimStorageIO = undefined;
    var node_rngs: [3]io_mod.Rng = undefined;
    for (0..3) |i| {
        node_rngs[i] = io_mod.Rng.init(900 + i);
        sim_storages[i] = io_mod.SimStorageIO.init(testing.allocator, &node_rngs[i], .{});
    }
    defer for (&sim_storages) |*s| s.deinit();

    var cluster = consensus.MultiRaftCluster.init(
        testing.allocator,
        &clock,
        sim_net.networkIO(),
        &boundaries,
        &schemas,
        &rls,
    );
    defer cluster.deinit();

    for (0..3) |i| {
        _ = try cluster.addNode(@intCast(i + 1), sim_storages[i].storageIO(), &node_rngs[i]);
    }

    const reps = [_]io_mod.NodeId{ 1, 2, 3 };
    try cluster.createPartitionGroup("acme", "acme", "grp_acme", &reps, .{ .auto_compact_threshold = 0 });
    try cluster.createPartitionGroup("beta", "beta", "grp_beta", &reps, .{ .auto_compact_threshold = 0 });
    try testing.expect(try cluster.waitForAllLeaders(200, 5));

    // Seed 6 posts in "acme" (so split children both get records) and 2 posts in "beta"
    for (1..7) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "acme-p{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(i * 10) } },
        });
        defer doc.deinit(testing.allocator);
        (try cluster.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null, 8)).deinit(testing.allocator);
    }
    for (1..3) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/beta/posts/b{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "beta-b{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = @intCast(100 + i) } },
        });
        defer doc.deinit(testing.allocator);
        (try cluster.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null, 8)).deinit(testing.allocator);
    }

    // Split "acme" into "acme#s0" and "acme#s1" (both store records under parent storage_partition_id "acme")
    const split_out = try cluster.splitPartitionGroup(
        "acme",
        .{ .partition_id = "acme#s0", .group_id = "grp_acme_s0", .replica_nodes = &reps },
        .{ .partition_id = "acme#s1", .group_id = "grp_acme_s1", .replica_nodes = &reps },
        null,
        null,
        false,
    );
    defer split_out.deinit(testing.allocator);
    try testing.expect(split_out.child_a_records > 0 and split_out.child_b_records > 0);

    // 1. Unscoped collection_group query across split "acme" + unsplit "beta" MUST find all 8 records!
    {
        const res = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, .{
            .collection_path = Path.root,
            .collection_group = .{ .collection_id = "posts", .scope_prefix = null },
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 20,
        }, null, .{ .max_partitions = 8 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 8), res.ok.items.len);
        try testing.expectEqual(@as(i64, 102), res.ok.items[0].payload.getField("score").int64);
        try testing.expectEqual(@as(i64, 10), res.ok.items[7].payload.getField("score").int64);
    }

    // 2. Wildcard query "/orgs/*/posts" across split "acme" + unsplit "beta" MUST also find all 8 records!
    {
        const res = try ScatterGatherExecutor.executeCluster(testing.allocator, &cluster, .{
            .collection_path = try Path.parse("/orgs/*/posts"),
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 20,
        }, null, .{ .max_partitions = 8 });
        defer res.deinit(testing.allocator);
        try testing.expect(res == .ok);
        try testing.expectEqual(@as(usize, 8), res.ok.items.len);
    }
}
