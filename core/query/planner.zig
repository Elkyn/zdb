const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const ast_mod = @import("ast.zig");
const budgets_mod = @import("budgets.zig");
const explain_mod = @import("explain.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const BoundaryRegistry = model.BoundaryRegistry;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const SortDirection = model.SortDirection;
const storage_codec = codec.storage_codec;
const IndexManager = partition.IndexManager;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MembershipLookup = security.MembershipLookup;
const PredicateOp = security.PredicateOp;

pub const QueryAst = ast_mod.QueryAst;
pub const FilterNode = ast_mod.FilterNode;
pub const FilterOp = ast_mod.FilterOp;
pub const QueryFilter = ast_mod.QueryFilter;
pub const QueryOrderBy = ast_mod.QueryOrderBy;
pub const PageCursor = ast_mod.PageCursor;
pub const FulltextQuery = ast_mod.FulltextQuery;
pub const FulltextMatchMode = ast_mod.FulltextMatchMode;
pub const VectorQuery = ast_mod.VectorQuery;
pub const VectorMetric = ast_mod.VectorMetric;
pub const CostBudget = budgets_mod.CostBudget;
pub const SuggestedIndex = budgets_mod.SuggestedIndex;
pub const PlanKind = explain_mod.PlanKind;

pub const OwnedFulltextQuery = struct {
    field: ?[]u8 = null,
    text: []u8,
    match_mode: FulltextMatchMode = .all_terms,

    pub fn fromQuery(allocator: Allocator, q: FulltextQuery) Allocator.Error!OwnedFulltextQuery {
        const f: ?[]u8 = if (q.field) |fld| (if (fld.len > 0) try allocator.dupe(u8, fld) else null) else null;
        errdefer if (f) |fld| allocator.free(fld);
        const t = try allocator.dupe(u8, q.text);
        return .{
            .field = f,
            .text = t,
            .match_mode = q.match_mode,
        };
    }

    pub fn deinit(self: OwnedFulltextQuery, allocator: Allocator) void {
        if (self.field) |f| allocator.free(f);
        allocator.free(self.text);
    }
};

pub const OwnedVectorQuery = struct {
    field: []u8,
    values: []f32,
    metric: VectorMetric = .cosine,
    ef_search: u16 = 0,
    max_distance: ?f32 = null,

    pub fn fromQuery(allocator: Allocator, q: VectorQuery) Allocator.Error!OwnedVectorQuery {
        const fld = try allocator.dupe(u8, q.field);
        errdefer allocator.free(fld);
        const vals = try allocator.dupe(f32, q.values);
        return .{
            .field = fld,
            .values = vals,
            .metric = q.metric,
            .ef_search = q.ef_search,
            .max_distance = q.max_distance,
        };
    }

    pub fn deinit(self: OwnedVectorQuery, allocator: Allocator) void {
        allocator.free(self.field);
        allocator.free(self.values);
    }
};

pub const ScanRange = struct {
    start_key: []u8,
    end_key: []u8,
    index_def: ?OwnedIndexMeta = null,
    branch_filters: []QueryFilter,

    pub fn deinit(self: ScanRange, allocator: Allocator) void {
        allocator.free(self.start_key);
        allocator.free(self.end_key);
        if (self.index_def) |id| id.deinit(allocator);
        for (self.branch_filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(self.branch_filters);
    }
};

pub const OwnedIndexMeta = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    kind: IndexKind,
    fields: []IndexField,

    pub fn fromDef(allocator: Allocator, def: IndexDef) Allocator.Error!OwnedIndexMeta {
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
        };
    }

    pub fn deinit(self: OwnedIndexMeta, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }

    pub fn asDef(self: *const OwnedIndexMeta) IndexDef {
        return .{
            .id = self.id,
            .name = self.name,
            .collection_pattern = self.collection_pattern,
            .kind = self.kind,
            .fields = self.fields,
            .state = .ready,
        };
    }
};

pub const PhysicalPlan = struct {
    partition_id: []u8,
    collection_path: Path,
    query_hash: u64,
    plan_kind: PlanKind,
    primary_index_id: ?u32 = null,
    primary_index_name: ?[]u8 = null,
    scan_ranges: []ScanRange,
    order_by: []QueryOrderBy,
    needs_in_memory_sort: bool,
    limit: ?u32,
    shallow: bool,
    depth: ?u16,
    projection: [][]u8,
    count_only: bool,
    include_refs: [][]u8,
    apply_rls_residual: bool,
    estimated_cost: usize,
    used_unindexed_scan: bool = false,
    suggested_index: ?SuggestedIndex = null,
    fulltext: ?OwnedFulltextQuery = null,
    vector: ?OwnedVectorQuery = null,

    pub fn deinit(self: PhysicalPlan, allocator: Allocator) void {
        allocator.free(self.partition_id);
        self.collection_path.deinit(allocator);
        if (self.primary_index_name) |n| allocator.free(n);
        for (self.scan_ranges) |sr| sr.deinit(allocator);
        allocator.free(self.scan_ranges);
        for (self.order_by) |ob| allocator.free(ob.field);
        allocator.free(self.order_by);
        for (self.projection) |p| allocator.free(p);
        allocator.free(self.projection);
        for (self.include_refs) |r| allocator.free(r);
        allocator.free(self.include_refs);
        if (self.suggested_index) |si| si.deinit(allocator);
        if (self.fulltext) |ft| ft.deinit(allocator);
        if (self.vector) |vq| vq.deinit(allocator);
    }
};

pub const PlanFailure = struct {
    code: ErrorCode,
    suggested_index: ?SuggestedIndex = null,
    message: []const u8 = "",

    pub fn deinit(self: PlanFailure, allocator: Allocator) void {
        if (self.suggested_index) |si| si.deinit(allocator);
        if (self.message.len > 0) allocator.free(self.message);
    }
};

pub const PlanOutcome = union(enum) {
    ok: PhysicalPlan,
    err: PlanFailure,

    pub fn deinit(self: PlanOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |p| p.deinit(allocator),
            .err => |f| f.deinit(allocator),
        }
    }
};

/// Deterministic Rule-Based Query Planner.
/// 1. Normalizes AST (`AND` flatten, `OR`/`IN` expansion capped at `max_or_branches = 32`)
/// 2. Injects mandatory RLS predicates via `RlsEngine.extractListPredicates` BEFORE `LIMIT`/pagination/count
/// 3. Selects compatible `READY` index ONLY (never `BUILDING` or `DROPPING`)
/// 4. Returns `INDEX_REQUIRED` with ready-to-apply `SuggestedIndex` if no compatible `READY` index exists
/// 5. Computes exact `(start_key, end_key)` bounds (`0x01` or `0x02`) + deterministic `path ASC` tie-breaker
pub const Planner = struct {
    pub fn plan(
        allocator: Allocator,
        ast: QueryAst,
        boundaries: *const BoundaryRegistry,
        index_mgr: *const IndexManager,
        rls: *const RlsEngine,
        auth: ?AuthContext,
        membership: ?MembershipLookup,
        budget: CostBudget,
    ) anyerror!PlanOutcome {
        return planWithFulltext(allocator, ast, boundaries, index_mgr, rls, auth, membership, budget, true);
    }

    pub fn planWithFulltext(
        allocator: Allocator,
        ast: QueryAst,
        boundaries: *const BoundaryRegistry,
        index_mgr: *const IndexManager,
        rls: *const RlsEngine,
        auth: ?AuthContext,
        membership: ?MembershipLookup,
        budget: CostBudget,
        has_fulltext_index: bool,
    ) anyerror!PlanOutcome {
        return planWithIndexes(allocator, ast, boundaries, index_mgr, rls, auth, membership, budget, has_fulltext_index, true);
    }

    pub fn planWithIndexes(
        allocator: Allocator,
        ast: QueryAst,
        boundaries: *const BoundaryRegistry,
        index_mgr: *const IndexManager,
        rls: *const RlsEngine,
        auth: ?AuthContext,
        membership: ?MembershipLookup,
        budget: CostBudget,
        has_fulltext_index: bool,
        has_vector_index: bool,
    ) anyerror!PlanOutcome {
        if (ast.filters.len > ast_mod.max_query_filters) {
            return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query filters exceed max_query_filters"),
            } };
        }
        if (ast.order_by.len > ast_mod.max_query_order_by) {
            return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query order_by exceeds max_query_order_by"),
            } };
        }
        if (ast.or_groups.len > ast_mod.max_query_or_groups) {
            return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query or_groups exceed max_query_or_groups"),
            } };
        }
        for (ast.or_groups) |grp| {
            if (grp.len > ast_mod.max_query_filters) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "query or_group filters exceed max_query_filters"),
                } };
            }
        }
        if (ast.include_refs.len > ast_mod.max_query_includes) {
            return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query include_refs exceed max_query_includes"),
            } };
        }
        if (ast.projection.len > ast_mod.max_query_projections) {
            return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query projection exceeds max_query_projections"),
            } };
        }
        var proj_bytes: usize = 0;
        for (ast.projection) |p| {
            proj_bytes = std.math.add(usize, proj_bytes, p.len) catch {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "query projection bytes exceed max_query_projection_bytes"),
                } };
            };
            if (proj_bytes > ast_mod.max_query_projection_bytes) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "query projection bytes exceed max_query_projection_bytes"),
                } };
            }
        }
        if (ast.fulltext) |ftq| {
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
        }
        if (ast.vector) |vq| {
            if (vq.field.len == 0 or vq.field.len > ast_mod.max_vector_field_bytes) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "vector field must be 1..256 bytes"),
                } };
            }
            if (vq.values.len == 0 or vq.values.len > ast_mod.max_vector_dimensions) {
                return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "vector dimensions must be 1..4096"),
                } };
            }
            for (vq.values) |v| {
                if (!std.math.isFinite(v)) {
                    return .{ .err = .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "vector query contains non-finite value (NaN/Inf)"),
                    } };
                }
            }
            if (vq.max_distance) |md| {
                if (!std.math.isFinite(md)) {
                    return .{ .err = .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "vector max_distance must be finite"),
                    } };
                }
            }
        }

        if (budget.max_partitions == 0) {
            return .{ .err = .{
                .code = .too_many_partitions,
                .message = try allocator.dupe(u8, "max_partitions budget is 0"),
            } };
        }

        // Check if collection_path spans a bucketed multi-partition boundary rule
        if (spansMultiplePartitions(boundaries, ast.collection_path, budget.max_partitions)) {
            return .{ .err = .{
                .code = .too_many_partitions,
                .message = try allocator.dupe(u8, "collection query spans multiple partitions"),
            } };
        }

        const partition_id = resolveCollectionPartition(allocator, boundaries, ast.collection_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NoMatchingBoundary => {
                if (ast.collection_path.isRoot() and budget.max_partitions <= 1) {
                    return .{ .err = .{
                        .code = .too_many_partitions,
                        .message = try allocator.dupe(u8, "root collection spans multiple partitions"),
                    } };
                }
                return .{ .err = .{
                    .code = .invalid_path,
                    .message = try allocator.dupe(u8, "no matching boundary for collection path"),
                } };
            },
            else => return .{ .err = .{
                .code = .invalid_path,
                .message = try allocator.dupe(u8, "invalid collection path"),
            } },
        };
        defer allocator.free(partition_id);

        // 1. Normalize AST (flatten AND, expand OR capped at max_or_branches)
        var branches: std.ArrayList(std.ArrayList(QueryFilter)) = .empty;
        defer deinitBranches(allocator, &branches);

        {
            const empty_branch: std.ArrayList(QueryFilter) = .empty;
            try branches.append(allocator, empty_branch);
        }

        for (ast.filters) |f| {
            if (!try appendFilterToAllBranches(allocator, &branches, f, budget.max_or_branches)) {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "IN/OR branch expansion exceeded max_or_branches"),
                } };
            }
        }
        if (ast.filter_tree) |tree| {
            if (!try expandNodeIntoBranches(allocator, &branches, tree, budget.max_or_branches)) {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "OR/IN expansion exceeded max_or_branches"),
                } };
            }
        }
        if (ast.or_groups.len > 0) {
            if (!try expandOrGroupsIntoBranches(allocator, &branches, ast.or_groups, budget.max_or_branches)) {
                return .{ .err = .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "OR group expansion exceeded max_or_branches"),
                } };
            }
        }

        // 2. Mandatory RLS injection BEFORE LIMIT, pagination, and count
        var apply_rls_residual = false;
        if (auth) |ctx| {
            const constraint = try rls.extractListPredicates(allocator, ast.collection_path, ctx, membership);
            defer constraint.deinit(allocator);

            if (!constraint.allowed) {
                return .{ .ok = try buildShortCircuitPlan(allocator, partition_id, ast) };
            }

            apply_rls_residual = true;
            for (constraint.predicates) |pred| {
                const qf = predicateToQueryFilter(pred);
                if (!try appendFilterToAllBranches(allocator, &branches, qf, budget.max_or_branches)) {
                    return .{ .err = .{
                        .code = .query_too_expensive,
                        .message = try allocator.dupe(u8, "RLS IN expansion exceeded max_or_branches"),
                    } };
                }
            }
        }

        // 3. Build scan ranges per normalized branch using READY indexes only
        var plan_transferred = false;
        var scan_ranges: std.ArrayList(ScanRange) = .empty;
        defer if (!plan_transferred) {
            for (scan_ranges.items) |sr| sr.deinit(allocator);
            scan_ranges.deinit(allocator);
        };

        var chosen_plan_kind: PlanKind = .primary_scan;
        var primary_idx_id: ?u32 = null;
        var primary_idx_name: ?[]u8 = null;
        defer if (!plan_transferred) {
            if (primary_idx_name) |n| allocator.free(n);
        };
        var needs_sort = false;
        var used_unindexed_scan = false;
        var plan_suggested: ?SuggestedIndex = null;
        defer if (!plan_transferred) {
            if (plan_suggested) |si| si.deinit(allocator);
        };
        var plan_fulltext: ?OwnedFulltextQuery = null;
        defer if (!plan_transferred) {
            if (plan_fulltext) |ft| ft.deinit(allocator);
        };
        var plan_vector: ?OwnedVectorQuery = null;
        defer if (!plan_transferred) {
            if (plan_vector) |vq| vq.deinit(allocator);
        };

        if (ast.vector) |vq| {
            plan_vector = try OwnedVectorQuery.fromQuery(allocator, vq);
            if (ast.fulltext) |ftq| {
                plan_fulltext = try OwnedFulltextQuery.fromQuery(allocator, ftq);
            }
            const vec_idx = if (has_vector_index)
                selectReadyVectorIndex(index_mgr, ast.collection_path, vq)
            else
                null;
            if (vec_idx) |vdef| {
                chosen_plan_kind = .vector_index_scan;
                primary_idx_id = vdef.id;
                primary_idx_name = try allocator.dupe(u8, vdef.name);
            } else if (budget.unindexed_scan_threshold > 0) {
                chosen_plan_kind = .primary_scan;
                used_unindexed_scan = true;
                plan_suggested = try buildVectorSuggestedIndex(allocator, boundaries, ast.collection_path, vq);
            } else {
                const suggested = try buildVectorSuggestedIndex(allocator, boundaries, ast.collection_path, vq);
                return .{ .err = .{
                    .code = .index_required,
                    .suggested_index = suggested,
                    .message = try allocator.dupe(u8, "no compatible READY vector index found for query"),
                } };
            }

            for (branches.items) |branch| {
                const range = try storage_codec.encodeRecordPrefixRange(allocator, partition_id, ast.collection_path);
                errdefer range.deinit(allocator);
                const cloned_filters = try cloneFilters(allocator, branch.items);
                try scan_ranges.append(allocator, .{
                    .start_key = range.start,
                    .end_key = range.end,
                    .index_def = null,
                    .branch_filters = cloned_filters,
                });
            }
            if (ast.order_by.len > 0) {
                needs_sort = true;
            }
        } else if (ast.fulltext) |ftq| {
            plan_fulltext = try OwnedFulltextQuery.fromQuery(allocator, ftq);
            const ft_idx = if (has_fulltext_index)
                selectReadyFulltextIndex(index_mgr, ast.collection_path, ftq.field)
            else
                null;
            if (ft_idx) |fdef| {
                chosen_plan_kind = .fulltext_index_scan;
                primary_idx_id = fdef.id;
                primary_idx_name = try allocator.dupe(u8, fdef.name);
            } else if (budget.unindexed_scan_threshold > 0) {
                chosen_plan_kind = .primary_scan;
                used_unindexed_scan = true;
                plan_suggested = try buildFulltextSuggestedIndex(allocator, boundaries, ast.collection_path, ftq);
            } else {
                const suggested = try buildFulltextSuggestedIndex(allocator, boundaries, ast.collection_path, ftq);
                return .{ .err = .{
                    .code = .index_required,
                    .suggested_index = suggested,
                    .message = try allocator.dupe(u8, "no compatible READY fulltext index found for query"),
                } };
            }

            for (branches.items) |branch| {
                const range = try storage_codec.encodeRecordPrefixRange(allocator, partition_id, ast.collection_path);
                errdefer range.deinit(allocator);
                const cloned_filters = try cloneFilters(allocator, branch.items);
                try scan_ranges.append(allocator, .{
                    .start_key = range.start,
                    .end_key = range.end,
                    .index_def = null,
                    .branch_filters = cloned_filters,
                });
            }
            if (hasNonPathAscOrderBy(ast.order_by)) {
                needs_sort = true;
            }
        } else {
            for (branches.items) |branch| {
                const needs_secondary = requiresSecondaryIndex(branch.items, ast.order_by);
                if (!needs_secondary) {
                    const range = try storage_codec.encodeRecordPrefixRange(allocator, partition_id, ast.collection_path);
                    errdefer range.deinit(allocator);
                    const cloned_filters = try cloneFilters(allocator, branch.items);
                    try scan_ranges.append(allocator, .{
                        .start_key = range.start,
                        .end_key = range.end,
                        .index_def = null,
                        .branch_filters = cloned_filters,
                    });
                    continue;
                }

                const candidate = selectBestReadyIndex(index_mgr, ast.collection_path, branch.items, ast.order_by);
                if (candidate == null) {
                    if (budget.unindexed_scan_threshold > 0) {
                        used_unindexed_scan = true;
                        if (plan_suggested == null) {
                            plan_suggested = try buildSuggestedIndex(allocator, boundaries, ast.collection_path, branch.items, ast.order_by);
                        }
                        const range = try storage_codec.encodeRecordPrefixRange(allocator, partition_id, ast.collection_path);
                        errdefer range.deinit(allocator);
                        const cloned_filters = try cloneFilters(allocator, branch.items);
                        errdefer {
                            for (cloned_filters) |cf| {
                                allocator.free(cf.field);
                                cf.value.deinit(allocator);
                            }
                            allocator.free(cloned_filters);
                        }
                        try scan_ranges.append(allocator, .{
                            .start_key = range.start,
                            .end_key = range.end,
                            .index_def = null,
                            .branch_filters = cloned_filters,
                        });
                        if (hasNonPathAscOrderBy(ast.order_by)) needs_sort = true;
                        continue;
                    }

                    // Fail fast with INDEX_REQUIRED + SuggestedIndex
                    const suggested = try buildSuggestedIndex(allocator, boundaries, ast.collection_path, branch.items, ast.order_by);
                    errdefer suggested.deinit(allocator);
                    const msg = try allocator.dupe(u8, "no compatible READY index found for query");
                    return .{ .err = .{
                        .code = .index_required,
                        .suggested_index = suggested,
                        .message = msg,
                    } };
                }

                const sel = candidate.?;
                const idx_def = sel.def;

                if (primary_idx_id == null) {
                    primary_idx_id = idx_def.id;
                    primary_idx_name = try allocator.dupe(u8, idx_def.name);
                }

                if (idx_def.kind == .array_contains) {
                    chosen_plan_kind = if (branches.items.len > 1) .multi_range_index_scan else .array_index_scan;
                    if (ast.order_by.len > 0) needs_sort = true;
                    const target_val = findArrayContainsValue(branch.items, idx_def.fields[0].name).?;
                    const bounds = try buildSinglePrefixBounds(
                        allocator,
                        partition_id,
                        idx_def.id,
                        &.{.{ .value = target_val, .direction = idx_def.fields[0].direction }},
                    );
                    errdefer bounds.deinit(allocator);
                    const meta = try OwnedIndexMeta.fromDef(allocator, idx_def);
                    errdefer meta.deinit(allocator);
                    const cloned_filters = try cloneFilters(allocator, branch.items);
                    try scan_ranges.append(allocator, .{
                        .start_key = bounds.start,
                        .end_key = bounds.end,
                        .index_def = meta,
                        .branch_filters = cloned_filters,
                    });
                    continue;
                }

                // Scalar / composite index: expand any IN filter in equality prefix (up to max_or_branches)
                const added = try appendScalarIndexRanges(
                    allocator,
                    &scan_ranges,
                    partition_id,
                    idx_def,
                    sel.eq_len,
                    sel.in_field_idx,
                    branch.items,
                    budget.max_or_branches,
                );
                if (!added) {
                    return .{ .err = .{
                        .code = .query_too_expensive,
                        .message = try allocator.dupe(u8, "index IN expansion exceeded max_or_branches"),
                    } };
                }

                if (scan_ranges.items.len > budget.max_or_branches) {
                    return .{ .err = .{
                        .code = .query_too_expensive,
                        .message = try allocator.dupe(u8, "total index scan ranges exceeded max_or_branches"),
                    } };
                }

                if (scan_ranges.items.len > 1) {
                    chosen_plan_kind = .multi_range_index_scan;
                    needs_sort = true;
                } else {
                    chosen_plan_kind = .index_scan;
                    if (!sel.preserves_order) needs_sort = true;
                }
            }
        }

        if (scan_ranges.items.len > 1 and chosen_plan_kind != .fulltext_index_scan and chosen_plan_kind != .vector_index_scan) {
            needs_sort = true;
        }

        const qhash = ast_mod.queryHash(ast);
        const est_cost: usize = if (ast.limit) |lim|
            @min(@as(usize, lim) * @max(@as(usize, 1), scan_ranges.items.len), budget.max_scan_records)
        else
            budget.max_scan_records;

        const owned_ranges = try scan_ranges.toOwnedSlice(allocator);
        errdefer {
            for (owned_ranges) |sr| sr.deinit(allocator);
            allocator.free(owned_ranges);
        }
        const owned_ob = try cloneOrderBy(allocator, ast.order_by);
        errdefer {
            for (owned_ob) |ob| allocator.free(ob.field);
            allocator.free(owned_ob);
        }
        const owned_proj = try cloneStrings(allocator, ast.projection);
        errdefer {
            for (owned_proj) |p| allocator.free(p);
            allocator.free(owned_proj);
        }
        const owned_refs = try cloneStrings(allocator, ast.include_refs);
        errdefer {
            for (owned_refs) |r| allocator.free(r);
            allocator.free(owned_refs);
        }
        const pid_dup = try allocator.dupe(u8, partition_id);
        errdefer allocator.free(pid_dup);
        const path_dup = try ast.collection_path.clone(allocator);

        plan_transferred = true;
        return .{ .ok = .{
            .partition_id = pid_dup,
            .collection_path = path_dup,
            .query_hash = qhash,
            .plan_kind = chosen_plan_kind,
            .primary_index_id = primary_idx_id,
            .primary_index_name = primary_idx_name,
            .scan_ranges = owned_ranges,
            .order_by = owned_ob,
            .needs_in_memory_sort = needs_sort,
            .limit = ast.limit,
            .shallow = ast.shallow,
            .depth = ast.depth,
            .projection = owned_proj,
            .count_only = ast.count_only,
            .include_refs = owned_refs,
            .apply_rls_residual = apply_rls_residual,
            .estimated_cost = est_cost,
            .used_unindexed_scan = used_unindexed_scan,
            .suggested_index = plan_suggested,
            .fulltext = plan_fulltext,
            .vector = plan_vector,
        } };
    }
};

fn buildShortCircuitPlan(allocator: Allocator, partition_id: []const u8, ast: QueryAst) Allocator.Error!PhysicalPlan {
    return .{
        .partition_id = try allocator.dupe(u8, partition_id),
        .collection_path = try ast.collection_path.clone(allocator),
        .query_hash = ast_mod.queryHash(ast),
        .plan_kind = .short_circuit_denied,
        .primary_index_id = null,
        .primary_index_name = null,
        .scan_ranges = try allocator.alloc(ScanRange, 0),
        .order_by = try cloneOrderBy(allocator, ast.order_by),
        .needs_in_memory_sort = false,
        .limit = ast.limit,
        .shallow = ast.shallow,
        .depth = ast.depth,
        .projection = try cloneStrings(allocator, ast.projection),
        .count_only = ast.count_only,
        .include_refs = try cloneStrings(allocator, ast.include_refs),
        .apply_rls_residual = false,
        .estimated_cost = 0,
    };
}

fn spansMultiplePartitions(boundaries: *const BoundaryRegistry, collection_path: Path, max_partitions: usize) bool {
    for (boundaries.rules.items) |rule| {
        if (rule.bucket_var == null or rule.bucket_count <= 1) continue;
        if (matchCollectionPrefix(rule.pattern, collection_path)) {
            if (rule.bucket_count > max_partitions) return true;
        }
    }
    return false;
}

fn resolveCollectionPartition(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
) ![]u8 {
    return boundaries.resolveCollectionPartition(allocator, collection_path);
}

pub fn matchCollectionPrefix(pattern: []const u8, collection_path: Path) bool {
    if (pattern.len < 2 or pattern[0] != '/') return false;
    var pat_segs: [model.path.max_depth][]const u8 = undefined;
    var pat_len: usize = 0;
    var pat_it = std.mem.splitScalar(u8, pattern[1..], '/');
    while (pat_it.next()) |s| {
        if (pat_len >= model.path.max_depth) return false;
        pat_segs[pat_len] = s;
        pat_len += 1;
    }
    if (pat_len < 2) return false;
    const last_seg = pat_segs[pat_len - 1];
    if (last_seg.len == 0 or last_seg[0] != '$') return false;

    var col_segs: [model.path.max_depth][]const u8 = undefined;
    var col_len: usize = 0;
    var col_it = collection_path.segments();
    while (col_it.next()) |s| {
        if (col_len >= model.path.max_depth) return false;
        col_segs[col_len] = s;
        col_len += 1;
    }
    if (col_len != pat_len - 1) return false;

    for (0..col_len) |i| {
        const ps = pat_segs[i];
        if (ps.len > 0 and ps[0] == '$') continue;
        if (std.mem.eql(u8, ps, "*")) continue;
        if (!std.mem.eql(u8, ps, col_segs[i])) return false;
    }
    return true;
}

fn hasNonPathAscOrderBy(order_by: []const QueryOrderBy) bool {
    for (order_by) |ob| {
        if (!std.mem.eql(u8, ob.field, "__path__") or ob.direction != .asc) return true;
    }
    return false;
}

fn requiresSecondaryIndex(filters: []const QueryFilter, order_by: []const QueryOrderBy) bool {
    for (filters) |f| {
        if (!std.mem.eql(u8, f.field, "__path__")) return true;
    }
    return hasNonPathAscOrderBy(order_by);
}

fn selectReadyFulltextIndex(
    index_mgr: *const IndexManager,
    collection_path: Path,
    target_field: ?[]const u8,
) ?IndexDef {
    var best: ?IndexDef = null;
    for (index_mgr.indexes.items) |*owned| {
        if (owned.state != .ready or owned.kind != .fulltext) continue;
        const def = owned.asView();
        if (!matchCollectionPrefix(def.collection_pattern, collection_path) and
            !BoundaryRegistry.matchPatternExact(def.collection_pattern, collection_path))
        {
            continue;
        }
        if (target_field) |tf| {
            if (tf.len > 0 and def.fields.len > 0) {
                var field_covered = false;
                for (def.fields) |f| {
                    if (std.mem.eql(u8, f.name, tf)) {
                        field_covered = true;
                        break;
                    }
                }
                if (!field_covered) continue;
            }
        }
        if (best == null or def.id < best.?.id) {
            best = def;
        }
    }
    return best;
}

fn buildFulltextSuggestedIndex(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
    ftq: FulltextQuery,
) Allocator.Error!SuggestedIndex {
    var col_pat: ?[]const u8 = null;
    for (boundaries.rules.items) |rule| {
        if (matchCollectionPrefix(rule.pattern, collection_path) or
            BoundaryRegistry.matchPatternExact(rule.pattern, collection_path))
        {
            col_pat = rule.pattern;
            break;
        }
    }
    const pattern = if (col_pat) |p|
        try allocator.dupe(u8, p)
    else
        try std.fmt.allocPrint(allocator, "{s}/$docId", .{collection_path.bytes});
    errdefer allocator.free(pattern);

    if (ftq.field) |fld| {
        if (fld.len > 0) {
            const fname = try allocator.dupe(u8, fld);
            errdefer allocator.free(fname);
            const fields = try allocator.alloc(IndexField, 1);
            fields[0] = .{ .name = fname, .direction = .asc };
            const name = try std.fmt.allocPrint(allocator, "idx_{s}_fulltext", .{fld});
            return .{
                .name = name,
                .collection_pattern = pattern,
                .kind = .fulltext,
                .fields = fields,
            };
        }
    }

    const fields = try allocator.alloc(IndexField, 0);
    errdefer allocator.free(fields);
    const name = try allocator.dupe(u8, "idx_fulltext");
    return .{
        .name = name,
        .collection_pattern = pattern,
        .kind = .fulltext,
        .fields = fields,
    };
}

const IndexCandidate = struct {
    def: IndexDef,
    eq_len: usize,
    in_field_idx: ?usize,
    preserves_order: bool,
    score: usize,
};

fn selectReadyVectorIndex(
    index_mgr: *const IndexManager,
    collection_path: Path,
    vq: VectorQuery,
) ?IndexDef {
    var best: ?IndexDef = null;
    for (index_mgr.indexes.items) |*owned| {
        if (owned.state != .ready or owned.kind != .vector) continue;
        if (owned.fields.len != 1 or !std.mem.eql(u8, owned.fields[0].name, vq.field)) continue;
        if (owned.vector_dims != vq.values.len or owned.vector_metric != vq.metric) continue;
        const def = owned.asView();
        if (!matchCollectionPrefix(def.collection_pattern, collection_path) and
            !BoundaryRegistry.matchPatternExact(def.collection_pattern, collection_path))
        {
            continue;
        }
        if (best == null or def.id < best.?.id) {
            best = def;
        }
    }
    return best;
}

fn buildVectorSuggestedIndex(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
    vq: VectorQuery,
) Allocator.Error!SuggestedIndex {
    var col_pat: ?[]const u8 = null;
    for (boundaries.rules.items) |rule| {
        if (matchCollectionPrefix(rule.pattern, collection_path) or
            BoundaryRegistry.matchPatternExact(rule.pattern, collection_path))
        {
            col_pat = rule.pattern;
            break;
        }
    }
    const pattern = if (col_pat) |p|
        try allocator.dupe(u8, p)
    else
        try std.fmt.allocPrint(allocator, "{s}/$docId", .{collection_path.bytes});
    errdefer allocator.free(pattern);

    const fname = try allocator.dupe(u8, vq.field);
    errdefer allocator.free(fname);
    const fields = try allocator.alloc(IndexField, 1);
    errdefer allocator.free(fields);
    fields[0] = .{ .name = fname, .direction = .asc };
    const name = try std.fmt.allocPrint(allocator, "idx_{s}_vector", .{vq.field});
    return .{
        .name = name,
        .collection_pattern = pattern,
        .kind = .vector,
        .fields = fields,
        .vector_dims = @intCast(vq.values.len),
        .vector_metric = vq.metric,
    };
}

fn selectBestReadyIndex(
    index_mgr: *const IndexManager,
    collection_path: Path,
    filters: []const QueryFilter,
    order_by: []const QueryOrderBy,
) ?IndexCandidate {
    var best: ?IndexCandidate = null;

    for (index_mgr.indexes.items) |*owned| {
        // STRICT invariant: ONLY READY indexes may ever be selected!
        if (owned.state != .ready) continue;
        if (owned.kind == .fulltext or owned.kind == .vector) continue;

        const def = owned.asView();
        if (!matchCollectionPrefix(def.collection_pattern, collection_path) and
            !BoundaryRegistry.matchPatternExact(def.collection_pattern, collection_path))
        {
            continue;
        }

        const cand = evaluateIndexCompatibility(def, filters, order_by) orelse continue;
        if (best) |b| {
            if (cand.score > b.score or (cand.score == b.score and cand.def.id < b.def.id)) {
                best = cand;
            }
        } else {
            best = cand;
        }
    }
    return best;
}

fn evaluateIndexCompatibility(
    def: IndexDef,
    filters: []const QueryFilter,
    order_by: []const QueryOrderBy,
) ?IndexCandidate {
    if (def.kind == .array_contains) {
        if (def.fields.len == 0) return null;
        if (findArrayContainsValue(filters, def.fields[0].name) == null) return null;
        return .{
            .def = def,
            .eq_len = 0,
            .in_field_idx = null,
            .preserves_order = order_by.len == 0,
            .score = 150,
        };
    }

    // Scalar or composite index
    var eq_len: usize = 0;
    var in_field_idx: ?usize = null;
    var exact_eq_fields: usize = 0;

    for (def.fields, 0..) |idx_f, i| {
        if (hasFilterOp(filters, idx_f.name, .eq)) {
            eq_len += 1;
            exact_eq_fields += 1;
        } else if (in_field_idx == null and hasValidInFilter(filters, idx_f.name)) {
            eq_len += 1;
            in_field_idx = i;
        } else {
            break;
        }
    }

    // Check if the field at `eq_len` matches range (<, <=, >, >=) or !=
    var range_matched: usize = 0;
    var ne_matched: usize = 0;
    if (eq_len < def.fields.len) {
        const rf = def.fields[eq_len].name;
        if (hasRangeFilter(filters, rf)) {
            range_matched = 1;
        } else if (hasFilterOp(filters, rf, .ne)) {
            ne_matched = 1;
        }
    }

    // Check order_by compatibility: remaining non-constant order_by items must match idx.fields[eq_len..]
    var ob_idx: usize = 0;
    var idx_pos: usize = eq_len;
    while (ob_idx < order_by.len) : (ob_idx += 1) {
        const ob = order_by[ob_idx];
        if (std.mem.eql(u8, ob.field, "__path__") and ob.direction == .asc) {
            // path ASC is always the implicit tie-breaker at the end
            break;
        }
        // If this order_by field is fixed to a single constant value by ==, it's a no-op for ordering
        if (isExactEqBound(def.fields[0..eq_len], filters, ob.field)) {
            continue;
        }
        if (idx_pos >= def.fields.len) return null;
        if (!std.mem.eql(u8, def.fields[idx_pos].name, ob.field)) return null;
        if (def.fields[idx_pos].direction != ob.direction) return null;
        idx_pos += 1;
    }

    // Require the index to actually serve at least one filter or order_by
    if (eq_len == 0 and range_matched == 0 and ne_matched == 0 and order_by.len == 0) {
        return null;
    }
    if (order_by.len == 0 and eq_len == 0 and range_matched == 0 and ne_matched == 0) {
        return null;
    }

    const preserves_order = (in_field_idx == null) and (idx_pos == def.fields.len);

    // Score: prefer more equality matches, then range match, then order_by match, then order-preserving, then fewer unused fields
    const order_bonus: usize = if (order_by.len > 0) 50 else 0;
    const preserve_bonus: usize = if (preserves_order) 25 else 0;
    const score = (exact_eq_fields * 100) + (if (in_field_idx != null) @as(usize, 60) else 0) +
        (range_matched * 40) + (ne_matched * 20) + order_bonus + preserve_bonus + (16 -| def.fields.len);

    return .{
        .def = def,
        .eq_len = eq_len,
        .in_field_idx = in_field_idx,
        .preserves_order = preserves_order,
        .score = score,
    };
}

fn isExactEqBound(eq_fields: []const IndexField, filters: []const QueryFilter, field_name: []const u8) bool {
    for (eq_fields) |f| {
        if (std.mem.eql(u8, f.name, field_name) and hasFilterOp(filters, field_name, .eq)) return true;
    }
    return false;
}

fn hasFilterOp(filters: []const QueryFilter, field: []const u8, op: FilterOp) bool {
    for (filters) |f| {
        if (f.op == op and std.mem.eql(u8, f.field, field)) return true;
    }
    return false;
}

fn hasValidInFilter(filters: []const QueryFilter, field: []const u8) bool {
    for (filters) |f| {
        if (f.op == .in and std.mem.eql(u8, f.field, field) and f.value == .array) return true;
    }
    return false;
}

fn hasRangeFilter(filters: []const QueryFilter, field: []const u8) bool {
    for (filters) |f| {
        if (std.mem.eql(u8, f.field, field)) {
            switch (f.op) {
                .lt, .le, .gt, .ge => return true,
                else => {},
            }
        }
    }
    return false;
}

fn findArrayContainsValue(filters: []const QueryFilter, field: []const u8) ?Value {
    for (filters) |f| {
        if (f.op == .array_contains and std.mem.eql(u8, f.field, field)) return f.value;
    }
    return null;
}

fn findFilterValue(filters: []const QueryFilter, field: []const u8, op: FilterOp) ?Value {
    for (filters) |f| {
        if (f.op == op and std.mem.eql(u8, f.field, field)) return f.value;
    }
    return null;
}

fn appendScalarIndexRanges(
    allocator: Allocator,
    scan_ranges: *std.ArrayList(ScanRange),
    partition_id: []const u8,
    idx_def: IndexDef,
    eq_len: usize,
    in_field_idx: ?usize,
    filters: []const QueryFilter,
    max_or_branches: usize,
) anyerror!bool {
    const in_values: []const Value = if (in_field_idx) |ifi| blk: {
        const fv = findFilterValue(filters, idx_def.fields[ifi].name, .in) orelse return false;
        if (fv != .array) return false;
        if (fv.array.len > max_or_branches) return false;
        break :blk fv.array;
    } else &.{.absent};

    if (in_field_idx != null and in_values.len == 0) {
        // `IN []` matches nothing -> 0 scan ranges
        return true;
    }

    for (in_values) |in_val| {
        // Build equality prefix components
        var comps = try allocator.alloc(storage_codec.IndexKeyComponent, eq_len);
        defer allocator.free(comps);

        for (0..eq_len) |i| {
            const fname = idx_def.fields[i].name;
            const dir = idx_def.fields[i].direction;
            if (in_field_idx != null and in_field_idx.? == i) {
                comps[i] = .{ .value = in_val, .direction = dir };
            } else {
                const v = findFilterValue(filters, fname, .eq) orelse return false;
                comps[i] = .{ .value = v, .direction = dir };
            }
        }

        // Check range bound at `eq_len`
        const bounds = if (eq_len < idx_def.fields.len)
            try buildPrefixWithRangeBounds(allocator, partition_id, idx_def.id, comps, idx_def.fields[eq_len], filters)
        else
            try buildSinglePrefixBounds(allocator, partition_id, idx_def.id, comps);
        errdefer bounds.deinit(allocator);

        const meta = try OwnedIndexMeta.fromDef(allocator, idx_def);
        errdefer meta.deinit(allocator);
        const cloned_filters = try cloneFilters(allocator, filters);

        try scan_ranges.append(allocator, .{
            .start_key = bounds.start,
            .end_key = bounds.end,
            .index_def = meta,
            .branch_filters = cloned_filters,
        });
    }

    return true;
}

const KeyBounds = struct {
    start: []u8,
    end: []u8,

    fn deinit(self: KeyBounds, allocator: Allocator) void {
        allocator.free(self.start);
        allocator.free(self.end);
    }
};

fn buildPrefixHeader(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    partition_id: []const u8,
    index_id: u32,
    comps: []const storage_codec.IndexKeyComponent,
) anyerror!void {
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.index));
    try storage_codec.encodeBytes(buf, allocator, partition_id);
    try storage_codec.encodeU32Be(buf, allocator, index_id);
    for (comps) |c| {
        try storage_codec.encodeKeyValueDirected(buf, allocator, c.value, c.direction);
    }
}

fn buildSinglePrefixBounds(
    allocator: Allocator,
    partition_id: []const u8,
    index_id: u32,
    comps: []const storage_codec.IndexKeyComponent,
) anyerror!KeyBounds {
    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try buildPrefixHeader(&start, allocator, partition_id, index_id, comps);

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try end.appendSlice(allocator, start.items);
    try end.append(allocator, 0xFF);

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn buildPrefixWithRangeBounds(
    allocator: Allocator,
    partition_id: []const u8,
    index_id: u32,
    eq_comps: []const storage_codec.IndexKeyComponent,
    range_field: IndexField,
    filters: []const QueryFilter,
) anyerror!KeyBounds {
    var prefix: std.ArrayList(u8) = .empty;
    defer prefix.deinit(allocator);
    try buildPrefixHeader(&prefix, allocator, partition_id, index_id, eq_comps);

    var lower_val: ?Value = null;
    var lower_inc: bool = false;
    var upper_val: ?Value = null;
    var upper_inc: bool = false;

    for (filters) |f| {
        if (!std.mem.eql(u8, f.field, range_field.name)) continue;
        switch (f.op) {
            .gt => {
                if (lower_val == null or Value.compare(f.value, lower_val.?) == .gt or
                    (Value.compare(f.value, lower_val.?) == .eq and lower_inc))
                {
                    lower_val = f.value;
                    lower_inc = false;
                }
            },
            .ge => {
                if (lower_val == null or Value.compare(f.value, lower_val.?) == .gt) {
                    lower_val = f.value;
                    lower_inc = true;
                }
            },
            .lt => {
                if (upper_val == null or Value.compare(f.value, upper_val.?) == .lt or
                    (Value.compare(f.value, upper_val.?) == .eq and upper_inc))
                {
                    upper_val = f.value;
                    upper_inc = false;
                }
            },
            .le => {
                if (upper_val == null or Value.compare(f.value, upper_val.?) == .lt) {
                    upper_val = f.value;
                    upper_inc = true;
                }
            },
            else => {},
        }
    }

    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try start.appendSlice(allocator, prefix.items);

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try end.appendSlice(allocator, prefix.items);

    if (range_field.direction == .asc) {
        if (lower_val) |lv| {
            try storage_codec.encodeKeyValueDirected(&start, allocator, lv, .asc);
            if (!lower_inc) try start.append(allocator, 0xFF);
        }
        if (upper_val) |uv| {
            try storage_codec.encodeKeyValueDirected(&end, allocator, uv, .asc);
            if (upper_inc) try end.append(allocator, 0xFF);
        } else {
            try end.append(allocator, 0xFF);
        }
    } else {
        // DESC reverses byte order: logical upper bound -> byte start, logical lower bound -> byte end
        if (upper_val) |uv| {
            try storage_codec.encodeKeyValueDirected(&start, allocator, uv, .desc);
            if (!upper_inc) try start.append(allocator, 0xFF);
        }
        if (lower_val) |lv| {
            try storage_codec.encodeKeyValueDirected(&end, allocator, lv, .desc);
            if (lower_inc) try end.append(allocator, 0xFF);
        } else {
            try end.append(allocator, 0xFF);
        }
    }

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn buildSuggestedIndex(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
    filters: []const QueryFilter,
    order_by: []const QueryOrderBy,
) Allocator.Error!SuggestedIndex {
    // Derive collection pattern
    var col_pat: ?[]const u8 = null;
    for (boundaries.rules.items) |rule| {
        if (matchCollectionPrefix(rule.pattern, collection_path) or
            BoundaryRegistry.matchPatternExact(rule.pattern, collection_path))
        {
            col_pat = rule.pattern;
            break;
        }
    }
    const pattern = if (col_pat) |p|
        try allocator.dupe(u8, p)
    else
        try std.fmt.allocPrint(allocator, "{s}/$docId", .{collection_path.bytes});
    errdefer allocator.free(pattern);

    // Check if an array_contains filter is present without conflicting order_by
    for (filters) |f| {
        if (f.op == .array_contains) {
            const fname = try allocator.dupe(u8, f.field);
            errdefer allocator.free(fname);
            const fields = try allocator.alloc(IndexField, 1);
            errdefer allocator.free(fields);
            fields[0] = .{ .name = fname, .direction = .asc };
            const name = try std.fmt.allocPrint(allocator, "idx_{s}_arr", .{f.field});
            return .{
                .name = name,
                .collection_pattern = pattern,
                .kind = .array_contains,
                .fields = fields,
            };
        }
    }

    var fields: std.ArrayList(IndexField) = .empty;
    errdefer {
        for (fields.items) |f| allocator.free(f.name);
        fields.deinit(allocator);
    }

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);

    var order_by_dir: std.StringHashMapUnmanaged(SortDirection) = .empty;
    defer order_by_dir.deinit(allocator);
    for (order_by) |ob| {
        if (!order_by_dir.contains(ob.field)) {
            try order_by_dir.put(allocator, ob.field, ob.direction);
        }
    }

    // 1. Equality / IN fields first (ASC)
    for (filters) |f| {
        if (fields.items.len >= ast_mod.max_suggested_index_fields) break;
        if (std.mem.eql(u8, f.field, "__path__")) continue;
        if (f.op == .eq or f.op == .in) {
            const gop = try seen.getOrPut(allocator, f.field);
            if (!gop.found_existing) {
                const dup = try allocator.dupe(u8, f.field);
                errdefer allocator.free(dup);
                try fields.append(allocator, .{
                    .name = dup,
                    .direction = .asc,
                });
            }
        }
    }
    // 2. Range / ne field
    if (fields.items.len < ast_mod.max_suggested_index_fields) {
        for (filters) |f| {
            if (std.mem.eql(u8, f.field, "__path__")) continue;
            switch (f.op) {
                .lt, .le, .gt, .ge, .ne => {
                    const gop = try seen.getOrPut(allocator, f.field);
                    if (!gop.found_existing) {
                        const dir: SortDirection = order_by_dir.get(f.field) orelse .asc;
                        const dup = try allocator.dupe(u8, f.field);
                        errdefer allocator.free(dup);
                        try fields.append(allocator, .{
                            .name = dup,
                            .direction = dir,
                        });
                        break;
                    }
                },
                else => {},
            }
        }
    }
    // 3. Remaining order_by fields
    for (order_by) |ob| {
        if (fields.items.len >= ast_mod.max_suggested_index_fields) break;
        if (std.mem.eql(u8, ob.field, "__path__")) continue;
        const gop = try seen.getOrPut(allocator, ob.field);
        if (!gop.found_existing) {
            const dup = try allocator.dupe(u8, ob.field);
            errdefer allocator.free(dup);
            try fields.append(allocator, .{
                .name = dup,
                .direction = ob.direction,
            });
        }
    }

    const kind: IndexKind = if (fields.items.len <= 1) .scalar else .composite;
    var name_buf: std.ArrayList(u8) = .empty;
    errdefer name_buf.deinit(allocator);
    try name_buf.appendSlice(allocator, "idx");
    for (fields.items) |f| {
        try name_buf.append(allocator, '_');
        try name_buf.appendSlice(allocator, f.name);
        try name_buf.appendSlice(allocator, if (f.direction == .asc) "_asc" else "_desc");
    }

    const owned_name = try name_buf.toOwnedSlice(allocator);
    errdefer allocator.free(owned_name);
    const owned_fields = try fields.toOwnedSlice(allocator);
    return .{
        .name = owned_name,
        .collection_pattern = pattern,
        .kind = kind,
        .fields = owned_fields,
    };
}

fn predicateToQueryFilter(pred: security.IndexablePredicate) QueryFilter {
    const op: FilterOp = switch (pred.op) {
        .eq => .eq,
        .neq => .ne,
        .lt => .lt,
        .lte => .le,
        .gt => .gt,
        .gte => .ge,
        .in_list => .in,
        .array_contains => .array_contains,
    };
    return .{
        .field = pred.field_name,
        .op = op,
        .value = pred.value,
    };
}

fn appendFilterToAllBranches(
    allocator: Allocator,
    branches: *std.ArrayList(std.ArrayList(QueryFilter)),
    f: QueryFilter,
    max_or_branches: usize,
) Allocator.Error!bool {
    if (f.op == .in) {
        if (f.value == .array and f.value.array.len > max_or_branches) {
            return false;
        }
    }
    for (branches.items) |*b| {
        const cf = try cloneFilter(allocator, f);
        errdefer {
            allocator.free(cf.field);
            cf.value.deinit(allocator);
        }
        try b.append(allocator, cf);
    }
    return true;
}

fn expandNodeIntoBranches(
    allocator: Allocator,
    branches: *std.ArrayList(std.ArrayList(QueryFilter)),
    node: FilterNode,
    max_or_branches: usize,
) Allocator.Error!bool {
    switch (node) {
        .predicate => |f| return appendFilterToAllBranches(allocator, branches, f, max_or_branches),
        .and_nodes => |children| {
            for (children) |child| {
                if (!try expandNodeIntoBranches(allocator, branches, child, max_or_branches)) {
                    return false;
                }
            }
            return true;
        },
        .or_nodes => |children| {
            if (children.len == 0) return true;
            if (children.len > max_or_branches) return false;
            if (branches.items.len * children.len > max_or_branches) return false;

            var next_branches: std.ArrayList(std.ArrayList(QueryFilter)) = .empty;
            errdefer deinitBranches(allocator, &next_branches);

            for (children) |child| {
                var sub_branches: std.ArrayList(std.ArrayList(QueryFilter)) = .empty;
                defer deinitBranches(allocator, &sub_branches);
                for (branches.items) |b| {
                    try sub_branches.append(allocator, try cloneBranch(allocator, b.items));
                }
                if (!try expandNodeIntoBranches(allocator, &sub_branches, child, max_or_branches)) {
                    return false;
                }
                if (next_branches.items.len + sub_branches.items.len > max_or_branches) {
                    return false;
                }
                for (sub_branches.items) |sb| {
                    try next_branches.append(allocator, sb);
                }
                sub_branches.clearRetainingCapacity();
            }

            deinitBranches(allocator, branches);
            branches.* = next_branches;
            return true;
        },
    }
}

fn expandOrGroupsIntoBranches(
    allocator: Allocator,
    branches: *std.ArrayList(std.ArrayList(QueryFilter)),
    or_groups: []const []const QueryFilter,
    max_or_branches: usize,
) Allocator.Error!bool {
    if (or_groups.len == 0) return true;
    if (or_groups.len > max_or_branches) return false;
    if (branches.items.len * or_groups.len > max_or_branches) return false;

    var next_branches: std.ArrayList(std.ArrayList(QueryFilter)) = .empty;
    var next_owned = true;
    defer if (next_owned) deinitBranches(allocator, &next_branches);

    for (or_groups) |grp| {
        for (branches.items) |b| {
            var nb = try cloneBranch(allocator, b.items);
            var nb_owned = true;
            defer if (nb_owned) {
                for (nb.items) |f| {
                    allocator.free(f.field);
                    f.value.deinit(allocator);
                }
                nb.deinit(allocator);
            };
            for (grp) |f| {
                if (f.op == .in and f.value == .array and f.value.array.len > max_or_branches) {
                    return false;
                }
                const cf = try cloneFilter(allocator, f);
                errdefer {
                    allocator.free(cf.field);
                    cf.value.deinit(allocator);
                }
                try nb.append(allocator, cf);
            }
            try next_branches.append(allocator, nb);
            nb_owned = false;
        }
    }

    deinitBranches(allocator, branches);
    branches.* = next_branches;
    next_owned = false;
    return true;
}

fn cloneFilter(allocator: Allocator, f: QueryFilter) Allocator.Error!QueryFilter {
    const field = try allocator.dupe(u8, f.field);
    errdefer allocator.free(field);
    const val = try f.value.clone(allocator);
    return .{
        .field = field,
        .op = f.op,
        .value = val,
    };
}

fn cloneFilters(allocator: Allocator, filters: []const QueryFilter) Allocator.Error![]QueryFilter {
    const out = try allocator.alloc(QueryFilter, filters.len);
    var init_count: usize = 0;
    errdefer {
        for (out[0..init_count]) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(out);
    }
    for (filters, 0..) |f, i| {
        out[i] = try cloneFilter(allocator, f);
        init_count += 1;
    }
    return out;
}

fn cloneBranch(allocator: Allocator, branch: []const QueryFilter) Allocator.Error!std.ArrayList(QueryFilter) {
    var list: std.ArrayList(QueryFilter) = .empty;
    errdefer {
        for (list.items) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        list.deinit(allocator);
    }
    for (branch) |f| {
        const cf = try cloneFilter(allocator, f);
        errdefer {
            allocator.free(cf.field);
            cf.value.deinit(allocator);
        }
        try list.append(allocator, cf);
    }
    return list;
}

fn deinitBranches(allocator: Allocator, branches: *std.ArrayList(std.ArrayList(QueryFilter))) void {
    for (branches.items) |*b| {
        for (b.items) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        b.deinit(allocator);
    }
    branches.deinit(allocator);
}

fn cloneOrderBy(allocator: Allocator, ob: []const QueryOrderBy) Allocator.Error![]QueryOrderBy {
    const out = try allocator.alloc(QueryOrderBy, ob.len);
    var init_count: usize = 0;
    errdefer {
        for (out[0..init_count]) |item| allocator.free(item.field);
        allocator.free(out);
    }
    for (ob, 0..) |item, i| {
        out[i] = .{
            .field = try allocator.dupe(u8, item.field),
            .direction = item.direction,
        };
        init_count += 1;
    }
    return out;
}

fn cloneStrings(allocator: Allocator, items: []const []const u8) Allocator.Error![][]u8 {
    const out = try allocator.alloc([]u8, items.len);
    var init_count: usize = 0;
    errdefer {
        for (out[0..init_count]) |s| allocator.free(s);
        allocator.free(out);
    }
    for (items, 0..) |s, i| {
        out[i] = try allocator.dupe(u8, s);
        init_count += 1;
    }
    return out;
}

test "Planner rejects excessive filters/order_by/or_groups/includes and buildSuggestedIndex is O(N) and capped" {
    const testing = std.testing;
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var idx_mgr = IndexManager.init(testing.allocator);
    defer idx_mgr.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    const col = try Path.parse("/orgs/acme/posts");

    // 1. 100 order_by fields rejected immediately with .invalid_argument
    var obs: [100]QueryOrderBy = undefined;
    for (0..100) |i| {
        obs[i] = .{ .field = "f", .direction = .asc };
    }
    const out_ob = try Planner.plan(testing.allocator, .{
        .collection_path = col,
        .order_by = &obs,
    }, &boundaries, &idx_mgr, &rls, null, null, .{});
    defer out_ob.deinit(testing.allocator);
    try testing.expect(out_ob == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, out_ob.err.code);

    // 2. 100 filters rejected immediately with .invalid_argument
    var flts: [100]QueryFilter = undefined;
    for (0..100) |i| {
        flts[i] = .{ .field = "f", .op = .eq, .value = .{ .int64 = @intCast(i) } };
    }
    const out_flt = try Planner.plan(testing.allocator, .{
        .collection_path = col,
        .filters = &flts,
    }, &boundaries, &idx_mgr, &rls, null, null, .{});
    defer out_flt.deinit(testing.allocator);
    try testing.expect(out_flt == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, out_flt.err.code);

    // 3. Direct buildSuggestedIndex with 1000 unique order_by fields runs in O(N) and caps at max_suggested_index_fields
    const n_fields: usize = 1000;
    const names = try testing.allocator.alloc([]u8, n_fields);
    defer {
        for (names) |nm| testing.allocator.free(nm);
        testing.allocator.free(names);
    }
    const many_ob = try testing.allocator.alloc(QueryOrderBy, n_fields);
    defer testing.allocator.free(many_ob);
    for (0..n_fields) |i| {
        names[i] = try std.fmt.allocPrint(testing.allocator, "field_{d}", .{i});
        many_ob[i] = .{ .field = names[i], .direction = .desc };
    }
    const suggested = try buildSuggestedIndex(testing.allocator, &boundaries, col, &.{}, many_ob);
    defer suggested.deinit(testing.allocator);
    try testing.expectEqual(ast_mod.max_suggested_index_fields, suggested.fields.len);
    try testing.expectEqualStrings("field_0", suggested.fields[0].name);
    try testing.expectEqual(SortDirection.desc, suggested.fields[0].direction);

    // 4. 65 projection fields rejected immediately with .invalid_argument
    var projs: [ast_mod.max_query_projections + 1][]const u8 = undefined;
    for (0..projs.len) |i| {
        projs[i] = "f";
    }
    const out_proj_cnt = try Planner.plan(testing.allocator, .{
        .collection_path = col,
        .projection = &projs,
    }, &boundaries, &idx_mgr, &rls, null, null, .{});
    defer out_proj_cnt.deinit(testing.allocator);
    try testing.expect(out_proj_cnt == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, out_proj_cnt.err.code);

    // 5. Oversized cumulative projection bytes (> 4096) rejected immediately with .invalid_argument
    const big_proj: [ast_mod.max_query_projection_bytes / 2 + 1]u8 = @splat('x');
    const big_projs = [_][]const u8{ &big_proj, &big_proj };
    const out_proj_bytes = try Planner.plan(testing.allocator, .{
        .collection_path = col,
        .projection = &big_projs,
    }, &boundaries, &idx_mgr, &rls, null, null, .{});
    defer out_proj_bytes.deinit(testing.allocator);
    try testing.expect(out_proj_bytes == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, out_proj_bytes.err.code);
}
