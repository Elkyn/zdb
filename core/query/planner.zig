const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const ast_mod = @import("ast.zig");
const agg_mod = @import("aggregate.zig");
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

pub const OwnedCollectionGroupSpec = struct {
    collection_id: []u8,
    scope_prefix: ?Path = null,
    min_depth: ?u16 = null,
    max_depth: ?u16 = null,

    pub fn fromSpec(allocator: Allocator, s: ast_mod.CollectionGroupSpec) Allocator.Error!OwnedCollectionGroupSpec {
        const cid = try allocator.dupe(u8, s.collection_id);
        errdefer allocator.free(cid);
        const sp: ?Path = if (s.scope_prefix) |p| try p.clone(allocator) else null;
        return .{
            .collection_id = cid,
            .scope_prefix = sp,
            .min_depth = s.min_depth,
            .max_depth = s.max_depth,
        };
    }

    pub fn deinit(self: OwnedCollectionGroupSpec, allocator: Allocator) void {
        allocator.free(self.collection_id);
        if (self.scope_prefix) |sp| sp.deinit(allocator);
    }
};

pub const OwnedGeoQuery = struct {
    field: []u8,
    kind: ast_mod.GeoQueryKind,
    near: ?ast_mod.GeoNear = null,
    box: ?ast_mod.GeoBox = null,

    pub fn fromQuery(allocator: Allocator, q: ast_mod.GeoQuery) Allocator.Error!OwnedGeoQuery {
        return .{
            .field = try allocator.dupe(u8, q.field),
            .kind = q.kind,
            .near = q.near,
            .box = q.box,
        };
    }

    pub fn deinit(self: OwnedGeoQuery, allocator: Allocator) void {
        allocator.free(self.field);
    }
};

pub const ScanRange = struct {
    start_key: []u8,
    end_key: []u8,
    index_def: ?OwnedIndexMeta = null,
    branch_filters: []QueryFilter,
    /// Logical OR branch ID so grouped sub-ranges (e.g. Hilbert geo cells) share
    /// a single per-branch RLS budget rather than multiplying the budget by 32x.
    logical_branch_id: u16 = 0,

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
    secondary_index_id: ?u32 = null,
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
    hybrid: ?ast_mod.HybridRrfSpec = null,
    aggregate: ?agg_mod.OwnedAggregateSpec = null,
    geo: ?OwnedGeoQuery = null,
    collection_group: ?OwnedCollectionGroupSpec = null,
    streaming_ordered_agg: bool = false,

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
        if (self.aggregate) |ag| ag.deinit(allocator);
        if (self.geo) |gq| gq.deinit(allocator);
        if (self.collection_group) |cg| cg.deinit(allocator);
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

    /// Validates AST structure, field bounds, compatibility matrix, and budget invariants
    /// without inspecting partition metadata or indexes (safe to run prior to partition discovery).
    pub fn validateAst(
        allocator: Allocator,
        ast: QueryAst,
        budget: CostBudget,
    ) Allocator.Error!?PlanFailure {
        if (ast.filters.len > ast_mod.max_query_filters) {
            return .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query filters exceed max_query_filters"),
            };
        }
        if (try validateFilterSlice(allocator, ast.filters, budget.max_or_branches)) |fail| {
            return fail;
        }
        if (ast.filter_tree) |ft| {
            if (try validateFilterNode(allocator, ft, budget.max_or_branches)) |fail| {
                return fail;
            }
        }
        if (ast.order_by.len > ast_mod.max_query_order_by) {
            return .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query order_by exceeds max_query_order_by"),
            };
        }
        if (ast.or_groups.len > ast_mod.max_query_or_groups) {
            return .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query or_groups exceed max_query_or_groups"),
            };
        }
        for (ast.or_groups) |grp| {
            if (grp.len > ast_mod.max_query_filters) {
                return .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "query or_group filters exceed max_query_filters"),
                };
            }
            if (try validateFilterSlice(allocator, grp, budget.max_or_branches)) |fail| {
                return fail;
            }
        }
        if (ast.include_refs.len > ast_mod.max_query_includes) {
            return .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query include_refs exceed max_query_includes"),
            };
        }
        if (ast.projection.len > ast_mod.max_query_projections) {
            return .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "query projection exceeds max_query_projections"),
            };
        }
        var proj_bytes: usize = 0;
        for (ast.projection) |p| {
            proj_bytes = std.math.add(usize, proj_bytes, p.len) catch {
                return .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "query projection bytes exceed max_query_projection_bytes"),
                };
            };
            if (proj_bytes > ast_mod.max_query_projection_bytes) {
                return .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "query projection bytes exceed max_query_projection_bytes"),
                };
            }
        }
        if (ast.aggregate) |agg| {
            if (try validateAggregateSpec(allocator, ast, agg)) |fail| {
                return fail;
            }
        }
        if (ast.fulltext) |ftq| {
            if (ftq.text.len > ast_mod.max_fulltext_query_bytes) {
                return .{
                    .code = .query_too_expensive,
                    .message = try allocator.dupe(u8, "fulltext query text exceeds max_fulltext_query_bytes"),
                };
            }
            if (ftq.field) |fld| {
                if (fld.len > ast_mod.max_fulltext_field_bytes) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "fulltext field exceeds max_fulltext_field_bytes"),
                    };
                }
            }
        }
        if (ast.vector) |vq| {
            if (vq.field.len == 0 or vq.field.len > ast_mod.max_vector_field_bytes) {
                return .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "vector field must be 1..256 bytes"),
                };
            }
            if (vq.values.len == 0 or vq.values.len > ast_mod.max_vector_dimensions) {
                return .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "vector dimensions must be 1..4096"),
                };
            }
            for (vq.values) |v| {
                if (!std.math.isFinite(v)) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "vector query contains non-finite value (NaN/Inf)"),
                    };
                }
            }
            if (vq.max_distance) |md| {
                if (!std.math.isFinite(md)) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "vector max_distance must be finite"),
                    };
                }
            }
        }

        if (ast.collection_group) |cg| {
            if (try validateCollectionGroup(allocator, ast, cg)) |fail| {
                return fail;
            }
        }
        if (ast.geo) |gq| {
            if (try validateGeoQuery(allocator, ast, gq, budget)) |fail| {
                return fail;
            }
        }
        switch (effectiveHybridSpec(ast)) {
            .none => {},
            .contradictory => |msg| {
                return .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, msg),
                };
            },
            .ok => |eff_hyb| {
                if (try validateHybridSpec(allocator, ast, eff_hyb)) |fail| {
                    return fail;
                }
            },
        }
        if (budget.max_partitions == 0) {
            return .{
                .code = .too_many_partitions,
                .message = try allocator.dupe(u8, "max_partitions budget is 0"),
            };
        }
        return null;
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
        if (try validateAst(allocator, ast, budget)) |fail| {
            return .{ .err = fail };
        }

        // Check if collection_path spans a bucketed multi-partition boundary rule (skip for collection_group which uses its own scope/fan-out)
        if (ast.collection_group == null and spansMultiplePartitions(boundaries, ast.collection_path, budget.max_partitions)) {
            return .{ .err = .{
                .code = .too_many_partitions,
                .message = try allocator.dupe(u8, "collection query spans multiple partitions"),
            } };
        }

        const partition_id = if (ast.collection_group) |cg| blk_cg_pid: {
            if (cg.scope_prefix) |scope| {
                if (try resolveSinglePartitionForCollectionGroupScope(allocator, boundaries, scope, cg.collection_id)) |spid| {
                    break :blk_cg_pid spid;
                }
            }
            break :blk_cg_pid try allocator.dupe(u8, "default");
        } else resolveCollectionPartition(allocator, boundaries, ast.collection_path) catch |err| switch (err) {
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
            if (ast.collection_group) |cg| {
                // Static fail-closed gate for collectionGroup (NEVER reuse single-parent RLS predicates across parents!)
                if (!rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, membership)) {
                    return .{ .ok = try buildShortCircuitPlan(allocator, partition_id, ast) };
                }
                apply_rls_residual = true;
            } else {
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
        var secondary_idx_id: ?u32 = null;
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
        var plan_aggregate: ?agg_mod.OwnedAggregateSpec = null;
        defer if (!plan_transferred) {
            if (plan_aggregate) |ag| ag.deinit(allocator);
        };
        var plan_hybrid: ?ast_mod.HybridRrfSpec = null;
        var plan_geo: ?OwnedGeoQuery = null;
        defer if (!plan_transferred) {
            if (plan_geo) |gq| gq.deinit(allocator);
        };
        var plan_cg: ?OwnedCollectionGroupSpec = null;
        defer if (!plan_transferred) {
            if (plan_cg) |cg| cg.deinit(allocator);
        };
        var streaming_ordered_agg = false;
        if (ast.aggregate) |agg| {
            plan_aggregate = try agg_mod.OwnedAggregateSpec.fromSpec(allocator, agg);
        }
        if (ast.geo) |gq| {
            plan_geo = try OwnedGeoQuery.fromQuery(allocator, gq);
        }
        if (ast.collection_group) |cg| {
            plan_cg = try OwnedCollectionGroupSpec.fromSpec(allocator, cg);
        }

        const eff_hyb_opt: ?ast_mod.HybridRrfSpec = switch (effectiveHybridSpec(ast)) {
            .none => null,
            .contradictory => |msg| return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, msg),
            } },
            .ok => |h| h,
        };
        if (eff_hyb_opt) |eff_hyb| {
            plan_hybrid = eff_hyb;
            const ftq = ast.fulltext orelse return .{ .err = .{
                .code = .invalid_argument,
                .message = try allocator.dupe(u8, "hybrid/BM25 ranking requires fulltext query"),
            } };
            plan_fulltext = try OwnedFulltextQuery.fromQuery(allocator, ftq);
            const ft_idx = if (has_fulltext_index)
                selectReadyFulltextIndex(index_mgr, ast.collection_path, ftq.field)
            else
                null;
            if (eff_hyb.bm25_only) {
                if (ft_idx) |fdef| {
                    chosen_plan_kind = .hybrid_rrf_scan;
                    primary_idx_id = fdef.id;
                    primary_idx_name = try allocator.dupe(u8, fdef.name);
                } else if (budget.unindexed_scan_threshold > 0) {
                    chosen_plan_kind = .hybrid_rrf_scan;
                    used_unindexed_scan = true;
                    plan_suggested = try buildFulltextSuggestedIndex(allocator, boundaries, ast.collection_path, ftq);
                } else {
                    const suggested = try buildFulltextSuggestedIndex(allocator, boundaries, ast.collection_path, ftq);
                    return .{ .err = .{
                        .code = .index_required,
                        .suggested_index = suggested,
                        .message = try allocator.dupe(u8, "no compatible READY fulltext index found for BM25 query"),
                    } };
                }
            } else {
                const vq = ast.vector orelse return .{ .err = .{
                    .code = .invalid_argument,
                    .message = try allocator.dupe(u8, "hybrid RRF requires both fulltext and vector queries"),
                } };
                plan_vector = try OwnedVectorQuery.fromQuery(allocator, vq);
                const vec_idx = if (has_vector_index)
                    selectReadyVectorIndex(index_mgr, ast.collection_path, vq)
                else
                    null;
                if (vec_idx != null and ft_idx != null) {
                    chosen_plan_kind = .hybrid_rrf_scan;
                    primary_idx_id = vec_idx.?.id;
                    primary_idx_name = try allocator.dupe(u8, vec_idx.?.name);
                    secondary_idx_id = ft_idx.?.id;
                } else if (budget.unindexed_scan_threshold > 0) {
                    chosen_plan_kind = .hybrid_rrf_scan;
                    used_unindexed_scan = true;
                    if (vec_idx) |vdef| {
                        primary_idx_id = vdef.id;
                        primary_idx_name = try allocator.dupe(u8, vdef.name);
                    }
                    if (ft_idx) |fdef| {
                        secondary_idx_id = fdef.id;
                    }
                    if (vec_idx == null) {
                        plan_suggested = try buildVectorSuggestedIndex(allocator, boundaries, ast.collection_path, vq);
                    } else {
                        plan_suggested = try buildFulltextSuggestedIndex(allocator, boundaries, ast.collection_path, ftq);
                    }
                } else if (vec_idx == null) {
                    const suggested = try buildVectorSuggestedIndex(allocator, boundaries, ast.collection_path, vq);
                    return .{ .err = .{
                        .code = .index_required,
                        .suggested_index = suggested,
                        .message = try allocator.dupe(u8, "no compatible READY vector index found for hybrid query"),
                    } };
                } else {
                    const suggested = try buildFulltextSuggestedIndex(allocator, boundaries, ast.collection_path, ftq);
                    return .{ .err = .{
                        .code = .index_required,
                        .suggested_index = suggested,
                        .message = try allocator.dupe(u8, "no compatible READY fulltext index found for hybrid query"),
                    } };
                }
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
            if (ast.order_by.len > 0) needs_sort = true;
        } else if (ast.vector) |vq| {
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
        } else if (ast.geo) |gq| {
            const boxes = switch (gq.kind) {
                .near => partition.geo.boundingBoxesForNear(gq.near.?.lat, gq.near.?.lng, gq.near.?.radius_meters),
                .within_box => partition.geo.splitGeoBox(.{
                    .min_lat = gq.box.?.min_lat,
                    .min_lng = gq.box.?.min_lng,
                    .max_lat = gq.box.?.max_lat,
                    .max_lng = gq.box.?.max_lng,
                }),
            };

            for (branches.items, 0..) |branch, br_idx| {
                const geo_idx = if (ast.collection_group) |cg|
                    selectReadyGeoCollectionGroupIndex(index_mgr, cg.collection_id, gq.field, branch.items)
                else
                    selectReadyGeoIndex(index_mgr, ast.collection_path, gq.field, branch.items);
                if (geo_idx) |gdef| {
                    chosen_plan_kind = .geo_index_scan;
                    if (primary_idx_id == null) {
                        primary_idx_id = gdef.id;
                        primary_idx_name = try allocator.dupe(u8, gdef.name);
                    }
                    const branch_denom: usize = if (branches.items.len > 0) branches.items.len else 1;
                    const div_ranges: usize = partition.geo.max_geo_total_ranges / branch_denom;
                    var max_per_branch: usize = if (div_ranges < partition.geo.max_geo_ranges) div_ranges else partition.geo.max_geo_ranges;
                    if (max_per_branch < 1) max_per_branch = 1;
                    const h_ranges = try partition.geo.coverBoxesHilbert(
                        allocator,
                        boxes.slice(),
                        gdef.geo_min_level,
                        gdef.geo_max_level,
                        max_per_branch,
                    );
                    defer allocator.free(h_ranges);

                    const prefix_len = gdef.fields.len - 1;
                    const eq_comps = try allocator.alloc(storage_codec.IndexKeyComponent, prefix_len);
                    defer allocator.free(eq_comps);
                    for (gdef.fields[0..prefix_len], 0..) |pf, pi| {
                        const eq_val = findFilterValue(branch.items, pf.name, .eq).?;
                        eq_comps[pi] = .{ .value = eq_val, .direction = pf.direction };
                    }

                    for (h_ranges) |hr| {
                        if (scan_ranges.items.len >= partition.geo.max_geo_total_ranges) {
                            return .{ .err = .{
                                .code = .query_too_expensive,
                                .message = try allocator.dupe(u8, "geo query scan ranges exceeded max_geo_total_ranges (64)"),
                            } };
                        }
                        const bounds = try buildGeoHilbertBounds(allocator, partition_id, gdef.id, eq_comps, hr.start, hr.end);
                        errdefer bounds.deinit(allocator);
                        const meta = try OwnedIndexMeta.fromDef(allocator, gdef);
                        errdefer meta.deinit(allocator);
                        const cloned_filters = try cloneFilters(allocator, branch.items);
                        try scan_ranges.append(allocator, .{
                            .start_key = bounds.start,
                            .end_key = bounds.end,
                            .index_def = meta,
                            .branch_filters = cloned_filters,
                            .logical_branch_id = @intCast(br_idx),
                        });
                    }
                } else if (budget.unindexed_scan_threshold > 0) {
                    used_unindexed_scan = true;
                    if (plan_suggested == null) {
                        const sug_col = if (ast.collection_group) |cg|
                            Path{ .bytes = cg.collection_id }
                        else
                            ast.collection_path;
                        plan_suggested = try buildGeoSuggestedIndex(allocator, boundaries, sug_col, gq.field, branch.items, ast.collection_group != null);
                    }
                    const scan_prefix = if (ast.collection_group) |cg| (cg.scope_prefix orelse Path.root) else ast.collection_path;
                    const range = try storage_codec.encodeRecordPrefixRange(allocator, partition_id, scan_prefix);
                    errdefer range.deinit(allocator);
                    const cloned_filters = try cloneFilters(allocator, branch.items);
                    try scan_ranges.append(allocator, .{
                        .start_key = range.start,
                        .end_key = range.end,
                        .index_def = null,
                        .branch_filters = cloned_filters,
                        .logical_branch_id = @intCast(br_idx),
                    });
                } else {
                    const sug_col = if (ast.collection_group) |cg|
                        Path{ .bytes = cg.collection_id }
                    else
                        ast.collection_path;
                    const suggested = try buildGeoSuggestedIndex(allocator, boundaries, sug_col, gq.field, branch.items, ast.collection_group != null);
                    return .{ .err = .{
                        .code = .index_required,
                        .suggested_index = suggested,
                        .message = try allocator.dupe(u8, "no compatible READY geo index found for query"),
                    } };
                }
            }
            if (gq.kind == .near or scan_ranges.items.len > 1 or hasNonPathAscOrderBy(ast.order_by)) {
                needs_sort = true;
            }
        } else {
            for (branches.items) |branch| {
                const agg_gb: []const []const u8 = if (ast.aggregate) |agg| agg.group_by else &.{};
                var agg_ob_buf: [ast_mod.max_agg_group_by_fields]QueryOrderBy = undefined;
                var agg_ob_slice: []const QueryOrderBy = ast.order_by;
                const all_gb_non_absent = blk_gb: {
                    if (ast.aggregate == null or agg_gb.len == 0) break :blk_gb false;
                    for (agg_gb) |gf| {
                        if (!isFieldGuaranteedNonAbsent(branch.items, gf)) break :blk_gb false;
                    }
                    break :blk_gb true;
                };
                if (ast.aggregate != null and agg_gb.len > 0) {
                    for (agg_gb, 0..) |gf, gi| {
                        var dir: SortDirection = .asc;
                        for (ast.aggregate.?.group_order_by) |gob| {
                            if (std.mem.eql(u8, gob.field, gf)) {
                                dir = gob.direction;
                                break;
                            }
                        }
                        agg_ob_buf[gi] = .{ .field = gf, .direction = dir };
                    }
                    if (all_gb_non_absent) {
                        agg_ob_slice = agg_ob_buf[0..agg_gb.len];
                    }
                }

                const needs_secondary = if (ast.collection_group != null) true else requiresSecondaryIndex(branch.items, agg_ob_slice);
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

                const require_all_non_absent = (ast.aggregate != null or ast.count_only);
                const candidate = if (ast.collection_group) |cg|
                    selectBestReadyCollectionGroupIndex(index_mgr, cg.collection_id, branch.items, agg_ob_slice, require_all_non_absent)
                else
                    selectBestReadyIndex(index_mgr, ast.collection_path, branch.items, agg_ob_slice, require_all_non_absent);
                if (candidate == null) {
                    if (budget.unindexed_scan_threshold > 0) {
                        used_unindexed_scan = true;
                        if (plan_suggested == null) {
                            plan_suggested = if (ast.collection_group) |cg|
                                try buildCollectionGroupSuggestedIndex(allocator, cg.collection_id, branch.items, agg_ob_slice)
                            else
                                try buildSuggestedIndex(allocator, boundaries, ast.collection_path, branch.items, agg_ob_slice);
                        }
                        const scan_prefix = if (ast.collection_group) |cg| (cg.scope_prefix orelse Path.root) else ast.collection_path;
                        const range = try storage_codec.encodeRecordPrefixRange(allocator, partition_id, scan_prefix);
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
                    const suggested = if (ast.collection_group) |cg|
                        try buildCollectionGroupSuggestedIndex(allocator, cg.collection_id, branch.items, agg_ob_slice)
                    else
                        try buildSuggestedIndex(allocator, boundaries, ast.collection_path, branch.items, agg_ob_slice);
                    errdefer if (suggested) |s| s.deinit(allocator);
                    const msg = try allocator.dupe(
                        u8,
                        if (suggested == null)
                            "exists(field, false) cannot be served by a sparse index on that field; pair with an indexed filter/order_by or enable unindexed_scan_threshold in dev"
                        else if (ast.collection_group != null)
                            "no compatible READY collection_group index found for query"
                        else
                            "no compatible READY index found for query",
                    );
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

                if (ast.aggregate != null and branches.items.len == 1 and
                    (idx_def.kind == .scalar or idx_def.kind == .composite) and
                    sel.in_field_idx == null and agg_gb.len > 0 and all_gb_non_absent)
                {
                    if (isStreamingOrderedAggEligible(idx_def, sel.eq_len, agg_gb, branch.items)) {
                        streaming_ordered_agg = true;
                    }
                }

                if (idx_def.kind == .array_contains) {
                    if (ast.order_by.len > 0 or !sel.preserves_order) needs_sort = true;
                    if (findArrayContainsValue(branch.items, idx_def.fields[0].name)) |target_val| {
                        chosen_plan_kind = if (branches.items.len > 1) .multi_range_index_scan else .array_index_scan;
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
                    } else if (findArrayContainsAnyValues(branch.items, idx_def.fields[0].name)) |any_vals| {
                        var added_ranges: usize = 0;
                        for (any_vals, 0..) |cand_val, ci| {
                            var dup_val = false;
                            for (any_vals[0..ci]) |prev_val| {
                                if (Value.compare(prev_val, cand_val) == .eq) {
                                    dup_val = true;
                                    break;
                                }
                            }
                            if (dup_val) continue;
                            if (scan_ranges.items.len >= budget.max_or_branches) {
                                return .{ .err = .{
                                    .code = .query_too_expensive,
                                    .message = try allocator.dupe(u8, "array-contains-any scan ranges exceeded max_or_branches"),
                                } };
                            }
                            const bounds = try buildSinglePrefixBounds(
                                allocator,
                                partition_id,
                                idx_def.id,
                                &.{.{ .value = cand_val, .direction = idx_def.fields[0].direction }},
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
                            added_ranges += 1;
                        }
                        if (added_ranges > 1 or branches.items.len > 1) {
                            chosen_plan_kind = .multi_range_index_scan;
                            needs_sort = true;
                        } else {
                            chosen_plan_kind = .array_index_scan;
                        }
                    }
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

        if (scan_ranges.items.len > 1 and chosen_plan_kind != .fulltext_index_scan and chosen_plan_kind != .vector_index_scan and chosen_plan_kind != .hybrid_rrf_scan) {
            needs_sort = true;
            streaming_ordered_agg = false;
        }
        if (plan_aggregate != null) {
            chosen_plan_kind = .aggregate_scan;
        } else if (plan_cg != null and chosen_plan_kind != .geo_index_scan and chosen_plan_kind != .primary_scan) {
            chosen_plan_kind = .collection_group_scan;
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
            .secondary_index_id = secondary_idx_id,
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
            .hybrid = plan_hybrid,
            .aggregate = plan_aggregate,
            .geo = plan_geo,
            .collection_group = plan_cg,
            .streaming_ordered_agg = streaming_ordered_agg,
        } };
    }
};

fn selectReadyGeoCollectionGroupIndex(
    index_mgr: *const IndexManager,
    collection_id: []const u8,
    geo_field: []const u8,
    filters: []const QueryFilter,
) ?IndexDef {
    var best: ?IndexDef = null;
    var best_score: usize = 0;
    for (index_mgr.indexes.items) |*idx| {
        if (idx.state != .ready or idx.kind != .geo or !idx.collection_group) continue;
        const cid = BoundaryRegistry.extractCollectionGroupId(idx.collection_pattern) orelse continue;
        if (!std.mem.eql(u8, cid, collection_id)) continue;
        if (idx.fields.len == 0) continue;
        const last = idx.fields[idx.fields.len - 1];
        if (!std.mem.eql(u8, last.name, geo_field)) continue;
        const prefix_len = idx.fields.len - 1;
        var all_eq = true;
        for (idx.fields[0..prefix_len]) |pf| {
            if (!hasFilterOp(filters, pf.name, .eq)) {
                all_eq = false;
                break;
            }
        }
        if (!all_eq) continue;
        const score = 1 + prefix_len * 10;
        if (best == null or score > best_score) {
            best = idx.asView();
            best_score = score;
        }
    }
    return best;
}

fn selectBestReadyCollectionGroupIndex(
    index_mgr: *const IndexManager,
    collection_id: []const u8,
    filters: []const QueryFilter,
    order_by: []const QueryOrderBy,
    require_all_fields_non_absent: bool,
) ?IndexCandidate {
    var best: ?IndexCandidate = null;
    const allow_presence = canUseCollectionGroupPresenceIndex(filters, order_by);
    for (index_mgr.indexes.items) |*idx| {
        if (idx.state != .ready or !idx.collection_group) continue;
        if (idx.kind == .fulltext or idx.kind == .vector or idx.kind == .geo) continue;
        const cid = BoundaryRegistry.extractCollectionGroupId(idx.collection_pattern) orelse continue;
        if (!std.mem.eql(u8, cid, collection_id)) continue;

        const def = idx.asView();
        // Pure collection-group presence index (`fields.len == 0`) serves unfiltered, path-ordered,
        // and standalone `exists(f, false)` scans (evaluated with residual filter).
        if (def.fields.len == 0) {
            if (allow_presence) {
                const cand = IndexCandidate{
                    .def = def,
                    .score = 1,
                    .eq_len = 0,
                    .in_field_idx = null,
                    .preserves_order = !hasNonPathAscOrderBy(order_by),
                };
                if (best == null or cand.score > best.?.score or (cand.score == best.?.score and cand.def.id < best.?.def.id)) {
                    best = cand;
                }
            }
            continue;
        }
        // When `allow_presence` is true (`order_by` has only `__path__ ASC` / empty and filters only
        // reference `__path__` or `exists(f, false)`), never let an unrelated sparse index whose fields
        // are not proven non-absent outrank or substitute for the 0-field presence index.
        if (evaluateIndexCompatibility(def, filters, order_by, require_all_fields_non_absent or allow_presence)) |cand| {
            if (best == null or cand.score > best.?.score or (cand.score == best.?.score and cand.def.id < best.?.def.id)) {
                best = cand;
            }
        }
    }
    return best;
}

fn buildCollectionGroupSuggestedIndex(
    allocator: Allocator,
    collection_id: []const u8,
    filters: []const QueryFilter,
    order_by: []const QueryOrderBy,
) Allocator.Error!?SuggestedIndex {
    const pattern = try std.fmt.allocPrint(allocator, "**/{s}/$docId", .{collection_id});
    errdefer allocator.free(pattern);

    for (filters) |f| {
        if (f.op == .array_contains or f.op == .array_contains_any) {
            const fname = try allocator.dupe(u8, f.field);
            errdefer allocator.free(fname);
            const fields = try allocator.alloc(IndexField, 1);
            errdefer allocator.free(fields);
            fields[0] = .{ .name = fname, .direction = .asc };
            const name = try std.fmt.allocPrint(allocator, "idx_cg_{s}_{s}_arr", .{ collection_id, f.field });
            return .{
                .name = name,
                .collection_pattern = pattern,
                .kind = .array_contains,
                .fields = fields,
                .collection_group = true,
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
        if (!order_by_dir.contains(ob.field)) try order_by_dir.put(allocator, ob.field, ob.direction);
    }

    for (filters) |f| {
        if (fields.items.len >= ast_mod.max_suggested_index_fields) break;
        if (std.mem.eql(u8, f.field, "__path__")) continue;
        if (isExcludedByExistsFalse(filters, f.field)) continue;
        if (f.op == .eq or f.op == .in) {
            const gop = try seen.getOrPut(allocator, f.field);
            if (!gop.found_existing) {
                const dup = try allocator.dupe(u8, f.field);
                errdefer allocator.free(dup);
                try fields.append(allocator, .{ .name = dup, .direction = .asc });
            }
        }
    }
    if (fields.items.len < ast_mod.max_suggested_index_fields) {
        for (filters) |f| {
            if (std.mem.eql(u8, f.field, "__path__")) continue;
            if (isExcludedByExistsFalse(filters, f.field)) continue;
            const is_exists_true = (f.op == .exists and f.value == .boolean and f.value.boolean);
            switch (f.op) {
                .lt, .le, .gt, .ge, .ne, .starts_with, .not_in => {
                    const gop = try seen.getOrPut(allocator, f.field);
                    if (!gop.found_existing) {
                        const dir = order_by_dir.get(f.field) orelse .asc;
                        const dup = try allocator.dupe(u8, f.field);
                        errdefer allocator.free(dup);
                        try fields.append(allocator, .{ .name = dup, .direction = dir });
                        break;
                    }
                },
                .exists => if (is_exists_true) {
                    const gop = try seen.getOrPut(allocator, f.field);
                    if (!gop.found_existing) {
                        const dir = order_by_dir.get(f.field) orelse .asc;
                        const dup = try allocator.dupe(u8, f.field);
                        errdefer allocator.free(dup);
                        try fields.append(allocator, .{ .name = dup, .direction = dir });
                        break;
                    }
                },
                else => {},
            }
        }
    }
    for (order_by) |ob| {
        if (fields.items.len >= ast_mod.max_suggested_index_fields) break;
        if (std.mem.eql(u8, ob.field, "__path__")) continue;
        if (isExcludedByExistsFalse(filters, ob.field)) continue;
        const gop = try seen.getOrPut(allocator, ob.field);
        if (!gop.found_existing) {
            const dup = try allocator.dupe(u8, ob.field);
            errdefer allocator.free(dup);
            try fields.append(allocator, .{ .name = dup, .direction = ob.direction });
        }
    }

    const kind: IndexKind = if (fields.items.len <= 1) .scalar else .composite;
    const name = try std.fmt.allocPrint(allocator, "idx_cg_{s}", .{collection_id});
    errdefer allocator.free(name);
    return .{
        .name = name,
        .collection_pattern = pattern,
        .kind = kind,
        .fields = try fields.toOwnedSlice(allocator),
        .collection_group = true,
    };
}

fn validateCollectionGroup(
    allocator: Allocator,
    ast: QueryAst,
    cg: ast_mod.CollectionGroupSpec,
) Allocator.Error!?PlanFailure {
    if (!BoundaryRegistry.isValidCollectionGroupId(cg.collection_id)) {
        return .{
            .code = .invalid_argument,
            .message = try allocator.dupe(u8, "invalid collection_group collection_id"),
        };
    }
    if (cg.min_depth) |md| {
        if (md < 2 or md > model.path.max_depth) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "collection_group min_depth must be in 2..32") };
        }
    }
    if (cg.max_depth) |md| {
        if (md < 2 or md > model.path.max_depth) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "collection_group max_depth must be in 2..32") };
        }
        if (cg.min_depth) |min_d| {
            if (min_d > md) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "collection_group min_depth must be <= max_depth") };
            }
        }
    }
    // Compatibility matrix: reject collection_group combined with fulltext, vector, or hybrid in v1
    if (ast.fulltext != null or ast.vector != null or ast.hybrid != null or ast.fulltext_score) {
        return .{
            .code = .invalid_argument,
            .message = try allocator.dupe(u8, "collection_group cannot be combined with fulltext, vector, or hybrid search in v1"),
        };
    }
    return null;
}

/// Resolves a `collection_group` `scope_prefix` to a single partition ID ONLY when
/// `boundaries` has an explicit (non-auto, non-bucketed) boundary rule whose prefix covers
/// `scope_prefix` AND no deeper/other explicit rule can route descendants of `scope_prefix`
/// belonging to `collection_id` to a different partition (or bucketed partitions).
/// Returns `null` when partition discovery across all partitions is required.
pub fn resolveSinglePartitionForCollectionGroupScope(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    scope_prefix: Path,
    collection_id: []const u8,
) Allocator.Error!?[]u8 {
    if (scope_prefix.isRoot()) return null;

    var scope_segs: [model.path.max_depth][]const u8 = undefined;
    var scope_len: usize = 0;
    var it = scope_prefix.segments();
    while (it.next()) |s| {
        if (scope_len >= model.path.max_depth) return null;
        scope_segs[scope_len] = s;
        scope_len += 1;
    }
    if (scope_len == 0) return null;

    // 1. Find the most specific explicit boundary rule whose prefix covers `scope_prefix`
    //    (rule.segments.len <= scope_len, exact same precedence as BoundaryRegistry.resolve).
    var best_idx: ?usize = null;
    for (boundaries.rules.items, 0..) |rule, idx| {
        if (rule.segments.len > scope_len) continue;
        var matched = true;
        for (rule.segments, 0..) |rseg, i| {
            switch (rseg) {
                .literal => |lit| {
                    if (!std.mem.eql(u8, lit, scope_segs[i])) {
                        matched = false;
                        break;
                    }
                },
                .param => {},
            }
        }
        if (!matched) continue;
        if (best_idx) |bi| {
            const best = boundaries.rules.items[bi];
            if (rule.segments.len > best.segments.len or
                (rule.segments.len == best.segments.len and rule.literal_count > best.literal_count))
            {
                best_idx = idx;
            }
        } else {
            best_idx = idx;
        }
    }

    const cover_rule = if (best_idx) |bi| boundaries.rules.items[bi] else {
        // Zero-config auto-boundary mode: when NO explicit rule covers or overlaps `scope_prefix`,
        // every descendant under `scope_prefix` deterministically maps to partition `scope_segs[0]`.
        if (!boundaries.auto_boundary) return null;
        for (boundaries.rules.items) |rule| {
            if (rule.segments.len <= scope_len) continue;
            var prefix_overlaps = true;
            for (0..scope_len) |i| {
                switch (rule.segments[i]) {
                    .literal => |lit| {
                        if (!std.mem.eql(u8, lit, scope_segs[i])) {
                            prefix_overlaps = false;
                            break;
                        }
                    },
                    .param => {},
                }
            }
            if (prefix_overlaps) return null;
        }
        return try allocator.dupe(u8, scope_segs[0]);
    };
    // Reject bucketed covering rule
    if (cover_rule.bucket_var != null and cover_rule.bucket_count > 1) return null;

    // Determine fixed base partition from the covering rule
    var base_pid: ?[]const u8 = if (cover_rule.partition_is_literal) cover_rule.partition_source else null;
    if (base_pid == null) {
        for (cover_rule.segments, 0..) |rseg, i| {
            switch (rseg) {
                .param => |pname| {
                    if (std.mem.eql(u8, pname, cover_rule.partition_source)) {
                        base_pid = scope_segs[i];
                        break;
                    }
                },
                .literal => {},
            }
        }
    }
    const fixed_pid = base_pid orelse return null;

    // 2. Verify NO deeper/other explicit rule can route descendants of `scope_prefix`
    //    belonging to `collection_id` to a different partition or bucketed partitions.
    for (boundaries.rules.items) |rule| {
        if (rule.segments.len <= scope_len or rule.segments.len < 2) continue;

        // Check prefix compatibility with `scope_prefix`
        var prefix_overlaps = true;
        for (0..scope_len) |i| {
            switch (rule.segments[i]) {
                .literal => |lit| {
                    if (!std.mem.eql(u8, lit, scope_segs[i])) {
                        prefix_overlaps = false;
                        break;
                    }
                },
                .param => {},
            }
        }
        if (!prefix_overlaps) continue;

        // Check whether this rule's record parent collection can match `collection_id`
        const col_seg = rule.segments[rule.segments.len - 2];
        switch (col_seg) {
            .literal => |lit| {
                if (!std.mem.eql(u8, lit, collection_id)) continue;
            },
            .param => {},
        }

        // Matching descendant rule is bucketed -> spans multiple partitions
        if (rule.bucket_var != null and rule.bucket_count > 1) return null;

        // Determine partition produced by this descendant rule under `scope_prefix`
        var rule_pid: ?[]const u8 = if (rule.partition_is_literal) rule.partition_source else null;
        if (rule_pid == null) {
            for (rule.segments[0..scope_len], 0..) |rseg, i| {
                switch (rseg) {
                    .param => |pname| {
                        if (std.mem.eql(u8, pname, rule.partition_source)) {
                            rule_pid = scope_segs[i];
                            break;
                        }
                    },
                    .literal => {},
                }
            }
        }
        // Unbound deeper partition variable or different partition -> cannot collapse!
        const rpid = rule_pid orelse return null;
        if (!std.mem.eql(u8, rpid, fixed_pid)) return null;
    }

    return try allocator.dupe(u8, fixed_pid);
}

fn validateGeoQuery(allocator: Allocator, ast: QueryAst, gq: ast_mod.GeoQuery, budget: CostBudget) Allocator.Error!?PlanFailure {
    if (ast.hybrid != null or ast.fulltext_score or ast.vector != null or ast.fulltext != null) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "geo queries cannot be combined with fulltext, vector, or hybrid search") };
    }
    if (gq.field.len == 0 or gq.field.len > ast_mod.max_geo_field_bytes or !std.unicode.utf8ValidateSlice(gq.field)) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "geo field must be 1..256 UTF-8 bytes") };
    }
    switch (gq.kind) {
        .near => {
            const gn = gq.near orelse return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "nearGeo requires lat, lng, radius_meters") };
            if (!partition.geo.isValidLatLng(gn.lat, gn.lng)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "nearGeo lat must be in [-90, 90] and lng in [-180, 180]") };
            }
            if (!std.math.isFinite(gn.radius_meters) or gn.radius_meters < 0.0) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "nearGeo radius_meters must be finite >= 0") };
            }
            const eff_max_r = @min(budget.max_geo_radius_meters, budgets_mod.hard_max_geo_radius_meters);
            if (gn.radius_meters > eff_max_r) {
                return .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "nearGeo radius_meters exceeds max_geo_radius_meters budget") };
            }
        },
        .within_box => {
            const gb = gq.box orelse return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "withinBox requires min_lat, min_lng, max_lat, max_lng") };
            if (!partition.geo.isValidLatLng(gb.min_lat, gb.min_lng) or !partition.geo.isValidLatLng(gb.max_lat, gb.max_lng)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "withinBox coordinates must be finite and within lat [-90, 90], lng [-180, 180]") };
            }
            if (gb.min_lat > gb.max_lat) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "withinBox min_lat must be <= max_lat") };
            }
        },
    }
    return null;
}

fn selectReadyGeoIndex(
    index_mgr: *const IndexManager,
    collection_path: Path,
    geo_field: []const u8,
    filters: []const QueryFilter,
) ?IndexDef {
    var best: ?IndexDef = null;
    var best_score: usize = 0;
    for (index_mgr.indexes.items) |*idx| {
        if (idx.state != .ready or idx.kind != .geo or idx.collection_group) continue;
        if (!matchCollectionPrefix(idx.collection_pattern, collection_path) and
            !BoundaryRegistry.matchPatternExact(idx.collection_pattern, collection_path)) continue;
        if (idx.fields.len == 0) continue;
        const last = idx.fields[idx.fields.len - 1];
        if (!std.mem.eql(u8, last.name, geo_field)) continue;
        const prefix_len = idx.fields.len - 1;
        var all_eq = true;
        for (idx.fields[0..prefix_len]) |pf| {
            if (!hasFilterOp(filters, pf.name, .eq)) {
                all_eq = false;
                break;
            }
        }
        if (!all_eq) continue;
        const score = 1 + prefix_len * 10;
        if (best == null or score > best_score) {
            best = idx.asView();
            best_score = score;
        }
    }
    return best;
}

fn buildGeoHilbertBounds(
    allocator: Allocator,
    partition_id: []const u8,
    index_id: u32,
    eq_comps: []const storage_codec.IndexKeyComponent,
    h_start: u64,
    h_end: u64,
) anyerror!KeyBounds {
    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try buildPrefixHeader(&start, allocator, partition_id, index_id, eq_comps);
    try start.append(allocator, storage_codec.KeyValueTag.geo_cell);
    try storage_codec.encodeU64Be(&start, allocator, h_start);

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try buildPrefixHeader(&end, allocator, partition_id, index_id, eq_comps);
    try end.append(allocator, storage_codec.KeyValueTag.geo_cell);
    try storage_codec.encodeU64Be(&end, allocator, h_end);
    try end.append(allocator, 0xFF);

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn buildGeoSuggestedIndex(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
    geo_field: []const u8,
    filters: []const QueryFilter,
    is_collection_group: bool,
) Allocator.Error!SuggestedIndex {
    const pattern = if (is_collection_group)
        try std.fmt.allocPrint(allocator, "**/{s}/$docId", .{collection_path.basename()})
    else blk_p: {
        var col_pat: ?[]const u8 = null;
        for (boundaries.rules.items) |rule| {
            if (matchCollectionPrefix(rule.pattern, collection_path) or
                BoundaryRegistry.matchPatternExact(rule.pattern, collection_path))
            {
                col_pat = rule.pattern;
                break;
            }
        }
        break :blk_p if (col_pat) |p|
            try allocator.dupe(u8, p)
        else
            try std.fmt.allocPrint(allocator, "{s}/$docId", .{collection_path.bytes});
    };
    errdefer allocator.free(pattern);

    var fields: std.ArrayList(IndexField) = .empty;
    errdefer {
        for (fields.items) |f| allocator.free(f.name);
        fields.deinit(allocator);
    }
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    for (filters) |f| {
        if (fields.items.len >= 4) break;
        if (f.op == .eq and !std.mem.eql(u8, f.field, "__path__") and !std.mem.eql(u8, f.field, geo_field)) {
            const gop = try seen.getOrPut(allocator, f.field);
            if (!gop.found_existing) {
                const dup = try allocator.dupe(u8, f.field);
                errdefer allocator.free(dup);
                try fields.append(allocator, .{ .name = dup, .direction = .asc });
            }
        }
    }
    const geo_dup = try allocator.dupe(u8, geo_field);
    errdefer allocator.free(geo_dup);
    try fields.append(allocator, .{ .name = geo_dup, .direction = .asc });
    const name = try std.fmt.allocPrint(allocator, "idx_{s}_geo", .{geo_field});
    errdefer allocator.free(name);
    return .{
        .name = name,
        .collection_pattern = pattern,
        .kind = .geo,
        .fields = try fields.toOwnedSlice(allocator),
        .collection_group = is_collection_group,
    };
}

const EffectiveHybridResult = union(enum) {
    none,
    ok: ast_mod.HybridRrfSpec,
    contradictory: []const u8,
};

fn effectiveHybridSpec(ast: QueryAst) EffectiveHybridResult {
    if (ast.hybrid) |hyb| {
        if (ast.fulltext_score and !hyb.bm25_only) {
            return .{ .contradictory = "fulltext_score cannot be combined with hybrid.bm25_only == false" };
        }
        return .{ .ok = hyb };
    }
    if (ast.fulltext_score) {
        return .{ .ok = .{
            .bm25_only = true,
            .vector_weight = 0.0,
        } };
    }
    return .none;
}

fn validateHybridSpec(allocator: Allocator, ast: QueryAst, hyb: ast_mod.HybridRrfSpec) Allocator.Error!?PlanFailure {
    if (ast.count_only) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid/BM25 ranking cannot be combined with count_only") };
    }
    if (ast.aggregate != null) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid/BM25 ranking cannot be combined with aggregate") };
    }
    if (ast.fulltext == null) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid/BM25 ranking requires fulltext query") };
    }
    if (hyb.bm25_only) {
        if (ast.vector != null) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "bm25_only/fulltext_score mode cannot specify vector query") };
        }
        if (!std.math.isFinite(hyb.vector_weight) or hyb.vector_weight != 0.0) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "bm25_only mode requires vector_weight == 0.0") };
        }
    } else {
        if (ast.vector == null) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid RRF requires both fulltext and vector queries") };
        }
    }
    if (hyb.rrf_k == 0 or hyb.rrf_k > 10_000) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid rrf_k must be in 1..10000") };
    }
    if (hyb.candidate_multiplier == 0 or hyb.candidate_multiplier > 16) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid candidate_multiplier must be in 1..16") };
    }
    if (hyb.bm25_k > ast_mod.max_hybrid_k or hyb.vector_k > ast_mod.max_hybrid_k) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid bm25_k and vector_k must be <= 1000") };
    }
    if (!std.math.isFinite(hyb.bm25_weight) or hyb.bm25_weight < 0.0 or
        !std.math.isFinite(hyb.vector_weight) or hyb.vector_weight < 0.0 or
        (hyb.bm25_weight + hyb.vector_weight) <= 0.0)
    {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "hybrid weights must be finite, >= 0, and sum > 0") };
    }
    if (!std.math.isFinite(hyb.bm25_k1) or hyb.bm25_k1 < 0.0 or hyb.bm25_k1 > 10.0) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "bm25_k1 must be finite in [0.0, 10.0]") };
    }
    if (!std.math.isFinite(hyb.bm25_b) or hyb.bm25_b < 0.0 or hyb.bm25_b > 1.0) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "bm25_b must be finite in [0.0, 1.0]") };
    }
    if (ast.limit) |lim| {
        if (lim > ast_mod.max_hybrid_k) {
            return .{ .code = .query_too_expensive, .message = try allocator.dupe(u8, "hybrid limit exceeds max_hybrid_k (1000)") };
        }
    }
    return null;
}

fn validateAggregateSpec(allocator: Allocator, ast: QueryAst, agg: ast_mod.AggregateSpec) Allocator.Error!?PlanFailure {
    if (ast.count_only) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate cannot be combined with count_only") };
    }
    if (ast.vector != null) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate cannot be combined with vector search") };
    }
    if (ast.include_refs.len > 0) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate cannot be combined with include_refs") };
    }
    if (ast.projection.len > 0) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate cannot be combined with projection") };
    }
    if (agg.aggs.len == 0 or agg.aggs.len > ast_mod.max_agg_expressions) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate requires 1..8 expressions") };
    }
    if (agg.group_by.len > ast_mod.max_agg_group_by_fields) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "group_by exceeds max 4 fields") };
    }
    if (agg.group_limit) |gl| {
        if (gl == 0 or gl > budgets_mod.hard_max_agg_groups) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "group_limit must be 1..4096") };
        }
    }
    for (agg.group_by, 0..) |gf, i| {
        if (gf.len == 0 or gf.len > 256 or !std.unicode.utf8ValidateSlice(gf)) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "group_by field must be 1..256 UTF-8 bytes") };
        }
        for (agg.group_by[0..i]) |prev| {
            if (std.mem.eql(u8, prev, gf)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "duplicate group_by field") };
            }
        }
    }
    for (agg.aggs, 0..) |expr, i| {
        if (expr.alias.len == 0 or expr.alias.len > ast_mod.max_agg_alias_bytes or !std.unicode.utf8ValidateSlice(expr.alias)) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate alias must be 1..64 UTF-8 bytes") };
        }
        for (agg.aggs[0..i]) |prev| {
            if (std.mem.eql(u8, prev.alias, expr.alias)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "duplicate aggregate alias") };
            }
        }
        for (agg.group_by) |gf| {
            if (std.mem.eql(u8, gf, expr.alias)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate alias cannot collide with group_by field") };
            }
        }
        if (expr.op != .count) {
            const fld = expr.field orelse {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "sum/avg/min/max aggregate requires a field") };
            };
            if (fld.len == 0 or fld.len > 256 or !std.unicode.utf8ValidateSlice(fld)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate field must be 1..256 UTF-8 bytes") };
            }
        } else if (expr.field) |fld| {
            if (fld.len == 0 or fld.len > 256 or !std.unicode.utf8ValidateSlice(fld)) {
                return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "aggregate field must be 1..256 UTF-8 bytes") };
            }
        }
    }
    if (agg.group_order_by.len > ast_mod.max_query_order_by) {
        return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "group_order_by exceeds max_query_order_by") };
    }
    for (agg.group_order_by) |ob| {
        if (ob.field.len == 0 or ob.field.len > 256 or !std.unicode.utf8ValidateSlice(ob.field)) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "group_order_by field must be 1..256 UTF-8 bytes") };
        }
        var found = false;
        for (agg.group_by) |gf| {
            if (std.mem.eql(u8, gf, ob.field)) {
                found = true;
                break;
            }
        }
        if (!found) {
            for (agg.aggs) |expr| {
                if (std.mem.eql(u8, expr.alias, ob.field)) {
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            return .{ .code = .invalid_argument, .message = try allocator.dupe(u8, "group_order_by field must reference a group_by field or aggregate alias") };
        }
    }
    return null;
}

fn isFieldGuaranteedNonAbsent(filters: []const QueryFilter, field: []const u8) bool {
    for (filters) |f| {
        if (!std.mem.eql(u8, f.field, field)) continue;
        switch (f.op) {
            .eq, .ne, .lt, .le, .gt, .ge, .in, .starts_with, .not_in, .array_contains, .array_contains_any => return true,
            .exists => if (f.value == .boolean and f.value.boolean) return true,
        }
    }
    return false;
}

fn isStreamingOrderedAggEligible(
    idx_def: IndexDef,
    eq_len: usize,
    group_by: []const []const u8,
    filters: []const QueryFilter,
) bool {
    if (eq_len + group_by.len > idx_def.fields.len) return false;
    for (group_by, 0..) |gf, i| {
        if (!std.mem.eql(u8, idx_def.fields[eq_len + i].name, gf)) return false;
    }
    // Check that no earlier index field has a range filter breaking group_by[0] contiguity
    for (idx_def.fields[0..eq_len]) |eq_f| {
        if (!hasFilterOp(filters, eq_f.name, .eq)) return false;
    }
    // Every field in def.fields[eq_len..] must be guaranteed non-absent by `filters`
    // because 0x02 indexes omit documents with any `.absent` indexed field.
    for (idx_def.fields[eq_len..]) |idx_f| {
        if (!isFieldGuaranteedNonAbsent(filters, idx_f.name)) return false;
    }
    return true;
}

fn buildShortCircuitPlan(allocator: Allocator, partition_id: []const u8, ast: QueryAst) Allocator.Error!PhysicalPlan {
    const agg_owned: ?agg_mod.OwnedAggregateSpec = if (ast.aggregate) |agg|
        try agg_mod.OwnedAggregateSpec.fromSpec(allocator, agg)
    else
        null;
    errdefer if (agg_owned) |a| a.deinit(allocator);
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
        .aggregate = agg_owned,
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

fn canUseCollectionGroupPresenceIndex(filters: []const QueryFilter, order_by: []const QueryOrderBy) bool {
    if (hasNonPathAscOrderBy(order_by)) return false;
    for (filters) |f| {
        if (std.mem.eql(u8, f.field, "__path__")) continue;
        if (f.op == .exists and f.value == .boolean and !f.value.boolean) continue;
        return false;
    }
    return true;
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
        const is_field_restricted = if (target_field) |tf| tf.len > 0 else false;
        if (is_field_restricted) {
            const tf = target_field.?;
            if (def.fields.len > 0) {
                var field_covered = false;
                for (def.fields) |f| {
                    if (std.mem.eql(u8, f.name, tf)) {
                        field_covered = true;
                        break;
                    }
                }
                if (!field_covered) continue;
            }
        } else {
            // Unrestricted fulltext search across all fields MUST ONLY accept an all-fields
            // fulltext index (`def.fields.len == 0`), never a declared-field-only index.
            if (def.fields.len > 0) continue;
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
            errdefer allocator.free(fields);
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
    require_all_fields_non_absent: bool,
) ?IndexCandidate {
    var best: ?IndexCandidate = null;

    for (index_mgr.indexes.items) |*owned| {
        // STRICT invariant: ONLY READY indexes may ever be selected!
        if (owned.state != .ready) continue;
        if (owned.kind == .fulltext or owned.kind == .vector or owned.kind == .geo or owned.collection_group) continue;

        const def = owned.asView();
        if (!matchCollectionPrefix(def.collection_pattern, collection_path) and
            !BoundaryRegistry.matchPatternExact(def.collection_pattern, collection_path))
        {
            continue;
        }

        const cand = evaluateIndexCompatibility(def, filters, order_by, require_all_fields_non_absent) orelse continue;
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
    require_all_fields_non_absent: bool,
) ?IndexCandidate {
    // CRITICAL sparse-index safety rule: a `0x02` index omits any document where ANY indexed
    // field is `.absent`. Therefore, if a branch has `exists(f, false)`, we MUST reject any
    // index containing `f` or any dotted sub-field `f.*` at ANY position.
    for (filters) |flt| {
        if (flt.op == .exists and flt.value == .boolean and !flt.value.boolean) {
            for (def.fields) |idx_f| {
                if (std.mem.eql(u8, idx_f.name, flt.field)) return null;
                if (idx_f.name.len > flt.field.len and
                    std.mem.startsWith(u8, idx_f.name, flt.field) and
                    idx_f.name[flt.field.len] == '.')
                {
                    return null;
                }
            }
        }
    }

    // For aggregations and count_only, every field in a sparse `0x02` index must be proven
    // non-absent by `filters` so documents missing unused trailing index fields are never silently
    // omitted from COUNT/SUM/GROUP BY.
    if (require_all_fields_non_absent) {
        for (def.fields) |idx_f| {
            if (!isFieldGuaranteedNonAbsent(filters, idx_f.name)) return null;
        }
    }

    if (def.kind == .array_contains) {
        if (def.fields.len == 0) return null;
        const has_ac = findArrayContainsValue(filters, def.fields[0].name) != null;
        const has_aca = findArrayContainsAnyValues(filters, def.fields[0].name) != null;
        if (!has_ac and !has_aca) return null;
        return .{
            .def = def,
            .eq_len = 0,
            .in_field_idx = null,
            .preserves_order = order_by.len == 0 and !has_aca,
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

    // Check if the field at `eq_len` matches range (<, <=, >, >=, startsWith), !=, not_in, or exists(true)
    var range_matched: usize = 0;
    var ne_matched: usize = 0;
    if (eq_len < def.fields.len) {
        const rf = def.fields[eq_len].name;
        if (hasRangeFilter(filters, rf)) {
            range_matched = 1;
        } else if (hasFilterOp(filters, rf, .ne) or
            hasFilterOp(filters, rf, .not_in) or
            hasExistsTrueFilter(filters, rf))
        {
            ne_matched = 1;
        }
    }

    // Check order_by compatibility: remaining non-constant order_by items must match idx.fields[eq_len..]
    var ob_idx: usize = 0;
    var idx_pos: usize = eq_len;
    var matched_non_path_ob: usize = 0;
    while (ob_idx < order_by.len) : (ob_idx += 1) {
        const ob = order_by[ob_idx];
        if (std.mem.eql(u8, ob.field, "__path__") and ob.direction == .asc) {
            // path ASC is always the implicit tie-breaker at the end
            break;
        }
        // If this order_by field is fixed to a single constant value by ==, it's a no-op for ordering
        if (isExactEqBound(def.fields[0..eq_len], filters, ob.field)) {
            matched_non_path_ob += 1;
            continue;
        }
        if (idx_pos >= def.fields.len) return null;
        if (!std.mem.eql(u8, def.fields[idx_pos].name, ob.field)) return null;
        if (def.fields[idx_pos].direction != ob.direction) return null;
        idx_pos += 1;
        matched_non_path_ob += 1;
    }

    // Require the index to actually serve at least one filter or non-__path__ order_by field.
    // A sparse index with fields.len > 0 must NEVER match a query that only orders by `__path__ ASC`
    // without constraining any indexed field, as it would silently omit documents missing its fields.
    if (eq_len == 0 and range_matched == 0 and ne_matched == 0 and matched_non_path_ob == 0) {
        return null;
    }

    const preserves_order = (in_field_idx == null) and (idx_pos == def.fields.len);

    // Score: prefer more equality matches, then range match, then order_by match, then order-preserving, then fewer unused fields
    const order_bonus: usize = if (matched_non_path_ob > 0) 50 else 0;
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
                .lt, .le, .gt, .ge, .starts_with => return true,
                else => {},
            }
        }
    }
    return false;
}

fn hasExistsTrueFilter(filters: []const QueryFilter, field: []const u8) bool {
    for (filters) |f| {
        if (f.op == .exists and std.mem.eql(u8, f.field, field) and f.value == .boolean and f.value.boolean) {
            return true;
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

fn findArrayContainsAnyValues(filters: []const QueryFilter, field: []const u8) ?[]const Value {
    for (filters) |f| {
        if (f.op == .array_contains_any and std.mem.eql(u8, f.field, field) and f.value == .array) return f.value.array;
    }
    return null;
}

fn validateFilterSlice(allocator: Allocator, filters: []const QueryFilter, max_or_branches: usize) Allocator.Error!?PlanFailure {
    for (filters) |f| {
        switch (f.op) {
            .starts_with => {
                if (f.value != .string or !std.unicode.utf8ValidateSlice(f.value.string)) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "startsWith filter requires a valid UTF-8 string value"),
                    };
                }
            },
            .exists => {
                if (f.value != .boolean) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "exists filter requires a boolean value"),
                    };
                }
            },
            .array_contains_any => {
                if (f.value != .array) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "array-contains-any filter requires an array value"),
                    };
                }
                if (f.value.array.len > max_or_branches) {
                    return .{
                        .code = .query_too_expensive,
                        .message = try allocator.dupe(u8, "array-contains-any values exceed max_or_branches"),
                    };
                }
            },
            .not_in => {
                if (f.value != .array) {
                    return .{
                        .code = .invalid_argument,
                        .message = try allocator.dupe(u8, "not-in filter requires an array value"),
                    };
                }
                if (f.value.array.len > max_or_branches) {
                    return .{
                        .code = .query_too_expensive,
                        .message = try allocator.dupe(u8, "not-in values exceed max_or_branches"),
                    };
                }
            },
            else => {},
        }
    }
    return null;
}

fn validateFilterNode(allocator: Allocator, node: FilterNode, max_or_branches: usize) Allocator.Error!?PlanFailure {
    return switch (node) {
        .predicate => |f| validateFilterSlice(allocator, &.{f}, max_or_branches),
        .and_nodes => |nodes| blk: {
            for (nodes) |n| {
                if (try validateFilterNode(allocator, n, max_or_branches)) |fail| break :blk fail;
            }
            break :blk null;
        },
        .or_nodes => |nodes| blk: {
            for (nodes) |n| {
                if (try validateFilterNode(allocator, n, max_or_branches)) |fail| break :blk fail;
            }
            break :blk null;
        },
    };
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
    var starts_with_prefix: ?[]const u8 = null;

    for (filters) |f| {
        if (!std.mem.eql(u8, f.field, range_field.name)) continue;
        switch (f.op) {
            .starts_with => {
                if (f.value == .string) {
                    if (starts_with_prefix == null or f.value.string.len > starts_with_prefix.?.len) {
                        starts_with_prefix = f.value.string;
                    }
                }
            },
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

    if (starts_with_prefix) |sw_pfx| {
        var sw_start: std.ArrayList(u8) = .empty;
        defer sw_start.deinit(allocator);
        try sw_start.appendSlice(allocator, prefix.items);

        var sw_end: std.ArrayList(u8) = .empty;
        defer sw_end.deinit(allocator);
        try sw_end.appendSlice(allocator, prefix.items);

        var enc_str: std.ArrayList(u8) = .empty;
        defer enc_str.deinit(allocator);
        try enc_str.append(allocator, storage_codec.KeyValueTag.string);
        try storage_codec.encodeBytesNoTerm(&enc_str, allocator, sw_pfx);

        if (range_field.direction == .asc) {
            try sw_start.appendSlice(allocator, enc_str.items);
            try sw_end.appendSlice(allocator, enc_str.items);
            try sw_end.append(allocator, 0xFF);
        } else {
            const s0 = sw_start.items.len;
            try sw_start.appendSlice(allocator, enc_str.items);
            for (sw_start.items[s0..]) |*b| b.* ^= 0xFF;
            try sw_end.appendSlice(allocator, sw_start.items[s0..]);
            try sw_end.appendSlice(allocator, &.{ 0xFF, 0xFF, 0xFF });
        }

        // Intersect [start, end) with [sw_start, sw_end)
        if (std.mem.order(u8, sw_start.items, start.items) == .gt) {
            start.clearRetainingCapacity();
            try start.appendSlice(allocator, sw_start.items);
        }
        if (std.mem.order(u8, sw_end.items, end.items) == .lt) {
            end.clearRetainingCapacity();
            try end.appendSlice(allocator, sw_end.items);
        }
        // Guard inverted empty range so LSM iterator stays valid (start == end -> 0 rows)
        if (std.mem.order(u8, start.items, end.items) == .gt) {
            end.clearRetainingCapacity();
            try end.appendSlice(allocator, start.items);
        }
    }

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn isExcludedByExistsFalse(filters: []const QueryFilter, field: []const u8) bool {
    for (filters) |flt| {
        if (flt.op == .exists and flt.value == .boolean and !flt.value.boolean) {
            if (std.mem.eql(u8, field, flt.field)) return true;
            if (field.len > flt.field.len and
                std.mem.startsWith(u8, field, flt.field) and
                field[flt.field.len] == '.')
            {
                return true;
            }
        }
    }
    return false;
}

fn buildSuggestedIndex(
    allocator: Allocator,
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
    filters: []const QueryFilter,
    order_by: []const QueryOrderBy,
) Allocator.Error!?SuggestedIndex {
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

    // Check if an array_contains or array_contains_any filter is present without conflicting order_by
    for (filters) |f| {
        if (f.op == .array_contains or f.op == .array_contains_any) {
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
        if (isExcludedByExistsFalse(filters, f.field)) continue;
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
    // 2. Range / ne / starts_with / not_in / exists(true) field (NEVER suggest sparse index for exists(false))
    if (fields.items.len < ast_mod.max_suggested_index_fields) {
        for (filters) |f| {
            if (std.mem.eql(u8, f.field, "__path__")) continue;
            if (isExcludedByExistsFalse(filters, f.field)) continue;
            const is_exists_true = (f.op == .exists and f.value == .boolean and f.value.boolean);
            switch (f.op) {
                .lt, .le, .gt, .ge, .ne, .starts_with, .not_in => {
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
                .exists => if (is_exists_true) {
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
    // 3. Remaining order_by fields (NEVER reintroduce fields excluded by exists(f, false))
    for (order_by) |ob| {
        if (fields.items.len >= ast_mod.max_suggested_index_fields) break;
        if (std.mem.eql(u8, ob.field, "__path__")) continue;
        if (isExcludedByExistsFalse(filters, ob.field)) continue;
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

    if (fields.items.len == 0) {
        fields.deinit(allocator);
        allocator.free(pattern);
        return null;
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
    const suggested = (try buildSuggestedIndex(testing.allocator, &boundaries, col, &.{}, many_ob)).?;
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
