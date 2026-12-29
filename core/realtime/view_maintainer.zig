const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const types = @import("types.zig");

const Path = model.Path;
const Value = model.Value;
const RecordEnvelope = model.RecordEnvelope;
const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const PartitionEngine = partition.PartitionEngine;
const AuthContext = security.AuthContext;
const QueryAst = query.QueryAst;
const QueryFilter = query.QueryFilter;
const QueryOrderBy = query.QueryOrderBy;
const FilterNode = query.FilterNode;
const CostBudget = query.CostBudget;
const Executor = query.Executor;
const PageCursor = query.PageCursor;

pub const InvalidateSignal = struct {
    sub_id: u64,
    partition_id: []const u8,
    revision: u64,
    trigger_path: ?Path = null,
    trigger_doc: ?Value = null,

    pub fn clone(self: InvalidateSignal, allocator: Allocator) Allocator.Error!InvalidateSignal {
        const pid = try allocator.dupe(u8, self.partition_id);
        errdefer allocator.free(pid);
        const tp = if (self.trigger_path) |p| try p.clone(allocator) else null;
        errdefer if (tp) |p| p.deinit(allocator);
        const td = if (self.trigger_doc) |d| try d.clone(allocator) else null;
        return .{
            .sub_id = self.sub_id,
            .partition_id = pid,
            .revision = self.revision,
            .trigger_path = tp,
            .trigger_doc = td,
        };
    }

    pub fn deinit(self: InvalidateSignal, allocator: Allocator) void {
        allocator.free(self.partition_id);
        if (self.trigger_path) |p| p.deinit(allocator);
        if (self.trigger_doc) |d| d.deinit(allocator);
    }
};

pub const ViewDeltaKind = enum(u8) {
    enter = 0,
    update = 1,
    exit = 2,
    refill = 3,
};

pub const ViewDelta = struct {
    kind: ViewDeltaKind,
    record_path: Path,
    old_rank: ?usize = null,
    new_rank: ?usize = null,
    record: ?RecordEnvelope = null,
    full_payload: ?Value = null,
    revision: u64,
    ordinal: u32,

    pub fn clone(self: ViewDelta, allocator: Allocator) Allocator.Error!ViewDelta {
        const rp = try self.record_path.clone(allocator);
        errdefer rp.deinit(allocator);
        const rec = if (self.record) |r| try r.clone(allocator) else null;
        errdefer if (rec) |r| r.deinit(allocator);
        const fp = if (self.full_payload) |v| try v.clone(allocator) else null;
        return .{
            .kind = self.kind,
            .record_path = rp,
            .old_rank = self.old_rank,
            .new_rank = self.new_rank,
            .record = rec,
            .full_payload = fp,
            .revision = self.revision,
            .ordinal = self.ordinal,
        };
    }

    pub fn deinit(self: ViewDelta, allocator: Allocator) void {
        self.record_path.deinit(allocator);
        if (self.record) |r| r.deinit(allocator);
        if (self.full_payload) |v| v.deinit(allocator);
    }
};

pub const ViewKey = struct {
    query_hash: u64,
    security_context_key: []const u8,
};

const OwnedFulltextSpec = struct {
    field: ?[]u8,
    text: []u8,
    match_mode: query.FulltextMatchMode,

    fn fromQuery(allocator: Allocator, ftq: query.FulltextQuery) Allocator.Error!OwnedFulltextSpec {
        const fld = if (ftq.field) |f| try allocator.dupe(u8, f) else null;
        errdefer if (fld) |f| allocator.free(f);
        const txt = try allocator.dupe(u8, ftq.text);
        return .{
            .field = fld,
            .text = txt,
            .match_mode = ftq.match_mode,
        };
    }

    fn deinit(self: OwnedFulltextSpec, allocator: Allocator) void {
        if (self.field) |f| allocator.free(f);
        allocator.free(self.text);
    }

    fn asQuery(self: OwnedFulltextSpec) query.FulltextQuery {
        return .{
            .field = self.field,
            .text = self.text,
            .match_mode = self.match_mode,
        };
    }
};

const OwnedQuerySpec = struct {
    collection_path: Path,
    filters: []QueryFilter,
    filter_tree: ?FilterNode,
    or_groups_owned: [][]QueryFilter = &.{},
    or_groups_view: [][]const QueryFilter = &.{},
    fulltext: ?OwnedFulltextSpec = null,
    order_by: []QueryOrderBy,
    limit: ?u32,
    shallow: bool,
    depth: ?u16,
    projection: [][]u8,
    count_only: bool,
    include_refs: [][]u8,

    fn fromAst(allocator: Allocator, ast: QueryAst) Allocator.Error!OwnedQuerySpec {
        const cp = try ast.collection_path.clone(allocator);
        errdefer cp.deinit(allocator);

        const flt = try allocator.alloc(QueryFilter, ast.filters.len);
        var flt_init: usize = 0;
        errdefer {
            for (flt[0..flt_init]) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(flt);
        }
        for (ast.filters, 0..) |f, i| {
            flt[i] = .{
                .field = try allocator.dupe(u8, f.field),
                .op = f.op,
                .value = try f.value.clone(allocator),
            };
            flt_init += 1;
        }

        const ft = if (ast.filter_tree) |tree| try cloneFilterNode(allocator, tree) else null;
        errdefer if (ft) |tree| deinitFilterNode(allocator, tree);

        var og_owned: [][]QueryFilter = &.{};
        var og_view: [][]const QueryFilter = &.{};
        var og_init: usize = 0;
        errdefer {
            for (og_owned[0..og_init]) |grp| {
                for (grp) |f| {
                    allocator.free(f.field);
                    f.value.deinit(allocator);
                }
                allocator.free(grp);
            }
            if (og_owned.len > 0) allocator.free(og_owned);
            if (og_view.len > 0) allocator.free(og_view);
        }
        if (ast.or_groups.len > 0) {
            og_owned = try allocator.alloc([]QueryFilter, ast.or_groups.len);
            og_view = try allocator.alloc([]const QueryFilter, ast.or_groups.len);
            for (ast.or_groups, 0..) |grp, gi| {
                const cloned_grp = try allocator.alloc(QueryFilter, grp.len);
                var fi_init: usize = 0;
                errdefer {
                    for (cloned_grp[0..fi_init]) |f| {
                        allocator.free(f.field);
                        f.value.deinit(allocator);
                    }
                    allocator.free(cloned_grp);
                }
                for (grp, 0..) |f, fi| {
                    cloned_grp[fi] = .{
                        .field = try allocator.dupe(u8, f.field),
                        .op = f.op,
                        .value = try f.value.clone(allocator),
                    };
                    fi_init += 1;
                }
                og_owned[gi] = cloned_grp;
                og_view[gi] = cloned_grp;
                og_init += 1;
            }
        }

        const ft_spec = if (ast.fulltext) |ftq| try OwnedFulltextSpec.fromQuery(allocator, ftq) else null;
        errdefer if (ft_spec) |fts| fts.deinit(allocator);

        const ob = try allocator.alloc(QueryOrderBy, ast.order_by.len);
        var ob_init: usize = 0;
        errdefer {
            for (ob[0..ob_init]) |o| allocator.free(o.field);
            allocator.free(ob);
        }
        for (ast.order_by, 0..) |o, i| {
            ob[i] = .{
                .field = try allocator.dupe(u8, o.field),
                .direction = o.direction,
            };
            ob_init += 1;
        }

        const proj = try cloneStringSlice(allocator, ast.projection);
        errdefer freeStringSlice(allocator, proj);

        const refs = try cloneStringSlice(allocator, ast.include_refs);

        return .{
            .collection_path = cp,
            .filters = flt,
            .filter_tree = ft,
            .or_groups_owned = og_owned,
            .or_groups_view = og_view,
            .fulltext = ft_spec,
            .order_by = ob,
            .limit = ast.limit,
            .shallow = ast.shallow,
            .depth = ast.depth,
            .projection = proj,
            .count_only = ast.count_only,
            .include_refs = refs,
        };
    }

    fn deinit(self: OwnedQuerySpec, allocator: Allocator) void {
        self.collection_path.deinit(allocator);
        for (self.filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(self.filters);
        if (self.filter_tree) |tree| deinitFilterNode(allocator, tree);
        for (self.or_groups_owned) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        if (self.or_groups_owned.len > 0) allocator.free(self.or_groups_owned);
        if (self.or_groups_view.len > 0) allocator.free(self.or_groups_view);
        if (self.fulltext) |fts| fts.deinit(allocator);
        for (self.order_by) |o| allocator.free(o.field);
        allocator.free(self.order_by);
        freeStringSlice(allocator, self.projection);
        freeStringSlice(allocator, self.include_refs);
    }

    fn asFullQueryAst(self: *const OwnedQuerySpec, limit_override: ?u32, page_cursor: ?PageCursor) QueryAst {
        return .{
            .collection_path = self.collection_path,
            .filters = self.filters,
            .filter_tree = self.filter_tree,
            .or_groups = self.or_groups_view,
            .fulltext = if (self.fulltext) |fts| fts.asQuery() else null,
            .order_by = self.order_by,
            .limit = limit_override orelse self.limit,
            .page_cursor = page_cursor,
            .shallow = self.shallow,
            .depth = self.depth,
            .projection = &.{}, // keep full payload inside SharedView
            .count_only = false,
            .include_refs = &.{},
        };
    }
};

pub const SharedView = struct {
    view_id: u64,
    query_hash: u64,
    security_context_key: []u8,
    partition_id: []u8,
    spec: OwnedQuerySpec,
    eff_order_by: []QueryOrderBy,
    auth: ?AuthContext,
    budget: CostBudget,
    limit_k: usize,
    items: std.ArrayList(RecordEnvelope) = .empty,
    retained_bytes: usize = 0,
    last_revision: u64 = 0,
    last_ordinal: u32 = 0,
    has_last_event: bool = false,
    security_version: u64 = 1,
    subscribers: std.ArrayList(u64) = .empty,
    tenant_refcounts: std.StringHashMapUnmanaged(usize) = .empty,

    fn deinit(self: *SharedView, allocator: Allocator) void {
        allocator.free(self.security_context_key);
        allocator.free(self.partition_id);
        self.spec.deinit(allocator);
        for (self.eff_order_by) |o| allocator.free(o.field);
        allocator.free(self.eff_order_by);
        if (self.auth) |a| a.deinit(allocator);
        for (self.items.items) |r| r.deinit(allocator);
        self.items.deinit(allocator);
        self.subscribers.deinit(allocator);
        var tit = self.tenant_refcounts.keyIterator();
        while (tit.next()) |k| allocator.free(k.*);
        self.tenant_refcounts.deinit(allocator);
    }

    fn shouldAcceptEvent(self: *const SharedView, revision: u64, ordinal: u32) bool {
        if (!self.has_last_event) return true;
        if (revision > self.last_revision) return true;
        if (revision < self.last_revision) return false;
        return ordinal > self.last_ordinal;
    }

    fn markEventSeen(self: *SharedView, revision: u64, ordinal: u32) void {
        if (!self.has_last_event or revision > self.last_revision or
            (revision == self.last_revision and ordinal > self.last_ordinal))
        {
            self.last_revision = revision;
            self.last_ordinal = ordinal;
            self.has_last_event = true;
        }
    }
};

const ClassCSub = struct {
    sub_id: u64,
    partition_id: []u8,
    throttle_window_ns: u64,
    last_emitted_ns: i64 = 0,
    has_emitted: bool = false,
    pending_revision: ?u64 = null,
    pending_trigger_path: ?Path = null,
    pending_trigger_doc: ?Value = null,

    fn deinit(self: *ClassCSub, allocator: Allocator) void {
        allocator.free(self.partition_id);
        if (self.pending_trigger_path) |p| p.deinit(allocator);
        if (self.pending_trigger_doc) |d| d.deinit(allocator);
    }
};

pub const ViewSubscriptionAttachment = struct {
    view_id: u64,
    snapshot_items: []RecordEnvelope,
    snapshot_revision: u64,
    security_version: u64,

    pub fn deinit(self: ViewSubscriptionAttachment, allocator: Allocator) void {
        for (self.snapshot_items) |r| r.deinit(allocator);
        allocator.free(self.snapshot_items);
    }
};

pub const ViewEvalOutput = struct {
    view_id: u64,
    subscriber_ids: []const u64,
    deltas: []ViewDelta,
    budget_exceeded: bool = false,
    revoked: bool = false,

    pub fn deinit(self: ViewEvalOutput, allocator: Allocator) void {
        for (self.deltas) |d| d.deinit(allocator);
        allocator.free(self.deltas);
    }
};

const SubViewBinding = struct {
    view_id: u64,
    tenant_key: []u8,
};

const TenantViewStats = struct {
    retained_bytes: usize = 0,
    view_count: usize = 0,
};

/// Estimates the decoded in-memory byte footprint of a retained `RecordEnvelope`
/// inside `SharedView.items`, including struct headers, partition/path slices, keys,
/// strings, bytes, references, and nested arrays/objects.
pub fn estimateRecordEnvelopeBytes(rec: RecordEnvelope) usize {
    return query.ref_resolver.estimateRecordBytes(rec);
}

fn estimateItemsBytes(items: []const RecordEnvelope) usize {
    var total: usize = 0;
    for (items) |rec| {
        total +|= estimateRecordEnvelopeBytes(rec);
    }
    return total;
}

/// Maintains:
/// - Bounded Class B sorted top-K views (`LIMIT K`) with view mutualization/sharing across
///   identical `(query_hash, security_context_key)` and bounded K+1 / re-scan refill.
/// - Per-view, per-tenant, and global retained payload byte budgets on `SharedView.items`.
/// - Class C throttled invalidation token emission (`InvalidateSignal`).
pub const ViewMaintainer = struct {
    allocator: Allocator,
    partition_engine: *PartitionEngine,
    next_view_id: u64 = 1,

    max_view_retained_bytes: usize = types.default_max_view_retained_bytes,
    max_tenant_view_bytes: usize = types.default_max_tenant_view_bytes,
    max_total_view_bytes: usize = types.default_max_total_view_bytes,

    total_retained_bytes: usize = 0,
    tenant_view_stats: std.StringHashMapUnmanaged(TenantViewStats) = .empty,

    views: std.AutoHashMapUnmanaged(u64, *SharedView) = .empty,
    by_view_key: std.StringHashMapUnmanaged(u64) = .empty,
    sub_to_view: std.AutoHashMapUnmanaged(u64, SubViewBinding) = .empty,

    class_c_subs: std.AutoHashMapUnmanaged(u64, *ClassCSub) = .empty,
    pending_class_c_subs: std.AutoHashMapUnmanaged(u64, void) = .empty,

    pub fn init(allocator: Allocator, partition_engine: *PartitionEngine) ViewMaintainer {
        return .{
            .allocator = allocator,
            .partition_engine = partition_engine,
        };
    }

    pub fn deinit(self: *ViewMaintainer) void {
        var vit = self.views.valueIterator();
        while (vit.next()) |vp| {
            vp.*.deinit(self.allocator);
            self.allocator.destroy(vp.*);
        }
        self.views.deinit(self.allocator);

        var kit = self.by_view_key.keyIterator();
        while (kit.next()) |k| self.allocator.free(k.*);
        self.by_view_key.deinit(self.allocator);

        var sit = self.sub_to_view.valueIterator();
        while (sit.next()) |binding| self.allocator.free(binding.tenant_key);
        self.sub_to_view.deinit(self.allocator);

        var tit = self.tenant_view_stats.keyIterator();
        while (tit.next()) |k| self.allocator.free(k.*);
        self.tenant_view_stats.deinit(self.allocator);
        self.total_retained_bytes = 0;

        var cit = self.class_c_subs.valueIterator();
        while (cit.next()) |cp| {
            cp.*.deinit(self.allocator);
            self.allocator.destroy(cp.*);
        }
        self.class_c_subs.deinit(self.allocator);
        self.pending_class_c_subs.deinit(self.allocator);
    }

    pub fn sharedViewCount(self: *const ViewMaintainer) usize {
        return self.views.count();
    }

    pub fn totalRetainedBytes(self: *const ViewMaintainer) usize {
        return self.total_retained_bytes;
    }

    pub fn tenantRetainedBytes(self: *const ViewMaintainer, tenant_key: []const u8) usize {
        const st = self.tenant_view_stats.get(tenant_key) orelse return 0;
        return st.retained_bytes;
    }

    pub fn getViewForSub(self: *const ViewMaintainer, sub_id: u64) ?*SharedView {
        const binding = self.sub_to_view.get(sub_id) orelse return null;
        return self.views.get(binding.view_id);
    }

    /// Checks whether moving `sub_ids` (any Class B subs on a rebinding connection) to
    /// `new_tenant_key` fits within `max_tenant_view_bytes`.
    pub fn canRebindSubsTenant(
        self: *const ViewMaintainer,
        sub_ids: []const u64,
        new_tenant_key: []const u8,
    ) Allocator.Error!bool {
        if (self.max_tenant_view_bytes == 0 or sub_ids.len == 0) return true;
        var seen_views: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer seen_views.deinit(self.allocator);

        var extra_bytes: usize = 0;
        for (sub_ids) |sid| {
            const binding = self.sub_to_view.get(sid) orelse continue;
            if (std.mem.eql(u8, binding.tenant_key, new_tenant_key)) continue;
            const gop = try seen_views.getOrPut(self.allocator, binding.view_id);
            if (gop.found_existing) continue;
            const view = self.views.get(binding.view_id) orelse continue;
            if (!view.tenant_refcounts.contains(new_tenant_key)) {
                extra_bytes +|= view.retained_bytes;
            }
        }
        return (self.tenantRetainedBytes(new_tenant_key) +| extra_bytes) <= self.max_tenant_view_bytes;
    }

    /// Transfers tenant view-memory accounting for all Class B subscriptions in `sub_ids`
    /// to `new_tenant_key` after `canRebindSubsTenant` succeeds.
    pub fn rebindSubsTenant(
        self: *ViewMaintainer,
        sub_ids: []const u64,
        new_tenant_key: []const u8,
    ) Allocator.Error!void {
        for (sub_ids) |sid| {
            const binding = self.sub_to_view.getPtr(sid) orelse continue;
            if (std.mem.eql(u8, binding.tenant_key, new_tenant_key)) continue;
            const view = self.views.get(binding.view_id) orelse continue;

            const new_t_dup = try self.allocator.dupe(u8, new_tenant_key);
            errdefer self.allocator.free(new_t_dup);
            try self.addTenantRefToView(view, new_tenant_key);

            const old_t = binding.tenant_key;
            self.removeTenantRefFromView(view, old_t);
            self.allocator.free(old_t);
            binding.tenant_key = new_t_dup;
        }
    }

    /// Updates `view.auth`'s effective expiration timestamp on a valid non-ephemeral JWT
    /// refresh so a shared view with active refreshed subscribers does not prematurely expire
    /// while unrefreshed/abandoned views still stop admitting records once their `exp` passes.
    pub fn refreshViewAuthExpiry(self: *ViewMaintainer, sub_id: u64, new_auth: AuthContext) void {
        const view = self.getViewForSub(sub_id) orelse return;
        const cur_auth = &(view.auth orelse return);
        const new_exp = new_auth.effectiveExpSec();
        if (view.subscribers.items.len <= 1) {
            cur_auth.exp_sec = new_exp;
        } else if (new_exp) |ne| {
            if (cur_auth.effectiveExpSec()) |ce| {
                if (ne > ce) cur_auth.exp_sec = ne;
            }
        }
    }

    fn isViewAuthExpired(self: *const ViewMaintainer, view: *const SharedView) bool {
        const auth = view.auth orelse return false;
        const exp = auth.effectiveExpSec() orelse return false;
        const now_sec = @divFloor(self.partition_engine.clock.nowNs(), std.time.ns_per_s);
        return now_sec >= exp;
    }

    /// Attaches a Class B subscription to an existing mutualized view (if `query_hash` +
    /// `security_context_key` match) or creates a new bounded top-K view from `Executor`.
    /// Enforces per-view, per-tenant (`tenant_key`), and global retained payload byte budgets.
    pub fn attachClassB(
        self: *ViewMaintainer,
        sub_id: u64,
        tenant_key: []const u8,
        partition_id: []const u8,
        ast: QueryAst,
        auth: ?AuthContext,
        budget: CostBudget,
    ) anyerror!ViewSubscriptionAttachment {
        const qhash = query.queryHash(ast);
        const sec_key = try buildSecurityContextKey(self.allocator, auth);
        defer self.allocator.free(sec_key);
        const composite_key = try buildCompositeViewKey(self.allocator, qhash, sec_key);
        defer self.allocator.free(composite_key);

        const cur_sec_ver = self.partition_engine.currentSecurityVersion();

        if (self.by_view_key.get(composite_key)) |vid| {
            const view = self.views.get(vid).?;
            if (view.security_version < cur_sec_ver) {
                if (self.refreshViewFromStorage(self.allocator, view, cur_sec_ver)) |deltas| {
                    for (deltas) |d| d.deinit(self.allocator);
                    self.allocator.free(deltas);
                } else |err| switch (err) {
                    error.ViewAccessRevoked => {},
                    else => return err,
                }
            }
            if (!self.canAttachTenantToExistingView(view, tenant_key)) {
                return error.ViewMemoryBudgetExceeded;
            }
            const snap_items = try cloneProjectedItems(self.allocator, view.items.items, view.spec.projection);
            errdefer {
                for (snap_items) |r| r.deinit(self.allocator);
                self.allocator.free(snap_items);
            }
            const sub_tenant_dup = try self.allocator.dupe(u8, tenant_key);
            errdefer self.allocator.free(sub_tenant_dup);

            try self.addTenantRefToView(view, tenant_key);
            errdefer self.removeTenantRefFromView(view, tenant_key);

            try view.subscribers.append(self.allocator, sub_id);
            errdefer _ = view.subscribers.pop();

            try self.sub_to_view.put(self.allocator, sub_id, .{
                .view_id = vid,
                .tenant_key = sub_tenant_dup,
            });

            if (auth) |a| {
                if (view.auth) |*va| {
                    if (a.effectiveExpSec()) |ne| {
                        if (va.effectiveExpSec()) |ce| {
                            if (ne > ce) va.exp_sec = ne;
                        }
                    }
                }
            }

            return .{
                .view_id = vid,
                .snapshot_items = snap_items,
                .snapshot_revision = view.last_revision,
                .security_version = view.security_version,
            };
        }

        // Execute initial top-K query (without projection so SharedView keeps sort/filter fields)
        var spec = try OwnedQuerySpec.fromAst(self.allocator, ast);
        errdefer spec.deinit(self.allocator);

        const full_ast = spec.asFullQueryAst(null, null);
        if (full_ast.fulltext != null and self.partition_engine.fulltext_index == null and self.partition_engine.hasReadyFulltextDef()) {
            try self.partition_engine.catchUpBuiltInFulltext(partition_id);
        }
        const plan_out = try query.Planner.planWithFulltext(
            self.allocator,
            full_ast,
            self.partition_engine.boundaries,
            &self.partition_engine.index_mgr,
            self.partition_engine.rls,
            auth,
            self.partition_engine.membership,
            budget,
            self.partition_engine.activeFulltextIndex() != null,
        );
        switch (plan_out) {
            .err => |fail| {
                defer fail.deinit(self.allocator);
                return switch (fail.code) {
                    .index_required => error.IndexRequired,
                    .query_too_expensive => error.QueryTooExpensive,
                    .too_many_partitions => error.TooManyPartitions,
                    .permission_denied => error.PermissionDenied,
                    else => error.QueryExecutionFailed,
                };
            },
            .ok => |plan| {
                defer plan.deinit(self.allocator);

                const eff_ob = try extractEffectiveOrderBy(self.allocator, &plan);
                errdefer {
                    for (eff_ob) |o| self.allocator.free(o.field);
                    self.allocator.free(eff_ob);
                }

                const out = try Executor.executePlan(
                    self.allocator,
                    self.partition_engine,
                    &plan,
                    null,
                    auth,
                    budget,
                    self.partition_engine.clock.nowNs(),
                );
                defer out.deinit(self.allocator);

                switch (out) {
                    .err => |fail| {
                        return switch (fail.code) {
                            .index_required => error.IndexRequired,
                            .query_too_expensive => error.QueryTooExpensive,
                            .too_many_partitions => error.TooManyPartitions,
                            .permission_denied => error.PermissionDenied,
                            else => error.QueryExecutionFailed,
                        };
                    },
                    .ok => |res| {
                        const initial_bytes = estimateItemsBytes(res.items);
                        if (!self.canAdmitNewView(tenant_key, initial_bytes)) {
                            return error.ViewMemoryBudgetExceeded;
                        }

                        const vid = self.next_view_id;
                        self.next_view_id += 1;

                        const view = try self.allocator.create(SharedView);
                        errdefer self.allocator.destroy(view);

                        const sec_dup = try self.allocator.dupe(u8, sec_key);
                        errdefer self.allocator.free(sec_dup);
                        const pid_dup = try self.allocator.dupe(u8, partition_id);
                        errdefer self.allocator.free(pid_dup);
                        const auth_dup = if (auth) |a| try a.clone(self.allocator) else null;
                        errdefer if (auth_dup) |a| a.deinit(self.allocator);

                        const lim_k = @min(spec.limit orelse budget.max_results, budget.max_results);

                        var items_list: std.ArrayList(RecordEnvelope) = .empty;
                        errdefer {
                            for (items_list.items) |r| r.deinit(self.allocator);
                            items_list.deinit(self.allocator);
                        }
                        for (res.items) |r| {
                            try items_list.append(self.allocator, try r.clone(self.allocator));
                        }

                        var subs_list: std.ArrayList(u64) = .empty;
                        errdefer subs_list.deinit(self.allocator);
                        try subs_list.append(self.allocator, sub_id);

                        const snap_items = try cloneProjectedItems(self.allocator, items_list.items, spec.projection);
                        errdefer {
                            for (snap_items) |r| r.deinit(self.allocator);
                            self.allocator.free(snap_items);
                        }

                        const sub_tenant_dup = try self.allocator.dupe(u8, tenant_key);
                        errdefer self.allocator.free(sub_tenant_dup);

                        const ckey_dup = try self.allocator.dupe(u8, composite_key);
                        errdefer self.allocator.free(ckey_dup);

                        view.* = .{
                            .view_id = vid,
                            .query_hash = qhash,
                            .security_context_key = sec_dup,
                            .partition_id = pid_dup,
                            .spec = spec,
                            .eff_order_by = eff_ob,
                            .auth = auth_dup,
                            .budget = budget,
                            .limit_k = lim_k,
                            .items = items_list,
                            .retained_bytes = initial_bytes,
                            .last_revision = res.snapshot_revision,
                            .last_ordinal = std.math.maxInt(u32),
                            .has_last_event = res.snapshot_revision > 0,
                            .security_version = cur_sec_ver,
                            .subscribers = subs_list,
                        };

                        try self.addTenantRefToView(view, tenant_key);
                        errdefer self.removeTenantRefFromView(view, tenant_key);

                        try self.views.put(self.allocator, vid, view);
                        errdefer _ = self.views.remove(vid);

                        try self.by_view_key.put(self.allocator, ckey_dup, vid);
                        errdefer _ = self.by_view_key.remove(ckey_dup);

                        try self.sub_to_view.put(self.allocator, sub_id, .{
                            .view_id = vid,
                            .tenant_key = sub_tenant_dup,
                        });

                        // No more fallible operations: commit ownership transfer & global bytes.
                        self.total_retained_bytes += initial_bytes;
                        spec = .{
                            .collection_path = Path.root,
                            .filters = &.{},
                            .filter_tree = null,
                            .or_groups_owned = &.{},
                            .or_groups_view = &.{},
                            .fulltext = null,
                            .order_by = &.{},
                            .limit = null,
                            .shallow = false,
                            .depth = null,
                            .projection = &.{},
                            .count_only = false,
                            .include_refs = &.{},
                        };

                        return .{
                            .view_id = vid,
                            .snapshot_items = snap_items,
                            .snapshot_revision = res.snapshot_revision,
                            .security_version = cur_sec_ver,
                        };
                    },
                }
            },
        }
    }

    pub fn detachClassB(self: *ViewMaintainer, sub_id: u64) bool {
        const kv = self.sub_to_view.fetchRemove(sub_id) orelse return false;
        const vid = kv.value.view_id;
        const tenant_key = kv.value.tenant_key;
        defer self.allocator.free(tenant_key);

        const view = self.views.get(vid) orelse return true;

        for (view.subscribers.items, 0..) |sid, i| {
            if (sid == sub_id) {
                _ = view.subscribers.swapRemove(i);
                break;
            }
        }
        self.removeTenantRefFromView(view, tenant_key);

        if (view.subscribers.items.len == 0) {
            self.total_retained_bytes -|= view.retained_bytes;
            view.retained_bytes = 0;
            if (buildCompositeViewKey(self.allocator, view.query_hash, view.security_context_key)) |ckey| {
                defer self.allocator.free(ckey);
                if (self.by_view_key.fetchRemove(ckey)) |rem| {
                    self.allocator.free(rem.key);
                }
            } else |_| {}
            _ = self.views.remove(vid);
            view.deinit(self.allocator);
            self.allocator.destroy(view);
        }
        return true;
    }

    /// Evaluates a `ChangeEvent` against a specific `SharedView` (identified via a candidate `sub_id`),
    /// maintaining sorted top-K order and performing bounded K+1 / re-scan refill on exit/rank-drop.
    /// Caller owns `deltas` in the returned `ViewEvalOutput` (`output.deinit(allocator)`).
    pub fn applyEventToViewForSub(
        self: *ViewMaintainer,
        allocator: Allocator,
        sub_id: u64,
        ev: ChangeEvent,
    ) anyerror!?ViewEvalOutput {
        const binding = self.sub_to_view.get(sub_id) orelse return null;
        const vid = binding.view_id;
        const view = self.views.get(vid) orelse return null;

        if (!std.mem.eql(u8, view.partition_id, ev.partition_id)) return null;
        if (!view.shouldAcceptEvent(ev.revision, ev.ordinal)) return null;
        const prev_last_rev = view.last_revision;
        const prev_last_ord = view.last_ordinal;
        const prev_has_last = view.has_last_event;
        view.markEventSeen(ev.revision, ev.ordinal);
        errdefer {
            view.last_revision = prev_last_rev;
            view.last_ordinal = prev_last_ord;
            view.has_last_event = prev_has_last;
        }

        const cur_sec_ver = self.partition_engine.currentSecurityVersion();
        view.security_version = cur_sec_ver;

        var deltas: std.ArrayList(ViewDelta) = .empty;
        errdefer {
            for (deltas.items) |d| d.deinit(allocator);
            deltas.deinit(allocator);
        }

        const old_idx = findRecordIndex(view.items.items, ev.record_path);
        const matches_now = try self.recordMatchesView(view, ev);

        if (old_idx == null and !matches_now) {
            return null;
        }

        if (old_idx == null and matches_now) {
            // New candidate entering
            if (view.limit_k == 0) return null;
            var new_rec = RecordEnvelope{
                .partition_id = try self.allocator.dupe(u8, ev.partition_id),
                .path = try ev.record_path.clone(self.allocator),
                .revision = ev.revision,
                .generation = 1,
                .deleted = false,
                .payload = try ev.after_or_delta.clone(self.allocator),
            };
            var new_rec_owned = true;
            errdefer if (new_rec_owned) new_rec.deinit(self.allocator);
            const new_rec_bytes = estimateRecordEnvelopeBytes(new_rec);

            if (view.items.items.len < view.limit_k) {
                const next_bytes = view.retained_bytes +| new_rec_bytes;
                if (!self.canResizeView(view, next_bytes)) {
                    return error.ViewMemoryBudgetExceeded;
                }
                const pos = findInsertPos(view.items.items, new_rec, view.eff_order_by);
                try view.items.insert(self.allocator, pos, new_rec);
                new_rec_owned = false;
                self.applyViewRetainedBytes(view, next_bytes);
                const proj_rec = try cloneWithProjection(allocator, new_rec, view.spec.projection);
                errdefer proj_rec.deinit(allocator);
                const full_p: ?Value = if (view.spec.projection.len > 0) try new_rec.payload.clone(allocator) else null;
                try deltas.append(allocator, .{
                    .kind = .enter,
                    .record_path = try new_rec.path.clone(allocator),
                    .new_rank = pos,
                    .record = proj_rec,
                    .full_payload = full_p,
                    .revision = ev.revision,
                    .ordinal = ev.ordinal,
                });
            } else {
                const last_idx = view.items.items.len - 1;
                const last_rec = view.items.items[last_idx];
                if (compareRecords(new_rec, last_rec, view.eff_order_by) == .lt) {
                    const evicted_bytes = estimateRecordEnvelopeBytes(last_rec);
                    const next_bytes = (view.retained_bytes -| evicted_bytes) +| new_rec_bytes;
                    if (!self.canResizeView(view, next_bytes)) {
                        return error.ViewMemoryBudgetExceeded;
                    }
                    // Evict worst item and insert new_rec
                    const evicted = view.items.orderedRemove(last_idx);
                    self.applyViewRetainedBytes(view, view.retained_bytes -| evicted_bytes);
                    try deltas.append(allocator, .{
                        .kind = .exit,
                        .record_path = try evicted.path.clone(allocator),
                        .old_rank = last_idx,
                        .revision = ev.revision,
                        .ordinal = ev.ordinal,
                    });
                    evicted.deinit(self.allocator);

                    const pos = findInsertPos(view.items.items, new_rec, view.eff_order_by);
                    try view.items.insert(self.allocator, pos, new_rec);
                    new_rec_owned = false;
                    self.applyViewRetainedBytes(view, view.retained_bytes +| new_rec_bytes);
                    const proj_rec = try cloneWithProjection(allocator, new_rec, view.spec.projection);
                    errdefer proj_rec.deinit(allocator);
                    const full_p: ?Value = if (view.spec.projection.len > 0) try new_rec.payload.clone(allocator) else null;
                    try deltas.append(allocator, .{
                        .kind = .enter,
                        .record_path = try new_rec.path.clone(allocator),
                        .new_rank = pos,
                        .record = proj_rec,
                        .full_payload = full_p,
                        .revision = ev.revision,
                        .ordinal = ev.ordinal,
                    });
                } else {
                    new_rec.deinit(self.allocator);
                    new_rec_owned = false;
                    return null;
                }
            }

            return .{
                .view_id = vid,
                .subscriber_ids = view.subscribers.items,
                .deltas = try deltas.toOwnedSlice(allocator),
            };
        }

        if (old_idx != null and !matches_now) {
            // Item exited (deleted or stopped matching filter/RLS)
            const idx = old_idx.?;
            const was_full = (view.items.items.len == view.limit_k and view.limit_k > 0);
            const removed = view.items.orderedRemove(idx);
            const removed_bytes = estimateRecordEnvelopeBytes(removed);
            self.applyViewRetainedBytes(view, view.retained_bytes -| removed_bytes);
            try deltas.append(allocator, .{
                .kind = .exit,
                .record_path = try removed.path.clone(allocator),
                .old_rank = idx,
                .revision = ev.revision,
                .ordinal = ev.ordinal,
            });
            removed.deinit(self.allocator);

            // Bounded K+1 / re-scan refill if view was at capacity K
            if (was_full) {
                if (try self.fetchNextKPlusOne(view)) |refill_rec| {
                    var owned_refill = refill_rec;
                    var transferred = false;
                    defer if (!transferred) owned_refill.deinit(self.allocator);

                    if (findRecordIndex(view.items.items, owned_refill.path) == null) {
                        const refill_bytes = estimateRecordEnvelopeBytes(owned_refill);
                        const next_bytes = view.retained_bytes +| refill_bytes;
                        if (!self.canResizeView(view, next_bytes)) {
                            return error.ViewMemoryBudgetExceeded;
                        }
                        const pos = findInsertPos(view.items.items, owned_refill, view.eff_order_by);
                        try view.items.insert(self.allocator, pos, owned_refill);
                        transferred = true;
                        self.applyViewRetainedBytes(view, next_bytes);
                        const proj_rec = try cloneWithProjection(allocator, owned_refill, view.spec.projection);
                        errdefer proj_rec.deinit(allocator);
                        const full_p: ?Value = if (view.spec.projection.len > 0) try owned_refill.payload.clone(allocator) else null;
                        try deltas.append(allocator, .{
                            .kind = .refill,
                            .record_path = try owned_refill.path.clone(allocator),
                            .new_rank = pos,
                            .record = proj_rec,
                            .full_payload = full_p,
                            .revision = ev.revision,
                            .ordinal = ev.ordinal,
                        });
                    }
                }
            }

            return .{
                .view_id = vid,
                .subscriber_ids = view.subscribers.items,
                .deltas = try deltas.toOwnedSlice(allocator),
            };
        }

        // Case: old_idx != null and matches_now (existing top-K item updated)
        const idx = old_idx.?;
        const old_rec = view.items.items[idx];
        const was_full = (view.items.items.len == view.limit_k and view.limit_k > 0);

        var new_rec = RecordEnvelope{
            .partition_id = try self.allocator.dupe(u8, ev.partition_id),
            .path = try ev.record_path.clone(self.allocator),
            .revision = ev.revision,
            .generation = old_rec.generation,
            .deleted = false,
            .payload = try ev.after_or_delta.clone(self.allocator),
        };
        var new_rec_owned = true;
        errdefer if (new_rec_owned) new_rec.deinit(self.allocator);

        const rank_ord = compareRecords(old_rec, new_rec, view.eff_order_by);
        const worsened = (rank_ord == .lt);

        if (worsened and was_full) {
            // Item's sort key worsened while view was full: a (K+1)-th item in storage might outrank it.
            // Bounded re-scan of top-K via Executor reconciles exact top-K.
            new_rec.deinit(self.allocator);
            new_rec_owned = false;
            const rec_deltas = try self.reconcileViewWithRescan(allocator, view, ev.revision, ev.ordinal);
            var rec_deltas_transferred = false;
            defer {
                if (!rec_deltas_transferred) {
                    for (rec_deltas) |d| d.deinit(allocator);
                }
                allocator.free(rec_deltas);
            }
            try deltas.ensureUnusedCapacity(allocator, rec_deltas.len);
            deltas.appendSliceAssumeCapacity(rec_deltas);
            rec_deltas_transferred = true;
            if (deltas.items.len == 0) {
                deltas.deinit(allocator);
                return null;
            }
            return .{
                .view_id = vid,
                .subscriber_ids = view.subscribers.items,
                .deltas = try deltas.toOwnedSlice(allocator),
            };
        }

        // Update in place and re-sort
        const old_bytes = estimateRecordEnvelopeBytes(old_rec);
        const new_bytes = estimateRecordEnvelopeBytes(new_rec);
        const next_bytes = (view.retained_bytes -| old_bytes) +| new_bytes;
        if (!self.canResizeView(view, next_bytes)) {
            return error.ViewMemoryBudgetExceeded;
        }
        const prev = view.items.orderedRemove(idx);
        self.applyViewRetainedBytes(view, view.retained_bytes -| old_bytes);
        prev.deinit(self.allocator);

        const new_pos = findInsertPos(view.items.items, new_rec, view.eff_order_by);
        try view.items.insert(self.allocator, new_pos, new_rec);
        new_rec_owned = false;
        self.applyViewRetainedBytes(view, view.retained_bytes +| new_bytes);
        const proj_rec = try cloneWithProjection(allocator, new_rec, view.spec.projection);
        errdefer proj_rec.deinit(allocator);
        const full_p: ?Value = if (view.spec.projection.len > 0) try new_rec.payload.clone(allocator) else null;
        try deltas.append(allocator, .{
            .kind = .update,
            .record_path = try new_rec.path.clone(allocator),
            .old_rank = idx,
            .new_rank = new_pos,
            .record = proj_rec,
            .full_payload = full_p,
            .revision = ev.revision,
            .ordinal = ev.ordinal,
        });

        return .{
            .view_id = vid,
            .subscriber_ids = view.subscribers.items,
            .deltas = try deltas.toOwnedSlice(allocator),
        };
    }

    /// Re-evaluates all mutualized views whose `security_version < new_security_version`
    /// and returns per-view deltas for affected subscribers.
    pub fn reconcileSecurityVersion(
        self: *ViewMaintainer,
        allocator: Allocator,
        new_security_version: u64,
    ) anyerror![]ViewEvalOutput {
        var out: std.ArrayList(ViewEvalOutput) = .empty;
        errdefer {
            for (out.items) |o| o.deinit(allocator);
            out.deinit(allocator);
        }

        var vit = self.views.valueIterator();
        while (vit.next()) |vp| {
            const view = vp.*;
            if (view.security_version >= new_security_version) continue;
            const deltas = self.refreshViewFromStorage(allocator, view, new_security_version) catch |err| switch (err) {
                error.ViewAccessRevoked => {
                    try out.append(allocator, .{
                        .view_id = view.view_id,
                        .subscriber_ids = view.subscribers.items,
                        .deltas = try allocator.alloc(ViewDelta, 0),
                        .revoked = true,
                    });
                    continue;
                },
                error.ViewMemoryBudgetExceeded => {
                    for (view.items.items) |r| r.deinit(self.allocator);
                    view.items.clearRetainingCapacity();
                    self.applyViewRetainedBytes(view, 0);
                    try out.append(allocator, .{
                        .view_id = view.view_id,
                        .subscriber_ids = view.subscribers.items,
                        .deltas = try allocator.alloc(ViewDelta, 0),
                        .budget_exceeded = true,
                    });
                    continue;
                },
                else => return err,
            };
            if (deltas.len > 0) {
                try out.append(allocator, .{
                    .view_id = view.view_id,
                    .subscriber_ids = view.subscribers.items,
                    .deltas = deltas,
                });
            } else {
                allocator.free(deltas);
            }
        }
        return out.toOwnedSlice(allocator);
    }

    // --- Class C Throttled Invalidation ---

    pub fn registerClassC(
        self: *ViewMaintainer,
        sub_id: u64,
        partition_id: []const u8,
        throttle_window_ns: u64,
    ) Allocator.Error!void {
        if (self.class_c_subs.get(sub_id)) |existing| {
            existing.throttle_window_ns = throttle_window_ns;
            return;
        }
        const st = try self.allocator.create(ClassCSub);
        errdefer self.allocator.destroy(st);
        st.* = .{
            .sub_id = sub_id,
            .partition_id = try self.allocator.dupe(u8, partition_id),
            .throttle_window_ns = throttle_window_ns,
        };
        try self.class_c_subs.put(self.allocator, sub_id, st);
    }

    pub fn unregisterClassC(self: *ViewMaintainer, sub_id: u64) bool {
        _ = self.pending_class_c_subs.remove(sub_id);
        const kv = self.class_c_subs.fetchRemove(sub_id) orelse return false;
        kv.value.deinit(self.allocator);
        self.allocator.destroy(kv.value);
        return true;
    }

    /// Records a Class C invalidation event at `now_ns`.
    /// Emits `InvalidateSignal` immediately if outside the throttle window, otherwise coalesces
    /// the latest revision to be emitted on `flushClassCSignals`.
    pub fn recordClassCInvalidation(
        self: *ViewMaintainer,
        allocator: Allocator,
        sub_id: u64,
        revision: u64,
        now_ns: i64,
    ) Allocator.Error!?InvalidateSignal {
        return self.recordClassCInvalidationForEvent(allocator, sub_id, revision, null, null, now_ns);
    }

    pub fn recordClassCInvalidationForEvent(
        self: *ViewMaintainer,
        allocator: Allocator,
        sub_id: u64,
        revision: u64,
        trigger_path: ?Path,
        trigger_doc: ?Value,
        now_ns: i64,
    ) Allocator.Error!?InvalidateSignal {
        const st = self.class_c_subs.get(sub_id) orelse return null;
        if (!st.has_emitted or st.throttle_window_ns == 0 or
            (now_ns - st.last_emitted_ns) >= @as(i64, @intCast(st.throttle_window_ns)))
        {
            st.has_emitted = true;
            st.last_emitted_ns = now_ns;
            st.pending_revision = null;
            _ = self.pending_class_c_subs.remove(sub_id);
            if (st.pending_trigger_path) |p| p.deinit(self.allocator);
            st.pending_trigger_path = null;
            if (st.pending_trigger_doc) |d| d.deinit(self.allocator);
            st.pending_trigger_doc = null;

            const pid = try allocator.dupe(u8, st.partition_id);
            errdefer allocator.free(pid);
            const tp = if (trigger_path) |p| try p.clone(allocator) else null;
            errdefer if (tp) |p| p.deinit(allocator);
            const td = if (trigger_doc) |d| try d.clone(allocator) else null;
            return .{
                .sub_id = sub_id,
                .partition_id = pid,
                .revision = revision,
                .trigger_path = tp,
                .trigger_doc = td,
            };
        }

        if (st.pending_revision == null or revision >= st.pending_revision.?) {
            st.pending_revision = revision;
            if (st.pending_trigger_path) |p| p.deinit(self.allocator);
            st.pending_trigger_path = if (trigger_path) |p| try p.clone(self.allocator) else null;
            // Never retain unbounded trigger_doc copies inside throttled Class C state;
            // Class C RLS runs at ingest (`passesClassCRls`) and wire `VIEW_INVALIDATE`
            // never transmits document payloads.
            if (st.pending_trigger_doc) |d| d.deinit(self.allocator);
            st.pending_trigger_doc = null;
            try self.pending_class_c_subs.put(self.allocator, sub_id, {});
        }
        return null;
    }

    pub fn flushClassCSignals(self: *ViewMaintainer, allocator: Allocator, now_ns: i64) Allocator.Error![]InvalidateSignal {
        if (self.pending_class_c_subs.count() == 0) {
            return allocator.alloc(InvalidateSignal, 0);
        }

        var out: std.ArrayList(InvalidateSignal) = .empty;
        errdefer {
            for (out.items) |s| s.deinit(allocator);
            out.deinit(allocator);
        }
        var flushed_ids: std.ArrayList(u64) = .empty;
        defer flushed_ids.deinit(self.allocator);

        var pit = self.pending_class_c_subs.keyIterator();
        while (pit.next()) |sid_ptr| {
            const sid = sid_ptr.*;
            const st = self.class_c_subs.get(sid) orelse {
                try flushed_ids.append(self.allocator, sid);
                continue;
            };
            const rev = st.pending_revision orelse {
                try flushed_ids.append(self.allocator, sid);
                continue;
            };
            if (!st.has_emitted or st.throttle_window_ns == 0 or
                (now_ns - st.last_emitted_ns) >= @as(i64, @intCast(st.throttle_window_ns)))
            {
                st.has_emitted = true;
                st.last_emitted_ns = now_ns;
                st.pending_revision = null;

                const pid = try allocator.dupe(u8, st.partition_id);
                errdefer allocator.free(pid);
                const tp = if (st.pending_trigger_path) |p| try p.clone(allocator) else null;
                errdefer if (tp) |p| p.deinit(allocator);
                const td = if (st.pending_trigger_doc) |d| try d.clone(allocator) else null;
                errdefer if (td) |d| d.deinit(allocator);

                if (st.pending_trigger_path) |p| p.deinit(self.allocator);
                st.pending_trigger_path = null;
                if (st.pending_trigger_doc) |d| d.deinit(self.allocator);
                st.pending_trigger_doc = null;

                try out.append(allocator, .{
                    .sub_id = st.sub_id,
                    .partition_id = pid,
                    .revision = rev,
                    .trigger_path = tp,
                    .trigger_doc = td,
                });
                try flushed_ids.append(self.allocator, sid);
            }
        }
        for (flushed_ids.items) |sid| {
            _ = self.pending_class_c_subs.remove(sid);
        }
        return out.toOwnedSlice(allocator);
    }

    // --- Internal Helpers ---

    fn canAdmitNewView(self: *const ViewMaintainer, tenant_key: []const u8, view_bytes: usize) bool {
        if (self.max_view_retained_bytes > 0 and view_bytes > self.max_view_retained_bytes) return false;
        if (self.max_total_view_bytes > 0 and (self.total_retained_bytes +| view_bytes) > self.max_total_view_bytes) return false;
        if (self.max_tenant_view_bytes > 0) {
            if ((self.tenantRetainedBytes(tenant_key) +| view_bytes) > self.max_tenant_view_bytes) return false;
        }
        return true;
    }

    fn canAttachTenantToExistingView(self: *const ViewMaintainer, view: *const SharedView, tenant_key: []const u8) bool {
        if (view.tenant_refcounts.contains(tenant_key)) return true;
        if (self.max_tenant_view_bytes > 0) {
            if ((self.tenantRetainedBytes(tenant_key) +| view.retained_bytes) > self.max_tenant_view_bytes) return false;
        }
        return true;
    }

    fn canResizeView(self: *const ViewMaintainer, view: *const SharedView, new_bytes: usize) bool {
        if (new_bytes <= view.retained_bytes) return true;
        const growth = new_bytes - view.retained_bytes;
        if (self.max_view_retained_bytes > 0 and new_bytes > self.max_view_retained_bytes) return false;
        if (self.max_total_view_bytes > 0 and (self.total_retained_bytes +| growth) > self.max_total_view_bytes) return false;
        if (self.max_tenant_view_bytes > 0) {
            var tit = view.tenant_refcounts.keyIterator();
            while (tit.next()) |tkey_ptr| {
                if ((self.tenantRetainedBytes(tkey_ptr.*) +| growth) > self.max_tenant_view_bytes) return false;
            }
        }
        return true;
    }

    fn applyViewRetainedBytes(self: *ViewMaintainer, view: *SharedView, new_bytes: usize) void {
        const old_bytes = view.retained_bytes;
        if (new_bytes == old_bytes) return;
        if (new_bytes > old_bytes) {
            const growth = new_bytes - old_bytes;
            self.total_retained_bytes += growth;
            var tit = view.tenant_refcounts.keyIterator();
            while (tit.next()) |tkey_ptr| {
                if (self.tenant_view_stats.getPtr(tkey_ptr.*)) |st| {
                    st.retained_bytes += growth;
                }
            }
        } else {
            const shrink = old_bytes - new_bytes;
            self.total_retained_bytes -|= shrink;
            var tit = view.tenant_refcounts.keyIterator();
            while (tit.next()) |tkey_ptr| {
                if (self.tenant_view_stats.getPtr(tkey_ptr.*)) |st| {
                    st.retained_bytes -|= shrink;
                }
            }
        }
        view.retained_bytes = new_bytes;
    }

    fn getOrCreateTenantStats(self: *ViewMaintainer, tenant_key: []const u8) Allocator.Error!*TenantViewStats {
        if (self.tenant_view_stats.getPtr(tenant_key)) |st| return st;
        const tkey_dup = try self.allocator.dupe(u8, tenant_key);
        errdefer self.allocator.free(tkey_dup);
        try self.tenant_view_stats.put(self.allocator, tkey_dup, .{});
        return self.tenant_view_stats.getPtr(tkey_dup).?;
    }

    fn pruneTenantStatsIfEmpty(self: *ViewMaintainer, tenant_key: []const u8) void {
        const st = self.tenant_view_stats.get(tenant_key) orelse return;
        if (st.view_count == 0 and st.retained_bytes == 0) {
            if (self.tenant_view_stats.fetchRemove(tenant_key)) |rem| {
                self.allocator.free(rem.key);
            }
        }
    }

    fn addTenantRefToView(self: *ViewMaintainer, view: *SharedView, tenant_key: []const u8) Allocator.Error!void {
        if (view.tenant_refcounts.getPtr(tenant_key)) |rc| {
            rc.* += 1;
            return;
        }
        const stats_ptr = try self.getOrCreateTenantStats(tenant_key);
        errdefer self.pruneTenantStatsIfEmpty(tenant_key);

        const vkey_dup = try self.allocator.dupe(u8, tenant_key);
        errdefer self.allocator.free(vkey_dup);
        try view.tenant_refcounts.put(self.allocator, vkey_dup, 1);

        stats_ptr.view_count += 1;
        stats_ptr.retained_bytes += view.retained_bytes;
    }

    fn removeTenantRefFromView(self: *ViewMaintainer, view: *SharedView, tenant_key: []const u8) void {
        const rc = view.tenant_refcounts.getPtr(tenant_key) orelse return;
        if (rc.* > 1) {
            rc.* -= 1;
            return;
        }
        if (view.tenant_refcounts.fetchRemove(tenant_key)) |rem| {
            self.allocator.free(rem.key);
        }
        if (self.tenant_view_stats.getPtr(tenant_key)) |st| {
            st.retained_bytes -|= view.retained_bytes;
            st.view_count -|= 1;
            if (st.view_count == 0) {
                self.pruneTenantStatsIfEmpty(tenant_key);
            }
        }
    }

    fn fetchNextKPlusOne(self: *ViewMaintainer, view: *SharedView) anyerror!?RecordEnvelope {
        if (self.isViewAuthExpired(view)) return null;
        const epoch = self.partition_engine.databaseEpoch();
        const sec_ver = self.partition_engine.currentSecurityVersion();
        const cur_rev = try self.partition_engine.currentRevision(view.partition_id, null);

        const ast_no_cursor = view.spec.asFullQueryAst(1, null);
        if (ast_no_cursor.fulltext != null and self.partition_engine.fulltext_index == null and self.partition_engine.hasReadyFulltextDef()) {
            try self.partition_engine.catchUpBuiltInFulltext(view.partition_id);
        }
        const plan_out = try query.Planner.planWithFulltext(
            self.allocator,
            ast_no_cursor,
            self.partition_engine.boundaries,
            &self.partition_engine.index_mgr,
            self.partition_engine.rls,
            view.auth,
            self.partition_engine.membership,
            view.budget,
            self.partition_engine.activeFulltextIndex() != null,
        );
        switch (plan_out) {
            .err => |fail| {
                fail.deinit(self.allocator);
                return null;
            },
            .ok => |plan| {
                defer plan.deinit(self.allocator);
                if (plan.plan_kind == .short_circuit_denied) return null;

                if (view.items.items.len == 0) {
                    const out = try Executor.executePlan(
                        self.allocator,
                        self.partition_engine,
                        &plan,
                        null,
                        view.auth,
                        view.budget,
                        self.partition_engine.clock.nowNs(),
                    );
                    defer out.deinit(self.allocator);
                    if (out != .ok or out.ok.items.len == 0) return null;
                    return try out.ok.items[0].clone(self.allocator);
                }

                // When `needs_in_memory_sort` is true (e.g. multi-range, array_contains, or
                // unordered range scan sorted by path ASC), `Executor`'s PageCursor uses index
                // fields rather than `plan.order_by`; execute a bounded top-K re-scan instead.
                if (plan.needs_in_memory_sort or plan.plan_kind == .fulltext_index_scan or view.spec.or_groups_owned.len > 0) {
                    const topk_ast = view.spec.asFullQueryAst(@intCast(view.limit_k), null);
                    const topk_out = try Executor.execute(
                        self.allocator,
                        self.partition_engine,
                        topk_ast,
                        view.auth,
                        view.budget,
                    );
                    defer topk_out.deinit(self.allocator);
                    if (topk_out != .ok) return null;
                    for (topk_out.ok.items) |cand| {
                        if (findRecordIndex(view.items.items, cand.path) == null) {
                            return try cand.clone(self.allocator);
                        }
                    }
                    return null;
                }

                const eff_sort = try extractCursorSortFields(self.allocator, &plan);
                defer {
                    for (eff_sort) |o| self.allocator.free(o.field);
                    self.allocator.free(eff_sort);
                }

                const last_rec = view.items.items[view.items.items.len - 1];
                const tuple = try self.allocator.alloc(Value, eff_sort.len);
                var init_c: usize = 0;
                defer {
                    for (tuple[0..init_c]) |v| v.deinit(self.allocator);
                    self.allocator.free(tuple);
                }
                for (eff_sort, 0..) |ob, i| {
                    const fv: Value = if (std.mem.eql(u8, ob.field, "__path__"))
                        .{ .string = last_rec.path.bytes }
                    else
                        partition.index_manager.getFieldByName(last_rec.payload, ob.field);
                    tuple[i] = try fv.clone(self.allocator);
                    init_c += 1;
                }
                const lp = try last_rec.path.clone(self.allocator);
                defer lp.deinit(self.allocator);

                const pc = PageCursor{
                    .database_epoch = epoch,
                    .query_hash = plan.query_hash,
                    .security_version = sec_ver,
                    .snapshot_revision = cur_rev,
                    .last_sort_tuple = tuple,
                    .last_path = lp,
                };
                const out = try Executor.executePlan(
                    self.allocator,
                    self.partition_engine,
                    &plan,
                    pc,
                    view.auth,
                    view.budget,
                    self.partition_engine.clock.nowNs(),
                );
                defer out.deinit(self.allocator);
                if (out != .ok or out.ok.items.len == 0) return null;
                return try out.ok.items[0].clone(self.allocator);
            },
        }
    }

    fn refreshViewFromStorage(
        self: *ViewMaintainer,
        allocator: Allocator,
        view: *SharedView,
        new_sec_ver: u64,
    ) anyerror![]ViewDelta {
        const deltas = self.reconcileViewWithRescan(allocator, view, view.last_revision, view.last_ordinal) catch |err| {
            // Fail closed on any refresh failure (e.g. ViewAccessRevoked, ViewMemoryBudgetExceeded, or OOM):
            // immediately purge stale cached items so no retry can serve revoked rows,
            // and keep `view.security_version` un-advanced so subsequent reconciliation still runs.
            for (view.items.items) |r| r.deinit(self.allocator);
            view.items.clearRetainingCapacity();
            self.applyViewRetainedBytes(view, 0);
            return err;
        };
        view.security_version = new_sec_ver;
        return deltas;
    }

    fn reconcileViewWithRescan(
        self: *ViewMaintainer,
        allocator: Allocator,
        view: *SharedView,
        revision: u64,
        ordinal: u32,
    ) anyerror![]ViewDelta {
        if (self.isViewAuthExpired(view)) {
            for (view.items.items) |r| r.deinit(self.allocator);
            view.items.clearRetainingCapacity();
            self.applyViewRetainedBytes(view, 0);
            return error.ViewAccessRevoked;
        }
        const ast = view.spec.asFullQueryAst(null, null);
        const out = try Executor.execute(self.allocator, self.partition_engine, ast, view.auth, view.budget);
        defer out.deinit(self.allocator);
        if (out != .ok) {
            for (view.items.items) |r| r.deinit(self.allocator);
            view.items.clearRetainingCapacity();
            self.applyViewRetainedBytes(view, 0);
            return error.ViewAccessRevoked;
        }
        if (out.ok.explain.plan_kind == .short_circuit_denied) {
            for (view.items.items) |r| r.deinit(self.allocator);
            view.items.clearRetainingCapacity();
            self.applyViewRetainedBytes(view, 0);
            return error.ViewAccessRevoked;
        }

        const new_items = out.ok.items;
        const new_view_bytes = estimateItemsBytes(new_items);
        if (!self.canResizeView(view, new_view_bytes)) {
            return error.ViewMemoryBudgetExceeded;
        }
        var deltas: std.ArrayList(ViewDelta) = .empty;
        errdefer {
            for (deltas.items) |d| d.deinit(allocator);
            deltas.deinit(allocator);
        }

        // 1. Items in old view no longer in new top-K -> exit
        for (view.items.items, 0..) |old_r, old_i| {
            if (findRecordIndex(new_items, old_r.path) == null) {
                try deltas.append(allocator, .{
                    .kind = .exit,
                    .record_path = try old_r.path.clone(allocator),
                    .old_rank = old_i,
                    .revision = revision,
                    .ordinal = ordinal,
                });
            }
        }

        // 2. Items in new top-K -> update or refill
        for (new_items, 0..) |new_r, new_i| {
            if (findRecordIndex(view.items.items, new_r.path)) |old_i| {
                const old_r = view.items.items[old_i];
                if (old_i != new_i or old_r.revision != new_r.revision or
                    Value.compare(old_r.payload, new_r.payload) != .eq)
                {
                    const proj_rec = try cloneWithProjection(allocator, new_r, view.spec.projection);
                    errdefer proj_rec.deinit(allocator);
                    const full_p: ?Value = if (view.spec.projection.len > 0) try new_r.payload.clone(allocator) else null;
                    try deltas.append(allocator, .{
                        .kind = .update,
                        .record_path = try new_r.path.clone(allocator),
                        .old_rank = old_i,
                        .new_rank = new_i,
                        .record = proj_rec,
                        .full_payload = full_p,
                        .revision = revision,
                        .ordinal = ordinal,
                    });
                }
            } else {
                const proj_rec = try cloneWithProjection(allocator, new_r, view.spec.projection);
                errdefer proj_rec.deinit(allocator);
                const full_p: ?Value = if (view.spec.projection.len > 0) try new_r.payload.clone(allocator) else null;
                try deltas.append(allocator, .{
                    .kind = .refill,
                    .record_path = try new_r.path.clone(allocator),
                    .new_rank = new_i,
                    .record = proj_rec,
                    .full_payload = full_p,
                    .revision = revision,
                    .ordinal = ordinal,
                });
            }
        }

        // Replace view.items with cloned new_items
        var replacement: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (replacement.items) |r| r.deinit(self.allocator);
            replacement.deinit(self.allocator);
        }
        for (new_items) |r| {
            try replacement.append(self.allocator, try r.clone(self.allocator));
        }
        for (view.items.items) |r| r.deinit(self.allocator);
        view.items.deinit(self.allocator);
        view.items = replacement;
        self.applyViewRetainedBytes(view, new_view_bytes);

        return deltas.toOwnedSlice(allocator);
    }

    fn recordMatchesView(self: *const ViewMaintainer, view: *const SharedView, ev: ChangeEvent) Allocator.Error!bool {
        if (ev.op == .delete or ev.after_or_delta != .object) return false;
        const path = ev.record_path;
        const col = view.spec.collection_path;
        if (!path.hasPrefix(col) or path.eql(col)) return false;
        const base_depth = col.depth();
        if (view.spec.shallow) {
            if (path.depth() != base_depth + 1) return false;
        } else if (view.spec.depth) |md| {
            const d = path.depth();
            if (d < base_depth or (d - base_depth) > md) return false;
        }
        if (!query.matchesAllFilters(ev.after_or_delta, path, view.spec.filters)) return false;
        if (view.spec.filter_tree) |tree| {
            if (!matchesFilterNode(ev.after_or_delta, path, tree)) return false;
        }
        if (view.spec.or_groups_owned.len > 0) {
            var matched_or = false;
            for (view.spec.or_groups_owned) |grp| {
                if (query.matchesAllFilters(ev.after_or_delta, path, grp)) {
                    matched_or = true;
                    break;
                }
            }
            if (!matched_or) return false;
        }
        if (view.spec.fulltext) |ft| {
            if (!try matchesFulltextDoc(self.allocator, ev.after_or_delta, ft)) return false;
        }
        if (view.auth) |ctx| {
            if (self.isViewAuthExpired(view)) return false;
            if (!self.partition_engine.rls.canList(path, ctx, ev.after_or_delta, self.partition_engine.membership)) {
                return false;
            }
        }
        return true;
    }
};

fn matchesFulltextDoc(
    allocator: Allocator,
    doc: Value,
    ft: OwnedFulltextSpec,
) Allocator.Error!bool {
    const q_tokens = try partition.fulltext.tokenizeAlloc(allocator, ft.text);
    defer partition.fulltext.freeTokenSlice(allocator, q_tokens);
    if (q_tokens.len == 0) return false;

    const target_val: Value = if (ft.field) |fld| blk: {
        if (fld.len == 0) break :blk doc;
        break :blk partition.index_manager.getFieldByName(doc, fld);
    } else doc;
    if (target_val == .absent) return false;

    var doc_set: std.StringHashMapUnmanaged(void) = .empty;
    defer {
        var kit = doc_set.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        doc_set.deinit(allocator);
    }
    try collectValueTokensIntoSet(allocator, target_val, &doc_set);
    if (doc_set.count() == 0) return false;

    return switch (ft.match_mode) {
        .all_terms => blk: {
            for (q_tokens) |qt| {
                if (!doc_set.contains(qt)) break :blk false;
            }
            break :blk true;
        },
        .any_term => blk: {
            for (q_tokens) |qt| {
                if (doc_set.contains(qt)) break :blk true;
            }
            break :blk false;
        },
    };
}

fn collectValueTokensIntoSet(
    allocator: Allocator,
    val: Value,
    set: *std.StringHashMapUnmanaged(void),
) Allocator.Error!void {
    switch (val) {
        .string => |s| {
            const toks = try partition.fulltext.tokenizeAlloc(allocator, s);
            defer partition.fulltext.freeTokenSlice(allocator, toks);
            for (toks) |t| {
                if (!set.contains(t)) {
                    const dup = try allocator.dupe(u8, t);
                    errdefer allocator.free(dup);
                    try set.put(allocator, dup, {});
                }
            }
        },
        .array => |items| {
            for (items) |item| try collectValueTokensIntoSet(allocator, item, set);
        },
        .object => |fields| {
            for (fields) |f| try collectValueTokensIntoSet(allocator, f.value, set);
        },
        else => {},
    }
}

pub fn buildSecurityContextKey(allocator: Allocator, auth_opt: ?AuthContext) Allocator.Error![]u8 {
    const auth = auth_opt orelse return allocator.dupe(u8, "anon");
    var h = std.hash.Wyhash.init(0x5A44425F534543);
    try hashValue(&h, auth.claims);
    return std.fmt.allocPrint(allocator, "{s}:{d}:{x}", .{
        auth.uid,
        @intFromBool(auth.authenticated),
        h.final(),
    });
}

fn buildCompositeViewKey(allocator: Allocator, query_hash: u64, sec_ctx_key: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "{x}:{s}", .{ query_hash, sec_ctx_key });
}

fn hashValue(h: *std.hash.Wyhash, val: Value) Allocator.Error!void {
    h.update(&.{@backingInt(std.meta.activeTag(val))});
    switch (val) {
        .absent, .null => {},
        .boolean => |b| h.update(&.{@intFromBool(b)}),
        .int64 => |i| {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, i, .little);
            h.update(&buf);
        },
        .float64 => |f| {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, @bitCast(f), .little);
            h.update(&buf);
        },
        .timestamp => |t| {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &buf, t, .little);
            h.update(&buf);
        },
        .string => |s| h.update(s),
        .bytes => |b| h.update(b),
        .reference => |p| h.update(p.bytes),
        .array => |arr| for (arr) |item| try hashValue(h, item),
        .object => |fields| for (fields) |f| {
            h.update(f.key);
            try hashValue(h, f.value);
        },
    }
}

fn matchesFilterNode(doc: Value, path: Path, node: FilterNode) bool {
    return switch (node) {
        .predicate => |f| query.matchesAllFilters(doc, path, &.{f}),
        .and_nodes => |nodes| blk: {
            for (nodes) |n| {
                if (!matchesFilterNode(doc, path, n)) break :blk false;
            }
            break :blk true;
        },
        .or_nodes => |nodes| blk: {
            for (nodes) |n| {
                if (matchesFilterNode(doc, path, n)) break :blk true;
            }
            break :blk false;
        },
    };
}

fn findRecordIndex(items: []const RecordEnvelope, path: Path) ?usize {
    for (items, 0..) |r, i| {
        if (r.path.eql(path)) return i;
    }
    return null;
}

fn findInsertPos(items: []const RecordEnvelope, rec: RecordEnvelope, ob: []const QueryOrderBy) usize {
    for (items, 0..) |existing, i| {
        if (compareRecords(rec, existing, ob) == .lt) return i;
    }
    return items.len;
}

pub fn compareRecords(a: RecordEnvelope, b: RecordEnvelope, ob: []const QueryOrderBy) std.math.Order {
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

fn cloneWithProjection(allocator: Allocator, rec: RecordEnvelope, projection: []const []const u8) Allocator.Error!RecordEnvelope {
    if (projection.len == 0 or rec.payload != .object) return rec.clone(allocator);
    var fields: std.ArrayList(model.Field) = .empty;
    errdefer {
        for (fields.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        fields.deinit(allocator);
    }
    for (projection) |fname| {
        const v = rec.payload.getField(fname);
        if (v == .absent) continue;
        var dup = false;
        for (fields.items) |ex| {
            if (std.mem.eql(u8, ex.key, fname)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        const k = try allocator.dupe(u8, fname);
        errdefer allocator.free(k);
        const vc = try v.clone(allocator);
        try fields.append(allocator, .{ .key = k, .value = vc });
    }
    std.mem.sort(model.Field, fields.items, {}, struct {
        fn lessThan(_: void, a: model.Field, b: model.Field) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.lessThan);

    return .{
        .partition_id = try allocator.dupe(u8, rec.partition_id),
        .path = try rec.path.clone(allocator),
        .revision = rec.revision,
        .generation = rec.generation,
        .deleted = rec.deleted,
        .payload = .{ .object = try fields.toOwnedSlice(allocator) },
    };
}

fn cloneProjectedItems(allocator: Allocator, items: []const RecordEnvelope, projection: []const []const u8) Allocator.Error![]RecordEnvelope {
    const out = try allocator.alloc(RecordEnvelope, items.len);
    var init_c: usize = 0;
    errdefer {
        for (out[0..init_c]) |r| r.deinit(allocator);
        allocator.free(out);
    }
    for (items, 0..) |r, i| {
        out[i] = try cloneWithProjection(allocator, r, projection);
        init_c += 1;
    }
    return out;
}

fn cloneFilterNode(allocator: Allocator, node: FilterNode) Allocator.Error!FilterNode {
    return switch (node) {
        .predicate => |f| .{ .predicate = .{
            .field = try allocator.dupe(u8, f.field),
            .op = f.op,
            .value = try f.value.clone(allocator),
        } },
        .and_nodes => |nodes| .{ .and_nodes = try cloneNodeSlice(allocator, nodes) },
        .or_nodes => |nodes| .{ .or_nodes = try cloneNodeSlice(allocator, nodes) },
    };
}

fn cloneNodeSlice(allocator: Allocator, nodes: []const FilterNode) Allocator.Error![]FilterNode {
    const out = try allocator.alloc(FilterNode, nodes.len);
    var init_c: usize = 0;
    errdefer {
        for (out[0..init_c]) |n| deinitFilterNode(allocator, n);
        allocator.free(out);
    }
    for (nodes, 0..) |n, i| {
        out[i] = try cloneFilterNode(allocator, n);
        init_c += 1;
    }
    return out;
}

fn deinitFilterNode(allocator: Allocator, node: FilterNode) void {
    switch (node) {
        .predicate => |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        },
        .and_nodes => |nodes| {
            for (nodes) |n| deinitFilterNode(allocator, n);
            allocator.free(nodes);
        },
        .or_nodes => |nodes| {
            for (nodes) |n| deinitFilterNode(allocator, n);
            allocator.free(nodes);
        },
    }
}

fn cloneStringSlice(allocator: Allocator, slice: []const []const u8) Allocator.Error![][]u8 {
    const out = try allocator.alloc([]u8, slice.len);
    var init_c: usize = 0;
    errdefer {
        for (out[0..init_c]) |s| allocator.free(s);
        allocator.free(out);
    }
    for (slice, 0..) |s, i| {
        out[i] = try allocator.dupe(u8, s);
        init_c += 1;
    }
    return out;
}

fn freeStringSlice(allocator: Allocator, slice: [][]u8) void {
    for (slice) |s| allocator.free(s);
    allocator.free(slice);
}

fn extractEffectiveOrderBy(allocator: Allocator, plan: *const query.PhysicalPlan) Allocator.Error![]QueryOrderBy {
    if (plan.order_by.len > 0) {
        return cloneOrderBySlice(allocator, plan.order_by);
    }
    if (!plan.needs_in_memory_sort and
        plan.plan_kind == .index_scan and
        plan.scan_ranges.len == 1 and
        plan.scan_ranges[0].index_def != null)
    {
        return cloneIndexFieldsAsOrderBy(allocator, plan.scan_ranges[0].index_def.?.fields);
    }
    return allocator.alloc(QueryOrderBy, 0);
}

fn extractCursorSortFields(allocator: Allocator, plan: *const query.PhysicalPlan) Allocator.Error![]QueryOrderBy {
    if (plan.order_by.len > 0) {
        return cloneOrderBySlice(allocator, plan.order_by);
    }
    if (plan.plan_kind == .index_scan and plan.scan_ranges.len == 1 and plan.scan_ranges[0].index_def != null) {
        return cloneIndexFieldsAsOrderBy(allocator, plan.scan_ranges[0].index_def.?.fields);
    }
    return allocator.alloc(QueryOrderBy, 0);
}

fn cloneOrderBySlice(allocator: Allocator, ob: []const QueryOrderBy) Allocator.Error![]QueryOrderBy {
    const out = try allocator.alloc(QueryOrderBy, ob.len);
    var init_c: usize = 0;
    errdefer {
        for (out[0..init_c]) |o| allocator.free(o.field);
        allocator.free(out);
    }
    for (ob, 0..) |o, i| {
        out[i] = .{
            .field = try allocator.dupe(u8, o.field),
            .direction = o.direction,
        };
        init_c += 1;
    }
    return out;
}

fn cloneIndexFieldsAsOrderBy(allocator: Allocator, fields: []const model.IndexField) Allocator.Error![]QueryOrderBy {
    const out = try allocator.alloc(QueryOrderBy, fields.len);
    var init_c: usize = 0;
    errdefer {
        for (out[0..init_c]) |o| allocator.free(o.field);
        allocator.free(out);
    }
    for (fields, 0..) |f, i| {
        out[i] = .{
            .field = try allocator.dupe(u8, f.name),
            .direction = f.direction,
        };
        init_c += 1;
    }
    return out;
}

test "ViewMaintainer mutualization, top-K enter/exit, K+1 refill on delete & rank drop, and Class C throttling" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(2026);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "vm_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    // Seed 4 posts with scores 10, 20, 30, 40
    const scores = [_]i64{ 10, 20, 30, 40 };
    for (scores, 1..) |sc, i| {
        const path_s = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(path_s);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        const obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
        });
        defer obj.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = obj,
        }, null)).deinit(testing.allocator);
    }

    var vm = ViewMaintainer.init(testing.allocator, &pe);
    defer vm.deinit();

    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
    };

    // Sub 1 and Sub 2 share the exact same mutualized view!
    const att1 = try vm.attachClassB(101, "acme", "acme", q, null, .{});
    defer att1.deinit(testing.allocator);
    const att2 = try vm.attachClassB(102, "acme", "acme", q, null, .{});
    defer att2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), vm.sharedViewCount());
    try testing.expectEqual(att1.view_id, att2.view_id);
    try testing.expectEqual(@as(usize, 2), att1.snapshot_items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p4", att1.snapshot_items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p3", att1.snapshot_items[1].path.bytes);

    // Delete p4 -> p3 moves to #1 and p2 (score=20) refills #2!
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "del-p4",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p4"),
    }, null)).deinit(testing.allocator);
    const evs_del = try partition.ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 4, null);
    defer partition.ChangeJournal.freeEvents(testing.allocator, evs_del);

    const out_del = (try vm.applyEventToViewForSub(testing.allocator, 101, evs_del[0])).?;
    defer out_del.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), out_del.deltas.len);
    try testing.expectEqual(ViewDeltaKind.exit, out_del.deltas[0].kind);
    try testing.expectEqual(ViewDeltaKind.refill, out_del.deltas[1].kind);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", out_del.deltas[1].record_path.bytes);

    // Lower p3's score from 30 -> 5 -> p1 (score=10) refills into top-2 and p3 exits!
    const low_obj = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 5 } },
    });
    defer low_obj.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "drop-p3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p3"),
        .payload = low_obj,
    }, null)).deinit(testing.allocator);
    const evs_drop = try partition.ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 5, null);
    defer partition.ChangeJournal.freeEvents(testing.allocator, evs_drop);

    const out_drop = (try vm.applyEventToViewForSub(testing.allocator, 101, evs_drop[0])).?;
    defer out_drop.deinit(testing.allocator);
    const view = vm.getViewForSub(101).?;
    try testing.expectEqual(@as(usize, 2), view.items.items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", view.items.items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", view.items.items[1].path.bytes);

    // Class C throttling
    try vm.registerClassC(201, "acme", 50 * std.time.ns_per_ms);
    const sig1 = (try vm.recordClassCInvalidation(testing.allocator, 201, 10, clock.clock().nowNs())).?;
    defer sig1.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 10), sig1.revision);

    clock.advanceMs(10);
    try testing.expect((try vm.recordClassCInvalidation(testing.allocator, 201, 11, clock.clock().nowNs())) == null);
    try testing.expect((try vm.recordClassCInvalidation(testing.allocator, 201, 12, clock.clock().nowNs())) == null);

    clock.advanceMs(45);
    const flushed = try vm.flushClassCSignals(testing.allocator, clock.clock().nowNs());
    defer {
        for (flushed) |s| s.deinit(testing.allocator);
        testing.allocator.free(flushed);
    }
    try testing.expectEqual(@as(usize, 1), flushed.len);
    try testing.expectEqual(@as(u64, 12), flushed[0].revision);

    try testing.expect(vm.detachClassB(101));
    try testing.expectEqual(@as(usize, 1), vm.sharedViewCount());
    try testing.expect(vm.detachClassB(102));
    try testing.expectEqual(@as(usize, 0), vm.sharedViewCount());
    try testing.expectEqual(@as(usize, 0), vm.totalRetainedBytes());
    try testing.expectEqual(@as(usize, 0), vm.tenantRetainedBytes("acme"));
}

test "ViewMaintainer K+1 refill with projection, include_refs, and implicit index order" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(2027);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "vm_proj_refill", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        null,
        null,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .desc }},
        .state = .ready,
    });

    const scores = [_]i64{ 10, 20, 30 };
    for (scores, 1..) |sc, i| {
        const path_s = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(path_s);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        const title = try std.fmt.allocPrint(testing.allocator, "t{d}", .{i});
        defer testing.allocator.free(title);
        const obj = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
            .{ .key = "title", .value = .{ .string = title } },
        });
        defer obj.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = obj,
        }, null)).deinit(testing.allocator);
    }

    var vm = ViewMaintainer.init(testing.allocator, &pe);
    defer vm.deinit();

    // 1. Projected + include_refs + explicit order_by (uses O(1) PageCursor refill)
    const q_ordered = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 2,
        .projection = &.{"title"},
        .include_refs = &.{"author"},
    };

    const att = try vm.attachClassB(301, "acme", "acme", q_ordered, null, .{});
    defer att.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), att.snapshot_items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p3", att.snapshot_items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", att.snapshot_items[1].path.bytes);
    try testing.expectEqual(Value.absent, att.snapshot_items[0].payload.getField("score"));

    // 2. Implicit-order query (empty order_by, range filter on score) + projection
    const q_implicit = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "score", .op = .gt, .value = .{ .int64 = 0 } }},
        .order_by = &.{},
        .limit = 2,
        .projection = &.{"title"},
    };
    const att_imp = try vm.attachClassB(302, "acme", "acme", q_implicit, null, .{});
    defer att_imp.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), att_imp.snapshot_items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", att_imp.snapshot_items[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", att_imp.snapshot_items[1].path.bytes);

    // Delete p3 -> sub 301 refills p1 via K+1 PageCursor even with projection + include_refs!
    // Delete p1 -> sub 302 refills p2/p3 cleanly under implicit order!
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "del-p3",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p3"),
    }, null)).deinit(testing.allocator);
    const evs_del = try partition.ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 3, null);
    defer partition.ChangeJournal.freeEvents(testing.allocator, evs_del);

    const out_del = (try vm.applyEventToViewForSub(testing.allocator, 301, evs_del[0])).?;
    defer out_del.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), out_del.deltas.len);
    try testing.expectEqual(ViewDeltaKind.exit, out_del.deltas[0].kind);
    try testing.expectEqual(ViewDeltaKind.refill, out_del.deltas[1].kind);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", out_del.deltas[1].record_path.bytes);
    // Refill delta keeps projected record AND full_payload for RLS!
    try testing.expectEqual(Value.absent, out_del.deltas[1].record.?.payload.getField("score"));
    try testing.expectEqual(@as(i64, 10), out_del.deltas[1].full_payload.?.getField("score").int64);

    // Also verify sub 302 refills remaining record when p1 is deleted
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "del-p1",
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1"),
    }, null)).deinit(testing.allocator);
    const evs_del2 = try partition.ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 4, null);
    defer partition.ChangeJournal.freeEvents(testing.allocator, evs_del2);
    const out_imp = (try vm.applyEventToViewForSub(testing.allocator, 302, evs_del2[0])).?;
    defer out_imp.deinit(testing.allocator);
    try testing.expectEqual(ViewDeltaKind.exit, out_imp.deltas[0].kind);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", out_imp.deltas[0].record_path.bytes);
}

test "security.realtime.view_maintainer: failed RLS refresh purges cached rows and leaves security_version un-advanced" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");

    var rng = io_mod.Rng.init(2029);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "vm_rls_refresh_fail", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.tag == \"small\"",
        .can_list = "record.tag == \"small\"",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "true",
    });

    var sec_tracker = security.SecurityVersionTracker.init(0);
    var ms = security.MembershipStore.init(testing.allocator, &sec_tracker);
    defer ms.deinit();

    var pe = try PartitionEngine.init(
        testing.allocator,
        &lsm,
        &boundaries,
        &schemas,
        &rls,
        ms.lookup(),
        &sec_tracker,
        .{},
        clock.clock(),
    );
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_tag",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "tag", .direction = .asc }},
        .state = .ready,
    });

    const small_payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "secret-before-revocation" } },
        .{ .key = "tag", .value = .{ .string = "small" } },
    });
    defer small_payload.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-small",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = small_payload,
    }, null)).deinit(testing.allocator);

    const big_buf = try testing.allocator.alloc(u8, 6 * 1024);
    defer testing.allocator.free(big_buf);
    @memset(big_buf, 'x');
    const big_payload = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = big_buf } },
        .{ .key = "tag", .value = .{ .string = "big" } },
    });
    defer big_payload.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-big",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = big_payload,
    }, null)).deinit(testing.allocator);

    var vm = ViewMaintainer.init(testing.allocator, &pe);
    defer vm.deinit();
    vm.max_view_retained_bytes = 4 * 1024;
    vm.max_tenant_view_bytes = 16 * 1024;
    vm.max_total_view_bytes = 64 * 1024;

    const auth = AuthContext{ .uid = "alice", .claims = .{ .object = &.{} }, .authenticated = true };
    const q = QueryAst{
        .collection_path = try Path.parse("/orgs/acme/posts"),
        .limit = 10,
    };

    // Initial subscribe succeeds and caches p1 under security_version 0.
    const att1 = try vm.attachClassB(1, "u:alice", "acme", q, auth, .{});
    defer att1.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), att1.snapshot_items.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", att1.snapshot_items[0].path.bytes);

    // Revoke access to "small" and promote "big" (which exceeds 4 KiB view budget).
    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.tag == \"big\"",
        .can_list = "record.tag == \"big\"",
        .can_create = "true",
        .can_update = "true",
        .can_delete = "true",
    });
    const rev_ev = try ms.recordRuleUpdate("/orgs/$orgId/posts/$postId");

    // 1. Concurrent resubscribe triggers refreshViewFromStorage -> ViewMemoryBudgetExceeded.
    try testing.expectError(
        error.ViewMemoryBudgetExceeded,
        vm.attachClassB(2, "u:alice", "acme", q, auth, .{}),
    );
    // 2. View MUST have purged cached revoked rows AND kept security_version < rev_ev.new_security_version!
    try testing.expectEqual(@as(usize, 0), vm.totalRetainedBytes());
    const view = vm.views.get(att1.view_id).?;
    try testing.expectEqual(@as(usize, 0), view.items.items.len);
    try testing.expect(view.security_version < rev_ev.new_security_version);

    // 3. A second retry MUST STILL fail with ViewMemoryBudgetExceeded (never serving stale p1!).
    try testing.expectError(
        error.ViewMemoryBudgetExceeded,
        vm.attachClassB(3, "u:alice", "acme", q, auth, .{}),
    );

    // 4. Subsequent reconcileSecurityVersion MUST NOT skip the view (still sees stale security_version).
    const evals = try vm.reconcileSecurityVersion(testing.allocator, rev_ev.new_security_version);
    defer {
        for (evals) |e| e.deinit(testing.allocator);
        testing.allocator.free(evals);
    }
    try testing.expectEqual(@as(usize, 1), evals.len);
    try testing.expect(evals[0].budget_exceeded);
}
