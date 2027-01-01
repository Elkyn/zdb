const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const jwt = @import("jwt.zig");
const parser = @import("rls_parser.zig");

const Value = model.Value;
const Path = model.Path;
const AuthContext = jwt.AuthContext;
const Expr = parser.Expr;
const BinaryOp = parser.BinaryOp;
const Operation = parser.Operation;
const RawPolicy = parser.RawPolicy;
const ParseError = parser.ParseError;

pub const MembershipLookup = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        isMember: *const fn (ptr: *anyopaque, org_id: []const u8, uid: []const u8, required_role: ?[]const u8) bool,
    };

    pub fn isMember(self: MembershipLookup, org_id: []const u8, uid: []const u8, required_role: ?[]const u8) bool {
        return self.vtable.isMember(self.ptr, org_id, uid, required_role);
    }
};

pub const PathVar = struct {
    name: []const u8,
    value: []const u8,
};

pub const PredicateOp = enum(u8) {
    eq = 0,
    neq = 1,
    lt = 2,
    lte = 3,
    gt = 4,
    gte = 5,
    in_list = 6,
    array_contains = 7,

    pub fn flip(self: PredicateOp) ?PredicateOp {
        return switch (self) {
            .eq => .eq,
            .neq => .neq,
            .lt => .gt,
            .lte => .gte,
            .gt => .lt,
            .gte => .lte,
            .in_list, .array_contains => null,
        };
    }
};

pub const IndexablePredicate = struct {
    field_path: []const []const u8,
    field_name: []const u8,
    op: PredicateOp,
    value: Value,

    pub fn clone(self: IndexablePredicate, allocator: Allocator) Allocator.Error!IndexablePredicate {
        const fp = try allocator.alloc([]const u8, self.field_path.len);
        var init_count: usize = 0;
        errdefer {
            for (fp[0..init_count]) |s| allocator.free(s);
            allocator.free(fp);
        }
        for (self.field_path, 0..) |s, i| {
            fp[i] = try allocator.dupe(u8, s);
            init_count += 1;
        }
        const fname = try allocator.dupe(u8, self.field_name);
        errdefer allocator.free(fname);
        const val = try self.value.clone(allocator);
        return .{
            .field_path = fp,
            .field_name = fname,
            .op = self.op,
            .value = val,
        };
    }

    pub fn deinit(self: IndexablePredicate, allocator: Allocator) void {
        for (self.field_path) |s| allocator.free(s);
        allocator.free(self.field_path);
        allocator.free(self.field_name);
        self.value.deinit(allocator);
    }
};

pub const ListPlanConstraint = struct {
    allowed: bool,
    predicates: []const IndexablePredicate,
    has_residual: bool,

    pub fn deinit(self: ListPlanConstraint, allocator: Allocator) void {
        for (self.predicates) |p| p.deinit(allocator);
        allocator.free(self.predicates);
    }
};

pub const CompiledRule = struct {
    root: Expr,

    pub fn compile(allocator: Allocator, src: []const u8) ParseError!CompiledRule {
        return .{ .root = try parser.parseRule(allocator, src) };
    }

    pub fn deinit(self: CompiledRule, allocator: Allocator) void {
        self.root.deinit(allocator);
    }

    pub fn evaluate(
        self: *const CompiledRule,
        auth: AuthContext,
        path_vars: []const PathVar,
        old_record: ?Value,
        new_record: ?Value,
        membership: ?MembershipLookup,
    ) bool {
        return evalBool(&self.root, auth, path_vars, old_record, new_record, membership);
    }

    /// Extracts planner-injectable conjunctive predicates for `canList` queries so RLS
    /// always executes BEFORE `LIMIT`, cursor pagination, and aggregations.
    pub fn extractListConstraints(
        self: *const CompiledRule,
        allocator: Allocator,
        auth: AuthContext,
        path_vars: []const PathVar,
        membership: ?MembershipLookup,
    ) Allocator.Error!ListPlanConstraint {
        var preds: std.ArrayList(IndexablePredicate) = .empty;
        errdefer {
            for (preds.items) |p| p.deinit(allocator);
            preds.deinit(allocator);
        }

        var has_residual = false;
        const feasible = try collectConjunctivePredicates(
            allocator,
            &self.root,
            auth,
            path_vars,
            membership,
            &preds,
            &has_residual,
        );
        if (!feasible) {
            for (preds.items) |p| p.deinit(allocator);
            preds.deinit(allocator);
            return .{
                .allowed = false,
                .predicates = &.{},
                .has_residual = false,
            };
        }

        return .{
            .allowed = true,
            .predicates = try preds.toOwnedSlice(allocator),
            .has_residual = has_residual,
        };
    }
};

pub const CompiledPolicy = struct {
    pattern: []const u8,
    literal_count: usize = 0,
    segments: []const []const u8 = &.{},
    can_get: ?CompiledRule = null,
    can_list: ?CompiledRule = null,
    can_create: ?CompiledRule = null,
    can_update: ?CompiledRule = null,
    can_delete: ?CompiledRule = null,

    pub fn compile(allocator: Allocator, raw: RawPolicy) ParseError!CompiledPolicy {
        const pat = try allocator.dupe(u8, raw.pattern);
        errdefer allocator.free(pat);

        var segs: []const []const u8 = &.{};
        var lits: usize = 0;
        if (pat.len >= 2 and pat[0] == '/') {
            var count: usize = 0;
            var count_it = std.mem.splitScalar(u8, pat[1..], '/');
            while (count_it.next()) |seg| {
                count += 1;
                if (seg.len > 0 and seg[0] != '$' and !std.mem.eql(u8, seg, "*")) {
                    lits += 1;
                }
            }
            const seg_buf = try allocator.alloc([]const u8, count);
            var idx: usize = 0;
            var fill_it = std.mem.splitScalar(u8, pat[1..], '/');
            while (fill_it.next()) |seg| {
                seg_buf[idx] = seg;
                idx += 1;
            }
            segs = seg_buf;
        }
        errdefer if (segs.len > 0) allocator.free(segs);

        const cg = if (raw.can_get) |s| try CompiledRule.compile(allocator, s) else null;
        errdefer if (cg) |r| r.deinit(allocator);

        const cl = if (raw.can_list) |s| try CompiledRule.compile(allocator, s) else null;
        errdefer if (cl) |r| r.deinit(allocator);

        const cc = if (raw.can_create) |s| try CompiledRule.compile(allocator, s) else null;
        errdefer if (cc) |r| r.deinit(allocator);

        const cu = if (raw.can_update) |s| try CompiledRule.compile(allocator, s) else null;
        errdefer if (cu) |r| r.deinit(allocator);

        const cd = if (raw.can_delete) |s| try CompiledRule.compile(allocator, s) else null;

        return .{
            .pattern = pat,
            .literal_count = lits,
            .segments = segs,
            .can_get = cg,
            .can_list = cl,
            .can_create = cc,
            .can_update = cu,
            .can_delete = cd,
        };
    }

    pub fn deinit(self: CompiledPolicy, allocator: Allocator) void {
        if (self.segments.len > 0) allocator.free(self.segments);
        allocator.free(self.pattern);
        if (self.can_get) |r| r.deinit(allocator);
        if (self.can_list) |r| r.deinit(allocator);
        if (self.can_create) |r| r.deinit(allocator);
        if (self.can_update) |r| r.deinit(allocator);
        if (self.can_delete) |r| r.deinit(allocator);
    }

    pub fn ruleFor(self: *const CompiledPolicy, op: Operation) ?*const CompiledRule {
        return switch (op) {
            .get => if (self.can_get) |*r| r else null,
            .list => if (self.can_list) |*r| r else null,
            .create => if (self.can_create) |*r| r else null,
            .update => if (self.can_update) |*r| r else null,
            .delete => if (self.can_delete) |*r| r else null,
        };
    }
};

pub const PreparedListPolicy = RlsEngine.PreparedListPolicy;

/// Compiled RLS policy engine. Default-deny when no matching policy or operation rule exists.
pub const RlsEngine = struct {
    /// Pre-resolved `list` policy for all direct children of `collection_path`.
    /// Eliminates per-row `findPolicyForList` linear policy scans and prefix path-var parsing,
    /// and pre-evaluates record-independent / role-only / short-circuiting policies once per query.
    pub const PreparedListPolicy = struct {
        collection_path: Path,
        policy: ?*const CompiledPolicy = null,
        rule: ?*const CompiledRule = null,
        effective_root: ?*const Expr = null,
        prefix_vars: [model.path.max_depth]PathVar = undefined,
        prefix_var_count: usize = 0,
        last_var_name: ?[]const u8 = null,
        static_decision: ?bool = null,
    };

    allocator: Allocator,
    policies: std.ArrayList(CompiledPolicy),

    pub fn init(allocator: Allocator) RlsEngine {
        return .{
            .allocator = allocator,
            .policies = .empty,
        };
    }

    pub fn deinit(self: *RlsEngine) void {
        for (self.policies.items) |p| p.deinit(self.allocator);
        self.policies.deinit(self.allocator);
    }

    pub fn registerPolicy(self: *RlsEngine, raw: RawPolicy) ParseError!void {
        const compiled = try CompiledPolicy.compile(self.allocator, raw);
        errdefer compiled.deinit(self.allocator);

        for (self.policies.items, 0..) |existing, i| {
            if (std.mem.eql(u8, existing.pattern, compiled.pattern)) {
                existing.deinit(self.allocator);
                self.policies.items[i] = compiled;
                return;
            }
        }
        try self.policies.append(self.allocator, compiled);
    }

    /// Pre-resolved `(policy, rule, path_vars)` for a single `(op, path)` event.
    /// Policy selection and path-variable extraction depend ONLY on `(op, path)` and can
    /// be reused across all subscribers fanning out from the same event.
    pub const ResolvedEventPolicy = struct {
        policy: ?*const CompiledPolicy = null,
        rule: ?*const CompiledRule = null,
        path_vars_buf: [model.path.max_depth]PathVar = undefined,
        path_var_count: usize = 0,

        pub fn pathVars(self: *const ResolvedEventPolicy) []const PathVar {
            return self.path_vars_buf[0..self.path_var_count];
        }
    };

    pub fn findPolicyForPath(self: *const RlsEngine, path: Path) ?*const CompiledPolicy {
        if (self.policies.items.len == 0) return null;
        const is_root = path.isRoot();
        var path_segs: [model.path.max_depth][]const u8 = undefined;
        var path_len: usize = 0;
        if (!is_root) {
            var pit = path.segments();
            while (pit.next()) |s| {
                if (path_len >= model.path.max_depth) return null;
                path_segs[path_len] = s;
                path_len += 1;
            }
        }
        return self.findPolicyForPathSegments(is_root, path_segs[0..path_len]);
    }

    fn findPolicyForPathSegments(self: *const RlsEngine, is_root: bool, path_segs: []const []const u8) ?*const CompiledPolicy {
        var best: ?*const CompiledPolicy = null;
        var best_literals: usize = 0;
        for (self.policies.items) |*p| {
            // Ties favor the earlier-registered policy (`lits > best_literals`), so a policy
            // with `literal_count <= best_literals` can never displace `best`.
            if (best != null and p.literal_count <= best_literals) continue;
            if (matchPolicyExactSegments(p, is_root, path_segs)) {
                best = p;
                best_literals = p.literal_count;
            }
        }
        return best;
    }

    /// Finds the matching policy for a collection `list` query. Accepts either an exact
    /// record path/pattern or a collection prefix (e.g. `/orgs/acme/posts` matching `/orgs/$orgId/posts/$postId`).
    pub fn findPolicyForList(self: *const RlsEngine, target_path: Path) ?*const CompiledPolicy {
        if (self.policies.items.len == 0) return null;
        const is_root = target_path.isRoot();
        var path_segs: [model.path.max_depth][]const u8 = undefined;
        var path_len: usize = 0;
        if (!is_root) {
            var pit = target_path.segments();
            while (pit.next()) |s| {
                if (path_len >= model.path.max_depth) return null;
                path_segs[path_len] = s;
                path_len += 1;
            }
        }
        if (self.findPolicyForPathSegments(is_root, path_segs[0..path_len])) |exact| return exact;
        var best: ?*const CompiledPolicy = null;
        var best_literals: usize = 0;
        for (self.policies.items) |*p| {
            if (best != null and p.literal_count <= best_literals) continue;
            if (matchPolicyCollectionPrefixSegments(p, path_segs[0..path_len])) {
                best = p;
                best_literals = p.literal_count;
            }
        }
        return best;
    }

    /// Resolves `(policy, rule, path_vars)` ONCE for `(op, path)` independent of subscriber `auth`.
    pub fn resolveEventPolicy(self: *const RlsEngine, op: Operation, path: Path) ResolvedEventPolicy {
        if (self.policies.items.len == 0) return .{};
        const is_root = path.isRoot();
        var path_segs: [model.path.max_depth][]const u8 = undefined;
        var path_len: usize = 0;
        if (!is_root) {
            var pit = path.segments();
            while (pit.next()) |s| {
                if (path_len >= model.path.max_depth) return .{};
                path_segs[path_len] = s;
                path_len += 1;
            }
        }
        const policy: *const CompiledPolicy = blk: {
            if (self.findPolicyForPathSegments(is_root, path_segs[0..path_len])) |exact| break :blk exact;
            if (op == .list) {
                var best: ?*const CompiledPolicy = null;
                var best_literals: usize = 0;
                for (self.policies.items) |*p| {
                    if (best != null and p.literal_count <= best_literals) continue;
                    if (matchPolicyCollectionPrefixSegments(p, path_segs[0..path_len])) {
                        best = p;
                        best_literals = p.literal_count;
                    }
                }
                if (best) |b| break :blk b;
            }
            return .{};
        };
        const rule = policy.ruleFor(op) orelse return .{ .policy = policy };
        var resolved = ResolvedEventPolicy{
            .policy = policy,
            .rule = rule,
        };
        var count: usize = 0;
        const n = @min(policy.segments.len, path_len);
        for (0..n) |i| {
            const p_seg = policy.segments[i];
            if (p_seg.len > 1 and p_seg[0] == '$') {
                resolved.path_vars_buf[count] = .{ .name = p_seg[1..], .value = path_segs[i] };
                count += 1;
            }
        }
        resolved.path_var_count = count;
        return resolved;
    }

    /// Evaluates a pre-resolved `ResolvedEventPolicy` against `(auth, old_record, new_record, membership)`.
    /// Fail-closed: returns `false` when no matching policy or rule exists.
    pub fn evaluateResolvedPolicy(
        resolved: *const ResolvedEventPolicy,
        auth: AuthContext,
        old_record: ?Value,
        new_record: ?Value,
        membership: ?MembershipLookup,
    ) bool {
        const rule = resolved.rule orelse return false;
        return rule.evaluate(auth, resolved.pathVars(), old_record, new_record, membership);
    }

    pub fn evaluate(
        self: *const RlsEngine,
        op: Operation,
        path: Path,
        auth: AuthContext,
        old_record: ?Value,
        new_record: ?Value,
        membership: ?MembershipLookup,
    ) bool {
        const resolved = self.resolveEventPolicy(op, path);
        return evaluateResolvedPolicy(&resolved, auth, old_record, new_record, membership);
    }

    pub fn canGet(self: *const RlsEngine, path: Path, auth: AuthContext, record: ?Value, membership: ?MembershipLookup) bool {
        return self.evaluate(.get, path, auth, record, null, membership);
    }

    pub fn canList(self: *const RlsEngine, path: Path, auth: AuthContext, record: ?Value, membership: ?MembershipLookup) bool {
        return self.evaluate(.list, path, auth, record, null, membership);
    }

    /// Static fail-closed feasibility gate for `collectionGroup(collection_id)`.
    /// Returns `true` iff at least one registered policy matching a collection ending in
    /// `collection_id` (and compatible with `scope_prefix`, if provided) can feasibly allow
    /// `can_list` for `auth` without being completely shadowed by a strictly more-specific policy.
    /// When `false`, `Planner` short-circuits to `.short_circuit_denied` without scanning any partition.
    pub fn isCollectionGroupListFeasible(
        self: *const RlsEngine,
        collection_id: []const u8,
        scope_prefix: ?Path,
        auth: AuthContext,
        membership: ?MembershipLookup,
    ) bool {
        var scope_segs: [model.path.max_depth][]const u8 = undefined;
        var scope_len: usize = 0;
        if (scope_prefix) |sp| {
            if (!sp.isRoot()) {
                var sit = sp.segments();
                while (sit.next()) |seg| {
                    if (scope_len >= model.path.max_depth) break;
                    scope_segs[scope_len] = seg;
                    scope_len += 1;
                }
            }
        }

        for (self.policies.items, 0..) |*p, p_idx| {
            const rule = p.ruleFor(.list) orelse continue;
            if (p.pattern.len < 2 or p.pattern[0] != '/') continue;

            var pat_segs: [model.path.max_depth][]const u8 = undefined;
            var pat_len: usize = 0;
            var overflow = false;
            var pit = std.mem.splitScalar(u8, p.pattern[1..], '/');
            while (pit.next()) |s| {
                if (s.len == 0 or pat_len >= model.path.max_depth) {
                    overflow = true;
                    break;
                }
                pat_segs[pat_len] = s;
                pat_len += 1;
            }
            if (overflow or pat_len < 2) continue;

            // Second-to-last segment must match collection_id (or wildcard '*' / '$var')
            const col_seg = pat_segs[pat_len - 2];
            const col_matches = std.mem.eql(u8, col_seg, collection_id) or
                std.mem.eql(u8, col_seg, "*") or
                (col_seg.len > 1 and col_seg[0] == '$');
            if (!col_matches) continue;

            // Check prefix compatibility with scope_prefix & bind known scope vars
            var pv_buf: [model.path.max_depth]PathVar = undefined;
            var pv_len: usize = 0;
            var compatible = true;
            if (scope_len > 0) {
                if (pat_len <= scope_len) {
                    compatible = false;
                } else if (pat_len - 2 < scope_len and !std.mem.eql(u8, scope_segs[pat_len - 2], collection_id)) {
                    compatible = false;
                } else {
                    for (0..scope_len) |i| {
                        const ps = pat_segs[i];
                        const ss = scope_segs[i];
                        if (ps.len > 1 and ps[0] == '$') {
                            pv_buf[pv_len] = .{ .name = ps[1..], .value = ss };
                            pv_len += 1;
                        } else if (!std.mem.eql(u8, ps, "*") and !std.mem.eql(u8, ps, ss)) {
                            compatible = false;
                            break;
                        }
                    }
                }
            }
            if (!compatible) continue;
            if (col_seg.len > 1 and col_seg[0] == '$' and (pat_len - 2) >= scope_len) {
                pv_buf[pv_len] = .{ .name = col_seg[1..], .value = collection_id };
                pv_len += 1;
            }

            const dec = evalStaticDecisionForPattern(&rule.root, auth, pv_buf[0..pv_len], membership);
            if (dec == false) continue;

            // If a strictly more-specific policy (higher literal_count, same depth) or an
            // earlier-registered policy of equal literal_count covers every path `p` can match
            // under `(scope_prefix, collection_id)`, then `p` is completely shadowed and can
            // never win `findPolicyForPath`; the covering policy (and any even-more-specific
            // sub-policies) are evaluated directly by this outer loop.
            const p_lits = p.literal_count;
            var shadowed = false;
            for (self.policies.items, 0..) |*q, q_idx| {
                if (q_idx == p_idx) continue;
                if (q.pattern.len < 2 or q.pattern[0] != '/') continue;
                const q_lits = q.literal_count;
                if (q_lits < p_lits or (q_lits == p_lits and q_idx > p_idx)) continue;

                var q_segs: [model.path.max_depth][]const u8 = undefined;
                var q_len: usize = 0;
                var q_overflow = false;
                var qit = std.mem.splitScalar(u8, q.pattern[1..], '/');
                while (qit.next()) |s| {
                    if (s.len == 0 or q_len >= model.path.max_depth) {
                        q_overflow = true;
                        break;
                    }
                    q_segs[q_len] = s;
                    q_len += 1;
                }
                if (q_overflow or q_len != pat_len) continue;

                var covers_all = true;
                for (0..pat_len) |i| {
                    const qs = q_segs[i];
                    if (qs[0] == '$' or std.mem.eql(u8, qs, "*")) continue;
                    const constrained: ?[]const u8 = if (i < scope_len)
                        scope_segs[i]
                    else if (i == pat_len - 2)
                        collection_id
                    else if (pat_segs[i][0] != '$' and !std.mem.eql(u8, pat_segs[i], "*"))
                        pat_segs[i]
                    else
                        null;
                    if (constrained == null or !std.mem.eql(u8, qs, constrained.?)) {
                        covers_all = false;
                        break;
                    }
                }
                if (covers_all) {
                    shadowed = true;
                    break;
                }
            }
            if (!shadowed) return true;
        }
        return false;
    }

    /// Resolves a single deterministic `list` policy for all direct children of `collection_path`
    /// once per query. Returns `null` if a more-specific literal child policy or nested collection
    /// prefix policy could override a direct child (causing callers to use `canList`).
    pub fn prepareListPolicy(
        self: *const RlsEngine,
        collection_path: Path,
        auth: AuthContext,
        membership: ?MembershipLookup,
    ) ?RlsEngine.PreparedListPolicy {
        var col_segs: [model.path.max_depth][]const u8 = undefined;
        var col_len: usize = 0;
        var col_it = collection_path.segments();
        while (col_it.next()) |s| {
            if (col_len >= model.path.max_depth) return null;
            col_segs[col_len] = s;
            col_len += 1;
        }
        if (col_len + 1 > model.path.max_depth) return null;

        var best: ?*const CompiledPolicy = null;
        var best_literals: usize = 0;
        var best_last_seg: []const u8 = &.{};
        var has_nested_collection_fallback = false;

        for (self.policies.items) |*p| {
            if (p.pattern.len < 2 or p.pattern[0] != '/') continue;
            var pat_segs: [model.path.max_depth][]const u8 = undefined;
            var pat_len: usize = 0;
            var overflow = false;
            var pat_it = std.mem.splitScalar(u8, p.pattern[1..], '/');
            while (pat_it.next()) |s| {
                if (pat_len >= model.path.max_depth) {
                    overflow = true;
                    break;
                }
                pat_segs[pat_len] = s;
                pat_len += 1;
            }
            if (overflow) continue;

            if (pat_len == col_len + 1) {
                const last = pat_segs[col_len];
                if (last.len == 0) continue; // Cannot match any valid non-empty Path segment
                if (!prefixSegmentsMatch(pat_segs[0..col_len], col_segs[0..col_len])) continue;

                const is_wildcard_last = (last[0] == '$') or std.mem.eql(u8, last, "*");
                if (!is_wildcard_last) {
                    // A more-specific literal child policy exists (e.g. `/orgs/acme/posts/secret`);
                    // fall back to exact per-row `canList` so it is never bypassed.
                    return null;
                }

                const lits = p.literal_count;
                if (best == null or lits > best_literals) {
                    best = p;
                    best_literals = lits;
                    best_last_seg = last;
                }
            } else if (pat_len == col_len + 2) {
                const last2 = pat_segs[col_len + 1];
                if (last2.len > 0 and last2[0] == '$' and prefixSegmentsMatch(pat_segs[0..col_len], col_segs[0..col_len])) {
                    has_nested_collection_fallback = true;
                }
            }
        }

        if (best == null) {
            if (has_nested_collection_fallback) return null;
            return .{
                .collection_path = collection_path,
                .policy = null,
                .rule = null,
                .static_decision = false,
            };
        }

        const policy = best.?;
        const rule = policy.ruleFor(.list) orelse {
            return .{
                .collection_path = collection_path,
                .policy = policy,
                .rule = null,
                .static_decision = false,
            };
        };

        var prep = RlsEngine.PreparedListPolicy{
            .collection_path = collection_path,
            .policy = policy,
            .rule = rule,
        };
        const extracted = extractPathVarsInto(policy.pattern, collection_path, &prep.prefix_vars);
        prep.prefix_var_count = extracted.len;

        const raw_last_var: ?[]const u8 = if (best_last_seg.len > 1 and best_last_seg[0] == '$')
            best_last_seg[1..]
        else
            null;
        const uses_last_var = if (raw_last_var) |vname| usesPathVar(&rule.root, vname) else false;
        prep.last_var_name = if (uses_last_var) raw_last_var else null;

        switch (simplifyStaticDecision(
            &rule.root,
            auth,
            prep.prefix_vars[0..prep.prefix_var_count],
            prep.last_var_name,
            membership,
        )) {
            .const_bool => |v| prep.static_decision = v,
            .residual => |node| prep.effective_root = node,
        }
        return prep;
    }

    /// Evaluates a pre-resolved `PreparedListPolicy` for `record_path`.
    /// Seamlessly falls back to `canList` if `record_path` is not a direct child of `prepared.collection_path`.
    pub fn evalPreparedList(
        self: *const RlsEngine,
        prepared: *const RlsEngine.PreparedListPolicy,
        auth: AuthContext,
        record_path: Path,
        record: ?Value,
        membership: ?MembershipLookup,
    ) bool {
        if (!record_path.isDirectChildOf(prepared.collection_path)) {
            return self.canList(record_path, auth, record, membership);
        }
        if (prepared.static_decision) |decision| {
            return decision;
        }
        const rule = prepared.rule orelse return false;
        const eval_root = prepared.effective_root orelse &rule.root;
        if (prepared.last_var_name) |vname| {
            var vars_buf: [model.path.max_depth]PathVar = undefined;
            @memcpy(vars_buf[0..prepared.prefix_var_count], prepared.prefix_vars[0..prepared.prefix_var_count]);
            vars_buf[prepared.prefix_var_count] = .{ .name = vname, .value = record_path.basename() };
            return evalBool(eval_root, auth, vars_buf[0 .. prepared.prefix_var_count + 1], record, null, membership);
        }
        return evalBool(eval_root, auth, prepared.prefix_vars[0..prepared.prefix_var_count], record, null, membership);
    }

    pub fn canCreate(self: *const RlsEngine, path: Path, auth: AuthContext, new_record: ?Value, membership: ?MembershipLookup) bool {
        return self.evaluate(.create, path, auth, null, new_record, membership);
    }

    pub fn canUpdate(self: *const RlsEngine, path: Path, auth: AuthContext, old_record: ?Value, new_record: ?Value, membership: ?MembershipLookup) bool {
        return self.evaluate(.update, path, auth, old_record, new_record, membership);
    }

    pub fn canDelete(self: *const RlsEngine, path: Path, auth: AuthContext, old_record: ?Value, membership: ?MembershipLookup) bool {
        return self.evaluate(.delete, path, auth, old_record, null, membership);
    }

    /// Fast zero-allocation static feasibility check for `op` at `path`.
    /// Returns `false` if no policy matches, no rule exists for `op`, or the rule
    /// statically evaluates to `false` (independent of `record` / `newRecord`).
    pub fn isOperationFeasible(
        self: *const RlsEngine,
        op: Operation,
        path: Path,
        auth: AuthContext,
        membership: ?MembershipLookup,
    ) bool {
        const policy = self.findPolicyForPath(path) orelse return false;
        const rule = policy.ruleFor(op) orelse return false;
        var vars_buf: [model.path.max_depth]PathVar = undefined;
        const path_vars = extractPathVarsInto(policy.pattern, path, &vars_buf);
        const decision = evalStaticDecision(&rule.root, auth, path_vars, null, membership);
        return decision != false;
    }

    /// Fast zero-allocation static feasibility check for `list` over a collection or record
    /// pattern (e.g. an index `collection_pattern` such as `/orgs/$orgId/posts/$postId` or
    /// `/orgs/$orgId/posts`). `bound_vars` supplies known path variable bindings (for example
    /// `orgId` derived from `tx.partition_id`). Returns `false` if no matching policy has a
    /// `can_list` rule, or if the applicable rule statically evaluates to `false`.
    pub fn isCollectionPatternListFeasible(
        self: *const RlsEngine,
        collection_pattern: []const u8,
        bound_vars: []const PathVar,
        auth: AuthContext,
        membership: ?MembershipLookup,
    ) bool {
        if (collection_pattern.len < 2 or collection_pattern[0] != '/') return false;
        var col_segs: [model.path.max_depth][]const u8 = undefined;
        var col_len: usize = 0;
        var col_it = std.mem.splitScalar(u8, collection_pattern[1..], '/');
        while (col_it.next()) |s| {
            if (s.len == 0 or col_len >= model.path.max_depth) return false;
            col_segs[col_len] = s;
            col_len += 1;
        }
        if (col_len == 0) return false;

        var best_covering: ?*const CompiledPolicy = null;
        var best_covering_lits: usize = 0;
        var best_covering_vars: [model.path.max_depth]PathVar = undefined;
        var best_covering_var_len: usize = 0;

        for (self.policies.items) |*p| {
            if (p.pattern.len < 2 or p.pattern[0] != '/') continue;
            var pat_segs: [model.path.max_depth][]const u8 = undefined;
            var pat_len: usize = 0;
            var overflow = false;
            var pat_it = std.mem.splitScalar(u8, p.pattern[1..], '/');
            while (pat_it.next()) |s| {
                if (s.len == 0 or pat_len >= model.path.max_depth) {
                    overflow = true;
                    break;
                }
                pat_segs[pat_len] = s;
                pat_len += 1;
            }
            if (overflow) continue;
            if (pat_len != col_len) {
                if (!(pat_len == col_len + 1 and (pat_segs[col_len][0] == '$' or std.mem.eql(u8, pat_segs[col_len], "*")))) {
                    continue;
                }
            }

            var pv_buf: [model.path.max_depth]PathVar = undefined;
            var pv_len: usize = 0;
            var covers_all = true;
            var overlaps = true;
            for (0..col_len) |i| {
                const ps = pat_segs[i];
                const cs = col_segs[i];
                const cs_concrete: ?[]const u8 = if (cs.len > 1 and cs[0] == '$')
                    findPathVar(bound_vars, cs[1..])
                else if (std.mem.eql(u8, cs, "*"))
                    null
                else
                    cs;

                if (ps[0] == '$') {
                    if (cs_concrete) |cv| {
                        if (ps.len > 1) {
                            pv_buf[pv_len] = .{ .name = ps[1..], .value = cv };
                            pv_len += 1;
                        }
                    }
                } else if (std.mem.eql(u8, ps, "*")) {
                    // Matches any segment
                } else {
                    if (cs_concrete) |cv| {
                        if (!std.mem.eql(u8, ps, cv)) {
                            overlaps = false;
                            break;
                        }
                    } else {
                        covers_all = false;
                    }
                }
            }
            if (!overlaps) continue;

            if (covers_all) {
                const lits = p.literal_count;
                if (best_covering == null or lits > best_covering_lits) {
                    best_covering = p;
                    best_covering_lits = lits;
                    @memcpy(best_covering_vars[0..pv_len], pv_buf[0..pv_len]);
                    best_covering_var_len = pv_len;
                }
            }
        }

        if (best_covering) |pol| {
            if (pol.ruleFor(.list)) |rule| {
                const dec = evalStaticDecisionForPattern(
                    &rule.root,
                    auth,
                    best_covering_vars[0..best_covering_var_len],
                    membership,
                );
                if (dec != false) return true;
            }
        }

        // Check whether any strictly more-specific overlapping literal sub-policy can allow listing.
        for (self.policies.items) |*p| {
            if (p.pattern.len < 2 or p.pattern[0] != '/') continue;
            const lits = p.literal_count;
            if (best_covering != null and lits <= best_covering_lits) continue;

            var pat_segs: [model.path.max_depth][]const u8 = undefined;
            var pat_len: usize = 0;
            var overflow = false;
            var pat_it = std.mem.splitScalar(u8, p.pattern[1..], '/');
            while (pat_it.next()) |s| {
                if (s.len == 0 or pat_len >= model.path.max_depth) {
                    overflow = true;
                    break;
                }
                pat_segs[pat_len] = s;
                pat_len += 1;
            }
            if (overflow) continue;
            if (pat_len != col_len) {
                if (!(pat_len == col_len + 1 and (pat_segs[col_len][0] == '$' or std.mem.eql(u8, pat_segs[col_len], "*")))) {
                    continue;
                }
            }

            var pv_buf: [model.path.max_depth]PathVar = undefined;
            var pv_len: usize = 0;
            var overlaps = true;
            for (0..col_len) |i| {
                const ps = pat_segs[i];
                const cs = col_segs[i];
                const cs_concrete: ?[]const u8 = if (cs.len > 1 and cs[0] == '$')
                    findPathVar(bound_vars, cs[1..])
                else if (std.mem.eql(u8, cs, "*"))
                    null
                else
                    cs;

                if (ps[0] == '$') {
                    if (cs_concrete) |cv| {
                        if (ps.len > 1) {
                            pv_buf[pv_len] = .{ .name = ps[1..], .value = cv };
                            pv_len += 1;
                        }
                    }
                } else if (!std.mem.eql(u8, ps, "*")) {
                    if (cs_concrete) |cv| {
                        if (!std.mem.eql(u8, ps, cv)) {
                            overlaps = false;
                            break;
                        }
                    }
                }
            }
            if (!overlaps) continue;
            if (p.ruleFor(.list)) |rule| {
                const dec = evalStaticDecisionForPattern(&rule.root, auth, pv_buf[0..pv_len], membership);
                if (dec != false) return true;
            }
        }

        return false;
    }

    /// Extracts planner-injectable predicates for `canList` against `collection_or_record_path`.
    pub fn extractListPredicates(
        self: *const RlsEngine,
        allocator: Allocator,
        collection_or_record_path: Path,
        auth: AuthContext,
        membership: ?MembershipLookup,
    ) Allocator.Error!ListPlanConstraint {
        const policy = self.findPolicyForList(collection_or_record_path) orelse return .{
            .allowed = false,
            .predicates = &.{},
            .has_residual = false,
        };
        const rule = policy.ruleFor(.list) orelse return .{
            .allowed = false,
            .predicates = &.{},
            .has_residual = false,
        };

        var vars_buf: [model.path.max_depth]PathVar = undefined;
        const path_vars = extractPathVarsInto(policy.pattern, collection_or_record_path, &vars_buf);
        return rule.extractListConstraints(allocator, auth, path_vars, membership);
    }

    /// Returns true if any `can_list` or `can_get` RLS rule applicable to `target_path`
    /// or its descendants references `auth.claims.<claim_name>` (for example ephemeral JWT
    /// claims such as `jti`, `exp`, `iat`, `nbf`, or `auth_time`).
    pub fn readPoliciesReferenceClaim(self: *const RlsEngine, target_path: Path, claim_name: []const u8) bool {
        if (self.findPolicyForList(target_path)) |pol| {
            if (policyReadRulesReferenceClaim(pol, claim_name)) return true;
        }
        if (self.findPolicyForPath(target_path)) |pol| {
            if (policyReadRulesReferenceClaim(pol, claim_name)) return true;
        }
        for (self.policies.items) |*p| {
            if (patternCouldMatchUnder(p.pattern, target_path) and policyReadRulesReferenceClaim(p, claim_name)) {
                return true;
            }
        }
        return false;
    }
};

fn policyReadRulesReferenceClaim(policy: *const CompiledPolicy, claim_name: []const u8) bool {
    if (policy.can_list) |*rule| {
        if (exprReferencesAuthClaim(&rule.root, claim_name)) return true;
    }
    if (policy.can_get) |*rule| {
        if (exprReferencesAuthClaim(&rule.root, claim_name)) return true;
    }
    return false;
}

fn exprReferencesAuthClaim(expr: *const Expr, claim_name: []const u8) bool {
    return switch (expr.*) {
        .auth_claim => |segs| segs.len > 0 and std.mem.eql(u8, segs[0], claim_name),
        .list => |items| blk: {
            for (items) |*item| {
                if (exprReferencesAuthClaim(item, claim_name)) break :blk true;
            }
            break :blk false;
        },
        .is_member => |m| exprReferencesAuthClaim(m.org_expr, claim_name),
        .not => |inner| exprReferencesAuthClaim(inner, claim_name),
        .binary => |b| exprReferencesAuthClaim(b.lhs, claim_name) or exprReferencesAuthClaim(b.rhs, claim_name),
        else => false,
    };
}

fn patternCouldMatchUnder(pattern: []const u8, target_path: Path) bool {
    if (pattern.len < 2 or pattern[0] != '/') return false;
    var pat_it = std.mem.splitScalar(u8, pattern[1..], '/');
    var path_it = target_path.segments();
    while (path_it.next()) |seg| {
        const p_seg = pat_it.next() orelse return false;
        if (p_seg.len == 0) return false;
        if (p_seg[0] == '$' or std.mem.eql(u8, p_seg, "*")) continue;
        if (!std.mem.eql(u8, p_seg, seg)) return false;
    }
    return true;
}

/// Extracts bound `$var` segments from `path` matching `pattern` (exact or collection-prefix).
pub fn extractPathVarsAlloc(allocator: Allocator, pattern: []const u8, path: Path) Allocator.Error![]PathVar {
    var buf: [model.path.max_depth]PathVar = undefined;
    const slice = extractPathVarsInto(pattern, path, &buf);
    return allocator.dupe(PathVar, slice);
}

fn extractPathVarsInto(pattern: []const u8, path: Path, buf: *[model.path.max_depth]PathVar) []PathVar {
    if (pattern.len < 2 or pattern[0] != '/') return buf[0..0];
    var pat_it = std.mem.splitScalar(u8, pattern[1..], '/');
    var path_it = path.segments();
    var count: usize = 0;

    while (pat_it.next()) |p_seg| {
        const v_seg = path_it.next() orelse break;
        if (p_seg.len > 1 and p_seg[0] == '$') {
            buf[count] = .{ .name = p_seg[1..], .value = v_seg };
            count += 1;
        }
    }
    return buf[0..count];
}

fn matchPolicyExactSegments(p: *const CompiledPolicy, path_is_root: bool, path_segs: []const []const u8) bool {
    if (p.pattern.len == 0 or p.pattern[0] != '/') return false;
    if (p.pattern.len == 1) return path_is_root;
    if (p.segments.len != path_segs.len) return false;
    for (p.segments, path_segs) |ps, vs| {
        if (ps.len > 0 and ps[0] == '$') continue;
        if (std.mem.eql(u8, ps, "*")) continue;
        if (!std.mem.eql(u8, ps, vs)) return false;
    }
    return true;
}

fn matchPolicyCollectionPrefixSegments(p: *const CompiledPolicy, col_segs: []const []const u8) bool {
    if (p.pattern.len < 2 or p.pattern[0] != '/') return false;
    if (p.segments.len < 2 or p.segments.len > model.path.max_depth) return false;
    if (col_segs.len != p.segments.len - 1) return false;
    const last_seg = p.segments[p.segments.len - 1];
    if (last_seg.len == 0 or last_seg[0] != '$') return false;
    for (0..col_segs.len) |i| {
        const ps = p.segments[i];
        if (ps.len > 0 and ps[0] == '$') continue;
        if (std.mem.eql(u8, ps, "*")) continue;
        if (!std.mem.eql(u8, ps, col_segs[i])) return false;
    }
    return true;
}

fn prefixSegmentsMatch(pat_prefix: []const []const u8, col_segs: []const []const u8) bool {
    if (pat_prefix.len != col_segs.len) return false;
    for (pat_prefix, col_segs) |ps, cs| {
        if (ps.len > 0 and ps[0] == '$') continue;
        if (std.mem.eql(u8, ps, "*")) continue;
        if (!std.mem.eql(u8, ps, cs)) return false;
    }
    return true;
}

fn usesPathVar(expr: *const Expr, name: []const u8) bool {
    return switch (expr.*) {
        .path_var => |n| std.mem.eql(u8, n, name),
        .literal, .auth_obj, .auth_uid, .auth_authenticated, .auth_claim, .record_self, .record_field, .new_record_self, .new_record_field => false,
        .list => |items| blk: {
            for (items) |*item| {
                if (usesPathVar(item, name)) break :blk true;
            }
            break :blk false;
        },
        .is_member => |m| usesPathVar(m.org_expr, name),
        .not => |inner| usesPathVar(inner, name),
        .binary => |b| usesPathVar(b.lhs, name) or usesPathVar(b.rhs, name),
    };
}

fn usesUnboundPathVar(expr: *const Expr, bound_vars: []const PathVar) bool {
    return switch (expr.*) {
        .path_var => |n| findPathVar(bound_vars, n) == null,
        .literal, .auth_obj, .auth_uid, .auth_authenticated, .auth_claim, .record_self, .record_field, .new_record_self, .new_record_field => false,
        .list => |items| blk: {
            for (items) |*item| {
                if (usesUnboundPathVar(item, bound_vars)) break :blk true;
            }
            break :blk false;
        },
        .is_member => |m| usesUnboundPathVar(m.org_expr, bound_vars),
        .not => |inner| usesUnboundPathVar(inner, bound_vars),
        .binary => |b| usesUnboundPathVar(b.lhs, bound_vars) or usesUnboundPathVar(b.rhs, bound_vars),
    };
}

fn evalStaticDecisionForPattern(
    expr: *const Expr,
    auth: AuthContext,
    bound_vars: []const PathVar,
    membership: ?MembershipLookup,
) ?bool {
    if (!usesRecord(expr) and !usesUnboundPathVar(expr, bound_vars)) {
        return evalBool(expr, auth, bound_vars, null, null, membership);
    }
    return switch (expr.*) {
        .not => |inner| if (evalStaticDecisionForPattern(inner, auth, bound_vars, membership)) |v| !v else null,
        .binary => |b| switch (b.op) {
            .and_op => blk: {
                const l = evalStaticDecisionForPattern(b.lhs, auth, bound_vars, membership);
                if (l == false) break :blk false;
                const r = evalStaticDecisionForPattern(b.rhs, auth, bound_vars, membership);
                if (r == false) break :blk false;
                if (l == true and r == true) break :blk true;
                break :blk null;
            },
            .or_op => blk: {
                const l = evalStaticDecisionForPattern(b.lhs, auth, bound_vars, membership);
                if (l == true) break :blk true;
                const r = evalStaticDecisionForPattern(b.rhs, auth, bound_vars, membership);
                if (r == true) break :blk true;
                if (l == false and r == false) break :blk false;
                break :blk null;
            },
            .eq, .lt, .lte, .gt, .gte => blk: {
                if (b.lhs.* == .record_field and !usesRecord(b.rhs) and !usesUnboundPathVar(b.rhs, bound_vars)) {
                    if (evalStaticValue(b.rhs, auth, bound_vars)) |v| {
                        if (v == .absent) break :blk false;
                    }
                }
                if (b.rhs.* == .record_field and !usesRecord(b.lhs) and !usesUnboundPathVar(b.lhs, bound_vars)) {
                    if (evalStaticValue(b.lhs, auth, bound_vars)) |v| {
                        if (v == .absent) break :blk false;
                    }
                }
                break :blk null;
            },
            .in_op => blk: {
                if (b.rhs.* == .record_field and !usesRecord(b.lhs) and !usesUnboundPathVar(b.lhs, bound_vars)) {
                    if (evalStaticValue(b.lhs, auth, bound_vars)) |v| {
                        if (v == .absent) break :blk false;
                    }
                }
                break :blk null;
            },
            else => null,
        },
        else => null,
    };
}

const StaticSimplify = union(enum) {
    const_bool: bool,
    residual: *const Expr,
};

fn simplifyStaticDecision(
    expr: *const Expr,
    auth: AuthContext,
    prefix_vars: []const PathVar,
    last_var_name: ?[]const u8,
    membership: ?MembershipLookup,
) StaticSimplify {
    if (!usesRecord(expr) and (last_var_name == null or !usesPathVar(expr, last_var_name.?))) {
        return .{ .const_bool = evalBool(expr, auth, prefix_vars, null, null, membership) };
    }
    return switch (expr.*) {
        .not => |inner| switch (simplifyStaticDecision(inner, auth, prefix_vars, last_var_name, membership)) {
            .const_bool => |v| .{ .const_bool = !v },
            .residual => .{ .residual = expr },
        },
        .binary => |b| switch (b.op) {
            .and_op => blk: {
                const l = simplifyStaticDecision(b.lhs, auth, prefix_vars, last_var_name, membership);
                if (l == .const_bool and !l.const_bool) break :blk .{ .const_bool = false };
                const r = simplifyStaticDecision(b.rhs, auth, prefix_vars, last_var_name, membership);
                if (r == .const_bool and !r.const_bool) break :blk .{ .const_bool = false };
                if (l == .const_bool and l.const_bool) break :blk r;
                if (r == .const_bool and r.const_bool) break :blk l;
                break :blk .{ .residual = expr };
            },
            .or_op => blk: {
                const l = simplifyStaticDecision(b.lhs, auth, prefix_vars, last_var_name, membership);
                if (l == .const_bool and l.const_bool) break :blk .{ .const_bool = true };
                const r = simplifyStaticDecision(b.rhs, auth, prefix_vars, last_var_name, membership);
                if (r == .const_bool and r.const_bool) break :blk .{ .const_bool = true };
                if (l == .const_bool and !l.const_bool) break :blk r;
                if (r == .const_bool and !r.const_bool) break :blk l;
                break :blk .{ .residual = expr };
            },
            else => .{ .residual = expr },
        },
        else => .{ .residual = expr },
    };
}

fn evalStaticDecision(
    expr: *const Expr,
    auth: AuthContext,
    prefix_vars: []const PathVar,
    last_var_name: ?[]const u8,
    membership: ?MembershipLookup,
) ?bool {
    return switch (simplifyStaticDecision(expr, auth, prefix_vars, last_var_name, membership)) {
        .const_bool => |v| v,
        .residual => null,
    };
}

fn collectConjunctivePredicates(
    allocator: Allocator,
    expr: *const Expr,
    auth: AuthContext,
    path_vars: []const PathVar,
    membership: ?MembershipLookup,
    preds: *std.ArrayList(IndexablePredicate),
    has_residual: *bool,
) Allocator.Error!bool {
    switch (expr.*) {
        .binary => |b| {
            if (b.op == .and_op) {
                const ok_l = try collectConjunctivePredicates(allocator, b.lhs, auth, path_vars, membership, preds, has_residual);
                if (!ok_l) return false;
                const ok_r = try collectConjunctivePredicates(allocator, b.rhs, auth, path_vars, membership, preds, has_residual);
                return ok_r;
            }
            if (b.op == .or_op) {
                has_residual.* = true;
                return true;
            }
            // Comparison or `in`
            if (try tryExtractPredicate(allocator, b.op, b.lhs, b.rhs, auth, path_vars)) |pred_opt| {
                if (pred_opt) |pred| {
                    try preds.append(allocator, pred);
                } else {
                    // Impossible statically (e.g. record.ownerId == auth.uid when unauthenticated)
                    return false;
                }
                return true;
            }
            // Static (record-independent) comparison? Evaluate at plan time!
            if (!usesRecord(b.lhs) and !usesRecord(b.rhs)) {
                return evalBool(expr, auth, path_vars, null, null, membership);
            }
            has_residual.* = true;
            return true;
        },
        .is_member => {
            if (!usesRecord(expr)) {
                return evalBool(expr, auth, path_vars, null, null, membership);
            }
            has_residual.* = true;
            return true;
        },
        .auth_authenticated, .literal => {
            return evalBool(expr, auth, path_vars, null, null, membership);
        },
        .not => |inner| {
            if (!usesRecord(inner)) {
                return evalBool(expr, auth, path_vars, null, null, membership);
            }
            has_residual.* = true;
            return true;
        },
        else => {
            if (!usesRecord(expr)) {
                return evalBool(expr, auth, path_vars, null, null, membership);
            }
            has_residual.* = true;
            return true;
        },
    }
}

/// Returns:
/// - `null` (outer): not an indexable single-field predicate (fallback to residual)
/// - `optional == null` (inner null): predicate is statically unsatisfiable (`false`)
/// - `optional == pred`: extracted indexable predicate
fn tryExtractPredicate(
    allocator: Allocator,
    op: BinaryOp,
    lhs: *const Expr,
    rhs: *const Expr,
    auth: AuthContext,
    path_vars: []const PathVar,
) Allocator.Error!??IndexablePredicate {
    // Handle `val in record.arrayField` -> array_contains
    if (op == .in_op and rhs.* == .record_field and !usesRecord(lhs)) {
        const val = evalStaticValue(lhs, auth, path_vars) orelse return @as(?IndexablePredicate, null);
        if (val == .absent) {
            return @as(?IndexablePredicate, null); // impossible
        }
        const pred = try makeIndexablePredicate(allocator, rhs.record_field, .array_contains, val);
        return @as(?IndexablePredicate, pred);
    }

    // Handle `record.field in [lit1, lit2, ...]` -> in_list
    if (op == .in_op and lhs.* == .record_field and rhs.* == .list) {
        var vals = try allocator.alloc(Value, rhs.list.len);
        var init_count: usize = 0;
        errdefer {
            for (vals[0..init_count]) |v| v.deinit(allocator);
            allocator.free(vals);
        }
        for (rhs.list) |item_expr| {
            if (usesRecord(&item_expr)) {
                for (vals[0..init_count]) |v| v.deinit(allocator);
                allocator.free(vals);
                return null;
            }
            const item_val = evalStaticValue(&item_expr, auth, path_vars) orelse {
                for (vals[0..init_count]) |v| v.deinit(allocator);
                allocator.free(vals);
                return null;
            };
            if (item_val == .absent) continue;
            vals[init_count] = try item_val.clone(allocator);
            init_count += 1;
        }
        if (init_count == 0) {
            allocator.free(vals);
            return @as(?IndexablePredicate, null); // `in []` is always false
        }
        const shrunk = try allocator.realloc(vals, init_count);
        const arr_val: Value = .{ .array = shrunk };
        const fp = try dupeSegments(allocator, lhs.record_field);
        errdefer freeSegments(allocator, fp);
        const fname = try joinSegments(allocator, lhs.record_field);
        return @as(?IndexablePredicate, IndexablePredicate{
            .field_path = fp,
            .field_name = fname,
            .op = .in_list,
            .value = arr_val,
        });
    }

    const pred_op: PredicateOp = switch (op) {
        .eq => .eq,
        .neq => .neq,
        .lt => .lt,
        .lte => .lte,
        .gt => .gt,
        .gte => .gte,
        else => return null,
    };

    if (lhs.* == .record_field and !usesRecord(rhs)) {
        const val = evalStaticValue(rhs, auth, path_vars) orelse return null;
        if (val == .absent) return @as(?IndexablePredicate, null); // unsatisfiable
        const pred = try makeIndexablePredicate(allocator, lhs.record_field, pred_op, val);
        return @as(?IndexablePredicate, pred);
    }

    if (rhs.* == .record_field and !usesRecord(lhs)) {
        const flipped = pred_op.flip() orelse return null;
        const val = evalStaticValue(lhs, auth, path_vars) orelse return null;
        if (val == .absent) return @as(?IndexablePredicate, null); // unsatisfiable
        const pred = try makeIndexablePredicate(allocator, rhs.record_field, flipped, val);
        return @as(?IndexablePredicate, pred);
    }

    return null;
}

fn makeIndexablePredicate(
    allocator: Allocator,
    field_segs: []const []const u8,
    op: PredicateOp,
    val: Value,
) Allocator.Error!IndexablePredicate {
    const fp = try dupeSegments(allocator, field_segs);
    errdefer freeSegments(allocator, fp);
    const fname = try joinSegments(allocator, field_segs);
    errdefer allocator.free(fname);
    const val_copy = try val.clone(allocator);
    return .{
        .field_path = fp,
        .field_name = fname,
        .op = op,
        .value = val_copy,
    };
}

fn dupeSegments(allocator: Allocator, segs: []const []const u8) Allocator.Error![]const []const u8 {
    const out = try allocator.alloc([]const u8, segs.len);
    var init_count: usize = 0;
    errdefer {
        for (out[0..init_count]) |s| allocator.free(s);
        allocator.free(out);
    }
    for (segs, 0..) |s, i| {
        out[i] = try allocator.dupe(u8, s);
        init_count += 1;
    }
    return out;
}

fn freeSegments(allocator: Allocator, segs: []const []const u8) void {
    for (segs) |s| allocator.free(s);
    allocator.free(segs);
}

fn joinSegments(allocator: Allocator, segs: []const []const u8) Allocator.Error![]u8 {
    if (segs.len == 0) return allocator.dupe(u8, "");
    var total_len: usize = segs.len - 1;
    for (segs) |s| total_len += s.len;
    const out = try allocator.alloc(u8, total_len);
    var pos: usize = 0;
    for (segs, 0..) |s, i| {
        if (i > 0) {
            out[pos] = '.';
            pos += 1;
        }
        @memcpy(out[pos .. pos + s.len], s);
        pos += s.len;
    }
    return out;
}

fn usesRecord(expr: *const Expr) bool {
    return switch (expr.*) {
        .record_self, .record_field, .new_record_self, .new_record_field => true,
        .literal, .auth_obj, .auth_uid, .auth_authenticated, .auth_claim, .path_var => false,
        .list => |items| blk: {
            for (items) |*item| {
                if (usesRecord(item)) break :blk true;
            }
            break :blk false;
        },
        .is_member => |m| usesRecord(m.org_expr),
        .not => |inner| usesRecord(inner),
        .binary => |b| usesRecord(b.lhs) or usesRecord(b.rhs),
    };
}

fn evalStaticValue(expr: *const Expr, auth: AuthContext, path_vars: []const PathVar) ?Value {
    return switch (expr.*) {
        .literal => |v| v,
        .auth_uid => if (auth.authenticated and auth.uid.len > 0) .{ .string = auth.uid } else .absent,
        .auth_authenticated => .{ .boolean = auth.authenticated },
        .auth_claim => |segs| if (!auth.authenticated) .absent else lookupNested(auth.claims, segs),
        .path_var => |name| if (findPathVar(path_vars, name)) |val| .{ .string = val } else .absent,
        else => null,
    };
}

fn evalBool(
    expr: *const Expr,
    auth: AuthContext,
    path_vars: []const PathVar,
    old_record: ?Value,
    new_record: ?Value,
    membership: ?MembershipLookup,
) bool {
    return switch (expr.*) {
        .literal => |v| v == .boolean and v.boolean,
        .auth_authenticated => auth.authenticated,
        .not => |inner| !evalBool(inner, auth, path_vars, old_record, new_record, membership),
        .is_member => |m| blk: {
            if (!auth.authenticated or auth.uid.len == 0) break :blk false;
            const lookup = membership orelse break :blk false;
            const org_val = evalValue(m.org_expr, auth, path_vars, old_record, new_record);
            if (org_val != .string or org_val.string.len == 0) break :blk false;
            if (m.roles.len == 0) {
                break :blk lookup.isMember(org_val.string, auth.uid, null);
            }
            for (m.roles) |role| {
                if (lookup.isMember(org_val.string, auth.uid, role)) break :blk true;
            }
            break :blk false;
        },
        .binary => |b| switch (b.op) {
            .and_op => evalBool(b.lhs, auth, path_vars, old_record, new_record, membership) and
                evalBool(b.rhs, auth, path_vars, old_record, new_record, membership),
            .or_op => evalBool(b.lhs, auth, path_vars, old_record, new_record, membership) or
                evalBool(b.rhs, auth, path_vars, old_record, new_record, membership),
            .eq, .neq, .lt, .lte, .gt, .gte => evalComparison(b.op, b.lhs, b.rhs, auth, path_vars, old_record, new_record),
            .in_op => evalIn(b.lhs, b.rhs, auth, path_vars, old_record, new_record),
        },
        .auth_claim => |segs| blk: {
            if (!auth.authenticated) break :blk false;
            const v = lookupNested(auth.claims, segs);
            break :blk v == .boolean and v.boolean;
        },
        .record_field => |segs| blk: {
            const rec = old_record orelse break :blk false;
            const v = lookupNested(rec, segs);
            break :blk v == .boolean and v.boolean;
        },
        .new_record_field => |segs| blk: {
            const rec = new_record orelse break :blk false;
            const v = lookupNested(rec, segs);
            break :blk v == .boolean and v.boolean;
        },
        else => false,
    };
}

fn evalComparison(
    op: BinaryOp,
    lhs: *const Expr,
    rhs: *const Expr,
    auth: AuthContext,
    path_vars: []const PathVar,
    old_record: ?Value,
    new_record: ?Value,
) bool {
    // Explicit nullity checks on `auth`, `auth.uid`, `record`, `newRecord`
    if (op == .eq or op == .neq) {
        const want_null = (op == .eq);
        if (isNullLiteral(rhs)) {
            if (checkNullability(lhs.*, auth, old_record, new_record)) |is_null| {
                return if (want_null) is_null else !is_null;
            }
        }
        if (isNullLiteral(lhs)) {
            if (checkNullability(rhs.*, auth, old_record, new_record)) |is_null| {
                return if (want_null) is_null else !is_null;
            }
        }
    }

    const lv = evalValue(lhs, auth, path_vars, old_record, new_record);
    const rv = evalValue(rhs, auth, path_vars, old_record, new_record);

    // SPEC §3.1: any comparison involving an `absent` field evaluates to `false`.
    if (lv == .absent or rv == .absent) return false;

    // Ordering comparisons (<, <=, >, >=) across incomparable types (e.g. `null <= 100`,
    // `false <= 100`) must evaluate to `false` rather than using storage typeRank ordering.
    // Note: `int64` and `float64` share typeRank 3 and remain mutually comparable.
    switch (op) {
        .lt, .lte, .gt, .gte => {
            if (lv.typeRank() != rv.typeRank()) return false;
            if (lv == .null or lv == .boolean or lv == .array or lv == .object) return false;
        },
        else => {},
    }

    const ord = Value.compare(lv, rv);
    return switch (op) {
        .eq => ord == .eq,
        .neq => ord != .eq,
        .lt => ord == .lt,
        .lte => ord == .lt or ord == .eq,
        .gt => ord == .gt,
        .gte => ord == .gt or ord == .eq,
        else => false,
    };
}

fn isNullLiteral(expr: *const Expr) bool {
    return expr.* == .literal and expr.literal == .null;
}

fn checkNullability(expr: Expr, auth: AuthContext, old_record: ?Value, new_record: ?Value) ?bool {
    return switch (expr) {
        .auth_obj => !auth.authenticated,
        .auth_uid => !auth.authenticated or auth.uid.len == 0,
        .record_self => old_record == null,
        .new_record_self => new_record == null,
        else => null,
    };
}

fn evalIn(
    lhs: *const Expr,
    rhs: *const Expr,
    auth: AuthContext,
    path_vars: []const PathVar,
    old_record: ?Value,
    new_record: ?Value,
) bool {
    const lv = evalValue(lhs, auth, path_vars, old_record, new_record);
    if (lv == .absent) return false;

    switch (rhs.*) {
        .list => |items| {
            for (items) |*item_expr| {
                const iv = evalValue(item_expr, auth, path_vars, old_record, new_record);
                if (iv == .absent) continue;
                if (Value.compare(lv, iv) == .eq) return true;
            }
            return false;
        },
        else => {
            const rv = evalValue(rhs, auth, path_vars, old_record, new_record);
            if (rv != .array) return false;
            for (rv.array) |elem| {
                if (elem == .absent) continue;
                if (Value.compare(lv, elem) == .eq) return true;
            }
            return false;
        },
    }
}

fn evalValue(
    expr: *const Expr,
    auth: AuthContext,
    path_vars: []const PathVar,
    old_record: ?Value,
    new_record: ?Value,
) Value {
    return switch (expr.*) {
        .literal => |v| v,
        .auth_uid => if (auth.authenticated and auth.uid.len > 0) .{ .string = auth.uid } else .absent,
        .auth_authenticated => .{ .boolean = auth.authenticated },
        .auth_claim => |segs| if (!auth.authenticated) .absent else lookupNested(auth.claims, segs),
        .path_var => |name| if (findPathVar(path_vars, name)) |val| .{ .string = val } else .absent,
        .record_self => old_record orelse .absent,
        .record_field => |segs| if (old_record) |rec| lookupNested(rec, segs) else .absent,
        .new_record_self => new_record orelse .absent,
        .new_record_field => |segs| if (new_record) |rec| lookupNested(rec, segs) else .absent,
        else => .absent,
    };
}

fn findPathVar(path_vars: []const PathVar, name: []const u8) ?[]const u8 {
    for (path_vars) |pv| {
        if (std.mem.eql(u8, pv.name, name)) return pv.value;
    }
    return null;
}

fn lookupNested(root: Value, segs: []const []const u8) Value {
    var cur = root;
    for (segs) |seg| {
        if (cur != .object) return .absent;
        cur = cur.getField(seg);
        if (cur == .absent) return .absent;
    }
    return cur;
}

test "PreparedListPolicy 100% equivalence with canList across roles, path vars, wildcards, nested paths, and overrides" {
    const testing = std.testing;

    const MockMembership = struct {
        fn isMember(_: *anyopaque, org_id: []const u8, uid: []const u8, required_role: ?[]const u8) bool {
            if (!std.mem.eql(u8, org_id, "acme")) return false;
            if (std.mem.eql(u8, uid, "admin1")) return true;
            if (std.mem.eql(u8, uid, "member1")) {
                return required_role == null or std.mem.eql(u8, required_role.?, "member");
            }
            return false;
        }
        fn lookup(self: *@This()) MembershipLookup {
            return .{
                .ptr = self,
                .vtable = &.{ .isMember = isMember },
            };
        }
    };
    var mock = MockMembership{};
    const mem = mock.lookup();

    const admin_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "admin" } },
    });
    defer admin_claims.deinit(testing.allocator);
    const user_claims = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "role", .value = .{ .string = "member" } },
    });
    defer user_claims.deinit(testing.allocator);

    const admin_auth = AuthContext{ .authenticated = true, .uid = "admin1", .claims = admin_claims };
    const member_auth = AuthContext{ .authenticated = true, .uid = "member1", .claims = user_claims };
    const guest_auth = AuthContext{ .authenticated = false, .uid = "", .claims = .{ .object = &.{} } };

    const doc_alice = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "member1" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "slug", .value = .{ .string = "p1" } },
    });
    defer doc_alice.deinit(testing.allocator);

    const doc_bob = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "bob" } },
        .{ .key = "public", .value = .{ .boolean = true } },
        .{ .key = "slug", .value = .{ .string = "p2" } },
    });
    defer doc_bob.deinit(testing.allocator);

    const doc_priv = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "bob" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "slug", .value = .{ .string = "p3" } },
    });
    defer doc_priv.deinit(testing.allocator);

    // 1. Mixed record + admin role OR policy: admin gets O(1) static_decision == true, member evaluates per-row
    {
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/posts/$postId",
            .can_list = "record.ownerId == auth.uid || record.public == true || isMember($orgId, [\"admin\"])",
        });
        // Nested grandchild policy with different rule!
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/posts/$postId/comments/$commentId",
            .can_list = "auth.claims.role == \"admin\"",
        });

        const col = try Path.parse("/orgs/acme/posts");
        const prep_admin = rls.prepareListPolicy(col, admin_auth, mem).?;
        try testing.expectEqual(@as(?bool, true), prep_admin.static_decision);

        const prep_member = rls.prepareListPolicy(col, member_auth, mem).?;
        try testing.expectEqual(@as(?bool, null), prep_member.static_decision);

        const prep_guest = rls.prepareListPolicy(col, guest_auth, mem).?;
        try testing.expectEqual(@as(?bool, null), prep_guest.static_decision);

        const paths = [_]Path{
            try Path.parse("/orgs/acme/posts/p1"),
            try Path.parse("/orgs/acme/posts/p2"),
            try Path.parse("/orgs/acme/posts/p3"),
            try Path.parse("/orgs/acme/posts/p1/comments/c1"), // grandchild -> MUST fallback to grandchild policy!
        };
        const docs = [_]Value{ doc_alice, doc_bob, doc_priv };
        const auths = [_]AuthContext{ admin_auth, member_auth, guest_auth };
        const preps = [_]PreparedListPolicy{ prep_admin, prep_member, prep_guest };

        for (auths, preps) |auth, prep| {
            for (paths) |p| {
                for (docs) |d| {
                    const expected = rls.canList(p, auth, d, mem);
                    const actual = rls.evalPreparedList(&prep, auth, p, d, mem);
                    try testing.expectEqual(expected, actual);
                }
            }
        }
        // Grandchild must deny member1 even though parent collection allowed member1 on doc_alice!
        try testing.expect(!rls.evalPreparedList(&prep_member, member_auth, paths[3], doc_alice, mem));
        try testing.expect(rls.evalPreparedList(&prep_admin, admin_auth, paths[3], doc_alice, mem));
    }

    // 2. Policy using final path variable `$postId` AND wildcard `*` pattern
    {
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/items/$itemId",
            .can_list = "record.slug == $itemId",
        });
        try rls.registerPolicy(.{
            .pattern = "/public/*",
            .can_list = "true",
        });

        const col_items = try Path.parse("/orgs/acme/items");
        const prep_items = rls.prepareListPolicy(col_items, member_auth, mem).?;
        try testing.expectEqual(@as(?bool, null), prep_items.static_decision);
        try testing.expectEqualStrings("itemId", prep_items.last_var_name.?);

        const p1 = try Path.parse("/orgs/acme/items/p1");
        const p2 = try Path.parse("/orgs/acme/items/p2");
        try testing.expectEqual(rls.canList(p1, member_auth, doc_alice, mem), rls.evalPreparedList(&prep_items, member_auth, p1, doc_alice, mem));
        try testing.expect(rls.evalPreparedList(&prep_items, member_auth, p1, doc_alice, mem));
        try testing.expect(!rls.evalPreparedList(&prep_items, member_auth, p2, doc_alice, mem));

        const col_pub = try Path.parse("/public");
        const prep_pub = rls.prepareListPolicy(col_pub, guest_auth, mem).?;
        try testing.expectEqual(@as(?bool, true), prep_pub.static_decision);
        const pub_doc = try Path.parse("/public/hello");
        try testing.expectEqual(rls.canList(pub_doc, guest_auth, doc_priv, mem), rls.evalPreparedList(&prep_pub, guest_auth, pub_doc, doc_priv, mem));
    }

    // 3. Literal child override MUST disable prepared fast-path (`prepareListPolicy == null`) so override is never bypassed!
    {
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/posts/$postId",
            .can_list = "true",
        });
        try rls.registerPolicy(.{
            .pattern = "/orgs/acme/posts/secret",
            .can_list = "false",
        });

        const col = try Path.parse("/orgs/acme/posts");
        try testing.expect(rls.prepareListPolicy(col, admin_auth, mem) == null);
        // Unrelated org without override still gets O(1) prepared fast-path!
        const col_beta = try Path.parse("/orgs/beta/posts");
        const prep_beta = rls.prepareListPolicy(col_beta, admin_auth, mem).?;
        try testing.expectEqual(@as(?bool, true), prep_beta.static_decision);
    }

    // 4. Default-deny when no matching policy exists
    {
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        const col = try Path.parse("/orgs/acme/unlisted");
        const prep = rls.prepareListPolicy(col, admin_auth, mem).?;
        try testing.expectEqual(@as(?bool, false), prep.static_decision);
        const p = try Path.parse("/orgs/acme/unlisted/d1");
        try testing.expectEqual(rls.canList(p, admin_auth, doc_alice, mem), rls.evalPreparedList(&prep, admin_auth, p, doc_alice, mem));
    }
}

test "RlsEngine.isCollectionGroupListFeasible respects more-specific static deny override under concrete scope_prefix" {
    const testing = std.testing;
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/comments/$id",
        .can_list = "true",
    });
    try rls.registerPolicy(.{
        .pattern = "/orgs/secret/comments/$id",
        .can_list = "false",
    });

    const auth = AuthContext{ .uid = "alice", .claims = .{ .object = &.{} }, .authenticated = true };
    const secret_scope = try Path.parse("/orgs/secret");
    const public_scope = try Path.parse("/orgs/public");

    // Concrete scope `/orgs/secret` is completely shadowed by `/orgs/secret/comments/$id` (`false`) -> infeasible
    try testing.expect(!rls.isCollectionGroupListFeasible("comments", secret_scope, auth, null));
    // Unrelated concrete scope `/orgs/public` is still allowed by `/orgs/$orgId/comments/$id`
    try testing.expect(rls.isCollectionGroupListFeasible("comments", public_scope, auth, null));
    // Root scope (null) still has other orgs allowed
    try testing.expect(rls.isCollectionGroupListFeasible("comments", null, auth, null));

    // Adding an even-more-specific allow sub-policy under `/orgs/secret` makes it feasible again
    try rls.registerPolicy(.{
        .pattern = "/orgs/secret/comments/public_announcement",
        .can_list = "true",
    });
    try testing.expect(rls.isCollectionGroupListFeasible("comments", secret_scope, auth, null));
}

test "RlsEngine.isCollectionGroupListFeasible respects earlier equal-specificity deny policy tie-breaking" {
    const testing = std.testing;
    const auth = AuthContext{ .uid = "alice", .claims = .{ .object = &.{} }, .authenticated = true };

    // Case 1: Earlier-registered deny policy of EQUAL literal_count shadows later allow policy
    {
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();

        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgA/comments/$idA",
            .can_list = "false",
        });
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgB/comments/$idB",
            .can_list = "true",
        });

        const sample = try Path.parse("/orgs/acme/comments/c1");
        try testing.expect(!rls.canList(sample, auth, null, null));
        try testing.expect(!rls.isCollectionGroupListFeasible("comments", null, auth, null));
        const acme_scope = try Path.parse("/orgs/acme");
        try testing.expect(!rls.isCollectionGroupListFeasible("comments", acme_scope, auth, null));
    }

    // Case 2: Earlier-registered allow policy of EQUAL literal_count is NOT shadowed by later deny policy
    {
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();

        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgA/comments/$idA",
            .can_list = "true",
        });
        try rls.registerPolicy(.{
            .pattern = "/orgs/$orgB/comments/$idB",
            .can_list = "false",
        });

        const sample = try Path.parse("/orgs/acme/comments/c1");
        try testing.expect(rls.canList(sample, auth, null, null));
        try testing.expect(rls.isCollectionGroupListFeasible("comments", null, auth, null));
    }
}
