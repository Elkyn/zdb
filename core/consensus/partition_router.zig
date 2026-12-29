const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");

const Path = model.Path;
const BoundaryRegistry = model.BoundaryRegistry;
const NodeId = io_mod.NodeId;
const wire = codec.wire_codec;
const Cursor = wire.Cursor;
const PartitionRevision = wire.PartitionRevision;

pub const RouteEpoch = u64;

pub const RouteState = enum(u8) {
    active = 0,
    splitting = 1,
    migrating = 2,
};

pub const RouterError = error{
    RouteNotFound,
    InvalidRouteState,
    SplitCycleDetected,
    NoMatchingBoundary,
    OutOfMemory,
};

pub const PartitionRoute = struct {
    partition_id: []const u8,
    group_id: []const u8,
    leader_node_id: ?NodeId = null,
    replica_nodes: []const NodeId,
    state: RouteState = .active,
    split_children: ?[2][]const u8 = null,
    split_key: ?[]const u8 = null,
    migrating_to_group_id: ?[]const u8 = null,
    epoch: RouteEpoch = 1,

    pub fn clone(self: PartitionRoute, allocator: Allocator) Allocator.Error!PartitionRoute {
        const pid = try allocator.dupe(u8, self.partition_id);
        errdefer allocator.free(pid);
        const gid = try allocator.dupe(u8, self.group_id);
        errdefer allocator.free(gid);
        const reps = try allocator.dupe(NodeId, self.replica_nodes);
        errdefer allocator.free(reps);

        var sc: ?[2][]const u8 = null;
        if (self.split_children) |ch| {
            const c0 = try allocator.dupe(u8, ch[0]);
            errdefer allocator.free(c0);
            const c1 = try allocator.dupe(u8, ch[1]);
            sc = .{ c0, c1 };
        }
        errdefer if (sc) |ch| {
            allocator.free(ch[0]);
            allocator.free(ch[1]);
        };

        const sk = if (self.split_key) |k| try allocator.dupe(u8, k) else null;
        errdefer if (sk) |k| allocator.free(k);

        const mt = if (self.migrating_to_group_id) |m| try allocator.dupe(u8, m) else null;

        return .{
            .partition_id = pid,
            .group_id = gid,
            .leader_node_id = self.leader_node_id,
            .replica_nodes = reps,
            .state = self.state,
            .split_children = sc,
            .split_key = sk,
            .migrating_to_group_id = mt,
            .epoch = self.epoch,
        };
    }

    pub fn deinit(self: PartitionRoute, allocator: Allocator) void {
        allocator.free(self.partition_id);
        allocator.free(self.group_id);
        allocator.free(self.replica_nodes);
        if (self.split_children) |ch| {
            allocator.free(ch[0]);
            allocator.free(ch[1]);
        }
        if (self.split_key) |k| allocator.free(k);
        if (self.migrating_to_group_id) |m| allocator.free(m);
    }
};

pub const ChildRouteSpec = struct {
    partition_id: []const u8,
    group_id: []const u8,
    leader_node_id: ?NodeId = null,
    replica_nodes: []const NodeId,
};

pub const CursorVectorUpdate = struct {
    epoch: RouteEpoch,
    reason: enum { partition_moved, partition_split },
    old_partition_id: []const u8,
    new_partition_ids: []const []const u8,
    partition_cursors: []const PartitionRevision,

    pub fn deinit(self: CursorVectorUpdate, allocator: Allocator) void {
        allocator.free(self.old_partition_id);
        for (self.new_partition_ids) |p| allocator.free(p);
        allocator.free(self.new_partition_ids);
        for (self.partition_cursors) |pc| allocator.free(pc.partition_id);
        allocator.free(self.partition_cursors);
    }
};

pub const RouteRefreshSignal = union(enum) {
    retry_leader: struct {
        partition_id: []const u8,
        group_id: []const u8,
        leader_node_id: ?NodeId,
        epoch: RouteEpoch,

        pub fn deinit(self: @This(), allocator: Allocator) void {
            allocator.free(self.partition_id);
            allocator.free(self.group_id);
        }
    },
    partition_moved: CursorVectorUpdate,
    partition_split: CursorVectorUpdate,

    pub fn deinit(self: RouteRefreshSignal, allocator: Allocator) void {
        switch (self) {
            .retry_leader => |r| r.deinit(allocator),
            .partition_moved => |u| u.deinit(allocator),
            .partition_split => |u| u.deinit(allocator),
        }
    }
};

pub const ResolvedRoute = struct {
    partition_id: []const u8,
    storage_partition_id: []const u8,
    group_id: []const u8,
    leader_node_id: ?NodeId,
    replica_nodes: []const NodeId,
    state: RouteState,
    route_epoch: RouteEpoch,
    boundary_path: Path,
    subpath: []const u8,

    pub fn deinit(self: ResolvedRoute, allocator: Allocator) void {
        allocator.free(self.partition_id);
        allocator.free(self.storage_partition_id);
        allocator.free(self.group_id);
        allocator.free(self.replica_nodes);
        self.boundary_path.deinit(allocator);
        allocator.free(self.subpath);
    }
};

pub const ResolvedCollectionPartition = struct {
    partition_id: []const u8,
    storage_partition_id: []const u8,
    group_id: []const u8,
    leader_node_id: ?NodeId,
    state: RouteState,

    pub fn deinit(self: ResolvedCollectionPartition, allocator: Allocator) void {
        allocator.free(self.partition_id);
        allocator.free(self.storage_partition_id);
        allocator.free(self.group_id);
    }
};

const OwnedRoute = struct {
    partition_id: []u8,
    group_id: []u8,
    leader_node_id: ?NodeId,
    replica_nodes: []NodeId,
    state: RouteState,
    split_children: ?[2][]u8 = null,
    split_key: ?[]u8 = null,
    migrating_to_group_id: ?[]u8 = null,
    epoch: RouteEpoch,

    fn fromRoute(allocator: Allocator, r: PartitionRoute, epoch: RouteEpoch) Allocator.Error!*OwnedRoute {
        const node = try allocator.create(OwnedRoute);
        errdefer allocator.destroy(node);

        const pid = try allocator.dupe(u8, r.partition_id);
        errdefer allocator.free(pid);
        const gid = try allocator.dupe(u8, r.group_id);
        errdefer allocator.free(gid);
        const reps = try allocator.dupe(NodeId, r.replica_nodes);
        errdefer allocator.free(reps);

        var sc: ?[2][]u8 = null;
        if (r.split_children) |ch| {
            const c0 = try allocator.dupe(u8, ch[0]);
            errdefer allocator.free(c0);
            const c1 = try allocator.dupe(u8, ch[1]);
            sc = .{ c0, c1 };
        }
        errdefer if (sc) |ch| {
            allocator.free(ch[0]);
            allocator.free(ch[1]);
        };

        const sk = if (r.split_key) |k| try allocator.dupe(u8, k) else null;
        errdefer if (sk) |k| allocator.free(k);

        const mt = if (r.migrating_to_group_id) |m| try allocator.dupe(u8, m) else null;

        node.* = .{
            .partition_id = pid,
            .group_id = gid,
            .leader_node_id = r.leader_node_id,
            .replica_nodes = reps,
            .state = r.state,
            .split_children = sc,
            .split_key = sk,
            .migrating_to_group_id = mt,
            .epoch = epoch,
        };
        return node;
    }

    fn destroy(self: *OwnedRoute, allocator: Allocator) void {
        allocator.free(self.partition_id);
        allocator.free(self.group_id);
        allocator.free(self.replica_nodes);
        if (self.split_children) |ch| {
            allocator.free(ch[0]);
            allocator.free(ch[1]);
        }
        if (self.split_key) |k| allocator.free(k);
        if (self.migrating_to_group_id) |m| allocator.free(m);
        allocator.destroy(self);
    }

    fn asView(self: *const OwnedRoute) PartitionRoute {
        return .{
            .partition_id = self.partition_id,
            .group_id = self.group_id,
            .leader_node_id = self.leader_node_id,
            .replica_nodes = self.replica_nodes,
            .state = self.state,
            .split_children = if (self.split_children) |ch| .{ ch[0], ch[1] } else null,
            .split_key = self.split_key,
            .migrating_to_group_id = self.migrating_to_group_id,
            .epoch = self.epoch,
        };
    }
};

/// Dynamic partition routing table for Multi-Raft clusters and Gateway routing caches.
/// - Tracks `RouteEpoch` and per-partition `(group_id, leader_node_id, replica_nodes, state, split_children)`.
/// - Resolves `Path` + `BoundaryRegistry` (including hotspot `bucket(id, N)` and split trees).
/// - Refreshes route epochs on `NOT_LEADER`, `PARTITION_MOVED`, and `PARTITION_SPLIT` with Cursor vector updates.
pub const PartitionRouter = struct {
    allocator: Allocator,
    epoch: RouteEpoch = 1,
    routes: std.StringHashMapUnmanaged(*OwnedRoute) = .empty,

    pub fn init(allocator: Allocator) PartitionRouter {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *PartitionRouter) void {
        var it = self.routes.valueIterator();
        while (it.next()) |rp| {
            rp.*.destroy(self.allocator);
        }
        self.routes.deinit(self.allocator);
    }

    pub fn currentEpoch(self: *const PartitionRouter) RouteEpoch {
        return self.epoch;
    }

    pub fn routeCount(self: *const PartitionRouter) usize {
        return self.routes.count();
    }

    pub fn upsertRoute(self: *PartitionRouter, route: PartitionRoute) Allocator.Error!void {
        self.epoch += 1;
        const next_epoch = self.epoch;
        const owned = try OwnedRoute.fromRoute(self.allocator, route, next_epoch);
        errdefer owned.destroy(self.allocator);

        if (self.routes.fetchRemove(route.partition_id)) |old| {
            old.value.destroy(self.allocator);
        }
        try self.routes.put(self.allocator, owned.partition_id, owned);
    }

    pub fn getRoute(self: *const PartitionRouter, partition_id: []const u8) ?PartitionRoute {
        const r = self.routes.get(partition_id) orelse return null;
        return r.asView();
    }

    pub fn setRouteState(
        self: *PartitionRouter,
        partition_id: []const u8,
        state: RouteState,
        migrating_to_group_id: ?[]const u8,
    ) RouterError!void {
        const r = self.routes.get(partition_id) orelse return error.RouteNotFound;
        const new_mig = if (migrating_to_group_id) |m| try self.allocator.dupe(u8, m) else null;
        if (r.migrating_to_group_id) |old| self.allocator.free(old);
        r.migrating_to_group_id = new_mig;
        r.state = state;
        self.epoch += 1;
        r.epoch = self.epoch;
    }

    /// Selects the deterministic child partition for a split parent.
    /// Mixes `route.partition_id` into FNV-1a so multi-level recursive splits distribute evenly.
    pub fn selectSplitChild(route: PartitionRoute, boundary_path: Path) []const u8 {
        const ch = route.split_children.?;
        if (route.split_key) |skey| {
            return if (std.mem.order(u8, boundary_path.bytes, skey) == .lt) ch[0] else ch[1];
        }
        const offset_basis: u64 = 0xcbf29ce484222325;
        const prime: u64 = 0x100000001b3;
        var h: u64 = offset_basis;
        for (route.partition_id) |b| {
            h ^= @as(u64, b);
            h *%= prime;
        }
        h ^= 0x00;
        h *%= prime;
        for (boundary_path.bytes) |b| {
            h ^= @as(u64, b);
            h *%= prime;
        }
        return ch[@intCast(h & 1)];
    }

    /// Resolves `path` via `BoundaryRegistry` (including `bucket(id, N)`) and follows any active split tree
    /// to the target leaf `PartitionRoute`.
    pub fn resolvePath(
        self: *const PartitionRouter,
        allocator: Allocator,
        boundaries: *const BoundaryRegistry,
        path: Path,
    ) anyerror!ResolvedRoute {
        const resolved = boundaries.resolve(allocator, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NoMatchingBoundary,
        };
        defer resolved.deinit(allocator);

        var cur_pid: []const u8 = resolved.partition_id;
        var depth: usize = 0;
        var route_ptr: *OwnedRoute = undefined;

        while (true) {
            if (depth > 32) return error.SplitCycleDetected;
            route_ptr = self.routes.get(cur_pid) orelse return error.RouteNotFound;
            if (route_ptr.state == .splitting and route_ptr.split_children != null) {
                cur_pid = selectSplitChild(route_ptr.asView(), resolved.boundary_path);
                depth += 1;
                continue;
            }
            break;
        }

        const pid_dup = try allocator.dupe(u8, route_ptr.partition_id);
        errdefer allocator.free(pid_dup);
        const spid_dup = try allocator.dupe(u8, resolved.partition_id);
        errdefer allocator.free(spid_dup);
        const gid_dup = try allocator.dupe(u8, route_ptr.group_id);
        errdefer allocator.free(gid_dup);
        const reps_dup = try allocator.dupe(NodeId, route_ptr.replica_nodes);
        errdefer allocator.free(reps_dup);
        const bp_dup = try resolved.boundary_path.clone(allocator);
        errdefer bp_dup.deinit(allocator);
        const sub_dup = try allocator.dupe(u8, resolved.subpath);

        return .{
            .partition_id = pid_dup,
            .storage_partition_id = spid_dup,
            .group_id = gid_dup,
            .leader_node_id = route_ptr.leader_node_id,
            .replica_nodes = reps_dup,
            .state = route_ptr.state,
            .route_epoch = self.epoch,
            .boundary_path = bp_dup,
            .subpath = sub_dup,
        };
    }

    /// Resolves all leaf partitions that could contain records for `collection_path`
    /// (supports single-partition collections, bucketed `bucket(id, N)` collections,
    /// wildcard collections like `/orgs/*/posts`, and split partition expansion).
    pub fn resolveCollectionPartitions(
        self: *const PartitionRouter,
        allocator: Allocator,
        boundaries: *const BoundaryRegistry,
        collection_path: Path,
    ) anyerror![]ResolvedCollectionPartition {
        var out: std.ArrayList(ResolvedCollectionPartition) = .empty;
        errdefer {
            for (out.items) |item| item.deinit(allocator);
            out.deinit(allocator);
        }

        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);

        // Check if collection_path contains wildcard segment '*' or is root '/'
        if (hasWildcardSegment(collection_path) or collection_path.isRoot()) {
            // Identify all split-child routes so we start expansion from root/top-level routes
            // and preserve each root parent's `storage_partition_id` down the entire split tree.
            var child_pids: std.StringHashMapUnmanaged(void) = .empty;
            defer child_pids.deinit(allocator);
            var cit = self.routes.valueIterator();
            while (cit.next()) |rp| {
                const r = rp.*;
                if (r.state == .splitting and r.split_children != null) {
                    const ch = r.split_children.?;
                    try child_pids.put(allocator, ch[0], {});
                    try child_pids.put(allocator, ch[1], {});
                }
            }

            var it = self.routes.valueIterator();
            while (it.next()) |rp| {
                const r = rp.*;
                if (child_pids.contains(r.partition_id)) continue;
                try self.expandLeafRoutes(allocator, &out, &seen, r.partition_id, r.partition_id, 0);
            }
            sortCollectionPartitions(out.items);
            return out.toOwnedSlice(allocator);
        }

        // Check for matching bucketed boundary rule
        if (findMatchingCollectionRule(boundaries, collection_path)) |match| {
            if (match.rule.bucket_var != null and match.rule.bucket_count > 1) {
                for (0..match.rule.bucket_count) |b| {
                    const b_pid = try std.fmt.allocPrint(allocator, "{s}#b{d}", .{ match.base_partition, b });
                    defer allocator.free(b_pid);
                    if (self.routes.contains(b_pid)) {
                        try self.expandLeafRoutes(allocator, &out, &seen, b_pid, b_pid, 0);
                    }
                }
                sortCollectionPartitions(out.items);
                return out.toOwnedSlice(allocator);
            }
            if (self.routes.contains(match.base_partition)) {
                try self.expandLeafRoutes(allocator, &out, &seen, match.base_partition, match.base_partition, 0);
                sortCollectionPartitions(out.items);
                return out.toOwnedSlice(allocator);
            }
        }

        // Try direct resolve
        if (boundaries.resolve(allocator, collection_path)) |res| {
            defer res.deinit(allocator);
            if (self.routes.contains(res.partition_id)) {
                try self.expandLeafRoutes(allocator, &out, &seen, res.partition_id, res.partition_id, 0);
            }
        } else |_| {}

        sortCollectionPartitions(out.items);
        return out.toOwnedSlice(allocator);
    }

    fn expandLeafRoutes(
        self: *const PartitionRouter,
        allocator: Allocator,
        out: *std.ArrayList(ResolvedCollectionPartition),
        seen: *std.StringHashMapUnmanaged(void),
        route_pid: []const u8,
        storage_pid: []const u8,
        depth: usize,
    ) anyerror!void {
        if (depth > 32) return error.SplitCycleDetected;
        const r = self.routes.get(route_pid) orelse return;
        if (r.state == .splitting and r.split_children != null) {
            const ch = r.split_children.?;
            try self.expandLeafRoutes(allocator, out, seen, ch[0], storage_pid, depth + 1);
            try self.expandLeafRoutes(allocator, out, seen, ch[1], storage_pid, depth + 1);
            return;
        }
        try self.appendLeafRoute(allocator, out, seen, r.partition_id, storage_pid);
    }

    fn appendLeafRoute(
        self: *const PartitionRouter,
        allocator: Allocator,
        out: *std.ArrayList(ResolvedCollectionPartition),
        seen: *std.StringHashMapUnmanaged(void),
        route_pid: []const u8,
        storage_pid: []const u8,
    ) Allocator.Error!void {
        if (seen.contains(route_pid)) return;
        const r = self.routes.get(route_pid) orelse return;

        const pid_dup = try allocator.dupe(u8, r.partition_id);
        errdefer allocator.free(pid_dup);
        const spid_dup = try allocator.dupe(u8, storage_pid);
        errdefer allocator.free(spid_dup);
        const gid_dup = try allocator.dupe(u8, r.group_id);
        errdefer allocator.free(gid_dup);

        try seen.put(allocator, pid_dup, {});
        try out.append(allocator, .{
            .partition_id = pid_dup,
            .storage_partition_id = spid_dup,
            .group_id = gid_dup,
            .leader_node_id = r.leader_node_id,
            .state = r.state,
        });
    }

    /// Handles `NOT_LEADER` by refreshing leader hint (or rotating to another replica) and bumping epoch.
    pub fn handleNotLeader(
        self: *PartitionRouter,
        partition_id: []const u8,
        leader_hint: ?NodeId,
    ) RouterError!RouteRefreshSignal {
        const r = self.routes.get(partition_id) orelse return error.RouteNotFound;
        if (leader_hint) |lh| {
            r.leader_node_id = lh;
        } else if (r.replica_nodes.len > 0) {
            if (r.leader_node_id) |cur| {
                var next_node = r.replica_nodes[0];
                for (r.replica_nodes, 0..) |rn, i| {
                    if (rn == cur) {
                        next_node = r.replica_nodes[(i + 1) % r.replica_nodes.len];
                        break;
                    }
                }
                r.leader_node_id = next_node;
            } else {
                r.leader_node_id = r.replica_nodes[0];
            }
        }
        self.epoch += 1;
        r.epoch = self.epoch;

        const pid_dup = try self.allocator.dupe(u8, r.partition_id);
        errdefer self.allocator.free(pid_dup);
        const gid_dup = try self.allocator.dupe(u8, r.group_id);

        return .{ .retry_leader = .{
            .partition_id = pid_dup,
            .group_id = gid_dup,
            .leader_node_id = r.leader_node_id,
            .epoch = self.epoch,
        } };
    }

    /// Handles `PARTITION_MOVED`: atomically switches the route to `new_group_id`/`new_leader`
    /// and returns a `CursorVectorUpdate` for client sync cursor resync.
    pub fn handlePartitionMoved(
        self: *PartitionRouter,
        partition_id: []const u8,
        new_group_id: []const u8,
        new_leader: ?NodeId,
        new_replicas: []const NodeId,
        existing_cursor: ?Cursor,
    ) RouterError!RouteRefreshSignal {
        const r = self.routes.get(partition_id) orelse return error.RouteNotFound;

        const gid_dup = try self.allocator.dupe(u8, new_group_id);
        errdefer self.allocator.free(gid_dup);
        const reps_dup = try self.allocator.dupe(NodeId, new_replicas);
        errdefer self.allocator.free(reps_dup);

        self.allocator.free(r.group_id);
        r.group_id = gid_dup;
        self.allocator.free(r.replica_nodes);
        r.replica_nodes = reps_dup;
        r.leader_node_id = new_leader;
        r.state = .active;
        if (r.migrating_to_group_id) |m| {
            self.allocator.free(m);
            r.migrating_to_group_id = null;
        }
        self.epoch += 1;
        r.epoch = self.epoch;

        const prev_rev: u64 = findCursorRevision(existing_cursor, partition_id) orelse 0;
        const new_pids = try self.allocator.alloc([]const u8, 1);
        errdefer self.allocator.free(new_pids);
        new_pids[0] = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(new_pids[0]);

        const vec = try buildUpdatedCursorVector(
            self.allocator,
            existing_cursor,
            partition_id,
            &.{partition_id},
            &.{prev_rev},
        );

        return .{ .partition_moved = .{
            .epoch = self.epoch,
            .reason = .partition_moved,
            .old_partition_id = try self.allocator.dupe(u8, partition_id),
            .new_partition_ids = new_pids,
            .partition_cursors = vec,
        } };
    }

    /// Handles `PARTITION_SPLIT`: marks `parent_partition_id` as `.splitting` with two child routes,
    /// registers both children, bumps epoch, and emits a multi-partition `CursorVectorUpdate`.
    pub fn handlePartitionSplit(
        self: *PartitionRouter,
        parent_partition_id: []const u8,
        children: [2]ChildRouteSpec,
        split_key: ?[]const u8,
        existing_cursor: ?Cursor,
    ) RouterError!RouteRefreshSignal {
        const parent = self.routes.get(parent_partition_id) orelse return error.RouteNotFound;

        const c0_name = try self.allocator.dupe(u8, children[0].partition_id);
        errdefer self.allocator.free(c0_name);
        const c1_name = try self.allocator.dupe(u8, children[1].partition_id);
        errdefer self.allocator.free(c1_name);
        const sk_dup = if (split_key) |k| try self.allocator.dupe(u8, k) else null;
        errdefer if (sk_dup) |k| self.allocator.free(k);

        // Register/update child routes first (preserve existing .splitting tree if child already split)
        for (children) |cs| {
            if (self.routes.get(cs.partition_id)) |existing| {
                if (existing.state == .splitting and existing.split_children != null) continue;
            }
            try self.upsertRoute(.{
                .partition_id = cs.partition_id,
                .group_id = cs.group_id,
                .leader_node_id = cs.leader_node_id,
                .replica_nodes = cs.replica_nodes,
                .state = .active,
            });
        }

        // Update parent route to .splitting
        if (parent.split_children) |old_ch| {
            self.allocator.free(old_ch[0]);
            self.allocator.free(old_ch[1]);
        }
        if (parent.split_key) |old_sk| {
            self.allocator.free(old_sk);
        }
        parent.split_children = .{ c0_name, c1_name };
        parent.split_key = sk_dup;
        parent.state = .splitting;
        self.epoch += 1;
        parent.epoch = self.epoch;

        const prev_rev = findCursorRevision(existing_cursor, parent_partition_id) orelse 0;
        const new_pids = try self.allocator.alloc([]const u8, 2);
        errdefer self.allocator.free(new_pids);
        new_pids[0] = try self.allocator.dupe(u8, children[0].partition_id);
        errdefer self.allocator.free(new_pids[0]);
        new_pids[1] = try self.allocator.dupe(u8, children[1].partition_id);
        errdefer self.allocator.free(new_pids[1]);

        const vec = try buildUpdatedCursorVector(
            self.allocator,
            existing_cursor,
            parent_partition_id,
            &.{ children[0].partition_id, children[1].partition_id },
            &.{ prev_rev, prev_rev },
        );

        return .{ .partition_split = .{
            .epoch = self.epoch,
            .reason = .partition_split,
            .old_partition_id = try self.allocator.dupe(u8, parent_partition_id),
            .new_partition_ids = new_pids,
            .partition_cursors = vec,
        } };
    }
};

fn findCursorRevision(cursor_opt: ?Cursor, partition_id: []const u8) ?u64 {
    const c = cursor_opt orelse return null;
    for (c.partition_cursors) |pc| {
        if (std.mem.eql(u8, pc.partition_id, partition_id)) return pc.revision;
    }
    if (std.mem.eql(u8, c.partition_id, partition_id)) return c.revision;
    return null;
}

pub fn buildUpdatedCursorVector(
    allocator: Allocator,
    existing_cursor: ?Cursor,
    replaced_pid: []const u8,
    new_pids: []const []const u8,
    new_revs: []const u64,
) Allocator.Error![]PartitionRevision {
    var list: std.ArrayList(PartitionRevision) = .empty;
    errdefer {
        for (list.items) |pc| allocator.free(pc.partition_id);
        list.deinit(allocator);
    }

    if (existing_cursor) |c| {
        if (c.partition_cursors.len > 0) {
            for (c.partition_cursors) |pc| {
                if (std.mem.eql(u8, pc.partition_id, replaced_pid)) continue;
                try list.append(allocator, .{
                    .partition_id = try allocator.dupe(u8, pc.partition_id),
                    .revision = pc.revision,
                });
            }
        } else if (c.partition_id.len > 0 and !std.mem.eql(u8, c.partition_id, replaced_pid)) {
            try list.append(allocator, .{
                .partition_id = try allocator.dupe(u8, c.partition_id),
                .revision = c.revision,
            });
        }
    }

    for (new_pids, 0..) |np, i| {
        const rev = if (i < new_revs.len) new_revs[i] else 0;
        var found = false;
        for (list.items) |*existing| {
            if (std.mem.eql(u8, existing.partition_id, np)) {
                existing.revision = @max(existing.revision, rev);
                found = true;
                break;
            }
        }
        if (!found) {
            try list.append(allocator, .{
                .partition_id = try allocator.dupe(u8, np),
                .revision = rev,
            });
        }
    }

    return list.toOwnedSlice(allocator);
}

fn hasWildcardSegment(path: Path) bool {
    var it = path.segments();
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "*")) return true;
    }
    return false;
}

fn findMatchingCollectionRule(
    boundaries: *const BoundaryRegistry,
    collection_path: Path,
) ?struct { rule: model.path.BoundaryRule, base_partition: []const u8 } {
    var col_segs: [model.path.max_depth][]const u8 = undefined;
    var col_len: usize = 0;
    var it = collection_path.segments();
    while (it.next()) |s| {
        col_segs[col_len] = s;
        col_len += 1;
    }

    for (boundaries.rules.items) |rule| {
        if (rule.segments.len != col_len + 1) continue;
        var matched = true;
        for (0..col_len) |i| {
            switch (rule.segments[i]) {
                .literal => |lit| {
                    if (!std.mem.eql(u8, lit, col_segs[i])) {
                        matched = false;
                        break;
                    }
                },
                .param => {},
            }
        }
        if (!matched) continue;
        if (rule.partition_is_literal) {
            return .{ .rule = rule, .base_partition = rule.partition_source };
        }
        for (0..col_len) |i| {
            switch (rule.segments[i]) {
                .param => |pname| {
                    if (std.mem.eql(u8, pname, rule.partition_source)) {
                        return .{ .rule = rule, .base_partition = col_segs[i] };
                    }
                },
                .literal => {},
            }
        }
    }
    return null;
}

fn sortCollectionPartitions(items: []ResolvedCollectionPartition) void {
    std.mem.sort(ResolvedCollectionPartition, items, {}, struct {
        fn lessThan(_: void, a: ResolvedCollectionPartition, b: ResolvedCollectionPartition) bool {
            return std.mem.order(u8, a.partition_id, b.partition_id) == .lt;
        }
    }.lessThan);
}

test "PartitionRouter dynamic routing, bucket(id, N), NOT_LEADER, PARTITION_MOVED, and PARTITION_SPLIT" {
    const testing = std.testing;

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer boundaries.deinit();

    var router = PartitionRouter.init(testing.allocator);
    defer router.deinit();

    try router.upsertRoute(.{
        .partition_id = "acme",
        .group_id = "grp_acme",
        .leader_node_id = 1,
        .replica_nodes = &.{ 1, 2, 3 },
    });
    for (0..4) |b| {
        const pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{b});
        defer testing.allocator.free(pid);
        const gid = try std.fmt.allocPrint(testing.allocator, "grp_acme_b{d}", .{b});
        defer testing.allocator.free(gid);
        try router.upsertRoute(.{
            .partition_id = pid,
            .group_id = gid,
            .leader_node_id = @intCast((b % 3) + 1),
            .replica_nodes = &.{ 1, 2, 3 },
        });
    }

    // 1. Resolve regular and bucketed paths
    const r_post = try router.resolvePath(testing.allocator, &boundaries, try Path.parse("/orgs/acme/posts/p1/likes"));
    defer r_post.deinit(testing.allocator);
    try testing.expectEqualStrings("acme", r_post.partition_id);
    try testing.expectEqualStrings("grp_acme", r_post.group_id);
    try testing.expectEqual(@as(?NodeId, 1), r_post.leader_node_id);

    const msg_path = try Path.parse("/orgs/acme/messages/m42");
    const expected_b = model.bucket("m42", 4);
    const expected_pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{expected_b});
    defer testing.allocator.free(expected_pid);

    const r_msg = try router.resolvePath(testing.allocator, &boundaries, msg_path);
    defer r_msg.deinit(testing.allocator);
    try testing.expectEqualStrings(expected_pid, r_msg.partition_id);

    // 2. Handle NOT_LEADER
    const nl_sig = try router.handleNotLeader("acme", 2);
    defer nl_sig.deinit(testing.allocator);
    try testing.expect(nl_sig == .retry_leader);
    try testing.expectEqual(@as(?NodeId, 2), nl_sig.retry_leader.leader_node_id);
    try testing.expectEqual(@as(?NodeId, 2), router.getRoute("acme").?.leader_node_id);

    // 3. Handle PARTITION_MOVED with Cursor vector update
    const cur = Cursor{
        .database_epoch = 1,
        .partition_id = "acme",
        .revision = 42,
        .query_hash = 99,
        .security_version = 1,
        .partition_cursors = &.{.{ .partition_id = "acme", .revision = 42 }},
    };
    const mv_sig = try router.handlePartitionMoved("acme", "grp_acme_v2", 3, &.{ 2, 3, 4 }, cur);
    defer mv_sig.deinit(testing.allocator);
    try testing.expect(mv_sig == .partition_moved);
    try testing.expectEqualStrings("grp_acme_v2", router.getRoute("acme").?.group_id);
    try testing.expectEqual(@as(?NodeId, 3), router.getRoute("acme").?.leader_node_id);
    try testing.expectEqual(@as(usize, 1), mv_sig.partition_moved.partition_cursors.len);
    try testing.expectEqual(@as(u64, 42), mv_sig.partition_moved.partition_cursors[0].revision);

    // 4. Handle PARTITION_SPLIT and resolve children + collection expansion
    const sp_sig = try router.handlePartitionSplit("acme", .{
        .{ .partition_id = "acme#s0", .group_id = "grp_acme_s0", .leader_node_id = 1, .replica_nodes = &.{ 1, 2, 3 } },
        .{ .partition_id = "acme#s1", .group_id = "grp_acme_s1", .leader_node_id = 2, .replica_nodes = &.{ 1, 2, 3 } },
    }, null, cur);
    defer sp_sig.deinit(testing.allocator);
    try testing.expect(sp_sig == .partition_split);
    try testing.expectEqual(@as(usize, 2), sp_sig.partition_split.partition_cursors.len);
    try testing.expectEqual(RouteState.splitting, router.getRoute("acme").?.state);

    const r_split_post = try router.resolvePath(testing.allocator, &boundaries, try Path.parse("/orgs/acme/posts/p1"));
    defer r_split_post.deinit(testing.allocator);
    try testing.expect(std.mem.eql(u8, r_split_post.partition_id, "acme#s0") or std.mem.eql(u8, r_split_post.partition_id, "acme#s1"));
    try testing.expectEqualStrings("acme", r_split_post.storage_partition_id);

    const col_parts = try router.resolveCollectionPartitions(testing.allocator, &boundaries, try Path.parse("/orgs/acme/posts"));
    defer {
        for (col_parts) |cp| cp.deinit(testing.allocator);
        testing.allocator.free(col_parts);
    }
    try testing.expectEqual(@as(usize, 2), col_parts.len);
    try testing.expectEqualStrings("acme#s0", col_parts[0].partition_id);
    try testing.expectEqualStrings("acme#s1", col_parts[1].partition_id);
    try testing.expectEqualStrings("acme", col_parts[0].storage_partition_id);
    try testing.expectEqualStrings("acme", col_parts[1].storage_partition_id);
}

test "PartitionRouter root and wildcard resolveCollectionPartitions preserves parent storage_partition_id across splits" {
    const testing = std.testing;

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer boundaries.deinit();

    var router = PartitionRouter.init(testing.allocator);
    defer router.deinit();

    try router.upsertRoute(.{
        .partition_id = "acme",
        .group_id = "grp_acme",
        .leader_node_id = 1,
        .replica_nodes = &.{ 1, 2, 3 },
    });
    try router.upsertRoute(.{
        .partition_id = "beta",
        .group_id = "grp_beta",
        .leader_node_id = 2,
        .replica_nodes = &.{ 1, 2, 3 },
    });

    const sp1 = try router.handlePartitionSplit("acme", .{
        .{ .partition_id = "acme#s0", .group_id = "grp_acme_s0", .leader_node_id = 1, .replica_nodes = &.{ 1, 2, 3 } },
        .{ .partition_id = "acme#s1", .group_id = "grp_acme_s1", .leader_node_id = 2, .replica_nodes = &.{ 1, 2, 3 } },
    }, null, null);
    defer sp1.deinit(testing.allocator);

    // Nested split on acme#s0 -> acme#s0#s0, acme#s0#s1: root storage_partition_id MUST still be "acme"
    const sp2 = try router.handlePartitionSplit("acme#s0", .{
        .{ .partition_id = "acme#s0#s0", .group_id = "grp_acme_s00", .leader_node_id = 1, .replica_nodes = &.{ 1, 2, 3 } },
        .{ .partition_id = "acme#s0#s1", .group_id = "grp_acme_s01", .leader_node_id = 3, .replica_nodes = &.{ 1, 2, 3 } },
    }, null, null);
    defer sp2.deinit(testing.allocator);

    const queries = [_]Path{
        Path.root,
        try Path.parse("/orgs/*/posts"),
    };
    for (queries) |qpath| {
        const parts = try router.resolveCollectionPartitions(testing.allocator, &boundaries, qpath);
        defer {
            for (parts) |cp| cp.deinit(testing.allocator);
            testing.allocator.free(parts);
        }
        try testing.expectEqual(@as(usize, 4), parts.len);
        try testing.expectEqualStrings("acme#s0#s0", parts[0].partition_id);
        try testing.expectEqualStrings("acme", parts[0].storage_partition_id);
        try testing.expectEqualStrings("acme#s0#s1", parts[1].partition_id);
        try testing.expectEqualStrings("acme", parts[1].storage_partition_id);
        try testing.expectEqualStrings("acme#s1", parts[2].partition_id);
        try testing.expectEqualStrings("acme", parts[2].storage_partition_id);
        try testing.expectEqualStrings("beta", parts[3].partition_id);
        try testing.expectEqualStrings("beta", parts[3].storage_partition_id);
    }
}
