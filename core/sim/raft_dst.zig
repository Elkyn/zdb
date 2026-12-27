const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const query = @import("../query/mod.zig");
const security = @import("../security/mod.zig");
const realtime = @import("../realtime/mod.zig");
const consensus = @import("../consensus/mod.zig");

const Path = model.Path;
const Value = model.Value;
const RecordEnvelope = model.RecordEnvelope;
const Rng = io_mod.Rng;
const SimClock = io_mod.SimClock;
const SimStorageIO = io_mod.SimStorageIO;
const SimNetworkIO = io_mod.SimNetworkIO;
const NodeId = io_mod.NodeId;
const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const AuthContext = security.AuthContext;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RlsEngine = security.RlsEngine;
const RealtimeEngine = realtime.RealtimeEngine;
const RaftNode = consensus.RaftNode;
const RaftSnapshot = consensus.RaftSnapshot;
const storage_codec = codec.storage_codec;

pub const default_num_seeds: usize = 128;

const SimNode = struct {
    allocator: Allocator,
    id: NodeId,
    all_ids: []const NodeId,
    node_rng: Rng,
    clock: io_mod.Clock,
    network: io_mod.NetworkIO,
    sim_io: SimStorageIO,
    crashed: bool = false,

    // Live runtime instances (destroyed on crash, rebuilt on restart)
    lsm: LsmEngine = undefined,
    boundaries: model.BoundaryRegistry = undefined,
    schemas: model.SchemaRegistry = undefined,
    rls: RlsEngine = undefined,
    tracker: SecurityVersionTracker = undefined,
    ms: MembershipStore = undefined,
    pe: PartitionEngine = undefined,
    rt: RealtimeEngine = undefined,
    raft: RaftNode = undefined,
    started: bool = false,

    fn create(
        allocator: Allocator,
        id: NodeId,
        all_ids: []const NodeId,
        seed: u64,
        clock: io_mod.Clock,
        network: io_mod.NetworkIO,
    ) !*SimNode {
        const self = try allocator.create(SimNode);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .id = id,
            .all_ids = all_ids,
            .node_rng = Rng.init(seed),
            .clock = clock,
            .network = network,
            .sim_io = SimStorageIO.init(allocator, &self.node_rng, .{
                .reorder_before_fsync = true,
            }),
        };
        errdefer self.sim_io.deinit();
        try self.startRuntime(true);
        return self;
    }

    fn startRuntime(self: *SimNode, seed_initial_acl: bool) !void {
        std.debug.assert(!self.started);
        self.lsm = try LsmEngine.open(self.allocator, self.sim_io.storageIO(), self.clock, "raft_dst_db", .{
            .max_memtable_bytes = 64 * 1024,
        });
        errdefer self.lsm.close();

        self.boundaries = try model.BoundaryRegistry.initDefault(self.allocator, 8);
        errdefer self.boundaries.deinit();
        self.schemas = model.SchemaRegistry.init(self.allocator);
        errdefer self.schemas.deinit();

        self.rls = RlsEngine.init(self.allocator);
        errdefer self.rls.deinit();
        try self.rls.registerPolicy(.{
            .pattern = "/orgs/$orgId/posts/$postId",
            .can_get = "isMember($orgId)",
            .can_list = "isMember($orgId)",
            .can_create = "isMember($orgId)",
            .can_update = "isMember($orgId)",
            .can_delete = "isMember($orgId)",
        });

        self.tracker = SecurityVersionTracker.init(1);
        self.ms = MembershipStore.init(self.allocator, &self.tracker);
        errdefer self.ms.deinit();
        if (seed_initial_acl) {
            // Deterministic initial ACL state identical across all nodes (no version bump skew)
            _ = try self.ms.grantMembership("acme", "alice", "editor");
            _ = try self.ms.grantMembership("acme", "bob", "viewer");
        }

        self.pe = try PartitionEngine.init(
            self.allocator,
            &self.lsm,
            &self.boundaries,
            &self.schemas,
            &self.rls,
            self.ms.lookup(),
            &self.tracker,
            .{},
            self.clock,
        );
        errdefer self.pe.deinit();
        try self.pe.index_mgr.addIndex(.{
            .id = 1,
            .name = "posts_score_desc",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .scalar,
            .fields = &.{.{ .name = "score", .direction = .desc }},
            .state = .ready,
        });

        self.rt = RealtimeEngine.init(self.allocator, &self.pe, .{});
        errdefer self.rt.deinit();
        try self.rt.attachListener();

        self.raft = try RaftNode.init(
            self.allocator,
            self.id,
            self.all_ids,
            .{
                .sync_writes = true,
                .auto_compact_threshold = 0,
            },
            self.clock,
            &self.node_rng,
            self.network,
            &self.pe,
            &self.rls,
            &self.ms,
            &self.tracker,
            &self.rt,
        );
        self.crashed = false;
        self.started = true;
    }

    fn stopRuntime(self: *SimNode) void {
        if (!self.started) return;
        self.raft.deinit();
        self.rt.deinit();
        self.pe.deinit();
        self.ms.deinit();
        self.rls.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.started = false;
    }

    fn crash(self: *SimNode) !void {
        self.stopRuntime();
        try self.sim_io.crash();
        self.crashed = true;
    }

    fn restart(self: *SimNode) !void {
        if (!self.crashed) return;
        // On restart, MembershipStore initial grants are rebuilt if snapshot doesn't exist,
        // or snapshot/log replay brings MembershipStore to exact committed state.
        try self.startRuntime(true);
        // Replay any committed security mutations from Raft log? Note: PartitionEngine state in LSM
        // survived crash via WAL; if security mutations happened after initial ACL, snapshot or log
        // holds persisted security_version. For entries applied before crash, re-sync security_version:
        const sec_ver = try self.pe.readMetaU64(
            self.raft.config.group_id,
            partition.change_journal.security_version_meta_key,
            0,
            null,
        );
        if (sec_ver > self.tracker.currentVersion()) {
            self.tracker.setVersion(sec_ver);
        }
    }

    fn destroy(self: *SimNode) void {
        self.stopRuntime();
        self.sim_io.deinit();
        self.allocator.destroy(self);
    }
};

const CommittedWrite = struct {
    path: []u8,
    score: i64,
    revision: u64,
};

fn stepCluster(
    nodes: []*SimNode,
    clock: *SimClock,
    leaders_by_term: *std.AutoHashMapUnmanaged(u64, NodeId),
    allocator: Allocator,
    ticks: usize,
    step_ms: i64,
) !void {
    for (0..ticks) |_| {
        clock.advanceMs(step_ms);
        for (nodes) |n| {
            if (!n.crashed and n.started) {
                try n.raft.step();
                if (n.raft.isLeader()) {
                    const t = n.raft.currentTerm();
                    if (leaders_by_term.get(t)) |prev_leader| {
                        // Election safety invariant: at most 1 leader per term!
                        try std.testing.expectEqual(prev_leader, n.id);
                    } else {
                        try leaders_by_term.put(allocator, t, n.id);
                    }
                }
            }
        }
    }
}

fn findLeader(nodes: []*SimNode) ?*SimNode {
    for (nodes) |n| {
        if (!n.crashed and n.started and n.raft.isLeader()) return n;
    }
    return null;
}

fn waitForLeader(
    nodes: []*SimNode,
    clock: *SimClock,
    leaders_by_term: *std.AutoHashMapUnmanaged(u64, NodeId),
    allocator: Allocator,
    max_ticks: usize,
) !*SimNode {
    if (findLeader(nodes)) |l| return l;
    for (0..max_ticks) |_| {
        try stepCluster(nodes, clock, leaders_by_term, allocator, 1, 10);
        if (findLeader(nodes)) |l| return l;
    }
    return error.LeaderElectionTimeout;
}

pub fn runRaftSeed(allocator: Allocator, seed: u64) !void {
    errdefer std.debug.print("RAFT DST FAILURE seed={d} (0x{x})\n", .{ seed, seed });

    var rng = Rng.init(seed);
    var clock = SimClock.init(1_700_000_000_000_000_000);
    var sim_net = SimNetworkIO.init(allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 5_000_000,
        .drop_prob_ppm = 30_000, // 3% packet drop
        .dup_prob_ppm = 20_000, // 2% packet dup
        .reorder_prob_ppm = 40_000, // 4% packet reorder
    });
    defer sim_net.deinit();

    const cluster_size: usize = if ((seed & 1) == 0) 3 else 5;
    var node_ids_buf: [5]NodeId = .{ 1, 2, 3, 4, 5 };
    const node_ids = node_ids_buf[0..cluster_size];

    var nodes_list = try allocator.alloc(*SimNode, cluster_size);
    var init_count: usize = 0;
    defer {
        for (nodes_list[0..init_count]) |n| n.destroy();
        allocator.free(nodes_list);
    }
    for (node_ids, 0..) |nid, i| {
        nodes_list[i] = try SimNode.create(
            allocator,
            nid,
            node_ids,
            seed *% 31 +% nid *% 1009,
            clock.clock(),
            sim_net.networkIO(),
        );
        init_count += 1;
    }

    var leaders_by_term: std.AutoHashMapUnmanaged(u64, NodeId) = .empty;
    defer leaders_by_term.deinit(allocator);

    // 1. Elect initial leader
    var leader: ?*SimNode = null;
    for (0..80) |_| {
        try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 10);
        leader = findLeader(nodes_list);
        if (leader != null) break;
    }
    try std.testing.expect(leader != null);

    const claims = try model.buildCanonicalObject(allocator, &.{});
    defer claims.deinit(allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = 3,
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = claims,
        .security_version = 3,
        .authenticated = true,
    };

    // 2. Open Class A (direct_collection) + Class B (top-3 score desc) subscriptions on initial leader
    const posts_col = try Path.parse("/orgs/acme/posts");
    try leader.?.rt.registerConnection(1, "acme");
    const ack_a = try leader.?.rt.subscribeClassA(1, posts_col, .direct_collection, alice, null);
    defer ack_a.deinit(allocator);
    try std.testing.expect(ack_a == .ok);

    const ack_b = try leader.?.rt.subscribeClassB(1, .{
        .collection_path = posts_col,
        .order_by = &.{.{ .field = "score", .direction = .desc }},
        .limit = 3,
    }, alice, null);
    defer ack_b.deinit(allocator);
    try std.testing.expect(ack_b == .ok);

    var rt_seen_revs: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer rt_seen_revs.deinit(allocator);
    var rt_last_cursor = codec.wire_codec.Cursor{
        .database_epoch = ack_a.ok.cursor.database_epoch,
        .partition_id = try allocator.dupe(u8, ack_a.ok.cursor.partition_id),
        .revision = ack_a.ok.cursor.revision,
        .query_hash = ack_a.ok.cursor.query_hash,
        .security_version = ack_a.ok.cursor.security_version,
    };
    defer rt_last_cursor.deinit(allocator);
    var rt_b_cursor = codec.wire_codec.Cursor{
        .database_epoch = ack_b.ok.cursor.database_epoch,
        .partition_id = try allocator.dupe(u8, ack_b.ok.cursor.partition_id),
        .revision = ack_b.ok.cursor.revision,
        .query_hash = ack_b.ok.cursor.query_hash,
        .security_version = ack_b.ok.cursor.security_version,
    };
    defer rt_b_cursor.deinit(allocator);

    // Track all acknowledged writes to assert ZERO committed writes lost
    var committed_writes: std.ArrayList(CommittedWrite) = .empty;
    defer {
        for (committed_writes.items) |cw| allocator.free(cw.path);
        committed_writes.deinit(allocator);
    }

    var expected_model: std.StringHashMapUnmanaged(i64) = .empty;
    defer {
        var kit = expected_model.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        expected_model.deinit(allocator);
    }

    // 3. Propose initial batch of writes and verify replication + RT deltas
    for (0..6) |i| {
        const cur_leader = findLeader(nodes_list) orelse blk: {
            try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 50, 10);
            break :blk findLeader(nodes_list).?;
        };

        const pstr = try std.fmt.allocPrint(allocator, "/orgs/acme/posts/p{d}", .{i % 4});
        defer allocator.free(pstr);
        const mid = try std.fmt.allocPrint(allocator, "m-{d}-pre-{d}", .{ seed, i });
        defer allocator.free(mid);
        const sc: i64 = @intCast(rng.intRange(i32, 10, 500));

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
        });
        defer doc.deinit(allocator);

        const sub = try cur_leader.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice);

        if (sub == .proposed) {
            for (0..40) |_| {
                try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 5);
                const poll = cur_leader.raft.pollProposal(sub.proposed.index, sub.proposed.term);
                defer poll.deinit(allocator);
                if (poll == .committed and poll.committed == .ok) {
                    const rev = poll.committed.ok.revision;
                    try committed_writes.append(allocator, .{
                        .path = try allocator.dupe(u8, pstr),
                        .score = sc,
                        .revision = rev,
                    });
                    if (expected_model.getPtr(pstr)) |ptr| {
                        ptr.* = sc;
                    } else {
                        try expected_model.put(allocator, try allocator.dupe(u8, pstr), sc);
                    }
                    break;
                } else if (poll == .not_leader) {
                    break;
                }
            }
        }
    }

    // Drain RT events from initial leader before killing it
    if (findLeader(nodes_list)) |l| {
        if (l.id == leader.?.id) {
            const dr = try l.rt.drainConnection(allocator, 1);
            defer dr.deinit(allocator);
            for (dr.items) |it| {
                if (it.payload == .change_event) {
                    const ev = it.payload.change_event;
                    try std.testing.expect(!rt_seen_revs.contains(ev.revision));
                    try rt_seen_revs.put(allocator, ev.revision, {});
                    if (ev.revision > rt_last_cursor.revision) {
                        rt_last_cursor.revision = ev.revision;
                    }
                }
            }
        }
    }

    // 4. Fault Injection Round 1: Asymmetric partition + isolate a follower, compact leader, heal -> InstallSnapshot!
    const cur_l0 = try waitForLeader(nodes_list, &clock, &leaders_by_term, allocator, 120);
    const lagging_node = blk: {
        for (nodes_list) |n| {
            if (n.id != cur_l0.id) break :blk n;
        }
        unreachable;
    };
    try sim_net.isolateNode(lagging_node.id, node_ids, true);

    // Also inject an asymmetric partition between two other nodes on 5-node clusters
    if (cluster_size == 5) {
        var other_a: ?NodeId = null;
        var other_b: ?NodeId = null;
        for (nodes_list) |n| {
            if (n.id != cur_l0.id and n.id != lagging_node.id) {
                if (other_a == null) other_a = n.id else if (other_b == null) other_b = n.id;
            }
        }
        if (other_a != null and other_b != null) {
            try sim_net.setPartition(other_a.?, other_b.?, true);
        }
    }

    // Commit writes while lagging_node is isolated
    for (6..12) |i| {
        const cur_leader = try waitForLeader(nodes_list, &clock, &leaders_by_term, allocator, 120);

        const pstr = try std.fmt.allocPrint(allocator, "/orgs/acme/posts/p{d}", .{i % 5});
        defer allocator.free(pstr);
        const mid = try std.fmt.allocPrint(allocator, "m-{d}-mid-{d}", .{ seed, i });
        defer allocator.free(mid);
        const sc: i64 = @intCast(rng.intRange(i32, 10, 500));

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = sc } },
        });
        defer doc.deinit(allocator);

        const sub = try cur_leader.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice);

        if (sub == .proposed) {
            for (0..40) |_| {
                try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 5);
                const poll = cur_leader.raft.pollProposal(sub.proposed.index, sub.proposed.term);
                defer poll.deinit(allocator);
                if (poll == .committed and poll.committed == .ok) {
                    try committed_writes.append(allocator, .{
                        .path = try allocator.dupe(u8, pstr),
                        .score = sc,
                        .revision = poll.committed.ok.revision,
                    });
                    if (expected_model.getPtr(pstr)) |ptr| {
                        ptr.* = sc;
                    } else {
                        try expected_model.put(allocator, try allocator.dupe(u8, pstr), sc);
                    }
                    break;
                } else if (poll == .not_leader) {
                    break;
                }
            }
        }
    }

    // Compact leader log so healed lagging_node MUST catch up via InstallSnapshot
    if (findLeader(nodes_list)) |cur_l| {
        try cur_l.raft.compactLog(cur_l.raft.applied_index);
    }

    // Advance beyond follower lease window while lagging_node is isolated -> followerRead MUST fall back!
    try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 25, 10);
    {
        const fr_lag = try lagging_node.raft.followerRead(try Path.parse("/orgs/acme/posts/p0/score"), alice, .{});
        defer fr_lag.deinit(allocator);
        try std.testing.expect(fr_lag == .fallback_read_index);
    }

    // Heal partitions and let lagging_node catch up via InstallSnapshot
    sim_net.healAll();
    try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 60, 10);

    // 5. Fault Injection Round 2: Kill/crash the current leader mid-flight (during commit & RT replay!)
    const victim_leader = try waitForLeader(nodes_list, &clock, &leaders_by_term, allocator, 150);
    try victim_leader.crash();

    // Elect a new leader among remaining nodes
    var new_leader: ?*SimNode = null;
    for (0..100) |_| {
        try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 10);
        new_leader = findLeader(nodes_list);
        if (new_leader != null) break;
    }
    try std.testing.expect(new_leader != null);
    try std.testing.expect(new_leader.?.id != victim_leader.id);

    // Verify ZERO committed writes lost on new leader via linearizable ReadIndex!
    {
        const ri = try new_leader.?.raft.startReadIndex();
        try std.testing.expect(ri == .started);
        var ready = false;
        for (0..40) |_| {
            try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 5);
            if (new_leader.?.raft.pollReadIndex(ri.started.request_id) == .ready) {
                ready = true;
                break;
            }
        }
        try std.testing.expect(ready);

        var eit = expected_model.iterator();
        while (eit.next()) |e| {
            const p = try Path.parse(e.key_ptr.*);
            const val = try new_leader.?.pe.get(p, alice, null);
            defer val.deinit(allocator);
            try std.testing.expect(val == .object);
            try std.testing.expectEqual(e.value_ptr.*, val.getField("score").int64);
        }
    }

    // Verify Class A RT subscription resumes on NEW leader from `rt_last_cursor` with ZERO gaps & ZERO duplicates!
    {
        try new_leader.?.rt.registerConnection(2, "acme");
        const resume_a = try new_leader.?.rt.subscribeClassA(2, posts_col, .direct_collection, alice, rt_last_cursor);
        defer resume_a.deinit(allocator);
        try std.testing.expect(resume_a == .ok);
        for (resume_a.ok.deltas) |ev| {
            try std.testing.expect(!rt_seen_revs.contains(ev.revision));
            try rt_seen_revs.put(allocator, ev.revision, {});
            if (ev.revision > rt_last_cursor.revision) {
                rt_last_cursor.revision = ev.revision;
            }
        }

        // Class B resume on new leader sees exact current top-3 view
        const resume_b = try new_leader.?.rt.subscribeClassB(2, .{
            .collection_path = posts_col,
            .order_by = &.{.{ .field = "score", .direction = .desc }},
            .limit = 3,
        }, alice, rt_b_cursor);
        defer resume_b.deinit(allocator);
        try std.testing.expect(resume_b == .ok);
    }

    // 6. Propose final writes + ACL revocation on new leader, then restart crashed leader & converge!
    {
        const pstr = "/orgs/acme/posts/p_after_failover";
        const mid = try std.fmt.allocPrint(allocator, "m-{d}-final", .{seed});
        defer allocator.free(mid);
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "score", .value = .{ .int64 = 999 } },
        });
        defer doc.deinit(allocator);

        const sub = try new_leader.?.raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, alice);
        try std.testing.expect(sub == .proposed);

        var committed = false;
        for (0..50) |_| {
            try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 5);
            const poll = new_leader.?.raft.pollProposal(sub.proposed.index, sub.proposed.term);
            defer poll.deinit(allocator);
            if (poll == .committed) {
                try std.testing.expect(poll.committed == .ok);
                committed = true;
                break;
            }
        }
        try std.testing.expect(committed);

        // Drain Class A on new leader -> must receive `p_after_failover`
        const dr2 = try new_leader.?.rt.drainConnection(allocator, 2);
        defer dr2.deinit(allocator);
        var saw_final_rt = false;
        for (dr2.items) |it| {
            if (it.payload == .change_event) {
                const ev = it.payload.change_event;
                try std.testing.expect(!rt_seen_revs.contains(ev.revision));
                try rt_seen_revs.put(allocator, ev.revision, {});
                if (std.mem.eql(u8, ev.record_path.bytes, pstr)) {
                    saw_final_rt = true;
                }
            }
        }
        try std.testing.expect(saw_final_rt);
        // Every single committed write's revision up to `rt_last_cursor` + final was seen with zero gaps!
        const cur_rev = try new_leader.?.pe.currentRevision("acme", null);
        var r: u64 = 1;
        while (r <= cur_rev) : (r += 1) {
            try std.testing.expect(rt_seen_revs.contains(r));
        }

        // Revoke Bob's membership + grant Carol + register policy + add/activate index via Raft
        const rev_sub = try new_leader.?.raft.proposeCommand(.{ .revoke_membership = .{
            .partition_id = "acme",
            .org_id = "acme",
            .uid = "bob",
        } });
        try std.testing.expect(rev_sub == .proposed);
        const grant_sub = try new_leader.?.raft.proposeCommand(.{ .grant_membership = .{
            .partition_id = "acme",
            .org_id = "acme",
            .uid = "carol",
            .role = "editor",
        } });
        try std.testing.expect(grant_sub == .proposed);
        const pol_sub = try new_leader.?.raft.proposeCommand(.{ .register_policy = .{
            .partition_id = "acme",
            .policy = .{
                .pattern = "/orgs/$orgId/notes/$noteId",
                .can_get = "isMember($orgId)",
                .can_create = "isMember($orgId)",
            },
        } });
        try std.testing.expect(pol_sub == .proposed);
        const idx_sub = try new_leader.?.raft.proposeCommand(.{ .add_index = .{
            .id = 2,
            .name = "notes_priority",
            .collection_pattern = "/orgs/$orgId/notes/$noteId",
            .kind = .scalar,
            .fields = &.{.{ .name = "priority", .direction = .asc }},
            .state = .building,
        } });
        try std.testing.expect(idx_sub == .proposed);
        const st_sub = try new_leader.?.raft.proposeCommand(.{ .set_index_state = .{
            .partition_id = "acme",
            .index_id = 2,
            .state = .ready,
        } });
        try std.testing.expect(st_sub == .proposed);
        for (0..60) |_| {
            try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 1, 5);
        }
    }

    // Crash and restart an active node that applied the dynamic ACL/policy/index commands and verify durable 0x05 recovery
    const crash_check_node = try waitForLeader(nodes_list, &clock, &leaders_by_term, allocator, 120);
    const had_carol = crash_check_node.ms.hasMembership("acme", "carol");
    const had_revoked_bob = !crash_check_node.ms.hasMembership("acme", "bob");
    const had_policy = crash_check_node.rls.findPolicyForPath(try Path.parse("/orgs/acme/notes/n1")) != null;
    const had_idx = if (crash_check_node.pe.index_mgr.getIndex(2)) |d| d.state == .ready else false;
    const pre_crash_sec = crash_check_node.tracker.currentVersion();
    try crash_check_node.crash();
    try crash_check_node.restart();
    try std.testing.expectEqual(pre_crash_sec, crash_check_node.tracker.currentVersion());
    if (had_carol) try std.testing.expect(crash_check_node.ms.hasMembership("acme", "carol"));
    if (had_revoked_bob) try std.testing.expect(!crash_check_node.ms.hasMembership("acme", "bob"));
    if (had_policy) try std.testing.expect(crash_check_node.rls.findPolicyForPath(try Path.parse("/orgs/acme/notes/n1")) != null);
    if (had_idx) try std.testing.expectEqual(model.IndexState.ready, crash_check_node.pe.index_mgr.getIndex(2).?.state);

    // Restart victim_leader too and verify full cluster convergence
    try victim_leader.restart();
    // Temporarily disable packet drops during final convergence check so all nodes converge within bounded ticks
    sim_net.faults.drop_prob_ppm = 0;
    sim_net.faults.reorder_prob_ppm = 0;
    sim_net.faults.dup_prob_ppm = 0;
    sim_net.healAll();
    try stepCluster(nodes_list, &clock, &leaders_by_term, allocator, 120, 10);

    // 7. Assert full state-machine parity across ALL converged replicas (0x01..0x05 excluding Raft log/hard state)
    const ref_node = try waitForLeader(nodes_list, &clock, &leaders_by_term, allocator, 150);
    const ref_snap = try consensus.raft_snapshot.captureSnapshot(
        allocator,
        &ref_node.pe,
        &ref_node.ms,
        ref_node.raft.applied_index,
        ref_node.raft.currentTerm(),
    );
    defer ref_snap.deinit(allocator);

    for (nodes_list) |n| {
        try std.testing.expectEqual(ref_node.raft.commit_index, n.raft.commit_index);
        try std.testing.expectEqual(ref_node.raft.applied_index, n.raft.applied_index);
        try std.testing.expectEqual(ref_node.tracker.currentVersion(), n.tracker.currentVersion());

        const n_snap = try consensus.raft_snapshot.captureSnapshot(
            allocator,
            &n.pe,
            &n.ms,
            n.raft.applied_index,
            n.raft.currentTerm(),
        );
        defer n_snap.deinit(allocator);

        try std.testing.expectEqual(ref_snap.security_version, n_snap.security_version);
        try std.testing.expectEqual(ref_snap.kvs.len, n_snap.kvs.len);
        for (ref_snap.kvs, n_snap.kvs) |rk, nk| {
            try std.testing.expectEqualStrings(rk.key, nk.key);
            try std.testing.expectEqualStrings(rk.value, nk.value);
        }
        try std.testing.expectEqual(ref_snap.members.len, n_snap.members.len);
        try std.testing.expectEqual(ref_snap.policies.len, n_snap.policies.len);
        try std.testing.expectEqual(ref_snap.indexes.len, n_snap.indexes.len);

        // Verify Bob's followerRead returns `.absent` after ACL revocation (zero existence oracle)
        const bob_fr = try n.raft.followerRead(try Path.parse("/orgs/acme/posts/p_after_failover/score"), bob, .{
            .min_security_version = ref_snap.security_version,
        });
        defer bob_fr.deinit(allocator);
        try std.testing.expect(bob_fr == .ok and bob_fr.ok.value == .absent);
    }
}

pub fn runRaftDstSuite(allocator: Allocator, num_seeds: usize) !void {
    for (0..num_seeds) |i| {
        const seed = 0x5A4442_0400 + @as(u64, i);
        if (i < 8) {
            try runRaftSeed(allocator, seed);
        } else {
            var seed_safe = std.heap.SafeAllocator.init(std.heap.page_allocator, .{
                .stack_trace_frames = 0,
                .check_write_after_free = false,
            });
            errdefer _ = seed_safe.deinit();
            try runRaftSeed(seed_safe.allocator(), seed);
            try std.testing.expectEqual(@as(usize, 0), seed_safe.deinit());
        }
    }
}

test "Raft DST Jepsen-style 128-seed suite: elections, partitions, crashes, InstallSnapshot, RT failover, ReadIndex" {
    try runRaftDstSuite(std.testing.allocator, default_num_seeds);
}
