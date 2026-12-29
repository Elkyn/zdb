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
const raft_log = @import("raft_log.zig");
const raft_snapshot = @import("raft_snapshot.zig");
const raft_transport = @import("raft_transport.zig");

const Path = model.Path;
const Value = model.Value;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const MutationReceipt = model.MutationReceipt;
const TxSubOp = model.TxSubOp;
const TxPayload = model.TxPayload;
const ReadSetEntry = model.ReadSetEntry;
const RangeReadEntry = model.RangeReadEntry;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const wire = codec.wire_codec;
const storage_codec = codec.storage_codec;
const Clock = io_mod.Clock;
const Rng = io_mod.Rng;
const NetworkIO = io_mod.NetworkIO;
const NodeId = io_mod.NodeId;
const PartitionEngine = partition.PartitionEngine;
const MutateOutcome = partition.MutateOutcome;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const RawPolicy = security.RawPolicy;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RealtimeEngine = realtime.RealtimeEngine;

pub const Role = enum {
    follower,
    candidate,
    leader,
};

pub const EntryKind = raft_log.EntryKind;
pub const LogEntry = raft_log.LogEntry;
pub const RaftLog = raft_log.RaftLog;
pub const RaftSnapshot = raft_snapshot.RaftSnapshot;
pub const RaftRpcMessage = raft_transport.RaftRpcMessage;

pub const RaftConfig = struct {
    group_id: []const u8 = "__raft__",
    shard_group_index: u32 = 0,
    shard_group_count: u32 = 1,
    election_timeout_min_ns: i64 = 150 * std.time.ns_per_ms,
    election_timeout_max_ns: i64 = 300 * std.time.ns_per_ms,
    heartbeat_interval_ns: i64 = 40 * std.time.ns_per_ms,
    max_entries_per_append: usize = 128,
    snapshot_chunk_bytes: usize = raft_snapshot.default_snapshot_chunk_bytes,
    /// Cap for inbound snapshots (default 512 MiB; set `0` for unlimited).
    max_inbound_snapshot_bytes: usize = 512 * 1024 * 1024,
    inbound_snapshot_timeout_ns: i64 = 30 * std.time.ns_per_s,
    enable_pre_vote: bool = true,
    sync_writes: bool = true,
    auto_compact_threshold: u64 = 256,
    retain_log_entries: u64 = 10_000,
    /// Safety ceiling on log entries retained after a pinned `cached_snapshot.index`
    /// while a follower is actively downloading snapshot chunks.
    max_pinned_log_entries: u64 = 100_000,
    max_cached_results: usize = 1024,
    read_index_timeout_ns: i64 = 5 * std.time.ns_per_s,
    /// Per-apply receipt sweep bounds for `RaftCommand.advance_gc_floor` (I1).
    gc_receipt_sweep_max_count: usize = partition.Receipts.default_max_sweep_receipts,
    gc_receipt_sweep_max_bytes: usize = partition.Receipts.default_max_sweep_bytes,
};

const acl_member_meta_prefix: []const u8 = "raft_acl_member:";
const acl_member_meta_prefix_end: []const u8 = "raft_acl_member;";
const rls_policy_meta_prefix: []const u8 = "raft_rls_policy:";
const rls_policy_meta_prefix_end: []const u8 = "raft_rls_policy;";
const index_def_meta_prefix: []const u8 = "raft_index_def:";
const index_def_meta_prefix_end: []const u8 = "raft_index_def;";
const index_state_meta_prefix: []const u8 = "raft_index_state:";
const index_state_meta_prefix_end: []const u8 = "raft_index_state;";

/// `0x05` per-partition metadata key recording whether a bounded `advance_gc_floor`
/// receipt sweep still has expired `0x04` receipts remaining (`has_more == true`)
/// so the leader keeps proposing same-floor continuation sweeps through Raft.
pub const receipt_sweep_pending_meta_key: []const u8 = "receipt_sweep_pending";
pub const default_replicated_receipt_sweep_max_count: u32 = 4096;
pub const default_replicated_receipt_sweep_max_bytes: u32 = 4 * 1024 * 1024;

/// Returns `true` when `0x05 | partition_id | "receipt_sweep_pending"` is set, indicating
/// that the latest replicated `advance_gc_floor` hit its deterministic per-commit receipt
/// sweep cap and additional same-floor continuation sweeps should be proposed via Raft.
pub fn hasReceiptSweepPending(
    allocator: Allocator,
    lsm: *const storage.LsmEngine,
    partition_id: []const u8,
) anyerror!bool {
    const key = try storage_codec.encodeMetaKey(allocator, partition_id, receipt_sweep_pending_meta_key);
    defer allocator.free(key);
    const raw = (try lsm.getWithAllocator(allocator, key, null)) orelse return false;
    defer allocator.free(raw);
    return raw.len > 0 and raw[0] != 0 and raw[0] != '0';
}

pub const RaftCommandTag = enum(u8) {
    mutate = 1,
    delete_subtree = 2,
    grant_membership = 3,
    revoke_membership = 4,
    register_policy = 5,
    add_index = 6,
    set_index_state = 7,
    register_boundary = 8,
    drop_index = 9,
    put_schema = 10,
    delete_schema = 11,
    advance_gc_floor = 12,
};

pub const DeleteSubtreeCmd = struct {
    prefix_path: Path,
    client_id: []const u8,
    mutation_id: []const u8,
    base_revision: u64 = 0,
    auth: ?AuthContext = null,
};

pub const GrantMembershipCmd = struct {
    partition_id: []const u8,
    org_id: []const u8,
    uid: []const u8,
    role: []const u8,
};

pub const RevokeMembershipCmd = struct {
    partition_id: []const u8,
    org_id: []const u8,
    uid: []const u8,
};

pub const RegisterPolicyCmd = struct {
    partition_id: []const u8,
    policy: RawPolicy,
};

pub const SetIndexStateCmd = struct {
    partition_id: []const u8,
    index_id: u32,
    state: IndexState,
};

pub const RegisterBoundaryCmd = struct {
    pattern: []const u8,
    partition_source: []const u8,
    partition_is_literal: bool,
    bucket_var: ?[]const u8 = null,
    bucket_count: u32 = 0,
};

pub const DropIndexCmd = struct {
    index_id: u32,
};

pub const PutSchemaCmd = model.schema.SchemaRule;

pub const DeleteSchemaCmd = struct {
    collection_pattern: []const u8,
};

pub const AdvanceGcFloorCmd = struct {
    partition_id: []const u8,
    new_gc_floor: u64,
    /// Deterministic per-commit receipt sweep caps replicated in the Raft log.
    /// `0` defaults to `default_replicated_receipt_sweep_max_count` / `default_replicated_receipt_sweep_max_bytes`
    /// identically on every replica regardless of local `RaftConfig`.
    max_sweep_receipts: u32 = 0,
    max_sweep_bytes: u32 = 0,
};

pub const MutateCmd = struct {
    env: MutationEnvelope,
    auth: ?AuthContext = null,
    pre_authorized: bool = false,
    min_schema_version: u64 = 0,
    has_exact_schema_version: bool = false,
};

pub const RaftCommand = union(RaftCommandTag) {
    mutate: MutateCmd,
    delete_subtree: DeleteSubtreeCmd,
    grant_membership: GrantMembershipCmd,
    revoke_membership: RevokeMembershipCmd,
    register_policy: RegisterPolicyCmd,
    add_index: IndexDef,
    set_index_state: SetIndexStateCmd,
    register_boundary: RegisterBoundaryCmd,
    drop_index: DropIndexCmd,
    put_schema: PutSchemaCmd,
    delete_schema: DeleteSchemaCmd,
    advance_gc_floor: AdvanceGcFloorCmd,
};

pub const DecodedRaftCommand = struct {
    cmd: RaftCommand,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *DecodedRaftCommand) void {
        self.arena.deinit();
    }
};

pub fn encodeCommand(allocator: Allocator, cmd: RaftCommand) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.append(allocator, @backingInt(std.meta.activeTag(cmd)));
    switch (cmd) {
        .mutate => |m| {
            try encodeFullMutationEnvelope(&buf, allocator, m.env);
            try encodeOptAuth(&buf, allocator, m.auth);
            if (m.pre_authorized or m.min_schema_version != 0 or m.has_exact_schema_version) {
                try buf.append(allocator, @intFromBool(m.pre_authorized));
                if (m.min_schema_version != 0 or m.has_exact_schema_version) {
                    try wire.writeU64Le(&buf, allocator, m.min_schema_version);
                    if (m.has_exact_schema_version) {
                        try buf.append(allocator, 1);
                    }
                }
            }
        },
        .delete_subtree => |d| {
            try wire.writeBytes(&buf, allocator, d.prefix_path.bytes);
            try wire.writeBytes(&buf, allocator, d.client_id);
            try wire.writeBytes(&buf, allocator, d.mutation_id);
            try wire.writeU64Le(&buf, allocator, d.base_revision);
            try encodeOptAuth(&buf, allocator, d.auth);
        },
        .grant_membership => |g| {
            try wire.writeBytes(&buf, allocator, g.partition_id);
            try wire.writeBytes(&buf, allocator, g.org_id);
            try wire.writeBytes(&buf, allocator, g.uid);
            try wire.writeBytes(&buf, allocator, g.role);
        },
        .revoke_membership => |r| {
            try wire.writeBytes(&buf, allocator, r.partition_id);
            try wire.writeBytes(&buf, allocator, r.org_id);
            try wire.writeBytes(&buf, allocator, r.uid);
        },
        .register_policy => |rp| {
            try wire.writeBytes(&buf, allocator, rp.partition_id);
            try wire.writeBytes(&buf, allocator, rp.policy.pattern);
            try writeOptBytes(&buf, allocator, rp.policy.can_get);
            try writeOptBytes(&buf, allocator, rp.policy.can_list);
            try writeOptBytes(&buf, allocator, rp.policy.can_create);
            try writeOptBytes(&buf, allocator, rp.policy.can_update);
            try writeOptBytes(&buf, allocator, rp.policy.can_delete);
        },
        .add_index => |def| {
            try wire.writeU32Le(&buf, allocator, def.id);
            try wire.writeBytes(&buf, allocator, def.name);
            try wire.writeBytes(&buf, allocator, def.collection_pattern);
            try buf.append(allocator, @backingInt(def.kind));
            try buf.append(allocator, @backingInt(def.state));
            try wire.writeU32Le(&buf, allocator, @intCast(def.max_array_index_elements));
            try wire.writeU32Le(&buf, allocator, @intCast(def.fields.len));
            for (def.fields) |f| {
                try wire.writeBytes(&buf, allocator, f.name);
                try buf.append(allocator, @backingInt(f.direction));
            }
            if (def.kind == .vector) {
                try wire.writeU32Le(&buf, allocator, def.vector_dims);
                try buf.append(allocator, @backingInt(def.vector_metric));
                try wire.writeU16Le(&buf, allocator, def.vector_m);
                try wire.writeU16Le(&buf, allocator, def.vector_ef_construction);
            }
            if (def.kind == .geo or def.collection_group) {
                var v3_flags: u8 = 0;
                if (def.kind == .geo) v3_flags |= 0x02;
                if (def.collection_group) v3_flags |= 0x04;
                try buf.append(allocator, v3_flags);
                if (def.kind == .geo) {
                    try buf.appendSlice(allocator, &.{ @backingInt(def.geo_curve), def.geo_min_level, def.geo_max_level });
                }
            }
        },
        .set_index_state => |s| {
            try wire.writeBytes(&buf, allocator, s.partition_id);
            try wire.writeU32Le(&buf, allocator, s.index_id);
            try buf.append(allocator, @backingInt(s.state));
        },
        .register_boundary => |rb| {
            try wire.writeBytes(&buf, allocator, rb.pattern);
            try wire.writeBytes(&buf, allocator, rb.partition_source);
            try buf.append(allocator, @intFromBool(rb.partition_is_literal));
            try writeOptBytes(&buf, allocator, rb.bucket_var);
            try wire.writeU32Le(&buf, allocator, rb.bucket_count);
        },
        .drop_index => |di| {
            try wire.writeU32Le(&buf, allocator, di.index_id);
        },
        .put_schema => |rule| {
            const encoded_rule = try model.schema.encodeSchemaRuleAlloc(allocator, rule);
            defer allocator.free(encoded_rule);
            try wire.writeBytes(&buf, allocator, encoded_rule);
        },
        .delete_schema => |ds| {
            try wire.writeBytes(&buf, allocator, ds.collection_pattern);
        },
        .advance_gc_floor => |ag| {
            try wire.writeBytes(&buf, allocator, ag.partition_id);
            try wire.writeU64Le(&buf, allocator, ag.new_gc_floor);
            if (ag.max_sweep_receipts != 0 or ag.max_sweep_bytes != 0) {
                try wire.writeU32Le(&buf, allocator, ag.max_sweep_receipts);
                try wire.writeU32Le(&buf, allocator, ag.max_sweep_bytes);
            }
        },
    }
    return buf.toOwnedSlice(allocator);
}

pub fn decodeCommand(backing_allocator: Allocator, bytes: []const u8) !DecodedRaftCommand {
    var arena = std.heap.ArenaAllocator.init(backing_allocator);
    errdefer arena.deinit();
    const alloc = arena.allocator();

    if (bytes.len == 0) return error.UnexpectedEof;
    var pos: usize = 0;
    const tag = std.enums.fromInt(RaftCommandTag, bytes[pos]) orelse return error.InvalidEncoding;
    pos += 1;

    const cmd: RaftCommand = switch (tag) {
        .mutate => blk: {
            const env = try decodeFullMutationEnvelope(alloc, bytes, &pos);
            const auth = try decodeOptAuth(alloc, bytes, &pos);
            const pre_auth = if (pos < bytes.len) blk_pa: {
                const b = bytes[pos] != 0;
                pos += 1;
                break :blk_pa b;
            } else false;
            const min_schema_ver = if (pos < bytes.len)
                try wire.readU64Le(bytes, &pos)
            else
                0;
            const has_exact_schema_ver = if (pos < bytes.len) blk_ex: {
                const b = bytes[pos] != 0;
                pos += 1;
                break :blk_ex b;
            } else (min_schema_ver > 0);
            break :blk .{ .mutate = .{
                .env = env,
                .auth = auth,
                .pre_authorized = pre_auth,
                .min_schema_version = min_schema_ver,
                .has_exact_schema_version = has_exact_schema_ver,
            } };
        },
        .delete_subtree => blk: {
            const pbytes = try wire.readBytesDup(bytes, &pos, alloc);
            const p = Path.parse(pbytes) catch return error.InvalidPath;
            const cid = try wire.readBytesDup(bytes, &pos, alloc);
            const mid = try wire.readBytesDup(bytes, &pos, alloc);
            const base_rev = try wire.readU64Le(bytes, &pos);
            const auth = try decodeOptAuth(alloc, bytes, &pos);
            break :blk .{ .delete_subtree = .{
                .prefix_path = p,
                .client_id = cid,
                .mutation_id = mid,
                .base_revision = base_rev,
                .auth = auth,
            } };
        },
        .grant_membership => blk: {
            const pid = try wire.readBytesDup(bytes, &pos, alloc);
            const org = try wire.readBytesDup(bytes, &pos, alloc);
            const uid = try wire.readBytesDup(bytes, &pos, alloc);
            const role = try wire.readBytesDup(bytes, &pos, alloc);
            break :blk .{ .grant_membership = .{
                .partition_id = pid,
                .org_id = org,
                .uid = uid,
                .role = role,
            } };
        },
        .revoke_membership => blk: {
            const pid = try wire.readBytesDup(bytes, &pos, alloc);
            const org = try wire.readBytesDup(bytes, &pos, alloc);
            const uid = try wire.readBytesDup(bytes, &pos, alloc);
            break :blk .{ .revoke_membership = .{
                .partition_id = pid,
                .org_id = org,
                .uid = uid,
            } };
        },
        .register_policy => blk: {
            const pid = try wire.readBytesDup(bytes, &pos, alloc);
            const pattern = try wire.readBytesDup(bytes, &pos, alloc);
            const cg = try readOptBytes(alloc, bytes, &pos);
            const cl = try readOptBytes(alloc, bytes, &pos);
            const cc = try readOptBytes(alloc, bytes, &pos);
            const cu = try readOptBytes(alloc, bytes, &pos);
            const cd = try readOptBytes(alloc, bytes, &pos);
            break :blk .{ .register_policy = .{
                .partition_id = pid,
                .policy = .{
                    .pattern = pattern,
                    .can_get = cg,
                    .can_list = cl,
                    .can_create = cc,
                    .can_update = cu,
                    .can_delete = cd,
                },
            } };
        },
        .add_index => blk: {
            const id = try wire.readU32Le(bytes, &pos);
            const name = try wire.readBytesDup(bytes, &pos, alloc);
            const pat = try wire.readBytesDup(bytes, &pos, alloc);
            if (pos + 2 > bytes.len) return error.UnexpectedEof;
            const kind = std.enums.fromInt(IndexKind, bytes[pos]) orelse return error.InvalidEncoding;
            const state = std.enums.fromInt(IndexState, bytes[pos + 1]) orelse return error.InvalidEncoding;
            pos += 2;
            const max_arr = try wire.readU32Le(bytes, &pos);
            const fcount = try wire.readU32Le(bytes, &pos);
            const fields = try alloc.alloc(IndexField, fcount);
            for (0..fcount) |i| {
                const fname = try wire.readBytesDup(bytes, &pos, alloc);
                if (pos >= bytes.len) return error.UnexpectedEof;
                const dir = std.enums.fromInt(SortDirection, bytes[pos]) orelse return error.InvalidEncoding;
                pos += 1;
                fields[i] = .{ .name = fname, .direction = dir };
            }
            var vector_dims: u32 = 0;
            var vector_metric: model.VectorMetric = .cosine;
            var vector_m: u16 = model.default_vector_m;
            var vector_ef_c: u16 = model.default_vector_ef_construction;
            var geo_curve: model.GeoCurve = .hilbert64;
            var geo_min_level: u8 = model.default_geo_min_level;
            var geo_max_level: u8 = model.default_geo_max_level;
            var collection_group: bool = false;
            if (kind == .vector and pos < bytes.len) {
                vector_dims = try wire.readU32Le(bytes, &pos);
                if (pos >= bytes.len) return error.UnexpectedEof;
                vector_metric = std.enums.fromInt(model.VectorMetric, bytes[pos]) orelse return error.InvalidEncoding;
                pos += 1;
                vector_m = try wire.readU16Le(bytes, &pos);
                vector_ef_c = try wire.readU16Le(bytes, &pos);
            }
            if (pos < bytes.len) {
                const v3_flags = bytes[pos];
                pos += 1;
                collection_group = (v3_flags & 0x04) != 0;
                if ((v3_flags & 0x02) != 0) {
                    if (pos + 3 > bytes.len) return error.UnexpectedEof;
                    geo_curve = std.enums.fromInt(model.GeoCurve, bytes[pos]) orelse return error.InvalidEncoding;
                    geo_min_level = bytes[pos + 1];
                    geo_max_level = bytes[pos + 2];
                    pos += 3;
                }
            }
            break :blk .{ .add_index = .{
                .id = id,
                .name = name,
                .collection_pattern = pat,
                .kind = kind,
                .fields = fields,
                .state = state,
                .max_array_index_elements = max_arr,
                .vector_dims = vector_dims,
                .vector_metric = vector_metric,
                .vector_m = vector_m,
                .vector_ef_construction = vector_ef_c,
                .geo_curve = geo_curve,
                .geo_min_level = geo_min_level,
                .geo_max_level = geo_max_level,
                .collection_group = collection_group,
            } };
        },
        .set_index_state => blk: {
            const pid = try wire.readBytesDup(bytes, &pos, alloc);
            const id = try wire.readU32Le(bytes, &pos);
            if (pos >= bytes.len) return error.UnexpectedEof;
            const state = std.enums.fromInt(IndexState, bytes[pos]) orelse return error.InvalidEncoding;
            pos += 1;
            break :blk .{ .set_index_state = .{
                .partition_id = pid,
                .index_id = id,
                .state = state,
            } };
        },
        .register_boundary => blk: {
            const pat = try wire.readBytesDup(bytes, &pos, alloc);
            const psrc = try wire.readBytesDup(bytes, &pos, alloc);
            if (pos >= bytes.len) return error.UnexpectedEof;
            const is_lit = bytes[pos] != 0;
            pos += 1;
            const bvar = try readOptBytes(alloc, bytes, &pos);
            const bcnt = try wire.readU32Le(bytes, &pos);
            break :blk .{ .register_boundary = .{
                .pattern = pat,
                .partition_source = psrc,
                .partition_is_literal = is_lit,
                .bucket_var = bvar,
                .bucket_count = bcnt,
            } };
        },
        .drop_index => blk: {
            const id = try wire.readU32Le(bytes, &pos);
            break :blk .{ .drop_index = .{ .index_id = id } };
        },
        .put_schema => blk: {
            const raw_rule = try wire.readBytesSlice(bytes, &pos);
            const owned = model.schema.decodeOwnedSchemaRule(alloc, raw_rule) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.CorruptCatalog => return error.InvalidEncoding,
            };
            break :blk .{ .put_schema = owned.asRule() };
        },
        .delete_schema => blk: {
            const pat = try wire.readBytesDup(bytes, &pos, alloc);
            break :blk .{ .delete_schema = .{ .collection_pattern = pat } };
        },
        .advance_gc_floor => blk: {
            const pid = try wire.readBytesDup(bytes, &pos, alloc);
            const floor = try wire.readU64Le(bytes, &pos);
            var max_sweep_receipts: u32 = 0;
            var max_sweep_bytes: u32 = 0;
            if (pos < bytes.len) {
                max_sweep_receipts = try wire.readU32Le(bytes, &pos);
                if (pos < bytes.len) {
                    max_sweep_bytes = try wire.readU32Le(bytes, &pos);
                }
            }
            break :blk .{ .advance_gc_floor = .{
                .partition_id = pid,
                .new_gc_floor = floor,
                .max_sweep_receipts = max_sweep_receipts,
                .max_sweep_bytes = max_sweep_bytes,
            } };
        },
    };
    if (pos != bytes.len) return error.InvalidEncoding;
    return .{ .cmd = cmd, .arena = arena };
}

pub const ProposalSubmitResult = union(enum) {
    proposed: struct {
        index: u64,
        term: u64,
    },
    not_leader: struct {
        leader_hint: ?NodeId,
    },
};

pub const BatchProposalOutcome = union(enum) {
    proposed: struct {
        index: u64,
        term: u64,
    },
    not_leader: struct {
        leader_hint: ?NodeId,
    },
    err: anyerror,
};

pub const ProposalPollResult = union(enum) {
    pending,
    committed: MutateOutcome,
    not_leader: struct {
        leader_hint: ?NodeId,
    },

    pub fn deinit(self: ProposalPollResult, allocator: Allocator) void {
        switch (self) {
            .committed => |o| o.deinit(allocator),
            else => {},
        }
    }
};

pub const ReadIndexStartResult = union(enum) {
    started: struct {
        request_id: u64,
        read_index: u64,
    },
    not_leader: struct {
        leader_hint: ?NodeId,
    },
};

pub const ReadIndexPollResult = union(enum) {
    pending,
    ready: struct {
        read_index: u64,
        applied_index: u64,
        security_version: u64,
    },
    not_leader: struct {
        leader_hint: ?NodeId,
    },
};

pub const FollowerReadOptions = struct {
    max_lag_entries: u64 = 4,
    max_staleness_ns: i64 = 200 * std.time.ns_per_ms,
    min_security_version: u64 = 0,
};

pub const FollowerFallbackReason = enum {
    no_leader,
    lease_expired,
    replication_lag,
    stale_security_version,
    leader_commit_unconfirmed,
};

pub const FollowerReadOutcome = union(enum) {
    ok: struct {
        value: Value,
        served_by_follower: bool,
        applied_index: u64,
        security_version: u64,
    },
    permission_denied,
    fallback_read_index: struct {
        leader_hint: ?NodeId,
        reason: FollowerFallbackReason,
    },

    pub fn deinit(self: FollowerReadOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |r| r.value.deinit(allocator),
            else => {},
        }
    }
};

const PendingRead = struct {
    id: u64,
    read_index: u64,
    term: u64,
    min_hb_seq: u64,
    created_ns: i64,
    from_peer: ?NodeId = null, // non-null if requested via ReadIndexReq RPC
    quorum_confirmed: bool = false,
};

const AppliedResultSlot = struct {
    term: u64,
    outcome: MutateOutcome,
};

/// Single-Group Raft consensus node driving a deterministic `PartitionEngine` state machine.
pub const RaftNode = struct {
    allocator: Allocator,
    node_id: NodeId,
    peers: []NodeId, // excluding self
    total_nodes: usize,
    config: RaftConfig,

    clock: Clock,
    rng: *Rng,
    network: NetworkIO,

    pe: *PartitionEngine,
    rls_engine: ?*RlsEngine,
    membership_store: ?*MembershipStore,
    security_tracker: ?*SecurityVersionTracker,
    realtime_engine: ?*RealtimeEngine,
    boundaries_mut: ?*model.BoundaryRegistry = null,

    log: RaftLog,
    role: Role = .follower,
    leader_id: ?NodeId = null,
    commit_index: u64 = 0,
    applied_index: u64 = 0,
    term_start_index: u64 = 0,

    // Election & pre-vote tracking
    in_pre_vote: bool = false,
    votes_received: std.AutoHashMapUnmanaged(NodeId, void) = .empty,
    election_deadline_ns: i64 = 0,
    last_heartbeat_sent_ns: i64 = 0,
    last_leader_contact_ns: i64 = 0,

    // Leader replication state
    next_index: std.AutoHashMapUnmanaged(NodeId, u64) = .empty,
    match_index: std.AutoHashMapUnmanaged(NodeId, u64) = .empty,
    peer_hb_ack_seq: std.AutoHashMapUnmanaged(NodeId, u64) = .empty,
    peer_last_ack_ns: std.AutoHashMapUnmanaged(NodeId, i64) = .empty,
    next_heartbeat_seq: u64 = 1,
    leader_commit_observed: u64 = 0,
    leader_security_version_observed: u64 = 1,

    // Snapshot cache & chunked transfer tracking for InstallSnapshot
    cached_snapshot: ?struct {
        index: u64,
        term: u64,
        snapshot_id: u64,
        sender: raft_snapshot.SnapshotChunkSender,
    } = null,
    next_snapshot_id: u64 = 1,
    peer_snap_progress: std.AutoHashMapUnmanaged(NodeId, struct {
        index: u64,
        term: u64,
        offset: u64,
        chunk_len: usize,
        last_sent_ns: i64,
        last_progress_ns: i64,
    }) = .empty,
    /// Peers evicted after 60s without forward InstallSnapshot ACK progress.
    /// Value stores last chunk-0 probe timestamp (`last_sent_ns`) for resend throttling.
    /// Evicted peers still receive throttled chunk-0 probes but NEVER pin `cached_snapshot`
    /// or block `compactLog` until they actually send an `InstallSnapshotResp` ACK.
    evicted_snap_peers: std.AutoHashMapUnmanaged(NodeId, i64) = .empty,
    inbound_snap: ?raft_snapshot.SnapshotStagingReceiver = null,

    // Proposal outcomes & pending ReadIndex requests
    applied_results: std.AutoHashMapUnmanaged(u64, AppliedResultSlot) = .empty,
    applied_result_order: std.ArrayList(u64) = .empty,
    applied_result_head: usize = 0,
    pending_reads: std.ArrayList(PendingRead) = .empty,
    next_read_id: u64 = 1,

    // Remote ReadIndex responses received by followers (request_id -> ReadIndexResp), bounded
    remote_read_responses: std.AutoHashMapUnmanaged(u64, raft_transport.ReadIndexResp) = .empty,
    remote_read_response_order: std.ArrayList(u64) = .empty,

    // Stats for DST assertions
    elections_started: u64 = 0,
    snapshots_sent: u64 = 0,
    snapshots_installed: u64 = 0,
    snapshot_chunks_sent: u64 = 0,
    snapshot_chunks_received: u64 = 0,
    rpc_decode_errors: u64 = 0,
    recovered_incomplete_snapshot: bool = false,

    pub const snap_pin_timeout_ns: i64 = 60 * std.time.ns_per_s;

    pub fn init(
        allocator: Allocator,
        node_id: NodeId,
        all_nodes: []const NodeId,
        config: RaftConfig,
        clock: Clock,
        rng: *Rng,
        network: NetworkIO,
        pe: *PartitionEngine,
        rls_engine: ?*RlsEngine,
        membership_store: ?*MembershipStore,
        security_tracker: ?*SecurityVersionTracker,
        realtime_engine: ?*RealtimeEngine,
    ) anyerror!RaftNode {
        var peer_list: std.ArrayList(NodeId) = .empty;
        errdefer peer_list.deinit(allocator);
        for (all_nodes) |nid| {
            if (nid != node_id) {
                try peer_list.append(allocator, nid);
            }
        }
        const peers = try peer_list.toOwnedSlice(allocator);
        errdefer allocator.free(peers);

        // Crash-safety: detect and recover incomplete multi-batch snapshot installation
        // BEFORE opening RaftLog so a 2nd/3rd crash mid-cleanup can never trigger CorruptRaftState.
        const recovered_snap = try raft_snapshot.recoverIncompleteSnapshotInstallPreOpen(
            allocator,
            pe,
            config.group_id,
            config.shard_group_index,
            config.shard_group_count,
            config.sync_writes,
        );

        var log = try RaftLog.open(allocator, pe.lsm, config.group_id, config.sync_writes);
        errdefer log.deinit();

        const applied = log.appliedIndex();
        var self = RaftNode{
            .allocator = allocator,
            .node_id = node_id,
            .peers = peers,
            .total_nodes = peers.len + 1,
            .config = config,
            .clock = clock,
            .rng = rng,
            .network = network,
            .pe = pe,
            .rls_engine = rls_engine,
            .membership_store = membership_store,
            .security_tracker = security_tracker,
            .realtime_engine = realtime_engine,
            .log = log,
            .commit_index = applied,
            .applied_index = applied,
            .leader_security_version_observed = pe.currentSecurityVersion(),
            .recovered_incomplete_snapshot = recovered_snap,
        };
        try self.reloadDurableStateMachineMeta();
        self.leader_security_version_observed = pe.currentSecurityVersion();
        self.resetElectionTimer();
        return self;
    }

    pub fn deinit(self: *RaftNode) void {
        self.votes_received.deinit(self.allocator);
        self.next_index.deinit(self.allocator);
        self.match_index.deinit(self.allocator);
        self.peer_hb_ack_seq.deinit(self.allocator);
        self.peer_last_ack_ns.deinit(self.allocator);
        if (self.cached_snapshot) |*cs| cs.sender.deinit(self.allocator);
        self.peer_snap_progress.deinit(self.allocator);
        self.evicted_snap_peers.deinit(self.allocator);
        self.abortInboundSnapshot();
        var rit = self.applied_results.valueIterator();
        while (rit.next()) |slot| slot.outcome.deinit(self.allocator);
        self.applied_results.deinit(self.allocator);
        self.applied_result_order.deinit(self.allocator);
        self.pending_reads.deinit(self.allocator);
        self.remote_read_responses.deinit(self.allocator);
        self.remote_read_response_order.deinit(self.allocator);
        self.log.deinit();
        self.allocator.free(self.peers);
    }

    pub fn quorum(self: *const RaftNode) usize {
        return (self.total_nodes / 2) + 1;
    }

    pub fn isLeader(self: *const RaftNode) bool {
        return self.role == .leader;
    }

    pub fn currentTerm(self: *const RaftNode) u64 {
        return self.log.currentTerm();
    }

    /// Drives timers, incoming RPCs, commit advancement, and deterministic state-machine application.
    pub fn step(self: *RaftNode) anyerror!void {
        const now = self.clock.nowNs();

        // 1. Drain all available inbound RPCs (per-frame decode resilience: malformed/v1
        // frames increment `rpc_decode_errors` and never abort timers or heartbeats).
        while (true) {
            const env_opt = raft_transport.pollRecvRpc(self.allocator, self.network, self.node_id) catch |err| switch (err) {
                error.InvalidMagic,
                error.UnsupportedVersion,
                error.UnknownMsgType,
                error.CorruptChecksum,
                error.UnexpectedEof,
                error.InvalidEncoding,
                => {
                    self.rpc_decode_errors += 1;
                    continue;
                },
                else => return err,
            };
            const env = env_opt orelse break;
            defer env.deinit(self.allocator);
            try self.handleRpc(env.from, env.msg);
        }

        // 1b. Expire incomplete inbound snapshot assembly if stalled
        if (self.inbound_snap) |*isnap| {
            if (self.config.inbound_snapshot_timeout_ns > 0 and
                now - isnap.last_chunk_ns > self.config.inbound_snapshot_timeout_ns)
            {
                self.abortInboundSnapshot();
            }
        }

        // 2. Drive election / heartbeat timers
        switch (self.role) {
            .leader => {
                try self.evictStaleSnapPeers();
                if (now - self.last_heartbeat_sent_ns >= self.config.heartbeat_interval_ns) {
                    try self.sendAppendEntriesToAll();
                    self.last_heartbeat_sent_ns = now;
                }
            },
            .follower, .candidate => {
                if (now >= self.election_deadline_ns) {
                    try self.onElectionTimeout();
                }
            },
        }

        // 3. Advance commit index (single-node or quorum) & apply state machine
        if (self.role == .leader) {
            self.advanceLeaderCommitIndex();
            self.updatePendingReads();
        }
        try self.applyCommitted();

        // 4. Optional automatic log compaction
        try self.maybeAutoCompactLog();
    }

    /// Forces graceful leader stepdown (for testing / maintenance).
    pub fn stepDown(self: *RaftNode) void {
        if (self.role == .leader) {
            self.role = .follower;
            self.leader_id = null;
            self.in_pre_vote = false;
            self.votes_received.clearRetainingCapacity();
            self.pending_reads.clearRetainingCapacity();
            self.peer_snap_progress.clearRetainingCapacity();
            self.evicted_snap_peers.clearRetainingCapacity();
            self.resetElectionTimer();
        }
    }

    /// Proposes a `MutationEnvelope` through Raft consensus.
    /// Notice: `revision`, `generation`, `ChangeEvent`, and `MutationReceipt` are NEVER assigned here;
    /// they are computed deterministically inside `applyCommitted()` on every replica!
    pub fn proposeMutation(self: *RaftNode, env: MutationEnvelope, auth: ?AuthContext) anyerror!ProposalSubmitResult {
        return self.proposeCommand(.{ .mutate = .{ .env = env, .auth = auth } });
    }

    /// Validates an admin/control RaftCommand BEFORE appending to the Raft log so invalid
    /// commands can never be committed and wedge the state machine.
    pub fn validateCommand(self: *const RaftNode, cmd: RaftCommand) anyerror!void {
        switch (cmd) {
            .add_index => |def| {
                if (def.id != 0 and def.name.len == 0) {
                    return error.InvalidIndexDef;
                }
                var check_def = def;
                if (check_def.id == 0) {
                    check_def.id = 1;
                    if (check_def.name.len == 0) check_def.name = "idx_auto";
                }
                try partition.IndexManager.validateDef(check_def);
            },
            .set_index_state => |s| {
                // Note: do not require `getIndex(s.index_id) != null` here because a caller may
                // pipeline `add_index` followed immediately by `set_index_state` before apply.
                if (s.index_id == 0) return error.InvalidIndexDef;
            },
            .drop_index => |di| {
                if (di.index_id == 0) return error.InvalidIndexDef;
            },
            .put_schema => |rule| {
                if (rule.collection_pattern.len == 0) return error.InvalidPattern;
            },
            .delete_schema => |ds| {
                if (ds.collection_pattern.len == 0) return error.InvalidPattern;
            },
            .advance_gc_floor => |ag| {
                if (ag.partition_id.len == 0) return error.InvalidArgument;
            },
            .register_policy => |rp| {
                var compiled = try security.CompiledPolicy.compile(self.allocator, rp.policy);
                compiled.deinit(self.allocator);
            },
            .register_boundary => |rb| {
                if (rb.partition_source.len == 0) return error.InvalidPattern;
                var check_reg = model.BoundaryRegistry.init(self.allocator);
                defer check_reg.deinit();
                try check_reg.addRule(
                    rb.pattern,
                    rb.partition_source,
                    rb.partition_is_literal,
                    rb.bucket_var,
                    rb.bucket_count,
                );
            },
            .mutate, .delete_subtree, .grant_membership, .revoke_membership => {},
        }
    }

    pub fn proposeCommand(self: *RaftNode, cmd: RaftCommand) anyerror!ProposalSubmitResult {
        if (self.role != .leader) {
            return .{ .not_leader = .{ .leader_hint = self.leader_id } };
        }
        try self.validateCommand(cmd);

        var eff_cmd = cmd;
        // Multi-Raft leader fail-fast RLS precheck & exact schema version stamping:
        // reject unauthorized mutations/tx BEFORE appending to the Raft log using sequential
        // staged evaluation, and stamp `min_schema_version` if unset so every replica validates
        // against the exact same immutable schema snapshot. Never suppress RLS during apply.
        if (self.config.shard_group_count > 1) {
            switch (eff_cmd) {
                .mutate => |*m| {
                    if (!m.has_exact_schema_version) {
                        if (m.min_schema_version == 0) {
                            m.min_schema_version = self.pe.currentSchemaVersion();
                        }
                        m.has_exact_schema_version = true;
                    }
                    if (m.auth) |auth_ctx| {
                        const allowed = try self.pe.checkMutationRls(m.env, auth_ctx);
                        if (!allowed) return error.PermissionDenied;
                    }
                },
                else => {},
            }
        }

        const encoded = try encodeCommand(self.allocator, eff_cmd);
        defer self.allocator.free(encoded);

        // Enforce WAL frame limit deterministically BEFORE appending to the Raft log
        // so oversized commands never wedge `applyCommitted`.
        const max_wal_frame: usize = @intCast(self.pe.lsm.wal.config.max_frame_bytes);
        const safe_command_limit: usize = if (max_wal_frame > 4096) max_wal_frame - 4096 else max_wal_frame / 2;
        if (encoded.len > safe_command_limit) {
            return error.FrameTooLarge;
        }

        const kind: EntryKind = switch (eff_cmd) {
            .grant_membership, .revoke_membership, .register_policy => .security_mutation,
            .add_index, .set_index_state, .register_boundary, .drop_index, .put_schema, .delete_schema, .advance_gc_floor => .index_admin,
            .mutate, .delete_subtree => .command,
        };

        const entry = try self.log.appendEntry(self.log.currentTerm(), kind, encoded);
        try self.sendAppendEntriesToAll();
        self.last_heartbeat_sent_ns = self.clock.nowNs();
        self.advanceLeaderCommitIndex();

        return .{ .proposed = .{
            .index = entry.index,
            .term = entry.term,
        } };
    }

    /// Leader-side batched proposal: validates, fail-fast RLS-prechecks, and appends up to
    /// `cmds.len` commands into the Raft log in ONE atomic WAL batch (`1 fsync`, splitting only
    /// if encoded payload approaches `max_frame_bytes`), then broadcasts ONE batched
    /// `AppendEntries` RPC to followers. Individual semantic/auth errors are recorded per-item
    /// in `out_results` without aborting sibling commands in the batch.
    pub fn proposeCommandBatch(
        self: *RaftNode,
        cmds: []const RaftCommand,
        out_results: []BatchProposalOutcome,
    ) anyerror!void {
        std.debug.assert(cmds.len == out_results.len);
        if (cmds.len == 0) return;

        if (self.role != .leader) {
            for (out_results) |*r| r.* = .{ .not_leader = .{ .leader_hint = self.leader_id } };
            return;
        }

        const cur_term = self.log.currentTerm();
        const max_wal_frame: usize = @intCast(self.pe.lsm.wal.config.max_frame_bytes);
        const safe_command_limit: usize = if (max_wal_frame > 4096) max_wal_frame - 4096 else max_wal_frame / 2;
        const safe_batch_bytes: usize = if (safe_command_limit > 8192) safe_command_limit - 4096 else safe_command_limit;

        var pending_entries: std.ArrayList(LogEntry) = .empty;
        defer {
            for (pending_entries.items) |e| self.allocator.free(e.data);
            pending_entries.deinit(self.allocator);
        }
        var pending_bytes: usize = 0;
        var next_idx: u64 = self.log.lastIndex() + 1;
        var total_appended: usize = 0;

        for (cmds, 0..) |cmd, i| {
            self.validateCommand(cmd) catch |err| {
                out_results[i] = .{ .err = err };
                continue;
            };

            var eff_cmd = cmd;
            if (self.config.shard_group_count > 1) {
                switch (eff_cmd) {
                    .mutate => |*m| {
                        if (!m.has_exact_schema_version) {
                            if (m.min_schema_version == 0) {
                                m.min_schema_version = self.pe.currentSchemaVersion();
                            }
                            m.has_exact_schema_version = true;
                        }
                        if (m.auth) |auth_ctx| {
                            const allowed = self.pe.checkMutationRls(m.env, auth_ctx) catch |err| {
                                out_results[i] = .{ .err = err };
                                continue;
                            };
                            if (!allowed) {
                                out_results[i] = .{ .err = error.PermissionDenied };
                                continue;
                            }
                        }
                    },
                    else => {},
                }
            }

            const encoded = encodeCommand(self.allocator, eff_cmd) catch |err| {
                out_results[i] = .{ .err = err };
                continue;
            };
            if (encoded.len > safe_command_limit) {
                self.allocator.free(encoded);
                out_results[i] = .{ .err = error.FrameTooLarge };
                continue;
            }

            // Flush accumulated chunk if adding this entry would approach WAL frame size cap.
            const entry_overhead: usize = encoded.len + 128;
            if (pending_entries.items.len > 0 and pending_bytes + entry_overhead > safe_batch_bytes) {
                try self.log.appendEntries(pending_entries.items);
                total_appended += pending_entries.items.len;
                for (pending_entries.items) |e| self.allocator.free(e.data);
                pending_entries.clearRetainingCapacity();
                pending_bytes = 0;
            }

            const kind: EntryKind = switch (eff_cmd) {
                .grant_membership, .revoke_membership, .register_policy => .security_mutation,
                .add_index, .set_index_state, .register_boundary, .drop_index, .put_schema, .delete_schema, .advance_gc_floor => .index_admin,
                .mutate, .delete_subtree => .command,
            };

            const assigned_idx = next_idx;
            next_idx += 1;
            pending_entries.append(self.allocator, .{
                .index = assigned_idx,
                .term = cur_term,
                .kind = kind,
                .data = encoded,
            }) catch |err| {
                self.allocator.free(encoded);
                return err;
            };
            pending_bytes += entry_overhead;
            out_results[i] = .{ .proposed = .{
                .index = assigned_idx,
                .term = cur_term,
            } };
        }

        if (pending_entries.items.len > 0) {
            try self.log.appendEntries(pending_entries.items);
            total_appended += pending_entries.items.len;
        }

        if (total_appended > 0) {
            try self.sendAppendEntriesToAll();
            self.last_heartbeat_sent_ns = self.clock.nowNs();
            self.advanceLeaderCommitIndex();
        }
    }

    /// Checks whether proposal `(index, term)` has been committed & applied, or lost leadership.
    /// Falls back to `0x04` `MutationReceipt` lookup if `index` was already applied and evicted from `applied_results`,
    /// never returning `.pending` indefinitely for already-applied entries.
    pub fn pollProposal(self: *RaftNode, index: u64, expected_term: u64) ProposalPollResult {
        if (self.applied_results.fetchRemove(index)) |kv| {
            if (kv.value.term == expected_term) {
                return .{ .committed = kv.value.outcome };
            } else {
                kv.value.outcome.deinit(self.allocator);
                return .{ .not_leader = .{ .leader_hint = self.leader_id } };
            }
        }
        if (self.role != .leader or self.log.currentTerm() != expected_term) {
            return .{ .not_leader = .{ .leader_hint = self.leader_id } };
        }
        if (index <= self.applied_index) {
            const term_ok = if (self.log.termAt(index)) |t|
                (t == expected_term)
            else
                (index <= self.log.snapshotIndex() and index > self.term_start_index);
            if (term_ok) {
                if (self.lookupAppliedReceipt(index)) |receipt| {
                    return .{ .committed = .{ .ok = receipt } };
                }
            }
            return .{ .not_leader = .{ .leader_hint = self.leader_id } };
        }
        if (self.log.termAt(index)) |t| {
            if (t != expected_term) {
                return .{ .not_leader = .{ .leader_hint = self.leader_id } };
            }
        }
        return .pending;
    }

    fn lookupAppliedReceipt(self: *RaftNode, index: u64) ?MutationReceipt {
        const entry = self.log.getEntry(index) orelse return null;
        if (entry.kind != .command) return null;
        var dec = decodeCommand(self.allocator, entry.data) catch return null;
        defer dec.deinit();
        switch (dec.cmd) {
            .mutate => |m| {
                if (m.env.op == .tx) {
                    const tx = m.env.tx orelse return null;
                    return partition.Receipts.lookupWithLegacyFallback(
                        self.allocator,
                        self.pe.lsm,
                        tx.partition_id,
                        m.env.client_id,
                        m.auth,
                        m.env.mutation_id,
                        null,
                    ) catch null;
                }
                const resolved = self.pe.boundaries.resolve(self.allocator, m.env.path) catch return null;
                defer resolved.deinit(self.allocator);
                return partition.Receipts.lookupWithLegacyFallback(
                    self.allocator,
                    self.pe.lsm,
                    resolved.partition_id,
                    m.env.client_id,
                    m.auth,
                    m.env.mutation_id,
                    null,
                ) catch null;
            },
            .delete_subtree => |d| {
                const resolved = self.pe.boundaries.resolve(self.allocator, d.prefix_path) catch return null;
                defer resolved.deinit(self.allocator);
                return partition.Receipts.lookupWithLegacyFallback(
                    self.allocator,
                    self.pe.lsm,
                    resolved.partition_id,
                    d.client_id,
                    d.auth,
                    d.mutation_id,
                    null,
                ) catch null;
            },
            else => return null,
        }
    }

    /// Starts a linearizable `ReadIndex` barrier on the Leader.
    pub fn startReadIndex(self: *RaftNode) anyerror!ReadIndexStartResult {
        if (self.role != .leader) {
            return .{ .not_leader = .{ .leader_hint = self.leader_id } };
        }
        self.updatePendingReads();
        if (self.config.max_cached_results > 0) {
            while (self.pending_reads.items.len >= self.config.max_cached_results) {
                _ = self.pending_reads.orderedRemove(0);
            }
        }
        const read_idx = @max(self.commit_index, self.term_start_index);
        self.next_heartbeat_seq += 1;
        const hb_seq = self.next_heartbeat_seq;
        const rid = self.next_read_id;
        self.next_read_id += 1;

        const pr = PendingRead{
            .id = rid,
            .read_index = read_idx,
            .term = self.log.currentTerm(),
            .min_hb_seq = hb_seq,
            .created_ns = self.clock.nowNs(),
            .quorum_confirmed = (self.peers.len == 0),
        };
        try self.pending_reads.append(self.allocator, pr);

        if (self.peers.len > 0) {
            try self.sendAppendEntriesToAll();
            self.last_heartbeat_sent_ns = self.clock.nowNs();
        }
        return .{ .started = .{
            .request_id = rid,
            .read_index = read_idx,
        } };
    }

    pub fn takeRemoteReadResponse(self: *RaftNode, request_id: u64) ?raft_transport.ReadIndexResp {
        const kv = self.remote_read_responses.fetchRemove(request_id) orelse return null;
        return kv.value;
    }

    pub fn pollReadIndex(self: *RaftNode, request_id: u64) ReadIndexPollResult {
        if (self.role != .leader) {
            return .{ .not_leader = .{ .leader_hint = self.leader_id } };
        }
        self.updatePendingReads();
        for (self.pending_reads.items, 0..) |pr, i| {
            if (pr.id != request_id) continue;
            if (pr.term != self.log.currentTerm()) {
                _ = self.pending_reads.swapRemove(i);
                return .{ .not_leader = .{ .leader_hint = self.leader_id } };
            }
            if (pr.quorum_confirmed and self.commit_index >= pr.read_index and self.applied_index >= pr.read_index) {
                const sec_ver = self.pe.currentSecurityVersion();
                _ = self.pending_reads.swapRemove(i);
                return .{ .ready = .{
                    .read_index = pr.read_index,
                    .applied_index = self.applied_index,
                    .security_version = sec_ver,
                } };
            }
            return .pending;
        }
        return .{ .not_leader = .{ .leader_hint = self.leader_id } };
    }

    /// Evaluates whether this node can serve a bounded-staleness follower read, checking BOTH:
    /// 1) bounded replication lag (`leader_commit - applied_index <= max_lag_entries` and recent leader contact), and
    /// 2) `security_version` watermark (`local_sec_ver >= min_security_version` and `local_sec_ver >= leader_security_version_observed`).
    /// Falls back cleanly to leader `ReadIndex` whenever stale or after recent ACL revocation!
    pub fn followerRead(
        self: *const RaftNode,
        path: Path,
        auth: ?AuthContext,
        opts: FollowerReadOptions,
    ) anyerror!FollowerReadOutcome {
        const local_sec_ver = self.pe.currentSecurityVersion();

        if (self.role == .leader) {
            if (self.commit_index < self.term_start_index) {
                return .{ .fallback_read_index = .{
                    .leader_hint = self.node_id,
                    .reason = .leader_commit_unconfirmed,
                } };
            }
            if (local_sec_ver < opts.min_security_version) {
                return .{ .fallback_read_index = .{
                    .leader_hint = self.node_id,
                    .reason = .stale_security_version,
                } };
            }
            if (self.peers.len > 0) {
                const now = self.clock.nowNs();
                var fresh_acks: usize = 1; // self
                for (self.peers) |peer| {
                    if (self.peer_last_ack_ns.get(peer)) |ack_ns| {
                        if (now - ack_ns <= opts.max_staleness_ns) {
                            fresh_acks += 1;
                        }
                    }
                }
                if (fresh_acks < self.quorum()) {
                    return .{ .fallback_read_index = .{
                        .leader_hint = self.node_id,
                        .reason = .lease_expired,
                    } };
                }
            }
            const val = self.pe.get(path, auth, null) catch |err| switch (err) {
                error.PermissionDenied => return .permission_denied,
                else => return err,
            };
            return .{ .ok = .{
                .value = val,
                .served_by_follower = false,
                .applied_index = self.applied_index,
                .security_version = local_sec_ver,
            } };
        }

        const l_hint = self.leader_id orelse return .{ .fallback_read_index = .{
            .leader_hint = null,
            .reason = .no_leader,
        } };

        const now = self.clock.nowNs();
        if (self.last_leader_contact_ns == 0 or now - self.last_leader_contact_ns > opts.max_staleness_ns) {
            return .{ .fallback_read_index = .{
                .leader_hint = l_hint,
                .reason = .lease_expired,
            } };
        }

        if (local_sec_ver < opts.min_security_version or local_sec_ver < self.leader_security_version_observed) {
            return .{ .fallback_read_index = .{
                .leader_hint = l_hint,
                .reason = .stale_security_version,
            } };
        }

        if (self.leader_commit_observed > self.applied_index and
            (self.leader_commit_observed - self.applied_index) > opts.max_lag_entries)
        {
            return .{ .fallback_read_index = .{
                .leader_hint = l_hint,
                .reason = .replication_lag,
            } };
        }

        const val = self.pe.get(path, auth, null) catch |err| switch (err) {
            error.PermissionDenied => return .permission_denied,
            else => return err,
        };
        return .{ .ok = .{
            .value = val,
            .served_by_follower = true,
            .applied_index = self.applied_index,
            .security_version = local_sec_ver,
        } };
    }

    fn hasActiveNonStaleSnapTransfer(self: *const RaftNode) bool {
        if (self.peer_snap_progress.count() == 0) return false;
        const now = self.clock.nowNs();
        var pit = self.peer_snap_progress.iterator();
        while (pit.next()) |e| {
            if (now - e.value_ptr.last_progress_ns <= snap_pin_timeout_ns) {
                return true;
            }
        }
        return false;
    }

    fn evictStaleSnapPeers(self: *RaftNode) Allocator.Error!void {
        if (self.peer_snap_progress.count() == 0) return;
        const now = self.clock.nowNs();
        var stale_peers: std.ArrayList(NodeId) = .empty;
        defer stale_peers.deinit(self.allocator);
        var pit = self.peer_snap_progress.iterator();
        while (pit.next()) |e| {
            if (now - e.value_ptr.last_progress_ns > snap_pin_timeout_ns) {
                try stale_peers.append(self.allocator, e.key_ptr.*);
            }
        }
        for (stale_peers.items) |sp| {
            if (self.peer_snap_progress.fetchRemove(sp)) |removed| {
                try self.evicted_snap_peers.put(self.allocator, sp, removed.value.last_sent_ns);
            }
        }
    }

    /// Returns the highest log index currently safe to compact up to.
    /// While any non-evicted follower has active non-stale snapshot transfer progress
    /// against `cached_snapshot`, compaction never advances past `cached_snapshot.?.index`
    /// unless the uncompacted suffix exceeds `config.max_pinned_log_entries`.
    pub fn maxCompactableIndex(self: *const RaftNode) u64 {
        var cap = self.applied_index;
        if (self.hasActiveNonStaleSnapTransfer()) {
            if (self.cached_snapshot) |cs| {
                const suffix = self.applied_index -| cs.index;
                if (suffix <= self.config.max_pinned_log_entries) {
                    cap = @min(cap, cs.index);
                } else {
                    cap = @min(cap, self.applied_index - self.config.max_pinned_log_entries);
                }
            }
        }
        return cap;
    }

    /// Returns the log index to auto-compact up to if profitable auto-compaction work is due,
    /// or `null` if no compaction should run right now (respecting `retain_log_entries`,
    /// `auto_compact_threshold`, and any active pinned snapshot transfer).
    pub fn autoCompactTargetIndex(self: *const RaftNode) ?u64 {
        if (self.config.auto_compact_threshold == 0) return null;
        const snap_idx = self.log.snapshotIndex();
        const threshold_idx = snap_idx +| self.config.retain_log_entries +| self.config.auto_compact_threshold;
        if (self.applied_index <= threshold_idx) return null;
        const raw_target = self.applied_index - self.config.retain_log_entries;
        const capped_target = @min(raw_target, self.maxCompactableIndex());
        if (capped_target <= snap_idx) return null;
        return capped_target;
    }

    fn maybeAutoCompactLog(self: *RaftNode) anyerror!void {
        if (self.autoCompactTargetIndex()) |target| {
            try self.compactLog(target);
        }
    }

    /// Compacts the Raft log up to `target_index` (clamped to `maxCompactableIndex()` so active
    /// pinned snapshot transfers always retain their post-snapshot log suffix).
    pub fn compactLog(self: *RaftNode, target_index: u64) anyerror!void {
        try self.evictStaleSnapPeers();
        const idx = @min(target_index, self.maxCompactableIndex());
        if (idx <= self.log.snapshotIndex()) return;
        const term = self.log.termAt(idx) orelse return;
        try self.log.compactUpTo(idx, term);
    }

    // --- Internal Raft Protocol Handlers ---

    fn resetElectionTimer(self: *RaftNode) void {
        const now = self.clock.nowNs();
        const timeout = self.rng.intRange(
            i64,
            self.config.election_timeout_min_ns,
            self.config.election_timeout_max_ns,
        );
        self.election_deadline_ns = now + timeout;
    }

    fn abortInboundSnapshot(self: *RaftNode) void {
        if (self.inbound_snap) |*isnap| {
            isnap.deinit();
            self.inbound_snap = null;
        }
    }

    fn stepDownToTerm(self: *RaftNode, new_term: u64) anyerror!void {
        try self.log.setHardState(new_term, null);
        self.role = .follower;
        self.in_pre_vote = false;
        self.votes_received.clearRetainingCapacity();
        self.pending_reads.clearRetainingCapacity();
        self.peer_snap_progress.clearRetainingCapacity();
        self.evicted_snap_peers.clearRetainingCapacity();
        self.abortInboundSnapshot();
        self.leader_id = null;
        self.resetElectionTimer();
    }

    fn onElectionTimeout(self: *RaftNode) anyerror!void {
        if (self.peers.len == 0) {
            try self.log.setHardState(self.log.currentTerm() + 1, self.node_id);
            try self.becomeLeader();
            return;
        }

        // Pre-vote must stay in pre-vote on repeated timeouts until a quorum grants pre-vote;
        // falling through to startRealElection() on timeout would allow a partitioned node to
        // bump its term and disrupt the healthy leader upon healing.
        if (self.config.enable_pre_vote and self.role == .follower) {
            self.in_pre_vote = true;
            self.votes_received.clearRetainingCapacity();
            try self.votes_received.put(self.allocator, self.node_id, {});
            self.resetElectionTimer();

            const next_term = self.log.currentTerm() + 1;
            for (self.peers) |peer| {
                raft_transport.sendRpc(self.allocator, self.network, self.node_id, peer, .{
                    .request_vote_req = .{
                        .term = next_term,
                        .candidate_id = self.node_id,
                        .last_log_index = self.log.lastIndex(),
                        .last_log_term = self.log.lastTerm(),
                        .is_pre_vote = true,
                    },
                }) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => {},
                };
            }
            return;
        }

        try self.startRealElection();
    }

    fn startRealElection(self: *RaftNode) anyerror!void {
        const new_term = self.log.currentTerm() + 1;
        try self.log.setHardState(new_term, self.node_id);
        self.role = .candidate;
        self.in_pre_vote = false;
        self.leader_id = null;
        self.elections_started += 1;
        self.votes_received.clearRetainingCapacity();
        try self.votes_received.put(self.allocator, self.node_id, {});
        self.resetElectionTimer();

        for (self.peers) |peer| {
            raft_transport.sendRpc(self.allocator, self.network, self.node_id, peer, .{
                .request_vote_req = .{
                    .term = new_term,
                    .candidate_id = self.node_id,
                    .last_log_index = self.log.lastIndex(),
                    .last_log_term = self.log.lastTerm(),
                    .is_pre_vote = false,
                },
            }) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => {},
            };
        }
    }

    fn becomeLeader(self: *RaftNode) anyerror!void {
        self.role = .leader;
        self.in_pre_vote = false;
        self.leader_id = self.node_id;
        self.votes_received.clearRetainingCapacity();

        // Append a noop entry in the new term (Figure 2 / ReadIndex barrier requirement)
        const noop = try self.log.appendEntry(self.log.currentTerm(), .noop, &.{});
        self.term_start_index = noop.index;

        self.next_index.clearRetainingCapacity();
        self.match_index.clearRetainingCapacity();
        self.peer_hb_ack_seq.clearRetainingCapacity();
        self.peer_last_ack_ns.clearRetainingCapacity();
        self.peer_snap_progress.clearRetainingCapacity();
        self.evicted_snap_peers.clearRetainingCapacity();

        const last_idx = self.log.lastIndex();
        for (self.peers) |peer| {
            try self.next_index.put(self.allocator, peer, last_idx + 1);
            try self.match_index.put(self.allocator, peer, 0);
            try self.peer_hb_ack_seq.put(self.allocator, peer, 0);
        }

        try self.sendAppendEntriesToAll();
        self.last_heartbeat_sent_ns = self.clock.nowNs();
        self.advanceLeaderCommitIndex();
    }

    fn isKnownPeer(self: *const RaftNode, id: NodeId) bool {
        if (id == self.node_id) return false;
        for (self.peers) |p| {
            if (p == id) return true;
        }
        return false;
    }

    fn handleRpc(self: *RaftNode, from: NodeId, msg: RaftRpcMessage) anyerror!void {
        if (!self.isKnownPeer(from)) return;
        switch (msg) {
            .request_vote_req => |req| {
                if (req.candidate_id != from) return;
                try self.onRequestVoteReq(from, req);
            },
            .request_vote_resp => |resp| try self.onRequestVoteResp(from, resp),
            .append_entries_req => |req| {
                if (req.leader_id != from) return;
                try self.onAppendEntriesReq(from, req);
            },
            .append_entries_resp => |resp| try self.onAppendEntriesResp(from, resp),
            .install_snapshot_req => |req| {
                if (req.leader_id != from) return;
                try self.onInstallSnapshotReq(from, req);
            },
            .install_snapshot_resp => |resp| try self.onInstallSnapshotResp(from, resp),
            .read_index_req => |req| try self.onReadIndexReq(from, req),
            .read_index_resp => |resp| try self.recordRemoteReadResponse(resp),
            .client_proposal_req => |req| try self.onClientProposalReq(from, req),
            .client_proposal_resp => {},
        }
    }

    fn onRequestVoteReq(self: *RaftNode, from: NodeId, req: raft_transport.RequestVoteReq) anyerror!void {
        const my_last_term = self.log.lastTerm();
        const my_last_idx = self.log.lastIndex();
        const log_ok = (req.last_log_term > my_last_term) or
            (req.last_log_term == my_last_term and req.last_log_index >= my_last_idx);

        if (req.is_pre_vote) {
            const now = self.clock.nowNs();
            const leader_recent = (self.role == .leader) or
                (self.last_leader_contact_ns != 0 and now - self.last_leader_contact_ns < self.config.election_timeout_min_ns);
            const grant = !leader_recent and req.term >= self.log.currentTerm() and log_ok;
            try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                .request_vote_resp = .{
                    .term = self.log.currentTerm(),
                    .vote_granted = grant,
                    .is_pre_vote = true,
                },
            });
            return;
        }

        if (req.term > self.log.currentTerm()) {
            try self.stepDownToTerm(req.term);
        }

        var grant = false;
        if (req.term == self.log.currentTerm()) {
            const vf = self.log.votedFor();
            if ((vf == null or vf.? == req.candidate_id) and log_ok) {
                grant = true;
                try self.log.setHardState(req.term, req.candidate_id);
                self.resetElectionTimer();
            }
        }

        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
            .request_vote_resp = .{
                .term = self.log.currentTerm(),
                .vote_granted = grant,
                .is_pre_vote = false,
            },
        });
    }

    fn onRequestVoteResp(self: *RaftNode, from: NodeId, resp: raft_transport.RequestVoteResp) anyerror!void {
        if (resp.is_pre_vote) {
            if (self.role != .follower or !self.in_pre_vote) return;
            if (resp.term > self.log.currentTerm()) {
                try self.stepDownToTerm(resp.term);
                return;
            }
            if (resp.vote_granted) {
                try self.votes_received.put(self.allocator, from, {});
                if (self.votes_received.count() >= self.quorum()) {
                    try self.startRealElection();
                }
            }
            return;
        }

        if (resp.term > self.log.currentTerm()) {
            try self.stepDownToTerm(resp.term);
            return;
        }
        if (self.role != .candidate or resp.term != self.log.currentTerm()) return;
        if (resp.vote_granted) {
            try self.votes_received.put(self.allocator, from, {});
            if (self.votes_received.count() >= self.quorum()) {
                try self.becomeLeader();
            }
        }
    }

    fn onAppendEntriesReq(self: *RaftNode, from: NodeId, req: raft_transport.AppendEntriesReq) anyerror!void {
        if (req.term < self.log.currentTerm()) {
            try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                .append_entries_resp = .{
                    .term = self.log.currentTerm(),
                    .success = false,
                    .match_index = 0,
                    .heartbeat_seq = req.heartbeat_seq,
                },
            });
            return;
        }

        if (req.term > self.log.currentTerm()) {
            try self.stepDownToTerm(req.term);
        } else if (self.role != .follower) {
            self.role = .follower;
            self.in_pre_vote = false;
            self.votes_received.clearRetainingCapacity();
            self.pending_reads.clearRetainingCapacity();
        }

        self.leader_id = req.leader_id;
        self.last_leader_contact_ns = self.clock.nowNs();
        self.leader_commit_observed = req.leader_commit;
        self.leader_security_version_observed = req.security_version;
        self.resetElectionTimer();

        // Consistency check at prev_log_index (including prev_log_index == 0 when snapshotIndex() > 0)
        if (req.prev_log_index < self.log.snapshotIndex()) {
            try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                .append_entries_resp = .{
                    .term = self.log.currentTerm(),
                    .success = false,
                    .match_index = self.log.snapshotIndex(),
                    .conflict_index = self.log.snapshotIndex() + 1,
                    .conflict_term = 0,
                    .heartbeat_seq = req.heartbeat_seq,
                },
            });
            return;
        }
        if (req.prev_log_index > 0) {
            const local_term_opt = self.log.termAt(req.prev_log_index);
            if (local_term_opt == null) {
                try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                    .append_entries_resp = .{
                        .term = self.log.currentTerm(),
                        .success = false,
                        .match_index = 0,
                        .conflict_index = self.log.lastIndex() + 1,
                        .conflict_term = 0,
                        .heartbeat_seq = req.heartbeat_seq,
                    },
                });
                return;
            }
            if (local_term_opt.? != req.prev_log_term) {
                const cterm = local_term_opt.?;
                const cidx = self.log.firstIndexOfTerm(cterm);
                try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                    .append_entries_resp = .{
                        .term = self.log.currentTerm(),
                        .success = false,
                        .match_index = 0,
                        .conflict_index = cidx,
                        .conflict_term = cterm,
                        .heartbeat_seq = req.heartbeat_seq,
                    },
                });
                return;
            }
        }

        if (req.entries.len > 0) {
            try self.log.appendFromLeader(req.prev_log_index, req.entries);
        }

        const last_new_idx = if (req.entries.len > 0)
            req.entries[req.entries.len - 1].index
        else
            req.prev_log_index;

        const next_commit = @min(req.leader_commit, last_new_idx);
        if (next_commit > self.commit_index) {
            self.commit_index = next_commit;
        }

        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
            .append_entries_resp = .{
                .term = self.log.currentTerm(),
                .success = true,
                .match_index = last_new_idx,
                .heartbeat_seq = req.heartbeat_seq,
            },
        });
    }

    fn onAppendEntriesResp(self: *RaftNode, from: NodeId, resp: raft_transport.AppendEntriesResp) anyerror!void {
        if (resp.term > self.log.currentTerm()) {
            try self.stepDownToTerm(resp.term);
            return;
        }
        if (self.role != .leader or resp.term != self.log.currentTerm()) return;

        try self.peer_last_ack_ns.put(self.allocator, from, self.clock.nowNs());
        // Valid same-term AppendEntriesResp from an evicted peer clears eviction
        // immediately so healed followers resume without waiting 60s.
        if (resp.success or resp.conflict_index > 0) {
            _ = self.evicted_snap_peers.remove(from);
        }

        if (resp.success) {
            const prev_match = self.match_index.get(from) orelse 0;
            if (resp.match_index > prev_match) {
                try self.match_index.put(self.allocator, from, resp.match_index);
            }
            const new_match = @max(prev_match, resp.match_index);
            try self.next_index.put(self.allocator, from, new_match + 1);

            const prev_hb = self.peer_hb_ack_seq.get(from) orelse 0;
            if (resp.heartbeat_seq > prev_hb) {
                try self.peer_hb_ack_seq.put(self.allocator, from, resp.heartbeat_seq);
            }

            self.advanceLeaderCommitIndex();
            self.updatePendingReads();
        } else {
            var next_idx: u64 = 1;
            if (resp.conflict_term != 0) {
                var found_idx: ?u64 = null;
                var idx = self.log.lastIndex();
                while (idx > self.log.snapshotIndex()) : (idx -= 1) {
                    if (self.log.termAt(idx)) |t| {
                        if (t == resp.conflict_term) {
                            found_idx = idx;
                            break;
                        }
                    }
                }
                next_idx = if (found_idx) |fi| fi + 1 else @max(1, resp.conflict_index);
            } else if (resp.conflict_index > 0) {
                next_idx = resp.conflict_index;
            } else {
                const cur_next = self.next_index.get(from) orelse 1;
                next_idx = if (cur_next > 1) cur_next - 1 else 1;
            }
            try self.next_index.put(self.allocator, from, next_idx);
            try self.sendReplicationToPeer(from);
        }
    }

    fn onInstallSnapshotReq(self: *RaftNode, from: NodeId, req: raft_transport.InstallSnapshotReq) anyerror!void {
        if (req.term < self.log.currentTerm()) {
            try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                .install_snapshot_resp = .{
                    .term = self.log.currentTerm(),
                    .last_included_index = req.last_included_index,
                    .success = false,
                },
            });
            return;
        }

        if (req.term > self.log.currentTerm()) {
            try self.stepDownToTerm(req.term);
        } else if (self.role != .follower) {
            self.role = .follower;
            self.in_pre_vote = false;
            self.votes_received.clearRetainingCapacity();
            self.pending_reads.clearRetainingCapacity();
        }

        self.leader_id = req.leader_id;
        self.last_leader_contact_ns = self.clock.nowNs();
        self.resetElectionTimer();

        var ack_next_offset: u64 = if (raft_snapshot.SnapshotChunk.isChunkEnvelope(req.data)) blk: {
            const hdr_chunk = raft_snapshot.SnapshotChunk.decode(req.data) catch null;
            break :blk if (hdr_chunk) |c| c.total_bytes else req.offset + req.data.len;
        } else req.offset + req.data.len;

        if (req.last_included_index > self.applied_index and req.last_included_index > self.log.snapshotIndex()) {
            const max_bytes: u64 = self.config.max_inbound_snapshot_bytes;
            const now_ns = self.clock.nowNs();
            var decoded_snap_opt: ?RaftSnapshot = null;
            defer if (decoded_snap_opt) |s| s.deinit(self.allocator);
            var installed_sec_ver: u64 = 0;
            var installed_via_stream = false;

            if (raft_snapshot.SnapshotChunk.isChunkEnvelope(req.data)) {
                const chunk = raft_snapshot.SnapshotChunk.decode(req.data) catch {
                    self.abortInboundSnapshot();
                    try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                        .install_snapshot_resp = .{
                            .term = self.log.currentTerm(),
                            .last_included_index = req.last_included_index,
                            .success = false,
                            .next_offset = 0,
                            .done = false,
                        },
                    });
                    return;
                };
                self.snapshot_chunks_received += 1;

                if (max_bytes > 0 and chunk.total_bytes > max_bytes) {
                    self.abortInboundSnapshot();
                    try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                        .install_snapshot_resp = .{
                            .term = self.log.currentTerm(),
                            .last_included_index = req.last_included_index,
                            .success = false,
                            .next_offset = 0,
                            .done = false,
                        },
                    });
                    return;
                }

                if (chunk.chunk_index == 0 and chunk.total_chunks == 1 and chunk.done) {
                    // Single-chunk fast path: zero temp-file overhead while still verifying per-chunk CRC32C.
                    self.abortInboundSnapshot();
                    decoded_snap_opt = RaftSnapshot.decode(self.allocator, chunk.data) catch {
                        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                            .install_snapshot_resp = .{
                                .term = self.log.currentTerm(),
                                .last_included_index = req.last_included_index,
                                .success = false,
                                .next_offset = 0,
                                .done = false,
                            },
                        });
                        return;
                    };
                    ack_next_offset = chunk.total_bytes;
                } else {
                    // Multi-chunk streamed path: stages chunks into a StorageIO temp file and installs
                    // incrementally with bounded O(batch) RAM and crash-atomic marker protection.
                    if (chunk.chunk_index == 0) {
                        const need_new = if (self.inbound_snap) |*cur|
                            cur.index != req.last_included_index or
                                cur.term != req.last_included_term or
                                cur.snapshot_id != chunk.snapshot_id
                        else
                            true;
                        if (need_new) {
                            self.abortInboundSnapshot();
                            self.inbound_snap = try raft_snapshot.SnapshotStagingReceiver.init(
                                self.allocator,
                                req.last_included_index,
                                req.last_included_term,
                                chunk.snapshot_id,
                                chunk.total_bytes,
                                chunk.total_chunks,
                                max_bytes,
                                now_ns,
                                self.pe.lsm.io,
                                self.pe.lsm.dir,
                                self.config.group_id,
                            );
                        }
                    }

                    if (self.inbound_snap == null or
                        self.inbound_snap.?.index != req.last_included_index or
                        self.inbound_snap.?.term != req.last_included_term or
                        self.inbound_snap.?.snapshot_id != chunk.snapshot_id)
                    {
                        self.abortInboundSnapshot();
                        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                            .install_snapshot_resp = .{
                                .term = self.log.currentTerm(),
                                .last_included_index = req.last_included_index,
                                .success = false,
                                .next_offset = 0,
                                .done = false,
                            },
                        });
                        return;
                    }

                    const status = self.inbound_snap.?.appendChunk(chunk, now_ns) catch {
                        self.abortInboundSnapshot();
                        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                            .install_snapshot_resp = .{
                                .term = self.log.currentTerm(),
                                .last_included_index = req.last_included_index,
                                .success = false,
                                .next_offset = 0,
                                .done = false,
                            },
                        });
                        return;
                    };

                    switch (status) {
                        .need_more, .duplicate => {
                            try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                                .install_snapshot_resp = .{
                                    .term = self.log.currentTerm(),
                                    .last_included_index = req.last_included_index,
                                    .success = true,
                                    .next_offset = self.inbound_snap.?.next_offset,
                                    .done = false,
                                },
                            });
                            return;
                        },
                        .complete => {
                            const summary_or_err = self.inbound_snap.?.finishInstallScopedAtomicAndCleanup(
                                self.allocator,
                                self.pe,
                                self.rls_engine,
                                self.membership_store,
                                self.security_tracker,
                                self.boundaries_mut,
                                &self.log,
                                self.config.sync_writes,
                                self.config.shard_group_index,
                                self.config.shard_group_count,
                            );
                            self.inbound_snap = null;
                            const summary = summary_or_err catch |err| switch (err) {
                                error.CorruptSnapshot, error.CorruptSnapshotChunk, error.SnapshotChunkMismatch, error.UnexpectedEof => {
                                    try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                                        .install_snapshot_resp = .{
                                            .term = self.log.currentTerm(),
                                            .last_included_index = req.last_included_index,
                                            .success = false,
                                            .next_offset = 0,
                                            .done = false,
                                        },
                                    });
                                    return;
                                },
                                else => return err,
                            };
                            installed_sec_ver = summary.security_version;
                            installed_via_stream = true;
                            ack_next_offset = chunk.total_bytes;
                        },
                    }
                }
            } else {
                // Backwards-compatible legacy raw single-shot InstallSnapshotReq (no SnapshotChunk envelope).
                if (req.offset != 0 or !req.done or (max_bytes > 0 and req.data.len > max_bytes)) {
                    self.abortInboundSnapshot();
                    try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                        .install_snapshot_resp = .{
                            .term = self.log.currentTerm(),
                            .last_included_index = req.last_included_index,
                            .success = false,
                            .next_offset = 0,
                            .done = false,
                        },
                    });
                    return;
                }
                self.abortInboundSnapshot();
                decoded_snap_opt = try RaftSnapshot.decode(self.allocator, req.data);
                ack_next_offset = req.data.len;
            }

            if (!installed_via_stream) {
                const snap = &decoded_snap_opt.?;

                // Atomic scoped installation: commits snapshot KVs + RaftLog compaction + HardState
                // and never modifies keys owned by other Multi-Raft groups.
                try raft_snapshot.installSnapshotScopedAtomic(
                    self.allocator,
                    self.pe,
                    self.rls_engine,
                    self.membership_store,
                    self.security_tracker,
                    self.boundaries_mut,
                    &self.log,
                    snap,
                    self.config.sync_writes,
                    self.config.shard_group_index,
                    self.config.shard_group_count,
                );
                installed_sec_ver = snap.security_version;
            }

            self.applied_index = @max(self.applied_index, req.last_included_index);
            self.commit_index = @max(self.commit_index, req.last_included_index);
            if (self.config.shard_group_count <= 1 or self.config.shard_group_index == 0) {
                self.leader_security_version_observed = @max(self.leader_security_version_observed, installed_sec_ver);
            }
            self.leader_commit_observed = @max(self.leader_commit_observed, req.last_included_index);
            self.snapshots_installed += 1;

            if (self.realtime_engine) |rt| {
                try rt.onRevocation(null);
            }
        }

        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
            .install_snapshot_resp = .{
                .term = self.log.currentTerm(),
                .last_included_index = req.last_included_index,
                .success = true,
                .next_offset = ack_next_offset,
                .done = true,
            },
        });
    }

    fn onInstallSnapshotResp(self: *RaftNode, from: NodeId, resp: raft_transport.InstallSnapshotResp) anyerror!void {
        if (resp.term > self.log.currentTerm()) {
            try self.stepDownToTerm(resp.term);
            return;
        }
        if (self.role != .leader or resp.term != self.log.currentTerm()) return;
        try self.peer_last_ack_ns.put(self.allocator, from, self.clock.nowNs());
        if (!resp.success) {
            // Reset chunk progress on follower mismatch so leader restarts cleanly from offset 0.
            // Negative/rejected/stale responses MUST NOT clear eviction or re-pin `cached_snapshot`.
            _ = self.peer_snap_progress.remove(from);
            return;
        }
        // Validate same-term success against our active `cached_snapshot`
        // (`last_included_index == cached_snapshot.index` and `next_offset <= total_bytes`)
        // BEFORE clearing eviction or updating progress, so a delayed same-term success for
        // an obsolete `snapshot_index` NEVER clears eviction or triggers a fresh rebuild!
        const cs_opt = self.cached_snapshot;
        if (cs_opt) |cs| {
            if (resp.last_included_index != cs.index) return;
            if (resp.next_offset > cs.sender.total_bytes) return;
        } else {
            if (!resp.done or resp.last_included_index > self.applied_index or self.evicted_snap_peers.contains(from)) {
                return;
            }
        }
        const was_evicted = self.evicted_snap_peers.remove(from);
        if (!resp.done) {
            // Intermediate chunk ACK: advance offset monotonically from follower's exact `next_offset`
            // so duplicate/reordered ACKs can NEVER skip an un-acked chunk or falsely advance match_index.
            if (self.peer_snap_progress.getPtr(from)) |prog| {
                if (prog.index == resp.last_included_index) {
                    if (resp.next_offset <= prog.offset) {
                        return; // Stale duplicate ACK for an already-acknowledged chunk
                    }
                    const total_len: u64 = if (cs_opt) |cs|
                        (if (cs.index == prog.index and cs.term == prog.term) cs.sender.total_bytes else 0)
                    else
                        0;
                    if (total_len > 0 and resp.next_offset < total_len) {
                        prog.offset = resp.next_offset;
                        prog.chunk_len = 0;
                        prog.last_sent_ns = 0;
                        prog.last_progress_ns = self.clock.nowNs();
                        try self.sendSnapshotToPeer(from);
                    }
                }
            } else if (cs_opt) |cs| {
                // Previously evicted peer just ACKed our active `cached_snapshot`
                // chunk-0 probe with `resp.success == true`, matching `cs.index` and valid `next_offset`.
                // If `cs` is already older than `log.snapshotIndex()` (and no other active peer is pinning it),
                // immediately rebuild/send an up-to-date snapshot instead of streaming an obsolete one.
                // Otherwise re-register its active transfer from `resp.next_offset` and continue.
                if (was_evicted and cs.index < self.log.snapshotIndex() and self.peer_snap_progress.count() == 0) {
                    try self.sendSnapshotToPeer(from);
                } else if (resp.next_offset > 0 and resp.next_offset < cs.sender.total_bytes) {
                    try self.peer_snap_progress.put(self.allocator, from, .{
                        .index = cs.index,
                        .term = cs.term,
                        .offset = resp.next_offset,
                        .chunk_len = 0,
                        .last_sent_ns = 0,
                        .last_progress_ns = self.clock.nowNs(),
                    });
                    try self.sendSnapshotToPeer(from);
                }
            }
            return;
        }
        _ = self.peer_snap_progress.remove(from);
        const prev_match = self.match_index.get(from) orelse 0;
        const new_match = @max(prev_match, resp.last_included_index);
        if (resp.last_included_index > prev_match) {
            try self.match_index.put(self.allocator, from, resp.last_included_index);
        }
        try self.next_index.put(self.allocator, from, new_match + 1);
        self.advanceLeaderCommitIndex();
        if (self.log.lastIndex() > new_match) {
            self.sendReplicationToPeer(from) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => {},
            };
        }
    }

    fn onReadIndexReq(self: *RaftNode, from: NodeId, req: raft_transport.ReadIndexReq) anyerror!void {
        if (self.role != .leader) {
            try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
                .read_index_resp = .{
                    .request_id = req.request_id,
                    .ok = false,
                    .read_index = 0,
                    .leader_hint = self.leader_id,
                    .security_version = self.pe.currentSecurityVersion(),
                },
            });
            return;
        }

        self.updatePendingReads();
        if (self.config.max_cached_results > 0) {
            while (self.pending_reads.items.len >= self.config.max_cached_results) {
                const evicted = self.pending_reads.orderedRemove(0);
                if (evicted.from_peer) |peer| {
                    raft_transport.sendRpc(self.allocator, self.network, self.node_id, peer, .{
                        .read_index_resp = .{
                            .request_id = evicted.id,
                            .ok = false,
                            .read_index = 0,
                            .leader_hint = self.node_id,
                            .security_version = self.pe.currentSecurityVersion(),
                        },
                    }) catch {};
                }
            }
        }

        const read_idx = @max(self.commit_index, self.term_start_index);
        self.next_heartbeat_seq += 1;
        const hb_seq = self.next_heartbeat_seq;
        try self.pending_reads.append(self.allocator, .{
            .id = req.request_id,
            .read_index = read_idx,
            .term = self.log.currentTerm(),
            .min_hb_seq = hb_seq,
            .created_ns = self.clock.nowNs(),
            .from_peer = from,
            .quorum_confirmed = (self.peers.len == 0),
        });
        try self.sendAppendEntriesToAll();
        self.last_heartbeat_sent_ns = self.clock.nowNs();
    }

    fn onClientProposalReq(self: *RaftNode, from: NodeId, req: raft_transport.ClientProposalReq) anyerror!void {
        // Security: never append raw unvalidated peer bytes directly into the Raft log.
        // Client proposals must enter through validated leader RPCs (`proposeCommand`).
        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, from, .{
            .client_proposal_resp = .{
                .request_id = req.request_id,
                .ok = false,
                .leader_hint = self.leader_id,
                .log_index = 0,
                .revision = 0,
                .generation = 0,
                .error_code = @backingInt(ErrorCode.permission_denied),
                .payload = &.{},
            },
        });
    }

    fn sendAppendEntriesToAll(self: *RaftNode) anyerror!void {
        self.next_heartbeat_seq += 1;
        for (self.peers) |peer| {
            self.sendReplicationToPeer(peer) catch |err| switch (err) {
                error.OutOfMemory => return err,
                else => {},
            };
        }
    }

    fn sendReplicationToPeer(self: *RaftNode, peer: NodeId) anyerror!void {
        const next_idx = self.next_index.get(peer) orelse (self.log.lastIndex() + 1);
        if (next_idx <= self.log.snapshotIndex()) {
            try self.sendSnapshotToPeer(peer);
            return;
        }

        const prev_idx = if (next_idx > 1) next_idx - 1 else 0;
        const prev_term = self.log.termAt(prev_idx) orelse {
            try self.sendSnapshotToPeer(peer);
            return;
        };

        const entries = try self.log.sliceFrom(self.allocator, next_idx, self.config.max_entries_per_append);
        defer {
            for (entries) |e| e.deinit(self.allocator);
            self.allocator.free(entries);
        }

        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, peer, .{
            .append_entries_req = .{
                .term = self.log.currentTerm(),
                .leader_id = self.node_id,
                .prev_log_index = prev_idx,
                .prev_log_term = prev_term,
                .leader_commit = self.commit_index,
                .security_version = self.pe.currentSecurityVersion(),
                .heartbeat_seq = self.next_heartbeat_seq,
                .entries = entries,
            },
        });
    }

    fn sendSnapshotToPeer(self: *RaftNode, peer: NodeId) anyerror!void {
        // Ensure applied state catches up before capturing snapshot if possible
        try self.applyCommitted();

        const now = self.clock.nowNs();
        const resend_throttle_ns = self.config.heartbeat_interval_ns * 4;

        // Evict any stalled peer transfers that made zero forward ACK progress for > 60s
        try self.evictStaleSnapPeers();

        const is_evicted = self.evicted_snap_peers.contains(peer);
        if (is_evicted) {
            if (self.evicted_snap_peers.get(peer)) |last_sent| {
                if (self.cached_snapshot != null and last_sent > 0 and (now - last_sent) < snap_pin_timeout_ns) {
                    return; // Probe evicted dead peer at most once per 60s without rebuilding or re-pinning
                }
            }
        }

        const snap_idx = self.applied_index;
        const snap_term = self.log.termAt(snap_idx) orelse self.log.snapshotTerm();

        // Pin `cached_snapshot` only while at least one non-evicted peer has active
        // non-stale transfer progress! Evicted dead peers never pin `cached_snapshot` AND never
        // rebuild an existing `cached_snapshot` (sending chunk 0 of the cached snapshot with zero
        // capture/encode/disk work until the peer sends a valid `resp.success == true` ACK).
        const chunk_max: usize = @max(@as(usize, 1024), self.config.snapshot_chunk_bytes);
        const has_active_transfers = self.peer_snap_progress.count() > 0;
        const need_rebuild = if (self.cached_snapshot) |cs|
            if (is_evicted or has_active_transfers)
                false
            else
                (cs.index != snap_idx or cs.term != snap_term or cs.sender.chunk_size != chunk_max)
        else
            true;

        if (need_rebuild) {
            const snap = try raft_snapshot.captureSnapshotScoped(
                self.allocator,
                self.pe,
                self.membership_store,
                snap_idx,
                snap_term,
                self.config.shard_group_index,
                self.config.shard_group_count,
            );
            defer snap.deinit(self.allocator);
            const encoded = try snap.encode(self.allocator);
            errdefer self.allocator.free(encoded);

            const snap_id = (@as(u64, self.node_id) << 40) ^ (snap_term << 20) ^ self.next_snapshot_id;
            self.next_snapshot_id += 1;

            const sender = try raft_snapshot.SnapshotChunkSender.initAutoStaged(
                self.allocator,
                self.pe.lsm.io,
                self.pe.lsm.dir,
                self.config.group_id,
                snap_id,
                encoded,
                chunk_max,
            );
            if (self.cached_snapshot) |*old| old.sender.deinit(self.allocator);
            self.cached_snapshot = .{
                .index = snap_idx,
                .term = snap_term,
                .snapshot_id = snap_id,
                .sender = sender,
            };
            // Invalidate stale per-peer offsets when cached snapshot rolls forward
            self.peer_snap_progress.clearRetainingCapacity();
        }

        const cs = &self.cached_snapshot.?;
        var offset: u64 = 0;
        var last_progress_ns: i64 = now;

        if (!is_evicted) {
            if (self.peer_snap_progress.get(peer)) |prog| {
                if (prog.index == cs.index and prog.term == cs.term) {
                    if (prog.last_sent_ns > 0 and (now - prog.last_sent_ns) < resend_throttle_ns) {
                        return; // Avoid resending the same chunk every 40ms while in-flight
                    }
                    offset = prog.offset;
                    last_progress_ns = prog.last_progress_ns;
                }
            }
        }

        const owned_chunk = try cs.sender.readChunkAtOffset(self.allocator, offset);
        defer owned_chunk.deinit(self.allocator);

        const wire_chunk = try owned_chunk.chunk.encode(self.allocator);
        defer self.allocator.free(wire_chunk);

        if (is_evicted) {
            // Send chunk-0 probe without re-inserting into `peer_snap_progress` so dead
            // peers NEVER re-pin `cached_snapshot` or block `compactLog` until they ACK!
            try self.evicted_snap_peers.put(self.allocator, peer, now);
        } else {
            try self.peer_snap_progress.put(self.allocator, peer, .{
                .index = cs.index,
                .term = cs.term,
                .offset = owned_chunk.chunk.offset,
                .chunk_len = owned_chunk.chunk.data.len,
                .last_sent_ns = now,
                .last_progress_ns = last_progress_ns,
            });
        }

        self.snapshots_sent += 1;
        self.snapshot_chunks_sent += 1;
        try raft_transport.sendRpc(self.allocator, self.network, self.node_id, peer, .{
            .install_snapshot_req = .{
                .term = self.log.currentTerm(),
                .leader_id = self.node_id,
                .last_included_index = cs.index,
                .last_included_term = cs.term,
                .offset = owned_chunk.chunk.offset,
                .done = owned_chunk.chunk.done,
                .data = wire_chunk,
            },
        });
    }

    fn advanceLeaderCommitIndex(self: *RaftNode) void {
        if (self.role != .leader) return;
        const last_idx = self.log.lastIndex();
        const cur_term = self.log.currentTerm();
        const q = self.quorum();

        var n = last_idx;
        while (n > self.commit_index) : (n -= 1) {
            const t = self.log.termAt(n) orelse break;
            if (t != cur_term) continue;
            var count: usize = 1; // self
            for (self.peers) |peer| {
                const m = self.match_index.get(peer) orelse 0;
                if (m >= n) count += 1;
            }
            if (count >= q) {
                self.commit_index = n;
                break;
            }
        }
    }

    fn updatePendingReads(self: *RaftNode) void {
        if (self.role != .leader) return;
        const q = self.quorum();
        const now = self.clock.nowNs();
        const cur_term = self.log.currentTerm();
        var i: usize = 0;
        while (i < self.pending_reads.items.len) {
            var pr = &self.pending_reads.items[i];
            if (pr.term != cur_term or (self.config.read_index_timeout_ns > 0 and now - pr.created_ns > self.config.read_index_timeout_ns)) {
                const expired = self.pending_reads.swapRemove(i);
                if (expired.from_peer) |target| {
                    raft_transport.sendRpc(self.allocator, self.network, self.node_id, target, .{
                        .read_index_resp = .{
                            .request_id = expired.id,
                            .ok = false,
                            .read_index = 0,
                            .leader_hint = self.leader_id,
                            .security_version = self.pe.currentSecurityVersion(),
                        },
                    }) catch {};
                }
                continue;
            }
            if (!pr.quorum_confirmed) {
                var acks: usize = 1;
                for (self.peers) |peer| {
                    const seq = self.peer_hb_ack_seq.get(peer) orelse 0;
                    if (seq >= pr.min_hb_seq) acks += 1;
                }
                if (acks >= q) {
                    pr.quorum_confirmed = true;
                }
            }
            if (pr.from_peer != null and pr.quorum_confirmed and
                self.commit_index >= pr.read_index and self.applied_index >= pr.read_index)
            {
                const target = pr.from_peer.?;
                const rid = pr.id;
                const ridx = pr.read_index;
                _ = self.pending_reads.swapRemove(i);
                raft_transport.sendRpc(self.allocator, self.network, self.node_id, target, .{
                    .read_index_resp = .{
                        .request_id = rid,
                        .ok = true,
                        .read_index = ridx,
                        .leader_hint = self.node_id,
                        .security_version = self.pe.currentSecurityVersion(),
                    },
                }) catch {};
                continue;
            }
            i += 1;
        }
    }

    fn recordRemoteReadResponse(self: *RaftNode, resp: raft_transport.ReadIndexResp) Allocator.Error!void {
        if (self.config.max_cached_results == 0) return;
        if (!self.remote_read_responses.contains(resp.request_id)) {
            while (self.remote_read_responses.count() >= self.config.max_cached_results and
                self.remote_read_response_order.items.len > 0)
            {
                const old_id = self.remote_read_response_order.orderedRemove(0);
                _ = self.remote_read_responses.remove(old_id);
            }
            try self.remote_read_response_order.append(self.allocator, resp.request_id);
        }
        try self.remote_read_responses.put(self.allocator, resp.request_id, resp);
    }

    /// Deterministic State Machine `apply()`:
    /// Executes committed log entries strictly in log order, computing `revision`, `generation`,
    /// `ChangeEvent` (`0x03`), `MutationReceipt` (`0x04`), and `security_version` inside `apply()`.
    /// Coalesces WAL `fsync()` across the entire committed batch (`applied_index + 1 .. commit_index`)
    /// so applying K committed entries performs ONE durable `fsync()` before any waiter is woken
    /// (every entry is already durably fsynced in the quorum Raft log before apply).
    fn applyCommitted(self: *RaftNode) anyerror!void {
        if (self.applied_index >= self.commit_index) return;

        const start_applied = self.applied_index;
        const orig_pe_sync = self.pe.sync_wal;
        const orig_log_sync = self.log.sync_writes;
        self.pe.sync_wal = false;
        self.log.sync_writes = false;
        var synced_end = false;
        defer {
            self.pe.sync_wal = orig_pe_sync;
            self.log.sync_writes = orig_log_sync;
            if (!synced_end and self.applied_index > start_applied and (orig_pe_sync or orig_log_sync)) {
                const count: usize = @intCast(self.applied_index - start_applied);
                if (orig_pe_sync) self.pe.lsm.syncWal(count) catch {};
                if (orig_log_sync and self.log.lsm != self.pe.lsm) self.log.lsm.syncWal(count) catch {};
            }
        }

        while (self.applied_index < self.commit_index) {
            const next_idx = self.applied_index + 1;
            const entry = self.log.getEntry(next_idx) orelse break;

            switch (entry.kind) {
                .noop => {
                    self.applied_index = next_idx;
                    try self.log.setAppliedIndex(next_idx);
                },
                .command, .security_mutation, .index_admin => {
                    var dec = decodeCommand(self.allocator, entry.data) catch |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => {
                            // Deterministic malformed entry: advance applied_index so group never wedges permanently
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .invalid_argument });
                            continue;
                        },
                    };
                    defer dec.deinit();

                    const outcome_opt = self.applyDecodedCommand(dec.cmd, next_idx) catch |err| switch (err) {
                        error.IndexNotFound => {
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .not_found });
                            continue;
                        },
                        error.ArrayIndexLimitExceeded => {
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .array_index_limit_exceeded });
                            continue;
                        },
                        error.TypeMismatch => {
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .type_mismatch });
                            continue;
                        },
                        error.FrameTooLarge, error.RecordTooLarge => {
                            // Deterministic frame/record size rejection: advance applied_index cleanly instead of wedging Raft
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .record_too_large });
                            continue;
                        },
                        error.IndexIdConflict => {
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .cas_conflict });
                            continue;
                        },
                        error.InvalidIndexDef, error.InvalidPattern, error.DuplicateIndexId, error.InvalidPath, error.InvalidUtf8, error.InvalidArgument => {
                            // Deterministic semantic rejection: advance applied_index cleanly instead of wedging Raft
                            self.applied_index = next_idx;
                            try self.log.setAppliedIndex(next_idx);
                            try self.recordAppliedResult(next_idx, entry.term, .{ .err = .invalid_argument });
                            continue;
                        },
                        else => return err,
                    };
                    if (outcome_opt) |outcome| {
                        try self.recordAppliedResult(next_idx, entry.term, outcome);
                    }
                },
            }
        }

        self.pe.sync_wal = orig_pe_sync;
        self.log.sync_writes = orig_log_sync;
        if (self.applied_index > start_applied and (orig_pe_sync or orig_log_sync)) {
            const count: usize = @intCast(self.applied_index - start_applied);
            if (orig_pe_sync) {
                try self.pe.lsm.syncWal(count);
            } else if (orig_log_sync) {
                try self.log.lsm.syncWal(count);
            }
            if (orig_pe_sync and orig_log_sync and self.log.lsm != self.pe.lsm) {
                try self.log.lsm.syncWal(count);
            }
        }
        synced_end = true;

        if (self.role == .leader) {
            self.updatePendingReads();
        }
    }

    fn applyDecodedCommand(self: *RaftNode, cmd: RaftCommand, entry_idx: u64) anyerror!?MutateOutcome {
        switch (cmd) {
            .mutate => |m| {
                // Multi-Raft exact schema determinism — wait for Group 0 if lagging, and
                // validate strictly against the immutable schema snapshot for exact `min_schema_version`
                // (including explicit version `0`, which represents an empty dynamic schema rule set).
                // Propagates `error.SchemaVersionLagging` AND `error.SchemaVersionEvicted` without
                // advancing `applied_index` so lagging/evicted replicas fail-stop cleanly!
                const exact_ver: ?u64 = if (m.has_exact_schema_version or m.min_schema_version > 0)
                    m.min_schema_version
                else
                    null;
                if (exact_ver) |v| {
                    if (v > 0 and self.pe.currentSchemaVersion() < v) {
                        return error.SchemaVersionLagging;
                    }
                }
                // Always authorize against live sequential staged state & current security_version.
                const outcome = try self.pe.mutateWithSchemaVersion(m.env, m.auth, exact_ver);
                self.applied_index = entry_idx;
                try self.log.setAppliedIndex(entry_idx);
                return outcome;
            },
            .delete_subtree => |d| {
                const outcome = try self.pe.deleteSubtree(
                    d.prefix_path,
                    d.client_id,
                    d.mutation_id,
                    d.base_revision,
                    d.auth,
                );
                self.applied_index = entry_idx;
                try self.log.setAppliedIndex(entry_idx);
                return outcome;
            },
            .grant_membership => |g| {
                const cur_ver: u64 = if (self.security_tracker) |st|
                    st.currentVersion()
                else if (self.membership_store) |ms|
                    ms.currentVersion()
                else
                    1;
                const new_ver = cur_ver + 1;

                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();

                const member_key = try encodeAclMemberStorageKey(self.allocator, self.config.group_id, g.org_id, g.uid);
                defer self.allocator.free(member_key);
                const member_val = try self.allocator.alloc(u8, 1 + g.role.len);
                defer self.allocator.free(member_val);
                member_val[0] = 1;
                if (g.role.len > 0) @memcpy(member_val[1..], g.role);
                try wb.put(member_key, member_val);

                if (self.membership_store != null or self.security_tracker != null) {
                    try self.stageSecurityVersion(&wb, g.partition_id, new_ver);
                }
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                if (self.membership_store) |ms| {
                    const rev_ev = try ms.grantMembership(g.org_id, g.uid, g.role);
                    if (self.realtime_engine) |rt| {
                        try rt.onRevocation(rev_ev);
                    }
                } else if (self.security_tracker) |st| {
                    st.setVersion(new_ver);
                }
                return null;
            },
            .revoke_membership => |r| {
                const will_bump = if (self.membership_store) |ms|
                    ms.hasMembership(r.org_id, r.uid)
                else
                    (self.security_tracker != null);
                const cur_ver: u64 = if (self.security_tracker) |st|
                    st.currentVersion()
                else if (self.membership_store) |ms|
                    ms.currentVersion()
                else
                    1;
                const new_ver = if (will_bump) cur_ver + 1 else cur_ver;

                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();

                const member_key = try encodeAclMemberStorageKey(self.allocator, self.config.group_id, r.org_id, r.uid);
                defer self.allocator.free(member_key);
                try wb.put(member_key, &.{0});

                if (will_bump) {
                    try self.stageSecurityVersion(&wb, r.partition_id, new_ver);
                }
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                if (self.membership_store) |ms| {
                    const rev_ev = try ms.revokeMembership(r.org_id, r.uid);
                    if (self.realtime_engine) |rt| {
                        try rt.onRevocation(rev_ev);
                    }
                } else if (self.security_tracker) |st| {
                    st.setVersion(new_ver);
                }
                return null;
            },
            .register_policy => |rp| {
                // Compile/validate policy before committing durable state
                var compiled = try security.CompiledPolicy.compile(self.allocator, rp.policy);
                compiled.deinit(self.allocator);

                const cur_ver: u64 = if (self.security_tracker) |st|
                    st.currentVersion()
                else if (self.membership_store) |ms|
                    ms.currentVersion()
                else
                    1;
                const new_ver = cur_ver + 1;

                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();

                const pol_key = try encodeRlsPolicyStorageKey(self.allocator, self.config.group_id, rp.policy.pattern);
                defer self.allocator.free(pol_key);
                const pol_val = try encodeRawPolicyValue(self.allocator, rp.policy);
                defer self.allocator.free(pol_val);
                try wb.put(pol_key, pol_val);

                if (self.membership_store != null or self.security_tracker != null) {
                    try self.stageSecurityVersion(&wb, rp.partition_id, new_ver);
                }
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                if (self.rls_engine) |rls| {
                    try rls.registerPolicy(rp.policy);
                }
                if (self.membership_store) |ms| {
                    const rev_ev = try ms.recordRuleUpdate(rp.policy.pattern);
                    if (self.realtime_engine) |rt| {
                        try rt.onRevocation(rev_ev);
                    }
                } else if (self.security_tracker) |st| {
                    st.setVersion(new_ver);
                }
                return null;
            },
            .add_index => |raw_def| {
                if (raw_def.id != 0 and raw_def.name.len == 0) {
                    return error.InvalidIndexDef;
                }
                {
                    var check_def = raw_def;
                    if (check_def.id == 0) {
                        check_def.id = 1;
                        if (check_def.name.len == 0) check_def.name = "idx_auto";
                    }
                    try partition.IndexManager.validateDef(check_def);
                }

                var def = raw_def;
                var auto_name_buf: ?[]u8 = null;
                defer if (auto_name_buf) |nb| self.allocator.free(nb);
                var already_exists = false;

                if (def.id == 0) {
                    // Deterministic idempotency & auto-ID allocation strictly INSIDE Raft apply
                    if (self.pe.index_mgr.findMatchingIndex(def)) |matched| {
                        def = matched;
                        already_exists = true;
                    } else {
                        def.id = self.pe.index_mgr.nextAutoIndexId();
                        if (def.name.len == 0) {
                            auto_name_buf = try std.fmt.allocPrint(self.allocator, "idx_{d}", .{def.id});
                            def.name = auto_name_buf.?;
                        }
                    }
                } else if (self.pe.index_mgr.getIndex(def.id)) |existing| {
                    if (indexDefsCanonicalEqual(existing, def)) {
                        already_exists = true;
                    } else {
                        return error.IndexIdConflict;
                    }
                }

                if (!already_exists) {
                    try partition.IndexManager.validateDef(def);
                }

                if (!already_exists and def.state == .ready and def.kind != .fulltext and def.kind != .vector) {
                    // Chunked WAL-safe backfill BEFORE committing catalog metadata & applied_index.
                    _ = try self.pe.backfillIndex(def);
                }

                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();

                if (!already_exists) {
                    const idx_key = try encodeIndexDefStorageKey(self.allocator, self.config.group_id, def.id);
                    defer self.allocator.free(idx_key);
                    const idx_val = try encodeIndexDefValue(self.allocator, def);
                    defer self.allocator.free(idx_val);
                    try wb.put(idx_key, idx_val);
                    try self.pe.index_mgr.stageIndexDef(&wb, def);
                }
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                if (!already_exists) {
                    self.pe.index_mgr.addIndex(def) catch |err| switch (err) {
                        error.DuplicateIndexId => {},
                        else => return err,
                    };
                    if ((def.kind == .fulltext or def.kind == .vector) and def.state == .ready) {
                        _ = try self.pe.backfillIndex(def);
                    }
                }
                return null;
            },
            .set_index_state => |s| {
                const existing_def = self.pe.index_mgr.getIndex(s.index_id) orelse {
                    return error.IndexNotFound;
                };

                var updated_def = existing_def;
                updated_def.state = s.state;
                if (s.state == .ready and existing_def.state != .ready) {
                    // Skip redundant synchronous full backfill inside Raft apply if
                    // `OnlineIndexBuilder` has already completed building this index locally.
                    const online_done = try self.pe.isIndexOnlineBuildComplete(updated_def, s.partition_id);
                    if (!online_done) {
                        // Chunked WAL-safe fallback backfill BEFORE promoting index state to `.ready`.
                        _ = try self.pe.backfillIndex(updated_def);
                    }
                }

                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();

                const meta_name = try std.fmt.allocPrint(self.allocator, "index_state:{d}", .{s.index_id});
                defer self.allocator.free(meta_name);
                const part_state_key = try storage_codec.encodeMetaKey(self.allocator, s.partition_id, meta_name);
                defer self.allocator.free(part_state_key);
                const raft_state_key = try encodeIndexStateStorageKey(self.allocator, self.config.group_id, s.index_id);
                defer self.allocator.free(raft_state_key);

                const state_val = [1]u8{@backingInt(s.state)};
                try wb.put(part_state_key, &state_val);
                try wb.put(raft_state_key, &state_val);

                try self.pe.index_mgr.stageIndexDef(&wb, updated_def);

                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                try self.pe.index_mgr.setIndexState(s.index_id, s.state);
                return null;
            },
            .register_boundary => |rb| {
                // Validate syntax BEFORE staging to LSM so a corrupt boundary is never persisted
                {
                    var check_reg = model.BoundaryRegistry.init(self.allocator);
                    defer check_reg.deinit();
                    try check_reg.addRule(
                        rb.pattern,
                        rb.partition_source,
                        rb.partition_is_literal,
                        rb.bucket_var,
                        rb.bucket_count,
                    );
                }
                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();
                try partition.SecurityCatalog.stageBoundary(
                    self.allocator,
                    &wb,
                    rb.pattern,
                    rb.partition_source,
                    rb.partition_is_literal,
                    rb.bucket_var,
                    rb.bucket_count,
                );
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                if (self.boundaries_mut) |breg| {
                    try breg.addOrReplaceRule(
                        rb.pattern,
                        rb.partition_source,
                        rb.partition_is_literal,
                        rb.bucket_var,
                        rb.bucket_count,
                    );
                }
                return null;
            },
            .drop_index => |di| {
                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();
                const idx_key = try encodeIndexDefStorageKey(self.allocator, self.config.group_id, di.index_id);
                defer self.allocator.free(idx_key);
                try wb.delete(idx_key);
                try self.pe.index_mgr.stageDeleteIndexDef(&wb, di.index_id);

                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                _ = self.pe.index_mgr.removeIndex(di.index_id);
                _ = self.pe.syncBuiltInFulltextIndex() catch {};
                return null;
            },
            .put_schema => |rule| {
                if (rule.collection_pattern.len == 0) return error.InvalidPattern;
                const next_ver = self.pe.currentSchemaVersion() + 1;
                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();
                try PartitionEngine.stageSchemaRule(self.allocator, &wb, rule);
                try PartitionEngine.stageSchemaVersion(self.allocator, &wb, next_ver);
                try self.pe.stageSchemaHistoryForPut(&wb, next_ver, rule);
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                try self.pe.applySchemaRuleInMemory(rule);
                self.pe.setSchemaVersionInMemory(next_ver);
                try self.pe.recordSchemaSnapshotInMemory(next_ver);
                return null;
            },
            .delete_schema => |ds| {
                if (ds.collection_pattern.len == 0) return error.InvalidPattern;
                const next_ver = self.pe.currentSchemaVersion() + 1;
                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();
                try PartitionEngine.stageDeleteSchemaRule(self.allocator, &wb, ds.collection_pattern);
                try PartitionEngine.stageSchemaVersion(self.allocator, &wb, next_ver);
                try self.pe.stageSchemaHistoryForDelete(&wb, next_ver, ds.collection_pattern);
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;

                _ = self.pe.removeSchemaRuleInMemory(ds.collection_pattern);
                self.pe.setSchemaVersionInMemory(next_ver);
                try self.pe.recordSchemaSnapshotInMemory(next_ver);
                return null;
            },
            .advance_gc_floor => |ag| {
                if (ag.partition_id.len == 0) return error.InvalidArgument;
                const cur_floor = try self.pe.gcFloorRevision(ag.partition_id, null);
                const cur_rev = try self.pe.currentRevision(ag.partition_id, null);
                const clamped_target = @min(ag.new_gc_floor, cur_rev);
                const eff_floor = @max(cur_floor, clamped_target);

                // J1: Always use deterministic command-encoded bounds (or compile-time defaults)
                // rather than local `self.config.gc_receipt_sweep_*` so ALL replicas execute the
                // EXACT same receipt deletions at the same Raft log index!
                const eff_max_count: usize = if (ag.max_sweep_receipts > 0)
                    ag.max_sweep_receipts
                else
                    default_replicated_receipt_sweep_max_count;
                const eff_max_bytes: usize = if (ag.max_sweep_bytes > 0)
                    ag.max_sweep_bytes
                else
                    default_replicated_receipt_sweep_max_bytes;

                var wb = storage.WriteBatch.init(self.allocator);
                defer wb.deinit();
                var has_more = false;
                if (eff_floor > 0) {
                    // Deterministically sweep expired 0x04 receipts (revision <= eff_floor)
                    // bounded per commit so a single Raft apply NEVER exceeds the 32 MiB WAL frame limit.
                    // ALWAYS publish `gc_floor = eff_floor` and `receipt_sweep_pending` in the SAME
                    // atomic WriteBatch as `stageAppliedIndexUpdate`.
                    const sweep_res = try partition.Receipts.stageSweepUpToFloorBounded(
                        self.allocator,
                        self.pe.lsm,
                        &wb,
                        ag.partition_id,
                        eff_floor,
                        eff_max_count,
                        eff_max_bytes,
                    );
                    has_more = sweep_res.has_more;
                }
                if (eff_floor > cur_floor) {
                    try partition.ChangeJournal.writeGcFloorToBatch(self.allocator, &wb, ag.partition_id, eff_floor);
                }
                const pending_key = try storage_codec.encodeMetaKey(self.allocator, ag.partition_id, receipt_sweep_pending_meta_key);
                defer self.allocator.free(pending_key);
                if (has_more) {
                    try wb.put(pending_key, "1");
                } else {
                    try wb.delete(pending_key);
                }
                const next_hs = try self.log.stageAppliedIndexUpdate(&wb, entry_idx);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.config.sync_writes);
                self.log.commitStagedHardState(next_hs);
                self.applied_index = entry_idx;
                return null;
            },
        }
    }

    fn stageSecurityVersion(self: *RaftNode, wb: *storage.WriteBatch, partition_id: []const u8, ver: u64) Allocator.Error!void {
        const key_p = try storage_codec.encodeMetaKey(
            self.allocator,
            partition_id,
            partition.change_journal.security_version_meta_key,
        );
        defer self.allocator.free(key_p);
        const key_g = try storage_codec.encodeMetaKey(
            self.allocator,
            self.config.group_id,
            partition.change_journal.security_version_meta_key,
        );
        defer self.allocator.free(key_g);

        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, ver, .big);
        try wb.put(key_p, &buf);
        try wb.put(key_g, &buf);
    }

    fn reloadDurableStateMachineMeta(self: *RaftNode) anyerror!void {
        // 1. Reload persisted IndexDefs
        {
            const start_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, index_def_meta_prefix);
            defer self.allocator.free(start_k);
            const end_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, index_def_meta_prefix_end);
            defer self.allocator.free(end_k);

            var it = try self.pe.lsm.iterator(start_k, end_k, null);
            defer it.deinit();
            while (try it.next()) |kv| {
                var arena = std.heap.ArenaAllocator.init(self.allocator);
                defer arena.deinit();
                const def = decodeIndexDefValue(arena.allocator(), kv.value) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        std.log.warn("zdb: skipping corrupt persisted raft index catalog entry: {s}", .{@errorName(err)});
                        continue;
                    },
                };
                self.pe.index_mgr.addIndex(def) catch |err| switch (err) {
                    error.DuplicateIndexId => {},
                    error.InvalidIndexDef => {
                        std.log.warn("zdb: skipping invalid persisted raft index catalog entry id={d} name='{s}'", .{ def.id, def.name });
                    },
                    else => return err,
                };
            }
        }

        // 2. Reload persisted IndexStates
        {
            const start_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, index_state_meta_prefix);
            defer self.allocator.free(start_k);
            const end_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, index_state_meta_prefix_end);
            defer self.allocator.free(end_k);

            var it = try self.pe.lsm.iterator(start_k, end_k, null);
            defer it.deinit();
            while (try it.next()) |kv| {
                if (kv.value.len < 1) continue;
                const idx_id = try decodeIndexStateKeyId(self.allocator, kv.key);
                const state = std.enums.fromInt(IndexState, kv.value[0]) orelse continue;
                self.pe.index_mgr.setIndexState(idx_id, state) catch |err| switch (err) {
                    error.IndexNotFound => {},
                };
            }
        }

        // 3. Reload persisted RLS policies
        if (self.rls_engine) |rls| {
            const start_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, rls_policy_meta_prefix);
            defer self.allocator.free(start_k);
            const end_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, rls_policy_meta_prefix_end);
            defer self.allocator.free(end_k);

            var it = try self.pe.lsm.iterator(start_k, end_k, null);
            defer it.deinit();
            while (try it.next()) |kv| {
                var arena = std.heap.ArenaAllocator.init(self.allocator);
                defer arena.deinit();
                const policy = try decodeRawPolicyValue(arena.allocator(), kv.value);
                try rls.registerPolicy(policy);
            }
        }

        // 4. Reload persisted ACL memberships & synchronize SecurityVersionTracker
        const saved_ver: u64 = if (self.security_tracker) |st| st.currentVersion() else 1;
        if (self.membership_store) |ms| {
            const start_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, acl_member_meta_prefix);
            defer self.allocator.free(start_k);
            const end_k = try encodeMetaRangeBound(self.allocator, self.config.group_id, acl_member_meta_prefix_end);
            defer self.allocator.free(end_k);

            var it = try self.pe.lsm.iterator(start_k, end_k, null);
            defer it.deinit();
            while (try it.next()) |kv| {
                if (kv.value.len == 0) continue;
                const parsed = try decodeAclMemberStorageKey(self.allocator, kv.key);
                defer {
                    self.allocator.free(parsed.org_id);
                    self.allocator.free(parsed.uid);
                }
                if (kv.value[0] == 1) {
                    _ = try ms.grantMembership(parsed.org_id, parsed.uid, kv.value[1..]);
                } else if (kv.value[0] == 0) {
                    _ = try ms.revokeMembership(parsed.org_id, parsed.uid);
                }
            }
            const drained = try ms.drainEvents(self.allocator);
            for (drained) |ev| ev.deinit(self.allocator);
            self.allocator.free(drained);
        }

        if (self.security_tracker) |st| {
            const persisted_sec = try self.pe.readMetaU64(
                self.config.group_id,
                partition.change_journal.security_version_meta_key,
                0,
                null,
            );
            st.setVersion(@max(saved_ver, persisted_sec));
        }

        // 5. Reload persisted SchemaRegistry rules and schema_version from 0x05 catalog
        try self.pe.loadPersistedSchemas();

        // 6. Ensure built-in fulltext & vector indexes are synchronized on startup (write/init path)
        if (self.pe.auto_fulltext_enabled and self.pe.fulltext_index == null and self.pe.hasActiveFulltextDef()) {
            _ = try self.pe.backfillBuiltInFulltextAllPartitions();
        }
        if (self.pe.auto_vector_enabled and self.pe.vector_index == null and self.pe.hasActiveVectorDef()) {
            _ = try self.pe.backfillBuiltInVectorAllPartitions();
        }
    }

    fn recordAppliedResult(self: *RaftNode, index: u64, term: u64, outcome: MutateOutcome) Allocator.Error!void {
        if (self.config.max_cached_results == 0) {
            outcome.deinit(self.allocator);
            return;
        }
        if (self.applied_results.fetchRemove(index)) |old| {
            old.value.outcome.deinit(self.allocator);
        }
        try self.applied_results.put(self.allocator, index, .{
            .term = term,
            .outcome = outcome,
        });
        try self.applied_result_order.append(self.allocator, index);

        while (self.applied_results.count() > self.config.max_cached_results and
            self.applied_result_head < self.applied_result_order.items.len)
        {
            const old_idx = self.applied_result_order.items[self.applied_result_head];
            self.applied_result_head += 1;
            if (self.applied_results.fetchRemove(old_idx)) |kv| {
                kv.value.outcome.deinit(self.allocator);
            }
        }
        if (self.applied_result_head > self.config.max_cached_results and
            self.applied_result_head * 2 >= self.applied_result_order.items.len)
        {
            const rem = self.applied_result_order.items.len - self.applied_result_head;
            std.mem.copyForwards(
                u64,
                self.applied_result_order.items[0..rem],
                self.applied_result_order.items[self.applied_result_head..],
            );
            self.applied_result_order.shrinkRetainingCapacity(rem);
            self.applied_result_head = 0;
        }
    }
};

fn indexDefsCanonicalEqual(a: IndexDef, b: IndexDef) bool {
    if (a.kind != b.kind) return false;
    if (a.collection_group != b.collection_group) return false;
    if (!std.mem.eql(u8, a.collection_pattern, b.collection_pattern)) return false;
    if (a.fields.len != b.fields.len) return false;
    for (a.fields, b.fields) |af, bf| {
        if (!std.mem.eql(u8, af.name, bf.name) or af.direction != bf.direction) return false;
    }
    if (a.kind == .vector) {
        if (a.vector_dims != b.vector_dims or
            a.vector_metric != b.vector_metric or
            a.vector_m != b.vector_m or
            a.vector_ef_construction != b.vector_ef_construction) return false;
    }
    if (a.kind == .array_contains) {
        if (a.max_array_index_elements != b.max_array_index_elements) return false;
    }
    if (a.kind == .geo) {
        if (a.geo_curve != b.geo_curve or a.geo_min_level != b.geo_min_level or a.geo_max_level != b.geo_max_level) return false;
    }
    return true;
}

fn encodeMetaRangeBound(allocator: Allocator, group_id: []const u8, meta_prefix: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
    try storage_codec.encodeBytes(&buf, allocator, group_id);
    try storage_codec.encodeBytesNoTerm(&buf, allocator, meta_prefix);
    return buf.toOwnedSlice(allocator);
}

fn encodeAclMemberStorageKey(allocator: Allocator, group_id: []const u8, org_id: []const u8, uid: []const u8) Allocator.Error![]u8 {
    var meta: std.ArrayList(u8) = .empty;
    defer meta.deinit(allocator);
    try meta.appendSlice(allocator, acl_member_meta_prefix);
    try storage_codec.encodeBytes(&meta, allocator, org_id);
    try storage_codec.encodeBytes(&meta, allocator, uid);
    return storage_codec.encodeMetaKey(allocator, group_id, meta.items);
}

fn decodeAclMemberStorageKey(allocator: Allocator, key: []const u8) !struct { org_id: []u8, uid: []u8 } {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.meta)) return error.CorruptRaftState;
    var pos: usize = 1;
    const gid = try storage_codec.decodeBytes(key, &pos, allocator);
    allocator.free(gid);
    const meta = try storage_codec.decodeBytes(key, &pos, allocator);
    defer allocator.free(meta);
    if (!std.mem.startsWith(u8, meta, acl_member_meta_prefix)) return error.CorruptRaftState;
    var mpos: usize = acl_member_meta_prefix.len;
    const org_id = try storage_codec.decodeBytes(meta, &mpos, allocator);
    errdefer allocator.free(org_id);
    const uid = try storage_codec.decodeBytes(meta, &mpos, allocator);
    return .{ .org_id = org_id, .uid = uid };
}

fn encodeRlsPolicyStorageKey(allocator: Allocator, group_id: []const u8, pattern: []const u8) Allocator.Error![]u8 {
    var meta: std.ArrayList(u8) = .empty;
    defer meta.deinit(allocator);
    try meta.appendSlice(allocator, rls_policy_meta_prefix);
    try meta.appendSlice(allocator, pattern);
    return storage_codec.encodeMetaKey(allocator, group_id, meta.items);
}

fn encodeRawPolicyValue(allocator: Allocator, policy: RawPolicy) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try wire.writeBytes(&buf, allocator, policy.pattern);
    try writeOptBytes(&buf, allocator, policy.can_get);
    try writeOptBytes(&buf, allocator, policy.can_list);
    try writeOptBytes(&buf, allocator, policy.can_create);
    try writeOptBytes(&buf, allocator, policy.can_update);
    try writeOptBytes(&buf, allocator, policy.can_delete);
    return buf.toOwnedSlice(allocator);
}

fn decodeRawPolicyValue(alloc: Allocator, bytes: []const u8) !RawPolicy {
    var pos: usize = 0;
    const pat = try wire.readBytesDup(bytes, &pos, alloc);
    const cg = try readOptBytes(alloc, bytes, &pos);
    const cl = try readOptBytes(alloc, bytes, &pos);
    const cc = try readOptBytes(alloc, bytes, &pos);
    const cu = try readOptBytes(alloc, bytes, &pos);
    const cd = try readOptBytes(alloc, bytes, &pos);
    if (pos != bytes.len) return error.InvalidEncoding;
    return .{
        .pattern = pat,
        .can_get = cg,
        .can_list = cl,
        .can_create = cc,
        .can_update = cu,
        .can_delete = cd,
    };
}

fn encodeIndexDefStorageKey(allocator: Allocator, group_id: []const u8, index_id: u32) Allocator.Error![]u8 {
    var meta: [index_def_meta_prefix.len + 4]u8 = undefined;
    @memcpy(meta[0..index_def_meta_prefix.len], index_def_meta_prefix);
    std.mem.writeInt(u32, meta[index_def_meta_prefix.len..][0..4], index_id, .big);
    return storage_codec.encodeMetaKey(allocator, group_id, &meta);
}

fn encodeIndexStateStorageKey(allocator: Allocator, group_id: []const u8, index_id: u32) Allocator.Error![]u8 {
    var meta: [index_state_meta_prefix.len + 4]u8 = undefined;
    @memcpy(meta[0..index_state_meta_prefix.len], index_state_meta_prefix);
    std.mem.writeInt(u32, meta[index_state_meta_prefix.len..][0..4], index_id, .big);
    return storage_codec.encodeMetaKey(allocator, group_id, &meta);
}

fn decodeIndexStateKeyId(allocator: Allocator, key: []const u8) !u32 {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.meta)) return error.CorruptRaftState;
    var pos: usize = 1;
    const gid = try storage_codec.decodeBytes(key, &pos, allocator);
    allocator.free(gid);
    const meta = try storage_codec.decodeBytes(key, &pos, allocator);
    defer allocator.free(meta);
    if (meta.len != index_state_meta_prefix.len + 4 or !std.mem.startsWith(u8, meta, index_state_meta_prefix)) {
        return error.CorruptRaftState;
    }
    return std.mem.readInt(u32, meta[index_state_meta_prefix.len..][0..4], .big);
}

fn encodeIndexDefValue(allocator: Allocator, def: IndexDef) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try wire.writeU32Le(&buf, allocator, def.id);
    try wire.writeBytes(&buf, allocator, def.name);
    try wire.writeBytes(&buf, allocator, def.collection_pattern);
    try buf.append(allocator, @backingInt(def.kind));
    try buf.append(allocator, @backingInt(def.state));
    try wire.writeU32Le(&buf, allocator, @intCast(def.max_array_index_elements));
    try wire.writeU32Le(&buf, allocator, @intCast(def.fields.len));
    for (def.fields) |f| {
        try wire.writeBytes(&buf, allocator, f.name);
        try buf.append(allocator, @backingInt(f.direction));
    }
    if (def.kind == .vector) {
        try wire.writeU32Le(&buf, allocator, def.vector_dims);
        try buf.append(allocator, @backingInt(def.vector_metric));
        try wire.writeU16Le(&buf, allocator, def.vector_m);
        try wire.writeU16Le(&buf, allocator, def.vector_ef_construction);
    }
    if (def.kind == .geo or def.collection_group) {
        var v3_flags: u8 = 0;
        if (def.kind == .geo) v3_flags |= 0x02;
        if (def.collection_group) v3_flags |= 0x04;
        try buf.append(allocator, v3_flags);
        if (def.kind == .geo) {
            try buf.appendSlice(allocator, &.{ @backingInt(def.geo_curve), def.geo_min_level, def.geo_max_level });
        }
    }
    return buf.toOwnedSlice(allocator);
}

fn decodeIndexDefValue(alloc: Allocator, bytes: []const u8) !IndexDef {
    var pos: usize = 0;
    const id = try wire.readU32Le(bytes, &pos);
    const name = try wire.readBytesDup(bytes, &pos, alloc);
    const pat = try wire.readBytesDup(bytes, &pos, alloc);
    if (pos + 2 > bytes.len) return error.UnexpectedEof;
    const kind = std.enums.fromInt(IndexKind, bytes[pos]) orelse return error.InvalidEncoding;
    const state = std.enums.fromInt(IndexState, bytes[pos + 1]) orelse return error.InvalidEncoding;
    pos += 2;
    const max_arr = try wire.readU32Le(bytes, &pos);
    const fcount = try wire.readU32Le(bytes, &pos);
    const fields = try alloc.alloc(IndexField, fcount);
    for (0..fcount) |i| {
        const fname = try wire.readBytesDup(bytes, &pos, alloc);
        if (pos >= bytes.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, bytes[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        fields[i] = .{ .name = fname, .direction = dir };
    }
    var vector_dims: u32 = 0;
    var vector_metric: model.VectorMetric = .cosine;
    var vector_m: u16 = model.default_vector_m;
    var vector_ef_c: u16 = model.default_vector_ef_construction;
    var geo_curve: model.GeoCurve = .hilbert64;
    var geo_min_level: u8 = model.default_geo_min_level;
    var geo_max_level: u8 = model.default_geo_max_level;
    var collection_group: bool = false;
    if (kind == .vector and pos < bytes.len) {
        vector_dims = try wire.readU32Le(bytes, &pos);
        if (pos >= bytes.len) return error.UnexpectedEof;
        vector_metric = std.enums.fromInt(model.VectorMetric, bytes[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        vector_m = try wire.readU16Le(bytes, &pos);
        vector_ef_c = try wire.readU16Le(bytes, &pos);
    }
    if (pos < bytes.len) {
        const v3_flags = bytes[pos];
        pos += 1;
        collection_group = (v3_flags & 0x04) != 0;
        if ((v3_flags & 0x02) != 0) {
            if (pos + 3 > bytes.len) return error.UnexpectedEof;
            geo_curve = std.enums.fromInt(model.GeoCurve, bytes[pos]) orelse return error.InvalidEncoding;
            geo_min_level = bytes[pos + 1];
            geo_max_level = bytes[pos + 2];
            pos += 3;
        }
    }
    if (pos != bytes.len) return error.InvalidEncoding;
    return .{
        .id = id,
        .name = name,
        .collection_pattern = pat,
        .kind = kind,
        .fields = fields,
        .state = state,
        .max_array_index_elements = max_arr,
        .vector_dims = vector_dims,
        .vector_metric = vector_metric,
        .vector_m = vector_m,
        .vector_ef_construction = vector_ef_c,
        .geo_curve = geo_curve,
        .geo_min_level = geo_min_level,
        .geo_max_level = geo_max_level,
        .collection_group = collection_group,
    };
}

// --- Deterministic Command Serialization Helpers ---

fn encodeFullMutationEnvelope(buf: *std.ArrayList(u8), allocator: Allocator, env: MutationEnvelope) Allocator.Error!void {
    try wire.encodeMutationEnvelope(buf, allocator, env);
    if (env.tx) |tx| {
        try buf.append(allocator, 1);
        try wire.writeBytes(buf, allocator, tx.partition_id);
        try wire.writeU32Le(buf, allocator, @intCast(tx.read_set.len));
        for (tx.read_set) |rs| {
            try wire.writeBytes(buf, allocator, rs.path.bytes);
            try wire.writeU64Le(buf, allocator, rs.expected_revision);
            try wire.writeU64Le(buf, allocator, rs.expected_generation);
        }
        try wire.writeU32Le(buf, allocator, @intCast(tx.range_reads.len));
        for (tx.range_reads) |rr| {
            try wire.writeU32Le(buf, allocator, rr.index_id);
            try wire.writeBytes(buf, allocator, rr.start_key);
            try wire.writeBytes(buf, allocator, rr.end_key);
            try wire.writeU64Le(buf, allocator, rr.snapshot_revision);
        }
        try wire.writeU32Le(buf, allocator, @intCast(tx.ops.len));
        for (tx.ops) |op| {
            try buf.append(allocator, @backingInt(op.op));
            try wire.writeBytes(buf, allocator, op.path.bytes);
            if (op.record_generation) |g| {
                try buf.append(allocator, 1);
                try wire.writeU64Le(buf, allocator, g);
            } else {
                try buf.append(allocator, 0);
            }
            try wire.encodeValue(buf, allocator, op.payload);
            try wire.writeU64Le(buf, allocator, op.cas_expected_revision);
            try wire.writeU64Le(buf, allocator, op.cas_expected_generation);
        }
    } else {
        try buf.append(allocator, 0);
    }
}

fn decodeFullMutationEnvelope(alloc: Allocator, bytes: []const u8, pos: *usize) !MutationEnvelope {
    const cid = try wire.readBytesDup(bytes, pos, alloc);
    const mid = try wire.readBytesDup(bytes, pos, alloc);
    const base_rev = try wire.readU64Le(bytes, pos);
    if (pos.* >= bytes.len) return error.UnexpectedEof;
    const has_gen = bytes[pos.*];
    pos.* += 1;
    const rec_gen: ?u64 = if (has_gen == 1) try wire.readU64Le(bytes, pos) else null;
    if (pos.* >= bytes.len) return error.UnexpectedEof;
    const op = std.enums.fromInt(MutationOp, bytes[pos.*]) orelse return error.InvalidEncoding;
    pos.* += 1;
    const path_bytes = try wire.readBytesDup(bytes, pos, alloc);
    const path = Path.parse(path_bytes) catch return error.InvalidPath;
    const payload = try wire.decodeValue(bytes, pos, alloc);
    const cas_rev = try wire.readU64Le(bytes, pos);
    const cas_gen = try wire.readU64Le(bytes, pos);

    if (pos.* >= bytes.len) return error.UnexpectedEof;
    const has_tx = bytes[pos.*];
    pos.* += 1;
    var tx_opt: ?TxPayload = null;
    if (has_tx == 1) {
        const part_id = try wire.readBytesDup(bytes, pos, alloc);
        const rs_len = try wire.readU32Le(bytes, pos);
        const rs = try alloc.alloc(ReadSetEntry, rs_len);
        for (0..rs_len) |i| {
            const rp_bytes = try wire.readBytesDup(bytes, pos, alloc);
            const rp = Path.parse(rp_bytes) catch return error.InvalidPath;
            const erev = try wire.readU64Le(bytes, pos);
            const egen = try wire.readU64Le(bytes, pos);
            rs[i] = .{ .path = rp, .expected_revision = erev, .expected_generation = egen };
        }
        const rr_len = try wire.readU32Le(bytes, pos);
        const rr = try alloc.alloc(RangeReadEntry, rr_len);
        for (0..rr_len) |i| {
            const iid = try wire.readU32Le(bytes, pos);
            const sk = try wire.readBytesDup(bytes, pos, alloc);
            const ek = try wire.readBytesDup(bytes, pos, alloc);
            const srev = try wire.readU64Le(bytes, pos);
            rr[i] = .{ .index_id = iid, .start_key = sk, .end_key = ek, .snapshot_revision = srev };
        }
        const ops_len = try wire.readU32Le(bytes, pos);
        const ops = try alloc.alloc(TxSubOp, ops_len);
        for (0..ops_len) |i| {
            if (pos.* >= bytes.len) return error.UnexpectedEof;
            const sop = std.enums.fromInt(MutationOp, bytes[pos.*]) orelse return error.InvalidEncoding;
            pos.* += 1;
            const sp_bytes = try wire.readBytesDup(bytes, pos, alloc);
            const sp = Path.parse(sp_bytes) catch return error.InvalidPath;
            if (pos.* >= bytes.len) return error.UnexpectedEof;
            const sg_flag = bytes[pos.*];
            pos.* += 1;
            const sg: ?u64 = if (sg_flag == 1) try wire.readU64Le(bytes, pos) else null;
            const spay = try wire.decodeValue(bytes, pos, alloc);
            const screv = try wire.readU64Le(bytes, pos);
            const scgen = try wire.readU64Le(bytes, pos);
            ops[i] = .{
                .op = sop,
                .path = sp,
                .record_generation = sg,
                .payload = spay,
                .cas_expected_revision = screv,
                .cas_expected_generation = scgen,
            };
        }
        tx_opt = .{
            .partition_id = part_id,
            .read_set = rs,
            .range_reads = rr,
            .ops = ops,
        };
    }

    return .{
        .client_id = cid,
        .mutation_id = mid,
        .base_revision = base_rev,
        .record_generation = rec_gen,
        .op = op,
        .path = path,
        .payload = payload,
        .cas_expected_revision = cas_rev,
        .cas_expected_generation = cas_gen,
        .tx = tx_opt,
    };
}

fn encodeOptAuth(buf: *std.ArrayList(u8), allocator: Allocator, auth_opt: ?AuthContext) Allocator.Error!void {
    if (auth_opt) |a| {
        try buf.append(allocator, 1);
        try buf.append(allocator, @intFromBool(a.authenticated));
        try wire.writeBytes(buf, allocator, a.uid);
        try wire.writeU64Le(buf, allocator, a.security_version);
        try wire.encodeValue(buf, allocator, a.claims);
    } else {
        try buf.append(allocator, 0);
    }
}

fn decodeOptAuth(alloc: Allocator, bytes: []const u8, pos: *usize) !?AuthContext {
    if (pos.* >= bytes.len) return error.UnexpectedEof;
    const flag = bytes[pos.*];
    pos.* += 1;
    if (flag == 0) return null;
    if (pos.* >= bytes.len) return error.UnexpectedEof;
    const authed = bytes[pos.*] != 0;
    pos.* += 1;
    const uid = try wire.readBytesDup(bytes, pos, alloc);
    const sec_ver = try wire.readU64Le(bytes, pos);
    const claims = try wire.decodeValue(bytes, pos, alloc);
    return .{
        .uid = uid,
        .claims = claims,
        .security_version = sec_ver,
        .authenticated = authed,
    };
}

fn writeOptBytes(buf: *std.ArrayList(u8), allocator: Allocator, opt: ?[]const u8) Allocator.Error!void {
    if (opt) |s| {
        try buf.append(allocator, 1);
        try wire.writeBytes(buf, allocator, s);
    } else {
        try buf.append(allocator, 0);
    }
}

fn readOptBytes(alloc: Allocator, bytes: []const u8, pos: *usize) !?[]const u8 {
    if (pos.* >= bytes.len) return error.UnexpectedEof;
    const flag = bytes[pos.*];
    pos.* += 1;
    if (flag == 0) return null;
    return try wire.readBytesDup(bytes, pos, alloc);
}

test "RaftNode 3-node election, deterministic apply, ReadIndex, followerRead fallback, and InstallSnapshot" {
    const testing = std.testing;

    var rng = Rng.init(2026);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        tracker: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        rt: RealtimeEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO, base_seed: u64) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(base_seed + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "raft_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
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
            self.ms = MembershipStore.init(alloc, &self.tracker);
            errdefer self.ms.deinit();
            _ = try self.ms.grantMembership("acme", "alice", "editor");
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, self.ms.lookup(), &self.tracker, .{}, clk);
            errdefer self.pe.deinit();
            self.rt = RealtimeEngine.init(alloc, &self.pe, .{});
            errdefer self.rt.deinit();
            try self.rt.attachListener();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{ .auto_compact_threshold = 0 },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                &self.ms,
                &self.tracker,
                &self.rt,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.rt.deinit();
            self.pe.deinit();
            self.ms.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var nodes: [3]*NodeCtx = undefined;
    for (NodeIds, 0..) |nid, i| {
        nodes[i] = try NodeCtx.initNode(testing.allocator, nid, clock.clock(), sim_net.networkIO(), 100);
    }
    defer for (nodes) |n| n.deinitNode(testing.allocator);

    // Run until a leader is elected
    var leader_idx: ?usize = null;
    for (0..200) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        for (nodes, 0..) |n, i| {
            if (n.raft.isLeader()) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
    }
    try testing.expect(leader_idx != null);
    const li = leader_idx.?;
    const follower_idx: usize = (li + 1) % 3;

    // Allow initial leader AppendEntries heartbeat to reach followers
    for (0..5) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    // Non-leader proposal returns NOT_LEADER with leader_hint
    const non_leader_res = try nodes[follower_idx].raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m0",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p0"),
        .payload = Value{ .object = &.{} },
    }, null);
    try testing.expect(non_leader_res == .not_leader);
    try testing.expectEqual(nodes[li].raft.node_id, non_leader_res.not_leader.leader_hint.?);

    // Propose a mutation on leader
    const claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer claims.deinit(testing.allocator);
    const alice = AuthContext{
        .uid = "alice",
        .claims = claims,
        .security_version = 2,
        .authenticated = true,
    };

    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "raft-v1" } },
    });
    defer doc1.deinit(testing.allocator);

    const prop = try nodes[li].raft.proposeMutation(.{
        .client_id = "alice",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, alice);
    try testing.expect(prop == .proposed);

    // Step until committed & applied on all nodes
    var receipt_opt: ?MutateOutcome = null;
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        if (receipt_opt == null) {
            const p = nodes[li].raft.pollProposal(prop.proposed.index, prop.proposed.term);
            switch (p) {
                .committed => |o| receipt_opt = o,
                .pending => {},
                .not_leader => return error.TestUnexpectedResult,
            }
        }
    }
    try testing.expect(receipt_opt != null);
    defer receipt_opt.?.deinit(testing.allocator);
    try testing.expect(receipt_opt.? == .ok);
    try testing.expectEqual(@as(u64, 1), receipt_opt.?.ok.revision);

    // Linearizable ReadIndex on leader
    const ri = try nodes[li].raft.startReadIndex();
    try testing.expect(ri == .started);
    var ri_ready = false;
    for (0..20) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        const rpoll = nodes[li].raft.pollReadIndex(ri.started.request_id);
        if (rpoll == .ready) {
            ri_ready = true;
            break;
        }
    }
    try testing.expect(ri_ready);

    // Fresh followerRead succeeds on follower
    const fr_ok = try nodes[follower_idx].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, .{});
    defer fr_ok.deinit(testing.allocator);
    try testing.expect(fr_ok == .ok);
    try testing.expect(fr_ok.ok.served_by_follower);
    try testing.expectEqualStrings("raft-v1", fr_ok.ok.value.string);

    // ACL revocation via Raft + isolate follower_idx temporarily -> followerRead falls back due to stale security_version!
    try sim_net.isolateNode(nodes[follower_idx].raft.node_id, &NodeIds, true);
    const rev_prop = try nodes[li].raft.proposeCommand(.{ .revoke_membership = .{
        .partition_id = "acme",
        .org_id = "acme",
        .uid = "alice",
    } });
    try testing.expect(rev_prop == .proposed);
    for (0..20) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    // Isolated follower's lease expires -> fallback_read_index; even with large max_staleness_ns, min_security_version triggers fallback!
    const fr_stale = try nodes[follower_idx].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, .{
        .max_staleness_ns = 60 * std.time.ns_per_s,
        .min_security_version = 3,
    });
    defer fr_stale.deinit(testing.allocator);
    try testing.expect(fr_stale == .fallback_read_index);
    try testing.expectEqual(FollowerFallbackReason.stale_security_version, fr_stale.fallback_read_index.reason);

    // Compact leader log and heal follower -> InstallSnapshot catches up follower cleanly!
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    sim_net.healAll();
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    // After catch-up, follower has revoked Alice and security_version == 3
    try testing.expectEqual(@as(u64, 3), nodes[follower_idx].tracker.currentVersion());
    const fr_denied = try nodes[follower_idx].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/title"), alice, .{
        .min_security_version = 3,
    });
    defer fr_denied.deinit(testing.allocator);
    try testing.expect(fr_denied == .ok and fr_denied.ok.value == .absent);
}

test "RaftNode onAppendEntriesReq commit_index safety, prev_log_index=0 after snapshot, and InstallSnapshot suffix discard" {
    const testing = std.testing;
    const NodeIds = [_]NodeId{ 1, 2 };

    var rng = Rng.init(777);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();
    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ae_safety", .{});
    defer lsm.close();
    var b = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = model.SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var tracker = SecurityVersionTracker.init(1);
    var ms = MembershipStore.init(testing.allocator, &tracker);
    defer ms.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tracker, .{}, clock.clock());
    defer pe.deinit();

    var node = try RaftNode.init(
        testing.allocator,
        2,
        &NodeIds,
        .{ .auto_compact_threshold = 0 },
        clock.clock(),
        &rng,
        sim_net.networkIO(),
        &pe,
        &rls,
        &ms,
        &tracker,
        null,
    );
    defer node.deinit();

    // Populate follower with uncommitted stale term-1 entries [1, 2, 3], commit_index = 1
    _ = try node.log.appendEntry(1, .noop, &.{});
    _ = try node.log.appendEntry(1, .noop, &.{});
    _ = try node.log.appendEntry(1, .noop, &.{});
    node.commit_index = 1;
    node.applied_index = 1;

    // 1. Heartbeat with prev_log_index=1, leader_commit=3 MUST NOT advance commit_index past last_new_idx=1!
    try node.handleRpc(1, .{ .append_entries_req = .{
        .term = 2,
        .leader_id = 1,
        .prev_log_index = 1,
        .prev_log_term = 1,
        .leader_commit = 3,
        .security_version = 1,
        .heartbeat_seq = 1,
        .entries = &.{},
    } });
    try testing.expectEqual(@as(u64, 1), node.commit_index);

    // 2. AppendEntries matching entry 2 with leader_commit=3 advances commit_index to last_new_idx=2 (not 3!)
    const match_e2 = [_]LogEntry{.{ .index = 2, .term = 1, .kind = .noop, .data = &.{} }};
    try node.handleRpc(1, .{ .append_entries_req = .{
        .term = 2,
        .leader_id = 1,
        .prev_log_index = 1,
        .prev_log_term = 1,
        .leader_commit = 3,
        .security_version = 1,
        .heartbeat_seq = 2,
        .entries = &match_e2,
    } });
    try testing.expectEqual(@as(u64, 2), node.commit_index);

    // 3. InstallSnapshot at (index=3, term=2) MUST discard uncommitted conflicting suffix (e.g., entry 4 from term 1)
    _ = try node.log.appendEntry(1, .noop, &.{}); // index 4, term 1
    const snap = try raft_snapshot.captureSnapshot(testing.allocator, &pe, &ms, 3, 2);
    defer snap.deinit(testing.allocator);
    const snap_bytes = try snap.encode(testing.allocator);
    defer testing.allocator.free(snap_bytes);

    try node.handleRpc(1, .{ .install_snapshot_req = .{
        .term = 2,
        .leader_id = 1,
        .last_included_index = 3,
        .last_included_term = 2,
        .data = snap_bytes,
    } });
    try testing.expectEqual(@as(u64, 3), node.log.snapshotIndex());
    try testing.expectEqual(@as(u64, 3), node.log.lastIndex());
    try testing.expectEqual(@as(?LogEntry, null), node.log.getEntry(4));

    // 4. AppendEntries with prev_log_index=0 when snapshotIndex() > 0 MUST reject cleanly instead of error.IndexCompacted
    const stale_e1 = [_]LogEntry{.{ .index = 1, .term = 1, .kind = .noop, .data = &.{} }};
    try node.handleRpc(1, .{ .append_entries_req = .{
        .term = 2,
        .leader_id = 1,
        .prev_log_index = 0,
        .prev_log_term = 0,
        .leader_commit = 0,
        .security_version = 1,
        .heartbeat_seq = 3,
        .entries = &stale_e1,
    } });

    // Advance simulated network clock so SimNetworkIO delivers the response RPC
    clock.advanceMs(10);
    sim_net.networkIO().tick();

    // Verify rejection RPC was sent to leader (node 1) with conflict_index = snapshotIndex() + 1 = 4
    var found_reject = false;
    while (try raft_transport.pollRecvRpc(testing.allocator, sim_net.networkIO(), 1)) |env| {
        defer env.deinit(testing.allocator);
        if (env.msg == .append_entries_resp and !env.msg.append_entries_resp.success and env.msg.append_entries_resp.heartbeat_seq == 3) {
            try testing.expectEqual(@as(u64, 4), env.msg.append_entries_resp.conflict_index);
            found_reject = true;
        }
    }
    try testing.expect(found_reject);
}

test "RaftNode crash recovery persists ACLs, RLS policies, IndexDefs, IndexStates without double-bumping security_version" {
    const testing = std.testing;
    const SingleNode = [_]NodeId{1};

    var rng = Rng.init(888);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var expected_sec_ver: u64 = 0;

    // Phase 1: Boot single-node Raft, apply ACL grant, revoke, RLS policy, IndexDef, SetIndexState, then crash
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "crash_meta", .{});
        defer lsm.close();
        var b = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
        defer b.deinit();
        var s = model.SchemaRegistry.init(testing.allocator);
        defer s.deinit();
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        var tracker = SecurityVersionTracker.init(1);
        var ms = MembershipStore.init(testing.allocator, &tracker);
        defer ms.deinit();
        var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tracker, .{}, clock.clock());
        defer pe.deinit();

        var node = try RaftNode.init(
            testing.allocator,
            1,
            &SingleNode,
            .{ .auto_compact_threshold = 0 },
            clock.clock(),
            &rng,
            sim_net.networkIO(),
            &pe,
            &rls,
            &ms,
            &tracker,
            null,
        );
        defer node.deinit();

        // Elect self
        clock.advanceMs(400);
        try node.step();
        try testing.expect(node.isLeader());

        _ = try node.proposeCommand(.{ .grant_membership = .{
            .partition_id = "acme",
            .org_id = "acme",
            .uid = "alice",
            .role = "admin",
        } });
        _ = try node.proposeCommand(.{ .grant_membership = .{
            .partition_id = "acme",
            .org_id = "acme",
            .uid = "bob",
            .role = "viewer",
        } });
        _ = try node.proposeCommand(.{ .revoke_membership = .{
            .partition_id = "acme",
            .org_id = "acme",
            .uid = "bob",
        } });
        _ = try node.proposeCommand(.{ .register_policy = .{
            .partition_id = "acme",
            .policy = .{
                .pattern = "/orgs/$orgId/notes/$noteId",
                .can_get = "isMember($orgId)",
                .can_create = "isMember($orgId, 'admin')",
            },
        } });
        _ = try node.proposeCommand(.{ .add_index = .{
            .id = 42,
            .name = "notes_priority",
            .collection_pattern = "/orgs/$orgId/notes/$noteId",
            .kind = .scalar,
            .fields = &.{.{ .name = "priority", .direction = .desc }},
            .state = .building,
        } });
        _ = try node.proposeCommand(.{ .set_index_state = .{
            .partition_id = "acme",
            .index_id = 42,
            .state = .ready,
        } });
        try node.step();

        try testing.expect(ms.hasMembership("acme", "alice"));
        try testing.expect(!ms.hasMembership("acme", "bob"));
        try testing.expect(rls.findPolicyForPath(try Path.parse("/orgs/acme/notes/n1")) != null);
        try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(42).?.state);
        expected_sec_ver = tracker.currentVersion();
        try testing.expectEqual(@as(u64, 5), expected_sec_ver);
    }

    // Phase 2: Simulated crash + cold restart with EMPTY in-memory RlsEngine, MembershipStore, IndexManager
    try sim_io.crash();
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "crash_meta", .{});
        defer lsm.close();
        var b = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
        defer b.deinit();
        var s = model.SchemaRegistry.init(testing.allocator);
        defer s.deinit();
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        var tracker = SecurityVersionTracker.init(1);
        var ms = MembershipStore.init(testing.allocator, &tracker);
        defer ms.deinit();
        var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, ms.lookup(), &tracker, .{}, clock.clock());
        defer pe.deinit();

        var node = try RaftNode.init(
            testing.allocator,
            1,
            &SingleNode,
            .{ .auto_compact_threshold = 0 },
            clock.clock(),
            &rng,
            sim_net.networkIO(),
            &pe,
            &rls,
            &ms,
            &tracker,
            null,
        );
        defer node.deinit();

        // Everything must be restored cleanly without double-bumping security_version
        try testing.expectEqual(expected_sec_ver, tracker.currentVersion());
        try testing.expect(ms.isMember("acme", "alice", "admin"));
        try testing.expect(!ms.hasMembership("acme", "bob"));
        try testing.expect(rls.findPolicyForPath(try Path.parse("/orgs/acme/notes/n1")) != null);
        const idx = pe.index_mgr.getIndex(42) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings("notes_priority", idx.name);
        try testing.expectEqual(IndexState.ready, idx.state);
    }
}

test "RaftNode leader followerRead lease expiry, pollProposal 0x04 fallback after eviction, and bounded read queues" {
    const testing = std.testing;
    const NodeIds = [_]NodeId{ 1, 2, 3 };

    var rng = Rng.init(999);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    const MiniCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        b: model.BoundaryRegistry,
        s: model.SchemaRegistry,
        rls: RlsEngine,
        tracker: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(900 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "lease_db", .{});
            errdefer self.lsm.close();
            self.b = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.b.deinit();
            self.s = model.SchemaRegistry.init(alloc);
            errdefer self.s.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            try self.rls.registerPolicy(.{
                .pattern = "/orgs/$orgId/posts/$postId",
                .can_get = "isMember($orgId)",
                .can_create = "isMember($orgId)",
                .can_update = "isMember($orgId)",
            });
            self.tracker = SecurityVersionTracker.init(1);
            self.ms = MembershipStore.init(alloc, &self.tracker);
            errdefer self.ms.deinit();
            _ = try self.ms.grantMembership("acme", "alice", "editor");
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.b, &self.s, &self.rls, self.ms.lookup(), &self.tracker, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    .max_cached_results = 3,
                    .read_index_timeout_ns = 100 * std.time.ns_per_ms,
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                &self.ms,
                &self.tracker,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.ms.deinit();
            self.rls.deinit();
            self.s.deinit();
            self.b.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var nodes: [3]*MiniCtx = undefined;
    for (NodeIds, 0..) |nid, i| {
        nodes[i] = try MiniCtx.initNode(testing.allocator, nid, clock.clock(), sim_net.networkIO());
    }
    defer for (nodes) |n| n.deinitNode(testing.allocator);

    var leader_idx: ?usize = null;
    for (0..200) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        for (nodes, 0..) |n, i| {
            if (n.raft.isLeader()) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    for (0..5) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    const alice = AuthContext{
        .uid = "alice",
        .claims = .{ .object = &.{} },
        .security_version = 2,
        .authenticated = true,
    };

    // Propose 6 mutations (exceeding max_cached_results = 3)
    var first_prop: ?ProposalSubmitResult = null;
    for (0..6) |i| {
        var mid_buf: [16]u8 = undefined;
        const mid = try std.fmt.bufPrint(&mid_buf, "ev-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "v", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        const sub = try nodes[li].raft.proposeMutation(.{
            .client_id = "alice",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, alice);
        if (i == 0) first_prop = sub;
    }
    for (0..10) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    // applied_results is bounded to max_cached_results (3), and pollProposal for evicted #0 hits 0x04 receipt!
    try testing.expect(nodes[li].raft.applied_results.count() <= 3);
    const p0 = nodes[li].raft.pollProposal(first_prop.?.proposed.index, first_prop.?.proposed.term);
    defer p0.deinit(testing.allocator);
    try testing.expect(p0 == .committed);
    try testing.expect(p0.committed == .ok);
    try testing.expectEqual(@as(u64, 1), p0.committed.ok.revision);

    // Leader followerRead succeeds while quorum lease is fresh
    const lr_fresh = try nodes[li].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/v"), alice, .{});
    defer lr_fresh.deinit(testing.allocator);
    try testing.expect(lr_fresh == .ok);

    // Isolate leader and advance beyond max_staleness_ns -> leader followerRead MUST fall back with .lease_expired
    try sim_net.isolateNode(nodes[li].raft.node_id, &NodeIds, true);
    clock.advanceMs(250);
    const lr_stale = try nodes[li].raft.followerRead(try Path.parse("/orgs/acme/posts/p1/v"), alice, .{});
    defer lr_stale.deinit(testing.allocator);
    try testing.expect(lr_stale == .fallback_read_index);
    try testing.expectEqual(FollowerFallbackReason.lease_expired, lr_stale.fallback_read_index.reason);

    // Bounded pending_reads timeout cleanup and bounded remote_read_responses
    _ = try nodes[li].raft.startReadIndex();
    try testing.expect(nodes[li].raft.pending_reads.items.len > 0);
    clock.advanceMs(150);
    try nodes[li].raft.step();
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.pending_reads.items.len);

    for (1..10) |rid| {
        try nodes[li].raft.handleRpc(NodeIds[(li + 1) % 3], .{ .read_index_resp = .{
            .request_id = rid,
            .ok = true,
            .read_index = 1,
            .leader_hint = nodes[li].raft.node_id,
            .security_version = 2,
        } });
    }
    try testing.expect(nodes[li].raft.remote_read_responses.count() <= 3);
}

test "RaftNode streamed multi-chunk InstallSnapshot with 64 KiB chunks and term-change staging cleanup" {
    const testing = std.testing;
    const NodeIds = [_]NodeId{ 1, 2, 3 };

    var rng = Rng.init(31415);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    const StreamNode = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        b: model.BoundaryRegistry,
        s: model.SchemaRegistry,
        rls: RlsEngine,
        tracker: SecurityVersionTracker,
        ms: MembershipStore,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(4000 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "stream_raft_db", .{});
            errdefer self.lsm.close();
            self.b = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.b.deinit();
            self.s = model.SchemaRegistry.init(alloc);
            errdefer self.s.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.tracker = SecurityVersionTracker.init(1);
            self.ms = MembershipStore.init(alloc, &self.tracker);
            errdefer self.ms.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.b, &self.s, &self.rls, self.ms.lookup(), &self.tracker, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    .snapshot_chunk_bytes = 64 * 1024, // 64 KiB chunks to exercise multi-chunk streaming
                    .max_inbound_snapshot_bytes = 0, // unlimited
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                &self.ms,
                &self.tracker,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.ms.deinit();
            self.rls.deinit();
            self.s.deinit();
            self.b.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var nodes: [3]*StreamNode = undefined;
    for (NodeIds, 0..) |nid, i| {
        nodes[i] = try StreamNode.initNode(testing.allocator, nid, clock.clock(), sim_net.networkIO());
    }
    defer for (nodes) |n| n.deinitNode(testing.allocator);

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..200) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        for (nodes, 0..) |n, i| {
            if (n.raft.isLeader()) {
                leader_idx = i;
                break;
            }
        }
        if (leader_idx != null) break;
    }
    try testing.expect(leader_idx != null);
    const li = leader_idx.?;
    const lag_idx = (li + 1) % 3;

    // Isolate lagging follower so leader commits ~300 KiB of data (> 4 chunks at 64 KiB)
    try sim_net.isolateNode(nodes[lag_idx].raft.node_id, &NodeIds, true);

    var payload_buf: [4096]u8 = undefined;
    @memset(&payload_buf, 'A');
    for (0..36) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/d{d:0>3}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "stream-m-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &payload_buf } },
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..6) |_| {
            clock.advanceMs(5);
            for (nodes) |n| try n.raft.step();
        }
    }

    // Compact leader log to force multi-chunk InstallSnapshot when lag_idx heals
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    sim_net.healAll();

    for (0..200) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        if (nodes[lag_idx].raft.snapshots_installed >= 1) break;
    }

    try testing.expectEqual(@as(u64, 1), nodes[lag_idx].raft.snapshots_installed);
    try testing.expect(nodes[li].raft.snapshot_chunks_sent >= 4);
    try testing.expect(nodes[lag_idx].raft.snapshot_chunks_received >= 4);
    try testing.expect(nodes[lag_idx].raft.inbound_snap == null);

    const v35 = try nodes[lag_idx].pe.get(try Path.parse("/orgs/acme/posts/d035/seq"), null, null);
    defer v35.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 35), v35.int64);

    // Verify term change (`stepDownToTerm`) cleans up any in-flight staging temp file!
    const fake_chunk_data = "partial-chunk-bytes-for-term-change-abort-test";
    const chunk0 = raft_snapshot.SnapshotChunk.init(77777, 0, 2, 0, fake_chunk_data.len * 2, false, fake_chunk_data);
    const wire0 = try chunk0.encode(testing.allocator);
    defer testing.allocator.free(wire0);
    try nodes[lag_idx].raft.handleRpc(nodes[li].raft.node_id, .{ .install_snapshot_req = .{
        .term = nodes[li].raft.currentTerm(),
        .leader_id = nodes[li].raft.node_id,
        .last_included_index = nodes[li].raft.applied_index + 10,
        .last_included_term = nodes[li].raft.currentTerm(),
        .offset = 0,
        .done = false,
        .data = wire0,
    } });
    try testing.expect(nodes[lag_idx].raft.inbound_snap != null);
    const stage_path = try testing.allocator.dupe(u8, nodes[lag_idx].raft.inbound_snap.?.staging_path.?);
    defer testing.allocator.free(stage_path);

    try nodes[lag_idx].raft.stepDownToTerm(nodes[li].raft.currentTerm() + 1);
    try testing.expect(nodes[lag_idx].raft.inbound_snap == null);
    try testing.expectError(error.FileNotFound, nodes[lag_idx].sim_io.storageIO().open(stage_path, .{ .read = true }));
}

test "Raft-replicated schemas, advance_gc_floor, deterministic auto-ID, IndexIdConflict, and 512 MiB cap" {
    const testing = std.testing;

    // C7 default cap sanity check
    try testing.expectEqual(@as(usize, 512 * 1024 * 1024), (RaftConfig{}).max_inbound_snapshot_bytes);

    var rng = Rng.init(4001);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 2_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeBox = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn init(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(4100 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "raft_w4a", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{ .auto_compact_threshold = 0 },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinit(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var nodes: [3]*NodeBox = undefined;
    var inited: usize = 0;
    errdefer for (nodes[0..inited]) |n| n.deinit(testing.allocator);
    for (NodeIds, 0..) |nid, i| {
        nodes[i] = try NodeBox.init(testing.allocator, nid, clock.clock(), sim_net.networkIO());
        inited += 1;
    }
    defer for (nodes) |n| n.deinit(testing.allocator);

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..80) |_| {
        clock.advanceMs(10);
        for (nodes) |n| try n.raft.step();
        for (nodes, 0..) |n, idx| {
            if (n.raft.isLeader()) {
                leader_idx = idx;
                break;
            }
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;

    // 1. C1: Replicate put_schema (strict mode requiring title: string)
    _ = try nodes[li].raft.proposeCommand(.{ .put_schema = .{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{
            .{ .name = "title", .field_type = .string, .required = true },
        },
    } });
    for (0..25) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    // All 3 replicas must have the strict schema rule loaded
    for (nodes) |n| {
        const r = n.pe.getSchemaRule("/orgs/$orgId/posts/$postId");
        try testing.expect(r != null);
        try testing.expectEqual(model.schema.SchemaMode.strict, r.?.mode);
    }

    // Invalid doc (missing required title) is rejected across Raft apply
    const bad_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 1 } },
    });
    defer bad_doc.deinit(testing.allocator);
    const bad_prop = try nodes[li].raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "bad-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_bad"),
        .payload = bad_doc,
    }, null);
    for (0..25) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    const bad_poll = nodes[li].raft.pollProposal(bad_prop.proposed.index, bad_prop.proposed.term);
    defer bad_poll.deinit(testing.allocator);
    try testing.expect(bad_poll == .committed);
    try testing.expect(bad_poll.committed == .err);
    try testing.expectEqual(ErrorCode.schema_validation_failed, bad_poll.committed.err);

    // Valid docs succeed
    const good_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 10 } },
        .{ .key = "title", .value = .{ .string = "Hello" } },
    });
    defer good_doc.deinit(testing.allocator);
    for (0..4) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "ok-{d}", .{i});
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = good_doc,
        }, null);
        for (0..15) |_| {
            clock.advanceMs(5);
            for (nodes) |n| try n.raft.step();
        }
    }

    // 2. C2: Replicate advance_gc_floor("acme", 2) across all 3 replicas
    _ = try nodes[li].raft.proposeCommand(.{ .advance_gc_floor = .{
        .partition_id = "acme",
        .new_gc_floor = 2,
    } });
    for (0..25) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    for (nodes) |n| {
        try testing.expectEqual(@as(u64, 2), try n.pe.gcFloorRevision("acme", null));
    }

    // 3. Deterministic auto-ID (def.id == 0), idempotency, and IndexIdConflict
    const auto_def_1 = IndexDef{
        .id = 0,
        .name = "posts_likes_auto",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    };
    // Propose twice with id=0 -> idempotent OK, single deterministic ID = 1 across all 3 replicas!
    _ = try nodes[li].raft.proposeCommand(.{ .add_index = auto_def_1 });
    _ = try nodes[li].raft.proposeCommand(.{ .add_index = auto_def_1 });
    const auto_def_2 = IndexDef{
        .id = 0,
        .name = "posts_title_auto",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "title", .direction = .asc }},
        .state = .ready,
    };
    _ = try nodes[li].raft.proposeCommand(.{ .add_index = auto_def_2 });
    for (0..30) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    for (nodes) |n| {
        try testing.expectEqual(@as(usize, 2), n.pe.index_mgr.indexes.items.len);
        try testing.expectEqual(@as(u32, 1), n.pe.index_mgr.findMatchingIndex(auto_def_1).?.id);
        try testing.expectEqual(@as(u32, 2), n.pe.index_mgr.findMatchingIndex(auto_def_2).?.id);
    }

    // Explicit ID conflict (id=1 with different field "other") MUST return cas_conflict and NOT overwrite index 1!
    const conflict_prop = try nodes[li].raft.proposeCommand(.{ .add_index = .{
        .id = 1,
        .name = "conflict_idx",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "other", .direction = .asc }},
        .state = .ready,
    } });
    for (0..25) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    const c_poll = nodes[li].raft.pollProposal(conflict_prop.proposed.index, conflict_prop.proposed.term);
    defer c_poll.deinit(testing.allocator);
    try testing.expect(c_poll == .committed);
    try testing.expect(c_poll.committed == .err);
    try testing.expectEqual(ErrorCode.cas_conflict, c_poll.committed.err);
    try testing.expectEqualStrings("likes", nodes[li].pe.index_mgr.getIndex(1).?.fields[0].name);

    // 4. C1: Delete schema via Raft -> bad_doc is now accepted!
    _ = try nodes[li].raft.proposeCommand(.{ .delete_schema = .{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
    } });
    for (0..25) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    for (nodes) |n| {
        try testing.expect(n.pe.getSchemaRule("/orgs/$orgId/posts/$postId") == null);
    }

    const ok_now = try nodes[li].raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "now-ok",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_now_ok"),
        .payload = bad_doc,
    }, null);
    for (0..25) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    const ok_poll = nodes[li].raft.pollProposal(ok_now.proposed.index, ok_now.proposed.term);
    defer ok_poll.deinit(testing.allocator);
    try testing.expect(ok_poll == .committed);
    try testing.expect(ok_poll.committed == .ok);
}

test "lagging follower completes multi-chunk snapshot install and catches up under continuous leader writes" {
    const testing = std.testing;
    // Verify raised default retain_log_entries
    try testing.expectEqual(@as(u64, 10_000), (RaftConfig{}).retain_log_entries);

    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var net_rng = io_mod.Rng.init(5101);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &net_rng, .{});
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeBox = struct {
        rng: io_mod.Rng,
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,

        fn init(alloc: Allocator, id: NodeId, clk: Clock, net: NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.rng = io_mod.Rng.init(5200 + id);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.rng, .{});
            errdefer self.sim_io.deinit();
            var db_buf: [32]u8 = undefined;
            const db_name = try std.fmt.bufPrint(&db_buf, "f1_node_{d}", .{id});
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, db_name, .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                id,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    .snapshot_chunk_bytes = 1024, // Force multi-chunk streaming transfer
                },
                clk,
                &self.rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinit(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var nodes: [3]*NodeBox = undefined;
    var inited: usize = 0;
    errdefer for (nodes[0..inited]) |n| n.deinit(testing.allocator);
    for (NodeIds, 0..) |nid, i| {
        nodes[i] = try NodeBox.init(testing.allocator, nid, clock.clock(), sim_net.networkIO());
        inited += 1;
    }
    defer for (nodes) |n| n.deinit(testing.allocator);

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..80) |_| {
        clock.advanceMs(10);
        for (nodes) |n| try n.raft.step();
        for (nodes, 0..) |n, idx| {
            if (n.raft.isLeader()) {
                leader_idx = idx;
                break;
            }
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const lag_idx: usize = (li + 1) % 3;
    const lag_id = NodeIds[lag_idx];

    // Partition lagging follower away while leader commits 25 large writes (> 10 chunks at 1024B) and compacts log
    try sim_net.isolateNode(lag_id, &NodeIds, true);
    var big_text: [400]u8 = @splat('Z');
    for (0..25) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/seed{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &big_text } },
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..8) |_| {
            clock.advanceMs(5);
            for (nodes) |n| try n.raft.step();
        }
    }
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    const compacted_snap_idx = nodes[li].raft.log.snapshotIndex();
    try testing.expect(compacted_snap_idx >= 25);

    // Reconnect lagging follower AND keep proposing continuous new writes every tick DURING snapshot transfer!
    sim_net.healAll();
    var live_writes: usize = 0;
    for (0..80) |tick| {
        if (tick < 30) {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/live{d:0>2}", .{live_writes});
            const mstr = try std.fmt.bufPrint(&mbuf, "live-{d}", .{live_writes});
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "seq", .value = .{ .int64 = @intCast(100 + live_writes) } },
            });
            defer doc.deinit(testing.allocator);
            const sub = try nodes[li].raft.proposeMutation(.{
                .client_id = "c1",
                .mutation_id = mstr,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = doc,
            }, null);
            try testing.expect(sub == .proposed);
            live_writes += 1;
        }
        clock.advanceMs(10);
        for (nodes) |n| try n.raft.step();
    }

    // Lagging follower MUST have completed the streamed snapshot install AND caught up via AppendEntries!
    try testing.expect(nodes[lag_idx].raft.snapshots_installed >= 1);
    try testing.expect(nodes[lag_idx].raft.snapshot_chunks_received > 2);
    try testing.expectEqual(nodes[li].raft.applied_index, nodes[lag_idx].raft.applied_index);

    // Verify both pre-snapshot and continuous-during-snapshot writes exist on lagging follower!
    const v_seed = try nodes[lag_idx].pe.get(try Path.parse("/orgs/acme/posts/seed24/seq"), null, null);
    defer v_seed.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 24), v_seed.int64);

    const v_live = try nodes[lag_idx].pe.get(try Path.parse("/orgs/acme/posts/live29/seq"), null, null);
    defer v_live.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 129), v_live.int64);
}

test "RaftNode pre-open recovery, min_schema_version guard, and OnlineIndexBuilder READY promotion" {
    const testing = std.testing;
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var rng = io_mod.Rng.init(5707);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    // 1. Simulate 2nd crash mid-cleanup (log prefix 1..2 deleted, 3..4 remaining, marker present)
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "f467_db", .{});
        defer lsm.close();
        var rlog = try RaftLog.open(testing.allocator, &lsm, "__raft__", true);
        defer rlog.deinit();
        try rlog.setHardState(5, 1);
        for (0..4) |_| _ = try rlog.appendEntry(5, .noop, &.{});
        try rlog.setAppliedIndex(4);
        try raft_snapshot.writeSnapInstallingMarker(testing.allocator, &lsm, "__raft__", 0, 1, 40, 5, true);
        var wb = storage.WriteBatch.init(testing.allocator);
        defer wb.deinit();
        for (1..3) |idx| {
            const lk = try raft_log.encodeLogKey(testing.allocator, "__raft__", @intCast(idx));
            defer testing.allocator.free(lk);
            try wb.delete(lk);
        }
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // Boot RaftNode.init directly after double-crash -> MUST NOT return CorruptRaftState!
    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "f467_db", .{});
    defer lsm.close();
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const single_node = [_]NodeId{1};
    var node = try RaftNode.init(
        testing.allocator,
        1,
        &single_node,
        .{ .auto_compact_threshold = 0 },
        clock.clock(),
        &rng,
        sim_net.networkIO(),
        &pe,
        &rls,
        null,
        null,
        null,
    );
    defer node.deinit();
    try testing.expect(node.recovered_incomplete_snapshot);
    try testing.expectEqual(@as(u64, 5), node.currentTerm());

    // Elect single-node leader
    clock.advanceMs(500);
    try node.step();
    try testing.expect(node.isLeader());

    // 2. Propose mutate with min_schema_version = 1 while local schema_version == 0 -> SchemaVersionLagging!
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 42 } },
        .{ .key = "title", .value = .{ .string = "Schema Guarded" } },
    });
    defer doc.deinit(testing.allocator);

    const guarded_sub = try node.proposeCommand(.{ .mutate = .{
        .env = .{
            .client_id = "c1",
            .mutation_id = "guarded-1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        },
        .min_schema_version = 1,
    } });
    try testing.expect(guarded_sub == .proposed);
    try testing.expectError(error.SchemaVersionLagging, node.step());
    // applied_index must NOT have advanced past the lagging entry!
    try testing.expect(node.applied_index < guarded_sub.proposed.index);

    // Advance local schema_version to 1 (simulating group 0 catalog catch-up) -> retry step() succeeds!
    try pe.putSchemaRule(.{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{
            .{ .name = "likes", .field_type = .int64, .required = true },
            .{ .name = "title", .field_type = .string, .required = true },
        },
    });
    try testing.expectEqual(@as(u64, 1), pe.currentSchemaVersion());
    try node.step();
    try testing.expectEqual(guarded_sub.proposed.index, node.applied_index);
    const p1_likes = try pe.get(try Path.parse("/orgs/acme/posts/p1/likes"), null, null);
    defer p1_likes.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 42), p1_likes.int64);

    // 3. OnlineIndexBuilder completes index 10 -> Raft set_index_state(.ready) MUST skip redundant backfillIndex!
    const idx10 = IndexDef{
        .id = 10,
        .name = "posts_likes_online",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .building,
    };
    _ = try node.proposeCommand(.{ .add_index = idx10 });
    try node.step();
    try testing.expectEqual(IndexState.building, pe.index_mgr.getIndex(10).?.state);

    var builder = partition.OnlineIndexBuilder.init(testing.allocator, &pe, .{});
    defer builder.deinit();
    try builder.startBuild("acme", idx10);
    const build_res = try builder.runToCompletion("acme", 10);
    try testing.expect(build_res.done);
    // Simulate ServerRuntime resetting in-memory state to .building before Raft READY commit
    try pe.index_mgr.setIndexState(10, .building);

    const bf_before = pe.backfill_index_calls;
    _ = try node.proposeCommand(.{ .set_index_state = .{
        .partition_id = partition.IndexManager.catalog_partition_id,
        .index_id = 10,
        .state = .ready,
    } });
    try node.step();
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(10).?.state);
    // Zero redundant backfillIndex calls!
    try testing.expectEqual(bf_before, pe.backfill_index_calls);

    // 4. Fallback verification: index 11 WITHOUT OnlineIndexBuilder DOES run fallback backfillIndex!
    const idx11 = IndexDef{
        .id = 11,
        .name = "posts_title_fallback",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "title", .direction = .asc }},
        .state = .building,
    };
    _ = try node.proposeCommand(.{ .add_index = idx11 });
    try node.step();
    _ = try node.proposeCommand(.{ .set_index_state = .{
        .partition_id = "acme",
        .index_id = 11,
        .state = .ready,
    } });
    try node.step();
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(11).?.state);
    try testing.expectEqual(bf_before + 1, pe.backfill_index_calls);
}

test "Multi-Raft exact schema versioning keeps Replica A (v5) and Replica B (v6) 100% identical" {
    const testing = std.testing;
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var rng_a = io_mod.Rng.init(6101);
    var rng_b = io_mod.Rng.init(6102);
    var sim_net_a = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng_a, .{});
    defer sim_net_a.deinit();
    var sim_net_b = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng_b, .{});
    defer sim_net_b.deinit();

    const Replica = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,

        fn initReplica(alloc: Allocator, rng: *io_mod.Rng, clk: Clock, net: io_mod.NetworkIO, dir: []const u8) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.sim_io = io_mod.SimStorageIO.init(alloc, rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, dir, .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            try self.pe.attachSchemaRegistry(&self.schemas);
            const single = [_]NodeId{1};
            self.raft = try RaftNode.init(
                alloc,
                1,
                &single,
                .{ .group_id = "__raft_g1__", .shard_group_index = 1, .shard_group_count = 2, .auto_compact_threshold = 0 },
                clk,
                rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitReplica(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    const rep_a = try Replica.initReplica(testing.allocator, &rng_a, clock.clock(), sim_net_a.networkIO(), "g1_rep_a");
    defer rep_a.deinitReplica(testing.allocator);
    const rep_b = try Replica.initReplica(testing.allocator, &rng_b, clock.clock(), sim_net_b.networkIO(), "g1_rep_b");
    defer rep_b.deinitReplica(testing.allocator);

    clock.advanceMs(500);
    try rep_a.raft.step();
    try rep_b.raft.step();
    try testing.expect(rep_a.raft.isLeader() and rep_b.raft.isLeader());

    // Advance BOTH Replica A and Replica B through schema versions v1..v5.
    // At v5, `/orgs/$orgId/posts/$postId` requires only `title: string`.
    const v5_rule = model.schema.SchemaRule{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{
            .{ .name = "title", .field_type = .string, .required = true },
        },
    };
    for (0..5) |_| {
        try rep_a.pe.putSchemaRule(v5_rule);
        try rep_b.pe.putSchemaRule(v5_rule);
    }
    try testing.expectEqual(@as(u64, 5), rep_a.pe.currentSchemaVersion());
    try testing.expectEqual(@as(u64, 5), rep_b.pe.currentSchemaVersion());

    // Advance ONLY Replica B to v6 (simulating Group 0 applying a stricter rule on Replica B
    // while Replica A is still at v5). v6 adds required field `author: string`!
    const v6_rule = model.schema.SchemaRule{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{
            .{ .name = "title", .field_type = .string, .required = true },
            .{ .name = "author", .field_type = .string, .required = true },
        },
    };
    try rep_b.pe.putSchemaRule(v6_rule);
    try testing.expectEqual(@as(u64, 6), rep_b.pe.currentSchemaVersion());

    // Reload persisted schemas & history on Replica B to verify 0x05 `schema_hist:<ver>` persistence!
    try rep_b.pe.loadPersistedSchemas();
    try testing.expectEqual(@as(u64, 6), rep_b.pe.currentSchemaVersion());

    // Build a mutation valid under v5 (`{"title": "hello"}`) but INVALID under v6 (missing `author`).
    const doc_v5 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "hello" } },
    });
    defer doc_v5.deinit(testing.allocator);

    const cmd_v5 = RaftCommand{ .mutate = .{
        .env = .{
            .client_id = "c1",
            .mutation_id = "m-v5-exact",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc_v5,
        },
        .min_schema_version = 5,
    } };

    const prop_a = try rep_a.raft.proposeCommand(cmd_v5);
    const prop_b = try rep_b.raft.proposeCommand(cmd_v5);
    try testing.expect(prop_a == .proposed and prop_b == .proposed);

    try rep_a.raft.step();
    try rep_b.raft.step();

    // BOTH Replica A (at v5) and Replica B (already at v6!) MUST accept the v5-stamped mutation identically!
    const poll_a = rep_a.raft.pollProposal(prop_a.proposed.index, prop_a.proposed.term);
    defer poll_a.deinit(testing.allocator);
    const poll_b = rep_b.raft.pollProposal(prop_b.proposed.index, prop_b.proposed.term);
    defer poll_b.deinit(testing.allocator);

    try testing.expect(poll_a == .committed and poll_a.committed == .ok);
    try testing.expect(poll_b == .committed and poll_b.committed == .ok);
    try testing.expectEqual(poll_a.committed.ok.revision, poll_b.committed.ok.revision);
    try testing.expectEqual(poll_a.committed.ok.generation, poll_b.committed.ok.generation);

    const val_a = try rep_a.pe.get(try Path.parse("/orgs/acme/posts/p1/title"), null, null);
    defer val_a.deinit(testing.allocator);
    const val_b = try rep_b.pe.get(try Path.parse("/orgs/acme/posts/p1/title"), null, null);
    defer val_b.deinit(testing.allocator);
    try testing.expectEqualStrings("hello", val_a.string);
    try testing.expectEqualStrings("hello", val_b.string);

    // Now propose the same payload stamped with v6:
    // - Replica B (at v6) immediately rejects with .schema_validation_failed
    // - Replica A (at v5) returns SchemaVersionLagging until Group 0 catches up to v6, then rejects identically!
    const cmd_v6 = RaftCommand{ .mutate = .{
        .env = .{
            .client_id = "c1",
            .mutation_id = "m-v6-strict",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p2"),
            .payload = doc_v5,
        },
        .min_schema_version = 6,
    } };
    const prop_a6 = try rep_a.raft.proposeCommand(cmd_v6);
    const prop_b6 = try rep_b.raft.proposeCommand(cmd_v6);

    try rep_b.raft.step();
    try testing.expectError(error.SchemaVersionLagging, rep_a.raft.step());

    // Group 0 catches up on Replica A to v6 -> now both replicas reject identically!
    try rep_a.pe.putSchemaRule(v6_rule);
    try rep_a.raft.step();

    const poll_a6 = rep_a.raft.pollProposal(prop_a6.proposed.index, prop_a6.proposed.term);
    defer poll_a6.deinit(testing.allocator);
    const poll_b6 = rep_b.raft.pollProposal(prop_b6.proposed.index, prop_b6.proposed.term);
    defer poll_b6.deinit(testing.allocator);
    try testing.expect(poll_a6 == .committed and poll_a6.committed == .err and poll_a6.committed.err == .schema_validation_failed);
    try testing.expect(poll_b6 == .committed and poll_b6.committed == .err and poll_b6.committed.err == .schema_validation_failed);
}

test "Two-replica advance_gc_floor deterministically sweeps receipts and yields 100% identical base_revision==0 retry outcome" {
    const testing = std.testing;

    var rng = Rng.init(6202);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 2_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(6200 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "g2_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{ .auto_compact_threshold = 0 },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const follower_idx: usize = (li + 1) % 3;
    const rep_a = nodes[li];
    const rep_b = nodes[follower_idx];

    // 1. Commit m_exp (rev=1) and m_live (rev=2) on all replicas
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
    defer doc1.deinit(testing.allocator);
    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 2 } }});
    defer doc2.deinit(testing.allocator);

    _ = try rep_a.raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m_exp",
        .base_revision = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, null);
    _ = try rep_a.raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m_live",
        .base_revision = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc2,
    }, null);
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    for (nodes) |n| {
        try testing.expectEqual(@as(u64, 2), try n.pe.currentRevision("acme", null));
    }

    // 2. Replicate advance_gc_floor("acme", 1) -> MUST atomically sweep m_exp receipt on ALL replicas!
    _ = try rep_a.raft.proposeCommand(.{ .advance_gc_floor = .{
        .partition_id = "acme",
        .new_gc_floor = 1,
    } });
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    for (nodes) |n| {
        try testing.expectEqual(@as(u64, 1), try n.pe.gcFloorRevision("acme", null));
        // Expired receipt (rev=1 <= floor=1) MUST already be physically swept on EVERY replica!
        try testing.expect((try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m_exp", null)) == null);
        // Live receipt (rev=2 > floor=1) MUST still be present on EVERY replica!
        const live_r = (try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m_live", null)).?;
        defer live_r.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 2), live_r.revision);
    }

    // 3. Run local GcManager ONLY on Replica A (NOT on Replica B!) to simulate asymmetric physical GC timing.
    var gc_a = partition.GcManager.init(testing.allocator, &rep_a.pe, .{ .retain_revisions = 1, .max_keys_per_sweep = 64 });
    defer gc_a.deinit();
    _ = try gc_a.sweepUpToReplicatedFloor("acme");

    // 4. Re-propose expired mutation_id="m_exp" with base_revision == 0 -> BOTH Replica A and Replica B
    // MUST apply identically with 100% identical receipt status, revision, generation, and final record state!
    const doc_retry = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 99 } }});
    defer doc_retry.deinit(testing.allocator);
    const retry_prop = try rep_a.raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m_exp",
        .base_revision = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc_retry,
    }, null);
    try testing.expect(retry_prop == .proposed);
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    const r_a = (try partition.Receipts.lookup(testing.allocator, &rep_a.lsm, "acme", "c1", "m_exp", null)).?;
    defer r_a.deinit(testing.allocator);
    const r_b = (try partition.Receipts.lookup(testing.allocator, &rep_b.lsm, "acme", "c1", "m_exp", null)).?;
    defer r_b.deinit(testing.allocator);
    try testing.expectEqual(r_a.status, r_b.status);
    try testing.expectEqual(r_a.revision, r_b.revision);
    try testing.expectEqual(@as(u64, 3), r_a.revision);
    try testing.expectEqual(r_a.generation, r_b.generation);

    const val_a = try rep_a.pe.get(try Path.parse("/orgs/acme/posts/p1/v"), null, null);
    defer val_a.deinit(testing.allocator);
    const val_b = try rep_b.pe.get(try Path.parse("/orgs/acme/posts/p1/v"), null, null);
    defer val_b.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 99), val_a.int64);
    try testing.expectEqual(val_a.int64, val_b.int64);
    try testing.expectEqual(try rep_a.pe.currentRevision("acme", null), try rep_b.pe.currentRevision("acme", null));
}

test "compactLog protects pinned snapshot suffix during active transfer and avoids cycling into a second snapshot" {
    const testing = std.testing;

    var rng = Rng.init(6505);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 2_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(6500 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "g5_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 4,
                    .retain_log_entries = 10,
                    .snapshot_chunk_bytes = 1024,
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const lag_idx: usize = (li + 1) % 3;
    const lag_id = nodes[lag_idx].raft.node_id;

    // Partition lagging follower, write 20 sizable records so snapshot spans multiple chunks, then compact!
    try sim_net.isolateNode(lag_id, &NodeIds, true);
    var big_text: [300]u8 = @splat('G');
    for (0..20) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/s{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &big_text } },
            .{ .key = "seq", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..6) |_| {
            clock.advanceMs(5);
            for (nodes) |n| try n.raft.step();
        }
    }
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);

    // Heal lagging follower and step until leader has an active pinned snapshot transfer in flight
    sim_net.healAll();
    var transfer_started = false;
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
        if (nodes[li].raft.peer_snap_progress.count() > 0 and nodes[li].raft.cached_snapshot != null) {
            transfer_started = true;
            break;
        }
    }
    try testing.expect(transfer_started);
    const pinned_snap_idx = nodes[li].raft.cached_snapshot.?.index;

    // Keep committing 20 more writes while snapshot transfer is paused (partition lag_id briefly?
    // No, just propose 20 writes and step leader + healthy follower while lag_id receives chunks slowly)
    for (0..20) |j| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{j});
        const mstr = try std.fmt.bufPrint(&mbuf, "post-{d}", .{j});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "seq", .value = .{ .int64 = @intCast(100 + j) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        // Step leader and the non-lagging follower only so snapshot transfer stays in-flight
        for (0..4) |_| {
            clock.advanceMs(3);
            for (nodes, 0..) |n, idx| {
                if (idx != lag_idx) try n.raft.step();
            }
        }
    }

    try testing.expect(nodes[li].raft.peer_snap_progress.count() > 0);
    try testing.expect(nodes[li].raft.applied_index >= pinned_snap_idx + 20);

    // Explicit compactLog AND autoCompactTargetIndex MUST refuse to compact past pinned_snap_idx!
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    try testing.expect(nodes[li].raft.log.snapshotIndex() <= pinned_snap_idx);
    try testing.expect(nodes[li].raft.log.getEntry(pinned_snap_idx + 1) != null);
    try testing.expect(nodes[li].raft.autoCompactTargetIndex() == null);

    // Now let all nodes (including lagging follower) step to completion!
    for (0..120) |_| {
        clock.advanceMs(10);
        for (nodes) |n| try n.raft.step();
    }

    // Follower MUST catch up completely in a SINGLE snapshot install (never cycling into a 2nd snapshot!)
    try testing.expectEqual(@as(u64, 1), nodes[lag_idx].raft.snapshots_installed);
    try testing.expectEqual(nodes[li].raft.applied_index, nodes[lag_idx].raft.applied_index);
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());

    const post_v = try nodes[lag_idx].pe.get(try Path.parse("/orgs/acme/posts/p19/seq"), null, null);
    defer post_v.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 119), post_v.int64);

    // Once transfer is done, compactLog advances cleanly to applied_index!
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    try testing.expectEqual(nodes[li].raft.applied_index, nodes[li].raft.log.snapshotIndex());
}

test "Multi-Raft v0->v1 transition stamps explicit v0 and both v0 and v1 replicas accept identically" {
    const testing = std.testing;

    var rng_a = Rng.init(7201);
    var rng_b = Rng.init(7202);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net_a = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng_a, .{});
    defer sim_net_a.deinit();
    var sim_net_b = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng_b, .{});
    defer sim_net_b.deinit();

    const Replica = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,

        fn initReplica(alloc: Allocator, rng: *Rng, clk: Clock, net: io_mod.NetworkIO, dir: []const u8) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.sim_io = io_mod.SimStorageIO.init(alloc, rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, dir, .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            try self.pe.attachSchemaRegistry(&self.schemas);
            const single = [_]NodeId{1};
            self.raft = try RaftNode.init(
                alloc,
                1,
                &single,
                .{ .group_id = "__raft_h2_v0__", .shard_group_index = 1, .shard_group_count = 2, .auto_compact_threshold = 0 },
                clk,
                rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitReplica(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    const rep_a = try Replica.initReplica(testing.allocator, &rng_a, clock.clock(), sim_net_a.networkIO(), "h2_v0_rep_a");
    defer rep_a.deinitReplica(testing.allocator);
    const rep_b = try Replica.initReplica(testing.allocator, &rng_b, clock.clock(), sim_net_b.networkIO(), "h2_v0_rep_b");
    defer rep_b.deinitReplica(testing.allocator);

    clock.advanceMs(500);
    try rep_a.raft.step();
    try rep_b.raft.step();
    try testing.expect(rep_a.raft.isLeader() and rep_b.raft.isLeader());

    // Replica A remains at schema_version == 0 (no dynamic schema rules).
    // Replica B advances to schema_version == 1 with a strict rule requiring `author: string`!
    try testing.expectEqual(@as(u64, 0), rep_a.pe.currentSchemaVersion());
    try rep_b.pe.putSchemaRule(.{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{
            .{ .name = "title", .field_type = .string, .required = true },
            .{ .name = "author", .field_type = .string, .required = true },
        },
    });
    try testing.expectEqual(@as(u64, 1), rep_b.pe.currentSchemaVersion());

    // Propose a mutation without `author` on Replica A (at v0).
    // Multi-Raft proposeCommand MUST stamp `has_exact_schema_version = true, min_schema_version = 0`!
    const doc_v0 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "hello-v0" } },
    });
    defer doc_v0.deinit(testing.allocator);

    const prop_a = try rep_a.raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m-v0-transition",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p0"),
        .payload = doc_v0,
    }, null);
    try testing.expect(prop_a == .proposed);

    // Inspect the encoded log entry on Replica A to verify explicit v0 stamping survived wire encoding,
    // and replicate that exact decoded command onto Replica B (already at v1!).
    const entry_a = rep_a.raft.log.getEntry(prop_a.proposed.index).?;
    var dec = try decodeCommand(testing.allocator, entry_a.data);
    defer dec.deinit();
    try testing.expect(dec.cmd == .mutate);
    try testing.expect(dec.cmd.mutate.has_exact_schema_version);
    try testing.expectEqual(@as(u64, 0), dec.cmd.mutate.min_schema_version);

    const prop_b = try rep_b.raft.proposeCommand(dec.cmd);
    try testing.expect(prop_b == .proposed);

    try rep_a.raft.step();
    try rep_b.raft.step();

    // BOTH Replica A (at v0) AND Replica B (already at v1 with strict rule!) MUST accept identically!
    const poll_a = rep_a.raft.pollProposal(prop_a.proposed.index, prop_a.proposed.term);
    defer poll_a.deinit(testing.allocator);
    const poll_b = rep_b.raft.pollProposal(prop_b.proposed.index, prop_b.proposed.term);
    defer poll_b.deinit(testing.allocator);

    try testing.expect(poll_a == .committed and poll_a.committed == .ok);
    try testing.expect(poll_b == .committed and poll_b.committed == .ok);
    try testing.expectEqual(poll_a.committed.ok.revision, poll_b.committed.ok.revision);
    try testing.expectEqual(poll_a.committed.ok.generation, poll_b.committed.ok.generation);

    const val_b = try rep_b.pe.get(try Path.parse("/orgs/acme/posts/p0/title"), null, null);
    defer val_b.deinit(testing.allocator);
    try testing.expectEqualStrings("hello-v0", val_b.string);
}

test "Replica lagging >64 schema versions returns SchemaVersionEvicted without advancing applied_index and enforces bounded reload" {
    const testing = std.testing;

    var rng = Rng.init(7203);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "h2_evict_rep", .{});
    defer lsm.close();
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();
    try pe.attachSchemaRegistry(&schemas);

    const single = [_]NodeId{1};
    var raft = try RaftNode.init(
        testing.allocator,
        1,
        &single,
        .{ .group_id = "__raft_h2_evict__", .shard_group_index = 1, .shard_group_count = 2, .auto_compact_threshold = 0 },
        clock.clock(),
        &rng,
        sim_net.networkIO(),
        &pe,
        &rls,
        null,
        null,
        null,
    );
    defer raft.deinit();

    clock.advanceMs(500);
    try raft.step();
    try testing.expect(raft.isLeader());

    // Advance schema versions v1..v70 (exceeding max_schema_history_versions == 64 so v1..v6 are evicted)
    const rule = model.schema.SchemaRule{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{
            .{ .name = "title", .field_type = .string, .required = true },
        },
    };
    for (0..70) |_| {
        try pe.putSchemaRule(rule);
    }
    try testing.expectEqual(@as(u64, 70), pe.currentSchemaVersion());
    try testing.expect(pe.schema_history.count() <= PartitionEngine.max_schema_history_versions);
    try testing.expect(pe.schema_history.get(1) == null);
    try testing.expect(pe.schema_history.get(70) != null);

    // Also verify bounded reload when >64 schema_hist:<ver> entries exist on disk:
    // inject extra historical versions 1..5 directly into LSM and reload!
    {
        var wb = storage.WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const empty_rules = try model.schema.encodeSchemaRuleSetAlloc(testing.allocator, &.{});
        defer testing.allocator.free(empty_rules);
        for (1..6) |old_v| {
            const k = try PartitionEngine.encodeSchemaHistoryMetaKey(testing.allocator, old_v);
            defer testing.allocator.free(k);
            try wb.put(k, empty_rules);
        }
        _ = try lsm.applyWriteBatch(&wb, true);
    }
    try pe.loadPersistedSchemas();
    try testing.expectEqual(@as(usize, PartitionEngine.max_schema_history_versions), pe.schema_history.count());
    try testing.expect(pe.schema_history.get(1) == null);
    try testing.expect(pe.schema_history.get(7) != null);
    try testing.expect(pe.schema_history.get(70) != null);

    // Propose a mutation stamped with evicted schema version 1 (even though payload is valid!)
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "valid-payload" } },
    });
    defer doc.deinit(testing.allocator);

    const applied_before = raft.applied_index;
    const prop = try raft.proposeCommand(.{ .mutate = .{
        .env = .{
            .client_id = "c1",
            .mutation_id = "m-evicted-v1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        },
        .min_schema_version = 1,
        .has_exact_schema_version = true,
    } });
    try testing.expect(prop == .proposed);

    // Applying MUST fail-stop with error.SchemaVersionEvicted without advancing applied_index
    // and WITHOUT silently rejecting with .schema_validation_failed!
    try testing.expectError(error.SchemaVersionEvicted, raft.step());
    try testing.expectEqual(applied_before, raft.applied_index);
    try testing.expect(raft.applied_results.get(prop.proposed.index) == null);
}

test "Dead non-responding follower does not keep cached_snapshot pinned or block compactLog after 60s timeout" {
    const testing = std.testing;

    var rng = Rng.init(7404);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 2_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(7400 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "h4_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    .snapshot_chunk_bytes = 1024,
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const dead_idx: usize = (li + 1) % 3;
    const dead_id = nodes[dead_idx].raft.node_id;

    // Partition dead follower, commit 12 records on leader + healthy follower, then compact log
    try sim_net.isolateNode(dead_id, &NodeIds, true);
    var big_text: [256]u8 = @splat('H');
    for (0..12) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/d{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "dead-seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &big_text } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..6) |_| {
            clock.advanceMs(5);
            for (nodes, 0..) |n, idx| {
                if (idx != dead_idx) try n.raft.step();
            }
        }
    }
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);

    // Trigger snapshot send to the dead isolated follower (gets initially registered in peer_snap_progress)
    for (0..20) |_| {
        clock.advanceMs(10);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
        if (nodes[li].raft.peer_snap_progress.count() > 0 and nodes[li].raft.cached_snapshot != null) break;
    }
    try testing.expectEqual(@as(usize, 1), nodes[li].raft.peer_snap_progress.count());
    const initial_snap_idx = nodes[li].raft.cached_snapshot.?.index;

    // Commit 5 more writes while dead follower stays completely unresponsive
    for (0..5) |j| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/extra{d}", .{j});
        const mstr = try std.fmt.bufPrint(&mbuf, "extra-{d}", .{j});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "v", .value = .{ .int64 = @intCast(j) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..6) |_| {
            clock.advanceMs(5);
            for (nodes, 0..) |n, idx| {
                if (idx != dead_idx) try n.raft.step();
            }
        }
    }
    try testing.expect(nodes[li].raft.applied_index > initial_snap_idx);

    // Advance clock past the 60s stale timeout (62s total in 50ms ticks so heartbeats & retries keep firing!)
    for (0..1240) |_| {
        clock.advanceMs(50);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
    }
    try testing.expect(nodes[li].raft.isLeader());

    // After 60s without ACK, dead follower MUST be evicted and NOT re-pinned by heartbeat retries!
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));

    // compactLog MUST now advance cleanly all the way to applied_index (strictly past initial_snap_idx)!
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    try testing.expectEqual(nodes[li].raft.applied_index, nodes[li].raft.log.snapshotIndex());
    try testing.expect(nodes[li].raft.log.snapshotIndex() > initial_snap_idx);

    // Continue heartbeats for another 1s while follower stays dead:
    // cached_snapshot MUST NOT be rebuilt for an evicted dead follower (zero rebuild storm!)
    // and peer_snap_progress MUST remain 0!
    const snap_id_after_evict = nodes[li].raft.cached_snapshot.?.snapshot_id;
    for (0..20) |_| {
        clock.advanceMs(50);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
    }
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());
    try testing.expectEqual(snap_id_after_evict, nodes[li].raft.cached_snapshot.?.snapshot_id);

    // Heal dead follower -> once the 60s probe fires and it sends InstallSnapshotResp(success=true) ACK,
    // it is cleared from evicted_snap_peers, triggers fresh snapshot capture, and catches up cleanly!
    sim_net.healAll();
    for (0..1300) |_| {
        clock.advanceMs(50);
        for (nodes) |n| try n.raft.step();
        if (nodes[dead_idx].raft.applied_index == nodes[li].raft.applied_index) break;
    }
    try testing.expect(!nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expect(nodes[li].raft.cached_snapshot.?.index > initial_snap_idx);
    try testing.expectEqual(nodes[li].raft.applied_index, nodes[dead_idx].raft.applied_index);
    try testing.expect(nodes[dead_idx].raft.snapshots_installed >= 1);
}

test "advance_gc_floor publishes gc_floor atomically on batch 1, blocks replays between passes, and fails closed on CorruptReceipt" {
    const testing = std.testing;

    var rng = Rng.init(8101);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{});
    defer sim_net.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "raft_i1_gc", .{});
    defer lsm.close();
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const single = [_]NodeId{1};
    var raft = try RaftNode.init(
        testing.allocator,
        1,
        &single,
        .{
            .group_id = "__raft_i1_gc__",
            .auto_compact_threshold = 0,
            // Bound each advance_gc_floor commit to 3 receipt tombstones so 7 expired receipts span 3 batches.
            .gc_receipt_sweep_max_count = 3,
        },
        clock.clock(),
        &rng,
        sim_net.networkIO(),
        &pe,
        &rls,
        null,
        null,
        null,
    );
    defer raft.deinit();

    clock.advanceMs(500);
    try raft.step();
    try testing.expect(raft.isLeader());

    // Commit 8 mutations (m01..m08 -> revisions 1..8)
    for (1..9) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "m{d:0>2}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "v", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        const prop = try raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        try testing.expect(prop == .proposed);
        try raft.step();
    }
    try testing.expectEqual(@as(u64, 8), try pe.currentRevision("acme", null));

    // Batch 1: advance_gc_floor("acme", 7, max_sweep_receipts=3) sweeps 3 of 7 receipts (m01..m03),
    // leaving m04..m07 unswept (`has_more == true`), AND MUST publish `gc_floor = 7` + `receipt_sweep_pending`
    // IMMEDIATELY in the same atomic WriteBatch!
    const ag1 = try raft.proposeCommand(.{ .advance_gc_floor = .{
        .partition_id = "acme",
        .new_gc_floor = 7,
        .max_sweep_receipts = 3,
    } });
    try testing.expect(ag1 == .proposed);
    try raft.step();

    try testing.expectEqual(@as(u64, 7), try pe.gcFloorRevision("acme", null));
    try testing.expect(try hasReceiptSweepPending(testing.allocator, &lsm, "acme"));
    // First 3 receipts are physically swept, next 4 remain physically on disk until subsequent passes
    try testing.expect((try partition.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m01", null)) == null);
    try testing.expect((try partition.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m03", null)) == null);
    const unswept_m05 = (try partition.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m05", null)).?;
    defer unswept_m05.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 5), unswept_m05.revision);

    // Between Batch 1 and Batch 2:
    // (a) Replaying a physically DELETED receipt (m01) with base_revision > 0 returns .expired and NEVER re-executes!
    const chk_del_base = try partition.Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm, "acme", "c1", "m01", 1, null);
    defer chk_del_base.deinit(testing.allocator);
    try testing.expect(chk_del_base == .expired);

    const overwrite_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 999 } },
    });
    defer overwrite_doc.deinit(testing.allocator);

    const rep_del = try raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m01",
        .base_revision = 1,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p01"),
        .payload = overwrite_doc,
    }, null);
    try testing.expect(rep_del == .proposed);
    try raft.step();
    const poll_del = raft.pollProposal(rep_del.proposed.index, rep_del.proposed.term);
    defer poll_del.deinit(testing.allocator);
    try testing.expect(poll_del == .committed and poll_del.committed == .err and poll_del.committed.err == .receipt_expired);

    // (b) Replaying an UNSWEPT expired receipt (m05, rev=5 <= gc_floor=7) with BOTH base_revision==0 AND base_revision>0
    // returns .expired and NEVER re-executes!
    const chk_unswept_0 = try partition.Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm, "acme", "c1", "m05", 0, null);
    defer chk_unswept_0.deinit(testing.allocator);
    try testing.expect(chk_unswept_0 == .expired);

    const chk_unswept_b = try partition.Receipts.checkIdempotencyOrExpired(testing.allocator, &lsm, "acme", "c1", "m05", 5, null);
    defer chk_unswept_b.deinit(testing.allocator);
    try testing.expect(chk_unswept_b == .expired);

    const rep_unswept_0 = try raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m05",
        .base_revision = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p05"),
        .payload = overwrite_doc,
    }, null);
    try testing.expect(rep_unswept_0 == .proposed);
    try raft.step();
    const poll_u0 = raft.pollProposal(rep_unswept_0.proposed.index, rep_unswept_0.proposed.term);
    defer poll_u0.deinit(testing.allocator);
    try testing.expect(poll_u0 == .committed and poll_u0.committed == .err and poll_u0.committed.err == .receipt_expired);

    const rep_unswept_b = try raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m05",
        .base_revision = 5,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p05"),
        .payload = overwrite_doc,
    }, null);
    try testing.expect(rep_unswept_b == .proposed);
    try raft.step();
    const poll_ub = raft.pollProposal(rep_unswept_b.proposed.index, rep_unswept_b.proposed.term);
    defer poll_ub.deinit(testing.allocator);
    try testing.expect(poll_ub == .committed and poll_ub.committed == .err and poll_ub.committed.err == .receipt_expired);

    // Neither p01 nor p05 was mutated, and partition revision remained at 8!
    try testing.expectEqual(@as(u64, 8), try pe.currentRevision("acme", null));
    const v1 = try pe.get(try Path.parse("/orgs/acme/posts/p01/v"), null, null);
    defer v1.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 1), v1.int64);
    const v5 = try pe.get(try Path.parse("/orgs/acme/posts/p05/v"), null, null);
    defer v5.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 5), v5.int64);

    // Subsequent advance_gc_floor cycles drain the remaining physical receipts (m04..m06, then m07)
    // even when eff_floor == cur_floor, while preserving live m08!
    for (0..2) |_| {
        const ag_next = try raft.proposeCommand(.{ .advance_gc_floor = .{
            .partition_id = "acme",
            .new_gc_floor = 7,
            .max_sweep_receipts = 3,
        } });
        try testing.expect(ag_next == .proposed);
        try raft.step();
    }
    try testing.expect(!(try hasReceiptSweepPending(testing.allocator, &lsm, "acme")));
    try testing.expect((try partition.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m05", null)) == null);
    try testing.expect((try partition.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m07", null)) == null);
    const live_m08 = (try partition.Receipts.lookup(testing.allocator, &lsm, "acme", "c1", "m08", null)).?;
    defer live_m08.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 8), live_m08.revision);

    // Corrupt receipt containing invalid UTF-8 MUST fail-stop Raft apply with error.CorruptReceipt
    // (NEVER silently swallowed by error.InvalidUtf8 arm and NEVER advancing applied_index!).
    {
        const bad_key = try storage_codec.encodeReceiptKey(testing.allocator, "acme", "c1", "m_bad_utf8");
        defer testing.allocator.free(bad_key);
        const bad_val = try storage_codec.encodeReceiptValue(testing.allocator, .{
            .revision = 8,
            .generation = 1,
            .status = .ok,
            .result = .{ .string = "ok" },
        });
        defer testing.allocator.free(bad_val);
        bad_val[bad_val.len - 1] = 0xFF;
        var wb = storage.WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try wb.put(bad_key, bad_val);
        _ = try lsm.applyWriteBatch(&wb, true);
    }
    const applied_before_corrupt = raft.applied_index;
    const ag_corrupt = try raft.proposeCommand(.{ .advance_gc_floor = .{
        .partition_id = "acme",
        .new_gc_floor = 8,
    } });
    try testing.expect(ag_corrupt == .proposed);
    try testing.expectError(error.CorruptReceipt, raft.step());
    try testing.expectEqual(applied_before_corrupt, raft.applied_index);
}

test "Evicted dead follower does not trigger snapshot rebuild storm and failed InstallSnapshotResp does not clear eviction" {
    const testing = std.testing;

    var rng = Rng.init(8202);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 2_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(8200 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "i2_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    .snapshot_chunk_bytes = 1024,
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const dead_idx: usize = (li + 1) % 3;
    const dead_id = nodes[dead_idx].raft.node_id;

    // Isolate dead follower, commit 10 writes, compact log, and trigger initial snapshot transfer
    try sim_net.isolateNode(dead_id, &NodeIds, true);
    var payload_buf: [256]u8 = @splat('Z');
    for (0..10) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/seed{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "i2-seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &payload_buf } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..6) |_| {
            clock.advanceMs(5);
            for (nodes, 0..) |n, idx| {
                if (idx != dead_idx) try n.raft.step();
            }
        }
    }
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);

    for (0..20) |_| {
        clock.advanceMs(10);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
        if (nodes[li].raft.peer_snap_progress.count() > 0 and nodes[li].raft.cached_snapshot != null) break;
    }
    try testing.expectEqual(@as(usize, 1), nodes[li].raft.peer_snap_progress.count());

    // Advance past 60s so dead_id is evicted into evicted_snap_peers
    for (0..1240) |_| {
        clock.advanceMs(50);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
    }
    try testing.expect(nodes[li].raft.isLeader());
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));

    const snap_id_before = nodes[li].raft.cached_snapshot.?.snapshot_id;
    const snap_idx_before = nodes[li].raft.cached_snapshot.?.index;
    const next_snap_id_before = nodes[li].raft.next_snapshot_id;
    const chunks_before = nodes[li].raft.snapshot_chunks_sent;

    // Commit new writes AND drive 50 heartbeats while follower stays dead/evicted:
    // cached_snapshot MUST NOT be rebuilt and NO probes may fire within the 60s backoff window!
    for (0..50) |hb| {
        if (hb < 10) {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/live{d:0>2}", .{hb});
            const mstr = try std.fmt.bufPrint(&mbuf, "i2-live-{d}", .{hb});
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "n", .value = .{ .int64 = @intCast(hb) } },
            });
            defer doc.deinit(testing.allocator);
            _ = try nodes[li].raft.proposeMutation(.{
                .client_id = "c1",
                .mutation_id = mstr,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = doc,
            }, null);
        }
        clock.advanceMs(50);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
    }
    try testing.expect(nodes[li].raft.applied_index > snap_idx_before);
    try testing.expectEqual(snap_id_before, nodes[li].raft.cached_snapshot.?.snapshot_id);
    try testing.expectEqual(next_snap_id_before, nodes[li].raft.next_snapshot_id);
    try testing.expectEqual(chunks_before, nodes[li].raft.snapshot_chunks_sent);
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());

    // A negative InstallSnapshotResp (resp.success == false) MUST NOT clear eviction or rebuild/re-pin!
    try nodes[li].raft.onInstallSnapshotResp(dead_id, .{
        .term = nodes[li].raft.log.currentTerm(),
        .last_included_index = snap_idx_before,
        .success = false,
        .next_offset = 0,
        .done = false,
    });
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());
    try testing.expectEqual(next_snap_id_before, nodes[li].raft.next_snapshot_id);

    // Advance past 60s probe backoff while follower is still dead:
    // Leader sends at most 1 chunk-0 probe using the EXISTING cached_snapshot (ZERO rebuilds!).
    for (0..1200) |_| {
        clock.advanceMs(50);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
    }
    try testing.expectEqual(next_snap_id_before, nodes[li].raft.next_snapshot_id);
    try testing.expectEqual(snap_id_before, nodes[li].raft.cached_snapshot.?.snapshot_id);
    try testing.expectEqual(chunks_before + 1, nodes[li].raft.snapshot_chunks_sent);
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());

    // Now compact log past snap_idx_before, heal dead follower, and advance to next 60s probe:
    // Once follower responds with `resp.success == true`, eviction clears, leader rebuilds a fresh
    // snapshot, and follower catches up cleanly!
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);
    sim_net.healAll();
    for (0..1300) |_| {
        clock.advanceMs(50);
        for (nodes) |n| try n.raft.step();
        if (nodes[dead_idx].raft.applied_index == nodes[li].raft.applied_index) break;
    }
    try testing.expect(!nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expect(nodes[li].raft.next_snapshot_id > next_snap_id_before);
    try testing.expectEqual(nodes[li].raft.applied_index, nodes[dead_idx].raft.applied_index);
}

test "Two-replica asymmetric GC with partial advance_gc_floor sweep never deletes 0x04 locally and preserves 100% identical base_revision==0 retry outcome" {
    const testing = std.testing;

    // 0. Verify backwards-compatible decoding of legacy AdvanceGcFloorCmd (without trailing bounds)
    {
        const legacy_enc = try encodeCommand(testing.allocator, .{ .advance_gc_floor = .{
            .partition_id = "acme",
            .new_gc_floor = 42,
        } });
        defer testing.allocator.free(legacy_enc);
        var dec = try decodeCommand(testing.allocator, legacy_enc);
        defer dec.deinit();
        try testing.expectEqualStrings("acme", dec.cmd.advance_gc_floor.partition_id);
        try testing.expectEqual(@as(u64, 42), dec.cmd.advance_gc_floor.new_gc_floor);
        try testing.expectEqual(@as(u32, 0), dec.cmd.advance_gc_floor.max_sweep_receipts);
        try testing.expectEqual(@as(u32, 0), dec.cmd.advance_gc_floor.max_sweep_bytes);
    }

    var rng = Rng.init(9101);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 2_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, local_sweep_cap: usize, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(9100 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "j1_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    // Deliberately mismatched local RaftConfig values across replicas to prove
                    // applyDecodedCommand(.advance_gc_floor) ignores local config!
                    .gc_receipt_sweep_max_count = local_sweep_cap,
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, 100, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, 50, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    // Elect leader
    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const follower_idx: usize = (li + 1) % 3;
    const rep_a = nodes[li];
    const rep_b = nodes[follower_idx];

    // 1. Populate 5 receipts (m01..m05 -> revisions 1..5) on all replicas
    for (1..6) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "m{d:0>2}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "v", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        _ = try rep_a.raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .base_revision = 0,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
    }
    for (0..50) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }
    for (nodes) |n| {
        try testing.expectEqual(@as(u64, 5), try n.pe.currentRevision("acme", null));
    }

    // 2. Replicate pass 1 of advance_gc_floor(floor=4, max_sweep_receipts=2)
    // -> gc_floor MUST advance to 4 immediately AND hasReceiptSweepPending MUST be true on BOTH replicas!
    _ = try rep_a.raft.proposeCommand(.{ .advance_gc_floor = .{
        .partition_id = "acme",
        .new_gc_floor = 4,
        .max_sweep_receipts = 2,
    } });
    for (0..50) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    for ([_]*NodeCtx{ rep_a, rep_b }) |n| {
        try testing.expectEqual(@as(u64, 4), try n.pe.gcFloorRevision("acme", null));
        try testing.expect(try hasReceiptSweepPending(testing.allocator, &n.lsm, "acme"));
        try testing.expect((try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m01", null)) == null);
        try testing.expect((try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m02", null)) == null);
        const r3 = (try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m03", null)).?;
        defer r3.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 3), r3.revision);
        const r4 = (try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m04", null)).?;
        defer r4.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 4), r4.revision);
    }

    // 3. Run sweepUpToReplicatedFloor on Replica A ONLY (asymmetric local GC!)
    // -> Replica A MUST NOT delete remaining 0x04 receipts m03/m04!
    var gc_a = partition.GcManager.init(testing.allocator, &rep_a.pe, .{ .retain_revisions = 1, .max_keys_per_sweep = 64 });
    defer gc_a.deinit();
    const gc_a_stats = try gc_a.sweepUpToReplicatedFloor("acme");
    try testing.expectEqual(@as(usize, 0), gc_a_stats.receipts_deleted);
    try testing.expect(gc_a_stats.journal_deleted >= 1);
    const a_r3 = (try partition.Receipts.lookup(testing.allocator, &rep_a.lsm, "acme", "c1", "m03", null)).?;
    defer a_r3.deinit(testing.allocator);
    const a_r4 = (try partition.Receipts.lookup(testing.allocator, &rep_a.lsm, "acme", "c1", "m04", null)).?;
    defer a_r4.deinit(testing.allocator);

    // 4. Replicate a base_revision == 0 retry of unswept receipt #3 (m03) on BOTH Replica A and Replica B
    // -> MUST yield 100% identical .expired / .receipt_expired outcome on BOTH replicas!
    const chk_a = try partition.Receipts.checkIdempotencyOrExpired(testing.allocator, &rep_a.lsm, "acme", "c1", "m03", 0, null);
    defer chk_a.deinit(testing.allocator);
    const chk_b = try partition.Receipts.checkIdempotencyOrExpired(testing.allocator, &rep_b.lsm, "acme", "c1", "m03", 0, null);
    defer chk_b.deinit(testing.allocator);
    try testing.expect(chk_a == .expired);
    try testing.expect(chk_b == .expired);

    const overwrite_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 999 } },
    });
    defer overwrite_doc.deinit(testing.allocator);
    const retry_prop = try rep_a.raft.proposeMutation(.{
        .client_id = "c1",
        .mutation_id = "m03",
        .base_revision = 0,
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p03"),
        .payload = overwrite_doc,
    }, null);
    try testing.expect(retry_prop == .proposed);
    for (0..50) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    const poll_a = rep_a.raft.pollProposal(retry_prop.proposed.index, retry_prop.proposed.term);
    defer poll_a.deinit(testing.allocator);
    const poll_b = rep_b.raft.pollProposal(retry_prop.proposed.index, retry_prop.proposed.term);
    defer poll_b.deinit(testing.allocator);
    try testing.expect(poll_a == .committed and poll_a.committed == .err and poll_a.committed.err == .receipt_expired);
    try testing.expect(poll_b == .committed and poll_b.committed == .err and poll_b.committed.err == .receipt_expired);

    for ([_]*NodeCtx{ rep_a, rep_b }) |n| {
        try testing.expectEqual(@as(u64, 5), try n.pe.currentRevision("acme", null));
        const v3 = try n.pe.get(try Path.parse("/orgs/acme/posts/p03/v"), null, null);
        defer v3.deinit(testing.allocator);
        try testing.expectEqual(@as(i64, 3), v3.int64);
    }

    // 5. Replicate pass 2 of advance_gc_floor at the SAME floor (new_gc_floor == cur_floor == 4)
    // -> remaining receipts m03/m04 are deleted AND hasReceiptSweepPending == false on BOTH replicas!
    _ = try rep_a.raft.proposeCommand(.{ .advance_gc_floor = .{
        .partition_id = "acme",
        .new_gc_floor = 4,
        .max_sweep_receipts = 2,
    } });
    for (0..50) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    for ([_]*NodeCtx{ rep_a, rep_b }) |n| {
        try testing.expectEqual(@as(u64, 4), try n.pe.gcFloorRevision("acme", null));
        try testing.expect(!(try hasReceiptSweepPending(testing.allocator, &n.lsm, "acme")));
        try testing.expect((try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m03", null)) == null);
        try testing.expect((try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m04", null)) == null);
        const live_r5 = (try partition.Receipts.lookup(testing.allocator, &n.lsm, "acme", "c1", "m05", null)).?;
        defer live_r5.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 5), live_r5.revision);
    }
}

test "Stale InstallSnapshotResp does not clear eviction, AppendEntriesResp heals eviction immediately, and malformed/v1 frames do not abort step()" {
    const testing = std.testing;

    var rng = Rng.init(9202);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 2_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(9200 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "j2_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(
                alloc,
                nid,
                &NodeIds,
                .{
                    .auto_compact_threshold = 0,
                    .snapshot_chunk_bytes = 1024,
                },
                clk,
                &self.node_rng,
                net,
                &self.pe,
                &self.rls,
                null,
                null,
                null,
            );
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;
    const dead_idx: usize = (li + 1) % 3;
    const healthy_idx: usize = (li + 2) % 3;
    const leader_id = nodes[li].raft.node_id;
    const dead_id = nodes[dead_idx].raft.node_id;
    const healthy_id = nodes[healthy_idx].raft.node_id;

    // Isolate dead follower, commit 10 writes, compact log, trigger initial snapshot transfer, then evict after 60s
    try sim_net.isolateNode(dead_id, &NodeIds, true);
    var payload_buf: [256]u8 = @splat('J');
    for (0..10) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/j2s{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "j2-seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = &payload_buf } },
        });
        defer doc.deinit(testing.allocator);
        _ = try nodes[li].raft.proposeMutation(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null);
        for (0..6) |_| {
            clock.advanceMs(5);
            for (nodes, 0..) |n, idx| {
                if (idx != dead_idx) try n.raft.step();
            }
        }
    }
    try nodes[li].raft.compactLog(nodes[li].raft.applied_index);

    for (0..20) |_| {
        clock.advanceMs(10);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
        if (nodes[li].raft.peer_snap_progress.count() > 0 and nodes[li].raft.cached_snapshot != null) break;
    }
    try testing.expectEqual(@as(usize, 1), nodes[li].raft.peer_snap_progress.count());

    // Advance 62s so dead_id is evicted
    for (0..1240) |_| {
        clock.advanceMs(50);
        for (nodes, 0..) |n, idx| {
            if (idx != dead_idx) try n.raft.step();
        }
    }
    try testing.expect(nodes[li].raft.isLeader());
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());

    const cur_term = nodes[li].raft.log.currentTerm();
    const active_snap_idx = nodes[li].raft.cached_snapshot.?.index;
    const active_snap_total = nodes[li].raft.cached_snapshot.?.sender.total_bytes;
    const snap_id_before = nodes[li].raft.cached_snapshot.?.snapshot_id;
    const next_snap_id_before = nodes[li].raft.next_snapshot_id;

    // 1. Delayed same-term InstallSnapshotResp(success=true) with obsolete snapshot_index
    //    or out-of-bounds next_offset MUST NOT clear eviction or trigger a fresh rebuild!
    try nodes[li].raft.onInstallSnapshotResp(dead_id, .{
        .term = cur_term,
        .last_included_index = active_snap_idx - 1,
        .success = true,
        .next_offset = 100,
        .done = false,
    });
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());
    try testing.expectEqual(snap_id_before, nodes[li].raft.cached_snapshot.?.snapshot_id);
    try testing.expectEqual(next_snap_id_before, nodes[li].raft.next_snapshot_id);

    try nodes[li].raft.onInstallSnapshotResp(dead_id, .{
        .term = cur_term,
        .last_included_index = active_snap_idx - 1,
        .success = true,
        .next_offset = active_snap_total,
        .done = true,
    });
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(next_snap_id_before, nodes[li].raft.next_snapshot_id);

    try nodes[li].raft.onInstallSnapshotResp(dead_id, .{
        .term = cur_term,
        .last_included_index = active_snap_idx,
        .success = true,
        .next_offset = active_snap_total + 1,
        .done = false,
    });
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try testing.expectEqual(@as(usize, 0), nodes[li].raft.peer_snap_progress.count());
    try testing.expectEqual(next_snap_id_before, nodes[li].raft.next_snapshot_id);

    // 2. Valid same-term AppendEntriesResp from an evicted peer clears eviction immediately!
    // First, conflict_index == 0 with success == false does NOT clear eviction.
    try nodes[li].raft.onAppendEntriesResp(dead_id, .{
        .term = cur_term,
        .success = false,
        .match_index = 0,
        .conflict_index = 0,
        .conflict_term = 0,
        .heartbeat_seq = 0,
    });
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));

    // A same-term AppendEntriesResp with conflict_index > 0 clears eviction IMMEDIATELY (no 60s wait)!
    try nodes[li].raft.onAppendEntriesResp(dead_id, .{
        .term = cur_term,
        .success = false,
        .match_index = 0,
        .conflict_index = 1,
        .conflict_term = 0,
        .heartbeat_seq = 0,
    });
    try testing.expect(!nodes[li].raft.evicted_snap_peers.contains(dead_id));

    // And a same-term AppendEntriesResp with success == true also clears eviction immediately!
    try nodes[li].raft.evicted_snap_peers.put(testing.allocator, dead_id, clock.clock().nowNs());
    try testing.expect(nodes[li].raft.evicted_snap_peers.contains(dead_id));
    try nodes[li].raft.onAppendEntriesResp(dead_id, .{
        .term = cur_term,
        .success = true,
        .match_index = nodes[li].raft.log.lastIndex(),
        .heartbeat_seq = nodes[li].raft.next_heartbeat_seq,
    });
    try testing.expect(!nodes[li].raft.evicted_snap_peers.contains(dead_id));

    // 3. Malformed / v1 frames in pollRecvRpc increment rpc_decode_errors without aborting step()
    //    timers, heartbeats, or remaining valid frames!
    sim_net.healAll();
    const hb_before = nodes[li].raft.last_heartbeat_sent_ns;
    const decode_errs_before = nodes[li].raft.rpc_decode_errors;

    // Craft a v1-versioned frame with valid magic & CRC32C -> UnsupportedVersion
    var v1_frame: [16]u8 = undefined;
    std.mem.writeInt(u32, v1_frame[0..4], raft_transport.rpc_magic, .little);
    v1_frame[4] = 1; // legacy v1 version
    v1_frame[5] = @backingInt(raft_transport.RaftMsgType.request_vote_resp);
    @memset(v1_frame[6..12], 0);
    const v1_crc = storage.wal.Crc32c.hash(v1_frame[0..12]);
    std.mem.writeInt(u32, v1_frame[12..16], v1_crc, .little);

    // Inject v1 frame + corrupt truncated frame + valid AppendEntriesResp queued behind them
    try sim_net.networkIO().send(healthy_id, leader_id, &v1_frame);
    try sim_net.networkIO().send(healthy_id, leader_id, "CORRUPT");
    const target_hb_seq = nodes[li].raft.next_heartbeat_seq + 50;
    try raft_transport.sendRpc(testing.allocator, sim_net.networkIO(), healthy_id, leader_id, .{
        .append_entries_resp = .{
            .term = cur_term,
            .success = true,
            .match_index = nodes[li].raft.log.lastIndex(),
            .heartbeat_seq = target_hb_seq,
        },
    });

    // Advance past network latency and heartbeat interval, then run leader step()
    clock.advanceMs(60);
    try nodes[li].raft.step();

    try testing.expectEqual(decode_errs_before + 2, nodes[li].raft.rpc_decode_errors);
    try testing.expect(nodes[li].raft.last_heartbeat_sent_ns > hb_before);
    try testing.expectEqual(target_hb_seq, nodes[li].raft.peer_hb_ack_seq.get(healthy_id).?);
}

test "proposeCommandBatch + batch-coalesced single-fsync applyCommitted replicates atomically" {
    const testing = std.testing;
    var rng = Rng.init(1101);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_net = io_mod.SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 3_000_000,
    });
    defer sim_net.deinit();

    const NodeIds = [_]NodeId{ 1, 2, 3 };
    const NodeCtx = struct {
        sim_io: io_mod.SimStorageIO,
        lsm: storage.LsmEngine,
        boundaries: model.BoundaryRegistry,
        schemas: model.SchemaRegistry,
        rls: RlsEngine,
        pe: PartitionEngine,
        raft: RaftNode,
        node_rng: Rng,

        fn initNode(alloc: Allocator, nid: NodeId, clk: Clock, net: io_mod.NetworkIO) !*@This() {
            const self = try alloc.create(@This());
            errdefer alloc.destroy(self);
            self.node_rng = Rng.init(1100 + nid);
            self.sim_io = io_mod.SimStorageIO.init(alloc, &self.node_rng, .{});
            errdefer self.sim_io.deinit();
            self.lsm = try storage.LsmEngine.open(alloc, self.sim_io.storageIO(), clk, "raft_node", .{});
            errdefer self.lsm.close();
            self.boundaries = try model.BoundaryRegistry.initDefault(alloc, 8);
            errdefer self.boundaries.deinit();
            self.schemas = model.SchemaRegistry.init(alloc);
            errdefer self.schemas.deinit();
            self.rls = RlsEngine.init(alloc);
            errdefer self.rls.deinit();
            self.pe = try PartitionEngine.init(alloc, &self.lsm, &self.boundaries, &self.schemas, &self.rls, null, null, .{}, clk);
            errdefer self.pe.deinit();
            self.raft = try RaftNode.init(alloc, nid, &NodeIds, .{ .auto_compact_threshold = 0 }, clk, &self.node_rng, net, &self.pe, &self.rls, null, null, null);
            return self;
        }

        fn deinitNode(self: *@This(), alloc: Allocator) void {
            self.raft.deinit();
            self.pe.deinit();
            self.rls.deinit();
            self.schemas.deinit();
            self.boundaries.deinit();
            self.lsm.close();
            self.sim_io.deinit();
            alloc.destroy(self);
        }
    };

    var n1 = try NodeCtx.initNode(testing.allocator, 1, clock.clock(), sim_net.networkIO());
    defer n1.deinitNode(testing.allocator);
    var n2 = try NodeCtx.initNode(testing.allocator, 2, clock.clock(), sim_net.networkIO());
    defer n2.deinitNode(testing.allocator);
    var n3 = try NodeCtx.initNode(testing.allocator, 3, clock.clock(), sim_net.networkIO());
    defer n3.deinitNode(testing.allocator);
    const nodes = [_]*NodeCtx{ n1, n2, n3 };

    var leader_idx: ?usize = null;
    for (0..150) |_| {
        clock.advanceMs(5);
        for (nodes, 0..) |n, idx| {
            try n.raft.step();
            if (n.raft.isLeader()) leader_idx = idx;
        }
        if (leader_idx != null) break;
    }
    const li = leader_idx.?;

    var docs: [8]Value = undefined;
    var cmds: [8]RaftCommand = undefined;
    var mid_bufs: [8][16]u8 = undefined;
    var path_bufs: [8][32]u8 = undefined;
    for (0..8) |i| {
        docs[i] = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "v", .value = .{ .int64 = @intCast(i * 10) } },
        });
        const mid = try std.fmt.bufPrint(&mid_bufs[i], "batch-{d}", .{i});
        const pstr = try std.fmt.bufPrint(&path_bufs[i], "/orgs/b/items/i{d}", .{i});
        cmds[i] = .{ .mutate = .{
            .env = .{
                .client_id = "c-batch",
                .mutation_id = mid,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = docs[i],
                .base_revision = 0,
            },
            .auth = null,
        } };
    }
    defer for (0..8) |i| docs[i].deinit(testing.allocator);

    const seq_before = nodes[li].lsm.durableSeq();
    var results: [8]BatchProposalOutcome = undefined;
    try nodes[li].raft.proposeCommandBatch(&cmds, &results);
    const seq_after_propose = nodes[li].lsm.durableSeq();

    // All 8 commands proposed in ONE atomic RaftLog WAL batch (exactly +1 durable seq / 1 fsync, not 8!)
    try testing.expectEqual(seq_before + 1, seq_after_propose);
    for (0..8) |i| {
        try testing.expect(results[i] == .proposed);
        if (i > 0) {
            try testing.expectEqual(results[i - 1].proposed.index + 1, results[i].proposed.index);
        }
    }

    // Replicate & batch-apply across all 3 nodes
    for (0..40) |_| {
        clock.advanceMs(5);
        for (nodes) |n| try n.raft.step();
    }

    const expected_applied = results[7].proposed.index;
    for (nodes) |n| {
        try testing.expectEqual(expected_applied, n.raft.applied_index);
        for (0..8) |i| {
            const pstr = try std.fmt.bufPrint(&path_bufs[i], "/orgs/b/items/i{d}", .{i});
            const rec = try n.pe.get(try Path.parse(pstr), null, null);
            defer rec.deinit(testing.allocator);
            try testing.expect(rec == .object);
            try testing.expectEqual(@as(i64, @intCast(i * 10)), rec.getField("v").int64);
        }
    }
}
