const std = @import("std");
const Allocator = std.mem.Allocator;
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const security = @import("../security/mod.zig");
const index_manager = @import("index_manager.zig");

const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const RawPolicy = security.RawPolicy;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;

pub const catalog_partition_id = index_manager.IndexManager.catalog_partition_id;
const rls_policy_prefix = "rls_policy:";
const rls_policy_end = "rls_policy;";
const member_prefix = "member:";
const member_end = "member;";
const boundary_prefix = "boundary:";
const boundary_end = "boundary;";
const sec_ver_key = "security_version";
const catalog_codec_version: u8 = 1;

/// Durable `0x05 | "__catalog__"` persistence for RLS policies, org memberships,
/// and monotonic `security_version` so security configuration survives restarts,
/// crashes, and backup/restore identically.
pub const SecurityCatalog = struct {
    pub fn encodeRawPolicyAlloc(allocator: Allocator, raw: RawPolicy) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        try buf.append(allocator, catalog_codec_version);
        try appendStr(&buf, allocator, raw.pattern);
        try appendOptStr(&buf, allocator, raw.can_get);
        try appendOptStr(&buf, allocator, raw.can_list);
        try appendOptStr(&buf, allocator, raw.can_create);
        try appendOptStr(&buf, allocator, raw.can_update);
        try appendOptStr(&buf, allocator, raw.can_delete);
        return buf.toOwnedSlice(allocator);
    }

    const DecodedRawPolicy = struct {
        pattern: []u8,
        can_get: ?[]u8,
        can_list: ?[]u8,
        can_create: ?[]u8,
        can_update: ?[]u8,
        can_delete: ?[]u8,

        fn asRaw(self: DecodedRawPolicy) RawPolicy {
            return .{
                .pattern = self.pattern,
                .can_get = self.can_get,
                .can_list = self.can_list,
                .can_create = self.can_create,
                .can_update = self.can_update,
                .can_delete = self.can_delete,
            };
        }

        fn deinit(self: DecodedRawPolicy, allocator: Allocator) void {
            allocator.free(self.pattern);
            if (self.can_get) |s| allocator.free(s);
            if (self.can_list) |s| allocator.free(s);
            if (self.can_create) |s| allocator.free(s);
            if (self.can_update) |s| allocator.free(s);
            if (self.can_delete) |s| allocator.free(s);
        }
    };

    fn decodeRawPolicy(allocator: Allocator, bytes: []const u8) error{ CorruptCatalog, OutOfMemory }!DecodedRawPolicy {
        if (bytes.len < 6 or bytes[0] != catalog_codec_version) return error.CorruptCatalog;
        var pos: usize = 1;
        const pattern = try readStr(bytes, &pos, allocator);
        errdefer allocator.free(pattern);
        const cg = try readOptStr(bytes, &pos, allocator);
        errdefer if (cg) |s| allocator.free(s);
        const cl = try readOptStr(bytes, &pos, allocator);
        errdefer if (cl) |s| allocator.free(s);
        const cc = try readOptStr(bytes, &pos, allocator);
        errdefer if (cc) |s| allocator.free(s);
        const cu = try readOptStr(bytes, &pos, allocator);
        errdefer if (cu) |s| allocator.free(s);
        const cd = try readOptStr(bytes, &pos, allocator);
        errdefer if (cd) |s| allocator.free(s);
        if (pos != bytes.len) return error.CorruptCatalog;
        return .{
            .pattern = pattern,
            .can_get = cg,
            .can_list = cl,
            .can_create = cc,
            .can_update = cu,
            .can_delete = cd,
        };
    }

    pub fn persistPolicy(
        allocator: Allocator,
        lsm: *LsmEngine,
        raw: RawPolicy,
        new_security_version: u64,
        sync: bool,
    ) anyerror!u64 {
        var wb = WriteBatch.init(allocator);
        defer wb.deinit();

        const meta_name = try std.fmt.allocPrint(allocator, "{s}{s}", .{ rls_policy_prefix, raw.pattern });
        defer allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, meta_name);
        defer allocator.free(key);
        const val = try encodeRawPolicyAlloc(allocator, raw);
        defer allocator.free(val);
        try wb.put(key, val);

        try stageSecurityVersion(allocator, &wb, new_security_version);
        return lsm.applyWriteBatch(&wb, sync);
    }

    pub fn persistGrantMembership(
        allocator: Allocator,
        lsm: *LsmEngine,
        org_id: []const u8,
        uid: []const u8,
        role: []const u8,
        new_security_version: u64,
        sync: bool,
    ) anyerror!u64 {
        var wb = WriteBatch.init(allocator);
        defer wb.deinit();

        const meta_name = try buildMemberMetaKey(allocator, org_id, uid);
        defer allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, meta_name);
        defer allocator.free(key);

        const val = try encodeMemberRecord(allocator, org_id, uid, role);
        defer allocator.free(val);
        try wb.put(key, val);

        try stageSecurityVersion(allocator, &wb, new_security_version);
        return lsm.applyWriteBatch(&wb, sync);
    }

    pub fn persistRevokeMembership(
        allocator: Allocator,
        lsm: *LsmEngine,
        org_id: []const u8,
        uid: []const u8,
        new_security_version: u64,
        sync: bool,
    ) anyerror!u64 {
        var wb = WriteBatch.init(allocator);
        defer wb.deinit();

        const meta_name = try buildMemberMetaKey(allocator, org_id, uid);
        defer allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, meta_name);
        defer allocator.free(key);
        try wb.delete(key);

        try stageSecurityVersion(allocator, &wb, new_security_version);
        return lsm.applyWriteBatch(&wb, sync);
    }

    /// Reloads persisted RLS policies, org memberships, and `security_version` on startup.
    pub fn loadSecurityCatalog(
        allocator: Allocator,
        lsm: *const LsmEngine,
        rls: *RlsEngine,
        ms: *MembershipStore,
        tracker: *SecurityVersionTracker,
        snapshot_seq: ?u64,
    ) anyerror!void {
        // 1. Load security_version
        {
            const sv_key = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, sec_ver_key);
            defer allocator.free(sv_key);
            if (try lsm.getWithAllocator(allocator, sv_key, snapshot_seq)) |raw| {
                defer allocator.free(raw);
                if (raw.len >= 8) {
                    const loaded_ver = std.mem.readInt(u64, raw[0..8], .big);
                    if (loaded_ver > tracker.currentVersion()) {
                        tracker.setVersion(loaded_ver);
                    }
                }
            }
        }

        // 2. Load RLS policies
        {
            const start_k = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, rls_policy_prefix);
            defer allocator.free(start_k);
            const end_k = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, rls_policy_end);
            defer allocator.free(end_k);

            var it = try lsm.iterator(start_k, end_k, snapshot_seq);
            defer it.deinit();
            while (try it.next()) |kv| {
                const dec = decodeRawPolicy(allocator, kv.value) catch continue;
                defer dec.deinit(allocator);
                rls.registerPolicy(dec.asRaw()) catch continue;
            }
        }

        // 3. Load Memberships silently (without bumping security_version)
        {
            const start_k = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, member_prefix);
            defer allocator.free(start_k);
            const end_k = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, member_end);
            defer allocator.free(end_k);

            var it = try lsm.iterator(start_k, end_k, snapshot_seq);
            defer it.deinit();
            while (try it.next()) |kv| {
                const m = decodeMemberRecord(allocator, kv.value) catch continue;
                defer {
                    allocator.free(m.org_id);
                    allocator.free(m.uid);
                    allocator.free(m.role);
                }
                try ms.putMembershipSilent(m.org_id, m.uid, m.role);
            }
        }
    }

    /// Durably persists a dynamic record boundary rule under `0x05 | "__catalog__" | "boundary:<pattern>"`.
    pub fn stageBoundary(
        allocator: Allocator,
        wb: *WriteBatch,
        pattern: []const u8,
        partition_source: []const u8,
        partition_is_literal: bool,
        bucket_var: ?[]const u8,
        bucket_count: u32,
    ) Allocator.Error!void {
        const meta_name = try std.fmt.allocPrint(allocator, "{s}{s}", .{ boundary_prefix, pattern });
        defer allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, meta_name);
        defer allocator.free(key);

        var val: std.ArrayList(u8) = .empty;
        defer val.deinit(allocator);
        try val.append(allocator, catalog_codec_version);
        try val.append(allocator, @intFromBool(partition_is_literal));
        var bc4: [4]u8 = undefined;
        std.mem.writeInt(u32, &bc4, bucket_count, .little);
        try val.appendSlice(allocator, &bc4);
        try appendStr(&val, allocator, pattern);
        try appendStr(&val, allocator, partition_source);
        try appendOptStr(&val, allocator, bucket_var);

        try wb.put(key, val.items);
    }

    pub fn persistBoundary(
        allocator: Allocator,
        lsm: *LsmEngine,
        pattern: []const u8,
        partition_source: []const u8,
        partition_is_literal: bool,
        bucket_var: ?[]const u8,
        bucket_count: u32,
        sync: bool,
    ) anyerror!u64 {
        var wb = WriteBatch.init(allocator);
        defer wb.deinit();
        try stageBoundary(allocator, &wb, pattern, partition_source, partition_is_literal, bucket_var, bucket_count);
        return lsm.applyWriteBatch(&wb, sync);
    }

    /// Loads all persisted dynamic boundary rules into `boundaries` (idempotent over defaults).
    pub fn loadBoundaries(
        allocator: Allocator,
        lsm: *const LsmEngine,
        boundaries: *@import("../model/mod.zig").BoundaryRegistry,
        snapshot_seq: ?u64,
    ) anyerror!void {
        const start_k = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, boundary_prefix);
        defer allocator.free(start_k);
        const end_k = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, boundary_end);
        defer allocator.free(end_k);

        var it = try lsm.iterator(start_k, end_k, snapshot_seq);
        defer it.deinit();
        while (try it.next()) |kv| {
            const raw = kv.value;
            if (raw.len < 6 or raw[0] != catalog_codec_version) continue;
            const is_lit = raw[1] != 0;
            const bcount = std.mem.readInt(u32, raw[2..6], .little);
            var pos: usize = 6;
            const pat = readStr(raw, &pos, allocator) catch continue;
            defer allocator.free(pat);
            const psrc = readStr(raw, &pos, allocator) catch continue;
            defer allocator.free(psrc);
            const bvar = readOptStr(raw, &pos, allocator) catch continue;
            defer if (bvar) |b| allocator.free(b);
            boundaries.addOrReplaceRule(pat, psrc, is_lit, bvar, bcount) catch continue;
        }
    }
};

fn stageSecurityVersion(allocator: Allocator, wb: *WriteBatch, ver: u64) Allocator.Error!void {
    const sv_key = try storage_codec.encodeMetaKey(allocator, catalog_partition_id, sec_ver_key);
    defer allocator.free(sv_key);
    var vbuf: [8]u8 = undefined;
    std.mem.writeInt(u64, &vbuf, ver, .big);
    try wb.put(sv_key, &vbuf);
}

fn buildMemberMetaKey(allocator: Allocator, org_id: []const u8, uid: []const u8) Allocator.Error![]u8 {
    // Hex-encode org_id length prefix so arbitrary org_id/uid characters never collide
    return std.fmt.allocPrint(allocator, "{s}{d}:{s}:{s}", .{ member_prefix, org_id.len, org_id, uid });
}

fn encodeMemberRecord(allocator: Allocator, org_id: []const u8, uid: []const u8, role: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, catalog_codec_version);
    try appendStr(&buf, allocator, org_id);
    try appendStr(&buf, allocator, uid);
    try appendStr(&buf, allocator, role);
    return buf.toOwnedSlice(allocator);
}

fn decodeMemberRecord(allocator: Allocator, bytes: []const u8) error{ CorruptCatalog, OutOfMemory }!struct {
    org_id: []u8,
    uid: []u8,
    role: []u8,
} {
    if (bytes.len < 13 or bytes[0] != catalog_codec_version) return error.CorruptCatalog;
    var pos: usize = 1;
    const org_id = try readStr(bytes, &pos, allocator);
    errdefer allocator.free(org_id);
    const uid = try readStr(bytes, &pos, allocator);
    errdefer allocator.free(uid);
    const role = try readStr(bytes, &pos, allocator);
    errdefer allocator.free(role);
    if (pos != bytes.len) return error.CorruptCatalog;
    return .{ .org_id = org_id, .uid = uid, .role = role };
}

fn appendStr(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    var len4: [4]u8 = undefined;
    std.mem.writeInt(u32, &len4, @intCast(s.len), .little);
    try buf.appendSlice(allocator, &len4);
    try buf.appendSlice(allocator, s);
}

fn appendOptStr(buf: *std.ArrayList(u8), allocator: Allocator, s_opt: ?[]const u8) Allocator.Error!void {
    if (s_opt) |s| {
        try buf.append(allocator, 1);
        try appendStr(buf, allocator, s);
    } else {
        try buf.append(allocator, 0);
    }
}

fn readStr(bytes: []const u8, pos: *usize, allocator: Allocator) error{ CorruptCatalog, OutOfMemory }![]u8 {
    if (pos.* + 4 > bytes.len) return error.CorruptCatalog;
    const len = std.mem.readInt(u32, bytes[pos.*..][0..4], .little);
    pos.* += 4;
    if (pos.* + len > bytes.len) return error.CorruptCatalog;
    const dup = try allocator.dupe(u8, bytes[pos.* .. pos.* + len]);
    pos.* += len;
    return dup;
}

fn readOptStr(bytes: []const u8, pos: *usize, allocator: Allocator) error{ CorruptCatalog, OutOfMemory }!?[]u8 {
    if (pos.* >= bytes.len) return error.CorruptCatalog;
    const flag = bytes[pos.*];
    pos.* += 1;
    if (flag == 0) return null;
    if (flag != 1) return error.CorruptCatalog;
    return try readStr(bytes, pos, allocator);
}

test "SecurityCatalog persists and reloads RLS policies, memberships, revocations, and security_version across reopen" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const model = @import("../model/mod.zig");

    var rng = io_mod.Rng.init(8881);
    var clk = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // 1. Persist RLS policy + Alice & Bob memberships, then revoke Bob
    {
        var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "sec_cat_db", .{});
        defer lsm.close();
        var tracker = SecurityVersionTracker.init(1);
        var ms = MembershipStore.init(testing.allocator, &tracker);
        defer ms.deinit();
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();

        const raw = RawPolicy{
            .pattern = "/orgs/$orgId/posts/$postId",
            .can_get = "isMember($orgId)",
            .can_list = "isMember($orgId) && record.visibility == 'public'",
            .can_create = "isMember($orgId)",
        };
        try rls.registerPolicy(raw);
        const ev_rule = try ms.recordRuleUpdate(raw.pattern);
        _ = try SecurityCatalog.persistPolicy(testing.allocator, &lsm, raw, ev_rule.new_security_version, true);

        const ev_a = try ms.grantMembership("acme", "alice", "admin");
        _ = try SecurityCatalog.persistGrantMembership(testing.allocator, &lsm, "acme", "alice", "admin", ev_a.new_security_version, true);

        const ev_b = try ms.grantMembership("acme", "bob", "member");
        _ = try SecurityCatalog.persistGrantMembership(testing.allocator, &lsm, "acme", "bob", "member", ev_b.new_security_version, true);

        const ev_rev = try ms.revokeMembership("acme", "bob");
        _ = try SecurityCatalog.persistRevokeMembership(testing.allocator, &lsm, "acme", "bob", ev_rev.new_security_version, true);
        try testing.expectEqual(@as(u64, 5), tracker.currentVersion());
    }

    // 2. Reopen LSM and verify policies, memberships, revocation, and security_version=5 are restored identically
    {
        var lsm2 = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "sec_cat_db", .{});
        defer lsm2.close();
        var tracker2 = SecurityVersionTracker.init(1);
        var ms2 = MembershipStore.init(testing.allocator, &tracker2);
        defer ms2.deinit();
        var rls2 = RlsEngine.init(testing.allocator);
        defer rls2.deinit();

        try SecurityCatalog.loadSecurityCatalog(testing.allocator, &lsm2, &rls2, &ms2, &tracker2, null);

        try testing.expectEqual(@as(u64, 5), tracker2.currentVersion());
        try testing.expect(ms2.isMember("acme", "alice", "admin"));
        try testing.expect(!ms2.isMember("acme", "bob", null));

        const claims = try model.buildCanonicalObject(testing.allocator, &.{});
        defer claims.deinit(testing.allocator);
        const alice = security.AuthContext{ .uid = "alice", .claims = claims, .security_version = 5, .authenticated = true };
        const bob = security.AuthContext{ .uid = "bob", .claims = claims, .security_version = 5, .authenticated = true };
        const p = try model.Path.parse("/orgs/acme/posts/p1");
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "visibility", .value = .{ .string = "public" } },
        });
        defer doc.deinit(testing.allocator);

        try testing.expect(rls2.canList(p, alice, doc, ms2.lookup()));
        try testing.expect(!rls2.canList(p, bob, doc, ms2.lookup()));
    }
}
