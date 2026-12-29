const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const security = @import("../security/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");

const Path = model.Path;
const Value = model.Value;
const BoundaryRegistry = model.BoundaryRegistry;
const ErrorCode = model.ErrorCode;
const TxPayload = model.TxPayload;
const ChangeEvent = model.ChangeEvent;
const RecordEnvelope = model.RecordEnvelope;
const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const IndexManager = index_mod.IndexManager;
const ChangeJournal = journal_mod.ChangeJournal;
const RlsEngine = security.RlsEngine;
const AuthContext = security.AuthContext;
const MembershipLookup = security.MembershipLookup;

/// Single-partition serializable OCC validator.
/// - Enforces single-partition boundary (`CROSS_PARTITION_TX_NOT_SUPPORTED`)
/// - Authorizes point `read_set` (`canGet`) BEFORE OCC comparison so unauthorized
///   existing and absent records are indistinguishable (`PERMISSION_DENIED`)
/// - Validates `range_reads` against `ChangeJournal` for phantom conflicts (`TX_CONFLICT`)
///   while authorizing range scope & events via `canList` so hidden records cannot act as an oracle
pub const TxExecutor = struct {
    pub const max_occ_journal_scan_events: usize = 4096;
    pub const max_occ_journal_scan_bytes: usize = 4 * 1024 * 1024;

    pub fn validateOcc(
        allocator: Allocator,
        lsm: *const LsmEngine,
        boundaries: *const BoundaryRegistry,
        index_mgr: *const IndexManager,
        tx: TxPayload,
        current_revision: u64,
        gc_floor_revision: u64,
        snapshot_seq: ?u64,
    ) anyerror!ErrorCode {
        return validateOccAuthorized(
            allocator,
            lsm,
            boundaries,
            index_mgr,
            tx,
            current_revision,
            gc_floor_revision,
            snapshot_seq,
            null,
            null,
            null,
        );
    }

    pub fn validateOccAuthorized(
        allocator: Allocator,
        lsm: *const LsmEngine,
        boundaries: *const BoundaryRegistry,
        index_mgr: *const IndexManager,
        tx: TxPayload,
        current_revision: u64,
        gc_floor_revision: u64,
        snapshot_seq: ?u64,
        rls: ?*const RlsEngine,
        membership: ?MembershipLookup,
        auth: ?AuthContext,
    ) anyerror!ErrorCode {
        // 1. Enforce single-partition boundary across read_set and ops
        for (tx.read_set) |rs| {
            const res = boundaries.resolve(allocator, rs.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .invalid_path,
            };
            defer res.deinit(allocator);
            if (!std.mem.eql(u8, res.partition_id, tx.partition_id)) {
                return .cross_partition_tx_not_supported;
            }
        }
        for (tx.ops) |op| {
            const res = boundaries.resolve(allocator, op.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .invalid_path,
            };
            defer res.deinit(allocator);
            if (!std.mem.eql(u8, res.partition_id, tx.partition_id)) {
                return .cross_partition_tx_not_supported;
            }
        }

        // 2. Authorize & validate point read_set.
        // Authorize EVERY read_set path BEFORE comparing (revision, generation) so unauthorized
        // existing and absent records both return uniform `.permission_denied` (no existence oracle).
        for (tx.read_set) |rs| {
            const res = boundaries.resolve(allocator, rs.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .invalid_path,
            };
            defer res.deinit(allocator);

            const rec_key = try storage_codec.encodeRecordKey(allocator, tx.partition_id, res.boundary_path);
            defer allocator.free(rec_key);

            const raw_opt = try lsm.getWithAllocator(allocator, rec_key, snapshot_seq);
            if (raw_opt) |raw| {
                defer allocator.free(raw);
                const rec = try storage_codec.decodeRecordValue(allocator, tx.partition_id, res.boundary_path, raw);
                defer rec.deinit(allocator);
                if (auth) |ctx| {
                    if (rls) |rls_eng| {
                        const doc_opt: ?Value = if (!rec.deleted and rec.payload == .object) rec.payload else null;
                        if (!rls_eng.canGet(res.boundary_path, ctx, doc_opt, membership)) {
                            return .permission_denied;
                        }
                    }
                }
                if (rec.revision != rs.expected_revision or rec.generation != rs.expected_generation) {
                    return .tx_conflict;
                }
            } else {
                if (auth) |ctx| {
                    if (rls) |rls_eng| {
                        if (!rls_eng.canGet(res.boundary_path, ctx, null, membership)) {
                            return .permission_denied;
                        }
                    }
                }
                if (rs.expected_revision != 0 or rs.expected_generation != 0) {
                    return .tx_conflict;
                }
            }
        }

        // 3. Authorize & validate range_reads for phantom conflicts via ChangeJournal
        if (tx.range_reads.len > 0) {
            // Pre-check static collection list permission when auth+rls are present so unauthorized
            // range probes return `.permission_denied` instead of leaking gc_floor/conflict state
            // or scanning the journal. Fail-closed on empty/unparseable primary range keys.
            if (auth) |ctx| {
                if (rls) |rls_eng| {
                    for (tx.range_reads) |rr| {
                        if (rr.index_id == 0) {
                            const range_path_owned = extractPrimaryRangePath(allocator, tx.partition_id, rr.start_key) orelse return .permission_denied;
                            defer allocator.free(range_path_owned);
                            const sp = Path.parse(range_path_owned) catch return .permission_denied;
                            const col = if (rls_eng.findPolicyForList(sp) != null) sp else (sp.parent() orelse sp);
                            const plan_c = rls_eng.extractListPredicates(allocator, col, ctx, membership) catch return .permission_denied;
                            defer plan_c.deinit(allocator);
                            if (!plan_c.allowed) return .permission_denied;
                        } else {
                            const idx_def = index_mgr.getIndex(rr.index_id) orelse return .permission_denied;
                            // Reject if no policy allows listing this collection for caller when static check denies.
                            // Always precheck `idx_def.collection_pattern` (even for empty or `0x02`-encoded `start_key`),
                            // and also check raw `'/'`-prefixed start_key when provided.
                            if (rr.start_key.len > 0 and rr.start_key[0] == '/') {
                                const sp = Path.parse(rr.start_key) catch return .permission_denied;
                                const col = if (rls_eng.findPolicyForList(sp) != null) sp else (sp.parent() orelse sp);
                                const plan_c = rls_eng.extractListPredicates(allocator, col, ctx, membership) catch return .permission_denied;
                                defer plan_c.deinit(allocator);
                                if (!plan_c.allowed) return .permission_denied;
                            }
                            if (idx_def.collection_group or std.mem.startsWith(u8, idx_def.collection_pattern, "**/")) {
                                const cid = BoundaryRegistry.extractCollectionGroupId(idx_def.collection_pattern) orelse return .permission_denied;
                                if (!rls_eng.isCollectionGroupListFeasible(cid, null, ctx, membership)) {
                                    return .permission_denied;
                                }
                            } else {
                                var bound_buf: [1]security.PathVar = undefined;
                                const bound_vars = extractPartitionBoundVars(boundaries, idx_def.collection_pattern, tx.partition_id, &bound_buf);
                                if (!rls_eng.isCollectionPatternListFeasible(idx_def.collection_pattern, bound_vars, ctx, membership)) {
                                    return .permission_denied;
                                }
                            }
                        }
                    }
                }
            }

            var min_snap_rev: u64 = std.math.maxInt(u64);
            var need_scan = false;

            for (tx.range_reads) |rr| {
                if (rr.snapshot_revision < gc_floor_revision) {
                    return .tx_conflict;
                }
                if (rr.snapshot_revision < current_revision) {
                    if (rr.snapshot_revision < min_snap_rev) {
                        min_snap_rev = rr.snapshot_revision;
                    }
                    need_scan = true;
                }
            }

            if (need_scan) {
                var stream = ChangeJournal.streamRange(
                    allocator,
                    lsm,
                    tx.partition_id,
                    min_snap_rev,
                    current_revision,
                    snapshot_seq,
                ) catch |err| switch (err) {
                    error.CursorExpired => return .tx_conflict,
                    else => return err,
                };
                defer stream.deinit();

                var scanned_events: usize = 0;
                var scanned_bytes: usize = 0;

                while (try stream.next()) |item| {
                    const ev = item.event;
                    defer ev.deinit(allocator);

                    scanned_events += 1;
                    scanned_bytes +|= item.encoded_bytes;
                    if (scanned_events > max_occ_journal_scan_events or scanned_bytes > max_occ_journal_scan_bytes) {
                        return .tx_conflict;
                    }

                    // Filter events by caller's canList permission per row image so neither
                    // hidden records nor hidden pre/post-transition images can trigger an
                    // observable tx_conflict oracle on private indexed values.
                    var allow_before = true;
                    var allow_after = true;
                    if (auth) |ctx| {
                        if (rls) |rls_eng| {
                            allow_before = ev.before_indexed_fields == .object and
                                rls_eng.canList(ev.record_path, ctx, ev.before_indexed_fields, membership);
                            allow_after = ev.after_or_delta == .object and
                                rls_eng.canList(ev.record_path, ctx, ev.after_or_delta, membership);
                            if (!allow_before and !allow_after) continue;
                        }
                    }

                    for (tx.range_reads) |rr| {
                        if (rr.snapshot_revision >= current_revision) continue;
                        if (ev.revision <= rr.snapshot_revision or ev.revision > current_revision) continue;
                        if (eventIntersectsRangeAuthorized(
                            allocator,
                            index_mgr,
                            ev,
                            rr.index_id,
                            rr.start_key,
                            rr.end_key,
                            allow_before,
                            allow_after,
                        )) {
                            return .tx_conflict;
                        }
                    }
                }
            }
        }

        return .ok;
    }

    pub fn eventIntersectsRange(
        allocator: Allocator,
        index_mgr: *const IndexManager,
        ev: ChangeEvent,
        index_id: u32,
        start_key: []const u8,
        end_key: []const u8,
    ) bool {
        return eventIntersectsRangeAuthorized(allocator, index_mgr, ev, index_id, start_key, end_key, true, true);
    }

    pub fn eventIntersectsRangeAuthorized(
        allocator: Allocator,
        index_mgr: *const IndexManager,
        ev: ChangeEvent,
        index_id: u32,
        start_key: []const u8,
        end_key: []const u8,
        allow_before: bool,
        allow_after: bool,
    ) bool {
        if (index_id == 0) {
            // Primary path range check (supports raw path bounds or 0x01 encoded keys)
            if (start_key.len > 0 and start_key[0] == '/') {
                const in_raw = std.mem.order(u8, ev.record_path.bytes, start_key) != .lt and
                    (end_key.len == 0 or std.mem.order(u8, ev.record_path.bytes, end_key) != .gt);
                if (in_raw) return true;
            }
            const rec_key = storage_codec.encodeRecordKey(allocator, ev.partition_id, ev.record_path) catch return true;
            defer allocator.free(rec_key);
            return std.mem.order(u8, rec_key, start_key) != .lt and
                (end_key.len == 0 or std.mem.order(u8, rec_key, end_key) == .lt);
        }

        const idx_def = index_mgr.getIndex(index_id) orelse return true;
        const matches_pat = if (idx_def.collection_group or std.mem.startsWith(u8, idx_def.collection_pattern, "**/"))
            BoundaryRegistry.matchCollectionGroupPattern(idx_def.collection_pattern, ev.record_path)
        else
            BoundaryRegistry.matchCollectionOrRecordPattern(idx_def.collection_pattern, ev.record_path);
        if (!matches_pat) return false;

        // Only evaluate index keys from row images the caller is authorized to list,
        // preventing binary-search conflict oracles across private<->public transitions.
        const docs = [_]struct { allowed: bool, val: Value }{
            .{ .allowed = allow_before, .val = ev.before_indexed_fields },
            .{ .allowed = allow_after, .val = ev.after_or_delta },
        };
        for (docs) |entry| {
            if (!entry.allowed or entry.val != .object) continue;
            const keys = IndexManager.buildRecordIndexKeys(allocator, ev.partition_id, ev.record_path, entry.val, idx_def) catch return true;
            defer {
                for (keys) |k| allocator.free(k);
                allocator.free(keys);
            }
            for (keys) |ikey| {
                if (std.mem.order(u8, ikey, start_key) != .lt and
                    (end_key.len == 0 or std.mem.order(u8, ikey, end_key) == .lt))
                {
                    return true;
                }
            }
        }
        return false;
    }
};

/// Extracts a normalized path string from a primary (`index_id == 0`) range_read `start_key`.
/// Supports raw `'/'`-prefixed paths and `0x01`-encoded record/prefix keys belonging to `partition_id`.
/// Returns `null` on empty, unparseable, or cross-partition keys so callers fail closed.
fn extractPrimaryRangePath(allocator: Allocator, partition_id: []const u8, start_key: []const u8) ?[]u8 {
    if (start_key.len == 0) return null;
    if (start_key[0] == '/') {
        return allocator.dupe(u8, start_key) catch null;
    }
    if (start_key[0] != @backingInt(storage_codec.KeyFamily.record)) return null;

    var pos: usize = 1;
    const pid = storage_codec.decodeBytes(start_key, &pos, allocator) catch return null;
    defer allocator.free(pid);
    if (!std.mem.eql(u8, pid, partition_id)) return null;
    if (pos >= start_key.len) return null;

    // Decode either a null-terminated `enc_bytes` record path or a non-terminated `encodeRecordPrefixRange` path.
    var raw_path: std.ArrayList(u8) = .empty;
    errdefer raw_path.deinit(allocator);

    var i = pos;
    while (i < start_key.len) {
        if (start_key[i] == 0x00) {
            if (i + 1 >= start_key.len) {
                raw_path.deinit(allocator);
                return null;
            }
            if (start_key[i + 1] == 0xFF) {
                raw_path.append(allocator, 0x00) catch {
                    raw_path.deinit(allocator);
                    return null;
                };
                i += 2;
            } else if (start_key[i + 1] == 0x00 or start_key[i + 1] == 0x01) {
                break;
            } else {
                raw_path.deinit(allocator);
                return null;
            }
        } else {
            raw_path.append(allocator, start_key[i]) catch {
                raw_path.deinit(allocator);
                return null;
            };
            i += 1;
        }
    }

    if (raw_path.items.len > 1 and raw_path.items[raw_path.items.len - 1] == '/') {
        raw_path.items.len -= 1;
    }
    if (raw_path.items.len == 0 or raw_path.items[0] != '/') {
        raw_path.deinit(allocator);
        return null;
    }
    return raw_path.toOwnedSlice(allocator) catch {
        raw_path.deinit(allocator);
        return null;
    };
}

/// Derives the partition-source `$var` binding (if any) from `boundaries` and `tx.partition_id`
/// for an index `collection_pattern` (e.g. binding `orgId = "acme"` for `/orgs/$orgId/posts/$postId`).
fn extractPartitionBoundVars(
    boundaries: *const BoundaryRegistry,
    collection_pattern: []const u8,
    partition_id: []const u8,
    buf: *[1]security.PathVar,
) []const security.PathVar {
    if (collection_pattern.len < 2 or collection_pattern[0] != '/') return buf[0..0];

    var col_segs: [model.path.max_depth][]const u8 = undefined;
    var col_len: usize = 0;
    var it = std.mem.splitScalar(u8, collection_pattern[1..], '/');
    while (it.next()) |s| {
        if (s.len == 0 or col_len >= model.path.max_depth) return buf[0..0];
        col_segs[col_len] = s;
        col_len += 1;
    }

    var best_rule: ?*const model.BoundaryRule = null;
    var best_lits: usize = 0;
    for (boundaries.rules.items) |*rule| {
        if (rule.partition_is_literal) continue;
        if (rule.segments.len != col_len) {
            if (!(rule.segments.len == col_len + 1 and rule.segments[col_len] == .param)) continue;
        }
        var matched = true;
        for (0..col_len) |i| {
            switch (rule.segments[i]) {
                .literal => |lit| {
                    if (!std.mem.eql(u8, col_segs[i], lit)) {
                        matched = false;
                        break;
                    }
                },
                .param => {},
            }
        }
        if (!matched) continue;
        if (best_rule == null or rule.literal_count > best_lits) {
            best_rule = rule;
            best_lits = rule.literal_count;
        }
    }

    const rule = best_rule orelse return buf[0..0];
    const base_pid = if (rule.bucket_var != null and rule.bucket_count > 1) blk: {
        if (std.mem.lastIndexOf(u8, partition_id, "#b")) |idx| {
            break :blk partition_id[0..idx];
        }
        break :blk partition_id;
    } else partition_id;

    buf[0] = .{
        .name = rule.partition_source,
        .value = base_pid,
    };
    return buf[0..1];
}

test "TxExecutor.eventIntersectsRangeAuthorized masks RLS-forbidden before/after row images" {
    const testing = std.testing;
    var im = IndexManager.init(testing.allocator);
    defer im.deinit();
    try im.addIndex(.{
        .id = 7,
        .name = "score_asc",
        .collection_pattern = "/orgs/$orgId/items/$id",
        .kind = .scalar,
        .fields = &.{.{ .name = "score", .direction = .asc }},
        .state = .ready,
    });

    const p = try Path.parse("/orgs/acme/items/i1");
    const before_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 17737 } },
    });
    defer before_doc.deinit(testing.allocator);
    const after_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 100 } },
    });
    defer after_doc.deinit(testing.allocator);

    const ev = ChangeEvent{
        .partition_id = "acme",
        .revision = 5,
        .ordinal = 0,
        .tx_id = 0,
        .mutation_id = "m1",
        .op = .update,
        .record_path = p,
        .changed_fields = &.{"score"},
        .before_indexed_fields = before_doc,
        .after_or_delta = after_doc,
    };

    const idx_def = im.getIndex(7).?;
    const before_keys = try IndexManager.buildRecordIndexKeys(testing.allocator, "acme", p, before_doc, idx_def);
    defer {
        for (before_keys) |k| testing.allocator.free(k);
        testing.allocator.free(before_keys);
    }
    const after_keys = try IndexManager.buildRecordIndexKeys(testing.allocator, "acme", p, after_doc, idx_def);
    defer {
        for (after_keys) |k| testing.allocator.free(k);
        testing.allocator.free(after_keys);
    }

    // Build tight upper bounds (key + 0x01) around each single key
    const before_end = try testing.allocator.alloc(u8, before_keys[0].len + 1);
    defer testing.allocator.free(before_end);
    @memcpy(before_end[0..before_keys[0].len], before_keys[0]);
    before_end[before_keys[0].len] = 0x01;

    const after_end = try testing.allocator.alloc(u8, after_keys[0].len + 1);
    defer testing.allocator.free(after_end);
    @memcpy(after_end[0..after_keys[0].len], after_keys[0]);
    after_end[after_keys[0].len] = 0x01;

    // Private->Public transition (allow_before=false, allow_after=true):
    // MUST NOT intersect before_doc's private score=17737, MUST intersect after_doc's public score=100.
    try testing.expect(!TxExecutor.eventIntersectsRangeAuthorized(testing.allocator, &im, ev, 7, before_keys[0], before_end, false, true));
    try testing.expect(TxExecutor.eventIntersectsRangeAuthorized(testing.allocator, &im, ev, 7, after_keys[0], after_end, false, true));

    // Public->Private transition (allow_before=true, allow_after=false):
    // MUST intersect before_doc's public score=17737, MUST NOT intersect after_doc's private score=100.
    try testing.expect(TxExecutor.eventIntersectsRangeAuthorized(testing.allocator, &im, ev, 7, before_keys[0], before_end, true, false));
    try testing.expect(!TxExecutor.eventIntersectsRangeAuthorized(testing.allocator, &im, ev, 7, after_keys[0], after_end, true, false));
}
