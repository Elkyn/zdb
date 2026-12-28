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
            // range probes return `.permission_denied` instead of leaking gc_floor/conflict state.
            if (auth) |ctx| {
                if (rls) |rls_eng| {
                    for (tx.range_reads) |rr| {
                        if (rr.index_id == 0) {
                            if (rr.start_key.len > 0 and rr.start_key[0] == '/') {
                                if (Path.parse(rr.start_key)) |sp| {
                                    const col = sp.parent() orelse sp;
                                    const plan_c = rls_eng.extractListPredicates(allocator, col, ctx, membership) catch return .permission_denied;
                                    defer plan_c.deinit(allocator);
                                    if (!plan_c.allowed) return .permission_denied;
                                } else |_| {}
                            }
                        } else {
                            const idx_def = index_mgr.getIndex(rr.index_id) orelse return .permission_denied;
                            // Reject if no policy allows listing this collection for caller when static check denies
                            if (rr.start_key.len > 0 and rr.start_key[0] == '/') {
                                if (Path.parse(rr.start_key)) |sp| {
                                    const col = sp.parent() orelse sp;
                                    const plan_c = rls_eng.extractListPredicates(allocator, col, ctx, membership) catch return .permission_denied;
                                    defer plan_c.deinit(allocator);
                                    if (!plan_c.allowed) return .permission_denied;
                                } else |_| {}
                            }
                            _ = idx_def;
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
                const events = ChangeJournal.scanRange(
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
                defer ChangeJournal.freeEvents(allocator, events);

                for (tx.range_reads) |rr| {
                    if (rr.snapshot_revision >= current_revision) continue;
                    for (events) |ev| {
                        if (ev.revision <= rr.snapshot_revision or ev.revision > current_revision) continue;
                        // Filter events by caller's canList permission so hidden records never
                        // trigger an observable tx_conflict oracle.
                        if (auth) |ctx| {
                            if (rls) |rls_eng| {
                                const before_ok = ev.before_indexed_fields == .object and
                                    rls_eng.canList(ev.record_path, ctx, ev.before_indexed_fields, membership);
                                const after_ok = ev.after_or_delta == .object and
                                    rls_eng.canList(ev.record_path, ctx, ev.after_or_delta, membership);
                                if (!before_ok and !after_ok) continue;
                            }
                        }
                        if (eventIntersectsRange(allocator, index_mgr, ev, rr.index_id, rr.start_key, rr.end_key)) {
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
        if (!BoundaryRegistry.matchCollectionOrRecordPattern(idx_def.collection_pattern, ev.record_path)) return false;

        const docs = [_]Value{ ev.before_indexed_fields, ev.after_or_delta };
        for (docs) |doc| {
            if (doc != .object) continue;
            const keys = IndexManager.buildRecordIndexKeys(allocator, ev.partition_id, ev.record_path, doc, idx_def) catch return true;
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
