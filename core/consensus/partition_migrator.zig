const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const raft_log = @import("raft_log.zig");
const router_mod = @import("partition_router.zig");

const Path = model.Path;
const Value = model.Value;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const VectorMetric = model.VectorMetric;
const GeoCurve = model.GeoCurve;
const RecordEnvelope = model.RecordEnvelope;
const MutationReceipt = model.MutationReceipt;
const ChangeEvent = model.ChangeEvent;
const storage_codec = codec.storage_codec;
const wire = codec.wire_codec;
const NodeId = io_mod.NodeId;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const Crc32c = storage.wal.Crc32c;
const PartitionEngine = partition.PartitionEngine;
const IndexManager = partition.IndexManager;
const ChangeJournal = partition.ChangeJournal;
const Receipts = partition.Receipts;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const PartitionRouter = router_mod.PartitionRouter;
const PartitionRoute = router_mod.PartitionRoute;
const ChildRouteSpec = router_mod.ChildRouteSpec;
const RouteRefreshSignal = router_mod.RouteRefreshSignal;

pub const mig_snapshot_magic: u32 = 0x5A504D47; // "ZPMG"
pub const mig_snapshot_version: u8 = 2;

pub const MigratorError = error{
    CorruptMigrationSnapshot,
    UnexpectedEof,
    CursorExpired,
    OutOfMemory,
};

pub const OwnedKv = struct {
    key: []u8,
    value: []u8,

    pub fn deinit(self: OwnedKv, allocator: Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

pub const OwnedReceiptEntry = struct {
    client_id: []u8,
    mutation_id: []u8,
    receipt: MutationReceipt,

    pub fn deinit(self: OwnedReceiptEntry, allocator: Allocator) void {
        allocator.free(self.client_id);
        allocator.free(self.mutation_id);
        self.receipt.deinit(allocator);
    }
};

pub const OwnedMetaEntry = struct {
    meta_key: []u8,
    value: []u8,

    pub fn deinit(self: OwnedMetaEntry, allocator: Allocator) void {
        allocator.free(self.meta_key);
        allocator.free(self.value);
    }
};

pub const OwnedIndexDef = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    kind: IndexKind,
    fields: []IndexField,
    state: IndexState,
    max_array_index_elements: usize,
    vector_dims: u32 = 0,
    vector_metric: VectorMetric = .cosine,
    vector_m: u16 = model.default_vector_m,
    vector_ef_construction: u16 = model.default_vector_ef_construction,
    geo_curve: GeoCurve = .hilbert64,
    geo_min_level: u8 = model.default_geo_min_level,
    geo_max_level: u8 = model.default_geo_max_level,
    collection_group: bool = false,

    pub fn fromDef(allocator: Allocator, def: IndexDef) Allocator.Error!OwnedIndexDef {
        const name = try allocator.dupe(u8, def.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, def.collection_pattern);
        errdefer allocator.free(pat);
        const fields = try allocator.alloc(IndexField, def.fields.len);
        var init_c: usize = 0;
        errdefer {
            for (fields[0..init_c]) |f| allocator.free(f.name);
            allocator.free(fields);
        }
        for (def.fields, 0..) |f, i| {
            fields[i] = .{
                .name = try allocator.dupe(u8, f.name),
                .direction = f.direction,
            };
            init_c += 1;
        }
        return .{
            .id = def.id,
            .name = name,
            .collection_pattern = pat,
            .kind = def.kind,
            .fields = fields,
            .state = def.state,
            .max_array_index_elements = def.max_array_index_elements,
            .vector_dims = def.vector_dims,
            .vector_metric = def.vector_metric,
            .vector_m = def.vector_m,
            .vector_ef_construction = def.vector_ef_construction,
            .geo_curve = def.geo_curve,
            .geo_min_level = def.geo_min_level,
            .geo_max_level = def.geo_max_level,
            .collection_group = def.collection_group,
        };
    }

    pub fn deinit(self: OwnedIndexDef, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }

    pub fn asDef(self: *const OwnedIndexDef) IndexDef {
        return .{
            .id = self.id,
            .name = self.name,
            .collection_pattern = self.collection_pattern,
            .kind = self.kind,
            .fields = self.fields,
            .state = self.state,
            .max_array_index_elements = self.max_array_index_elements,
            .vector_dims = self.vector_dims,
            .vector_metric = self.vector_metric,
            .vector_m = self.vector_m,
            .vector_ef_construction = self.vector_ef_construction,
            .geo_curve = self.geo_curve,
            .geo_min_level = self.geo_min_level,
            .geo_max_level = self.geo_max_level,
            .collection_group = self.collection_group,
        };
    }
};

/// Partition-scoped snapshot across `0x01..0x05` (records/tombstones, secondary indexes,
/// retained `ChangeJournal`, `MutationReceipts`, `gc_floor_revision`, `next_revision`,
/// `security_version`, and `IndexDef`s).
pub const PartitionSnapshot = struct {
    partition_id: []u8,
    snapshot_revision: u64,
    gc_floor_revision: u64,
    database_epoch: u64,
    security_version: u64,
    records: []RecordEnvelope,
    change_events: []ChangeEvent,
    receipts: []OwnedReceiptEntry,
    metas: []OwnedMetaEntry,
    indexes: []OwnedIndexDef,

    pub fn deinit(self: PartitionSnapshot, allocator: Allocator) void {
        allocator.free(self.partition_id);
        for (self.records) |r| r.deinit(allocator);
        allocator.free(self.records);
        for (self.change_events) |ev| ev.deinit(allocator);
        allocator.free(self.change_events);
        for (self.receipts) |re| re.deinit(allocator);
        allocator.free(self.receipts);
        for (self.metas) |m| m.deinit(allocator);
        allocator.free(self.metas);
        for (self.indexes) |idx| idx.deinit(allocator);
        allocator.free(self.indexes);
    }

    pub fn encode(self: *const PartitionSnapshot, allocator: Allocator) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        try wire.writeU32Le(&buf, allocator, mig_snapshot_magic);
        try buf.append(allocator, mig_snapshot_version);
        try wire.writeBytes(&buf, allocator, self.partition_id);
        try wire.writeU64Le(&buf, allocator, self.snapshot_revision);
        try wire.writeU64Le(&buf, allocator, self.gc_floor_revision);
        try wire.writeU64Le(&buf, allocator, self.database_epoch);
        try wire.writeU64Le(&buf, allocator, self.security_version);

        try wire.writeU32Le(&buf, allocator, @intCast(self.records.len));
        for (self.records) |r| {
            try wire.writeBytes(&buf, allocator, r.path.bytes);
            const rv = storage_codec.encodeRecordValue(allocator, r) catch return error.OutOfMemory;
            defer allocator.free(rv);
            try wire.writeBytes(&buf, allocator, rv);
        }

        try wire.writeU32Le(&buf, allocator, @intCast(self.change_events.len));
        for (self.change_events) |ev| {
            try wire.writeU64Le(&buf, allocator, ev.revision);
            try wire.writeU32Le(&buf, allocator, ev.ordinal);
            const evv = storage_codec.encodeChangeEventValue(allocator, ev) catch return error.OutOfMemory;
            defer allocator.free(evv);
            try wire.writeBytes(&buf, allocator, evv);
        }

        try wire.writeU32Le(&buf, allocator, @intCast(self.receipts.len));
        for (self.receipts) |re| {
            try wire.writeBytes(&buf, allocator, re.client_id);
            try wire.writeBytes(&buf, allocator, re.mutation_id);
            const rec_v = storage_codec.encodeReceiptValue(allocator, re.receipt) catch return error.OutOfMemory;
            defer allocator.free(rec_v);
            try wire.writeBytes(&buf, allocator, rec_v);
        }

        try wire.writeU32Le(&buf, allocator, @intCast(self.metas.len));
        for (self.metas) |m| {
            try wire.writeBytes(&buf, allocator, m.meta_key);
            try wire.writeBytes(&buf, allocator, m.value);
        }

        try wire.writeU32Le(&buf, allocator, @intCast(self.indexes.len));
        for (self.indexes) |idx| {
            try wire.writeU32Le(&buf, allocator, idx.id);
            try wire.writeBytes(&buf, allocator, idx.name);
            try wire.writeBytes(&buf, allocator, idx.collection_pattern);
            try buf.append(allocator, @backingInt(idx.kind));
            try buf.append(allocator, @backingInt(idx.state));
            try wire.writeU32Le(&buf, allocator, @intCast(idx.max_array_index_elements));
            try wire.writeU32Le(&buf, allocator, @intCast(idx.fields.len));
            for (idx.fields) |f| {
                try wire.writeBytes(&buf, allocator, f.name);
                try buf.append(allocator, @backingInt(f.direction));
            }
            // v2: preserve v3 IndexDef metadata (collection_group, vector params, geo params)
            try buf.append(allocator, @intFromBool(idx.collection_group));
            try wire.writeU32Le(&buf, allocator, idx.vector_dims);
            try buf.append(allocator, @backingInt(idx.vector_metric));
            try wire.writeU16Le(&buf, allocator, idx.vector_m);
            try wire.writeU16Le(&buf, allocator, idx.vector_ef_construction);
            try buf.append(allocator, @backingInt(idx.geo_curve));
            try buf.append(allocator, idx.geo_min_level);
            try buf.append(allocator, idx.geo_max_level);
        }

        const crc = Crc32c.hash(buf.items);
        try wire.writeU32Le(&buf, allocator, crc);
        return buf.toOwnedSlice(allocator);
    }

    pub fn decode(allocator: Allocator, bytes: []const u8) MigratorError!PartitionSnapshot {
        if (bytes.len < 4 + 1 + 32 + 4) return error.CorruptMigrationSnapshot;
        const body = bytes[0 .. bytes.len - 4];
        const expected_crc = std.mem.readInt(u32, bytes[bytes.len - 4 ..][0..4], .little);
        if (Crc32c.hash(body) != expected_crc) return error.CorruptMigrationSnapshot;

        var pos: usize = 0;
        const magic = wire.readU32Le(body, &pos) catch return error.CorruptMigrationSnapshot;
        if (magic != mig_snapshot_magic) return error.CorruptMigrationSnapshot;
        if (pos >= body.len) return error.UnexpectedEof;
        const ver = body[pos];
        pos += 1;
        if (ver != 1 and ver != mig_snapshot_version) return error.CorruptMigrationSnapshot;

        const pid = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CorruptMigrationSnapshot,
        };
        errdefer allocator.free(pid);

        const snap_rev = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
        const gc_floor = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
        const db_epoch = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
        const sec_ver = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;

        const rec_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        if (@as(u64, rec_count) * 8 > body.len - pos) return error.CorruptMigrationSnapshot;
        const records = try allocator.alloc(RecordEnvelope, rec_count);
        var rec_init: usize = 0;
        errdefer {
            for (records[0..rec_init]) |r| r.deinit(allocator);
            allocator.free(records);
        }
        for (0..rec_count) |i| {
            const pbytes = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            defer allocator.free(pbytes);
            const path = Path.parse(pbytes) catch return error.CorruptMigrationSnapshot;
            const rv = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            defer allocator.free(rv);
            records[i] = storage_codec.decodeRecordValue(allocator, pid, path, rv) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            rec_init += 1;
        }

        const ev_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        if (@as(u64, ev_count) * 16 > body.len - pos) return error.CorruptMigrationSnapshot;
        const events = try allocator.alloc(ChangeEvent, ev_count);
        var ev_init: usize = 0;
        errdefer {
            for (events[0..ev_init]) |ev| ev.deinit(allocator);
            allocator.free(events);
        }
        for (0..ev_count) |i| {
            const rev = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
            const ord = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            const evv = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            defer allocator.free(evv);
            events[i] = storage_codec.decodeChangeEventValue(allocator, pid, rev, ord, evv) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            ev_init += 1;
        }

        const r_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        if (@as(u64, r_count) * 12 > body.len - pos) return error.CorruptMigrationSnapshot;
        const receipts = try allocator.alloc(OwnedReceiptEntry, r_count);
        var r_init: usize = 0;
        errdefer {
            for (receipts[0..r_init]) |re| re.deinit(allocator);
            allocator.free(receipts);
        }
        for (0..r_count) |i| {
            const cid = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            errdefer allocator.free(cid);
            const mid = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            errdefer allocator.free(mid);
            const recv = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            defer allocator.free(recv);
            const rec = storage_codec.decodeReceiptValue(allocator, recv) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            receipts[i] = .{ .client_id = cid, .mutation_id = mid, .receipt = rec };
            r_init += 1;
        }

        const m_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        if (@as(u64, m_count) * 8 > body.len - pos) return error.CorruptMigrationSnapshot;
        const metas = try allocator.alloc(OwnedMetaEntry, m_count);
        var m_init: usize = 0;
        errdefer {
            for (metas[0..m_init]) |m| m.deinit(allocator);
            allocator.free(metas);
        }
        for (0..m_count) |i| {
            const mk = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            errdefer allocator.free(mk);
            const mv = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            metas[i] = .{ .meta_key = mk, .value = mv };
            m_init += 1;
        }

        const idx_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        const min_idx_bytes: u64 = if (ver >= 2) 35 else 22;
        if (@as(u64, idx_count) * min_idx_bytes > body.len - pos) return error.CorruptMigrationSnapshot;
        const indexes = try allocator.alloc(OwnedIndexDef, idx_count);
        var idx_init: usize = 0;
        errdefer {
            for (indexes[0..idx_init]) |idx| idx.deinit(allocator);
            allocator.free(indexes);
        }
        for (0..idx_count) |i| {
            const id = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            const name = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            errdefer allocator.free(name);
            const pat = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptMigrationSnapshot,
            };
            errdefer allocator.free(pat);
            if (pos + 2 > body.len) return error.UnexpectedEof;
            const kind = std.enums.fromInt(IndexKind, body[pos]) orelse return error.CorruptMigrationSnapshot;
            const state = std.enums.fromInt(IndexState, body[pos + 1]) orelse return error.CorruptMigrationSnapshot;
            pos += 2;
            const max_arr = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            const fcount = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            if (@as(u64, fcount) * 5 > body.len - pos) return error.CorruptMigrationSnapshot;
            const fields = try allocator.alloc(IndexField, fcount);
            var f_init: usize = 0;
            errdefer {
                for (fields[0..f_init]) |f| allocator.free(f.name);
                allocator.free(fields);
            }
            for (0..fcount) |fi| {
                const fname = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.CorruptMigrationSnapshot,
                };
                if (pos >= body.len) {
                    allocator.free(fname);
                    return error.UnexpectedEof;
                }
                const dir = std.enums.fromInt(SortDirection, body[pos]) orelse {
                    allocator.free(fname);
                    return error.CorruptMigrationSnapshot;
                };
                pos += 1;
                fields[fi] = .{ .name = fname, .direction = dir };
                f_init += 1;
            }
            var collection_group = std.mem.startsWith(u8, pat, "**/");
            var vector_dims: u32 = 0;
            var vector_metric: VectorMetric = .cosine;
            var vector_m: u16 = model.default_vector_m;
            var vector_ef_construction: u16 = model.default_vector_ef_construction;
            var geo_curve: GeoCurve = .hilbert64;
            var geo_min_level: u8 = model.default_geo_min_level;
            var geo_max_level: u8 = model.default_geo_max_level;
            if (ver >= 2) {
                if (pos + 13 > body.len) return error.UnexpectedEof;
                collection_group = body[pos] != 0;
                pos += 1;
                vector_dims = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
                vector_metric = std.enums.fromInt(VectorMetric, body[pos]) orelse return error.CorruptMigrationSnapshot;
                pos += 1;
                vector_m = wire.readU16Le(body, &pos) catch return error.UnexpectedEof;
                vector_ef_construction = wire.readU16Le(body, &pos) catch return error.UnexpectedEof;
                geo_curve = std.enums.fromInt(GeoCurve, body[pos]) orelse return error.CorruptMigrationSnapshot;
                geo_min_level = body[pos + 1];
                geo_max_level = body[pos + 2];
                pos += 3;
            }
            indexes[i] = .{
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
                .vector_ef_construction = vector_ef_construction,
                .geo_curve = geo_curve,
                .geo_min_level = geo_min_level,
                .geo_max_level = geo_max_level,
                .collection_group = collection_group,
            };
            idx_init += 1;
        }

        if (pos != body.len) return error.CorruptMigrationSnapshot;

        return .{
            .partition_id = pid,
            .snapshot_revision = snap_rev,
            .gc_floor_revision = gc_floor,
            .database_epoch = db_epoch,
            .security_version = sec_ver,
            .records = records,
            .change_events = events,
            .receipts = receipts,
            .metas = metas,
            .indexes = indexes,
        };
    }
};

pub const PartitionDeltaTail = struct {
    from_revision: u64,
    to_revision: u64,
    gc_floor_revision: u64,
    security_version: u64,
    events: []ChangeEvent,
    updated_records: []RecordEnvelope,
    receipts: []OwnedReceiptEntry,
    metas: []OwnedMetaEntry,

    pub fn deinit(self: PartitionDeltaTail, allocator: Allocator) void {
        for (self.events) |ev| ev.deinit(allocator);
        allocator.free(self.events);
        for (self.updated_records) |r| r.deinit(allocator);
        allocator.free(self.updated_records);
        for (self.receipts) |re| re.deinit(allocator);
        allocator.free(self.receipts);
        for (self.metas) |m| m.deinit(allocator);
        allocator.free(self.metas);
    }
};

pub const MigrationOutcome = struct {
    records_transferred: usize,
    events_transferred: usize,
    receipts_transferred: usize,
    delta_events_applied: usize,
    final_revision: u64,
    signal: RouteRefreshSignal,

    pub fn deinit(self: MigrationOutcome, allocator: Allocator) void {
        self.signal.deinit(allocator);
    }
};

pub const SplitOutcome = struct {
    child_a_records: usize,
    child_b_records: usize,
    delta_events_applied: usize,
    final_revision: u64,
    signal: RouteRefreshSignal,

    pub fn deinit(self: SplitOutcome, allocator: Allocator) void {
        self.signal.deinit(allocator);
    }
};

pub const FenceHook = struct {
    ptr: *anyopaque,
    /// Fences source writes and drains any already-accepted writes before the final delta capture.
    quiesceSource: *const fn (ptr: *anyopaque) anyerror!void,
    /// Resumes source writes if migration/split fails before route switchover.
    unfenceSource: ?*const fn (ptr: *anyopaque) void = null,
};

pub const ReplicateHook = struct {
    ptr: *anyopaque,
    /// Replicates and commits the installed target state across the target Raft quorum
    /// before atomic route switchover.
    replicateQuorum: *const fn (ptr: *anyopaque) anyerror!void,
};

/// Live partition migration & split protocol across `0x01..0x05` (`ChangeJournal`, `MutationReceipts`,
/// `gc_floor_revision`, tombstones, and secondary indexes) with delta tail catch-up and atomic switchover.
pub const PartitionMigrator = struct {
    /// Captures a consistent MVCC `PartitionSnapshot` for `partition_id` across `0x01..0x05`.
    pub fn capturePartitionSnapshot(
        allocator: Allocator,
        pe: *PartitionEngine,
        partition_id: []const u8,
    ) anyerror!PartitionSnapshot {
        const snap = try pe.openSnapshot();
        defer pe.releaseSnapshot(snap);

        const snap_rev = try pe.currentRevision(partition_id, snap.seq);
        const gc_floor = try pe.gcFloorRevision(partition_id, snap.seq);

        const records = try scanPartitionRecords(allocator, pe, partition_id, snap.seq);
        errdefer {
            for (records) |r| r.deinit(allocator);
            allocator.free(records);
        }

        const events = ChangeJournal.scanFrom(allocator, pe.lsm, partition_id, gc_floor, snap.seq) catch |err| switch (err) {
            error.CursorExpired => try allocator.alloc(ChangeEvent, 0),
            else => return err,
        };
        errdefer {
            for (events) |ev| ev.deinit(allocator);
            allocator.free(events);
        }

        const receipts = try scanPartitionReceipts(allocator, pe.lsm, partition_id, snap.seq);
        errdefer {
            for (receipts) |re| re.deinit(allocator);
            allocator.free(receipts);
        }

        const metas = try scanPartitionMetas(allocator, pe.lsm, partition_id, snap.seq);
        errdefer {
            for (metas) |m| m.deinit(allocator);
            allocator.free(metas);
        }

        const idx_defs = try pe.index_mgr.listIndexesAlloc(allocator);
        defer allocator.free(idx_defs);
        const indexes = try allocator.alloc(OwnedIndexDef, idx_defs.len);
        var idx_init: usize = 0;
        errdefer {
            for (indexes[0..idx_init]) |idx| idx.deinit(allocator);
            allocator.free(indexes);
        }
        for (idx_defs, 0..) |def, i| {
            indexes[i] = try OwnedIndexDef.fromDef(allocator, def);
            idx_init += 1;
        }

        return .{
            .partition_id = try allocator.dupe(u8, partition_id),
            .snapshot_revision = snap_rev,
            .gc_floor_revision = gc_floor,
            .database_epoch = pe.databaseEpoch(),
            .security_version = pe.currentSecurityVersion(),
            .records = records,
            .change_events = events,
            .receipts = receipts,
            .metas = metas,
            .indexes = indexes,
        };
    }

    /// Installs a `PartitionSnapshot` into `dst_pe` under `target_partition_id`,
    /// atomically populating `0x01..0x05` and rebuilding `0x02` secondary index entries.
    pub fn installPartitionSnapshot(
        allocator: Allocator,
        dst_pe: *PartitionEngine,
        target_partition_id: []const u8,
        snap: *const PartitionSnapshot,
        sync_wal: bool,
    ) anyerror!void {
        // Ensure index definitions are registered on destination IndexManager
        for (snap.indexes) |idx| {
            dst_pe.index_mgr.addIndex(idx.asDef()) catch |err| switch (err) {
                error.DuplicateIndexId => {
                    try dst_pe.index_mgr.setIndexState(idx.id, idx.state);
                },
                error.InvalidIndexDef => {
                    std.log.warn("skipping invalid legacy migration snapshot index id={d} name='{s}' kind={s}", .{
                        idx.id,
                        idx.name,
                        @tagName(idx.kind),
                    });
                },
                else => return err,
            };
        }

        var wb = WriteBatch.init(allocator);
        defer wb.deinit();

        // Clear any pre-existing keys for target_partition_id in 0x01..0x05 (except Raft internals)
        try stagePurgePartitionKeys(allocator, &wb, dst_pe.lsm, target_partition_id);

        // 0x01 + 0x02
        for (snap.records) |rec| {
            const target_rec = RecordEnvelope{
                .partition_id = target_partition_id,
                .path = rec.path,
                .revision = rec.revision,
                .generation = rec.generation,
                .deleted = rec.deleted,
                .payload = rec.payload,
            };
            const rk = try storage_codec.encodeRecordKey(allocator, target_partition_id, rec.path);
            defer allocator.free(rk);
            const rv = try storage_codec.encodeRecordValue(allocator, target_rec);
            defer allocator.free(rv);
            try wb.put(rk, rv);

            if (!rec.deleted) {
                _ = try dst_pe.index_mgr.stageRecordIndexUpdates(
                    allocator,
                    &wb,
                    target_partition_id,
                    rec.path,
                    null,
                    rec.payload,
                );
            }
        }

        // 0x03 ChangeJournal
        for (snap.change_events) |ev| {
            var ev_copy = ev;
            ev_copy.partition_id = target_partition_id;
            try ChangeJournal.appendToBatch(allocator, &wb, ev_copy);
        }

        // 0x04 MutationReceipts
        for (snap.receipts) |re| {
            try Receipts.putToBatch(allocator, &wb, target_partition_id, re.client_id, re.mutation_id, re.receipt);
        }

        // 0x05 Meta
        for (snap.metas) |m| {
            const mk = try storage_codec.encodeMetaKey(allocator, target_partition_id, m.meta_key);
            defer allocator.free(mk);
            try wb.put(mk, m.value);
        }

        _ = try dst_pe.lsm.applyWriteBatch(&wb, sync_wal);

        if (dst_pe.security_tracker) |st_const| {
            const st: *SecurityVersionTracker = @constCast(st_const);
            if (snap.security_version > st.currentVersion()) {
                st.setVersion(snap.security_version);
            }
        }
        try dst_pe.index_mgr.loadIndexStates(dst_pe.lsm, target_partition_id, null);
    }

    /// Captures delta tail `after_revision + 1 .. current_revision` from `src_pe`.
    pub fn captureDeltaTail(
        allocator: Allocator,
        src_pe: *PartitionEngine,
        partition_id: []const u8,
        after_revision: u64,
    ) anyerror!PartitionDeltaTail {
        const snap = try src_pe.openSnapshot();
        defer src_pe.releaseSnapshot(snap);

        const cur_rev = try src_pe.currentRevision(partition_id, snap.seq);
        const gc_floor = try src_pe.gcFloorRevision(partition_id, snap.seq);
        if (after_revision < gc_floor) return error.CursorExpired;

        const events = try ChangeJournal.scanFrom(allocator, src_pe.lsm, partition_id, after_revision, snap.seq);
        errdefer {
            for (events) |ev| ev.deinit(allocator);
            allocator.free(events);
        }

        // Collect unique affected paths and fetch latest 0x01 envelope (live or tombstone)
        var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
        defer seen_paths.deinit(allocator);
        var recs: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (recs.items) |r| r.deinit(allocator);
            recs.deinit(allocator);
        }

        for (events) |ev| {
            if (seen_paths.contains(ev.record_path.bytes)) continue;
            try seen_paths.put(allocator, ev.record_path.bytes, {});
            if (try src_pe.getEnvelopeDirect(partition_id, ev.record_path, snap.seq)) |r| {
                try recs.append(allocator, r);
            }
        }

        const receipts = try scanPartitionReceipts(allocator, src_pe.lsm, partition_id, snap.seq);
        errdefer {
            for (receipts) |re| re.deinit(allocator);
            allocator.free(receipts);
        }

        const metas = try scanPartitionMetas(allocator, src_pe.lsm, partition_id, snap.seq);
        errdefer {
            for (metas) |m| m.deinit(allocator);
            allocator.free(metas);
        }

        return .{
            .from_revision = after_revision,
            .to_revision = cur_rev,
            .gc_floor_revision = gc_floor,
            .security_version = src_pe.currentSecurityVersion(),
            .events = events,
            .updated_records = try recs.toOwnedSlice(allocator),
            .receipts = receipts,
            .metas = metas,
        };
    }

    /// Applies delta tail atomically onto `dst_pe` under `target_partition_id`.
    pub fn applyDeltaTail(
        allocator: Allocator,
        dst_pe: *PartitionEngine,
        target_partition_id: []const u8,
        delta: *const PartitionDeltaTail,
        sync_wal: bool,
    ) anyerror!void {
        var wb = WriteBatch.init(allocator);
        defer wb.deinit();

        for (delta.updated_records) |rec| {
            const old_opt = try dst_pe.getEnvelopeDirect(target_partition_id, rec.path, null);
            defer if (old_opt) |o| o.deinit(allocator);
            const old_live: ?Value = if (old_opt) |o| (if (!o.deleted) o.payload else null) else null;
            const new_live: ?Value = if (!rec.deleted) rec.payload else null;

            _ = try dst_pe.index_mgr.stageRecordIndexUpdates(
                allocator,
                &wb,
                target_partition_id,
                rec.path,
                old_live,
                new_live,
            );

            const target_rec = RecordEnvelope{
                .partition_id = target_partition_id,
                .path = rec.path,
                .revision = rec.revision,
                .generation = rec.generation,
                .deleted = rec.deleted,
                .payload = rec.payload,
            };
            const rk = try storage_codec.encodeRecordKey(allocator, target_partition_id, rec.path);
            defer allocator.free(rk);
            const rv = try storage_codec.encodeRecordValue(allocator, target_rec);
            defer allocator.free(rv);
            try wb.put(rk, rv);
        }

        for (delta.events) |ev| {
            var ev_copy = ev;
            ev_copy.partition_id = target_partition_id;
            try ChangeJournal.appendToBatch(allocator, &wb, ev_copy);
        }

        for (delta.receipts) |re| {
            try Receipts.putToBatch(allocator, &wb, target_partition_id, re.client_id, re.mutation_id, re.receipt);
        }

        for (delta.metas) |m| {
            const mk = try storage_codec.encodeMetaKey(allocator, target_partition_id, m.meta_key);
            defer allocator.free(mk);
            try wb.put(mk, m.value);
        }

        _ = try dst_pe.lsm.applyWriteBatch(&wb, sync_wal);

        if (dst_pe.security_tracker) |st_const| {
            const st: *SecurityVersionTracker = @constCast(st_const);
            if (delta.security_version > st.currentVersion()) {
                st.setVersion(delta.security_version);
            }
        }
    }

    /// Executes live partition migration:
    /// Snapshot (`0x01..0x05`) -> Delta tail catch-up -> Atomic route switchover (`PARTITION_MOVED`).
    pub fn migratePartition(
        allocator: Allocator,
        router: *PartitionRouter,
        src_pe: *PartitionEngine,
        dst_pe: *PartitionEngine,
        partition_id: []const u8,
        target_group_id: []const u8,
        target_leader: ?NodeId,
        target_replicas: []const NodeId,
        existing_cursor: ?wire.Cursor,
        purge_source: bool,
        sync_wal: bool,
    ) anyerror!MigrationOutcome {
        return migratePartitionScoped(
            allocator,
            router,
            src_pe,
            dst_pe,
            partition_id,
            partition_id,
            target_group_id,
            target_leader,
            target_replicas,
            existing_cursor,
            purge_source,
            sync_wal,
            null,
            null,
        );
    }

    /// Executes fenced, Raft-replicated live partition migration with distinct `route_partition_id`
    /// and `storage_partition_id` (supporting already-split child partitions).
    pub fn migratePartitionScoped(
        allocator: Allocator,
        router: *PartitionRouter,
        src_pe: *PartitionEngine,
        dst_pe: *PartitionEngine,
        route_partition_id: []const u8,
        storage_partition_id: []const u8,
        target_group_id: []const u8,
        target_leader: ?NodeId,
        target_replicas: []const NodeId,
        existing_cursor: ?wire.Cursor,
        purge_source: bool,
        sync_wal: bool,
        fence_hook: ?FenceHook,
        replicate_hook: ?ReplicateHook,
    ) anyerror!MigrationOutcome {
        try router.setRouteState(route_partition_id, .migrating, target_group_id);

        const snap = try capturePartitionSnapshot(allocator, src_pe, storage_partition_id);
        defer snap.deinit(allocator);

        try installPartitionSnapshot(allocator, dst_pe, storage_partition_id, &snap, sync_wal);

        var applied_rev = snap.snapshot_revision;
        var delta_applied: usize = 0;

        // Pre-fence delta catch-up while source may still receive concurrent writes
        for (0..4) |_| {
            const delta = try captureDeltaTail(allocator, src_pe, storage_partition_id, applied_rev);
            defer delta.deinit(allocator);
            if (delta.events.len == 0 and delta.to_revision == applied_rev) break;
            try applyDeltaTail(allocator, dst_pe, storage_partition_id, &delta, sync_wal);
            delta_applied += delta.events.len;
            applied_rev = delta.to_revision;
        }

        // Fence & quiesce source writes before final delta tail capture & route switchover
        var fenced = false;
        errdefer if (fenced) {
            if (fence_hook) |fh| {
                if (fh.unfenceSource) |uf| uf(fh.ptr);
            }
        };
        if (fence_hook) |fh| {
            try fh.quiesceSource(fh.ptr);
            fenced = true;
        }

        // Final fenced delta tail catch-up (zero concurrent writes possible on source)
        {
            const final_delta = try captureDeltaTail(allocator, src_pe, storage_partition_id, applied_rev);
            defer final_delta.deinit(allocator);
            if (final_delta.events.len > 0 or final_delta.to_revision != applied_rev) {
                try applyDeltaTail(allocator, dst_pe, storage_partition_id, &final_delta, sync_wal);
                delta_applied += final_delta.events.len;
                applied_rev = final_delta.to_revision;
            }
        }

        // Replicate/commit target snapshot + delta tail across target Raft quorum before route switchover
        if (replicate_hook) |rh| {
            try rh.replicateQuorum(rh.ptr);
        }

        const signal = try router.handlePartitionMoved(
            route_partition_id,
            target_group_id,
            target_leader,
            target_replicas,
            existing_cursor,
        );
        errdefer signal.deinit(allocator);

        if (purge_source) {
            try purgePartition(allocator, src_pe, storage_partition_id, sync_wal);
        }

        return .{
            .records_transferred = snap.records.len,
            .events_transferred = snap.change_events.len,
            .receipts_transferred = snap.receipts.len,
            .delta_events_applied = delta_applied,
            .final_revision = applied_rev,
            .signal = signal,
        };
    }

    /// Executes live partition split:
    /// Splits `parent_partition_id` into two child partitions/groups without losing committed writes,
    /// `generation` watermarks, or `mutation_id` idempotency, then emits `PARTITION_SPLIT`.
    pub fn splitPartition(
        allocator: Allocator,
        router: *PartitionRouter,
        src_pe: *PartitionEngine,
        dst_pe_a: *PartitionEngine,
        dst_pe_b: *PartitionEngine,
        parent_partition_id: []const u8,
        children: [2]ChildRouteSpec,
        child_storage_pids: [2][]const u8,
        split_key: ?[]const u8,
        existing_cursor: ?wire.Cursor,
        purge_source: bool,
        sync_wal: bool,
    ) anyerror!SplitOutcome {
        return splitPartitionScoped(
            allocator,
            router,
            src_pe,
            dst_pe_a,
            dst_pe_b,
            parent_partition_id,
            parent_partition_id,
            children,
            child_storage_pids,
            split_key,
            existing_cursor,
            purge_source,
            sync_wal,
            null,
            null,
        );
    }

    /// Executes fenced, Raft-replicated live partition split with distinct `parent_route_partition_id`
    /// and `src_storage_pid` (supporting splitting an already-split child partition).
    pub fn splitPartitionScoped(
        allocator: Allocator,
        router: *PartitionRouter,
        src_pe: *PartitionEngine,
        dst_pe_a: *PartitionEngine,
        dst_pe_b: *PartitionEngine,
        parent_route_partition_id: []const u8,
        src_storage_pid: []const u8,
        children: [2]ChildRouteSpec,
        child_storage_pids: [2][]const u8,
        split_key: ?[]const u8,
        existing_cursor: ?wire.Cursor,
        purge_source: bool,
        sync_wal: bool,
        fence_hook: ?FenceHook,
        replicate_hook: ?ReplicateHook,
    ) anyerror!SplitOutcome {
        try router.setRouteState(parent_route_partition_id, .splitting, null);

        const snap = try capturePartitionSnapshot(allocator, src_pe, src_storage_pid);
        defer snap.deinit(allocator);

        const split_route = PartitionRoute{
            .partition_id = parent_route_partition_id,
            .group_id = "",
            .replica_nodes = &.{},
            .state = .splitting,
            .split_children = .{ children[0].partition_id, children[1].partition_id },
            .split_key = split_key,
        };

        var snap_a = try filterSnapshotForChild(allocator, &snap, split_route, children[0].partition_id, child_storage_pids[0]);
        defer snap_a.deinit(allocator);
        var snap_b = try filterSnapshotForChild(allocator, &snap, split_route, children[1].partition_id, child_storage_pids[1]);
        defer snap_b.deinit(allocator);

        try installPartitionSnapshot(allocator, dst_pe_a, child_storage_pids[0], &snap_a, sync_wal);
        try installPartitionSnapshot(allocator, dst_pe_b, child_storage_pids[1], &snap_b, sync_wal);

        var applied_rev = snap.snapshot_revision;
        var delta_applied: usize = 0;

        for (0..4) |_| {
            const delta = try captureDeltaTail(allocator, src_pe, src_storage_pid, applied_rev);
            defer delta.deinit(allocator);
            if (delta.events.len == 0 and delta.to_revision == applied_rev) break;

            var delta_a = try filterDeltaForChild(allocator, &delta, split_route, children[0].partition_id);
            defer delta_a.deinit(allocator);
            var delta_b = try filterDeltaForChild(allocator, &delta, split_route, children[1].partition_id);
            defer delta_b.deinit(allocator);

            try applyDeltaTail(allocator, dst_pe_a, child_storage_pids[0], &delta_a, sync_wal);
            try applyDeltaTail(allocator, dst_pe_b, child_storage_pids[1], &delta_b, sync_wal);
            delta_applied += delta.events.len;
            applied_rev = delta.to_revision;
        }

        // Fence & quiesce source writes before final delta tail capture & route switchover
        var fenced = false;
        errdefer if (fenced) {
            if (fence_hook) |fh| {
                if (fh.unfenceSource) |uf| uf(fh.ptr);
            }
        };
        if (fence_hook) |fh| {
            try fh.quiesceSource(fh.ptr);
            fenced = true;
        }

        // Final fenced delta tail catch-up
        {
            const final_delta = try captureDeltaTail(allocator, src_pe, src_storage_pid, applied_rev);
            defer final_delta.deinit(allocator);
            if (final_delta.events.len > 0 or final_delta.to_revision != applied_rev) {
                var delta_a = try filterDeltaForChild(allocator, &final_delta, split_route, children[0].partition_id);
                defer delta_a.deinit(allocator);
                var delta_b = try filterDeltaForChild(allocator, &final_delta, split_route, children[1].partition_id);
                defer delta_b.deinit(allocator);

                try applyDeltaTail(allocator, dst_pe_a, child_storage_pids[0], &delta_a, sync_wal);
                try applyDeltaTail(allocator, dst_pe_b, child_storage_pids[1], &delta_b, sync_wal);
                delta_applied += final_delta.events.len;
                applied_rev = final_delta.to_revision;
            }
        }

        // Replicate/commit both child groups across their Raft quorums before route switchover
        if (replicate_hook) |rh| {
            try rh.replicateQuorum(rh.ptr);
        }

        const signal = try router.handlePartitionSplit(
            parent_route_partition_id,
            children,
            split_key,
            existing_cursor,
        );
        errdefer signal.deinit(allocator);

        if (purge_source) {
            try purgePartition(allocator, src_pe, src_storage_pid, sync_wal);
        }

        return .{
            .child_a_records = snap_a.records.len,
            .child_b_records = snap_b.records.len,
            .delta_events_applied = delta_applied,
            .final_revision = applied_rev,
            .signal = signal,
        };
    }

    pub fn purgePartition(
        allocator: Allocator,
        pe: *PartitionEngine,
        partition_id: []const u8,
        sync_wal: bool,
    ) anyerror!void {
        var wb = WriteBatch.init(allocator);
        defer wb.deinit();
        try stagePurgePartitionKeys(allocator, &wb, pe.lsm, partition_id);
        _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
    }
};

fn filterSnapshotForChild(
    allocator: Allocator,
    parent: *const PartitionSnapshot,
    split_route: PartitionRoute,
    target_child_id: []const u8,
    target_storage_pid: []const u8,
) Allocator.Error!PartitionSnapshot {
    var recs: std.ArrayList(RecordEnvelope) = .empty;
    errdefer {
        for (recs.items) |r| r.deinit(allocator);
        recs.deinit(allocator);
    }
    for (parent.records) |r| {
        const chosen = PartitionRouter.selectSplitChild(split_route, r.path);
        if (!std.mem.eql(u8, chosen, target_child_id)) continue;
        try recs.append(allocator, .{
            .partition_id = try allocator.dupe(u8, target_storage_pid),
            .path = try r.path.clone(allocator),
            .revision = r.revision,
            .generation = r.generation,
            .deleted = r.deleted,
            .payload = try r.payload.clone(allocator),
        });
    }

    var evs: std.ArrayList(ChangeEvent) = .empty;
    errdefer {
        for (evs.items) |ev| ev.deinit(allocator);
        evs.deinit(allocator);
    }
    for (parent.change_events) |ev| {
        const chosen = PartitionRouter.selectSplitChild(split_route, ev.record_path);
        if (!std.mem.eql(u8, chosen, target_child_id)) continue;
        var cloned = try ev.clone(allocator);
        allocator.free(cloned.partition_id);
        cloned.partition_id = try allocator.dupe(u8, target_storage_pid);
        try evs.append(allocator, cloned);
    }

    // Preserve ALL receipts on both children so any retry of a pre-split mutation_id hits idempotency!
    const receipts = try allocator.alloc(OwnedReceiptEntry, parent.receipts.len);
    var r_init: usize = 0;
    errdefer {
        for (receipts[0..r_init]) |re| re.deinit(allocator);
        allocator.free(receipts);
    }
    for (parent.receipts, 0..) |re, i| {
        const cid = try allocator.dupe(u8, re.client_id);
        errdefer allocator.free(cid);
        const mid = try allocator.dupe(u8, re.mutation_id);
        errdefer allocator.free(mid);
        const rec = try re.receipt.clone(allocator);
        receipts[i] = .{ .client_id = cid, .mutation_id = mid, .receipt = rec };
        r_init += 1;
    }

    const metas = try allocator.alloc(OwnedMetaEntry, parent.metas.len);
    var m_init: usize = 0;
    errdefer {
        for (metas[0..m_init]) |m| m.deinit(allocator);
        allocator.free(metas);
    }
    for (parent.metas, 0..) |m, i| {
        const mk = try allocator.dupe(u8, m.meta_key);
        errdefer allocator.free(mk);
        const mv = try allocator.dupe(u8, m.value);
        metas[i] = .{ .meta_key = mk, .value = mv };
        m_init += 1;
    }

    const indexes = try allocator.alloc(OwnedIndexDef, parent.indexes.len);
    var idx_init: usize = 0;
    errdefer {
        for (indexes[0..idx_init]) |idx| idx.deinit(allocator);
        allocator.free(indexes);
    }
    for (parent.indexes, 0..) |idx, i| {
        indexes[i] = try OwnedIndexDef.fromDef(allocator, idx.asDef());
        idx_init += 1;
    }

    return .{
        .partition_id = try allocator.dupe(u8, target_storage_pid),
        .snapshot_revision = parent.snapshot_revision,
        .gc_floor_revision = parent.gc_floor_revision,
        .database_epoch = parent.database_epoch,
        .security_version = parent.security_version,
        .records = try recs.toOwnedSlice(allocator),
        .change_events = try evs.toOwnedSlice(allocator),
        .receipts = receipts,
        .metas = metas,
        .indexes = indexes,
    };
}

fn filterDeltaForChild(
    allocator: Allocator,
    delta: *const PartitionDeltaTail,
    split_route: PartitionRoute,
    target_child_id: []const u8,
) Allocator.Error!PartitionDeltaTail {
    var evs: std.ArrayList(ChangeEvent) = .empty;
    errdefer {
        for (evs.items) |ev| ev.deinit(allocator);
        evs.deinit(allocator);
    }
    for (delta.events) |ev| {
        if (!std.mem.eql(u8, PartitionRouter.selectSplitChild(split_route, ev.record_path), target_child_id)) continue;
        try evs.append(allocator, try ev.clone(allocator));
    }

    var recs: std.ArrayList(RecordEnvelope) = .empty;
    errdefer {
        for (recs.items) |r| r.deinit(allocator);
        recs.deinit(allocator);
    }
    for (delta.updated_records) |r| {
        if (!std.mem.eql(u8, PartitionRouter.selectSplitChild(split_route, r.path), target_child_id)) continue;
        try recs.append(allocator, try r.clone(allocator));
    }

    const receipts = try allocator.alloc(OwnedReceiptEntry, delta.receipts.len);
    var r_init: usize = 0;
    errdefer {
        for (receipts[0..r_init]) |re| re.deinit(allocator);
        allocator.free(receipts);
    }
    for (delta.receipts, 0..) |re, i| {
        const cid = try allocator.dupe(u8, re.client_id);
        errdefer allocator.free(cid);
        const mid = try allocator.dupe(u8, re.mutation_id);
        errdefer allocator.free(mid);
        const rec = try re.receipt.clone(allocator);
        receipts[i] = .{ .client_id = cid, .mutation_id = mid, .receipt = rec };
        r_init += 1;
    }

    const metas = try allocator.alloc(OwnedMetaEntry, delta.metas.len);
    var m_init: usize = 0;
    errdefer {
        for (metas[0..m_init]) |m| m.deinit(allocator);
        allocator.free(metas);
    }
    for (delta.metas, 0..) |m, i| {
        const mk = try allocator.dupe(u8, m.meta_key);
        errdefer allocator.free(mk);
        const mv = try allocator.dupe(u8, m.value);
        metas[i] = .{ .meta_key = mk, .value = mv };
        m_init += 1;
    }

    return .{
        .from_revision = delta.from_revision,
        .to_revision = delta.to_revision,
        .gc_floor_revision = delta.gc_floor_revision,
        .security_version = delta.security_version,
        .events = try evs.toOwnedSlice(allocator),
        .updated_records = try recs.toOwnedSlice(allocator),
        .receipts = receipts,
        .metas = metas,
    };
}

fn encodePartitionFamilyRange(
    allocator: Allocator,
    family: storage_codec.KeyFamily,
    partition_id: []const u8,
) Allocator.Error!storage_codec.KeyRange {
    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try start.append(allocator, @backingInt(family));
    try storage_codec.encodeBytes(&start, allocator, partition_id);

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try end.append(allocator, @backingInt(family));
    try storage_codec.encodeBytesNoTerm(&end, allocator, partition_id);
    try end.appendSlice(allocator, &.{ 0x00, 0x01 });

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn stagePurgePartitionKeys(
    allocator: Allocator,
    wb: *WriteBatch,
    lsm: *const LsmEngine,
    partition_id: []const u8,
) anyerror!void {
    const families = [_]storage_codec.KeyFamily{
        .record,
        .index,
        .change_journal,
        .receipt,
        .meta,
    };
    for (families) |fam| {
        const range = try encodePartitionFamilyRange(allocator, fam, partition_id);
        defer range.deinit(allocator);
        var it = try lsm.iterator(range.start, range.end, null);
        defer it.deinit();
        while (try it.next()) |kv| {
            if (fam == .meta) {
                var pos: usize = 1;
                const pid = storage_codec.decodeBytes(kv.key, &pos, allocator) catch continue;
                allocator.free(pid);
                const mkey = storage_codec.decodeBytes(kv.key, &pos, allocator) catch continue;
                defer allocator.free(mkey);
                if (raft_log.isRaftInternalMetaKey(mkey)) continue;
            }
            try wb.delete(kv.key);
        }
    }
}

fn scanPartitionRecords(
    allocator: Allocator,
    pe: *const PartitionEngine,
    partition_id: []const u8,
    snapshot_seq: ?u64,
) anyerror![]RecordEnvelope {
    const range = try encodePartitionFamilyRange(allocator, .record, partition_id);
    defer range.deinit(allocator);

    var it = try pe.lsm.iterator(range.start, range.end, snapshot_seq);
    defer it.deinit();

    var list: std.ArrayList(RecordEnvelope) = .empty;
    errdefer {
        for (list.items) |r| r.deinit(allocator);
        list.deinit(allocator);
    }

    while (try it.next()) |kv| {
        const parsed = try partition.partition_engine.decodeRecordKey(allocator, kv.key);
        defer {
            allocator.free(parsed.partition_id);
            parsed.path.deinit(allocator);
        }
        const rec = try storage_codec.decodeRecordValue(allocator, parsed.partition_id, parsed.path, kv.value);
        try list.append(allocator, rec);
    }
    return list.toOwnedSlice(allocator);
}

fn scanPartitionReceipts(
    allocator: Allocator,
    lsm: *const LsmEngine,
    partition_id: []const u8,
    snapshot_seq: ?u64,
) anyerror![]OwnedReceiptEntry {
    const range = try encodePartitionFamilyRange(allocator, .receipt, partition_id);
    defer range.deinit(allocator);

    var it = try lsm.iterator(range.start, range.end, snapshot_seq);
    defer it.deinit();

    var list: std.ArrayList(OwnedReceiptEntry) = .empty;
    errdefer {
        for (list.items) |re| re.deinit(allocator);
        list.deinit(allocator);
    }

    while (try it.next()) |kv| {
        var pos: usize = 1;
        const pid = try storage_codec.decodeBytes(kv.key, &pos, allocator);
        defer allocator.free(pid);
        const cid = try storage_codec.decodeBytes(kv.key, &pos, allocator);
        errdefer allocator.free(cid);
        const mid = try storage_codec.decodeBytes(kv.key, &pos, allocator);
        errdefer allocator.free(mid);
        const rec = try storage_codec.decodeReceiptValue(allocator, kv.value);
        try list.append(allocator, .{ .client_id = cid, .mutation_id = mid, .receipt = rec });
    }
    return list.toOwnedSlice(allocator);
}

fn scanPartitionMetas(
    allocator: Allocator,
    lsm: *const LsmEngine,
    partition_id: []const u8,
    snapshot_seq: ?u64,
) anyerror![]OwnedMetaEntry {
    const range = try encodePartitionFamilyRange(allocator, .meta, partition_id);
    defer range.deinit(allocator);

    var it = try lsm.iterator(range.start, range.end, snapshot_seq);
    defer it.deinit();

    var list: std.ArrayList(OwnedMetaEntry) = .empty;
    errdefer {
        for (list.items) |m| m.deinit(allocator);
        list.deinit(allocator);
    }

    while (try it.next()) |kv| {
        var pos: usize = 1;
        const pid = try storage_codec.decodeBytes(kv.key, &pos, allocator);
        defer allocator.free(pid);
        const mkey = try storage_codec.decodeBytes(kv.key, &pos, allocator);
        errdefer allocator.free(mkey);
        if (raft_log.isRaftInternalMetaKey(mkey)) {
            allocator.free(mkey);
            continue;
        }
        const mval = try allocator.dupe(u8, kv.value);
        try list.append(allocator, .{ .meta_key = mkey, .value = mval });
    }
    return list.toOwnedSlice(allocator);
}

test "PartitionMigrator live migration + delta tail + partition split preserve generation and idempotency" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(555);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "mig_src", .{});
    defer lsm1.close();
    var b = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = model.SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe1.deinit();
    try pe1.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    // Seed p1 (created, then deleted -> tombstone gen=1), p2 (live gen=1), p3 (live gen=1)
    for (1..4) |i| {
        const path_s = try std.fmt.allocPrint(testing.allocator, "/orgs/acme/posts/p{d}", .{i});
        defer testing.allocator.free(path_s);
        const mid = try std.fmt.allocPrint(testing.allocator, "seed-{d}", .{i});
        defer testing.allocator.free(mid);
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "likes", .value = .{ .int64 = @intCast(i * 10) } },
        });
        defer doc.deinit(testing.allocator);
        (try pe1.mutate(.{
            .client_id = "c1",
            .mutation_id = mid,
            .op = .set,
            .path = try Path.parse(path_s),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }
    (try pe1.mutate(.{
        .client_id = "c1",
        .mutation_id = "del-p1",
        .record_generation = 1,
        .op = .delete,
        .path = try Path.parse("/orgs/acme/posts/p1"),
    }, null)).deinit(testing.allocator);

    // Snapshot & encode/decode roundtrip check
    const snap_chk = try PartitionMigrator.capturePartitionSnapshot(testing.allocator, &pe1, "acme");
    defer snap_chk.deinit(testing.allocator);
    const enc = try snap_chk.encode(testing.allocator);
    defer testing.allocator.free(enc);
    const dec = try PartitionSnapshot.decode(testing.allocator, enc);
    defer dec.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), dec.records.len);

    // Write p4 on source AFTER snapshot capture to exercise delta tail catch-up!
    const doc4 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 40 } },
    });
    defer doc4.deinit(testing.allocator);
    (try pe1.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-4",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p4"),
        .payload = doc4,
    }, null)).deinit(testing.allocator);

    // Migrate to pe2 using explicit snapshot + delta tail
    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "mig_dst", .{});
    defer lsm2.close();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe2.deinit();

    try PartitionMigrator.installPartitionSnapshot(testing.allocator, &pe2, "acme", &dec, true);
    const delta = try PartitionMigrator.captureDeltaTail(testing.allocator, &pe1, "acme", dec.snapshot_revision);
    defer delta.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), delta.events.len);
    try PartitionMigrator.applyDeltaTail(testing.allocator, &pe2, "acme", &delta, true);

    // Verify p4 arrived, p1 tombstone generation=1 preserved (offline patch rejected), and idempotency hit for seed-2
    try testing.expectEqual(@as(i64, 40), (try pe2.get(try Path.parse("/orgs/acme/posts/p4/likes"), null, null)).int64);
    const ghost = try pe2.mutate(.{
        .client_id = "c2",
        .mutation_id = "ghost",
        .record_generation = 1,
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc4,
    }, null);
    defer ghost.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.record_deleted, ghost.err);

    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 20 } },
    });
    defer doc2.deinit(testing.allocator);
    const replay = try pe2.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = doc2,
    }, null);
    defer replay.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), replay.ok.revision);

    // Conflicting reuse of `seed-2` with a different payload must be rejected
    const conflict_replay = try pe2.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = doc4,
    }, null);
    defer conflict_replay.deinit(testing.allocator);
    try testing.expectEqual(model.ErrorCode.invalid_argument, conflict_replay.err);

    // Now test Split from pe2 -> pe_a, pe_b via PartitionMigrator.splitPartition
    var router = PartitionRouter.init(testing.allocator);
    defer router.deinit();
    try router.upsertRoute(.{
        .partition_id = "acme",
        .group_id = "grp_acme",
        .leader_node_id = 1,
        .replica_nodes = &.{ 1, 2, 3 },
    });

    var sim_a = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_a.deinit();
    var lsm_a = try LsmEngine.open(testing.allocator, sim_a.storageIO(), clock.clock(), "split_a", .{});
    defer lsm_a.close();
    var pe_a = try PartitionEngine.init(testing.allocator, &lsm_a, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe_a.deinit();

    var sim_b = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_b.deinit();
    var lsm_b = try LsmEngine.open(testing.allocator, sim_b.storageIO(), clock.clock(), "split_b", .{});
    defer lsm_b.close();
    var pe_b = try PartitionEngine.init(testing.allocator, &lsm_b, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe_b.deinit();

    const split_out = try PartitionMigrator.splitPartition(
        testing.allocator,
        &router,
        &pe2,
        &pe_a,
        &pe_b,
        "acme",
        .{
            .{ .partition_id = "acme#s0", .group_id = "grp_a", .leader_node_id = 1, .replica_nodes = &.{ 1, 2, 3 } },
            .{ .partition_id = "acme#s1", .group_id = "grp_b", .leader_node_id = 2, .replica_nodes = &.{ 1, 2, 3 } },
        },
        .{ "acme", "acme" },
        null,
        null,
        false,
        true,
    );
    defer split_out.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 4), split_out.child_a_records + split_out.child_b_records);
    try testing.expect(split_out.signal == .partition_split);
}

test "PartitionMigrator preserves v3 IndexDef metadata (geo, vector, collection_group) across encode/decode, install, and v1 compat" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(777);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "mig_v3_src", .{});
    defer lsm1.close();
    var b = try model.BoundaryRegistry.initDefault(testing.allocator, 4);
    defer b.deinit();
    var s = model.SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe1.deinit();
    try pe1.index_mgr.addIndex(.{
        .id = 20,
        .name = "places_geo",
        .collection_pattern = "/orgs/$orgId/places/$placeId",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .state = .ready,
        .geo_curve = .hilbert64,
        .geo_min_level = 6,
        .geo_max_level = 22,
    });
    try pe1.index_mgr.addIndex(.{
        .id = 21,
        .name = "docs_vec",
        .collection_pattern = "/orgs/$orgId/docs/$docId",
        .kind = .vector,
        .fields = &.{.{ .name = "embedding", .direction = .asc }},
        .state = .ready,
        .vector_dims = 128,
        .vector_metric = .dot,
        .vector_m = 32,
        .vector_ef_construction = 200,
    });
    try pe1.index_mgr.addIndex(.{
        .id = 22,
        .name = "cg_notes_ts",
        .collection_pattern = "**/notes/$noteId",
        .kind = .scalar,
        .fields = &.{.{ .name = "ts", .direction = .desc }},
        .state = .ready,
        .collection_group = true,
    });

    const snap = try PartitionMigrator.capturePartitionSnapshot(testing.allocator, &pe1, "acme");
    defer snap.deinit(testing.allocator);
    const enc = try snap.encode(testing.allocator);
    defer testing.allocator.free(enc);
    const dec = try PartitionSnapshot.decode(testing.allocator, enc);
    defer dec.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 3), dec.indexes.len);
    try testing.expectEqual(@as(u8, 6), dec.indexes[0].geo_min_level);
    try testing.expectEqual(@as(u8, 22), dec.indexes[0].geo_max_level);
    try testing.expectEqual(@as(u32, 128), dec.indexes[1].vector_dims);
    try testing.expectEqual(VectorMetric.dot, dec.indexes[1].vector_metric);
    try testing.expectEqual(@as(u16, 32), dec.indexes[1].vector_m);
    try testing.expectEqual(@as(u16, 200), dec.indexes[1].vector_ef_construction);
    try testing.expect(dec.indexes[2].collection_group);

    // Install into destination PartitionEngine and verify all fields survive
    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "mig_v3_dst", .{});
    defer lsm2.close();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe2.deinit();

    try PartitionMigrator.installPartitionSnapshot(testing.allocator, &pe2, "acme", &dec, true);
    const dst_defs = try pe2.index_mgr.listIndexesAlloc(testing.allocator);
    defer testing.allocator.free(dst_defs);
    try testing.expectEqual(@as(usize, 3), dst_defs.len);
    try testing.expectEqual(@as(u8, 6), dst_defs[0].geo_min_level);
    try testing.expectEqual(@as(u8, 22), dst_defs[0].geo_max_level);
    try testing.expectEqual(@as(u32, 128), dst_defs[1].vector_dims);
    try testing.expectEqual(VectorMetric.dot, dst_defs[1].vector_metric);
    try testing.expectEqual(@as(u16, 32), dst_defs[1].vector_m);
    try testing.expectEqual(@as(u16, 200), dst_defs[1].vector_ef_construction);
    try testing.expect(dst_defs[2].collection_group);

    // Backwards compatibility: decode and install a v1 migration snapshot (without 13-byte index trailer),
    // verifying `**/` collection_group inference and graceful skipping of invalid legacy vector entries.
    var v1_buf: std.ArrayList(u8) = .empty;
    defer v1_buf.deinit(testing.allocator);
    try wire.writeU32Le(&v1_buf, testing.allocator, mig_snapshot_magic);
    try v1_buf.append(testing.allocator, 1); // legacy v1
    try wire.writeBytes(&v1_buf, testing.allocator, "acme");
    try wire.writeU64Le(&v1_buf, testing.allocator, 0); // snapshot_revision
    try wire.writeU64Le(&v1_buf, testing.allocator, 0); // gc_floor_revision
    try wire.writeU64Le(&v1_buf, testing.allocator, 1); // database_epoch
    try wire.writeU64Le(&v1_buf, testing.allocator, 1); // security_version
    try wire.writeU32Le(&v1_buf, testing.allocator, 0); // records
    try wire.writeU32Le(&v1_buf, testing.allocator, 0); // change_events
    try wire.writeU32Le(&v1_buf, testing.allocator, 0); // receipts
    try wire.writeU32Le(&v1_buf, testing.allocator, 0); // metas
    try wire.writeU32Le(&v1_buf, testing.allocator, 3); // indexes
    // Index 1: normal scalar
    try wire.writeU32Le(&v1_buf, testing.allocator, 1); // id
    try wire.writeBytes(&v1_buf, testing.allocator, "legacy_mig_idx");
    try wire.writeBytes(&v1_buf, testing.allocator, "/orgs/$orgId/posts/$postId");
    try v1_buf.append(testing.allocator, @backingInt(IndexKind.scalar));
    try v1_buf.append(testing.allocator, @backingInt(IndexState.ready));
    try wire.writeU32Le(&v1_buf, testing.allocator, 64);
    try wire.writeU32Le(&v1_buf, testing.allocator, 1);
    try wire.writeBytes(&v1_buf, testing.allocator, "likes");
    try v1_buf.append(testing.allocator, @backingInt(SortDirection.asc));
    // Index 2: legacy collection_group pattern "**/" -> infer collection_group=true
    try wire.writeU32Le(&v1_buf, testing.allocator, 2); // id
    try wire.writeBytes(&v1_buf, testing.allocator, "legacy_mig_cg");
    try wire.writeBytes(&v1_buf, testing.allocator, "**/notes/$noteId");
    try v1_buf.append(testing.allocator, @backingInt(IndexKind.scalar));
    try v1_buf.append(testing.allocator, @backingInt(IndexState.ready));
    try wire.writeU32Le(&v1_buf, testing.allocator, 64);
    try wire.writeU32Le(&v1_buf, testing.allocator, 0);
    // Index 3: legacy vector without v2 trailer -> vector_dims==0, skipped on install instead of aborting
    try wire.writeU32Le(&v1_buf, testing.allocator, 3); // id
    try wire.writeBytes(&v1_buf, testing.allocator, "legacy_mig_vec_zero_dims");
    try wire.writeBytes(&v1_buf, testing.allocator, "/orgs/$orgId/docs/$docId");
    try v1_buf.append(testing.allocator, @backingInt(IndexKind.vector));
    try v1_buf.append(testing.allocator, @backingInt(IndexState.ready));
    try wire.writeU32Le(&v1_buf, testing.allocator, 64);
    try wire.writeU32Le(&v1_buf, testing.allocator, 1);
    try wire.writeBytes(&v1_buf, testing.allocator, "embedding");
    try v1_buf.append(testing.allocator, @backingInt(SortDirection.asc));
    const v1_crc = Crc32c.hash(v1_buf.items);
    try wire.writeU32Le(&v1_buf, testing.allocator, v1_crc);

    const v1_dec = try PartitionSnapshot.decode(testing.allocator, v1_buf.items);
    defer v1_dec.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), v1_dec.indexes.len);
    try testing.expectEqualStrings("legacy_mig_idx", v1_dec.indexes[0].name);
    try testing.expect(!v1_dec.indexes[0].collection_group);
    try testing.expectEqual(model.default_vector_m, v1_dec.indexes[0].vector_m);
    try testing.expectEqual(model.default_geo_min_level, v1_dec.indexes[0].geo_min_level);
    try testing.expectEqual(model.default_geo_max_level, v1_dec.indexes[0].geo_max_level);
    try testing.expect(v1_dec.indexes[1].collection_group);

    // Install legacy v1 snapshot into a fresh PartitionEngine: valid indexes install and zero-dim vector is skipped
    var sim3 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim3.deinit();
    var lsm3 = try LsmEngine.open(testing.allocator, sim3.storageIO(), clock.clock(), "mig_v1_dst", .{});
    defer lsm3.close();
    var pe3 = try PartitionEngine.init(testing.allocator, &lsm3, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe3.deinit();
    try PartitionMigrator.installPartitionSnapshot(testing.allocator, &pe3, "acme", &v1_dec, true);
    const v1_defs = try pe3.index_mgr.listIndexesAlloc(testing.allocator);
    defer testing.allocator.free(v1_defs);
    try testing.expectEqual(@as(usize, 2), v1_defs.len);
    try testing.expectEqual(@as(u32, 1), v1_defs[0].id);
    try testing.expect(!v1_defs[0].collection_group);
    try testing.expectEqual(@as(u32, 2), v1_defs[1].id);
    try testing.expect(v1_defs[1].collection_group);

    // Count-bounds validation rejects inflated record/index counts before allocating
    var bad_buf: std.ArrayList(u8) = .empty;
    defer bad_buf.deinit(testing.allocator);
    try wire.writeU32Le(&bad_buf, testing.allocator, mig_snapshot_magic);
    try bad_buf.append(testing.allocator, mig_snapshot_version);
    try wire.writeBytes(&bad_buf, testing.allocator, "acme");
    try wire.writeU64Le(&bad_buf, testing.allocator, 0);
    try wire.writeU64Le(&bad_buf, testing.allocator, 0);
    try wire.writeU64Le(&bad_buf, testing.allocator, 1);
    try wire.writeU64Le(&bad_buf, testing.allocator, 1);
    try wire.writeU32Le(&bad_buf, testing.allocator, 0x7FFF_FFFF); // inflated rec_count
    try wire.writeU32Le(&bad_buf, testing.allocator, Crc32c.hash(bad_buf.items));
    try testing.expectError(error.CorruptMigrationSnapshot, PartitionSnapshot.decode(testing.allocator, bad_buf.items));
}
