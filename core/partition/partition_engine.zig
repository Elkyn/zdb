const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const security = @import("../security/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");
const receipts_mod = @import("receipts.zig");
const tx_mod = @import("tx_executor.zig");
const fulltext_mod = @import("fulltext.zig");
const vector_mod = @import("vector_index.zig");

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;
const RecordConfig = model.RecordConfig;
const RecordEnvelope = model.RecordEnvelope;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationReceipt = model.MutationReceipt;
const TxSubOp = model.TxSubOp;
const ChangeEvent = model.ChangeEvent;
const ChangeOp = model.ChangeOp;
const storage_codec = codec.storage_codec;
const Clock = io_mod.Clock;
const LsmEngine = storage.LsmEngine;
const LsmStats = storage.LsmStats;
const WriteBatch = storage.WriteBatch;
const Snapshot = storage.Snapshot;
const AuthContext = security.AuthContext;
const RlsEngine = security.RlsEngine;
const MembershipLookup = security.MembershipLookup;
const SecurityVersionTracker = security.SecurityVersionTracker;
const IndexManager = index_mod.IndexManager;
const ChangeJournal = journal_mod.ChangeJournal;
const Receipts = receipts_mod.Receipts;
const TxExecutor = tx_mod.TxExecutor;

const SyncRwLock = storage.block_cache.SyncRwLock;
const ResolvedBoundary = model.path.ResolvedBoundary;

const PartitionMetaEntry = struct {
    next_rev: ?u64 = null,
    next_tx_id: ?u64 = null,
    gc_floor: ?u64 = null,
    has_tombstone_watermarks: ?bool = null,
    has_legacy_receipts: ?bool = null,
};

const PartitionMetaCache = struct {
    allocator: Allocator,
    rwlock: SyncRwLock = .init,
    initialized: bool = false,
    valid_seq: u64 = 0,
    valid_epoch: u64 = 0,
    known_no_legacy_receipts: bool = false,
    entries: std.StringHashMapUnmanaged(PartitionMetaEntry) = .empty,

    fn create(allocator: Allocator) Allocator.Error!*PartitionMetaCache {
        const ptr = try allocator.create(PartitionMetaCache);
        ptr.* = .{ .allocator = allocator };
        return ptr;
    }

    fn destroy(self: *PartitionMetaCache) void {
        self.clearLocked();
        self.entries.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn clearLocked(self: *PartitionMetaCache) void {
        var kit = self.entries.keyIterator();
        while (kit.next()) |k| self.allocator.free(k.*);
        self.entries.clearRetainingCapacity();
        self.initialized = false;
        self.known_no_legacy_receipts = false;
    }

    fn invalidate(self: *PartitionMetaCache) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        self.clearLocked();
    }

    fn markEmptyDbNoLegacyAt(self: *PartitionMetaCache, seq: u64, epoch: u64) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (self.initialized) {
            if (epoch < self.valid_epoch) return;
            if (epoch == self.valid_epoch and seq < self.valid_seq) return;
        }
        if (!self.initialized or self.valid_seq != seq or self.valid_epoch != epoch) {
            self.clearLocked();
            self.initialized = true;
            self.valid_seq = seq;
            self.valid_epoch = epoch;
        }
        self.known_no_legacy_receipts = true;
    }

    fn getLegacyReceiptStatusIfFresh(self: *PartitionMetaCache, seq: u64, epoch: u64, partition_id: []const u8) ?bool {
        self.rwlock.lockShared();
        defer self.rwlock.unlockShared();
        if (!self.initialized or self.valid_seq != seq or self.valid_epoch != epoch) return null;
        if (self.known_no_legacy_receipts) return false;
        if (self.entries.get(partition_id)) |entry| {
            if (entry.has_legacy_receipts) |v| return v;
        }
        return null;
    }

    fn getEntryIfFresh(self: *PartitionMetaCache, seq: u64, epoch: u64, partition_id: []const u8) ?PartitionMetaEntry {
        self.rwlock.lockShared();
        defer self.rwlock.unlockShared();
        if (!self.initialized or self.valid_seq != seq or self.valid_epoch != epoch) return null;
        return self.entries.get(partition_id);
    }

    const max_cached_partitions: usize = 4096;
    const max_cached_partition_id_bytes: usize = 256;

    fn putFieldAt(
        self: *PartitionMetaCache,
        seq: u64,
        epoch: u64,
        partition_id: []const u8,
        update: PartitionMetaEntry,
    ) void {
        if (partition_id.len == 0 or partition_id.len > max_cached_partition_id_bytes) return;
        self.rwlock.lock();
        defer self.rwlock.unlock();
        // Never allow an unguarded reader at an older seq/epoch to regress or overwrite fresher cache state.
        if (self.initialized) {
            if (epoch < self.valid_epoch) return;
            if (epoch == self.valid_epoch and seq < self.valid_seq) return;
        }
        if (!self.initialized or self.valid_seq != seq or self.valid_epoch != epoch) {
            self.clearLocked();
            self.initialized = true;
            self.valid_seq = seq;
            self.valid_epoch = epoch;
        }
        if (self.entries.getPtr(partition_id)) |slot| {
            if (update.next_rev) |v| slot.next_rev = v;
            if (update.next_tx_id) |v| slot.next_tx_id = v;
            if (update.gc_floor) |v| slot.gc_floor = v;
            if (update.has_tombstone_watermarks) |v| slot.has_tombstone_watermarks = v;
            if (update.has_legacy_receipts) |v| slot.has_legacy_receipts = v;
        } else {
            // Bound cached partition entries so untrusted read/sync requests with arbitrary
            // nonexistent partition IDs cannot grow shared memory unboundedly (CWE-770).
            if (self.entries.count() >= max_cached_partitions) return;
            const kdup = self.allocator.dupe(u8, partition_id) catch return;
            self.entries.put(self.allocator, kdup, update) catch {
                self.allocator.free(kdup);
            };
        }
    }

    fn onWriteCommit(
        self: *PartitionMetaCache,
        pre_seq: u64,
        pre_epoch: u64,
        post_seq: u64,
        post_epoch: u64,
        partition_id: []const u8,
        next_rev: u64,
        next_tx_id: u64,
    ) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (self.initialized and self.valid_epoch == post_epoch and post_seq < self.valid_seq) {
            self.clearLocked();
            return;
        }
        if (self.initialized and self.valid_seq == pre_seq and self.valid_epoch == pre_epoch and post_epoch == pre_epoch and post_seq == pre_seq + 1) {
            self.valid_seq = post_seq;
        } else {
            self.clearLocked();
            self.initialized = true;
            self.valid_seq = post_seq;
            self.valid_epoch = post_epoch;
        }
        if (self.entries.getPtr(partition_id)) |slot| {
            slot.next_rev = next_rev;
            slot.next_tx_id = next_tx_id;
        } else {
            if (partition_id.len == 0 or partition_id.len > max_cached_partition_id_bytes) return;
            if (self.entries.count() >= max_cached_partitions) return;
            const kdup = self.allocator.dupe(u8, partition_id) catch return;
            self.entries.put(self.allocator, kdup, .{
                .next_rev = next_rev,
                .next_tx_id = next_tx_id,
            }) catch {
                self.allocator.free(kdup);
            };
        }
    }

    fn onGcFloorAdvance(
        self: *PartitionMetaCache,
        pre_seq: u64,
        pre_epoch: u64,
        post_seq: u64,
        post_epoch: u64,
        partition_id: []const u8,
        new_floor: u64,
    ) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (self.initialized and self.valid_epoch == post_epoch and post_seq < self.valid_seq) {
            self.clearLocked();
            return;
        }
        if (self.initialized and self.valid_seq == pre_seq and self.valid_epoch == pre_epoch and post_epoch == pre_epoch and post_seq == pre_seq + 1) {
            self.valid_seq = post_seq;
        } else {
            self.clearLocked();
            self.initialized = true;
            self.valid_seq = post_seq;
            self.valid_epoch = post_epoch;
        }
        if (self.entries.getPtr(partition_id)) |slot| {
            slot.gc_floor = new_floor;
        } else {
            if (partition_id.len == 0 or partition_id.len > max_cached_partition_id_bytes) return;
            if (self.entries.count() >= max_cached_partitions) return;
            const kdup = self.allocator.dupe(u8, partition_id) catch return;
            self.entries.put(self.allocator, kdup, .{
                .gc_floor = new_floor,
            }) catch {
                self.allocator.free(kdup);
            };
        }
    }
};

const PreRecordEntry = struct {
    record: ?RecordEnvelope = null,
    tombstone_gen: ?u64 = null,
};

pub const MutateOutcome = union(enum) {
    ok: MutationReceipt,
    err: ErrorCode,

    pub fn deinit(self: MutateOutcome, allocator: Allocator) void {
        switch (self) {
            .ok => |r| r.deinit(allocator),
            .err => {},
        }
    }
};

pub const GetWithMetadataResult = struct {
    value: Value = .absent,
    partition_id: []const u8 = "",
    revision: u64 = 0,
    generation: u64 = 0,
    found: bool = false,

    pub fn deinit(self: GetWithMetadataResult, allocator: Allocator) void {
        self.value.deinit(allocator);
        if (self.partition_id.len > 0) allocator.free(self.partition_id);
    }
};

pub const EventListener = struct {
    ptr: *anyopaque,
    onEvents: *const fn (ptr: *anyopaque, events: []const ChangeEvent) void,
};

pub const PartitionStats = struct {
    commit_count: u64,
    commit_latency_last_us: u64,
    commit_latency_p50_us: u64,
    commit_latency_p95_us: u64,
    commit_latency_p99_us: u64,
    commit_latency_p999_us: u64,
    index_entries_per_write: f64,
    tx_total: u64,
    tx_conflicts: u64,
    transaction_conflict_rate: f64,
    lsm: LsmStats,
};

pub const PartitionEngine = struct {
    pub const schema_catalog_partition_id = index_mod.IndexManager.catalog_partition_id;
    pub const schema_meta_prefix: []const u8 = "schema:";
    pub const schema_meta_end: []const u8 = "schema;";
    pub const schema_hist_meta_prefix: []const u8 = "schema_hist:";
    pub const schema_hist_meta_end: []const u8 = "schema_hist;";
    pub const max_schema_history_versions: usize = 64;
    pub const schema_version_meta_key: []const u8 = "schema_version";
    pub const rev_ts_meta_prefix: []const u8 = "rev_ts:";
    pub const rev_ts_meta_end: []const u8 = "rev_ts;";

    allocator: Allocator,
    lsm: *LsmEngine,
    boundaries: *const BoundaryRegistry,
    schemas: *const SchemaRegistry,
    schemas_mut: ?*SchemaRegistry = null,
    owned_schemas: SchemaRegistry,
    schema_version: u64 = 0,
    schema_history: std.AutoHashMapUnmanaged(u64, []model.schema.OwnedSchemaRule) = .empty,
    index_mgr: IndexManager,
    rls: *const RlsEngine,
    membership: ?MembershipLookup = null,
    security_tracker: ?*const SecurityVersionTracker = null,
    record_config: RecordConfig,
    clock: Clock,
    sync_wal: bool = true,
    defer_wal_sync: bool = false,
    defer_fulltext_catchup: bool = false,
    fulltext_index: ?*const fulltext_mod.FulltextIndex = null,
    owned_fulltext: ?*fulltext_mod.FulltextIndex = null,
    auto_fulltext_enabled: bool = true,
    fulltext_catchup_errors: u64 = 0,
    vector_index: ?*const vector_mod.VectorIndex = null,
    owned_vector: ?*vector_mod.VectorIndex = null,
    auto_vector_enabled: bool = true,
    vector_catchup_errors: u64 = 0,
    backfill_index_calls: u64 = 0,
    meta_cache: *PartitionMetaCache,

    listeners: std.ArrayList(EventListener) = .empty,

    // Observability metrics
    commit_count: u64 = 0,
    commit_latency_last_us: u64 = 0,
    commit_latency_ring: [256]u64 = @splat(0),
    commit_latency_ring_len: usize = 0,
    commit_latency_ring_pos: usize = 0,
    tx_total: u64 = 0,
    tx_conflicts: u64 = 0,

    pub fn init(
        allocator: Allocator,
        lsm: *LsmEngine,
        boundaries: *const BoundaryRegistry,
        schemas: *const SchemaRegistry,
        rls: *const RlsEngine,
        membership: ?MembershipLookup,
        security_tracker: ?*const SecurityVersionTracker,
        record_config: RecordConfig,
        clock: Clock,
    ) anyerror!PartitionEngine {
        var idx_mgr = IndexManager.init(allocator);
        errdefer idx_mgr.deinit();
        try idx_mgr.syncFromSchemaRegistry(schemas);
        try idx_mgr.loadPersistedIndexes(lsm, null);

        var owned_schemas = SchemaRegistry.init(allocator);
        errdefer owned_schemas.deinit();
        try loadPersistedSchemasFromLsm(allocator, lsm, &owned_schemas, null);
        const schema_ver = try readSchemaVersionFromLsm(allocator, lsm, null);

        var schema_history: std.AutoHashMapUnmanaged(u64, []model.schema.OwnedSchemaRule) = .empty;
        errdefer clearSchemaHistoryMap(allocator, &schema_history);
        try loadPersistedSchemaHistoryFromLsm(allocator, lsm, &schema_history, null);
        if (schema_ver > 0 and !schema_history.contains(schema_ver)) {
            const seeded = try model.schema.cloneOwnedSchemaRules(allocator, owned_schemas.rules.items);
            errdefer model.schema.deinitOwnedSchemaRules(allocator, seeded);
            try schema_history.put(allocator, schema_ver, seeded);
            pruneSchemaHistoryToLimit(allocator, &schema_history);
        }

        const meta_cache = try PartitionMetaCache.create(allocator);
        errdefer meta_cache.destroy();

        var pe = PartitionEngine{
            .allocator = allocator,
            .lsm = lsm,
            .boundaries = boundaries,
            .schemas = schemas,
            .owned_schemas = owned_schemas,
            .schema_version = schema_ver,
            .schema_history = schema_history,
            .index_mgr = idx_mgr,
            .rls = rls,
            .membership = membership,
            .security_tracker = security_tracker,
            .record_config = record_config,
            .clock = clock,
            .meta_cache = meta_cache,
        };
        errdefer pe.deinit();
        if (pe.auto_fulltext_enabled and pe.fulltext_index == null and pe.hasActiveFulltextDef()) {
            _ = try pe.backfillBuiltInFulltextAllPartitions();
        }
        if (pe.auto_vector_enabled and pe.vector_index == null and pe.hasActiveVectorDef()) {
            _ = try pe.backfillBuiltInVectorAllPartitions();
        }
        const init_se = pe.lsmSeqAndEpoch();
        if (init_se.seq == 0) {
            pe.meta_cache.markEmptyDbNoLegacyAt(0, init_se.epoch);
        }
        return pe;
    }

    pub fn deinit(self: *PartitionEngine) void {
        if (self.owned_fulltext) |ft| {
            ft.deinit();
            self.allocator.destroy(ft);
            self.owned_fulltext = null;
        }
        if (self.owned_vector) |vi| {
            vi.deinit();
            self.allocator.destroy(vi);
            self.owned_vector = null;
        }
        self.listeners.deinit(self.allocator);
        self.meta_cache.destroy();
        clearSchemaHistoryMap(self.allocator, &self.schema_history);
        self.owned_schemas.deinit();
        self.index_mgr.deinit();
    }

    inline fn applyWriteBatch(self: *PartitionEngine, wb: *const WriteBatch) anyerror!u64 {
        if (self.defer_wal_sync) {
            return self.lsm.applyWriteBatchDeferredSync(wb);
        }
        return self.lsm.applyWriteBatch(wb, self.sync_wal);
    }

    pub const GetResult = GetWithMetadataResult;

    pub fn attachFulltextIndex(self: *PartitionEngine, ft: ?*const fulltext_mod.FulltextIndex) void {
        self.fulltext_index = ft;
    }

    /// Returns the active `FulltextIndex` (explicitly attached override or built-in auto-maintained index).
    pub fn activeFulltextIndex(self: *const PartitionEngine) ?*const fulltext_mod.FulltextIndex {
        if (self.fulltext_index) |ft| return ft;
        if (self.owned_fulltext) |ft| return ft;
        return null;
    }

    pub fn hasActiveFulltextDef(self: *const PartitionEngine) bool {
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .fulltext and idx.state != .dropping) return true;
        }
        return false;
    }

    pub fn hasReadyFulltextDef(self: *const PartitionEngine) bool {
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .fulltext and idx.state == .ready) return true;
        }
        return false;
    }

    pub fn resetBuiltInFulltext(self: *PartitionEngine) void {
        if (self.owned_fulltext) |ft| {
            ft.deinit();
            self.allocator.destroy(ft);
            self.owned_fulltext = null;
        }
    }

    /// Ensures the built-in `FulltextIndex` is initialized and synchronized with `index_mgr`
    /// whenever at least one non-`.dropping` `.fulltext` index exists and no external override is attached.
    pub fn syncBuiltInFulltextIndex(self: *PartitionEngine) anyerror!?*fulltext_mod.FulltextIndex {
        if (!self.auto_fulltext_enabled or self.fulltext_index != null) return null;

        var active_count: usize = 0;
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .fulltext and idx.state != .dropping) active_count += 1;
        }
        if (active_count == 0) {
            self.resetBuiltInFulltext();
            return null;
        }

        if (self.owned_fulltext) |ft| {
            if (ft.hasRemovedDef(&self.index_mgr)) {
                self.resetBuiltInFulltext();
            }
        }

        if (self.owned_fulltext == null) {
            const ft = try self.allocator.create(fulltext_mod.FulltextIndex);
            errdefer self.allocator.destroy(ft);
            ft.* = fulltext_mod.FulltextIndex.init(self.allocator, self);
            errdefer ft.deinit();
            try ft.syncFromIndexManager();
            self.owned_fulltext = ft;
        } else {
            self.owned_fulltext.?.pe = self;
            try self.owned_fulltext.?.syncFromIndexManager();
        }
        return self.owned_fulltext.?;
    }

    pub fn catchUpBuiltInFulltext(self: *PartitionEngine, partition_id: []const u8) anyerror!void {
        const ft = (try self.syncBuiltInFulltextIndex()) orelse return;
        _ = try ft.catchUp(partition_id, 256);
    }

    pub fn backfillBuiltInFulltextAllPartitions(self: *PartitionEngine) anyerror!usize {
        const ft = (try self.syncBuiltInFulltextIndex()) orelse return 0;

        var pids: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = pids.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            pids.deinit(self.allocator);
        }

        const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
        const end_key = [_]u8{@backingInt(storage_codec.KeyFamily.record) + 1};
        {
            var it = try self.lsm.iterator(&start_key, &end_key, null);
            defer it.deinit();
            while (try it.next()) |kv| {
                if (kv.key.len < 2) continue;
                var pos: usize = 1;
                const pid = storage_codec.decodeBytes(kv.key, &pos, self.allocator) catch continue;
                if (!pids.contains(pid)) {
                    try pids.put(self.allocator, pid, {});
                } else {
                    self.allocator.free(pid);
                }
            }
        }

        var total_processed: usize = 0;
        var pit = pids.keyIterator();
        while (pit.next()) |pid| {
            total_processed += @intCast(try ft.catchUp(pid.*, 256));
        }
        return total_processed;
    }

    pub fn attachVectorIndex(self: *PartitionEngine, vi: ?*const vector_mod.VectorIndex) void {
        self.vector_index = vi;
    }

    pub fn activeVectorIndex(self: *const PartitionEngine) ?*const vector_mod.VectorIndex {
        if (self.vector_index) |vi| return vi;
        if (self.owned_vector) |vi| return vi;
        return null;
    }

    pub fn hasActiveVectorDef(self: *const PartitionEngine) bool {
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .vector and idx.state != .dropping) return true;
        }
        return false;
    }

    pub fn hasReadyVectorDef(self: *const PartitionEngine) bool {
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .vector and idx.state == .ready) return true;
        }
        return false;
    }

    pub fn resetBuiltInVector(self: *PartitionEngine) void {
        if (self.owned_vector) |vi| {
            vi.deinit();
            self.allocator.destroy(vi);
            self.owned_vector = null;
        }
    }

    pub fn syncBuiltInVectorIndex(self: *PartitionEngine) anyerror!?*vector_mod.VectorIndex {
        if (!self.auto_vector_enabled or self.vector_index != null) return null;

        if (self.owned_vector) |vi| {
            vi.pe = self;
            if (vi.isSyncedWithCatalog(self.index_mgr.catalogGeneration())) {
                return vi;
            }
        }

        var active_count: usize = 0;
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .vector and idx.state != .dropping) active_count += 1;
        }
        if (active_count == 0) {
            self.resetBuiltInVector();
            return null;
        }

        if (self.owned_vector) |vi| {
            if (vi.hasRemovedDef(&self.index_mgr)) {
                self.resetBuiltInVector();
            }
        }

        if (self.owned_vector == null) {
            const vi = try self.allocator.create(vector_mod.VectorIndex);
            errdefer self.allocator.destroy(vi);
            vi.* = vector_mod.VectorIndex.init(self.allocator, self);
            errdefer vi.deinit();
            try vi.syncFromIndexManager();
            self.owned_vector = vi;
        } else {
            self.owned_vector.?.pe = self;
            try self.owned_vector.?.syncFromIndexManager();
        }
        return self.owned_vector.?;
    }

    pub fn catchUpBuiltInVector(self: *PartitionEngine, partition_id: []const u8) anyerror!void {
        const vi = (try self.syncBuiltInVectorIndex()) orelse return;
        _ = try vi.catchUp(partition_id, 256);
    }

    fn eventsMatchActiveVectorDef(self: *const PartitionEngine, events: []const ChangeEvent) bool {
        for (self.index_mgr.indexes.items) |*idx| {
            if (idx.kind != .vector or idx.state == .dropping) continue;
            for (events) |ev| {
                const matched = if (idx.collection_group or std.mem.startsWith(u8, idx.collection_pattern, "**/"))
                    BoundaryRegistry.matchCollectionGroupPattern(idx.collection_pattern, ev.record_path)
                else
                    BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, ev.record_path);
                if (matched) return true;
            }
        }
        return false;
    }

    fn onPostCommitBuiltInVector(
        self: *PartitionEngine,
        part_id: []const u8,
        new_rev: u64,
        events: []const ChangeEvent,
    ) void {
        if (self.defer_fulltext_catchup or !self.auto_vector_enabled or self.vector_index != null or !self.hasActiveVectorDef()) {
            return;
        }
        if (self.eventsMatchActiveVectorDef(events)) {
            self.catchUpBuiltInVector(part_id) catch |err| {
                self.vector_catchup_errors += 1;
                std.log.warn("zdb: built-in vector catchup failed after durable commit on partition '{s}': {s}", .{ part_id, @errorName(err) });
            };
        } else if (self.owned_vector) |vi| {
            _ = vi.tryAdvanceProcessedRevisionIfSynced(
                part_id,
                new_rev -| 1,
                new_rev,
                self.index_mgr.catalogGeneration(),
            );
        }
    }

    pub fn backfillBuiltInVectorAllPartitions(self: *PartitionEngine) anyerror!usize {
        const vi = (try self.syncBuiltInVectorIndex()) orelse return 0;

        var pids: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = pids.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            pids.deinit(self.allocator);
        }

        const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
        const end_key = [_]u8{@backingInt(storage_codec.KeyFamily.record) + 1};
        {
            var it = try self.lsm.iterator(&start_key, &end_key, null);
            defer it.deinit();
            while (try it.next()) |kv| {
                if (kv.key.len < 2) continue;
                var pos: usize = 1;
                const pid = storage_codec.decodeBytes(kv.key, &pos, self.allocator) catch continue;
                if (!pids.contains(pid)) {
                    try pids.put(self.allocator, pid, {});
                } else {
                    self.allocator.free(pid);
                }
            }
        }

        var total_processed: usize = 0;
        var pit = pids.keyIterator();
        while (pit.next()) |pid| {
            total_processed += try vi.catchUp(pid.*, 256);
        }
        return total_processed;
    }

    /// Attaches an external mutable `SchemaRegistry` and mirrors any persisted schema rules into it.
    pub fn attachSchemaRegistry(self: *PartitionEngine, reg: *SchemaRegistry) Allocator.Error!void {
        self.schemas = reg;
        self.schemas_mut = reg;
        for (self.owned_schemas.rules.items) |*r| {
            try reg.putRule(r.asRule());
        }
    }

    pub fn currentSchemaVersion(self: *const PartitionEngine) u64 {
        return self.schema_version;
    }

    pub fn setSchemaVersionInMemory(self: *PartitionEngine, ver: u64) void {
        self.schema_version = ver;
    }

    pub fn stageSchemaVersion(
        allocator: Allocator,
        wb: *WriteBatch,
        ver: u64,
    ) Allocator.Error!void {
        return writeMetaU64ToBatch(allocator, wb, schema_catalog_partition_id, schema_version_meta_key, ver);
    }

    pub fn stageSchemaRule(
        allocator: Allocator,
        wb: *WriteBatch,
        rule: model.schema.SchemaRule,
    ) Allocator.Error!void {
        const meta_name = try std.fmt.allocPrint(allocator, "{s}{s}", .{ schema_meta_prefix, rule.collection_pattern });
        defer allocator.free(meta_name);
        {
            const key = try storage_codec.encodeMetaKey(wb.allocator, schema_catalog_partition_id, meta_name);
            errdefer wb.allocator.free(key);
            const val = try model.schema.encodeSchemaRuleAlloc(wb.allocator, rule);
            errdefer wb.allocator.free(val);
            try wb.putOwned(key, val);
        }
    }

    pub fn stageDeleteSchemaRule(
        allocator: Allocator,
        wb: *WriteBatch,
        collection_pattern: []const u8,
    ) Allocator.Error!void {
        const meta_name = try std.fmt.allocPrint(allocator, "{s}{s}", .{ schema_meta_prefix, collection_pattern });
        defer allocator.free(meta_name);
        {
            const key = try storage_codec.encodeMetaKey(wb.allocator, schema_catalog_partition_id, meta_name);
            errdefer wb.allocator.free(key);
            try wb.deleteOwned(key);
        }
    }

    pub fn applySchemaRuleInMemory(self: *PartitionEngine, rule: model.schema.SchemaRule) Allocator.Error!void {
        try self.owned_schemas.putRule(rule);
        if (self.schemas_mut) |reg| {
            try reg.putRule(rule);
        }
    }

    pub fn removeSchemaRuleInMemory(self: *PartitionEngine, collection_pattern: []const u8) bool {
        const removed_owned = self.owned_schemas.deleteRule(collection_pattern);
        if (self.schemas_mut) |reg| {
            _ = reg.deleteRule(collection_pattern);
        }
        return removed_owned;
    }

    /// Persists a schema rule to `0x05 | "__catalog__" | "schema:<collection_pattern>"`
    /// and updates the live schema registry, immutable versioned schema history, and
    /// monotonic `schema_version` atomically.
    pub fn putSchemaRule(self: *PartitionEngine, rule: model.schema.SchemaRule) anyerror!void {
        if (rule.collection_pattern.len == 0) return error.InvalidPattern;
        const next_ver = self.schema_version + 1;
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        try stageSchemaRule(self.allocator, &wb, rule);
        try stageSchemaVersion(self.allocator, &wb, next_ver);
        try self.stageSchemaHistoryForPut(&wb, next_ver, rule);
        _ = try self.lsm.applyWriteBatch(&wb, self.sync_wal);
        try self.applySchemaRuleInMemory(rule);
        self.schema_version = next_ver;
        try self.recordSchemaSnapshotInMemory(next_ver);
    }

    /// Deletes a schema rule from `0x05 | "__catalog__" | "schema:<collection_pattern>"`
    /// and removes it from the live schema registry while recording the new versioned
    /// schema snapshot and advancing `schema_version`.
    pub fn deleteSchemaRule(self: *PartitionEngine, collection_pattern: []const u8) anyerror!bool {
        if (collection_pattern.len == 0) return false;
        const next_ver = self.schema_version + 1;
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        try stageDeleteSchemaRule(self.allocator, &wb, collection_pattern);
        try stageSchemaVersion(self.allocator, &wb, next_ver);
        try self.stageSchemaHistoryForDelete(&wb, next_ver, collection_pattern);
        _ = try self.lsm.applyWriteBatch(&wb, self.sync_wal);
        const removed = self.removeSchemaRuleInMemory(collection_pattern);
        self.schema_version = next_ver;
        try self.recordSchemaSnapshotInMemory(next_ver);
        return removed;
    }

    pub fn encodeSchemaHistoryMetaKey(allocator: Allocator, ver: u64) Allocator.Error![]u8 {
        var meta_name: [schema_hist_meta_prefix.len + 8]u8 = undefined;
        @memcpy(meta_name[0..schema_hist_meta_prefix.len], schema_hist_meta_prefix);
        std.mem.writeInt(u64, meta_name[schema_hist_meta_prefix.len..][0..8], ver, .big);
        return storage_codec.encodeMetaKey(allocator, schema_catalog_partition_id, &meta_name);
    }

    pub fn stageSchemaHistoryForPut(
        self: *const PartitionEngine,
        wb: *WriteBatch,
        new_ver: u64,
        rule: model.schema.SchemaRule,
    ) Allocator.Error!void {
        var rules_list: std.ArrayList(model.schema.SchemaRule) = .empty;
        defer rules_list.deinit(self.allocator);
        var replaced = false;
        for (self.owned_schemas.rules.items) |*existing| {
            if (std.mem.eql(u8, existing.collection_pattern, rule.collection_pattern)) {
                try rules_list.append(self.allocator, rule);
                replaced = true;
            } else {
                try rules_list.append(self.allocator, existing.asRule());
            }
        }
        if (!replaced) {
            try rules_list.append(self.allocator, rule);
        }
        try self.stageSchemaHistorySnapshotAndPrune(wb, new_ver, rules_list.items);
    }

    pub fn stageSchemaHistoryForDelete(
        self: *const PartitionEngine,
        wb: *WriteBatch,
        new_ver: u64,
        collection_pattern: []const u8,
    ) Allocator.Error!void {
        var rules_list: std.ArrayList(model.schema.SchemaRule) = .empty;
        defer rules_list.deinit(self.allocator);
        for (self.owned_schemas.rules.items) |*existing| {
            if (!std.mem.eql(u8, existing.collection_pattern, collection_pattern)) {
                try rules_list.append(self.allocator, existing.asRule());
            }
        }
        try self.stageSchemaHistorySnapshotAndPrune(wb, new_ver, rules_list.items);
    }

    fn stageSchemaHistorySnapshotAndPrune(
        self: *const PartitionEngine,
        wb: *WriteBatch,
        new_ver: u64,
        rules: []const model.schema.SchemaRule,
    ) Allocator.Error!void {
        {
            const key = try encodeSchemaHistoryMetaKey(wb.allocator, new_ver);
            errdefer wb.allocator.free(key);
            const val = try model.schema.encodeSchemaRuleSetAlloc(wb.allocator, rules);
            errdefer wb.allocator.free(val);
            try wb.putOwned(key, val);
        }

        if (new_ver > max_schema_history_versions) {
            const cutoff = new_ver - max_schema_history_versions;
            var hit = self.schema_history.keyIterator();
            while (hit.next()) |ver_ptr| {
                if (ver_ptr.* <= cutoff) {
                    const old_key = try encodeSchemaHistoryMetaKey(wb.allocator, ver_ptr.*);
                    errdefer wb.allocator.free(old_key);
                    try wb.deleteOwned(old_key);
                }
            }
            if (!self.schema_history.contains(cutoff)) {
                const cut_key = try encodeSchemaHistoryMetaKey(wb.allocator, cutoff);
                errdefer wb.allocator.free(cut_key);
                try wb.deleteOwned(cut_key);
            }
        }
    }

    pub fn recordSchemaSnapshotInMemory(self: *PartitionEngine, ver: u64) Allocator.Error!void {
        {
            const cloned = try model.schema.cloneOwnedSchemaRules(self.allocator, self.owned_schemas.rules.items);
            errdefer model.schema.deinitOwnedSchemaRules(self.allocator, cloned);

            if (self.schema_history.fetchRemove(ver)) |old| {
                model.schema.deinitOwnedSchemaRules(self.allocator, old.value);
            }
            try self.schema_history.put(self.allocator, ver, cloned);
        }

        if (ver > max_schema_history_versions) {
            const cutoff = ver - max_schema_history_versions;
            var to_remove: std.ArrayList(u64) = .empty;
            defer to_remove.deinit(self.allocator);
            var kit = self.schema_history.keyIterator();
            while (kit.next()) |v| {
                if (v.* <= cutoff) try to_remove.append(self.allocator, v.*);
            }
            for (to_remove.items) |old_v| {
                if (self.schema_history.fetchRemove(old_v)) |rem| {
                    model.schema.deinitOwnedSchemaRules(self.allocator, rem.value);
                }
            }
        }
    }

    fn validateMutationLive(
        self: *const PartitionEngine,
        record_path: Path,
        payload: Value,
    ) anyerror!void {
        try self.schemas.validateWrite(record_path, payload);
        try self.owned_schemas.validateWrite(record_path, payload);
    }

    /// Validates `payload` at `record_path` against static schemas/indexes and dynamic schema rules
    /// at exact schema version `exact_ver`.
    /// - When `exact_ver == 0`: treats version `0` explicitly as an empty dynamic schema rule set
    ///   (no dynamic schema rules apply — NEVER falls back to live rules after v1 was applied!).
    /// - When `exact_ver > 0`:
    ///   - Returns `error.SchemaVersionLagging` if `self.schema_version < exact_ver`.
    ///   - Validates strictly against the immutable rule snapshot for EXACT version `exact_ver`
    ///     (never validating against a newer `exact_ver + 1`).
    ///   - Returns `error.SchemaVersionEvicted` if `exact_ver < self.schema_version` and
    ///     `schema_history.get(exact_ver) == null`.
    pub fn validateMutationAtSchemaVersion(
        self: *const PartitionEngine,
        record_path: Path,
        payload: Value,
        exact_ver: u64,
    ) anyerror!void {
        if (exact_ver == 0) {
            try self.schemas.validateStaticSchemasAndIndexes(record_path, payload);
            return;
        }
        if (self.schema_version < exact_ver) {
            return error.SchemaVersionLagging;
        }
        try self.schemas.validateStaticSchemasAndIndexes(record_path, payload);
        if (self.schemas_mut == null) {
            try model.schema.validateSchemaRules(self.schemas.rules.items, record_path, payload);
        }
        if (exact_ver == self.schema_version) {
            try model.schema.validateSchemaRules(self.owned_schemas.rules.items, record_path, payload);
        } else if (self.schema_history.get(exact_ver)) |rules| {
            try model.schema.validateSchemaRules(rules, record_path, payload);
        } else {
            return error.SchemaVersionEvicted;
        }
    }

    /// Reloads all persisted schema rules, `schema_version`, and versioned schema history
    /// snapshots from `0x05 | "__catalog__"`.
    pub fn loadPersistedSchemas(self: *PartitionEngine) anyerror!void {
        self.owned_schemas.clearRules();
        try loadPersistedSchemasFromLsm(self.allocator, self.lsm, &self.owned_schemas, null);
        self.schema_version = try readSchemaVersionFromLsm(self.allocator, self.lsm, null);

        var next_hist: std.AutoHashMapUnmanaged(u64, []model.schema.OwnedSchemaRule) = .empty;
        errdefer clearSchemaHistoryMap(self.allocator, &next_hist);
        try loadPersistedSchemaHistoryFromLsm(self.allocator, self.lsm, &next_hist, null);
        if (self.schema_version > 0 and !next_hist.contains(self.schema_version)) {
            const seeded = try model.schema.cloneOwnedSchemaRules(self.allocator, self.owned_schemas.rules.items);
            errdefer model.schema.deinitOwnedSchemaRules(self.allocator, seeded);
            try next_hist.put(self.allocator, self.schema_version, seeded);
            pruneSchemaHistoryToLimit(self.allocator, &next_hist);
        }
        clearSchemaHistoryMap(self.allocator, &self.schema_history);
        self.schema_history = next_hist;

        if (self.schemas_mut) |reg| {
            reg.clearRules();
            for (self.owned_schemas.rules.items) |*r| {
                try reg.putRule(r.asRule());
            }
        }
    }

    pub fn listSchemaRulesAlloc(self: *const PartitionEngine, allocator: Allocator) Allocator.Error![]model.schema.SchemaRule {
        const out = try allocator.alloc(model.schema.SchemaRule, self.owned_schemas.rules.items.len);
        for (self.owned_schemas.rules.items, 0..) |*r, i| {
            out[i] = r.asRule();
        }
        return out;
    }

    pub fn getSchemaRule(self: *const PartitionEngine, collection_pattern: []const u8) ?model.schema.SchemaRule {
        return self.owned_schemas.findRule(collection_pattern);
    }

    pub fn encodeRevTsMetaKey(allocator: Allocator, partition_id: []const u8, rev: u64) Allocator.Error![]u8 {
        var meta_name: [rev_ts_meta_prefix.len + 8]u8 = undefined;
        @memcpy(meta_name[0..rev_ts_meta_prefix.len], rev_ts_meta_prefix);
        std.mem.writeInt(u64, meta_name[rev_ts_meta_prefix.len..][0..8], rev, .big);
        return storage_codec.encodeMetaKey(allocator, partition_id, &meta_name);
    }

    fn writeRevTsToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        rev: u64,
        ts_ns: i64,
    ) Allocator.Error!void {
        _ = allocator;
        {
            const key = try encodeRevTsMetaKey(batch.allocator, partition_id, rev);
            errdefer batch.allocator.free(key);
            const val = try batch.allocator.alloc(u8, 8);
            errdefer batch.allocator.free(val);
            std.mem.writeInt(i64, val[0..8], ts_ns, .big);
            try batch.putOwned(key, val);
        }
    }

    fn readSchemaVersionFromLsm(
        allocator: Allocator,
        lsm: *const LsmEngine,
        snapshot_seq: ?u64,
    ) anyerror!u64 {
        const key = try storage_codec.encodeMetaKey(allocator, schema_catalog_partition_id, schema_version_meta_key);
        defer allocator.free(key);
        const raw = (try lsm.getWithAllocator(allocator, key, snapshot_seq)) orelse return 0;
        defer allocator.free(raw);
        if (raw.len != 8) return error.CorruptSchemaCatalog;
        return std.mem.readInt(u64, raw[0..8], .big);
    }

    fn loadPersistedSchemasFromLsm(
        allocator: Allocator,
        lsm: *const LsmEngine,
        target: *SchemaRegistry,
        snapshot_seq: ?u64,
    ) anyerror!void {
        const start_k = try storage_codec.encodeMetaKey(allocator, schema_catalog_partition_id, schema_meta_prefix);
        defer allocator.free(start_k);
        const end_k = try storage_codec.encodeMetaKey(allocator, schema_catalog_partition_id, schema_meta_end);
        defer allocator.free(end_k);

        var it = try lsm.iterator(start_k, end_k, snapshot_seq);
        defer it.deinit();
        while (try it.next()) |kv| {
            const owned = model.schema.decodeOwnedSchemaRule(allocator, kv.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSchemaCatalog,
            };
            defer owned.deinit(allocator);
            try target.putRule(owned.asRule());
        }
    }

    fn clearSchemaHistoryMap(
        allocator: Allocator,
        map: *std.AutoHashMapUnmanaged(u64, []model.schema.OwnedSchemaRule),
    ) void {
        var vit = map.valueIterator();
        while (vit.next()) |rules_ptr| {
            model.schema.deinitOwnedSchemaRules(allocator, rules_ptr.*);
        }
        map.deinit(allocator);
        map.* = .empty;
    }

    fn encodeCatalogMetaPrefixBound(allocator: Allocator, meta_prefix: []const u8) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        try buf.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
        try storage_codec.encodeBytes(&buf, allocator, schema_catalog_partition_id);
        try storage_codec.encodeBytesNoTerm(&buf, allocator, meta_prefix);
        return buf.toOwnedSlice(allocator);
    }

    fn decodeSchemaHistoryKeyVersion(allocator: Allocator, key: []const u8) anyerror!u64 {
        if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.meta)) return error.CorruptSchemaCatalog;
        var pos: usize = 1;
        const pid = storage_codec.decodeBytes(key, &pos, allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CorruptSchemaCatalog,
        };
        defer allocator.free(pid);
        const meta = storage_codec.decodeBytes(key, &pos, allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CorruptSchemaCatalog,
        };
        defer allocator.free(meta);
        if (meta.len != schema_hist_meta_prefix.len + 8 or !std.mem.startsWith(u8, meta, schema_hist_meta_prefix)) {
            return error.CorruptSchemaCatalog;
        }
        return std.mem.readInt(u64, meta[schema_hist_meta_prefix.len..][0..8], .big);
    }

    fn pruneSchemaHistoryToLimit(
        allocator: Allocator,
        target: *std.AutoHashMapUnmanaged(u64, []model.schema.OwnedSchemaRule),
    ) void {
        while (target.count() > max_schema_history_versions) {
            var min_ver: u64 = std.math.maxInt(u64);
            var kit = target.keyIterator();
            while (kit.next()) |v| {
                if (v.* < min_ver) min_ver = v.*;
            }
            if (target.fetchRemove(min_ver)) |old| {
                model.schema.deinitOwnedSchemaRules(allocator, old.value);
            } else break;
        }
    }

    fn loadPersistedSchemaHistoryFromLsm(
        allocator: Allocator,
        lsm: *const LsmEngine,
        target: *std.AutoHashMapUnmanaged(u64, []model.schema.OwnedSchemaRule),
        snapshot_seq: ?u64,
    ) anyerror!void {
        const start_k = try encodeCatalogMetaPrefixBound(allocator, schema_hist_meta_prefix);
        defer allocator.free(start_k);
        const end_k = try encodeCatalogMetaPrefixBound(allocator, schema_hist_meta_end);
        defer allocator.free(end_k);

        var it = try lsm.iterator(start_k, end_k, snapshot_seq);
        defer it.deinit();
        while (try it.next()) |kv| {
            const ver = try decodeSchemaHistoryKeyVersion(allocator, kv.key);
            const rules = model.schema.decodeOwnedSchemaRuleSet(allocator, kv.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSchemaCatalog,
            };
            errdefer model.schema.deinitOwnedSchemaRules(allocator, rules);
            if (target.fetchRemove(ver)) |old| {
                model.schema.deinitOwnedSchemaRules(allocator, old.value);
            }
            try target.put(allocator, ver, rules);
            // Enforce bounded `max_schema_history_versions` window on reload too,
            // retaining only the newest 64 versions if more exist on disk.
            pruneSchemaHistoryToLimit(allocator, target);
        }
    }

    pub fn addListener(self: *PartitionEngine, listener: EventListener) Allocator.Error!void {
        try self.listeners.append(self.allocator, listener);
    }

    pub fn removeListener(self: *PartitionEngine, ptr: *anyopaque) void {
        for (self.listeners.items, 0..) |l, i| {
            if (l.ptr == ptr) {
                _ = self.listeners.orderedRemove(i);
                return;
            }
        }
    }

    /// Discovers up to `max_count` active data partition IDs stored in this `LsmEngine`
    /// (excluding all internal `"__*"` partitions such as `__catalog__` and `__raft__`),
    /// seeking past each partition's meta prefix in `O(P)` seeks instead of scanning every key.
    pub fn discoverPartitionsBoundedAlloc(
        self: *const PartitionEngine,
        allocator: Allocator,
        max_count: usize,
    ) anyerror![][]u8 {
        return self.discoverPartitionsBoundedAtSeqAlloc(allocator, null, max_count);
    }

    /// Discovers all active data partition IDs stored in this `LsmEngine` (excluding internal `"__*"`),
    /// sorted deterministically for reproducible cross-partition `collectionGroup` queries.
    pub fn discoverPartitionsAlloc(
        self: *const PartitionEngine,
        allocator: Allocator,
        snap_seq: ?u64,
    ) anyerror![][]u8 {
        return self.discoverPartitionsBoundedAtSeqAlloc(allocator, snap_seq, std.math.maxInt(usize));
    }

    fn discoverPartitionsBoundedAtSeqAlloc(
        self: *const PartitionEngine,
        allocator: Allocator,
        snap_seq: ?u64,
        max_count: usize,
    ) anyerror![][]u8 {
        if (max_count == 0) return allocator.alloc([]u8, 0);

        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |p| allocator.free(p);
            out.deinit(allocator);
        }

        const meta_end = [_]u8{@backingInt(storage_codec.KeyFamily.meta) + 1};
        var seek_key: std.ArrayList(u8) = .empty;
        defer seek_key.deinit(allocator);
        try seek_key.append(allocator, @backingInt(storage_codec.KeyFamily.meta));

        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();

        while (out.items.len < max_count) {
            if (std.mem.order(u8, seek_key.items, &meta_end) != .lt) break;
            var it = try self.lsm.iterator(seek_key.items, &meta_end, snap_seq);
            defer it.deinit();

            const kv = (try it.next()) orelse break;
            _ = scratch_arena.reset(.retain_capacity);
            const scratch = scratch_arena.allocator();

            var kpos: usize = 1;
            const pid_opt: ?[]u8 = storage_codec.decodeBytes(kv.key, &kpos, scratch) catch null;
            if (pid_opt) |pid| {
                if (pid.len > 0 and !std.mem.startsWith(u8, pid, "__")) {
                    try out.append(allocator, try allocator.dupe(u8, pid));
                }
                // Seek strictly past this partition's entire meta prefix:
                // [KeyFamily.meta] || encodeBytesNoTerm(pid) || [0x00, 0x01]
                seek_key.clearRetainingCapacity();
                try seek_key.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
                try storage_codec.encodeBytesNoTerm(&seek_key, allocator, pid);
                try seek_key.appendSlice(allocator, &.{ 0x00, 0x01 });
                if (std.mem.order(u8, seek_key.items, kv.key) != .gt) {
                    seek_key.clearRetainingCapacity();
                    try seek_key.appendSlice(allocator, kv.key);
                    try seek_key.append(allocator, 0x00);
                }
            } else {
                seek_key.clearRetainingCapacity();
                try seek_key.appendSlice(allocator, kv.key);
                try seek_key.append(allocator, 0x00);
            }
        }

        return out.toOwnedSlice(allocator);
    }

    pub fn openSnapshot(self: *PartitionEngine) Allocator.Error!Snapshot {
        return self.lsm.openSnapshot();
    }

    pub fn releaseSnapshot(self: *PartitionEngine, snap: Snapshot) void {
        self.lsm.releaseSnapshot(snap);
    }

    pub fn databaseEpoch(self: *const PartitionEngine) u64 {
        return self.lsm.manifest.database_epoch;
    }

    pub fn currentSecurityVersion(self: *const PartitionEngine) u64 {
        if (self.security_tracker) |t| return t.currentVersion();
        return 1;
    }

    pub fn readMetaU64(
        self: *const PartitionEngine,
        partition_id: []const u8,
        meta_key: []const u8,
        default_val: u64,
        snapshot_seq: ?u64,
    ) anyerror!u64 {
        var key_stack_buf: [256]u8 = undefined;
        var key_fba = std.heap.FixedBufferAllocator.init(&key_stack_buf);
        var key_heap: ?[]u8 = null;
        defer if (key_heap) |kh| self.allocator.free(kh);

        const key: []const u8 = storage_codec.encodeMetaKey(key_fba.allocator(), partition_id, meta_key) catch blk: {
            const kh = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_key);
            key_heap = kh;
            break :blk kh;
        };

        const MetaCtx = struct {
            out: u64,
            fn onBytes(ctx: *@This(), raw: []const u8) anyerror!void {
                if (raw.len >= 8) {
                    ctx.out = std.mem.readInt(u64, raw[0..8], .big);
                }
            }
        };
        var ctx = MetaCtx{ .out = default_val };
        _ = try self.lsm.getPinnedWithCallback(key, snapshot_seq, &ctx, MetaCtx.onBytes);
        return ctx.out;
    }

    fn writeMetaU64ToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        meta_key: []const u8,
        val: u64,
    ) Allocator.Error!void {
        _ = allocator;
        {
            const key = try storage_codec.encodeMetaKey(batch.allocator, partition_id, meta_key);
            errdefer batch.allocator.free(key);
            const vbuf = try batch.allocator.alloc(u8, 8);
            errdefer batch.allocator.free(vbuf);
            std.mem.writeInt(u64, vbuf[0..8], val, .big);
            try batch.putOwned(key, vbuf);
        }
    }

    pub fn invalidateMetaCache(self: *PartitionEngine) void {
        self.meta_cache.invalidate();
    }

    fn lsmSeqAndEpoch(self: *const PartitionEngine) struct { seq: u64, epoch: u64 } {
        return .{
            .seq = self.lsm.latestSeq(),
            .epoch = self.lsm.manifest.database_epoch,
        };
    }

    pub fn nextRevision(self: *const PartitionEngine, partition_id: []const u8, snapshot_seq: ?u64) anyerror!u64 {
        if (self.lsm.isPoisoned()) return error.EnginePoisoned;
        const se = self.lsmSeqAndEpoch();
        const is_latest = (snapshot_seq == null) or (snapshot_seq.? == se.seq);
        if (is_latest) {
            if (self.meta_cache.getEntryIfFresh(se.seq, se.epoch, partition_id)) |entry| {
                if (entry.next_rev) |v| return v;
            }
            const val = try self.readMetaU64(partition_id, journal_mod.next_revision_meta_key, 1, se.seq);
            const after = self.lsmSeqAndEpoch();
            if (after.seq == se.seq and after.epoch == se.epoch) {
                self.meta_cache.putFieldAt(se.seq, se.epoch, partition_id, .{ .next_rev = val });
            }
            return val;
        }
        return self.readMetaU64(partition_id, journal_mod.next_revision_meta_key, 1, snapshot_seq);
    }

    pub fn nextTxId(self: *const PartitionEngine, partition_id: []const u8, snapshot_seq: ?u64) anyerror!u64 {
        if (self.lsm.isPoisoned()) return error.EnginePoisoned;
        const se = self.lsmSeqAndEpoch();
        const is_latest = (snapshot_seq == null) or (snapshot_seq.? == se.seq);
        if (is_latest) {
            if (self.meta_cache.getEntryIfFresh(se.seq, se.epoch, partition_id)) |entry| {
                if (entry.next_tx_id) |v| return v;
            }
            const val = try self.readMetaU64(partition_id, journal_mod.next_tx_id_meta_key, 1, se.seq);
            const after = self.lsmSeqAndEpoch();
            if (after.seq == se.seq and after.epoch == se.epoch) {
                self.meta_cache.putFieldAt(se.seq, se.epoch, partition_id, .{ .next_tx_id = val });
            }
            return val;
        }
        return self.readMetaU64(partition_id, journal_mod.next_tx_id_meta_key, 1, snapshot_seq);
    }

    pub fn currentRevision(self: *const PartitionEngine, partition_id: []const u8, snapshot_seq: ?u64) anyerror!u64 {
        const next_rev = try self.nextRevision(partition_id, snapshot_seq);
        return if (next_rev > 0) next_rev - 1 else 0;
    }

    pub fn gcFloorRevision(self: *const PartitionEngine, partition_id: []const u8, snapshot_seq: ?u64) anyerror!u64 {
        if (self.lsm.isPoisoned()) return error.EnginePoisoned;
        const se = self.lsmSeqAndEpoch();
        const is_latest = (snapshot_seq == null) or (snapshot_seq.? == se.seq);
        if (is_latest) {
            if (self.meta_cache.getEntryIfFresh(se.seq, se.epoch, partition_id)) |entry| {
                if (entry.gc_floor) |v| return v;
            }
            const val = try ChangeJournal.readGcFloor(self.allocator, self.lsm, partition_id, se.seq);
            const after = self.lsmSeqAndEpoch();
            if (after.seq == se.seq and after.epoch == se.epoch) {
                self.meta_cache.putFieldAt(se.seq, se.epoch, partition_id, .{ .gc_floor = val });
            }
            return val;
        }
        return ChangeJournal.readGcFloor(self.allocator, self.lsm, partition_id, snapshot_seq);
    }

    fn mayHaveLegacyReceipts(self: *const PartitionEngine, partition_id: []const u8) anyerror!bool {
        if (self.lsm.isPoisoned()) return error.EnginePoisoned;
        const se = self.lsmSeqAndEpoch();
        if (self.meta_cache.getLegacyReceiptStatusIfFresh(se.seq, se.epoch, partition_id)) |has_legacy| {
            return has_legacy;
        }
        if (se.seq == 0) {
            self.meta_cache.markEmptyDbNoLegacyAt(0, se.epoch);
            return false;
        }
        // Conservative check: if zero `0x04` receipts exist for this partition at `se.seq`,
        // legacy pre-upgrade receipts cannot exist (and subsequent PartitionEngine commits
        // always write `request_hash != null`, preserving `has_legacy_receipts = false` across
        // contiguous `onWriteCommit` advances; any external LSM write invalidates the cache).
        var start_buf: std.ArrayList(u8) = .empty;
        defer start_buf.deinit(self.allocator);
        try start_buf.append(self.allocator, @backingInt(storage_codec.KeyFamily.receipt));
        try storage_codec.encodeBytes(&start_buf, self.allocator, partition_id);

        var end_buf: std.ArrayList(u8) = .empty;
        defer end_buf.deinit(self.allocator);
        try end_buf.append(self.allocator, @backingInt(storage_codec.KeyFamily.receipt));
        try storage_codec.encodeBytesNoTerm(&end_buf, self.allocator, partition_id);
        try end_buf.appendSlice(self.allocator, &.{ 0x00, 0x01 });

        var it = try self.lsm.iterator(start_buf.items, end_buf.items, se.seq);
        defer it.deinit();
        const has_any = (try it.next()) != null;

        const after = self.lsmSeqAndEpoch();
        if (after.seq == se.seq and after.epoch == se.epoch) {
            self.meta_cache.putFieldAt(se.seq, se.epoch, partition_id, .{ .has_legacy_receipts = has_any });
        }
        return has_any;
    }

    fn hasTombstoneWatermarks(self: *const PartitionEngine, partition_id: []const u8) anyerror!bool {
        if (self.lsm.isPoisoned()) return error.EnginePoisoned;
        const se = self.lsmSeqAndEpoch();
        if (self.meta_cache.getEntryIfFresh(se.seq, se.epoch, partition_id)) |entry| {
            if (entry.has_tombstone_watermarks) |has_wm| return has_wm;
        }
        const start_k = try encodePartitionMetaPrefixBound(self.allocator, partition_id, "tomb_gen:");
        defer self.allocator.free(start_k);
        const end_k = try encodePartitionMetaPrefixBound(self.allocator, partition_id, "tomb_gen;");
        defer self.allocator.free(end_k);

        var it = try self.lsm.iterator(start_k, end_k, se.seq);
        defer it.deinit();
        const has_wm = (try it.next()) != null;

        const after = self.lsmSeqAndEpoch();
        if (after.seq == se.seq and after.epoch == se.epoch) {
            self.meta_cache.putFieldAt(se.seq, se.epoch, partition_id, .{ .has_tombstone_watermarks = has_wm });
        }
        return has_wm;
    }

    pub fn advanceGcFloor(self: *PartitionEngine, partition_id: []const u8, new_floor: u64) anyerror!void {
        const cur = try self.gcFloorRevision(partition_id, null);
        if (new_floor <= cur) return;
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        try ChangeJournal.writeGcFloorToBatch(self.allocator, &wb, partition_id, new_floor);
        const pre = self.lsmSeqAndEpoch();
        const post_seq = try self.lsm.applyWriteBatch(&wb, self.sync_wal);
        self.meta_cache.onGcFloorAdvance(pre.seq, pre.epoch, post_seq, self.lsm.manifest.database_epoch, partition_id, new_floor);
    }

    /// Reads a path (boundary record or subpath projection) at `snapshot_seq` (or latest).
    /// Enforces `RlsEngine.canGet` when `auth != null`.
    pub fn get(
        self: *const PartitionEngine,
        path: Path,
        auth: ?AuthContext,
        snapshot_seq: ?u64,
    ) anyerror!Value {
        const resolved = self.boundaries.resolve(self.allocator, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NoMatchingBoundary,
        };
        defer resolved.deinit(self.allocator);

        const rec_opt = try self.getEnvelopeDirect(resolved.partition_id, resolved.boundary_path, snapshot_seq);
        var rec = rec_opt orelse return .absent;
        defer rec.deinit(self.allocator);

        if (rec.deleted) return .absent;

        if (auth) |ctx| {
            if (!self.rls.canGet(resolved.boundary_path, ctx, rec.payload, self.membership)) {
                // Return `.absent` identically to missing/deleted records so unauthorized
                // point-gets cannot act as a 1-bit record-existence oracle (CWE-203).
                return .absent;
            }
        }

        if (resolved.subpath.len == 0) {
            const payload = rec.payload;
            rec.payload = .absent;
            return payload;
        }
        const projected = rec.projectSubpath(resolved.subpath);
        return try projected.clone(self.allocator);
    }

    /// Reads a path (boundary record or subpath projection) along with its envelope metadata
    /// (`partition_id`, `revision`, `generation`) in a single LSM lookup.
    /// Enforces `RlsEngine.canGet` when `auth != null`.
    /// Security invariant (CWE-203): unauthorized reads return identical `.absent` / `found = false`
    /// with zeroed `revision`/`generation` so point-gets never leak record existence.
    pub fn getWithMetadata(
        self: *const PartitionEngine,
        allocator: Allocator,
        path: Path,
        auth: ?AuthContext,
        snapshot_seq: ?u64,
    ) anyerror!GetWithMetadataResult {
        const resolved = self.boundaries.resolve(allocator, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NoMatchingBoundary,
        };
        defer resolved.deinit(allocator);

        const rec_opt = try self.getEnvelopeDirectWithAllocator(allocator, resolved.partition_id, resolved.boundary_path, snapshot_seq);
        var rec = rec_opt orelse return .{
            .value = .absent,
            .partition_id = try allocator.dupe(u8, resolved.partition_id),
            .revision = 0,
            .generation = 0,
            .found = false,
        };
        defer rec.deinit(allocator);

        if (rec.deleted) {
            return .{
                .value = .absent,
                .partition_id = try allocator.dupe(u8, resolved.partition_id),
                .revision = 0,
                .generation = 0,
                .found = false,
            };
        }

        if (auth) |ctx| {
            if (!self.rls.canGet(resolved.boundary_path, ctx, rec.payload, self.membership)) {
                // Return `.absent` identically to missing/deleted records so unauthorized
                // point-gets cannot act as a 1-bit record-existence oracle (CWE-203).
                return .{
                    .value = .absent,
                    .partition_id = try allocator.dupe(u8, resolved.partition_id),
                    .revision = 0,
                    .generation = 0,
                    .found = false,
                };
            }
        }

        const val = if (resolved.subpath.len == 0) blk_mv: {
            if (rec.payload == .absent) {
                return .{
                    .value = .absent,
                    .partition_id = try allocator.dupe(u8, resolved.partition_id),
                    .revision = 0,
                    .generation = 0,
                    .found = false,
                };
            }
            const moved = rec.payload;
            rec.payload = .absent;
            break :blk_mv moved;
        } else blk_proj: {
            const projected = rec.projectSubpath(resolved.subpath);
            if (projected == .absent) {
                return .{
                    .value = .absent,
                    .partition_id = try allocator.dupe(u8, resolved.partition_id),
                    .revision = 0,
                    .generation = 0,
                    .found = false,
                };
            }
            break :blk_proj try projected.clone(allocator);
        };
        errdefer val.deinit(allocator);
        const pid = rec.partition_id;
        rec.partition_id = &.{};
        return .{
            .value = val,
            .partition_id = pid,
            .revision = rec.revision,
            .generation = rec.generation,
            .found = true,
        };
    }

    pub fn getEnvelope(
        self: *const PartitionEngine,
        boundary_path: Path,
        snapshot_seq: ?u64,
    ) anyerror!?RecordEnvelope {
        const resolved = self.boundaries.resolve(self.allocator, boundary_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer resolved.deinit(self.allocator);
        return self.getEnvelopeDirect(resolved.partition_id, resolved.boundary_path, snapshot_seq);
    }

    pub fn getEnvelopeDirect(
        self: *const PartitionEngine,
        partition_id: []const u8,
        boundary_path: Path,
        snapshot_seq: ?u64,
    ) anyerror!?RecordEnvelope {
        return self.getEnvelopeDirectWithAllocator(self.allocator, partition_id, boundary_path, snapshot_seq);
    }

    /// Zero-copy pinned-block record lookup from an already-encoded record key (`0x01 | pid | path`).
    /// Decodes directly from the pinned MemTable or SSTable BlockCache slice via `decodeRecordValueTrusted`
    /// without duplicating the serialized record bytes.
    pub fn getEnvelopeByEncodedKeyWithAllocator(
        self: *const PartitionEngine,
        target_allocator: Allocator,
        rec_key: []const u8,
        partition_id: []const u8,
        boundary_path: Path,
        snapshot_seq: ?u64,
    ) anyerror!?RecordEnvelope {
        const DecodeCtx = struct {
            allocator: Allocator,
            partition_id: []const u8,
            path: Path,
            out: ?RecordEnvelope = null,

            fn onBytes(ctx: *@This(), raw: []const u8) anyerror!void {
                ctx.out = try storage_codec.decodeRecordValueTrusted(
                    ctx.allocator,
                    ctx.partition_id,
                    ctx.path,
                    raw,
                );
            }
        };
        var decode_ctx = DecodeCtx{
            .allocator = target_allocator,
            .partition_id = partition_id,
            .path = boundary_path,
        };
        errdefer if (decode_ctx.out) |r| r.deinit(target_allocator);
        const found = try self.lsm.getPinnedWithCallback(rec_key, snapshot_seq, &decode_ctx, DecodeCtx.onBytes);
        if (!found) return null;
        return decode_ctx.out;
    }

    pub fn getEnvelopeDirectWithAllocator(
        self: *const PartitionEngine,
        target_allocator: Allocator,
        partition_id: []const u8,
        boundary_path: Path,
        snapshot_seq: ?u64,
    ) anyerror!?RecordEnvelope {
        var key_stack_buf: [256]u8 = undefined;
        var key_fba = std.heap.FixedBufferAllocator.init(&key_stack_buf);
        var key_heap: ?[]u8 = null;
        defer if (key_heap) |kh| self.allocator.free(kh);

        const rec_key: []const u8 = storage_codec.encodeRecordKey(key_fba.allocator(), partition_id, boundary_path) catch blk: {
            const kh = try storage_codec.encodeRecordKey(self.allocator, partition_id, boundary_path);
            key_heap = kh;
            break :blk kh;
        };
        return self.getEnvelopeByEncodedKeyWithAllocator(
            target_allocator,
            rec_key,
            partition_id,
            boundary_path,
            snapshot_seq,
        );
    }

    /// Scoped zero-copy borrowed record lookup from an already-encoded record key (`0x01 | pid | path`).
    /// Decodes directly from the pinned MemTable or SSTable BlockCache slice via
    /// `storage_codec.decodeRecordValueBorrowed(scratch_alloc, ...)` with ZERO string/bytes/key/path copies.
    ///
    /// Invokes `cb(ctx, &borrowed_rec)` when a live (`!deleted`) record is found, or `cb(ctx, null)` when
    /// the record is missing, LSM-tombstoned, or soft-deleted (`rec.deleted == true`).
    ///
    /// CRITICAL INVARIANTS:
    /// - `borrowed_rec` points directly into pinned MemTable/BlockCache bytes and MUST NOT escape `cb`.
    /// - `cb` MUST be strictly bounded, non-reentrant, and MUST NEVER call back into `LsmEngine` or
    ///   `PartitionEngine` (because `lsm.sync.rwlock` is held shared during the MemTable branch).
    pub fn getRecordBorrowedByEncodedKeyWithCallback(
        self: *const PartitionEngine,
        scratch_alloc: Allocator,
        rec_key: []const u8,
        partition_id: []const u8,
        boundary_path: Path,
        snapshot_seq: ?u64,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), ?*const RecordEnvelope) anyerror!void,
    ) anyerror!void {
        const BorrowedCtx = struct {
            scratch_alloc: Allocator,
            partition_id: []const u8,
            path: Path,
            user_ctx: @TypeOf(ctx),
            delivered_live: bool = false,

            fn onBytes(inner: *@This(), raw: []const u8) anyerror!void {
                const rec = try storage_codec.decodeRecordValueBorrowed(
                    inner.scratch_alloc,
                    inner.partition_id,
                    inner.path,
                    raw,
                );
                if (rec.deleted) return;
                inner.delivered_live = true;
                try cb(inner.user_ctx, &rec);
            }
        };
        var borrowed_ctx = BorrowedCtx{
            .scratch_alloc = scratch_alloc,
            .partition_id = partition_id,
            .path = boundary_path,
            .user_ctx = ctx,
        };
        const found = try self.lsm.getPinnedWithCallback(rec_key, snapshot_seq, &borrowed_ctx, BorrowedCtx.onBytes);
        if (!found or !borrowed_ctx.delivered_live) {
            try cb(ctx, null);
        }
    }

    /// Scoped zero-copy borrowed record lookup for `(partition_id, path)` using a stack-allocated
    /// record key buffer and `lsm.getPinnedWithCallback`.
    /// Invokes `cb(ctx, &borrowed_rec)` for live records or `cb(ctx, null)` for missing/deleted records.
    ///
    /// CRITICAL INVARIANTS:
    /// - `borrowed_rec` MUST NOT escape `cb`; serialize or clone inside `cb` if needed beyond its scope.
    /// - `cb` MUST NEVER re-enter `LsmEngine` or `PartitionEngine`.
    pub fn getRecordBorrowedWithCallback(
        self: *const PartitionEngine,
        scratch_alloc: Allocator,
        partition_id: []const u8,
        path: Path,
        snapshot_seq: ?u64,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), ?*const RecordEnvelope) anyerror!void,
    ) anyerror!void {
        var key_stack_buf: [256]u8 = undefined;
        var key_fba = std.heap.FixedBufferAllocator.init(&key_stack_buf);
        var key_heap: ?[]u8 = null;
        defer if (key_heap) |kh| self.allocator.free(kh);

        const rec_key: []const u8 = storage_codec.encodeRecordKey(key_fba.allocator(), partition_id, path) catch blk: {
            const kh = try storage_codec.encodeRecordKey(self.allocator, partition_id, path);
            key_heap = kh;
            break :blk kh;
        };
        return self.getRecordBorrowedByEncodedKeyWithCallback(
            scratch_alloc,
            rec_key,
            partition_id,
            path,
            snapshot_seq,
            ctx,
            cb,
        );
    }

    /// Bounded `shallow`/`depth` subtree read (`max_scan_records`, default 1,000).
    pub fn readTree(
        self: *const PartitionEngine,
        allocator: Allocator,
        prefix_path: Path,
        shallow: bool,
        max_depth: ?u16,
        auth: ?AuthContext,
        snapshot_seq: ?u64,
    ) anyerror![]RecordEnvelope {
        const resolved = self.boundaries.resolve(self.allocator, prefix_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NoMatchingBoundary,
        };
        defer resolved.deinit(self.allocator);

        const eff_depth: ?usize = if (shallow) 1 else if (max_depth) |d| @as(usize, d) else null;
        const base_depth = prefix_path.depth();

        var out: std.ArrayList(RecordEnvelope) = .empty;
        errdefer {
            for (out.items) |r| r.deinit(allocator);
            out.deinit(allocator);
        }

        var scanned: usize = 0;

        // Check exact prefix_path if it is itself a record boundary
        if (!shallow and (eff_depth == null or eff_depth.? >= 0)) {
            if (try self.getEnvelopeDirect(resolved.partition_id, prefix_path, snapshot_seq)) |rec| {
                defer rec.deinit(self.allocator);
                scanned += 1;
                if (scanned > self.record_config.max_scan_records) return error.QueryTooExpensive;
                if (!rec.deleted) {
                    if (auth == null or self.rls.canGet(rec.path, auth.?, rec.payload, self.membership)) {
                        try out.append(allocator, try rec.clone(allocator));
                    }
                }
            }
        }

        const range = try storage_codec.encodeRecordPrefixRange(self.allocator, resolved.partition_id, prefix_path);
        defer range.deinit(self.allocator);

        var it = try self.lsm.iterator(range.start, range.end, snapshot_seq);
        defer it.deinit();

        while (try it.next()) |kv| {
            scanned += 1;
            if (scanned > self.record_config.max_scan_records) {
                return error.QueryTooExpensive;
            }
            const parsed = try decodeRecordKey(self.allocator, kv.key);
            defer {
                self.allocator.free(parsed.partition_id);
                parsed.path.deinit(self.allocator);
            }

            if (eff_depth) |md| {
                const d = parsed.path.depth();
                if (d < base_depth or (d - base_depth) > md) continue;
                if (shallow and d == base_depth) continue;
            }

            const rec = try storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value);
            defer rec.deinit(self.allocator);
            if (rec.deleted) continue;

            if (auth) |ctx| {
                if (!self.rls.canGet(rec.path, ctx, rec.payload, self.membership)) continue;
            }
            try out.append(allocator, try rec.clone(allocator));
        }

        return out.toOwnedSlice(allocator);
    }

    /// Bounded synchronous subtree delete (`max_sync_delete_records = 256` -> `BATCH_LIMIT_EXCEEDED`).
    pub fn deleteSubtree(
        self: *PartitionEngine,
        prefix_path: Path,
        client_id: []const u8,
        mutation_id: []const u8,
        base_revision: u64,
        auth: ?AuthContext,
    ) anyerror!MutateOutcome {
        if (client_id.len == 0 or client_id.len > model.mutation.max_client_id_bytes or
            mutation_id.len == 0 or mutation_id.len > model.mutation.max_mutation_id_bytes)
        {
            return .{ .err = .invalid_argument };
        }

        const resolved = self.boundaries.resolve(self.allocator, prefix_path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .err = .invalid_path },
        };
        defer resolved.deinit(self.allocator);

        const part_id = resolved.partition_id;

        var scoped_cid_buf: [Receipts.scoped_client_id_len]u8 = undefined;
        const rcpt_client_id = Receipts.scopedClientId(&scoped_cid_buf, client_id, auth);
        const req_hash = Receipts.computeDeleteSubtreeHash(prefix_path);

        const gc_floor = try self.gcFloorRevision(part_id, null);
        const allow_legacy_fallback = if (auth != null) try self.mayHaveLegacyReceipts(part_id) else false;
        const rcheck = try Receipts.checkIdempotencyOrExpiredScopedWithGcFloor(
            self.allocator,
            self.lsm,
            part_id,
            client_id,
            auth,
            mutation_id,
            base_revision,
            null,
            gc_floor,
            allow_legacy_fallback,
        );
        var receipt_expired = false;
        switch (rcheck) {
            .hit => |receipt| {
                if (receipt.request_hash) |stored_hash| {
                    if (!std.mem.eql(u8, &stored_hash, &req_hash)) {
                        receipt.deinit(self.allocator);
                        return .{ .err = .invalid_argument };
                    }
                }
                return .{ .ok = receipt };
            },
            .expired => {
                if (auth == null) return .{ .err = .receipt_expired };
                receipt_expired = true;
            },
            .miss => {},
        }

        const start_ns = self.clock.nowNs();
        var targets: std.ArrayList(RecordEnvelope) = .empty;
        defer {
            for (targets.items) |r| r.deinit(self.allocator);
            targets.deinit(self.allocator);
        }

        // Include exact prefix_path if it is a live boundary record
        if (try self.getEnvelopeDirect(part_id, prefix_path, null)) |rec| {
            if (!rec.deleted) {
                if (auth) |ctx| {
                    if (!self.rls.canDelete(rec.path, ctx, rec.payload, self.membership)) {
                        rec.deinit(self.allocator);
                        return .{ .err = .permission_denied };
                    }
                }
                {
                    errdefer rec.deinit(self.allocator);
                    try targets.append(self.allocator, rec);
                }
            } else {
                rec.deinit(self.allocator);
            }
        }

        const range = try storage_codec.encodeRecordPrefixRange(self.allocator, part_id, prefix_path);
        defer range.deinit(self.allocator);

        var it = try self.lsm.iterator(range.start, range.end, null);
        defer it.deinit();

        while (try it.next()) |kv| {
            const parsed = try decodeRecordKey(self.allocator, kv.key);
            defer {
                self.allocator.free(parsed.partition_id);
                parsed.path.deinit(self.allocator);
            }
            const rec = try storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value);
            if (rec.deleted) {
                rec.deinit(self.allocator);
                continue;
            }
            if (auth) |ctx| {
                if (!self.rls.canDelete(rec.path, ctx, rec.payload, self.membership)) {
                    rec.deinit(self.allocator);
                    return .{ .err = .permission_denied };
                }
            }
            if (targets.items.len >= self.record_config.max_sync_delete_records) {
                rec.deinit(self.allocator);
                return .{ .err = .batch_limit_exceeded };
            }
            {
                errdefer rec.deinit(self.allocator);
                try targets.append(self.allocator, rec);
            }
        }

        if (auth) |ctx| {
            if (targets.items.len == 0 and !self.canDeleteEmptySubtree(prefix_path, ctx)) {
                return .{ .err = .permission_denied };
            }
        }
        if (receipt_expired) {
            return .{ .err = .receipt_expired };
        }

        const new_rev = try self.nextRevision(part_id, null);
        const tx_id = try self.nextTxId(part_id, null);

        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        try wb.entries.ensureUnusedCapacity(self.allocator, targets.items.len * 2 + 4);

        var journal_prefix = try ChangeJournal.JournalPrefix.init(self.allocator, part_id);
        defer journal_prefix.deinit(self.allocator);

        var events: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (events.items) |ev| ev.deinit(self.allocator);
            events.deinit(self.allocator);
        }

        var last_gen: u64 = 0;
        for (targets.items, 0..) |rec, idx| {
            const empty_obj = Value{ .object = &.{} };
            const tomb = RecordEnvelope{
                .partition_id = part_id,
                .path = rec.path,
                .revision = new_rev,
                .generation = rec.generation,
                .deleted = true,
                .payload = empty_obj,
            };
            {
                const rk = try storage_codec.encodeRecordKey(self.allocator, part_id, rec.path);
                errdefer self.allocator.free(rk);
                const rv = try storage_codec.encodeRecordValue(self.allocator, tomb);
                errdefer self.allocator.free(rv);
                try wb.putOwned(rk, rv);
            }

            _ = try self.index_mgr.stageRecordIndexUpdates(
                self.allocator,
                &wb,
                part_id,
                rec.path,
                rec.payload,
                null,
            );

            const ev = blk: {
                const cf = try computeChangedFields(self.allocator, rec.payload, empty_obj);
                errdefer {
                    for (cf) |s| self.allocator.free(s);
                    self.allocator.free(cf);
                }
                const ev_pid = try self.allocator.dupe(u8, part_id);
                errdefer self.allocator.free(ev_pid);
                const ev_mid = try self.allocator.dupe(u8, mutation_id);
                errdefer self.allocator.free(ev_mid);
                const ev_path = try rec.path.clone(self.allocator);
                errdefer ev_path.deinit(self.allocator);
                const ev_before = try rec.payload.clone(self.allocator);
                errdefer ev_before.deinit(self.allocator);

                const built_ev = ChangeEvent{
                    .partition_id = ev_pid,
                    .revision = new_rev,
                    .ordinal = @intCast(idx),
                    .tx_id = tx_id,
                    .mutation_id = ev_mid,
                    .record_path = ev_path,
                    .op = .delete,
                    .changed_fields = cf,
                    .before_indexed_fields = ev_before,
                    .after_or_delta = .absent,
                };
                try events.append(self.allocator, built_ev);
                break :blk built_ev;
            };
            try ChangeJournal.appendToBatchWithPrefix(&wb, &journal_prefix, ev);
            last_gen = rec.generation;
        }

        const receipt = MutationReceipt{
            .revision = new_rev,
            .generation = last_gen,
            .status = .ok,
            .result = .absent,
            .request_hash = req_hash,
        };
        try Receipts.putToBatch(self.allocator, &wb, part_id, rcpt_client_id, mutation_id, receipt);
        try writeMetaU64ToBatch(self.allocator, &wb, part_id, journal_mod.next_revision_meta_key, new_rev + 1);
        try writeMetaU64ToBatch(self.allocator, &wb, part_id, journal_mod.next_tx_id_meta_key, tx_id + 1);
        try writeRevTsToBatch(self.allocator, &wb, part_id, new_rev, self.clock.nowNs());

        const pre = self.lsmSeqAndEpoch();
        const post_seq = try self.applyWriteBatch(&wb);
        self.meta_cache.onWriteCommit(pre.seq, pre.epoch, post_seq, self.lsm.manifest.database_epoch, part_id, new_rev + 1, tx_id + 1);
        self.recordCommitMetrics(start_ns);
        if (!self.defer_fulltext_catchup and self.auto_fulltext_enabled and self.fulltext_index == null and self.hasActiveFulltextDef()) {
            self.catchUpBuiltInFulltext(part_id) catch |err| {
                self.fulltext_catchup_errors += 1;
                std.log.warn("zdb: built-in fulltext catchup failed after durable commit on partition '{s}': {s}", .{ part_id, @errorName(err) });
            };
        }
        self.onPostCommitBuiltInVector(part_id, new_rev, events.items);
        self.notifyListeners(events.items);

        return .{ .ok = try receipt.clone(self.allocator) };
    }

    pub const backfill_chunk_max_entries: usize = 2048;
    pub const backfill_chunk_max_bytes: usize = 8 * 1024 * 1024;

    /// Stages secondary index entries (`0x02`) for all existing live records in family `0x01`
    /// matching `def.collection_pattern` so newly activated indexes never omit historical data.
    /// Propagates all decoding/indexing errors rather than silently dropping entries.
    pub fn stageBackfillIndex(self: *PartitionEngine, wb: *WriteBatch, def: model.IndexDef) anyerror!usize {
        if (def.kind == .fulltext or def.kind == .vector or def.state == .dropping) return 0;
        const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
        const end_key = [_]u8{@backingInt(storage_codec.KeyFamily.record) + 1};

        var it = try self.lsm.iterator(&start_key, &end_key, null);
        defer it.deinit();

        var indexed_count: usize = 0;
        var scratch_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch_arena.deinit();

        while (try it.next()) |kv| {
            _ = scratch_arena.reset(.retain_capacity);
            const scratch = scratch_arena.allocator();
            const parsed = try decodeRecordKey(scratch, kv.key);
            const matched_pat = if (def.collection_group)
                BoundaryRegistry.matchCollectionGroupPattern(def.collection_pattern, parsed.path)
            else
                BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, parsed.path);
            if (!matched_pat) continue;
            const rec = try storage_codec.decodeRecordValue(scratch, parsed.partition_id, parsed.path, kv.value);
            if (rec.deleted) continue;

            const keys = try index_mod.IndexManager.buildRecordIndexKeys(
                scratch,
                parsed.partition_id,
                parsed.path,
                rec.payload,
                def,
            );
            for (keys) |ik| {
                try wb.put(ik, &.{});
                indexed_count += 1;
            }
        }
        return indexed_count;
    }

    /// Returns true iff `OnlineIndexBuilder` has already completed building `def.id` locally
    /// across all active partitions (O(P) metadata scan over `0x05`, zero `0x01` record scan),
    /// with no in-progress or failed `index_build_ckpt:<id>` remaining.
    pub fn isIndexOnlineBuildComplete(
        self: *const PartitionEngine,
        def: model.IndexDef,
        target_partition_id: []const u8,
    ) anyerror!bool {
        if (def.state == .dropping) return false;
        if (def.kind == .fulltext) {
            const ft_ready = if (self.fulltext_index != null)
                true
            else if (self.owned_fulltext) |ft|
                ft.hasDefId(def.id)
            else
                false;
            if (!ft_ready) return false;
        }
        if (def.kind == .vector) {
            const vec_ready = if (self.vector_index != null)
                true
            else if (self.owned_vector) |vi|
                vi.hasDefId(def.id)
            else
                false;
            if (!vec_ready) return false;
        }

        const state_meta_name = try std.fmt.allocPrint(self.allocator, "index_state:{d}", .{def.id});
        defer self.allocator.free(state_meta_name);
        const ckpt_meta_name = try std.fmt.allocPrint(self.allocator, "index_build_ckpt:{d}", .{def.id});
        defer self.allocator.free(ckpt_meta_name);

        var data_partitions: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = data_partitions.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            data_partitions.deinit(self.allocator);
        }
        var ready_partitions: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = ready_partitions.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            ready_partitions.deinit(self.allocator);
        }

        const meta_start = [_]u8{@backingInt(storage_codec.KeyFamily.meta)};
        const meta_end = [_]u8{@backingInt(storage_codec.KeyFamily.meta) + 1};
        var it = try self.lsm.iterator(&meta_start, &meta_end, null);
        defer it.deinit();

        while (try it.next()) |kv| {
            if (kv.key.len < 2) continue;
            var pos: usize = 1;
            const pid = storage_codec.decodeBytes(kv.key, &pos, self.allocator) catch continue;
            defer self.allocator.free(pid);
            if (std.mem.startsWith(u8, pid, "__")) continue;
            const mname = storage_codec.decodeBytes(kv.key, &pos, self.allocator) catch continue;
            defer self.allocator.free(mname);

            if (std.mem.eql(u8, mname, ckpt_meta_name)) {
                // Any active or failed checkpoint means online build is NOT complete
                return false;
            }
            if (std.mem.eql(u8, mname, journal_mod.next_revision_meta_key)) {
                if (kv.value.len >= 8 and std.mem.readInt(u64, kv.value[0..8], .big) > 1) {
                    if (!data_partitions.contains(pid)) {
                        try data_partitions.put(self.allocator, try self.allocator.dupe(u8, pid), {});
                    }
                }
            } else if (std.mem.eql(u8, mname, state_meta_name)) {
                if (kv.value.len >= 1 and kv.value[0] == @backingInt(model.IndexState.ready)) {
                    if (!ready_partitions.contains(pid)) {
                        try ready_partitions.put(self.allocator, try self.allocator.dupe(u8, pid), {});
                    }
                }
            }
        }

        if (ready_partitions.count() == 0) return false;
        if (target_partition_id.len > 0 and !std.mem.startsWith(u8, target_partition_id, "__")) {
            if (!ready_partitions.contains(target_partition_id)) return false;
        }

        var dit = data_partitions.keyIterator();
        while (dit.next()) |dp| {
            if (!ready_partitions.contains(dp.*)) return false;
        }
        return true;
    }

    /// Backfills secondary index entries (`0x02`) in bounded WAL-safe chunks (max 2048 entries
    /// or 8 MiB per `applyWriteBatch`) over a consistent MVCC snapshot.
    /// Propagates all errors (`ArrayIndexLimitExceeded`, `TypeMismatch`, `OutOfMemory`, storage
    /// errors) so callers never promote an incomplete index to `.ready`.
    pub fn backfillIndex(self: *PartitionEngine, def: model.IndexDef) anyerror!usize {
        if (def.state == .dropping) return 0;
        self.backfill_index_calls += 1;
        if (def.kind == .fulltext) {
            if (self.auto_fulltext_enabled and self.fulltext_index == null) {
                self.resetBuiltInFulltext();
                return try self.backfillBuiltInFulltextAllPartitions();
            }
            return 0;
        }
        if (def.kind == .vector) {
            if (self.auto_vector_enabled and self.vector_index == null) {
                self.resetBuiltInVector();
                return try self.backfillBuiltInVectorAllPartitions();
            }
            return 0;
        }

        const snap = try self.openSnapshot();
        defer self.releaseSnapshot(snap);

        const end_key = [_]u8{@backingInt(storage_codec.KeyFamily.record) + 1};
        var cursor_key = try self.allocator.dupe(u8, &.{@backingInt(storage_codec.KeyFamily.record)});
        defer self.allocator.free(cursor_key);

        var total_indexed: usize = 0;
        var scratch_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch_arena.deinit();

        while (true) {
            var wb = WriteBatch.init(self.allocator);
            defer wb.deinit();

            var chunk_entries: usize = 0;
            var chunk_bytes: usize = 0;
            var next_cursor: ?[]u8 = null;
            errdefer if (next_cursor) |nc| self.allocator.free(nc);

            {
                var it = try self.lsm.iterator(cursor_key, &end_key, snap.seq);
                defer it.deinit();

                while (try it.next()) |kv| {
                    if (chunk_entries >= backfill_chunk_max_entries or chunk_bytes >= backfill_chunk_max_bytes) {
                        next_cursor = try self.allocator.dupe(u8, kv.key);
                        break;
                    }

                    _ = scratch_arena.reset(.retain_capacity);
                    const scratch = scratch_arena.allocator();
                    const parsed = try decodeRecordKey(scratch, kv.key);
                    const matched_pat = if (def.collection_group)
                        BoundaryRegistry.matchCollectionGroupPattern(def.collection_pattern, parsed.path)
                    else
                        BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, parsed.path);
                    if (!matched_pat) continue;
                    const rec = try storage_codec.decodeRecordValue(scratch, parsed.partition_id, parsed.path, kv.value);
                    if (rec.deleted) continue;

                    const keys = try index_mod.IndexManager.buildRecordIndexKeys(
                        scratch,
                        parsed.partition_id,
                        parsed.path,
                        rec.payload,
                        def,
                    );
                    for (keys) |ik| {
                        try wb.put(ik, &.{});
                        chunk_entries += 1;
                        chunk_bytes +|= ik.len + 16;
                        total_indexed += 1;
                    }
                }
            }

            if (wb.entries.items.len > 0) {
                _ = try self.lsm.applyWriteBatch(&wb, self.sync_wal);
            }

            if (next_cursor) |nc| {
                self.allocator.free(cursor_key);
                cursor_key = nc;
            } else {
                break;
            }
        }

        return total_indexed;
    }

    pub const max_tx_ops: usize = 512;
    pub const max_tx_read_set: usize = 512;
    pub const max_tx_range_reads: usize = 64;
    pub const max_tx_staged_bytes: usize = 8 * 1024 * 1024;

    /// Returns true iff `ctx` has read visibility (`canGet`) into the existing/absent record so
    /// semantic write errors (numeric_overflow, type_mismatch, cas_conflict, not_found, generation_mismatch)
    /// are safe to return; otherwise callers receive uniform `.permission_denied`.
    /// Write permission (`canUpdate`/`canCreate`) MUST NOT disclose unreadable preimage contents
    /// via semantic mutation errors (prevents write-only `.increment` binary-search overflow oracles
    /// and field-type/existence oracles on write-only or immutable-field policies; CWE-209/CWE-863).
    fn canInspectRecordForWriteError(
        self: *const PartitionEngine,
        boundary_path: Path,
        ctx: AuthContext,
        prev_live: bool,
        prev_payload: Value,
    ) bool {
        if (prev_live) {
            return self.rls.canGet(boundary_path, ctx, prev_payload, self.membership);
        }
        return self.rls.canGet(boundary_path, ctx, null, self.membership);
    }

    fn canDeleteEmptySubtree(self: *const PartitionEngine, prefix_path: Path, ctx: AuthContext) bool {
        if (self.rls.canDelete(prefix_path, ctx, null, self.membership)) return true;
        // If `prefix_path` is a collection prefix (e.g. `/orgs/acme/posts`), authorize against a
        // synthetic child record path (`/orgs/acme/posts/_`) with `old_record = null` so rules
        // relying solely on path/auth/membership (e.g. `isMember($orgId)`) succeed while rules
        // requiring an existing record (e.g. `record.owner == auth.uid`) fail closed.
        if (self.rls.findPolicyForPath(prefix_path) == null and prefix_path.bytes.len > 1) {
            const buf = self.allocator.alloc(u8, prefix_path.bytes.len + 2) catch return false;
            defer self.allocator.free(buf);
            @memcpy(buf[0..prefix_path.bytes.len], prefix_path.bytes);
            buf[prefix_path.bytes.len] = '/';
            buf[prefix_path.bytes.len + 1] = '_';
            if (Path.parse(buf)) |child_path| {
                if (self.rls.canDelete(child_path, ctx, null, self.membership)) return true;
            } else |_| {}
        }
        return false;
    }

    fn precheckTxWriteOpsRls(
        self: *const PartitionEngine,
        tx: model.TxPayload,
        auth: AuthContext,
    ) anyerror!ErrorCode {
        for (tx.ops) |sub| {
            const resolved = self.boundaries.resolve(self.allocator, sub.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .invalid_path,
            };
            defer resolved.deinit(self.allocator);
            if (!std.mem.eql(u8, resolved.partition_id, tx.partition_id)) {
                return .cross_partition_tx_not_supported;
            }
            const is_boundary = resolved.subpath.len == 0;
            const feasible = switch (sub.op) {
                .delete => if (is_boundary)
                    self.rls.isOperationFeasible(.delete, resolved.boundary_path, auth, self.membership)
                else
                    self.rls.isOperationFeasible(.update, resolved.boundary_path, auth, self.membership),
                .patch => self.rls.isOperationFeasible(.update, resolved.boundary_path, auth, self.membership),
                .set, .compare_and_set, .increment => self.rls.isOperationFeasible(.create, resolved.boundary_path, auth, self.membership) or
                    self.rls.isOperationFeasible(.update, resolved.boundary_path, auth, self.membership),
                .tx => false,
            };
            if (!feasible) return .permission_denied;
        }
        return .ok;
    }

    /// Evaluates RLS write authorization for a mutation or transaction without mutating storage.
    /// For `.tx`, sequentially stages every sub-operation in memory and authorizes each transition
    /// against the live staged state (matching `executeTx`), plus authorizes `read_set`/`range_reads`.
    pub fn checkMutationRls(self: *PartitionEngine, env: MutationEnvelope, auth: AuthContext) anyerror!bool {
        env.validateEnvelope() catch return false;
        if (env.op == .tx) {
            const tx = env.tx orelse return false;
            if (tx.ops.len > max_tx_ops or tx.read_set.len > max_tx_read_set or tx.range_reads.len > max_tx_range_reads) {
                return error.BatchLimitExceeded;
            }
            const pre_status = try self.precheckTxWriteOpsRls(tx, auth);
            if (pre_status == .permission_denied) return false;

            const part_id = tx.partition_id;
            const new_rev = try self.nextRevision(part_id, null);
            const cur_rev = if (new_rev > 0) new_rev - 1 else 0;
            const gc_floor = try self.gcFloorRevision(part_id, null);

            const occ_status = try TxExecutor.validateOccAuthorized(
                self.allocator,
                self.lsm,
                self.boundaries,
                &self.index_mgr,
                tx,
                cur_rev,
                gc_floor,
                null,
                self.rls,
                self.membership,
                auth,
            );
            if (occ_status == .permission_denied) return false;

            var pre_records: std.StringHashMapUnmanaged(PreRecordEntry) = .empty;
            defer deinitPreRecordMap(self.allocator, &pre_records);
            var staged_records: std.StringHashMapUnmanaged(RecordEnvelope) = .empty;
            defer deinitRecordMap(self.allocator, &staged_records);
            var staged_events: std.ArrayList(ChangeEvent) = .empty;
            defer {
                for (staged_events.items) |ev| ev.deinit(self.allocator);
                staged_events.deinit(self.allocator);
            }
            var staged_bytes: usize = 0;

            for (tx.ops, 0..) |sub, idx| {
                const step = try self.applySingleOp(
                    part_id,
                    null,
                    false,
                    &pre_records,
                    &staged_records,
                    &staged_events,
                    &staged_bytes,
                    sub,
                    new_rev,
                    0,
                    env.mutation_id,
                    @intCast(idx),
                    auth,
                    null,
                    false,
                );
                switch (step) {
                    .err => |code| switch (code) {
                        .permission_denied => return false,
                        .record_too_large => return error.RecordTooLarge,
                        .batch_limit_exceeded => return error.BatchLimitExceeded,
                        else => return true, // Let apply return exact semantic status (e.g. not_found/cas_mismatch)
                    },
                    .ok => {},
                }
            }
            return true;
        }
        // Enforce incoming mutation payload limit BEFORE any cloning/merging
        if (env.op != .delete and env.payload != .absent) {
            model.enforcePayloadLimit(env.payload, self.record_config) catch {
                return error.RecordTooLarge;
            };
        }

        const resolved = self.boundaries.resolve(self.allocator, env.path) catch return false;
        defer resolved.deinit(self.allocator);

        const existing = try self.getEnvelopeDirect(resolved.partition_id, resolved.boundary_path, null);
        defer if (existing) |e| e.deinit(self.allocator);
        const prev_live = if (existing) |ex| !ex.deleted else false;
        const prev_payload: Value = if (prev_live) existing.?.payload else Value{ .object = &.{} };
        const is_boundary = resolved.subpath.len == 0;

        if (env.op == .delete and is_boundary) {
            return self.rls.canDelete(resolved.boundary_path, auth, if (prev_live) prev_payload else null, self.membership);
        }
        if (prev_live) {
            const candidate = switch (env.op) {
                .set, .compare_and_set => if (is_boundary)
                    (if (env.payload == .object) try env.payload.clone(self.allocator) else return false)
                else
                    setSubpath(self.allocator, prev_payload, resolved.subpath, env.payload) catch return false,
                .patch => if (env.payload == .object)
                    patchSubpath(self.allocator, prev_payload, resolved.subpath, env.payload.object) catch return false
                else
                    return false,
                .increment => incrementSubpath(self.allocator, prev_payload, resolved.subpath, env.payload) catch return false,
                .delete => setSubpath(self.allocator, prev_payload, resolved.subpath, .absent) catch return false,
                .tx => unreachable,
            };
            defer candidate.deinit(self.allocator);
            return self.rls.canUpdate(resolved.boundary_path, auth, prev_payload, candidate, self.membership);
        } else {
            if (env.op == .patch or env.op == .delete) {
                if (!self.canInspectRecordForWriteError(resolved.boundary_path, auth, false, prev_payload)) {
                    return false;
                }
                return error.NotFound;
            }
            const candidate = switch (env.op) {
                .set, .compare_and_set => if (is_boundary)
                    (if (env.payload == .object) try env.payload.clone(self.allocator) else return false)
                else
                    setSubpath(self.allocator, prev_payload, resolved.subpath, env.payload) catch return false,
                .increment => incrementSubpath(self.allocator, prev_payload, resolved.subpath, env.payload) catch return false,
                else => unreachable,
            };
            defer candidate.deinit(self.allocator);
            return self.rls.canCreate(resolved.boundary_path, auth, candidate, self.membership);
        }
    }

    pub fn mutate(self: *PartitionEngine, env: MutationEnvelope, auth: ?AuthContext) anyerror!MutateOutcome {
        return self.mutateWithSchemaVersion(env, auth, null);
    }

    pub fn mutateWithSchemaVersion(
        self: *PartitionEngine,
        env: MutationEnvelope,
        auth: ?AuthContext,
        exact_schema_version: ?u64,
    ) anyerror!MutateOutcome {
        if (exact_schema_version) |v| {
            if (v > 0 and self.schema_version < v) {
                return error.SchemaVersionLagging;
            }
            if (v > 0 and v < self.schema_version and !self.schema_history.contains(v)) {
                return error.SchemaVersionEvicted;
            }
        }
        env.validateEnvelope() catch return .{ .err = .invalid_argument };

        if (env.op == .tx) {
            return self.executeTx(env, auth, exact_schema_version);
        }

        const resolved = self.boundaries.resolve(self.allocator, env.path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .err = .invalid_path },
        };
        defer resolved.deinit(self.allocator);

        const part_id = resolved.partition_id;

        var scoped_cid_buf: [Receipts.scoped_client_id_len]u8 = undefined;
        const rcpt_client_id = Receipts.scopedClientId(&scoped_cid_buf, env.client_id, auth);
        const req_hash = Receipts.computeMutationHash(env);

        // 1. Idempotency receipt & GC floor check (principal-scoped + legacy upgrade fallback + request fingerprint verified).
        // When `auth != null`, defer `.expired` until AFTER write RLS succeeds in `applySingleOp`
        // so unauthorized callers can never binary-search a partition's `gc_floor` via `receipt_expired`
        // vs `permission_denied` (CWE-209/CWE-863).
        const gc_floor = try self.gcFloorRevision(part_id, null);
        const allow_legacy_fallback = if (auth != null) try self.mayHaveLegacyReceipts(part_id) else false;
        const rcheck = try Receipts.checkIdempotencyOrExpiredScopedWithGcFloor(
            self.allocator,
            self.lsm,
            part_id,
            env.client_id,
            auth,
            env.mutation_id,
            env.base_revision,
            null,
            gc_floor,
            allow_legacy_fallback,
        );
        var receipt_expired = false;
        switch (rcheck) {
            .hit => |receipt| {
                if (receipt.request_hash) |stored_hash| {
                    if (!std.mem.eql(u8, &stored_hash, &req_hash)) {
                        receipt.deinit(self.allocator);
                        return .{ .err = .invalid_argument };
                    }
                }
                return .{ .ok = receipt };
            },
            .expired => {
                if (auth == null) return .{ .err = .receipt_expired };
                receipt_expired = true;
            },
            .miss => {},
        }

        const start_ns = self.clock.nowNs();
        const new_rev = try self.nextRevision(part_id, null);
        const tx_id = try self.nextTxId(part_id, null);

        var pre_records: std.StringHashMapUnmanaged(PreRecordEntry) = .empty;
        defer deinitPreRecordMap(self.allocator, &pre_records);
        var staged_records: std.StringHashMapUnmanaged(RecordEnvelope) = .empty;
        defer deinitRecordMap(self.allocator, &staged_records);
        var staged_events: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (staged_events.items) |ev| deinitBorrowedPayloadEvent(self.allocator, ev);
            staged_events.deinit(self.allocator);
        }

        const sub = TxSubOp{
            .op = env.op,
            .path = env.path,
            .record_generation = env.record_generation,
            .payload = env.payload,
            .cas_expected_revision = env.cas_expected_revision,
            .cas_expected_generation = env.cas_expected_generation,
        };

        var staged_bytes: usize = 0;
        const step = try self.applySingleOp(
            part_id,
            resolved,
            true,
            &pre_records,
            &staged_records,
            &staged_events,
            &staged_bytes,
            sub,
            new_rev,
            tx_id,
            env.mutation_id,
            0,
            auth,
            exact_schema_version,
            receipt_expired,
        );

        switch (step) {
            .err => |code| return .{ .err = code },
            .ok => |gen| {
                const receipt = MutationReceipt{
                    .revision = new_rev,
                    .generation = gen,
                    .status = .ok,
                    .result = .absent,
                    .request_hash = req_hash,
                };
                try self.commitBatch(
                    part_id,
                    rcpt_client_id,
                    env.mutation_id,
                    new_rev,
                    tx_id,
                    &pre_records,
                    &staged_records,
                    staged_events.items,
                    receipt,
                );
                self.recordCommitMetrics(start_ns);
                if (!self.defer_fulltext_catchup and self.auto_fulltext_enabled and self.fulltext_index == null and self.hasActiveFulltextDef()) {
                    self.catchUpBuiltInFulltext(part_id) catch |err| {
                        self.fulltext_catchup_errors += 1;
                        std.log.warn("zdb: built-in fulltext catchup failed after durable commit on partition '{s}': {s}", .{ part_id, @errorName(err) });
                    };
                }
                self.onPostCommitBuiltInVector(part_id, new_rev, staged_events.items);
                self.notifyListeners(staged_events.items);
                return .{ .ok = receipt };
            },
        }
    }

    fn executeTx(
        self: *PartitionEngine,
        env: MutationEnvelope,
        auth: ?AuthContext,
        exact_schema_version: ?u64,
    ) anyerror!MutateOutcome {
        const tx = env.tx.?;
        if (tx.ops.len > max_tx_ops or tx.read_set.len > max_tx_read_set or tx.range_reads.len > max_tx_range_reads) {
            return .{ .err = .batch_limit_exceeded };
        }
        const part_id = tx.partition_id;

        var scoped_cid_buf: [Receipts.scoped_client_id_len]u8 = undefined;
        const rcpt_client_id = Receipts.scopedClientId(&scoped_cid_buf, env.client_id, auth);
        const req_hash = Receipts.computeMutationHash(env);

        // 1. Idempotency & GC floor (principal-scoped + legacy upgrade fallback + request fingerprint verified).
        // When `auth != null`, defer `.expired` until AFTER full write + OCC RLS authorization so
        // unauthorized callers can never probe `gc_floor` via `receipt_expired` vs `permission_denied`.
        const gc_floor = try self.gcFloorRevision(part_id, null);
        const allow_legacy_fallback = if (auth != null) try self.mayHaveLegacyReceipts(part_id) else false;
        const rcheck = try Receipts.checkIdempotencyOrExpiredScopedWithGcFloor(
            self.allocator,
            self.lsm,
            part_id,
            env.client_id,
            auth,
            env.mutation_id,
            env.base_revision,
            null,
            gc_floor,
            allow_legacy_fallback,
        );
        var receipt_expired = false;
        switch (rcheck) {
            .hit => |receipt| {
                if (receipt.request_hash) |stored_hash| {
                    if (!std.mem.eql(u8, &stored_hash, &req_hash)) {
                        receipt.deinit(self.allocator);
                        return .{ .err = .invalid_argument };
                    }
                }
                return .{ .ok = receipt };
            },
            .expired => {
                if (auth == null) return .{ .err = .receipt_expired };
                receipt_expired = true;
            },
            .miss => {},
        }

        self.tx_total += 1;
        const start_ns = self.clock.nowNs();

        // 1b. Fast static write-op RLS pre-check BEFORE scanning any ChangeJournal entries
        // so unauthorized transactions cannot force expensive journal scans or leak OCC state.
        if (auth) |ctx| {
            const pre_status = try self.precheckTxWriteOpsRls(tx, ctx);
            if (pre_status != .ok) {
                return .{ .err = pre_status };
            }
        }

        const new_rev = try self.nextRevision(part_id, null);
        const cur_rev = if (new_rev > 0) new_rev - 1 else 0;

        // 2. Authorized OCC validation (single-partition, read_set RLS before OCC, range_reads via ChangeJournal)
        const occ_status = try TxExecutor.validateOccAuthorized(
            self.allocator,
            self.lsm,
            self.boundaries,
            &self.index_mgr,
            tx,
            cur_rev,
            gc_floor,
            null,
            self.rls,
            self.membership,
            auth,
        );
        if (occ_status != .ok) {
            if (occ_status == .tx_conflict) self.tx_conflicts += 1;
            return .{ .err = occ_status };
        }

        const tx_id = try self.nextTxId(part_id, null);

        var pre_records: std.StringHashMapUnmanaged(PreRecordEntry) = .empty;
        defer deinitPreRecordMap(self.allocator, &pre_records);
        var staged_records: std.StringHashMapUnmanaged(RecordEnvelope) = .empty;
        defer deinitRecordMap(self.allocator, &staged_records);
        var staged_events: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (staged_events.items) |ev| ev.deinit(self.allocator);
            staged_events.deinit(self.allocator);
        }

        var staged_bytes: usize = 0;
        var last_gen: u64 = 0;
        for (tx.ops, 0..) |sub, idx| {
            const step = try self.applySingleOp(
                part_id,
                null,
                false,
                &pre_records,
                &staged_records,
                &staged_events,
                &staged_bytes,
                sub,
                new_rev,
                tx_id,
                env.mutation_id,
                @intCast(idx),
                auth,
                exact_schema_version,
                false,
            );
            switch (step) {
                .err => |code| return .{ .err = code },
                .ok => |gen| last_gen = gen,
            }
        }

        if (receipt_expired) {
            return .{ .err = .receipt_expired };
        }

        const receipt = MutationReceipt{
            .revision = new_rev,
            .generation = last_gen,
            .status = .ok,
            .result = .absent,
            .request_hash = req_hash,
        };
        try self.commitBatch(
            part_id,
            rcpt_client_id,
            env.mutation_id,
            new_rev,
            tx_id,
            &pre_records,
            &staged_records,
            staged_events.items,
            receipt,
        );
        self.recordCommitMetrics(start_ns);
        if (!self.defer_fulltext_catchup and self.auto_fulltext_enabled and self.fulltext_index == null and self.hasActiveFulltextDef()) {
            self.catchUpBuiltInFulltext(part_id) catch |err| {
                self.fulltext_catchup_errors += 1;
                std.log.warn("zdb: built-in fulltext catchup failed after durable commit on partition '{s}': {s}", .{ part_id, @errorName(err) });
            };
        }
        self.onPostCommitBuiltInVector(part_id, new_rev, staged_events.items);
        self.notifyListeners(staged_events.items);
        return .{ .ok = receipt };
    }

    const StepResult = union(enum) {
        ok: u64,
        err: ErrorCode,
    };

    fn applySingleOp(
        self: *PartitionEngine,
        partition_id: []const u8,
        pre_resolved: ?ResolvedBoundary,
        borrow_event_payloads: bool,
        pre_records: *std.StringHashMapUnmanaged(PreRecordEntry),
        staged_records: *std.StringHashMapUnmanaged(RecordEnvelope),
        staged_events: *std.ArrayList(ChangeEvent),
        staged_bytes: *usize,
        sub: TxSubOp,
        new_rev: u64,
        tx_id: u64,
        mutation_id: []const u8,
        ordinal: u32,
        auth: ?AuthContext,
        exact_schema_version: ?u64,
        return_receipt_expired_after_rls: bool,
    ) anyerror!StepResult {
        var resolved_owned: ?ResolvedBoundary = null;
        defer if (resolved_owned) |r| r.deinit(self.allocator);
        const resolved: ResolvedBoundary = pre_resolved orelse blk: {
            const r = self.boundaries.resolve(self.allocator, sub.path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .err = .invalid_path },
            };
            resolved_owned = r;
            break :blk r;
        };

        // Ensure pre_records caches the pre-mutation disk state (and any GC tombstone watermark) once per boundary path
        if (!pre_records.contains(resolved.boundary_path.bytes)) {
            const disk_rec = try self.getEnvelopeDirect(partition_id, resolved.boundary_path, null);
            errdefer if (disk_rec) |r| r.deinit(self.allocator);
            const tomb_gen: ?u64 = if (disk_rec == null and try self.hasTombstoneWatermarks(partition_id))
                try self.readTombstoneWatermark(partition_id, resolved.boundary_path, null)
            else
                null;
            const pkey = try self.allocator.dupe(u8, resolved.boundary_path.bytes);
            errdefer self.allocator.free(pkey);
            try pre_records.put(self.allocator, pkey, .{
                .record = disk_rec,
                .tombstone_gen = tomb_gen,
            });
        }

        const pre_entry = pre_records.get(resolved.boundary_path.bytes) orelse PreRecordEntry{};
        const existing_opt: ?RecordEnvelope = staged_records.get(resolved.boundary_path.bytes) orelse pre_entry.record;

        const tomb_gen_opt: ?u64 = if (existing_opt == null) pre_entry.tombstone_gen else null;
        const effective_existing: ?RecordEnvelope = existing_opt orelse if (tomb_gen_opt) |tg| RecordEnvelope{
            .partition_id = partition_id,
            .path = resolved.boundary_path,
            .revision = 0,
            .generation = tg,
            .deleted = true,
            .payload = .{ .object = &.{} },
        } else null;

        const is_boundary = resolved.subpath.len == 0;

        const prev_payload: Value = if (effective_existing) |ex| (if (ex.deleted) Value{ .object = &.{} } else ex.payload) else Value{ .object = &.{} };
        const prev_live = effective_existing != null and !effective_existing.?.deleted;

        if (sub.op != .compare_and_set) {
            if (sub.record_generation) |expected_gen| {
                var gen_err: ?ErrorCode = null;
                if (expected_gen == 0) {
                    if (effective_existing) |ex| {
                        if (!ex.deleted) gen_err = .generation_mismatch;
                    }
                } else {
                    if (effective_existing) |ex| {
                        if (ex.deleted) {
                            gen_err = if (ex.generation == expected_gen) .record_deleted else .generation_mismatch;
                        } else if (ex.generation != expected_gen) {
                            gen_err = .generation_mismatch;
                        }
                    } else {
                        gen_err = .generation_mismatch;
                    }
                }
                if (gen_err) |code| {
                    if (auth) |ctx| {
                        if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                            return .{ .err = .permission_denied };
                        }
                    }
                    return .{ .err = code };
                }
            }
        }

        var new_payload: Value = undefined;
        var new_gen: u64 = undefined;
        var new_deleted: bool = false;
        var change_op: ChangeOp = undefined;

        // Enforce incoming mutation payload size limit BEFORE any cloning/merging work
        if (sub.op != .delete and sub.payload != .absent) {
            model.enforcePayloadLimit(sub.payload, self.record_config) catch {
                return .{ .err = .record_too_large };
            };
        }

        switch (sub.op) {
            .tx => return .{ .err = .invalid_argument },
            .set => {
                if (is_boundary) {
                    if (sub.payload != .object) return .{ .err = .type_mismatch };
                    new_payload = model.buildCanonicalObject(self.allocator, sub.payload.object) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return .{ .err = .invalid_argument },
                    };
                } else {
                    if (sub.payload != .absent) {
                        sub.payload.validate() catch return .{ .err = .invalid_argument };
                    }
                    new_payload = setSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TypeMismatch => {
                            if (auth) |ctx| {
                                if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                                    return .{ .err = .permission_denied };
                                }
                            }
                            return .{ .err = .type_mismatch };
                        },
                    };
                }
                new_gen = if (effective_existing) |ex| (if (ex.deleted) ex.generation + 1 else ex.generation) else 1;
                change_op = if (prev_live) .update else .insert;
            },
            .patch => {
                if (sub.payload != .object) return .{ .err = .type_mismatch };
                if (!prev_live) {
                    if (auth) |ctx| {
                        if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                            return .{ .err = .permission_denied };
                        }
                    }
                    if (effective_existing) |ex| {
                        if (ex.deleted) return .{ .err = .record_deleted };
                    }
                    return .{ .err = .not_found };
                }
                for (sub.payload.object) |f| {
                    if (f.value != .absent) {
                        f.value.validate() catch return .{ .err = .invalid_argument };
                    }
                }
                new_payload = patchSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload.object) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch, error.NotFound => {
                        if (auth) |ctx| {
                            if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                                return .{ .err = .permission_denied };
                            }
                        }
                        return .{ .err = if (err == error.TypeMismatch) .type_mismatch else .not_found };
                    },
                };
                new_gen = effective_existing.?.generation;
                change_op = .update;
            },
            .increment => {
                if (is_boundary) return .{ .err = .type_mismatch };
                if (sub.payload != .int64 and sub.payload != .float64) return .{ .err = .type_mismatch };
                new_payload = incrementSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TypeMismatch, error.NumericOverflow => {
                        // Never expose overflow or field-type oracle on inaccessible records before RLS
                        if (auth) |ctx| {
                            if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                                return .{ .err = .permission_denied };
                            }
                        }
                        return .{ .err = if (err == error.NumericOverflow) .numeric_overflow else .type_mismatch };
                    },
                };
                new_gen = if (effective_existing) |ex| (if (ex.deleted) ex.generation + 1 else ex.generation) else 1;
                change_op = if (prev_live) .update else .insert;
            },
            .compare_and_set => {
                const cur_rev: u64 = if (effective_existing) |ex| ex.revision else 0;
                const cur_gen: u64 = if (effective_existing) |ex| ex.generation else 0;
                if (cur_rev != sub.cas_expected_revision or cur_gen != sub.cas_expected_generation or
                    (effective_existing != null and effective_existing.?.deleted))
                {
                    if (auth) |ctx| {
                        if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                            return .{ .err = .permission_denied };
                        }
                    }
                    return .{ .err = .cas_conflict };
                }
                if (is_boundary) {
                    if (sub.payload != .object) return .{ .err = .type_mismatch };
                    new_payload = model.buildCanonicalObject(self.allocator, sub.payload.object) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return .{ .err = .invalid_argument },
                    };
                } else {
                    if (sub.payload != .absent) {
                        sub.payload.validate() catch return .{ .err = .invalid_argument };
                    }
                    new_payload = setSubpath(self.allocator, prev_payload, resolved.subpath, sub.payload) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TypeMismatch => {
                            if (auth) |ctx| {
                                if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                                    return .{ .err = .permission_denied };
                                }
                            }
                            return .{ .err = .type_mismatch };
                        },
                    };
                }
                new_gen = if (effective_existing) |ex| ex.generation else 1;
                change_op = if (prev_live) .update else .insert;
            },
            .delete => {
                if (is_boundary) {
                    new_payload = .{ .object = try self.allocator.alloc(Field, 0) };
                    new_deleted = true;
                    new_gen = if (effective_existing) |ex| ex.generation else 0;
                    change_op = .delete;
                } else {
                    if (!prev_live) {
                        if (auth) |ctx| {
                            if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                                return .{ .err = .permission_denied };
                            }
                        }
                        if (effective_existing) |ex| {
                            if (ex.deleted) return .{ .err = .record_deleted };
                        }
                        return .{ .err = .not_found };
                    }
                    new_payload = setSubpath(self.allocator, prev_payload, resolved.subpath, .absent) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.TypeMismatch => {
                            if (auth) |ctx| {
                                if (!self.canInspectRecordForWriteError(resolved.boundary_path, ctx, prev_live, prev_payload)) {
                                    return .{ .err = .permission_denied };
                                }
                            }
                            return .{ .err = .type_mismatch };
                        },
                    };
                    new_gen = effective_existing.?.generation;
                    change_op = .update;
                }
            },
        }
        var payload_owned = true;
        errdefer if (payload_owned) new_payload.deinit(self.allocator);

        // Enforce RLS write policy
        if (auth) |ctx| {
            const allowed = if (new_deleted)
                self.rls.canDelete(resolved.boundary_path, ctx, if (prev_live) prev_payload else null, self.membership)
            else if (prev_live)
                self.rls.canUpdate(resolved.boundary_path, ctx, prev_payload, new_payload, self.membership)
            else
                self.rls.canCreate(resolved.boundary_path, ctx, new_payload, self.membership);
            if (!allowed) {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return .{ .err = .permission_denied };
            }
        }

        if (return_receipt_expired_after_rls) {
            new_payload.deinit(self.allocator);
            payload_owned = false;
            return .{ .err = .receipt_expired };
        }

        // Enforce payload depth limit, size limit, schemas, and bounded array indexing
        if (!new_deleted) {
            validateValueDepth(new_payload, 0) catch {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return .{ .err = .invalid_argument };
            };
            model.enforcePayloadLimit(new_payload, self.record_config) catch {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return .{ .err = .record_too_large };
            };
            const schema_val_res = if (exact_schema_version) |exact_ver|
                self.validateMutationAtSchemaVersion(resolved.boundary_path, new_payload, exact_ver)
            else
                self.validateMutationLive(resolved.boundary_path, new_payload);
            schema_val_res catch |err| {
                new_payload.deinit(self.allocator);
                payload_owned = false;
                return switch (err) {
                    error.SchemaVersionLagging => return error.SchemaVersionLagging,
                    error.SchemaVersionEvicted => return error.SchemaVersionEvicted,
                    error.OutOfMemory => return error.OutOfMemory,
                    error.SchemaValidationFailed => .{ .err = .schema_validation_failed },
                    error.ArrayIndexLimitExceeded => .{ .err = .array_index_limit_exceeded },
                    error.TypeMismatch => .{ .err = .type_mismatch },
                    else => return err,
                };
            };
            // Also validate bounded arrays on any dynamically registered array_contains indexes in IndexManager
            for (self.index_mgr.indexes.items) |*idx| {
                if (idx.kind != .array_contains or idx.state == .dropping) continue;
                const matched = if (idx.collection_group)
                    BoundaryRegistry.matchCollectionGroupPattern(idx.collection_pattern, resolved.boundary_path)
                else
                    BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, resolved.boundary_path);
                if (!matched) continue;
                if (idx.fields.len == 0) continue;
                const fv = index_mod.getFieldByName(new_payload, idx.fields[0].name);
                if (fv == .absent or fv == .null) continue;
                const elems = model.extractBoundedArrayElements(self.allocator, fv, idx.max_array_index_elements) catch |err| {
                    new_payload.deinit(self.allocator);
                    payload_owned = false;
                    return .{ .err = switch (err) {
                        error.ArrayIndexLimitExceeded => .array_index_limit_exceeded,
                        error.TypeMismatch => .type_mismatch,
                        error.SchemaValidationFailed => .schema_validation_failed,
                        error.OutOfMemory => return error.OutOfMemory,
                    } };
                };
                self.allocator.free(elems);
            }
        }

        // Enforce aggregate transaction staging memory budget BEFORE cloning before/after event images
        const est_before_bytes: usize = if (prev_live) model.estimatePayloadBytes(prev_payload) else 0;
        const est_after_bytes: usize = if (new_deleted) 0 else model.estimatePayloadBytes(new_payload);
        const est_ev_bytes = est_before_bytes +| est_after_bytes +| resolved.boundary_path.bytes.len +| partition_id.len;
        if (est_ev_bytes > max_tx_staged_bytes or staged_bytes.* > max_tx_staged_bytes - est_ev_bytes) {
            new_payload.deinit(self.allocator);
            payload_owned = false;
            return .{ .err = .batch_limit_exceeded };
        }
        staged_bytes.* += est_ev_bytes;

        // Build ChangeEvent BEFORE replacing/freeing any prior staged RecordEnvelope
        // that `prev_payload` may borrow from.
        const ev = ev_blk: {
            const cf = try computeChangedFields(self.allocator, prev_payload, new_payload);
            errdefer {
                for (cf) |s| self.allocator.free(s);
                self.allocator.free(cf);
            }

            const ev_pid = try self.allocator.dupe(u8, partition_id);
            errdefer self.allocator.free(ev_pid);
            const ev_mid = try self.allocator.dupe(u8, mutation_id);
            errdefer self.allocator.free(ev_mid);
            const ev_path = try resolved.boundary_path.clone(self.allocator);
            errdefer ev_path.deinit(self.allocator);
            const ev_before = if (prev_live) (if (borrow_event_payloads) prev_payload else try prev_payload.clone(self.allocator)) else Value.absent;
            errdefer if (!borrow_event_payloads) ev_before.deinit(self.allocator);
            const ev_after = if (new_deleted) Value.absent else (if (borrow_event_payloads) new_payload else try new_payload.clone(self.allocator));
            errdefer if (!borrow_event_payloads) ev_after.deinit(self.allocator);

            break :ev_blk ChangeEvent{
                .partition_id = ev_pid,
                .revision = new_rev,
                .ordinal = ordinal,
                .tx_id = tx_id,
                .mutation_id = ev_mid,
                .record_path = ev_path,
                .op = change_op,
                .changed_fields = cf,
                .before_indexed_fields = ev_before,
                .after_or_delta = ev_after,
            };
        };
        var ev_owned = true;
        errdefer if (ev_owned) {
            if (borrow_event_payloads) {
                deinitBorrowedPayloadEvent(self.allocator, ev);
            } else {
                ev.deinit(self.allocator);
            }
        };

        const new_rec = rec_blk: {
            const rec_pid = try self.allocator.dupe(u8, partition_id);
            errdefer self.allocator.free(rec_pid);
            const rec_path = try resolved.boundary_path.clone(self.allocator);
            errdefer rec_path.deinit(self.allocator);

            payload_owned = false;
            break :rec_blk RecordEnvelope{
                .partition_id = rec_pid,
                .path = rec_path,
                .revision = new_rev,
                .generation = new_gen,
                .deleted = new_deleted,
                .payload = new_payload,
            };
        };
        var rec_owned = true;
        errdefer if (rec_owned) new_rec.deinit(self.allocator);

        if (staged_records.getPtr(resolved.boundary_path.bytes)) |slot| {
            const old_rec = slot.*;
            slot.* = new_rec;
            rec_owned = false;
            old_rec.deinit(self.allocator);
        } else {
            const skey = try self.allocator.dupe(u8, resolved.boundary_path.bytes);
            errdefer self.allocator.free(skey);
            try staged_records.put(self.allocator, skey, new_rec);
            rec_owned = false;
        }

        try staged_events.append(self.allocator, ev);
        ev_owned = false;

        return .{ .ok = new_gen };
    }

    fn commitBatch(
        self: *PartitionEngine,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        new_rev: u64,
        tx_id: u64,
        pre_records: *const std.StringHashMapUnmanaged(PreRecordEntry),
        staged_records: *const std.StringHashMapUnmanaged(RecordEnvelope),
        events: []const ChangeEvent,
        receipt: MutationReceipt,
    ) anyerror!void {
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        try wb.entries.ensureUnusedCapacity(
            self.allocator,
            staged_records.count() + events.len + 4 + self.index_mgr.indexes.items.len,
        );

        // 0x01 records + 0x02 index diffs
        var it = staged_records.iterator();
        while (it.next()) |e| {
            const new_rec = e.value_ptr.*;
            {
                const rk = try storage_codec.encodeRecordKey(self.allocator, partition_id, new_rec.path);
                errdefer self.allocator.free(rk);
                const rv = try storage_codec.encodeRecordValue(self.allocator, new_rec);
                errdefer self.allocator.free(rv);
                try wb.putOwned(rk, rv);
            }

            const pre_entry = pre_records.get(e.key_ptr.*) orelse PreRecordEntry{};
            const pre_opt = pre_entry.record;
            const old_doc: ?Value = if (pre_opt) |pr| (if (pr.deleted) null else pr.payload) else null;
            const new_doc: ?Value = if (new_rec.deleted) null else new_rec.payload;

            _ = try self.index_mgr.stageRecordIndexUpdates(
                self.allocator,
                &wb,
                partition_id,
                new_rec.path,
                old_doc,
                new_doc,
            );

            // Clear any GC tombstone generation watermark now that 0x01 holds the authoritative generation
            // (reusing the cached watermark read in `applySingleOp` with zero extra LSM lookup).
            if (pre_opt == null and pre_entry.tombstone_gen != null) {
                const meta_name = try std.fmt.allocPrint(self.allocator, "tomb_gen:{s}", .{new_rec.path.bytes});
                defer self.allocator.free(meta_name);
                {
                    const tomb_key = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_name);
                    errdefer self.allocator.free(tomb_key);
                    try wb.deleteOwned(tomb_key);
                }
            }
        }

        // 0x03 ChangeEvents
        if (events.len > 0) {
            var journal_prefix = try ChangeJournal.JournalPrefix.init(self.allocator, partition_id);
            defer journal_prefix.deinit(self.allocator);
            for (events) |ev| {
                try ChangeJournal.appendToBatchWithPrefix(&wb, &journal_prefix, ev);
            }
        }

        // 0x04 MutationReceipt
        try Receipts.putToBatch(self.allocator, &wb, partition_id, client_id, mutation_id, receipt);

        // 0x05 next_revision, next_tx_id, and node-local revision commit timestamp
        try writeMetaU64ToBatch(self.allocator, &wb, partition_id, journal_mod.next_revision_meta_key, new_rev + 1);
        try writeMetaU64ToBatch(self.allocator, &wb, partition_id, journal_mod.next_tx_id_meta_key, tx_id + 1);
        try writeRevTsToBatch(self.allocator, &wb, partition_id, new_rev, self.clock.nowNs());

        const pre = self.lsmSeqAndEpoch();
        const post_seq = try self.applyWriteBatch(&wb);
        self.meta_cache.onWriteCommit(pre.seq, pre.epoch, post_seq, self.lsm.manifest.database_epoch, partition_id, new_rev + 1, tx_id + 1);
    }

    fn readTombstoneWatermark(
        self: *const PartitionEngine,
        partition_id: []const u8,
        boundary_path: Path,
        snapshot_seq: ?u64,
    ) anyerror!?u64 {
        const meta_name = try std.fmt.allocPrint(self.allocator, "tomb_gen:{s}", .{boundary_path.bytes});
        defer self.allocator.free(meta_name);
        const key = try storage_codec.encodeMetaKey(self.allocator, partition_id, meta_name);
        defer self.allocator.free(key);
        const raw = (try self.lsm.getWithAllocator(self.allocator, key, snapshot_seq)) orelse return null;
        defer self.allocator.free(raw);
        if (raw.len < 8) return null;
        return std.mem.readInt(u64, raw[0..8], .big);
    }

    fn notifyListeners(self: *PartitionEngine, events: []const ChangeEvent) void {
        if (events.len == 0) return;
        for (self.listeners.items) |l| {
            l.onEvents(l.ptr, events);
        }
    }

    fn recordCommitMetrics(self: *PartitionEngine, start_ns: i64) void {
        const end_ns = self.clock.nowNs();
        const diff_ns: u64 = if (end_ns > start_ns) @intCast(end_ns - start_ns) else 0;
        const lat_us: u64 = diff_ns / 1000;
        self.commit_count += 1;
        self.commit_latency_last_us = lat_us;
        self.commit_latency_ring[self.commit_latency_ring_pos] = lat_us;
        self.commit_latency_ring_pos = (self.commit_latency_ring_pos + 1) % self.commit_latency_ring.len;
        if (self.commit_latency_ring_len < self.commit_latency_ring.len) {
            self.commit_latency_ring_len += 1;
        }
    }

    pub fn stats(self: *const PartitionEngine) PartitionStats {
        var sorted: [256]u64 = undefined;
        const n = self.commit_latency_ring_len;
        if (n > 0) {
            @memcpy(sorted[0..n], self.commit_latency_ring[0..n]);
            std.mem.sort(u64, sorted[0..n], {}, std.sort.asc(u64));
        }

        const conflict_rate: f64 = if (self.tx_total == 0)
            0.0
        else
            @as(f64, @floatFromInt(self.tx_conflicts)) / @as(f64, @floatFromInt(self.tx_total));

        return .{
            .commit_count = self.commit_count,
            .commit_latency_last_us = self.commit_latency_last_us,
            .commit_latency_p50_us = percentile(sorted[0..n], 500),
            .commit_latency_p95_us = percentile(sorted[0..n], 950),
            .commit_latency_p99_us = percentile(sorted[0..n], 990),
            .commit_latency_p999_us = percentile(sorted[0..n], 999),
            .index_entries_per_write = self.index_mgr.indexEntriesPerWrite(),
            .tx_total = self.tx_total,
            .tx_conflicts = self.tx_conflicts,
            .transaction_conflict_rate = conflict_rate,
            .lsm = self.lsm.stats(),
        };
    }
};

fn percentile(sorted: []const u64, permille: usize) u64 {
    if (sorted.len == 0) return 0;
    const idx = ((sorted.len - 1) * permille) / 1000;
    return sorted[idx];
}

pub fn decodeRecordKey(
    allocator: Allocator,
    key: []const u8,
) anyerror!struct { partition_id: []u8, path: Path } {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.record)) {
        return error.InvalidEncoding;
    }
    var pos: usize = 1;
    const pid = try storage_codec.decodeBytes(key, &pos, allocator);
    errdefer allocator.free(pid);
    const raw_path = try storage_codec.decodeBytes(key, &pos, allocator);
    errdefer allocator.free(raw_path);
    const p = Path.parse(raw_path) catch return error.InvalidPath;
    return .{ .partition_id = pid, .path = p };
}

fn deinitRecordMap(allocator: Allocator, map: *std.StringHashMapUnmanaged(RecordEnvelope)) void {
    var it = map.iterator();
    while (it.next()) |e| {
        allocator.free(e.key_ptr.*);
        e.value_ptr.deinit(allocator);
    }
    map.deinit(allocator);
}

fn encodePartitionMetaPrefixBound(allocator: Allocator, partition_id: []const u8, meta_prefix: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
    try storage_codec.encodeBytes(&buf, allocator, partition_id);
    try storage_codec.encodeBytesNoTerm(&buf, allocator, meta_prefix);
    return buf.toOwnedSlice(allocator);
}

fn deinitBorrowedPayloadEvent(allocator: Allocator, ev: ChangeEvent) void {
    allocator.free(ev.partition_id);
    allocator.free(ev.mutation_id);
    ev.record_path.deinit(allocator);
    for (ev.changed_fields) |s| allocator.free(s);
    allocator.free(ev.changed_fields);
}

fn deinitPreRecordMap(allocator: Allocator, map: *std.StringHashMapUnmanaged(PreRecordEntry)) void {
    var it = map.iterator();
    while (it.next()) |e| {
        allocator.free(e.key_ptr.*);
        if (e.value_ptr.record) |r| r.deinit(allocator);
    }
    map.deinit(allocator);
}

// --- Subpath & Object Mutation Helpers (identical semantics to ReferenceEngine) ---

fn validateValueDepth(val: Value, depth: usize) error{MaxDepthExceeded}!void {
    if (depth > storage_codec.max_value_depth) return error.MaxDepthExceeded;
    switch (val) {
        .array => |items| {
            for (items) |item| {
                try validateValueDepth(item, depth + 1);
            }
        },
        .object => |fields| {
            for (fields) |f| {
                try validateValueDepth(f.value, depth + 1);
            }
        },
        else => {},
    }
}

fn setSubpath(allocator: Allocator, root: Value, subpath: []const u8, new_val: Value) error{ TypeMismatch, OutOfMemory }!Value {
    if (subpath.len == 0) {
        return try new_val.clone(allocator);
    }
    if (root != .object) return error.TypeMismatch;

    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    if (tail.len == 0) {
        return replaceFieldInObject(allocator, root.object, head, new_val);
    }

    const existing_child = root.getField(head);
    const child_base: Value = switch (existing_child) {
        .absent => .{ .object = &.{} },
        .object => existing_child,
        else => return error.TypeMismatch,
    };
    const updated_child = try setSubpath(allocator, child_base, tail, new_val);
    defer updated_child.deinit(allocator);
    return replaceFieldInObject(allocator, root.object, head, updated_child);
}

fn patchSubpath(
    allocator: Allocator,
    root: Value,
    subpath: []const u8,
    patch_fields: []const Field,
) error{ TypeMismatch, NotFound, OutOfMemory }!Value {
    if (subpath.len == 0) {
        if (root != .object) return error.TypeMismatch;
        return mergeObjectFieldsLinear(allocator, root.object, patch_fields);
    }
    if (root != .object) return error.TypeMismatch;
    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    const child = root.getField(head);
    if (child == .absent) return error.NotFound;
    if (child != .object) return error.TypeMismatch;

    const updated_child = try patchSubpath(allocator, child, tail, patch_fields);
    defer updated_child.deinit(allocator);
    return replaceFieldInObject(allocator, root.object, head, updated_child);
}

/// Linear O(N + M log M) sorted merge of canonical `base_fields` with `patch_fields`.
/// Duplicate keys in `patch_fields` resolve last-write-wins; `.absent` values remove the field.
fn mergeObjectFieldsLinear(
    allocator: Allocator,
    base_fields: []const Field,
    patch_fields: []const Field,
) Allocator.Error!Value {
    const IndexedPatch = struct {
        field: Field,
        orig_idx: usize,
    };
    const sorted_patches = try allocator.alloc(IndexedPatch, patch_fields.len);
    defer allocator.free(sorted_patches);
    for (patch_fields, 0..) |pf, idx| {
        sorted_patches[idx] = .{ .field = pf, .orig_idx = idx };
    }
    std.mem.sort(IndexedPatch, sorted_patches, {}, struct {
        fn lessThan(_: void, a: IndexedPatch, b: IndexedPatch) bool {
            const ord = std.mem.order(u8, a.field.key, b.field.key);
            if (ord != .eq) return ord == .lt;
            return a.orig_idx < b.orig_idx;
        }
    }.lessThan);

    // Deduplicate sorted_patches keeping the last occurrence per key
    var dedup_len: usize = 0;
    for (sorted_patches) |ip| {
        if (dedup_len > 0 and std.mem.eql(u8, sorted_patches[dedup_len - 1].field.key, ip.field.key)) {
            sorted_patches[dedup_len - 1] = ip;
        } else {
            sorted_patches[dedup_len] = ip;
            dedup_len += 1;
        }
    }
    const patches = sorted_patches[0..dedup_len];

    var out: std.ArrayList(Field) = .empty;
    errdefer {
        for (out.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        out.deinit(allocator);
    }
    try out.ensureTotalCapacity(allocator, base_fields.len + patches.len);

    var bi: usize = 0;
    var pi: usize = 0;
    while (bi < base_fields.len and pi < patches.len) {
        const bf = base_fields[bi];
        const pf = patches[pi].field;
        switch (std.mem.order(u8, bf.key, pf.key)) {
            .lt => {
                const k = try allocator.dupe(u8, bf.key);
                errdefer allocator.free(k);
                const v = try bf.value.clone(allocator);
                out.appendAssumeCapacity(.{ .key = k, .value = v });
                bi += 1;
            },
            .gt => {
                if (pf.value != .absent) {
                    const k = try allocator.dupe(u8, pf.key);
                    errdefer allocator.free(k);
                    const v = try pf.value.clone(allocator);
                    out.appendAssumeCapacity(.{ .key = k, .value = v });
                }
                pi += 1;
            },
            .eq => {
                if (pf.value != .absent) {
                    const k = try allocator.dupe(u8, pf.key);
                    errdefer allocator.free(k);
                    const v = try pf.value.clone(allocator);
                    out.appendAssumeCapacity(.{ .key = k, .value = v });
                }
                bi += 1;
                pi += 1;
            },
        }
    }
    while (bi < base_fields.len) : (bi += 1) {
        const bf = base_fields[bi];
        const k = try allocator.dupe(u8, bf.key);
        errdefer allocator.free(k);
        const v = try bf.value.clone(allocator);
        out.appendAssumeCapacity(.{ .key = k, .value = v });
    }
    while (pi < patches.len) : (pi += 1) {
        const pf = patches[pi].field;
        if (pf.value != .absent) {
            const k = try allocator.dupe(u8, pf.key);
            errdefer allocator.free(k);
            const v = try pf.value.clone(allocator);
            out.appendAssumeCapacity(.{ .key = k, .value = v });
        }
    }

    return .{ .object = try out.toOwnedSlice(allocator) };
}

fn incrementSubpath(
    allocator: Allocator,
    root: Value,
    subpath: []const u8,
    delta: Value,
) error{ TypeMismatch, NumericOverflow, OutOfMemory }!Value {
    if (root != .object) return error.TypeMismatch;
    const slash = std.mem.findScalar(u8, subpath, '/');
    const head = if (slash) |idx| subpath[0..idx] else subpath;
    const tail = if (slash) |idx| subpath[idx + 1 ..] else "";

    if (tail.len == 0) {
        const cur = root.getField(head);
        const next_val: Value = switch (cur) {
            .absent => switch (delta) {
                .int64 => |d| .{ .int64 = d },
                .float64 => |d| .{ .float64 = d },
                else => return error.TypeMismatch,
            },
            .int64 => |ci| switch (delta) {
                .int64 => |di| .{ .int64 = std.math.add(i64, ci, di) catch return error.NumericOverflow },
                .float64 => |df| .{ .float64 = @as(f64, @floatFromInt(ci)) + df },
                else => return error.TypeMismatch,
            },
            .float64 => |cf| switch (delta) {
                .int64 => |di| .{ .float64 = cf + @as(f64, @floatFromInt(di)) },
                .float64 => |df| .{ .float64 = cf + df },
                else => return error.TypeMismatch,
            },
            else => return error.TypeMismatch,
        };
        return replaceFieldInObject(allocator, root.object, head, next_val);
    }

    const existing_child = root.getField(head);
    const child_base: Value = switch (existing_child) {
        .absent => .{ .object = &.{} },
        .object => existing_child,
        else => return error.TypeMismatch,
    };
    const updated_child = try incrementSubpath(allocator, child_base, tail, delta);
    defer updated_child.deinit(allocator);
    return replaceFieldInObject(allocator, root.object, head, updated_child);
}

fn replaceFieldInObject(
    allocator: Allocator,
    fields: []const Field,
    key: []const u8,
    new_val: Value,
) Allocator.Error!Value {
    var list: std.ArrayList(Field) = .empty;
    errdefer {
        for (list.items) |f| {
            allocator.free(f.key);
            f.value.deinit(allocator);
        }
        list.deinit(allocator);
    }

    var inserted = false;
    for (fields) |f| {
        const ord = std.mem.order(u8, f.key, key);
        if (ord == .gt and !inserted) {
            if (new_val != .absent) {
                const nk = try allocator.dupe(u8, key);
                errdefer allocator.free(nk);
                const nv = try new_val.clone(allocator);
                try list.append(allocator, .{ .key = nk, .value = nv });
            }
            inserted = true;
        }
        if (ord == .eq) {
            inserted = true;
            if (new_val != .absent) {
                const nk = try allocator.dupe(u8, key);
                errdefer allocator.free(nk);
                const nv = try new_val.clone(allocator);
                try list.append(allocator, .{ .key = nk, .value = nv });
            }
        } else {
            const k = try allocator.dupe(u8, f.key);
            errdefer allocator.free(k);
            const v = try f.value.clone(allocator);
            try list.append(allocator, .{ .key = k, .value = v });
        }
    }

    if (!inserted and new_val != .absent) {
        const nk = try allocator.dupe(u8, key);
        errdefer allocator.free(nk);
        const nv = try new_val.clone(allocator);
        try list.append(allocator, .{ .key = nk, .value = nv });
    }

    return .{ .object = try list.toOwnedSlice(allocator) };
}

fn computeChangedFields(allocator: Allocator, before: Value, after: Value) Allocator.Error![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }
    const bf = if (before == .object) before.object else &[_]Field{};
    const af = if (after == .object) after.object else &[_]Field{};

    for (bf) |f| {
        const av = after.getField(f.key);
        if (av == .absent or Value.compare(f.value, av) != .eq) {
            const kdup = try allocator.dupe(u8, f.key);
            errdefer allocator.free(kdup);
            try list.append(allocator, kdup);
        }
    }
    for (af) |f| {
        if (before.getField(f.key) == .absent) {
            const kdup = try allocator.dupe(u8, f.key);
            errdefer allocator.free(kdup);
            try list.append(allocator, kdup);
        }
    }
    return list.toOwnedSlice(allocator);
}

test "PartitionEngine multi-op same-record TX combinations without UAF or leaks" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(909);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "tx_same_rec", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });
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

    // 1. TX combining set + increment + patch + subpath delete on the SAME new record (/orgs/acme/posts/p3)
    const init_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 10 } },
        .{ .key = "temp", .value = .{ .string = "drop-me" } },
        .{ .key = "title", .value = .{ .string = "Hello" } },
    });
    defer init_doc.deinit(testing.allocator);

    const patch_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "Updated" } },
    });
    defer patch_doc.deinit(testing.allocator);

    const tx1 = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-multi-1",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = init_doc },
                .{ .op = .increment, .path = try Path.parse("/orgs/acme/posts/p3/likes"), .payload = .{ .int64 = 5 } },
                .{ .op = .patch, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = patch_doc },
                .{ .op = .delete, .path = try Path.parse("/orgs/acme/posts/p3/temp") },
            },
        },
    }, null);
    defer tx1.deinit(testing.allocator);
    try testing.expect(tx1 == .ok);
    try testing.expectEqual(@as(u64, 1), tx1.ok.revision);
    try testing.expectEqual(@as(u64, 1), tx1.ok.generation);

    const env3 = (try pe.getEnvelope(try Path.parse("/orgs/acme/posts/p3"), null)).?;
    defer env3.deinit(testing.allocator);
    try testing.expect(!env3.deleted);
    try testing.expectEqual(@as(i64, 15), env3.projectSubpath("likes").int64);
    try testing.expectEqualStrings("Updated", env3.projectSubpath("title").string);
    try testing.expectEqual(Value.absent, env3.projectSubpath("temp"));

    // 2. TX combining patch + increment + boundary delete + recreate set on the SAME existing record
    const patch2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "BeforeDelete" } },
    });
    defer patch2.deinit(testing.allocator);

    const reborn_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 100 } },
        .{ .key = "title", .value = .{ .string = "Reborn" } },
    });
    defer reborn_doc.deinit(testing.allocator);

    const tx2 = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-multi-2",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .patch, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = patch2 },
                .{ .op = .increment, .path = try Path.parse("/orgs/acme/posts/p3/likes"), .payload = .{ .int64 = 2 } },
                .{ .op = .delete, .path = try Path.parse("/orgs/acme/posts/p3") },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = reborn_doc },
            },
        },
    }, null);
    defer tx2.deinit(testing.allocator);
    try testing.expect(tx2 == .ok);
    try testing.expectEqual(@as(u64, 2), tx2.ok.revision);
    try testing.expectEqual(@as(u64, 2), tx2.ok.generation);

    const env3_after = (try pe.getEnvelope(try Path.parse("/orgs/acme/posts/p3"), null)).?;
    defer env3_after.deinit(testing.allocator);
    try testing.expect(!env3_after.deleted);
    try testing.expectEqual(@as(i64, 100), env3_after.projectSubpath("likes").int64);
    try testing.expectEqualStrings("Reborn", env3_after.projectSubpath("title").string);

    // 3. TX combining set + boundary delete (final state is tombstone)
    const tx3 = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "tx-multi-3",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .increment, .path = try Path.parse("/orgs/acme/posts/p3/likes"), .payload = .{ .int64 = 1 } },
                .{ .op = .delete, .path = try Path.parse("/orgs/acme/posts/p3") },
            },
        },
    }, null);
    defer tx3.deinit(testing.allocator);
    try testing.expect(tx3 == .ok);
    try testing.expectEqual(@as(u64, 2), tx3.ok.generation);

    const env3_tomb = (try pe.getEnvelope(try Path.parse("/orgs/acme/posts/p3"), null)).?;
    defer env3_tomb.deinit(testing.allocator);
    try testing.expect(env3_tomb.deleted);
    try testing.expectEqual(@as(u64, 2), env3_tomb.generation);

    const events = try ChangeJournal.scanFrom(testing.allocator, &lsm, "acme", 0, null);
    defer ChangeJournal.freeEvents(testing.allocator, events);
    try testing.expectEqual(@as(usize, 10), events.len);
}

test "corrupt persisted schema rule fails startup closed and schema_version advances monotonically" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(9601);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    // 1. Verify monotonic schema_version persistence across putSchemaRule, deleteSchemaRule, and reopen
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "schema_ver_db", .{});
        defer lsm.close();
        var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        try testing.expectEqual(@as(u64, 0), pe.currentSchemaVersion());
        try pe.putSchemaRule(.{
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .mode = .strict,
            .fields = &.{.{ .name = "title", .field_type = .string, .required = true }},
        });
        try testing.expectEqual(@as(u64, 1), pe.currentSchemaVersion());
        try testing.expect(try pe.deleteSchemaRule("/orgs/$orgId/posts/$postId"));
        try testing.expectEqual(@as(u64, 2), pe.currentSchemaVersion());
    }
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "schema_ver_db", .{});
        defer lsm.close();
        var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();
        try testing.expectEqual(@as(u64, 2), pe.currentSchemaVersion());

        // Inject a corrupt persisted schema entry directly into 0x05 | "__catalog__" | "schema:/orgs/$orgId/corrupt/$id"
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const bad_key = try storage_codec.encodeMetaKey(
            testing.allocator,
            PartitionEngine.schema_catalog_partition_id,
            "schema:/orgs/$orgId/corrupt/$id",
        );
        defer testing.allocator.free(bad_key);
        try wb.put(bad_key, "CORRUPT_SCHEMA_BYTES");
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // 2. Startup MUST fail closed with error.CorruptSchemaCatalog instead of silently skipping!
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "schema_ver_db", .{});
        defer lsm.close();
        try testing.expectError(
            error.CorruptSchemaCatalog,
            PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock()),
        );
    }
}

test "concurrent multi-threaded FulltextIndex search and writes have zero races" {
    const testing = std.testing;
    const builtin = @import("builtin");
    if (builtin.single_threaded or builtin.os.tag == .freestanding) return;

    var rng = io_mod.Rng.init(9303);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_mt_race", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title" }},
        .state = .ready,
    });
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Built-in fulltext index is eagerly initialized on PartitionEngine.init (no lazy mutation on read path!)
    try testing.expect(pe.activeFulltextIndex() != null);

    // Seed initial matching document
    const init_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "Zig RaceFree Fulltext Engine" } },
    });
    defer init_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c0",
        .mutation_id = "seed-0",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p0"),
        .payload = init_doc,
    }, null)).deinit(testing.allocator);

    const ft = pe.activeFulltextIndex().?;
    var stop_flag = std.atomic.Value(bool).init(false);
    var search_ok_count = std.atomic.Value(usize).init(0);
    var reader_err = std.atomic.Value(bool).init(false);

    const ReaderCtx = struct {
        ft: *const fulltext_mod.FulltextIndex,
        stop: *std.atomic.Value(bool),
        ok_count: *std.atomic.Value(usize),
        had_err: *std.atomic.Value(bool),

        fn run(ctx: *@This()) void {
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer arena.deinit();
            var iters: usize = 0;
            while (!ctx.stop.load(.acquire) or iters < 32) : (iters += 1) {
                _ = arena.reset(.retain_capacity);
                const hits = ctx.ft.searchWithMode("acme", "zig racefree", .all_terms, arena.allocator()) catch {
                    ctx.had_err.store(true, .release);
                    return;
                };
                if (hits.len == 0) {
                    ctx.had_err.store(true, .release);
                    return;
                }
                _ = ctx.ok_count.fetchAdd(1, .monotonic);
            }
        }
    };

    var ctx = ReaderCtx{
        .ft = ft,
        .stop = &stop_flag,
        .ok_count = &search_ok_count,
        .had_err = &reader_err,
    };

    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, ReaderCtx.run, .{&ctx});
    }

    // Writer thread continuously mutates documents & updates built-in fulltext concurrently with 4 reader threads
    for (1..60) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "Zig RaceFree Concurrent Write" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "writer",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    stop_flag.store(true, .release);
    for (threads) |t| t.join();

    try testing.expect(!reader_err.load(.acquire));
    try testing.expect(search_ok_count.load(.monotonic) >= 128);

    const final_hits = try ft.search("acme", "zig racefree", testing.allocator);
    defer fulltext_mod.FulltextIndex.freeSearchResults(testing.allocator, final_hits);
    try testing.expectEqual(@as(usize, 60), final_hits.len);
}

test "PartitionMetaCache write-through, historical snapshot isolation, and external LSM auto-invalidation" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1502);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "meta_cache_db", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try testing.expectEqual(@as(u64, 0), try pe.currentRevision("acme", null));
    try testing.expectEqual(@as(u64, 0), try pe.gcFloorRevision("acme", null));

    // Commit rev 1
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 1 } },
    });
    defer doc1.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, null)).deinit(testing.allocator);

    const snap1 = try pe.openSnapshot();
    defer pe.releaseSnapshot(snap1);
    try testing.expectEqual(@as(u64, 1), try pe.currentRevision("acme", snap1.seq));

    // Commit rev 2 -> write-through updates cache; snap1 still sees rev 1!
    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "v", .value = .{ .int64 = 2 } },
    });
    defer doc2.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p2"),
        .payload = doc2,
    }, null)).deinit(testing.allocator);

    try testing.expectEqual(@as(u64, 2), try pe.currentRevision("acme", null));
    try testing.expectEqual(@as(u64, 1), try pe.currentRevision("acme", snap1.seq));

    // advanceGcFloor updates cache
    try pe.advanceGcFloor("acme", 1);
    try testing.expectEqual(@as(u64, 1), try pe.gcFloorRevision("acme", null));
    try testing.expectEqual(@as(u64, 0), try pe.gcFloorRevision("acme", snap1.seq));

    // External direct LSM write (simulating Raft advance_gc_floor or GC tombstone watermark) auto-invalidates cache!
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        try ChangeJournal.writeGcFloorToBatch(testing.allocator, &wb, "acme", 2);
        const tomb_key = try storage_codec.encodeMetaKey(testing.allocator, "acme", "tomb_gen:/orgs/acme/posts/p_reborn");
        defer testing.allocator.free(tomb_key);
        var gbuf: [8]u8 = undefined;
        std.mem.writeInt(u64, &gbuf, 5, .big);
        try wb.put(tomb_key, &gbuf);
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    try testing.expectEqual(@as(u64, 2), try pe.gcFloorRevision("acme", null));

    // Recreating /orgs/acme/posts/p_reborn MUST observe the external tomb_gen watermark (5 -> gen 6) and clear it!
    const res = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m3",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_reborn"),
        .payload = doc2,
    }, null);
    defer res.deinit(testing.allocator);
    try testing.expect(res == .ok);
    try testing.expectEqual(@as(u64, 6), res.ok.generation);
}

test "PartitionMetaCache rejects stale seq regression and invalidates siblings on seq gap, and defer_fulltext_catchup defers indexing" {
    const testing = std.testing;

    // 1. PartitionMetaCache hardening: stale putFieldAt cannot regress valid_seq; non-contiguous post_seq clears sibling partitions
    {
        var cache = try PartitionMetaCache.create(testing.allocator);
        defer cache.destroy();

        cache.putFieldAt(10, 1, "pA", .{ .next_rev = 5 });
        cache.putFieldAt(10, 1, "pB", .{ .next_rev = 9 });
        // Stale unguarded reader at seq=8 must NOT regress valid_seq or evict seq=10 entries
        cache.putFieldAt(8, 1, "pA", .{ .next_rev = 1 });
        try testing.expectEqual(@as(u64, 10), cache.valid_seq);
        try testing.expectEqual(@as(?u64, 5), cache.getEntryIfFresh(10, 1, "pA").?.next_rev);
        try testing.expectEqual(@as(?u64, 9), cache.getEntryIfFresh(10, 1, "pB").?.next_rev);

        // Contiguous commit (pre_seq=10 -> post_seq=11) preserves sibling pB
        cache.onWriteCommit(10, 1, 11, 1, "pA", 6, 6);
        try testing.expectEqual(@as(?u64, 6), cache.getEntryIfFresh(11, 1, "pA").?.next_rev);
        try testing.expectEqual(@as(?u64, 9), cache.getEntryIfFresh(11, 1, "pB").?.next_rev);

        // Non-contiguous gap (pre_seq=11 -> post_seq=13) MUST invalidate sibling pB!
        cache.onWriteCommit(11, 1, 13, 1, "pA", 7, 7);
        try testing.expectEqual(@as(?u64, 7), cache.getEntryIfFresh(13, 1, "pA").?.next_rev);
        try testing.expect(cache.getEntryIfFresh(13, 1, "pB") == null);

        // Same for onGcFloorAdvance gap (pre_seq=13 -> post_seq=15)
        cache.putFieldAt(13, 1, "pB", .{ .gc_floor = 2 });
        cache.onGcFloorAdvance(13, 1, 15, 1, "pA", 4);
        try testing.expectEqual(@as(?u64, 4), cache.getEntryIfFresh(15, 1, "pA").?.gc_floor);
        try testing.expect(cache.getEntryIfFresh(15, 1, "pB") == null);

        // Legacy receipt status: empty DB marker survives contiguous commits and resets on seq gap
        cache.invalidate();
        cache.markEmptyDbNoLegacyAt(0, 1);
        try testing.expectEqual(@as(?bool, false), cache.getLegacyReceiptStatusIfFresh(0, 1, "pA"));
        cache.onWriteCommit(0, 1, 1, 1, "pA", 2, 2);
        try testing.expectEqual(@as(?bool, false), cache.getLegacyReceiptStatusIfFresh(1, 1, "pA"));
        try testing.expectEqual(@as(?bool, false), cache.getLegacyReceiptStatusIfFresh(1, 1, "pB"));
        cache.onWriteCommit(1, 1, 3, 1, "pA", 3, 3);
        try testing.expect(cache.getLegacyReceiptStatusIfFresh(3, 1, "pA") == null);
    }

    // 2. defer_fulltext_catchup skips catchUpBuiltInFulltext during mutate until explicitly caught up
    {
        var rng = io_mod.Rng.init(1705);
        var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
        var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim_io.deinit();

        var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "defer_ft_db", .{});
        defer lsm.close();

        var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
        defer boundaries.deinit();
        var schemas = SchemaRegistry.init(testing.allocator);
        defer schemas.deinit();
        var rls = security.RlsEngine.init(testing.allocator);
        defer rls.deinit();

        var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        try pe.index_mgr.addIndex(.{
            .id = 1,
            .name = "posts_ft",
            .collection_pattern = "/orgs/$orgId/posts/$postId",
            .kind = .fulltext,
            .fields = &.{.{ .name = "body", .direction = .asc }},
            .state = .ready,
        });
        _ = try pe.syncBuiltInFulltextIndex();

        pe.defer_fulltext_catchup = true;
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "deferred fulltext token" } },
        });
        defer doc.deinit(testing.allocator);
        const out = try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m1",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, null);
        defer out.deinit(testing.allocator);
        try testing.expect(out == .ok);

        const ft = pe.activeFulltextIndex() orelse return error.TestUnexpectedResult;
        const pre_hits = try ft.search("acme", "deferred", testing.allocator);
        defer fulltext_mod.FulltextIndex.freeSearchResults(testing.allocator, pre_hits);
        try testing.expectEqual(@as(usize, 0), pre_hits.len);

        try pe.catchUpBuiltInFulltext("acme");
        const post_hits = try ft.search("acme", "deferred", testing.allocator);
        defer fulltext_mod.FulltextIndex.freeSearchResults(testing.allocator, post_hits);
        try testing.expectEqual(@as(usize, 1), post_hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", post_hits[0].bytes);
    }
}

test "PartitionEngine rejects merged subpath payloads exceeding storage_codec.max_value_depth at write time" {
    const testing = std.testing;
    const alloc = testing.allocator;

    var rng = io_mod.Rng.init(1806);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "schema_depth_db", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(alloc);
    defer rls.deinit();

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const buildNestedArray = struct {
        fn build(a: Allocator, levels: usize) !Value {
            var cur: Value = .{ .int64 = 7 };
            errdefer cur.deinit(a);
            for (0..levels) |_| {
                const elem = try a.alloc(Value, 1);
                elem[0] = cur;
                cur = .{ .array = elem };
            }
            return cur;
        }
    }.build;

    // 1. Submitting a 62-deep value under a 4-segment subpath `/a/b/c/d` (total depth = 4 + 62 = 66 > 64)
    //    MUST be cleanly rejected at write time with `.invalid_argument` and NEVER persisted!
    const deep_62 = try buildNestedArray(alloc, 62);
    defer deep_62.deinit(alloc);
    try deep_62.validate(); // Standalone value is <= 64, only merged depth exceeds 64!

    const rej_set = try pe.mutate(.{
        .client_id = "l6-client",
        .mutation_id = "m-too-deep-set",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_deep/a/b/c/d"),
        .payload = deep_62,
    }, null);
    defer rej_set.deinit(alloc);
    try testing.expect(rej_set == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, rej_set.err);

    // Verify record was NOT persisted as an unreadable entry!
    const after_rej = try pe.getWithMetadata(alloc, try Path.parse("/orgs/acme/posts/p_deep"), null, null);
    defer after_rej.deinit(alloc);
    try testing.expect(!after_rej.found);

    // 2. Also verify `.tx` rejects the same over-deep subpath write atomically!
    const tx_ops = [_]TxSubOp{
        .{
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p_deep/a/b/c/d"),
            .payload = deep_62,
        },
    };
    const rej_tx = try pe.mutate(.{
        .client_id = "l6-client",
        .mutation_id = "m-too-deep-tx",
        .op = .tx,
        .path = try Path.parse("/orgs/acme/posts/p_deep"),
        .tx = .{
            .partition_id = "acme",
            .ops = &tx_ops,
        },
    }, null);
    defer rej_tx.deinit(alloc);
    try testing.expect(rej_tx == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, rej_tx.err);

    // 3. A valid value whose merged depth is exactly 64 (4-segment subpath + 60-deep value = 64)
    //    MUST write AND read back cleanly!
    const ok_60 = try buildNestedArray(alloc, 60);
    defer ok_60.deinit(alloc);

    const ok_set = try pe.mutate(.{
        .client_id = "l6-client",
        .mutation_id = "m-exact-64",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_ok/a/b/c/d"),
        .payload = ok_60,
    }, null);
    defer ok_set.deinit(alloc);
    try testing.expect(ok_set == .ok);

    const got_ok = try pe.getWithMetadata(alloc, try Path.parse("/orgs/acme/posts/p_ok"), null, null);
    defer got_ok.deinit(alloc);
    try testing.expect(got_ok.found);

    // 4. Patching under the 4-segment subpath with a 60-deep field (merged depth = 4 + 1 + 60 = 65 > 64)
    //    MUST also be rejected cleanly!
    const seed_obj = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "k", .value = .{ .int64 = 1 } },
    });
    defer seed_obj.deinit(alloc);
    const seed_res = try pe.mutate(.{
        .client_id = "l6-client",
        .mutation_id = "m-patch-seed",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p_patch/a/b/c/d"),
        .payload = seed_obj,
    }, null);
    defer seed_res.deinit(alloc);
    try testing.expect(seed_res == .ok);

    const patch_payload = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "nested", .value = ok_60 },
    });
    defer patch_payload.deinit(alloc);
    const rej_patch = try pe.mutate(.{
        .client_id = "l6-client",
        .mutation_id = "m-too-deep-patch",
        .op = .patch,
        .path = try Path.parse("/orgs/acme/posts/p_patch/a/b/c/d"),
        .payload = patch_payload,
    }, null);
    defer rej_patch.deinit(alloc);
    try testing.expect(rej_patch == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, rej_patch.err);

    // Existing record remains cleanly readable!
    const got_patch = try pe.getWithMetadata(alloc, try Path.parse("/orgs/acme/posts/p_patch"), null, null);
    defer got_patch.deinit(alloc);
    try testing.expect(got_patch.found);
}

test "Empty tx rejection, cross-user idempotency receipt isolation, and request fingerprint conflict detection" {
    const testing = std.testing;
    const alloc = testing.allocator;

    var rng = io_mod.Rng.init(9911);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(alloc, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(alloc, sim_io.storageIO(), clock.clock(), "pe_idempotency_sec", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(alloc, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(alloc);
    defer schemas.deinit();
    var rls = RlsEngine.init(alloc);
    defer rls.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "record.owner == auth.uid",
        .can_create = "newRecord.owner == auth.uid",
        .can_update = "record.owner == auth.uid && newRecord.owner == auth.uid",
        .can_delete = "record.owner == auth.uid",
    });

    var pe = try PartitionEngine.init(alloc, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const empty_claims = try model.buildCanonicalObject(alloc, &.{});
    defer empty_claims.deinit(alloc);
    const alice = AuthContext{ .uid = "alice", .claims = empty_claims, .authenticated = true };
    const mallory = AuthContext{ .uid = "mallory", .claims = empty_claims, .authenticated = true };

    // (a) Empty transaction (`op == .tx`, `ops.len == 0`) MUST be rejected with `.invalid_argument`
    {
        const empty_tx_res = try pe.mutate(.{
            .client_id = "shared-cid",
            .mutation_id = "victim-mid",
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = "acme",
                .ops = &.{},
            },
        }, mallory);
        defer empty_tx_res.deinit(alloc);
        try testing.expect(empty_tx_res == .err);
        try testing.expectEqual(ErrorCode.invalid_argument, empty_tx_res.err);
    }

    // (b) Attacker Mallory writes to her own record using the EXACT `(client_id, mutation_id)`
    //     that victim Alice will use — MUST NOT poison Alice's mutation!
    const mallory_doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "owner", .value = .{ .string = "mallory" } },
        .{ .key = "count", .value = .{ .int64 = 1 } },
    });
    defer mallory_doc.deinit(alloc);

    const m_res = try pe.mutate(.{
        .client_id = "shared-cid",
        .mutation_id = "victim-mid",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/mallory-post"),
        .payload = mallory_doc,
    }, mallory);
    defer m_res.deinit(alloc);
    try testing.expect(m_res == .ok);
    const mallory_rev = m_res.ok.revision;

    const alice_doc = try model.buildCanonicalObject(alloc, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "count", .value = .{ .int64 = 10 } },
    });
    defer alice_doc.deinit(alloc);

    const a_res = try pe.mutate(.{
        .client_id = "shared-cid",
        .mutation_id = "victim-mid",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/alice-post"),
        .payload = alice_doc,
    }, alice);
    defer a_res.deinit(alloc);
    try testing.expect(a_res == .ok);
    // Alice executed her own commit at a NEW revision, NOT Mallory's cached receipt!
    try testing.expect(a_res.ok.revision > mallory_rev);

    const alice_got = try pe.get(try Path.parse("/orgs/acme/posts/alice-post/count"), alice, null);
    defer alice_got.deinit(alloc);
    try testing.expectEqual(@as(i64, 10), alice_got.int64);

    // (c) Same user (Alice) exact retry returns cached `.ok` receipt without double-applying `.increment`,
    //     while reusing `(client_id, mutation_id)` with a different payload is rejected with `.invalid_argument`!
    const inc_env = MutationEnvelope{
        .client_id = "shared-cid",
        .mutation_id = "alice-inc-1",
        .op = .increment,
        .path = try Path.parse("/orgs/acme/posts/alice-post/count"),
        .payload = .{ .int64 = 5 },
    };
    const inc1 = try pe.mutate(inc_env, alice);
    defer inc1.deinit(alloc);
    try testing.expect(inc1 == .ok);

    // Exact retry -> cached `.ok` receipt with identical revision, count remains 15 (not 20)
    const inc_retry = try pe.mutate(inc_env, alice);
    defer inc_retry.deinit(alloc);
    try testing.expect(inc_retry == .ok);
    try testing.expectEqual(inc1.ok.revision, inc_retry.ok.revision);

    const count_after_retry = try pe.get(try Path.parse("/orgs/acme/posts/alice-post/count"), alice, null);
    defer count_after_retry.deinit(alloc);
    try testing.expectEqual(@as(i64, 15), count_after_retry.int64);

    // Conflicting reuse of same `(client_id, mutation_id)` with different payload -> `.invalid_argument`
    var conflict_env = inc_env;
    conflict_env.payload = .{ .int64 = 999 };
    const conflict_res = try pe.mutate(conflict_env, alice);
    defer conflict_res.deinit(alloc);
    try testing.expect(conflict_res == .err);
    try testing.expectEqual(ErrorCode.invalid_argument, conflict_res.err);
}

test "PartitionEngine fires commit listener even when built-in fulltext catchup fails with OOM" {
    const testing = std.testing;

    const PostCommitOomAlloc = struct {
        backing: Allocator,
        commit_count_ptr: ?*const u64 = null,

        fn allocator(self: *@This()) Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = allocFn,
                    .resize = resizeFn,
                    .remap = remapFn,
                    .free = freeFn,
                },
            };
        }

        fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.commit_count_ptr) |p| {
                if (p.* > 0) return null;
            }
            return self.backing.rawAlloc(len, alignment, ret_addr);
        }

        fn resizeFn(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(buf, alignment, new_len, ret_addr);
        }

        fn remapFn(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawRemap(buf, alignment, new_len, ret_addr);
        }

        fn freeFn(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(buf, alignment, ret_addr);
        }
    };

    var rng = io_mod.Rng.init(9912);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "ft_oom_listener", .{});
    defer lsm.close();

    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    try schemas.addIndex(.{
        .id = 1,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body", .direction = .asc }},
        .state = .ready,
    });
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var oom_alloc = PostCommitOomAlloc{ .backing = testing.allocator };
    var pe = try PartitionEngine.init(oom_alloc.allocator(), &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer {
        oom_alloc.commit_count_ptr = null;
        pe.deinit();
    }

    var listener_calls: usize = 0;
    try pe.addListener(.{
        .ptr = &listener_calls,
        .onEvents = struct {
            fn cb(ptr: *anyopaque, events: []const ChangeEvent) void {
                const cnt: *usize = @ptrCast(@alignCast(ptr));
                cnt.* += events.len;
            }
        }.cb,
    });

    // Enable OOM injection immediately after durable commit increments `pe.commit_count`
    oom_alloc.commit_count_ptr = &pe.commit_count;

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "hello world fulltext" } },
    });
    defer doc.deinit(testing.allocator);

    const res = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc,
    }, null);
    oom_alloc.commit_count_ptr = null;
    defer res.deinit(testing.allocator);

    // Durable commit MUST succeed, record fulltext_catchup_errors, AND still fire commit listener!
    try testing.expect(res == .ok);
    try testing.expectEqual(@as(u64, 1), pe.fulltext_catchup_errors);
    try testing.expectEqual(@as(usize, 1), listener_calls);
}

test "PartitionEngine.discoverPartitionsBoundedAlloc skips all internal __* partitions and bounds count" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(8881);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "disc_part", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Write internal __catalog__, __raft__, __internal__ meta keys + 3 user partitions ("alpha", "beta", "gamma")
    {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        const k_cat = try storage_codec.encodeMetaKey(testing.allocator, "__catalog__", "schema_version");
        defer testing.allocator.free(k_cat);
        const k_raft = try storage_codec.encodeMetaKey(testing.allocator, "__raft__", "log_001");
        defer testing.allocator.free(k_raft);
        const k_int = try storage_codec.encodeMetaKey(testing.allocator, "__metrics__", "k1");
        defer testing.allocator.free(k_int);
        try wb.put(k_cat, "1");
        try wb.put(k_raft, "2");
        try wb.put(k_int, "3");
        _ = try lsm.applyWriteBatch(&wb, false);
    }

    const doc = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
    defer doc.deinit(testing.allocator);
    for ([_][]const u8{ "gamma", "alpha", "beta" }) |org| {
        const p_str = try std.fmt.allocPrint(testing.allocator, "/orgs/{s}/posts/p1", .{org});
        defer testing.allocator.free(p_str);
        const m_str = try std.fmt.allocPrint(testing.allocator, "m_{s}", .{org});
        defer testing.allocator.free(m_str);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = m_str, .op = .set, .path = try Path.parse(p_str), .payload = doc }, null)).deinit(testing.allocator);
    }

    // Full discovery returns sorted user partitions only
    const all = try pe.discoverPartitionsAlloc(testing.allocator, null);
    defer {
        for (all) |p| testing.allocator.free(p);
        testing.allocator.free(all);
    }
    try testing.expectEqual(@as(usize, 3), all.len);
    try testing.expectEqualStrings("alpha", all[0]);
    try testing.expectEqualStrings("beta", all[1]);
    try testing.expectEqualStrings("gamma", all[2]);

    // Bounded discovery stops at max_count = 2
    const bounded = try pe.discoverPartitionsBoundedAlloc(testing.allocator, 2);
    defer {
        for (bounded) |p| testing.allocator.free(p);
        testing.allocator.free(bounded);
    }
    try testing.expectEqual(@as(usize, 2), bounded.len);
    try testing.expectEqualStrings("alpha", bounded[0]);
    try testing.expectEqualStrings("beta", bounded[1]);
}

test "PartitionEngine.getRecordBorrowedWithCallback parity across MemTable, SSTable, delete, missing, and MVCC snapshots" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(8891);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "borrowed_rec_test", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const p1 = try Path.parse("/orgs/acme/posts/p1");
    const p_missing = try Path.parse("/orgs/acme/posts/missing");
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "amount", .value = .{ .int64 = 420 } },
        .{ .key = "title", .value = .{ .string = "hello borrowed" } },
    });
    defer doc1.deinit(testing.allocator);

    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = p1, .payload = doc1 }, null)).deinit(testing.allocator);
    const snap_live = try pe.openSnapshot();
    defer pe.releaseSnapshot(snap_live);

    const Capture = struct {
        alloc: Allocator,
        calls: usize = 0,
        cloned: ?RecordEnvelope = null,

        fn cb(self: *@This(), rec_opt: ?*const RecordEnvelope) anyerror!void {
            self.calls += 1;
            if (rec_opt) |rec| {
                self.cloned = try rec.clone(self.alloc);
            }
        }
    };

    // 1. Live record in MemTable (zero heap allocs for decode via stack FBA)
    {
        var stack_buf: [2048]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
        var cap = Capture{ .alloc = testing.allocator };
        defer if (cap.cloned) |r| r.deinit(testing.allocator);
        try pe.getRecordBorrowedWithCallback(fba.allocator(), "acme", p1, null, &cap, Capture.cb);
        try testing.expectEqual(@as(usize, 1), cap.calls);
        try testing.expect(cap.cloned != null);
        const owned = (try pe.getEnvelopeDirect("acme", p1, null)).?;
        defer owned.deinit(testing.allocator);
        try testing.expectEqual(owned.revision, cap.cloned.?.revision);
        try testing.expectEqual(owned.generation, cap.cloned.?.generation);
        try testing.expect(Value.eql(owned.payload, cap.cloned.?.payload));
    }

    // 2. Flush to SSTable and verify SSTable PinnedBlock zero-copy borrowed read
    try lsm.flush();
    {
        var stack_buf: [2048]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
        var cap = Capture{ .alloc = testing.allocator };
        defer if (cap.cloned) |r| r.deinit(testing.allocator);
        try pe.getRecordBorrowedWithCallback(fba.allocator(), "acme", p1, null, &cap, Capture.cb);
        try testing.expectEqual(@as(usize, 1), cap.calls);
        try testing.expect(cap.cloned != null);
        try testing.expect(Value.eql(doc1, cap.cloned.?.payload));
    }

    // 3. Missing record -> cb(ctx, null) called exactly once
    {
        var stack_buf: [2048]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
        var cap = Capture{ .alloc = testing.allocator };
        try pe.getRecordBorrowedWithCallback(fba.allocator(), "acme", p_missing, null, &cap, Capture.cb);
        try testing.expectEqual(@as(usize, 1), cap.calls);
        try testing.expect(cap.cloned == null);
    }

    // 4. Soft-deleted record -> cb(ctx, null) at latest, cb(ctx, &rec) at historical snapshot
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .delete, .path = p1, .payload = .null }, null)).deinit(testing.allocator);
    {
        var stack_buf: [2048]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
        var cap_latest = Capture{ .alloc = testing.allocator };
        try pe.getRecordBorrowedWithCallback(fba.allocator(), "acme", p1, null, &cap_latest, Capture.cb);
        try testing.expectEqual(@as(usize, 1), cap_latest.calls);
        try testing.expect(cap_latest.cloned == null);

        fba.reset();
        var cap_hist = Capture{ .alloc = testing.allocator };
        defer if (cap_hist.cloned) |r| r.deinit(testing.allocator);
        try pe.getRecordBorrowedWithCallback(fba.allocator(), "acme", p1, snap_live.seq, &cap_hist, Capture.cb);
        try testing.expectEqual(@as(usize, 1), cap_hist.calls);
        try testing.expect(cap_hist.cloned != null);
        try testing.expect(Value.eql(doc1, cap_hist.cloned.?.payload));
    }
}

test "PartitionEngine FailingAllocator OOM after putOwned in commitBatch, deleteSubtree, and stageSchemaHistorySnapshotAndPrune leaves zero double-frees and zero leaks" {
    const testing = std.testing;
    const p1 = try Path.parse("/orgs/acme/posts/p1");
    const p2 = try Path.parse("/orgs/acme/posts/p2");
    const prefix = try Path.parse("/orgs/acme/posts");

    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 100 } },
        .{ .key = "title", .value = .{ .string = "oom test doc 1" } },
    });
    defer doc1.deinit(testing.allocator);

    const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "score", .value = .{ .int64 = 200 } },
        .{ .key = "title", .value = .{ .string = "oom test doc 2" } },
    });
    defer doc2.deinit(testing.allocator);

    // 1. Exhaustive OOM injection across stageSchemaHistorySnapshotAndPrune (including after putOwned)
    {
        var rng = io_mod.Rng.init(11001);
        var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
        var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim_io.deinit();
        var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "oom_schema_hist", .{});
        defer lsm.close();
        var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
        defer boundaries.deinit();
        var schemas = SchemaRegistry.init(testing.allocator);
        defer schemas.deinit();
        var rls = RlsEngine.init(testing.allocator);
        defer rls.deinit();
        var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        try pe.recordSchemaSnapshotInMemory(1);
        try pe.recordSchemaSnapshotInMemory(2);

        const target_ver = PartitionEngine.max_schema_history_versions + 5;
        var fail_offset: usize = 0;
        var oom_hits: usize = 0;
        while (true) : (fail_offset += 1) {
            var failing = testing.FailingAllocator.init(testing.allocator, .{});
            var wb = WriteBatch.init(failing.allocator());
            defer {
                failing.fail_index = std.math.maxInt(usize);
                wb.deinit();
            }
            failing.fail_index = failing.alloc_index + fail_offset;
            const res = pe.stageSchemaHistorySnapshotAndPrune(&wb, target_ver, &.{});
            failing.fail_index = std.math.maxInt(usize);
            if (res) |_| {
                try testing.expect(wb.entries.items.len >= 3);
                break;
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                oom_hits += 1;
            }
        }
        try testing.expect(oom_hits >= 5);
    }

    // 2. Exhaustive OOM injection across mutate / commitBatch (including after wb.putOwned in commitBatch)
    {
        var fail_offset: usize = 0;
        var oom_hits: usize = 0;
        while (true) : (fail_offset += 1) {
            var failing = testing.FailingAllocator.init(testing.allocator, .{});
            var rng = io_mod.Rng.init(11002);
            var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
            var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
            defer sim_io.deinit();
            var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "oom_commit_batch", .{});
            defer lsm.close();
            var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
            defer boundaries.deinit();
            var schemas = SchemaRegistry.init(testing.allocator);
            defer schemas.deinit();
            var rls = RlsEngine.init(testing.allocator);
            defer rls.deinit();
            var pe = try PartitionEngine.init(failing.allocator(), &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
            defer {
                failing.fail_index = std.math.maxInt(usize);
                pe.deinit();
            }

            try pe.index_mgr.addIndex(.{
                .id = 1,
                .name = "posts_score",
                .collection_pattern = "/orgs/$orgId/posts/$postId",
                .kind = .scalar,
                .fields = &.{.{ .name = "score", .direction = .asc }},
                .state = .ready,
            });
            (try pe.mutate(.{ .client_id = "c1", .mutation_id = "setup_1", .op = .set, .path = p1, .payload = doc1 }, null)).deinit(failing.allocator());

            failing.fail_index = failing.alloc_index + fail_offset;
            const res = pe.mutate(.{ .client_id = "c1", .mutation_id = "m_oom", .op = .set, .path = p1, .payload = doc2 }, null);
            failing.fail_index = std.math.maxInt(usize);

            if (res) |outcome| {
                outcome.deinit(failing.allocator());
                try testing.expect(outcome == .ok);
                break;
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                oom_hits += 1;
            }
        }
        try testing.expect(oom_hits >= 10);
    }

    // 3. Exhaustive OOM injection across deleteSubtree (including after wb.putOwned AND after events.append)
    {
        var fail_offset: usize = 0;
        var oom_hits: usize = 0;
        while (true) : (fail_offset += 1) {
            var failing = testing.FailingAllocator.init(testing.allocator, .{});
            var rng = io_mod.Rng.init(11003);
            var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
            var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
            defer sim_io.deinit();
            var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "oom_delete_subtree", .{});
            defer lsm.close();
            var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
            defer boundaries.deinit();
            var schemas = SchemaRegistry.init(testing.allocator);
            defer schemas.deinit();
            var rls = RlsEngine.init(testing.allocator);
            defer rls.deinit();
            var pe = try PartitionEngine.init(failing.allocator(), &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
            defer {
                failing.fail_index = std.math.maxInt(usize);
                pe.deinit();
            }

            try pe.index_mgr.addIndex(.{
                .id = 1,
                .name = "posts_score",
                .collection_pattern = "/orgs/$orgId/posts/$postId",
                .kind = .scalar,
                .fields = &.{.{ .name = "score", .direction = .asc }},
                .state = .ready,
            });
            (try pe.mutate(.{ .client_id = "c1", .mutation_id = "setup_1", .op = .set, .path = p1, .payload = doc1 }, null)).deinit(failing.allocator());
            (try pe.mutate(.{ .client_id = "c1", .mutation_id = "setup_2", .op = .set, .path = p2, .payload = doc2 }, null)).deinit(failing.allocator());

            failing.fail_index = failing.alloc_index + fail_offset;
            const res = pe.deleteSubtree(prefix, "c1", "del_sub_oom", 0, null);
            failing.fail_index = std.math.maxInt(usize);

            if (res) |outcome| {
                outcome.deinit(failing.allocator());
                try testing.expect(outcome == .ok);
                break;
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                oom_hits += 1;
            }
        }
        try testing.expect(oom_hits >= 15);
    }
}

test "PartitionEngine collection_group array_contains index rejects non-array field with type_mismatch at write time" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(11009);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "cg_arr_type_mismatch", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    try boundaries.addRule("/orgs/$orgId/posts/$postId/comments/$commentId", "orgId", false, null, 0);
    var schemas = SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    try pe.index_mgr.addIndex(.{
        .id = 77,
        .name = "cg_comments_tags",
        .collection_pattern = "**/comments",
        .collection_group = true,
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .ready,
        .max_array_index_elements = 16,
    });

    const nested_path = try Path.parse("/orgs/acme/posts/p1/comments/c1");
    const bad_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "tags", .value = .{ .string = "x" } },
    });
    defer bad_doc.deinit(testing.allocator);

    // Must cleanly reject at write validation time with `.type_mismatch` (never reaching commitBatch or double-freeing)
    const bad_out = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m_bad",
        .op = .set,
        .path = nested_path,
        .payload = bad_doc,
    }, null);
    defer bad_out.deinit(testing.allocator);
    try testing.expect(bad_out == .err);
    try testing.expectEqual(ErrorCode.type_mismatch, bad_out.err);

    // Valid array document on the same collection_group path must succeed cleanly
    var ok_tags = [_]Value{ .{ .string = "zig" }, .{ .string = "db" } };
    const good_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "tags", .value = .{ .array = &ok_tags } },
    });
    defer good_doc.deinit(testing.allocator);

    const good_out = try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m_good",
        .op = .set,
        .path = nested_path,
        .payload = good_doc,
    }, null);
    defer good_out.deinit(testing.allocator);
    try testing.expect(good_out == .ok);
}
