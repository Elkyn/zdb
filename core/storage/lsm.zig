const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");
const compress_mod = @import("compress.zig");
const bloom_mod = @import("bloom.zig");
const wal_mod = @import("wal.zig");
const mem_mod = @import("memtable.zig");
const sst_mod = @import("sstable.zig");
const seg_mod = @import("segment_store.zig");
const man_mod = @import("manifest.zig");
const mvcc_mod = @import("mvcc.zig");
const comp_mod = @import("compaction.zig");

const Clock = io_mod.Clock;
const StorageIO = io_mod.StorageIO;
const StorageError = io_mod.StorageError;

pub const Wal = wal_mod.Wal;
pub const WriteBatch = wal_mod.WriteBatch;
pub const BatchEntry = wal_mod.BatchEntry;
pub const RangeDelete = wal_mod.RangeDelete;
pub const GroupCommitQueue = wal_mod.GroupCommitQueue;
pub const MemTable = mem_mod.MemTable;
pub const SstableBuilder = sst_mod.SstableBuilder;
pub const SstableReader = sst_mod.SstableReader;
pub const SegmentStore = seg_mod.SegmentStore;
pub const Manifest = man_mod.Manifest;
pub const SstableMeta = man_mod.SstableMeta;
pub const Snapshot = mvcc_mod.Snapshot;
pub const SnapshotRegistry = mvcc_mod.SnapshotRegistry;
pub const SnapshotIterator = mvcc_mod.SnapshotIterator;
pub const KvEntry = mvcc_mod.KvEntry;
pub const KvView = mvcc_mod.KvView;
pub const freeScanResults = mvcc_mod.freeScanResults;
pub const CompactionConfig = comp_mod.CompactionConfig;
pub const CompactionStepOutcome = comp_mod.CompactionStepOutcome;
pub const CompactionStepStatus = comp_mod.CompactionStepStatus;
pub const CompactionThrottler = comp_mod.CompactionThrottler;

pub const LsmError = StorageError || wal_mod.WalError || sst_mod.SstableError || man_mod.ManifestError || error{
    WriteStall,
    EnginePoisoned,
};

pub const LsmConfig = struct {
    max_memtable_bytes: usize = mem_mod.default_max_memtable_bytes,
    wal_segment_bytes: u64 = wal_mod.default_max_segment_bytes,
    wal_max_frame_bytes: u32 = wal_mod.default_max_frame_bytes,
    sstable_block_bytes: usize = sst_mod.default_block_bytes,
    sstable_target_file_bytes: u64 = 4 * 1024 * 1024,
    bloom_bits_per_key: u8 = bloom_mod.default_bits_per_key,
    l0_compaction_trigger: usize = 4,
    l0_stall_count: usize = 12,
    l1_max_bytes: u64 = 16 * 1024 * 1024,
    level_size_multiplier: u64 = 10,
    pending_compaction_bytes_limit: u64 = 64 * 1024 * 1024,
    compaction_bytes_per_sec: u64 = 0,
    auto_compact_on_flush: bool = true,
    rng_seed: u64 = 0x5A44425F4C534D,

    pub fn compactionConfig(self: LsmConfig) CompactionConfig {
        return .{
            .l0_compaction_trigger = self.l0_compaction_trigger,
            .l0_stall_count = self.l0_stall_count,
            .l1_max_bytes = self.l1_max_bytes,
            .level_size_multiplier = self.level_size_multiplier,
            .sstable_target_file_bytes = self.sstable_target_file_bytes,
            .sstable_block_bytes = self.sstable_block_bytes,
            .bloom_bits_per_key = self.bloom_bits_per_key,
            .pending_compaction_bytes_limit = self.pending_compaction_bytes_limit,
            .compaction_bytes_per_sec = self.compaction_bytes_per_sec,
        };
    }
};

pub const LsmStats = struct {
    current_seq: u64,
    database_epoch: u64,
    logical_bytes_written: u64,
    physical_bytes_written: u64,
    write_amplification: f64,
    storage_bytes: u64,
    l0_count: usize,
    total_sst_count: usize,
    pending_compaction_bytes: u64,
    active_memtable_bytes: usize,
    imm_memtable_count: usize,
    active_snapshots: usize,
    write_stall_active: bool,
};

pub const Checkpoint = struct {
    database_epoch: u64,
    seq: u64,
    manifest_bytes: []u8,
    segment_paths: [][]u8,

    pub fn deinit(self: Checkpoint, allocator: Allocator) void {
        allocator.free(self.manifest_bytes);
        for (self.segment_paths) |p| allocator.free(p);
        allocator.free(self.segment_paths);
    }
};

const MemSlot = struct {
    mem: *MemTable,
    wal_min_seg: u64,
    max_seq: u64 = 0,
};

/// Unified LSM-Tree + WAL + MVCC storage engine over injected `StorageIO` and `Clock`.
pub const LsmEngine = struct {
    allocator: Allocator,
    io: StorageIO,
    clock: Clock,
    dir: []u8,
    config: LsmConfig,

    store: SegmentStore,
    manifest: Manifest,
    wal: Wal,
    mvcc: SnapshotRegistry,
    throttler: CompactionThrottler = .{},

    active_mem: MemSlot,
    imm_mems: std.ArrayList(MemSlot) = .empty,
    readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty,

    next_seq: u64 = 1,
    mem_seed_counter: u64 = 1,
    logical_bytes_written: u64 = 0,
    sst_bytes_written: u64 = 0,
    poisoned: bool = false,

    pub fn open(
        allocator: Allocator,
        io: StorageIO,
        clock: Clock,
        dir: []const u8,
        config: LsmConfig,
    ) anyerror!LsmEngine {
        try io.mkdirAll(dir);
        var transferred = false;
        const dir_dup = try allocator.dupe(u8, dir);
        errdefer if (!transferred) allocator.free(dir_dup);

        var store = try SegmentStore.init(allocator, io, dir);
        errdefer if (!transferred) store.deinit();

        var manifest = try Manifest.loadOrCreate(allocator, io, dir);
        errdefer if (!transferred) manifest.deinit();

        const wal_dir = try std.fmt.allocPrint(allocator, "{s}/wal", .{dir});
        defer allocator.free(wal_dir);
        var wal = try Wal.open(allocator, io, wal_dir, .{
            .max_segment_bytes = config.wal_segment_bytes,
            .max_frame_bytes = config.wal_max_frame_bytes,
            .min_segment_id = manifest.wal_min_segment,
        });
        errdefer if (!transferred) wal.close();

        var readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty;
        errdefer if (!transferred) {
            var vit = readers.valueIterator();
            while (vit.next()) |r| r.*.close();
            readers.deinit(allocator);
        };

        // Open all SSTables registered in Manifest
        var live_ids: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer live_ids.deinit(allocator);
        for (manifest.levels) |lvl| {
            for (lvl.items) |meta| {
                const path = try store.sstPath(allocator, meta.id);
                defer allocator.free(path);
                const r = try SstableReader.open(allocator, io, path);
                try readers.put(allocator, meta.id, r);
                try live_ids.put(allocator, meta.id, {});
            }
        }

        // Clean up any orphaned SST files left behind by an incomplete flush/compaction before crash
        const disk_ssts = try store.listSstFiles(allocator);
        defer allocator.free(disk_ssts);
        for (disk_ssts) |id| {
            if (!live_ids.contains(id)) {
                store.removeSst(id) catch {};
            }
        }

        const active_mem_ptr = try MemTable.create(allocator, config.max_memtable_bytes, config.rng_seed);
        errdefer if (!transferred) active_mem_ptr.destroy();

        var engine = LsmEngine{
            .allocator = allocator,
            .io = io,
            .clock = clock,
            .dir = dir_dup,
            .config = config,
            .store = store,
            .manifest = manifest,
            .wal = wal,
            .mvcc = SnapshotRegistry.init(allocator),
            .readers = readers,
            .active_mem = .{
                .mem = active_mem_ptr,
                .wal_min_seg = wal.active_segment_id,
                .max_seq = if (manifest.next_seq > 0) manifest.next_seq - 1 else 0,
            },
            .next_seq = manifest.next_seq,
        };
        transferred = true;
        errdefer engine.close();

        // Replay WAL frames >= manifest.next_seq
        const ReplayCtx = struct {
            eng: *LsmEngine,
        };
        var rctx = ReplayCtx{ .eng = &engine };
        const max_wal_seq = try engine.wal.recoverAndReplay(engine.manifest.wal_min_segment, &rctx, struct {
            fn onFrame(ctx: *ReplayCtx, seq: u64, payload: []const u8) anyerror!void {
                if (seq < ctx.eng.manifest.next_seq) return;
                const dec = try wal_mod.decodeBatchPayload(ctx.eng.allocator, payload);
                defer dec.deinit(ctx.eng.allocator);

                for (dec.range_deletes) |rd| {
                    try ctx.eng.active_mem.mem.addRangeTombstone(rd.start_key, rd.end_key, seq);
                }
                for (dec.entries) |e| {
                    const kind: mem_mod.ValueKind = if (e.is_tombstone) .tombstone else .put;
                    try ctx.eng.active_mem.mem.put(e.key, seq, kind, e.value);
                }
                if (seq > ctx.eng.active_mem.max_seq) ctx.eng.active_mem.max_seq = seq;
                if (seq >= ctx.eng.next_seq) ctx.eng.next_seq = seq + 1;
            }
        }.onFrame);

        if (max_wal_seq >= engine.next_seq) {
            engine.next_seq = max_wal_seq + 1;
        }

        return engine;
    }

    pub fn close(self: *LsmEngine) void {
        self.active_mem.mem.destroy();
        for (self.imm_mems.items) |slot| slot.mem.destroy();
        self.imm_mems.deinit(self.allocator);

        var vit = self.readers.valueIterator();
        while (vit.next()) |r| r.*.close();
        self.readers.deinit(self.allocator);

        self.mvcc.deinit();
        self.wal.close();
        self.manifest.deinit();
        self.store.deinit();
        self.allocator.free(self.dir);
    }

    fn allocNewMemTable(self: *LsmEngine) Allocator.Error!*MemTable {
        self.mem_seed_counter +%= 1;
        return MemTable.create(self.allocator, self.config.max_memtable_bytes, self.config.rng_seed ^ self.mem_seed_counter);
    }

    fn rotateActiveMem(self: *LsmEngine) Allocator.Error!void {
        if (self.active_mem.mem.isEmpty()) {
            self.active_mem.wal_min_seg = self.wal.active_segment_id;
            return;
        }
        try self.imm_mems.ensureUnusedCapacity(self.allocator, 1);
        const next_mem = try self.allocNewMemTable();
        self.active_mem.mem.freeze();
        self.imm_mems.appendAssumeCapacity(self.active_mem);
        self.active_mem = .{
            .mem = next_mem,
            .wal_min_seg = self.wal.active_segment_id,
            .max_seq = self.next_seq - 1,
        };
    }

    fn flushOneImm(self: *LsmEngine) LsmError!void {
        if (self.imm_mems.items.len == 0) return;
        const slot = self.imm_mems.items[0];
        if (slot.mem.isEmpty()) {
            slot.mem.destroy();
            _ = self.imm_mems.orderedRemove(0);
            return;
        }

        const saved_next_sst_id = self.manifest.next_sst_id;
        var committed = false;
        errdefer if (!committed) {
            self.manifest.next_sst_id = saved_next_sst_id;
        };

        const sst_id = self.manifest.allocSstId();
        const sst_path = try self.store.sstPath(self.allocator, sst_id);
        defer self.allocator.free(sst_path);

        var builder = try SstableBuilder.init(self.allocator, self.io, sst_path, .{
            .block_bytes = self.config.sstable_block_bytes,
            .bloom_bits_per_key = self.config.bloom_bits_per_key,
        });
        defer builder.deinit();

        var it = slot.mem.iterator();
        while (it.next()) |entry| {
            try builder.addEntry(entry);
        }
        for (slot.mem.range_tombstones.items) |rt| {
            try builder.addRangeTombstone(rt);
        }

        const sst_stats = try builder.finish();
        defer sst_stats.deinit(self.allocator);

        const reader = try SstableReader.open(self.allocator, self.io, sst_path);
        errdefer if (!committed) {
            reader.close();
            self.store.removeSst(sst_id) catch {};
        };

        const meta = SstableMeta{
            .id = sst_id,
            .level = 0,
            .file_size = sst_stats.file_size,
            .entry_count = sst_stats.entry_count,
            .min_seq = sst_stats.min_seq,
            .max_seq = sst_stats.max_seq,
            .min_key = try self.allocator.dupe(u8, sst_stats.min_key),
            .max_key = try self.allocator.dupe(u8, sst_stats.max_key),
            .has_unbounded_range_del = sst_stats.has_unbounded_range_del,
        };
        errdefer if (!committed) meta.deinit(self.allocator);

        // Pre-reserve capacity so post-save commit cannot fail
        try self.readers.ensureUnusedCapacity(self.allocator, 1);
        try self.manifest.levels[0].ensureUnusedCapacity(self.allocator, 1);

        // Compute new WAL watermark & flushed next_seq across remaining unflushed memtables
        const new_next_seq = @max(self.manifest.next_seq, slot.max_seq + 1);
        var min_wal_seg = self.active_mem.wal_min_seg;
        for (self.imm_mems.items[1..]) |rem| {
            if (rem.wal_min_seg < min_wal_seg) min_wal_seg = rem.wal_min_seg;
        }
        const new_wal_min_seg = @max(self.manifest.wal_min_segment, min_wal_seg);

        // Persist staged Manifest BEFORE mutating live manifest / readers / imm_mems
        var staged = Manifest{
            .allocator = self.allocator,
            .io = self.manifest.io,
            .base_dir = self.manifest.base_dir,
            .database_epoch = self.manifest.database_epoch,
            .next_seq = new_next_seq,
            .wal_min_segment = new_wal_min_seg,
            .next_sst_id = self.manifest.next_sst_id,
        };
        defer {
            for (&staged.levels) |*lvl| lvl.deinit(self.allocator);
        }
        for (self.manifest.levels, 0..) |lvl, li| {
            try staged.levels[li].appendSlice(self.allocator, lvl.items);
        }
        try staged.levels[0].append(self.allocator, meta);

        try staged.save();
        committed = true;

        // Manifest is durable on disk; commit in-memory state infallibly
        self.sst_bytes_written += sst_stats.file_size;
        self.readers.putAssumeCapacity(sst_id, reader);
        self.manifest.levels[0].appendAssumeCapacity(meta);
        self.manifest.next_seq = new_next_seq;
        self.manifest.wal_min_segment = new_wal_min_seg;

        slot.mem.destroy();
        _ = self.imm_mems.orderedRemove(0);
        self.wal.deleteSegmentsBefore(self.manifest.wal_min_segment) catch {};
    }

    /// Atomically applies a batch of point entries and range deletes to WAL + MemTable.
    /// Assigns and returns the committed sequence number `seq`.
    /// Propagates `WriteStall` and `NoSpaceLeft` cleanly without partial commits.
    pub fn applyBatch(
        self: *LsmEngine,
        entries: []const BatchEntry,
        range_deletes: []const RangeDelete,
        sync: bool,
    ) anyerror!u64 {
        if (self.poisoned) return error.EnginePoisoned;
        const comp_cfg = self.config.compactionConfig();
        if (comp_mod.isWriteStalled(&self.manifest, comp_cfg)) {
            if (self.config.auto_compact_on_flush) {
                const res = try self.compactStep();
                if (res.status == .throttled or comp_mod.isWriteStalled(&self.manifest, comp_cfg)) {
                    return error.WriteStall;
                }
            } else {
                return error.WriteStall;
            }
        }

        if (self.active_mem.mem.isFull()) {
            try self.rotateActiveMem();
            while (self.imm_mems.items.len > 0) {
                try self.flushOneImm();
            }
            if (self.config.auto_compact_on_flush and self.manifest.levels[0].items.len >= self.config.l0_compaction_trigger) {
                _ = try self.compactStep();
            }
        }

        // Pre-reserve range tombstone array capacity BEFORE WAL append
        if (range_deletes.len > 0) {
            try self.active_mem.mem.range_tombstones.ensureUnusedCapacity(
                self.active_mem.mem.arena.allocator(),
                range_deletes.len,
            );
        }

        const payload = try wal_mod.encodeBatchPayload(self.allocator, entries, range_deletes);
        defer self.allocator.free(payload);

        const seq = self.next_seq;
        try self.wal.appendFrame(seq, payload, sync);

        // Once the frame is durable in WAL, advance `next_seq` immediately so `seq` can NEVER be reused,
        // and fail-stop (poison engine) if in-memory publication subsequently fails (e.g. OOM), forcing
        // clean WAL replay on reopen instead of serving inconsistent state.
        self.next_seq = seq + 1;
        errdefer self.poisoned = true;

        for (range_deletes) |rd| {
            try self.active_mem.mem.addRangeTombstone(rd.start_key, rd.end_key, seq);
            self.logical_bytes_written += rd.start_key.len + rd.end_key.len;
        }
        for (entries) |e| {
            const kind: mem_mod.ValueKind = if (e.is_tombstone) .tombstone else .put;
            try self.active_mem.mem.put(e.key, seq, kind, e.value);
            self.logical_bytes_written += e.key.len + (if (e.is_tombstone) 0 else e.value.len);
        }

        self.active_mem.max_seq = seq;
        return seq;
    }

    pub fn applyWriteBatch(self: *LsmEngine, batch: *const WriteBatch, sync: bool) anyerror!u64 {
        const entries = try self.allocator.alloc(BatchEntry, batch.entries.items.len);
        defer self.allocator.free(entries);
        for (batch.entries.items, 0..) |e, i| {
            entries[i] = .{
                .key = e.key,
                .value = e.value,
                .is_tombstone = e.is_tombstone,
            };
        }

        const rds = try self.allocator.alloc(RangeDelete, batch.range_deletes.items.len);
        defer self.allocator.free(rds);
        for (batch.range_deletes.items, 0..) |rd, i| {
            rds[i] = .{
                .start_key = rd.start_key,
                .end_key = rd.end_key,
            };
        }

        return self.applyBatch(entries, rds, sync);
    }

    /// Point lookup at `snapshot_seq` (or latest committed seq if `null`).
    /// Caller owns returned slice and must free it with `self.allocator.free(...)`.
    pub fn get(self: *const LsmEngine, key: []const u8, snapshot_seq: ?u64) LsmError!?[]u8 {
        return self.getWithAllocator(self.allocator, key, snapshot_seq);
    }

    pub fn getWithAllocator(
        self: *const LsmEngine,
        out_allocator: Allocator,
        key: []const u8,
        snapshot_seq: ?u64,
    ) LsmError!?[]u8 {
        if (self.poisoned) return error.EnginePoisoned;
        const snap = snapshot_seq orelse (self.next_seq - 1);
        if (snap == 0) return null;

        // 1. Active MemTable
        switch (self.active_mem.mem.get(key, snap)) {
            .found => |f| return try out_allocator.dupe(u8, f.value),
            .deleted => return null,
            .not_found => {},
        }

        // 2. Immutable MemTables (newest to oldest)
        var i: usize = self.imm_mems.items.len;
        while (i > 0) {
            i -= 1;
            switch (self.imm_mems.items[i].mem.get(key, snap)) {
                .found => |f| return try out_allocator.dupe(u8, f.value),
                .deleted => return null,
                .not_found => {},
            }
        }

        // 3. L0 SSTables (newest to oldest)
        const l0 = self.manifest.levels[0].items;
        var l0_i: usize = l0.len;
        while (l0_i > 0) {
            l0_i -= 1;
            const meta = l0[l0_i];
            if (!meta.overlapsRange(key, key, false)) continue;
            const reader = self.readers.get(meta.id) orelse return error.CorruptSstable;
            const res = try reader.get(key, snap, out_allocator);
            switch (res) {
                .found => |f| return f.value,
                .deleted => return null,
                .not_found => {},
            }
        }

        // 4. L1..Ln SSTables
        for (self.manifest.levels[1..]) |lvl| {
            for (lvl.items) |meta| {
                if (!meta.overlapsRange(key, key, false)) continue;
                const reader = self.readers.get(meta.id) orelse return error.CorruptSstable;
                const res = try reader.get(key, snap, out_allocator);
                switch (res) {
                    .found => |f| return f.value,
                    .deleted => return null,
                    .not_found => {},
                }
            }
        }

        return null;
    }

    /// Opens a streaming MVCC iterator over `[start_key, end_key)` at `snapshot_seq`.
    pub fn iterator(
        self: *const LsmEngine,
        start_key: []const u8,
        end_key: []const u8,
        snapshot_seq: ?u64,
    ) LsmError!SnapshotIterator {
        if (self.poisoned) return error.EnginePoisoned;
        const snap = snapshot_seq orelse (self.next_seq - 1);

        var mems: std.ArrayList(*const MemTable) = .empty;
        defer mems.deinit(self.allocator);
        try mems.append(self.allocator, self.active_mem.mem);
        var mi: usize = self.imm_mems.items.len;
        while (mi > 0) {
            mi -= 1;
            try mems.append(self.allocator, self.imm_mems.items[mi].mem);
        }

        var ssts: std.ArrayList(*const SstableReader) = .empty;
        defer ssts.deinit(self.allocator);

        // L0 newest to oldest
        const l0 = self.manifest.levels[0].items;
        var l0_i: usize = l0.len;
        while (l0_i > 0) {
            l0_i -= 1;
            const meta = l0[l0_i];
            if (overlapsScan(meta, start_key, end_key)) {
                const r = self.readers.get(meta.id) orelse return error.CorruptSstable;
                try ssts.append(self.allocator, r);
            }
        }
        // L1..Ln
        for (self.manifest.levels[1..]) |lvl| {
            for (lvl.items) |meta| {
                if (overlapsScan(meta, start_key, end_key)) {
                    const r = self.readers.get(meta.id) orelse return error.CorruptSstable;
                    try ssts.append(self.allocator, r);
                }
            }
        }

        return SnapshotIterator.init(self.allocator, snap, start_key, end_key, mems.items, ssts.items);
    }

    fn overlapsScan(meta: SstableMeta, start_key: []const u8, end_key: []const u8) bool {
        return meta.overlapsRange(start_key, end_key, end_key.len == 0);
    }

    /// Scans all live keys in `[start_key, end_key)` at `snapshot_seq` (or latest if `null`).
    pub fn scan(
        self: *const LsmEngine,
        start_key: []const u8,
        end_key: []const u8,
        snapshot_seq: ?u64,
        out_allocator: Allocator,
    ) LsmError![]KvEntry {
        var it = try self.iterator(start_key, end_key, snapshot_seq);
        defer it.deinit();

        var out: std.ArrayList(KvEntry) = .empty;
        errdefer {
            for (out.items) |e| e.deinit(out_allocator);
            out.deinit(out_allocator);
        }

        while (try it.next()) |view| {
            const k = try out_allocator.dupe(u8, view.key);
            errdefer out_allocator.free(k);
            const v = try out_allocator.dupe(u8, view.value);
            try out.append(out_allocator, .{ .key = k, .value = v });
        }
        return out.toOwnedSlice(out_allocator);
    }

    pub fn openSnapshot(self: *LsmEngine) Allocator.Error!Snapshot {
        return self.mvcc.openSnapshot(self.next_seq - 1);
    }

    pub fn releaseSnapshot(self: *LsmEngine, snap: Snapshot) void {
        self.mvcc.releaseSnapshot(snap);
    }

    /// Flushes active and immutable MemTables to L0 SSTables and persists Manifest atomically.
    pub fn flush(self: *LsmEngine) anyerror!void {
        if (self.poisoned) return error.EnginePoisoned;
        try self.wal.syncActive();
        try self.rotateActiveMem();
        while (self.imm_mems.items.len > 0) {
            try self.flushOneImm();
        }
        if (self.config.auto_compact_on_flush and self.manifest.levels[0].items.len >= self.config.l0_compaction_trigger) {
            _ = try self.compactStep();
        }
    }

    pub fn compactStep(self: *LsmEngine) anyerror!CompactionStepOutcome {
        if (self.poisoned) return error.EnginePoisoned;
        const res = try comp_mod.runCompactionStep(
            self.allocator,
            self.io,
            self.clock,
            &self.store,
            &self.manifest,
            &self.readers,
            &self.mvcc,
            self.next_seq - 1,
            self.config.compactionConfig(),
            &self.throttler,
        );
        self.sst_bytes_written += res.bytes_written;
        return res;
    }

    /// Creates a consistent MVCC checkpoint (flushing active memtable to immutable SSTables)
    /// returning the serialized Manifest and list of live SSTable relative paths for backup/archive.
    pub fn createCheckpoint(self: *LsmEngine, out_allocator: Allocator) anyerror!Checkpoint {
        if (self.poisoned) return error.EnginePoisoned;
        const snap = try self.openSnapshot();
        defer self.releaseSnapshot(snap);

        try self.flush();

        const manifest_bytes = try self.manifest.encodeBytes(out_allocator);
        errdefer out_allocator.free(manifest_bytes);

        var paths: std.ArrayList([]u8) = .empty;
        errdefer {
            for (paths.items) |p| out_allocator.free(p);
            paths.deinit(out_allocator);
        }

        for (self.manifest.levels) |lvl| {
            for (lvl.items) |meta| {
                const rel = try std.fmt.allocPrint(out_allocator, "sst/sst_{d:0>8}.sst", .{meta.id});
                try paths.append(out_allocator, rel);
            }
        }

        return .{
            .database_epoch = self.manifest.database_epoch,
            .seq = snap.seq,
            .manifest_bytes = manifest_bytes,
            .segment_paths = try paths.toOwnedSlice(out_allocator),
        };
    }

    pub fn bumpDatabaseEpoch(self: *LsmEngine) LsmError!u64 {
        const prev = self.manifest.database_epoch;
        self.manifest.database_epoch = prev + 1;
        self.manifest.save() catch |err| {
            self.manifest.database_epoch = prev;
            return err;
        };
        return self.manifest.database_epoch;
    }

    pub fn stats(self: *const LsmEngine) LsmStats {
        const comp_cfg = self.config.compactionConfig();
        const physical = self.wal.bytes_written + self.sst_bytes_written;
        const wa: f64 = if (self.logical_bytes_written == 0)
            1.0
        else
            @as(f64, @floatFromInt(physical)) / @as(f64, @floatFromInt(self.logical_bytes_written));

        var total_ssts: usize = 0;
        for (self.manifest.levels) |lvl| total_ssts += lvl.items.len;

        return .{
            .current_seq = self.next_seq - 1,
            .database_epoch = self.manifest.database_epoch,
            .logical_bytes_written = self.logical_bytes_written,
            .physical_bytes_written = physical,
            .write_amplification = wa,
            .storage_bytes = self.manifest.totalStorageBytes(),
            .l0_count = self.manifest.levels[0].items.len,
            .total_sst_count = total_ssts,
            .pending_compaction_bytes = comp_mod.estimatePendingCompactionBytes(&self.manifest, comp_cfg),
            .active_memtable_bytes = self.active_mem.mem.approx_bytes,
            .imm_memtable_count = self.imm_mems.items.len,
            .active_snapshots = self.mvcc.activeCount(),
            .write_stall_active = comp_mod.isWriteStalled(&self.manifest, comp_cfg),
        };
    }
};

test "LsmEngine lifecycle, WriteBatch, MVCC snapshots, flush, compaction, checkpoint, and write-stall" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(555);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "zdb_data", .{
        .max_memtable_bytes = 512,
        .l0_compaction_trigger = 3,
        .l0_stall_count = 6,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    // Atomic WriteBatch across families
    var wb = WriteBatch.init(testing.allocator);
    defer wb.deinit();
    try wb.put("\x01acme\x00\x00/p1\x00\x00", "rec-1");
    try wb.put("\x02acme\x00\x00\x00\x00\x00\x01/p1\x00\x00", "");
    const seq1 = try db.applyWriteBatch(&wb, true);
    try testing.expectEqual(@as(u64, 1), seq1);

    const snap1 = try db.openSnapshot();

    // Overwrite and range delete in seq 2
    const seq2 = try db.applyBatch(&.{
        .{ .key = "\x01acme\x00\x00/p1\x00\x00", .value = "rec-1-v2" },
    }, &.{}, true);
    try testing.expectEqual(@as(u64, 2), seq2);

    // Snapshot 1 still sees rec-1
    {
        const v_old = (try db.get("\x01acme\x00\x00/p1\x00\x00", snap1.seq)).?;
        defer testing.allocator.free(v_old);
        try testing.expectEqualStrings("rec-1", v_old);

        const v_new = (try db.get("\x01acme\x00\x00/p1\x00\x00", null)).?;
        defer testing.allocator.free(v_new);
        try testing.expectEqualStrings("rec-1-v2", v_new);
    }
    db.releaseSnapshot(snap1);

    // Force L0 flushes until WriteStall triggers
    var stalled = false;
    for (0..12) |i| {
        var kbuf: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
        _ = db.applyBatch(&.{.{ .key = k, .value = "payload-value" }}, &.{}, true) catch |err| switch (err) {
            error.WriteStall => {
                stalled = true;
                break;
            },
            else => return err,
        };
        try db.flush();
    }
    try testing.expect(stalled);
    try testing.expect(db.stats().write_stall_active);

    // Run compaction to clear L0 stall
    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
    try testing.expect(!db.stats().write_stall_active);

    // Create checkpoint
    const cp = try db.createCheckpoint(testing.allocator);
    defer cp.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), cp.database_epoch);
    try testing.expect(cp.segment_paths.len >= 1);
}

test "LsmEngine persists and recovers on PosixStorageIO with RealClock" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clock = io_mod.RealClock.init(testing.io);

    {
        var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clock.clock(), "posix_db", .{
            .max_memtable_bytes = 256,
        });
        defer db.close();

        _ = try db.applyBatch(&.{
            .{ .key = "a", .value = "1" },
            .{ .key = "b", .value = "2" },
        }, &.{}, true);
        try db.flush();
        _ = try db.applyBatch(&.{
            .{ .key = "c", .value = "3" },
        }, &.{}, true);
    }

    var db2 = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clock.clock(), "posix_db", .{
        .max_memtable_bytes = 256,
    });
    defer db2.close();

    const scan_res = try db2.scan("", "", null, testing.allocator);
    defer freeScanResults(testing.allocator, scan_res);
    try testing.expectEqual(@as(usize, 3), scan_res.len);
    try testing.expectEqualStrings("1", scan_res[0].value);
    try testing.expectEqualStrings("2", scan_res[1].value);
    try testing.expectEqualStrings("3", scan_res[2].value);
}

test "LsmEngine flushOneImm rolls back cleanly on ENOSPC during manifest.save() and recovers without leaks" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(909);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    {
        var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "flush_enospc", .{
            .max_memtable_bytes = 4096,
        });
        defer db.close();

        _ = try db.applyBatch(&.{
            .{ .key = "alpha", .value = "val-alpha-0123456789" },
            .{ .key = "beta", .value = "val-beta-0123456789" },
        }, &.{}, true);

        const base_bytes = sim.totalBytesUsed();
        // SSTable is ~200 bytes; MANIFEST.tmp adds ~110 bytes on top.
        // Setting quota = base_bytes + 240 allows SSTable write to finish, then triggers NoSpaceLeft on MANIFEST.tmp!
        sim.faults.enospc_after_bytes = base_bytes + 240;
        try testing.expectError(error.NoSpaceLeft, db.flush());

        // Clear ENOSPC: immutable memtable and data must remain intact and readable, with 0 SSTables in manifest/readers
        sim.faults.enospc_after_bytes = null;
        try testing.expectEqual(@as(usize, 0), db.manifest.levels[0].items.len);
        try testing.expectEqual(@as(usize, 0), db.readers.count());
        try testing.expectEqual(@as(usize, 1), db.imm_mems.items.len);

        const v_alpha = (try db.get("alpha", null)).?;
        defer testing.allocator.free(v_alpha);
        try testing.expectEqualStrings("val-alpha-0123456789", v_alpha);
    }

    // Reopen recovers from WAL cleanly, cleans up any unreferenced SSTable, and flushes cleanly
    var db2 = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "flush_enospc", .{
        .max_memtable_bytes = 4096,
    });
    defer db2.close();

    try db2.flush();
    try testing.expectEqual(@as(usize, 1), db2.manifest.levels[0].items.len);
    const v_beta = (try db2.get("beta", null)).?;
    defer testing.allocator.free(v_beta);
    try testing.expectEqualStrings("val-beta-0123456789", v_beta);
}
