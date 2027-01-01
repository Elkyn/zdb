const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");
const compress_mod = @import("compress.zig");
const bloom_mod = @import("bloom.zig");
const block_cache_mod = @import("block_cache.zig");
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
const FileHandle = io_mod.FileHandle;
const OpenFlags = io_mod.OpenFlags;
const SyncMutex = block_cache_mod.SyncMutex;
const SyncRwLock = block_cache_mod.SyncRwLock;
const SyncCond = block_cache_mod.SyncCond;
const can_use_threads = block_cache_mod.can_use_threads;

pub const BlockCache = block_cache_mod.BlockCache;
pub const BlockCacheStats = block_cache_mod.BlockCacheStats;
pub const Wal = wal_mod.Wal;
pub const WalFlushTicket = wal_mod.WalFlushTicket;
pub const DetachedWalFlush = wal_mod.DetachedWalFlush;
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
    /// Shared global SLRU SSTable block cache budget in bytes (default 32 MiB).
    block_cache_bytes: usize = block_cache_mod.default_max_bytes,
    /// Opt-in concurrent leader-follower WAL group commit (default false for deterministic DST).
    enable_group_commit: bool = false,
    /// Opt-in asynchronous background memtable flush and L0->L1 compaction (default false for deterministic DST).
    background_compaction: bool = false,
    /// Backpressure threshold on queued immutable memtables when `background_compaction` is enabled.
    max_immutable_memtables: usize = 4,
    /// When false, skips the extra per-commit `fsync(wal_durable.meta)` and uses single-`fdatasync`
    /// in-stream CRC32C + `frame_flag_synced` durability (parity with Postgres/Redis/RocksDB).
    wal_sync_durable_meta_per_commit: bool = true,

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
    block_cache_hits: u64 = 0,
    block_cache_misses: u64 = 0,
    block_cache_evictions: u64 = 0,
    block_cache_bytes: usize = 0,
    group_commit_batches: u64 = 0,
    group_commit_fsyncs: u64 = 0,
    group_commit_max_group_size: u64 = 0,
    bg_flushes_completed: u64 = 0,
    bg_compactions_completed: u64 = 0,
};

pub const Checkpoint = struct {
    database_epoch: u64,
    seq: u64,
    manifest_bytes: []u8,
    segment_paths: [][]u8,
    pinned_readers: []*SstableReader = &.{},
    ts_ns: i64 = 0,
    wal_min_segment: u64 = 1,

    pub fn deinit(self: Checkpoint, allocator: Allocator) void {
        allocator.free(self.manifest_bytes);
        for (self.segment_paths) |p| allocator.free(p);
        allocator.free(self.segment_paths);
        for (self.pinned_readers) |r| r.release();
        if (self.pinned_readers.len > 0) allocator.free(self.pinned_readers);
    }
};

const MemSlot = struct {
    mem: *MemTable,
    wal_min_seg: u64,
    max_seq: u64 = 0,
    required_durable_seq: u64 = 0,
};

const CommitWaiter = struct {
    entries: []const BatchEntry,
    range_deletes: []const RangeDelete,
    payload: []const u8,
    durable_flag: bool,
    fsync_now: bool,
    assigned_seq: u64 = 0,
    done: bool = false,
    err: ?anyerror = null,
    cond: SyncCond = .init,
    next: ?*CommitWaiter = null,
};

/// Heap-allocated concurrency, I/O synchronization, group-commit, background-worker,
/// and global BlockCache state for `LsmEngine` (stable address across value moves and `*const` reads).
const LsmSync = struct {
    allocator: Allocator,
    raw_io: StorageIO,
    io_rwlock: SyncRwLock = .init,
    block_cache: *BlockCache,

    /// Protects in-memory LSM state (`active_mem`, `imm_mems`, `manifest`, `readers`, `next_seq`).
    /// NEVER held across WAL `fsync` or SSTable disk I/O!
    rwlock: SyncRwLock align(std.atomic.cache_line) = .init,
    /// Serializes foreground writers & WAL appends (acquired outside `rwlock`).
    write_mutex: SyncMutex align(std.atomic.cache_line) = .init,
    /// Serializes SSTable flush, compaction, and `MANIFEST.tmp` saves.
    bg_work_mutex: SyncMutex = .init,
    /// Protects `SnapshotRegistry`.
    mvcc_mutex: SyncMutex = .init,

    /// Leader-follower group commit queue state (leaf lock).
    gc_mutex: SyncMutex align(std.atomic.cache_line) = .init,
    gc_head: ?*CommitWaiter = null,
    gc_tail: ?*CommitWaiter = null,
    gc_leader_active: bool = false,

    /// Background flush/compaction worker signaling and backpressure.
    bg_signal_mutex: SyncMutex = .init,
    bg_cond: SyncCond = .init,
    backpressure_cond: SyncCond = .init,
    bg_stopping: bool = false,
    bg_stopping_atomic: std.atomic.Value(bool) = .init(false),
    bg_work_pending: bool = false,
    bg_last_err: ?anyerror = null,
    bg_thread: if (can_use_threads) ?std.Thread else void = if (can_use_threads) null else {},

    /// Pipelined 2-phase WAL durability visibility & flush-barrier state.
    wal_pipeline_inflight: std.atomic.Value(usize) = .init(0),
    wal_max_detached_seq: std.atomic.Value(u64) = .init(0),
    wal_pipeline_mutex: SyncMutex = .init,
    wal_pipeline_cond: SyncCond = .init,

    /// Atomic mirrors for lock-order-safe backpressure checks under `bg_signal_mutex`.
    imm_mem_count: std.atomic.Value(usize) = .init(0),
    l0_stalled: std.atomic.Value(bool) = .init(false),
    /// Non-zero while compaction is in progress: holds the first input SST ID (`src_ids[0]`)
    /// that compaction will remove from `readers` during its `rwlock`-exclusive manifest swap.
    /// Readers holding `rwlock.lockShared()` treat `sst_view` as stale the instant this ID
    /// disappears from `readers`, eliminating any post-swap window before `sst_view` rebuild.
    compacting_probe_sst_id: std.atomic.Value(u64) = .init(0),

    /// Atomic operational metrics.
    group_commit_batches: std.atomic.Value(u64) = .init(0),
    group_commit_fsyncs: std.atomic.Value(u64) = .init(0),
    group_commit_max_group_size: std.atomic.Value(u64) = .init(0),
    bg_flushes_completed: std.atomic.Value(u64) = .init(0),
    bg_compactions_completed: std.atomic.Value(u64) = .init(0),

    comptime {
        const cl = std.atomic.cache_line;
        std.debug.assert(@offsetOf(LsmSync, "rwlock") / cl != @offsetOf(LsmSync, "write_mutex") / cl);
        std.debug.assert(@offsetOf(LsmSync, "rwlock") / cl != @offsetOf(LsmSync, "gc_mutex") / cl);
        std.debug.assert(@offsetOf(LsmSync, "write_mutex") / cl != @offsetOf(LsmSync, "gc_mutex") / cl);
        std.debug.assert(@offsetOf(LsmSync, "rwlock") / cl != @offsetOf(LsmSync, "gc_head") / cl);
    }

    fn create(allocator: Allocator, raw_io: StorageIO, block_cache_bytes: usize) Allocator.Error!*LsmSync {
        const bc = try BlockCache.create(allocator, block_cache_bytes);
        errdefer bc.destroy();

        const self = try allocator.create(LsmSync);
        self.* = .{
            .allocator = allocator,
            .raw_io = raw_io,
            .block_cache = bc,
        };
        return self;
    }

    fn destroy(self: *LsmSync) void {
        self.block_cache.destroy();
        self.allocator.destroy(self);
    }

    fn recordMaxGroupSize(self: *LsmSync, size: u64) void {
        var cur = self.group_commit_max_group_size.load(.monotonic);
        while (size > cur) {
            cur = self.group_commit_max_group_size.cmpxchgWeak(cur, size, .monotonic, .monotonic) orelse return;
        }
    }

    /// Thread-safe `StorageIO` adapter serializing file-table mutations (`open`/`close`/`rename`/`remove`/dir ops)
    /// while permitting parallel lock-free `pread`/`advise` and shared-lock `pwrite`/`fsync`/`truncate`/`fileSize`.
    fn storageIO(self: *LsmSync) StorageIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .open = ioOpen,
                .close = ioClose,
                .pread = ioPread,
                .pwrite = ioPwrite,
                .fsync = ioFsync,
                .truncate = ioTruncate,
                .fileSize = ioFileSize,
                .rename = ioRename,
                .remove = ioRemove,
                .listDir = ioListDir,
                .mkdirAll = ioMkdirAll,
                .syncDir = ioSyncDir,
                .advise = ioAdvise,
            },
        };
    }

    fn ioOpen(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        return self.raw_io.open(path, flags);
    }

    fn ioClose(ptr: *anyopaque, handle: FileHandle) void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        self.raw_io.close(handle);
    }

    fn ioPread(ptr: *anyopaque, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        return self.raw_io.pread(handle, buf, offset);
    }

    fn ioAdvise(ptr: *anyopaque, handle: FileHandle, offset: u64, len: u64, advice: io_mod.storage_io.FileAdvice) void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.raw_io.advise(handle, offset, len, advice);
    }

    fn ioPwrite(ptr: *anyopaque, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lockShared();
        defer self.io_rwlock.unlockShared();
        return self.raw_io.pwrite(handle, data, offset);
    }

    fn ioFsync(ptr: *anyopaque, handle: FileHandle) StorageError!void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lockShared();
        defer self.io_rwlock.unlockShared();
        return self.raw_io.fsync(handle);
    }

    fn ioTruncate(ptr: *anyopaque, handle: FileHandle, new_len: u64) StorageError!void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lockShared();
        defer self.io_rwlock.unlockShared();
        return self.raw_io.truncate(handle, new_len);
    }

    fn ioFileSize(ptr: *anyopaque, handle: FileHandle) StorageError!u64 {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lockShared();
        defer self.io_rwlock.unlockShared();
        return self.raw_io.fileSize(handle);
    }

    fn ioRename(ptr: *anyopaque, old_path: []const u8, new_path: []const u8) StorageError!void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        return self.raw_io.rename(old_path, new_path);
    }

    fn ioRemove(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        return self.raw_io.remove(path);
    }

    fn ioListDir(ptr: *anyopaque, path: []const u8, allocator: Allocator) StorageError![][]u8 {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        return self.raw_io.listDir(path, allocator);
    }

    fn ioMkdirAll(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        return self.raw_io.mkdirAll(path);
    }

    fn ioSyncDir(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *LsmSync = @ptrCast(@alignCast(ptr));
        self.io_rwlock.lock();
        defer self.io_rwlock.unlock();
        return self.raw_io.syncDir(path);
    }
};

/// RAII pin attached as a zero-block sentinel to `SnapshotIterator` so open iterators
/// safely own their per-memtable retained immutable memtables without holding `rwlock`
/// or blocking reclamation of unrelated retired memtables.
const IterPin = struct {
    allocator: Allocator,
    pinned_mems: []*MemTable = &.{},
    refcount: std.atomic.Value(u32) = .init(1),
    sentinel_reader: SstableReader = undefined,

    fn create(
        allocator: Allocator,
        pinned_mems: []*MemTable,
    ) Allocator.Error!*IterPin {
        const pin = try allocator.create(IterPin);
        pin.* = .{
            .allocator = allocator,
            .pinned_mems = pinned_mems,
        };
        pin.sentinel_reader = SstableReader.initIterPinSentinel(.{
            .ctx = pin,
            .on_retain = onRetain,
            .on_release = onRelease,
        });
        return pin;
    }

    fn retain(self: *IterPin) void {
        _ = self.refcount.fetchAdd(1, .monotonic);
    }

    fn release(self: *IterPin) void {
        const prev = self.refcount.fetchSub(1, .acq_rel);
        if (prev == 1) {
            for (self.pinned_mems) |m| m.release();
            if (self.pinned_mems.len > 0) self.allocator.free(self.pinned_mems);
            self.allocator.destroy(self);
        }
    }

    fn onRetain(ctx: *anyopaque) void {
        const self: *IterPin = @ptrCast(@alignCast(ctx));
        self.retain();
    }

    fn onRelease(ctx: *anyopaque) void {
        const self: *IterPin = @ptrCast(@alignCast(ctx));
        self.release();
    }
};

const SstViewEntry = struct {
    reader: *SstableReader,
    min_key: []const u8,
    max_key: []const u8,
    has_unbounded_range_del: bool,

    inline fn overlapsRange(self: SstViewEntry, start_key: []const u8, end_key: []const u8, unbounded_end: bool) bool {
        if (self.min_key.len == 0 and self.max_key.len == 0 and !self.has_unbounded_range_del) return false;
        if (!unbounded_end and end_key.len > 0 and self.min_key.len > 0) {
            if (std.mem.order(u8, self.min_key, end_key) == .gt) return false;
        }
        if (!self.has_unbounded_range_del and self.max_key.len > 0 and start_key.len > 0) {
            if (std.mem.order(u8, self.max_key, start_key) == .lt) return false;
        }
        return true;
    }

    inline fn maxLessThan(self: SstViewEntry, key: []const u8) bool {
        if (self.has_unbounded_range_del) return false;
        if (self.max_key.len == 0) return true;
        return std.mem.order(u8, self.max_key, key) == .lt;
    }
};

/// Immutable, atomically refcounted snapshot of all live SSTable levels and pre-retained
/// `*SstableReader` pointers (`levels[0]` newest-to-oldest, `levels[1..]` sorted by `min_key`).
/// Point reads retain this single view with ONE atomic increment under `rwlock.lockShared()`
/// and execute all range checks, binary searches, Bloom probes, and block reads outside `rwlock`.
const SstView = struct {
    allocator: Allocator,
    refcount: std.atomic.Value(usize) = .init(1),
    entries: []SstViewEntry = &.{},
    key_buf: []u8 = &.{},
    levels: [man_mod.max_levels][]const SstViewEntry = @splat(&.{}),
    total_ssts: usize = 0,

    fn build(
        allocator: Allocator,
        manifest: *const Manifest,
        readers: *const std.AutoHashMapUnmanaged(u64, *SstableReader),
        extra_l0_id: ?u64,
        extra_l0_reader: ?*SstableReader,
    ) LsmError!*SstView {
        var total_ssts: usize = 0;
        var total_key_bytes: usize = 0;
        for (manifest.levels) |lvl| {
            total_ssts += lvl.items.len;
            for (lvl.items) |m| {
                total_key_bytes += m.min_key.len + m.max_key.len;
            }
        }

        const view = try allocator.create(SstView);
        errdefer allocator.destroy(view);

        const entries: []SstViewEntry = if (total_ssts > 0)
            try allocator.alloc(SstViewEntry, total_ssts)
        else
            &.{};
        errdefer if (entries.len > 0) allocator.free(entries);

        const key_buf: []u8 = if (total_key_bytes > 0)
            try allocator.alloc(u8, total_key_bytes)
        else
            &.{};
        errdefer if (key_buf.len > 0) allocator.free(key_buf);

        view.* = .{
            .allocator = allocator,
            .entries = entries,
            .key_buf = key_buf,
            .total_ssts = total_ssts,
        };

        var entry_pos: usize = 0;
        var key_pos: usize = 0;
        errdefer {
            for (entries[0..entry_pos]) |e| e.reader.release();
        }

        for (manifest.levels, 0..) |lvl, li| {
            const items = lvl.items;
            const start = entry_pos;
            if (li == 0) {
                var i: usize = items.len;
                while (i > 0) {
                    i -= 1;
                    const m = items[i];
                    const r = if (extra_l0_id != null and m.id == extra_l0_id.?)
                        extra_l0_reader.?
                    else
                        (readers.get(m.id) orelse return error.CorruptSstable);
                    const min_slice = key_buf[key_pos .. key_pos + m.min_key.len];
                    if (m.min_key.len > 0) @memcpy(min_slice, m.min_key);
                    key_pos += m.min_key.len;
                    const max_slice = key_buf[key_pos .. key_pos + m.max_key.len];
                    if (m.max_key.len > 0) @memcpy(max_slice, m.max_key);
                    key_pos += m.max_key.len;
                    r.retain();
                    entries[entry_pos] = .{
                        .reader = r,
                        .min_key = min_slice,
                        .max_key = max_slice,
                        .has_unbounded_range_del = m.has_unbounded_range_del,
                    };
                    entry_pos += 1;
                }
            } else {
                for (items) |m| {
                    const r = readers.get(m.id) orelse return error.CorruptSstable;
                    const min_slice = key_buf[key_pos .. key_pos + m.min_key.len];
                    if (m.min_key.len > 0) @memcpy(min_slice, m.min_key);
                    key_pos += m.min_key.len;
                    const max_slice = key_buf[key_pos .. key_pos + m.max_key.len];
                    if (m.max_key.len > 0) @memcpy(max_slice, m.max_key);
                    key_pos += m.max_key.len;
                    r.retain();
                    entries[entry_pos] = .{
                        .reader = r,
                        .min_key = min_slice,
                        .max_key = max_slice,
                        .has_unbounded_range_del = m.has_unbounded_range_del,
                    };
                    entry_pos += 1;
                }
            }
            view.levels[li] = entries[start..entry_pos];
        }

        return view;
    }

    inline fn retain(self: *SstView) void {
        _ = self.refcount.fetchAdd(1, .monotonic);
    }

    fn release(self: *SstView) void {
        const prev = self.refcount.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev == 1) {
            for (self.entries) |e| {
                e.reader.release();
            }
            if (self.entries.len > 0) self.allocator.free(self.entries);
            if (self.key_buf.len > 0) self.allocator.free(self.key_buf);
            self.allocator.destroy(self);
        }
    }
};

const AppliedVisibilityState = if (can_use_threads) struct {
    threadlocal var active_sync: ?*const LsmSync = null;

    inline fn swap(sync_ptr: ?*const LsmSync) ?*const LsmSync {
        const prev = active_sync;
        active_sync = sync_ptr;
        return prev;
    }

    inline fn isActiveFor(sync_ptr: *const LsmSync) bool {
        return active_sync == sync_ptr;
    }
} else struct {
    var active_sync: ?*const LsmSync = null;

    inline fn swap(sync_ptr: ?*const LsmSync) ?*const LsmSync {
        const prev = active_sync;
        active_sync = sync_ptr;
        return prev;
    }

    inline fn isActiveFor(sync_ptr: *const LsmSync) bool {
        return active_sync == sync_ptr;
    }
};

/// Scoped RAII guard enabling latest-applied read visibility on the calling writer thread
/// during Phase 1 of Pipelined 2-Phase Group Commit (while concurrent readers outside the
/// exclusive write section remain strictly pinned to `latestDurableSeq()`).
pub const AppliedVisibilityGuard = struct {
    prev_sync: ?*const LsmSync,

    pub inline fn deinit(self: AppliedVisibilityGuard) void {
        _ = AppliedVisibilityState.swap(self.prev_sync);
    }
};

/// Unified LSM-Tree + WAL + MVCC storage engine over injected `StorageIO` and `Clock`.
pub const LsmEngine = struct {
    allocator: Allocator,
    io: StorageIO,
    clock: Clock,
    dir: []u8,
    config: LsmConfig,
    sync: *LsmSync,

    store: SegmentStore,
    manifest: Manifest,
    wal: Wal,
    mvcc: SnapshotRegistry,
    throttler: CompactionThrottler = .{},

    active_mem: MemSlot,
    imm_mems: std.ArrayList(MemSlot) = .empty,
    readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty,
    sst_view: ?*SstView = null,

    next_seq: u64 = 1,
    applied_seq: std.atomic.Value(u64) = .init(0),
    durable_seq: std.atomic.Value(u64) = .init(0),
    pipeline_batch_open: bool = false,
    wal_archival_pin_enabled: bool = false,
    archived_wal_segment_id: std.atomic.Value(u64) = .init(0),
    mem_seed_counter: u64 = 1,
    logical_bytes_written: u64 = 0,
    sst_bytes_written: u64 = 0,
    total_sstable_bytes_cached: std.atomic.Value(u64) = .init(0),
    poisoned: bool = false,

    pub fn open(
        allocator: Allocator,
        raw_io: StorageIO,
        clock: Clock,
        dir: []const u8,
        config: LsmConfig,
    ) anyerror!LsmEngine {
        const sync = try LsmSync.create(allocator, raw_io, config.block_cache_bytes);
        var transferred = false;
        errdefer if (!transferred) sync.destroy();

        const io = sync.storageIO();
        try io.mkdirAll(dir);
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
            .sync_durable_meta_per_commit = config.wal_sync_durable_meta_per_commit,
        });
        errdefer if (!transferred) wal.close();

        var readers: std.AutoHashMapUnmanaged(u64, *SstableReader) = .empty;
        errdefer if (!transferred) {
            var vit = readers.valueIterator();
            while (vit.next()) |r| r.*.close();
            readers.deinit(allocator);
        };

        // Open all SSTables registered in Manifest wired to the shared global BlockCache
        var live_ids: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer live_ids.deinit(allocator);
        for (manifest.levels) |lvl| {
            for (lvl.items) |meta| {
                const path = try store.sstPath(allocator, meta.id);
                defer allocator.free(path);
                const r = try SstableReader.openWithCache(allocator, io, path, meta.id, sync.block_cache);
                errdefer r.close();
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
            .sync = sync,
            .store = store,
            .manifest = manifest,
            .wal = wal,
            .mvcc = SnapshotRegistry.init(allocator),
            .readers = readers,
            .active_mem = .{
                .mem = active_mem_ptr,
                .wal_min_seg = wal.activeSegmentId(),
                .max_seq = if (manifest.next_seq > 0) manifest.next_seq - 1 else 0,
                .required_durable_seq = if (manifest.next_seq > 0) manifest.next_seq - 1 else 0,
            },
            .next_seq = manifest.next_seq,
        };
        transferred = true;
        errdefer engine.close();

        engine.sst_view = try SstView.build(allocator, &engine.manifest, &engine.readers, null, null);

        // Replay WAL frames >= manifest.next_seq
        const ReplayCtx = struct {
            eng: *LsmEngine,
        };
        var rctx = ReplayCtx{ .eng = &engine };
        const flushed_seq: u64 = if (engine.manifest.next_seq > 0) engine.manifest.next_seq - 1 else 0;
        const max_wal_seq = try engine.wal.recoverAndReplayWithFlushedSeq(
            engine.manifest.wal_min_segment,
            flushed_seq,
            &rctx,
            struct {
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
                    if (seq > ctx.eng.active_mem.required_durable_seq) ctx.eng.active_mem.required_durable_seq = seq;
                    if (seq >= ctx.eng.next_seq) ctx.eng.next_seq = seq + 1;
                }
            }.onFrame,
        );

        if (max_wal_seq >= engine.next_seq) {
            engine.next_seq = max_wal_seq + 1;
        }
        const init_seq: u64 = if (engine.next_seq > 0) engine.next_seq - 1 else 0;
        engine.applied_seq.store(init_seq, .release);
        engine.durable_seq.store(init_seq, .release);
        engine.sync.wal_max_detached_seq.store(init_seq, .release);
        engine.sync.l0_stalled.store(comp_mod.isWriteStalled(&engine.manifest, config.compactionConfig()), .release);
        engine.total_sstable_bytes_cached.store(engine.manifest.totalStorageBytes(), .release);

        return engine;
    }

    /// Shuts down the engine, draining pipelined WAL flushes, joining the background worker,
    /// releasing `sst_view`, memtables, readers, WAL, manifest, store, and finally `sync`
    /// (`BlockCache` + locks). Callers must close all open `SnapshotIterator`s, `Checkpoint`s,
    /// and concurrent reader threads before invoking `close()`.
    pub fn close(self: *LsmEngine) void {
        if (self.pipeline_batch_open) {
            self.abortWalPipelineBatch();
        }
        self.waitForWalPipelineQuiesce();
        self.stopBgWorker();

        if (self.sst_view) |v| {
            v.release();
            self.sst_view = null;
        }

        self.active_mem.mem.release();
        for (self.imm_mems.items) |slot| slot.mem.release();
        self.imm_mems.deinit(self.allocator);

        var vit = self.readers.valueIterator();
        while (vit.next()) |r| r.*.close();
        self.readers.deinit(self.allocator);

        self.mvcc.deinit();
        self.wal.close();
        self.manifest.deinit();
        self.store.deinit();
        self.allocator.free(self.dir);
        self.sync.destroy();
    }

    /// Returns the shared global SLRU SSTable block cache owned by this `LsmEngine`.
    pub fn blockCache(self: *const LsmEngine) *BlockCache {
        return self.sync.block_cache;
    }

    /// Returns the total on-disk bytes of all live SSTables across all levels in O(1) lock-free.
    pub fn totalSstableBytes(self: *const LsmEngine) u64 {
        return self.total_sstable_bytes_cached.load(.acquire);
    }

    /// Returns the configured BlockCache capacity in bytes.
    pub fn blockCacheCapacity(self: *const LsmEngine) usize {
        return self.sync.block_cache.max_bytes;
    }

    /// Returns the highest sequence number durably fsynced to WAL/Manifest.
    pub fn durableSeq(self: *const LsmEngine) u64 {
        return self.latestDurableSeq();
    }

    /// Returns the highest sequence number durably fsynced to WAL/Manifest.
    pub fn latestDurableSeq(self: *const LsmEngine) u64 {
        return self.durable_seq.load(.acquire);
    }

    /// Returns the highest sequence number applied to the in-memory MemTable
    /// (may be ahead of `latestDurableSeq()` while a pipelined WAL flush is in flight).
    pub fn latestAppliedSeq(self: *const LsmEngine) u64 {
        return self.applied_seq.load(.acquire);
    }

    /// Returns true while a pipelined 2-phase WAL flush is open or in flight.
    pub inline fn isWalPipelineActive(self: *const LsmEngine) bool {
        return self.sync.wal_pipeline_inflight.load(.acquire) > 0;
    }

    /// Returns the default read-visible sequence number for the calling thread:
    /// - When the engine is poisoned: ALWAYS `@min(latestDurableSeq(), applied)` even after
    ///   `wal_pipeline_inflight` drops back to 0 (closing poison-vs-inflight races).
    /// - During Phase 1 apply (`AppliedVisibilityGuard` active on this thread): `latestAppliedSeq()`.
    /// - While a pipelined WAL flush is active: `latestDurableSeq()` (never exposing un-synced writes!).
    /// - Otherwise: `latestAppliedSeq()`.
    pub fn latestSeq(self: *const LsmEngine) u64 {
        const applied = self.applied_seq.load(.acquire);
        if (self.isPoisoned()) {
            return @min(self.durable_seq.load(.acquire), applied);
        }
        if (AppliedVisibilityState.isActiveFor(self.sync)) return applied;
        if (self.isWalPipelineActive()) {
            return @min(self.durable_seq.load(.acquire), applied);
        }
        return applied;
    }

    /// Caller MUST hold `self.sync.rwlock` (shared or exclusive).
    inline fn defaultReadSeqLocked(self: *const LsmEngine) u64 {
        const applied: u64 = if (self.next_seq > 0) self.next_seq - 1 else 0;
        if (self.isPoisoned()) {
            return @min(self.durable_seq.load(.acquire), applied);
        }
        if (AppliedVisibilityState.isActiveFor(self.sync)) return applied;
        if (self.isWalPipelineActive()) {
            return @min(self.durable_seq.load(.acquire), applied);
        }
        return applied;
    }

    /// Caller MUST hold `self.sync.rwlock` (shared or exclusive).
    /// Clamps any caller-supplied `requested` snapshot sequence to `defaultReadSeqLocked()`
    /// so explicit future sequence numbers (including `maxInt(u64)`) can NEVER expose
    /// un-synced pipelined writes or post-poison un-synced entries.
    inline fn effectiveReadSeqLocked(self: *const LsmEngine, requested: ?u64) u64 {
        const visible = self.defaultReadSeqLocked();
        return if (requested) |s| @min(s, visible) else visible;
    }

    /// Enables latest-applied visibility on the calling thread for Phase 1 serial write execution.
    pub inline fn beginAppliedVisibility(self: *const LsmEngine) AppliedVisibilityGuard {
        return .{ .prev_sync = AppliedVisibilityState.swap(self.sync) };
    }

    fn advanceDurableSeq(self: *LsmEngine, seq: u64) void {
        var cur = self.durable_seq.load(.monotonic);
        while (seq > cur) {
            cur = self.durable_seq.cmpxchgWeak(cur, seq, .release, .monotonic) orelse break;
        }
        var dcur = self.sync.wal_max_detached_seq.load(.monotonic);
        while (seq > dcur) {
            dcur = self.sync.wal_max_detached_seq.cmpxchgWeak(dcur, seq, .release, .monotonic) orelse break;
        }
    }

    fn advanceMaxDetachedSeq(self: *LsmEngine, seq: u64) void {
        var cur = self.sync.wal_max_detached_seq.load(.monotonic);
        while (seq > cur) {
            cur = self.sync.wal_max_detached_seq.cmpxchgWeak(cur, seq, .release, .monotonic) orelse return;
        }
    }

    fn notifyWalPipelineWaiters(self: *LsmEngine) void {
        self.sync.wal_pipeline_mutex.lock();
        self.sync.wal_pipeline_cond.broadcast();
        self.sync.wal_pipeline_mutex.unlock();
    }

    /// Atomically decrements `wal_pipeline_inflight` and broadcasts waiters INSIDE `wal_pipeline_mutex`
    /// so `waitForWalPipelineQuiesce()` can never observe 0 and destroy `wal_pipeline_mutex` while
    /// the last Phase 2 / abort thread is still unlocking it.
    fn finishWalPipelineSlot(self: *LsmEngine) void {
        self.sync.wal_pipeline_mutex.lock();
        _ = self.sync.wal_pipeline_inflight.fetchSub(1, .acq_rel);
        self.sync.wal_pipeline_cond.broadcast();
        self.sync.wal_pipeline_mutex.unlock();
    }

    inline fn tryLockBgWork(self: *LsmEngine) bool {
        if (comptime can_use_threads) {
            return self.sync.bg_work_mutex.inner.tryLock();
        }
        return true;
    }

    /// Begins a pipelined Phase 1 coalesced WAL batch, raising `wal_pipeline_inflight` BEFORE
    /// any deferred-sync mutation publishes to `active_mem` so concurrent readers never see
    /// un-synced speculative writes.
    pub fn beginWalPipelineBatch(self: *LsmEngine) void {
        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();
        if (!self.pipeline_batch_open) {
            self.pipeline_batch_open = true;
            _ = self.sync.wal_pipeline_inflight.fetchAdd(1, .acq_rel);
        }
        self.wal.setPipelineBatchOpen(true);
        self.wal.beginCoalescedBatch();
    }

    /// Aborts an open Phase 1 pipelined batch that was NOT detached (e.g. 0 committed mutations).
    pub fn abortWalPipelineBatch(self: *LsmEngine) void {
        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();
        if (!self.pipeline_batch_open) {
            self.wal.setPipelineBatchOpen(false);
            self.wal.abortCoalescedBatch();
            return;
        }
        self.pipeline_batch_open = false;
        self.wal.setPipelineBatchOpen(false);
        self.wal.abortCoalescedBatch();
        self.finishWalPipelineSlot();
    }

    /// Phase 1 handoff: detaches the pending coalesced WAL buffer into a `WalFlushTicket`
    /// WITHOUT performing any disk I/O (`pwriteAll`/`fsync`). Caller MUST subsequently pass
    /// the returned ticket to `syncDetachedWal(&ticket)` OUTSIDE `engine_rwlock`.
    pub fn detachPendingWal(self: *LsmEngine, committed_count: u64) LsmError!WalFlushTicket {
        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();

        if (self.isPoisoned()) {
            if (self.pipeline_batch_open) {
                self.pipeline_batch_open = false;
                self.wal.setPipelineBatchOpen(false);
                self.wal.abortCoalescedBatch();
                self.finishWalPipelineSlot();
            }
            return error.EnginePoisoned;
        }

        const owned_inflight = self.pipeline_batch_open;
        if (owned_inflight) {
            self.pipeline_batch_open = false;
            self.wal.setPipelineBatchOpen(false);
        } else {
            _ = self.sync.wal_pipeline_inflight.fetchAdd(1, .acq_rel);
        }
        errdefer self.finishWalPipelineSlot();

        const ticket = try self.wal.detachCoalescedLocked(committed_count);
        if (ticket.max_seq > 0) {
            self.advanceMaxDetachedSeq(ticket.max_seq);
        }
        return ticket;
    }

    /// Phase 2 durable sync: flushes `ticket` to disk in strict FIFO order completely OUTSIDE
    /// `engine_rwlock` and `LsmEngine.sync.rwlock`. On success, advances `durable_seq` BEFORE
    /// releasing `wal_pipeline_inflight`; on error, poisons the engine so no later batch can ACK.
    pub fn syncDetachedWal(self: *LsmEngine, ticket: *WalFlushTicket) LsmError!void {
        defer self.finishWalPipelineSlot();

        self.wal.flushDetachedOrdered(ticket) catch |err| {
            if (err == error.DurableMetaFailed and ticket.max_seq > 0) {
                self.sync.rwlock.lock();
                if (self.next_seq <= ticket.max_seq) {
                    self.next_seq = ticket.max_seq + 1;
                    self.applied_seq.store(ticket.max_seq, .release);
                }
                self.sync.rwlock.unlock();
            }
            self.setPoisoned();
            return err;
        };

        if (ticket.max_seq > 0) {
            self.advanceDurableSeq(ticket.max_seq);
            self.notifyWalPipelineWaiters();
        }
        if (ticket.ticket_id > 0) {
            _ = self.sync.group_commit_fsyncs.fetchAdd(1, .monotonic);
            if (ticket.committed_count > 0) {
                _ = self.sync.group_commit_batches.fetchAdd(ticket.committed_count, .monotonic);
                self.sync.recordMaxGroupSize(ticket.committed_count);
            }
        }

        // In synchronous mode (`!background_compaction`), flush eligible immutable memtables
        // that were deferred during Phase 1 once their WAL ticket has synced durably, using `tryLock`
        // so Phase 2 NEVER deadlocks waiting on another thread holding `bg_work_mutex`!
        if (!self.config.background_compaction) {
            if (self.sync.imm_mem_count.load(.acquire) > 0 and !self.isPoisoned()) {
                if (self.tryLockBgWork()) {
                    defer self.sync.bg_work_mutex.unlock();

                    var flushed_any = false;
                    while (!self.isPoisoned()) {
                        const eligible = blk: {
                            self.sync.rwlock.lockShared();
                            defer self.sync.rwlock.unlockShared();
                            if (self.imm_mems.items.len == 0) break :blk false;
                            break :blk self.imm_mems.items[0].required_durable_seq <= self.durableSeq();
                        };
                        if (!eligible) break;
                        const did_flush = self.flushOneImmUnderBgLock(false) catch |err| {
                            if (self.isPoisoned()) return err;
                            break;
                        };
                        if (!did_flush) break;
                        flushed_any = true;
                    }

                    if (flushed_any and !self.isPoisoned()) {
                        const need_compact = blk: {
                            self.sync.rwlock.lockShared();
                            defer self.sync.rwlock.unlockShared();
                            break :blk self.config.auto_compact_on_flush and self.manifest.levels[0].items.len >= self.config.l0_compaction_trigger;
                        };
                        if (need_compact) {
                            _ = self.compactStepUnderBgLock(false) catch |err| {
                                if (self.isPoisoned()) {
                                    return switch (err) {
                                        error.EnginePoisoned => error.EnginePoisoned,
                                        else => error.InputOutput,
                                    };
                                }
                            };
                        }
                    }
                }
            }
        } else if (self.sync.imm_mem_count.load(.acquire) > 0) {
            self.signalBgWorker();
        }
    }

    /// Waits until all in-flight detached pipelined WAL flushes have completed (or engine poisoned).
    pub fn waitForWalPipelineDrain(self: *LsmEngine) void {
        if (!self.isWalPipelineActive()) return;
        self.sync.wal_pipeline_mutex.lock();
        defer self.sync.wal_pipeline_mutex.unlock();
        while (self.isWalPipelineActive() and !self.isPoisoned()) {
            self.sync.wal_pipeline_cond.wait(&self.sync.wal_pipeline_mutex);
        }
    }

    /// Waits unconditionally until `wal_pipeline_inflight == 0` EVEN WHEN `isPoisoned()`.
    /// Always acquires `wal_pipeline_mutex` (no unlocked fast-return) so `close()` can never
    /// destroy `wal_pipeline_mutex` while a finishing thread is still inside `finishWalPipelineSlot()`.
    pub fn waitForWalPipelineQuiesce(self: *LsmEngine) void {
        self.sync.wal_pipeline_mutex.lock();
        defer self.sync.wal_pipeline_mutex.unlock();
        while (self.isWalPipelineActive()) {
            self.sync.wal_pipeline_cond.wait(&self.sync.wal_pipeline_mutex);
        }
    }

    /// Enables or disables WAL archival pinning. When enabled, `LsmEngine` will never delete
    /// any sealed WAL segment with `seg_id > archived_wal_segment_id`.
    pub fn enableWalArchivalPin(self: *LsmEngine, enabled: bool) void {
        @atomicStore(bool, &self.wal_archival_pin_enabled, enabled, .release);
        if (!enabled) {
            self.pruneObsoleteWalSegments();
        }
    }

    pub fn isWalArchivalPinEnabled(self: *const LsmEngine) bool {
        return @atomicLoad(bool, &self.wal_archival_pin_enabled, .acquire);
    }

    /// Advances the archived sealed WAL segment watermark and prunes any newly eligible obsolete segments.
    pub fn setArchivedWalSegment(self: *LsmEngine, seg_id: u64) void {
        var cur = self.archived_wal_segment_id.load(.monotonic);
        while (seg_id > cur) {
            cur = self.archived_wal_segment_id.cmpxchgWeak(cur, seg_id, .release, .monotonic) orelse break;
        }
        if (self.isWalArchivalPinEnabled()) {
            self.pruneObsoleteWalSegments();
        }
    }

    pub fn archivedWalSegmentId(self: *const LsmEngine) u64 {
        return self.archived_wal_segment_id.load(.acquire);
    }

    /// Prunes sealed WAL segments strictly older than both `manifest.wal_min_segment` and
    /// (when archival pinning is enabled) `archived_wal_segment_id + 1`.
    pub fn pruneObsoleteWalSegments(self: *LsmEngine) void {
        if (self.isPoisoned()) return;
        const wal_cutoff: u64 = blk: {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();
            break :blk self.manifest.wal_min_segment;
        };
        const active_wal_seg = self.wal.activeSegmentId();
        var effective_cutoff = @min(wal_cutoff, active_wal_seg);
        if (self.isWalArchivalPinEnabled()) {
            const archived_id = self.archived_wal_segment_id.load(.acquire);
            effective_cutoff = @min(effective_cutoff, archived_id +| 1);
        }
        self.wal.deleteSegmentsBefore(effective_cutoff) catch {};
    }

    pub inline fn isPoisoned(self: *const LsmEngine) bool {
        return @atomicLoad(bool, &self.poisoned, .acquire);
    }

    pub inline fn setPoisoned(self: *LsmEngine) void {
        @atomicStore(bool, &self.poisoned, true, .release);
        self.notifyWalPipelineWaiters();
        self.notifyBackpressureWaiters();
    }

    /// Explicitly starts the background flush & compaction worker thread if `background_compaction` is enabled.
    /// Automatically called lazily on the first write when `background_compaction = true`.
    pub fn startBackgroundWorker(self: *LsmEngine) anyerror!void {
        if (!self.config.background_compaction or !can_use_threads) return;
        try self.ensureBgWorkerStarted();
    }

    fn ensureBgWorkerStarted(self: *LsmEngine) anyerror!void {
        if (comptime !can_use_threads) return;
        self.sync.bg_signal_mutex.lock();
        defer self.sync.bg_signal_mutex.unlock();
        if (self.sync.bg_stopping or self.sync.bg_thread != null) return;
        self.sync.bg_thread = try std.Thread.spawn(.{}, bgWorkerMain, .{self});
    }

    fn stopBgWorker(self: *LsmEngine) void {
        if (comptime !can_use_threads) return;
        self.sync.bg_signal_mutex.lock();
        self.sync.bg_stopping = true;
        self.sync.bg_stopping_atomic.store(true, .release);
        const maybe_thread = self.sync.bg_thread;
        self.sync.bg_thread = null;
        self.sync.bg_cond.broadcast();
        self.sync.backpressure_cond.broadcast();
        self.sync.bg_signal_mutex.unlock();
        self.notifyWalPipelineWaiters();

        if (maybe_thread) |th| {
            th.join();
        }
    }

    fn signalBgWorker(self: *LsmEngine) void {
        if (comptime !can_use_threads) return;
        self.sync.bg_signal_mutex.lock();
        self.sync.bg_work_pending = true;
        self.sync.bg_cond.signal();
        self.sync.bg_signal_mutex.unlock();
    }

    fn notifyBackpressureWaiters(self: *LsmEngine) void {
        if (comptime !can_use_threads) return;
        self.sync.bg_signal_mutex.lock();
        self.sync.backpressure_cond.broadcast();
        self.sync.bg_signal_mutex.unlock();
    }

    fn bgWorkerMain(self: *LsmEngine) void {
        var wait_for_signal = false;
        while (true) {
            self.sync.bg_signal_mutex.lock();
            while (!self.sync.bg_stopping and
                (self.isPoisoned() or
                    (!self.sync.bg_work_pending and (wait_for_signal or self.sync.imm_mem_count.load(.acquire) == 0))))
            {
                self.sync.bg_cond.wait(&self.sync.bg_signal_mutex);
            }
            if (self.sync.bg_stopping) {
                self.sync.bg_signal_mutex.unlock();
                return;
            }
            self.sync.bg_work_pending = false;
            wait_for_signal = false;
            self.sync.bg_signal_mutex.unlock();

            self.sync.bg_work_mutex.lock();
            defer self.sync.bg_work_mutex.unlock();

            if (self.isPoisoned()) continue;

            // 1. Flush queued immutable memtables to L0 SSTables
            while (!self.sync.bg_stopping_atomic.load(.acquire) and self.sync.imm_mem_count.load(.acquire) > 0) {
                const did_flush = self.flushOneImmUnderBgLock(true) catch |err| {
                    self.sync.bg_signal_mutex.lock();
                    self.sync.bg_last_err = err;
                    self.sync.backpressure_cond.broadcast();
                    self.sync.bg_signal_mutex.unlock();
                    wait_for_signal = true;
                    break;
                };
                if (!did_flush) {
                    if (self.sync.imm_mem_count.load(.acquire) > 0) {
                        wait_for_signal = true;
                    }
                    break;
                }
            }

            // 2. Run L0->L1 and deeper compactions while eligible
            if (self.config.auto_compact_on_flush) {
                while (!self.sync.bg_stopping_atomic.load(.acquire)) {
                    const res = self.compactStepUnderBgLock(true) catch |err| {
                        self.sync.bg_signal_mutex.lock();
                        self.sync.bg_last_err = err;
                        self.sync.backpressure_cond.broadcast();
                        self.sync.bg_signal_mutex.unlock();
                        break;
                    };
                    if (res.status != .compacted) break;
                }
            }
        }
    }

    fn allocNewMemTable(self: *LsmEngine) Allocator.Error!*MemTable {
        self.mem_seed_counter +%= 1;
        return MemTable.create(self.allocator, self.config.max_memtable_bytes, self.config.rng_seed ^ self.mem_seed_counter);
    }

    /// Caller MUST hold `self.sync.rwlock` exclusively.
    fn rotateActiveMemLocked(self: *LsmEngine) Allocator.Error!void {
        const active_wal_seg = self.wal.activeSegmentId();
        if (self.active_mem.mem.isEmpty()) {
            self.active_mem.wal_min_seg = active_wal_seg;
            return;
        }
        try self.imm_mems.ensureUnusedCapacity(self.allocator, 1);
        const next_mem = try self.allocNewMemTable();
        self.active_mem.mem.freeze();
        self.imm_mems.appendAssumeCapacity(self.active_mem);
        const base_seq: u64 = if (self.next_seq > 0) self.next_seq - 1 else 0;
        self.active_mem = .{
            .mem = next_mem,
            .wal_min_seg = active_wal_seg,
            .max_seq = base_seq,
            .required_durable_seq = @min(base_seq, self.durable_seq.load(.acquire)),
        };
        self.sync.imm_mem_count.store(self.imm_mems.items.len, .release);
    }

    /// Flushes the oldest immutable memtable (`imm_mems[0]`) to L0 SSTable.
    /// Caller MUST hold `self.sync.bg_work_mutex` and MUST NOT hold `self.sync.rwlock`.
    /// Heavy SSTable serialization and Manifest persistence execute completely OUTSIDE `rwlock`.
    fn flushOneImmUnderBgLock(self: *LsmEngine, is_bg_worker: bool) LsmError!bool {
        if (self.isPoisoned()) return error.EnginePoisoned;

        var slot: MemSlot = undefined;
        var sst_id: u64 = 0;
        var saved_next_sst_id: u64 = 0;

        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();

            if (self.isPoisoned()) return error.EnginePoisoned;
            if (self.imm_mems.items.len == 0) {
                self.sync.imm_mem_count.store(0, .release);
                return false;
            }
            slot = self.imm_mems.items[0];
            if (slot.mem.isEmpty()) {
                _ = self.imm_mems.orderedRemove(0);
                self.sync.imm_mem_count.store(self.imm_mems.items.len, .release);
                slot.mem.release();
                return true;
            }
            saved_next_sst_id = self.manifest.next_sst_id;
            sst_id = self.manifest.allocSstId();
        }

        var committed = false;
        errdefer if (!committed) {
            self.sync.rwlock.lock();
            self.manifest.next_sst_id = saved_next_sst_id;
            self.sync.rwlock.unlock();
        };

        // MemTable flush durability & poison fence (unconditional — not gated on `isWalPipelineActive()`):
        // NEVER flush an immutable MemTable containing un-synced durable/pipelined WAL entries to an SSTable!
        // If `slot.required_durable_seq > wal_max_detached_seq`, its WAL frames are still undetached
        // inside an open Phase 1 batch (NOT actively syncing in Phase 2!): do NOT block on
        // `wal_pipeline_cond` — roll back `next_sst_id` and return `false` immediately so
        // `bgWorkerMain` proceeds to Step 2 compaction to clear `l0_stalled` without ABBA deadlock!
        if (self.durableSeq() < slot.required_durable_seq) {
            if (self.isPoisoned()) return error.EnginePoisoned;
            if (slot.required_durable_seq <= self.sync.wal_max_detached_seq.load(.acquire)) {
                self.sync.wal_pipeline_mutex.lock();
                while (self.durableSeq() < slot.required_durable_seq and
                    self.isWalPipelineActive() and
                    slot.required_durable_seq <= self.sync.wal_max_detached_seq.load(.acquire) and
                    !self.isPoisoned() and
                    !self.sync.bg_stopping_atomic.load(.acquire))
                {
                    self.sync.wal_pipeline_cond.wait(&self.sync.wal_pipeline_mutex);
                }
                self.sync.wal_pipeline_mutex.unlock();
            }

            if (self.isPoisoned()) return error.EnginePoisoned;
            if (self.durableSeq() < slot.required_durable_seq) {
                // Still not durably synced (bg stopping, undetached Phase 1 batch, or deferred-sync writes not yet synced).
                // Refuse to publish un-synced writes to an SSTable; roll back next_sst_id and leave slot intact.
                self.sync.rwlock.lock();
                self.manifest.next_sst_id = saved_next_sst_id;
                self.sync.rwlock.unlock();
                committed = true;
                return false;
            }
        }
        if (self.isPoisoned()) return error.EnginePoisoned;

        const sst_path = try self.store.sstPath(self.allocator, sst_id);
        defer self.allocator.free(sst_path);

        // 1. Build SSTable from frozen `slot.mem` OUTSIDE `rwlock`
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

        const reader = try SstableReader.openWithCache(
            self.allocator,
            self.io,
            sst_path,
            sst_id,
            self.sync.block_cache,
        );
        errdefer if (!committed) {
            reader.close();
            self.store.removeSst(sst_id) catch {};
        };

        const min_key_dup = try self.allocator.dupe(u8, sst_stats.min_key);
        const max_key_dup = self.allocator.dupe(u8, sst_stats.max_key) catch |err| {
            self.allocator.free(min_key_dup);
            return err;
        };
        const meta = SstableMeta{
            .id = sst_id,
            .level = 0,
            .file_size = sst_stats.file_size,
            .entry_count = sst_stats.entry_count,
            .min_seq = sst_stats.min_seq,
            .max_seq = sst_stats.max_seq,
            .min_key = min_key_dup,
            .max_key = max_key_dup,
            .has_unbounded_range_del = sst_stats.has_unbounded_range_del,
        };
        errdefer if (!committed) meta.deinit(self.allocator);

        // 2. Pre-reserve in-memory capacity and stage Manifest under brief `rwlock` exclusive
        var new_next_seq: u64 = 0;
        var new_wal_min_seg: u64 = 0;
        var staged = Manifest{
            .allocator = self.allocator,
            .io = self.manifest.io,
            .base_dir = self.manifest.base_dir,
            .database_epoch = 0,
            .next_seq = 0,
            .wal_min_segment = 0,
            .next_sst_id = 0,
        };
        defer {
            for (&staged.levels) |*lvl| lvl.deinit(self.allocator);
        }

        var new_view: *SstView = undefined;
        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();

            try self.readers.ensureUnusedCapacity(self.allocator, 1);
            try self.manifest.levels[0].ensureUnusedCapacity(self.allocator, 1);

            new_next_seq = @max(self.manifest.next_seq, slot.max_seq + 1);
            var min_wal_seg = self.active_mem.wal_min_seg;
            for (self.imm_mems.items[1..]) |rem| {
                if (rem.wal_min_seg < min_wal_seg) min_wal_seg = rem.wal_min_seg;
            }
            new_wal_min_seg = @max(self.manifest.wal_min_segment, min_wal_seg);

            staged.database_epoch = self.manifest.database_epoch;
            staged.next_seq = new_next_seq;
            staged.wal_min_segment = new_wal_min_seg;
            staged.next_sst_id = self.manifest.next_sst_id;

            for (self.manifest.levels, 0..) |lvl, li| {
                try staged.levels[li].appendSlice(self.allocator, lvl.items);
            }
            try staged.levels[0].append(self.allocator, meta);
            new_view = try SstView.build(self.allocator, &staged, &self.readers, sst_id, reader);
        }
        errdefer if (!committed) new_view.release();

        // Re-verify poison & durability fence right BEFORE atomic Manifest publication.
        if (self.isPoisoned()) return error.EnginePoisoned;
        if (self.durableSeq() < slot.required_durable_seq) return error.EnginePoisoned;

        // 3. Persist staged Manifest durably OUTSIDE `rwlock`
        var manifest_renamed = false;
        staged.saveWithRenameFlag(&manifest_renamed) catch |err| {
            if (manifest_renamed) {
                // `MANIFEST.tmp -> MANIFEST` already succeeded while `syncDir` failed.
                // NEVER delete the already-referenced SSTable or roll back `next_sst_id`!
                // Free local handles/meta copy, mark `committed = true`, and poison engine.
                committed = true;
                new_view.release();
                reader.close();
                meta.deinit(self.allocator);
                self.setPoisoned();
            }
            return err;
        };
        committed = true;

        // 4. Manifest is durable on disk; commit in-memory state infallibly under `rwlock` exclusive
        var old_view: ?*SstView = null;
        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();

            self.sst_bytes_written += sst_stats.file_size;
            self.readers.putAssumeCapacity(sst_id, reader);
            self.manifest.levels[0].appendAssumeCapacity(meta);
            self.manifest.next_seq = new_next_seq;
            self.manifest.wal_min_segment = new_wal_min_seg;
            old_view = self.sst_view;
            self.sst_view = new_view;

            _ = self.imm_mems.orderedRemove(0);
            self.sync.imm_mem_count.store(self.imm_mems.items.len, .release);
            self.sync.l0_stalled.store(comp_mod.isWriteStalled(&self.manifest, self.config.compactionConfig()), .release);
            self.total_sstable_bytes_cached.store(self.manifest.totalStorageBytes(), .release);
        }
        if (old_view) |v| v.release();

        // 5. Release flushed MemTable ref (frees immediately if no iterator pins it), prune obsolete WAL segments
        slot.mem.release();
        self.pruneObsoleteWalSegments();
        if (is_bg_worker) {
            _ = self.sync.bg_flushes_completed.fetchAdd(1, .monotonic);
        }
        self.notifyBackpressureWaiters();
        return true;
    }

    /// Caller MUST hold `self.sync.rwlock` (shared or exclusive).
    /// Returns the immutable `SstView` when it is guaranteed synchronized with `self.manifest`,
    /// or `null` during the narrow post-manifest-swap compaction window (after compaction has
    /// removed input SST IDs from `readers` and invalidated them in `BlockCache`, before
    /// `compactStepUnderBgLock` installs the rebuilt `SstView`), seamlessly falling back to
    /// live `self.manifest`/`self.readers`.
    inline fn activeSstViewLocked(self: *const LsmEngine) ?*SstView {
        const v = self.sst_view orelse return null;
        const probe_id = self.sync.compacting_probe_sst_id.load(.acquire);
        if (probe_id != 0 and !self.readers.contains(probe_id)) {
            return null;
        }
        return v;
    }

    /// Caller MUST hold `self.sync.bg_work_mutex` and MUST NOT hold `self.sync.rwlock`.
    fn compactStepUnderBgLock(self: *LsmEngine, is_bg_worker: bool) anyerror!CompactionStepOutcome {
        if (self.isPoisoned()) return error.EnginePoisoned;

        const comp_cfg = self.config.compactionConfig();
        const prep: struct { cur_seq: u64, probe_sst_id: u64 } = blk: {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();

            var probe_id: u64 = 0;
            if (self.manifest.levels[0].items.len >= comp_cfg.l0_compaction_trigger) {
                if (self.manifest.levels[0].items.len > 0) {
                    probe_id = self.manifest.levels[0].items[0].id;
                } else if (self.manifest.levels[1].items.len > 0) {
                    probe_id = self.manifest.levels[1].items[0].id;
                }
            } else {
                var target = comp_cfg.l1_max_bytes;
                var lvl: usize = 1;
                while (lvl + 1 < man_mod.max_levels) : (lvl += 1) {
                    if (self.manifest.totalBytesAtLevel(lvl) > target and self.manifest.levels[lvl].items.len > 0) {
                        probe_id = self.manifest.levels[lvl].items[0].id;
                        break;
                    }
                    target *|= comp_cfg.level_size_multiplier;
                }
            }
            break :blk .{ .cur_seq = self.next_seq - 1, .probe_sst_id = probe_id };
        };

        var probe_cleared = (prep.probe_sst_id == 0);
        if (prep.probe_sst_id != 0) {
            self.sync.compacting_probe_sst_id.store(prep.probe_sst_id, .release);
        }
        defer if (!probe_cleared) {
            self.sync.compacting_probe_sst_id.store(0, .release);
        };

        var manifest_renamed = false;
        const res = comp_mod.runCompactionStepWithContext(
            self.allocator,
            self.io,
            self.clock,
            &self.store,
            &self.manifest,
            &self.readers,
            &self.mvcc,
            prep.cur_seq,
            comp_cfg,
            &self.throttler,
            self.sync.block_cache,
            .{
                .rwlock = &self.sync.rwlock,
                .mvcc_mutex = &self.sync.mvcc_mutex,
                .manifest_renamed_out = &manifest_renamed,
            },
        ) catch |err| {
            if (manifest_renamed) {
                self.setPoisoned();
            }
            return err;
        };

        if (res.status == .compacted) {
            var old_view: ?*SstView = null;
            {
                self.sync.rwlock.lock();
                defer self.sync.rwlock.unlock();
                self.sst_bytes_written += res.bytes_written;
                self.sync.l0_stalled.store(comp_mod.isWriteStalled(&self.manifest, comp_cfg), .release);
                self.total_sstable_bytes_cached.store(self.manifest.totalStorageBytes(), .release);
                old_view = self.sst_view;
                self.sst_view = SstView.build(self.allocator, &self.manifest, &self.readers, null, null) catch null;
                self.sync.compacting_probe_sst_id.store(0, .release);
                probe_cleared = true;
            }
            if (old_view) |v| v.release();

            if (is_bg_worker) {
                _ = self.sync.bg_compactions_completed.fetchAdd(1, .monotonic);
            }
            self.notifyBackpressureWaiters();
        }
        return res;
    }

    /// Ensures write-stall and memtable capacity invariants before appending to WAL.
    /// Caller MUST hold `self.sync.write_mutex` and MUST NOT hold `self.sync.rwlock`.
    fn prepareSpaceForWriteLocked(self: *LsmEngine) anyerror!void {
        const comp_cfg = self.config.compactionConfig();

        if (self.config.background_compaction and can_use_threads) {
            try self.ensureBgWorkerStarted();

            // Check L0 write stall
            const stalled_now = blk: {
                self.sync.rwlock.lockShared();
                defer self.sync.rwlock.unlockShared();
                const s = comp_mod.isWriteStalled(&self.manifest, comp_cfg);
                self.sync.l0_stalled.store(s, .release);
                break :blk s;
            };
            if (stalled_now and !self.pipeline_batch_open) {
                if (!self.config.auto_compact_on_flush) return error.WriteStall;
                // Wait for background compaction to drain L0 below stall threshold
                self.sync.bg_signal_mutex.lock();
                while (self.sync.l0_stalled.load(.acquire)) {
                    if (self.sync.bg_last_err) |err| {
                        self.sync.bg_last_err = null;
                        self.sync.bg_signal_mutex.unlock();
                        return err;
                    }
                    if (self.sync.bg_stopping or self.isPoisoned()) {
                        self.sync.bg_signal_mutex.unlock();
                        return error.WriteStall;
                    }
                    self.sync.bg_work_pending = true;
                    self.sync.bg_cond.signal();
                    self.sync.backpressure_cond.wait(&self.sync.bg_signal_mutex);
                }
                self.sync.bg_signal_mutex.unlock();
            }

            // Check active memtable rotation
            const active_full = blk: {
                self.sync.rwlock.lockShared();
                defer self.sync.rwlock.unlockShared();
                break :blk self.active_mem.mem.isFull();
            };
            if (active_full) {
                const max_imm = @max(@as(usize, 1), self.config.max_immutable_memtables);
                // Apply backpressure only if queued immutable memtables reach max_immutable_memtables
                // AND the oldest immutable memtable is already detached/durable (never self-deadlock
                // waiting for our own open Phase 1 coalesced batch to flush!).
                const oldest_imm_can_flush = blk: {
                    if (!self.pipeline_batch_open) break :blk true;
                    self.sync.rwlock.lockShared();
                    defer self.sync.rwlock.unlockShared();
                    if (self.imm_mems.items.len == 0) break :blk true;
                    break :blk self.imm_mems.items[0].max_seq <= self.sync.wal_max_detached_seq.load(.acquire);
                };
                if (oldest_imm_can_flush and self.sync.imm_mem_count.load(.acquire) >= max_imm) {
                    self.sync.bg_signal_mutex.lock();
                    while (self.sync.imm_mem_count.load(.acquire) >= max_imm) {
                        if (self.sync.bg_last_err) |err| {
                            self.sync.bg_last_err = null;
                            self.sync.bg_signal_mutex.unlock();
                            return err;
                        }
                        if (self.sync.bg_stopping or self.isPoisoned()) {
                            self.sync.bg_signal_mutex.unlock();
                            return error.WriteStall;
                        }
                        self.sync.bg_work_pending = true;
                        self.sync.bg_cond.signal();
                        self.sync.backpressure_cond.wait(&self.sync.bg_signal_mutex);
                    }
                    self.sync.bg_signal_mutex.unlock();
                }

                // Fast O(1) pointer swap under exclusive rwlock
                self.sync.rwlock.lock();
                self.rotateActiveMemLocked() catch |err| {
                    self.sync.rwlock.unlock();
                    return err;
                };
                self.sync.rwlock.unlock();

                // Wake background worker asynchronously and return immediately!
                self.signalBgWorker();
            }
            return;
        }

        // Synchronous deterministic path (`background_compaction == false`)
        const stalled = blk: {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();
            break :blk comp_mod.isWriteStalled(&self.manifest, comp_cfg);
        };
        if (stalled) {
            if (self.config.auto_compact_on_flush) {
                self.sync.bg_work_mutex.lock();
                defer self.sync.bg_work_mutex.unlock();
                const res = try self.compactStepUnderBgLock(false);
                const still_stalled = blk: {
                    self.sync.rwlock.lockShared();
                    defer self.sync.rwlock.unlockShared();
                    break :blk comp_mod.isWriteStalled(&self.manifest, comp_cfg);
                };
                if (res.status == .throttled or still_stalled) {
                    return error.WriteStall;
                }
            } else {
                return error.WriteStall;
            }
        }

        const is_full = blk: {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();
            break :blk self.active_mem.mem.isFull();
        };
        if (is_full) {
            self.sync.rwlock.lock();
            self.rotateActiveMemLocked() catch |err| {
                self.sync.rwlock.unlock();
                return err;
            };
            self.sync.rwlock.unlock();

            // Never synchronously flush an immutable memtable containing un-detached frames from
            // our own open Phase 1 coalesced batch; it will flush once Phase 2 completes.
            if (!self.pipeline_batch_open) {
                self.sync.bg_work_mutex.lock();
                defer self.sync.bg_work_mutex.unlock();
                while (try self.flushOneImmUnderBgLock(false)) {}

                const need_compact = blk: {
                    self.sync.rwlock.lockShared();
                    defer self.sync.rwlock.unlockShared();
                    break :blk self.config.auto_compact_on_flush and self.manifest.levels[0].items.len >= self.config.l0_compaction_trigger;
                };
                if (need_compact) {
                    _ = try self.compactStepUnderBgLock(false);
                }
            }
        }
    }

    /// Atomically applies a batch of point entries and range deletes to WAL + MemTable.
    /// Assigns and returns the committed sequence number `seq`.
    /// When `config.enable_group_commit` is true, concurrent writers coalesce into a single WAL write + fsync.
    /// Propagates `WriteStall`, `FrameTooLarge`, and `NoSpaceLeft` cleanly without partial commits.
    pub fn applyBatch(
        self: *LsmEngine,
        entries: []const BatchEntry,
        range_deletes: []const RangeDelete,
        sync: bool,
    ) anyerror!u64 {
        return self.applyBatchInternal(entries, range_deletes, sync, sync);
    }

    /// Appends a WAL frame marked with `frame_flag_synced = true` and `fsync_now = false`.
    /// Callers (e.g. server-level group commit leaders) MUST call `syncWal()` before acknowledging
    /// any writer; `syncWal()` fsyncs the WAL and advances `wal_durable.meta` (`persisted_durable_seq`),
    /// so unacknowledged power-loss writeback reordering BEFORE `syncWal()` cleanly truncates on boot
    /// while any corruption of frames `<= persisted_durable_seq` AFTER `syncWal()` fails closed!
    pub fn applyBatchDeferredSync(
        self: *LsmEngine,
        entries: []const BatchEntry,
        range_deletes: []const RangeDelete,
    ) anyerror!u64 {
        return self.applyBatchInternal(entries, range_deletes, true, false);
    }

    fn applyBatchInternal(
        self: *LsmEngine,
        entries: []const BatchEntry,
        range_deletes: []const RangeDelete,
        durable_flag: bool,
        fsync_now: bool,
    ) anyerror!u64 {
        if (self.isPoisoned()) return error.EnginePoisoned;

        if (self.config.enable_group_commit and can_use_threads and fsync_now) {
            return self.applyBatchGroupCommit(entries, range_deletes, durable_flag, fsync_now);
        }

        // Validate payload size outside locks (ZERO temporary payload allocation!)
        const payload_len = wal_mod.encodedBatchSize(entries, range_deletes);
        if (payload_len > self.wal.config.max_frame_bytes) return error.FrameTooLarge;

        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();

        if (self.isPoisoned()) return error.EnginePoisoned;
        try self.prepareSpaceForWriteLocked();

        // Pre-reserve range tombstone array capacity BEFORE WAL append
        const seq: u64 = blk: {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();
            if (range_deletes.len > 0) {
                try self.active_mem.mem.range_tombstones.ensureUnusedCapacity(
                    self.active_mem.mem.arena.allocator(),
                    range_deletes.len,
                );
            }
            break :blk self.next_seq;
        };

        // Serialize directly into WAL `coalesce_buf` (or stack/frame buf) & optionally fsync OUTSIDE `rwlock`!
        self.wal.appendBatchEntriesDirect(seq, entries, range_deletes, durable_flag, fsync_now) catch |err| switch (err) {
            error.FrameTooLarge, error.OutOfMemory, error.NoSpaceLeft => {
                if (self.wal.flush_poisoned or self.wal.highest_written_seq >= seq) {
                    {
                        self.sync.rwlock.lock();
                        defer self.sync.rwlock.unlock();
                        if (self.next_seq <= seq) {
                            self.next_seq = seq + 1;
                            self.applied_seq.store(seq, .release);
                        }
                    }
                    self.setPoisoned();
                }
                return err;
            },
            else => {
                // WAL append or sync failed after sequence assignment (e.g.
                // DurableMetaFailed, InputOutput, AccessDenied, InvalidHandle). Advance `next_seq`
                // past `seq` and fail-stop (poison engine) so `seq` can NEVER be reused!
                {
                    self.sync.rwlock.lock();
                    defer self.sync.rwlock.unlock();
                    if (self.next_seq <= seq) {
                        self.next_seq = seq + 1;
                        self.applied_seq.store(seq, .release);
                    }
                }
                self.setPoisoned();
                return err;
            },
        };

        // Once the frame is in WAL, advance `next_seq` immediately so `seq` can NEVER be reused,
        // and fail-stop (poison engine) if in-memory publication subsequently fails (e.g. OOM), forcing
        // clean WAL replay on reopen instead of serving inconsistent state.
        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();

            self.next_seq = seq + 1;
            errdefer self.setPoisoned();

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
            if (durable_flag and seq > self.active_mem.required_durable_seq) {
                self.active_mem.required_durable_seq = seq;
            }
            self.applied_seq.store(seq, .release);
            if (fsync_now) {
                self.advanceDurableSeq(seq);
            }
        }
        return seq;
    }

    fn applyBatchGroupCommit(
        self: *LsmEngine,
        entries: []const BatchEntry,
        range_deletes: []const RangeDelete,
        durable_flag: bool,
        fsync_now: bool,
    ) anyerror!u64 {
        // Serialize and validate frame size in parallel BEFORE enqueuing so an oversized
        // `FrameTooLarge` mutation fails ONLY this caller and never disrupts sibling writers!
        const payload = try wal_mod.encodeBatchPayload(self.allocator, entries, range_deletes);
        defer self.allocator.free(payload);
        if (payload.len > self.wal.config.max_frame_bytes) {
            return error.FrameTooLarge;
        }

        var waiter = CommitWaiter{
            .entries = entries,
            .range_deletes = range_deletes,
            .payload = payload,
            .durable_flag = durable_flag,
            .fsync_now = fsync_now,
        };

        // 1. Enqueue onto FIFO waiter queue and elect leader
        self.sync.gc_mutex.lock();
        if (self.sync.gc_tail) |t| {
            t.next = &waiter;
            self.sync.gc_tail = &waiter;
        } else {
            self.sync.gc_head = &waiter;
            self.sync.gc_tail = &waiter;
        }

        if (self.sync.gc_leader_active) {
            while (!waiter.done) {
                if (!self.sync.gc_leader_active and self.sync.gc_head == &waiter) {
                    self.sync.gc_leader_active = true;
                    break;
                }
                waiter.cond.wait(&self.sync.gc_mutex);
            }
            if (waiter.done) {
                self.sync.gc_mutex.unlock();
                if (waiter.err) |e| return e;
                return waiter.assigned_seq;
            }
        } else {
            self.sync.gc_leader_active = true;
        }

        // 2. We are the Group Leader: drain all currently queued writers (up to 64 per group)
        const max_group_batch: usize = 64;
        const group_head = self.sync.gc_head;
        var group_count: usize = 0;
        var cur = group_head;
        while (cur) |w| {
            group_count += 1;
            const next_w = w.next;
            if (group_count >= max_group_batch) {
                w.next = null;
                self.sync.gc_head = next_w;
                if (next_w == null) self.sync.gc_tail = null;
                break;
            }
            cur = next_w;
        } else {
            self.sync.gc_head = null;
            self.sync.gc_tail = null;
        }
        self.sync.gc_mutex.unlock();

        // 3. Execute coalesced GroupCommitQueue WAL flush + ordered MemTable apply
        var group_err: ?anyerror = null;
        self.executeGroupCommitLeader(group_head, group_count) catch |err| {
            group_err = err;
        };

        // 4. Wake all followers in the group and hand off leadership if new writers queued
        self.sync.gc_mutex.lock();
        var wake_cur = group_head;
        while (wake_cur) |w| {
            const next_w = w.next;
            w.done = true;
            if (w.err == null) {
                w.err = group_err;
            }
            if (w != &waiter) {
                w.cond.signal();
            }
            wake_cur = next_w;
        }
        self.sync.gc_leader_active = false;
        if (self.sync.gc_head) |next_head| {
            next_head.cond.signal();
        }
        self.sync.gc_mutex.unlock();

        if (waiter.err) |e| return e;
        return waiter.assigned_seq;
    }

    fn executeGroupCommitLeader(self: *LsmEngine, group_head: ?*CommitWaiter, group_count: usize) anyerror!void {
        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();

        if (self.isPoisoned()) return error.EnginePoisoned;
        try self.prepareSpaceForWriteLocked();

        // Defense-in-depth per-waiter frame size isolation: reject oversized waiters individually
        // without failing innocent siblings in the same group commit batch.
        var valid_count: usize = 0;
        var total_range_deletes: usize = 0;
        var any_durable = false;
        var any_fsync = false;
        {
            var w_it = group_head;
            while (w_it) |w| : (w_it = w.next) {
                if (w.payload.len > self.wal.config.max_frame_bytes) {
                    w.err = error.FrameTooLarge;
                    continue;
                }
                valid_count += 1;
                total_range_deletes += w.range_deletes.len;
                if (w.durable_flag) any_durable = true;
                if (w.fsync_now) any_fsync = true;
            }
        }
        _ = group_count;
        if (valid_count == 0) return;

        // Pre-reserve range tombstones and capture base sequence number under brief `rwlock`
        const base_seq: u64 = blk: {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();
            if (total_range_deletes > 0) {
                try self.active_mem.mem.range_tombstones.ensureUnusedCapacity(
                    self.active_mem.mem.arena.allocator(),
                    total_range_deletes,
                );
            }
            break :blk self.next_seq;
        };

        // Build contiguous CommitFrame slice directly from waiter payloads (zero extra payload copies)
        const frames = try self.allocator.alloc(wal_mod.CommitFrame, valid_count);
        defer self.allocator.free(frames);

        var assigned: u64 = base_seq;
        var fidx: usize = 0;
        {
            var w_it = group_head;
            while (w_it) |w| : (w_it = w.next) {
                if (w.err != null) continue;
                w.assigned_seq = assigned;
                frames[fidx] = .{ .seq = assigned, .payload = w.payload };
                fidx += 1;
                assigned += 1;
            }
        }

        // Flush ALL valid frames in ONE contiguous WAL write and at most ONE `fsync` OUTSIDE `rwlock`!
        self.wal.appendFramesWithDurability(frames, any_durable, any_fsync) catch |err| switch (err) {
            error.FrameTooLarge, error.OutOfMemory, error.NoSpaceLeft => {
                if (self.wal.flush_poisoned or self.wal.highest_written_seq >= base_seq) {
                    {
                        self.sync.rwlock.lock();
                        defer self.sync.rwlock.unlock();
                        if (self.next_seq < assigned) {
                            self.next_seq = assigned;
                            if (assigned > 0) self.applied_seq.store(assigned - 1, .release);
                        }
                    }
                    self.setPoisoned();
                }
                return err;
            },
            else => {
                // WAL append/sync failed after sequence assignment.
                // Advance `next_seq` past all assigned frames and fail-stop (poison engine)
                // so NO subsequent write can ever reuse a sequence number.
                {
                    self.sync.rwlock.lock();
                    defer self.sync.rwlock.unlock();
                    if (self.next_seq < assigned) {
                        self.next_seq = assigned;
                        if (assigned > 0) self.applied_seq.store(assigned - 1, .release);
                    }
                }
                self.setPoisoned();
                return err;
            },
        };

        // Record group commit metrics only for fsynced batches; deferred server batches are counted once in syncWal().
        if (any_fsync) {
            _ = self.sync.group_commit_batches.fetchAdd(@intCast(valid_count), .monotonic);
            _ = self.sync.group_commit_fsyncs.fetchAdd(1, .monotonic);
            self.sync.recordMaxGroupSize(@intCast(valid_count));
        }

        // Publish all committed batches to `active_mem` in exact sequence order under `rwlock` exclusive
        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();

            self.next_seq = assigned;
            errdefer self.setPoisoned();

            var w_it = group_head;
            while (w_it) |w| : (w_it = w.next) {
                if (w.err != null) continue;
                const seq = w.assigned_seq;
                for (w.range_deletes) |rd| {
                    try self.active_mem.mem.addRangeTombstone(rd.start_key, rd.end_key, seq);
                    self.logical_bytes_written += rd.start_key.len + rd.end_key.len;
                }
                for (w.entries) |e| {
                    const kind: mem_mod.ValueKind = if (e.is_tombstone) .tombstone else .put;
                    try self.active_mem.mem.put(e.key, seq, kind, e.value);
                    self.logical_bytes_written += e.key.len + (if (e.is_tombstone) 0 else e.value.len);
                }
                self.active_mem.max_seq = seq;
                if (w.durable_flag and seq > self.active_mem.required_durable_seq) {
                    self.active_mem.required_durable_seq = seq;
                }
            }
            if (assigned > 0) self.applied_seq.store(assigned - 1, .release);
            if (any_fsync and assigned > base_seq) {
                self.advanceDurableSeq(assigned - 1);
            }
        }
    }

    pub fn applyWriteBatch(self: *LsmEngine, batch: *const WriteBatch, sync: bool) anyerror!u64 {
        return self.applyWriteBatchInternal(batch, sync, sync);
    }

    /// Writes `batch` to WAL with `durable_flag = true` and `fsync_now = false` so a group-commit
    /// leader can execute a single `syncWal()` (which fsyncs WAL and persists `wal_durable.meta`)
    /// before releasing ACKs: unacknowledged crashes before `syncWal()` cleanly truncate on boot
    /// (above `persisted_durable_seq`), while any corruption of frames `<= persisted_durable_seq`
    /// after `syncWal()` fails closed with `error.CorruptWal`!
    pub fn applyWriteBatchDeferredSync(self: *LsmEngine, batch: *const WriteBatch) anyerror!u64 {
        return self.applyWriteBatchInternal(batch, true, false);
    }

    fn applyWriteBatchInternal(
        self: *LsmEngine,
        batch: *const WriteBatch,
        durable_flag: bool,
        fsync_now: bool,
    ) anyerror!u64 {
        if (self.isPoisoned()) return error.EnginePoisoned;

        // When LSM-internal group commit is active for an immediate-sync call, delegate through
        // `applyBatchGroupCommit` (deferred-sync server path bypasses this and writes zero-alloc direct!).
        if (self.config.enable_group_commit and can_use_threads and fsync_now) {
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
            return self.applyBatchGroupCommit(entries, rds, durable_flag, fsync_now);
        }

        // Validate encoded payload size outside locks (ZERO temporary BatchEntry[], RangeDelete[], or payload allocs!)
        const payload_len = wal_mod.encodedWriteBatchSize(batch);
        if (payload_len > self.wal.config.max_frame_bytes) return error.FrameTooLarge;

        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();

        if (self.isPoisoned()) return error.EnginePoisoned;
        try self.prepareSpaceForWriteLocked();

        const seq: u64 = blk: {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();
            if (batch.range_deletes.items.len > 0) {
                try self.active_mem.mem.range_tombstones.ensureUnusedCapacity(
                    self.active_mem.mem.arena.allocator(),
                    batch.range_deletes.items.len,
                );
            }
            break :blk self.next_seq;
        };

        // Direct WAL serialization into `coalesce_buf` (or stack/frame buffer) OUTSIDE `rwlock`!
        self.wal.appendBatchDirect(seq, batch, durable_flag, fsync_now) catch |err| switch (err) {
            error.FrameTooLarge, error.OutOfMemory, error.NoSpaceLeft => {
                if (self.wal.flush_poisoned or self.wal.highest_written_seq >= seq) {
                    {
                        self.sync.rwlock.lock();
                        defer self.sync.rwlock.unlock();
                        if (self.next_seq <= seq) {
                            self.next_seq = seq + 1;
                            self.applied_seq.store(seq, .release);
                        }
                    }
                    self.setPoisoned();
                }
                return err;
            },
            else => {
                // WAL append/sync failed after sequence assignment.
                // Advance `next_seq` past `seq` and fail-stop (poison engine) so `seq` is NEVER reused!
                {
                    self.sync.rwlock.lock();
                    defer self.sync.rwlock.unlock();
                    if (self.next_seq <= seq) {
                        self.next_seq = seq + 1;
                        self.applied_seq.store(seq, .release);
                    }
                }
                self.setPoisoned();
                return err;
            },
        };

        // Publish directly from `WriteBatch` into `active_mem` under brief exclusive `rwlock`
        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();

            self.next_seq = seq + 1;
            errdefer self.setPoisoned();

            for (batch.range_deletes.items) |rd| {
                try self.active_mem.mem.addRangeTombstone(rd.start_key, rd.end_key, seq);
                self.logical_bytes_written += rd.start_key.len + rd.end_key.len;
            }
            for (batch.entries.items) |e| {
                const kind: mem_mod.ValueKind = if (e.is_tombstone) .tombstone else .put;
                try self.active_mem.mem.put(e.key, seq, kind, e.value);
                self.logical_bytes_written += e.key.len + (if (e.is_tombstone) 0 else e.value.len);
            }

            self.active_mem.max_seq = seq;
            if (durable_flag and seq > self.active_mem.required_durable_seq) {
                self.active_mem.required_durable_seq = seq;
            }
            self.applied_seq.store(seq, .release);
            if (fsync_now) {
                self.advanceDurableSeq(seq);
            }
        }
        return seq;
    }

    /// Durably fsyncs the active WAL segment, advances `durable_seq`, and records server-level group-commit metrics.
    pub fn syncWal(self: *LsmEngine, batch_count: usize) anyerror!void {
        if (self.isPoisoned()) return error.EnginePoisoned;
        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();
        if (self.isPoisoned()) return error.EnginePoisoned;
        // Never allow `syncWal` (which invokes `wal.syncActive()` and clears
        // `coalesce_buf`) to run out from under an open Phase 1 pipelined batch!
        if (self.pipeline_batch_open) return error.WriteStall;

        self.wal.syncActive() catch |err| {
            // WAL sync failed; ensure `next_seq` is past all written WAL frames
            // and fail-stop (poison engine) so un-synced frames can never diverge or reuse sequences.
            {
                self.sync.rwlock.lock();
                defer self.sync.rwlock.unlock();
                const wal_high = self.wal.highest_written_seq;
                if (self.next_seq <= wal_high) {
                    self.next_seq = wal_high + 1;
                    self.applied_seq.store(wal_high, .release);
                }
            }
            self.setPoisoned();
            return err;
        };
        const synced_seq: u64 = blk: {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();
            break :blk if (self.next_seq > 0) self.next_seq - 1 else 0;
        };
        self.advanceDurableSeq(synced_seq);

        _ = self.sync.group_commit_fsyncs.fetchAdd(1, .monotonic);
        if (batch_count > 0) {
            _ = self.sync.group_commit_batches.fetchAdd(@intCast(batch_count), .monotonic);
            self.sync.recordMaxGroupSize(@intCast(batch_count));
        }
        if (self.config.background_compaction and self.sync.imm_mem_count.load(.acquire) > 0) {
            self.signalBgWorker();
        }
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
        if (self.isPoisoned()) return error.EnginePoisoned;

        var view_opt: ?*SstView = null;
        defer if (view_opt) |v| v.release();

        var fallback_candidates: std.ArrayList(*SstableReader) = .empty;
        defer if (fallback_candidates.items.len > 0) {
            for (fallback_candidates.items) |r| r.release();
            fallback_candidates.deinit(self.allocator);
        };

        var snap: u64 = 0;

        // 1. Check active & immutable memtables and retain single immutable SstView under brief shared lock
        {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();

            if (self.isPoisoned()) return error.EnginePoisoned;
            snap = self.effectiveReadSeqLocked(snapshot_seq);
            if (snap == 0) return null;

            // Active MemTable
            switch (self.active_mem.mem.get(key, snap)) {
                .found => |f| return try out_allocator.dupe(u8, f.value),
                .deleted => return null,
                .not_found => {},
            }

            // Immutable MemTables (newest to oldest; fast branch when empty)
            if (self.imm_mems.items.len > 0) {
                var i: usize = self.imm_mems.items.len;
                while (i > 0) {
                    i -= 1;
                    switch (self.imm_mems.items[i].mem.get(key, snap)) {
                        .found => |f| return try out_allocator.dupe(u8, f.value),
                        .deleted => return null,
                        .not_found => {},
                    }
                }
            }

            if (self.activeSstViewLocked()) |v| {
                if (v.total_ssts == 0) return null;
                v.retain();
                view_opt = v;
            } else {
                try self.collectFallbackPointCandidatesLocked(key, &fallback_candidates);
            }
        }

        // 2. Search immutable SstView completely OUTSIDE `rwlock` (parallel reads + Bloom + cache hits + pread)
        if (view_opt) |view| {
            // L0 SSTables (pre-ordered newest to oldest)
            for (view.levels[0]) |e| {
                if (!e.overlapsRange(key, key, false)) continue;
                if (e.reader.range_tombstones.len == 0 and !e.reader.mayContain(key)) continue;
                const res = try e.reader.get(key, snap, out_allocator);
                switch (res) {
                    .found => |f| return f.value,
                    .deleted => return null,
                    .not_found => {},
                }
            }

            // L1..Ln SSTables via direct binary search on sorted level
            for (view.levels[1..]) |lvl| {
                if (lvl.len == 0) continue;
                var idx = lowerBoundViewLevel(lvl, key);
                while (idx < lvl.len) : (idx += 1) {
                    const e = lvl[idx];
                    if (e.min_key.len > 0 and std.mem.order(u8, e.min_key, key) == .gt) break;
                    if (!e.overlapsRange(key, key, false)) continue;
                    if (e.reader.range_tombstones.len == 0 and !e.reader.mayContain(key)) continue;
                    const res = try e.reader.get(key, snap, out_allocator);
                    switch (res) {
                        .found => |f| return f.value,
                        .deleted => return null,
                        .not_found => {},
                    }
                }
            }
            return null;
        }

        for (fallback_candidates.items) |reader| {
            const res = try reader.get(key, snap, out_allocator);
            switch (res) {
                .found => |f| return f.value,
                .deleted => return null,
                .not_found => {},
            }
        }

        return null;
    }

    /// Zero-copy point lookup at `snap_seq` (or latest visible seq if `null`).
    /// Calls `cb(ctx, val_slice)` directly while holding `rwlock.lockShared()` on an active/immutable
    /// MemTable hit (`cb` MUST only perform pure in-memory decoding and NEVER re-enter `LsmEngine`)
    /// OR on an SSTable `PinnedBlock` hit outside `rwlock` via `SstableReader.getWithCallback`, with
    /// ZERO intermediate value duplication. Returns `true` if found, `false` if absent/tombstoned.
    pub fn getPinnedWithCallback(
        self: *const LsmEngine,
        key: []const u8,
        snap_seq: ?u64,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) !bool {
        if (self.isPoisoned()) return error.EnginePoisoned;

        var view_opt: ?*SstView = null;
        defer if (view_opt) |v| v.release();

        var fallback_candidates: std.ArrayList(*SstableReader) = .empty;
        defer if (fallback_candidates.items.len > 0) {
            for (fallback_candidates.items) |r| r.release();
            fallback_candidates.deinit(self.allocator);
        };

        var snap: u64 = 0;

        // 1. Check active & immutable memtables (zero-copy callback) and retain single immutable SstView under shared lock
        {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();

            if (self.isPoisoned()) return error.EnginePoisoned;
            snap = self.effectiveReadSeqLocked(snap_seq);
            if (snap == 0) return false;

            // Active MemTable
            switch (self.active_mem.mem.get(key, snap)) {
                .found => |f| {
                    try cb(ctx, f.value);
                    return true;
                },
                .deleted => return false,
                .not_found => {},
            }

            // Immutable MemTables (newest to oldest; fast branch when empty)
            if (self.imm_mems.items.len > 0) {
                var i: usize = self.imm_mems.items.len;
                while (i > 0) {
                    i -= 1;
                    switch (self.imm_mems.items[i].mem.get(key, snap)) {
                        .found => |f| {
                            try cb(ctx, f.value);
                            return true;
                        },
                        .deleted => return false,
                        .not_found => {},
                    }
                }
            }

            if (self.activeSstViewLocked()) |v| {
                if (v.total_ssts == 0) return false;
                v.retain();
                view_opt = v;
            } else {
                try self.collectFallbackPointCandidatesLocked(key, &fallback_candidates);
            }
        }

        // 2. Search immutable SstView completely OUTSIDE `rwlock` (zero-copy via PinnedBlock)
        if (view_opt) |view| {
            // L0 SSTables (pre-ordered newest to oldest)
            for (view.levels[0]) |e| {
                if (!e.overlapsRange(key, key, false)) continue;
                if (e.reader.range_tombstones.len == 0 and !e.reader.mayContain(key)) continue;
                switch (try e.reader.getWithCallback(key, snap, ctx, cb)) {
                    .found => return true,
                    .tombstone => return false,
                    .not_found => {},
                }
            }

            // L1..Ln SSTables via direct binary search on sorted level
            for (view.levels[1..]) |lvl| {
                if (lvl.len == 0) continue;
                var idx = lowerBoundViewLevel(lvl, key);
                while (idx < lvl.len) : (idx += 1) {
                    const e = lvl[idx];
                    if (e.min_key.len > 0 and std.mem.order(u8, e.min_key, key) == .gt) break;
                    if (!e.overlapsRange(key, key, false)) continue;
                    if (e.reader.range_tombstones.len == 0 and !e.reader.mayContain(key)) continue;
                    switch (try e.reader.getWithCallback(key, snap, ctx, cb)) {
                        .found => return true,
                        .tombstone => return false,
                        .not_found => {},
                    }
                }
            }
            return false;
        }

        for (fallback_candidates.items) |reader| {
            switch (try reader.getWithCallback(key, snap, ctx, cb)) {
                .found => return true,
                .tombstone => return false,
                .not_found => {},
            }
        }

        return false;
    }

    /// Rare OOM fallback when `sst_view == null` after compaction view build failed.
    /// Caller MUST hold `self.sync.rwlock` (shared or exclusive).
    fn collectFallbackPointCandidatesLocked(
        self: *const LsmEngine,
        key: []const u8,
        out: *std.ArrayList(*SstableReader),
    ) LsmError!void {
        const l0 = self.manifest.levels[0].items;
        var l0_i: usize = l0.len;
        while (l0_i > 0) {
            l0_i -= 1;
            const meta = l0[l0_i];
            if (!meta.overlapsRange(key, key, false)) continue;
            const reader = self.readers.get(meta.id) orelse return error.CorruptSstable;
            if (reader.range_tombstones.len == 0 and !reader.mayContain(key)) continue;
            try out.ensureUnusedCapacity(self.allocator, 1);
            reader.retain();
            out.appendAssumeCapacity(reader);
        }

        for (self.manifest.levels[1..]) |lvl| {
            const items = lvl.items;
            var idx = lowerBoundLevel(items, key);
            while (idx < items.len) : (idx += 1) {
                const meta = items[idx];
                if (meta.min_key.len > 0 and std.mem.order(u8, meta.min_key, key) == .gt) break;
                if (!meta.overlapsRange(key, key, false)) continue;
                const reader = self.readers.get(meta.id) orelse return error.CorruptSstable;
                if (reader.range_tombstones.len == 0 and !reader.mayContain(key)) continue;
                try out.ensureUnusedCapacity(self.allocator, 1);
                reader.retain();
                out.appendAssumeCapacity(reader);
            }
        }
    }

    /// Hints the OS page cache (`fadvise(WILLNEED)`) to prefetch cold SSTable data blocks for `keys`
    /// concurrently. Performs zero syscalls when keys are resolved in MemTables or hot in BlockCache.
    pub fn prefetchKeys(self: *const LsmEngine, keys: []const []const u8, snap_seq: u64) void {
        if (keys.len == 0 or self.isPoisoned()) return;

        const PrefetchReq = struct {
            handle: FileHandle,
            offset: u64,
            size: u32,
        };

        var pending_keys: [64][]const u8 = undefined;
        var pending_len: usize = 0;
        var view_opt: ?*SstView = null;

        {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();

            if (self.isPoisoned()) return;
            const effective_snap = self.effectiveReadSeqLocked(if (snap_seq == 0) null else snap_seq);
            if (effective_snap == 0) return;

            const v = self.activeSstViewLocked() orelse return;
            if (v.total_ssts == 0) return;

            outer: for (keys) |key| {
                if (pending_len >= pending_keys.len) break;

                // Skip keys already resolved in active or immutable memtables
                if (self.active_mem.mem.get(key, effective_snap) != .not_found) continue;

                if (self.imm_mems.items.len > 0) {
                    var mi: usize = self.imm_mems.items.len;
                    while (mi > 0) {
                        mi -= 1;
                        if (self.imm_mems.items[mi].mem.get(key, effective_snap) != .not_found) {
                            continue :outer;
                        }
                    }
                }

                pending_keys[pending_len] = key;
                pending_len += 1;
            }

            if (pending_len == 0) return;
            v.retain();
            view_opt = v;
        }

        const view = view_opt.?;
        defer view.release();

        const bc = self.sync.block_cache;
        var reqs: [64]PrefetchReq = undefined;
        var req_len: usize = 0;

        // Run all Bloom checks, block-index binary searches, and cache probes OUTSIDE `rwlock`
        outer_sst: for (pending_keys[0..pending_len]) |key| {
            if (req_len >= reqs.len) break;

            // Check L0 newest to oldest
            var hit_l0 = false;
            for (view.levels[0]) |e| {
                if (!e.overlapsRange(key, key, false)) continue;
                if (!e.reader.mayContain(key)) continue;
                if (e.reader.findBlockHandleForKey(key)) |blk| {
                    hit_l0 = true;
                    if (!bc.hasBlock(e.reader.cacheFileId(), blk.offset)) {
                        const fh = e.reader.fileHandle();
                        var dup = false;
                        for (reqs[0..req_len]) |existing| {
                            if (existing.handle == fh and existing.offset == blk.offset) {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup) {
                            reqs[req_len] = .{
                                .handle = fh,
                                .offset = blk.offset,
                                .size = blk.size,
                            };
                            req_len += 1;
                            if (req_len >= reqs.len) break :outer_sst;
                        }
                    }
                }
            }
            if (hit_l0) continue :outer_sst;

            // Check L1..Ln via binary search; stop on the first level whose Bloom filter hits
            for (view.levels[1..]) |lvl| {
                if (lvl.len == 0) continue;
                var idx = lowerBoundViewLevel(lvl, key);
                var level_hit = false;
                while (idx < lvl.len) : (idx += 1) {
                    const e = lvl[idx];
                    if (e.min_key.len > 0 and std.mem.order(u8, e.min_key, key) == .gt) break;
                    if (!e.overlapsRange(key, key, false)) continue;
                    if (!e.reader.mayContain(key)) continue;
                    if (e.reader.findBlockHandleForKey(key)) |blk| {
                        level_hit = true;
                        if (!bc.hasBlock(e.reader.cacheFileId(), blk.offset)) {
                            const fh = e.reader.fileHandle();
                            var dup = false;
                            for (reqs[0..req_len]) |existing| {
                                if (existing.handle == fh and existing.offset == blk.offset) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                reqs[req_len] = .{
                                    .handle = fh,
                                    .offset = blk.offset,
                                    .size = blk.size,
                                };
                                req_len += 1;
                                if (req_len >= reqs.len) break :outer_sst;
                            }
                        }
                        break;
                    }
                }
                if (level_hit) break;
            }
        }

        for (reqs[0..req_len]) |req| {
            self.io.advise(req.handle, req.offset, req.size, .willneed);
        }
    }

    /// Opens a streaming MVCC iterator over `[start_key, end_key)` at `snapshot_seq`.
    /// Acquires `rwlock.lockShared()` only to retain MemTable and SSTable references (zero disk I/O
    /// and zero full-range MemTable copies under lock), then constructs & seeks `SnapshotIterator`
    /// completely outside `rwlock` with lazy chunked active-memtable reads, prefix Bloom pruning,
    /// and lazy `LevelConcatSource` for L1..Ln.
    pub fn iterator(
        self: *const LsmEngine,
        start_key: []const u8,
        end_key: []const u8,
        snapshot_seq: ?u64,
    ) LsmError!SnapshotIterator {
        if (self.isPoisoned()) return error.EnginePoisoned;

        // Extract canonical prefix when `[start_key, end_key)` is strictly confined to a single prefix
        const scan_prefix: ?[]const u8 = blk: {
            if (end_key.len == 0) break :blk null;
            const sp = bloom_mod.extractKeyPrefix(start_key) orelse break :blk null;
            const ep = bloom_mod.extractKeyPrefix(end_key) orelse break :blk null;
            if (std.mem.eql(u8, sp, ep)) break :blk sp;
            break :blk null;
        };

        var snap: u64 = 0;

        var live_mem_ptr: ?*MemTable = null;
        defer if (live_mem_ptr) |m| m.release();
        var live_mem_rts: std.ArrayList(mem_mod.RangeTombstone) = .empty;
        defer live_mem_rts.deinit(self.allocator);

        var pinned_list: std.ArrayList(*MemTable) = .empty;
        defer {
            for (pinned_list.items) |m| m.release();
            pinned_list.deinit(self.allocator);
        }

        var direct_ssts: std.ArrayList(*const SstableReader) = .empty;
        defer {
            for (direct_ssts.items) |r| r.release();
            direct_ssts.deinit(self.allocator);
        }

        var level_ssts: [man_mod.max_levels - 1]std.ArrayList(*const SstableReader) = @splat(.empty);
        defer {
            for (&level_ssts) |*lvl| {
                for (lvl.items) |r| r.release();
                lvl.deinit(self.allocator);
            }
        }

        var view_opt: ?*SstView = null;
        defer if (view_opt) |v| v.release();

        // 1. Brief shared lock: capture snapshot watermark, active range tombstones, and retain refs only!
        {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();

            if (self.isPoisoned()) return error.EnginePoisoned;
            snap = self.effectiveReadSeqLocked(snapshot_seq);

            if (snap > 0) {
                if (!self.active_mem.mem.isEmpty()) {
                    self.active_mem.mem.retain();
                    live_mem_ptr = self.active_mem.mem;
                    for (self.active_mem.mem.range_tombstones.items) |rt| {
                        if (rt.seq > snap) continue;
                        if (rt.end_key.len > 0 and start_key.len > 0 and std.mem.order(u8, start_key, rt.end_key) != .lt) continue;
                        if (end_key.len > 0 and std.mem.order(u8, rt.start_key, end_key) != .lt) continue;
                        try live_mem_rts.append(self.allocator, rt);
                    }
                }

                // Retain per-memtable atomic refcounts on immutable memtables (newest to oldest)
                if (self.imm_mems.items.len > 0) {
                    try pinned_list.ensureTotalCapacity(self.allocator, self.imm_mems.items.len);
                    var mi: usize = self.imm_mems.items.len;
                    while (mi > 0) {
                        mi -= 1;
                        const m = self.imm_mems.items[mi].mem;
                        m.retain();
                        pinned_list.appendAssumeCapacity(m);
                    }
                }

                if (self.activeSstViewLocked()) |v| {
                    if (v.total_ssts > 0) {
                        v.retain();
                        view_opt = v;
                    }
                } else {
                    // Rare OOM fallback when sst_view == null
                    const l0 = self.manifest.levels[0].items;
                    var l0_i: usize = l0.len;
                    while (l0_i > 0) {
                        l0_i -= 1;
                        const meta = l0[l0_i];
                        if (!overlapsScan(meta, start_key, end_key)) continue;
                        const r = self.readers.get(meta.id) orelse return error.CorruptSstable;
                        if (scan_prefix) |pfx| {
                            if (r.range_tombstones.len == 0 and !r.mayContainPrefix(pfx)) continue;
                        }
                        try direct_ssts.ensureUnusedCapacity(self.allocator, 1);
                        r.retain();
                        direct_ssts.appendAssumeCapacity(r);
                    }

                    for (self.manifest.levels[1..], 0..) |lvl, li| {
                        const items = lvl.items;
                        var idx = lowerBoundLevel(items, start_key);
                        while (idx < items.len) : (idx += 1) {
                            const meta = items[idx];
                            if (end_key.len > 0 and meta.min_key.len > 0 and std.mem.order(u8, meta.min_key, end_key) == .gt) {
                                break;
                            }
                            if (!overlapsScan(meta, start_key, end_key)) continue;
                            const r = self.readers.get(meta.id) orelse return error.CorruptSstable;
                            if (scan_prefix) |pfx| {
                                if (r.range_tombstones.len == 0 and !r.mayContainPrefix(pfx)) continue;
                            }
                            if (r.blocks.len == 0) {
                                try direct_ssts.ensureUnusedCapacity(self.allocator, 1);
                                r.retain();
                                direct_ssts.appendAssumeCapacity(r);
                            } else {
                                try level_ssts[li].ensureUnusedCapacity(self.allocator, 1);
                                r.retain();
                                level_ssts[li].appendAssumeCapacity(r);
                            }
                        }
                    }
                }
            }
        }

        // Filter overlapping SSTables from immutable SstView completely OUTSIDE `rwlock`
        if (view_opt) |view| {
            // Overlapping L0 SSTables (pre-ordered newest to oldest) with prefix Bloom pruning
            for (view.levels[0]) |e| {
                if (!e.overlapsRange(start_key, end_key, end_key.len == 0)) continue;
                if (scan_prefix) |pfx| {
                    if (e.reader.range_tombstones.len == 0 and !e.reader.mayContainPrefix(pfx)) continue;
                }
                try direct_ssts.ensureUnusedCapacity(self.allocator, 1);
                e.reader.retain();
                direct_ssts.appendAssumeCapacity(e.reader);
            }

            // Overlapping L1..Ln SSTables via binary search + prefix Bloom pruning
            for (view.levels[1..], 0..) |lvl, li| {
                if (lvl.len == 0) continue;
                var idx = lowerBoundViewLevel(lvl, start_key);
                while (idx < lvl.len) : (idx += 1) {
                    const e = lvl[idx];
                    if (end_key.len > 0 and e.min_key.len > 0 and std.mem.order(u8, e.min_key, end_key) == .gt) {
                        break;
                    }
                    if (!e.overlapsRange(start_key, end_key, end_key.len == 0)) continue;
                    if (scan_prefix) |pfx| {
                        if (e.reader.range_tombstones.len == 0 and !e.reader.mayContainPrefix(pfx)) continue;
                    }
                    if (e.reader.blocks.len == 0) {
                        try direct_ssts.ensureUnusedCapacity(self.allocator, 1);
                        e.reader.retain();
                        direct_ssts.appendAssumeCapacity(e.reader);
                    } else {
                        try level_ssts[li].ensureUnusedCapacity(self.allocator, 1);
                        e.reader.retain();
                        level_ssts[li].appendAssumeCapacity(e.reader);
                    }
                }
            }
        }

        // 2. Construct & seek SnapshotIterator COMPLETELY OUTSIDE `rwlock` (zero disk I/O under lock!)
        var pin: ?*IterPin = null;
        defer if (pin) |p| p.release();

        var mems: std.ArrayList(*const MemTable) = .empty;
        defer mems.deinit(self.allocator);

        if (pinned_list.items.len > 0) {
            var pinned_mems_owned = try pinned_list.toOwnedSlice(self.allocator);
            errdefer {
                for (pinned_mems_owned) |m| m.release();
                if (pinned_mems_owned.len > 0) self.allocator.free(pinned_mems_owned);
            }
            const created_pin = try IterPin.create(self.allocator, pinned_mems_owned);
            pinned_mems_owned = &.{};
            pin = created_pin;
            try mems.ensureTotalCapacity(self.allocator, created_pin.pinned_mems.len);
            for (created_pin.pinned_mems) |pm| {
                mems.appendAssumeCapacity(pm);
            }
        }

        var ssts_arg: std.ArrayList(*const SstableReader) = .empty;
        defer ssts_arg.deinit(self.allocator);
        if (pin) |p| {
            try ssts_arg.append(self.allocator, &p.sentinel_reader);
        }
        try ssts_arg.appendSlice(self.allocator, direct_ssts.items);

        var level_slices: [man_mod.max_levels - 1][]const *const SstableReader = undefined;
        var level_slice_count: usize = 0;
        for (level_ssts) |lvl| {
            if (lvl.items.len == 1) {
                try ssts_arg.append(self.allocator, lvl.items[0]);
            } else if (lvl.items.len > 1) {
                level_slices[level_slice_count] = lvl.items;
                level_slice_count += 1;
            }
        }

        const live_mem_cfg: ?mvcc_mod.LiveMemConfig = if (live_mem_ptr) |lm| .{
            .mem = lm,
            .rwlock = &self.sync.rwlock,
            .snapshot_seq = snap,
            .range_tombstones = live_mem_rts.items,
        } else null;

        return SnapshotIterator.initExtended(
            self.allocator,
            snap,
            start_key,
            end_key,
            live_mem_cfg,
            mems.items,
            ssts_arg.items,
            level_slices[0..level_slice_count],
        );
    }

    fn metaMaxLessThan(meta: SstableMeta, key: []const u8) bool {
        if (meta.has_unbounded_range_del) return false;
        if (meta.max_key.len == 0) return true;
        return std.mem.order(u8, meta.max_key, key) == .lt;
    }

    /// Binary-searches a sorted, non-overlapping L1..Ln level for the first SSTable
    /// whose effective upper bound (`max_key`, or `+inf` if `has_unbounded_range_del`) is `>= target_key`.
    fn lowerBoundLevel(items: []const SstableMeta, target_key: []const u8) usize {
        if (target_key.len == 0) return 0;
        var lo: usize = 0;
        var hi: usize = items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (metaMaxLessThan(items[mid], target_key)) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    fn lowerBoundViewLevel(items: []const SstViewEntry, target_key: []const u8) usize {
        if (target_key.len == 0) return 0;
        var lo: usize = 0;
        var hi: usize = items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (items[mid].maxLessThan(target_key)) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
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
        self.sync.rwlock.lockShared();
        defer self.sync.rwlock.unlockShared();
        const seq = self.effectiveReadSeqLocked(null);
        self.sync.mvcc_mutex.lock();
        defer self.sync.mvcc_mutex.unlock();
        return self.mvcc.openSnapshot(seq);
    }

    pub fn releaseSnapshot(self: *LsmEngine, snap: Snapshot) void {
        self.sync.mvcc_mutex.lock();
        defer self.sync.mvcc_mutex.unlock();
        self.mvcc.releaseSnapshot(snap);
    }

    /// Flushes active and immutable MemTables to L0 SSTables and persists Manifest atomically.
    pub fn flush(self: *LsmEngine) anyerror!void {
        if (self.isPoisoned()) return error.EnginePoisoned;
        if (self.wal.isPipelineBatchOpen()) return error.WriteStall;
        self.waitForWalPipelineDrain();
        if (self.isPoisoned()) return error.EnginePoisoned;

        self.sync.write_mutex.lock();
        defer self.sync.write_mutex.unlock();

        if (self.isPoisoned()) return error.EnginePoisoned;
        if (self.pipeline_batch_open) return error.WriteStall;
        self.wal.syncActive() catch |err| {
            // WAL sync failed; ensure `next_seq` is past all written WAL frames
            // and fail-stop (poison engine) so un-synced frames can never diverge or reuse sequences.
            {
                self.sync.rwlock.lock();
                defer self.sync.rwlock.unlock();
                const wal_high = self.wal.highest_written_seq;
                if (self.next_seq <= wal_high) {
                    self.next_seq = wal_high + 1;
                    self.applied_seq.store(wal_high, .release);
                }
            }
            self.setPoisoned();
            return err;
        };

        {
            self.sync.rwlock.lock();
            defer self.sync.rwlock.unlock();
            const synced_seq = if (self.next_seq > 0) self.next_seq - 1 else 0;
            self.advanceDurableSeq(synced_seq);
            try self.rotateActiveMemLocked();
        }

        self.sync.bg_work_mutex.lock();
        defer self.sync.bg_work_mutex.unlock();

        while (try self.flushOneImmUnderBgLock(false)) {}

        const should_compact = blk: {
            self.sync.rwlock.lockShared();
            defer self.sync.rwlock.unlockShared();
            break :blk self.config.auto_compact_on_flush and self.manifest.levels[0].items.len >= self.config.l0_compaction_trigger;
        };
        if (should_compact) {
            _ = try self.compactStepUnderBgLock(false);
        }
    }

    pub fn compactStep(self: *LsmEngine) anyerror!CompactionStepOutcome {
        if (self.isPoisoned()) return error.EnginePoisoned;
        self.sync.bg_work_mutex.lock();
        defer self.sync.bg_work_mutex.unlock();
        return self.compactStepUnderBgLock(false);
    }

    /// Creates a consistent MVCC checkpoint (flushing active memtable to immutable SSTables)
    /// returning the serialized Manifest, list of live SSTable relative paths, and retained
    /// `*SstableReader` references so background compaction CANNOT delete checkpointed SSTables
    /// until `Checkpoint.deinit()` runs.
    pub fn createCheckpoint(self: *LsmEngine, out_allocator: Allocator) anyerror!Checkpoint {
        if (self.isPoisoned()) return error.EnginePoisoned;
        const snap = try self.openSnapshot();
        defer self.releaseSnapshot(snap);

        try self.flush();

        self.sync.rwlock.lockShared();
        defer self.sync.rwlock.unlockShared();

        const manifest_bytes = try self.manifest.encodeBytes(out_allocator);
        errdefer out_allocator.free(manifest_bytes);

        var paths: std.ArrayList([]u8) = .empty;
        errdefer {
            for (paths.items) |p| out_allocator.free(p);
            paths.deinit(out_allocator);
        }
        var pinned_readers: std.ArrayList(*SstableReader) = .empty;
        errdefer {
            for (pinned_readers.items) |r| r.release();
            pinned_readers.deinit(out_allocator);
        }

        for (self.manifest.levels) |lvl| {
            for (lvl.items) |meta| {
                const reader = self.readers.get(meta.id) orelse return error.CorruptSstable;
                try paths.ensureUnusedCapacity(out_allocator, 1);
                try pinned_readers.ensureUnusedCapacity(out_allocator, 1);
                const rel = try std.fmt.allocPrint(out_allocator, "sst/sst_{d:0>8}.sst", .{meta.id});
                reader.retain();
                paths.appendAssumeCapacity(rel);
                pinned_readers.appendAssumeCapacity(reader);
            }
        }

        const checkpoint_seq: u64 = if (self.manifest.next_seq > 0) self.manifest.next_seq - 1 else 0;
        const checkpoint_ts_ns: i64 = self.clock.nowNs();
        const wal_min_seg: u64 = @max(@as(u64, 1), self.manifest.wal_min_segment);

        return .{
            .database_epoch = self.manifest.database_epoch,
            .seq = checkpoint_seq,
            .manifest_bytes = manifest_bytes,
            .segment_paths = try paths.toOwnedSlice(out_allocator),
            .pinned_readers = try pinned_readers.toOwnedSlice(out_allocator),
            .ts_ns = checkpoint_ts_ns,
            .wal_min_segment = wal_min_seg,
        };
    }

    pub fn bumpDatabaseEpoch(self: *LsmEngine) LsmError!u64 {
        if (self.isPoisoned()) return error.EnginePoisoned;

        self.sync.bg_work_mutex.lock();
        defer self.sync.bg_work_mutex.unlock();

        self.sync.rwlock.lock();
        defer self.sync.rwlock.unlock();

        if (self.isPoisoned()) return error.EnginePoisoned;

        const prev = self.manifest.database_epoch;
        self.manifest.database_epoch = prev + 1;
        var renamed = false;
        self.manifest.saveWithRenameFlag(&renamed) catch |err| {
            if (renamed) {
                self.setPoisoned();
            } else {
                self.manifest.database_epoch = prev;
            }
            return err;
        };
        return self.manifest.database_epoch;
    }

    pub fn setDatabaseEpoch(self: *LsmEngine, new_epoch: u64) anyerror!void {
        if (self.isPoisoned()) return error.EnginePoisoned;

        self.sync.bg_work_mutex.lock();
        defer self.sync.bg_work_mutex.unlock();

        self.sync.rwlock.lock();
        defer self.sync.rwlock.unlock();

        if (self.isPoisoned()) return error.EnginePoisoned;
        if (self.manifest.database_epoch == new_epoch) return;

        const prev = self.manifest.database_epoch;
        self.manifest.database_epoch = new_epoch;
        var renamed = false;
        self.manifest.saveWithRenameFlag(&renamed) catch |err| {
            if (renamed) {
                self.setPoisoned();
            } else {
                self.manifest.database_epoch = prev;
            }
            return err;
        };
    }

    pub fn stats(self: *const LsmEngine) LsmStats {
        const comp_cfg = self.config.compactionConfig();
        const bc_stats = self.sync.block_cache.stats();

        self.sync.rwlock.lockShared();
        defer self.sync.rwlock.unlockShared();

        const physical = self.wal.bytesWritten() + self.sst_bytes_written;
        const wa: f64 = if (self.logical_bytes_written == 0)
            1.0
        else
            @as(f64, @floatFromInt(physical)) / @as(f64, @floatFromInt(self.logical_bytes_written));

        var total_ssts: usize = 0;
        for (self.manifest.levels) |lvl| total_ssts += lvl.items.len;

        self.sync.mvcc_mutex.lock();
        const active_snaps = self.mvcc.activeCount();
        self.sync.mvcc_mutex.unlock();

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
            .active_snapshots = active_snaps,
            .write_stall_active = comp_mod.isWriteStalled(&self.manifest, comp_cfg),
            .block_cache_hits = bc_stats.hits,
            .block_cache_misses = bc_stats.misses,
            .block_cache_evictions = bc_stats.evictions,
            .block_cache_bytes = bc_stats.current_bytes,
            .group_commit_batches = self.sync.group_commit_batches.load(.monotonic),
            .group_commit_fsyncs = self.sync.group_commit_fsyncs.load(.monotonic),
            .group_commit_max_group_size = self.sync.group_commit_max_group_size.load(.monotonic),
            .bg_flushes_completed = self.sync.bg_flushes_completed.load(.monotonic),
            .bg_compactions_completed = self.sync.bg_compactions_completed.load(.monotonic),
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

test "LsmEngine global BlockCache caches SSTable blocks and invalidates compacted files" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1111);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "cache_db", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 3,
        .auto_compact_on_flush = false,
        .block_cache_bytes = 64 * 1024,
    });
    defer db.close();

    // Flush 3 L0 SSTables
    for (0..3) |i| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [48]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "cache-key-{d:0>3}", .{i});
        const v = try std.fmt.bufPrint(&vbuf, "cache-value-payload-{d:0>3}", .{i});
        _ = try db.applyBatch(&.{.{ .key = k, .value = v }}, &.{}, true);
        try db.flush();
    }

    // First read populates block cache (miss -> insert)
    {
        const v0 = (try db.get("cache-key-000", null)).?;
        defer testing.allocator.free(v0);
        try testing.expectEqualStrings("cache-value-payload-000", v0);
    }
    const st_after_first = db.stats();
    try testing.expect(st_after_first.block_cache_misses >= 1);
    try testing.expect(st_after_first.block_cache_bytes > 0);

    // Second read hits block cache
    {
        const v0 = (try db.get("cache-key-000", null)).?;
        defer testing.allocator.free(v0);
        try testing.expectEqualStrings("cache-value-payload-000", v0);
    }
    const st_after_second = db.stats();
    try testing.expect(st_after_second.block_cache_hits >= 1);

    // Compact L0 -> L1: old L0 SSTable blocks must be invalidated from BlockCache!
    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
    try testing.expectEqual(@as(usize, 0), db.stats().block_cache_bytes);

    // Re-read after compaction succeeds from L1 and repopulates cache
    for (0..3) |i| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [48]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "cache-key-{d:0>3}", .{i});
        const v_exp = try std.fmt.bufPrint(&vbuf, "cache-value-payload-{d:0>3}", .{i});
        const got = (try db.get(k, null)).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(v_exp, got);
    }
    try testing.expect(db.stats().block_cache_bytes > 0);
}

test "LsmEngine concurrent multi-threaded Leader-Follower Group Commit coalesces fsyncs with 100% integrity" {
    if (comptime !can_use_threads) return;
    const testing = std.testing;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clock = io_mod.RealClock.init(testing.io);

    var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clock.clock(), "gc_db", .{
        .max_memtable_bytes = 256 * 1024,
        .enable_group_commit = true,
        .background_compaction = false,
    });
    defer db.close();

    const num_writers = 8;
    const writes_per_writer = 25;
    const total_writes = num_writers * writes_per_writer;

    var ready_count = std.atomic.Value(u32).init(0);
    var failed = std.atomic.Value(bool).init(false);

    const WriterCtx = struct {
        db: *LsmEngine,
        tid: usize,
        ready: *std.atomic.Value(u32),
        failed: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            _ = ctx.ready.fetchAdd(1, .acq_rel);
            while (ctx.ready.load(.acquire) < num_writers) {
                std.atomic.spinLoopHint();
            }
            for (0..writes_per_writer) |i| {
                var kbuf: [32]u8 = undefined;
                var vbuf: [48]u8 = undefined;
                const k = std.fmt.bufPrint(&kbuf, "w{d:0>2}-k{d:0>4}", .{ ctx.tid, i }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                const v = std.fmt.bufPrint(&vbuf, "val-{d:0>2}-{d:0>4}", .{ ctx.tid, i }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                var wb = WriteBatch.init(testing.allocator);
                defer wb.deinit();
                wb.put(k, v) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                _ = ctx.db.applyWriteBatch(&wb, true) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
            }
        }
    };

    var threads: [num_writers]std.Thread = undefined;
    for (0..num_writers) |t| {
        threads[t] = try std.Thread.spawn(.{}, WriterCtx.run, .{WriterCtx{
            .db = &db,
            .tid = t,
            .ready = &ready_count,
            .failed = &failed,
        }});
    }
    for (threads) |th| th.join();

    try testing.expect(!failed.load(.monotonic));

    const st = db.stats();
    try testing.expectEqual(@as(u64, total_writes), st.group_commit_batches);
    try testing.expectEqual(@as(u64, total_writes), st.current_seq);
    // Coalescing MUST produce strictly fewer fsyncs than total concurrent writes!
    try testing.expect(st.group_commit_fsyncs < total_writes);
    try testing.expect(st.group_commit_max_group_size >= 2);

    // Verify 100% of written keys and values
    for (0..num_writers) |t| {
        for (0..writes_per_writer) |i| {
            var kbuf: [32]u8 = undefined;
            var vbuf: [48]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "w{d:0>2}-k{d:0>4}", .{ t, i });
            const v_exp = try std.fmt.bufPrint(&vbuf, "val-{d:0>2}-{d:0>4}", .{ t, i });
            const got = (try db.get(k, null)).?;
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(v_exp, got);
        }
    }
}

test "LsmEngine background flush, L0->L1 compaction, and parallel MVCC readers under continuous writes" {
    if (comptime !can_use_threads) return;
    const testing = std.testing;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clock = io_mod.RealClock.init(testing.io);

    var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clock.clock(), "bg_mvcc_db", .{
        .max_memtable_bytes = 2048,
        .sstable_block_bytes = 512,
        .l0_compaction_trigger = 3,
        .l0_stall_count = 16,
        .auto_compact_on_flush = true,
        .block_cache_bytes = 128 * 1024,
        .enable_group_commit = true,
        .background_compaction = true,
        .max_immutable_memtables = 4,
    });
    defer db.close();

    // Seed baseline keys and pin an MVCC snapshot BEFORE concurrent overwrites start!
    const baseline_count = 32;
    for (0..baseline_count) |i| {
        var kbuf: [32]u8 = undefined;
        var vbuf: [48]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "base-{d:0>4}", .{i});
        const v = try std.fmt.bufPrint(&vbuf, "initial-v0-{d:0>4}", .{i});
        _ = try db.applyBatch(&.{.{ .key = k, .value = v }}, &.{}, true);
    }
    const pinned_snap = try db.openSnapshot();
    defer db.releaseSnapshot(pinned_snap);

    const num_writers = 4;
    const writes_per_writer = 60;
    const num_readers = 4;

    var writers_done = std.atomic.Value(bool).init(false);
    var failed = std.atomic.Value(bool).init(false);

    const WriterCtx = struct {
        db: *LsmEngine,
        tid: usize,
        failed: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            for (0..writes_per_writer) |i| {
                var kbuf: [32]u8 = undefined;
                var vbuf: [96]u8 = undefined;
                // Mix new keys and overwrites of baseline keys (to test MVCC snapshot isolation!)
                const k = if (i % 6 == 0)
                    std.fmt.bufPrint(&kbuf, "base-{d:0>4}", .{(ctx.tid * 7 + i) % baseline_count}) catch {
                        ctx.failed.store(true, .monotonic);
                        return;
                    }
                else
                    std.fmt.bufPrint(&kbuf, "live-{d:0>2}-{d:0>4}", .{ ctx.tid, i }) catch {
                        ctx.failed.store(true, .monotonic);
                        return;
                    };
                const v = std.fmt.bufPrint(&vbuf, "updated-payload-from-t{d:0>2}-step-{d:0>4}-padding-0123456789abcdef", .{ ctx.tid, i }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                _ = ctx.db.applyBatch(&.{.{ .key = k, .value = v }}, &.{}, (i % 4) == 0) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
            }
        }
    };

    const ReaderCtx = struct {
        db: *LsmEngine,
        pinned_seq: u64,
        done: *std.atomic.Value(bool),
        failed: *std.atomic.Value(bool),
        reads_completed: *std.atomic.Value(u64),

        fn run(ctx: @This()) void {
            var iter_count: usize = 0;
            while (!ctx.done.load(.acquire) or iter_count < 10) : (iter_count += 1) {
                // 1. Point lookups at pinned MVCC snapshot MUST ALWAYS observe initial-v0!
                const idx = iter_count % baseline_count;
                var kbuf: [32]u8 = undefined;
                var vbuf: [48]u8 = undefined;
                const k = std.fmt.bufPrint(&kbuf, "base-{d:0>4}", .{idx}) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                const v_exp = std.fmt.bufPrint(&vbuf, "initial-v0-{d:0>4}", .{idx}) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                const got = (ctx.db.get(k, ctx.pinned_seq) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                }) orelse {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                defer testing.allocator.free(got);
                if (!std.mem.eql(u8, got, v_exp)) {
                    ctx.failed.store(true, .monotonic);
                    return;
                }

                // 2. Latest point read + streaming SnapshotIterator scan (nested get inside iterator!)
                var it = ctx.db.iterator("base-", "base.", ctx.pinned_seq) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                defer it.deinit();
                var seen: usize = 0;
                while (it.next() catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                }) |view| {
                    seen += 1;
                    // Exercise calling `get` while holding an open `SnapshotIterator` (verifies zero RwLock deadlock!)
                    if (seen == 1) {
                        if (ctx.db.get(view.key, null) catch {
                            ctx.failed.store(true, .monotonic);
                            return;
                        }) |latest_v| {
                            testing.allocator.free(latest_v);
                        }
                    }
                }
                if (seen != baseline_count) {
                    ctx.failed.store(true, .monotonic);
                    return;
                }

                _ = ctx.reads_completed.fetchAdd(1, .monotonic);
            }
        }
    };

    var reads_completed = std.atomic.Value(u64).init(0);
    var writer_threads: [num_writers]std.Thread = undefined;
    var reader_threads: [num_readers]std.Thread = undefined;

    for (0..num_readers) |r| {
        reader_threads[r] = try std.Thread.spawn(.{}, ReaderCtx.run, .{ReaderCtx{
            .db = &db,
            .pinned_seq = pinned_snap.seq,
            .done = &writers_done,
            .failed = &failed,
            .reads_completed = &reads_completed,
        }});
    }
    for (0..num_writers) |w| {
        writer_threads[w] = try std.Thread.spawn(.{}, WriterCtx.run, .{WriterCtx{
            .db = &db,
            .tid = w,
            .failed = &failed,
        }});
    }

    for (writer_threads) |th| th.join();
    writers_done.store(true, .release);
    for (reader_threads) |th| th.join();

    try testing.expect(!failed.load(.monotonic));
    try testing.expect(reads_completed.load(.monotonic) >= num_readers * 10);

    // Flush remaining active/immutable memtables and verify background flushes & compactions occurred
    try db.flush();
    const st = db.stats();
    try testing.expect(st.bg_flushes_completed >= 1);
    try testing.expect(st.bg_compactions_completed >= 1 or st.total_sst_count >= 1);

    // Verify 100% of live keys written by all writer threads are intact
    for (0..num_writers) |w| {
        for (0..writes_per_writer) |i| {
            if (i % 6 == 0) continue; // overwritten baseline key
            var kbuf: [32]u8 = undefined;
            var vbuf: [96]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "live-{d:0>2}-{d:0>4}", .{ w, i });
            const v_exp = try std.fmt.bufPrint(&vbuf, "updated-payload-from-t{d:0>2}-step-{d:0>4}-padding-0123456789abcdef", .{ w, i });
            const got = (try db.get(k, null)).?;
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(v_exp, got);
        }
    }

    // Verify pinned snapshot STILL sees all 32 original baseline values even after L0->L1 compaction!
    for (0..baseline_count) |i| {
        var kbuf: [32]u8 = undefined;
        var vbuf: [48]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "base-{d:0>4}", .{i});
        const v_exp = try std.fmt.bufPrint(&vbuf, "initial-v0-{d:0>4}", .{i});
        const got = (try db.get(k, pinned_snap.seq)).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(v_exp, got);
    }
}

test "LsmEngine applyWriteBatchDeferredSync + syncWal tracks durableSeq and fails closed on corruption" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(611);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var frame2_offset: u64 = 0;
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "c6_deferred", .{});
        defer db.close();

        try testing.expectEqual(@as(u64, 0), db.durableSeq());

        var wb1 = WriteBatch.init(testing.allocator);
        defer wb1.deinit();
        try wb1.put("k1", "val1");
        const s1 = try db.applyWriteBatchDeferredSync(&wb1);
        try testing.expectEqual(@as(u64, 1), s1);
        try testing.expectEqual(@as(u64, 0), db.durableSeq());

        frame2_offset = db.wal.active_offset;

        var wb2 = WriteBatch.init(testing.allocator);
        defer wb2.deinit();
        try wb2.put("k2", "val2");
        const s2 = try db.applyWriteBatchDeferredSync(&wb2);
        try testing.expectEqual(@as(u64, 2), s2);

        var wb3 = WriteBatch.init(testing.allocator);
        defer wb3.deinit();
        try wb3.put("k3", "val3");
        const s3 = try db.applyWriteBatchDeferredSync(&wb3);
        try testing.expectEqual(@as(u64, 3), s3);
        try testing.expectEqual(@as(u64, 0), db.durableSeq());

        try db.syncWal(3);
        try testing.expectEqual(@as(u64, 3), db.durableSeq());
    }

    // Corrupt a payload byte inside frame 2: reopen MUST fail closed with CorruptWal (NOT truncate!)
    {
        const h = try sio.open("c6_deferred/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, frame2_offset + wal_mod.frame_header_bytes);
        b[0] ^= 0xFF;
        try sio.pwriteAll(h, &b, frame2_offset + wal_mod.frame_header_bytes);
        try sio.fsync(h);
    }

    try testing.expectError(
        error.CorruptWal,
        LsmEngine.open(testing.allocator, sio, clock.clock(), "c6_deferred", .{}),
    );
}

test "LsmEngine GroupCommit isolates FrameTooLarge without failing sibling writers" {
    if (comptime !can_use_threads) return;
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clock = io_mod.RealClock.init(testing.io);

    var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clock.clock(), "c6_gc_isolate", .{
        .wal_max_frame_bytes = 256,
        .enable_group_commit = true,
        .background_compaction = false,
    });
    defer db.close();

    // 1. Concurrent writers: 6 normal writers + 2 oversized FrameTooLarge writers
    const num_good = 6;
    const num_bad = 2;
    const total_threads = num_good + num_bad;
    var ready = std.atomic.Value(u32).init(0);
    var good_ok = std.atomic.Value(u32).init(0);
    var bad_rejected = std.atomic.Value(u32).init(0);
    var unexpected_err = std.atomic.Value(bool).init(false);

    const Ctx = struct {
        db: *LsmEngine,
        tid: usize,
        is_oversized: bool,
        ready: *std.atomic.Value(u32),
        good_ok: *std.atomic.Value(u32),
        bad_rejected: *std.atomic.Value(u32),
        unexpected_err: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            _ = ctx.ready.fetchAdd(1, .acq_rel);
            while (ctx.ready.load(.acquire) < total_threads) {
                std.atomic.spinLoopHint();
            }
            for (0..10) |i| {
                if (ctx.is_oversized) {
                    var big_val: [400]u8 = @splat('Z');
                    _ = ctx.db.applyBatch(&.{.{ .key = "oversized", .value = &big_val }}, &.{}, true) catch |err| {
                        if (err == error.FrameTooLarge) {
                            _ = ctx.bad_rejected.fetchAdd(1, .monotonic);
                            continue;
                        }
                        ctx.unexpected_err.store(true, .monotonic);
                        return;
                    };
                    ctx.unexpected_err.store(true, .monotonic);
                    return;
                } else {
                    var kbuf: [32]u8 = undefined;
                    const k = std.fmt.bufPrint(&kbuf, "ok-{d}-{d}", .{ ctx.tid, i }) catch {
                        ctx.unexpected_err.store(true, .monotonic);
                        return;
                    };
                    _ = ctx.db.applyBatch(&.{.{ .key = k, .value = "good-val" }}, &.{}, true) catch {
                        ctx.unexpected_err.store(true, .monotonic);
                        return;
                    };
                    _ = ctx.good_ok.fetchAdd(1, .monotonic);
                }
            }
        }
    };

    var threads: [total_threads]std.Thread = undefined;
    for (0..total_threads) |t| {
        threads[t] = try std.Thread.spawn(.{}, Ctx.run, .{Ctx{
            .db = &db,
            .tid = t,
            .is_oversized = (t >= num_good),
            .ready = &ready,
            .good_ok = &good_ok,
            .bad_rejected = &bad_rejected,
            .unexpected_err = &unexpected_err,
        }});
    }
    for (threads) |th| th.join();

    try testing.expect(!unexpected_err.load(.monotonic));
    try testing.expectEqual(@as(u32, num_good * 10), good_ok.load(.monotonic));
    try testing.expectEqual(@as(u32, num_bad * 10), bad_rejected.load(.monotonic));
    try testing.expectEqual(@as(u64, num_good * 10), db.durableSeq());

    // 2. Also directly test leader-level per-waiter isolation (even if an oversized waiter reached the leader).
    const small_payload = try wal_mod.encodeBatchPayload(testing.allocator, &.{.{ .key = "sib1", .value = "v1" }}, &.{});
    defer testing.allocator.free(small_payload);
    var big_buf: [400]u8 = @splat('X');
    const big_payload = try wal_mod.encodeBatchPayload(testing.allocator, &.{.{ .key = "big", .value = &big_buf }}, &.{});
    defer testing.allocator.free(big_payload);
    const small_payload2 = try wal_mod.encodeBatchPayload(testing.allocator, &.{.{ .key = "sib2", .value = "v2" }}, &.{});
    defer testing.allocator.free(small_payload2);

    var w3 = CommitWaiter{
        .entries = &.{.{ .key = "sib2", .value = "v2" }},
        .range_deletes = &.{},
        .payload = small_payload2,
        .durable_flag = true,
        .fsync_now = true,
    };
    var w2 = CommitWaiter{
        .entries = &.{.{ .key = "big", .value = &big_buf }},
        .range_deletes = &.{},
        .payload = big_payload,
        .durable_flag = true,
        .fsync_now = true,
        .next = &w3,
    };
    var w1 = CommitWaiter{
        .entries = &.{.{ .key = "sib1", .value = "v1" }},
        .range_deletes = &.{},
        .payload = small_payload,
        .durable_flag = true,
        .fsync_now = true,
        .next = &w2,
    };

    try db.executeGroupCommitLeader(&w1, 3);
    try testing.expect(w1.err == null);
    try testing.expectEqual(error.FrameTooLarge, w2.err.?);
    try testing.expect(w3.err == null);
    try testing.expectEqual(w1.assigned_seq + 1, w3.assigned_seq);

    const v1 = (try db.get("sib1", null)).?;
    defer testing.allocator.free(v1);
    try testing.expectEqualStrings("v1", v1);
    const v2 = (try db.get("sib2", null)).?;
    defer testing.allocator.free(v2);
    try testing.expectEqualStrings("v2", v2);
    try testing.expect((try db.get("big", null)) == null);
}

test "Checkpoint retains SstableReaders across concurrent compaction until Checkpoint.deinit()" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(612);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "d6_cp_pin", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 3,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    // Flush 3 L0 SSTables so compaction is eligible
    for (0..3) |i| {
        var kbuf: [24]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "cp-key-{d:0>3}", .{i});
        _ = try db.applyBatch(&.{.{ .key = k, .value = "checkpoint-pinned-value" }}, &.{}, true);
        try db.flush();
    }
    try testing.expectEqual(@as(usize, 3), db.manifest.levels[0].items.len);

    // Take checkpoint: retains all 3 L0 SstableReaders
    const cp = try db.createCheckpoint(testing.allocator);
    try testing.expectEqual(@as(usize, 3), cp.segment_paths.len);
    try testing.expectEqual(@as(usize, 3), cp.pinned_readers.len);

    // Run compaction while Checkpoint is held! Old L0 SSTs are compacted into L1 and marked for deletion.
    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
    try testing.expectEqual(@as(usize, 0), db.manifest.levels[0].items.len);

    // Every SSTable file referenced by `cp` MUST still exist and be readable on disk!
    for (cp.segment_paths) |rel| {
        const bytes = try db.store.readSegmentBytes(testing.allocator, rel);
        defer testing.allocator.free(bytes);
        try testing.expect(bytes.len > sst_mod.footer_bytes);
    }

    // Copy one old L0 path to verify it is deleted as soon as `cp.deinit()` releases the readers.
    const old_l0_path = try testing.allocator.dupe(u8, cp.segment_paths[0]);
    defer testing.allocator.free(old_l0_path);

    cp.deinit(testing.allocator);

    // After Checkpoint.deinit(), the compacted old L0 SSTable file is removed!
    try testing.expectError(error.FileNotFound, db.store.readSegmentBytes(testing.allocator, old_l0_path));
}

test "WAL archival pin prevents deleting unarchived sealed WAL segments until setArchivedWalSegment advances" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(613);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "d6_wal_pin", .{
        .wal_segment_bytes = 128,
        .max_memtable_bytes = 4096,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    db.enableWalArchivalPin(true);
    try testing.expect(db.isWalArchivalPinEnabled());

    // Write enough to rotate across segments 1, 2, 3 and flush
    const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (0..6) |i| {
        var kbuf: [24]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "wal-pin-k-{d}", .{i});
        _ = try db.applyBatch(&.{.{ .key = k, .value = pad }}, &.{}, true);
    }
    try db.flush();

    try testing.expect(db.wal.activeSegmentId() >= 3);

    // Because archived_wal_segment_id == 0, ALL sealed WAL segments (>= 1) MUST still exist!
    {
        const segs = try db.wal.listSegments(testing.allocator);
        defer wal_mod.Wal.freeSegments(testing.allocator, segs);
        try testing.expect(segs.len >= 3);
        try testing.expectEqual(@as(u64, 1), segs[0].id);
    }

    // Advance archived watermark to segment 1 -> segment 1 is pruned, segment 2+ remain pinned!
    db.setArchivedWalSegment(1);
    try testing.expectEqual(@as(u64, 1), db.archivedWalSegmentId());
    {
        const segs = try db.wal.listSegments(testing.allocator);
        defer wal_mod.Wal.freeSegments(testing.allocator, segs);
        try testing.expectEqual(@as(u64, 2), segs[0].id);
    }

    // Advance archived watermark to activeSegmentId - 1 -> all sealed segments pruned, active kept!
    const active_id = db.wal.activeSegmentId();
    db.setArchivedWalSegment(active_id - 1);
    {
        const segs = try db.wal.listSegments(testing.allocator);
        defer wal_mod.Wal.freeSegments(testing.allocator, segs);
        try testing.expectEqual(@as(usize, 1), segs.len);
        try testing.expectEqual(active_id, segs[0].id);
    }
}

test "Per-memtable refcounting keeps pinned memtable alive for iterator while unpinned retired memtables free immediately" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(614);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "d6_mem_ref", .{
        .max_memtable_bytes = 4096,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    _ = try db.applyBatch(&.{.{ .key = "a", .value = "v1" }}, &.{}, true);
    var it = try db.iterator("a", "b", null);
    defer it.deinit();

    // Flush several memtables while `it` remains open: each retired memtable is freed immediately
    // (no global retired_mems list accumulating behind `it`!) and `it` remains valid.
    for (0..5) |i| {
        var kbuf: [24]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "k-{d}", .{i});
        _ = try db.applyBatch(&.{.{ .key = k, .value = "v" }}, &.{}, true);
        try db.flush();
    }

    const first = (try it.next()).?;
    try testing.expectEqualStrings("a", first.key);
    try testing.expectEqualStrings("v1", first.value);
    try testing.expect((try it.next()) == null);
}

test "LsmEngine deferred-sync unacknowledged reordered corruption boots cleanly, while post-syncWal final-frame & len corruption fail closed" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(2024);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Part 1: Unacknowledged deferred-sync frames before syncWal() with reordered corruption -> boots cleanly!
    var unacked_frame2_offset: u64 = 0;
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "f2_lsm_unacked", .{});
        defer db.close();

        var wb1 = WriteBatch.init(testing.allocator);
        defer wb1.deinit();
        try wb1.put("acked", "v1");
        _ = try db.applyWriteBatch(&wb1, true);
        try testing.expectEqual(@as(u64, 1), db.durableSeq());

        unacked_frame2_offset = db.wal.active_offset;
        var wb2 = WriteBatch.init(testing.allocator);
        defer wb2.deinit();
        try wb2.put("unacked-2", "v2");
        _ = try db.applyWriteBatchDeferredSync(&wb2);

        var wb3 = WriteBatch.init(testing.allocator);
        defer wb3.deinit();
        try wb3.put("unacked-3", "v3");
        _ = try db.applyWriteBatchDeferredSync(&wb3);
        // Crash before syncWal()!
    }
    // Simulate reordered power-loss corruption of unacknowledged frame 2 while frame 3 is intact
    {
        const h = try sio.open("f2_lsm_unacked/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, unacked_frame2_offset + wal_mod.frame_header_bytes);
        b[0] ^= 0xFF;
        try sio.pwriteAll(h, &b, unacked_frame2_offset + wal_mod.frame_header_bytes);
        try sio.fsync(h);
    }
    {
        var db2 = try LsmEngine.open(testing.allocator, sio, clock.clock(), "f2_lsm_unacked", .{});
        defer db2.close();

        const v1 = (try db2.get("acked", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("v1", v1);
        try testing.expect((try db2.get("unacked-2", null)) == null);
        try testing.expect((try db2.get("unacked-3", null)) == null);

        // Verify public atomic isPoisoned / setPoisoned API
        try testing.expect(!db2.isPoisoned());
        db2.setPoisoned();
        try testing.expect(db2.isPoisoned());
        try testing.expectError(error.EnginePoisoned, db2.get("acked", null));
    }

    // Part 2: After syncWal(), corrupting the FINAL frame (`frame_end == file_size`) fails closed!
    var final_frame_offset: u64 = 0;
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "f2_lsm_final", .{});
        defer db.close();

        var wb1 = WriteBatch.init(testing.allocator);
        defer wb1.deinit();
        try wb1.put("k1", "v1");
        _ = try db.applyWriteBatchDeferredSync(&wb1);

        final_frame_offset = db.wal.active_offset;
        var wb2 = WriteBatch.init(testing.allocator);
        defer wb2.deinit();
        try wb2.put("k2", "v2-last");
        _ = try db.applyWriteBatchDeferredSync(&wb2);

        try db.syncWal(2);
        try testing.expectEqual(@as(u64, 2), db.durableSeq());
        try testing.expectEqual(@as(u64, 2), db.wal.persistedDurableSeq());
    }
    {
        const h = try sio.open("f2_lsm_final/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, final_frame_offset + wal_mod.frame_header_bytes);
        b[0] ^= 0x55;
        try sio.pwriteAll(h, &b, final_frame_offset + wal_mod.frame_header_bytes);
        try sio.fsync(h);
    }
    try testing.expectError(
        error.CorruptWal,
        LsmEngine.open(testing.allocator, sio, clock.clock(), "f2_lsm_final", .{}),
    );
}

test "LsmEngine.open rejects missing intermediate unflushed WAL segment and recovers from torn dual-slot wal_durable.meta" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(3010);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Part 1: Missing intermediate unflushed WAL segment -> LsmEngine.open MUST fail closed with CorruptWal!
    var middle_seg_id: u64 = 0;
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "g3_lsm_gap", .{
            .max_memtable_bytes = 64 * 1024,
            .wal_segment_bytes = 256,
            .auto_compact_on_flush = false,
        });
        defer db.close();

        // Flush base seq 1..2 into SSTables (`flushed_seq = 2`)
        _ = try db.applyBatch(&.{.{ .key = "base1", .value = "v1" }}, &.{}, true);
        _ = try db.applyBatch(&.{.{ .key = "base2", .value = "v2" }}, &.{}, true);
        try db.flush();

        // Write unflushed frames spanning 3 distinct WAL segments
        const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        const seg_a = db.wal.activeSegmentId();
        _ = try db.applyBatch(&.{.{ .key = "u1", .value = pad }}, &.{}, true);
        try db.wal.rotateSegment();
        middle_seg_id = db.wal.activeSegmentId();
        try testing.expect(middle_seg_id > seg_a);
        _ = try db.applyBatch(&.{.{ .key = "u2", .value = pad }}, &.{}, true);
        try db.wal.rotateSegment();
        _ = try db.applyBatch(&.{.{ .key = "u3", .value = pad }}, &.{}, true);
        try testing.expect(db.wal.activeSegmentId() > middle_seg_id);
    }

    const mid_path = try std.fmt.allocPrint(testing.allocator, "g3_lsm_gap/wal/wal_{d:0>8}.log", .{middle_seg_id});
    defer testing.allocator.free(mid_path);
    try sio.remove(mid_path);

    try testing.expectError(
        error.CorruptWal,
        LsmEngine.open(testing.allocator, sio, clock.clock(), "g3_lsm_gap", .{}),
    );

    // Part 2: Torn newer slot in dual-slot wal_durable.meta -> LsmEngine.open falls back to intact slot and boots!
    var newer_slot: u1 = 0;
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "g3_lsm_dual", .{});
        defer db.close();
        _ = try db.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
        _ = try db.applyBatch(&.{.{ .key = "k2", .value = "v2" }}, &.{}, true);
        _ = try db.applyBatch(&.{.{ .key = "k3", .value = "v3" }}, &.{}, true);
        newer_slot = db.wal.durable_meta_slot;
    }
    {
        const mh = try sio.open("g3_lsm_dual/wal/wal_durable.meta", .{ .read = true, .write = true });
        defer sio.close(mh);
        const tear_off: u64 = @as(u64, newer_slot) * wal_mod.wal_durable_slot_bytes + 8;
        const bad: [4]u8 = .{ 0xFF, 0x00, 0xFF, 0x00 };
        try sio.pwriteAll(mh, &bad, tear_off);
        try sio.fsync(mh);
    }
    {
        var db2 = try LsmEngine.open(testing.allocator, sio, clock.clock(), "g3_lsm_dual", .{});
        defer db2.close();
        for ([_][2][]const u8{ .{ "k1", "v1" }, .{ "k2", "v2" }, .{ "k3", "v3" } }) |kv| {
            const got = (try db2.get(kv[0], null)).?;
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(kv[1], got);
        }
    }
}

test "DurableMetaFailed after WAL fsync advances next_seq, poisons LSM, blocks duplicate seq, and recovers cleanly" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(7101);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Part 1: applyBatch (sync=true) hits wal_durable.meta failure AFTER WAL fsync succeeds
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "h1_apply_meta_fail", .{});
        defer db.close();

        const seq1 = try db.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
        try testing.expectEqual(@as(u64, 1), seq1);
        const offset_after_1 = db.wal.active_offset;

        // Close underlying wal_durable.meta handle so persistDurableWatermark fails AFTER WAL fsync
        if (db.wal.durable_meta_handle) |mh| {
            sio.close(mh);
        }
        try testing.expectError(
            error.DurableMetaFailed,
            db.applyBatch(&.{.{ .key = "k2", .value = "v2-fsynced" }}, &.{}, true),
        );
        // Prevent double-close in db.close()
        db.wal.durable_meta_handle = null;

        // WAL frame for seq 2 MUST remain intact on disk, next_seq MUST advance to 3, and LSM MUST be poisoned!
        try testing.expect(db.wal.active_offset > offset_after_1);
        try testing.expectEqual(@as(u64, 3), db.next_seq);
        try testing.expect(db.isPoisoned());

        const offset_after_2 = db.wal.active_offset;
        // Second LSM write BEFORE reopening MUST fail with EnginePoisoned and NEVER write duplicate seq 2!
        try testing.expectError(
            error.EnginePoisoned,
            db.applyBatch(&.{.{ .key = "k3", .value = "v3-blocked" }}, &.{}, true),
        );
        try testing.expectEqual(offset_after_2, db.wal.active_offset);
        try testing.expectEqual(@as(u64, 3), db.next_seq);
    }

    // Reopen MUST recover cleanly with zero CorruptWal, recovering both k1 and fsynced k2 (and NOT k3)!
    {
        var db2 = try LsmEngine.open(testing.allocator, sio, clock.clock(), "h1_apply_meta_fail", .{});
        defer db2.close();
        try testing.expect(!db2.isPoisoned());
        try testing.expectEqual(@as(u64, 3), db2.next_seq);

        const v1 = (try db2.get("k1", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("v1", v1);

        const v2 = (try db2.get("k2", null)).?;
        defer testing.allocator.free(v2);
        try testing.expectEqualStrings("v2-fsynced", v2);

        try testing.expect((try db2.get("k3", null)) == null);
    }

    // Part 2: syncWal hits wal_durable.meta failure AFTER WAL fsync succeeds
    {
        var db = try LsmEngine.open(testing.allocator, sio, clock.clock(), "h1_syncwal_meta_fail", .{});
        defer db.close();

        var wb1 = WriteBatch.init(testing.allocator);
        defer wb1.deinit();
        try wb1.put("d1", "val1");
        _ = try db.applyWriteBatchDeferredSync(&wb1);

        if (db.wal.durable_meta_handle) |mh| {
            sio.close(mh);
        }
        try testing.expectError(error.DurableMetaFailed, db.syncWal(1));
        db.wal.durable_meta_handle = null;

        try testing.expect(db.isPoisoned());
        try testing.expectEqual(@as(u64, 2), db.next_seq);
        const off_after_sync = db.wal.active_offset;

        try testing.expectError(
            error.EnginePoisoned,
            db.applyBatch(&.{.{ .key = "d2", .value = "blocked" }}, &.{}, true),
        );
        try testing.expectEqual(off_after_sync, db.wal.active_offset);
    }
    {
        var db2 = try LsmEngine.open(testing.allocator, sio, clock.clock(), "h1_syncwal_meta_fail", .{});
        defer db2.close();
        const v1 = (try db2.get("d1", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("val1", v1);
        try testing.expect((try db2.get("d2", null)) == null);
    }
}

test "Deferred-sync bypasses nested group commit without double-counting group_commit_batches" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1501);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w15_deferred_gc", .{
        .enable_group_commit = true,
        .background_compaction = false,
    });
    defer db.close();

    for (0..3) |i| {
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        var kbuf: [16]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "dk-{d}", .{i});
        try wb.put(k, "val");
        _ = try db.applyWriteBatchDeferredSync(&wb);
    }

    // Before syncWal, deferred batches MUST NOT have entered LSM group commit or incremented group_commit_batches!
    const pre = db.stats();
    try testing.expectEqual(@as(u64, 0), pre.group_commit_batches);
    try testing.expectEqual(@as(u64, 0), pre.group_commit_fsyncs);

    try db.syncWal(3);
    const post = db.stats();
    try testing.expectEqual(@as(u64, 3), post.group_commit_batches);
    try testing.expectEqual(@as(u64, 1), post.group_commit_fsyncs);
}

test "Binary search L1+, prefix Bloom pruning, lazy LevelConcatIterator, and prefetchKeys" {
    const testing = std.testing;
    const codec = @import("../codec/mod.zig").storage_codec;
    const Path = @import("../model/mod.zig").Path;

    var rng = io_mod.Rng.init(1502);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    // Counting StorageIO wrapper to observe `advise(.willneed)` calls from `prefetchKeys`
    const AdviseSpy = struct {
        inner: StorageIO,
        willneed_calls: usize = 0,

        fn storageIO(self: *@This()) StorageIO {
            return .{
                .ptr = self,
                .vtable = &.{
                    .open = openFn,
                    .close = closeFn,
                    .pread = preadFn,
                    .pwrite = pwriteFn,
                    .fsync = fsyncFn,
                    .truncate = truncateFn,
                    .fileSize = fileSizeFn,
                    .rename = renameFn,
                    .remove = removeFn,
                    .listDir = listDirFn,
                    .mkdirAll = mkdirAllFn,
                    .syncDir = syncDirFn,
                    .advise = adviseFn,
                },
            };
        }

        fn openFn(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.open(path, flags);
        }
        fn closeFn(ptr: *anyopaque, h: FileHandle) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.inner.close(h);
        }
        fn preadFn(ptr: *anyopaque, h: FileHandle, buf: []u8, off: u64) StorageError!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.pread(h, buf, off);
        }
        fn pwriteFn(ptr: *anyopaque, h: FileHandle, data: []const u8, off: u64) StorageError!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.pwrite(h, data, off);
        }
        fn fsyncFn(ptr: *anyopaque, h: FileHandle) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.fsync(h);
        }
        fn truncateFn(ptr: *anyopaque, h: FileHandle, nl: u64) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.truncate(h, nl);
        }
        fn fileSizeFn(ptr: *anyopaque, h: FileHandle) StorageError!u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.fileSize(h);
        }
        fn renameFn(ptr: *anyopaque, o: []const u8, n: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.rename(o, n);
        }
        fn removeFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.remove(p);
        }
        fn listDirFn(ptr: *anyopaque, p: []const u8, alloc: Allocator) StorageError![][]u8 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.listDir(p, alloc);
        }
        fn mkdirAllFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.mkdirAll(p);
        }
        fn syncDirFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.syncDir(p);
        }
        fn adviseFn(ptr: *anyopaque, _: FileHandle, _: u64, _: u64, advice: io_mod.storage_io.FileAdvice) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (advice == .willneed) self.willneed_calls += 1;
        }
    };

    var spy = AdviseSpy{ .inner = sim.storageIO() };

    var db = try LsmEngine.open(testing.allocator, spy.storageIO(), clock.clock(), "w15_l1_opt", .{
        .max_memtable_bytes = 64 * 1024,
        .sstable_block_bytes = 256,
        .sstable_target_file_bytes = 512,
        .l0_compaction_trigger = 2,
        .auto_compact_on_flush = false,
        .block_cache_bytes = 256 * 1024,
    });
    defer db.close();

    // Write records across 2 partitions ("acme" and "beta") into multiple L0 SSTs, then compact into multiple L1 SSTs
    var acme_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (acme_keys.items) |k| testing.allocator.free(k);
        acme_keys.deinit(testing.allocator);
    }

    for (0..30) |i| {
        var pbuf: [48]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>3}", .{i});
        const rk = try codec.encodeRecordKey(testing.allocator, "acme", try Path.parse(pstr));
        try acme_keys.append(testing.allocator, rk);
        var vbuf: [96]u8 = undefined;
        const val = try std.fmt.bufPrint(&vbuf, "acme-payload-record-{d:0>3}-padding-0123456789abcdef", .{i});
        _ = try db.applyBatch(&.{.{ .key = rk, .value = val }}, &.{}, true);
        if (i == 14) try db.flush();
    }
    for (0..5) |i| {
        var pbuf: [48]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/beta/posts/b{d:0>3}", .{i});
        const rk = try codec.encodeRecordKey(testing.allocator, "beta", try Path.parse(pstr));
        defer testing.allocator.free(rk);
        _ = try db.applyBatch(&.{.{ .key = rk, .value = "beta-payload-0123456789abcdef" }}, &.{}, true);
    }
    try db.flush();

    // Compact L0 -> L1 producing multiple sorted non-overlapping L1 SSTables
    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
    try testing.expectEqual(@as(usize, 0), db.manifest.levels[0].items.len);
    try testing.expect(db.manifest.levels[1].items.len >= 3);

    // 1. Cold prefetchKeys issues `.willneed` advice for cold L1 blocks!
    const probe_keys: []const []const u8 = &.{ acme_keys.items[0], acme_keys.items[15], acme_keys.items[29] };
    spy.willneed_calls = 0;
    db.prefetchKeys(probe_keys, 0);
    try testing.expect(spy.willneed_calls >= 1);

    // 2. Point lookups via binary-searched L1 succeed and warm the BlockCache
    for (acme_keys.items, 0..) |rk, i| {
        var vbuf: [96]u8 = undefined;
        const exp = try std.fmt.bufPrint(&vbuf, "acme-payload-record-{d:0>3}-padding-0123456789abcdef", .{i});
        const got = (try db.get(rk, null)).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(exp, got);
    }

    // 3. Hot prefetchKeys issues ZERO `.willneed` syscalls once blocks are cached!
    spy.willneed_calls = 0;
    db.prefetchKeys(probe_keys, 0);
    try testing.expectEqual(@as(usize, 0), spy.willneed_calls);

    // 4. Prefix-scoped scan over "beta" returns exact 5 records via prefix Bloom + LevelConcatSource
    const beta_range = try codec.encodeRecordPrefixRange(testing.allocator, "beta", try Path.parse("/orgs/beta/posts"));
    defer beta_range.deinit(testing.allocator);
    const beta_rows = try db.scan(beta_range.start, beta_range.end, null, testing.allocator);
    defer freeScanResults(testing.allocator, beta_rows);
    try testing.expectEqual(@as(usize, 5), beta_rows.len);

    // 5. Prefix-scoped scan over absent partition "gamma" skips all L1 SSTables via prefix Bloom (0 extra misses!)
    const misses_before = db.stats().block_cache_misses;
    const gamma_range = try codec.encodeRecordPrefixRange(testing.allocator, "gamma", try Path.parse("/orgs/gamma/posts"));
    defer gamma_range.deinit(testing.allocator);
    const gamma_rows = try db.scan(gamma_range.start, gamma_range.end, null, testing.allocator);
    defer freeScanResults(testing.allocator, gamma_rows);
    try testing.expectEqual(@as(usize, 0), gamma_rows.len);
    try testing.expectEqual(misses_before, db.stats().block_cache_misses);
}

test "LsmEngine.getPinnedWithCallback zero-copy hits across MemTable, ImmMem, L0/L1 SSTables, tombstones, and snapshots" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1610);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w16_pinned_cb", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 2,
        .auto_compact_on_flush = false,
        .block_cache_bytes = 64 * 1024,
    });
    defer db.close();

    // Write L1 SSTable keys
    const s1 = try db.applyBatch(&.{
        .{ .key = "k_sst_1", .value = "sst-val-1" },
        .{ .key = "k_del", .value = "alive-v1" },
        .{ .key = "k_rdel", .value = "range-v1" },
    }, &.{}, true);
    try db.flush();
    _ = try db.applyBatch(&.{
        .{ .key = "k_sst_2", .value = "sst-val-2" },
    }, &.{}, true);
    try db.flush();
    _ = try db.compactStep();
    try testing.expect(db.manifest.levels[1].items.len >= 1);

    // Write active MemTable keys + point tombstone + range tombstone
    _ = try db.applyBatch(&.{
        .{ .key = "k_mem", .value = "mem-val-live" },
        .{ .key = "k_del", .is_tombstone = true },
    }, &.{
        .{ .start_key = "k_rdel", .end_key = "k_rdel~" },
    }, true);

    const Capture = struct {
        buf: [64]u8 = undefined,
        len: usize = 0,
        calls: usize = 0,

        fn cb(self: *@This(), val: []const u8) anyerror!void {
            self.calls += 1;
            @memcpy(self.buf[0..val.len], val);
            self.len = val.len;
        }
    };

    // Active MemTable hit
    {
        var cap = Capture{};
        try testing.expect(try db.getPinnedWithCallback("k_mem", null, &cap, Capture.cb));
        try testing.expectEqual(@as(usize, 1), cap.calls);
        try testing.expectEqualStrings("mem-val-live", cap.buf[0..cap.len]);
    }
    // L1 SSTable hit
    {
        var cap = Capture{};
        try testing.expect(try db.getPinnedWithCallback("k_sst_1", null, &cap, Capture.cb));
        try testing.expectEqual(@as(usize, 1), cap.calls);
        try testing.expectEqualStrings("sst-val-1", cap.buf[0..cap.len]);
    }
    // Point tombstone returns false without calling callback
    {
        var cap = Capture{};
        try testing.expect(!(try db.getPinnedWithCallback("k_del", null, &cap, Capture.cb)));
        try testing.expectEqual(@as(usize, 0), cap.calls);
    }
    // Historical snapshot before tombstone still sees alive-v1!
    {
        var cap = Capture{};
        try testing.expect(try db.getPinnedWithCallback("k_del", s1, &cap, Capture.cb));
        try testing.expectEqualStrings("alive-v1", cap.buf[0..cap.len]);
    }
    // Range tombstone returns false without calling callback
    {
        var cap = Capture{};
        try testing.expect(!(try db.getPinnedWithCallback("k_rdel", null, &cap, Capture.cb)));
        try testing.expectEqual(@as(usize, 0), cap.calls);
    }
    // Absent key returns false
    {
        var cap = Capture{};
        try testing.expect(!(try db.getPinnedWithCallback("k_missing", null, &cap, Capture.cb)));
        try testing.expectEqual(@as(usize, 0), cap.calls);
    }
}

test "Pipelined 2-Phase Group Commit — durable visibility barrier, failed fsync poison propagation, and counter serialization" {
    if (comptime !can_use_threads) return;
    const testing = std.testing;

    // Controllable StorageIO wrapper that can pause or fail fsync on demand
    const GatedFsyncIO = struct {
        inner: StorageIO,
        mutex: SyncMutex = .init,
        cond: SyncCond = .init,
        block_next_fsync: bool = false,
        fsync_entered: bool = false,
        release_fsync: bool = false,
        fail_next_fsync: bool = false,

        fn storageIO(self: *@This()) StorageIO {
            return .{
                .ptr = self,
                .vtable = &.{
                    .open = openFn,
                    .close = closeFn,
                    .pread = preadFn,
                    .pwrite = pwriteFn,
                    .fsync = fsyncFn,
                    .truncate = truncateFn,
                    .fileSize = fileSizeFn,
                    .rename = renameFn,
                    .remove = removeFn,
                    .listDir = listDirFn,
                    .mkdirAll = mkdirAllFn,
                    .syncDir = syncDirFn,
                    .advise = adviseFn,
                },
            };
        }

        fn openFn(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.open(path, flags);
        }
        fn closeFn(ptr: *anyopaque, h: FileHandle) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.inner.close(h);
        }
        fn preadFn(ptr: *anyopaque, h: FileHandle, buf: []u8, off: u64) StorageError!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.pread(h, buf, off);
        }
        fn pwriteFn(ptr: *anyopaque, h: FileHandle, data: []const u8, off: u64) StorageError!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.pwrite(h, data, off);
        }
        fn fsyncFn(ptr: *anyopaque, h: FileHandle) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lock();
            if (self.block_next_fsync) {
                self.block_next_fsync = false;
                self.fsync_entered = true;
                self.cond.broadcast();
                while (!self.release_fsync) {
                    self.cond.wait(&self.mutex);
                }
                self.release_fsync = false;
            }
            const should_fail = self.fail_next_fsync;
            if (should_fail) self.fail_next_fsync = false;
            self.mutex.unlock();

            if (should_fail) return error.InputOutput;
            return self.inner.fsync(h);
        }
        fn truncateFn(ptr: *anyopaque, h: FileHandle, nl: u64) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.truncate(h, nl);
        }
        fn fileSizeFn(ptr: *anyopaque, h: FileHandle) StorageError!u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.fileSize(h);
        }
        fn renameFn(ptr: *anyopaque, o: []const u8, n: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.rename(o, n);
        }
        fn removeFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.remove(p);
        }
        fn listDirFn(ptr: *anyopaque, p: []const u8, alloc: Allocator) StorageError![][]u8 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.listDir(p, alloc);
        }
        fn mkdirAllFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.mkdirAll(p);
        }
        fn syncDirFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.syncDir(p);
        }
        fn adviseFn(ptr: *anyopaque, h: FileHandle, off: u64, len: u64, advice: io_mod.storage_io.FileAdvice) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.inner.advise(h, off, len, advice);
        }
    };

    // Part 1 & 3: Blocked fdatasync hides un-synced writes from readers, while Phase 1 of batch k+1
    // sees batch k's applied counter value and persists strictly in order on reopen!
    {
        var rng = io_mod.Rng.init(1620);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var gated = GatedFsyncIO{ .inner = sim.storageIO() };

        {
            var db = try LsmEngine.open(testing.allocator, gated.storageIO(), clock.clock(), "w16_pipe_ok", .{
                .wal_sync_durable_meta_per_commit = false,
            });
            defer db.close();

            // Seed counter = "0" durably
            _ = try db.applyBatch(&.{.{ .key = "counter", .value = "0" }}, &.{}, true);
            try testing.expectEqual(@as(u64, 1), db.latestDurableSeq());
            try testing.expectEqual(@as(u64, 1), db.latestAppliedSeq());

            // Batch k (Phase 1): counter 0 -> 1
            db.beginWalPipelineBatch();
            {
                const vis = db.beginAppliedVisibility();
                defer vis.deinit();
                const cur = (try db.get("counter", null)).?;
                defer testing.allocator.free(cur);
                try testing.expectEqualStrings("0", cur);

                var wb1 = WriteBatch.init(testing.allocator);
                defer wb1.deinit();
                try wb1.put("counter", "1");
                try wb1.put("k_batch1", "val1");
                _ = try db.applyWriteBatchDeferredSync(&wb1);
            }
            var ticket1 = try db.detachPendingWal(1);
            try testing.expectEqual(@as(u64, 1), db.latestDurableSeq());
            try testing.expectEqual(@as(u64, 2), db.latestAppliedSeq());

            // Arm gate so Batch k's Phase 2 fdatasync pauses mid-flight!
            gated.mutex.lock();
            gated.block_next_fsync = true;
            gated.mutex.unlock();

            var t1_err: ?anyerror = null;
            const SyncCtx = struct {
                eng: *LsmEngine,
                t: *WalFlushTicket,
                err_out: *?anyerror,
                fn run(c: @This()) void {
                    c.eng.syncDetachedWal(c.t) catch |e| {
                        c.err_out.* = e;
                    };
                }
            };
            const th1 = try std.Thread.spawn(.{}, SyncCtx.run, .{SyncCtx{ .eng = &db, .t = &ticket1, .err_out = &t1_err }});

            // Wait until Batch k is actively paused inside fsync()
            gated.mutex.lock();
            while (!gated.fsync_entered) {
                gated.cond.wait(&gated.mutex);
            }
            gated.mutex.unlock();

            // INVARIANT 1: Concurrent readers MUST NOT see un-synced Batch k writes!
            {
                const cval = (try db.get("counter", null)).?;
                defer testing.allocator.free(cval);
                try testing.expectEqualStrings("0", cval);
                try testing.expect((try db.get("k_batch1", null)) == null);

                var saw_batch1 = false;
                try testing.expect(!(try db.getPinnedWithCallback("k_batch1", null, &saw_batch1, struct {
                    fn cb(flag: *bool, _: []const u8) !void {
                        flag.* = true;
                    }
                }.cb)));
                try testing.expect(!saw_batch1);

                const rows = try db.scan("", "", null, testing.allocator);
                defer freeScanResults(testing.allocator, rows);
                try testing.expectEqual(@as(usize, 1), rows.len);
                try testing.expectEqualStrings("0", rows[0].value);
            }

            // INVARIANT 3: Batch k+1 runs Phase 1 IN PARALLEL while Batch k is still paused in fdatasync,
            // sees Batch k's applied counter ("1") via AppliedVisibilityGuard, and increments 1 -> 2!
            db.beginWalPipelineBatch();
            {
                const vis = db.beginAppliedVisibility();
                defer vis.deinit();
                const cur = (try db.get("counter", null)).?;
                defer testing.allocator.free(cur);
                try testing.expectEqualStrings("1", cur);

                var wb2 = WriteBatch.init(testing.allocator);
                defer wb2.deinit();
                try wb2.put("counter", "2");
                try wb2.put("k_batch2", "val2");
                _ = try db.applyWriteBatchDeferredSync(&wb2);
            }
            var ticket2 = try db.detachPendingWal(1);
            try testing.expectEqual(@as(u64, 3), db.latestAppliedSeq());
            try testing.expectEqual(@as(u64, 1), db.latestDurableSeq());

            // Launch Batch k+1's Phase 2 BEFORE Batch k finishes fsync — it MUST wait in strict FIFO order!
            var t2_err: ?anyerror = null;
            const th2 = try std.Thread.spawn(.{}, SyncCtx.run, .{SyncCtx{ .eng = &db, .t = &ticket2, .err_out = &t2_err }});

            // Readers STILL see only "0" while Batch k is paused!
            {
                const cval = (try db.get("counter", null)).?;
                defer testing.allocator.free(cval);
                try testing.expectEqualStrings("0", cval);
            }

            // Unblock Batch k's fsync -> both Batch k and Batch k+1 complete in strict FIFO order!
            gated.mutex.lock();
            gated.release_fsync = true;
            gated.cond.broadcast();
            gated.mutex.unlock();

            th1.join();
            th2.join();
            try testing.expect(t1_err == null);
            try testing.expect(t2_err == null);
            try testing.expectEqual(@as(u64, 3), db.latestDurableSeq());

            // Readers IMMEDIATELY observe counter = "2" and both batch keys!
            const final_c = (try db.get("counter", null)).?;
            defer testing.allocator.free(final_c);
            try testing.expectEqualStrings("2", final_c);
            const v1 = (try db.get("k_batch1", null)).?;
            defer testing.allocator.free(v1);
            try testing.expectEqualStrings("val1", v1);
            const v2 = (try db.get("k_batch2", null)).?;
            defer testing.allocator.free(v2);
            try testing.expectEqualStrings("val2", v2);
        }

        // Reopen from WAL and verify deterministic persistence in exact order!
        var db2 = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w16_pipe_ok", .{
            .wal_sync_durable_meta_per_commit = false,
        });
        defer db2.close();
        try testing.expectEqual(@as(u64, 3), db2.latestDurableSeq());
        const reopened_c = (try db2.get("counter", null)).?;
        defer testing.allocator.free(reopened_c);
        try testing.expectEqualStrings("2", reopened_c);
    }

    // Part 2: Failed fdatasync on Batch k poisons Batch k+1 so Batch k+1 NEVER returns Ok!
    {
        var rng = io_mod.Rng.init(1621);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var gated = GatedFsyncIO{ .inner = sim.storageIO() };

        var db = try LsmEngine.open(testing.allocator, gated.storageIO(), clock.clock(), "w16_pipe_fail", .{
            .wal_sync_durable_meta_per_commit = false,
        });
        defer db.close();

        // Batch k (Phase 1)
        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb1 = WriteBatch.init(testing.allocator);
            defer wb1.deinit();
            try wb1.put("k", "v1");
            _ = try db.applyWriteBatchDeferredSync(&wb1);
        }
        var t1 = try db.detachPendingWal(1);

        // Batch k+1 (Phase 1) applied right behind Batch k before Batch k's fsync fails
        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb2 = WriteBatch.init(testing.allocator);
            defer wb2.deinit();
            try wb2.put("k", "v2");
            _ = try db.applyWriteBatchDeferredSync(&wb2);
        }
        var t2 = try db.detachPendingWal(1);

        // Fail ONLY the 1st fsync (Batch k); Batch k+1 MUST STILL fail closed and NEVER return Ok!
        gated.mutex.lock();
        gated.fail_next_fsync = true;
        gated.mutex.unlock();

        try testing.expectError(error.InputOutput, db.syncDetachedWal(&t1));
        try testing.expect(db.isPoisoned());
        try testing.expectEqual(@as(u64, 0), db.latestDurableSeq());

        try testing.expectError(error.InputOutput, db.syncDetachedWal(&t2));
        try testing.expect(db.isPoisoned());
        try testing.expectEqual(@as(u64, 0), db.latestDurableSeq());
        try testing.expectError(error.EnginePoisoned, db.get("k", null));
    }

    // Part 4: MemTable Flush invariant — background flush waits until `durable_seq >= imm.max_seq`!
    {
        var rng = io_mod.Rng.init(1622);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var gated = GatedFsyncIO{ .inner = sim.storageIO() };

        var db = try LsmEngine.open(testing.allocator, gated.storageIO(), clock.clock(), "w16_flush_inv", .{
            .max_memtable_bytes = 96,
            .background_compaction = true,
            .auto_compact_on_flush = false,
            .wal_sync_durable_meta_per_commit = false,
        });
        defer db.close();
        try db.startBackgroundWorker();

        // Write enough in Phase 1 to rotate active_mem into imm_mems while un-synced
        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb = WriteBatch.init(testing.allocator);
            defer wb.deinit();
            try wb.put("big_k1", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            _ = try db.applyWriteBatchDeferredSync(&wb);

            var wb2 = WriteBatch.init(testing.allocator);
            defer wb2.deinit();
            try wb2.put("big_k2", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            _ = try db.applyWriteBatchDeferredSync(&wb2);
        }
        var ticket = try db.detachPendingWal(2);
        try testing.expect(db.stats().imm_memtable_count >= 1);

        // Give background worker plenty of time to wake; it MUST NOT flush the un-synced imm_mem to L0!
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 10) catch {};
        }
        try testing.expectEqual(@as(usize, 0), db.stats().l0_count);

        // Now complete Phase 2 fsync -> background worker unblocks and flushes cleanly!
        try db.syncDetachedWal(&ticket);
        var waits: usize = 0;
        while (db.stats().l0_count == 0 and waits < 500) : (waits += 1) {
            {
                var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                _ = std.posix.poll(&pfd, 2) catch {};
            }
        }
        try testing.expect(db.stats().l0_count >= 1);
    }
}

test "explicit future snapshot_seq clamped during Phase 2, post-poison reader isolation, bg flush refusal, quiesce, sync-mode flush, and syncWal guard" {
    const testing = std.testing;

    const FaultIO = struct {
        inner: StorageIO,
        mutex: SyncMutex = .init,
        cond: SyncCond = .init,
        block_next_fsync: bool = false,
        fsync_entered: bool = false,
        release_fsync: bool = false,
        fail_next_fsync: bool = false,
        fail_next_sync_dir_after_rename: bool = false,
        saw_manifest_rename: bool = false,

        fn storageIO(self: *@This()) StorageIO {
            return .{
                .ptr = self,
                .vtable = &.{
                    .open = openFn,
                    .close = closeFn,
                    .pread = preadFn,
                    .pwrite = pwriteFn,
                    .fsync = fsyncFn,
                    .truncate = truncateFn,
                    .fileSize = fileSizeFn,
                    .rename = renameFn,
                    .remove = removeFn,
                    .listDir = listDirFn,
                    .mkdirAll = mkdirAllFn,
                    .syncDir = syncDirFn,
                    .advise = adviseFn,
                },
            };
        }

        fn openFn(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.open(path, flags);
        }
        fn closeFn(ptr: *anyopaque, h: FileHandle) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.inner.close(h);
        }
        fn preadFn(ptr: *anyopaque, h: FileHandle, buf: []u8, off: u64) StorageError!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.pread(h, buf, off);
        }
        fn pwriteFn(ptr: *anyopaque, h: FileHandle, data: []const u8, off: u64) StorageError!usize {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.pwrite(h, data, off);
        }
        fn fsyncFn(ptr: *anyopaque, h: FileHandle) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lock();
            if (self.block_next_fsync) {
                self.block_next_fsync = false;
                self.fsync_entered = true;
                self.cond.broadcast();
                while (!self.release_fsync) {
                    self.cond.wait(&self.mutex);
                }
                self.release_fsync = false;
            }
            const should_fail = self.fail_next_fsync;
            if (should_fail) self.fail_next_fsync = false;
            self.mutex.unlock();

            if (should_fail) return error.InputOutput;
            return self.inner.fsync(h);
        }
        fn truncateFn(ptr: *anyopaque, h: FileHandle, nl: u64) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.truncate(h, nl);
        }
        fn fileSizeFn(ptr: *anyopaque, h: FileHandle) StorageError!u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.fileSize(h);
        }
        fn renameFn(ptr: *anyopaque, o: []const u8, n: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            try self.inner.rename(o, n);
            if (std.mem.endsWith(u8, n, "/MANIFEST")) {
                self.mutex.lock();
                self.saw_manifest_rename = true;
                self.mutex.unlock();
            }
        }
        fn removeFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.remove(p);
        }
        fn listDirFn(ptr: *anyopaque, p: []const u8, alloc: Allocator) StorageError![][]u8 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.listDir(p, alloc);
        }
        fn mkdirAllFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.inner.mkdirAll(p);
        }
        fn syncDirFn(ptr: *anyopaque, p: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.mutex.lock();
            const should_fail = self.fail_next_sync_dir_after_rename and self.saw_manifest_rename;
            if (should_fail) {
                self.fail_next_sync_dir_after_rename = false;
                self.saw_manifest_rename = false;
            }
            self.mutex.unlock();
            if (should_fail) return error.InputOutput;
            return self.inner.syncDir(p);
        }
        fn adviseFn(ptr: *anyopaque, h: FileHandle, off: u64, len: u64, advice: io_mod.storage_io.FileAdvice) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.inner.advise(h, off, len, advice);
        }
    };

    // 1. Explicit future snapshot_seq (and maxInt(u64)) clamped to durable_seq while Phase 2 is in flight,
    //    plus syncWal guard while pipeline_batch_open is true.
    {
        var rng = io_mod.Rng.init(1701);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var fio = FaultIO{ .inner = sim.storageIO() };

        var db = try LsmEngine.open(testing.allocator, fio.storageIO(), clock.clock(), "k5_clamp", .{
            .wal_sync_durable_meta_per_commit = false,
            .background_compaction = false,
        });
        defer db.close();

        _ = try db.applyBatch(&.{.{ .key = "k", .value = "durable-v1" }}, &.{}, true);
        try testing.expectEqual(@as(u64, 1), db.latestDurableSeq());

        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb = WriteBatch.init(testing.allocator);
            defer wb.deinit();
            try wb.put("k", "unsynced-v2");
            try wb.put("k_only_unsynced", "secret");
            _ = try db.applyWriteBatchDeferredSync(&wb);

            // syncWal MUST NOT clear coalesce_buf while pipeline_batch_open is true.
            try testing.expectError(error.WriteStall, db.syncWal(1));
        }
        var ticket = try db.detachPendingWal(1);
        try testing.expectEqual(@as(u64, 2), db.latestAppliedSeq());
        try testing.expectEqual(@as(u64, 1), db.latestDurableSeq());

        // While Phase 2 is in flight (inflight == 1), explicit future snapshot_seq (2 and maxInt(u64))
        // MUST clamp to durable_seq (1) across get, getPinnedWithCallback, iterator, and scan!
        for ([_]u64{ 2, 999, std.math.maxInt(u64) }) |future_seq| {
            const v = (try db.get("k", future_seq)).?;
            defer testing.allocator.free(v);
            try testing.expectEqualStrings("durable-v1", v);
            try testing.expect((try db.get("k_only_unsynced", future_seq)) == null);

            var got_cb = false;
            try testing.expect(!(try db.getPinnedWithCallback("k_only_unsynced", future_seq, &got_cb, struct {
                fn cb(flag: *bool, _: []const u8) !void {
                    flag.* = true;
                }
            }.cb)));
            try testing.expect(!got_cb);

            const rows = try db.scan("", "", future_seq, testing.allocator);
            defer freeScanResults(testing.allocator, rows);
            try testing.expectEqual(@as(usize, 1), rows.len);
            try testing.expectEqualStrings("durable-v1", rows[0].value);
        }

        // Complete Phase 2 -> now seq 2 becomes visible
        try db.syncDetachedWal(&ticket);
        try testing.expectEqual(@as(u64, 2), db.latestDurableSeq());
        const v2 = (try db.get("k", std.math.maxInt(u64))).?;
        defer testing.allocator.free(v2);
        try testing.expectEqualStrings("unsynced-v2", v2);
    }

    // 2. Poisoned engine reader isolation even after wal_pipeline_inflight == 0
    //    and sync-mode imm_mems flush after syncDetachedWal.
    {
        var rng = io_mod.Rng.init(1702);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var fio = FaultIO{ .inner = sim.storageIO() };

        var db = try LsmEngine.open(testing.allocator, fio.storageIO(), clock.clock(), "k5_poison_iso", .{
            .max_memtable_bytes = 96,
            .wal_sync_durable_meta_per_commit = false,
            .background_compaction = false,
            .auto_compact_on_flush = false,
        });
        defer db.close();

        _ = try db.applyBatch(&.{.{ .key = "base", .value = "v0" }}, &.{}, true);
        try testing.expectEqual(@as(u64, 1), db.latestDurableSeq());

        // First verify sync-mode imm flush on successful syncDetachedWal
        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb = WriteBatch.init(testing.allocator);
            defer wb.deinit();
            try wb.put("sync_imm_1", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            _ = try db.applyWriteBatchDeferredSync(&wb);

            var wb2 = WriteBatch.init(testing.allocator);
            defer wb2.deinit();
            try wb2.put("sync_imm_2", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            _ = try db.applyWriteBatchDeferredSync(&wb2);
        }
        var ok_ticket = try db.detachPendingWal(2);
        try testing.expect(db.stats().imm_memtable_count >= 1);
        try testing.expectEqual(@as(usize, 0), db.stats().l0_count);
        try db.syncDetachedWal(&ok_ticket);
        // Sync-mode syncDetachedWal MUST have flushed the eligible immutable memtable to L0!
        try testing.expectEqual(@as(usize, 0), db.stats().imm_memtable_count);
        try testing.expect(db.stats().l0_count >= 1);

        const durable_before_fail = db.latestDurableSeq();

        // Now fail Phase 2 -> inflight drops to 0, engine is poisoned!
        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb_fail = WriteBatch.init(testing.allocator);
            defer wb_fail.deinit();
            try wb_fail.put("base", "poisoned-uncommitted");
            _ = try db.applyWriteBatchDeferredSync(&wb_fail);
        }
        var fail_ticket = try db.detachPendingWal(1);
        fio.fail_next_fsync = true;
        try testing.expectError(error.InputOutput, db.syncDetachedWal(&fail_ticket));

        // Even though wal_pipeline_inflight == 0, poison MUST clamp latestSeq & openSnapshot to durable_seq
        // and reject all reader APIs with EnginePoisoned!
        try testing.expect(!db.isWalPipelineActive());
        try testing.expect(db.isPoisoned());
        try testing.expect(db.latestAppliedSeq() > durable_before_fail);
        try testing.expectEqual(durable_before_fail, db.latestSeq());
        const snap = try db.openSnapshot();
        defer db.releaseSnapshot(snap);
        try testing.expectEqual(durable_before_fail, snap.seq);
        try testing.expectError(error.EnginePoisoned, db.get("base", null));
        try testing.expectError(error.EnginePoisoned, db.get("base", std.math.maxInt(u64)));
        try testing.expectError(error.EnginePoisoned, db.iterator("", "", null));
    }

    // 3. Background flush refuses to publish an immutable memtable after Phase 2 fails & poisons,
    //    AND waitForWalPipelineQuiesce waits until inflight == 0 even when poisoned!
    if (comptime can_use_threads) {
        var rng = io_mod.Rng.init(1703);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var fio = FaultIO{ .inner = sim.storageIO() };

        var db = try LsmEngine.open(testing.allocator, fio.storageIO(), clock.clock(), "k5_bg_refuse", .{
            .max_memtable_bytes = 96,
            .background_compaction = true,
            .auto_compact_on_flush = false,
            .wal_sync_durable_meta_per_commit = false,
        });
        defer db.close();
        try db.startBackgroundWorker();

        db.beginWalPipelineBatch();
        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();
            var wb1 = WriteBatch.init(testing.allocator);
            defer wb1.deinit();
            try wb1.put("bg_k1", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            _ = try db.applyWriteBatchDeferredSync(&wb1);

            var wb2 = WriteBatch.init(testing.allocator);
            defer wb2.deinit();
            try wb2.put("bg_k2", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            _ = try db.applyWriteBatchDeferredSync(&wb2);
        }
        var ticket = try db.detachPendingWal(2);
        try testing.expect(db.stats().imm_memtable_count >= 1);

        // Pause inside fsync, poison the engine while inflight == 1, verify waitForWalPipelineQuiesce
        // blocks until the Phase 2 thread exits (even though poisoned!), and verify L0 remains 0!
        fio.mutex.lock();
        fio.block_next_fsync = true;
        fio.fail_next_fsync = true;
        fio.mutex.unlock();

        var sync_err: ?anyerror = null;
        const sync_th = try std.Thread.spawn(.{}, struct {
            fn run(eng: *LsmEngine, t: *WalFlushTicket, out: *?anyerror) void {
                eng.syncDetachedWal(t) catch |e| {
                    out.* = e;
                };
            }
        }.run, .{ &db, &ticket, &sync_err });

        fio.mutex.lock();
        while (!fio.fsync_entered) {
            fio.cond.wait(&fio.mutex);
        }
        fio.mutex.unlock();

        var quiesced = std.atomic.Value(bool).init(false);
        const quiesce_th = try std.Thread.spawn(.{}, struct {
            fn run(eng: *LsmEngine, done: *std.atomic.Value(bool)) void {
                eng.waitForWalPipelineQuiesce();
                done.store(true, .release);
            }
        }.run, .{ &db, &quiesced });

        // Poison early; waitForWalPipelineQuiesce MUST stay blocked while sync_th is still in flight!
        db.setPoisoned();
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 10) catch {};
        }
        try testing.expect(!quiesced.load(.acquire));

        // Release blocked fsync (which fails with InputOutput) -> sync_th exits, quiesce_th unblocks!
        fio.mutex.lock();
        fio.release_fsync = true;
        fio.cond.broadcast();
        fio.mutex.unlock();

        sync_th.join();
        quiesce_th.join();
        try testing.expect(quiesced.load(.acquire));
        try testing.expectEqual(error.InputOutput, sync_err.?);

        // Give background worker time; it MUST NOT publish any L0 SSTable from the poisoned un-synced imm_mem!
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 15) catch {};
        }
        try testing.expectEqual(@as(usize, 0), db.stats().l0_count);
    }

    // 4. Manifest rename success + syncDir failure retains live SSTable, preserves next_sst_id,
    //    poisons engine, and recovers cleanly on reopen!
    {
        var rng = io_mod.Rng.init(1704);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        var fio = FaultIO{ .inner = sim.storageIO() };

        var expected_sst_id: u64 = 0;
        {
            var db = try LsmEngine.open(testing.allocator, fio.storageIO(), clock.clock(), "k4_rename_syncdir", .{
                .max_memtable_bytes = 4096,
                .auto_compact_on_flush = false,
            });
            defer db.close();

            _ = try db.applyBatch(&.{
                .{ .key = "persist_a", .value = "val-a" },
                .{ .key = "persist_b", .value = "val-b" },
            }, &.{}, true);

            expected_sst_id = db.manifest.next_sst_id;
            fio.saw_manifest_rename = false;
            fio.fail_next_sync_dir_after_rename = true;
            try testing.expectError(error.InputOutput, db.flush());

            // Engine MUST be poisoned, next_sst_id MUST NOT have rolled back, and the live SST file MUST remain!
            try testing.expect(db.isPoisoned());
            try testing.expect(db.manifest.next_sst_id > expected_sst_id);
        }

        // Verify the SST file referenced by the renamed MANIFEST is STILL on disk and reopen succeeds!
        var db2 = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "k4_rename_syncdir", .{
            .max_memtable_bytes = 4096,
            .auto_compact_on_flush = false,
        });
        defer db2.close();

        try testing.expectEqual(@as(usize, 1), db2.manifest.levels[0].items.len);
        try testing.expectEqual(expected_sst_id, db2.manifest.levels[0].items[0].id);
        const va = (try db2.get("persist_a", null)).?;
        defer testing.allocator.free(va);
        try testing.expectEqualStrings("val-a", va);
        const vb = (try db2.get("persist_b", null)).?;
        defer testing.allocator.free(vb);
        try testing.expectEqualStrings("val-b", vb);
    }
}

test "Phase 1 under L0 stall never deadlocks bgWorkerMain, flush guards open pipeline batch, and setDatabaseEpoch is locked & fail-closed" {
    const testing = std.testing;

    // 1. Phase 1 + bgWorkerMain under L0 stall (small memtable + low l0_stall_count) MUST NEVER deadlock.
    if (comptime can_use_threads) {
        var rng = io_mod.Rng.init(1801);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();

        var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w18_l3_stall", .{
            .max_memtable_bytes = 128,
            .l0_compaction_trigger = 2,
            .l0_stall_count = 2,
            .max_immutable_memtables = 2,
            .background_compaction = true,
            .auto_compact_on_flush = true,
            .wal_sync_durable_meta_per_commit = false,
            .wal_segment_bytes = 32 * 1024,
        });
        defer db.close();

        // Seed 2 L0 SSTables directly with compaction paused via explicit flushes so L0 hits `l0_stall_count = 2`!
        db.config.auto_compact_on_flush = false;
        for (0..2) |i| {
            var kbuf: [16]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "seed_{d}", .{i});
            _ = try db.applyBatch(&.{.{ .key = k, .value = "0123456789abcdef0123456789abcdef0123456789abcdef" }}, &.{}, true);
            try db.flush();
        }
        try testing.expect(db.stats().l0_count >= 2);

        // Re-enable auto compaction and start background worker
        db.config.auto_compact_on_flush = true;
        try db.startBackgroundWorker();

        // Open a Phase 1 batch while L0 is at `l0_stall_count` and write enough to rotate active_mem into imm_mems!
        // Prevents bgWorkerMain from blocking on wal_pipeline_cond inside flushOneImmUnderBgLock while Phase 1
        // blocked on l0_stalled waiting for bgWorkerMain's Step 2 compaction -> ABBA circular deadlock!
        db.beginWalPipelineBatch();
        try testing.expect(db.wal.isPipelineBatchOpen());
        // Calling flush() while pipeline_batch_open is true MUST return WriteStall immediately (no self-wait).
        try testing.expectError(error.WriteStall, db.flush());

        {
            const vis = db.beginAppliedVisibility();
            defer vis.deinit();

            for (0..6) |i| {
                var wb = WriteBatch.init(testing.allocator);
                defer wb.deinit();
                var kbuf: [24]u8 = undefined;
                const k = try std.fmt.bufPrint(&kbuf, "p1_stall_{d}", .{i});
                try wb.put(k, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
                _ = try db.applyWriteBatchDeferredSync(&wb);
            }
        }

        // Wait briefly while Phase 1 is STILL open so bgWorkerMain wakes, sees `imm_mems[0]` is undetached,
        // skips Step 1 without blocking on wal_pipeline_cond, and executes Step 2 L0->L1 compaction!
        var cleared = false;
        for (0..200) |_| {
            if (db.stats().l0_count < 2) {
                cleared = true;
                break;
            }
            {
                var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                _ = std.posix.poll(&pfd, 5) catch {};
            }
        }
        try testing.expect(cleared);

        // Detach & sync Phase 2 cleanly
        var ticket = try db.detachPendingWal(6);
        try testing.expect(!db.wal.isPipelineBatchOpen());
        try db.syncDetachedWal(&ticket);

        // Verify all 6 Phase 1 keys are durably readable
        for (0..6) |i| {
            var kbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "p1_stall_{d}", .{i});
            const v = (try db.get(k, null)).?;
            defer testing.allocator.free(v);
            try testing.expectEqualStrings("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", v);
        }
    }

    // 2. `setDatabaseEpoch` persists atomically under lock and both epoch mutators reject poisoned engines.
    {
        var rng = io_mod.Rng.init(1802);
        var clock = io_mod.SimClock.init(1_000_000_000);
        var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();

        {
            var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w18_l4_epoch", .{
                .wal_segment_bytes = 32 * 1024,
            });
            defer db.close();

            try db.setDatabaseEpoch(42);
            try testing.expectEqual(@as(u64, 42), db.stats().database_epoch);

            db.setPoisoned();
            try testing.expectError(error.EnginePoisoned, db.setDatabaseEpoch(99));
            try testing.expectError(error.EnginePoisoned, db.bumpDatabaseEpoch());
        }

        // Reopen and verify epoch 42 persisted cleanly
        var db2 = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "w18_l4_epoch", .{
            .wal_segment_bytes = 32 * 1024,
        });
        defer db2.close();
        try testing.expectEqual(@as(u64, 42), db2.stats().database_epoch);
    }
}

test "LsmEngine SstView immutable read bundle serves concurrent point reads across flushes and compactions with zero leaks" {
    if (comptime !can_use_threads) return;
    const testing = std.testing;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clock = io_mod.RealClock.init(testing.io);

    var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clock.clock(), "sst_view_concurrent", .{
        .max_memtable_bytes = 512,
        .l0_compaction_trigger = 3,
        .l0_stall_count = 16,
        .auto_compact_on_flush = true,
        .background_compaction = true,
    });
    defer db.close();

    // Seed initial keys across multiple L0/L1 SSTables
    const num_keys: usize = 64;
    for (0..num_keys) |i| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "sv_key_{d:0>4}", .{i});
        const v = try std.fmt.bufPrint(&vbuf, "sv_val_{d:0>4}_v0", .{i});
        _ = try db.applyBatch(&.{.{ .key = k, .value = v }}, &.{}, true);
    }
    try db.flush();
    try testing.expect(db.sst_view != null);
    try testing.expect(db.sst_view.?.total_ssts >= 1);

    var stop = std.atomic.Value(bool).init(false);
    var reader_err = std.atomic.Value(bool).init(false);

    const ReaderCtx = struct {
        db: *const LsmEngine,
        stop: *std.atomic.Value(bool),
        err_flag: *std.atomic.Value(bool),
        tid: usize,

        fn run(ctx: @This()) void {
            var kbuf: [24]u8 = undefined;
            var expected_prefix: [24]u8 = undefined;
            var iter: usize = 0;
            while (!ctx.stop.load(.acquire)) : (iter += 1) {
                const idx = (iter + ctx.tid * 7) % num_keys;
                const k = std.fmt.bufPrint(&kbuf, "sv_key_{d:0>4}", .{idx}) catch {
                    ctx.err_flag.store(true, .release);
                    return;
                };
                const exp_pfx = std.fmt.bufPrint(&expected_prefix, "sv_val_{d:0>4}_", .{idx}) catch {
                    ctx.err_flag.store(true, .release);
                    return;
                };

                if ((iter & 1) == 0) {
                    const got = ctx.db.get(k, null) catch {
                        ctx.err_flag.store(true, .release);
                        return;
                    };
                    if (got) |v| {
                        defer ctx.db.allocator.free(v);
                        if (!std.mem.startsWith(u8, v, exp_pfx)) {
                            ctx.err_flag.store(true, .release);
                            return;
                        }
                    } else {
                        ctx.err_flag.store(true, .release);
                        return;
                    }
                } else {
                    const CbCtx = struct {
                        pfx: []const u8,
                        matched: bool = false,
                    };
                    var cb_ctx = CbCtx{ .pfx = exp_pfx };
                    const found = ctx.db.getPinnedWithCallback(k, null, &cb_ctx, struct {
                        fn onVal(c: *CbCtx, val: []const u8) anyerror!void {
                            c.matched = std.mem.startsWith(u8, val, c.pfx);
                        }
                    }.onVal) catch {
                        ctx.err_flag.store(true, .release);
                        return;
                    };
                    if (!found or !cb_ctx.matched) {
                        ctx.err_flag.store(true, .release);
                        return;
                    }
                }
            }
        }
    };

    var threads: [6]std.Thread = undefined;
    for (0..threads.len) |t| {
        threads[t] = try std.Thread.spawn(.{}, ReaderCtx.run, .{ReaderCtx{
            .db = &db,
            .stop = &stop,
            .err_flag = &reader_err,
            .tid = t,
        }});
    }

    // Mutate, flush, and compact repeatedly while 6 concurrent readers hit SstView
    for (1..6) |ver| {
        for (0..num_keys) |i| {
            var kbuf: [24]u8 = undefined;
            var vbuf: [32]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "sv_key_{d:0>4}", .{i});
            const v = try std.fmt.bufPrint(&vbuf, "sv_val_{d:0>4}_v{d}", .{ i, ver });
            _ = try db.applyBatch(&.{.{ .key = k, .value = v }}, &.{}, true);
        }
        try db.flush();
    }
    _ = try db.compactStep();

    stop.store(true, .release);
    for (threads) |th| th.join();
    try testing.expect(!reader_err.load(.acquire));

    // Verify all keys reflect final version and SstView has refcount == 1
    try testing.expect(db.sst_view != null);
    try testing.expectEqual(@as(usize, 1), db.sst_view.?.refcount.load(.acquire));
    for (0..num_keys) |i| {
        var kbuf: [24]u8 = undefined;
        var vbuf: [32]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "sv_key_{d:0>4}", .{i});
        const v_exp = try std.fmt.bufPrint(&vbuf, "sv_val_{d:0>4}_v5", .{i});
        const got = (try db.get(k, null)).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(v_exp, got);
    }
}
