const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");
const block_cache_mod = @import("block_cache.zig");
const StorageIO = io_mod.StorageIO;
const StorageError = io_mod.StorageError;
const FileHandle = io_mod.FileHandle;
const SyncMutex = block_cache_mod.SyncMutex;
const SyncCond = block_cache_mod.SyncCond;

pub const Crc32c = @import("crc32c.zig").Crc32c;

pub const WalError = StorageError || error{
    CorruptWal,
    FrameTooLarge,
    InvalidBatchPayload,
    DurableMetaFailed,
    PipelineBatchOpen,
};

pub const wal_magic: [8]u8 = "ZDBWAL01".*;
pub const wal_header_bytes: u64 = 16;
pub const frame_header_bytes: usize = 16; // len_and_flags: u32 | crc32c: u32 | seq: u64
pub const frame_flag_synced: u32 = 0x8000_0000;
pub const default_max_segment_bytes: u64 = 16 * 1024 * 1024;
pub const default_max_frame_bytes: u32 = 32 * 1024 * 1024;

pub const wal_durable_magic: [4]u8 = "ZDBW".*;
pub const wal_durable_version_v1: u32 = 1;
pub const wal_durable_version: u32 = 2;
pub const wal_durable_slot_bytes: usize = 24; // [magic(4) | generation(4) | durable_seq(8) | crc32c(4) | version_flags(4)]
pub const wal_durable_meta_bytes: usize = wal_durable_slot_bytes * 2; // 48 bytes (2 alternating 24-byte slots)
pub const wal_durable_meta_filename: []const u8 = "wal_durable.meta";
pub const wal_recycle_filename: []const u8 = "wal_recycle.tmp";
pub const wal_init_filename: []const u8 = "wal_init.tmp";
const preallocate_min_segment_bytes: u64 = 64 * 1024;
const zero_chunk: [65536]u8 = @splat(0);

pub const WalConfig = struct {
    max_segment_bytes: u64 = default_max_segment_bytes,
    max_frame_bytes: u32 = default_max_frame_bytes,
    min_segment_id: u64 = 1,
    /// When true (default for strict DST/unit tests), persists a second fsync on `wal_durable.meta`
    /// after every commit. When false (production single-fdatasync mode, parity with Postgres/Redis/RocksDB),
    /// relies on in-stream CRC32C + `frame_flag_synced` + single `fdatasync()` per coalesced batch.
    sync_durable_meta_per_commit: bool = true,
    /// When true (and `max_segment_bytes >= 64 KiB`), pre-zeroes newly created WAL segments to
    /// `max_segment_bytes` so steady-state `fdatasync()` avoids ext4 `i_size` + unwritten-extent
    /// metadata journal commits.
    preallocate_segments: bool = true,
};

pub const BatchEntry = struct {
    key: []const u8,
    value: []const u8 = &.{},
    is_tombstone: bool = false,
};

pub const RangeDelete = struct {
    start_key: []const u8,
    end_key: []const u8,
};

/// Atomic multi-key write batch across families `0x01..0x05` + range tombstones.
pub const WriteBatch = struct {
    allocator: Allocator,
    entries: std.ArrayList(OwnedEntry) = .empty,
    range_deletes: std.ArrayList(OwnedRangeDelete) = .empty,

    const OwnedEntry = struct {
        key: []u8,
        value: []u8,
        is_tombstone: bool,
    };

    const OwnedRangeDelete = struct {
        start_key: []u8,
        end_key: []u8,
    };

    pub fn init(allocator: Allocator) WriteBatch {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *WriteBatch) void {
        self.clear();
        self.entries.deinit(self.allocator);
        self.range_deletes.deinit(self.allocator);
    }

    pub fn clear(self: *WriteBatch) void {
        for (self.entries.items) |e| {
            self.allocator.free(e.key);
            self.allocator.free(e.value);
        }
        self.entries.clearRetainingCapacity();
        for (self.range_deletes.items) |rd| {
            self.allocator.free(rd.start_key);
            self.allocator.free(rd.end_key);
        }
        self.range_deletes.clearRetainingCapacity();
    }

    pub fn put(self: *WriteBatch, key: []const u8, value: []const u8) Allocator.Error!void {
        const k = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(v);
        try self.entries.append(self.allocator, .{ .key = k, .value = v, .is_tombstone = false });
    }

    pub fn delete(self: *WriteBatch, key: []const u8) Allocator.Error!void {
        const k = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(k);
        try self.entries.append(self.allocator, .{ .key = k, .value = &.{}, .is_tombstone = true });
    }

    pub fn putOwned(self: *WriteBatch, key: []u8, value: []u8) Allocator.Error!void {
        try self.entries.ensureUnusedCapacity(self.allocator, 1);
        self.entries.appendAssumeCapacity(.{ .key = key, .value = value, .is_tombstone = false });
    }

    pub fn deleteOwned(self: *WriteBatch, key: []u8) Allocator.Error!void {
        try self.entries.ensureUnusedCapacity(self.allocator, 1);
        self.entries.appendAssumeCapacity(.{ .key = key, .value = &.{}, .is_tombstone = true });
    }

    pub fn deleteRange(self: *WriteBatch, start_key: []const u8, end_key: []const u8) Allocator.Error!void {
        const sk = try self.allocator.dupe(u8, start_key);
        errdefer self.allocator.free(sk);
        const ek = try self.allocator.dupe(u8, end_key);
        errdefer self.allocator.free(ek);
        try self.range_deletes.append(self.allocator, .{ .start_key = sk, .end_key = ek });
    }

    pub fn serialize(self: *const WriteBatch, buf: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
        var hdr: [8]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], @intCast(self.entries.items.len), .little);
        std.mem.writeInt(u32, hdr[4..8], @intCast(self.range_deletes.items.len), .little);
        try buf.appendSlice(allocator, &hdr);

        for (self.entries.items) |e| {
            try buf.append(allocator, @intFromBool(e.is_tombstone));
            var lens: [8]u8 = undefined;
            std.mem.writeInt(u32, lens[0..4], @intCast(e.key.len), .little);
            std.mem.writeInt(u32, lens[4..8], @intCast(e.value.len), .little);
            try buf.appendSlice(allocator, &lens);
            try buf.appendSlice(allocator, e.key);
            try buf.appendSlice(allocator, e.value);
        }

        for (self.range_deletes.items) |rd| {
            var lens: [8]u8 = undefined;
            std.mem.writeInt(u32, lens[0..4], @intCast(rd.start_key.len), .little);
            std.mem.writeInt(u32, lens[4..8], @intCast(rd.end_key.len), .little);
            try buf.appendSlice(allocator, &lens);
            try buf.appendSlice(allocator, rd.start_key);
            try buf.appendSlice(allocator, rd.end_key);
        }
    }
};

pub fn encodedBatchSize(
    entries: []const BatchEntry,
    range_deletes: []const RangeDelete,
) usize {
    var total: usize = 8;
    for (entries) |e| {
        const vlen: usize = if (e.is_tombstone) 0 else e.value.len;
        total += 9 + e.key.len + vlen;
    }
    for (range_deletes) |rd| {
        total += 8 + rd.start_key.len + rd.end_key.len;
    }
    return total;
}

pub fn encodedWriteBatchSize(batch: *const WriteBatch) usize {
    var total: usize = 8;
    for (batch.entries.items) |e| {
        const vlen: usize = if (e.is_tombstone) 0 else e.value.len;
        total += 9 + e.key.len + vlen;
    }
    for (batch.range_deletes.items) |rd| {
        total += 8 + rd.start_key.len + rd.end_key.len;
    }
    return total;
}

/// Serializes `entries` and `range_deletes` directly into `dest[0..encodedBatchSize(...)]`
/// with zero allocations and exact byte-for-byte parity with `encodeBatchPayload`.
pub fn encodeBatchPayloadInto(
    dest: []u8,
    entries: []const BatchEntry,
    range_deletes: []const RangeDelete,
) usize {
    var pos: usize = 0;
    std.mem.writeInt(u32, dest[pos..][0..4], @intCast(entries.len), .little);
    std.mem.writeInt(u32, dest[pos + 4 ..][0..4], @intCast(range_deletes.len), .little);
    pos += 8;

    for (entries) |e| {
        dest[pos] = @intFromBool(e.is_tombstone);
        std.mem.writeInt(u32, dest[pos + 1 ..][0..4], @intCast(e.key.len), .little);
        const vlen: usize = if (e.is_tombstone) 0 else e.value.len;
        std.mem.writeInt(u32, dest[pos + 5 ..][0..4], @intCast(vlen), .little);
        pos += 9;
        if (e.key.len > 0) {
            @memcpy(dest[pos .. pos + e.key.len], e.key);
            pos += e.key.len;
        }
        if (vlen > 0) {
            @memcpy(dest[pos .. pos + vlen], e.value);
            pos += vlen;
        }
    }

    for (range_deletes) |rd| {
        std.mem.writeInt(u32, dest[pos..][0..4], @intCast(rd.start_key.len), .little);
        std.mem.writeInt(u32, dest[pos + 4 ..][0..4], @intCast(rd.end_key.len), .little);
        pos += 8;
        if (rd.start_key.len > 0) {
            @memcpy(dest[pos .. pos + rd.start_key.len], rd.start_key);
            pos += rd.start_key.len;
        }
        if (rd.end_key.len > 0) {
            @memcpy(dest[pos .. pos + rd.end_key.len], rd.end_key);
            pos += rd.end_key.len;
        }
    }
    return pos;
}

/// Serializes a `WriteBatch` directly into `dest[0..encodedWriteBatchSize(batch)]`
/// with zero allocations and exact byte-for-byte parity with `encodeBatchPayload`.
pub fn encodeWriteBatchInto(dest: []u8, batch: *const WriteBatch) usize {
    var pos: usize = 0;
    std.mem.writeInt(u32, dest[pos..][0..4], @intCast(batch.entries.items.len), .little);
    std.mem.writeInt(u32, dest[pos + 4 ..][0..4], @intCast(batch.range_deletes.items.len), .little);
    pos += 8;

    for (batch.entries.items) |e| {
        dest[pos] = @intFromBool(e.is_tombstone);
        std.mem.writeInt(u32, dest[pos + 1 ..][0..4], @intCast(e.key.len), .little);
        const vlen: usize = if (e.is_tombstone) 0 else e.value.len;
        std.mem.writeInt(u32, dest[pos + 5 ..][0..4], @intCast(vlen), .little);
        pos += 9;
        if (e.key.len > 0) {
            @memcpy(dest[pos .. pos + e.key.len], e.key);
            pos += e.key.len;
        }
        if (vlen > 0) {
            @memcpy(dest[pos .. pos + vlen], e.value);
            pos += vlen;
        }
    }

    for (batch.range_deletes.items) |rd| {
        std.mem.writeInt(u32, dest[pos..][0..4], @intCast(rd.start_key.len), .little);
        std.mem.writeInt(u32, dest[pos + 4 ..][0..4], @intCast(rd.end_key.len), .little);
        pos += 8;
        if (rd.start_key.len > 0) {
            @memcpy(dest[pos .. pos + rd.start_key.len], rd.start_key);
            pos += rd.start_key.len;
        }
        if (rd.end_key.len > 0) {
            @memcpy(dest[pos .. pos + rd.end_key.len], rd.end_key);
            pos += rd.end_key.len;
        }
    }
    return pos;
}

pub fn encodeBatchPayload(
    allocator: Allocator,
    entries: []const BatchEntry,
    range_deletes: []const RangeDelete,
) Allocator.Error![]u8 {
    const total = encodedBatchSize(entries, range_deletes);
    const buf = try allocator.alloc(u8, total);
    const written = encodeBatchPayloadInto(buf, entries, range_deletes);
    std.debug.assert(written == total);
    return buf;
}

pub const DecodedBatch = struct {
    entries: []BatchEntry,
    range_deletes: []RangeDelete,

    pub fn deinit(self: DecodedBatch, allocator: Allocator) void {
        allocator.free(self.entries);
        allocator.free(self.range_deletes);
    }
};

/// Zero-copy decode of a WAL batch payload (slices point into `payload`).
pub fn decodeBatchPayload(allocator: Allocator, payload: []const u8) error{ InvalidBatchPayload, OutOfMemory }!DecodedBatch {
    if (payload.len < 8) return error.InvalidBatchPayload;
    const entry_count = std.mem.readInt(u32, payload[0..4], .little);
    const rd_count = std.mem.readInt(u32, payload[4..8], .little);
    var pos: usize = 8;

    // Sanity check minimum bytes per item before allocating
    if (@as(u64, entry_count) * 9 + @as(u64, rd_count) * 8 > payload.len - pos) {
        return error.InvalidBatchPayload;
    }

    const entries = try allocator.alloc(BatchEntry, entry_count);
    errdefer allocator.free(entries);
    const rds = try allocator.alloc(RangeDelete, rd_count);
    errdefer allocator.free(rds);

    for (0..entry_count) |i| {
        if (pos + 9 > payload.len) return error.InvalidBatchPayload;
        const tomb = payload[pos];
        if (tomb > 1) return error.InvalidBatchPayload;
        const klen = std.mem.readInt(u32, payload[pos + 1 ..][0..4], .little);
        const vlen = std.mem.readInt(u32, payload[pos + 5 ..][0..4], .little);
        pos += 9;
        if (pos + klen + vlen > payload.len) return error.InvalidBatchPayload;
        const k = payload[pos .. pos + klen];
        pos += klen;
        const v = payload[pos .. pos + vlen];
        pos += vlen;
        entries[i] = .{
            .key = k,
            .value = v,
            .is_tombstone = tomb == 1,
        };
    }

    for (0..rd_count) |i| {
        if (pos + 8 > payload.len) return error.InvalidBatchPayload;
        const sk_len = std.mem.readInt(u32, payload[pos..][0..4], .little);
        const ek_len = std.mem.readInt(u32, payload[pos + 4 ..][0..4], .little);
        pos += 8;
        if (pos + sk_len + ek_len > payload.len) return error.InvalidBatchPayload;
        const sk = payload[pos .. pos + sk_len];
        pos += sk_len;
        const ek = payload[pos .. pos + ek_len];
        pos += ek_len;
        rds[i] = .{
            .start_key = sk,
            .end_key = ek,
        };
    }

    if (pos != payload.len) return error.InvalidBatchPayload;
    return .{
        .entries = entries,
        .range_deletes = rds,
    };
}

pub const CommitFrame = struct {
    seq: u64,
    payload: []const u8,
};

pub const QueuedCommit = struct {
    seq: u64,
    payload: []u8,
    sync: bool,
};

/// Group commit queue coalescing concurrent write batches onto a single WAL pwrite + fsync.
pub const GroupCommitQueue = struct {
    allocator: Allocator,
    pending: std.ArrayList(QueuedCommit) = .empty,

    pub fn init(allocator: Allocator) GroupCommitQueue {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *GroupCommitQueue) void {
        self.clear();
        self.pending.deinit(self.allocator);
    }

    pub fn clear(self: *GroupCommitQueue) void {
        for (self.pending.items) |item| {
            self.allocator.free(item.payload);
        }
        self.pending.clearRetainingCapacity();
    }

    pub fn enqueue(self: *GroupCommitQueue, seq: u64, payload: []const u8, sync: bool) Allocator.Error!void {
        const dup = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(dup);
        try self.pending.append(self.allocator, .{
            .seq = seq,
            .payload = dup,
            .sync = sync,
        });
    }

    pub fn pendingCount(self: *const GroupCommitQueue) usize {
        return self.pending.items.len;
    }

    pub const FlushResult = struct {
        frames_flushed: usize,
        synced: bool,
    };

    /// Flushes all pending commits in a single contiguous WAL write and at most one fsync.
    pub fn flushDetailed(self: *GroupCommitQueue, wal: *Wal) WalError!FlushResult {
        if (self.pending.items.len == 0) return .{ .frames_flushed = 0, .synced = false };
        const count = self.pending.items.len;
        const frames = try self.allocator.alloc(CommitFrame, count);
        defer self.allocator.free(frames);

        var needs_sync = false;
        for (self.pending.items, 0..) |item, i| {
            frames[i] = .{ .seq = item.seq, .payload = item.payload };
            if (item.sync) needs_sync = true;
        }

        try wal.appendFrames(frames, needs_sync);
        self.clear();
        return .{ .frames_flushed = count, .synced = needs_sync };
    }

    /// Flushes all pending commits in a single contiguous WAL write and at most one fsync.
    pub fn flush(self: *GroupCommitQueue, wal: *Wal) WalError!usize {
        const res = try self.flushDetailed(wal);
        return res.frames_flushed;
    }
};

pub const SegmentInfo = struct {
    id: u64,
    filename: []u8,
};

/// Atomic durability boundary exposed to `WalArchiver` so it NEVER reads or uploads
/// un-synced frames sitting in the OS page cache past the last completed `fdatasync`.
pub const DurableArchiveFence = struct {
    segment_id: u64 = 0,
    byte_offset: u64 = 0,
    seq: u64 = 0,
};

/// Detached coalesced WAL flush ticket for Pipelined 2-Phase Group Commit.
/// Assigned a strictly monotonic `ticket_id` under `io_queue_mutex` during Phase 1 (zero disk I/O),
/// then flushed to disk in strict FIFO `ticket_id` order during Phase 2 (`flushDetachedOrdered`)
/// completely outside `engine_rwlock` and `LsmEngine.sync.rwlock`.
pub const WalFlushTicket = struct {
    ticket_id: u64 = 0,
    max_seq: u64 = 0,
    committed_count: u64 = 0,
    buf: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *WalFlushTicket, allocator: Allocator) void {
        self.buf.deinit(allocator);
        self.* = .{};
    }
};
pub const DetachedWalFlush = WalFlushTicket;

const max_recycled_buf_cap: usize = 1024 * 1024;
const direct_stack_frame_bytes: usize = 4096;

/// Segmented append-only Write-Ahead Log over `StorageIO`.
/// Frame layout: `len: u32 LE | crc32c: u32 LE | seq: u64 LE | payload: [len]u8`.
pub const Wal = struct {
    allocator: Allocator,
    io: StorageIO,
    dir: []u8,
    config: WalConfig,
    active_segment_id: u64 = 1,
    active_handle: ?FileHandle = null,
    durable_meta_handle: ?FileHandle = null,
    active_offset: u64 = 0,
    bytes_written: u64 = 0,
    highest_written_seq: u64 = 0,
    persisted_durable_seq: u64 = 0,
    has_durable_meta: bool = false,
    durable_meta_slot: u1 = 1,
    durable_meta_gen: u32 = 0,
    coalesce_active: bool = false,
    coalesce_buf: std.ArrayList(u8) = .empty,
    coalesce_max_seq: u64 = 0,
    coalesce_last_durable_offset: ?usize = null,
    pipeline_batch_open: std.atomic.Value(bool) = .init(false),

    // Pipelined 2-phase flush ordering, atomic durable archive fence & buffer recycling state.
    // `io_queue_mutex` is a tiny leaf lock (NEVER held across disk I/O);
    // `wal_io_mutex` serializes actual disk operations (`pwriteAll`/`fsync`/segment rotation).
    io_queue_mutex: SyncMutex = .init,
    io_queue_cond: SyncCond = .init,
    wal_io_mutex: SyncMutex = .init,
    next_flush_ticket_id: u64 = 1,
    last_flushed_ticket_id: u64 = 0,
    flush_poisoned: bool = false,
    flush_poison_err: ?WalError = null,
    durable_fence: DurableArchiveFence = .{},
    recycled_bufs: [4]std.ArrayList(u8) = @splat(.empty),
    recycled_buf_count: usize = 0,

    pub fn open(allocator: Allocator, io: StorageIO, dir: []const u8, config: WalConfig) WalError!Wal {
        try io.mkdirAll(dir);
        var self = Wal{
            .allocator = allocator,
            .io = io,
            .dir = try allocator.dupe(u8, dir),
            .config = config,
        };
        errdefer self.close();

        try self.loadDurableWatermark();
        // When opening in single-fdatasync mode (`sync_durable_meta_per_commit == false`),
        // remove any leftover `wal_durable.meta` from an earlier strict-mode run so a later reverse
        // flip back to strict mode can never treat a stale frozen watermark as authoritative.
        if (!config.sync_durable_meta_per_commit and self.has_durable_meta) {
            const meta_path = try self.durableMetaPath(allocator);
            defer allocator.free(meta_path);
            io.remove(meta_path) catch {};
            io.syncDir(self.dir) catch {};
            self.has_durable_meta = false;
            @atomicStore(u64, &self.persisted_durable_seq, 0, .release);
        }

        // Best-effort cleanup of any orphaned crash-staged WAL segment temp file before listing.
        {
            const init_tmp = try self.initTempPath(allocator);
            defer allocator.free(init_tmp);
            io.remove(init_tmp) catch {};
        }

        const segs = try self.listSegments(allocator);
        defer freeSegments(allocator, segs);

        const floor_seg = @max(@as(u64, 1), config.min_segment_id);
        if (segs.len == 0) {
            try self.createSegment(floor_seg);
            if (!self.has_durable_meta and config.sync_durable_meta_per_commit) {
                try self.persistDurableWatermark(0);
            }
        } else {
            const last = segs[segs.len - 1];
            if (last.id < floor_seg) {
                try self.createSegment(floor_seg);
            } else {
                const path = try self.segmentPath(allocator, last.id);
                defer allocator.free(path);
                const h = try io.open(path, .{ .read = true, .write = true, .create = false });
                errdefer io.close(h);
                const sz = try io.fileSize(h);
                self.active_handle = h;
                self.active_offset = try self.findActiveSegmentEnd(h, sz);
                @atomicStore(u64, &self.active_segment_id, last.id, .release);
            }
        }
        self.durable_fence = .{
            .segment_id = self.activeSegmentId(),
            .byte_offset = self.active_offset,
            .seq = @atomicLoad(u64, &self.persisted_durable_seq, .acquire),
        };
        return self;
    }

    /// Returns a consistent atomic snapshot of the last durably fsynced WAL position.
    pub fn durableArchiveFence(self: *Wal) DurableArchiveFence {
        self.io_queue_mutex.lock();
        defer self.io_queue_mutex.unlock();
        return self.durable_fence;
    }

    fn updateDurableFence(self: *Wal, seg_id: u64, byte_offset: u64, seq: u64) void {
        self.io_queue_mutex.lock();
        defer self.io_queue_mutex.unlock();
        self.durable_fence = .{
            .segment_id = seg_id,
            .byte_offset = byte_offset,
            .seq = @max(self.durable_fence.seq, seq),
        };
    }

    fn poisonWritePath(self: *Wal, err: WalError) void {
        self.io_queue_mutex.lock();
        defer self.io_queue_mutex.unlock();
        self.flush_poisoned = true;
        if (self.flush_poison_err == null) self.flush_poison_err = err;
    }

    /// Marks whether `coalesce_buf` is currently owned by an active Phase 1 pipeline batch
    /// so `syncActive()` refuses to flush/clear it out from under `detachCoalescedLocked()`.
    pub fn setPipelineBatchOpen(self: *Wal, open_flag: bool) void {
        self.pipeline_batch_open.store(open_flag, .release);
    }

    pub fn isPipelineBatchOpen(self: *const Wal) bool {
        return self.pipeline_batch_open.load(.acquire);
    }

    pub fn activeSegmentId(self: *const Wal) u64 {
        return @atomicLoad(u64, &self.active_segment_id, .acquire);
    }

    pub fn bytesWritten(self: *const Wal) u64 {
        return @atomicLoad(u64, &self.bytes_written, .monotonic);
    }

    pub fn persistedDurableSeq(self: *const Wal) u64 {
        return @atomicLoad(u64, &self.persisted_durable_seq, .acquire);
    }

    pub fn durableMetaPath(self: *const Wal, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.dir, wal_durable_meta_filename });
    }

    fn durableMetaTempPath(self: *const Wal, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}.tmp", .{ self.dir, wal_durable_meta_filename });
    }

    const DecodedDurableSlot = struct {
        generation: u32,
        seq: u64,
    };

    fn encodeDurableSlotV2(generation: u32, seq: u64) [wal_durable_slot_bytes]u8 {
        var slot: [wal_durable_slot_bytes]u8 = undefined;
        @memcpy(slot[0..4], &wal_durable_magic);
        std.mem.writeInt(u32, slot[4..8], generation, .little);
        std.mem.writeInt(u64, slot[8..16], seq, .little);
        std.mem.writeInt(u32, slot[20..24], wal_durable_version, .little);
        var hasher = Crc32c.init();
        hasher.update(slot[0..16]);
        hasher.update(slot[20..24]);
        std.mem.writeInt(u32, slot[16..20], hasher.final(), .little);
        return slot;
    }

    fn decodeDurableSlotV2(slot: *const [wal_durable_slot_bytes]u8) ?DecodedDurableSlot {
        if (!std.mem.eql(u8, slot[0..4], &wal_durable_magic)) return null;
        const version_flags = std.mem.readInt(u32, slot[20..24], .little);
        if (version_flags != wal_durable_version) return null;
        const expected_crc = std.mem.readInt(u32, slot[16..20], .little);
        var hasher = Crc32c.init();
        hasher.update(slot[0..16]);
        hasher.update(slot[20..24]);
        if (hasher.final() != expected_crc) return null;
        return .{
            .generation = std.mem.readInt(u32, slot[4..8], .little),
            .seq = std.mem.readInt(u64, slot[8..16], .little),
        };
    }

    fn decodeDurableSlotV1(slot: *const [wal_durable_slot_bytes]u8) ?DecodedDurableSlot {
        if (!std.mem.eql(u8, slot[0..4], &wal_durable_magic)) return null;
        const version = std.mem.readInt(u32, slot[4..8], .little);
        const reserved = std.mem.readInt(u32, slot[20..24], .little);
        if (version != wal_durable_version_v1 or reserved != 0) return null;
        const expected_crc = std.mem.readInt(u32, slot[16..20], .little);
        var hasher = Crc32c.init();
        hasher.update(slot[0..16]);
        hasher.update(slot[20..24]);
        if (hasher.final() != expected_crc) return null;
        return .{
            .generation = 0,
            .seq = std.mem.readInt(u64, slot[8..16], .little),
        };
    }

    fn isNewerSlot(candidate: DecodedDurableSlot, current: DecodedDurableSlot) bool {
        if (candidate.generation == current.generation) {
            return candidate.seq > current.seq;
        }
        return (candidate.generation -% current.generation) < 0x8000_0000;
    }

    fn loadDurableWatermark(self: *Wal) WalError!void {
        const path = try self.durableMetaPath(self.allocator);
        defer self.allocator.free(path);

        const h = self.io.open(path, .{ .read = true, .write = true }) catch |err| switch (err) {
            error.FileNotFound => {
                @atomicStore(u64, &self.persisted_durable_seq, 0, .release);
                self.has_durable_meta = false;
                self.durable_meta_slot = 1;
                self.durable_meta_gen = 0;
                return;
            },
            else => return err,
        };
        errdefer self.io.close(h);

        const sz = try self.io.fileSize(h);
        if (sz < wal_durable_slot_bytes or sz > wal_durable_meta_bytes) return error.CorruptWal;

        var buf: [wal_durable_meta_bytes]u8 = @splat(0);
        const read_len: usize = @intCast(sz);
        const nr = try self.io.preadAll(h, buf[0..read_len], 0);
        if (nr != read_len) return error.CorruptWal;

        // Validate Slot 0 (v2 dual-slot, or legacy 24-byte v1) and Slot 1 (v2 dual-slot when present).
        const slot0 = decodeDurableSlotV2(buf[0..wal_durable_slot_bytes]) orelse
            decodeDurableSlotV1(buf[0..wal_durable_slot_bytes]);
        const slot1 = if (read_len == wal_durable_meta_bytes)
            decodeDurableSlotV2(buf[wal_durable_slot_bytes..wal_durable_meta_bytes])
        else
            null;

        var chosen_slot: u1 = 0;
        var chosen: DecodedDurableSlot = undefined;
        if (slot0) |s0| {
            if (slot1) |s1| {
                if (isNewerSlot(s1, s0)) {
                    chosen_slot = 1;
                    chosen = s1;
                } else {
                    chosen_slot = 0;
                    chosen = s0;
                }
            } else {
                chosen_slot = 0;
                chosen = s0;
            }
        } else if (slot1) |s1| {
            chosen_slot = 1;
            chosen = s1;
        } else {
            return error.CorruptWal;
        }

        self.durable_meta_handle = h;
        self.durable_meta_slot = chosen_slot;
        self.durable_meta_gen = chosen.generation;
        @atomicStore(u64, &self.persisted_durable_seq, chosen.seq, .release);
        if (chosen.seq > self.highest_written_seq) self.highest_written_seq = chosen.seq;
        self.has_durable_meta = true;
    }

    fn persistDurableWatermark(self: *Wal, seq: u64) WalError!void {
        const cur = @atomicLoad(u64, &self.persisted_durable_seq, .acquire);
        if (self.has_durable_meta and seq <= cur) return;

        if (self.durable_meta_handle) |mh| {
            // Dual-slot alternating update: write to the inactive slot (`durable_meta_slot ^ 1`)
            // with `generation + 1`, then `fsync`, so a mid-write power tear NEVER corrupts the
            // previously valid slot and recovery always falls back cleanly!
            const next_slot: u1 = self.durable_meta_slot ^ 1;
            const next_gen: u32 = self.durable_meta_gen +% 1;
            const slot_buf = encodeDurableSlotV2(next_gen, seq);
            const slot_offset: u64 = @as(u64, next_slot) * wal_durable_slot_bytes;
            try self.io.pwriteAll(mh, &slot_buf, slot_offset);
            try self.io.fsync(mh);
            self.durable_meta_slot = next_slot;
            self.durable_meta_gen = next_gen;
            @atomicStore(u64, &self.persisted_durable_seq, seq, .release);
            self.has_durable_meta = true;
            return;
        }

        // Initial atomic 48-byte creation via temp file + fsync + rename + syncDir, then keep open.
        var buf: [wal_durable_meta_bytes]u8 = @splat(0);
        const init_gen: u32 = 1;
        const slot0_buf = encodeDurableSlotV2(init_gen, seq);
        @memcpy(buf[0..wal_durable_slot_bytes], &slot0_buf);

        const tmp_path = try self.durableMetaTempPath(self.allocator);
        defer self.allocator.free(tmp_path);
        const final_path = try self.durableMetaPath(self.allocator);
        defer self.allocator.free(final_path);

        const h = try self.io.open(tmp_path, .{ .read = true, .write = true, .create = true, .truncate = true });
        var handle_open = true;
        errdefer {
            if (handle_open) self.io.close(h);
            self.io.remove(tmp_path) catch {};
        }
        try self.io.pwriteAll(h, &buf, 0);
        try self.io.fsync(h);
        self.io.close(h);
        handle_open = false;

        try self.io.rename(tmp_path, final_path);
        try self.io.syncDir(self.dir);

        self.durable_meta_handle = self.io.open(final_path, .{ .read = true, .write = true }) catch null;
        self.durable_meta_slot = 0;
        self.durable_meta_gen = init_gen;
        @atomicStore(u64, &self.persisted_durable_seq, seq, .release);
        self.has_durable_meta = true;
    }

    pub fn beginCoalescedBatch(self: *Wal) void {
        if (self.coalesce_buf.capacity == 0) {
            self.io_queue_mutex.lock();
            if (self.recycled_buf_count > 0) {
                self.recycled_buf_count -= 1;
                self.coalesce_buf = self.recycled_bufs[self.recycled_buf_count];
                self.recycled_bufs[self.recycled_buf_count] = .empty;
            }
            self.io_queue_mutex.unlock();
        }
        self.coalesce_buf.clearRetainingCapacity();
        self.coalesce_max_seq = 0;
        self.coalesce_last_durable_offset = null;
        self.coalesce_active = true;
    }

    pub fn abortCoalescedBatch(self: *Wal) void {
        self.coalesce_buf.clearRetainingCapacity();
        self.coalesce_max_seq = 0;
        self.coalesce_last_durable_offset = null;
        self.coalesce_active = false;
        self.pipeline_batch_open.store(false, .release);
    }

    /// In single-fdatasync mode (`!sync_durable_meta_per_commit`), only the final durable frame
    /// of a coalesced batch carries `frame_flag_synced` so a multi-frame batch torn mid-write
    /// (e.g. frame #1 torn while frames #2..#(N-1) survived) recovers cleanly instead of
    /// masquerading as mid-log corruption.
    fn stampLastCoalescedDurableFrame(self: *Wal) void {
        const off = self.coalesce_last_durable_offset orelse return;
        self.coalesce_last_durable_offset = null;
        if (self.config.sync_durable_meta_per_commit) return;
        if (off + frame_header_bytes > self.coalesce_buf.items.len) return;
        const raw_len = std.mem.readInt(u32, self.coalesce_buf.items[off..][0..4], .little);
        const payload_len: usize = @intCast(raw_len & ~frame_flag_synced);
        if (off + frame_header_bytes + payload_len > self.coalesce_buf.items.len) return;
        const seq = std.mem.readInt(u64, self.coalesce_buf.items[off + 8 ..][0..8], .little);
        finalizeFrameHeaderInPlace(
            self.coalesce_buf.items[off .. off + frame_header_bytes + payload_len],
            seq,
            payload_len,
            true,
        );
    }

    fn recycleBufferLocked(self: *Wal, buf: *std.ArrayList(u8)) void {
        if (buf.capacity > 0 and buf.capacity <= max_recycled_buf_cap and self.recycled_buf_count < self.recycled_bufs.len) {
            buf.clearRetainingCapacity();
            self.recycled_bufs[self.recycled_buf_count] = buf.*;
            self.recycled_buf_count += 1;
            buf.* = .empty;
        } else {
            buf.deinit(self.allocator);
            buf.* = .empty;
        }
    }

    fn recycleBuffer(self: *Wal, buf: *std.ArrayList(u8)) void {
        self.io_queue_mutex.lock();
        self.recycleBufferLocked(buf);
        self.io_queue_mutex.unlock();
    }

    /// Acquires the next FIFO ticket turn for direct (non-detached) disk operations
    /// so they strictly serialize AFTER all earlier detached pipelined WAL tickets.
    fn acquireOrderedIoTurn(self: *Wal) WalError!u64 {
        self.io_queue_mutex.lock();
        const my_ticket = self.next_flush_ticket_id;
        self.next_flush_ticket_id += 1;
        while (self.last_flushed_ticket_id + 1 < my_ticket) {
            self.io_queue_cond.wait(&self.io_queue_mutex);
        }
        if (self.flush_poisoned) {
            const err = self.flush_poison_err orelse error.InputOutput;
            self.last_flushed_ticket_id = my_ticket;
            self.io_queue_cond.broadcast();
            self.io_queue_mutex.unlock();
            return err;
        }
        self.io_queue_mutex.unlock();
        return my_ticket;
    }

    fn releaseOrderedIoTurn(self: *Wal, my_ticket: u64, poison_err: ?WalError) void {
        self.io_queue_mutex.lock();
        if (poison_err) |e| {
            self.flush_poisoned = true;
            if (self.flush_poison_err == null) self.flush_poison_err = e;
        }
        self.last_flushed_ticket_id = my_ticket;
        self.io_queue_cond.broadcast();
        self.io_queue_mutex.unlock();
    }

    /// Blocks until all previously detached WAL flush tickets have finished writing & fsyncing to disk.
    pub fn waitForPendingFlushes(self: *Wal) WalError!void {
        self.io_queue_mutex.lock();
        defer self.io_queue_mutex.unlock();
        while (self.last_flushed_ticket_id + 1 < self.next_flush_ticket_id) {
            self.io_queue_cond.wait(&self.io_queue_mutex);
        }
        if (self.flush_poisoned) {
            return self.flush_poison_err orelse error.InputOutput;
        }
    }

    /// Detaches `self.coalesce_buf` into an owned `WalFlushTicket` with a strictly monotonic
    /// `ticket_id` WITHOUT calling `pwriteAll` or `fsync`!
    /// Caller MUST hold write serialization (`LsmEngine.sync.write_mutex`) and MUST pass the
    /// returned ticket to `flushDetachedOrdered` (even if `ticket_id == 0`).
    pub fn detachCoalescedLocked(self: *Wal, committed_count: u64) WalError!WalFlushTicket {
        self.stampLastCoalescedDurableFrame();
        const max_seq = self.coalesce_max_seq;
        self.coalesce_max_seq = 0;
        self.coalesce_active = false;
        self.pipeline_batch_open.store(false, .release);

        if (self.coalesce_buf.items.len == 0) {
            self.io_queue_mutex.lock();
            const poisoned = self.flush_poisoned;
            const poison_err = self.flush_poison_err;
            self.io_queue_mutex.unlock();
            if (poisoned) return poison_err orelse error.InputOutput;
            return .{
                .ticket_id = 0,
                .max_seq = max_seq,
                .committed_count = committed_count,
                .buf = .empty,
            };
        }

        self.io_queue_mutex.lock();
        if (self.flush_poisoned) {
            const err = self.flush_poison_err orelse error.InputOutput;
            self.io_queue_mutex.unlock();
            self.coalesce_buf.clearRetainingCapacity();
            return err;
        }

        const ticket_id = self.next_flush_ticket_id;
        self.next_flush_ticket_id += 1;

        const detached_buf = self.coalesce_buf;
        if (self.recycled_buf_count > 0) {
            self.recycled_buf_count -= 1;
            self.coalesce_buf = self.recycled_bufs[self.recycled_buf_count];
            self.recycled_bufs[self.recycled_buf_count] = .empty;
        } else {
            self.coalesce_buf = .empty;
        }
        self.io_queue_mutex.unlock();

        return .{
            .ticket_id = ticket_id,
            .max_seq = max_seq,
            .committed_count = committed_count,
            .buf = detached_buf,
        };
    }

    /// Flushes a detached WAL ticket to disk in strict FIFO `ticket_id` order (`pwriteAll` + `fsync`
    /// + optional `wal_durable.meta`), completely outside `engine_rwlock` and `LsmEngine.sync.rwlock`.
    /// If any earlier detached ticket failed, fails closed immediately without acknowledging!
    pub fn flushDetachedOrdered(self: *Wal, ticket: *WalFlushTicket) WalError!void {
        if (ticket.ticket_id == 0) {
            self.recycleBuffer(&ticket.buf);
            self.io_queue_mutex.lock();
            const poisoned = self.flush_poisoned;
            const poison_err = self.flush_poison_err;
            self.io_queue_mutex.unlock();
            if (poisoned) return poison_err orelse error.InputOutput;
            return;
        }

        // 1. Wait for strict FIFO ticket turn (NEVER holds `wal_io_mutex` while waiting)
        self.io_queue_mutex.lock();
        while (self.last_flushed_ticket_id + 1 < ticket.ticket_id) {
            self.io_queue_cond.wait(&self.io_queue_mutex);
        }
        if (self.flush_poisoned) {
            const err = self.flush_poison_err orelse error.InputOutput;
            self.recycleBufferLocked(&ticket.buf);
            self.last_flushed_ticket_id = ticket.ticket_id;
            self.io_queue_cond.broadcast();
            self.io_queue_mutex.unlock();
            return err;
        }
        self.io_queue_mutex.unlock();

        // 2. Execute disk write + fsync under `wal_io_mutex`
        var io_err: ?WalError = null;
        {
            self.wal_io_mutex.lock();
            defer self.wal_io_mutex.unlock();

            self.writeAndSyncRawLocked(ticket.buf.items, ticket.max_seq, true) catch |err| {
                io_err = err;
            };
        }

        // 3. Recycle buffer, poison subsequent pipelined flushes on error, advance ticket watermark, wake next!
        self.io_queue_mutex.lock();
        self.recycleBufferLocked(&ticket.buf);
        if (io_err) |err| {
            self.flush_poisoned = true;
            if (self.flush_poison_err == null) self.flush_poison_err = err;
        }
        self.last_flushed_ticket_id = ticket.ticket_id;
        self.io_queue_cond.broadcast();
        self.io_queue_mutex.unlock();

        if (io_err) |err| return err;
    }

    pub fn close(self: *Wal) void {
        self.coalesce_buf.deinit(self.allocator);
        self.coalesce_last_durable_offset = null;
        self.coalesce_active = false;
        self.pipeline_batch_open.store(false, .release);
        for (0..self.recycled_buf_count) |i| {
            self.recycled_bufs[i].deinit(self.allocator);
            self.recycled_bufs[i] = .empty;
        }
        self.recycled_buf_count = 0;
        if (self.active_handle) |h| {
            self.io.close(h);
            self.active_handle = null;
        }
        if (self.durable_meta_handle) |mh| {
            self.io.close(mh);
            self.durable_meta_handle = null;
        }
        self.allocator.free(self.dir);
    }

    pub fn segmentPath(self: *const Wal, allocator: Allocator, seg_id: u64) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/wal_{d:0>8}.log", .{ self.dir, seg_id });
    }

    pub fn listSegments(self: *const Wal, allocator: Allocator) StorageError![]SegmentInfo {
        const names = try self.io.listDir(self.dir, allocator);
        defer StorageIO.freeListDir(allocator, names);

        var out: std.ArrayList(SegmentInfo) = .empty;
        errdefer {
            for (out.items) |s| allocator.free(s.filename);
            out.deinit(allocator);
        }

        for (names) |name| {
            if (parseSegmentId(name)) |id| {
                try out.append(allocator, .{
                    .id = id,
                    .filename = try allocator.dupe(u8, name),
                });
            }
        }
        std.mem.sort(SegmentInfo, out.items, {}, struct {
            fn lessThan(_: void, a: SegmentInfo, b: SegmentInfo) bool {
                return a.id < b.id;
            }
        }.lessThan);
        return out.toOwnedSlice(allocator);
    }

    pub fn freeSegments(allocator: Allocator, segs: []SegmentInfo) void {
        for (segs) |s| allocator.free(s.filename);
        allocator.free(segs);
    }

    fn parseSegmentId(name: []const u8) ?u64 {
        if (!std.mem.startsWith(u8, name, "wal_") or !std.mem.endsWith(u8, name, ".log")) return null;
        const inner = name[4 .. name.len - 4];
        if (inner.len == 0) return null;
        return std.fmt.parseInt(u64, inner, 10) catch null;
    }

    fn shouldPreallocate(self: *const Wal) bool {
        return self.config.preallocate_segments and self.config.max_segment_bytes >= preallocate_min_segment_bytes;
    }

    fn recyclePath(self: *const Wal, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.dir, wal_recycle_filename });
    }

    fn initTempPath(self: *const Wal, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.dir, wal_init_filename });
    }

    fn zeroFillRange(self: *Wal, h: FileHandle, start_offset: u64, end_offset: u64) WalError!void {
        var off = start_offset;
        while (off < end_offset) {
            const chunk_len: usize = @intCast(@min(end_offset - off, @as(u64, zero_chunk.len)));
            try self.io.pwriteAll(h, zero_chunk[0..chunk_len], off);
            off += chunk_len;
        }
    }

    /// Zero-overwrites only chunks containing non-zero bytes in `[start_offset..end_offset)`,
    /// preserving pre-allocated segment size while erasing torn tail bytes cleanly.
    /// Returns `true` if any non-zero byte was actually found and scrubbed, `false` if already all-zero.
    fn zeroDirtyTailRange(self: *Wal, h: FileHandle, start_offset: u64, end_offset: u64) WalError!bool {
        if (start_offset >= end_offset) return false;
        const probe_buf = try self.allocator.alloc(u8, @intCast(@min(end_offset - start_offset, @as(u64, zero_chunk.len))));
        defer self.allocator.free(probe_buf);

        var scrubbed = false;
        var off = start_offset;
        while (off < end_offset) {
            const chunk_len: usize = @intCast(@min(end_offset - off, @as(u64, probe_buf.len)));
            const nr = try self.io.preadAll(h, probe_buf[0..chunk_len], off);
            if (nr == 0) break;
            if (std.mem.indexOfNone(u8, probe_buf[0..nr], &.{0}) != null) {
                try self.io.pwriteAll(h, zero_chunk[0..nr], off);
                scrubbed = true;
            }
            off += nr;
        }
        return scrubbed;
    }

    /// Rolls back an uncommitted `pwriteAll` back to `prev_offset`, returning `true` only if
    /// the zero-fill or truncate succeeded cleanly.
    fn rollbackUncommittedWrite(self: *Wal, h: FileHandle, prev_offset: u64, write_len: usize) bool {
        if (self.shouldPreallocate()) {
            const cur_size = self.io.fileSize(h) catch 0;
            if (cur_size >= self.config.max_segment_bytes and cur_size > prev_offset) {
                const clear_len: u64 = @min(
                    @max(@as(u64, write_len), @as(u64, frame_header_bytes)),
                    cur_size - prev_offset,
                );
                if (self.zeroFillRange(h, prev_offset, prev_offset + clear_len)) |_| {
                    return true;
                } else |_| {
                    if (self.io.truncate(h, prev_offset)) |_| return true else |_| return false;
                }
            }
        }
        if (self.io.truncate(h, prev_offset)) |_| return true else |_| return false;
    }

    /// Scans frame headers on an opened active segment to locate the valid write cursor before
    /// any pre-allocated zero tail (without mutating or shrinking the file).
    fn findActiveSegmentEnd(self: *Wal, h: FileHandle, file_size: u64) WalError!u64 {
        if (file_size < wal_header_bytes) return file_size;
        var hdr: [wal_header_bytes]u8 = undefined;
        if (try self.io.preadAll(h, &hdr, 0) != wal_header_bytes or !std.mem.eql(u8, hdr[0..8], &wal_magic)) {
            return file_size;
        }
        var offset: u64 = wal_header_bytes;
        while (offset + frame_header_bytes <= file_size) {
            var fhdr: [frame_header_bytes]u8 = undefined;
            const nr = try self.io.preadAll(h, &fhdr, offset);
            if (nr != frame_header_bytes) break;

            const raw_len = std.mem.readInt(u32, fhdr[0..4], .little);
            const expected_crc = std.mem.readInt(u32, fhdr[4..8], .little);
            const seq = std.mem.readInt(u64, fhdr[8..16], .little);
            if (raw_len == 0 and expected_crc == 0 and seq == 0) {
                return offset;
            }
            const payload_len = raw_len & ~frame_flag_synced;
            if (payload_len > self.config.max_frame_bytes or offset + frame_header_bytes + payload_len > file_size) {
                return offset;
            }
            offset += frame_header_bytes + payload_len;
        }
        return offset;
    }

    /// Crash-atomic segment creation: stages header + optional pre-zeroing + `fsync`
    /// in `wal_init.tmp` (reusing `wal_recycle.tmp` into `wal_init.tmp` when available),
    /// then atomically renames `wal_init.tmp` -> `wal_NNNNNNNN.log` + `syncDir` so a crash
    /// can never expose an uninitialized or wrong-`seg_id` recycled segment.
    fn createSegment(self: *Wal, seg_id: u64) WalError!void {
        const final_path = try self.segmentPath(self.allocator, seg_id);
        defer self.allocator.free(final_path);
        const init_path = try self.initTempPath(self.allocator);
        defer self.allocator.free(init_path);

        self.io.remove(init_path) catch {};

        var reused_recycle = false;
        if (self.shouldPreallocate()) {
            const recycle_path = try self.recyclePath(self.allocator);
            defer self.allocator.free(recycle_path);
            if (self.io.open(recycle_path, .{ .read = true })) |rh| {
                const rsz = self.io.fileSize(rh) catch 0;
                self.io.close(rh);
                if (rsz == self.config.max_segment_bytes) {
                    if (self.io.rename(recycle_path, init_path)) |_| {
                        reused_recycle = true;
                    } else |_| {
                        self.io.remove(recycle_path) catch {};
                    }
                } else {
                    self.io.remove(recycle_path) catch {};
                }
            } else |_| {}
        }

        const tmp_h = if (reused_recycle)
            try self.io.open(init_path, .{ .read = true, .write = true, .create = false, .truncate = false })
        else
            try self.io.open(init_path, .{ .read = true, .write = true, .create = true, .truncate = true });
        var tmp_open = true;
        errdefer {
            if (tmp_open) self.io.close(tmp_h);
            self.io.remove(init_path) catch {};
        }

        var hdr: [wal_header_bytes]u8 = undefined;
        @memcpy(hdr[0..8], &wal_magic);
        std.mem.writeInt(u64, hdr[8..16], seg_id, .little);
        try self.io.pwriteAll(tmp_h, &hdr, 0);

        if (self.shouldPreallocate()) {
            self.zeroFillRange(tmp_h, wal_header_bytes, self.config.max_segment_bytes) catch |err| switch (err) {
                error.NoSpaceLeft => {
                    // Degrade gracefully when disk quota is smaller than a full pre-allocated segment,
                    // but NEVER publish a segment if shrinking back to header size fails (especially
                    // for a recycled segment whose tail could still hold stale committed frames!).
                    try self.io.truncate(tmp_h, wal_header_bytes);
                },
                else => return err,
            };
        }

        try self.io.fsync(tmp_h);
        self.io.close(tmp_h);
        tmp_open = false;

        try self.io.rename(init_path, final_path);
        try self.io.syncDir(self.dir);

        const h = try self.io.open(final_path, .{ .read = true, .write = true, .create = false, .truncate = false });
        errdefer self.io.close(h);

        _ = @atomicRmw(u64, &self.bytes_written, .Add, wal_header_bytes, .monotonic);

        if (self.active_handle) |old_h| {
            self.io.close(old_h);
        }
        @atomicStore(u64, &self.active_segment_id, seg_id, .release);
        self.active_handle = h;
        self.active_offset = wal_header_bytes;
    }

    fn rotateSegmentUnlocked(self: *Wal) WalError!void {
        if (self.active_handle) |h| {
            self.io.fsync(h) catch |err| {
                self.poisonWritePath(err);
                return err;
            };
            if (self.shouldPreallocate()) {
                const cur_size = self.io.fileSize(h) catch |err| {
                    self.poisonWritePath(err);
                    return err;
                };
                if (cur_size > self.active_offset) {
                    self.io.truncate(h, self.active_offset) catch |err| {
                        self.poisonWritePath(err);
                        return err;
                    };
                    self.io.fsync(h) catch |err| {
                        self.poisonWritePath(err);
                        return err;
                    };
                }
            }
        }
        const next_id = self.active_segment_id + 1;
        self.createSegment(next_id) catch |err| {
            if (err != error.NoSpaceLeft) self.poisonWritePath(err);
            return err;
        };
        self.updateDurableFence(self.active_segment_id, self.active_offset, self.highest_written_seq);
    }

    pub fn rotateSegment(self: *Wal) WalError!void {
        const turn = try self.acquireOrderedIoTurn();
        defer self.releaseOrderedIoTurn(turn, null);

        self.wal_io_mutex.lock();
        defer self.wal_io_mutex.unlock();

        try self.rotateSegmentUnlocked();
    }

    /// Caller MUST hold `self.wal_io_mutex` and own the current FIFO IO turn.
    fn writeAndSyncRawLocked(self: *Wal, data: []const u8, batch_max_seq: u64, fsync_now: bool) WalError!void {
        if (data.len > 0) {
            if (self.active_offset > wal_header_bytes and self.active_offset + data.len > self.config.max_segment_bytes) {
                try self.rotateSegmentUnlocked();
            }
            const h = self.active_handle orelse {
                self.poisonWritePath(error.InvalidHandle);
                return error.InvalidHandle;
            };
            const prev_offset = self.active_offset;
            self.io.pwriteAll(h, data, prev_offset) catch |err| {
                const rolled_back = self.rollbackUncommittedWrite(h, prev_offset, data.len);
                if (!rolled_back or err != error.NoSpaceLeft) {
                    self.poisonWritePath(err);
                }
                return err;
            };
            if (fsync_now) {
                self.io.fsync(h) catch |err| {
                    _ = self.rollbackUncommittedWrite(h, prev_offset, data.len);
                    self.poisonWritePath(err);
                    return err;
                };
            }
            self.active_offset = prev_offset + data.len;
            if (batch_max_seq > self.highest_written_seq) self.highest_written_seq = batch_max_seq;
            _ = @atomicRmw(u64, &self.bytes_written, .Add, data.len, .monotonic);
            if (fsync_now) {
                self.updateDurableFence(self.active_segment_id, self.active_offset, self.highest_written_seq);
            }
        } else if (fsync_now) {
            const h = self.active_handle orelse return;
            self.io.fsync(h) catch |err| {
                self.poisonWritePath(err);
                return err;
            };
            self.updateDurableFence(self.active_segment_id, self.active_offset, self.highest_written_seq);
        }

        if (fsync_now and self.config.sync_durable_meta_per_commit) {
            // NEVER truncate already-fsynced WAL frames if persisting `wal_durable.meta` fails!
            // Return `error.DurableMetaFailed` so LSM advances `next_seq` past the fsynced frame(s)
            // and fail-stops (poisons) instead of ever reusing a sequence number.
            const new_durable = self.highest_written_seq;
            if (new_durable > @atomicLoad(u64, &self.persisted_durable_seq, .acquire)) {
                self.persistDurableWatermark(new_durable) catch {
                    self.poisonWritePath(error.DurableMetaFailed);
                    return error.DurableMetaFailed;
                };
            }
        }
    }

    inline fn finalizeFrameHeaderInPlace(frame_buf: []u8, seq: u64, payload_len: usize, durable_flag: bool) void {
        const raw_len: u32 = @as(u32, @intCast(payload_len)) | (if (durable_flag) frame_flag_synced else 0);
        std.mem.writeInt(u32, frame_buf[0..4], raw_len, .little);
        std.mem.writeInt(u64, frame_buf[8..16], seq, .little);

        var hasher = Crc32c.init();
        hasher.update(frame_buf[0..4]); // raw_len (len + durable_flag)
        hasher.update(frame_buf[8 .. frame_header_bytes + payload_len]); // seq + payload
        std.mem.writeInt(u32, frame_buf[4..8], hasher.final(), .little);
    }

    /// Serializes a `WriteBatch` DIRECTLY into `self.coalesce_buf` (when coalescing with `!fsync_now`)
    /// or a stack/single frame buffer (when writing directly), computing CRC32C and patching the
    /// 16-byte frame header in-place with ZERO temporary `payload: []u8` allocation or extra copy!
    pub fn appendBatchDirect(
        self: *Wal,
        seq: u64,
        batch: *const WriteBatch,
        durable_flag: bool,
        fsync_now: bool,
    ) WalError!void {
        const payload_len = encodedWriteBatchSize(batch);
        if (payload_len > self.config.max_frame_bytes) return error.FrameTooLarge;
        const total_bytes = frame_header_bytes + payload_len;

        if (self.coalesce_active and !fsync_now) {
            const start_len = self.coalesce_buf.items.len;
            try self.coalesce_buf.resize(self.allocator, start_len + total_bytes);
            const frame_buf = self.coalesce_buf.items[start_len .. start_len + total_bytes];
            const written = encodeWriteBatchInto(frame_buf[frame_header_bytes..], batch);
            std.debug.assert(written == payload_len);
            const defer_sync_flag = !self.config.sync_durable_meta_per_commit;
            finalizeFrameHeaderInPlace(frame_buf, seq, payload_len, if (defer_sync_flag) false else durable_flag);
            if (defer_sync_flag and durable_flag) self.coalesce_last_durable_offset = start_len;
            if (seq > self.coalesce_max_seq) self.coalesce_max_seq = seq;
            return;
        }

        var stack_buf: [direct_stack_frame_bytes]u8 = undefined;
        const heap_buf: ?[]u8 = if (total_bytes > stack_buf.len)
            try self.allocator.alloc(u8, total_bytes)
        else
            null;
        defer if (heap_buf) |hb| self.allocator.free(hb);
        const frame_buf = if (heap_buf) |hb| hb else stack_buf[0..total_bytes];

        const written = encodeWriteBatchInto(frame_buf[frame_header_bytes..], batch);
        std.debug.assert(written == payload_len);
        finalizeFrameHeaderInPlace(frame_buf, seq, payload_len, durable_flag);

        const turn = try self.acquireOrderedIoTurn();
        defer self.releaseOrderedIoTurn(turn, null);

        self.wal_io_mutex.lock();
        defer self.wal_io_mutex.unlock();

        try self.writeAndSyncRawLocked(frame_buf, seq, fsync_now);
    }

    /// Serializes `(entries, range_deletes)` DIRECTLY into `self.coalesce_buf` (when coalescing with
    /// `!fsync_now`) or a stack/single frame buffer with ZERO temporary `payload: []u8` allocation!
    pub fn appendBatchEntriesDirect(
        self: *Wal,
        seq: u64,
        entries: []const BatchEntry,
        range_deletes: []const RangeDelete,
        durable_flag: bool,
        fsync_now: bool,
    ) WalError!void {
        const payload_len = encodedBatchSize(entries, range_deletes);
        if (payload_len > self.config.max_frame_bytes) return error.FrameTooLarge;
        const total_bytes = frame_header_bytes + payload_len;

        if (self.coalesce_active and !fsync_now) {
            const start_len = self.coalesce_buf.items.len;
            try self.coalesce_buf.resize(self.allocator, start_len + total_bytes);
            const frame_buf = self.coalesce_buf.items[start_len .. start_len + total_bytes];
            const written = encodeBatchPayloadInto(frame_buf[frame_header_bytes..], entries, range_deletes);
            std.debug.assert(written == payload_len);
            const defer_sync_flag = !self.config.sync_durable_meta_per_commit;
            finalizeFrameHeaderInPlace(frame_buf, seq, payload_len, if (defer_sync_flag) false else durable_flag);
            if (defer_sync_flag and durable_flag) self.coalesce_last_durable_offset = start_len;
            if (seq > self.coalesce_max_seq) self.coalesce_max_seq = seq;
            return;
        }

        var stack_buf: [direct_stack_frame_bytes]u8 = undefined;
        const heap_buf: ?[]u8 = if (total_bytes > stack_buf.len)
            try self.allocator.alloc(u8, total_bytes)
        else
            null;
        defer if (heap_buf) |hb| self.allocator.free(hb);
        const frame_buf = if (heap_buf) |hb| hb else stack_buf[0..total_bytes];

        const written = encodeBatchPayloadInto(frame_buf[frame_header_bytes..], entries, range_deletes);
        std.debug.assert(written == payload_len);
        finalizeFrameHeaderInPlace(frame_buf, seq, payload_len, durable_flag);

        const turn = try self.acquireOrderedIoTurn();
        defer self.releaseOrderedIoTurn(turn, null);

        self.wal_io_mutex.lock();
        defer self.wal_io_mutex.unlock();

        try self.writeAndSyncRawLocked(frame_buf, seq, fsync_now);
    }

    pub fn appendFrame(self: *Wal, seq: u64, payload: []const u8, sync: bool) WalError!void {
        return self.appendFrameWithDurability(seq, payload, sync, sync);
    }

    /// Appends a single WAL frame with independent control over the durable `frame_flag_synced` bit
    /// (`durable_flag`) and whether `fsync` executes immediately (`fsync_now`).
    /// Group-commit leaders pass `durable_flag = true, fsync_now = false` for every frame in a batch
    /// and call `syncActive()` once before acknowledging writers so crash recovery ALWAYS fails closed
    /// on corruption of those acknowledged frames.
    pub fn appendFrameWithDurability(
        self: *Wal,
        seq: u64,
        payload: []const u8,
        durable_flag: bool,
        fsync_now: bool,
    ) WalError!void {
        return self.appendFramesWithDurability(&.{.{ .seq = seq, .payload = payload }}, durable_flag, fsync_now);
    }

    /// Writes a batch of frames atomically into the WAL (coalesced into a single `pwriteAll` + single `fsync`).
    /// If `NoSpaceLeft` or write failure occurs, truncates the active segment back to its pre-write offset.
    pub fn appendFrames(self: *Wal, frames: []const CommitFrame, sync: bool) WalError!void {
        return self.appendFramesWithDurability(frames, sync, sync);
    }

    /// Writes a batch of frames atomically into the WAL with explicit `durable_flag` (stored in header
    /// and covered by CRC32C) and `fsync_now` (whether to invoke `fsync` immediately).
    pub fn appendFramesWithDurability(
        self: *Wal,
        frames: []const CommitFrame,
        durable_flag: bool,
        fsync_now: bool,
    ) WalError!void {
        if (frames.len == 0) return;

        var total_bytes: usize = 0;
        var batch_max_seq: u64 = 0;
        for (frames) |f| {
            if (f.payload.len > self.config.max_frame_bytes) return error.FrameTooLarge;
            total_bytes += frame_header_bytes + f.payload.len;
            if (f.seq > batch_max_seq) batch_max_seq = f.seq;
        }

        if (self.coalesce_active and !fsync_now) {
            const start_len = self.coalesce_buf.items.len;
            try self.coalesce_buf.resize(self.allocator, start_len + total_bytes);
            var cpos: usize = start_len;
            const defer_sync_flag = !self.config.sync_durable_meta_per_commit;
            for (frames) |f| {
                const frame_buf = self.coalesce_buf.items[cpos .. cpos + frame_header_bytes + f.payload.len];
                @memcpy(frame_buf[frame_header_bytes..], f.payload);
                finalizeFrameHeaderInPlace(frame_buf, f.seq, f.payload.len, if (defer_sync_flag) false else durable_flag);
                if (defer_sync_flag and durable_flag) self.coalesce_last_durable_offset = cpos;
                cpos += frame_header_bytes + f.payload.len;
            }
            if (batch_max_seq > self.coalesce_max_seq) self.coalesce_max_seq = batch_max_seq;
            return;
        }

        var stack_buf: [direct_stack_frame_bytes]u8 = undefined;
        const heap_buf: ?[]u8 = if (total_bytes > stack_buf.len)
            try self.allocator.alloc(u8, total_bytes)
        else
            null;
        defer if (heap_buf) |hb| self.allocator.free(hb);
        const buf = if (heap_buf) |hb| hb else stack_buf[0..total_bytes];

        const single_fdatasync_mode = !self.config.sync_durable_meta_per_commit;
        var pos: usize = 0;
        for (frames, 0..) |f, i| {
            const frame_buf = buf[pos .. pos + frame_header_bytes + f.payload.len];
            @memcpy(frame_buf[frame_header_bytes..], f.payload);
            const stamp_synced = durable_flag and (!single_fdatasync_mode or i + 1 == frames.len);
            finalizeFrameHeaderInPlace(frame_buf, f.seq, f.payload.len, stamp_synced);
            pos += frame_header_bytes + f.payload.len;
        }

        const turn = try self.acquireOrderedIoTurn();
        defer self.releaseOrderedIoTurn(turn, null);

        self.wal_io_mutex.lock();
        defer self.wal_io_mutex.unlock();

        try self.writeAndSyncRawLocked(buf, batch_max_seq, fsync_now);
    }

    pub fn syncActive(self: *Wal) WalError!void {
        if (self.pipeline_batch_open.load(.acquire)) {
            return error.PipelineBatchOpen;
        }
        const turn = try self.acquireOrderedIoTurn();
        var poison_err: ?WalError = null;
        defer self.releaseOrderedIoTurn(turn, poison_err);

        self.wal_io_mutex.lock();
        defer self.wal_io_mutex.unlock();

        if (self.pipeline_batch_open.load(.acquire)) {
            return error.PipelineBatchOpen;
        }

        if (self.coalesce_buf.items.len > 0) {
            self.stampLastCoalescedDurableFrame();
            const pending = self.coalesce_buf.items;
            const max_seq = self.coalesce_max_seq;
            self.writeAndSyncRawLocked(pending, max_seq, true) catch |err| {
                poison_err = err;
                return err;
            };
            self.coalesce_buf.clearRetainingCapacity();
            self.coalesce_max_seq = 0;
            self.coalesce_last_durable_offset = null;
            self.coalesce_active = false;
        } else {
            self.coalesce_last_durable_offset = null;
            self.coalesce_active = false;
            self.writeAndSyncRawLocked(&.{}, 0, true) catch |err| {
                poison_err = err;
                return err;
            };
        }
    }

    /// Recovers and replays WAL frames from segments `>= min_segment_id`.
    /// Torn or corrupt unacknowledged tail frames are cleanly truncated via `truncate` + `fsync`.
    /// Any corruption affecting frames `<= persisted_durable_seq` (including final frame or length
    /// field corruption) ALWAYS fails closed with `error.CorruptWal`.
    pub fn recoverAndReplay(
        self: *Wal,
        min_segment_id: u64,
        ctx: anytype,
        comptime onFrame: fn (ctx: @TypeOf(ctx), seq: u64, payload: []const u8) anyerror!void,
    ) anyerror!u64 {
        return self.recoverAndReplayWithFlushedSeq(min_segment_id, 0, ctx, onFrame);
    }

    /// Recovers and replays WAL frames from segments `>= min_segment_id`, seeded with `flushed_seq`
    /// (highest sequence already durable in Manifest/SSTables so pruned pre-flush WAL segments
    /// never trigger false positives against `persisted_durable_seq`).
    pub fn recoverAndReplayWithFlushedSeq(
        self: *Wal,
        min_segment_id: u64,
        flushed_seq: u64,
        ctx: anytype,
        comptime onFrame: fn (ctx: @TypeOf(ctx), seq: u64, payload: []const u8) anyerror!void,
    ) anyerror!u64 {
        if (self.active_segment_id < min_segment_id) {
            return error.CorruptWal;
        }
        const segs = try self.listSegments(self.allocator);
        defer freeSegments(self.allocator, segs);

        const durable_watermark = @atomicLoad(u64, &self.persisted_durable_seq, .acquire);
        // `wal_durable.meta` is authoritative ONLY when actively maintained
        // on every commit (`sync_durable_meta_per_commit == true`). A frozen leftover `wal_durable.meta`
        // from an earlier strict-mode run must NEVER disable mid-log corruption scanning in single-fdatasync mode!
        const meta_authoritative = self.has_durable_meta and self.config.sync_durable_meta_per_commit;
        var max_seq: u64 = 0;
        var last_valid_seq: u64 = flushed_seq;

        for (segs) |seg| {
            if (seg.id < min_segment_id) continue;
            const path = try self.segmentPath(self.allocator, seg.id);
            defer self.allocator.free(path);

            const is_active = (seg.id == self.active_segment_id);
            const h = if (is_active)
                self.active_handle orelse try self.io.open(path, .{ .read = true, .write = true })
            else
                try self.io.open(path, .{ .read = true, .write = true });
            defer if (!is_active) self.io.close(h);

            const file_size = try self.io.fileSize(h);
            if (file_size < wal_header_bytes) {
                if (!is_active or last_valid_seq < durable_watermark) {
                    return error.CorruptWal;
                }
                // Incomplete header on crash before first fsync
                var hdr: [wal_header_bytes]u8 = undefined;
                @memcpy(hdr[0..8], &wal_magic);
                std.mem.writeInt(u64, hdr[8..16], seg.id, .little);
                try self.io.truncate(h, 0);
                try self.io.pwriteAll(h, &hdr, 0);
                try self.io.fsync(h);
                self.active_offset = wal_header_bytes;
                continue;
            }

            var hdr: [wal_header_bytes]u8 = undefined;
            const hdr_read = try self.io.preadAll(h, &hdr, 0);
            if (hdr_read != wal_header_bytes or
                !std.mem.eql(u8, hdr[0..8], &wal_magic) or
                std.mem.readInt(u64, hdr[8..16], .little) != seg.id)
            {
                return error.CorruptWal;
            }

            var offset: u64 = wal_header_bytes;
            var truncated = false;

            while (offset < file_size) {
                if (file_size - offset < frame_header_bytes) {
                    if (!is_active or last_valid_seq < durable_watermark) {
                        return error.CorruptWal;
                    }
                    truncated = true;
                    break;
                }
                var fhdr: [frame_header_bytes]u8 = undefined;
                const nr = try self.io.preadAll(h, &fhdr, offset);
                if (nr != frame_header_bytes) {
                    if (!is_active or last_valid_seq < durable_watermark) {
                        return error.CorruptWal;
                    }
                    truncated = true;
                    break;
                }

                const raw_len = std.mem.readInt(u32, fhdr[0..4], .little);
                const is_synced_frame = (raw_len & frame_flag_synced) != 0;
                const payload_len = raw_len & ~frame_flag_synced;
                const expected_crc = std.mem.readInt(u32, fhdr[4..8], .little);
                const seq = std.mem.readInt(u64, fhdr[8..16], .little);

                // Pre-allocated zero-filled tail on the active segment:
                // A valid WAL frame can never have (raw_len == 0, crc == 0, seq == 0).
                // Stop cleanly at `offset` (without shrinking a pre-allocated file) as long as
                // we have reached `durable_watermark` and no valid synced frame follows.
                // Scrub any dirty non-zero bytes behind the zeroed header before new writes append.
                if (is_active and raw_len == 0 and expected_crc == 0 and seq == 0) {
                    if (last_valid_seq < durable_watermark or
                        try self.hasValidFollowingSyncedFrameScanning(h, offset + frame_header_bytes, file_size, last_valid_seq))
                    {
                        return error.CorruptWal;
                    }
                    if (self.shouldPreallocate() and file_size >= self.config.max_segment_bytes) {
                        if (try self.zeroDirtyTailRange(h, offset + frame_header_bytes, file_size)) {
                            try self.io.fsync(h);
                        }
                    } else {
                        truncated = true;
                    }
                    break;
                }

                if (payload_len > self.config.max_frame_bytes or offset + frame_header_bytes + payload_len > file_size) {
                    // Corrupted `len` field or truncated frame:
                    // NEVER silently truncate acknowledged frames behind a corrupted `len`!
                    // When `wal_durable.meta` is present, `durable_watermark` is authoritative;
                    // without `wal_durable.meta`, scan the entire remaining segment for synced frames.
                    if (!is_active or
                        last_valid_seq < durable_watermark or
                        (!meta_authoritative and try self.hasValidFollowingSyncedFrameScanning(h, offset + 1, file_size, last_valid_seq)))
                    {
                        return error.CorruptWal;
                    }
                    truncated = true;
                    break;
                }

                const payload = try self.allocator.alloc(u8, payload_len);
                defer self.allocator.free(payload);
                const pr = try self.io.preadAll(h, payload, offset + frame_header_bytes);
                if (pr != payload_len) {
                    if (!is_active or last_valid_seq < durable_watermark) {
                        return error.CorruptWal;
                    }
                    truncated = true;
                    break;
                }

                var hasher = Crc32c.init();
                hasher.update(fhdr[0..4]);
                hasher.update(fhdr[8..16]);
                hasher.update(payload);
                if (hasher.final() != expected_crc) {
                    // Fail-closed corruption vs clean unacknowledged power-loss tail truncation:
                    // - Historical rotated segments (`!is_active`): any CRC error is fatal CorruptWal.
                    // - When `wal_durable.meta` is present (`has_durable_meta == true`):
                    //   * `durable_watermark` is the exact, authoritative durability boundary persisted
                    //     AFTER `fsync` completes and BEFORE any ACK is returned.
                    //   * Any CRC failure while `last_valid_seq < durable_watermark` (including final
                    //     frame `frame_end == file_size`!) is guaranteed acknowledged corruption -> CorruptWal!
                    //   * Any CRC failure once `last_valid_seq >= durable_watermark` is strictly an
                    //     unacknowledged tail (e.g. deferred-sync frames written before `syncWal()` hit
                    //     power-loss writeback reordering): cleanly truncate and boot!
                    // - Production single-fdatasync mode (`has_durable_meta == false` and
                    //   `sync_durable_meta_per_commit == false`):
                    //   * `frame_flag_synced` is stamped BEFORE `fdatasync()`, so a power loss mid-write
                    //     leaves a CRC-invalid final frame with `is_synced_frame == true`.
                    //   * Fail closed if ANY CRC-valid synced frame with `seq > last_valid_seq` follows
                    //     in the segment (mid-log corruption); otherwise cleanly truncate/scrub the torn tail!
                    // - Legacy strict WALs (`has_durable_meta == false` and `sync_durable_meta_per_commit == true`,
                    //   e.g. `wal_durable.meta` absent/deleted in strict mode):
                    //   * Preserve fail-closed behavior on any synced frame (`is_synced_frame`) or following synced frame.
                    const frame_end = offset + frame_header_bytes + payload_len;
                    const within_durable_watermark = last_valid_seq < durable_watermark;
                    const legacy_corruption = if (!meta_authoritative and is_active) blk: {
                        if (self.config.sync_durable_meta_per_commit) {
                            if (is_synced_frame) break :blk true;
                            if (frame_end < file_size and try self.hasValidFollowingSyncedFrame(h, frame_end, file_size)) {
                                break :blk true;
                            }
                            break :blk try self.hasValidFollowingSyncedFrameScanning(h, offset + 1, file_size, last_valid_seq);
                        } else {
                            break :blk try self.hasValidFollowingSyncedFrameScanning(h, offset + 1, file_size, last_valid_seq);
                        }
                    } else false;
                    if (!is_active or within_durable_watermark or legacy_corruption) {
                        return error.CorruptWal;
                    }
                    truncated = true;
                    break;
                }

                // Enforce strict contiguous sequence progression above `flushed_seq` so missing
                // intermediate unflushed WAL segments (e.g. `101..200` followed by `301..400`)
                // ALWAYS fail closed with `error.CorruptWal`.
                if (seq > flushed_seq and seq != last_valid_seq + 1) {
                    return error.CorruptWal;
                }

                try onFrame(ctx, seq, payload);
                if (seq > max_seq) max_seq = seq;
                if (seq > last_valid_seq) last_valid_seq = seq;
                offset += frame_header_bytes + payload_len;
            }

            if (truncated) {
                if (!is_active) {
                    // A torn or corrupt frame in a historical rotated WAL segment indicates
                    // committed data corruption — never silently truncate and skip past it.
                    return error.CorruptWal;
                }
                if (self.shouldPreallocate() and file_size >= self.config.max_segment_bytes) {
                    if (try self.zeroDirtyTailRange(h, offset, file_size)) {
                        try self.io.fsync(h);
                    }
                } else {
                    try self.io.truncate(h, offset);
                    try self.io.fsync(h);
                }
            }
            if (is_active) {
                self.active_offset = offset;
            }
        }

        if (last_valid_seq < durable_watermark) {
            return error.CorruptWal;
        }
        if (last_valid_seq > self.highest_written_seq) {
            self.highest_written_seq = last_valid_seq;
        }
        self.updateDurableFence(self.activeSegmentId(), self.active_offset, @max(self.highest_written_seq, last_valid_seq));

        return max_seq;
    }

    /// Streams the ENTIRE remaining segment `[start_offset .. file_size)` using a fixed 64 KiB
    /// chunk buffer (keeping 15 bytes of overlap across chunk boundaries and skipping all-zero
    /// chunks) to detect any CRC32C-verified `frame_flag_synced` commit with `seq > last_valid_seq`.
    /// Propagates all I/O and allocation errors instead of silently returning `false`.
    fn hasValidFollowingSyncedFrameScanning(
        self: *Wal,
        h: FileHandle,
        start_offset: u64,
        file_size: u64,
        last_valid_seq: u64,
    ) WalError!bool {
        if (start_offset + frame_header_bytes > file_size) return false;
        const stream_chunk_bytes: usize = 64 * 1024;
        const overlap_bytes: usize = frame_header_bytes - 1;
        const buf_cap: usize = @intCast(@min(file_size - start_offset, @as(u64, stream_chunk_bytes)));

        const scan_buf = try self.allocator.alloc(u8, buf_cap);
        defer self.allocator.free(scan_buf);

        var file_off: u64 = start_offset;
        var buf_file_start: u64 = start_offset;
        var carry: usize = 0;

        while (file_off < file_size) {
            const to_read: usize = @intCast(@min(file_size - file_off, @as(u64, scan_buf.len - carry)));
            const nr = try self.io.preadAll(h, scan_buf[carry .. carry + to_read], file_off);
            if (nr == 0) break;

            const valid_len = carry + nr;
            file_off += nr;

            // Fast-skip completely zero chunks (preserving zero overlap across chunk boundaries).
            if (std.mem.indexOfNone(u8, scan_buf[0..valid_len], &.{0}) == null) {
                const next_carry = @min(valid_len, overlap_bytes);
                buf_file_start += valid_len - next_carry;
                carry = next_carry;
                continue;
            }

            var pos: usize = 0;
            while (pos + frame_header_bytes <= valid_len) : (pos += 1) {
                // Fast-skip zero spans: a synced frame has bit 31 set in LE `raw_len` (byte `pos + 3` != 0).
                if (scan_buf[pos + 3] == 0) {
                    const nz_rel = std.mem.indexOfNone(u8, scan_buf[pos + 3 .. valid_len], &.{0}) orelse break;
                    pos += nz_rel;
                    if (pos + frame_header_bytes > valid_len) break;
                }
                const nraw = std.mem.readInt(u32, scan_buf[pos..][0..4], .little);
                if ((nraw & frame_flag_synced) == 0) continue;
                const n_len: u64 = nraw & ~frame_flag_synced;
                if (n_len == 0 or n_len > self.config.max_frame_bytes) continue;
                const abs_off = buf_file_start + pos;
                if (abs_off + frame_header_bytes + n_len > file_size) continue;
                const n_crc = std.mem.readInt(u32, scan_buf[pos + 4 ..][0..4], .little);
                const n_seq = std.mem.readInt(u64, scan_buf[pos + 8 ..][0..8], .little);
                if (n_seq <= last_valid_seq) continue;

                var nhasher = Crc32c.init();
                nhasher.update(scan_buf[pos..][0..4]);
                nhasher.update(scan_buf[pos + 8 ..][0..8]);

                if (pos + frame_header_bytes + n_len <= valid_len) {
                    nhasher.update(scan_buf[pos + frame_header_bytes .. pos + frame_header_bytes + @as(usize, @intCast(n_len))]);
                } else {
                    var p_rem = n_len;
                    var p_off = abs_off + frame_header_bytes;
                    var p_buf: [4096]u8 = undefined;
                    while (p_rem > 0) {
                        const p_want: usize = @intCast(@min(p_rem, @as(u64, p_buf.len)));
                        const npr = try self.io.preadAll(h, p_buf[0..p_want], p_off);
                        if (npr != p_want) break;
                        nhasher.update(p_buf[0..npr]);
                        p_off += npr;
                        p_rem -= npr;
                    }
                    if (p_rem > 0) continue;
                }
                if (nhasher.final() == n_crc) return true;
            }

            const next_carry = @min(valid_len, overlap_bytes);
            if (next_carry > 0 and valid_len > next_carry) {
                std.mem.copyForwards(u8, scan_buf[0..next_carry], scan_buf[valid_len - next_carry .. valid_len]);
            }
            buf_file_start += valid_len - next_carry;
            carry = next_carry;
        }
        return false;
    }

    /// Walks forward from `start_offset` to detect whether any subsequent frame in the segment
    /// is a valid `sync=true` commit (valid CRC32C + `frame_flag_synced`). If so, `fsync()`
    /// completed at or after `start_offset`, proving an earlier CRC failure is mid-file corruption.
    fn hasValidFollowingSyncedFrame(self: *Wal, h: FileHandle, start_offset: u64, file_size: u64) WalError!bool {
        var scan_off = start_offset;
        while (scan_off + frame_header_bytes <= file_size) {
            var nfhdr: [frame_header_bytes]u8 = undefined;
            const nn = try self.io.preadAll(h, &nfhdr, scan_off);
            if (nn != frame_header_bytes) return false;
            const nraw = std.mem.readInt(u32, nfhdr[0..4], .little);
            const n_synced = (nraw & frame_flag_synced) != 0;
            const n_len = nraw & ~frame_flag_synced;
            const n_crc = std.mem.readInt(u32, nfhdr[4..8], .little);
            if (n_len > self.config.max_frame_bytes or scan_off + frame_header_bytes + n_len > file_size) {
                return false;
            }
            const npayload = try self.allocator.alloc(u8, n_len);
            defer self.allocator.free(npayload);
            const npr = try self.io.preadAll(h, npayload, scan_off + frame_header_bytes);
            if (npr != n_len) return false;

            var nhasher = Crc32c.init();
            nhasher.update(nfhdr[0..4]);
            nhasher.update(nfhdr[8..16]);
            nhasher.update(npayload);
            if (nhasher.final() != n_crc) return false;
            if (n_synced) return true;
            scan_off += frame_header_bytes + n_len;
        }
        return false;
    }

    /// Removes obsolete WAL segments strictly older than `min_keep_segment_id`.
    /// When preallocation is enabled, keeps at most one full-size recycled segment (`wal_recycle.tmp`)
    /// so subsequent segment creation can reuse existing filesystem extents cleanly.
    pub fn deleteSegmentsBefore(self: *Wal, min_keep_segment_id: u64) StorageError!void {
        const segs = try self.listSegments(self.allocator);
        defer freeSegments(self.allocator, segs);
        const cur_active = self.activeSegmentId();

        var has_recycle = !self.shouldPreallocate();
        var recycle_path_opt: ?[]u8 = null;
        defer if (recycle_path_opt) |rp| self.allocator.free(rp);
        if (!has_recycle) {
            const rp = try self.recyclePath(self.allocator);
            recycle_path_opt = rp;
            if (self.io.open(rp, .{ .read = true })) |rh| {
                self.io.close(rh);
                has_recycle = true;
            } else |_| {}
        }

        for (segs) |seg| {
            if (seg.id < min_keep_segment_id and seg.id != cur_active) {
                const path = try self.segmentPath(self.allocator, seg.id);
                defer self.allocator.free(path);
                if (!has_recycle) {
                    if (self.io.open(path, .{ .read = true })) |sh| {
                        const ssz = self.io.fileSize(sh) catch 0;
                        self.io.close(sh);
                        if (ssz == self.config.max_segment_bytes) {
                            if (self.io.rename(path, recycle_path_opt.?)) |_| {
                                has_recycle = true;
                                continue;
                            } else |_| {}
                        }
                    } else |_| {}
                }
                self.io.remove(path) catch |err| switch (err) {
                    error.FileNotFound => {},
                    else => return err,
                };
            }
        }
    }
};

test "Wal group commit, segment rotation, torn tail truncation, and ENOSPC rollback" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(101);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    {
        var wal = try Wal.open(testing.allocator, sio, "db/wal", .{ .max_segment_bytes = 256 });
        defer wal.close();

        var q = GroupCommitQueue.init(testing.allocator);
        defer q.deinit();

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2" }}, &.{
            .{ .start_key = "a", .end_key = "b" },
        });
        defer testing.allocator.free(p2);

        try q.enqueue(1, p1, false);
        try q.enqueue(2, p2, true);
        try testing.expectEqual(@as(usize, 2), try q.flush(&wal));

        // Force rotation by appending larger frame
        const big = try testing.allocator.alloc(u8, 240);
        defer testing.allocator.free(big);
        @memset(big, 'x');
        const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "big", .value = big }}, &.{});
        defer testing.allocator.free(p3);
        try wal.appendFrame(3, p3, true);
        try testing.expectEqual(@as(u64, 2), wal.active_segment_id);

        // Append torn/unflushed garbage at tail of segment 2
        const h = wal.active_handle.?;
        try sio.pwriteAll(h, &.{ 100, 0, 0, 0, 1, 2, 3, 4 }, wal.active_offset);
        try sio.fsync(h);
    }

    // Reopen and verify recovery truncates torn tail and replays seq 1, 2, 3 cleanly
    var wal2 = try Wal.open(testing.allocator, sio, "db/wal", .{ .max_segment_bytes = 256 });
    defer wal2.close();

    var replayed: std.ArrayList(u64) = .empty;
    defer replayed.deinit(testing.allocator);
    const Ctx = struct {
        alloc: Allocator,
        seqs: *std.ArrayList(u64),
    };
    var ctx = Ctx{ .alloc = testing.allocator, .seqs = &replayed };
    const max_seq = try wal2.recoverAndReplay(1, &ctx, struct {
        fn onFrame(c: *Ctx, seq: u64, payload: []const u8) !void {
            const dec = try decodeBatchPayload(c.alloc, payload);
            defer dec.deinit(c.alloc);
            try c.seqs.append(c.alloc, seq);
        }
    }.onFrame);

    try testing.expectEqual(@as(u64, 3), max_seq);
    try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, replayed.items);

    // ENOSPC rollback leaves active_offset unchanged and zero partial frames
    sim.faults.enospc_after_bytes = sim.totalBytesUsed() + 10;
    const p4 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k4", .value = "0123456789abcdef" }}, &.{});
    defer testing.allocator.free(p4);
    const off_before = wal2.active_offset;
    try testing.expectError(error.NoSpaceLeft, wal2.appendFrame(4, p4, true));
    try testing.expectEqual(off_before, wal2.active_offset);
}

test "Wal recoverAndReplay rejects corrupt frame in historical rotated segment with CorruptWal" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(102);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    {
        var wal = try Wal.open(testing.allocator, sio, "db2/wal", .{ .max_segment_bytes = 64 });
        defer wal.close();
        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "value-segment-one-payload" }}, &.{});
        defer testing.allocator.free(p1);
        try wal.appendFrame(1, p1, true);

        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "value-segment-two-payload" }}, &.{});
        defer testing.allocator.free(p2);
        try wal.appendFrame(2, p2, true);
        try testing.expect(wal.active_segment_id >= 2);
    }

    // Corrupt a byte inside the historical segment 1 payload
    {
        const h = try sio.open("db2/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, wal_header_bytes + frame_header_bytes);
        b[0] ^= 0xFF;
        try sio.pwriteAll(h, &b, wal_header_bytes + frame_header_bytes);
        try sio.fsync(h);
    }

    var wal2 = try Wal.open(testing.allocator, sio, "db2/wal", .{ .max_segment_bytes = 64 });
    defer wal2.close();
    var dummy: usize = 0;
    try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &dummy, struct {
        fn onFrame(c: *usize, _: u64, _: []const u8) !void {
            c.* += 1;
        }
    }.onFrame));
}

test "Wal appendFrameWithDurability(durable=true, fsync=false) + syncActive fails closed on corruption" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(606);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var frame2_offset: u64 = 0;
    {
        var wal = try Wal.open(testing.allocator, sio, "db_c6/wal", .{});
        defer wal.close();

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2" }}, &.{});
        defer testing.allocator.free(p2);
        const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "v3" }}, &.{});
        defer testing.allocator.free(p3);

        try wal.appendFrameWithDurability(1, p1, true, false);
        frame2_offset = wal.active_offset;
        try wal.appendFrameWithDurability(2, p2, true, false);
        try wal.appendFrameWithDurability(3, p3, true, false);
        try wal.syncActive();
    }

    // Flip a payload byte in frame 2 (middle of deferred-sync group)
    {
        const h = try sio.open("db_c6/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, frame2_offset + frame_header_bytes);
        b[0] ^= 0xFF;
        try sio.pwriteAll(h, &b, frame2_offset + frame_header_bytes);
        try sio.fsync(h);
    }

    var wal2 = try Wal.open(testing.allocator, sio, "db_c6/wal", .{});
    defer wal2.close();
    var count: usize = 0;
    try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &count, struct {
        fn onFrame(c: *usize, _: u64, _: []const u8) !void {
            c.* += 1;
        }
    }.onFrame));
}

test "Final acknowledged WAL frame corruption (frame_end == file_size) fails closed with CorruptWal" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(2021);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var last_frame_offset: u64 = 0;
    {
        var wal = try Wal.open(testing.allocator, sio, "f2_final/wal", .{});
        defer wal.close();

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2-final" }}, &.{});
        defer testing.allocator.free(p2);

        try wal.appendFrame(1, p1, true);
        last_frame_offset = wal.active_offset;
        try wal.appendFrame(2, p2, true);
        try testing.expectEqual(@as(u64, 2), wal.persistedDurableSeq());
    }

    // Flip 1 byte in the payload of the FINAL acknowledged frame (`frame_end == file_size`)
    {
        const h = try sio.open("f2_final/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, last_frame_offset + frame_header_bytes);
        b[0] ^= 0x01;
        try sio.pwriteAll(h, &b, last_frame_offset + frame_header_bytes);
        try sio.fsync(h);
    }

    // 1. With wal_durable.meta present -> MUST fail closed with CorruptWal!
    {
        var wal2 = try Wal.open(testing.allocator, sio, "f2_final/wal", .{});
        defer wal2.close();
        try testing.expectEqual(@as(u64, 2), wal2.persistedDurableSeq());
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }

    // 2. Legacy WAL (without wal_durable.meta) with synced final frame -> STILL fails closed with CorruptWal!
    try sio.remove("f2_final/wal/wal_durable.meta");
    {
        var wal3 = try Wal.open(testing.allocator, sio, "f2_final/wal", .{});
        defer wal3.close();
        try testing.expectEqual(@as(u64, 0), wal3.persistedDurableSeq());
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal3.recoverAndReplay(1, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }
}

test "Bit-flipped len field in acknowledged WAL frame fails closed with CorruptWal" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(2022);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var frame2_offset: u64 = 0;
    {
        var wal = try Wal.open(testing.allocator, sio, "f2_len/wal", .{});
        defer wal.close();

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2" }}, &.{});
        defer testing.allocator.free(p2);
        const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "v3" }}, &.{});
        defer testing.allocator.free(p3);

        try wal.appendFrame(1, p1, true);
        frame2_offset = wal.active_offset;
        try wal.appendFrame(2, p2, true);
        try wal.appendFrame(3, p3, true);
    }

    // Corrupt frame 2's length field so `offset + frame_header_bytes + payload_len > file_size`
    {
        const h = try sio.open("f2_len/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var len_bytes: [4]u8 = undefined;
        _ = try sio.preadAll(h, &len_bytes, frame2_offset);
        len_bytes[2] ^= 0x40; // Inflate payload_len past EOF
        try sio.pwriteAll(h, &len_bytes, frame2_offset);
        try sio.fsync(h);
    }

    // 1. With wal_durable.meta present -> MUST return CorruptWal!
    {
        var wal2 = try Wal.open(testing.allocator, sio, "f2_len/wal", .{});
        defer wal2.close();
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }

    // 2. Legacy WAL (without wal_durable.meta) hiding frame 3 (`sync=true`) -> STILL returns CorruptWal!
    try sio.remove("f2_len/wal/wal_durable.meta");
    {
        var wal3 = try Wal.open(testing.allocator, sio, "f2_len/wal", .{});
        defer wal3.close();
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal3.recoverAndReplay(1, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }
}

test "Unacknowledged deferred-sync frames before syncActive with reordered corruption truncate cleanly" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(2023);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var frame2_offset: u64 = 0;
    {
        var wal = try Wal.open(testing.allocator, sio, "f2_reorder/wal", .{});
        defer wal.close();

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "acked" }}, &.{});
        defer testing.allocator.free(p1);
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "unacked-2" }}, &.{});
        defer testing.allocator.free(p2);
        const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "unacked-3" }}, &.{});
        defer testing.allocator.free(p3);

        // Seq 1 acknowledged & synced
        try wal.appendFrame(1, p1, true);
        try testing.expectEqual(@as(u64, 1), wal.persistedDurableSeq());

        // Seq 2 & 3 written deferred-sync (`durable_flag = false, fsync_now = false`), power lost before syncActive()!
        frame2_offset = wal.active_offset;
        try wal.appendFrameWithDurability(2, p2, false, false);
        try wal.appendFrameWithDurability(3, p3, false, false);
        try testing.expectEqual(@as(u64, 1), wal.persistedDurableSeq());
    }

    // Simulate power-loss writeback reordering: frame 3 landed intact while frame 2 is torn/corrupted!
    {
        const h = try sio.open("f2_reorder/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var b: [1]u8 = undefined;
        _ = try sio.preadAll(h, &b, frame2_offset + frame_header_bytes);
        b[0] ^= 0xFF;
        try sio.pwriteAll(h, &b, frame2_offset + frame_header_bytes);
        try sio.fsync(h);
    }

    // Recovery MUST cleanly truncate unacknowledged frames 2..3 and boot with seq 1 intact!
    var wal2 = try Wal.open(testing.allocator, sio, "f2_reorder/wal", .{});
    defer wal2.close();
    var replayed: std.ArrayList(u64) = .empty;
    defer replayed.deinit(testing.allocator);
    const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
        fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
            try list.append(std.testing.allocator, seq);
        }
    }.onFrame);
    try testing.expectEqual(@as(u64, 1), max_seq);
    try testing.expectEqualSlices(u64, &.{1}, replayed.items);
}

test "Dual-slot wal_durable.meta survives torn newer slot, upgrades legacy v1, and never truncates fsynced WAL on meta failure" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(3001);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // 1. Write 3 durable frames so both slots of the 48-byte dual-slot meta are populated
    //    (init gen=1 seq=0 -> slot 0; seq=1 gen=2 -> slot 1; seq=2 gen=3 -> slot 0; seq=3 gen=4 -> slot 1)
    {
        var wal = try Wal.open(testing.allocator, sio, "g3_dual/wal", .{});
        defer wal.close();

        for (1..4) |s| {
            var kbuf: [16]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "k{d}", .{s});
            const payload = try encodeBatchPayload(testing.allocator, &.{.{ .key = k, .value = "val" }}, &.{});
            defer testing.allocator.free(payload);
            try wal.appendFrame(s, payload, true);
        }
        try testing.expectEqual(@as(u64, 3), wal.persistedDurableSeq());
        try testing.expectEqual(@as(u1, 1), wal.durable_meta_slot);
        try testing.expectEqual(@as(u32, 4), wal.durable_meta_gen);
    }

    // Verify 48-byte dual-slot file size and corrupt the NEWER slot (Slot 1 at offset 24..48)
    {
        const mh = try sio.open("g3_dual/wal/wal_durable.meta", .{ .read = true, .write = true });
        defer sio.close(mh);
        try testing.expectEqual(@as(u64, wal_durable_meta_bytes), try sio.fileSize(mh));
        var bad: [4]u8 = .{ 0xDE, 0xAD, 0xBE, 0xEF };
        try sio.pwriteAll(mh, &bad, wal_durable_slot_bytes + 8);
        try sio.fsync(mh);
    }

    // Reopen MUST cleanly fall back to intact Slot 0 (`seq = 2`, `gen = 3`) and replay frames 1..3!
    {
        var wal2 = try Wal.open(testing.allocator, sio, "g3_dual/wal", .{});
        defer wal2.close();
        try testing.expectEqual(@as(u64, 2), wal2.persistedDurableSeq());
        try testing.expectEqual(@as(u1, 0), wal2.durable_meta_slot);
        try testing.expectEqual(@as(u32, 3), wal2.durable_meta_gen);

        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 3), max_seq);
        try testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, replayed.items);
    }

    // Corrupt BOTH slots -> MUST fail closed with CorruptWal!
    {
        const mh = try sio.open("g3_dual/wal/wal_durable.meta", .{ .read = true, .write = true });
        defer sio.close(mh);
        var bad: [4]u8 = .{ 0xBA, 0xAD, 0xF0, 0x0D };
        try sio.pwriteAll(mh, &bad, 8);
        try sio.fsync(mh);
    }
    try testing.expectError(error.CorruptWal, Wal.open(testing.allocator, sio, "g3_dual/wal", .{}));

    // 2. Legacy 24-byte version=1 wal_durable.meta loads cleanly and upgrades to 48-byte dual-slot v2
    {
        var wal = try Wal.open(testing.allocator, sio, "g3_v1/wal", .{});
        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        try wal.appendFrame(1, p1, true);
        wal.close();

        // Replace wal_durable.meta with a legacy 24-byte v1 file recording seq=1
        const mh = try sio.open("g3_v1/wal/wal_durable.meta", .{ .read = true, .write = true, .truncate = true });
        defer sio.close(mh);
        var v1: [wal_durable_slot_bytes]u8 = undefined;
        @memcpy(v1[0..4], &wal_durable_magic);
        std.mem.writeInt(u32, v1[4..8], wal_durable_version_v1, .little);
        std.mem.writeInt(u64, v1[8..16], 1, .little);
        std.mem.writeInt(u32, v1[20..24], 0, .little);
        var hasher = Crc32c.init();
        hasher.update(v1[0..16]);
        hasher.update(v1[20..24]);
        std.mem.writeInt(u32, v1[16..20], hasher.final(), .little);
        try sio.pwriteAll(mh, &v1, 0);
        try sio.fsync(mh);
    }
    {
        var wal = try Wal.open(testing.allocator, sio, "g3_v1/wal", .{});
        defer wal.close();
        try testing.expectEqual(@as(u64, 1), wal.persistedDurableSeq());
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2" }}, &.{});
        defer testing.allocator.free(p2);
        try wal.appendFrame(2, p2, true);
        try testing.expectEqual(@as(u64, 2), wal.persistedDurableSeq());
        try testing.expectEqual(@as(u64, wal_durable_meta_bytes), try sio.fileSize(wal.durable_meta_handle.?));
    }

    // 3. Failure in persistDurableWatermark AFTER WAL fsync MUST NOT truncate already-fsynced WAL frame!
    {
        var wal = try Wal.open(testing.allocator, sio, "g3_notrunc/wal", .{});
        defer wal.close();

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        try wal.appendFrame(1, p1, true);
        const offset_after_1 = wal.active_offset;

        // Close underlying meta handle so persistDurableWatermark fails with InvalidHandle AFTER WAL fsync succeeds
        if (wal.durable_meta_handle) |mh| {
            sio.close(mh);
        }
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "v2-fsynced" }}, &.{});
        defer testing.allocator.free(p2);
        try testing.expectError(error.DurableMetaFailed, wal.appendFrame(2, p2, true));
        // Prevent double-close in defer wal.close()
        wal.durable_meta_handle = null;

        // The already-fsynced WAL frame 2 MUST remain intact on disk and NOT be truncated!
        try testing.expect(wal.active_offset > offset_after_1);
        try testing.expect((try sio.fileSize(wal.active_handle.?)) >= wal.active_offset);
    }
    {
        var wal_reopen = try Wal.open(testing.allocator, sio, "g3_notrunc/wal", .{});
        defer wal_reopen.close();
        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal_reopen.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 2), max_seq);
        try testing.expectEqualSlices(u64, &.{ 1, 2 }, replayed.items);
    }
}

test "Missing intermediate unflushed WAL segment fails closed with CorruptWal" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(3002);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Create 3 WAL segments:
    //   seg 1: seqs 101..105
    //   seg 2: seqs 106..110  (will be deleted to simulate missing intermediate segment!)
    //   seg 3: seqs 111..115
    // with flushed_seq = 100 and durable_seq = 115.
    {
        var wal = try Wal.open(testing.allocator, sio, "g3_gap/wal", .{});
        defer wal.close();

        const p = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k", .value = "v" }}, &.{});
        defer testing.allocator.free(p);

        for (101..106) |s| try wal.appendFrame(s, p, true);
        try wal.rotateSegment();
        for (106..111) |s| try wal.appendFrame(s, p, true);
        try wal.rotateSegment();
        for (111..116) |s| try wal.appendFrame(s, p, true);
        try testing.expectEqual(@as(u64, 3), wal.activeSegmentId());
        try testing.expectEqual(@as(u64, 115), wal.persistedDurableSeq());
    }

    // 1. Delete middle segment 2 (106..110) -> gap between 105 and 111 MUST fail with CorruptWal!
    try sio.remove("g3_gap/wal/wal_00000002.log");
    {
        var wal2 = try Wal.open(testing.allocator, sio, "g3_gap/wal", .{});
        defer wal2.close();
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal2.recoverAndReplayWithFlushedSeq(1, 100, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }

    // 2. Also delete first unflushed segment 1 (101..105) leaving only seg 3 (111..115) ->
    //    first replayed seq (111) > flushed_seq + 1 (101) MUST fail with CorruptWal!
    try sio.remove("g3_gap/wal/wal_00000001.log");
    {
        var wal3 = try Wal.open(testing.allocator, sio, "g3_gap/wal", .{});
        defer wal3.close();
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal3.recoverAndReplayWithFlushedSeq(1, 100, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }
}

test "Pre-zeroed WAL segments — clean reopen, torn tail before zero tail, mid-log corruption fail-closed, and rotation truncation" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1501);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const seg_size: u64 = 64 * 1024;
    const cfg = WalConfig{
        .max_segment_bytes = seg_size,
        .preallocate_segments = true,
    };

    // 1. Clean create, write, reopen, and recovery preserve pre-allocated 64 KiB file size
    var expected_off_after_2: u64 = 0;
    {
        var wal = try Wal.open(testing.allocator, sio, "p1_clean/wal", cfg);
        defer wal.close();
        try testing.expectEqual(seg_size, try sio.fileSize(wal.active_handle.?));
        try testing.expectEqual(wal_header_bytes, wal.active_offset);

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "val1" }}, &.{});
        defer testing.allocator.free(p1);
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "val2" }}, &.{});
        defer testing.allocator.free(p2);

        try wal.appendFrame(1, p1, true);
        try wal.appendFrame(2, p2, true);
        expected_off_after_2 = wal.active_offset;
        try testing.expect(expected_off_after_2 > wal_header_bytes and expected_off_after_2 < seg_size);
        try testing.expectEqual(seg_size, try sio.fileSize(wal.active_handle.?));
    }

    // Reopen MUST find exact active_offset from header scan and NOT shrink the 64 KiB active segment
    {
        var wal2 = try Wal.open(testing.allocator, sio, "p1_clean/wal", cfg);
        defer wal2.close();
        try testing.expectEqual(expected_off_after_2, wal2.active_offset);
        try testing.expectEqual(seg_size, try sio.fileSize(wal2.active_handle.?));

        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 2), max_seq);
        try testing.expectEqualSlices(u64, &.{ 1, 2 }, replayed.items);
        try testing.expectEqual(expected_off_after_2, wal2.active_offset);
        try testing.expectEqual(seg_size, try sio.fileSize(wal2.active_handle.?));

        // Append seq 3 cleanly into the pre-allocated segment after recovery
        const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "val3" }}, &.{});
        defer testing.allocator.free(p3);
        try wal2.appendFrame(3, p3, true);
        try testing.expect(wal2.active_offset > expected_off_after_2);
        try testing.expectEqual(seg_size, try sio.fileSize(wal2.active_handle.?));
    }

    // 2. Torn unacknowledged frame written right before the zero tail recovers cleanly and wipes torn bytes
    {
        var valid_end: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "p1_torn/wal", cfg);
            defer wal.close();
            const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "t1", .value = "ok1" }}, &.{});
            defer testing.allocator.free(p1);
            try wal.appendFrame(1, p1, true);
            valid_end = wal.active_offset;

            // Write torn garbage at valid_end inside the pre-allocated zero tail
            const torn = [_]u8{ 0x20, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 'b', 'a', 'd' };
            try sio.pwriteAll(wal.active_handle.?, &torn, valid_end);
            try sio.fsync(wal.active_handle.?);
        }

        var wal2 = try Wal.open(testing.allocator, sio, "p1_torn/wal", cfg);
        defer wal2.close();
        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 1), max_seq);
        try testing.expectEqualSlices(u64, &.{1}, replayed.items);
        try testing.expectEqual(valid_end, wal2.active_offset);
        try testing.expectEqual(seg_size, try sio.fileSize(wal2.active_handle.?));

        // Torn bytes at valid_end were zeroed out
        var check: [16]u8 = undefined;
        _ = try sio.preadAll(wal2.active_handle.?, &check, valid_end);
        try testing.expect(std.mem.indexOfNone(u8, &check, &.{0}) == null);

        // Subsequent write succeeds cleanly
        const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "t2", .value = "ok2" }}, &.{});
        defer testing.allocator.free(p2);
        try wal2.appendFrame(2, p2, true);
    }

    // 3. Mid-log corruption (zeroed frame header before valid synced frame 3) MUST fail closed
    //    both WITH wal_durable.meta AND WITHOUT wal_durable.meta (single-fdatasync mode)
    {
        var frame2_off: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "p1_midzero/wal", cfg);
            defer wal.close();
            const p = try encodeBatchPayload(testing.allocator, &.{.{ .key = "m", .value = "payload" }}, &.{});
            defer testing.allocator.free(p);
            try wal.appendFrame(1, p, true);
            frame2_off = wal.active_offset;
            try wal.appendFrame(2, p, true);
            try wal.appendFrame(3, p, true);
        }
        // Zero out frame 2's 16-byte header while frame 3 remains intact after it
        {
            const h = try sio.open("p1_midzero/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);
            const zeros: [frame_header_bytes]u8 = @splat(0);
            try sio.pwriteAll(h, &zeros, frame2_off);
            try sio.fsync(h);
        }
        // With wal_durable.meta
        {
            var wal2 = try Wal.open(testing.allocator, sio, "p1_midzero/wal", cfg);
            defer wal2.close();
            var c: usize = 0;
            try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &c, struct {
                fn onFrame(cnt: *usize, _: u64, _: []const u8) !void {
                    cnt.* += 1;
                }
            }.onFrame));
        }
        // Without wal_durable.meta (single-fdatasync mode) -> hasValidFollowingSyncedFrameScanning catches frame 3!
        try sio.remove("p1_midzero/wal/wal_durable.meta");
        {
            var wal3 = try Wal.open(testing.allocator, sio, "p1_midzero/wal", .{
                .max_segment_bytes = seg_size,
                .preallocate_segments = true,
                .sync_durable_meta_per_commit = false,
            });
            defer wal3.close();
            var c: usize = 0;
            try testing.expectError(error.CorruptWal, wal3.recoverAndReplay(1, &c, struct {
                fn onFrame(cnt: *usize, _: u64, _: []const u8) !void {
                    cnt.* += 1;
                }
            }.onFrame));
        }
    }

    // 4. Segment rotation truncates old segment to exact active_offset and pre-allocates new segment to 64 KiB
    {
        var seg1_exact_end: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "p1_rot/wal", cfg);
            defer wal.close();
            const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "r1", .value = "seg1" }}, &.{});
            defer testing.allocator.free(p1);
            try wal.appendFrame(1, p1, true);
            seg1_exact_end = wal.active_offset;
            try testing.expectEqual(seg_size, try sio.fileSize(wal.active_handle.?));

            try wal.rotateSegment();
            try testing.expectEqual(@as(u64, 2), wal.activeSegmentId());
            try testing.expectEqual(seg_size, try sio.fileSize(wal.active_handle.?));

            // Old rotated segment 1 MUST be truncated to exact EOF (`seg1_exact_end`)
            const old_h = try sio.open("p1_rot/wal/wal_00000001.log", .{ .read = true });
            defer sio.close(old_h);
            try testing.expectEqual(seg1_exact_end, try sio.fileSize(old_h));

            const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "r2", .value = "seg2" }}, &.{});
            defer testing.allocator.free(p2);
            try wal.appendFrame(2, p2, true);
        }

        // Reopen and replay across both rotated segment 1 and pre-allocated active segment 2
        var wal2 = try Wal.open(testing.allocator, sio, "p1_rot/wal", cfg);
        defer wal2.close();
        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 2), max_seq);
        try testing.expectEqualSlices(u64, &.{ 1, 2 }, replayed.items);
    }
}

test "Direct WAL serialization (appendBatchDirect & appendBatchEntriesDirect) matches encodeBatchPayload + appendFramesWithDurability byte-for-byte" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1601);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const cfg = WalConfig{
        .max_segment_bytes = 256 * 1024,
        .preallocate_segments = false,
        .sync_durable_meta_per_commit = false,
    };

    var wal_ref = try Wal.open(testing.allocator, sio, "w16_ref/wal", cfg);
    defer wal_ref.close();
    var wal_dir = try Wal.open(testing.allocator, sio, "w16_direct/wal", cfg);
    defer wal_dir.close();
    var wal_ent = try Wal.open(testing.allocator, sio, "w16_entries/wal", cfg);
    defer wal_ent.close();

    // Build varied WriteBatch + matching BatchEntry/RangeDelete slices (puts, empty val, tombstone, range deletes)
    var wb1 = WriteBatch.init(testing.allocator);
    defer wb1.deinit();
    try wb1.put("k1", "value-one");
    try wb1.put("k-empty", "");
    try wb1.delete("k-tomb");
    try wb1.deleteRange("ra", "rz");
    try wb1.deleteRange("s0", "");

    const entries1 = [_]BatchEntry{
        .{ .key = "k1", .value = "value-one", .is_tombstone = false },
        .{ .key = "k-empty", .value = "", .is_tombstone = false },
        .{ .key = "k-tomb", .value = "ignored-for-tombstone", .is_tombstone = true },
    };
    const rds1 = [_]RangeDelete{
        .{ .start_key = "ra", .end_key = "rz" },
        .{ .start_key = "s0", .end_key = "" },
    };

    // Large payload (> 4 KiB stack threshold) to exercise heap path as well
    const big_val = try testing.allocator.alloc(u8, 6000);
    defer testing.allocator.free(big_val);
    for (big_val, 0..) |*b, i| b.* = @truncate(i * 17 +% 3);

    var wb2 = WriteBatch.init(testing.allocator);
    defer wb2.deinit();
    try wb2.put("big-key", big_val);
    const entries2 = [_]BatchEntry{.{ .key = "big-key", .value = big_val, .is_tombstone = false }};

    // 1. Coalesced mode (`coalesce_active = true, fsync_now = false`)
    wal_ref.beginCoalescedBatch();
    wal_dir.beginCoalescedBatch();
    wal_ent.beginCoalescedBatch();

    const p1 = try encodeBatchPayload(testing.allocator, &entries1, &rds1);
    defer testing.allocator.free(p1);
    const p2 = try encodeBatchPayload(testing.allocator, &entries2, &.{});
    defer testing.allocator.free(p2);

    try testing.expectEqual(p1.len, encodedWriteBatchSize(&wb1));
    try testing.expectEqual(p1.len, encodedBatchSize(&entries1, &rds1));
    try testing.expectEqual(p2.len, encodedWriteBatchSize(&wb2));

    try wal_ref.appendFramesWithDurability(&.{.{ .seq = 1, .payload = p1 }}, true, false);
    try wal_ref.appendFramesWithDurability(&.{.{ .seq = 2, .payload = p2 }}, false, false);

    try wal_dir.appendBatchDirect(1, &wb1, true, false);
    try wal_dir.appendBatchDirect(2, &wb2, false, false);

    try wal_ent.appendBatchEntriesDirect(1, &entries1, &rds1, true, false);
    try wal_ent.appendBatchEntriesDirect(2, &entries2, &.{}, false, false);

    // Exact byte-for-byte equality inside `coalesce_buf`!
    try testing.expectEqualSlices(u8, wal_ref.coalesce_buf.items, wal_dir.coalesce_buf.items);
    try testing.expectEqualSlices(u8, wal_ref.coalesce_buf.items, wal_ent.coalesce_buf.items);

    try wal_ref.syncActive();
    try wal_dir.syncActive();
    try wal_ent.syncActive();

    // 2. Direct immediate-sync mode (small + large frames)
    try wal_ref.appendFramesWithDurability(&.{.{ .seq = 3, .payload = p1 }}, true, true);
    try wal_ref.appendFramesWithDurability(&.{.{ .seq = 4, .payload = p2 }}, true, true);

    try wal_dir.appendBatchDirect(3, &wb1, true, true);
    try wal_dir.appendBatchDirect(4, &wb2, true, true);

    try wal_ent.appendBatchEntriesDirect(3, &entries1, &rds1, true, true);
    try wal_ent.appendBatchEntriesDirect(4, &entries2, &.{}, true, true);

    // Compare entire segment files byte-for-byte!
    const sz_ref = try sio.fileSize(wal_ref.active_handle.?);
    const sz_dir = try sio.fileSize(wal_dir.active_handle.?);
    const sz_ent = try sio.fileSize(wal_ent.active_handle.?);
    try testing.expectEqual(sz_ref, sz_dir);
    try testing.expectEqual(sz_ref, sz_ent);

    const b_ref = try testing.allocator.alloc(u8, @intCast(sz_ref));
    defer testing.allocator.free(b_ref);
    const b_dir = try testing.allocator.alloc(u8, @intCast(sz_dir));
    defer testing.allocator.free(b_dir);
    const b_ent = try testing.allocator.alloc(u8, @intCast(sz_ent));
    defer testing.allocator.free(b_ent);

    _ = try sio.preadAll(wal_ref.active_handle.?, b_ref, 0);
    _ = try sio.preadAll(wal_dir.active_handle.?, b_dir, 0);
    _ = try sio.preadAll(wal_ent.active_handle.?, b_ent, 0);
    try testing.expectEqualSlices(u8, b_ref, b_dir);
    try testing.expectEqualSlices(u8, b_ref, b_ent);
}

test "Pipelined detachCoalescedLocked + flushDetachedOrdered enforces strict FIFO order, buffer reuse, and fail-closed poison propagation" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1602);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Part 1: Strict FIFO order across concurrent detached tickets + buffer recycling
    {
        var wal = try Wal.open(testing.allocator, sio, "w16_fifo/wal", .{
            .preallocate_segments = false,
            .sync_durable_meta_per_commit = true,
        });
        defer wal.close();

        var wb1 = WriteBatch.init(testing.allocator);
        defer wb1.deinit();
        try wb1.put("k1", "v1");
        wal.beginCoalescedBatch();
        try wal.appendBatchDirect(1, &wb1, true, false);
        var t1 = try wal.detachCoalescedLocked(1);

        var wb2 = WriteBatch.init(testing.allocator);
        defer wb2.deinit();
        try wb2.put("k2", "v2");
        wal.beginCoalescedBatch();
        try wal.appendBatchDirect(2, &wb2, true, false);
        var t2 = try wal.detachCoalescedLocked(1);

        try testing.expectEqual(@as(u64, 1), t1.ticket_id);
        try testing.expectEqual(@as(u64, 2), t2.ticket_id);

        if (comptime block_cache_mod.can_use_threads) {
            // Launch ticket 2 FIRST on a worker thread; it MUST wait for ticket 1 before writing!
            var t2_err: ?anyerror = null;
            const Ctx = struct {
                w: *Wal,
                t: *WalFlushTicket,
                err_out: *?anyerror,
                fn run(c: @This()) void {
                    c.w.flushDetachedOrdered(c.t) catch |e| {
                        c.err_out.* = e;
                    };
                }
            };
            const th = try std.Thread.spawn(.{}, Ctx.run, .{Ctx{ .w = &wal, .t = &t2, .err_out = &t2_err }});
            std.Thread.yield() catch {};
            try wal.flushDetachedOrdered(&t1);
            th.join();
            try testing.expect(t2_err == null);
        } else {
            try wal.flushDetachedOrdered(&t1);
            try wal.flushDetachedOrdered(&t2);
        }

        try testing.expectEqual(@as(u64, 2), wal.persistedDurableSeq());
        try testing.expect(wal.recycled_buf_count >= 1);
    }

    // Reopen and verify seqs 1, 2 were persisted in exact order
    {
        var wal2 = try Wal.open(testing.allocator, sio, "w16_fifo/wal", .{ .preallocate_segments = false });
        defer wal2.close();
        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 2), max_seq);
        try testing.expectEqualSlices(u64, &.{ 1, 2 }, replayed.items);
    }

    // Part 2: Ticket 1 failure poisons Ticket 2 so Ticket 2 NEVER returns Ok even after disk recovers!
    {
        var wal = try Wal.open(testing.allocator, sio, "w16_poison/wal", .{
            .preallocate_segments = false,
            .sync_durable_meta_per_commit = false,
        });
        defer wal.close();

        var wb1 = WriteBatch.init(testing.allocator);
        defer wb1.deinit();
        try wb1.put("p1", "0123456789abcdef0123456789abcdef");
        wal.beginCoalescedBatch();
        try wal.appendBatchDirect(1, &wb1, true, false);
        var t1 = try wal.detachCoalescedLocked(1);

        var wb2 = WriteBatch.init(testing.allocator);
        defer wb2.deinit();
        try wb2.put("p2", "short");
        wal.beginCoalescedBatch();
        try wal.appendBatchDirect(2, &wb2, true, false);
        var t2 = try wal.detachCoalescedLocked(1);

        // Force ENOSPC for ticket 1
        sim.faults.enospc_after_bytes = sim.totalBytesUsed() + 4;
        try testing.expectError(error.NoSpaceLeft, wal.flushDetachedOrdered(&t1));
        // Clear ENOSPC before ticket 2 flushes: ticket 2 MUST STILL fail closed!
        sim.faults.enospc_after_bytes = null;
        try testing.expectError(error.NoSpaceLeft, wal.flushDetachedOrdered(&t2));
    }
}

test "Single-fdatasync mode recovers torn synced final frame, detects 320 KiB streaming mid-log corruption, and scrubs dirty tail behind zero header" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1701);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // 1. Production single-fdatasync mode (`sync_durable_meta_per_commit = false`, `preallocate_segments = true`)
    //    MUST recover cleanly from a torn synced final frame (where `frame_flag_synced` was stamped before fdatasync).
    {
        const cfg = WalConfig{
            .max_segment_bytes = 64 * 1024,
            .preallocate_segments = true,
            .sync_durable_meta_per_commit = false,
        };
        var frame2_off: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "w17_torn_synced/wal", cfg);
            defer wal.close();
            try testing.expect(!wal.has_durable_meta);

            const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "committed-v1" }}, &.{});
            defer testing.allocator.free(p1);
            const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "in-flight-torn-v2" }}, &.{});
            defer testing.allocator.free(p2);

            try wal.appendFrame(1, p1, true);
            frame2_off = wal.active_offset;
            // Deferred-sync frame with `durable_flag = true` (matches `applyWriteBatchDeferredSync`)
            try wal.appendFrameWithDurability(2, p2, true, false);
        }

        // Corrupt a payload byte inside frame 2 (simulating power-loss tear mid-write before fdatasync completed)
        {
            const h = try sio.open("w17_torn_synced/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);
            var b: [1]u8 = undefined;
            _ = try sio.preadAll(h, &b, frame2_off + frame_header_bytes);
            b[0] ^= 0xFF;
            try sio.pwriteAll(h, &b, frame2_off + frame_header_bytes);
            try sio.fsync(h);
        }

        var wal2 = try Wal.open(testing.allocator, sio, "w17_torn_synced/wal", cfg);
        defer wal2.close();
        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 1), max_seq);
        try testing.expectEqualSlices(u64, &.{1}, replayed.items);
        try testing.expectEqual(frame2_off, wal2.active_offset);

        // New write after recovery appends cleanly at `frame2_off`
        const p2_new = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "new-v2" }}, &.{});
        defer testing.allocator.free(p2_new);
        try wal2.appendFrame(2, p2_new, true);
    }

    // 2. Mid-log zeroed corruption with next valid synced frame 320 KiB away (> 256 KiB old cap!)
    //    MUST fail closed with `error.CorruptWal` via full streaming scan!
    {
        const seg_size: u64 = 512 * 1024;
        const cfg = WalConfig{
            .max_segment_bytes = seg_size,
            .preallocate_segments = true,
            .sync_durable_meta_per_commit = false,
        };
        var frame2_off: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "w17_320k/wal", cfg);
            defer wal.close();
            const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "ok1" }}, &.{});
            defer testing.allocator.free(p1);
            try wal.appendFrame(1, p1, true);
            frame2_off = wal.active_offset;

            // Write a 320 KiB frame (seq 2) followed by a valid synced frame (seq 3) > 320 KiB past frame2_off!
            const big_val = try testing.allocator.alloc(u8, 320 * 1024);
            defer testing.allocator.free(big_val);
            @memset(big_val, 'Z');
            const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "big", .value = big_val }}, &.{});
            defer testing.allocator.free(p2);
            try wal.appendFrame(2, p2, true);

            const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "after-320k" }}, &.{});
            defer testing.allocator.free(p3);
            try wal.appendFrame(3, p3, true);
        }

        // Zero out frame 2's 16-byte header while frame 3 sits > 320 KiB further down the segment!
        {
            const h = try sio.open("w17_320k/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);
            const zeros: [frame_header_bytes]u8 = @splat(0);
            try sio.pwriteAll(h, &zeros, frame2_off);
            try sio.fsync(h);
        }

        var wal2 = try Wal.open(testing.allocator, sio, "w17_320k/wal", cfg);
        defer wal2.close();
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }

    // 3. Dirty garbage behind a `(0, 0, 0)` header on a pre-allocated segment MUST be scrubbed on Reopen #1
    //    so subsequent writes and Reopen #2 succeed cleanly!
    {
        const seg_size: u64 = 64 * 1024;
        const cfg = WalConfig{
            .max_segment_bytes = seg_size,
            .preallocate_segments = true,
            .sync_durable_meta_per_commit = false,
        };
        var end_after_1: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "w17_dirty_tail/wal", cfg);
            defer wal.close();
            const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "d1", .value = "v1" }}, &.{});
            defer testing.allocator.free(p1);
            try wal.appendFrame(1, p1, true);
            end_after_1 = wal.active_offset;

            // Leave 16 zero bytes at `end_after_1` (the `(0,0,0)` stop header), then plant dirty
            // non-zero garbage bytes right after it (`end_after_1 + 32`)!
            const dirty = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
            try sio.pwriteAll(wal.active_handle.?, &dirty, end_after_1 + 32);
            try sio.fsync(wal.active_handle.?);
        }

        // Reopen #1: stops at `(0,0,0)`, scrubs dirty tail bytes behind it, and appends seq 2 cleanly
        {
            var wal1 = try Wal.open(testing.allocator, sio, "w17_dirty_tail/wal", cfg);
            defer wal1.close();
            var replayed: std.ArrayList(u64) = .empty;
            defer replayed.deinit(testing.allocator);
            const max_seq = try wal1.recoverAndReplay(1, &replayed, struct {
                fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                    try list.append(std.testing.allocator, seq);
                }
            }.onFrame);
            try testing.expectEqual(@as(u64, 1), max_seq);
            try testing.expectEqual(end_after_1, wal1.active_offset);

            // Verify dirty bytes at `end_after_1 + 32` were actually scrubbed to zero!
            var check: [12]u8 = undefined;
            _ = try sio.preadAll(wal1.active_handle.?, &check, end_after_1 + 32);
            try testing.expect(std.mem.indexOfNone(u8, &check, &.{0}) == null);

            const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "d2", .value = "v2" }}, &.{});
            defer testing.allocator.free(p2);
            try wal1.appendFrame(2, p2, true);
        }

        // Reopen #2: replays seq 1 & 2 cleanly with zero leftover garbage!
        {
            var wal2 = try Wal.open(testing.allocator, sio, "w17_dirty_tail/wal", cfg);
            defer wal2.close();
            var replayed: std.ArrayList(u64) = .empty;
            defer replayed.deinit(testing.allocator);
            const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
                fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                    try list.append(std.testing.allocator, seq);
                }
            }.onFrame);
            try testing.expectEqual(@as(u64, 2), max_seq);
            try testing.expectEqualSlices(u64, &.{ 1, 2 }, replayed.items);
        }
    }
}

test "Orphan wal_init.tmp cleanup on open and header seg_id mismatch returns CorruptWal" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1702);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // 1. Seed an orphaned `wal_init.tmp` before opening WAL -> `Wal.open` MUST delete it cleanly!
    try sio.mkdirAll("w17_k3/wal");
    {
        const th = try sio.open("w17_k3/wal/" ++ wal_init_filename, .{ .read = true, .write = true, .create = true, .truncate = true });
        try sio.pwriteAll(th, "partial-orphan-staging-bytes", 0);
        try sio.fsync(th);
        sio.close(th);
    }

    {
        var wal = try Wal.open(testing.allocator, sio, "w17_k3/wal", .{
            .max_segment_bytes = 64 * 1024,
            .preallocate_segments = true,
            .sync_durable_meta_per_commit = false,
        });
        defer wal.close();

        // Orphan `wal_init.tmp` MUST be gone!
        try testing.expectError(error.FileNotFound, sio.open("w17_k3/wal/" ++ wal_init_filename, .{ .read = true }));

        const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "v1" }}, &.{});
        defer testing.allocator.free(p1);
        try wal.appendFrame(1, p1, true);
    }

    // 2. Corrupt the segment header's embedded `seg_id` (write 99 instead of 1) -> MUST fail with CorruptWal!
    {
        const h = try sio.open("w17_k3/wal/wal_00000001.log", .{ .read = true, .write = true });
        defer sio.close(h);
        var bad_id: [8]u8 = undefined;
        std.mem.writeInt(u64, &bad_id, 99, .little);
        try sio.pwriteAll(h, &bad_id, 8);
        try sio.fsync(h);
    }

    {
        var wal2 = try Wal.open(testing.allocator, sio, "w17_k3/wal", .{
            .max_segment_bytes = 64 * 1024,
            .preallocate_segments = true,
            .sync_durable_meta_per_commit = false,
        });
        defer wal2.close();
        var count: usize = 0;
        try testing.expectError(error.CorruptWal, wal2.recoverAndReplay(1, &count, struct {
            fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                c.* += 1;
            }
        }.onFrame));
    }
}

test "durableArchiveFence advances strictly after fdatasync and syncActive guards open pipeline batch" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1703);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    var wal = try Wal.open(testing.allocator, sio, "w17_k6/wal", .{
        .max_segment_bytes = 64 * 1024,
        .preallocate_segments = true,
        .sync_durable_meta_per_commit = false,
    });
    defer wal.close();

    // Initial fence sits at header end (`seq = 0`, `byte_offset = 16`, `segment_id = 1`)
    const f0 = wal.durableArchiveFence();
    try testing.expectEqual(@as(u64, 1), f0.segment_id);
    try testing.expectEqual(wal_header_bytes, f0.byte_offset);
    try testing.expectEqual(@as(u64, 0), f0.seq);

    // Un-synced write (`fsync_now = false`) writes bytes to active segment WITHOUT advancing durableArchiveFence!
    const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "unsynced" }}, &.{});
    defer testing.allocator.free(p1);
    try wal.appendFrameWithDurability(1, p1, true, false);
    try testing.expect(wal.active_offset > wal_header_bytes);

    const f_before_sync = wal.durableArchiveFence();
    try testing.expectEqual(f0.segment_id, f_before_sync.segment_id);
    try testing.expectEqual(f0.byte_offset, f_before_sync.byte_offset);
    try testing.expectEqual(@as(u64, 0), f_before_sync.seq);

    // Open pipeline batch guard: `syncActive()` MUST fail closed with `PipelineBatchOpen` without clearing state!
    wal.setPipelineBatchOpen(true);
    try testing.expectError(error.PipelineBatchOpen, wal.syncActive());
    try testing.expectEqual(@as(u64, 0), wal.durableArchiveFence().seq);
    wal.setPipelineBatchOpen(false);

    // Once `syncActive()` completes `fdatasync`, `durableArchiveFence()` advances to exact active_offset and seq 1!
    try wal.syncActive();
    const f_after_sync = wal.durableArchiveFence();
    try testing.expectEqual(@as(u64, 1), f_after_sync.segment_id);
    try testing.expectEqual(wal.active_offset, f_after_sync.byte_offset);
    try testing.expectEqual(@as(u64, 1), f_after_sync.seq);

    // Rotation fsyncs old segment and advances fence to `(seg 2, wal_header_bytes, seq 1)`
    try wal.rotateSegment();
    const f_after_rot = wal.durableArchiveFence();
    try testing.expectEqual(@as(u64, 2), f_after_rot.segment_id);
    try testing.expectEqual(wal_header_bytes, f_after_rot.byte_offset);
    try testing.expectEqual(@as(u64, 1), f_after_rot.seq);

    // Direct WAL fsync/write failure poisons WAL so subsequent direct writes fail closed!
    if (wal.active_handle) |ah| {
        sio.close(ah);
        wal.active_handle = null;
    }
    const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "fail-poison" }}, &.{});
    defer testing.allocator.free(p2);
    try testing.expectError(error.InvalidHandle, wal.appendFrame(2, p2, true));
    try testing.expect(wal.flush_poisoned);
    // Even after a valid handle could exist, poisoned WAL refuses all subsequent writes!
    try testing.expectError(error.InvalidHandle, wal.syncActive());
}

test "Stale wal_durable.meta in single-fdatasync mode still detects mid-log corruption, and torn multi-frame coalesced batch recovers cleanly" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1805);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // 1. Stale `wal_durable.meta` from an earlier strict-mode run (frozen at seq 1) MUST NOT disable
    //    mid-log corruption detection when later running in single-fdatasync mode (`sync_durable_meta_per_commit = false`)!
    {
        var frame3_off: u64 = 0;
        {
            // Strict mode creates `wal_durable.meta` at seq 1
            var wal_strict = try Wal.open(testing.allocator, sio, "w18_stale_meta/wal", .{
                .max_segment_bytes = 64 * 1024,
                .preallocate_segments = true,
                .sync_durable_meta_per_commit = true,
            });
            defer wal_strict.close();
            const p1 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k1", .value = "strict-1" }}, &.{});
            defer testing.allocator.free(p1);
            try wal_strict.appendFrame(1, p1, true);
            try testing.expect(wal_strict.has_durable_meta);
            try testing.expectEqual(@as(u64, 1), wal_strict.persistedDurableSeq());
        }

        // Reopen in single-fdatasync mode: stale `wal_durable.meta` is purged on open so neither
        // fast mode nor a subsequent reverse flip back to strict mode can trust a frozen watermark!
        {
            var wal_fast = try Wal.open(testing.allocator, sio, "w18_stale_meta/wal", .{
                .max_segment_bytes = 64 * 1024,
                .preallocate_segments = true,
                .sync_durable_meta_per_commit = false,
            });
            defer wal_fast.close();
            try testing.expect(!wal_fast.has_durable_meta);
            try testing.expectEqual(@as(u64, 0), wal_fast.persistedDurableSeq());

            const p2 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k2", .value = "fast-2" }}, &.{});
            defer testing.allocator.free(p2);
            const p3 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k3", .value = "fast-3" }}, &.{});
            defer testing.allocator.free(p3);
            const p4 = try encodeBatchPayload(testing.allocator, &.{.{ .key = "k4", .value = "fast-4" }}, &.{});
            defer testing.allocator.free(p4);

            try wal_fast.appendFrame(2, p2, true);
            frame3_off = wal_fast.active_offset;
            try wal_fast.appendFrame(3, p3, true);
            try wal_fast.appendFrame(4, p4, true);
            try testing.expectEqual(@as(u64, 0), wal_fast.persistedDurableSeq());
        }

        // Corrupt frame 3 payload (above stale watermark 1, before committed synced frame 4!)
        {
            const h = try sio.open("w18_stale_meta/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);
            var b: [1]u8 = undefined;
            _ = try sio.preadAll(h, &b, frame3_off + frame_header_bytes);
            b[0] ^= 0xFF;
            try sio.pwriteAll(h, &b, frame3_off + frame_header_bytes);
            try sio.fsync(h);
        }

        // Recovery in BOTH single-fdatasync mode AND reverse strict mode MUST detect committed
        // frame 4 after corrupt frame 3 -> CorruptWal!
        for ([_]bool{ false, true }) |strict_mode| {
            var wal_check = try Wal.open(testing.allocator, sio, "w18_stale_meta/wal", .{
                .max_segment_bytes = 64 * 1024,
                .preallocate_segments = true,
                .sync_durable_meta_per_commit = strict_mode,
            });
            defer wal_check.close();
            var count: usize = 0;
            try testing.expectError(error.CorruptWal, wal_check.recoverAndReplay(1, &count, struct {
                fn onFrame(c: *usize, _: u64, _: []const u8) !void {
                    c.* += 1;
                }
            }.onFrame));
        }
    }

    // 2. Multi-frame coalesced batch (4 frames: seqs 2, 3, 4, 5) in single-fdatasync mode:
    //    only the LAST frame (#5) carries `frame_flag_synced`. If power loss tears frame #2 (first of batch)
    //    AND frame #5 never landed (or was torn) while frames #3 and #4 survived intact, recovery MUST
    //    truncate cleanly back to seq 1 instead of returning CorruptWal!
    {
        const cfg = WalConfig{
            .max_segment_bytes = 64 * 1024,
            .preallocate_segments = true,
            .sync_durable_meta_per_commit = false,
        };
        var batch2_start_off: u64 = 0;
        var batch2_end_off: u64 = 0;
        var frame5_off: u64 = 0;
        {
            var wal = try Wal.open(testing.allocator, sio, "w18_multiframe_tear/wal", cfg);
            defer wal.close();

            // Committed batch 1: seq 1
            var wb1 = WriteBatch.init(testing.allocator);
            defer wb1.deinit();
            try wb1.put("k1", "committed-batch-1");
            wal.beginCoalescedBatch();
            try wal.appendBatchDirect(1, &wb1, true, false);
            var t1 = try wal.detachCoalescedLocked(1);
            try wal.flushDetachedOrdered(&t1);
            batch2_start_off = wal.active_offset;

            // Coalesced batch 2: 4 frames (seqs 2, 3, 4, 5)
            wal.beginCoalescedBatch();
            for (2..6) |s| {
                var wb = WriteBatch.init(testing.allocator);
                defer wb.deinit();
                var kbuf: [16]u8 = undefined;
                const k = try std.fmt.bufPrint(&kbuf, "k{d}", .{s});
                try wb.put(k, "coalesced-frame-payload");
                if (s == 5) {
                    frame5_off = batch2_start_off + wal.coalesce_buf.items.len;
                }
                try wal.appendBatchDirect(s, &wb, true, false);
            }
            var t2 = try wal.detachCoalescedLocked(4);
            try wal.flushDetachedOrdered(&t2);
            batch2_end_off = wal.active_offset;
        }

        // Simulate unacked power-loss tear on batch 2:
        // - Frame 2 (first frame of batch 2) has a torn/corrupted payload byte
        // - Frames 3 & 4 survived completely intact on disk
        // - Frame 5 (final frame carrying `frame_flag_synced`) never finished writing (zeroed/torn)!
        {
            const h = try sio.open("w18_multiframe_tear/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);

            // Corrupt frame 2 payload
            var b: [1]u8 = undefined;
            _ = try sio.preadAll(h, &b, batch2_start_off + frame_header_bytes);
            b[0] ^= 0xFF;
            try sio.pwriteAll(h, &b, batch2_start_off + frame_header_bytes);

            // Zero out frame 5 (last frame did not land before power loss)
            const frame5_len: usize = @intCast(batch2_end_off - frame5_off);
            const zeros = try testing.allocator.alloc(u8, frame5_len);
            defer testing.allocator.free(zeros);
            @memset(zeros, 0);
            try sio.pwriteAll(h, zeros, frame5_off);
            try sio.fsync(h);
        }

        // Reopen & recover: frames 3 & 4 do NOT carry `frame_flag_synced`, so recovery MUST cleanly
        // truncate/scrub the torn batch 2 and recover committed batch 1 (seq 1)!
        var wal2 = try Wal.open(testing.allocator, sio, "w18_multiframe_tear/wal", cfg);
        defer wal2.close();
        var replayed: std.ArrayList(u64) = .empty;
        defer replayed.deinit(testing.allocator);
        const max_seq = try wal2.recoverAndReplay(1, &replayed, struct {
            fn onFrame(list: *std.ArrayList(u64), seq: u64, _: []const u8) !void {
                try list.append(std.testing.allocator, seq);
            }
        }.onFrame);
        try testing.expectEqual(@as(u64, 1), max_seq);
        try testing.expectEqualSlices(u64, &.{1}, replayed.items);
        try testing.expectEqual(batch2_start_off, wal2.active_offset);
    }
}

test "WriteBatch putOwned and deleteOwned transfer ownership cleanly and preserve OOM safety" {
    const testing = std.testing;

    var wb = WriteBatch.init(testing.allocator);
    defer wb.deinit();

    const k1 = try testing.allocator.dupe(u8, "owned/k1");
    const v1 = try testing.allocator.dupe(u8, "owned-val-1");
    try wb.putOwned(k1, v1);

    // Empty value slice `&.{}` is safely handled by `allocator.free(&.{})`
    const k2 = try testing.allocator.dupe(u8, "owned/k2");
    try wb.putOwned(k2, &.{});

    const k3 = try testing.allocator.dupe(u8, "owned/k3");
    try wb.deleteOwned(k3);

    const encoded = try testing.allocator.alloc(u8, encodedWriteBatchSize(&wb));
    defer testing.allocator.free(encoded);
    const written = encodeWriteBatchInto(encoded, &wb);
    try testing.expectEqual(encoded.len, written);

    const decoded = try decodeBatchPayload(testing.allocator, encoded);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), decoded.entries.len);
    try testing.expectEqualStrings("owned/k1", decoded.entries[0].key);
    try testing.expectEqualStrings("owned-val-1", decoded.entries[0].value);
    try testing.expect(!decoded.entries[0].is_tombstone);
    try testing.expectEqualStrings("owned/k2", decoded.entries[1].key);
    try testing.expectEqual(@as(usize, 0), decoded.entries[1].value.len);
    try testing.expect(!decoded.entries[1].is_tombstone);
    try testing.expectEqualStrings("owned/k3", decoded.entries[2].key);
    try testing.expect(decoded.entries[2].is_tombstone);

    // OOM safety: on ensureUnusedCapacity failure, caller's errdefer frees buffers with zero double-free/leak
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 2 });
    const fa = failing.allocator();
    var wb_oom = WriteBatch.init(fa);
    defer wb_oom.deinit();

    const ok = try fa.dupe(u8, "oom-k");
    errdefer fa.free(ok);
    const ov = try fa.dupe(u8, "oom-v");
    errdefer fa.free(ov);
    try testing.expectError(error.OutOfMemory, wb_oom.putOwned(ok, ov));
    fa.free(ov);
    fa.free(ok);
}

test {
    _ = @import("crc32c.zig");
}
