const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const partition = @import("../partition/mod.zig");
const security = @import("../security/mod.zig");
const raft_log = @import("raft_log.zig");

const storage_codec = codec.storage_codec;
const wire = codec.wire_codec;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const Crc32c = storage.wal.Crc32c;
const PartitionEngine = partition.PartitionEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;
const RlsEngine = security.RlsEngine;
const RawPolicy = security.RawPolicy;
const CompiledPolicy = security.CompiledPolicy;
const Expr = security.Expr;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const VectorMetric = model.VectorMetric;
const GeoCurve = model.GeoCurve;

pub const snapshot_magic: u32 = 0x5A524653; // "ZRFS"
pub const snapshot_version: u8 = 4;
pub const snapshot_chunk_magic: u32 = 0x5A534348; // "ZSCH"
pub const snapshot_chunk_header_bytes: usize = 4 + 8 + 4 + 4 + 8 + 8 + 4 + 1;
pub const default_snapshot_chunk_bytes: usize = 4 * 1024 * 1024;
pub const snap_installing_meta_key: []const u8 = "__raft_snap_installing__";
pub const staging_stream_buf_bytes: usize = 64 * 1024;

pub const SnapshotError = error{
    CorruptSnapshot,
    CorruptSnapshotChunk,
    SnapshotChunkMismatch,
    SnapshotTooLarge,
    UnexpectedEof,
    OutOfMemory,
};

/// Self-describing wire envelope for chunked / streamed Raft snapshot transfer.
/// Carries per-chunk CRC32C integrity and offset metadata so arbitrarily large (>64 MiB)
/// snapshots stream across `raft_net.zig` in bounded chunks (default 4 MiB).
pub const SnapshotChunk = struct {
    snapshot_id: u64,
    chunk_index: u32,
    total_chunks: u32,
    offset: u64,
    total_bytes: u64,
    chunk_crc32c: u32,
    done: bool,
    data: []const u8,

    pub fn init(
        snapshot_id: u64,
        chunk_index: u32,
        total_chunks: u32,
        offset: u64,
        total_bytes: u64,
        done: bool,
        data: []const u8,
    ) SnapshotChunk {
        return .{
            .snapshot_id = snapshot_id,
            .chunk_index = chunk_index,
            .total_chunks = total_chunks,
            .offset = offset,
            .total_bytes = total_bytes,
            .chunk_crc32c = Crc32c.hash(data),
            .done = done,
            .data = data,
        };
    }

    pub fn verifyChecksum(self: SnapshotChunk) bool {
        return Crc32c.hash(self.data) == self.chunk_crc32c;
    }

    pub fn isChunkEnvelope(bytes: []const u8) bool {
        if (bytes.len < snapshot_chunk_header_bytes) return false;
        return std.mem.readInt(u32, bytes[0..4], .little) == snapshot_chunk_magic;
    }

    pub fn encode(self: SnapshotChunk, allocator: Allocator) Allocator.Error![]u8 {
        const out = try allocator.alloc(u8, snapshot_chunk_header_bytes + self.data.len);
        std.mem.writeInt(u32, out[0..4], snapshot_chunk_magic, .little);
        std.mem.writeInt(u64, out[4..12], self.snapshot_id, .little);
        std.mem.writeInt(u32, out[12..16], self.chunk_index, .little);
        std.mem.writeInt(u32, out[16..20], self.total_chunks, .little);
        std.mem.writeInt(u64, out[20..28], self.offset, .little);
        std.mem.writeInt(u64, out[28..36], self.total_bytes, .little);
        std.mem.writeInt(u32, out[36..40], self.chunk_crc32c, .little);
        out[40] = @intFromBool(self.done);
        if (self.data.len > 0) {
            @memcpy(out[snapshot_chunk_header_bytes..], self.data);
        }
        return out;
    }

    /// Zero-copy decode of a `SnapshotChunk` envelope. Verifies magic, header invariants,
    /// and per-chunk CRC32C (`error.CorruptSnapshotChunk` on corruption).
    pub fn decode(bytes: []const u8) SnapshotError!SnapshotChunk {
        if (bytes.len < snapshot_chunk_header_bytes) return error.UnexpectedEof;
        const magic = std.mem.readInt(u32, bytes[0..4], .little);
        if (magic != snapshot_chunk_magic) return error.CorruptSnapshotChunk;
        const snapshot_id = std.mem.readInt(u64, bytes[4..12], .little);
        const chunk_index = std.mem.readInt(u32, bytes[12..16], .little);
        const total_chunks = std.mem.readInt(u32, bytes[16..20], .little);
        const offset = std.mem.readInt(u64, bytes[20..28], .little);
        const total_bytes = std.mem.readInt(u64, bytes[28..36], .little);
        const chunk_crc32c = std.mem.readInt(u32, bytes[36..40], .little);
        const done_byte = bytes[40];
        if (done_byte > 1) return error.CorruptSnapshotChunk;
        if (total_chunks == 0 or chunk_index >= total_chunks) return error.CorruptSnapshotChunk;
        const data = bytes[snapshot_chunk_header_bytes..];
        if (offset > total_bytes or data.len > total_bytes - offset) return error.CorruptSnapshotChunk;
        if (Crc32c.hash(data) != chunk_crc32c) return error.CorruptSnapshotChunk;

        return .{
            .snapshot_id = snapshot_id,
            .chunk_index = chunk_index,
            .total_chunks = total_chunks,
            .offset = offset,
            .total_bytes = total_bytes,
            .chunk_crc32c = chunk_crc32c,
            .done = done_byte == 1,
            .data = data,
        };
    }
};

pub const InstallSnapshotChunk = SnapshotChunk;

pub const OwnedSnapshotChunk = struct {
    chunk: SnapshotChunk,
    owned_buf: ?[]u8 = null,

    pub fn deinit(self: OwnedSnapshotChunk, allocator: Allocator) void {
        if (self.owned_buf) |b| allocator.free(b);
    }
};

/// Streams a snapshot in bounded `SnapshotChunk` frames (default 4 MiB, configurable for tests)
/// from either an in-memory byte slice or a `StorageIO` backing file without a 64 MiB frame cap.
pub const SnapshotChunkSender = struct {
    snapshot_id: u64,
    total_bytes: u64,
    chunk_size: usize,
    total_chunks: u32,
    backing: union(enum) {
        slice: []const u8,
        owned_slice: []u8,
        storage_file: struct {
            io: io_mod.StorageIO,
            handle: io_mod.FileHandle,
            path: []u8,
            delete_on_deinit: bool,
        },
    },

    pub fn computeTotalChunks(total_bytes: u64, chunk_size: usize) u32 {
        const eff = @max(@as(usize, 1), chunk_size);
        if (total_bytes == 0) return 1;
        const n = (total_bytes + eff - 1) / eff;
        return @intCast(n);
    }

    pub fn initFromSlice(snapshot_id: u64, data: []const u8, chunk_size: usize) SnapshotChunkSender {
        const eff = @max(@as(usize, 1024), chunk_size);
        return .{
            .snapshot_id = snapshot_id,
            .total_bytes = data.len,
            .chunk_size = eff,
            .total_chunks = computeTotalChunks(data.len, eff),
            .backing = .{ .slice = data },
        };
    }

    pub fn initFromOwnedSlice(snapshot_id: u64, data: []u8, chunk_size: usize) SnapshotChunkSender {
        const eff = @max(@as(usize, 1024), chunk_size);
        return .{
            .snapshot_id = snapshot_id,
            .total_bytes = data.len,
            .chunk_size = eff,
            .total_chunks = computeTotalChunks(data.len, eff),
            .backing = .{ .owned_slice = data },
        };
    }

    /// Stages `data` into a `StorageIO` file when `data.len > chunk_size` (freeing the large RAM buffer)
    /// or keeps small single-chunk snapshots in memory. Takes ownership of `data`.
    pub fn initAutoStaged(
        allocator: Allocator,
        sio: io_mod.StorageIO,
        staging_dir: []const u8,
        group_tag: []const u8,
        snapshot_id: u64,
        data: []u8,
        chunk_size: usize,
    ) anyerror!SnapshotChunkSender {
        const eff = @max(@as(usize, 1024), chunk_size);
        if (data.len <= eff) {
            return initFromOwnedSlice(snapshot_id, data, eff);
        }
        const path = try makeStagingFilePath(allocator, staging_dir, "send", group_tag, snapshot_id);
        errdefer allocator.free(path);

        const h = try sio.open(path, .{ .read = true, .write = true, .create = true, .truncate = true });
        errdefer {
            sio.close(h);
            sio.remove(path) catch {};
        }
        try sio.pwriteAll(h, data, 0);
        const total: u64 = data.len;
        allocator.free(data);

        return .{
            .snapshot_id = snapshot_id,
            .total_bytes = total,
            .chunk_size = eff,
            .total_chunks = computeTotalChunks(total, eff),
            .backing = .{ .storage_file = .{
                .io = sio,
                .handle = h,
                .path = path,
                .delete_on_deinit = true,
            } },
        };
    }

    pub fn initFromStorageFile(
        allocator: Allocator,
        sio: io_mod.StorageIO,
        file_path: []const u8,
        snapshot_id: u64,
        chunk_size: usize,
        delete_on_deinit: bool,
    ) anyerror!SnapshotChunkSender {
        const eff = @max(@as(usize, 1024), chunk_size);
        const path_dup = try allocator.dupe(u8, file_path);
        errdefer allocator.free(path_dup);
        const h = try sio.open(path_dup, .{ .read = true });
        errdefer sio.close(h);
        const total = try sio.fileSize(h);
        return .{
            .snapshot_id = snapshot_id,
            .total_bytes = total,
            .chunk_size = eff,
            .total_chunks = computeTotalChunks(total, eff),
            .backing = .{ .storage_file = .{
                .io = sio,
                .handle = h,
                .path = path_dup,
                .delete_on_deinit = delete_on_deinit,
            } },
        };
    }

    pub fn deinit(self: *SnapshotChunkSender, allocator: Allocator) void {
        switch (self.backing) {
            .slice => {},
            .owned_slice => |buf| allocator.free(buf),
            .storage_file => |sf| {
                sf.io.close(sf.handle);
                if (sf.delete_on_deinit) {
                    sf.io.remove(sf.path) catch {};
                }
                allocator.free(sf.path);
            },
        }
    }

    pub fn readChunkAtOffset(self: *const SnapshotChunkSender, allocator: Allocator, offset: u64) anyerror!OwnedSnapshotChunk {
        const clamped_off: u64 = @min(offset, self.total_bytes);
        const remaining: u64 = self.total_bytes - clamped_off;
        const len: usize = @intCast(@min(@as(u64, self.chunk_size), remaining));
        const chunk_index: u32 = @intCast(clamped_off / self.chunk_size);
        const done = (clamped_off + len >= self.total_bytes);

        switch (self.backing) {
            .slice => |s| {
                const start: usize = @intCast(clamped_off);
                return .{
                    .chunk = SnapshotChunk.init(
                        self.snapshot_id,
                        chunk_index,
                        self.total_chunks,
                        clamped_off,
                        self.total_bytes,
                        done,
                        s[start .. start + len],
                    ),
                };
            },
            .owned_slice => |s| {
                const start: usize = @intCast(clamped_off);
                return .{
                    .chunk = SnapshotChunk.init(
                        self.snapshot_id,
                        chunk_index,
                        self.total_chunks,
                        clamped_off,
                        self.total_bytes,
                        done,
                        s[start .. start + len],
                    ),
                };
            },
            .storage_file => |sf| {
                const buf = try allocator.alloc(u8, len);
                errdefer allocator.free(buf);
                if (len > 0) {
                    const n = try sf.io.preadAll(sf.handle, buf, clamped_off);
                    if (n != len) return error.UnexpectedEof;
                }
                return .{
                    .chunk = SnapshotChunk.init(
                        self.snapshot_id,
                        chunk_index,
                        self.total_chunks,
                        clamped_off,
                        self.total_bytes,
                        done,
                        buf,
                    ),
                    .owned_buf = buf,
                };
            },
        }
    }

    pub fn readChunkAtIndex(self: *const SnapshotChunkSender, allocator: Allocator, chunk_index: u32) anyerror!OwnedSnapshotChunk {
        const offset: u64 = @as(u64, chunk_index) * @as(u64, self.chunk_size);
        return self.readChunkAtOffset(allocator, offset);
    }
};

pub const AppendChunkStatus = enum {
    need_more,
    duplicate,
    complete,
};

/// Receiver-side staging reassembler for streamed `SnapshotChunk` transfers.
/// Validates per-chunk CRC32C and writes chunks directly into a `StorageIO` temp file
/// (or in-memory buffer when `storage_io == null`) with NO 64 MiB hard cap.
/// Cleans up temp staging state deterministically on `abort()`, error, timeout, or `deinit()`.
pub const SnapshotStagingReceiver = struct {
    allocator: Allocator,
    index: u64,
    term: u64,
    snapshot_id: u64,
    total_bytes: u64,
    total_chunks: u32,
    next_offset: u64 = 0,
    next_chunk_index: u32 = 0,
    max_bytes: u64 = 0, // 0 = unlimited
    last_chunk_ns: i64 = 0,
    staging_io: ?io_mod.StorageIO = null,
    staging_path: ?[]u8 = null,
    staging_handle: ?io_mod.FileHandle = null,
    mem_buf: std.ArrayList(u8) = .empty,

    pub fn init(
        allocator: Allocator,
        index: u64,
        term: u64,
        snapshot_id: u64,
        total_bytes: u64,
        total_chunks: u32,
        max_bytes: u64,
        now_ns: i64,
        staging_io: ?io_mod.StorageIO,
        staging_dir: ?[]const u8,
        group_tag: []const u8,
    ) anyerror!SnapshotStagingReceiver {
        if (max_bytes > 0 and total_bytes > max_bytes) return error.SnapshotTooLarge;
        if (total_chunks == 0) return error.CorruptSnapshotChunk;

        var self = SnapshotStagingReceiver{
            .allocator = allocator,
            .index = index,
            .term = term,
            .snapshot_id = snapshot_id,
            .total_bytes = total_bytes,
            .total_chunks = total_chunks,
            .max_bytes = max_bytes,
            .last_chunk_ns = now_ns,
            .staging_io = staging_io,
        };

        if (staging_io) |sio| {
            const dir = staging_dir orelse ".";
            const path = try makeStagingFilePath(allocator, dir, "recv", group_tag, snapshot_id);
            errdefer allocator.free(path);
            const h = try sio.open(path, .{ .read = true, .write = true, .create = true, .truncate = true });
            self.staging_path = path;
            self.staging_handle = h;
        }
        return self;
    }

    pub fn deinit(self: *SnapshotStagingReceiver) void {
        self.abort();
    }

    /// Aborts in-flight snapshot staging and immediately closes & deletes any temp staging file.
    pub fn abort(self: *SnapshotStagingReceiver) void {
        if (self.staging_io) |sio| {
            if (self.staging_handle) |h| {
                sio.close(h);
                self.staging_handle = null;
            }
            if (self.staging_path) |p| {
                sio.remove(p) catch {};
                self.allocator.free(p);
                self.staging_path = null;
            }
        }
        self.mem_buf.deinit(self.allocator);
        self.mem_buf = .empty;
    }

    pub fn appendChunk(self: *SnapshotStagingReceiver, chunk: SnapshotChunk, now_ns: i64) anyerror!AppendChunkStatus {
        if (!chunk.verifyChecksum()) return error.CorruptSnapshotChunk;
        if (chunk.snapshot_id != self.snapshot_id or
            chunk.total_bytes != self.total_bytes or
            chunk.total_chunks != self.total_chunks)
        {
            return error.SnapshotChunkMismatch;
        }
        if (self.max_bytes > 0 and (chunk.data.len > self.max_bytes or self.next_offset > self.max_bytes - chunk.data.len)) {
            return error.SnapshotTooLarge;
        }

        // Idempotent handling of duplicate/retransmitted chunk already staged
        if (chunk.offset < self.next_offset and chunk.offset + chunk.data.len <= self.next_offset and !chunk.done) {
            self.last_chunk_ns = now_ns;
            return .duplicate;
        }

        if (chunk.offset != self.next_offset or chunk.chunk_index != self.next_chunk_index) {
            return error.SnapshotChunkMismatch;
        }
        if (chunk.data.len > self.total_bytes - self.next_offset) {
            return error.SnapshotChunkMismatch;
        }

        if (self.staging_io) |sio| {
            const h = self.staging_handle orelse return error.InvalidHandle;
            if (chunk.data.len > 0) {
                try sio.pwriteAll(h, chunk.data, chunk.offset);
            }
        } else {
            try self.mem_buf.appendSlice(self.allocator, chunk.data);
        }

        self.next_offset += chunk.data.len;
        self.next_chunk_index += 1;
        self.last_chunk_ns = now_ns;

        if (chunk.done) {
            if (self.next_offset != self.total_bytes or self.next_chunk_index != self.total_chunks) {
                return error.SnapshotChunkMismatch;
            }
            return .complete;
        }
        return .need_more;
    }

    /// Reads the fully staged snapshot using a bounded 64 KiB streaming reader (never allocating
    /// the entire staging file in one contiguous slice), verifies full snapshot CRC32C integrity,
    /// and cleans up the staging file/buffer before returning the decoded snapshot.
    pub fn finishDecodeAndCleanup(self: *SnapshotStagingReceiver, allocator: Allocator) anyerror!RaftSnapshot {
        defer self.abort();
        if (self.next_offset != self.total_bytes) return error.SnapshotChunkMismatch;

        if (self.staging_io) |sio| {
            const h = self.staging_handle orelse return error.InvalidHandle;
            try verifyStagedFileCrc(sio, h, self.total_bytes);
            var reader = StagingReader.init(sio, h, self.total_bytes - 4);
            return decodeSnapshotFromReader(allocator, &reader);
        } else {
            return RaftSnapshot.decode(allocator, self.mem_buf.items);
        }
    }

    pub const StreamInstallSummary = struct {
        snapshot_index: u64,
        snapshot_term: u64,
        database_epoch: u64,
        security_version: u64,
    };

    /// Streams a verified staged snapshot directly into `PartitionEngine` in bounded WAL-safe
    /// `WriteBatch`es with O(batch) peak RAM and crash-atomic `__raft_snap_installing__` marker
    /// protection, then cleans up the staging temp file.
    pub fn finishInstallScopedAtomicAndCleanup(
        self: *SnapshotStagingReceiver,
        allocator: Allocator,
        pe: *PartitionEngine,
        rls_engine: ?*RlsEngine,
        membership_store: ?*MembershipStore,
        security_tracker: ?*SecurityVersionTracker,
        boundaries_mut: ?*model.BoundaryRegistry,
        raft_log_opt: ?*raft_log.RaftLog,
        sync_wal: bool,
        group_index: u32,
        group_count: u32,
    ) anyerror!StreamInstallSummary {
        defer self.abort();
        if (self.next_offset != self.total_bytes) return error.SnapshotChunkMismatch;

        if (self.staging_io) |sio| {
            const h = self.staging_handle orelse return error.InvalidHandle;
            try verifyStagedFileCrc(sio, h, self.total_bytes);
            var reader = StagingReader.init(sio, h, self.total_bytes - 4);
            return installSnapshotFromReaderScopedAtomic(
                allocator,
                &reader,
                pe,
                rls_engine,
                membership_store,
                security_tracker,
                boundaries_mut,
                raft_log_opt,
                sync_wal,
                group_index,
                group_count,
            );
        } else {
            const snap = try RaftSnapshot.decode(allocator, self.mem_buf.items);
            defer snap.deinit(allocator);
            try installSnapshotScopedAtomic(
                allocator,
                pe,
                rls_engine,
                membership_store,
                security_tracker,
                boundaries_mut,
                raft_log_opt,
                &snap,
                sync_wal,
                group_index,
                group_count,
            );
            return .{
                .snapshot_index = snap.snapshot_index,
                .snapshot_term = snap.snapshot_term,
                .database_epoch = snap.database_epoch,
                .security_version = snap.security_version,
            };
        }
    }
};

const StagingReader = struct {
    sio: io_mod.StorageIO,
    handle: io_mod.FileHandle,
    total_body_bytes: u64,
    file_pos: u64 = 0,
    buf: [staging_stream_buf_bytes]u8 = undefined,
    buf_start: usize = 0,
    buf_end: usize = 0,

    fn init(sio: io_mod.StorageIO, handle: io_mod.FileHandle, total_body_bytes: u64) StagingReader {
        return .{
            .sio = sio,
            .handle = handle,
            .total_body_bytes = total_body_bytes,
        };
    }

    fn remaining(self: *const StagingReader) u64 {
        return (self.total_body_bytes - self.file_pos) + (self.buf_end - self.buf_start);
    }

    fn fill(self: *StagingReader) anyerror!void {
        if (self.buf_start < self.buf_end) return;
        self.buf_start = 0;
        self.buf_end = 0;
        if (self.file_pos >= self.total_body_bytes) return;
        const want: usize = @intCast(@min(@as(u64, self.buf.len), self.total_body_bytes - self.file_pos));
        const n = try self.sio.preadAll(self.handle, self.buf[0..want], self.file_pos);
        if (n != want) return error.UnexpectedEof;
        self.file_pos += n;
        self.buf_end = n;
    }

    fn readExact(self: *StagingReader, dst: []u8) anyerror!void {
        var out_pos: usize = 0;
        while (out_pos < dst.len) {
            if (self.buf_start == self.buf_end) {
                try self.fill();
                if (self.buf_start == self.buf_end) return error.UnexpectedEof;
            }
            const avail = self.buf_end - self.buf_start;
            const take = @min(avail, dst.len - out_pos);
            @memcpy(dst[out_pos .. out_pos + take], self.buf[self.buf_start .. self.buf_start + take]);
            self.buf_start += take;
            out_pos += take;
        }
    }

    fn readU8(self: *StagingReader) anyerror!u8 {
        var b: [1]u8 = undefined;
        try self.readExact(&b);
        return b[0];
    }

    fn readU16Le(self: *StagingReader) anyerror!u16 {
        var b: [2]u8 = undefined;
        try self.readExact(&b);
        return std.mem.readInt(u16, &b, .little);
    }

    fn readU32Le(self: *StagingReader) anyerror!u32 {
        var b: [4]u8 = undefined;
        try self.readExact(&b);
        return std.mem.readInt(u32, &b, .little);
    }

    fn readU64Le(self: *StagingReader) anyerror!u64 {
        var b: [8]u8 = undefined;
        try self.readExact(&b);
        return std.mem.readInt(u64, &b, .little);
    }

    fn readBytesAlloc(self: *StagingReader, allocator: Allocator) anyerror![]u8 {
        const len = try self.readU32Le();
        if (@as(u64, len) > self.remaining()) return error.CorruptSnapshot;
        const out = try allocator.alloc(u8, len);
        errdefer allocator.free(out);
        if (len > 0) try self.readExact(out);
        return out;
    }

    fn readOptBytesAlloc(self: *StagingReader, allocator: Allocator) anyerror!?[]u8 {
        const flag = try self.readU8();
        if (flag == 0) return null;
        if (flag != 1) return error.CorruptSnapshot;
        return try self.readBytesAlloc(allocator);
    }
};

fn verifyStagedFileCrc(sio: io_mod.StorageIO, handle: io_mod.FileHandle, total_bytes: u64) anyerror!void {
    if (total_bytes < 4 + 1 + 32 + 8 + 4) return error.CorruptSnapshot;
    const body_len = total_bytes - 4;

    var buf: [staging_stream_buf_bytes]u8 = undefined;
    var hasher = Crc32c.init();
    var off: u64 = 0;
    while (off < body_len) {
        const want: usize = @intCast(@min(@as(u64, buf.len), body_len - off));
        const n = try sio.preadAll(handle, buf[0..want], off);
        if (n != want) return error.UnexpectedEof;
        hasher.update(buf[0..want]);
        off += n;
    }

    var crc_bytes: [4]u8 = undefined;
    const n_crc = try sio.preadAll(handle, &crc_bytes, body_len);
    if (n_crc != 4) return error.UnexpectedEof;
    const expected_crc = std.mem.readInt(u32, &crc_bytes, .little);
    if (hasher.final() != expected_crc) return error.CorruptSnapshot;
}

const StreamSnapHeader = struct {
    ver: u8,
    snapshot_index: u64,
    snapshot_term: u64,
    database_epoch: u64,
    security_version: u64,
    kv_count: u32,
};

fn readSnapshotHeader(reader: *StagingReader) anyerror!StreamSnapHeader {
    const magic = reader.readU32Le() catch return error.CorruptSnapshot;
    if (magic != snapshot_magic) return error.CorruptSnapshot;
    const ver = reader.readU8() catch return error.UnexpectedEof;
    if (ver < 1 or ver > snapshot_version) return error.CorruptSnapshot;
    const snap_idx = reader.readU64Le() catch return error.UnexpectedEof;
    const snap_term = reader.readU64Le() catch return error.UnexpectedEof;
    const db_epoch = reader.readU64Le() catch return error.UnexpectedEof;
    const sec_ver = reader.readU64Le() catch return error.UnexpectedEof;
    const kv_count = reader.readU32Le() catch return error.UnexpectedEof;
    if (@as(u64, kv_count) * 8 > reader.remaining()) return error.CorruptSnapshot;
    return .{
        .ver = ver,
        .snapshot_index = snap_idx,
        .snapshot_term = snap_term,
        .database_epoch = db_epoch,
        .security_version = sec_ver,
        .kv_count = kv_count,
    };
}

const StreamSnapTail = struct {
    members: []SnapshotMember,
    policies: []SnapshotPolicy,
    indexes: []SnapshotIndex,
    boundaries: []SnapshotBoundary,
    group_index: u32,
    group_count: u32,

    fn deinit(self: StreamSnapTail, allocator: Allocator) void {
        for (self.members) |m| m.deinit(allocator);
        allocator.free(self.members);
        for (self.policies) |p| p.deinit(allocator);
        allocator.free(self.policies);
        for (self.indexes) |idx| idx.deinit(allocator);
        allocator.free(self.indexes);
        for (self.boundaries) |b| b.deinit(allocator);
        allocator.free(self.boundaries);
    }
};

fn readSnapshotTail(allocator: Allocator, reader: *StagingReader, ver: u8) anyerror!StreamSnapTail {
    const m_count = reader.readU32Le() catch return error.UnexpectedEof;
    if (@as(u64, m_count) * 12 > reader.remaining()) return error.CorruptSnapshot;
    const members = try allocator.alloc(SnapshotMember, m_count);
    var m_init: usize = 0;
    errdefer {
        for (members[0..m_init]) |m| m.deinit(allocator);
        allocator.free(members);
    }
    for (0..m_count) |i| {
        const org = try reader.readBytesAlloc(allocator);
        errdefer allocator.free(org);
        const uid = try reader.readBytesAlloc(allocator);
        errdefer allocator.free(uid);
        const role = try reader.readBytesAlloc(allocator);
        members[i] = .{ .org_id = org, .uid = uid, .role = role };
        m_init += 1;
    }

    var policies: []SnapshotPolicy = try allocator.alloc(SnapshotPolicy, 0);
    var p_init: usize = 0;
    errdefer {
        for (policies[0..p_init]) |p| p.deinit(allocator);
        allocator.free(policies);
    }

    var indexes: []SnapshotIndex = try allocator.alloc(SnapshotIndex, 0);
    var idx_init: usize = 0;
    errdefer {
        for (indexes[0..idx_init]) |idx| idx.deinit(allocator);
        allocator.free(indexes);
    }

    if (ver >= 2) {
        const p_count = reader.readU32Le() catch return error.UnexpectedEof;
        if (@as(u64, p_count) * 9 > reader.remaining()) return error.CorruptSnapshot;
        allocator.free(policies);
        policies = try allocator.alloc(SnapshotPolicy, p_count);
        for (0..p_count) |i| {
            const pat = try reader.readBytesAlloc(allocator);
            errdefer allocator.free(pat);
            const cg = try reader.readOptBytesAlloc(allocator);
            errdefer if (cg) |s| allocator.free(s);
            const cl = try reader.readOptBytesAlloc(allocator);
            errdefer if (cl) |s| allocator.free(s);
            const cc = try reader.readOptBytesAlloc(allocator);
            errdefer if (cc) |s| allocator.free(s);
            const cu = try reader.readOptBytesAlloc(allocator);
            errdefer if (cu) |s| allocator.free(s);
            const cd = try reader.readOptBytesAlloc(allocator);
            policies[i] = .{
                .pattern = pat,
                .can_get = cg,
                .can_list = cl,
                .can_create = cc,
                .can_update = cu,
                .can_delete = cd,
            };
            p_init += 1;
        }

        const i_count = reader.readU32Le() catch return error.UnexpectedEof;
        const min_idx_bytes: u64 = if (ver >= 4) 35 else 22;
        if (@as(u64, i_count) * min_idx_bytes > reader.remaining()) return error.CorruptSnapshot;
        allocator.free(indexes);
        indexes = try allocator.alloc(SnapshotIndex, i_count);
        for (0..i_count) |i| {
            const id = try reader.readU32Le();
            const name = try reader.readBytesAlloc(allocator);
            errdefer allocator.free(name);
            const pat = try reader.readBytesAlloc(allocator);
            errdefer allocator.free(pat);
            const kind_b = try reader.readU8();
            const state_b = try reader.readU8();
            const kind = std.enums.fromInt(IndexKind, kind_b) orelse return error.CorruptSnapshot;
            const state = std.enums.fromInt(IndexState, state_b) orelse return error.CorruptSnapshot;
            const max_arr = try reader.readU32Le();
            const f_count = try reader.readU32Le();
            if (@as(u64, f_count) * 5 > reader.remaining()) return error.CorruptSnapshot;
            const fields = try allocator.alloc(IndexField, f_count);
            var f_init: usize = 0;
            errdefer {
                for (fields[0..f_init]) |f| allocator.free(f.name);
                allocator.free(fields);
            }
            for (0..f_count) |fi| {
                const fname = try reader.readBytesAlloc(allocator);
                errdefer allocator.free(fname);
                const dir_b = try reader.readU8();
                const dir = std.enums.fromInt(SortDirection, dir_b) orelse return error.CorruptSnapshot;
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
            if (ver >= 4) {
                collection_group = (try reader.readU8()) != 0;
                vector_dims = try reader.readU32Le();
                vector_metric = std.enums.fromInt(VectorMetric, try reader.readU8()) orelse return error.CorruptSnapshot;
                vector_m = try reader.readU16Le();
                vector_ef_construction = try reader.readU16Le();
                geo_curve = std.enums.fromInt(GeoCurve, try reader.readU8()) orelse return error.CorruptSnapshot;
                geo_min_level = try reader.readU8();
                geo_max_level = try reader.readU8();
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
    }

    var group_index: u32 = 0;
    var group_count: u32 = 1;
    var boundaries: []SnapshotBoundary = try allocator.alloc(SnapshotBoundary, 0);
    var b_init: usize = 0;
    errdefer {
        for (boundaries[0..b_init]) |b| b.deinit(allocator);
        allocator.free(boundaries);
    }

    if (ver >= 3) {
        group_index = try reader.readU32Le();
        group_count = try reader.readU32Le();
        if (group_count == 0) group_count = 1;
        const b_count = try reader.readU32Le();
        if (@as(u64, b_count) * 14 > reader.remaining()) return error.CorruptSnapshot;
        allocator.free(boundaries);
        boundaries = try allocator.alloc(SnapshotBoundary, b_count);
        for (0..b_count) |bi| {
            const pat = try reader.readBytesAlloc(allocator);
            errdefer allocator.free(pat);
            const psrc = try reader.readBytesAlloc(allocator);
            errdefer allocator.free(psrc);
            const is_lit = (try reader.readU8()) != 0;
            const bvar = try reader.readOptBytesAlloc(allocator);
            errdefer if (bvar) |bv| allocator.free(bv);
            const bcnt = try reader.readU32Le();
            boundaries[bi] = .{
                .pattern = pat,
                .partition_source = psrc,
                .partition_is_literal = is_lit,
                .bucket_var = bvar,
                .bucket_count = bcnt,
            };
            b_init += 1;
        }
    }

    if (reader.remaining() != 0) return error.CorruptSnapshot;

    return .{
        .members = members,
        .policies = policies,
        .indexes = indexes,
        .boundaries = boundaries,
        .group_index = group_index,
        .group_count = group_count,
    };
}

fn decodeSnapshotFromReader(allocator: Allocator, reader: *StagingReader) anyerror!RaftSnapshot {
    const hdr = try readSnapshotHeader(reader);
    const kvs = try allocator.alloc(SnapshotKv, hdr.kv_count);
    var kv_init: usize = 0;
    errdefer {
        for (kvs[0..kv_init]) |kv| kv.deinit(allocator);
        allocator.free(kvs);
    }
    for (0..hdr.kv_count) |i| {
        const k = try reader.readBytesAlloc(allocator);
        errdefer allocator.free(k);
        const v = try reader.readBytesAlloc(allocator);
        kvs[i] = .{ .key = k, .value = v };
        kv_init += 1;
    }

    const tail = try readSnapshotTail(allocator, reader, hdr.ver);
    return .{
        .snapshot_index = hdr.snapshot_index,
        .snapshot_term = hdr.snapshot_term,
        .database_epoch = hdr.database_epoch,
        .security_version = hdr.security_version,
        .kvs = kvs,
        .members = tail.members,
        .policies = tail.policies,
        .indexes = tail.indexes,
        .boundaries = tail.boundaries,
        .group_index = tail.group_index,
        .group_count = tail.group_count,
    };
}

fn makeStagingFilePath(
    allocator: Allocator,
    dir: []const u8,
    role: []const u8,
    group_tag: []const u8,
    snapshot_id: u64,
) Allocator.Error![]u8 {
    var clean_tag = try allocator.alloc(u8, group_tag.len);
    defer allocator.free(clean_tag);
    for (group_tag, 0..) |c, i| {
        clean_tag[i] = switch (c) {
            'a'...'z', 'A'...'Z', '0'...'9', '_', '-' => c,
            else => '_',
        };
    }
    if (dir.len == 0 or std.mem.eql(u8, dir, ".")) {
        return std.fmt.allocPrint(allocator, "snap_{s}_{s}_{d}.tmp", .{ role, clean_tag, snapshot_id });
    }
    return std.fmt.allocPrint(allocator, "{s}/snap_{s}_{s}_{d}.tmp", .{ dir, role, clean_tag, snapshot_id });
}

pub const SnapshotKv = struct {
    key: []u8,
    value: []u8,

    pub fn deinit(self: SnapshotKv, allocator: Allocator) void {
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

pub const SnapshotMember = struct {
    org_id: []u8,
    uid: []u8,
    role: []u8,

    pub fn deinit(self: SnapshotMember, allocator: Allocator) void {
        allocator.free(self.org_id);
        allocator.free(self.uid);
        allocator.free(self.role);
    }
};

pub const SnapshotPolicy = struct {
    pattern: []u8,
    can_get: ?[]u8 = null,
    can_list: ?[]u8 = null,
    can_create: ?[]u8 = null,
    can_update: ?[]u8 = null,
    can_delete: ?[]u8 = null,

    pub fn deinit(self: SnapshotPolicy, allocator: Allocator) void {
        allocator.free(self.pattern);
        if (self.can_get) |s| allocator.free(s);
        if (self.can_list) |s| allocator.free(s);
        if (self.can_create) |s| allocator.free(s);
        if (self.can_update) |s| allocator.free(s);
        if (self.can_delete) |s| allocator.free(s);
    }

    pub fn clone(self: SnapshotPolicy, allocator: Allocator) Allocator.Error!SnapshotPolicy {
        const pat = try allocator.dupe(u8, self.pattern);
        errdefer allocator.free(pat);
        const cg = if (self.can_get) |s| try allocator.dupe(u8, s) else null;
        errdefer if (cg) |s| allocator.free(s);
        const cl = if (self.can_list) |s| try allocator.dupe(u8, s) else null;
        errdefer if (cl) |s| allocator.free(s);
        const cc = if (self.can_create) |s| try allocator.dupe(u8, s) else null;
        errdefer if (cc) |s| allocator.free(s);
        const cu = if (self.can_update) |s| try allocator.dupe(u8, s) else null;
        errdefer if (cu) |s| allocator.free(s);
        const cd = if (self.can_delete) |s| try allocator.dupe(u8, s) else null;
        return .{
            .pattern = pat,
            .can_get = cg,
            .can_list = cl,
            .can_create = cc,
            .can_update = cu,
            .can_delete = cd,
        };
    }

    pub fn asRawPolicy(self: *const SnapshotPolicy) RawPolicy {
        return .{
            .pattern = self.pattern,
            .can_get = self.can_get,
            .can_list = self.can_list,
            .can_create = self.can_create,
            .can_update = self.can_update,
            .can_delete = self.can_delete,
        };
    }
};

pub const SnapshotIndex = struct {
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

    pub fn fromDef(allocator: Allocator, def: IndexDef) Allocator.Error!SnapshotIndex {
        const name = try allocator.dupe(u8, def.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, def.collection_pattern);
        errdefer allocator.free(pat);
        const fields = try allocator.alloc(IndexField, def.fields.len);
        var init_count: usize = 0;
        errdefer {
            for (fields[0..init_count]) |f| allocator.free(f.name);
            allocator.free(fields);
        }
        for (def.fields, 0..) |f, i| {
            fields[i] = .{
                .name = try allocator.dupe(u8, f.name),
                .direction = f.direction,
            };
            init_count += 1;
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

    pub fn deinit(self: SnapshotIndex, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }

    pub fn clone(self: SnapshotIndex, allocator: Allocator) Allocator.Error!SnapshotIndex {
        return SnapshotIndex.fromDef(allocator, self.asIndexDef());
    }

    pub fn asIndexDef(self: *const SnapshotIndex) IndexDef {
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

pub const SnapshotBoundary = struct {
    pattern: []u8,
    partition_source: []u8,
    partition_is_literal: bool,
    bucket_var: ?[]u8 = null,
    bucket_count: u32 = 0,

    pub fn deinit(self: SnapshotBoundary, allocator: Allocator) void {
        allocator.free(self.pattern);
        allocator.free(self.partition_source);
        if (self.bucket_var) |b| allocator.free(b);
    }

    pub fn clone(self: SnapshotBoundary, allocator: Allocator) Allocator.Error!SnapshotBoundary {
        const pat = try allocator.dupe(u8, self.pattern);
        errdefer allocator.free(pat);
        const psrc = try allocator.dupe(u8, self.partition_source);
        errdefer allocator.free(psrc);
        const bvar = if (self.bucket_var) |b| try allocator.dupe(u8, b) else null;
        return .{
            .pattern = pat,
            .partition_source = psrc,
            .partition_is_literal = self.partition_is_literal,
            .bucket_var = bvar,
            .bucket_count = self.bucket_count,
        };
    }
};

/// Full deterministic partition state snapshot across key families `0x01..0x05`
/// (records, secondary indexes, retained `ChangeJournal` `0x03`, `MutationReceipts` `0x04`,
/// `gc_floor_revision`, `security_version`, `database_epoch`, `next_revision`, membership,
/// RLS policies, index definitions, and dynamic boundaries).
pub const RaftSnapshot = struct {
    snapshot_index: u64,
    snapshot_term: u64,
    database_epoch: u64,
    security_version: u64,
    kvs: []SnapshotKv,
    members: []SnapshotMember,
    policies: []SnapshotPolicy = &.{},
    indexes: []SnapshotIndex = &.{},
    boundaries: []SnapshotBoundary = &.{},
    group_index: u32 = 0,
    group_count: u32 = 1,

    pub fn deinit(self: RaftSnapshot, allocator: Allocator) void {
        for (self.kvs) |kv| kv.deinit(allocator);
        allocator.free(self.kvs);
        for (self.members) |m| m.deinit(allocator);
        allocator.free(self.members);
        for (self.policies) |p| p.deinit(allocator);
        allocator.free(self.policies);
        for (self.indexes) |idx| idx.deinit(allocator);
        allocator.free(self.indexes);
        for (self.boundaries) |b| b.deinit(allocator);
        allocator.free(self.boundaries);
    }

    pub fn clone(self: RaftSnapshot, allocator: Allocator) Allocator.Error!RaftSnapshot {
        const kvs = try allocator.alloc(SnapshotKv, self.kvs.len);
        var kv_init: usize = 0;
        errdefer {
            for (kvs[0..kv_init]) |kv| kv.deinit(allocator);
            allocator.free(kvs);
        }
        for (self.kvs, 0..) |kv, i| {
            const k = try allocator.dupe(u8, kv.key);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, kv.value);
            kvs[i] = .{ .key = k, .value = v };
            kv_init += 1;
        }

        const members = try allocator.alloc(SnapshotMember, self.members.len);
        var m_init: usize = 0;
        errdefer {
            for (members[0..m_init]) |m| m.deinit(allocator);
            allocator.free(members);
        }
        for (self.members, 0..) |m, i| {
            const org = try allocator.dupe(u8, m.org_id);
            errdefer allocator.free(org);
            const uid = try allocator.dupe(u8, m.uid);
            errdefer allocator.free(uid);
            const role = try allocator.dupe(u8, m.role);
            members[i] = .{ .org_id = org, .uid = uid, .role = role };
            m_init += 1;
        }

        const policies = try allocator.alloc(SnapshotPolicy, self.policies.len);
        var p_init: usize = 0;
        errdefer {
            for (policies[0..p_init]) |p| p.deinit(allocator);
            allocator.free(policies);
        }
        for (self.policies, 0..) |p, i| {
            policies[i] = try p.clone(allocator);
            p_init += 1;
        }

        const indexes = try allocator.alloc(SnapshotIndex, self.indexes.len);
        var idx_init: usize = 0;
        errdefer {
            for (indexes[0..idx_init]) |idx| idx.deinit(allocator);
            allocator.free(indexes);
        }
        for (self.indexes, 0..) |idx, i| {
            indexes[i] = try idx.clone(allocator);
            idx_init += 1;
        }

        const boundaries = try allocator.alloc(SnapshotBoundary, self.boundaries.len);
        var b_init: usize = 0;
        errdefer {
            for (boundaries[0..b_init]) |b| b.deinit(allocator);
            allocator.free(boundaries);
        }
        for (self.boundaries, 0..) |b, i| {
            boundaries[i] = try b.clone(allocator);
            b_init += 1;
        }

        return .{
            .snapshot_index = self.snapshot_index,
            .snapshot_term = self.snapshot_term,
            .database_epoch = self.database_epoch,
            .security_version = self.security_version,
            .kvs = kvs,
            .members = members,
            .policies = policies,
            .indexes = indexes,
            .boundaries = boundaries,
            .group_index = self.group_index,
            .group_count = self.group_count,
        };
    }

    pub fn encode(self: *const RaftSnapshot, allocator: Allocator) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        try wire.writeU32Le(&buf, allocator, snapshot_magic);
        try buf.append(allocator, snapshot_version);
        try wire.writeU64Le(&buf, allocator, self.snapshot_index);
        try wire.writeU64Le(&buf, allocator, self.snapshot_term);
        try wire.writeU64Le(&buf, allocator, self.database_epoch);
        try wire.writeU64Le(&buf, allocator, self.security_version);

        try wire.writeU32Le(&buf, allocator, @intCast(self.kvs.len));
        for (self.kvs) |kv| {
            try wire.writeBytes(&buf, allocator, kv.key);
            try wire.writeBytes(&buf, allocator, kv.value);
        }

        try wire.writeU32Le(&buf, allocator, @intCast(self.members.len));
        for (self.members) |m| {
            try wire.writeBytes(&buf, allocator, m.org_id);
            try wire.writeBytes(&buf, allocator, m.uid);
            try wire.writeBytes(&buf, allocator, m.role);
        }

        try wire.writeU32Le(&buf, allocator, @intCast(self.policies.len));
        for (self.policies) |p| {
            try wire.writeBytes(&buf, allocator, p.pattern);
            try writeOptBytes(&buf, allocator, p.can_get);
            try writeOptBytes(&buf, allocator, p.can_list);
            try writeOptBytes(&buf, allocator, p.can_create);
            try writeOptBytes(&buf, allocator, p.can_update);
            try writeOptBytes(&buf, allocator, p.can_delete);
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
            // v4: preserve v3 IndexDef metadata (collection_group, vector params, geo params)
            try buf.append(allocator, @intFromBool(idx.collection_group));
            try wire.writeU32Le(&buf, allocator, idx.vector_dims);
            try buf.append(allocator, @backingInt(idx.vector_metric));
            try wire.writeU16Le(&buf, allocator, idx.vector_m);
            try wire.writeU16Le(&buf, allocator, idx.vector_ef_construction);
            try buf.append(allocator, @backingInt(idx.geo_curve));
            try buf.append(allocator, idx.geo_min_level);
            try buf.append(allocator, idx.geo_max_level);
        }

        // v3: group scoping metadata + dynamic boundary rules
        try wire.writeU32Le(&buf, allocator, self.group_index);
        try wire.writeU32Le(&buf, allocator, self.group_count);
        try wire.writeU32Le(&buf, allocator, @intCast(self.boundaries.len));
        for (self.boundaries) |b| {
            try wire.writeBytes(&buf, allocator, b.pattern);
            try wire.writeBytes(&buf, allocator, b.partition_source);
            try buf.append(allocator, @intFromBool(b.partition_is_literal));
            try writeOptBytes(&buf, allocator, b.bucket_var);
            try wire.writeU32Le(&buf, allocator, b.bucket_count);
        }

        const crc = Crc32c.hash(buf.items);
        try wire.writeU32Le(&buf, allocator, crc);
        return buf.toOwnedSlice(allocator);
    }

    pub fn decode(allocator: Allocator, bytes: []const u8) SnapshotError!RaftSnapshot {
        if (bytes.len < 4 + 1 + 32 + 8 + 4) return error.CorruptSnapshot;
        const body = bytes[0 .. bytes.len - 4];
        const expected_crc = std.mem.readInt(u32, bytes[bytes.len - 4 ..][0..4], .little);
        if (Crc32c.hash(body) != expected_crc) return error.CorruptSnapshot;

        var pos: usize = 0;
        const magic = wire.readU32Le(body, &pos) catch return error.CorruptSnapshot;
        if (magic != snapshot_magic) return error.CorruptSnapshot;
        if (pos >= body.len) return error.UnexpectedEof;
        const ver = body[pos];
        pos += 1;
        if (ver < 1 or ver > snapshot_version) return error.CorruptSnapshot;

        const snap_idx = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
        const snap_term = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
        const db_epoch = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;
        const sec_ver = wire.readU64Le(body, &pos) catch return error.UnexpectedEof;

        const kv_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        if (@as(u64, kv_count) * 8 > body.len - pos) return error.CorruptSnapshot;
        const kvs = try allocator.alloc(SnapshotKv, kv_count);
        var kv_init: usize = 0;
        errdefer {
            for (kvs[0..kv_init]) |kv| kv.deinit(allocator);
            allocator.free(kvs);
        }
        for (0..kv_count) |i| {
            const k = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSnapshot,
            };
            errdefer allocator.free(k);
            const v = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSnapshot,
            };
            kvs[i] = .{ .key = k, .value = v };
            kv_init += 1;
        }

        const m_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
        if (@as(u64, m_count) * 12 > body.len - pos) return error.CorruptSnapshot;
        const members = try allocator.alloc(SnapshotMember, m_count);
        var m_init: usize = 0;
        errdefer {
            for (members[0..m_init]) |m| m.deinit(allocator);
            allocator.free(members);
        }
        for (0..m_count) |i| {
            const org = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSnapshot,
            };
            errdefer allocator.free(org);
            const uid = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSnapshot,
            };
            errdefer allocator.free(uid);
            const role = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptSnapshot,
            };
            members[i] = .{ .org_id = org, .uid = uid, .role = role };
            m_init += 1;
        }

        var policies: []SnapshotPolicy = &.{};
        var p_init: usize = 0;
        errdefer {
            for (policies[0..p_init]) |p| p.deinit(allocator);
            if (policies.len > 0) allocator.free(policies);
        }

        var indexes: []SnapshotIndex = &.{};
        var idx_init: usize = 0;
        errdefer {
            for (indexes[0..idx_init]) |idx| idx.deinit(allocator);
            if (indexes.len > 0) allocator.free(indexes);
        }

        if (ver >= 2) {
            const p_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            if (@as(u64, p_count) * 9 > body.len - pos) return error.CorruptSnapshot;
            policies = try allocator.alloc(SnapshotPolicy, p_count);
            for (0..p_count) |i| {
                const pat = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.CorruptSnapshot,
                };
                errdefer allocator.free(pat);
                const cg = try readOptBytesSnap(allocator, body, &pos);
                errdefer if (cg) |s| allocator.free(s);
                const cl = try readOptBytesSnap(allocator, body, &pos);
                errdefer if (cl) |s| allocator.free(s);
                const cc = try readOptBytesSnap(allocator, body, &pos);
                errdefer if (cc) |s| allocator.free(s);
                const cu = try readOptBytesSnap(allocator, body, &pos);
                errdefer if (cu) |s| allocator.free(s);
                const cd = try readOptBytesSnap(allocator, body, &pos);
                policies[i] = .{
                    .pattern = pat,
                    .can_get = cg,
                    .can_list = cl,
                    .can_create = cc,
                    .can_update = cu,
                    .can_delete = cd,
                };
                p_init += 1;
            }

            const i_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            const min_idx_bytes: u64 = if (ver >= 4) 35 else 22;
            if (@as(u64, i_count) * min_idx_bytes > body.len - pos) return error.CorruptSnapshot;
            indexes = try allocator.alloc(SnapshotIndex, i_count);
            for (0..i_count) |i| {
                const id = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
                const name = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.CorruptSnapshot,
                };
                errdefer allocator.free(name);
                const pat = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.CorruptSnapshot,
                };
                errdefer allocator.free(pat);
                if (pos + 2 > body.len) return error.UnexpectedEof;
                const kind = std.enums.fromInt(IndexKind, body[pos]) orelse return error.CorruptSnapshot;
                const state = std.enums.fromInt(IndexState, body[pos + 1]) orelse return error.CorruptSnapshot;
                pos += 2;
                const max_arr = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
                const f_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
                if (@as(u64, f_count) * 5 > body.len - pos) return error.CorruptSnapshot;
                const fields = try allocator.alloc(IndexField, f_count);
                var f_init: usize = 0;
                errdefer {
                    for (fields[0..f_init]) |f| allocator.free(f.name);
                    allocator.free(fields);
                }
                for (0..f_count) |fi| {
                    const fname = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.CorruptSnapshot,
                    };
                    errdefer allocator.free(fname);
                    if (pos >= body.len) return error.UnexpectedEof;
                    const dir = std.enums.fromInt(SortDirection, body[pos]) orelse return error.CorruptSnapshot;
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
                if (ver >= 4) {
                    if (pos + 13 > body.len) return error.UnexpectedEof;
                    collection_group = body[pos] != 0;
                    pos += 1;
                    vector_dims = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
                    vector_metric = std.enums.fromInt(VectorMetric, body[pos]) orelse return error.CorruptSnapshot;
                    pos += 1;
                    vector_m = wire.readU16Le(body, &pos) catch return error.UnexpectedEof;
                    vector_ef_construction = wire.readU16Le(body, &pos) catch return error.UnexpectedEof;
                    geo_curve = std.enums.fromInt(GeoCurve, body[pos]) orelse return error.CorruptSnapshot;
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
        }

        var group_index: u32 = 0;
        var group_count: u32 = 1;
        var boundaries: []SnapshotBoundary = try allocator.alloc(SnapshotBoundary, 0);
        var b_init: usize = 0;
        errdefer {
            for (boundaries[0..b_init]) |b| b.deinit(allocator);
            allocator.free(boundaries);
        }
        if (ver >= 3) {
            group_index = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            group_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            if (group_count == 0) group_count = 1;
            const b_count = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
            if (@as(u64, b_count) * 14 > body.len - pos) return error.CorruptSnapshot;
            allocator.free(boundaries);
            boundaries = try allocator.alloc(SnapshotBoundary, b_count);
            for (0..b_count) |bi| {
                const pat = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.CorruptSnapshot,
                };
                errdefer allocator.free(pat);
                const psrc = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.CorruptSnapshot,
                };
                errdefer allocator.free(psrc);
                if (pos >= body.len) return error.UnexpectedEof;
                const is_lit = body[pos] != 0;
                pos += 1;
                const bvar = try readOptBytesSnap(allocator, body, &pos);
                errdefer if (bvar) |bv| allocator.free(bv);
                const bcnt = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
                boundaries[bi] = .{
                    .pattern = pat,
                    .partition_source = psrc,
                    .partition_is_literal = is_lit,
                    .bucket_var = bvar,
                    .bucket_count = bcnt,
                };
                b_init += 1;
            }
        }

        if (pos != body.len) return error.CorruptSnapshot;

        return .{
            .snapshot_index = snap_idx,
            .snapshot_term = snap_term,
            .database_epoch = db_epoch,
            .security_version = sec_ver,
            .kvs = kvs,
            .members = members,
            .policies = policies,
            .indexes = indexes,
            .boundaries = boundaries,
            .group_index = group_index,
            .group_count = group_count,
        };
    }
};

fn writeOptBytes(buf: *std.ArrayList(u8), allocator: Allocator, opt: ?[]const u8) Allocator.Error!void {
    if (opt) |s| {
        try buf.append(allocator, 1);
        try wire.writeBytes(buf, allocator, s);
    } else {
        try buf.append(allocator, 0);
    }
}

fn readOptBytesSnap(allocator: Allocator, body: []const u8, pos: *usize) SnapshotError!?[]u8 {
    if (pos.* >= body.len) return error.UnexpectedEof;
    const flag = body[pos.*];
    pos.* += 1;
    if (flag == 0) return null;
    if (flag != 1) return error.CorruptSnapshot;
    return wire.readBytesDup(body, pos, allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.CorruptSnapshot,
    };
}

fn exprToCel(buf: *std.ArrayList(u8), allocator: Allocator, expr: *const Expr) Allocator.Error!void {
    switch (expr.*) {
        .literal => |v| switch (v) {
            .null => try buf.appendSlice(allocator, "null"),
            .boolean => |b| try buf.appendSlice(allocator, if (b) "true" else "false"),
            .int64 => |n| {
                const s = try std.fmt.allocPrint(allocator, "{d}", .{n});
                defer allocator.free(s);
                try buf.appendSlice(allocator, s);
            },
            .float64 => |f| {
                const s = try std.fmt.allocPrint(allocator, "{d}", .{f});
                defer allocator.free(s);
                try buf.appendSlice(allocator, s);
                if (std.mem.indexOfAny(u8, s, ".eE") == null) {
                    try buf.appendSlice(allocator, ".0");
                }
            },
            .string => |s| try appendQuotedCelString(buf, allocator, s),
            else => try buf.appendSlice(allocator, "null"),
        },
        .auth_obj => try buf.appendSlice(allocator, "auth"),
        .auth_uid => try buf.appendSlice(allocator, "auth.uid"),
        .auth_authenticated => try buf.appendSlice(allocator, "auth.authenticated"),
        .auth_claim => |segs| {
            try buf.appendSlice(allocator, "auth.claims");
            for (segs) |seg| {
                try buf.append(allocator, '.');
                try buf.appendSlice(allocator, seg);
            }
        },
        .path_var => |name| {
            try buf.append(allocator, '$');
            try buf.appendSlice(allocator, name);
        },
        .record_self => try buf.appendSlice(allocator, "record"),
        .record_field => |segs| {
            try buf.appendSlice(allocator, "record");
            for (segs) |seg| {
                try buf.append(allocator, '.');
                try buf.appendSlice(allocator, seg);
            }
        },
        .new_record_self => try buf.appendSlice(allocator, "newRecord"),
        .new_record_field => |segs| {
            try buf.appendSlice(allocator, "newRecord");
            for (segs) |seg| {
                try buf.append(allocator, '.');
                try buf.appendSlice(allocator, seg);
            }
        },
        .list => |items| {
            try buf.append(allocator, '[');
            for (items, 0..) |*it, i| {
                if (i > 0) try buf.appendSlice(allocator, ", ");
                try exprToCel(buf, allocator, it);
            }
            try buf.append(allocator, ']');
        },
        .is_member => |m| {
            try buf.appendSlice(allocator, "isMember(");
            try exprToCel(buf, allocator, m.org_expr);
            if (m.roles.len > 0) {
                try buf.appendSlice(allocator, ", [");
                for (m.roles, 0..) |r, i| {
                    if (i > 0) try buf.appendSlice(allocator, ", ");
                    try appendQuotedCelString(buf, allocator, r);
                }
                try buf.append(allocator, ']');
            }
            try buf.append(allocator, ')');
        },
        .not => |inner| {
            try buf.appendSlice(allocator, "!(");
            try exprToCel(buf, allocator, inner);
            try buf.append(allocator, ')');
        },
        .binary => |b| {
            try buf.append(allocator, '(');
            try exprToCel(buf, allocator, b.lhs);
            const op_str: []const u8 = switch (b.op) {
                .eq => " == ",
                .neq => " != ",
                .lt => " < ",
                .lte => " <= ",
                .gt => " > ",
                .gte => " >= ",
                .in_op => " in ",
                .and_op => " && ",
                .or_op => " || ",
            };
            try buf.appendSlice(allocator, op_str);
            try exprToCel(buf, allocator, b.rhs);
            try buf.append(allocator, ')');
        },
    }
}

fn appendQuotedCelString(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    try buf.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            else => try buf.append(allocator, ch),
        }
    }
    try buf.append(allocator, '"');
}

fn ruleToCelOpt(allocator: Allocator, rule_opt: ?security.CompiledRule) Allocator.Error!?[]u8 {
    const rule = rule_opt orelse return null;
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try exprToCel(&buf, allocator, &rule.root);
    return try buf.toOwnedSlice(allocator);
}

fn compiledPolicyToSnapshotPolicy(allocator: Allocator, cp: CompiledPolicy) Allocator.Error!SnapshotPolicy {
    const pat = try allocator.dupe(u8, cp.pattern);
    errdefer allocator.free(pat);
    const cg = try ruleToCelOpt(allocator, cp.can_get);
    errdefer if (cg) |s| allocator.free(s);
    const cl = try ruleToCelOpt(allocator, cp.can_list);
    errdefer if (cl) |s| allocator.free(s);
    const cc = try ruleToCelOpt(allocator, cp.can_create);
    errdefer if (cc) |s| allocator.free(s);
    const cu = try ruleToCelOpt(allocator, cp.can_update);
    errdefer if (cu) |s| allocator.free(s);
    const cd = try ruleToCelOpt(allocator, cp.can_delete);
    return .{
        .pattern = pat,
        .can_get = cg,
        .can_list = cl,
        .can_create = cc,
        .can_update = cu,
        .can_delete = cd,
    };
}

/// Returns true if `key` is an internal Raft log/hard-state/install-marker or node-local
/// operational metadata key stored inside `0x05` that must NOT be captured or overwritten by
/// partition snapshots.
pub fn isRaftInternalKey(allocator: Allocator, key: []const u8) Allocator.Error!bool {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.meta)) return false;
    var pos: usize = 1;
    const pid = storage_codec.decodeBytes(key, &pos, allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    allocator.free(pid);
    const meta_name = storage_codec.decodeBytes(key, &pos, allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer allocator.free(meta_name);
    return raft_log.isRaftInternalMetaKey(meta_name) or
        std.mem.eql(u8, meta_name, snap_installing_meta_key) or
        std.mem.startsWith(u8, meta_name, PartitionEngine.rev_ts_meta_prefix);
}

pub fn encodeSnapInstallingMarkerKey(allocator: Allocator, group_id: []const u8) Allocator.Error![]u8 {
    return storage_codec.encodeMetaKey(allocator, group_id, snap_installing_meta_key);
}

pub fn writeSnapInstallingMarker(
    allocator: Allocator,
    lsm: *LsmEngine,
    group_id: []const u8,
    group_index: u32,
    group_count: u32,
    target_index: u64,
    target_term: u64,
    sync_wal: bool,
) anyerror!void {
    const key = try encodeSnapInstallingMarkerKey(allocator, group_id);
    defer allocator.free(key);
    var val: [24]u8 = undefined;
    std.mem.writeInt(u32, val[0..4], group_index, .little);
    std.mem.writeInt(u32, val[4..8], group_count, .little);
    std.mem.writeInt(u64, val[8..16], target_index, .little);
    std.mem.writeInt(u64, val[16..24], target_term, .little);
    var wb = WriteBatch.init(allocator);
    defer wb.deinit();
    try wb.put(key, &val);
    _ = try lsm.applyWriteBatch(&wb, sync_wal);
}

pub fn hasIncompleteSnapshotInstall(
    allocator: Allocator,
    lsm: *const LsmEngine,
    group_id: []const u8,
) anyerror!bool {
    const key = try encodeSnapInstallingMarkerKey(allocator, group_id);
    defer allocator.free(key);
    const raw = (try lsm.getWithAllocator(allocator, key, null)) orelse return false;
    allocator.free(raw);
    return true;
}

/// Pre-open startup recovery check: runs BEFORE `RaftLog.open(...)` so even a 2nd or 3rd
/// crash mid-cleanup can NEVER trigger `CorruptRaftState` on reboot!
/// If `__raft_snap_installing__` is present in `0x05`:
///   1. Reads persisted `HardState` directly from LSM to preserve `current_term` & `voted_for`.
///   2. Wipes all partially installed scoped keys for `(group_index, group_count)` in WAL-safe batches.
///   3. Scans raw Raft log keys for `group_id` and deletes them in **reverse order** (highest index down)
///      so any mid-cleanup crash always leaves a contiguous prefix (and pre-open recovery tolerates gaps too).
///   4. Persists the clean reset `HardState` (`applied=0`, `snap=0`) BEFORE clearing the marker.
///   5. Clears the `__raft_snap_installing__` marker atomically.
/// Returns `true` if recovery ran.
pub fn recoverIncompleteSnapshotInstallPreOpen(
    allocator: Allocator,
    pe: *PartitionEngine,
    group_id: []const u8,
    group_index: u32,
    group_count: u32,
    sync_wal: bool,
) anyerror!bool {
    if (!try hasIncompleteSnapshotInstall(allocator, pe.lsm, group_id)) {
        return false;
    }

    const eff_count: u32 = if (group_count == 0) 1 else group_count;
    const max_wal_frame: usize = @intCast(pe.lsm.wal.config.max_frame_bytes);
    const max_batch_bytes: usize = @max(@as(usize, 64 * 1024), max_wal_frame / 4);

    // Preserve current_term & voted_for directly from persisted HardState before wiping log entries.
    var preserved_term: u64 = 0;
    var preserved_voted_for: ?u32 = null;
    const hs_key = try storage_codec.encodeMetaKey(allocator, group_id, raft_log.hard_state_meta_key);
    defer allocator.free(hs_key);
    if (try pe.lsm.getWithAllocator(allocator, hs_key, null)) |raw_hs| {
        defer allocator.free(raw_hs);
        const hs = try raft_log.HardState.decode(raw_hs);
        preserved_term = hs.current_term;
        preserved_voted_for = hs.voted_for;
    }

    var wb = WriteBatch.init(allocator);
    defer wb.deinit();
    var batch_bytes: usize = 0;

    // 1. Clear all partial scoped database keys in [0x01, 0x06)
    const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
    const end_key = [_]u8{0x06};
    {
        var it = try pe.lsm.iterator(&start_key, &end_key, null);
        defer it.deinit();
        while (try it.next()) |existing| {
            if (try isRaftInternalKey(allocator, existing.key)) continue;
            if (!try keyBelongsToGroup(allocator, existing.key, group_index, eff_count)) continue;
            try wb.delete(existing.key);
            batch_bytes += 9 + existing.key.len;
            if (batch_bytes >= max_batch_bytes) {
                _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
                wb.clear();
                batch_bytes = 0;
            }
        }
    }
    if (wb.entries.items.len > 0) {
        _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
        wb.clear();
        batch_bytes = 0;
    }

    // 2. Collect all raw Raft log keys for this group and delete them in REVERSE order
    //    (highest index down) so even a crash mid-log-cleanup never introduces a prefix gap.
    var log_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (log_keys.items) |k| allocator.free(k);
        log_keys.deinit(allocator);
    }
    {
        const log_start = try raft_log.encodeLogRangeStart(allocator, group_id);
        defer allocator.free(log_start);
        const log_end = try raft_log.encodeLogRangeEnd(allocator, group_id);
        defer allocator.free(log_end);
        var lit = try pe.lsm.iterator(log_start, log_end, null);
        defer lit.deinit();
        while (try lit.next()) |kv| {
            try log_keys.append(allocator, try allocator.dupe(u8, kv.key));
        }
    }

    var rev_i: usize = log_keys.items.len;
    while (rev_i > 0) {
        rev_i -= 1;
        const lk = log_keys.items[rev_i];
        try wb.delete(lk);
        batch_bytes += 9 + lk.len;
        if (batch_bytes >= max_batch_bytes) {
            _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
            wb.clear();
            batch_bytes = 0;
        }
    }
    if (wb.entries.items.len > 0) {
        _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
        wb.clear();
        batch_bytes = 0;
    }

    // 3. Persist the clean reset HardState (preserving current_term & voted_for) BEFORE clearing
    //    the `__raft_snap_installing__` marker so a crash between step 3 and step 4 still boots cleanly.
    const next_hs = raft_log.HardState{
        .current_term = preserved_term,
        .voted_for = preserved_voted_for,
        .raft_applied_index = 0,
        .snapshot_index = 0,
        .snapshot_term = 0,
    };
    const hs_enc = next_hs.encode();
    try wb.put(hs_key, &hs_enc);

    const app_key = try storage_codec.encodeMetaKey(allocator, group_id, raft_log.applied_index_meta_key);
    defer allocator.free(app_key);
    var zero_buf: [8]u8 = @splat(0);
    try wb.put(app_key, &zero_buf);
    _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
    wb.clear();

    // 4. Finally remove `__raft_snap_installing__` marker once clean HardState is durable.
    const marker_key = try encodeSnapInstallingMarkerKey(allocator, group_id);
    defer allocator.free(marker_key);
    try wb.delete(marker_key);
    _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);

    pe.resetBuiltInFulltext();
    try pe.loadPersistedSchemas();
    return true;
}

/// Startup recovery check: if `__raft_snap_installing__` is present in `0x05`, runs
/// multi-crash-idempotent recovery and reloads `raft_log_ptr`. Returns `true` if recovery ran.
pub fn recoverIncompleteSnapshotInstall(
    allocator: Allocator,
    pe: *PartitionEngine,
    raft_log_ptr: *raft_log.RaftLog,
    group_index: u32,
    group_count: u32,
    sync_wal: bool,
) anyerror!bool {
    const recovered = try recoverIncompleteSnapshotInstallPreOpen(
        allocator,
        pe,
        raft_log_ptr.group_id,
        group_index,
        group_count,
        sync_wal,
    );
    if (!recovered) return false;
    try raft_log_ptr.reload();
    return true;
}

/// Determines whether an LSM key in families `0x01..0x05` belongs to Raft shard `group_index`
/// out of `group_count`.
/// - When `group_count <= 1`, all non-Raft-internal keys belong to group 0.
/// - When `group_count > 1`, global catalog keys (`__catalog__`, `__*`) belong strictly to group 0,
///   while user partition keys belong strictly to `fnv1a64(partition_id) % group_count`.
pub fn keyBelongsToGroup(
    allocator: Allocator,
    key: []const u8,
    group_index: u32,
    group_count: u32,
) Allocator.Error!bool {
    if (group_count <= 1) return true;
    if (key.len < 2) return group_index == 0;
    var pos: usize = 1;
    const pid = storage_codec.decodeBytes(key, &pos, allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return group_index == 0,
    };
    defer allocator.free(pid);
    if (std.mem.startsWith(u8, pid, "__")) {
        return group_index == 0;
    }
    const owner: u32 = @intCast(model.fnv1a64(pid) % group_count);
    return owner == group_index;
}

/// Captures a consistent MVCC snapshot across families `0x01..0x05` (excluding internal Raft log/hard state)
/// along with `database_epoch`, `security_version`, and `MembershipStore` entries.
pub fn captureSnapshot(
    allocator: Allocator,
    pe: *PartitionEngine,
    membership_store: ?*const MembershipStore,
    snapshot_index: u64,
    snapshot_term: u64,
) anyerror!RaftSnapshot {
    return captureSnapshotScoped(allocator, pe, membership_store, snapshot_index, snapshot_term, 0, 1);
}

/// Captures a Multi-Raft group-scoped MVCC snapshot: only includes keys owned by `(group_index, group_count)`
/// and includes global catalogs (members, policies, indexes, boundaries) strictly on group 0.
pub fn captureSnapshotScoped(
    allocator: Allocator,
    pe: *PartitionEngine,
    membership_store: ?*const MembershipStore,
    snapshot_index: u64,
    snapshot_term: u64,
    group_index: u32,
    group_count: u32,
) anyerror!RaftSnapshot {
    const snap = try pe.openSnapshot();
    defer pe.releaseSnapshot(snap);

    const eff_count: u32 = if (group_count == 0) 1 else group_count;
    const is_catalog_group = (eff_count <= 1 or group_index == 0);

    const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
    const end_key = [_]u8{0x06};

    var it = try pe.lsm.iterator(&start_key, &end_key, snap.seq);
    defer it.deinit();

    var kvs: std.ArrayList(SnapshotKv) = .empty;
    errdefer {
        for (kvs.items) |kv| kv.deinit(allocator);
        kvs.deinit(allocator);
    }

    while (try it.next()) |kv| {
        if (try isRaftInternalKey(allocator, kv.key)) continue;
        if (!try keyBelongsToGroup(allocator, kv.key, group_index, eff_count)) continue;
        const k = try allocator.dupe(u8, kv.key);
        errdefer allocator.free(k);
        const v = try allocator.dupe(u8, kv.value);
        try kvs.append(allocator, .{ .key = k, .value = v });
    }

    var members: std.ArrayList(SnapshotMember) = .empty;
    errdefer {
        for (members.items) |m| m.deinit(allocator);
        members.deinit(allocator);
    }

    if (is_catalog_group) {
        if (membership_store) |ms| {
            var mit = ms.entries.valueIterator();
            while (mit.next()) |entry| {
                const org = try allocator.dupe(u8, entry.key.org_id);
                errdefer allocator.free(org);
                const uid = try allocator.dupe(u8, entry.key.uid);
                errdefer allocator.free(uid);
                const role = try allocator.dupe(u8, entry.role);
                try members.append(allocator, .{
                    .org_id = org,
                    .uid = uid,
                    .role = role,
                });
            }
            // Sort deterministically by (org_id, uid) for byte-identical snapshot parity across replicas
            std.mem.sort(SnapshotMember, members.items, {}, struct {
                fn lessThan(_: void, a: SnapshotMember, b: SnapshotMember) bool {
                    const ord = std.mem.order(u8, a.org_id, b.org_id);
                    if (ord != .eq) return ord == .lt;
                    return std.mem.order(u8, a.uid, b.uid) == .lt;
                }
            }.lessThan);
        }
    }

    var policies: std.ArrayList(SnapshotPolicy) = .empty;
    errdefer {
        for (policies.items) |p| p.deinit(allocator);
        policies.deinit(allocator);
    }
    if (is_catalog_group) {
        for (pe.rls.policies.items) |cp| {
            try policies.append(allocator, try compiledPolicyToSnapshotPolicy(allocator, cp));
        }
        std.mem.sort(SnapshotPolicy, policies.items, {}, struct {
            fn lessThan(_: void, a: SnapshotPolicy, b: SnapshotPolicy) bool {
                return std.mem.order(u8, a.pattern, b.pattern) == .lt;
            }
        }.lessThan);
    }

    var indexes: std.ArrayList(SnapshotIndex) = .empty;
    errdefer {
        for (indexes.items) |idx| idx.deinit(allocator);
        indexes.deinit(allocator);
    }
    if (is_catalog_group) {
        const raw_indexes = try pe.index_mgr.listIndexesAlloc(allocator);
        defer allocator.free(raw_indexes);
        for (raw_indexes) |def| {
            try indexes.append(allocator, try SnapshotIndex.fromDef(allocator, def));
        }
        std.mem.sort(SnapshotIndex, indexes.items, {}, struct {
            fn lessThan(_: void, a: SnapshotIndex, b: SnapshotIndex) bool {
                return a.id < b.id;
            }
        }.lessThan);
    }

    var boundaries: std.ArrayList(SnapshotBoundary) = .empty;
    errdefer {
        for (boundaries.items) |b| b.deinit(allocator);
        boundaries.deinit(allocator);
    }
    if (is_catalog_group) {
        for (pe.boundaries.rules.items) |rule| {
            const pat = try allocator.dupe(u8, rule.pattern);
            errdefer allocator.free(pat);
            const psrc = try allocator.dupe(u8, rule.partition_source);
            errdefer allocator.free(psrc);
            const bvar = if (rule.bucket_var) |bv| try allocator.dupe(u8, bv) else null;
            try boundaries.append(allocator, .{
                .pattern = pat,
                .partition_source = psrc,
                .partition_is_literal = rule.partition_is_literal,
                .bucket_var = bvar,
                .bucket_count = rule.bucket_count,
            });
        }
        std.mem.sort(SnapshotBoundary, boundaries.items, {}, struct {
            fn lessThan(_: void, a: SnapshotBoundary, b: SnapshotBoundary) bool {
                return std.mem.order(u8, a.pattern, b.pattern) == .lt;
            }
        }.lessThan);
    }

    return .{
        .snapshot_index = snapshot_index,
        .snapshot_term = snapshot_term,
        .database_epoch = pe.databaseEpoch(),
        .security_version = pe.currentSecurityVersion(),
        .kvs = try kvs.toOwnedSlice(allocator),
        .members = try members.toOwnedSlice(allocator),
        .policies = try policies.toOwnedSlice(allocator),
        .indexes = try indexes.toOwnedSlice(allocator),
        .boundaries = try boundaries.toOwnedSlice(allocator),
        .group_index = group_index,
        .group_count = eff_count,
    };
}

/// Atomically installs a `RaftSnapshot` into `PartitionEngine` (`LsmEngine` families `0x01..0x05`,
/// `database_epoch`, `SecurityVersionTracker`, `MembershipStore`, `IndexManager`, and optionally `RlsEngine`),
/// preserving Raft's own `raft_hard_state`, `raft_applied_index`, and `raft_log:*` keys.
pub fn installSnapshot(
    allocator: Allocator,
    pe: *PartitionEngine,
    membership_store: ?*MembershipStore,
    security_tracker: ?*SecurityVersionTracker,
    snap: *const RaftSnapshot,
    sync_wal: bool,
) anyerror!void {
    return installSnapshotWithRls(allocator, pe, null, membership_store, security_tracker, snap, sync_wal);
}

pub fn installSnapshotWithRls(
    allocator: Allocator,
    pe: *PartitionEngine,
    rls_engine: ?*RlsEngine,
    membership_store: ?*MembershipStore,
    security_tracker: ?*SecurityVersionTracker,
    snap: *const RaftSnapshot,
    sync_wal: bool,
) anyerror!void {
    return installSnapshotScopedAtomic(
        allocator,
        pe,
        rls_engine,
        membership_store,
        security_tracker,
        null,
        null,
        snap,
        sync_wal,
        0,
        1,
    );
}

/// Atomically installs a group-scoped `RaftSnapshot` together with `RaftLog.stageCompactUpTo`
/// in a SINGLE LSM `WriteBatch` (single WAL frame + CRC32C), guaranteeing crash atomicity between
/// data restoration and `HardState`/`raft_applied_index` advancement, while never modifying or deleting
/// keys belonging to other Multi-Raft groups.
pub fn installSnapshotScopedAtomic(
    allocator: Allocator,
    pe: *PartitionEngine,
    rls_engine: ?*RlsEngine,
    membership_store: ?*MembershipStore,
    security_tracker: ?*SecurityVersionTracker,
    boundaries_mut: ?*model.BoundaryRegistry,
    raft_log_opt: ?*raft_log.RaftLog,
    snap: *const RaftSnapshot,
    sync_wal: bool,
    group_index: u32,
    group_count: u32,
) anyerror!void {
    const eff_count: u32 = if (group_count == 0) 1 else group_count;
    const is_catalog_group = (eff_count <= 1 or group_index == 0);
    const marker_group_id: []const u8 = if (raft_log_opt) |rl| rl.group_id else "__raft__";

    // Build lookup set of incoming keys belonging to THIS group only
    var incoming_keys: std.StringHashMapUnmanaged(void) = .empty;
    defer incoming_keys.deinit(allocator);
    for (snap.kvs) |kv| {
        if (!try keyBelongsToGroup(allocator, kv.key, group_index, eff_count)) continue;
        try incoming_keys.put(allocator, kv.key, {});
    }

    var wb = WriteBatch.init(allocator);
    defer wb.deinit();

    // Bound individual intermediate WriteBatches well below WAL `max_frame_bytes` so
    // large streamed snapshots (>32 MiB / >64 MiB) never trip `error.FrameTooLarge`.
    // Small snapshots (<= max_batch_bytes) commit in ONE single atomic WriteBatch alongside
    // `stageCompactUpTo` + `HardState`.
    // Whenever intermediate commits are required, a durable `__raft_snap_installing__` marker
    // is written BEFORE the first intermediate batch and deleted atomically inside the FINAL batch.
    const max_wal_frame: usize = @intCast(pe.lsm.wal.config.max_frame_bytes);
    const max_batch_bytes: usize = @max(@as(usize, 64 * 1024), max_wal_frame / 4);
    var batch_bytes: usize = 0;
    var marker_written = false;

    // 1. Delete ONLY existing database keys in [0x01, 0x06) that belong to THIS Raft group
    //    and are absent from the snapshot (preserving internal Raft keys AND all other groups' keys!).
    const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
    const end_key = [_]u8{0x06};
    {
        var it = try pe.lsm.iterator(&start_key, &end_key, null);
        defer it.deinit();

        while (try it.next()) |existing| {
            if (try isRaftInternalKey(allocator, existing.key)) continue;
            if (!try keyBelongsToGroup(allocator, existing.key, group_index, eff_count)) continue;
            if (!incoming_keys.contains(existing.key)) {
                try wb.delete(existing.key);
                batch_bytes += 9 + existing.key.len;
                if (batch_bytes >= max_batch_bytes) {
                    if (!marker_written) {
                        try writeSnapInstallingMarker(
                            allocator,
                            pe.lsm,
                            marker_group_id,
                            group_index,
                            eff_count,
                            snap.snapshot_index,
                            snap.snapshot_term,
                            sync_wal,
                        );
                        marker_written = true;
                    }
                    _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
                    wb.clear();
                    batch_bytes = 0;
                }
            }
        }
    }

    // 2. Write all snapshot KV pairs owned by THIS group
    for (snap.kvs) |kv| {
        if (!try keyBelongsToGroup(allocator, kv.key, group_index, eff_count)) continue;
        const entry_sz = 9 + kv.key.len + kv.value.len;
        if (batch_bytes > 0 and batch_bytes + entry_sz >= max_batch_bytes) {
            if (!marker_written) {
                try writeSnapInstallingMarker(
                    allocator,
                    pe.lsm,
                    marker_group_id,
                    group_index,
                    eff_count,
                    snap.snapshot_index,
                    snap.snapshot_term,
                    sync_wal,
                );
                marker_written = true;
            }
            _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
            wb.clear();
            batch_bytes = 0;
        }
        try wb.put(kv.key, kv.value);
        batch_bytes += entry_sz;
    }

    // 3. Stage RaftLog compaction + HardState + applied_index + marker deletion into the final atomic WriteBatch
    const staged_compact: raft_log.RaftLog.StagedCompaction = if (raft_log_opt) |rl|
        try rl.stageCompactUpTo(&wb, snap.snapshot_index, snap.snapshot_term)
    else
        .{ .active = false };
    if (marker_written) {
        const marker_key = try encodeSnapInstallingMarkerKey(allocator, marker_group_id);
        defer allocator.free(marker_key);
        try wb.delete(marker_key);
    }

    // Final atomic WAL frame commits remaining snapshot data + Raft HardState/applied_index + clears marker!
    _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);

    if (raft_log_opt) |rl| {
        rl.commitStagedCompaction(staged_compact);
    }

    pe.resetBuiltInFulltext();

    // 4. Only the catalog group (group 0, or single-group mode) restores global metadata/catalogs
    if (!is_catalog_group) return;

    try applyCatalogMetadataFromParts(
        allocator,
        pe,
        rls_engine,
        membership_store,
        security_tracker,
        boundaries_mut,
        snap.database_epoch,
        snap.security_version,
        snap.members,
        snap.policies,
        snap.indexes,
        snap.boundaries,
    );
}

fn installSnapshotFromReaderScopedAtomic(
    allocator: Allocator,
    reader: *StagingReader,
    pe: *PartitionEngine,
    rls_engine: ?*RlsEngine,
    membership_store: ?*MembershipStore,
    security_tracker: ?*SecurityVersionTracker,
    boundaries_mut: ?*model.BoundaryRegistry,
    raft_log_opt: ?*raft_log.RaftLog,
    sync_wal: bool,
    group_index: u32,
    group_count: u32,
) anyerror!SnapshotStagingReceiver.StreamInstallSummary {
    const hdr = try readSnapshotHeader(reader);
    const eff_count: u32 = if (group_count == 0) 1 else group_count;
    const is_catalog_group = (eff_count <= 1 or group_index == 0);
    const marker_group_id: []const u8 = if (raft_log_opt) |rl| rl.group_id else "__raft__";

    // Write durable crash-recovery marker BEFORE modifying any database keys in streaming mode.
    try writeSnapInstallingMarker(
        allocator,
        pe.lsm,
        marker_group_id,
        group_index,
        eff_count,
        hdr.snapshot_index,
        hdr.snapshot_term,
        sync_wal,
    );

    const max_wal_frame: usize = @intCast(pe.lsm.wal.config.max_frame_bytes);
    const max_batch_bytes: usize = @max(@as(usize, 64 * 1024), max_wal_frame / 4);
    var wb = WriteBatch.init(allocator);
    defer wb.deinit();
    var batch_bytes: usize = 0;

    // 1. Delete existing scoped keys in [0x01, 0x06) for THIS group only in bounded batches
    const start_key = [_]u8{@backingInt(storage_codec.KeyFamily.record)};
    const end_key = [_]u8{0x06};
    {
        var it = try pe.lsm.iterator(&start_key, &end_key, null);
        defer it.deinit();
        while (try it.next()) |existing| {
            if (try isRaftInternalKey(allocator, existing.key)) continue;
            if (!try keyBelongsToGroup(allocator, existing.key, group_index, eff_count)) continue;
            try wb.delete(existing.key);
            batch_bytes += 9 + existing.key.len;
            if (batch_bytes >= max_batch_bytes) {
                _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
                wb.clear();
                batch_bytes = 0;
            }
        }
    }

    // 2. Stream KV entries one-by-one from the bounded 64 KiB reader into WAL-safe batches
    for (0..hdr.kv_count) |_| {
        const k = try reader.readBytesAlloc(allocator);
        defer allocator.free(k);
        const v = try reader.readBytesAlloc(allocator);
        defer allocator.free(v);

        if (!try keyBelongsToGroup(allocator, k, group_index, eff_count)) continue;
        const entry_sz = 9 + k.len + v.len;
        if (batch_bytes > 0 and batch_bytes + entry_sz >= max_batch_bytes) {
            _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
            wb.clear();
            batch_bytes = 0;
        }
        try wb.put(k, v);
        batch_bytes += entry_sz;
    }

    // 3. Read catalog tail (members, policies, indexes, boundaries) before final atomic commit
    const tail = try readSnapshotTail(allocator, reader, hdr.ver);
    defer tail.deinit(allocator);

    // 4. Final atomic WAL commit: remaining KVs + RaftLog compaction + HardState + delete marker
    const staged_compact: raft_log.RaftLog.StagedCompaction = if (raft_log_opt) |rl|
        try rl.stageCompactUpTo(&wb, hdr.snapshot_index, hdr.snapshot_term)
    else
        .{ .active = false };
    const marker_key = try encodeSnapInstallingMarkerKey(allocator, marker_group_id);
    defer allocator.free(marker_key);
    try wb.delete(marker_key);

    _ = try pe.lsm.applyWriteBatch(&wb, sync_wal);
    if (raft_log_opt) |rl| {
        rl.commitStagedCompaction(staged_compact);
    }

    pe.resetBuiltInFulltext();

    if (is_catalog_group) {
        try applyCatalogMetadataFromParts(
            allocator,
            pe,
            rls_engine,
            membership_store,
            security_tracker,
            boundaries_mut,
            hdr.database_epoch,
            hdr.security_version,
            tail.members,
            tail.policies,
            tail.indexes,
            tail.boundaries,
        );
    }

    return .{
        .snapshot_index = hdr.snapshot_index,
        .snapshot_term = hdr.snapshot_term,
        .database_epoch = hdr.database_epoch,
        .security_version = hdr.security_version,
    };
}

fn applyCatalogMetadataFromParts(
    allocator: Allocator,
    pe: *PartitionEngine,
    rls_engine: ?*RlsEngine,
    membership_store: ?*MembershipStore,
    security_tracker: ?*SecurityVersionTracker,
    boundaries_mut: ?*model.BoundaryRegistry,
    database_epoch: u64,
    security_version: u64,
    members: []const SnapshotMember,
    policies: []const SnapshotPolicy,
    indexes: []const SnapshotIndex,
    boundaries: []const SnapshotBoundary,
) anyerror!void {
    try pe.lsm.setDatabaseEpoch(database_epoch);

    if (membership_store) |ms| {
        var mit = ms.entries.valueIterator();
        while (mit.next()) |entry| {
            ms.allocator.free(entry.key.org_id);
            ms.allocator.free(entry.key.uid);
            ms.allocator.free(entry.role);
        }
        ms.entries.clearRetainingCapacity();

        for (members) |m| {
            _ = try ms.grantMembership(m.org_id, m.uid, m.role);
        }
        const drained = try ms.drainEvents(allocator);
        for (drained) |ev| ev.deinit(allocator);
        allocator.free(drained);
    }

    if (security_tracker) |st| {
        st.setVersion(security_version);
    }

    if (rls_engine) |rls| {
        for (rls.policies.items) |p| p.deinit(rls.allocator);
        rls.policies.clearRetainingCapacity();
        for (policies) |sp| {
            try rls.registerPolicy(sp.asRawPolicy());
        }
    }

    while (pe.index_mgr.indexes.items.len > 0) {
        _ = pe.index_mgr.removeIndex(pe.index_mgr.indexes.items[0].id);
    }
    for (indexes) |si| {
        pe.index_mgr.addIndex(si.asIndexDef()) catch |err| switch (err) {
            error.InvalidIndexDef => {
                std.log.warn("skipping invalid legacy snapshot index id={d} name='{s}' kind={s}", .{
                    si.id,
                    si.name,
                    @tagName(si.kind),
                });
            },
            else => return err,
        };
    }

    if (boundaries_mut) |breg| {
        // Clear stale in-memory boundary rules before restoring snapshot boundaries
        // so boundaries deleted before the snapshot do not linger until restart.
        for (breg.rules.items) |r| r.deinit(breg.allocator);
        breg.rules.clearRetainingCapacity();
        for (boundaries) |sb| {
            try breg.addOrReplaceRule(
                sb.pattern,
                sb.partition_source,
                sb.partition_is_literal,
                sb.bucket_var,
                sb.bucket_count,
            );
        }
    }

    // Reload all persisted SchemaRegistry rules and schema_version from 0x05 catalog
    try pe.loadPersistedSchemas();

    // Reload per-partition index states from 0x05 meta keys
    var reloaded_pids: std.StringHashMapUnmanaged(void) = .empty;
    defer {
        var rit = reloaded_pids.keyIterator();
        while (rit.next()) |k| allocator.free(k.*);
        reloaded_pids.deinit(allocator);
    }
    const meta_start = [_]u8{@backingInt(storage_codec.KeyFamily.meta)};
    const meta_end = [_]u8{0x06};
    var mit = try pe.lsm.iterator(&meta_start, &meta_end, null);
    defer mit.deinit();
    while (try mit.next()) |kv| {
        if (kv.key.len == 0 or kv.key[0] != @backingInt(storage_codec.KeyFamily.meta)) continue;
        var pos: usize = 1;
        const pid = storage_codec.decodeBytes(kv.key, &pos, allocator) catch continue;
        if (!reloaded_pids.contains(pid)) {
            try reloaded_pids.put(allocator, pid, {});
            try pe.index_mgr.loadIndexStates(pe.lsm, pid, null);
        } else {
            allocator.free(pid);
        }
    }

    if (pe.auto_fulltext_enabled and pe.fulltext_index == null and pe.hasActiveFulltextDef()) {
        _ = try pe.backfillBuiltInFulltextAllPartitions();
    }
    if (pe.auto_vector_enabled and pe.vector_index == null and pe.hasActiveVectorDef()) {
        _ = try pe.backfillBuiltInVectorAllPartitions();
    }
}

test "RaftSnapshot captures and installs 0x01..0x05 preserving ChangeJournal, Receipts, gc_floor, security_version" {
    const testing = std.testing;

    var rng = io_mod.Rng.init(42);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    // Node 1 (Leader)
    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "n1", .{});
    defer lsm1.close();
    var b1 = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b1.deinit();
    var s1 = model.SchemaRegistry.init(testing.allocator);
    defer s1.deinit();
    var t1 = SecurityVersionTracker.init(1);
    var ms1 = MembershipStore.init(testing.allocator, &t1);
    defer ms1.deinit();
    _ = try ms1.grantMembership("acme", "alice", "editor");
    var rls1 = security.RlsEngine.init(testing.allocator);
    defer rls1.deinit();
    try rls1.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && record.public == true",
        .can_list = "isMember($orgId)",
        .can_create = "isMember($orgId, ['admin', 'editor'])",
    });
    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &b1, &s1, &rls1, ms1.lookup(), &t1, .{}, clock.clock());
    defer pe1.deinit();
    try pe1.index_mgr.addIndex(.{
        .id = 1,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .ready,
    });

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 77 } },
        .{ .key = "public", .value = .{ .boolean = true } },
    });
    defer doc.deinit(testing.allocator);

    (try pe1.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = doc,
    }, null)).deinit(testing.allocator);
    (try pe1.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p2"),
        .payload = doc,
    }, null)).deinit(testing.allocator);
    try pe1.advanceGcFloor("acme", 1);

    const snap = try captureSnapshot(testing.allocator, &pe1, &ms1, 10, 2);
    defer snap.deinit(testing.allocator);
    const encoded = try snap.encode(testing.allocator);
    defer testing.allocator.free(encoded);

    // Node 2 (Lagging follower with stale record that must be replaced)
    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "n2", .{});
    defer lsm2.close();
    var b2 = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b2.deinit();
    var s2 = model.SchemaRegistry.init(testing.allocator);
    defer s2.deinit();
    var t2 = SecurityVersionTracker.init(1);
    var ms2 = MembershipStore.init(testing.allocator, &t2);
    defer ms2.deinit();
    var rls2 = security.RlsEngine.init(testing.allocator);
    defer rls2.deinit();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &b2, &s2, &rls2, ms2.lookup(), &t2, .{}, clock.clock());
    defer pe2.deinit();

    // Write Raft internal state on Node 2 and verify installSnapshot preserves it!
    var log2 = try raft_log.RaftLog.open(testing.allocator, &lsm2, "__raft__", true);
    defer log2.deinit();
    try log2.setHardState(5, 2);

    // Stale record on Node 2
    (try pe2.mutate(.{
        .client_id = "stale",
        .mutation_id = "m-stale",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/stale"),
        .payload = doc,
    }, null)).deinit(testing.allocator);

    const decoded = try RaftSnapshot.decode(testing.allocator, encoded);
    defer decoded.deinit(testing.allocator);
    try installSnapshotWithRls(testing.allocator, &pe2, &rls2, &ms2, &t2, &decoded, true);

    // Verify stale record gone, p1 present, receipt idempotency preserved, ChangeJournal preserved, security_version restored
    try testing.expectEqual(model.Value.absent, try pe2.get(try model.Path.parse("/orgs/acme/posts/stale"), null, null));
    const p1_likes = try pe2.get(try model.Path.parse("/orgs/acme/posts/p1/likes"), null, null);
    defer p1_likes.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 77), p1_likes.int64);
    try testing.expectEqual(@as(u64, 2), t2.currentVersion());
    try testing.expect(ms2.hasMembership("acme", "alice"));
    try testing.expectEqual(@as(u64, 1), try pe2.gcFloorRevision("acme", null));
    // Verify RLS policy and IndexDef were transferred
    try testing.expect(rls2.findPolicyForPath(try model.Path.parse("/orgs/acme/posts/p1")) != null);
    try testing.expect(pe2.index_mgr.getIndex(1) != null);
    try testing.expectEqualStrings("posts_likes", pe2.index_mgr.getIndex(1).?.name);

    // Idempotency receipt m2 (rev=2 > gc_floor=1) still hits without re-executing,
    // while m1 (rev=1 <= gc_floor=1) is logically expired.
    const dup = try pe2.mutate(.{
        .client_id = "c1",
        .mutation_id = "m2",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p2"),
        .payload = doc,
    }, null);
    defer dup.deinit(testing.allocator);
    try testing.expect(dup == .ok);
    try testing.expectEqual(@as(u64, 2), dup.ok.revision);

    const exp_m1 = try pe2.mutate(.{
        .client_id = "c1",
        .mutation_id = "m1",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/p1"),
        .payload = doc,
    }, null);
    defer exp_m1.deinit(testing.allocator);
    try testing.expect(exp_m1 == .err);
    try testing.expectEqual(model.ErrorCode.receipt_expired, exp_m1.err);

    // Node 2's Raft HardState was NOT clobbered
    try log2.reload();
    try testing.expectEqual(@as(u64, 5), log2.currentTerm());
    try testing.expectEqual(@as(?u32, 2), log2.votedFor());
}

test "Streamed RaftSnapshot multi-chunk transfer (>chunk_size), per-chunk CRC32C rejection, and staging file cleanup" {
    const testing = std.testing;

    var rng = io_mod.Rng.init(2026);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    // 1. Build a multi-chunk snapshot (~220 KiB) using 64 KiB chunks (4 chunks)
    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "stream_src", .{});
    defer lsm1.close();
    var b1 = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b1.deinit();
    var s1 = model.SchemaRegistry.init(testing.allocator);
    defer s1.deinit();
    var t1 = SecurityVersionTracker.init(1);
    var ms1 = MembershipStore.init(testing.allocator, &t1);
    defer ms1.deinit();
    var rls1 = security.RlsEngine.init(testing.allocator);
    defer rls1.deinit();
    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &b1, &s1, &rls1, ms1.lookup(), &t1, .{}, clock.clock());
    defer pe1.deinit();

    // Seed ~200 KiB of records across 50 documents
    var big_val_buf: [4096]u8 = undefined;
    @memset(&big_val_buf, 'Z');
    for (0..50) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/blobs/b{d:0>3}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "blob-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "data", .value = .{ .string = &big_val_buf } },
            .{ .key = "idx", .value = .{ .int64 = @intCast(i) } },
        });
        defer doc.deinit(testing.allocator);
        (try pe1.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try model.Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    const snap = try captureSnapshot(testing.allocator, &pe1, &ms1, 50, 3);
    defer snap.deinit(testing.allocator);
    const encoded = try snap.encode(testing.allocator);
    try testing.expect(encoded.len > 64 * 1024 * 3); // strictly > 3 chunks of 64 KiB

    // Sender stages to disk via StorageIO when > chunk_size
    const chunk_size: usize = 64 * 1024;
    var sender = try SnapshotChunkSender.initAutoStaged(
        testing.allocator,
        sim1.storageIO(),
        "stream_src",
        "__raft__",
        9001,
        encoded,
        chunk_size,
    );
    defer sender.deinit(testing.allocator);
    try testing.expect(sender.total_chunks >= 4);
    try testing.expect(sender.backing == .storage_file);

    // 2. Receiver streams chunks to disk via StorageIO staging temp file (max_bytes = 0 => unlimited!)
    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "stream_dst", .{});
    defer lsm2.close();
    var b2 = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b2.deinit();
    var s2 = model.SchemaRegistry.init(testing.allocator);
    defer s2.deinit();
    var t2 = SecurityVersionTracker.init(1);
    var ms2 = MembershipStore.init(testing.allocator, &t2);
    defer ms2.deinit();
    var rls2 = security.RlsEngine.init(testing.allocator);
    defer rls2.deinit();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &b2, &s2, &rls2, ms2.lookup(), &t2, .{}, clock.clock());
    defer pe2.deinit();

    var recv = try SnapshotStagingReceiver.init(
        testing.allocator,
        50,
        3,
        sender.snapshot_id,
        sender.total_bytes,
        sender.total_chunks,
        0, // unlimited (no 64 MiB cap)
        clock.clock().nowNs(),
        sim2.storageIO(),
        "stream_dst",
        "__raft__",
    );
    defer recv.deinit();
    const staging_path_copy = try testing.allocator.dupe(u8, recv.staging_path.?);
    defer testing.allocator.free(staging_path_copy);

    var off: u64 = 0;
    var chunks_transferred: u32 = 0;
    while (off < sender.total_bytes) {
        const owned = try sender.readChunkAtOffset(testing.allocator, off);
        defer owned.deinit(testing.allocator);

        // Wire roundtrip of SnapshotChunk envelope
        const wire_bytes = try owned.chunk.encode(testing.allocator);
        defer testing.allocator.free(wire_bytes);
        try testing.expect(SnapshotChunk.isChunkEnvelope(wire_bytes));

        // Corrupt 1 bit on a copy and verify immediate CRC32C rejection!
        if (chunks_transferred == 1) {
            const bad_wire = try testing.allocator.dupe(u8, wire_bytes);
            defer testing.allocator.free(bad_wire);
            bad_wire[bad_wire.len - 1] ^= 0x40;
            try testing.expectError(error.CorruptSnapshotChunk, SnapshotChunk.decode(bad_wire));

            // Also test corrupted chunk struct passed directly to appendChunk
            var bad_chunk = owned.chunk;
            bad_chunk.chunk_crc32c ^= 0x01;
            try testing.expectError(error.CorruptSnapshotChunk, recv.appendChunk(bad_chunk, clock.clock().nowNs()));
        }

        const decoded_chunk = try SnapshotChunk.decode(wire_bytes);
        const st = try recv.appendChunk(decoded_chunk, clock.clock().nowNs());
        chunks_transferred += 1;

        // Retransmit chunk 0 as an idempotent duplicate and verify it is accepted without corrupting state
        if (chunks_transferred == 1) {
            const dup_st = try recv.appendChunk(decoded_chunk, clock.clock().nowNs());
            try testing.expectEqual(AppendChunkStatus.duplicate, dup_st);
        }

        off = recv.next_offset;
        if (st == .complete) break;
    }
    try testing.expectEqual(sender.total_chunks, chunks_transferred);

    const decoded_snap = try recv.finishDecodeAndCleanup(testing.allocator);
    defer decoded_snap.deinit(testing.allocator);

    // Staging file MUST be cleaned up after finishDecodeAndCleanup!
    try testing.expectError(error.FileNotFound, sim2.storageIO().open(staging_path_copy, .{ .read = true }));

    // Install atomically and verify data fidelity
    try installSnapshotWithRls(testing.allocator, &pe2, &rls2, &ms2, &t2, &decoded_snap, true);
    const v49 = try pe2.get(try model.Path.parse("/orgs/acme/blobs/b049/idx"), null, null);
    defer v49.deinit(testing.allocator);
    try testing.expectEqual(@as(i64, 49), v49.int64);

    // 3. Verify abort() cleans up staging temp file on term change / cancel
    var aborted_recv = try SnapshotStagingReceiver.init(
        testing.allocator,
        51,
        4,
        9002,
        128 * 1024,
        2,
        0,
        clock.clock().nowNs(),
        sim2.storageIO(),
        "stream_dst",
        "__raft__",
    );
    const abort_path = try testing.allocator.dupe(u8, aborted_recv.staging_path.?);
    defer testing.allocator.free(abort_path);
    aborted_recv.abort();
    try testing.expectError(error.FileNotFound, sim2.storageIO().open(abort_path, .{ .read = true }));
}

test "crash-atomic __raft_snap_installing__ recovery and bounded-RAM streaming install" {
    const testing = std.testing;

    var rng = io_mod.Rng.init(4007);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    // Part 1: Simulate crash mid-snapshot-install with `__raft_snap_installing__` marker present on disk
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "c7_crash_rec", .{});
    defer lsm.close();
    var b = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer b.deinit();
    var s = model.SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed a partial record + HardState(term=7, voted_for=2, applied=15, snap=10) + `__raft_snap_installing__`
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "k", .value = .{ .string = "half-installed" } },
    });
    defer doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "m-half",
        .op = .set,
        .path = try model.Path.parse("/orgs/acme/posts/half"),
        .payload = doc,
    }, null)).deinit(testing.allocator);

    var rlog = try raft_log.RaftLog.open(testing.allocator, &lsm, "__raft__", true);
    defer rlog.deinit();
    try rlog.setHardState(7, 2);
    _ = try rlog.appendEntry(7, .noop, &.{});
    try rlog.setAppliedIndex(1);

    try writeSnapInstallingMarker(testing.allocator, &lsm, "__raft__", 0, 1, 50, 7, true);
    try testing.expect(try hasIncompleteSnapshotInstall(testing.allocator, &lsm, "__raft__"));

    // Recovery MUST detect marker, wipe partial keys, preserve term=7/voted_for=2, reset applied_index=0, clear marker!
    const did_recover = try recoverIncompleteSnapshotInstall(testing.allocator, &pe, &rlog, 0, 1, true);
    try testing.expect(did_recover);
    try testing.expect(!try hasIncompleteSnapshotInstall(testing.allocator, &lsm, "__raft__"));
    try testing.expectEqual(@as(u64, 7), rlog.currentTerm());
    try testing.expectEqual(@as(?u32, 2), rlog.votedFor());
    try testing.expectEqual(@as(u64, 0), rlog.appliedIndex());
    try testing.expectEqual(@as(u64, 0), rlog.snapshotIndex());
    try testing.expectEqual(model.Value.absent, try pe.get(try model.Path.parse("/orgs/acme/posts/half"), null, null));

    // Second recovery pass is a clean no-op
    try testing.expect(!try recoverIncompleteSnapshotInstall(testing.allocator, &pe, &rlog, 0, 1, true));

    // Part 2: Streaming install directly from disk staging file via finishInstallScopedAtomicAndCleanup
    var sim_src = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_src.deinit();
    var lsm_src = try LsmEngine.open(testing.allocator, sim_src.storageIO(), clock.clock(), "c7_stream_src", .{});
    defer lsm_src.close();
    var pe_src = try PartitionEngine.init(testing.allocator, &lsm_src, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe_src.deinit();

    // Persist a schema rule + 20 docs on source
    try pe_src.putSchemaRule(.{
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .mode = .strict,
        .fields = &.{.{ .name = "k", .field_type = .string, .required = true }},
    });
    for (0..20) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/s{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "sm-{d}", .{i});
        (try pe_src.mutate(.{ .client_id = "c1", .mutation_id = mstr, .op = .set, .path = try model.Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    const snap = try captureSnapshot(testing.allocator, &pe_src, null, 20, 7);
    defer snap.deinit(testing.allocator);
    const enc = try snap.encode(testing.allocator);
    var sender = try SnapshotChunkSender.initAutoStaged(testing.allocator, sim_src.storageIO(), "c7_stream_src", "__raft__", 4242, enc, 2048);
    defer sender.deinit(testing.allocator);

    var recv = try SnapshotStagingReceiver.init(
        testing.allocator,
        20,
        7,
        sender.snapshot_id,
        sender.total_bytes,
        sender.total_chunks,
        512 * 1024 * 1024,
        clock.clock().nowNs(),
        sim.storageIO(),
        "c7_crash_rec",
        "__raft__",
    );
    defer recv.deinit();

    var off: u64 = 0;
    while (off < sender.total_bytes) {
        const oc = try sender.readChunkAtOffset(testing.allocator, off);
        defer oc.deinit(testing.allocator);
        const st = try recv.appendChunk(oc.chunk, clock.clock().nowNs());
        off = recv.next_offset;
        if (st == .complete) break;
    }

    const summary = try recv.finishInstallScopedAtomicAndCleanup(
        testing.allocator,
        &pe,
        &rls,
        null,
        null,
        null,
        &rlog,
        true,
        0,
        1,
    );
    try testing.expectEqual(@as(u64, 20), summary.snapshot_index);
    try testing.expect(!try hasIncompleteSnapshotInstall(testing.allocator, &lsm, "__raft__"));
    try testing.expectEqual(@as(u64, 20), rlog.snapshotIndex());
    try testing.expect(pe.getSchemaRule("/orgs/$orgId/posts/$postId") != null);
    const s19 = try pe.get(try model.Path.parse("/orgs/acme/posts/s19/k"), null, null);
    defer s19.deinit(testing.allocator);
    try testing.expectEqualStrings("half-installed", s19.string);
}

test "multi-crash mid-cleanup boots without CorruptRaftState and snapshot install clears deleted boundaries" {
    const testing = std.testing;

    var rng = io_mod.Rng.init(4044);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    // Part 1: Simulate a 2nd crash mid-cleanup where prefix log entries 1..3 were already deleted,
    // entries 4..6 remain on disk, and `__raft_snap_installing__` marker is still present!
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    {
        var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "f4_double_crash", .{});
        defer lsm.close();
        var rlog = try raft_log.RaftLog.open(testing.allocator, &lsm, "__raft__", true);
        defer rlog.deinit();
        try rlog.setHardState(9, 3);
        for (0..6) |_| {
            _ = try rlog.appendEntry(9, .noop, &.{});
        }
        try rlog.setAppliedIndex(6);

        // Simulate crash 1 during snapshot install, followed by crash 2 that left a prefix gap (1..3 deleted, 4..6 present)
        try writeSnapInstallingMarker(testing.allocator, &lsm, "__raft__", 0, 1, 99, 9, true);
        var wb = WriteBatch.init(testing.allocator);
        defer wb.deinit();
        for (1..4) |idx| {
            const lk = try raft_log.encodeLogKey(testing.allocator, "__raft__", @intCast(idx));
            defer testing.allocator.free(lk);
            try wb.delete(lk);
        }
        _ = try lsm.applyWriteBatch(&wb, true);
    }

    // Reboot after 2nd crash: pre-open recovery MUST succeed cleanly AND RaftLog.open MUST NOT return CorruptRaftState!
    try sim.crash();
    {
        var lsm = try LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "f4_double_crash", .{});
        defer lsm.close();
        var b = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
        defer b.deinit();
        var s = model.SchemaRegistry.init(testing.allocator);
        defer s.deinit();
        var rls = security.RlsEngine.init(testing.allocator);
        defer rls.deinit();
        var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        // Even a direct RaftLog.open while marker is present tolerates gaps; pre-open recovery cleans everything!
        const recovered = try recoverIncompleteSnapshotInstallPreOpen(testing.allocator, &pe, "__raft__", 0, 1, true);
        try testing.expect(recovered);
        try testing.expect(!try hasIncompleteSnapshotInstall(testing.allocator, &lsm, "__raft__"));

        var rlog = try raft_log.RaftLog.open(testing.allocator, &lsm, "__raft__", true);
        defer rlog.deinit();
        try testing.expectEqual(@as(u64, 9), rlog.currentTerm());
        try testing.expectEqual(@as(?u32, 3), rlog.votedFor());
        try testing.expectEqual(@as(u64, 0), rlog.appliedIndex());
        try testing.expectEqual(@as(u64, 0), rlog.snapshotIndex());
        try testing.expectEqual(@as(u64, 0), rlog.lastIndex());
    }

    // Part 2: Snapshot install MUST remove stale boundaries that were deleted on the leader before snapshot!
    var sim_src = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_src.deinit();
    var lsm_src = try LsmEngine.open(testing.allocator, sim_src.storageIO(), clock.clock(), "f4_b_src", .{});
    defer lsm_src.close();
    var b_src = model.BoundaryRegistry.init(testing.allocator);
    defer b_src.deinit();
    try b_src.addRule("/orgs/$orgId/kept/$id", "orgId", false, null, 0);
    var s_src = model.SchemaRegistry.init(testing.allocator);
    defer s_src.deinit();
    var rls_src = security.RlsEngine.init(testing.allocator);
    defer rls_src.deinit();
    var pe_src = try PartitionEngine.init(testing.allocator, &lsm_src, &b_src, &s_src, &rls_src, null, null, .{}, clock.clock());
    defer pe_src.deinit();

    const snap = try captureSnapshot(testing.allocator, &pe_src, null, 10, 2);
    defer snap.deinit(testing.allocator);

    var sim_dst = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_dst.deinit();
    var lsm_dst = try LsmEngine.open(testing.allocator, sim_dst.storageIO(), clock.clock(), "f4_b_dst", .{});
    defer lsm_dst.close();
    var b_dst = model.BoundaryRegistry.init(testing.allocator);
    defer b_dst.deinit();
    try b_dst.addRule("/orgs/$orgId/kept/$id", "orgId", false, null, 0);
    try b_dst.addRule("/orgs/$orgId/stale_deleted/$id", "orgId", false, null, 0);
    var s_dst = model.SchemaRegistry.init(testing.allocator);
    defer s_dst.deinit();
    var rls_dst = security.RlsEngine.init(testing.allocator);
    defer rls_dst.deinit();
    var pe_dst = try PartitionEngine.init(testing.allocator, &lsm_dst, &b_dst, &s_dst, &rls_dst, null, null, .{}, clock.clock());
    defer pe_dst.deinit();

    try installSnapshotScopedAtomic(
        testing.allocator,
        &pe_dst,
        &rls_dst,
        null,
        null,
        &b_dst,
        null,
        &snap,
        true,
        0,
        1,
    );

    // Only `/orgs/$orgId/kept/$id` remains; `/orgs/$orgId/stale_deleted/$id` is gone!
    try testing.expectEqual(@as(usize, 1), b_dst.rules.items.len);
    try testing.expectEqualStrings("/orgs/$orgId/kept/$id", b_dst.rules.items[0].pattern);
    try testing.expectError(
        error.NoMatchingBoundary,
        b_dst.resolve(testing.allocator, try model.Path.parse("/orgs/acme/stale_deleted/x1")),
    );
}

test "RaftSnapshot preserves v3 IndexDef metadata (geo, vector, collection_group) across round-trip and streaming install" {
    const testing = std.testing;

    var rng = io_mod.Rng.init(4242);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var sim_src = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_src.deinit();
    var lsm_src = try LsmEngine.open(testing.allocator, sim_src.storageIO(), clock.clock(), "snap_v3_src", .{});
    defer lsm_src.close();
    var b_src = try model.BoundaryRegistry.initDefault(testing.allocator, 4);
    defer b_src.deinit();
    var s_src = model.SchemaRegistry.init(testing.allocator);
    defer s_src.deinit();
    var rls_src = security.RlsEngine.init(testing.allocator);
    defer rls_src.deinit();
    var pe_src = try PartitionEngine.init(testing.allocator, &lsm_src, &b_src, &s_src, &rls_src, null, null, .{}, clock.clock());
    defer pe_src.deinit();

    try pe_src.index_mgr.addIndex(.{
        .id = 10,
        .name = "places_geo",
        .collection_pattern = "/orgs/$orgId/places/$placeId",
        .kind = .geo,
        .fields = &.{.{ .name = "loc", .direction = .asc }},
        .state = .ready,
        .geo_curve = .hilbert64,
        .geo_min_level = 6,
        .geo_max_level = 22,
    });
    try pe_src.index_mgr.addIndex(.{
        .id = 11,
        .name = "docs_emb",
        .collection_pattern = "/orgs/$orgId/docs/$docId",
        .kind = .vector,
        .fields = &.{.{ .name = "embedding", .direction = .asc }},
        .state = .ready,
        .vector_dims = 128,
        .vector_metric = .l2,
        .vector_m = 32,
        .vector_ef_construction = 200,
    });
    try pe_src.index_mgr.addIndex(.{
        .id = 12,
        .name = "cg_comments_ts",
        .collection_pattern = "**/comments/$commentId",
        .kind = .scalar,
        .fields = &.{.{ .name = "created_at", .direction = .desc }},
        .state = .ready,
        .collection_group = true,
    });

    const snap = try captureSnapshot(testing.allocator, &pe_src, null, 15, 3);
    defer snap.deinit(testing.allocator);

    // 1. In-memory encode/decode & clone round-trip
    const cloned = try snap.clone(testing.allocator);
    defer cloned.deinit(testing.allocator);
    const enc = try cloned.encode(testing.allocator);
    defer testing.allocator.free(enc);
    const dec = try RaftSnapshot.decode(testing.allocator, enc);
    defer dec.deinit(testing.allocator);

    try testing.expectEqual(@as(usize, 3), dec.indexes.len);
    try testing.expectEqual(IndexKind.geo, dec.indexes[0].kind);
    try testing.expectEqual(GeoCurve.hilbert64, dec.indexes[0].geo_curve);
    try testing.expectEqual(@as(u8, 6), dec.indexes[0].geo_min_level);
    try testing.expectEqual(@as(u8, 22), dec.indexes[0].geo_max_level);
    try testing.expect(!dec.indexes[0].collection_group);

    try testing.expectEqual(IndexKind.vector, dec.indexes[1].kind);
    try testing.expectEqual(@as(u32, 128), dec.indexes[1].vector_dims);
    try testing.expectEqual(VectorMetric.l2, dec.indexes[1].vector_metric);
    try testing.expectEqual(@as(u16, 32), dec.indexes[1].vector_m);
    try testing.expectEqual(@as(u16, 200), dec.indexes[1].vector_ef_construction);
    try testing.expect(!dec.indexes[1].collection_group);

    try testing.expectEqual(IndexKind.scalar, dec.indexes[2].kind);
    try testing.expect(dec.indexes[2].collection_group);
    try testing.expectEqualStrings("**/comments/$commentId", dec.indexes[2].collection_pattern);

    // 2. Streaming receiver install preserves all v3 IndexDef fields on destination IndexManager
    var sim_dst = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_dst.deinit();
    var lsm_dst = try LsmEngine.open(testing.allocator, sim_dst.storageIO(), clock.clock(), "snap_v3_dst", .{});
    defer lsm_dst.close();
    var b_dst = try model.BoundaryRegistry.initDefault(testing.allocator, 4);
    defer b_dst.deinit();
    var s_dst = model.SchemaRegistry.init(testing.allocator);
    defer s_dst.deinit();
    var rls_dst = security.RlsEngine.init(testing.allocator);
    defer rls_dst.deinit();
    var pe_dst = try PartitionEngine.init(testing.allocator, &lsm_dst, &b_dst, &s_dst, &rls_dst, null, null, .{}, clock.clock());
    defer pe_dst.deinit();
    var rlog_dst = try raft_log.RaftLog.open(testing.allocator, &lsm_dst, "__raft__", true);
    defer rlog_dst.deinit();

    const enc_copy = try testing.allocator.dupe(u8, enc);
    var sender = try SnapshotChunkSender.initAutoStaged(testing.allocator, sim_src.storageIO(), "snap_v3_src", "__raft__", 991, enc_copy, 512);
    defer sender.deinit(testing.allocator);
    var recv = try SnapshotStagingReceiver.init(
        testing.allocator,
        15,
        3,
        sender.snapshot_id,
        sender.total_bytes,
        sender.total_chunks,
        64 * 1024 * 1024,
        clock.clock().nowNs(),
        sim_dst.storageIO(),
        "snap_v3_dst",
        "__raft__",
    );
    defer recv.deinit();
    var off: u64 = 0;
    while (off < sender.total_bytes) {
        const oc = try sender.readChunkAtOffset(testing.allocator, off);
        defer oc.deinit(testing.allocator);
        const st = try recv.appendChunk(oc.chunk, clock.clock().nowNs());
        off = recv.next_offset;
        if (st == .complete) break;
    }
    _ = try recv.finishInstallScopedAtomicAndCleanup(testing.allocator, &pe_dst, &rls_dst, null, null, &b_dst, &rlog_dst, true, 0, 1);

    const dst_defs = try pe_dst.index_mgr.listIndexesAlloc(testing.allocator);
    defer testing.allocator.free(dst_defs);
    try testing.expectEqual(@as(usize, 3), dst_defs.len);
    try testing.expectEqual(@as(u8, 6), dst_defs[0].geo_min_level);
    try testing.expectEqual(@as(u8, 22), dst_defs[0].geo_max_level);
    try testing.expectEqual(@as(u32, 128), dst_defs[1].vector_dims);
    try testing.expectEqual(VectorMetric.l2, dst_defs[1].vector_metric);
    try testing.expectEqual(@as(u16, 32), dst_defs[1].vector_m);
    try testing.expectEqual(@as(u16, 200), dst_defs[1].vector_ef_construction);
    try testing.expect(dst_defs[2].collection_group);

    // 3. Backwards compatibility: decode and install a v3 snapshot (without v4 13-byte index trailer),
    //    verifying `**/` collection_group inference and graceful skipping of invalid legacy vector entries.
    var v3_buf: std.ArrayList(u8) = .empty;
    defer v3_buf.deinit(testing.allocator);
    try wire.writeU32Le(&v3_buf, testing.allocator, snapshot_magic);
    try v3_buf.append(testing.allocator, 3); // legacy v3
    try wire.writeU64Le(&v3_buf, testing.allocator, 1); // snapshot_index
    try wire.writeU64Le(&v3_buf, testing.allocator, 1); // snapshot_term
    try wire.writeU64Le(&v3_buf, testing.allocator, 1); // database_epoch
    try wire.writeU64Le(&v3_buf, testing.allocator, 1); // security_version
    try wire.writeU32Le(&v3_buf, testing.allocator, 0); // kv_count
    try wire.writeU32Le(&v3_buf, testing.allocator, 0); // member_count
    try wire.writeU32Le(&v3_buf, testing.allocator, 0); // policy_count
    try wire.writeU32Le(&v3_buf, testing.allocator, 3); // index_count
    // Index 1: normal scalar
    try wire.writeU32Le(&v3_buf, testing.allocator, 1); // id
    try wire.writeBytes(&v3_buf, testing.allocator, "legacy_idx");
    try wire.writeBytes(&v3_buf, testing.allocator, "/orgs/$orgId/posts/$postId");
    try v3_buf.append(testing.allocator, @backingInt(IndexKind.scalar));
    try v3_buf.append(testing.allocator, @backingInt(IndexState.ready));
    try wire.writeU32Le(&v3_buf, testing.allocator, 64);
    try wire.writeU32Le(&v3_buf, testing.allocator, 1);
    try wire.writeBytes(&v3_buf, testing.allocator, "score");
    try v3_buf.append(testing.allocator, @backingInt(SortDirection.asc));
    // Index 2: legacy collection_group pattern "**/" -> must infer collection_group=true
    try wire.writeU32Le(&v3_buf, testing.allocator, 2); // id
    try wire.writeBytes(&v3_buf, testing.allocator, "legacy_cg");
    try wire.writeBytes(&v3_buf, testing.allocator, "**/comments/$commentId");
    try v3_buf.append(testing.allocator, @backingInt(IndexKind.scalar));
    try v3_buf.append(testing.allocator, @backingInt(IndexState.ready));
    try wire.writeU32Le(&v3_buf, testing.allocator, 64);
    try wire.writeU32Le(&v3_buf, testing.allocator, 0);
    // Index 3: legacy vector without v4 trailer -> vector_dims==0, skipped on install instead of aborting
    try wire.writeU32Le(&v3_buf, testing.allocator, 3); // id
    try wire.writeBytes(&v3_buf, testing.allocator, "legacy_vec_zero_dims");
    try wire.writeBytes(&v3_buf, testing.allocator, "/orgs/$orgId/docs/$docId");
    try v3_buf.append(testing.allocator, @backingInt(IndexKind.vector));
    try v3_buf.append(testing.allocator, @backingInt(IndexState.ready));
    try wire.writeU32Le(&v3_buf, testing.allocator, 64);
    try wire.writeU32Le(&v3_buf, testing.allocator, 1);
    try wire.writeBytes(&v3_buf, testing.allocator, "embedding");
    try v3_buf.append(testing.allocator, @backingInt(SortDirection.asc));
    try wire.writeU32Le(&v3_buf, testing.allocator, 0); // group_index
    try wire.writeU32Le(&v3_buf, testing.allocator, 1); // group_count
    try wire.writeU32Le(&v3_buf, testing.allocator, 0); // boundary_count
    const v3_crc = Crc32c.hash(v3_buf.items);
    try wire.writeU32Le(&v3_buf, testing.allocator, v3_crc);

    const v3_dec = try RaftSnapshot.decode(testing.allocator, v3_buf.items);
    defer v3_dec.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), v3_dec.indexes.len);
    try testing.expectEqualStrings("legacy_idx", v3_dec.indexes[0].name);
    try testing.expect(!v3_dec.indexes[0].collection_group);
    try testing.expectEqual(model.default_vector_m, v3_dec.indexes[0].vector_m);
    try testing.expectEqual(model.default_geo_min_level, v3_dec.indexes[0].geo_min_level);
    try testing.expectEqual(model.default_geo_max_level, v3_dec.indexes[0].geo_max_level);
    try testing.expect(v3_dec.indexes[1].collection_group);

    // Installing v3 snapshot succeeds, installs valid indexes (including inferred collection_group),
    // and skips the invalid zero-dim vector entry without aborting.
    try installSnapshot(testing.allocator, &pe_dst, null, null, &v3_dec, true);
    const v3_installed = try pe_dst.index_mgr.listIndexesAlloc(testing.allocator);
    defer testing.allocator.free(v3_installed);
    try testing.expectEqual(@as(usize, 2), v3_installed.len);
    try testing.expectEqual(@as(u32, 1), v3_installed[0].id);
    try testing.expect(!v3_installed[0].collection_group);
    try testing.expectEqual(@as(u32, 2), v3_installed[1].id);
    try testing.expect(v3_installed[1].collection_group);
}
