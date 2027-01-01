const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");
const compress = @import("compress.zig");
const bloom_mod = @import("bloom.zig");
const block_cache_mod = @import("block_cache.zig");
const mem_mod = @import("memtable.zig");
const wal_mod = @import("wal.zig");

const StorageIO = io_mod.StorageIO;
const StorageError = io_mod.StorageError;
const FileHandle = io_mod.FileHandle;
const BloomFilter = bloom_mod.BloomFilter;
const GlobalBlockCache = block_cache_mod.BlockCache;
const SyncMutex = block_cache_mod.SyncMutex;
const InternalEntry = mem_mod.InternalEntry;
const ValueKind = mem_mod.ValueKind;
const RangeTombstone = mem_mod.RangeTombstone;
const Crc32c = wal_mod.Crc32c;

pub const SstableError = StorageError || compress.CompressError || bloom_mod.BloomError || error{
    CorruptSstable,
};

pub const footer_magic: []const u8 = "ZDBSST01";
pub const footer_magic_v2: []const u8 = "ZDBSST02";
pub const sstable_magic: u64 = 0x5A44425353543031; // "ZDBSST01"
pub const sstable_magic_v2: u64 = 0x5A44425353543032; // "ZDBSST02"
pub const footer_bytes: usize = 84;
pub const default_block_bytes: usize = 8192;
pub const max_uncompressed_block_bytes: usize = 16 * 1024 * 1024;
pub const restart_interval: usize = 16;

pub const SstGetCallbackOutcome = SstableReader.SstGetCallbackOutcome;

pub const RestartSearchBounds = struct {
    start_pos: usize,
    data_end: usize,
};

pub const SstableConfig = struct {
    block_bytes: usize = default_block_bytes,
    bloom_bits_per_key: u8 = bloom_mod.default_bits_per_key,
};

pub const BlockHandle = struct {
    last_key: []u8,
    offset: u64,
    size: u32,
};

pub const SstableBuildStats = struct {
    file_size: u64,
    entry_count: u64,
    min_seq: u64,
    max_seq: u64,
    min_key: []u8,
    max_key: []u8,
    has_unbounded_range_del: bool,

    pub fn deinit(self: SstableBuildStats, allocator: Allocator) void {
        allocator.free(self.min_key);
        allocator.free(self.max_key);
    }
};

pub const SstableLookupResult = union(enum) {
    not_found,
    deleted: u64,
    found: struct {
        value: []u8,
        seq: u64,
    },

    pub fn deinit(self: SstableLookupResult, allocator: Allocator) void {
        switch (self) {
            .found => |f| allocator.free(f.value),
            else => {},
        }
    }
};

/// Streams sorted internal entries (`key ASC, seq DESC`) and range tombstones into an immutable SSTable.
pub const SstableBuilder = struct {
    allocator: Allocator,
    io: StorageIO,
    handle: FileHandle,
    path: []u8,
    config: SstableConfig,

    offset: u64 = 0,
    raw_block: std.ArrayList(u8) = .empty,
    block_restarts: std.ArrayList(u32) = .empty,
    block_entry_count: usize = 0,
    last_block_key: []u8 = &.{},
    blocks: std.ArrayList(BlockHandle) = .empty,
    keys_for_bloom: std.ArrayList([]u8) = .empty,
    prefixes_for_bloom: std.ArrayList([]u8) = .empty,
    last_bloom_key: []u8 = &.{},
    range_tombstones: std.ArrayList(RangeTombstone) = .empty,

    min_key: []u8 = &.{},
    max_key: []u8 = &.{},
    min_seq: u64 = std.math.maxInt(u64),
    max_seq: u64 = 0,
    entry_count: u64 = 0,
    has_unbounded_range_del: bool = false,
    finished: bool = false,

    pub fn init(allocator: Allocator, io: StorageIO, path: []const u8, config: SstableConfig) SstableError!SstableBuilder {
        const h = try io.open(path, .{ .read = true, .write = true, .create = true, .truncate = true });
        errdefer {
            io.close(h);
            io.remove(path) catch {};
        }
        return .{
            .allocator = allocator,
            .io = io,
            .handle = h,
            .path = try allocator.dupe(u8, path),
            .config = config,
        };
    }

    pub fn deinit(self: *SstableBuilder) void {
        if (!self.finished) {
            self.io.close(self.handle);
            self.io.remove(self.path) catch {};
        }
        self.allocator.free(self.path);
        self.raw_block.deinit(self.allocator);
        self.block_restarts.deinit(self.allocator);
        if (self.last_block_key.len > 0) self.allocator.free(self.last_block_key);
        for (self.blocks.items) |b| self.allocator.free(b.last_key);
        self.blocks.deinit(self.allocator);
        for (self.keys_for_bloom.items) |k| self.allocator.free(k);
        self.keys_for_bloom.deinit(self.allocator);
        for (self.prefixes_for_bloom.items) |p| self.allocator.free(p);
        self.prefixes_for_bloom.deinit(self.allocator);
        if (self.last_bloom_key.len > 0) self.allocator.free(self.last_bloom_key);
        for (self.range_tombstones.items) |rt| {
            self.allocator.free(rt.start_key);
            self.allocator.free(rt.end_key);
        }
        self.range_tombstones.deinit(self.allocator);
        if (self.min_key.len > 0) self.allocator.free(self.min_key);
        if (self.max_key.len > 0) self.allocator.free(self.max_key);
    }

    fn updateBounds(self: *SstableBuilder, key: []const u8) Allocator.Error!void {
        if (self.min_key.len == 0 or std.mem.order(u8, key, self.min_key) == .lt) {
            const dup = try self.allocator.dupe(u8, key);
            if (self.min_key.len > 0) self.allocator.free(self.min_key);
            self.min_key = dup;
        }
        if (self.max_key.len == 0 or std.mem.order(u8, key, self.max_key) == .gt) {
            const dup = try self.allocator.dupe(u8, key);
            if (self.max_key.len > 0) self.allocator.free(self.max_key);
            self.max_key = dup;
        }
    }

    /// Appends an internal entry. Entries MUST arrive in strict `(key ASC, seq DESC)` order.
    pub fn addEntry(self: *SstableBuilder, entry: InternalEntry) SstableError!void {
        try self.updateBounds(entry.key);

        if (entry.seq < self.min_seq) self.min_seq = entry.seq;
        if (entry.seq > self.max_seq) self.max_seq = entry.seq;
        self.entry_count += 1;

        // Track unique user keys & prefixes for Bloom filters
        if (self.last_bloom_key.len == 0 or !std.mem.eql(u8, self.last_bloom_key, entry.key)) {
            if (self.last_bloom_key.len > 0) self.allocator.free(self.last_bloom_key);
            self.last_bloom_key = try self.allocator.dupe(u8, entry.key);
            try self.keys_for_bloom.append(self.allocator, try self.allocator.dupe(u8, entry.key));
            if (bloom_mod.extractKeyPrefix(entry.key)) |pfx| {
                try self.prefixes_for_bloom.append(self.allocator, try self.allocator.dupe(u8, pfx));
            }
        }

        // Encode entry into raw_block: key_len(4) | seq(8) | kind(1) | val_len(4) | key | val
        const val_slice = if (entry.kind == .put) entry.value else &.{};
        const entry_size: usize = 17 + entry.key.len + val_slice.len;
        const effective_block_target: usize = if (entry_size > 1024)
            @min(self.config.block_bytes, 4096)
        else
            self.config.block_bytes;

        const projected_restarts = self.block_restarts.items.len + @as(usize, if (self.block_entry_count % restart_interval == 0) 1 else 0);
        const projected_trailer_bytes = (projected_restarts + 1) * 4;
        if (self.raw_block.items.len > 0 and self.raw_block.items.len + entry_size + projected_trailer_bytes > effective_block_target) {
            try self.flushDataBlock();
        }

        if (self.block_entry_count % restart_interval == 0) {
            if (self.raw_block.items.len > std.math.maxInt(u32)) return error.CorruptSstable;
            try self.block_restarts.append(self.allocator, @intCast(self.raw_block.items.len));
        }
        self.block_entry_count += 1;

        var hdr: [17]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], @intCast(entry.key.len), .little);
        std.mem.writeInt(u64, hdr[4..12], entry.seq, .little);
        hdr[12] = @backingInt(entry.kind);
        std.mem.writeInt(u32, hdr[13..17], @intCast(val_slice.len), .little);

        try self.raw_block.appendSlice(self.allocator, &hdr);
        try self.raw_block.appendSlice(self.allocator, entry.key);
        if (val_slice.len > 0) {
            try self.raw_block.appendSlice(self.allocator, val_slice);
        }

        if (self.last_block_key.len > 0) self.allocator.free(self.last_block_key);
        self.last_block_key = try self.allocator.dupe(u8, entry.key);

        if (self.raw_block.items.len + (self.block_restarts.items.len + 1) * 4 >= effective_block_target) {
            try self.flushDataBlock();
        }
    }

    pub fn addRangeTombstone(self: *SstableBuilder, rt: RangeTombstone) SstableError!void {
        const sk = try self.allocator.dupe(u8, rt.start_key);
        errdefer self.allocator.free(sk);
        const ek = try self.allocator.dupe(u8, rt.end_key);
        errdefer self.allocator.free(ek);

        try self.range_tombstones.append(self.allocator, .{
            .start_key = sk,
            .end_key = ek,
            .seq = rt.seq,
        });

        try self.updateBounds(rt.start_key);
        if (rt.end_key.len > 0) {
            try self.updateBounds(rt.end_key);
        } else {
            self.has_unbounded_range_del = true;
        }
        if (rt.seq < self.min_seq) self.min_seq = rt.seq;
        if (rt.seq > self.max_seq) self.max_seq = rt.seq;
    }

    fn flushDataBlock(self: *SstableBuilder) SstableError!void {
        if (self.raw_block.items.len == 0) return;

        // Append v2 restart array: [u32le] * restarts.len followed by u32le(restarts.len)
        const trailer_bytes = (self.block_restarts.items.len + 1) * 4;
        try self.raw_block.ensureUnusedCapacity(self.allocator, trailer_bytes);
        for (self.block_restarts.items) |off| {
            var ob: [4]u8 = undefined;
            std.mem.writeInt(u32, &ob, off, .little);
            self.raw_block.appendSliceAssumeCapacity(&ob);
        }
        var cnt_b: [4]u8 = undefined;
        std.mem.writeInt(u32, &cnt_b, @intCast(self.block_restarts.items.len), .little);
        self.raw_block.appendSliceAssumeCapacity(&cnt_b);

        const comp = try compress.compress(self.allocator, self.raw_block.items);
        defer self.allocator.free(comp);

        const crc = Crc32c.hash(comp);
        var crc_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc_bytes, crc, .little);

        const block_offset = self.offset;
        try self.io.pwriteAll(self.handle, comp, self.offset);
        self.offset += comp.len;
        try self.io.pwriteAll(self.handle, &crc_bytes, self.offset);
        self.offset += 4;

        try self.blocks.append(self.allocator, .{
            .last_key = self.last_block_key,
            .offset = block_offset,
            .size = @intCast(comp.len + 4),
        });
        self.last_block_key = &.{};
        self.raw_block.clearRetainingCapacity();
        self.block_restarts.clearRetainingCapacity();
        self.block_entry_count = 0;
    }

    fn writeMetaBlock(self: *SstableBuilder, data: []const u8) SstableError!struct { offset: u64, size: u32 } {
        const off = self.offset;
        if (data.len > 0) {
            try self.io.pwriteAll(self.handle, data, off);
            self.offset += data.len;
        }
        const crc = Crc32c.hash(data);
        var crc_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc_bytes, crc, .little);
        try self.io.pwriteAll(self.handle, &crc_bytes, self.offset);
        self.offset += 4;
        return .{ .offset = off, .size = @intCast(data.len + 4) };
    }

    /// Returns the estimated on-disk SSTable size so streaming compaction splits
    /// output files by compressed disk footprint rather than uncompressed payload size.
    pub fn estimatedFileBytes(self: *const SstableBuilder) u64 {
        return self.offset + self.raw_block.items.len;
    }

    pub fn finish(self: *SstableBuilder) SstableError!SstableBuildStats {
        try self.flushDataBlock();

        // 1. Index block
        var idx_buf: std.ArrayList(u8) = .empty;
        defer idx_buf.deinit(self.allocator);
        var cnt_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &cnt_bytes, @intCast(self.blocks.items.len), .little);
        try idx_buf.appendSlice(self.allocator, &cnt_bytes);
        for (self.blocks.items) |blk| {
            var meta: [16]u8 = undefined;
            std.mem.writeInt(u32, meta[0..4], @intCast(blk.last_key.len), .little);
            std.mem.writeInt(u64, meta[4..12], blk.offset, .little);
            std.mem.writeInt(u32, meta[12..16], blk.size, .little);
            try idx_buf.appendSlice(self.allocator, &meta);
            try idx_buf.appendSlice(self.allocator, blk.last_key);
        }
        const idx_loc = try self.writeMetaBlock(idx_buf.items);

        // 2. Full-key Bloom filter
        var bf = try BloomFilter.init(self.allocator, self.keys_for_bloom.items.len, self.config.bloom_bits_per_key);
        defer bf.deinit(self.allocator);
        for (self.keys_for_bloom.items) |k| bf.add(k);
        var bf_buf: std.ArrayList(u8) = .empty;
        defer bf_buf.deinit(self.allocator);
        try bf.serialize(&bf_buf, self.allocator);
        const bf_loc = try self.writeMetaBlock(bf_buf.items);

        // 3. Prefix Bloom filter
        var pbf = try BloomFilter.init(self.allocator, self.prefixes_for_bloom.items.len, self.config.bloom_bits_per_key);
        defer pbf.deinit(self.allocator);
        for (self.prefixes_for_bloom.items) |p| pbf.add(p);
        var pbf_buf: std.ArrayList(u8) = .empty;
        defer pbf_buf.deinit(self.allocator);
        try pbf.serialize(&pbf_buf, self.allocator);
        const pbf_loc = try self.writeMetaBlock(pbf_buf.items);

        // 4. Range tombstone meta block
        var rt_buf: std.ArrayList(u8) = .empty;
        defer rt_buf.deinit(self.allocator);
        std.mem.writeInt(u32, &cnt_bytes, @intCast(self.range_tombstones.items.len), .little);
        try rt_buf.appendSlice(self.allocator, &cnt_bytes);
        for (self.range_tombstones.items) |rt| {
            var rth: [16]u8 = undefined;
            std.mem.writeInt(u32, rth[0..4], @intCast(rt.start_key.len), .little);
            std.mem.writeInt(u32, rth[4..8], @intCast(rt.end_key.len), .little);
            std.mem.writeInt(u64, rth[8..16], rt.seq, .little);
            try rt_buf.appendSlice(self.allocator, &rth);
            try rt_buf.appendSlice(self.allocator, rt.start_key);
            try rt_buf.appendSlice(self.allocator, rt.end_key);
        }
        const rt_loc = try self.writeMetaBlock(rt_buf.items);

        // 5. Footer (84 bytes)
        const min_s = if (self.min_seq == std.math.maxInt(u64)) 0 else self.min_seq;
        var ftr: [footer_bytes]u8 = undefined;
        std.mem.writeInt(u64, ftr[0..8], idx_loc.offset, .little);
        std.mem.writeInt(u32, ftr[8..12], idx_loc.size, .little);
        std.mem.writeInt(u64, ftr[12..20], bf_loc.offset, .little);
        std.mem.writeInt(u32, ftr[20..24], bf_loc.size, .little);
        std.mem.writeInt(u64, ftr[24..32], pbf_loc.offset, .little);
        std.mem.writeInt(u32, ftr[32..36], pbf_loc.size, .little);
        std.mem.writeInt(u64, ftr[36..44], rt_loc.offset, .little);
        std.mem.writeInt(u32, ftr[44..48], rt_loc.size, .little);
        std.mem.writeInt(u64, ftr[48..56], min_s, .little);
        std.mem.writeInt(u64, ftr[56..64], self.max_seq, .little);
        std.mem.writeInt(u64, ftr[64..72], self.entry_count, .little);
        const ftr_crc = Crc32c.hash(ftr[0..72]);
        std.mem.writeInt(u32, ftr[72..76], ftr_crc, .little);
        std.mem.writeInt(u64, ftr[76..84], sstable_magic_v2, .little);

        try self.io.pwriteAll(self.handle, &ftr, self.offset);
        self.offset += footer_bytes;
        try self.io.fsync(self.handle);
        self.io.close(self.handle);
        try self.io.syncDir(std.fs.path.dirname(self.path) orelse ".");
        self.finished = true;

        const min_key_dup = try self.allocator.dupe(u8, self.min_key);
        errdefer self.allocator.free(min_key_dup);
        const max_key_dup = try self.allocator.dupe(u8, self.max_key);

        return .{
            .file_size = self.offset,
            .entry_count = self.entry_count,
            .min_seq = min_s,
            .max_seq = self.max_seq,
            .min_key = min_key_dup,
            .max_key = max_key_dup,
            .has_unbounded_range_del = self.has_unbounded_range_del,
        };
    }
};

/// Immutable SSTable reader with block CRC32C verification, Bloom filters, range tombstones,
/// optional shared global SLRU BlockCache, and atomic refcounting for concurrent readers/compaction.
pub const SstableReader = struct {
    pub const SstGetCallbackOutcome = enum { not_found, tombstone, found };

    pub const IterPinCallbacks = struct {
        ctx: *anyopaque,
        on_retain: *const fn (*anyopaque) void,
        on_release: *const fn (*anyopaque) void,
    };

    const ReaderState = struct {
        self_ptr: *SstableReader,
        refcount: std.atomic.Value(u32) = .init(1),
        delete_on_close: std.atomic.Value(bool) = .init(false),
    };

    const LocalBlockCache = struct {
        mutex: SyncMutex = .init,
        entries: []?[]u8,
        cached_bytes: usize = 0,
        max_bytes: usize = 8 * 1024 * 1024,

        fn init(allocator: Allocator, num_blocks: usize) Allocator.Error!*LocalBlockCache {
            const c = try allocator.create(LocalBlockCache);
            errdefer allocator.destroy(c);
            const entries = try allocator.alloc(?[]u8, num_blocks);
            @memset(entries, null);
            c.* = .{ .entries = entries };
            return c;
        }

        fn deinit(self: *LocalBlockCache, allocator: Allocator) void {
            for (self.entries) |e_opt| {
                if (e_opt) |buf| allocator.free(buf);
            }
            allocator.free(self.entries);
            allocator.destroy(self);
        }
    };

    pub const IteratorOptions = struct {
        fill_cache: bool = true,
    };

    const BlockSlice = struct {
        bytes: []const u8,
        owned_alloc: ?[]u8 = null,
        pinned: ?block_cache_mod.PinnedBlock = null,

        fn release(self: BlockSlice, allocator: Allocator) void {
            if (self.pinned) |p| {
                p.release();
            } else if (self.owned_alloc) |buf| {
                allocator.free(buf);
            }
        }
    };

    const DecodedBlock = struct {
        buf: []u8,
        slice_start: usize,
        slice_end: usize,
    };

    allocator: Allocator,
    io: StorageIO,
    handle: FileHandle,
    path: []u8 = &.{},
    file_id: u64 = 0,
    file_size: u64,
    index_block_buf: []u8 = &.{},
    blocks: []BlockHandle,
    shared_block_cache: ?*GlobalBlockCache = null,
    local_block_cache: ?*LocalBlockCache = null,
    state: ?*ReaderState = null,
    iter_pin: ?IterPinCallbacks = null,
    bloom: BloomFilter,
    prefix_bloom: BloomFilter,
    range_tombstones: []RangeTombstone,
    min_seq: u64,
    max_seq: u64,
    entry_count: u64,
    has_restarts: bool = false,

    /// Creates a lightweight zero-block sentinel reader whose `Iterator` invokes
    /// `cb.on_retain`/`cb.on_release` for RAII lifetime pinning inside `SnapshotIterator`.
    pub fn initIterPinSentinel(cb: IterPinCallbacks) SstableReader {
        return .{
            .allocator = undefined,
            .io = undefined,
            .handle = 0,
            .file_size = 0,
            .blocks = &.{},
            .iter_pin = cb,
            .bloom = .{},
            .prefix_bloom = .{},
            .range_tombstones = &.{},
            .min_seq = 0,
            .max_seq = 0,
            .entry_count = 0,
        };
    }

    pub fn open(allocator: Allocator, io: StorageIO, path: []const u8) SstableError!*SstableReader {
        return openWithCache(allocator, io, path, 0, null);
    }

    pub fn openWithCache(
        allocator: Allocator,
        io: StorageIO,
        path: []const u8,
        file_id: u64,
        shared_cache: ?*GlobalBlockCache,
    ) SstableError!*SstableReader {
        const h = try io.open(path, .{ .read = true, .write = false, .create = false, .random_access = true });
        errdefer io.close(h);

        const path_dup = try allocator.dupe(u8, path);
        errdefer allocator.free(path_dup);

        const fsize = try io.fileSize(h);
        if (fsize < footer_bytes) return error.CorruptSstable;

        var ftr: [footer_bytes]u8 = undefined;
        if (try io.preadAll(h, &ftr, fsize - footer_bytes) != footer_bytes) {
            return error.CorruptSstable;
        }
        const magic = std.mem.readInt(u64, ftr[76..84], .little);
        const has_restarts = switch (magic) {
            sstable_magic => false,
            sstable_magic_v2 => true,
            else => return error.CorruptSstable,
        };
        const expected_crc = std.mem.readInt(u32, ftr[72..76], .little);
        if (Crc32c.hash(ftr[0..72]) != expected_crc) return error.CorruptSstable;

        const idx_off = std.mem.readInt(u64, ftr[0..8], .little);
        const idx_sz = std.mem.readInt(u32, ftr[8..12], .little);
        const bf_off = std.mem.readInt(u64, ftr[12..20], .little);
        const bf_sz = std.mem.readInt(u32, ftr[20..24], .little);
        const pbf_off = std.mem.readInt(u64, ftr[24..32], .little);
        const pbf_sz = std.mem.readInt(u32, ftr[32..36], .little);
        const rt_off = std.mem.readInt(u64, ftr[36..44], .little);
        const rt_sz = std.mem.readInt(u32, ftr[44..48], .little);
        const min_seq = std.mem.readInt(u64, ftr[48..56], .little);
        const max_seq = std.mem.readInt(u64, ftr[56..64], .little);
        const entry_count = std.mem.readInt(u64, ftr[64..72], .little);

        // Read & verify meta blocks
        const idx_raw = try readVerifiedBlock(allocator, io, h, fsize, idx_off, idx_sz);
        errdefer allocator.free(idx_raw);
        const blocks = try parseIndexBlock(allocator, idx_raw);
        errdefer allocator.free(blocks);

        const bf_raw = try readVerifiedBlock(allocator, io, h, fsize, bf_off, bf_sz);
        defer allocator.free(bf_raw);
        var bf = try BloomFilter.deserialize(allocator, bf_raw);
        errdefer bf.deinit(allocator);

        const pbf_raw = try readVerifiedBlock(allocator, io, h, fsize, pbf_off, pbf_sz);
        defer allocator.free(pbf_raw);
        var pbf = try BloomFilter.deserialize(allocator, pbf_raw);
        errdefer pbf.deinit(allocator);

        const rt_raw = try readVerifiedBlock(allocator, io, h, fsize, rt_off, rt_sz);
        defer allocator.free(rt_raw);
        const rts = try parseRangeTombstones(allocator, rt_raw);
        errdefer {
            for (rts) |rt| {
                allocator.free(rt.start_key);
                allocator.free(rt.end_key);
            }
            allocator.free(rts);
        }

        const lcache: ?*LocalBlockCache = if (shared_cache == null)
            try LocalBlockCache.init(allocator, blocks.len)
        else
            null;
        errdefer if (lcache) |lc| lc.deinit(allocator);

        const rstate = try allocator.create(ReaderState);
        errdefer allocator.destroy(rstate);

        const self = try allocator.create(SstableReader);
        rstate.* = .{ .self_ptr = self };
        self.* = .{
            .allocator = allocator,
            .io = io,
            .handle = h,
            .path = path_dup,
            .file_id = file_id,
            .file_size = fsize,
            .index_block_buf = idx_raw,
            .blocks = blocks,
            .shared_block_cache = shared_cache,
            .local_block_cache = lcache,
            .state = rstate,
            .bloom = bf,
            .prefix_bloom = pbf,
            .range_tombstones = rts,
            .min_seq = min_seq,
            .max_seq = max_seq,
            .entry_count = entry_count,
            .has_restarts = has_restarts,
        };
        return self;
    }

    pub fn retain(self: *const SstableReader) void {
        if (self.iter_pin) |pin| {
            pin.on_retain(pin.ctx);
            return;
        }
        if (self.state) |st| {
            _ = st.refcount.fetchAdd(1, .monotonic);
        }
    }

    pub fn release(self: *const SstableReader) void {
        if (self.iter_pin) |pin| {
            pin.on_release(pin.ctx);
            return;
        }
        if (self.state) |st| {
            const prev = st.refcount.fetchSub(1, .acq_rel);
            if (prev == 1) {
                st.self_ptr.destroyNow();
            }
        }
    }

    /// Marks this SSTable file to be removed from storage once the final reference is released.
    pub fn markForDeletion(self: *const SstableReader) void {
        if (self.state) |st| {
            st.delete_on_close.store(true, .release);
        }
    }

    pub fn close(self: *SstableReader) void {
        self.release();
    }

    fn destroyNow(self: *SstableReader) void {
        const should_delete = if (self.state) |st| st.delete_on_close.load(.acquire) else false;
        self.io.close(self.handle);
        if (should_delete and self.path.len > 0) {
            self.io.remove(self.path) catch {};
        }
        if (self.path.len > 0) self.allocator.free(self.path);
        if (self.local_block_cache) |lc| lc.deinit(self.allocator);
        self.allocator.free(self.blocks);
        if (self.index_block_buf.len > 0) self.allocator.free(self.index_block_buf);
        self.bloom.deinit(self.allocator);
        self.prefix_bloom.deinit(self.allocator);
        for (self.range_tombstones) |rt| {
            self.allocator.free(rt.start_key);
            self.allocator.free(rt.end_key);
        }
        self.allocator.free(self.range_tombstones);
        if (self.state) |st| self.allocator.destroy(st);
        self.allocator.destroy(self);
    }

    fn readVerifiedBlock(
        allocator: Allocator,
        io: StorageIO,
        h: FileHandle,
        file_size: u64,
        offset: u64,
        size: u32,
    ) SstableError![]u8 {
        if (size < 4 or size > file_size or offset > file_size - size) return error.CorruptSstable;
        const raw = try allocator.alloc(u8, size);
        defer allocator.free(raw);
        if (try io.preadAll(h, raw, offset) != size) return error.CorruptSstable;

        const data_len = size - 4;
        const expected_crc = std.mem.readInt(u32, raw[data_len..][0..4], .little);
        if (Crc32c.hash(raw[0..data_len]) != expected_crc) return error.CorruptSstable;

        return allocator.dupe(u8, raw[0..data_len]);
    }

    fn parseIndexBlock(allocator: Allocator, raw: []u8) SstableError![]BlockHandle {
        if (raw.len < 4) return error.CorruptSstable;
        const count = std.mem.readInt(u32, raw[0..4], .little);
        var pos: usize = 4;
        if (@as(u64, count) * 16 > raw.len - pos) return error.CorruptSstable;

        const out = try allocator.alloc(BlockHandle, count);
        errdefer allocator.free(out);

        for (0..count) |i| {
            if (raw.len - pos < 16) return error.CorruptSstable;
            const klen = std.mem.readInt(u32, raw[pos..][0..4], .little);
            const off = std.mem.readInt(u64, raw[pos + 4 ..][0..8], .little);
            const sz = std.mem.readInt(u32, raw[pos + 12 ..][0..4], .little);
            pos += 16;
            if (@as(u64, klen) > @as(u64, raw.len - pos)) return error.CorruptSstable;
            const lk = raw[pos .. pos + klen];
            pos += klen;
            out[i] = .{ .last_key = lk, .offset = off, .size = sz };
        }
        if (pos != raw.len) return error.CorruptSstable;
        return out;
    }

    fn parseRangeTombstones(allocator: Allocator, raw: []const u8) SstableError![]RangeTombstone {
        if (raw.len < 4) return error.CorruptSstable;
        const count = std.mem.readInt(u32, raw[0..4], .little);
        var pos: usize = 4;
        if (@as(u64, count) * 16 > raw.len - pos) return error.CorruptSstable;

        const out = try allocator.alloc(RangeTombstone, count);
        var init_n: usize = 0;
        errdefer {
            for (out[0..init_n]) |rt| {
                allocator.free(rt.start_key);
                allocator.free(rt.end_key);
            }
            allocator.free(out);
        }

        for (0..count) |i| {
            if (raw.len - pos < 16) return error.CorruptSstable;
            const sk_len = std.mem.readInt(u32, raw[pos..][0..4], .little);
            const ek_len = std.mem.readInt(u32, raw[pos + 4 ..][0..4], .little);
            const seq = std.mem.readInt(u64, raw[pos + 8 ..][0..8], .little);
            pos += 16;
            if (@as(u64, sk_len) + @as(u64, ek_len) > @as(u64, raw.len - pos)) return error.CorruptSstable;
            const sk = try allocator.dupe(u8, raw[pos .. pos + sk_len]);
            pos += sk_len;
            errdefer allocator.free(sk);
            const ek = try allocator.dupe(u8, raw[pos .. pos + ek_len]);
            pos += ek_len;
            out[i] = .{ .start_key = sk, .end_key = ek, .seq = seq };
            init_n += 1;
        }
        if (pos != raw.len) return error.CorruptSstable;
        return out;
    }

    pub fn fileHandle(self: *const SstableReader) io_mod.FileHandle {
        return self.handle;
    }

    pub fn cacheFileId(self: *const SstableReader) u64 {
        return self.file_id;
    }

    pub fn mayContain(self: *const SstableReader, user_key: []const u8) bool {
        return self.bloom.mayContain(user_key);
    }

    pub fn mayContainPrefix(self: *const SstableReader, prefix: []const u8) bool {
        return self.prefix_bloom.mayContain(prefix);
    }

    /// Zero-I/O RAM lookup: checks the Bloom filter and in-memory block index to return
    /// the candidate data block handle for `key`, or `null` if definitely absent.
    pub fn findBlockHandleForKey(self: *const SstableReader, key: []const u8) ?BlockHandle {
        if (self.blocks.len == 0 or !self.mayContain(key)) return null;
        const idx = self.findBlockIndex(key);
        if (idx >= self.blocks.len) return null;
        return self.blocks[idx];
    }

    pub fn maxCoveringRangeTombstone(self: *const SstableReader, user_key: []const u8, snapshot_seq: u64) ?u64 {
        var best: ?u64 = null;
        for (self.range_tombstones) |rt| {
            if (rt.seq > snapshot_seq) continue;
            if (!rt.covers(user_key)) continue;
            if (best == null or rt.seq > best.?) best = rt.seq;
        }
        return best;
    }

    fn readDataBlockDecoded(self: *const SstableReader, blk: BlockHandle) SstableError!DecodedBlock {
        if (blk.size < 4 or blk.size > self.file_size or blk.offset > self.file_size - blk.size) return error.CorruptSstable;
        const raw = try self.allocator.alloc(u8, blk.size);
        errdefer self.allocator.free(raw);
        if (try self.io.preadAll(self.handle, raw, blk.offset) != blk.size) return error.CorruptSstable;

        const data_len: usize = blk.size - 4;
        const expected_crc = std.mem.readInt(u32, raw[data_len..][0..4], .little);
        if (Crc32c.hash(raw[0..data_len]) != expected_crc) return error.CorruptSstable;

        if (data_len < 5) return error.CorruptInput;
        const mode_raw = raw[0];
        const uncomp_len: usize = std.mem.readInt(u32, raw[1..5], .little);
        if (uncomp_len > max_uncompressed_block_bytes) return error.OutputTooLarge;

        // Mode.raw == 0x00: zero-copy slice directly into `raw`, avoiding a 2nd 8 KiB alloc + memcpy!
        if (mode_raw == 0x00) {
            if (data_len - 5 != uncomp_len) return error.CorruptInput;
            _ = try validateRestartArray(raw[5 .. 5 + uncomp_len], self.has_restarts);
            return .{
                .buf = raw,
                .slice_start = 5,
                .slice_end = 5 + uncomp_len,
            };
        }

        const decomp = try compress.decompress(self.allocator, raw[0..data_len], max_uncompressed_block_bytes);
        errdefer self.allocator.free(decomp);
        _ = try validateRestartArray(decomp, self.has_restarts);
        self.allocator.free(raw);
        return .{
            .buf = decomp,
            .slice_start = 0,
            .slice_end = decomp.len,
        };
    }

    fn getDataBlock(self: *const SstableReader, bidx: usize) SstableError!BlockSlice {
        return self.getDataBlockWithOptions(bidx, true);
    }

    fn getDataBlockWithOptions(self: *const SstableReader, bidx: usize, fill_cache: bool) SstableError!BlockSlice {
        const blk = self.blocks[bidx];
        if (self.shared_block_cache) |cache| {
            if (cache.getPinned(self.file_id, blk.offset)) |pinned| {
                return .{ .bytes = pinned.bytes(), .pinned = pinned };
            }
            const decoded = try self.readDataBlockDecoded(blk);
            if (!fill_cache) {
                return .{
                    .bytes = decoded.buf[decoded.slice_start..decoded.slice_end],
                    .owned_alloc = decoded.buf,
                };
            }
            if (cache.putOwnedSliceAndPin(self.file_id, blk.offset, decoded.buf, decoded.slice_start, decoded.slice_end)) |pinned| {
                return .{ .bytes = pinned.bytes(), .pinned = pinned };
            } else |_| {
                return .{
                    .bytes = decoded.buf[decoded.slice_start..decoded.slice_end],
                    .owned_alloc = decoded.buf,
                };
            }
        }
        if (self.local_block_cache) |lcache| {
            lcache.mutex.lock();
            if (lcache.entries[bidx]) |cached| {
                const copy = self.allocator.dupe(u8, cached) catch {
                    lcache.mutex.unlock();
                    return error.OutOfMemory;
                };
                lcache.mutex.unlock();
                return .{ .bytes = copy, .owned_alloc = copy };
            }
            lcache.mutex.unlock();

            const decoded = try self.readDataBlockDecoded(blk);
            const payload = decoded.buf[decoded.slice_start..decoded.slice_end];
            if (fill_cache) {
                lcache.mutex.lock();
                defer lcache.mutex.unlock();
                if (lcache.entries[bidx] == null and lcache.cached_bytes + payload.len <= lcache.max_bytes) {
                    if (self.allocator.dupe(u8, payload)) |stored| {
                        lcache.entries[bidx] = stored;
                        lcache.cached_bytes += stored.len;
                    } else |_| {}
                }
            }
            return .{ .bytes = payload, .owned_alloc = decoded.buf };
        }
        const decoded = try self.readDataBlockDecoded(blk);
        return .{
            .bytes = decoded.buf[decoded.slice_start..decoded.slice_end],
            .owned_alloc = decoded.buf,
        };
    }

    fn findBlockIndex(self: *const SstableReader, target_key: []const u8) usize {
        var lo: usize = 0;
        var hi: usize = self.blocks.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.mem.order(u8, self.blocks[mid].last_key, target_key) == .lt) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return lo;
    }

    pub fn get(self: *const SstableReader, user_key: []const u8, snapshot_seq: u64, out_allocator: Allocator) SstableError!SstableLookupResult {
        const rt_seq = self.maxCoveringRangeTombstone(user_key, snapshot_seq);
        if (!self.bloom.mayContain(user_key) or self.blocks.len == 0) {
            if (rt_seq) |rseq| return .{ .deleted = rseq };
            return .not_found;
        }

        const start_blk = self.findBlockIndex(user_key);
        var bidx = start_blk;
        while (bidx < self.blocks.len) : (bidx += 1) {
            const blk_slice = try self.getDataBlock(bidx);
            defer blk_slice.release(self.allocator);
            const decomp = blk_slice.bytes;

            const bounds = try findRestartOffset(decomp, self.has_restarts, user_key);
            const data = decomp[0..bounds.data_end];
            var pos: usize = bounds.start_pos;
            while (pos < data.len) {
                const entry = try decodeEntry(data, &pos);
                const ord = std.mem.order(u8, entry.key, user_key);
                if (ord == .lt) continue;
                if (ord == .gt) {
                    if (rt_seq) |rseq| return .{ .deleted = rseq };
                    return .not_found;
                }
                if (entry.seq > snapshot_seq) continue;

                if (rt_seq) |rseq| {
                    if (rseq > entry.seq) return .{ .deleted = rseq };
                }
                if (entry.kind == .tombstone) {
                    return .{ .deleted = entry.seq };
                }
                return .{ .found = .{
                    .value = try out_allocator.dupe(u8, entry.value),
                    .seq = entry.seq,
                } };
            }
        }

        if (rt_seq) |rseq| return .{ .deleted = rseq };
        return .not_found;
    }

    /// Zero-copy point lookup: pins the target data block in BlockCache (or temporary decode buffer),
    /// binary-searches v2 restart points when present, invokes `cb(ctx, entry.value)` directly on the
    /// pinned slice with ZERO value copy, and releases the pinned block before returning.
    pub fn getWithCallback(
        self: *const SstableReader,
        key: []const u8,
        snap_seq: u64,
        ctx: anytype,
        comptime cb: fn (@TypeOf(ctx), []const u8) anyerror!void,
    ) anyerror!SstableReader.SstGetCallbackOutcome {
        const rt_seq = self.maxCoveringRangeTombstone(key, snap_seq);
        if (!self.bloom.mayContain(key) or self.blocks.len == 0) {
            if (rt_seq != null) return .tombstone;
            return .not_found;
        }

        const start_blk = self.findBlockIndex(key);
        var bidx = start_blk;
        while (bidx < self.blocks.len) : (bidx += 1) {
            const blk_slice = try self.getDataBlock(bidx);
            defer blk_slice.release(self.allocator);
            const decomp = blk_slice.bytes;

            const bounds = try findRestartOffset(decomp, self.has_restarts, key);
            const data = decomp[0..bounds.data_end];
            var pos: usize = bounds.start_pos;
            while (pos < data.len) {
                const entry = try decodeEntry(data, &pos);
                const ord = std.mem.order(u8, entry.key, key);
                if (ord == .lt) continue;
                if (ord == .gt) {
                    if (rt_seq != null) return .tombstone;
                    return .not_found;
                }
                if (entry.seq > snap_seq) continue;

                if (rt_seq) |rseq| {
                    if (rseq > entry.seq) return .tombstone;
                }
                if (entry.kind == .tombstone) {
                    return .tombstone;
                }
                try cb(ctx, entry.value);
                return .found;
            }
        }

        if (rt_seq != null) return .tombstone;
        return .not_found;
    }

    pub const Iterator = struct {
        reader: *const SstableReader,
        fill_cache: bool = true,
        block_idx: usize = 0,
        block_buf: []const u8 = &.{},
        block_owned_alloc: ?[]u8 = null,
        block_pinned: ?block_cache_mod.PinnedBlock = null,
        pos: usize = 0,

        pub fn init(reader: *const SstableReader) Iterator {
            return initWithOptions(reader, .{});
        }

        pub fn initWithOptions(reader: *const SstableReader, opts: IteratorOptions) Iterator {
            reader.retain();
            return .{ .reader = reader, .fill_cache = opts.fill_cache };
        }

        pub fn deinit(self: *Iterator) void {
            self.freeBlock();
            self.reader.release();
        }

        pub fn seekToFirst(self: *Iterator) SstableError!void {
            self.freeBlock();
            self.block_idx = 0;
            self.pos = 0;
            if (self.reader.blocks.len > 0) {
                const bs = try self.reader.getDataBlockWithOptions(0, self.fill_cache);
                errdefer bs.release(self.reader.allocator);
                const data_end = try dataBlockPayloadEnd(bs.bytes, self.reader.has_restarts);
                self.block_buf = bs.bytes[0..data_end];
                self.block_owned_alloc = bs.owned_alloc;
                self.block_pinned = bs.pinned;
            }
        }

        pub fn seek(self: *Iterator, target_key: []const u8) SstableError!void {
            self.freeBlock();
            self.pos = 0;
            if (self.reader.blocks.len == 0) {
                self.block_idx = 0;
                return;
            }
            const bidx = self.reader.findBlockIndex(target_key);
            self.block_idx = bidx;
            if (bidx >= self.reader.blocks.len) return;
            const bs = try self.reader.getDataBlockWithOptions(bidx, self.fill_cache);
            var transferred = false;
            errdefer if (!transferred) bs.release(self.reader.allocator);
            const bounds = try findRestartOffset(bs.bytes, self.reader.has_restarts, target_key);
            self.block_buf = bs.bytes[0..bounds.data_end];
            self.block_owned_alloc = bs.owned_alloc;
            self.block_pinned = bs.pinned;
            transferred = true;
            self.pos = bounds.start_pos;

            // Advance pos to first entry with key >= target_key
            while (self.pos < self.block_buf.len) {
                const saved_pos = self.pos;
                const entry = try decodeEntry(self.block_buf, &self.pos);
                if (std.mem.order(u8, entry.key, target_key) != .lt) {
                    self.pos = saved_pos;
                    return;
                }
            }
            // If all entries in block were < target_key, advance to next block
            try self.advanceBlock();
        }

        fn freeBlock(self: *Iterator) void {
            if (self.block_pinned) |p| {
                p.release();
                self.block_pinned = null;
            } else if (self.block_owned_alloc) |buf| {
                self.reader.allocator.free(buf);
                self.block_owned_alloc = null;
            }
            self.block_buf = &.{};
        }

        fn advanceBlock(self: *Iterator) SstableError!void {
            self.freeBlock();
            self.pos = 0;
            self.block_idx += 1;
            if (self.block_idx < self.reader.blocks.len) {
                const bs = try self.reader.getDataBlockWithOptions(self.block_idx, self.fill_cache);
                errdefer bs.release(self.reader.allocator);
                const data_end = try dataBlockPayloadEnd(bs.bytes, self.reader.has_restarts);
                self.block_buf = bs.bytes[0..data_end];
                self.block_owned_alloc = bs.owned_alloc;
                self.block_pinned = bs.pinned;
            }
        }

        /// Returns next entry; slices remain valid until next call to `next`/`seek`/`deinit`.
        pub fn next(self: *Iterator) SstableError!?InternalEntry {
            while (true) {
                if (self.block_idx >= self.reader.blocks.len) return null;
                if (self.pos < self.block_buf.len) {
                    return try decodeEntry(self.block_buf, &self.pos);
                }
                try self.advanceBlock();
            }
        }
    };

    pub fn iterator(self: *const SstableReader) Iterator {
        return Iterator.init(self);
    }

    pub fn iteratorWithOptions(self: *const SstableReader, allocator: Allocator, opts: IteratorOptions) Iterator {
        _ = allocator;
        return Iterator.initWithOptions(self, opts);
    }
};

fn dataBlockPayloadEnd(block_bytes: []const u8, has_restarts: bool) SstableError!usize {
    if (!has_restarts) return block_bytes.len;
    if (block_bytes.len < 4) return error.CorruptSstable;
    const num_restarts: usize = std.mem.readInt(u32, block_bytes[block_bytes.len - 4 ..][0..4], .little);
    if (num_restarts == 0) return error.CorruptSstable;
    const trailer_bytes: u64 = @as(u64, num_restarts) * 4 + 4;
    if (trailer_bytes > block_bytes.len) return error.CorruptSstable;
    return block_bytes.len - @as(usize, @intCast(trailer_bytes));
}

/// Validates a v2 SSTable data block's restart array once at block load time:
/// verifies `num_restarts > 0`, `restart[0] == 0`, strict monotonicity (`off > prev_off`),
/// and `off < data_end` for every restart offset.
pub fn validateRestartArray(block_bytes: []const u8, has_restarts: bool) SstableError!usize {
    if (!has_restarts) return block_bytes.len;
    const data_end = try dataBlockPayloadEnd(block_bytes, true);
    if (data_end == 0) return error.CorruptSstable;
    const num_restarts: usize = std.mem.readInt(u32, block_bytes[block_bytes.len - 4 ..][0..4], .little);
    const restarts_base = data_end;
    var prev_off: usize = 0;
    for (0..num_restarts) |i| {
        const off_pos = restarts_base + i * 4;
        const off: usize = std.mem.readInt(u32, block_bytes[off_pos..][0..4], .little);
        if (i == 0) {
            if (off != 0) return error.CorruptSstable;
        } else {
            if (off <= prev_off) return error.CorruptSstable;
        }
        if (off >= data_end) return error.CorruptSstable;
        prev_off = off;
    }
    return data_end;
}

fn peekEntryKey(data: []const u8, off: usize) SstableError![]const u8 {
    if (off > data.len or data.len - off < 17) return error.CorruptSstable;
    const klen: usize = std.mem.readInt(u32, data[off..][0..4], .little);
    const vlen: usize = std.mem.readInt(u32, data[off + 13 ..][0..4], .little);
    if (@as(u64, klen) + @as(u64, vlen) > @as(u64, data.len - off - 17)) return error.CorruptSstable;
    return data[off + 17 .. off + 17 + klen];
}

/// Binary-searches the v2 restart array (`[u32le] * num_restarts | u32le(num_restarts)`) to find
/// the latest restart whose `user_key` is strictly `< target_key` (or restart 0 if none), so
/// linear scanning never misses earlier higher-sequence MVCC versions of `target_key` that sit
/// right before a restart boundary.
pub fn findRestartOffset(
    block_bytes: []const u8,
    has_restarts: bool,
    target_key: []const u8,
) SstableError!RestartSearchBounds {
    if (!has_restarts) {
        return .{ .start_pos = 0, .data_end = block_bytes.len };
    }
    const data_end = try dataBlockPayloadEnd(block_bytes, true);
    const num_restarts: usize = std.mem.readInt(u32, block_bytes[block_bytes.len - 4 ..][0..4], .little);
    const restarts_base = data_end;

    var lo: usize = 0;
    var hi: usize = num_restarts;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const off_pos = restarts_base + mid * 4;
        const entry_off: usize = std.mem.readInt(u32, block_bytes[off_pos..][0..4], .little);
        if (entry_off >= data_end) return error.CorruptSstable;
        const mid_key = try peekEntryKey(block_bytes[0..data_end], entry_off);
        if (std.mem.order(u8, mid_key, target_key) == .lt) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    const start_idx: usize = if (lo > 0) lo - 1 else 0;
    const start_off_pos = restarts_base + start_idx * 4;
    const start_off: usize = std.mem.readInt(u32, block_bytes[start_off_pos..][0..4], .little);
    if (start_off >= data_end) return error.CorruptSstable;
    if (start_idx == 0 and start_off != 0) return error.CorruptSstable;
    return .{ .start_pos = start_off, .data_end = data_end };
}

fn decodeEntry(buf: []const u8, pos: *usize) SstableError!InternalEntry {
    if (pos.* > buf.len or buf.len - pos.* < 17) return error.CorruptSstable;
    const klen = std.mem.readInt(u32, buf[pos.*..][0..4], .little);
    const seq = std.mem.readInt(u64, buf[pos.* + 4 ..][0..8], .little);
    const kind = std.enums.fromInt(ValueKind, buf[pos.* + 12]) orelse return error.CorruptSstable;
    const vlen = std.mem.readInt(u32, buf[pos.* + 13 ..][0..4], .little);
    pos.* += 17;
    if (@as(u64, klen) + @as(u64, vlen) > @as(u64, buf.len - pos.*)) return error.CorruptSstable;
    const key = buf[pos.* .. pos.* + klen];
    pos.* += klen;
    const val = buf[pos.* .. pos.* + vlen];
    pos.* += vlen;
    return .{
        .key = key,
        .seq = seq,
        .kind = kind,
        .value = val,
    };
}

test "SstableBuilder and SstableReader compression, bloom, prefix bloom, MVCC, range tombstones, and CRC verification" {
    const testing = std.testing;
    const codec = @import("../codec/mod.zig").storage_codec;
    const Path = @import("../model/mod.zig").Path;

    var rng = io_mod.Rng.init(777);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const k1 = try codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p1"));
    defer testing.allocator.free(k1);
    const k2 = try codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p2"));
    defer testing.allocator.free(k2);
    const k3 = try codec.encodeRecordKey(testing.allocator, "beta", try Path.parse("/orgs/beta/posts/p1"));
    defer testing.allocator.free(k3);

    {
        var b = try SstableBuilder.init(testing.allocator, sio, "sst/001.sst", .{ .block_bytes = 64 });
        defer b.deinit();

        try b.addEntry(.{ .key = k1, .seq = 5, .kind = .put, .value = "v1-new" });
        try b.addEntry(.{ .key = k1, .seq = 2, .kind = .put, .value = "v1-old" });
        try b.addEntry(.{ .key = k2, .seq = 3, .kind = .put, .value = "v2" });
        try b.addEntry(.{ .key = k3, .seq = 4, .kind = .put, .value = "v3" });
        try b.addRangeTombstone(.{ .start_key = k2, .end_key = k3, .seq = 6 });

        const stats = try b.finish();
        defer stats.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 4), stats.entry_count);
    }

    const r = try SstableReader.open(testing.allocator, sio, "sst/001.sst");
    defer r.close();

    // Prefix bloom check
    const acme_pfx = bloom_mod.extractKeyPrefix(k1).?;
    try testing.expect(r.mayContainPrefix(acme_pfx));

    // Snapshot 2 sees v1-old
    {
        const res = try r.get(k1, 2, testing.allocator);
        defer res.deinit(testing.allocator);
        try testing.expectEqualStrings("v1-old", res.found.value);
    }
    // Snapshot 5 sees v1-new
    {
        const res = try r.get(k1, 5, testing.allocator);
        defer res.deinit(testing.allocator);
        try testing.expectEqualStrings("v1-new", res.found.value);
    }
    // Snapshot 6 sees k2 deleted by range tombstone, k3 alive (half-open [k2, k3))
    {
        const res2 = try r.get(k2, 6, testing.allocator);
        defer res2.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 6), res2.deleted);

        const res3 = try r.get(k3, 6, testing.allocator);
        defer res3.deinit(testing.allocator);
        try testing.expectEqualStrings("v3", res3.found.value);
    }

    // Iterator seek check
    var it = r.iterator();
    defer it.deinit();
    try it.seek(k2);
    const e2 = (try it.next()).?;
    try testing.expectEqualSlices(u8, k2, e2.key);
    const e3 = (try it.next()).?;
    try testing.expectEqualSlices(u8, k3, e3.key);
    try testing.expect((try it.next()) == null);
}

test "SstableReader adaptive block target, Mode.raw zero-copy slice cache, findBlockHandleForKey, and fill_cache=false" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1502);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Generate incompressible random 2 KB values (triggers Mode.raw + adaptive 4 KB block target!)
    var prng = std.Random.DefaultPrng.init(0x5EED15);
    const rand = prng.random();
    var vals: [6][2000]u8 = undefined;
    for (&vals) |*v| rand.bytes(v);

    {
        var b = try SstableBuilder.init(testing.allocator, sio, "sst/adaptive_blocks.sst", .{ .block_bytes = 8192 });
        defer b.deinit();
        var kbuf: [16]u8 = undefined;
        for (0..6) |i| {
            const k = try std.fmt.bufPrint(&kbuf, "doc-{d:0>4}", .{i});
            try b.addEntry(.{ .key = k, .seq = i + 1, .kind = .put, .value = &vals[i] });
        }
        const stats = try b.finish();
        defer stats.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 6), stats.entry_count);
    }

    var cache = GlobalBlockCache.init(testing.allocator, 1024 * 1024);
    defer cache.deinit();

    const r = try SstableReader.openWithCache(testing.allocator, sio, "sst/adaptive_blocks.sst", 42, &cache);
    defer r.close();

    // Adaptive 4 KB target with 2026-byte entries produces <= 4096 B uncompressed blocks (3 blocks for 6 docs)
    try testing.expect(r.blocks.len >= 3);
    for (r.blocks) |blk| {
        try testing.expect(blk.size <= 4200);
    }

    try testing.expectEqual(@as(u64, 42), r.cacheFileId());
    try testing.expect(r.fileHandle() != 0);

    // Zero-I/O RAM lookup for present & absent keys
    const h0 = r.findBlockHandleForKey("doc-0000").?;
    try testing.expectEqual(r.blocks[0].offset, h0.offset);
    try testing.expect(r.findBlockHandleForKey("definitely-missing-key") == null);

    // Compaction scan with fill_cache = false MUST NOT populate BlockCache
    {
        var it = r.iteratorWithOptions(testing.allocator, .{ .fill_cache = false });
        defer it.deinit();
        try it.seekToFirst();
        var count: usize = 0;
        while (try it.next()) |e| {
            try testing.expectEqualSlices(u8, &vals[count], e.value);
            count += 1;
        }
        try testing.expectEqual(@as(usize, 6), count);
        try testing.expectEqual(@as(usize, 0), cache.stats().current_bytes);
    }

    // Foreground get populates BlockCache (via zero-copy Mode.raw putOwnedSliceAndPin)
    {
        const res = try r.get("doc-0003", 10, testing.allocator);
        defer res.deinit(testing.allocator);
        try testing.expectEqualSlices(u8, &vals[3], res.found.value);
        try testing.expect(cache.stats().current_bytes > 0);
        const h3 = r.findBlockHandleForKey("doc-0003").?;
        try testing.expect(cache.hasBlock(42, h3.offset));
    }
}

test "SSTable v2 restart points (150+ entries), MVCC across restart boundaries, getWithCallback, and Iterator" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1601);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Use a large block size (64 KiB) so ALL 180+ entries land in ONE data block with 11+ restart points!
    // Put 12 unique keys k000..k011 (indices 0..11), then 40 MVCC versions of k012 (indices 12..51,
    // spanning restart points at entry 16, 32, and 48!), then 130 unique keys k013..k142 (indices 52..181),
    // including a tombstone at k050!
    {
        var b = try SstableBuilder.init(testing.allocator, sio, "sst/v2_restarts.sst", .{ .block_bytes = 64 * 1024 });
        defer b.deinit();

        var kbuf: [16]u8 = undefined;
        var vbuf: [32]u8 = undefined;

        for (0..12) |i| {
            const k = try std.fmt.bufPrint(&kbuf, "k{d:0>3}", .{i});
            const v = try std.fmt.bufPrint(&vbuf, "val-{d:0>3}", .{i});
            try b.addEntry(.{ .key = k, .seq = 100, .kind = .put, .value = v });
        }

        // 40 MVCC versions of "k012" (seq 200 down to 161) crossing restart boundaries 16, 32, 48!
        for (0..40) |ver_idx| {
            const seq: u64 = 200 - @as(u64, @intCast(ver_idx));
            const v = try std.fmt.bufPrint(&vbuf, "k012-seq-{d}", .{seq});
            try b.addEntry(.{ .key = "k012", .seq = seq, .kind = .put, .value = v });
        }

        for (13..143) |i| {
            const k = try std.fmt.bufPrint(&kbuf, "k{d:0>3}", .{i});
            if (i == 50) {
                try b.addEntry(.{ .key = k, .seq = 300, .kind = .tombstone, .value = &.{} });
                try b.addEntry(.{ .key = k, .seq = 100, .kind = .put, .value = "val-050-old" });
            } else {
                const v = try std.fmt.bufPrint(&vbuf, "val-{d:0>3}", .{i});
                try b.addEntry(.{ .key = k, .seq = 100, .kind = .put, .value = v });
            }
        }

        const stats = try b.finish();
        defer stats.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 12 + 40 + 131), stats.entry_count);
    }

    var cache = GlobalBlockCache.init(testing.allocator, 1024 * 1024);
    defer cache.deinit();

    const r = try SstableReader.openWithCache(testing.allocator, sio, "sst/v2_restarts.sst", 16, &cache);
    defer r.close();
    try testing.expect(r.has_restarts);
    try testing.expectEqual(@as(usize, 1), r.blocks.len);

    // 1. Verify EVERY MVCC version of "k012" across restart boundaries (newest, middle, oldest, and before-oldest)
    const test_seqs = [_]u64{ 250, 200, 199, 196, 195, 185, 184, 180, 169, 168, 162, 161 };
    for (test_seqs) |snap| {
        const expected_seq = @min(snap, 200);
        var exp_buf: [32]u8 = undefined;
        const exp = try std.fmt.bufPrint(&exp_buf, "k012-seq-{d}", .{expected_seq});

        // Reader.get
        const res = try r.get("k012", snap, testing.allocator);
        defer res.deinit(testing.allocator);
        try testing.expectEqualStrings(exp, res.found.value);
        try testing.expectEqual(expected_seq, res.found.seq);

        // Reader.getWithCallback (zero-copy pinned block)
        const CbCtx = struct {
            expected: []const u8,
            called: usize = 0,
            fn onVal(ctx: *@This(), val: []const u8) anyerror!void {
                ctx.called += 1;
                try testing.expectEqualStrings(ctx.expected, val);
            }
        };
        var ctx = CbCtx{ .expected = exp };
        const outcome = try r.getWithCallback("k012", snap, &ctx, CbCtx.onVal);
        try testing.expectEqual(SstGetCallbackOutcome.found, outcome);
        try testing.expectEqual(@as(usize, 1), ctx.called);
    }

    // Snapshot strictly below oldest version of k012 -> not_found
    {
        const res = try r.get("k012", 160, testing.allocator);
        defer res.deinit(testing.allocator);
        try testing.expect(res == .not_found);

        var called: usize = 0;
        const out = try r.getWithCallback("k012", 160, &called, struct {
            fn cb(c: *usize, _: []const u8) anyerror!void {
                c.* += 1;
            }
        }.cb);
        try testing.expectEqual(SstGetCallbackOutcome.not_found, out);
        try testing.expectEqual(@as(usize, 0), called);
    }

    // 2. Verify all other unique keys + tombstone + missing keys via getWithCallback
    var kbuf: [16]u8 = undefined;
    var vbuf: [32]u8 = undefined;
    for (0..143) |i| {
        if (i == 12) continue;
        const k = try std.fmt.bufPrint(&kbuf, "k{d:0>3}", .{i});
        if (i == 50) {
            var called: usize = 0;
            const out_del = try r.getWithCallback(k, 300, &called, struct {
                fn cb(c: *usize, _: []const u8) anyerror!void {
                    c.* += 1;
                }
            }.cb);
            try testing.expectEqual(SstGetCallbackOutcome.tombstone, out_del);
            try testing.expectEqual(@as(usize, 0), called);

            var old_ok = false;
            const out_old = try r.getWithCallback(k, 150, &old_ok, struct {
                fn cb(ok: *bool, val: []const u8) anyerror!void {
                    ok.* = std.mem.eql(u8, val, "val-050-old");
                }
            }.cb);
            try testing.expectEqual(SstGetCallbackOutcome.found, out_old);
            try testing.expect(old_ok);
        } else {
            const expected_v = try std.fmt.bufPrint(&vbuf, "val-{d:0>3}", .{i});
            const Ctx = struct {
                exp: []const u8,
                matched: bool = false,
                fn cb(c: *@This(), val: []const u8) anyerror!void {
                    c.matched = std.mem.eql(u8, c.exp, val);
                }
            };
            var c = Ctx{ .exp = expected_v };
            const out = try r.getWithCallback(k, 500, &c, Ctx.cb);
            try testing.expectEqual(SstGetCallbackOutcome.found, out);
            try testing.expect(c.matched);
        }
    }

    // 3. Iterator full scan MUST stop cleanly at data_end (exact entry count, never reading restart trailer!)
    {
        var it = r.iterator();
        defer it.deinit();
        try it.seekToFirst();
        var count: usize = 0;
        while (try it.next()) |_| {
            count += 1;
        }
        try testing.expectEqual(@as(usize, 12 + 40 + 131), count);
    }

    // 4. Iterator.seek on multi-version key "k012" MUST land on the VERY FIRST (highest seq = 200) entry!
    {
        var it = r.iterator();
        defer it.deinit();
        try it.seek("k012");
        const first = (try it.next()).?;
        try testing.expectEqualStrings("k012", first.key);
        try testing.expectEqual(@as(u64, 200), first.seq);

        try it.seek("k140");
        const e140 = (try it.next()).?;
        try testing.expectEqualStrings("k140", e140.key);
        const e141 = (try it.next()).?;
        try testing.expectEqualStrings("k141", e141.key);
        const e142 = (try it.next()).?;
        try testing.expectEqualStrings("k142", e142.key);
        try testing.expect((try it.next()) == null);
    }
}

test "SSTable backwards compatibility reading legacy ZDBSST01 format without restart array" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1602);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Synthesize a genuine legacy ZDBSST01 file (no restart trailer in data block, sstable_magic in footer)
    const path = "sst/legacy_v1.sst";
    const h = try sio.open(path, .{ .read = true, .write = true, .create = true, .truncate = true });
    var offset: u64 = 0;

    var raw_block: std.ArrayList(u8) = .empty;
    defer raw_block.deinit(testing.allocator);

    const legacy_entries = [_]InternalEntry{
        .{ .key = "alpha", .seq = 5, .kind = .put, .value = "v-alpha-5" },
        .{ .key = "alpha", .seq = 2, .kind = .put, .value = "v-alpha-2" },
        .{ .key = "beta", .seq = 4, .kind = .put, .value = "v-beta" },
        .{ .key = "gamma", .seq = 6, .kind = .tombstone, .value = &.{} },
    };
    for (legacy_entries) |e| {
        const val_slice = if (e.kind == .put) e.value else &.{};
        var hdr: [17]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], @intCast(e.key.len), .little);
        std.mem.writeInt(u64, hdr[4..12], e.seq, .little);
        hdr[12] = @backingInt(e.kind);
        std.mem.writeInt(u32, hdr[13..17], @intCast(val_slice.len), .little);
        try raw_block.appendSlice(testing.allocator, &hdr);
        try raw_block.appendSlice(testing.allocator, e.key);
        try raw_block.appendSlice(testing.allocator, val_slice);
    }

    const comp = try compress.compress(testing.allocator, raw_block.items);
    defer testing.allocator.free(comp);
    var crc_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(comp), .little);
    const data_off = offset;
    try sio.pwriteAll(h, comp, offset);
    offset += comp.len;
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const data_sz: u32 = @intCast(comp.len + 4);

    // Index block
    var idx_buf: std.ArrayList(u8) = .empty;
    defer idx_buf.deinit(testing.allocator);
    var u32_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &u32_b, 1, .little);
    try idx_buf.appendSlice(testing.allocator, &u32_b);
    var meta: [16]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], "gamma".len, .little);
    std.mem.writeInt(u64, meta[4..12], data_off, .little);
    std.mem.writeInt(u32, meta[12..16], data_sz, .little);
    try idx_buf.appendSlice(testing.allocator, &meta);
    try idx_buf.appendSlice(testing.allocator, "gamma");
    const idx_off = offset;
    try sio.pwriteAll(h, idx_buf.items, offset);
    offset += idx_buf.items.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(idx_buf.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const idx_sz: u32 = @intCast(idx_buf.items.len + 4);

    // Bloom filter
    var bf = try BloomFilter.init(testing.allocator, 3, bloom_mod.default_bits_per_key);
    defer bf.deinit(testing.allocator);
    bf.add("alpha");
    bf.add("beta");
    bf.add("gamma");
    var bf_buf: std.ArrayList(u8) = .empty;
    defer bf_buf.deinit(testing.allocator);
    try bf.serialize(&bf_buf, testing.allocator);
    const bf_off = offset;
    try sio.pwriteAll(h, bf_buf.items, offset);
    offset += bf_buf.items.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(bf_buf.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const bf_sz: u32 = @intCast(bf_buf.items.len + 4);

    // Prefix bloom (empty)
    var pbf = try BloomFilter.init(testing.allocator, 0, bloom_mod.default_bits_per_key);
    defer pbf.deinit(testing.allocator);
    var pbf_buf: std.ArrayList(u8) = .empty;
    defer pbf_buf.deinit(testing.allocator);
    try pbf.serialize(&pbf_buf, testing.allocator);
    const pbf_off = offset;
    try sio.pwriteAll(h, pbf_buf.items, offset);
    offset += pbf_buf.items.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(pbf_buf.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const pbf_sz: u32 = @intCast(pbf_buf.items.len + 4);

    // Range tombstones (0)
    var rt_raw = [_]u8{ 0, 0, 0, 0 };
    const rt_off = offset;
    try sio.pwriteAll(h, &rt_raw, offset);
    offset += rt_raw.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(&rt_raw), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const rt_sz: u32 = @intCast(rt_raw.len + 4);

    // Legacy ZDBSST01 footer
    var ftr: [footer_bytes]u8 = undefined;
    std.mem.writeInt(u64, ftr[0..8], idx_off, .little);
    std.mem.writeInt(u32, ftr[8..12], idx_sz, .little);
    std.mem.writeInt(u64, ftr[12..20], bf_off, .little);
    std.mem.writeInt(u32, ftr[20..24], bf_sz, .little);
    std.mem.writeInt(u64, ftr[24..32], pbf_off, .little);
    std.mem.writeInt(u32, ftr[32..36], pbf_sz, .little);
    std.mem.writeInt(u64, ftr[36..44], rt_off, .little);
    std.mem.writeInt(u32, ftr[44..48], rt_sz, .little);
    std.mem.writeInt(u64, ftr[48..56], 2, .little);
    std.mem.writeInt(u64, ftr[56..64], 6, .little);
    std.mem.writeInt(u64, ftr[64..72], 4, .little);
    std.mem.writeInt(u32, ftr[72..76], Crc32c.hash(ftr[0..72]), .little);
    std.mem.writeInt(u64, ftr[76..84], sstable_magic, .little);
    try sio.pwriteAll(h, &ftr, offset);
    sio.close(h);

    const r = try SstableReader.open(testing.allocator, sio, path);
    defer r.close();
    try testing.expect(!r.has_restarts);

    {
        const res5 = try r.get("alpha", 5, testing.allocator);
        defer res5.deinit(testing.allocator);
        try testing.expectEqualStrings("v-alpha-5", res5.found.value);

        const res2 = try r.get("alpha", 3, testing.allocator);
        defer res2.deinit(testing.allocator);
        try testing.expectEqualStrings("v-alpha-2", res2.found.value);
    }

    {
        var got_beta = false;
        const out_b = try r.getWithCallback("beta", 10, &got_beta, struct {
            fn cb(ok: *bool, val: []const u8) anyerror!void {
                ok.* = std.mem.eql(u8, val, "v-beta");
            }
        }.cb);
        try testing.expectEqual(SstGetCallbackOutcome.found, out_b);
        try testing.expect(got_beta);

        const out_g = try r.getWithCallback("gamma", 10, &got_beta, struct {
            fn cb(_: *bool, _: []const u8) anyerror!void {}
        }.cb);
        try testing.expectEqual(SstGetCallbackOutcome.tombstone, out_g);
    }

    {
        var it = r.iterator();
        defer it.deinit();
        try it.seek("beta");
        const eb = (try it.next()).?;
        try testing.expectEqualStrings("beta", eb.key);
        const eg = (try it.next()).?;
        try testing.expectEqualStrings("gamma", eg.key);
        try testing.expect((try it.next()) == null);
    }
}

test "SSTable validateRestartArray, addEntry max_key preservation, and overflow-safe bounds" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1705);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // 1. validateRestartArray rejects num_restarts==0, restart[0]!=0, non-monotonic, and out-of-bounds
    {
        // num_restarts == 0
        const bad_zero = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 };
        try testing.expectError(error.CorruptSstable, validateRestartArray(&bad_zero, true));

        // restart[0] != 0
        var bad_first: [12]u8 = @splat(0);
        std.mem.writeInt(u32, bad_first[4..8], 1, .little); // restart[0] = 1
        std.mem.writeInt(u32, bad_first[8..12], 1, .little); // num_restarts = 1
        try testing.expectError(error.CorruptSstable, validateRestartArray(&bad_first, true));

        // non-monotonic (restart[0]=0, restart[1]=0)
        var bad_mono: [16]u8 = @splat(0);
        std.mem.writeInt(u32, bad_mono[4..8], 0, .little);
        std.mem.writeInt(u32, bad_mono[8..12], 0, .little);
        std.mem.writeInt(u32, bad_mono[12..16], 2, .little);
        try testing.expectError(error.CorruptSstable, validateRestartArray(&bad_mono, true));

        // out-of-bounds (off >= data_end)
        var bad_oob: [16]u8 = @splat(0);
        std.mem.writeInt(u32, bad_oob[4..8], 0, .little);
        std.mem.writeInt(u32, bad_oob[8..12], 4, .little); // data_end == 4 -> invalid!
        std.mem.writeInt(u32, bad_oob[12..16], 2, .little);
        try testing.expectError(error.CorruptSstable, validateRestartArray(&bad_oob, true));

        // valid strictly monotonic restart array (data_end=8, restarts=[0, 4])
        var good: [20]u8 = @splat(0);
        std.mem.writeInt(u32, good[8..12], 0, .little);
        std.mem.writeInt(u32, good[12..16], 4, .little);
        std.mem.writeInt(u32, good[16..20], 2, .little);
        try testing.expectEqual(@as(usize, 8), try validateRestartArray(&good, true));
    }

    // 2. addEntry MUST NOT shrink max_key set earlier by addRangeTombstone
    {
        var b = try SstableBuilder.init(testing.allocator, sio, "sst/bounds_check.sst", .{});
        defer b.deinit();
        try b.addRangeTombstone(.{ .start_key = "a", .end_key = "zzz", .seq = 2 });
        try b.addEntry(.{ .key = "mid", .seq = 1, .kind = .put, .value = "v" });
        const stats = try b.finish();
        defer stats.deinit(testing.allocator);
        try testing.expectEqualStrings("a", stats.min_key);
        try testing.expectEqualStrings("zzz", stats.max_key);
    }

    // 3. Overflow-safe decodeEntry & readVerifiedBlock bounds
    {
        var raw_entry: [17]u8 = @splat(0);
        std.mem.writeInt(u32, raw_entry[0..4], std.math.maxInt(u32), .little);
        std.mem.writeInt(u32, raw_entry[13..17], std.math.maxInt(u32), .little);
        var pos: usize = 0;
        try testing.expectError(error.CorruptSstable, decodeEntry(&raw_entry, &pos));
    }
}

test "SstableReader reads legacy v1 full-key and prefix Bloom filters with zero false negatives" {
    const testing = std.testing;
    const codec = @import("../codec/mod.zig").storage_codec;
    const Path = @import("../model/mod.zig").Path;

    var rng = io_mod.Rng.init(1706);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    const k1 = try codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p1"));
    defer testing.allocator.free(k1);
    const k2 = try codec.encodeRecordKey(testing.allocator, "acme", try Path.parse("/orgs/acme/posts/p2"));
    defer testing.allocator.free(k2);
    const k3 = try codec.encodeRecordKey(testing.allocator, "beta", try Path.parse("/orgs/beta/posts/p1"));
    defer testing.allocator.free(k3);

    const path = "sst/legacy_v1_bloom.sst";
    const h = try sio.open(path, .{ .create = true, .truncate = true, .read = true, .write = true });
    var offset: u64 = 0;

    // Single raw data block with 3 sorted record keys
    var raw_blk: std.ArrayList(u8) = .empty;
    defer raw_blk.deinit(testing.allocator);
    const v1_entries = [_]InternalEntry{
        .{ .key = k1, .seq = 1, .kind = .put, .value = "val-acme-1" },
        .{ .key = k2, .seq = 2, .kind = .put, .value = "val-acme-2" },
        .{ .key = k3, .seq = 3, .kind = .put, .value = "val-beta-1" },
    };
    for (v1_entries) |e| {
        var hdr: [17]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], @intCast(e.key.len), .little);
        std.mem.writeInt(u64, hdr[4..12], e.seq, .little);
        hdr[12] = @backingInt(e.kind);
        std.mem.writeInt(u32, hdr[13..17], @intCast(e.value.len), .little);
        try raw_blk.appendSlice(testing.allocator, &hdr);
        try raw_blk.appendSlice(testing.allocator, e.key);
        try raw_blk.appendSlice(testing.allocator, e.value);
    }

    var comp_blk: std.ArrayList(u8) = .empty;
    defer comp_blk.deinit(testing.allocator);
    try comp_blk.append(testing.allocator, 0x00); // Mode.raw
    var len_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_b, @intCast(raw_blk.items.len), .little);
    try comp_blk.appendSlice(testing.allocator, &len_b);
    try comp_blk.appendSlice(testing.allocator, raw_blk.items);

    const data_off = offset;
    try sio.pwriteAll(h, comp_blk.items, offset);
    offset += comp_blk.items.len;
    var crc_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(comp_blk.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const data_sz: u32 = @intCast(comp_blk.items.len + 4);

    // Block index
    var idx_buf: std.ArrayList(u8) = .empty;
    defer idx_buf.deinit(testing.allocator);
    var cnt_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &cnt_b, 1, .little);
    try idx_buf.appendSlice(testing.allocator, &cnt_b);
    var meta: [16]u8 = undefined;
    std.mem.writeInt(u32, meta[0..4], @intCast(k3.len), .little);
    std.mem.writeInt(u64, meta[4..12], data_off, .little);
    std.mem.writeInt(u32, meta[12..16], data_sz, .little);
    try idx_buf.appendSlice(testing.allocator, &meta);
    try idx_buf.appendSlice(testing.allocator, k3);
    const idx_off = offset;
    try sio.pwriteAll(h, idx_buf.items, offset);
    offset += idx_buf.items.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(idx_buf.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const idx_sz: u32 = @intCast(idx_buf.items.len + 4);

    // Legacy v1 full-key Bloom filter (bit 7 = 0)
    var bf_v1 = try BloomFilter.initWithVersion(testing.allocator, 3, bloom_mod.default_bits_per_key, .v1_dual_wyhash_mod);
    defer bf_v1.deinit(testing.allocator);
    bf_v1.add(k1);
    bf_v1.add(k2);
    bf_v1.add(k3);
    var bf_buf: std.ArrayList(u8) = .empty;
    defer bf_buf.deinit(testing.allocator);
    try bf_v1.serialize(&bf_buf, testing.allocator);
    try testing.expectEqual(@as(u8, 0), bf_buf.items[4] & bloom_mod.v2_hash_flag);
    const bf_off = offset;
    try sio.pwriteAll(h, bf_buf.items, offset);
    offset += bf_buf.items.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(bf_buf.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const bf_sz: u32 = @intCast(bf_buf.items.len + 4);

    // Legacy v1 prefix Bloom filter (bit 7 = 0)
    const acme_pfx = bloom_mod.extractKeyPrefix(k1).?;
    const beta_pfx = bloom_mod.extractKeyPrefix(k3).?;
    var pbf_v1 = try BloomFilter.initWithVersion(testing.allocator, 2, bloom_mod.default_bits_per_key, .v1_dual_wyhash_mod);
    defer pbf_v1.deinit(testing.allocator);
    pbf_v1.add(acme_pfx);
    pbf_v1.add(beta_pfx);
    var pbf_buf: std.ArrayList(u8) = .empty;
    defer pbf_buf.deinit(testing.allocator);
    try pbf_v1.serialize(&pbf_buf, testing.allocator);
    try testing.expectEqual(@as(u8, 0), pbf_buf.items[4] & bloom_mod.v2_hash_flag);
    const pbf_off = offset;
    try sio.pwriteAll(h, pbf_buf.items, offset);
    offset += pbf_buf.items.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(pbf_buf.items), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const pbf_sz: u32 = @intCast(pbf_buf.items.len + 4);

    // Range tombstones (0)
    var rt_raw = [_]u8{ 0, 0, 0, 0 };
    const rt_off = offset;
    try sio.pwriteAll(h, &rt_raw, offset);
    offset += rt_raw.len;
    std.mem.writeInt(u32, &crc_b, Crc32c.hash(&rt_raw), .little);
    try sio.pwriteAll(h, &crc_b, offset);
    offset += 4;
    const rt_sz: u32 = @intCast(rt_raw.len + 4);

    // Legacy ZDBSST01 footer
    var ftr: [footer_bytes]u8 = undefined;
    std.mem.writeInt(u64, ftr[0..8], idx_off, .little);
    std.mem.writeInt(u32, ftr[8..12], idx_sz, .little);
    std.mem.writeInt(u64, ftr[12..20], bf_off, .little);
    std.mem.writeInt(u32, ftr[20..24], bf_sz, .little);
    std.mem.writeInt(u64, ftr[24..32], pbf_off, .little);
    std.mem.writeInt(u32, ftr[32..36], pbf_sz, .little);
    std.mem.writeInt(u64, ftr[36..44], rt_off, .little);
    std.mem.writeInt(u32, ftr[44..48], rt_sz, .little);
    std.mem.writeInt(u64, ftr[48..56], 1, .little);
    std.mem.writeInt(u64, ftr[56..64], 3, .little);
    std.mem.writeInt(u64, ftr[64..72], 3, .little);
    std.mem.writeInt(u32, ftr[72..76], Crc32c.hash(ftr[0..72]), .little);
    std.mem.writeInt(u64, ftr[76..84], sstable_magic, .little);
    try sio.pwriteAll(h, &ftr, offset);
    sio.close(h);

    const r = try SstableReader.open(testing.allocator, sio, path);
    defer r.close();
    try testing.expectEqual(bloom_mod.HashVersion.v1_dual_wyhash_mod, r.bloom.hash_version);
    try testing.expectEqual(bloom_mod.HashVersion.v1_dual_wyhash_mod, r.prefix_bloom.hash_version);

    // Zero false negatives across point reads and prefix Bloom checks!
    try testing.expect(r.mayContain(k1));
    try testing.expect(r.mayContain(k2));
    try testing.expect(r.mayContain(k3));
    try testing.expect(r.mayContainPrefix(acme_pfx));
    try testing.expect(r.mayContainPrefix(beta_pfx));

    const r1 = try r.get(k1, 10, testing.allocator);
    defer r1.deinit(testing.allocator);
    try testing.expectEqualStrings("val-acme-1", r1.found.value);

    const r2 = try r.get(k2, 10, testing.allocator);
    defer r2.deinit(testing.allocator);
    try testing.expectEqualStrings("val-acme-2", r2.found.value);

    const r3 = try r.get(k3, 10, testing.allocator);
    defer r3.deinit(testing.allocator);
    try testing.expectEqualStrings("val-beta-1", r3.found.value);
}

test "SstableReader index keys slice zero-alloc into retained index_block_buf" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(9090);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    // Multi-block SSTable: verify every BlockHandle.last_key points inside r.index_block_buf.
    {
        var b = try SstableBuilder.init(testing.allocator, sio, "sst/zero_alloc_idx.sst", .{ .block_bytes = 256 });
        defer b.deinit();
        for (0..64) |i| {
            var kbuf: [24]u8 = undefined;
            var vbuf: [48]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "k-{d:0>4}", .{i});
            const v = try std.fmt.bufPrint(&vbuf, "payload-value-{d:0>4}", .{i});
            try b.addEntry(.{ .key = k, .seq = 1, .kind = .put, .value = v });
        }
        const st = try b.finish();
        defer st.deinit(testing.allocator);

        const r = try SstableReader.open(testing.allocator, sio, "sst/zero_alloc_idx.sst");
        defer r.close();

        try testing.expect(r.blocks.len > 1);
        const buf_start = @intFromPtr(r.index_block_buf.ptr);
        const buf_end = buf_start + r.index_block_buf.len;
        for (r.blocks) |blk| {
            const k_start = @intFromPtr(blk.last_key.ptr);
            try testing.expect(k_start >= buf_start and k_start + blk.last_key.len <= buf_end);
        }

        const res = try r.get("k-0042", 1, testing.allocator);
        defer res.deinit(testing.allocator);
        try testing.expectEqualStrings("payload-value-0042", res.found.value);
    }

    // Zero-block SSTable (range tombstone only): opens and closes cleanly with zero leaks.
    {
        var b = try SstableBuilder.init(testing.allocator, sio, "sst/zero_blocks_rt.sst", .{});
        defer b.deinit();
        try b.addRangeTombstone(.{ .start_key = "a", .end_key = "z", .seq = 5 });
        const st = try b.finish();
        defer st.deinit(testing.allocator);

        const r = try SstableReader.open(testing.allocator, sio, "sst/zero_blocks_rt.sst");
        defer r.close();
        try testing.expectEqual(@as(usize, 0), r.blocks.len);
        try testing.expectEqual(@as(usize, 4), r.index_block_buf.len);
        const res = try r.get("m", 5, testing.allocator);
        try testing.expectEqual(@as(u64, 5), res.deleted);
    }
}
