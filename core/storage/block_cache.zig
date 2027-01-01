const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

pub const default_max_bytes: usize = 32 * 1024 * 1024;
pub const num_shards: usize = 16;
const multi_shard_min_bytes: usize = num_shards * 16 * 1024; // 256 KiB

pub const can_use_threads: bool = !builtin.single_threaded and builtin.os.tag != .freestanding;

fn syncIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

/// Cross-target Mutex wrapper backed by Zig 0.17.1 `std.Io.Mutex` on threaded targets
/// and zero-cost no-op on freestanding/single-threaded targets (e.g. `wasm32-freestanding`).
pub const SyncMutex = struct {
    inner: if (can_use_threads) std.Io.Mutex else void = if (can_use_threads) .init else {},

    pub const init: SyncMutex = .{};

    pub inline fn lock(self: *SyncMutex) void {
        if (comptime can_use_threads) {
            if (self.inner.tryLock()) {
                @branchHint(.likely);
                return;
            }
            self.lockContended();
        }
    }

    fn lockContended(self: *SyncMutex) void {
        @branchHint(.cold);
        var spins: u32 = 0;
        while (spins < 64) : (spins += 1) {
            std.atomic.spinLoopHint();
            if (self.inner.tryLock()) return;
        }
        self.inner.lockUncancelable(syncIo());
    }

    pub inline fn unlock(self: *SyncMutex) void {
        if (comptime can_use_threads) {
            self.inner.unlock(syncIo());
        }
    }
};

/// Cross-target Reader-Writer lock backed by Zig 0.17.1 `std.Io.RwLock`.
pub const SyncRwLock = struct {
    inner: if (can_use_threads) std.Io.RwLock else void = if (can_use_threads) .init else {},

    pub const init: SyncRwLock = .{};

    pub inline fn lock(self: *SyncRwLock) void {
        if (comptime can_use_threads) {
            self.inner.lockUncancelable(syncIo());
        }
    }

    pub inline fn unlock(self: *SyncRwLock) void {
        if (comptime can_use_threads) {
            self.inner.unlock(syncIo());
        }
    }

    pub inline fn lockShared(self: *SyncRwLock) void {
        if (comptime can_use_threads) {
            self.inner.lockSharedUncancelable(syncIo());
        }
    }

    pub inline fn unlockShared(self: *SyncRwLock) void {
        if (comptime can_use_threads) {
            self.inner.unlockShared(syncIo());
        }
    }
};

/// Cross-target Condition variable backed by Zig 0.17.1 `std.Io.Condition`.
pub const SyncCond = struct {
    inner: if (can_use_threads) std.Io.Condition else void = if (can_use_threads) .init else {},

    pub const init: SyncCond = .{};

    pub inline fn wait(self: *SyncCond, mutex: *SyncMutex) void {
        if (comptime can_use_threads) {
            self.inner.waitUncancelable(syncIo(), &mutex.inner);
        }
    }

    pub inline fn signal(self: *SyncCond) void {
        if (comptime can_use_threads) {
            self.inner.signal(syncIo());
        }
    }

    pub inline fn broadcast(self: *SyncCond) void {
        if (comptime can_use_threads) {
            self.inner.broadcast(syncIo());
        }
    }
};

pub const BlockKey = struct {
    file_id: u64,
    block_offset: u64,
};

pub const BlockCacheStats = struct {
    hits: u64,
    misses: u64,
    evictions: u64,
    current_bytes: usize,
    max_bytes: usize,
};

const Segment = enum(u8) {
    probationary = 0,
    protected = 1,
};

const CacheNode = struct {
    key: BlockKey,
    data: []u8,
    slice_start: usize = 0,
    slice_end: usize = 0,
    segment: Segment,
    refcount: std.atomic.Value(u32) = .init(1),
    prev: ?*CacheNode = null,
    next: ?*CacheNode = null,

    inline fn retain(self: *CacheNode) void {
        _ = self.refcount.fetchAdd(1, .monotonic);
    }

    inline fn release(self: *CacheNode, allocator: Allocator) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            allocator.free(self.data);
            allocator.destroy(self);
        }
    }
};

/// Zero-copy refcounted handle to a cached SSTable block.
/// Keeps the underlying slice alive even if the block is concurrently evicted or invalidated.
pub const PinnedBlock = struct {
    node: *CacheNode,
    allocator: Allocator,

    pub inline fn bytes(self: PinnedBlock) []const u8 {
        return self.node.data[self.node.slice_start..self.node.slice_end];
    }

    pub inline fn release(self: PinnedBlock) void {
        self.node.release(self.allocator);
    }
};

const EvictedBatch = struct {
    stack: [16]*CacheNode = undefined,
    stack_len: usize = 0,
    overflow: std.ArrayList(*CacheNode) = .empty,

    fn append(self: *EvictedBatch, allocator: Allocator, node: *CacheNode) void {
        if (self.stack_len < self.stack.len) {
            self.stack[self.stack_len] = node;
            self.stack_len += 1;
        } else {
            self.overflow.append(allocator, node) catch {
                node.release(allocator);
            };
        }
    }

    fn releaseAll(self: *EvictedBatch, allocator: Allocator) void {
        for (self.stack[0..self.stack_len]) |node| {
            node.release(allocator);
        }
        for (self.overflow.items) |node| {
            node.release(allocator);
        }
        self.overflow.deinit(allocator);
        self.stack_len = 0;
        self.overflow = .empty;
    }
};

const LruList = struct {
    head: ?*CacheNode = null, // MRU
    tail: ?*CacheNode = null, // LRU
    bytes: usize = 0,

    fn pushFront(self: *LruList, node: *CacheNode) void {
        node.prev = null;
        node.next = self.head;
        if (self.head) |h| {
            h.prev = node;
        } else {
            self.tail = node;
        }
        self.head = node;
        self.bytes += node.data.len;
    }

    fn remove(self: *LruList, node: *CacheNode) void {
        if (node.prev) |p| {
            p.next = node.next;
        } else {
            self.head = node.next;
        }
        if (node.next) |n| {
            n.prev = node.prev;
        } else {
            self.tail = node.prev;
        }
        node.prev = null;
        node.next = null;
        self.bytes -= node.data.len;
    }

    fn popBack(self: *LruList) ?*CacheNode {
        const t = self.tail orelse return null;
        self.remove(t);
        return t;
    }
};

const BlockKeyContext = struct {
    pub fn hash(_: @This(), key: BlockKey) u64 {
        const h = hashBlockKey(key);
        // Low bits [31..0] drive HashMapUnmanaged slot indexing (independent of shardIndex's
        // top-4 / upper-32 bit selection). Replace top 7 fingerprint bits [63..57] with
        // independent mixed bits so neither slots nor fingerprints cluster inside a shard.
        return (h & 0x01FF_FFFF_FFFF_FFFF) | (((h >> 25) ^ (h >> 53)) << 57);
    }

    pub fn eql(_: @This(), a: BlockKey, b: BlockKey) bool {
        return a.file_id == b.file_id and a.block_offset == b.block_offset;
    }
};

fn hashBlockKey(key: BlockKey) u64 {
    var h: u64 = key.file_id *% 0x9e3779b97f4a7c15;
    h ^= key.block_offset *% 0xbf58476d1ce4e5b9;
    h ^= h >> 30;
    h *%= 0xbf58476d1ce4e5b9;
    h ^= h >> 27;
    h *%= 0x94d049bb133111eb;
    h ^= h >> 31;
    return h;
}

const CacheShard = struct {
    mutex: SyncMutex align(std.atomic.cache_line) = .init,
    map: std.HashMapUnmanaged(BlockKey, *CacheNode, BlockKeyContext, 80) = .empty,
    probationary: LruList = .{},
    protected: LruList = .{},
    used_bytes: usize = 0,
    max_bytes: usize = 0,
    protected_max_bytes: usize = 0,
    hits: u64 = 0,
    misses: u64 = 0,
    evictions: u64 = 0,

    comptime {
        std.debug.assert(num_shards == 16);
        std.debug.assert(@alignOf(CacheShard) >= std.atomic.cache_line);
        std.debug.assert(@sizeOf(CacheShard) % std.atomic.cache_line == 0);
    }

    fn deinit(self: *CacheShard, allocator: Allocator) void {
        var it = self.map.valueIterator();
        while (it.next()) |node_ptr| {
            node_ptr.*.release(allocator);
        }
        self.map.deinit(allocator);
        self.probationary = .{};
        self.protected = .{};
        self.used_bytes = 0;
    }

    fn listFor(self: *CacheShard, seg: Segment) *LruList {
        return switch (seg) {
            .probationary => &self.probationary,
            .protected => &self.protected,
        };
    }

    fn promoteToProtected(self: *CacheShard, node: *CacheNode) void {
        if (node.segment == .protected) {
            if (self.protected.head == node) return;
            self.protected.remove(node);
            self.protected.pushFront(node);
            return;
        }
        if (self.protected_max_bytes == 0 or node.data.len > self.protected_max_bytes) {
            // Keep in probationary MRU if protected segment cannot fit this block
            if (self.probationary.head == node) return;
            self.probationary.remove(node);
            self.probationary.pushFront(node);
            return;
        }
        self.probationary.remove(node);
        node.segment = .protected;
        self.protected.pushFront(node);

        // Demote LRU entries from protected back to probationary MRU if protected exceeds its cap
        while (self.protected.bytes > self.protected_max_bytes) {
            const demoted = self.protected.popBack() orelse break;
            demoted.segment = .probationary;
            self.probationary.pushFront(demoted);
        }
    }
};

/// Thread-safe sharded SLRU (Segmented LRU: Probationary + Protected) global SSTable block cache.
/// Keyed by `(file_id, block_offset)` with per-shard hit/miss/eviction/byte accounting (zero global
/// atomic cache-line contention across shards) and zero-UAF refcounted `PinnedBlock` handles.
pub const BlockCache = struct {
    allocator: Allocator,
    max_bytes: usize,
    active_shards: usize,
    shards: [num_shards]CacheShard align(std.atomic.cache_line),

    // Used only when `max_bytes == 0` (cache disabled).
    disabled_misses: std.atomic.Value(u64) = .init(0),

    pub fn init(allocator: Allocator, max_bytes: usize) BlockCache {
        const use_shards: usize = if (max_bytes >= multi_shard_min_bytes) num_shards else 1;
        return initWithShards(allocator, max_bytes, use_shards);
    }

    pub fn initWithShards(allocator: Allocator, max_bytes: usize, shard_count: usize) BlockCache {
        const clamped_shards: usize = std.math.clamp(shard_count, 1, num_shards);
        var self = BlockCache{
            .allocator = allocator,
            .max_bytes = max_bytes,
            .active_shards = clamped_shards,
            .shards = undefined,
        };
        const base_budget = if (max_bytes == 0) 0 else max_bytes / clamped_shards;
        const remainder = if (max_bytes == 0) 0 else max_bytes % clamped_shards;
        for (0..num_shards) |i| {
            const budget = if (i < clamped_shards)
                base_budget + (if (i < remainder) @as(usize, 1) else 0)
            else
                0;
            const prot_budget = (budget * 4) / 5; // 80% protected, 20% probationary floor
            self.shards[i] = .{
                .max_bytes = budget,
                .protected_max_bytes = prot_budget,
            };
        }
        return self;
    }

    pub fn create(allocator: Allocator, max_bytes: usize) Allocator.Error!*BlockCache {
        const ptr = try allocator.create(BlockCache);
        ptr.* = init(allocator, max_bytes);
        return ptr;
    }

    pub fn destroy(self: *BlockCache) void {
        const alloc = self.allocator;
        self.deinit();
        alloc.destroy(self);
    }

    pub fn deinit(self: *BlockCache) void {
        for (&self.shards) |*shard| {
            shard.mutex.lock();
            shard.deinit(self.allocator);
            shard.mutex.unlock();
        }
    }

    inline fn shardIndex(self: *const BlockCache, key: BlockKey) usize {
        if (self.active_shards == 1) return 0;
        const h = hashBlockKey(key);
        if (self.active_shards == num_shards) return @intCast(h >> 60);
        return @intCast((h >> 32) % self.active_shards);
    }

    /// Fast read-only check whether a block is currently cached, without mutating LRU or hit/miss counters.
    pub fn hasBlock(self: *BlockCache, file_id: u64, block_offset: u64) bool {
        if (self.max_bytes == 0) return false;
        const key = BlockKey{ .file_id = file_id, .block_offset = block_offset };
        const shard = &self.shards[self.shardIndex(key)];

        shard.mutex.lock();
        defer shard.mutex.unlock();

        return shard.map.contains(key);
    }

    /// Zero-copy refcounted lookup returning a pinned handle to the cached block bytes.
    /// Avoids per-read 8 KiB heap allocation and `memcpy` on hot SSTable reads.
    pub fn getPinned(self: *BlockCache, file_id: u64, block_offset: u64) ?PinnedBlock {
        if (self.max_bytes == 0) {
            _ = self.disabled_misses.fetchAdd(1, .monotonic);
            return null;
        }
        const key = BlockKey{ .file_id = file_id, .block_offset = block_offset };
        const shard = &self.shards[self.shardIndex(key)];

        shard.mutex.lock();
        defer shard.mutex.unlock();

        const node = shard.map.get(key) orelse {
            shard.misses += 1;
            return null;
        };

        node.retain();
        shard.promoteToProtected(node);
        shard.hits += 1;
        return .{ .node = node, .allocator = self.allocator };
    }

    /// Inserts an already-allocated `owned_buf` buffer exposing zero-copy slice `[slice_start..slice_end]`,
    /// taking ownership of `owned_buf` (on success; on `error.OutOfMemory`, caller retains ownership).
    /// When the block cannot be cached (cache disabled, oversized, or map OOM), returns an uncached
    /// refcounted `PinnedBlock` whose `release()` frees `owned_buf`.
    pub fn putOwnedSliceAndPin(
        self: *BlockCache,
        file_id: u64,
        block_offset: u64,
        owned_buf: []u8,
        slice_start: usize,
        slice_end: usize,
    ) Allocator.Error!PinnedBlock {
        std.debug.assert(slice_start <= slice_end and slice_end <= owned_buf.len);
        const key = BlockKey{ .file_id = file_id, .block_offset = block_offset };

        if (self.max_bytes == 0 or owned_buf.len == 0) {
            const node = try self.allocator.create(CacheNode);
            node.* = .{
                .key = key,
                .data = owned_buf,
                .slice_start = slice_start,
                .slice_end = slice_end,
                .segment = .probationary,
                .refcount = .init(1),
            };
            return .{ .node = node, .allocator = self.allocator };
        }

        const shard = &self.shards[self.shardIndex(key)];
        var evicted = EvictedBatch{};
        defer evicted.releaseAll(self.allocator);

        var free_owned_after_unlock = false;
        var result: ?PinnedBlock = null;
        {
            shard.mutex.lock();
            defer shard.mutex.unlock();

            if (shard.max_bytes > 0 and owned_buf.len <= shard.max_bytes) {
                if (shard.map.get(key)) |existing| {
                    // Another concurrent reader populated this immutable SSTable block first; reuse it!
                    existing.retain();
                    shard.promoteToProtected(existing);
                    free_owned_after_unlock = true;
                    result = .{ .node = existing, .allocator = self.allocator };
                } else {
                    const node = try self.allocator.create(CacheNode);
                    node.* = .{
                        .key = key,
                        .data = owned_buf,
                        .slice_start = slice_start,
                        .slice_end = slice_end,
                        .segment = .probationary,
                        .refcount = .init(2), // 1 for cache + 1 for returned PinnedBlock
                    };

                    if (shard.map.put(self.allocator, key, node)) |_| {
                        shard.probationary.pushFront(node);
                        shard.used_bytes += owned_buf.len;
                        self.evictOverBudgetLocked(shard, &evicted);
                        result = .{ .node = node, .allocator = self.allocator };
                    } else |_| {
                        // Fall back to standalone uncached PinnedBlock on cache map OOM
                        node.refcount = .init(1);
                        result = .{ .node = node, .allocator = self.allocator };
                    }
                }
            }
        }

        if (free_owned_after_unlock) {
            self.allocator.free(owned_buf);
        }
        if (result) |pinned| return pinned;

        // Oversized for shard budget -> return standalone uncached PinnedBlock
        const node = try self.allocator.create(CacheNode);
        node.* = .{
            .key = key,
            .data = owned_buf,
            .slice_start = slice_start,
            .slice_end = slice_end,
            .segment = .probationary,
            .refcount = .init(1),
        };
        return .{ .node = node, .allocator = self.allocator };
    }

    /// Inserts an already-allocated `owned_data` buffer (taking ownership if cached, or returning
    /// `null` without freeing if uncacheable) and returns a pinned zero-copy handle.
    pub fn putOwnedAndPin(self: *BlockCache, file_id: u64, block_offset: u64, owned_data: []u8) ?PinnedBlock {
        if (self.max_bytes == 0 or owned_data.len == 0) return null;
        const key = BlockKey{ .file_id = file_id, .block_offset = block_offset };
        const shard = &self.shards[self.shardIndex(key)];

        var evicted = EvictedBatch{};
        defer evicted.releaseAll(self.allocator);

        var free_owned_after_unlock = false;
        var result: ?PinnedBlock = null;
        {
            shard.mutex.lock();
            defer shard.mutex.unlock();

            if (shard.max_bytes == 0 or owned_data.len > shard.max_bytes) return null;

            if (shard.map.get(key)) |existing| {
                // Another concurrent reader populated this immutable SSTable block first; reuse it!
                existing.retain();
                shard.promoteToProtected(existing);
                free_owned_after_unlock = true;
                result = .{ .node = existing, .allocator = self.allocator };
            } else {
                const node = self.allocator.create(CacheNode) catch return null;
                node.* = .{
                    .key = key,
                    .data = owned_data,
                    .slice_start = 0,
                    .slice_end = owned_data.len,
                    .segment = .probationary,
                    .refcount = .init(2), // 1 for cache + 1 for returned PinnedBlock
                };

                shard.map.put(self.allocator, key, node) catch {
                    self.allocator.destroy(node);
                    return null;
                };

                shard.probationary.pushFront(node);
                shard.used_bytes += owned_data.len;
                self.evictOverBudgetLocked(shard, &evicted);
                result = .{ .node = node, .allocator = self.allocator };
            }
        }

        if (free_owned_after_unlock) {
            self.allocator.free(owned_data);
        }
        return result;
    }

    /// Looks up `(file_id, block_offset)` and returns an owned copy allocated via `allocator`.
    /// On hit, promotes the entry to MRU / protected segment and increments `hits`.
    /// On miss (or OOM during copy), increments `misses` and returns `null`.
    pub fn get(self: *BlockCache, allocator: Allocator, file_id: u64, block_offset: u64) ?[]u8 {
        const pinned = self.getPinned(file_id, block_offset) orelse return null;
        defer pinned.release();
        return allocator.dupe(u8, pinned.bytes()) catch null;
    }

    /// Inserts or updates `(file_id, block_offset) -> data` into the probationary MRU head,
    /// evicting LRU entries when over the shard byte budget.
    pub fn put(self: *BlockCache, file_id: u64, block_offset: u64, data: []const u8) void {
        if (self.max_bytes == 0 or data.len == 0) return;
        const key = BlockKey{ .file_id = file_id, .block_offset = block_offset };
        const shard = &self.shards[self.shardIndex(key)];

        var evicted = EvictedBatch{};
        defer evicted.releaseAll(self.allocator);

        shard.mutex.lock();
        defer shard.mutex.unlock();

        if (shard.max_bytes == 0 or data.len > shard.max_bytes) return;

        if (shard.map.get(key)) |existing| {
            // Replace node safely without mutating `existing.data` while pinned readers may reference it.
            const new_data = self.allocator.dupe(u8, data) catch return;
            const new_node = self.allocator.create(CacheNode) catch {
                self.allocator.free(new_data);
                return;
            };
            const old_len = existing.data.len;
            const seg = existing.segment;
            const seg_list = shard.listFor(seg);
            seg_list.remove(existing);
            new_node.* = .{
                .key = key,
                .data = new_data,
                .slice_start = 0,
                .slice_end = new_data.len,
                .segment = seg,
                .refcount = .init(1),
            };
            shard.map.putAssumeCapacity(key, new_node);
            seg_list.pushFront(new_node);
            evicted.append(self.allocator, existing);

            shard.used_bytes = shard.used_bytes - old_len + new_data.len;
            if (seg == .protected) {
                while (shard.protected.bytes > shard.protected_max_bytes) {
                    const demoted = shard.protected.popBack() orelse break;
                    demoted.segment = .probationary;
                    shard.probationary.pushFront(demoted);
                }
            }
            self.evictOverBudgetLocked(shard, &evicted);
            return;
        }

        const dup = self.allocator.dupe(u8, data) catch return;
        const node = self.allocator.create(CacheNode) catch {
            self.allocator.free(dup);
            return;
        };
        node.* = .{
            .key = key,
            .data = dup,
            .slice_start = 0,
            .slice_end = dup.len,
            .segment = .probationary,
            .refcount = .init(1),
        };

        shard.map.put(self.allocator, key, node) catch {
            self.allocator.free(dup);
            self.allocator.destroy(node);
            return;
        };

        shard.probationary.pushFront(node);
        shard.used_bytes += dup.len;

        self.evictOverBudgetLocked(shard, &evicted);
    }

    fn evictOverBudgetLocked(self: *BlockCache, shard: *CacheShard, evicted: *EvictedBatch) void {
        while (shard.used_bytes > shard.max_bytes) {
            const victim = shard.probationary.popBack() orelse shard.protected.popBack() orelse break;
            _ = shard.map.remove(victim.key);
            const vlen = victim.data.len;
            shard.used_bytes -= vlen;
            shard.evictions += 1;
            evicted.append(self.allocator, victim);
        }
    }

    fn matchesAnyFileId(file_ids: []const u64, target: u64) bool {
        for (file_ids) |id| {
            if (id == target) return true;
        }
        return false;
    }

    /// Invalidates and frees all cached blocks belonging to any file in `file_ids` in a single pass per shard.
    pub fn invalidateFiles(self: *BlockCache, file_ids: []const u64) void {
        if (self.max_bytes == 0 or file_ids.len == 0) return;

        var removed_keys: std.ArrayList(BlockKey) = .empty;
        defer removed_keys.deinit(self.allocator);

        for (0..self.active_shards) |i| {
            const shard = &self.shards[i];
            var evicted = EvictedBatch{};
            defer evicted.releaseAll(self.allocator);

            {
                shard.mutex.lock();
                defer shard.mutex.unlock();

                removed_keys.clearRetainingCapacity();
                var kit = shard.map.keyIterator();
                while (kit.next()) |k| {
                    if (matchesAnyFileId(file_ids, k.file_id)) {
                        removed_keys.append(self.allocator, k.*) catch continue;
                    }
                }

                for (removed_keys.items) |k| {
                    if (shard.map.fetchRemove(k)) |kv| {
                        const node = kv.value;
                        shard.listFor(node.segment).remove(node);
                        const nlen = node.data.len;
                        shard.used_bytes -= nlen;
                        evicted.append(self.allocator, node);
                    }
                }
            }
        }
    }

    /// Invalidates and frees all cached blocks belonging to `file_id` (e.g. after SSTable compaction).
    pub fn invalidateFile(self: *BlockCache, file_id: u64) void {
        self.invalidateFiles(&.{file_id});
    }

    pub fn stats(self: *BlockCache) BlockCacheStats {
        var hits: u64 = 0;
        var misses: u64 = self.disabled_misses.load(.monotonic);
        var evictions: u64 = 0;
        var cur_bytes: usize = 0;
        for (0..self.active_shards) |i| {
            const shard = &self.shards[i];
            shard.mutex.lock();
            hits += shard.hits;
            misses += shard.misses;
            evictions += shard.evictions;
            cur_bytes += shard.used_bytes;
            shard.mutex.unlock();
        }
        return .{
            .hits = hits,
            .misses = misses,
            .evictions = evictions,
            .current_bytes = cur_bytes,
            .max_bytes = self.max_bytes,
        };
    }
};

test "BlockCache SLRU hit/miss, protected promotion, scan-resistant eviction, invalidation, and zero leaks" {
    const testing = std.testing;

    // 500-byte budget (1 shard -> exact deterministic accounting; protected cap = 400 bytes)
    var cache = BlockCache.init(testing.allocator, 500);
    defer cache.deinit();

    // Miss on empty cache
    try testing.expect(cache.get(testing.allocator, 1, 0) == null);
    try testing.expectEqual(@as(u64, 0), cache.stats().hits);
    try testing.expectEqual(@as(u64, 1), cache.stats().misses);

    const b1: [100]u8 = @splat('A');
    const b2: [100]u8 = @splat('B');
    const b3: [100]u8 = @splat('C');
    const b4: [100]u8 = @splat('D');
    const b5: [100]u8 = @splat('E');
    const b6: [100]u8 = @splat('F');

    cache.put(1, 0, &b1);
    cache.put(1, 100, &b2);
    cache.put(2, 0, &b3);
    try testing.expectEqual(@as(usize, 300), cache.stats().current_bytes);

    // Read (1, 0) twice -> promotes (1, 0) into protected segment!
    {
        const got = cache.get(testing.allocator, 1, 0).?;
        defer testing.allocator.free(got);
        try testing.expectEqualSlices(u8, &b1, got);
    }
    try testing.expectEqual(@as(u64, 1), cache.stats().hits);

    // Now flood with one-time scan blocks (b4, b5, b6) -> total would exceed 500 bytes.
    // Probationary blocks (1, 100), (2, 0) should be evicted BEFORE protected hot block (1, 0)!
    cache.put(3, 0, &b4);
    cache.put(3, 100, &b5);
    cache.put(3, 200, &b6);

    try testing.expect(cache.stats().evictions >= 1);
    try testing.expect(cache.stats().current_bytes <= 500);

    // Hot protected block (1, 0) MUST still be cached (SLRU scan resistance!)
    {
        const got_hot = cache.get(testing.allocator, 1, 0).?;
        defer testing.allocator.free(got_hot);
        try testing.expectEqualSlices(u8, &b1, got_hot);
    }

    // Oldest untouched probationary block (1, 100) was evicted
    try testing.expect(cache.get(testing.allocator, 1, 100) == null);

    // Invalidate file 3 -> removes all file 3 blocks while preserving file 1
    const bytes_before_inv = cache.stats().current_bytes;
    cache.invalidateFile(3);
    try testing.expect(cache.stats().current_bytes < bytes_before_inv);
    try testing.expect(cache.get(testing.allocator, 3, 200) == null);
    {
        const still_there = cache.get(testing.allocator, 1, 0).?;
        defer testing.allocator.free(still_there);
        try testing.expectEqualSlices(u8, &b1, still_there);
    }

    // Invalidate file 1 -> cache empty
    cache.invalidateFile(1);
    cache.invalidateFile(2);
    try testing.expectEqual(@as(usize, 0), cache.stats().current_bytes);
}

test "BlockCache multi-threaded sharded concurrent get/put/invalidate stress test" {
    if (comptime !can_use_threads) return;
    const testing = std.testing;

    var cache = BlockCache.initWithShards(testing.allocator, 64 * 1024, num_shards);
    defer cache.deinit();

    const WorkerCtx = struct {
        cache: *BlockCache,
        tid: u64,
        failed: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            var buf: [256]u8 = undefined;
            for (0..200) |i| {
                const file_id: u64 = (ctx.tid % 4) + 1;
                const off: u64 = @intCast((i % 32) * 256);
                @memset(&buf, @intCast((file_id * 31 + (i % 32)) & 0xFF));
                ctx.cache.put(file_id, off, &buf);

                if (ctx.cache.get(testing.allocator, file_id, off)) |got| {
                    defer testing.allocator.free(got);
                    if (got.len != 256) {
                        ctx.failed.store(true, .monotonic);
                        return;
                    }
                    // Every byte in a block must be identical (no torn read!)
                    const first = got[0];
                    for (got[1..]) |b| {
                        if (b != first) {
                            ctx.failed.store(true, .monotonic);
                            return;
                        }
                    }
                }
                if (i % 50 == 49) {
                    ctx.cache.invalidateFile(file_id);
                }
            }
        }
    };

    var failed = std.atomic.Value(bool).init(false);
    var threads: [4]std.Thread = undefined;
    for (0..threads.len) |t| {
        threads[t] = try std.Thread.spawn(.{}, WorkerCtx.run, .{WorkerCtx{
            .cache = &cache,
            .tid = t,
            .failed = &failed,
        }});
    }
    for (threads) |th| th.join();

    try testing.expect(!failed.load(.monotonic));
    const st = cache.stats();
    try testing.expect(st.hits > 0);
    try testing.expect(st.current_bytes <= st.max_bytes);
}

test "BlockCache hasBlock, invalidateFiles, and putOwnedSliceAndPin zero-copy slicing" {
    const testing = std.testing;
    var cache = BlockCache.init(testing.allocator, 4096);
    defer cache.deinit();

    // hasBlock does not mutate hits or misses
    try testing.expect(!cache.hasBlock(10, 0));
    try testing.expectEqual(@as(u64, 0), cache.stats().hits);
    try testing.expectEqual(@as(u64, 0), cache.stats().misses);

    // putOwnedSliceAndPin exposes exact [5..5+len] subslice while freeing whole owned_buf on release
    const raw = try testing.allocator.alloc(u8, 25);
    @memcpy(raw[0..5], "HDR00");
    @memcpy(raw[5..21], "0123456789ABCDEF");
    @memcpy(raw[21..25], "CRCC");

    const pinned = try cache.putOwnedSliceAndPin(10, 128, raw, 5, 21);
    try testing.expectEqualStrings("0123456789ABCDEF", pinned.bytes());
    pinned.release();

    try testing.expect(cache.hasBlock(10, 128));
    try testing.expectEqual(@as(u64, 0), cache.stats().hits);
    try testing.expectEqual(@as(u64, 0), cache.stats().misses);

    // Re-read via getPinned returns the exact subslice
    const pinned2 = cache.getPinned(10, 128).?;
    try testing.expectEqualStrings("0123456789ABCDEF", pinned2.bytes());
    pinned2.release();
    try testing.expectEqual(@as(u64, 1), cache.stats().hits);

    // invalidateFiles removes multiple file IDs in a single pass while keeping others intact
    cache.put(11, 0, "file-11");
    cache.put(12, 0, "file-12");
    cache.put(13, 0, "file-13");
    cache.invalidateFiles(&.{ 10, 12 });

    try testing.expect(!cache.hasBlock(10, 128));
    try testing.expect(cache.hasBlock(11, 0));
    try testing.expect(!cache.hasBlock(12, 0));
    try testing.expect(cache.hasBlock(13, 0));
}

test "BlockCache shard distribution, orthogonal HashMap low bits, and MRU head guard" {
    const testing = std.testing;

    var cache16 = BlockCache.initWithShards(testing.allocator, 256 * 1024, num_shards);
    defer cache16.deinit();

    // Keys landing in shard 0 must spread across all 16 low-4-bit HashMap buckets (no clustering!)
    var low4_counts: [16]usize = @splat(0);
    var shard_counts: [num_shards]usize = @splat(0);
    for (0..4096) |i| {
        const key = BlockKey{ .file_id = (i / 64) + 1, .block_offset = (i % 64) * 4096 };
        const s = cache16.shardIndex(key);
        shard_counts[s] += 1;
        if (s == 0) {
            const mh = BlockKeyContext.hash(.{}, key);
            low4_counts[@intCast(mh & 0xF)] += 1;
        }
    }
    for (shard_counts) |c| {
        try testing.expect(c > 100);
    }
    for (low4_counts) |c| {
        try testing.expect(c > 0);
    }

    // General shard count (e.g. 5 shards) stays in bounds [0..5)
    var cache5 = BlockCache.initWithShards(testing.allocator, 256 * 1024, 5);
    defer cache5.deinit();
    var counts5: [5]usize = @splat(0);
    for (0..500) |i| {
        const s = cache5.shardIndex(.{ .file_id = 1, .block_offset = i * 4096 });
        try testing.expect(s < 5);
        counts5[s] += 1;
    }
    for (counts5) |c| try testing.expect(c > 30);

    // Repeated hits on the MRU head in protected segment keep LRU links intact
    cache16.put(1, 0, "hot-block-bytes");
    for (0..5) |_| {
        const p = cache16.getPinned(1, 0).?;
        try testing.expectEqualStrings("hot-block-bytes", p.bytes());
        p.release();
    }
    try testing.expectEqual(@as(u64, 5), cache16.stats().hits);
}
