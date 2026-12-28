const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Rng = @import("rng.zig").Rng;
const SimClock = @import("clock.zig").SimClock;
const storage_io = @import("storage_io.zig");
const network_io = @import("network_io.zig");
const StorageIO = storage_io.StorageIO;
const StorageError = storage_io.StorageError;
const FileHandle = storage_io.FileHandle;
const OpenFlags = storage_io.OpenFlags;
const NetworkIO = network_io.NetworkIO;
const NetworkError = network_io.NetworkError;
const NodeId = network_io.NodeId;
const NetMessage = network_io.NetMessage;

const can_use_threads: bool = !builtin.single_threaded and builtin.os.tag != .freestanding;

/// Lightweight cross-target RwLock (zero-cost no-op on single-threaded/wasm32 targets)
/// making `SimStorageIO` safe for multi-threaded LSM tests (e.g. background compaction + parallel readers).
const SimRwLock = struct {
    inner: if (can_use_threads) std.Io.RwLock else void = if (can_use_threads) .init else {},

    pub const init: SimRwLock = .{};

    inline fn syncIo() std.Io {
        return std.Io.Threaded.global_single_threaded.io();
    }

    pub inline fn lock(self: *SimRwLock) void {
        if (comptime can_use_threads) {
            self.inner.lockUncancelable(syncIo());
        }
    }

    pub inline fn unlock(self: *SimRwLock) void {
        if (comptime can_use_threads) {
            self.inner.unlock(syncIo());
        }
    }

    pub inline fn lockShared(self: *SimRwLock) void {
        if (comptime can_use_threads) {
            self.inner.lockSharedUncancelable(syncIo());
        }
    }

    pub inline fn unlockShared(self: *SimRwLock) void {
        if (comptime can_use_threads) {
            self.inner.unlockShared(syncIo());
        }
    }
};

pub const StorageFaultConfig = struct {
    torn_write_prob_ppm: u32 = 0,
    reorder_before_fsync: bool = false,
    bit_flip_prob_ppm: u32 = 0,
    enospc_after_bytes: ?u64 = null,
};

const DirtyWrite = struct {
    offset: u64,
    data: []u8,
};

const SimFile = struct {
    durable: std.ArrayList(u8) = .empty,
    working: std.ArrayList(u8) = .empty,
    dirty_writes: std.ArrayList(DirtyWrite) = .empty,
    exists_durable: bool = false,

    fn deinit(self: *SimFile, allocator: Allocator) void {
        self.durable.deinit(allocator);
        self.working.deinit(allocator);
        for (self.dirty_writes.items) |dw| allocator.free(dw.data);
        self.dirty_writes.deinit(allocator);
    }

    fn clearDirty(self: *SimFile, allocator: Allocator) void {
        for (self.dirty_writes.items) |dw| allocator.free(dw.data);
        self.dirty_writes.clearRetainingCapacity();
    }
};

const OpenHandle = struct {
    path: []u8,
    read: bool,
    write: bool,
};

/// Fault-injecting deterministic in-memory StorageIO for DST.
/// Supports torn writes, un-fsynced write reordering, bit flips, ENOSPC, and power-loss crash().
/// Internally synchronized with `SimRwLock` (zero-cost no-op on single-threaded/wasm32) so
/// multi-threaded LSM tests can safely run parallel `pread`/`fileSize`/`listDir` alongside mutations.
pub const SimStorageIO = struct {
    allocator: Allocator,
    rng: *Rng,
    faults: StorageFaultConfig,
    rwlock: SimRwLock = .init,
    files: std.StringHashMapUnmanaged(*SimFile) = .empty,
    dirs: std.StringHashMapUnmanaged(void) = .empty,
    handles: std.AutoHashMapUnmanaged(FileHandle, OpenHandle) = .empty,
    next_handle: FileHandle = 1,
    dir_sync_count: u64 = 0,

    pub fn init(allocator: Allocator, rng: *Rng, faults: StorageFaultConfig) SimStorageIO {
        return .{
            .allocator = allocator,
            .rng = rng,
            .faults = faults,
        };
    }

    pub fn deinit(self: *SimStorageIO) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        var hit = self.handles.valueIterator();
        while (hit.next()) |h| self.allocator.free(h.path);
        self.handles.deinit(self.allocator);

        var fit = self.files.iterator();
        while (fit.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            entry.value_ptr.*.deinit(self.allocator);
            self.allocator.destroy(entry.value_ptr.*);
        }
        self.files.deinit(self.allocator);

        var dit = self.dirs.keyIterator();
        while (dit.next()) |k| self.allocator.free(k.*);
        self.dirs.deinit(self.allocator);
    }

    pub fn storageIO(self: *SimStorageIO) StorageIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .open = openImpl,
                .close = closeImpl,
                .pread = preadImpl,
                .pwrite = pwriteImpl,
                .fsync = fsyncImpl,
                .truncate = truncateImpl,
                .fileSize = fileSizeImpl,
                .rename = renameImpl,
                .remove = removeImpl,
                .listDir = listDirImpl,
                .mkdirAll = mkdirAllImpl,
                .syncDir = syncDirImpl,
            },
        };
    }

    fn totalBytesUsedUnlocked(self: *const SimStorageIO) u64 {
        var total: u64 = 0;
        var it = self.files.valueIterator();
        while (it.next()) |f| {
            total += f.*.working.items.len;
        }
        return total;
    }

    pub fn totalBytesUsed(self: *const SimStorageIO) u64 {
        const lk = @constCast(&self.rwlock);
        lk.lockShared();
        defer lk.unlockShared();
        return self.totalBytesUsedUnlocked();
    }

    pub fn setFaultConfig(self: *SimStorageIO, faults: StorageFaultConfig) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        self.faults = faults;
    }

    /// Simulates an abrupt power-loss crash:
    /// - Closes all open file descriptors
    /// - Reverts un-fsynced writes (or applies a random subset / torn prefixes if `reorder_before_fsync` is set)
    /// - Removes files that were never fsynced
    pub fn crash(self: *SimStorageIO) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        var hit = self.handles.valueIterator();
        while (hit.next()) |h| self.allocator.free(h.path);
        self.handles.clearRetainingCapacity();

        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var fit = self.files.iterator();
        while (fit.next()) |entry| {
            const f = entry.value_ptr.*;
            if (!f.exists_durable) {
                try to_remove.append(self.allocator, entry.key_ptr.*);
                continue;
            }
            if (self.faults.reorder_before_fsync and f.dirty_writes.items.len > 0) {
                for (f.dirty_writes.items) |dw| {
                    if (self.rng.nextBool()) {
                        const apply_len = if (self.faults.torn_write_prob_ppm > 0 and dw.data.len > 1 and self.rng.chancePpm(self.faults.torn_write_prob_ppm))
                            self.rng.intRange(usize, 1, dw.data.len - 1)
                        else
                            dw.data.len;
                        try writeIntoBuffer(&f.durable, self.allocator, dw.data[0..apply_len], dw.offset);
                    }
                }
            }
            f.clearDirty(self.allocator);
            f.working.clearRetainingCapacity();
            try f.working.appendSlice(self.allocator, f.durable.items);
        }

        for (to_remove.items) |path| {
            if (self.files.fetchRemove(path)) |kv| {
                self.allocator.free(kv.key);
                kv.value.deinit(self.allocator);
                self.allocator.destroy(kv.value);
            }
        }
    }

    fn writeIntoBuffer(buf: *std.ArrayList(u8), allocator: Allocator, data: []const u8, offset: u64) Allocator.Error!void {
        const off: usize = @intCast(offset);
        const end = off + data.len;
        if (end > buf.items.len) {
            const old_len = buf.items.len;
            try buf.resize(allocator, end);
            if (off > old_len) {
                @memset(buf.items[old_len..off], 0);
            }
        }
        @memcpy(buf.items[off..end], data);
    }

    fn openImpl(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (path.len == 0) return error.InvalidPath;

        const existing = self.files.get(path);
        if (existing != null) {
            if (flags.create and flags.exclusive) return error.PathAlreadyExists;
            const f = existing.?;
            if (flags.truncate and flags.write) {
                f.working.clearRetainingCapacity();
                f.clearDirty(self.allocator);
            }
        } else {
            if (!flags.create) return error.FileNotFound;
            const f = try self.allocator.create(SimFile);
            errdefer self.allocator.destroy(f);
            f.* = .{ .exists_durable = false };
            const kdup = try self.allocator.dupe(u8, path);
            errdefer self.allocator.free(kdup);
            try self.files.put(self.allocator, kdup, f);
        }

        const handle = self.next_handle;
        self.next_handle += 1;
        const pdup = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(pdup);
        try self.handles.put(self.allocator, handle, .{
            .path = pdup,
            .read = flags.read,
            .write = flags.write,
        });
        return handle;
    }

    fn closeImpl(ptr: *anyopaque, handle: FileHandle) void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (self.handles.fetchRemove(handle)) |kv| {
            self.allocator.free(kv.value.path);
        }
    }

    fn preadImpl(ptr: *anyopaque, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lockShared();
        const n = blk: {
            defer self.rwlock.unlockShared();
            const h = self.handles.get(handle) orelse return error.InvalidHandle;
            if (!h.read) return error.AccessDenied;
            const f = self.files.get(h.path) orelse return error.FileNotFound;
            const off: usize = @intCast(offset);
            if (off >= f.working.items.len or buf.len == 0) return 0;
            const avail = f.working.items.len - off;
            const read_n = @min(avail, buf.len);
            @memcpy(buf[0..read_n], f.working.items[off .. off + read_n]);
            if (read_n == 0 or self.faults.bit_flip_prob_ppm == 0) return read_n;
            break :blk read_n;
        };

        // Re-acquire exclusive lock only when bit-flip fault injection is active (mutates `self.rng`).
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (self.faults.bit_flip_prob_ppm > 0 and self.rng.chancePpm(self.faults.bit_flip_prob_ppm)) {
            const byte_idx = self.rng.uintLessThan(usize, n);
            const bit_idx: u3 = @intCast(self.rng.uintLessThan(u32, 8));
            buf[byte_idx] ^= (@as(u8, 1) << bit_idx);
        }
        return n;
    }

    fn pwriteImpl(ptr: *anyopaque, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const h = self.handles.get(handle) orelse return error.InvalidHandle;
        if (!h.write) return error.AccessDenied;
        const f = self.files.get(h.path) orelse return error.FileNotFound;

        if (data.len == 0) return 0;
        const end = std.math.add(u64, offset, data.len) catch return error.InputOutput;
        const growth: u64 = if (end > f.working.items.len) end - f.working.items.len else 0;
        if (self.faults.enospc_after_bytes) |quota| {
            if (self.totalBytesUsedUnlocked() + growth > quota) {
                return error.NoSpaceLeft;
            }
        }

        const write_len = if (self.faults.torn_write_prob_ppm > 0 and data.len > 1 and self.rng.chancePpm(self.faults.torn_write_prob_ppm))
            self.rng.intRange(usize, 1, data.len - 1)
        else
            data.len;

        const slice = data[0..write_len];
        try writeIntoBuffer(&f.working, self.allocator, slice, offset);
        const dup = try self.allocator.dupe(u8, slice);
        errdefer self.allocator.free(dup);
        try f.dirty_writes.append(self.allocator, .{ .offset = offset, .data = dup });
        return write_len;
    }

    fn fsyncImpl(ptr: *anyopaque, handle: FileHandle) StorageError!void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const h = self.handles.get(handle) orelse return error.InvalidHandle;
        const f = self.files.get(h.path) orelse return error.FileNotFound;
        f.durable.clearRetainingCapacity();
        try f.durable.appendSlice(self.allocator, f.working.items);
        f.exists_durable = true;
        f.clearDirty(self.allocator);
    }

    fn truncateImpl(ptr: *anyopaque, handle: FileHandle, new_len: u64) StorageError!void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const h = self.handles.get(handle) orelse return error.InvalidHandle;
        if (!h.write) return error.AccessDenied;
        const f = self.files.get(h.path) orelse return error.FileNotFound;
        const target: usize = @intCast(new_len);
        const old_len = f.working.items.len;
        try f.working.resize(self.allocator, target);
        if (target > old_len) {
            @memset(f.working.items[old_len..target], 0);
        }
    }

    fn fileSizeImpl(ptr: *anyopaque, handle: FileHandle) StorageError!u64 {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lockShared();
        defer self.rwlock.unlockShared();
        const h = self.handles.get(handle) orelse return error.InvalidHandle;
        const f = self.files.get(h.path) orelse return error.FileNotFound;
        return f.working.items.len;
    }

    fn renameImpl(ptr: *anyopaque, old_path: []const u8, new_path: []const u8) StorageError!void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (!self.files.contains(old_path)) return error.FileNotFound;
        if (std.mem.eql(u8, old_path, new_path)) return;

        // Pre-allocate replacement path strings for any open handles referencing `old_path`
        // BEFORE mutating `self.files` so `renameImpl` NEVER returns an error after publishing!
        const HandleUpdate = struct {
            handle: *OpenHandle,
            new_path: []u8,
        };
        var handle_updates: std.ArrayList(HandleUpdate) = .empty;
        defer handle_updates.deinit(self.allocator);
        var updates_committed = false;
        errdefer if (!updates_committed) {
            for (handle_updates.items) |u| self.allocator.free(u.new_path);
        };
        var hit = self.handles.valueIterator();
        while (hit.next()) |h| {
            if (std.mem.eql(u8, h.path, old_path)) {
                const updated = try self.allocator.dupe(u8, new_path);
                errdefer self.allocator.free(updated);
                try handle_updates.append(self.allocator, .{ .handle = h, .new_path = updated });
            }
        }

        try self.files.ensureUnusedCapacity(self.allocator, 1);
        const new_k = try self.allocator.dupe(u8, new_path);
        var new_k_owned = true;
        errdefer if (new_k_owned) self.allocator.free(new_k);

        const kv = self.files.fetchRemove(old_path) orelse return error.FileNotFound;
        const f = kv.value;
        self.allocator.free(kv.key);

        if (self.files.fetchRemove(new_path)) |old_dest| {
            self.allocator.free(old_dest.key);
            old_dest.value.deinit(self.allocator);
            self.allocator.destroy(old_dest.value);
        }
        self.files.putAssumeCapacity(new_k, f);
        new_k_owned = false;

        // Apply pre-allocated handle path updates infallibly
        updates_committed = true;
        for (handle_updates.items) |u| {
            self.allocator.free(u.handle.path);
            u.handle.path = u.new_path;
        }
    }

    fn removeImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const kv = self.files.fetchRemove(path) orelse return error.FileNotFound;
        self.allocator.free(kv.key);
        kv.value.deinit(self.allocator);
        self.allocator.destroy(kv.value);
    }

    fn listDirImpl(ptr: *anyopaque, path: []const u8, allocator: Allocator) StorageError![][]u8 {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lockShared();
        defer self.rwlock.unlockShared();
        const norm = std.mem.trimEnd(u8, path, "/");
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(allocator);

        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |it| allocator.free(it);
            out.deinit(allocator);
        }

        var fit = self.files.keyIterator();
        while (fit.next()) |k| {
            const full = k.*;
            const rel = if (norm.len == 0 or std.mem.eql(u8, norm, "."))
                full
            else if (std.mem.startsWith(u8, full, norm) and full.len > norm.len and full[norm.len] == '/')
                full[norm.len + 1 ..]
            else
                continue;
            const slash = std.mem.findScalar(u8, rel, '/');
            const name = if (slash) |idx| rel[0..idx] else rel;
            if (name.len == 0) continue;
            if (!seen.contains(name)) {
                const dup = try allocator.dupe(u8, name);
                errdefer allocator.free(dup);
                try seen.put(allocator, dup, {});
                try out.append(allocator, dup);
            }
        }
        return out.toOwnedSlice(allocator);
    }

    fn syncDirImpl(ptr: *anyopaque, _: []const u8) StorageError!void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        self.dir_sync_count += 1;
    }

    fn mkdirAllImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *SimStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lock();
        defer self.rwlock.unlock();
        if (path.len == 0) return;
        if (!self.dirs.contains(path)) {
            const dup = try self.allocator.dupe(u8, path);
            try self.dirs.put(self.allocator, dup, {});
        }
    }
};

pub const NetworkFaultConfig = struct {
    min_latency_ns: i64 = 1_000_000, // 1 ms
    max_latency_ns: i64 = 5_000_000, // 5 ms
    drop_prob_ppm: u32 = 0,
    dup_prob_ppm: u32 = 0,
    reorder_prob_ppm: u32 = 0,
};

const InFlightPacket = struct {
    from: NodeId,
    to: NodeId,
    deliver_ns: i64,
    seq: u64,
    payload: []u8,
};

const LinkKey = struct {
    from: NodeId,
    to: NodeId,
};

/// Deterministic simulated NetworkIO with latency, jitter, packet drop, duplication,
/// reordering, and asymmetric network partitions.
pub const SimNetworkIO = struct {
    allocator: Allocator,
    clock: *SimClock,
    rng: *Rng,
    faults: NetworkFaultConfig,
    in_flight: std.ArrayList(InFlightPacket) = .empty,
    blocked_links: std.AutoHashMapUnmanaged(LinkKey, void) = .empty,
    next_seq: u64 = 1,

    pub fn init(allocator: Allocator, clock: *SimClock, rng: *Rng, faults: NetworkFaultConfig) SimNetworkIO {
        return .{
            .allocator = allocator,
            .clock = clock,
            .rng = rng,
            .faults = faults,
        };
    }

    pub fn deinit(self: *SimNetworkIO) void {
        for (self.in_flight.items) |pkt| {
            self.allocator.free(pkt.payload);
        }
        self.in_flight.deinit(self.allocator);
        self.blocked_links.deinit(self.allocator);
    }

    pub fn networkIO(self: *SimNetworkIO) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendImpl,
                .pollRecv = pollRecvImpl,
                .tick = tickImpl,
            },
        };
    }

    pub fn setPartition(self: *SimNetworkIO, from: NodeId, to: NodeId, blocked: bool) Allocator.Error!void {
        const key = LinkKey{ .from = from, .to = to };
        if (blocked) {
            try self.blocked_links.put(self.allocator, key, {});
        } else {
            _ = self.blocked_links.remove(key);
        }
    }

    pub fn isolateNode(self: *SimNetworkIO, node: NodeId, peers: []const NodeId, isolated: bool) Allocator.Error!void {
        for (peers) |p| {
            if (p == node) continue;
            try self.setPartition(node, p, isolated);
            try self.setPartition(p, node, isolated);
        }
    }

    pub fn healAll(self: *SimNetworkIO) void {
        self.blocked_links.clearRetainingCapacity();
    }

    fn sendImpl(ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        const self: *SimNetworkIO = @ptrCast(@alignCast(ptr));
        if (self.blocked_links.contains(.{ .from = from, .to = to })) {
            return; // silently dropped by partition
        }
        if (self.rng.chancePpm(self.faults.drop_prob_ppm)) {
            return;
        }

        const now = self.clock.current_ns;
        const max_lat = @max(self.faults.min_latency_ns, self.faults.max_latency_ns);
        var delay = self.rng.intRange(i64, self.faults.min_latency_ns, max_lat);
        if (self.rng.chancePpm(self.faults.reorder_prob_ppm)) {
            delay += self.rng.intRange(i64, 1, max_lat + 1);
        }

        const dup_payload = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(dup_payload);
        const seq = self.next_seq;
        self.next_seq += 1;
        try self.in_flight.append(self.allocator, .{
            .from = from,
            .to = to,
            .deliver_ns = now + delay,
            .seq = seq,
            .payload = dup_payload,
        });

        if (self.rng.chancePpm(self.faults.dup_prob_ppm)) {
            const dup2 = try self.allocator.dupe(u8, payload);
            errdefer self.allocator.free(dup2);
            const extra_delay = self.rng.intRange(i64, self.faults.min_latency_ns, max_lat);
            const seq2 = self.next_seq;
            self.next_seq += 1;
            try self.in_flight.append(self.allocator, .{
                .from = from,
                .to = to,
                .deliver_ns = now + extra_delay,
                .seq = seq2,
                .payload = dup2,
            });
        }
    }

    fn pollRecvImpl(ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *SimNetworkIO = @ptrCast(@alignCast(ptr));
        const now = self.clock.current_ns;
        var best_idx: ?usize = null;
        for (self.in_flight.items, 0..) |pkt, i| {
            if (pkt.to != node or pkt.deliver_ns > now) continue;
            if (best_idx) |bi| {
                const best = self.in_flight.items[bi];
                if (pkt.deliver_ns < best.deliver_ns or (pkt.deliver_ns == best.deliver_ns and pkt.seq < best.seq)) {
                    best_idx = i;
                }
            } else {
                best_idx = i;
            }
        }
        const idx = best_idx orelse return null;
        const pkt = self.in_flight.orderedRemove(idx);
        const out_payload = allocator.dupe(u8, pkt.payload) catch {
            self.allocator.free(pkt.payload);
            return error.OutOfMemory;
        };
        self.allocator.free(pkt.payload);
        return .{
            .from = pkt.from,
            .to = pkt.to,
            .payload = out_payload,
        };
    }

    fn tickImpl(ptr: *anyopaque) void {
        const self: *SimNetworkIO = @ptrCast(@alignCast(ptr));
        self.clock.advanceMs(1);
    }
};

test "SimStorageIO crash durability and ENOSPC" {
    const testing = std.testing;
    var rng = Rng.init(42);
    var sim = SimStorageIO.init(testing.allocator, &rng, .{ .enospc_after_bytes = 32 });
    defer sim.deinit();
    const sio = sim.storageIO();

    const h = try sio.open("wal.log", .{ .read = true, .write = true, .create = true });
    try sio.pwriteAll(h, "durable-1", 0);
    try sio.fsync(h);
    try sio.pwriteAll(h, "unflushed", 9);

    try testing.expectError(error.NoSpaceLeft, sio.pwriteAll(h, "01234567890123456789", 18));

    try sim.crash();

    const h2 = try sio.open("wal.log", .{ .read = true });
    defer sio.close(h2);
    try testing.expectEqual(@as(u64, 9), try sio.fileSize(h2));
    var buf: [16]u8 = undefined;
    const n = try sio.pread(h2, &buf, 0);
    try testing.expectEqualStrings("durable-1", buf[0..n]);
}

test "SimNetworkIO latency, asymmetric partition, and healing" {
    const testing = std.testing;
    var clock = SimClock.init(0);
    var rng = Rng.init(99);
    var net = SimNetworkIO.init(testing.allocator, &clock, &rng, .{
        .min_latency_ns = 1_000_000,
        .max_latency_ns = 2_000_000,
    });
    defer net.deinit();
    const nio = net.networkIO();

    try net.setPartition(1, 2, true);
    try nio.send(1, 2, "dropped");
    try nio.send(2, 1, "allowed");
    clock.advanceMs(10);

    try testing.expect((try nio.pollRecv(2, testing.allocator)) == null);
    const msg = (try nio.pollRecv(1, testing.allocator)).?;
    defer msg.deinit(testing.allocator);
    try testing.expectEqualStrings("allowed", msg.payload);

    net.healAll();
    try nio.send(1, 2, "restored");
    clock.advanceMs(10);
    const msg2 = (try nio.pollRecv(2, testing.allocator)).?;
    defer msg2.deinit(testing.allocator);
    try testing.expectEqualStrings("restored", msg2.payload);
}
