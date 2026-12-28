const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");
const wal_mod = @import("wal.zig");

const StorageIO = io_mod.StorageIO;
const StorageError = io_mod.StorageError;
const Crc32c = wal_mod.Crc32c;

pub const max_levels: usize = 7;
pub const manifest_magic: [8]u8 = "ZDBMAN01".*;

pub const ManifestError = StorageError || error{
    CorruptManifest,
};

pub const SstableMeta = struct {
    id: u64,
    level: u8,
    file_size: u64,
    entry_count: u64,
    min_seq: u64,
    max_seq: u64,
    min_key: []u8,
    max_key: []u8,
    has_unbounded_range_del: bool = false,

    pub fn clone(self: SstableMeta, allocator: Allocator) Allocator.Error!SstableMeta {
        const mk = try allocator.dupe(u8, self.min_key);
        errdefer allocator.free(mk);
        const xk = try allocator.dupe(u8, self.max_key);
        return .{
            .id = self.id,
            .level = self.level,
            .file_size = self.file_size,
            .entry_count = self.entry_count,
            .min_seq = self.min_seq,
            .max_seq = self.max_seq,
            .min_key = mk,
            .max_key = xk,
            .has_unbounded_range_del = self.has_unbounded_range_del,
        };
    }

    pub fn deinit(self: SstableMeta, allocator: Allocator) void {
        allocator.free(self.min_key);
        allocator.free(self.max_key);
    }

    pub fn overlapsRange(self: SstableMeta, start_key: []const u8, end_key: []const u8, unbounded_end: bool) bool {
        if (self.min_key.len == 0 and self.max_key.len == 0 and !self.has_unbounded_range_del) return false;
        if (!unbounded_end and end_key.len > 0 and self.min_key.len > 0) {
            if (std.mem.order(u8, self.min_key, end_key) == .gt) return false;
        }
        if (!self.has_unbounded_range_del and self.max_key.len > 0 and start_key.len > 0) {
            if (std.mem.order(u8, self.max_key, start_key) == .lt) return false;
        }
        return true;
    }
};

/// Atomic Manifest recording SSTable levels, WAL watermark, next_seq, and database_epoch
/// via temp-file + fsync + rename.
pub const Manifest = struct {
    allocator: Allocator,
    io: StorageIO,
    base_dir: []u8,
    database_epoch: u64 = 1,
    next_seq: u64 = 1,
    wal_min_segment: u64 = 1,
    next_sst_id: u64 = 1,
    levels: [max_levels]std.ArrayList(SstableMeta) = @splat(.empty),

    pub fn init(allocator: Allocator, io: StorageIO, base_dir: []const u8) Allocator.Error!Manifest {
        return .{
            .allocator = allocator,
            .io = io,
            .base_dir = try allocator.dupe(u8, base_dir),
        };
    }

    pub fn deinit(self: *Manifest) void {
        for (&self.levels) |*lvl| {
            for (lvl.items) |m| m.deinit(self.allocator);
            lvl.deinit(self.allocator);
        }
        self.allocator.free(self.base_dir);
    }

    pub fn manifestPath(self: *const Manifest, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/MANIFEST", .{self.base_dir});
    }

    pub fn manifestTempPath(self: *const Manifest, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/MANIFEST.tmp", .{self.base_dir});
    }

    pub fn loadOrCreate(allocator: Allocator, io: StorageIO, base_dir: []const u8) ManifestError!Manifest {
        try io.mkdirAll(base_dir);
        var m = try init(allocator, io, base_dir);
        errdefer m.deinit();

        const path = try m.manifestPath(allocator);
        defer allocator.free(path);

        const h = io.open(path, .{ .read = true }) catch |err| switch (err) {
            error.FileNotFound => {
                // Fail-closed if MANIFEST is missing while existing SSTable files are present on disk,
                // preventing silent deletion of all SSTs as orphans.
                const sst_dir = try std.fmt.allocPrint(allocator, "{s}/sst", .{base_dir});
                defer allocator.free(sst_dir);
                if (io.listDir(sst_dir, allocator)) |entries| {
                    defer StorageIO.freeListDir(allocator, entries);
                    for (entries) |name| {
                        if (std.mem.endsWith(u8, name, ".sst")) {
                            return error.CorruptManifest;
                        }
                    }
                } else |_| {}
                try m.save();
                return m;
            },
            else => return err,
        };
        defer io.close(h);

        const sz = try io.fileSize(h);
        if (sz < 12) return error.CorruptManifest;
        const buf = try allocator.alloc(u8, @intCast(sz));
        defer allocator.free(buf);
        if (try io.preadAll(h, buf, 0) != buf.len) return error.CorruptManifest;

        try m.decodeBytes(buf);
        return m;
    }

    pub fn encodeBytes(self: *const Manifest, allocator: Allocator) Allocator.Error![]u8 {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);

        var hdr: [44]u8 = undefined;
        @memcpy(hdr[0..8], &manifest_magic);
        std.mem.writeInt(u64, hdr[8..16], self.database_epoch, .little);
        std.mem.writeInt(u64, hdr[16..24], self.next_seq, .little);
        std.mem.writeInt(u64, hdr[24..32], self.wal_min_segment, .little);
        std.mem.writeInt(u64, hdr[32..40], self.next_sst_id, .little);

        var total_ssts: u32 = 0;
        for (self.levels) |lvl| total_ssts += @intCast(lvl.items.len);
        std.mem.writeInt(u32, hdr[40..44], total_ssts, .little);
        try buf.appendSlice(allocator, &hdr);

        for (self.levels) |lvl| {
            for (lvl.items) |meta| {
                var rec: [50]u8 = undefined;
                std.mem.writeInt(u64, rec[0..8], meta.id, .little);
                rec[8] = meta.level;
                rec[9] = @intFromBool(meta.has_unbounded_range_del);
                std.mem.writeInt(u64, rec[10..18], meta.file_size, .little);
                std.mem.writeInt(u64, rec[18..26], meta.entry_count, .little);
                std.mem.writeInt(u64, rec[26..34], meta.min_seq, .little);
                std.mem.writeInt(u64, rec[34..42], meta.max_seq, .little);
                std.mem.writeInt(u32, rec[42..46], @intCast(meta.min_key.len), .little);
                std.mem.writeInt(u32, rec[46..50], @intCast(meta.max_key.len), .little);
                try buf.appendSlice(allocator, &rec);
                try buf.appendSlice(allocator, meta.min_key);
                try buf.appendSlice(allocator, meta.max_key);
            }
        }

        const crc = Crc32c.hash(buf.items);
        var crc_bytes: [4]u8 = undefined;
        std.mem.writeInt(u32, &crc_bytes, crc, .little);
        try buf.appendSlice(allocator, &crc_bytes);
        return buf.toOwnedSlice(allocator);
    }

    pub fn decodeBytes(self: *Manifest, buf: []const u8) ManifestError!void {
        if (buf.len < 48) return error.CorruptManifest;
        const body = buf[0 .. buf.len - 4];
        const expected_crc = std.mem.readInt(u32, buf[buf.len - 4 ..][0..4], .little);
        if (Crc32c.hash(body) != expected_crc) return error.CorruptManifest;

        if (!std.mem.eql(u8, body[0..8], &manifest_magic)) return error.CorruptManifest;
        self.database_epoch = std.mem.readInt(u64, body[8..16], .little);
        self.next_seq = std.mem.readInt(u64, body[16..24], .little);
        self.wal_min_segment = std.mem.readInt(u64, body[24..32], .little);
        self.next_sst_id = std.mem.readInt(u64, body[32..40], .little);
        const total_ssts = std.mem.readInt(u32, body[40..44], .little);

        var pos: usize = 44;
        for (&self.levels) |*lvl| {
            for (lvl.items) |m| m.deinit(self.allocator);
            lvl.clearRetainingCapacity();
        }

        for (0..total_ssts) |_| {
            if (pos + 50 > body.len) return error.CorruptManifest;
            const id = std.mem.readInt(u64, body[pos..][0..8], .little);
            const level = body[pos + 8];
            const unbounded = body[pos + 9] == 1;
            const file_size = std.mem.readInt(u64, body[pos + 10 ..][0..8], .little);
            const entry_count = std.mem.readInt(u64, body[pos + 18 ..][0..8], .little);
            const min_seq = std.mem.readInt(u64, body[pos + 26 ..][0..8], .little);
            const max_seq = std.mem.readInt(u64, body[pos + 34 ..][0..8], .little);
            const mk_len = std.mem.readInt(u32, body[pos + 42 ..][0..4], .little);
            const xk_len = std.mem.readInt(u32, body[pos + 46 ..][0..4], .little);
            pos += 50;
            if (level >= max_levels or pos + mk_len + xk_len > body.len) return error.CorruptManifest;

            const mk = try self.allocator.dupe(u8, body[pos .. pos + mk_len]);
            errdefer self.allocator.free(mk);
            pos += mk_len;
            const xk = try self.allocator.dupe(u8, body[pos .. pos + xk_len]);
            errdefer self.allocator.free(xk);
            pos += xk_len;

            try self.levels[level].append(self.allocator, .{
                .id = id,
                .level = level,
                .file_size = file_size,
                .entry_count = entry_count,
                .min_seq = min_seq,
                .max_seq = max_seq,
                .min_key = mk,
                .max_key = xk,
                .has_unbounded_range_del = unbounded,
            });
        }
        if (pos != body.len) return error.CorruptManifest;
    }

    /// Atomically persists Manifest via `MANIFEST.tmp` + `fsync` + `rename` + `syncDir`.
    /// Sets `renamed_out.* = true` immediately after `rename(MANIFEST.tmp, MANIFEST)` succeeds
    /// and BEFORE `syncDir(base_dir)` runs so callers know whether the new Manifest is already
    /// live on disk if `syncDir` subsequently fails.
    pub fn saveWithRenameFlag(self: *const Manifest, renamed_out: *bool) ManifestError!void {
        renamed_out.* = false;

        const encoded = try self.encodeBytes(self.allocator);
        defer self.allocator.free(encoded);

        const tmp = try self.manifestTempPath(self.allocator);
        defer self.allocator.free(tmp);
        const final = try self.manifestPath(self.allocator);
        defer self.allocator.free(final);

        const h = try self.io.open(tmp, .{ .read = true, .write = true, .create = true, .truncate = true });
        var handle_open = true;
        errdefer {
            if (handle_open) self.io.close(h);
            if (!renamed_out.*) self.io.remove(tmp) catch {};
        }
        try self.io.pwriteAll(h, encoded, 0);
        try self.io.fsync(h);
        self.io.close(h);
        handle_open = false;

        try self.io.rename(tmp, final);
        renamed_out.* = true;
        try self.io.syncDir(self.base_dir);
    }

    /// Atomically persists Manifest via `MANIFEST.tmp` + `fsync` + `rename` + `syncDir`.
    pub fn save(self: *const Manifest) ManifestError!void {
        var renamed = false;
        return self.saveWithRenameFlag(&renamed);
    }

    pub fn allocSstId(self: *Manifest) u64 {
        const id = self.next_sst_id;
        self.next_sst_id += 1;
        return id;
    }

    pub fn addSstable(self: *Manifest, meta: SstableMeta) Allocator.Error!void {
        try self.levels[meta.level].append(self.allocator, meta);
    }

    pub fn removeSstable(self: *Manifest, level: u8, id: u64) ?SstableMeta {
        const lvl = &self.levels[level];
        for (lvl.items, 0..) |item, i| {
            if (item.id == id) {
                return lvl.orderedRemove(i);
            }
        }
        return null;
    }

    pub fn totalBytesAtLevel(self: *const Manifest, level: usize) u64 {
        var total: u64 = 0;
        for (self.levels[level].items) |m| total += m.file_size;
        return total;
    }

    pub fn totalStorageBytes(self: *const Manifest) u64 {
        var total: u64 = 0;
        for (self.levels) |lvl| {
            for (lvl.items) |m| total += m.file_size;
        }
        return total;
    }
};

test "Manifest atomic save/load roundtrip and corruption detection" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(202);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    const sio = sim.storageIO();

    {
        var m = try Manifest.loadOrCreate(testing.allocator, sio, "db");
        defer m.deinit();
        m.database_epoch = 3;
        m.next_seq = 42;
        m.wal_min_segment = 2;
        const id = m.allocSstId();
        try m.addSstable(.{
            .id = id,
            .level = 0,
            .file_size = 1024,
            .entry_count = 10,
            .min_seq = 1,
            .max_seq = 41,
            .min_key = try testing.allocator.dupe(u8, "a"),
            .max_key = try testing.allocator.dupe(u8, "z"),
        });
        try m.save();
    }

    var m2 = try Manifest.loadOrCreate(testing.allocator, sio, "db");
    defer m2.deinit();
    try testing.expectEqual(@as(u64, 3), m2.database_epoch);
    try testing.expectEqual(@as(u64, 42), m2.next_seq);
    try testing.expectEqual(@as(u64, 2), m2.wal_min_segment);
    try testing.expectEqual(@as(usize, 1), m2.levels[0].items.len);
    try testing.expectEqualStrings("a", m2.levels[0].items[0].min_key);
    try testing.expectEqualStrings("z", m2.levels[0].items[0].max_key);

    // Corrupt manifest and verify error
    const h = try sio.open("db/MANIFEST", .{ .read = true, .write = true });
    try sio.pwriteAll(h, "BAD", 0);
    sio.close(h);
    try testing.expectError(error.CorruptManifest, Manifest.loadOrCreate(testing.allocator, sio, "db"));
}

test "Wave 17 K4: Manifest.saveWithRenameFlag reports renamed=true when syncDir fails post-rename" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(1706);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    const FailSyncDirIO = struct {
        inner: StorageIO,
        fail_sync_dir: bool = false,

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
                },
            };
        }
        fn openFn(p: *anyopaque, path: []const u8, flags: io_mod.OpenFlags) StorageError!io_mod.FileHandle {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.open(path, flags);
        }
        fn closeFn(p: *anyopaque, h: io_mod.FileHandle) void {
            @as(*@This(), @ptrCast(@alignCast(p))).inner.close(h);
        }
        fn preadFn(p: *anyopaque, h: io_mod.FileHandle, buf: []u8, off: u64) StorageError!usize {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.pread(h, buf, off);
        }
        fn pwriteFn(p: *anyopaque, h: io_mod.FileHandle, data: []const u8, off: u64) StorageError!usize {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.pwrite(h, data, off);
        }
        fn fsyncFn(p: *anyopaque, h: io_mod.FileHandle) StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.fsync(h);
        }
        fn truncateFn(p: *anyopaque, h: io_mod.FileHandle, nl: u64) StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.truncate(h, nl);
        }
        fn fileSizeFn(p: *anyopaque, h: io_mod.FileHandle) StorageError!u64 {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.fileSize(h);
        }
        fn renameFn(p: *anyopaque, o: []const u8, n: []const u8) StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.rename(o, n);
        }
        fn removeFn(p: *anyopaque, path: []const u8) StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.remove(path);
        }
        fn listDirFn(p: *anyopaque, path: []const u8, alloc: Allocator) StorageError![][]u8 {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.listDir(path, alloc);
        }
        fn mkdirAllFn(p: *anyopaque, path: []const u8) StorageError!void {
            return @as(*@This(), @ptrCast(@alignCast(p))).inner.mkdirAll(path);
        }
        fn syncDirFn(p: *anyopaque, path: []const u8) StorageError!void {
            const self: *@This() = @ptrCast(@alignCast(p));
            if (self.fail_sync_dir) return error.InputOutput;
            return self.inner.syncDir(path);
        }
    };

    var fio = FailSyncDirIO{ .inner = sim.storageIO() };
    var m = try Manifest.loadOrCreate(testing.allocator, fio.storageIO(), "db_k4");
    defer m.deinit();

    m.next_seq = 99;
    fio.fail_sync_dir = true;
    var renamed = false;
    try testing.expectError(error.InputOutput, m.saveWithRenameFlag(&renamed));
    try testing.expect(renamed);

    // Reloading from disk MUST see next_seq == 99 (rename already published!)
    var reloaded = try Manifest.loadOrCreate(testing.allocator, sim.storageIO(), "db_k4");
    defer reloaded.deinit();
    try testing.expectEqual(@as(u64, 99), reloaded.next_seq);
}
