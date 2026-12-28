const std = @import("std");
const Allocator = std.mem.Allocator;
const io_mod = @import("../io/mod.zig");

const StorageIO = io_mod.StorageIO;
const StorageError = io_mod.StorageError;

/// Abstracts immutable segment / SSTable storage over `StorageIO` for local disk
/// and backup/archive export & import (Jalon 3).
pub const SegmentStore = struct {
    allocator: Allocator,
    io: StorageIO,
    base_dir: []u8,

    pub fn init(allocator: Allocator, io: StorageIO, base_dir: []const u8) StorageError!SegmentStore {
        const sst_dir = try std.fmt.allocPrint(allocator, "{s}/sst", .{base_dir});
        defer allocator.free(sst_dir);
        try io.mkdirAll(base_dir);
        try io.mkdirAll(sst_dir);
        return .{
            .allocator = allocator,
            .io = io,
            .base_dir = try allocator.dupe(u8, base_dir),
        };
    }

    pub fn deinit(self: *SegmentStore) void {
        self.allocator.free(self.base_dir);
    }

    pub fn sstPath(self: *const SegmentStore, allocator: Allocator, sst_id: u64) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/sst/sst_{d:0>8}.sst", .{ self.base_dir, sst_id });
    }

    pub fn sstTempPath(self: *const SegmentStore, allocator: Allocator, sst_id: u64) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/sst/sst_{d:0>8}.sst.tmp", .{ self.base_dir, sst_id });
    }

    pub fn readSegmentBytes(self: *const SegmentStore, allocator: Allocator, rel_path: []const u8) StorageError![]u8 {
        const full = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.base_dir, rel_path });
        defer allocator.free(full);

        const h = try self.io.open(full, .{ .read = true });
        defer self.io.close(h);

        const sz = try self.io.fileSize(h);
        const buf = try allocator.alloc(u8, @intCast(sz));
        errdefer allocator.free(buf);

        const n = try self.io.preadAll(h, buf, 0);
        if (n != buf.len) return error.InputOutput;
        return buf;
    }

    pub fn writeSegmentBytesAtomic(self: *const SegmentStore, rel_path: []const u8, data: []const u8) StorageError!void {
        const full = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ self.base_dir, rel_path });
        defer self.allocator.free(full);
        const tmp = try std.fmt.allocPrint(self.allocator, "{s}.tmp", .{full});
        defer self.allocator.free(tmp);

        const h = try self.io.open(tmp, .{ .read = true, .write = true, .create = true, .truncate = true });
        var handle_open = true;
        errdefer {
            if (handle_open) self.io.close(h);
            self.io.remove(tmp) catch {};
        }
        if (data.len > 0) {
            try self.io.pwriteAll(h, data, 0);
        }
        try self.io.fsync(h);
        self.io.close(h);
        handle_open = false;
        try self.io.rename(tmp, full);
        try self.io.syncDir(std.fs.path.dirname(full) orelse ".");
    }

    pub fn removeSst(self: *const SegmentStore, sst_id: u64) StorageError!void {
        const path = try self.sstPath(self.allocator, sst_id);
        defer self.allocator.free(path);
        self.io.remove(path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
    }

    pub fn listSstFiles(self: *const SegmentStore, allocator: Allocator) StorageError![]u64 {
        const sst_dir = try std.fmt.allocPrint(allocator, "{s}/sst", .{self.base_dir});
        defer allocator.free(sst_dir);
        const names = try self.io.listDir(sst_dir, allocator);
        defer StorageIO.freeListDir(allocator, names);

        var ids: std.ArrayList(u64) = .empty;
        errdefer ids.deinit(allocator);
        for (names) |n| {
            if (parseSstId(n)) |id| {
                try ids.append(allocator, id);
            }
        }
        std.mem.sort(u64, ids.items, {}, std.sort.asc(u64));
        return ids.toOwnedSlice(allocator);
    }

    pub fn parseSstId(name: []const u8) ?u64 {
        if (!std.mem.startsWith(u8, name, "sst_") or !std.mem.endsWith(u8, name, ".sst")) return null;
        const inner = name[4 .. name.len - 4];
        if (inner.len == 0) return null;
        return std.fmt.parseInt(u64, inner, 10) catch null;
    }
};

test "SegmentStore atomic segment write/read and SST listing" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(11);
    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var store = try SegmentStore.init(testing.allocator, sim.storageIO(), "db");
    defer store.deinit();

    try store.writeSegmentBytesAtomic("sst/sst_00000007.sst", "payload-7");
    const got = try store.readSegmentBytes(testing.allocator, "sst/sst_00000007.sst");
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("payload-7", got);

    const ids = try store.listSstFiles(testing.allocator);
    defer testing.allocator.free(ids);
    try testing.expectEqualSlices(u64, &.{7}, ids);
}
