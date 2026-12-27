const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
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

/// Real OS POSIX StorageIO implementation backed by Zig 0.17.1 `std.Io.Dir` and `std.Io.File`.
pub const PosixStorageIO = struct {
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    next_handle: FileHandle = 1,
    files: std.AutoHashMapUnmanaged(FileHandle, std.Io.File) = .empty,

    pub fn init(allocator: Allocator, io: std.Io, base_dir: std.Io.Dir) PosixStorageIO {
        return .{
            .allocator = allocator,
            .io = io,
            .base_dir = base_dir,
        };
    }

    pub fn deinit(self: *PosixStorageIO) void {
        var it = self.files.valueIterator();
        while (it.next()) |f| {
            f.close(self.io);
        }
        self.files.deinit(self.allocator);
    }

    pub fn storageIO(self: *PosixStorageIO) StorageIO {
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

    fn mapError(err: anyerror) StorageError {
        return switch (err) {
            error.FileNotFound => error.FileNotFound,
            error.PathAlreadyExists => error.PathAlreadyExists,
            error.AccessDenied, error.PermissionDenied => error.AccessDenied,
            error.NoSpaceLeft, error.DiskQuota => error.NoSpaceLeft,
            error.OutOfMemory => error.OutOfMemory,
            else => error.InputOutput,
        };
    }

    fn openImpl(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = if (flags.create)
            self.base_dir.createFile(self.io, path, .{
                .read = flags.read,
                .truncate = flags.truncate,
                .exclusive = flags.exclusive,
            }) catch |err| return mapError(err)
        else blk: {
            const mode: std.Io.Dir.OpenFileOptions.Mode = if (flags.read and flags.write)
                .read_write
            else if (flags.write)
                .write_only
            else
                .read_only;
            const f = self.base_dir.openFile(self.io, path, .{
                .mode = mode,
                .allow_directory = false,
            }) catch |err| return mapError(err);
            if (flags.truncate and flags.write) {
                f.setLength(self.io, 0) catch |err| {
                    f.close(self.io);
                    return mapError(err);
                };
            }
            break :blk f;
        };

        const h = self.next_handle;
        self.next_handle += 1;
        self.files.put(self.allocator, h, file) catch {
            file.close(self.io);
            return error.OutOfMemory;
        };
        return h;
    }

    fn closeImpl(ptr: *anyopaque, handle: FileHandle) void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        if (self.files.fetchRemove(handle)) |kv| {
            kv.value.close(self.io);
        }
    }

    fn preadImpl(ptr: *anyopaque, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = self.files.get(handle) orelse return error.InvalidHandle;
        return file.readPositional(self.io, &.{buf}, offset) catch |err| mapError(err);
    }

    fn pwriteImpl(ptr: *anyopaque, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = self.files.get(handle) orelse return error.InvalidHandle;
        return file.writePositional(self.io, &.{data}, offset) catch |err| mapError(err);
    }

    fn fsyncFd(fd: std.posix.fd_t) StorageError!void {
        if (builtin.os.tag == .macos) {
            const F_FULLFSYNC: c_int = 51;
            const rc = std.posix.system.fcntl(fd, F_FULLFSYNC, @as(usize, 0));
            switch (std.posix.errno(rc)) {
                .SUCCESS => return,
                .OPNOTSUPP, .NOSYS, .INVAL, .NOTTY => {}, // Fallback to fsync on filesystems that don't support F_FULLFSYNC
                .NOSPC => return error.NoSpaceLeft,
                .ACCES, .PERM => return error.AccessDenied,
                else => return error.InputOutput,
            }
        }
        const rc = std.posix.system.fsync(fd);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return,
            .NOSPC => return error.NoSpaceLeft,
            .ACCES, .PERM => return error.AccessDenied,
            else => return error.InputOutput,
        }
    }

    fn fsyncImpl(ptr: *anyopaque, handle: FileHandle) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = self.files.get(handle) orelse return error.InvalidHandle;
        try fsyncFd(file.handle);
    }

    fn truncateImpl(ptr: *anyopaque, handle: FileHandle, new_len: u64) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = self.files.get(handle) orelse return error.InvalidHandle;
        file.setLength(self.io, new_len) catch |err| return mapError(err);
    }

    fn fileSizeImpl(ptr: *anyopaque, handle: FileHandle) StorageError!u64 {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const file = self.files.get(handle) orelse return error.InvalidHandle;
        return file.length(self.io) catch |err| return mapError(err);
    }

    fn syncDirImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        if (path.len == 0 or std.mem.eql(u8, path, ".")) {
            return fsyncFd(self.base_dir.handle);
        }
        var dir = self.base_dir.openDir(self.io, path, .{}) catch |err| return mapError(err);
        defer dir.close(self.io);
        return fsyncFd(dir.handle);
    }

    fn syncParentDir(self: *PosixStorageIO, rel_path: []const u8) StorageError!void {
        const parent = std.fs.path.dirname(rel_path) orelse ".";
        return syncDirImpl(self, parent);
    }

    fn renameImpl(ptr: *anyopaque, old_path: []const u8, new_path: []const u8) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        self.base_dir.rename(old_path, self.base_dir, new_path, self.io) catch |err| return mapError(err);
        // fsync parent directory so atomic renames (e.g. MANIFEST.tmp -> MANIFEST) survive power loss
        try self.syncParentDir(new_path);
    }

    fn removeImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        self.base_dir.deleteFile(self.io, path) catch |err| return mapError(err);
    }

    fn listDirImpl(ptr: *anyopaque, path: []const u8, allocator: Allocator) StorageError![][]u8 {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        var dir = if (path.len == 0 or std.mem.eql(u8, path, "."))
            self.base_dir
        else
            self.base_dir.openDir(self.io, path, .{ .iterate = true }) catch |err| return mapError(err);
        const should_close = !(path.len == 0 or std.mem.eql(u8, path, "."));
        defer if (should_close) dir.close(self.io);

        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |item| allocator.free(item);
            out.deinit(allocator);
        }

        var it = dir.iterate();
        while (it.next(self.io) catch |err| return mapError(err)) |entry| {
            try out.append(allocator, try allocator.dupe(u8, entry.name));
        }
        return out.toOwnedSlice(allocator);
    }

    fn mkdirAllImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        if (path.len == 0 or std.mem.eql(u8, path, ".")) return;
        self.base_dir.createDirPath(self.io, path) catch |err| return mapError(err);
    }
};

/// In-process local loopback NetworkIO placeholder for single-process tests & M1+ real transport adapter.
pub const PosixNetworkIO = struct {
    pub fn networkIO(self: *PosixNetworkIO) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendStub,
                .pollRecv = pollRecvStub,
                .tick = tickStub,
            },
        };
    }

    fn sendStub(_: *anyopaque, _: NodeId, _: NodeId, _: []const u8) NetworkError!void {
        return error.ConnectionRefused;
    }

    fn pollRecvStub(_: *anyopaque, _: NodeId, _: Allocator) NetworkError!?NetMessage {
        return null;
    }

    fn tickStub(_: *anyopaque) void {}
};

test "PosixStorageIO basic file lifecycle" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    const sio = posix.storageIO();

    try sio.mkdirAll("sub/dir");
    const h = try sio.open("sub/dir/test.wal", .{ .read = true, .write = true, .create = true });
    try sio.pwriteAll(h, "hello zdb", 0);
    try sio.fsync(h);
    try testing.expectEqual(@as(u64, 9), try sio.fileSize(h));

    var buf: [16]u8 = undefined;
    const n = try sio.pread(h, &buf, 0);
    try testing.expectEqualStrings("hello zdb", buf[0..n]);
    sio.close(h);

    try sio.rename("sub/dir/test.wal", "sub/dir/test2.wal");
    const entries = try sio.listDir("sub/dir", testing.allocator);
    defer StorageIO.freeListDir(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 1), entries.len);
    try testing.expectEqualStrings("test2.wal", entries[0]);
}
