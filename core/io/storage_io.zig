const std = @import("std");
const Allocator = std.mem.Allocator;

pub const FileHandle = u64;

pub const OpenFlags = struct {
    read: bool = true,
    write: bool = false,
    create: bool = false,
    truncate: bool = false,
    exclusive: bool = false,
    random_access: bool = false,
    sequential: bool = false,
};

pub const FileAdvice = enum {
    random,
    sequential,
    willneed,
};

pub const StorageError = error{
    FileNotFound,
    PathAlreadyExists,
    AccessDenied,
    NoSpaceLeft,
    InputOutput,
    InvalidHandle,
    InvalidPath,
    OutOfMemory,
};

/// Virtualized file/directory I/O interface enabling deterministic DST and real OS disk backends.
pub const StorageIO = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        open: *const fn (ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle,
        close: *const fn (ptr: *anyopaque, handle: FileHandle) void,
        pread: *const fn (ptr: *anyopaque, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize,
        pwrite: *const fn (ptr: *anyopaque, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize,
        fsync: *const fn (ptr: *anyopaque, handle: FileHandle) StorageError!void,
        truncate: *const fn (ptr: *anyopaque, handle: FileHandle, new_len: u64) StorageError!void,
        fileSize: *const fn (ptr: *anyopaque, handle: FileHandle) StorageError!u64,
        rename: *const fn (ptr: *anyopaque, old_path: []const u8, new_path: []const u8) StorageError!void,
        remove: *const fn (ptr: *anyopaque, path: []const u8) StorageError!void,
        listDir: *const fn (ptr: *anyopaque, path: []const u8, allocator: Allocator) StorageError![][]u8,
        mkdirAll: *const fn (ptr: *anyopaque, path: []const u8) StorageError!void,
        syncDir: *const fn (ptr: *anyopaque, path: []const u8) StorageError!void,
        advise: ?*const fn (ptr: *anyopaque, handle: FileHandle, offset: u64, len: u64, advice: FileAdvice) void = null,
    };

    pub fn open(self: StorageIO, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
        return self.vtable.open(self.ptr, path, flags);
    }

    pub fn close(self: StorageIO, handle: FileHandle) void {
        self.vtable.close(self.ptr, handle);
    }

    pub fn pread(self: StorageIO, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        return self.vtable.pread(self.ptr, handle, buf, offset);
    }

    pub fn preadAll(self: StorageIO, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        var total: usize = 0;
        while (total < buf.len) {
            const n = try self.pread(handle, buf[total..], offset + total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    pub fn pwrite(self: StorageIO, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize {
        return self.vtable.pwrite(self.ptr, handle, data, offset);
    }

    pub fn pwriteAll(self: StorageIO, handle: FileHandle, data: []const u8, offset: u64) StorageError!void {
        var written: usize = 0;
        while (written < data.len) {
            const n = try self.pwrite(handle, data[written..], offset + written);
            if (n == 0) return error.InputOutput;
            written += n;
        }
    }

    pub fn fsync(self: StorageIO, handle: FileHandle) StorageError!void {
        return self.vtable.fsync(self.ptr, handle);
    }

    pub fn truncate(self: StorageIO, handle: FileHandle, new_len: u64) StorageError!void {
        return self.vtable.truncate(self.ptr, handle, new_len);
    }

    pub fn fileSize(self: StorageIO, handle: FileHandle) StorageError!u64 {
        return self.vtable.fileSize(self.ptr, handle);
    }

    pub fn rename(self: StorageIO, old_path: []const u8, new_path: []const u8) StorageError!void {
        return self.vtable.rename(self.ptr, old_path, new_path);
    }

    pub fn remove(self: StorageIO, path: []const u8) StorageError!void {
        return self.vtable.remove(self.ptr, path);
    }

    pub fn listDir(self: StorageIO, path: []const u8, allocator: Allocator) StorageError![][]u8 {
        return self.vtable.listDir(self.ptr, path, allocator);
    }

    pub fn mkdirAll(self: StorageIO, path: []const u8) StorageError!void {
        return self.vtable.mkdirAll(self.ptr, path);
    }

    pub fn syncDir(self: StorageIO, path: []const u8) StorageError!void {
        return self.vtable.syncDir(self.ptr, path);
    }

    pub fn advise(self: StorageIO, handle: FileHandle, offset: u64, len: u64, advice: FileAdvice) void {
        if (self.vtable.advise) |f| f(self.ptr, handle, offset, len, advice);
    }

    pub fn freeListDir(allocator: Allocator, entries: [][]u8) void {
        for (entries) |e| allocator.free(e);
        allocator.free(entries);
    }
};
