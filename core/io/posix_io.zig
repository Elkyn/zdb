const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const storage_io = @import("storage_io.zig");
const network_io = @import("network_io.zig");
const StorageIO = storage_io.StorageIO;
const StorageError = storage_io.StorageError;
const FileHandle = storage_io.FileHandle;
const OpenFlags = storage_io.OpenFlags;
const FileAdvice = storage_io.FileAdvice;
const NetworkIO = network_io.NetworkIO;
const NetworkError = network_io.NetworkError;
const NodeId = network_io.NodeId;
const NetMessage = network_io.NetMessage;

const OpenFileEntry = struct {
    file: std.Io.File,
    refcount: std.atomic.Value(u32) = .init(1),

    fn retain(self: *OpenFileEntry) void {
        _ = self.refcount.fetchAdd(1, .monotonic);
    }

    fn release(self: *OpenFileEntry, allocator: Allocator, io: std.Io) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            self.file.close(io);
            allocator.destroy(self);
        }
    }
};

/// Real OS POSIX StorageIO implementation backed by Zig 0.17.1 `std.Io.Dir` and `std.Io.File`.
/// Internally synchronized with `std.Io.RwLock` and refcounted `OpenFileEntry` handles so a single
/// `PosixStorageIO` can be safely shared concurrently across `LsmEngine` readers, background
/// compaction, `WalArchiver`, `BackupManager`, and Raft with zero locks held across syscalls
/// and zero FD-reuse ABA races.
pub const PosixStorageIO = struct {
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    rwlock: std.Io.RwLock = .init,
    next_handle: FileHandle = 1,
    files: std.AutoHashMapUnmanaged(FileHandle, *OpenFileEntry) = .empty,

    pub fn init(allocator: Allocator, io: std.Io, base_dir: std.Io.Dir) PosixStorageIO {
        return .{
            .allocator = allocator,
            .io = io,
            .base_dir = base_dir,
        };
    }

    pub fn deinit(self: *PosixStorageIO) void {
        self.rwlock.lockUncancelable(self.io);
        defer self.rwlock.unlock(self.io);
        var it = self.files.valueIterator();
        while (it.next()) |entry_ptr| {
            entry_ptr.*.release(self.allocator, self.io);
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
                .advise = adviseImpl,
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

    fn applyAdvice(fd: std.posix.fd_t, offset: u64, len: u64, advice: FileAdvice) void {
        if (comptime builtin.os.tag == .linux) {
            const posix_advice: usize = switch (advice) {
                .random => std.os.linux.POSIX_FADV.RANDOM,
                .sequential => std.os.linux.POSIX_FADV.SEQUENTIAL,
                .willneed => std.os.linux.POSIX_FADV.WILLNEED,
            };
            const off_i64: i64 = @intCast(@min(offset, @as(u64, std.math.maxInt(i64))));
            const len_i64: i64 = @intCast(@min(len, @as(u64, std.math.maxInt(i64))));
            _ = std.os.linux.fadvise(fd, off_i64, len_i64, posix_advice);
        }
    }

    fn openImpl(ptr: *anyopaque, path: []const u8, flags: OpenFlags) StorageError!FileHandle {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));

        // Perform blocking open/create/truncate/fadvise syscalls OUTSIDE `rwlock`.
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

        if (flags.random_access) {
            applyAdvice(file.handle, 0, 0, .random);
        } else if (flags.sequential) {
            applyAdvice(file.handle, 0, 0, .sequential);
        }

        const entry = self.allocator.create(OpenFileEntry) catch {
            file.close(self.io);
            return error.OutOfMemory;
        };
        entry.* = .{ .file = file };

        self.rwlock.lockUncancelable(self.io);
        const h = self.next_handle;
        self.next_handle += 1;
        const put_res = self.files.put(self.allocator, h, entry);
        self.rwlock.unlock(self.io);

        put_res catch {
            entry.release(self.allocator, self.io);
            return error.OutOfMemory;
        };
        return h;
    }

    fn closeImpl(ptr: *anyopaque, handle: FileHandle) void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        self.rwlock.lockUncancelable(self.io);
        const removed = self.files.fetchRemove(handle);
        self.rwlock.unlock(self.io);
        if (removed) |kv| {
            kv.value.release(self.allocator, self.io);
        }
    }

    fn lookupEntry(self: *PosixStorageIO, handle: FileHandle) StorageError!*OpenFileEntry {
        self.rwlock.lockSharedUncancelable(self.io);
        const entry = self.files.get(handle);
        if (entry) |e| e.retain();
        self.rwlock.unlockShared(self.io);
        return entry orelse error.InvalidHandle;
    }

    fn preadImpl(ptr: *anyopaque, handle: FileHandle, buf: []u8, offset: u64) StorageError!usize {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const entry = try self.lookupEntry(handle);
        defer entry.release(self.allocator, self.io);
        return entry.file.readPositional(self.io, &.{buf}, offset) catch |err| mapError(err);
    }

    fn pwriteImpl(ptr: *anyopaque, handle: FileHandle, data: []const u8, offset: u64) StorageError!usize {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const entry = try self.lookupEntry(handle);
        defer entry.release(self.allocator, self.io);
        return entry.file.writePositional(self.io, &.{data}, offset) catch |err| mapError(err);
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

    fn fdatasyncFd(fd: std.posix.fd_t) StorageError!void {
        if (builtin.os.tag == .linux) {
            const rc = std.posix.system.fdatasync(fd);
            switch (std.posix.errno(rc)) {
                .SUCCESS => return,
                .NOSPC => return error.NoSpaceLeft,
                .ACCES, .PERM => return error.AccessDenied,
                .INVAL, .NOSYS => {}, // Fallback to fsync
                else => return error.InputOutput,
            }
        }
        return fsyncFd(fd);
    }

    fn fsyncImpl(ptr: *anyopaque, handle: FileHandle) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const entry = try self.lookupEntry(handle);
        defer entry.release(self.allocator, self.io);
        try fdatasyncFd(entry.file.handle);
    }

    fn truncateImpl(ptr: *anyopaque, handle: FileHandle, new_len: u64) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const entry = try self.lookupEntry(handle);
        defer entry.release(self.allocator, self.io);
        entry.file.setLength(self.io, new_len) catch |err| return mapError(err);
    }

    fn fileSizeImpl(ptr: *anyopaque, handle: FileHandle) StorageError!u64 {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const entry = try self.lookupEntry(handle);
        defer entry.release(self.allocator, self.io);
        return entry.file.length(self.io) catch |err| return mapError(err);
    }

    fn adviseImpl(ptr: *anyopaque, handle: FileHandle, offset: u64, len: u64, advice: FileAdvice) void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        const entry = self.lookupEntry(handle) catch return;
        defer entry.release(self.allocator, self.io);
        applyAdvice(entry.file.handle, offset, len, advice);
    }

    fn syncDirUnlocked(self: *PosixStorageIO, path: []const u8) StorageError!void {
        // On Linux, `openDir(..., .{})` opens with `O_PATH` and `fsync(fd)` fails with `EBADF`.
        // Opening with `.iterate = true` uses `O_RDONLY | O_DIRECTORY`, which `fsync()` accepts on Linux & macOS.
        const target = if (path.len == 0) "." else path;
        var dir = self.base_dir.openDir(self.io, target, .{ .iterate = true }) catch |err| return mapError(err);
        defer dir.close(self.io);
        return fsyncFd(dir.handle);
    }

    fn syncDirImpl(ptr: *anyopaque, path: []const u8) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        return self.syncDirUnlocked(path);
    }

    fn syncParentDirUnlocked(self: *PosixStorageIO, rel_path: []const u8) StorageError!void {
        const parent = std.fs.path.dirname(rel_path) orelse ".";
        return self.syncDirUnlocked(parent);
    }

    fn renameImpl(ptr: *anyopaque, old_path: []const u8, new_path: []const u8) StorageError!void {
        const self: *PosixStorageIO = @ptrCast(@alignCast(ptr));
        self.base_dir.rename(old_path, self.base_dir, new_path, self.io) catch |err| return mapError(err);
        // fsync parent directory so atomic renames (e.g. MANIFEST.tmp -> MANIFEST) survive power loss
        try self.syncParentDirUnlocked(new_path);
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

test "C5: PosixStorageIO concurrent multi-threaded open/pwrite/pread/close/listDir stress" {
    if (builtin.single_threaded or builtin.os.tag == .freestanding) return;
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    const sio = posix.storageIO();

    try sio.mkdirAll("stress");

    // Pre-create a shared readable file that threads concurrently pread/fileSize while others open/write/close/listDir.
    const shared_h = try sio.open("stress/shared.bin", .{ .read = true, .write = true, .create = true, .truncate = true });
    const shared_payload = "ZDB-POSIX-IO-CONCURRENT-STRESS-PAYLOAD-0123456789";
    try sio.pwriteAll(shared_h, shared_payload, 0);
    try sio.fsync(shared_h);

    const num_threads = 8;
    const iters_per_thread = 40;
    var failed = std.atomic.Value(bool).init(false);

    const Worker = struct {
        sio: StorageIO,
        shared_h: FileHandle,
        tid: usize,
        failed: *std.atomic.Value(bool),

        fn run(ctx: @This()) void {
            var pbuf: [64]u8 = undefined;
            var pbuf2: [64]u8 = undefined;
            var rbuf: [64]u8 = undefined;
            var wbuf: [64]u8 = undefined;

            for (0..iters_per_thread) |i| {
                // 1. Concurrent shared-lock pread & fileSize on shared handle
                const sz = ctx.sio.fileSize(ctx.shared_h) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                if (sz != shared_payload.len) {
                    ctx.failed.store(true, .monotonic);
                    return;
                }
                const n_shared = ctx.sio.preadAll(ctx.shared_h, rbuf[0..shared_payload.len], 0) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                if (n_shared != shared_payload.len or !std.mem.eql(u8, rbuf[0..n_shared], shared_payload)) {
                    ctx.failed.store(true, .monotonic);
                    return;
                }

                // 2. Concurrent exclusive-lock open / pwrite / pread / truncate / close / rename / remove
                const path1 = std.fmt.bufPrint(&pbuf, "stress/t{d}_i{d}.tmp", .{ ctx.tid, i }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                const path2 = std.fmt.bufPrint(&pbuf2, "stress/t{d}_i{d}.dat", .{ ctx.tid, i }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                const data = std.fmt.bufPrint(&wbuf, "thread-{d:0>2}-iter-{d:0>3}", .{ ctx.tid, i }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };

                const h = ctx.sio.open(path1, .{ .read = true, .write = true, .create = true, .truncate = true }) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                ctx.sio.pwriteAll(h, data, 0) catch {
                    ctx.sio.close(h);
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                const n = ctx.sio.preadAll(h, rbuf[0..data.len], 0) catch {
                    ctx.sio.close(h);
                    ctx.failed.store(true, .monotonic);
                    return;
                };
                ctx.sio.close(h);
                if (n != data.len or !std.mem.eql(u8, rbuf[0..n], data)) {
                    ctx.failed.store(true, .monotonic);
                    return;
                }

                ctx.sio.rename(path1, path2) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };

                // 3. Concurrent listDir
                if (i % 4 == 0) {
                    const names = ctx.sio.listDir("stress", testing.allocator) catch {
                        ctx.failed.store(true, .monotonic);
                        return;
                    };
                    StorageIO.freeListDir(testing.allocator, names);
                }

                ctx.sio.remove(path2) catch {
                    ctx.failed.store(true, .monotonic);
                    return;
                };
            }
        }
    };

    var threads: [num_threads]std.Thread = undefined;
    for (0..num_threads) |t| {
        threads[t] = try std.Thread.spawn(.{}, Worker.run, .{Worker{
            .sio = sio,
            .shared_h = shared_h,
            .tid = t,
            .failed = &failed,
        }});
    }
    for (threads) |th| th.join();

    sio.close(shared_h);
    try testing.expect(!failed.load(.monotonic));

    const remaining = try sio.listDir("stress", testing.allocator);
    defer StorageIO.freeListDir(testing.allocator, remaining);
    try testing.expectEqual(@as(usize, 1), remaining.len);
    try testing.expectEqualStrings("shared.bin", remaining[0]);
}

test "K7: PosixStorageIO refcounted OpenFileEntry prevents concurrent pread/close/open FD-reuse ABA" {
    if (builtin.single_threaded or builtin.os.tag == .freestanding) return;
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    const sio = posix.storageIO();

    try sio.mkdirAll("aba");
    var payload_a: [4096]u8 = @splat('A');
    var payload_b: [4096]u8 = @splat('B');

    {
        const ha = try sio.open("aba/file_a.bin", .{ .read = true, .write = true, .create = true, .truncate = true });
        defer sio.close(ha);
        try sio.pwriteAll(ha, &payload_a, 0);
        try sio.fsync(ha);

        const hb = try sio.open("aba/file_b.bin", .{ .read = true, .write = true, .create = true, .truncate = true });
        defer sio.close(hb);
        try sio.pwriteAll(hb, &payload_b, 0);
        try sio.fsync(hb);
    }

    var current_a_handle = std.atomic.Value(FileHandle).init(
        try sio.open("aba/file_a.bin", .{ .read = true }),
    );
    var stop = std.atomic.Value(bool).init(false);
    var aba_detected = std.atomic.Value(bool).init(false);
    var unexpected_err = std.atomic.Value(bool).init(false);
    var successful_reads = std.atomic.Value(u64).init(0);

    const ReaderWorker = struct {
        sio: StorageIO,
        handle_ptr: *std.atomic.Value(FileHandle),
        stop: *std.atomic.Value(bool),
        aba_detected: *std.atomic.Value(bool),
        unexpected_err: *std.atomic.Value(bool),
        successful_reads: *std.atomic.Value(u64),

        fn run(ctx: @This()) void {
            var buf: [4096]u8 = undefined;
            while (!ctx.stop.load(.acquire)) {
                const h = ctx.handle_ptr.load(.acquire);
                if (h == 0) continue;
                const n = ctx.sio.pread(h, &buf, 0) catch |err| {
                    if (err == error.InvalidHandle) continue;
                    ctx.unexpected_err.store(true, .release);
                    return;
                };
                if (n != buf.len) {
                    ctx.aba_detected.store(true, .release);
                    return;
                }
                for (buf) |b| {
                    if (b != 'A') {
                        ctx.aba_detected.store(true, .release);
                        return;
                    }
                }
                _ = ctx.successful_reads.fetchAdd(1, .monotonic);
            }
        }
    };

    const num_readers = 4;
    var readers: [num_readers]std.Thread = undefined;
    for (0..num_readers) |i| {
        readers[i] = try std.Thread.spawn(.{}, ReaderWorker.run, .{ReaderWorker{
            .sio = sio,
            .handle_ptr = &current_a_handle,
            .stop = &stop,
            .aba_detected = &aba_detected,
            .unexpected_err = &unexpected_err,
            .successful_reads = &successful_reads,
        }});
    }

    // Churn close(hA) + immediate open(file_b) (reusing the exact OS fd!) + open(file_a)
    for (0..250) |_| {
        const old_h = current_a_handle.load(.acquire);
        const new_a = try sio.open("aba/file_a.bin", .{ .read = true });
        current_a_handle.store(new_a, .release);
        sio.close(old_h);

        // Open & close File B immediately to aggressively reuse the closed OS fd number
        const hb = try sio.open("aba/file_b.bin", .{ .read = true });
        var b_probe: [64]u8 = undefined;
        const nb = try sio.pread(hb, &b_probe, 0);
        try testing.expectEqual(@as(usize, 64), nb);
        try testing.expectEqual(@as(u8, 'B'), b_probe[0]);
        sio.close(hb);
    }

    stop.store(true, .release);
    for (readers) |th| th.join();
    sio.close(current_a_handle.load(.acquire));

    try testing.expect(!aba_detected.load(.acquire));
    try testing.expect(!unexpected_err.load(.acquire));
    try testing.expect(successful_reads.load(.monotonic) > 0);
}
