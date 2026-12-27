const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const obj_mod = @import("local_object_store.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;

const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const SegmentStore = storage.SegmentStore;
const WriteBatch = storage.WriteBatch;
const ObjectStoreClient = obj_mod.ObjectStoreClient;

pub const BackupSummary = struct {
    backup_name: []u8,
    database_epoch: u64,
    checkpoint_seq: u64,
    sst_count: usize,
    wal_count: usize,
    total_bytes_uploaded: u64,

    pub fn deinit(self: BackupSummary, allocator: Allocator) void {
        allocator.free(self.backup_name);
    }
};

pub const RestoreSummary = struct {
    backup_name: []u8,
    previous_epoch: u64,
    new_epoch: u64,
    sst_count: usize,
    wal_count: usize,
    partitions_updated: usize,

    pub fn deinit(self: RestoreSummary, allocator: Allocator) void {
        allocator.free(self.backup_name);
    }
};

const meta_magic: [8]u8 = "ZDBBAK01".*;

pub const PreparedFile = struct {
    rel_path: []u8,
    bytes: []u8,

    pub fn deinit(self: PreparedFile, allocator: Allocator) void {
        allocator.free(self.rel_path);
        allocator.free(self.bytes);
    }
};

pub const PreparedBackup = struct {
    backup_name: []u8,
    database_epoch: u64,
    checkpoint_seq: u64,
    manifest_bytes: []u8,
    sst_files: []PreparedFile,
    wal_files: []PreparedFile,

    pub fn deinit(self: PreparedBackup, allocator: Allocator) void {
        allocator.free(self.backup_name);
        allocator.free(self.manifest_bytes);
        for (self.sst_files) |f| f.deinit(allocator);
        allocator.free(self.sst_files);
        for (self.wal_files) |f| f.deinit(allocator);
        allocator.free(self.wal_files);
    }
};

pub const BackupManager = struct {
    /// Captures a consistent MVCC checkpoint and copies local MANIFEST/SST/WAL bytes into memory.
    /// Designed to run briefly under `engine_mutex` so network uploads can proceed lock-free.
    pub fn prepareBackupSnapshot(
        allocator: Allocator,
        lsm: *LsmEngine,
        backup_name: []const u8,
    ) !PreparedBackup {
        const cp = try lsm.createCheckpoint(allocator);
        defer cp.deinit(allocator);

        const name_dup = try allocator.dupe(u8, backup_name);
        errdefer allocator.free(name_dup);
        const man_dup = try allocator.dupe(u8, cp.manifest_bytes);
        errdefer allocator.free(man_dup);

        var sst_files: std.ArrayList(PreparedFile) = .empty;
        errdefer {
            for (sst_files.items) |f| f.deinit(allocator);
            sst_files.deinit(allocator);
        }
        for (cp.segment_paths) |rel| {
            const rel_dup = try allocator.dupe(u8, rel);
            errdefer allocator.free(rel_dup);
            const bytes = try lsm.store.readSegmentBytes(allocator, rel);
            errdefer allocator.free(bytes);
            try sst_files.append(allocator, .{ .rel_path = rel_dup, .bytes = bytes });
        }

        const wal_names = try lsm.io.listDir(lsm.wal.dir, allocator);
        defer io_mod.StorageIO.freeListDir(allocator, wal_names);

        var wal_files: std.ArrayList(PreparedFile) = .empty;
        errdefer {
            for (wal_files.items) |f| f.deinit(allocator);
            wal_files.deinit(allocator);
        }
        for (wal_names) |wname| {
            if (!std.mem.endsWith(u8, wname, ".log")) continue;
            const rel = try std.fmt.allocPrint(allocator, "wal/{s}", .{wname});
            errdefer allocator.free(rel);
            const disk_rel = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ lsm.wal.dir, wname });
            defer allocator.free(disk_rel);
            const wbytes = try readStorageFileAll(allocator, lsm.io, disk_rel);
            errdefer allocator.free(wbytes);
            try wal_files.append(allocator, .{ .rel_path = rel, .bytes = wbytes });
        }

        return .{
            .backup_name = name_dup,
            .database_epoch = cp.database_epoch,
            .checkpoint_seq = cp.seq,
            .manifest_bytes = man_dup,
            .sst_files = try sst_files.toOwnedSlice(allocator),
            .wal_files = try wal_files.toOwnedSlice(allocator),
        };
    }

    /// Uploads a previously prepared backup snapshot to `client` without requiring `engine_mutex`.
    pub fn uploadBackupSnapshot(
        allocator: Allocator,
        prep: *const PreparedBackup,
        client: *const ObjectStoreClient,
    ) !BackupSummary {
        try client.ensureBucket();
        var total_bytes: u64 = 0;

        {
            const man_key = try std.fmt.allocPrint(allocator, "backups/{s}/MANIFEST", .{prep.backup_name});
            defer allocator.free(man_key);
            try client.putObject(man_key, prep.manifest_bytes);
            total_bytes += prep.manifest_bytes.len;
        }

        const sst_paths = try allocator.alloc([]const u8, prep.sst_files.len);
        defer allocator.free(sst_paths);
        for (prep.sst_files, 0..) |f, i| {
            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ prep.backup_name, f.rel_path });
            defer allocator.free(obj_key);
            try client.putObject(obj_key, f.bytes);
            total_bytes += f.bytes.len;
            sst_paths[i] = f.rel_path;
        }

        const wal_paths = try allocator.alloc([]u8, prep.wal_files.len);
        defer allocator.free(wal_paths);
        for (prep.wal_files, 0..) |f, i| {
            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ prep.backup_name, f.rel_path });
            defer allocator.free(obj_key);
            try client.putObject(obj_key, f.bytes);
            total_bytes += f.bytes.len;
            wal_paths[i] = f.rel_path;
        }

        const desc_bytes = try encodeBackupMeta(
            allocator,
            prep.database_epoch,
            prep.checkpoint_seq,
            sst_paths,
            wal_paths,
        );
        defer allocator.free(desc_bytes);
        {
            const meta_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.bin", .{prep.backup_name});
            defer allocator.free(meta_key);
            try client.putObject(meta_key, desc_bytes);
            total_bytes += desc_bytes.len;
        }

        return .{
            .backup_name = try allocator.dupe(u8, prep.backup_name),
            .database_epoch = prep.database_epoch,
            .checkpoint_seq = prep.checkpoint_seq,
            .sst_count = prep.sst_files.len,
            .wal_count = prep.wal_files.len,
            .total_bytes_uploaded = total_bytes,
        };
    }

    /// Creates a consistent MVCC checkpoint (flushing active memtable to immutable SSTables)
    /// and uploads `MANIFEST`, `SegmentStore` SSTables, and `WAL` segments to `client`
    /// under `backups/{backup_name}/`.
    pub fn backupToStore(
        allocator: Allocator,
        lsm: *LsmEngine,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
    ) !BackupSummary {
        const prep = try prepareBackupSnapshot(allocator, lsm, backup_name);
        defer prep.deinit(allocator);
        return uploadBackupSnapshot(allocator, &prep, client);
    }

    /// Downloads a backup from `client` into `target_data_dir`, verifies and opens `LsmEngine`,
    /// and atomically increments `database_epoch` in BOTH `Manifest` and `0x05` partition metadata!
    pub fn restoreFromStore(
        allocator: Allocator,
        io: std.Io,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        target_data_dir: []const u8,
    ) !RestoreSummary {
        const meta_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.bin", .{backup_name});
        defer allocator.free(meta_key);
        const meta_raw = try client.getObject(allocator, meta_key);
        defer allocator.free(meta_raw);

        const desc = try decodeBackupMeta(allocator, meta_raw);
        defer desc.deinit(allocator);

        try std.Io.Dir.cwd().createDirPath(io, target_data_dir);
        var target_dir = try std.Io.Dir.cwd().openDir(io, target_data_dir, .{ .iterate = true });
        defer target_dir.close(io);

        var posix_io = io_mod.PosixStorageIO.init(allocator, io, target_dir);
        defer posix_io.deinit();
        const sio = posix_io.storageIO();

        var store = try SegmentStore.init(allocator, sio, ".");
        defer store.deinit();
        try sio.mkdirAll("wal");

        // 1. Download and write SSTables atomically
        for (desc.segment_paths) |rel| {
            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ backup_name, rel });
            defer allocator.free(obj_key);
            const data = try client.getObject(allocator, obj_key);
            defer allocator.free(data);
            try store.writeSegmentBytesAtomic(rel, data);
        }

        // 2. Download and write WAL segments atomically
        for (desc.wal_paths) |rel| {
            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ backup_name, rel });
            defer allocator.free(obj_key);
            const data = try client.getObject(allocator, obj_key);
            defer allocator.free(data);
            try store.writeSegmentBytesAtomic(rel, data);
        }

        // 3. Download and write MANIFEST atomically last
        {
            const man_key = try std.fmt.allocPrint(allocator, "backups/{s}/MANIFEST", .{backup_name});
            defer allocator.free(man_key);
            const man_bytes = try client.getObject(allocator, man_key);
            defer allocator.free(man_bytes);
            try store.writeSegmentBytesAtomic("MANIFEST", man_bytes);
        }

        // 4. Open restored LsmEngine, atomically bump `database_epoch` in Manifest AND 0x05 partition metadata
        var real_clock = io_mod.RealClock.init(io);
        var lsm = try LsmEngine.open(allocator, sio, real_clock.clock(), ".", .{});
        defer lsm.close();

        const prev_epoch = lsm.manifest.database_epoch;
        const new_epoch = try lsm.bumpDatabaseEpoch();

        const part_ids = try collectKnownPartitions(allocator, &lsm);
        defer {
            for (part_ids) |pid| allocator.free(pid);
            allocator.free(part_ids);
        }

        var wb = WriteBatch.init(allocator);
        defer wb.deinit();

        var ep_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &ep_buf, new_epoch, .big);

        var updated_count: usize = 0;
        for (part_ids) |pid| {
            const ek = try storage_codec.encodeMetaKey(allocator, pid, "database_epoch");
            defer allocator.free(ek);
            try wb.put(ek, &ep_buf);
            updated_count += 1;
        }
        if (updated_count == 0) {
            const ek = try storage_codec.encodeMetaKey(allocator, "default", "database_epoch");
            defer allocator.free(ek);
            try wb.put(ek, &ep_buf);
            updated_count = 1;
        }

        _ = try lsm.applyWriteBatch(&wb, true);

        return .{
            .backup_name = try allocator.dupe(u8, backup_name),
            .previous_epoch = prev_epoch,
            .new_epoch = new_epoch,
            .sst_count = desc.segment_paths.len,
            .wal_count = desc.wal_paths.len,
            .partitions_updated = updated_count,
        };
    }
};

fn readStorageFileAll(allocator: Allocator, sio: io_mod.StorageIO, path: []const u8) ![]u8 {
    const h = try sio.open(path, .{ .read = true });
    defer sio.close(h);
    const sz = try sio.fileSize(h);
    const buf = try allocator.alloc(u8, @intCast(sz));
    errdefer allocator.free(buf);
    if (buf.len > 0) {
        const n = try sio.preadAll(h, buf, 0);
        if (n != buf.len) return error.UnexpectedEof;
    }
    return buf;
}

fn collectKnownPartitions(allocator: Allocator, lsm: *const LsmEngine) ![]const []u8 {
    var set: std.StringHashMapUnmanaged(void) = .empty;
    defer set.deinit(allocator);
    var list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (list.items) |p| allocator.free(p);
        list.deinit(allocator);
    }

    const families = [_]u8{
        @backingInt(storage_codec.KeyFamily.record),
        @backingInt(storage_codec.KeyFamily.meta),
    };
    for (families) |fam| {
        const start = [1]u8{fam};
        const end = [1]u8{fam + 1};
        var it = try lsm.iterator(&start, &end, null);
        defer it.deinit();
        while (try it.next()) |kv| {
            if (kv.key.len < 2) continue;
            var pos: usize = 1;
            const pid = storage_codec.decodeBytes(kv.key, &pos, allocator) catch continue;
            if (!set.contains(pid)) {
                try set.put(allocator, pid, {});
                try list.append(allocator, pid);
            } else {
                allocator.free(pid);
            }
        }
    }
    return list.toOwnedSlice(allocator);
}

const BackupMetaDesc = struct {
    database_epoch: u64,
    checkpoint_seq: u64,
    segment_paths: [][]u8,
    wal_paths: [][]u8,

    fn deinit(self: BackupMetaDesc, allocator: Allocator) void {
        for (self.segment_paths) |p| allocator.free(p);
        allocator.free(self.segment_paths);
        for (self.wal_paths) |p| allocator.free(p);
        allocator.free(self.wal_paths);
    }
};

fn encodeBackupMeta(
    allocator: Allocator,
    epoch: u64,
    seq: u64,
    seg_paths: []const []const u8,
    wal_paths: []const []const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.appendSlice(allocator, &meta_magic);
    try codec.wire_codec.writeU64Le(&buf, allocator, epoch);
    try codec.wire_codec.writeU64Le(&buf, allocator, seq);
    try codec.wire_codec.writeU32Le(&buf, allocator, @intCast(seg_paths.len));
    for (seg_paths) |p| {
        try codec.wire_codec.writeBytes(&buf, allocator, p);
    }
    try codec.wire_codec.writeU32Le(&buf, allocator, @intCast(wal_paths.len));
    for (wal_paths) |p| {
        try codec.wire_codec.writeBytes(&buf, allocator, p);
    }
    return buf.toOwnedSlice(allocator);
}

fn decodeBackupMeta(allocator: Allocator, raw: []const u8) !BackupMetaDesc {
    if (raw.len < 8 + 16 + 8) return error.CorruptBackupMeta;
    if (!std.mem.eql(u8, raw[0..8], &meta_magic)) return error.CorruptBackupMeta;
    var pos: usize = 8;
    const epoch = try codec.wire_codec.readU64Le(raw, &pos);
    const seq = try codec.wire_codec.readU64Le(raw, &pos);

    const scount = try codec.wire_codec.readU32Le(raw, &pos);
    const segs = try allocator.alloc([]u8, scount);
    var s_init: usize = 0;
    errdefer {
        for (segs[0..s_init]) |p| allocator.free(p);
        allocator.free(segs);
    }
    for (0..scount) |i| {
        segs[i] = try codec.wire_codec.readBytesDup(raw, &pos, allocator);
        s_init += 1;
    }

    const wcount = try codec.wire_codec.readU32Le(raw, &pos);
    const wals = try allocator.alloc([]u8, wcount);
    var w_init: usize = 0;
    errdefer {
        for (wals[0..w_init]) |p| allocator.free(p);
        allocator.free(wals);
    }
    for (0..wcount) |i| {
        wals[i] = try codec.wire_codec.readBytesDup(raw, &pos, allocator);
        w_init += 1;
    }

    return .{
        .database_epoch = epoch,
        .checkpoint_seq = seq,
        .segment_paths = segs,
        .wal_paths = wals,
    };
}
