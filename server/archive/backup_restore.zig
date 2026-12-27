const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const obj_mod = @import("local_object_store.zig");
const wal_archiver_mod = @import("wal_archiver.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;

const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const SegmentStore = storage.SegmentStore;
const WriteBatch = storage.WriteBatch;
const ObjectStoreClient = obj_mod.ObjectStoreClient;

pub const max_backup_meta_bytes: usize = 4 * 1024 * 1024;
pub const max_backup_files: usize = 4096;
pub const max_filename_bytes: usize = 255;
pub const default_max_total_backup_bytes: u64 = 16 * 1024 * 1024 * 1024;

pub const BackupError = error{
    CorruptBackupMeta,
    InvalidBackupName,
    InvalidBackupPath,
    DuplicateBackupPath,
    BackupIntegrityMismatch,
    InvalidBackupSignature,
    BackupBudgetExceeded,
    InvalidTargetDir,
};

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
    wal_segments_replayed: usize = 0,
    wal_frames_replayed: usize = 0,
    recovered_max_seq: u64 = 0,

    pub fn deinit(self: RestoreSummary, allocator: Allocator) void {
        allocator.free(self.backup_name);
    }
};

pub const RestoreFromArchiveOptions = struct {
    backup_id_or_path: []const u8,
    target_data_dir: []const u8,
    archive_endpoint: []const u8 = "",
    archive_bucket: []const u8 = "zdb-backups",
    signing_key: ?[]const u8 = null,
    max_total_bytes: u64 = default_max_total_backup_bytes,
    target_time_ns: ?i64 = null,
    target_seq: ?u64 = null,
    replay_wal: bool = false,
};

/// Generates a globally unique, immutable backup identifier `auto-{epoch}-{timestamp}-{seq}`
/// that never collides across process restarts or Raft leader failovers.
pub fn generateImmutableBackupId(
    allocator: Allocator,
    epoch: u64,
    now_sec: i64,
    seq: u64,
) Allocator.Error![]u8 {
    const ts: u64 = if (now_sec > 0) @intCast(now_sec) else 0;
    return std.fmt.allocPrint(allocator, "auto-{d}-{d}-{d}", .{ epoch, ts, seq });
}

const meta_magic_v2: [8]u8 = "ZDBBAK02".*;
const meta_flag_hmac_sha256: u32 = 1 << 0;
const meta_min_header_bytes: usize = 8 + 4 + 8 + 8 + 8 + 32 + 4 + 4;
const meta_min_entry_bytes: usize = 4 + 1 + 8 + 32;
const hmac_tag_bytes: usize = 32;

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

pub const BackupFileEntry = struct {
    rel_path: []u8,
    size: u64,
    sha256: [32]u8,

    pub fn deinit(self: BackupFileEntry, allocator: Allocator) void {
        allocator.free(self.rel_path);
    }
};

pub const BackupMetaDesc = struct {
    database_epoch: u64,
    checkpoint_seq: u64,
    manifest_size: u64,
    manifest_sha256: [32]u8,
    authenticated: bool,
    sst_entries: []BackupFileEntry,
    wal_entries: []BackupFileEntry,

    pub fn deinit(self: BackupMetaDesc, allocator: Allocator) void {
        for (self.sst_entries) |e| e.deinit(allocator);
        allocator.free(self.sst_entries);
        for (self.wal_entries) |e| e.deinit(allocator);
        allocator.free(self.wal_entries);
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
        if (!isSafeBackupName(backup_name)) return error.InvalidBackupName;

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
            if (!isSafeBackupEntryPath(rel, "sst/")) return error.InvalidBackupPath;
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
            if (!isSafeBackupEntryPath(rel, "wal/")) return error.InvalidBackupPath;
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
    /// Computes SHA-256 digests for every uploaded file and optionally authenticates `backup_meta.bin`
    /// with HMAC-SHA256 when `client.signing_key` is configured.
    pub fn uploadBackupSnapshot(
        allocator: Allocator,
        prep: *const PreparedBackup,
        client: *const ObjectStoreClient,
    ) !BackupSummary {
        if (!isSafeBackupName(prep.backup_name)) return error.InvalidBackupName;
        if (prep.sst_files.len + prep.wal_files.len > max_backup_files) return error.CorruptBackupMeta;

        try client.ensureBucket();
        var total_bytes: u64 = 0;

        var manifest_sha256: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(prep.manifest_bytes, &manifest_sha256, .{});
        {
            const man_key = try std.fmt.allocPrint(allocator, "backups/{s}/MANIFEST", .{prep.backup_name});
            defer allocator.free(man_key);
            try client.putObject(man_key, prep.manifest_bytes);
            total_bytes += prep.manifest_bytes.len;
        }

        const sst_entries = try allocator.alloc(BackupFileEntryRef, prep.sst_files.len);
        defer allocator.free(sst_entries);
        for (prep.sst_files, 0..) |f, i| {
            if (!isSafeBackupEntryPath(f.rel_path, "sst/")) return error.InvalidBackupPath;
            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ prep.backup_name, f.rel_path });
            defer allocator.free(obj_key);
            try client.putObject(obj_key, f.bytes);
            total_bytes += f.bytes.len;
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(f.bytes, &digest, .{});
            sst_entries[i] = .{
                .rel_path = f.rel_path,
                .size = f.bytes.len,
                .sha256 = digest,
            };
        }

        const wal_entries = try allocator.alloc(BackupFileEntryRef, prep.wal_files.len);
        defer allocator.free(wal_entries);
        for (prep.wal_files, 0..) |f, i| {
            if (!isSafeBackupEntryPath(f.rel_path, "wal/")) return error.InvalidBackupPath;
            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ prep.backup_name, f.rel_path });
            defer allocator.free(obj_key);
            try client.putObject(obj_key, f.bytes);
            total_bytes += f.bytes.len;
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(f.bytes, &digest, .{});
            wal_entries[i] = .{
                .rel_path = f.rel_path,
                .size = f.bytes.len,
                .sha256 = digest,
            };
        }

        const desc_bytes = try encodeBackupMeta(
            allocator,
            prep.database_epoch,
            prep.checkpoint_seq,
            prep.manifest_bytes.len,
            manifest_sha256,
            sst_entries,
            wal_entries,
            client.signing_key,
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

    /// Downloads and cryptographically verifies a backup into a private staging directory,
    /// opens `LsmEngine` on the staged state, atomically increments `database_epoch` in BOTH
    /// `Manifest` and `0x05` partition metadata, and then fully replaces `target_data_dir`
    /// so no unlisted post-backup WAL/SST/MANIFEST files can ever survive restore.
    pub fn restoreFromStore(
        allocator: Allocator,
        io: std.Io,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        target_data_dir: []const u8,
    ) !RestoreSummary {
        return restoreFromStoreWithBudget(
            allocator,
            io,
            client,
            backup_name,
            target_data_dir,
            default_max_total_backup_bytes,
        );
    }

    pub fn restoreFromStoreWithBudget(
        allocator: Allocator,
        io: std.Io,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        target_data_dir: []const u8,
        max_total_bytes: u64,
    ) !RestoreSummary {
        return restoreFromStorePitr(
            allocator,
            io,
            client,
            backup_name,
            target_data_dir,
            max_total_bytes,
            null,
            null,
            false,
        );
    }

    /// Restores a base snapshot backup and optionally performs Point-In-Time Recovery (PITR)
    /// by replaying CRC32C-verified archived WAL segments (`wal/<epoch>/<seg_id>.wal`) up to
    /// `target_seq` and/or `target_time_ns` before bumping `database_epoch` and committing atomically.
    pub fn restoreFromStorePitr(
        allocator: Allocator,
        io: std.Io,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        target_data_dir: []const u8,
        max_total_bytes: u64,
        target_time_ns: ?i64,
        target_seq: ?u64,
        replay_wal: bool,
    ) !RestoreSummary {
        if (!isSafeBackupName(backup_name)) return error.InvalidBackupName;

        const clean_target = std.mem.trimEnd(u8, target_data_dir, "/");
        if (clean_target.len == 0 or std.mem.eql(u8, clean_target, ".") or std.mem.eql(u8, clean_target, "..")) {
            return error.InvalidTargetDir;
        }

        // 1. Download and strictly validate backup_meta.bin (bounded size, pre-alloc count checks,
        //    safe filename checks, and optional HMAC-SHA256 verification).
        const meta_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.bin", .{backup_name});
        defer allocator.free(meta_key);
        const meta_raw = try client.getObjectWithLimit(allocator, meta_key, max_backup_meta_bytes);
        defer allocator.free(meta_raw);

        const desc = try decodeBackupMeta(allocator, meta_raw, client.signing_key, max_total_bytes);
        defer desc.deinit(allocator);

        // 2. Create a newly created private staging directory next to `clean_target`.
        const cwd = std.Io.Dir.cwd();
        if (std.fs.path.dirname(clean_target)) |parent| {
            if (parent.len > 0) {
                try cwd.createDirPath(io, parent);
            }
        }

        var rand_bytes: [8]u8 = undefined;
        io.random(&rand_bytes);
        const rand_hex = std.fmt.bytesToHex(rand_bytes, .lower);
        const staging_path = try std.fmt.allocPrint(allocator, "{s}.restore_staging_{s}", .{ clean_target, &rand_hex });
        defer allocator.free(staging_path);

        const private_dir_perms: std.Io.Dir.Permissions = if (builtin.os.tag == .windows)
            .default_dir
        else
            @fromBackingInt(@intCast(0o700));
        try cwd.createDir(io, staging_path, private_dir_perms);

        var staging_committed = false;
        errdefer if (!staging_committed) {
            cwd.deleteTree(io, staging_path) catch {};
        };

        var prev_epoch: u64 = 0;
        var new_epoch: u64 = 0;
        var updated_count: usize = 0;
        var wal_segments_replayed: usize = 0;
        var wal_frames_replayed: usize = 0;
        var recovered_max_seq: u64 = 0;

        // 3. Stream, verify (exact size + SHA-256 + budget), open LsmEngine, optionally replay PITR WAL,
        //    and bump epoch entirely inside the isolated staging directory BEFORE touching `target_data_dir`.
        {
            var staging_dir = try cwd.openDir(io, staging_path, .{ .iterate = true });
            defer staging_dir.close(io);

            try staging_dir.createDirPath(io, "sst");
            try staging_dir.createDirPath(io, "wal");

            var remaining_budget: u64 = max_total_bytes;

            // 3a. Stream & verify SSTables
            for (desc.sst_entries) |entry| {
                const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ backup_name, entry.rel_path });
                defer allocator.free(obj_key);
                try downloadAndVerifyStagedFile(
                    allocator,
                    io,
                    client,
                    staging_dir,
                    obj_key,
                    entry.rel_path,
                    entry.size,
                    entry.sha256,
                    &remaining_budget,
                );
            }

            // 3b. Stream & verify WAL segments
            for (desc.wal_entries) |entry| {
                const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ backup_name, entry.rel_path });
                defer allocator.free(obj_key);
                try downloadAndVerifyStagedFile(
                    allocator,
                    io,
                    client,
                    staging_dir,
                    obj_key,
                    entry.rel_path,
                    entry.size,
                    entry.sha256,
                    &remaining_budget,
                );
            }

            // 3c. Stream & verify MANIFEST last
            {
                const man_key = try std.fmt.allocPrint(allocator, "backups/{s}/MANIFEST", .{backup_name});
                defer allocator.free(man_key);
                try downloadAndVerifyStagedFile(
                    allocator,
                    io,
                    client,
                    staging_dir,
                    man_key,
                    "MANIFEST",
                    desc.manifest_size,
                    desc.manifest_sha256,
                    &remaining_budget,
                );
            }

            // 3d. Open verified staged LsmEngine, optionally replay archived PITR WAL frames, and bump `database_epoch`
            var posix_io = io_mod.PosixStorageIO.init(allocator, io, staging_dir);
            defer posix_io.deinit();
            const sio = posix_io.storageIO();

            var real_clock = io_mod.RealClock.init(io);
            var lsm = try LsmEngine.open(allocator, sio, real_clock.clock(), ".", .{});
            defer lsm.close();

            prev_epoch = lsm.manifest.database_epoch;
            recovered_max_seq = if (lsm.next_seq > 0) lsm.next_seq - 1 else 0;

            if (target_time_ns != null or target_seq != null or replay_wal) {
                const pitr_res = try replayArchivedWalForPitr(
                    allocator,
                    client,
                    &lsm,
                    prev_epoch,
                    recovered_max_seq,
                    target_time_ns,
                    target_seq,
                    &remaining_budget,
                );
                wal_segments_replayed = pitr_res.segments_replayed;
                wal_frames_replayed = pitr_res.frames_replayed;
                if (pitr_res.max_replayed_seq > recovered_max_seq) {
                    recovered_max_seq = pitr_res.max_replayed_seq;
                }
            }

            new_epoch = try lsm.bumpDatabaseEpoch();

            const part_ids = try collectKnownPartitions(allocator, &lsm);
            defer {
                for (part_ids) |pid| allocator.free(pid);
                allocator.free(part_ids);
            }

            var wb = WriteBatch.init(allocator);
            defer wb.deinit();

            var ep_buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &ep_buf, new_epoch, .big);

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

            // Fsync staging subdirectories before closing handles and committing swap.
            try sio.syncDir("sst");
            try sio.syncDir("wal");
            try sio.syncDir(".");
        }

        // 4. Atomically replace `clean_target` with the verified staging directory
        //    (falling back cleanly to full in-place wipe + move if `clean_target` is a mountpoint).
        try commitStagedDirectory(allocator, io, staging_path, clean_target);
        staging_committed = true;

        return .{
            .backup_name = try allocator.dupe(u8, backup_name),
            .previous_epoch = prev_epoch,
            .new_epoch = new_epoch,
            .sst_count = desc.sst_entries.len,
            .wal_count = desc.wal_entries.len,
            .partitions_updated = updated_count,
            .wal_segments_replayed = wal_segments_replayed,
            .wal_frames_replayed = wal_frames_replayed,
            .recovered_max_seq = recovered_max_seq,
        };
    }

    /// High-level CLI/API restore entry point supporting:
    /// - Remote HTTP/HTTPS object store (`archive_endpoint = "http://..."` or `"https://..."`) + `backup_id`
    /// - Local archive root directory (`archive_endpoint = "/path/to/archive"`) + `backup_id`
    /// - Direct path to a local backup directory (`".../<bucket>/backups/<backup_id>"`) when `archive_endpoint` is empty
    /// - Default local archive directory (`"{target_data_dir}/archive"`) + `backup_id` when `archive_endpoint` is empty
    pub fn restoreFromArchive(
        allocator: Allocator,
        io: std.Io,
        opts: RestoreFromArchiveOptions,
    ) !RestoreSummary {
        const bucket_default = if (opts.archive_bucket.len > 0) opts.archive_bucket else "zdb-backups";

        var client: ObjectStoreClient = undefined;
        var backup_name: []const u8 = opts.backup_id_or_path;

        if (opts.archive_endpoint.len > 0) {
            if (std.mem.startsWith(u8, opts.archive_endpoint, "http://") or
                std.mem.startsWith(u8, opts.archive_endpoint, "https://"))
            {
                client = try ObjectStoreClient.initHttp(allocator, io, opts.archive_endpoint, bucket_default);
            } else {
                const local_root = if (std.mem.startsWith(u8, opts.archive_endpoint, "file://"))
                    opts.archive_endpoint["file://".len..]
                else
                    opts.archive_endpoint;
                client = try ObjectStoreClient.initLocalDir(allocator, io, local_root, bucket_default);
            }
        } else if (std.mem.findScalar(u8, opts.backup_id_or_path, '/') != null) {
            // Interpret direct path `.../<archive_root>/<bucket>/backups/<backup_name>`
            const trimmed = std.mem.trimEnd(u8, opts.backup_id_or_path, "/");
            const name_part = std.fs.path.basename(trimmed);
            const backups_dir = std.fs.path.dirname(trimmed) orelse return error.InvalidBackupPath;
            if (!std.mem.eql(u8, std.fs.path.basename(backups_dir), "backups")) {
                return error.InvalidBackupPath;
            }
            const bucket_dir = std.fs.path.dirname(backups_dir) orelse return error.InvalidBackupPath;
            const parsed_bucket = std.fs.path.basename(bucket_dir);
            const root_dir = std.fs.path.dirname(bucket_dir) orelse ".";
            const effective_root = if (root_dir.len == 0) "." else root_dir;
            backup_name = name_part;
            client = try ObjectStoreClient.initLocalDir(allocator, io, effective_root, parsed_bucket);
        } else {
            const clean_target = std.mem.trimEnd(u8, opts.target_data_dir, "/");
            const default_arch = try std.fmt.allocPrint(allocator, "{s}/archive", .{clean_target});
            defer allocator.free(default_arch);
            client = try ObjectStoreClient.initLocalDir(allocator, io, default_arch, bucket_default);
        }
        defer client.deinit();

        if (opts.signing_key) |sk| {
            if (sk.len > 0) {
                try client.setSigningKey(sk);
            }
        }

        return restoreFromStorePitr(
            allocator,
            io,
            &client,
            backup_name,
            opts.target_data_dir,
            opts.max_total_bytes,
            opts.target_time_ns,
            opts.target_seq,
            opts.replay_wal,
        );
    }
};

const PitrReplayResult = struct {
    segments_replayed: usize = 0,
    frames_replayed: usize = 0,
    max_replayed_seq: u64 = 0,
};

fn replayArchivedWalForPitr(
    allocator: Allocator,
    client: *const ObjectStoreClient,
    lsm: *LsmEngine,
    base_epoch: u64,
    base_seq: u64,
    target_time_ns: ?i64,
    target_seq: ?u64,
    remaining_budget: *u64,
) !PitrReplayResult {
    var result = PitrReplayResult{ .max_replayed_seq = base_seq };

    const manifest = wal_archiver_mod.WalArchiver.loadManifest(allocator, client, base_epoch) catch |err| switch (err) {
        error.NotFound => return result,
        error.CorruptWalArchive, error.InvalidWalManifest => return error.BackupIntegrityMismatch,
        else => return err,
    };
    defer manifest.deinit(allocator);

    if (manifest.database_epoch != base_epoch) {
        return error.BackupIntegrityMismatch;
    }

    const sorted_segs = try allocator.alloc(wal_archiver_mod.WalSegmentMeta, manifest.segments.len);
    defer allocator.free(sorted_segs);
    @memcpy(sorted_segs, manifest.segments);
    std.mem.sort(wal_archiver_mod.WalSegmentMeta, sorted_segs, {}, struct {
        fn lessThan(_: void, a: wal_archiver_mod.WalSegmentMeta, b: wal_archiver_mod.WalSegmentMeta) bool {
            return a.segment_id < b.segment_id;
        }
    }.lessThan);

    var stop_replay = false;
    for (sorted_segs) |seg| {
        if (stop_replay) break;
        if (seg.max_seq <= result.max_replayed_seq) continue;
        if (target_seq) |tseq| {
            if (seg.min_seq > tseq) break;
        }
        if (target_time_ns) |tts| {
            if (seg.min_ts_ns > tts) break;
        }
        if (seg.byte_len > remaining_budget.*) return error.BackupBudgetExceeded;

        const seg_key = try wal_archiver_mod.segmentObjectKeyAlloc(allocator, base_epoch, seg.segment_id);
        defer allocator.free(seg_key);
        const seg_limit: usize = @intCast(@min(seg.byte_len, wal_archiver_mod.max_wal_archive_segment_bytes));
        const raw = client.getObjectWithLimit(allocator, seg_key, seg_limit) catch |err| switch (err) {
            error.ResponseTooLarge, error.NotFound => return error.BackupIntegrityMismatch,
            else => return err,
        };
        defer allocator.free(raw);

        if (raw.len != seg.byte_len or storage.wal.Crc32c.hash(raw) != seg.crc32c) {
            return error.BackupIntegrityMismatch;
        }
        remaining_budget.* -= raw.len;

        // Validate WAL header and every frame's CRC32C before replaying
        _ = wal_archiver_mod.scanValidWalPrefix(raw, seg.segment_id, false) catch {
            return error.BackupIntegrityMismatch;
        };

        var offset: usize = @intCast(storage.wal.wal_header_bytes);
        var seg_applied_any = false;

        while (offset + storage.wal.frame_header_bytes <= raw.len) {
            const raw_len = std.mem.readInt(u32, raw[offset..][0..4], .little);
            const payload_len: usize = @intCast(raw_len & ~storage.wal.frame_flag_synced);
            const seq = std.mem.readInt(u64, raw[offset + 8 ..][0..8], .little);
            const payload = raw[offset + storage.wal.frame_header_bytes .. offset + storage.wal.frame_header_bytes + payload_len];
            offset += storage.wal.frame_header_bytes + payload_len;

            if (seq <= result.max_replayed_seq) continue;
            if (target_seq) |tseq| {
                if (seq > tseq) {
                    stop_replay = true;
                    break;
                }
            }
            if (target_time_ns) |tts| {
                const frame_ts = seg.timestampForSeq(seq);
                if (frame_ts > tts) {
                    stop_replay = true;
                    break;
                }
            }

            const dec = storage.wal.decodeBatchPayload(allocator, payload) catch {
                return error.BackupIntegrityMismatch;
            };
            defer dec.deinit(allocator);

            _ = try lsm.applyBatch(dec.entries, dec.range_deletes, true);
            result.max_replayed_seq = seq;
            result.frames_replayed += 1;
            seg_applied_any = true;
        }

        if (seg_applied_any) {
            result.segments_replayed += 1;
        }
    }

    return result;
}

fn downloadAndVerifyStagedFile(
    allocator: Allocator,
    io: std.Io,
    client: *const ObjectStoreClient,
    staging_dir: std.Io.Dir,
    obj_key: []const u8,
    rel_path: []const u8,
    expected_size: u64,
    expected_sha256: [32]u8,
    remaining_budget: *u64,
) !void {
    if (expected_size > remaining_budget.*) return error.BackupBudgetExceeded;

    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{rel_path});
    defer allocator.free(tmp_path);

    const f = try staging_dir.createFile(io, tmp_path, .{ .read = true, .truncate = true });
    var file_open = true;
    errdefer {
        if (file_open) f.close(io);
        staging_dir.deleteFile(io, tmp_path) catch {};
    }

    const res = client.getObjectToFile(obj_key, f, expected_size) catch |err| switch (err) {
        error.ResponseTooLarge => return error.BackupIntegrityMismatch,
        else => return err,
    };

    if (res.bytes_written != expected_size) return error.BackupIntegrityMismatch;
    if (!std.crypto.timing_safe.eql([32]u8, res.sha256, expected_sha256)) {
        return error.BackupIntegrityMismatch;
    }

    try f.sync(io);
    f.close(io);
    file_open = false;

    try staging_dir.rename(tmp_path, staging_dir, rel_path, io);
    remaining_budget.* -= res.bytes_written;
}

fn commitStagedDirectory(
    allocator: Allocator,
    io: std.Io,
    staging_path: []const u8,
    target_path: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();

    const target_exists = blk: {
        var existing = cwd.openDir(io, target_path, .{}) catch |err| switch (err) {
            error.FileNotFound => break :blk false,
            else => return err,
        };
        existing.close(io);
        break :blk true;
    };

    if (!target_exists) {
        try cwd.rename(staging_path, cwd, target_path, io);
        fsyncParentDirPath(io, target_path);
        return;
    }

    // Target directory already exists: attempt atomic rename swap first.
    var rand_bytes: [8]u8 = undefined;
    io.random(&rand_bytes);
    const rand_hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const old_path = try std.fmt.allocPrint(allocator, "{s}.restore_old_{s}", .{ target_path, &rand_hex });
    defer allocator.free(old_path);

    var swapped_old = false;
    cwd.rename(target_path, cwd, old_path, io) catch |err| switch (err) {
        error.FileBusy,
        error.AccessDenied,
        error.PermissionDenied,
        error.CrossDevice,
        => {
            // Mountpoint / volume fallback: wipe every unlisted file inside `target_path`,
            // then move all verified staged files into place and fsync.
            try replaceDirInPlace(allocator, io, staging_path, target_path);
            return;
        },
        else => return err,
    };
    swapped_old = true;

    cwd.rename(staging_path, cwd, target_path, io) catch |err| {
        if (swapped_old) {
            cwd.rename(old_path, cwd, target_path, io) catch {};
        }
        return err;
    };

    cwd.deleteTree(io, old_path) catch {};
    fsyncParentDirPath(io, target_path);
}

/// Mountpoint-safe full replacement: removes every existing file and subdirectory inside
/// `target_path` (including any post-backup WAL/SST/MANIFEST/CURRENT/.tmp or unlisted files)
/// and moves every verified staged entry from `staging_path` into `target_path`.
fn replaceDirInPlace(
    allocator: Allocator,
    io: std.Io,
    staging_path: []const u8,
    target_path: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    var target_dir = try cwd.openDir(io, target_path, .{ .iterate = true });
    defer target_dir.close(io);

    // 1. Delete EVERY existing entry inside `target_dir` so zero unlisted files survive.
    try deleteAllDirContents(allocator, io, target_dir);

    // 2. Move every staged entry into `target_dir`.
    var staging_dir = try cwd.openDir(io, staging_path, .{ .iterate = true });
    defer staging_dir.close(io);
    try moveDirContents(allocator, io, staging_dir, target_dir);

    // 3. Fsync target directory and subdirectories.
    fsyncDirHandle(target_dir);
    if (target_dir.openDir(io, "sst", .{})) |d| {
        defer d.close(io);
        fsyncDirHandle(d);
    } else |_| {}
    if (target_dir.openDir(io, "wal", .{})) |d| {
        defer d.close(io);
        fsyncDirHandle(d);
    } else |_| {}

    cwd.deleteTree(io, staging_path) catch {};
}

fn deleteAllDirContents(allocator: Allocator, io: std.Io, dir: std.Io.Dir) !void {
    const EntryInfo = struct {
        name: []u8,
        is_dir: bool,
    };
    var entries: std.ArrayList(EntryInfo) = .empty;
    defer {
        for (entries.items) |e| allocator.free(e.name);
        entries.deinit(allocator);
    }

    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        try entries.append(allocator, .{
            .name = try allocator.dupe(u8, entry.name),
            .is_dir = entry.kind == .directory,
        });
    }

    for (entries.items) |e| {
        if (e.is_dir) {
            try dir.deleteTree(io, e.name);
        } else {
            try dir.deleteFile(io, e.name);
        }
    }
}

fn moveDirContents(
    allocator: Allocator,
    io: std.Io,
    src_dir: std.Io.Dir,
    dst_dir: std.Io.Dir,
) !void {
    const EntryInfo = struct {
        name: []u8,
        is_dir: bool,
    };
    var entries: std.ArrayList(EntryInfo) = .empty;
    defer {
        for (entries.items) |e| allocator.free(e.name);
        entries.deinit(allocator);
    }

    var it = src_dir.iterate();
    while (try it.next(io)) |entry| {
        try entries.append(allocator, .{
            .name = try allocator.dupe(u8, entry.name),
            .is_dir = entry.kind == .directory,
        });
    }

    for (entries.items) |e| {
        src_dir.rename(e.name, dst_dir, e.name, io) catch |err| switch (err) {
            error.CrossDevice => {
                if (e.is_dir) {
                    try dst_dir.createDirPath(io, e.name);
                    var sub_src = try src_dir.openDir(io, e.name, .{ .iterate = true });
                    defer sub_src.close(io);
                    var sub_dst = try dst_dir.openDir(io, e.name, .{ .iterate = true });
                    defer sub_dst.close(io);
                    try moveDirContents(allocator, io, sub_src, sub_dst);
                    fsyncDirHandle(sub_dst);
                } else {
                    try copyFileFsync(io, src_dir, e.name, dst_dir, e.name);
                    try src_dir.deleteFile(io, e.name);
                }
            },
            else => return err,
        };
    }
}

fn copyFileFsync(
    io: std.Io,
    src_dir: std.Io.Dir,
    src_name: []const u8,
    dst_dir: std.Io.Dir,
    dst_name: []const u8,
) !void {
    const src = try src_dir.openFile(io, src_name, .{ .mode = .read_only });
    defer src.close(io);
    const dst = try dst_dir.createFile(io, dst_name, .{ .read = true, .truncate = true });
    errdefer {
        dst.close(io);
        dst_dir.deleteFile(io, dst_name) catch {};
    }

    const sz = try src.length(io);
    var buf: [16 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (offset < sz) {
        const want: usize = @intCast(@min(@as(u64, buf.len), sz - offset));
        const n = try src.readPositionalAll(io, buf[0..want], offset);
        if (n == 0) return error.UnexpectedEof;
        try dst.writePositionalAll(io, buf[0..n], offset);
        offset += n;
    }
    try dst.sync(io);
    dst.close(io);
}

fn fsyncDirHandle(dir: std.Io.Dir) void {
    if (builtin.os.tag == .windows) return;
    _ = std.posix.system.fsync(dir.handle);
}

fn fsyncParentDirPath(io: std.Io, path: []const u8) void {
    const parent = std.fs.path.dirname(path) orelse ".";
    const open_path = if (parent.len == 0) "." else parent;
    var dir = std.Io.Dir.cwd().openDir(io, open_path, .{}) catch return;
    defer dir.close(io);
    fsyncDirHandle(dir);
}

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

const BackupFileEntryRef = struct {
    rel_path: []const u8,
    size: u64,
    sha256: [32]u8,
};

fn isSafeBackupName(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |c| {
        if (c == '/' or c == '\\' or c == 0 or c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

pub fn isSafeBackupEntryPath(path: []const u8, required_prefix: []const u8) bool {
    if (path.len == 0 or path.len > max_filename_bytes) return false;
    if (!std.mem.startsWith(u8, path, required_prefix)) return false;
    const fname = path[required_prefix.len..];
    if (fname.len == 0 or fname.len > max_filename_bytes) return false;
    if (std.mem.eql(u8, fname, ".") or std.mem.eql(u8, fname, "..")) return false;
    for (fname) |c| {
        if (c == '/' or c == '\\' or c == 0 or c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

fn encodeBackupMeta(
    allocator: Allocator,
    epoch: u64,
    seq: u64,
    manifest_size: u64,
    manifest_sha256: [32]u8,
    sst_entries: []const BackupFileEntryRef,
    wal_entries: []const BackupFileEntryRef,
    signing_key: ?[]const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    const has_key = if (signing_key) |k| k.len > 0 else false;
    const flags: u32 = if (has_key) meta_flag_hmac_sha256 else 0;

    try buf.appendSlice(allocator, &meta_magic_v2);
    try codec.wire_codec.writeU32Le(&buf, allocator, flags);
    try codec.wire_codec.writeU64Le(&buf, allocator, epoch);
    try codec.wire_codec.writeU64Le(&buf, allocator, seq);
    try codec.wire_codec.writeU64Le(&buf, allocator, manifest_size);
    try buf.appendSlice(allocator, &manifest_sha256);

    try codec.wire_codec.writeU32Le(&buf, allocator, @intCast(sst_entries.len));
    for (sst_entries) |e| {
        try codec.wire_codec.writeBytes(&buf, allocator, e.rel_path);
        try codec.wire_codec.writeU64Le(&buf, allocator, e.size);
        try buf.appendSlice(allocator, &e.sha256);
    }

    try codec.wire_codec.writeU32Le(&buf, allocator, @intCast(wal_entries.len));
    for (wal_entries) |e| {
        try codec.wire_codec.writeBytes(&buf, allocator, e.rel_path);
        try codec.wire_codec.writeU64Le(&buf, allocator, e.size);
        try buf.appendSlice(allocator, &e.sha256);
    }

    if (signing_key) |key| {
        if (key.len > 0) {
            var tag: [hmac_tag_bytes]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha256.create(&tag, buf.items, key);
            try buf.appendSlice(allocator, &tag);
        }
    }

    return buf.toOwnedSlice(allocator);
}

pub fn decodeBackupMeta(
    allocator: Allocator,
    raw: []const u8,
    signing_key: ?[]const u8,
    max_total_bytes: u64,
) !BackupMetaDesc {
    if (raw.len > max_backup_meta_bytes) return error.CorruptBackupMeta;
    if (raw.len < meta_min_header_bytes) return error.CorruptBackupMeta;
    if (!std.mem.eql(u8, raw[0..8], &meta_magic_v2)) return error.CorruptBackupMeta;

    var pos: usize = 8;
    const flags = codec.wire_codec.readU32Le(raw, &pos) catch return error.CorruptBackupMeta;
    if ((flags & ~meta_flag_hmac_sha256) != 0) return error.CorruptBackupMeta;
    const has_hmac = (flags & meta_flag_hmac_sha256) != 0;

    const key_opt: ?[]const u8 = if (signing_key) |k| (if (k.len > 0) k else null) else null;
    if (key_opt) |key| {
        if (!has_hmac) return error.InvalidBackupSignature;
        if (raw.len < meta_min_header_bytes + hmac_tag_bytes) return error.CorruptBackupMeta;
        const payload_slice = raw[0 .. raw.len - hmac_tag_bytes];
        const tag_slice = raw[raw.len - hmac_tag_bytes ..];
        var expected_tag: [hmac_tag_bytes]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&expected_tag, payload_slice, key);
        if (!std.crypto.timing_safe.eql([hmac_tag_bytes]u8, expected_tag, tag_slice[0..hmac_tag_bytes].*)) {
            return error.InvalidBackupSignature;
        }
    } else if (has_hmac) {
        // Refuse to silently ignore an HMAC-authenticated descriptor when no signing key is set.
        return error.InvalidBackupSignature;
    }

    const payload_end: usize = if (has_hmac) raw.len - hmac_tag_bytes else raw.len;
    const payload = raw[0..payload_end];

    const epoch = codec.wire_codec.readU64Le(payload, &pos) catch return error.CorruptBackupMeta;
    const seq = codec.wire_codec.readU64Le(payload, &pos) catch return error.CorruptBackupMeta;
    const manifest_size = codec.wire_codec.readU64Le(payload, &pos) catch return error.CorruptBackupMeta;
    if (payload.len - pos < 32) return error.CorruptBackupMeta;
    var manifest_sha256: [32]u8 = undefined;
    @memcpy(&manifest_sha256, payload[pos .. pos + 32]);
    pos += 32;

    var total_bytes: u64 = manifest_size;
    if (total_bytes > max_total_bytes) return error.BackupBudgetExceeded;

    var seen_paths: std.StringHashMapUnmanaged(void) = .empty;
    defer seen_paths.deinit(allocator);

    // Decode SST entries with strict pre-allocation count and remaining-byte checks.
    const scount = codec.wire_codec.readU32Le(payload, &pos) catch return error.CorruptBackupMeta;
    if (scount > max_backup_files) return error.CorruptBackupMeta;
    const min_sst_bytes: u64 = @as(u64, scount) * @as(u64, meta_min_entry_bytes) + 4;
    if (min_sst_bytes > payload.len - pos) return error.CorruptBackupMeta;

    const sst_entries = try allocator.alloc(BackupFileEntry, scount);
    var s_init: usize = 0;
    errdefer {
        for (sst_entries[0..s_init]) |e| e.deinit(allocator);
        allocator.free(sst_entries);
    }
    for (0..scount) |i| {
        const entry = try readBackupFileEntry(allocator, payload, &pos, "sst/", &seen_paths, &total_bytes, max_total_bytes);
        sst_entries[i] = entry;
        s_init += 1;
    }

    // Decode WAL entries with strict pre-allocation count and remaining-byte checks.
    const wcount = codec.wire_codec.readU32Le(payload, &pos) catch return error.CorruptBackupMeta;
    if (wcount > max_backup_files or @as(usize, scount) + @as(usize, wcount) > max_backup_files) {
        return error.CorruptBackupMeta;
    }
    const min_wal_bytes: u64 = @as(u64, wcount) * @as(u64, meta_min_entry_bytes);
    if (min_wal_bytes > payload.len - pos) return error.CorruptBackupMeta;

    const wal_entries = try allocator.alloc(BackupFileEntry, wcount);
    var w_init: usize = 0;
    errdefer {
        for (wal_entries[0..w_init]) |e| e.deinit(allocator);
        allocator.free(wal_entries);
    }
    for (0..wcount) |i| {
        const entry = try readBackupFileEntry(allocator, payload, &pos, "wal/", &seen_paths, &total_bytes, max_total_bytes);
        wal_entries[i] = entry;
        w_init += 1;
    }

    if (pos != payload.len) return error.CorruptBackupMeta;

    return .{
        .database_epoch = epoch,
        .checkpoint_seq = seq,
        .manifest_size = manifest_size,
        .manifest_sha256 = manifest_sha256,
        .authenticated = has_hmac,
        .sst_entries = sst_entries,
        .wal_entries = wal_entries,
    };
}

fn readBackupFileEntry(
    allocator: Allocator,
    payload: []const u8,
    pos: *usize,
    required_prefix: []const u8,
    seen_paths: *std.StringHashMapUnmanaged(void),
    total_bytes: *u64,
    max_total_bytes: u64,
) !BackupFileEntry {
    const path_len = codec.wire_codec.readU32Le(payload, pos) catch return error.CorruptBackupMeta;
    if (path_len == 0 or path_len > max_filename_bytes) return error.InvalidBackupPath;
    if (path_len > payload.len - pos.*) return error.CorruptBackupMeta;
    const path_slice = payload[pos.* .. pos.* + path_len];
    pos.* += path_len;

    if (!isSafeBackupEntryPath(path_slice, required_prefix)) return error.InvalidBackupPath;
    if (seen_paths.contains(path_slice)) return error.DuplicateBackupPath;

    const size = codec.wire_codec.readU64Le(payload, pos) catch return error.CorruptBackupMeta;
    if (payload.len - pos.* < 32) return error.CorruptBackupMeta;
    var sha256: [32]u8 = undefined;
    @memcpy(&sha256, payload[pos.* .. pos.* + 32]);
    pos.* += 32;

    const next_total = std.math.add(u64, total_bytes.*, size) catch return error.BackupBudgetExceeded;
    if (next_total > max_total_bytes) return error.BackupBudgetExceeded;
    total_bytes.* = next_total;

    const path_dup = try allocator.dupe(u8, path_slice);
    errdefer allocator.free(path_dup);
    try seen_paths.put(allocator, path_dup, {});

    return .{
        .rel_path = path_dup,
        .size = size,
        .sha256 = sha256,
    };
}

test "Finding #15: malicious BackupMeta with huge file_count, bad paths, or legacy magic is rejected before allocation" {
    const testing = std.testing;

    const dummy_hash_aa: [32]u8 = @splat(0xaa);
    const dummy_hash_11: [32]u8 = @splat(0x11);
    const dummy_hash_22: [32]u8 = @splat(0x22);

    // 1. Huge sst_count = 0xffffffff rejected with ZERO heap allocations!
    {
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(testing.allocator);
        try raw.appendSlice(testing.allocator, &meta_magic_v2);
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0); // flags
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 1); // epoch
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 10); // seq
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 64); // manifest_size
        try raw.appendSlice(testing.allocator, &dummy_hash_aa); // manifest_sha256
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0xffff_ffff); // malicious sst_count
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0);

        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(
            error.CorruptBackupMeta,
            decodeBackupMeta(failing.allocator(), raw.items, null, default_max_total_backup_bytes),
        );
    }

    // 2. Count within max_backup_files (e.g. 50) but exceeding remaining bytes rejected before allocation!
    {
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(testing.allocator);
        try raw.appendSlice(testing.allocator, &meta_magic_v2);
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0);
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 1);
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 10);
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 64);
        try raw.appendSlice(testing.allocator, &dummy_hash_aa);
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 50); // 50 * 45 = 2250 > remaining
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0);

        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
        try testing.expectError(
            error.CorruptBackupMeta,
            decodeBackupMeta(failing.allocator(), raw.items, null, default_max_total_backup_bytes),
        );
    }

    // 3. Malicious wal_count = 0xffffffff rejected before allocation!
    {
        var raw: std.ArrayList(u8) = .empty;
        defer raw.deinit(testing.allocator);
        try raw.appendSlice(testing.allocator, &meta_magic_v2);
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0);
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 1);
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 10);
        try codec.wire_codec.writeU64Le(&raw, testing.allocator, 64);
        try raw.appendSlice(testing.allocator, &dummy_hash_aa);
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0); // sst_count
        try codec.wire_codec.writeU32Le(&raw, testing.allocator, 0xffff_ffff); // malicious wal_count

        try testing.expectError(
            error.CorruptBackupMeta,
            decodeBackupMeta(testing.allocator, raw.items, null, default_max_total_backup_bytes),
        );
    }

    // 4. Invalid filenames (path traversal, nested dirs, backslashes, NUL, wrong prefix, >255 bytes, empty) rejected!
    const bad_sst_paths = [_][]const u8{
        "../evil.sst",
        "sst/../evil.sst",
        "sst/sub/evil.sst",
        "sst/evil\\file.sst",
        "sst/bad\x00.sst",
        "wal/sst_00000001.sst",
        "/sst/sst_00000001.sst",
        "sst/",
        "sst/..",
    };
    for (bad_sst_paths) |bad_path| {
        const entry = [_]BackupFileEntryRef{.{
            .rel_path = bad_path,
            .size = 16,
            .sha256 = dummy_hash_11,
        }};
        const encoded = try encodeBackupMeta(testing.allocator, 1, 1, 16, dummy_hash_22, &entry, &.{}, null);
        defer testing.allocator.free(encoded);
        try testing.expectError(
            error.InvalidBackupPath,
            decodeBackupMeta(testing.allocator, encoded, null, default_max_total_backup_bytes),
        );
    }
    // Empty filename rejected before allocation by remaining-bytes check.
    {
        const empty_entry = [_]BackupFileEntryRef{.{
            .rel_path = "",
            .size = 16,
            .sha256 = dummy_hash_11,
        }};
        const encoded = try encodeBackupMeta(testing.allocator, 1, 1, 16, dummy_hash_22, &empty_entry, &.{}, null);
        defer testing.allocator.free(encoded);
        try testing.expectError(
            error.CorruptBackupMeta,
            decodeBackupMeta(testing.allocator, encoded, null, default_max_total_backup_bytes),
        );
    }
    // Filename > 255 bytes rejected!
    {
        var long_path: [264]u8 = undefined;
        @memcpy(long_path[0..4], "sst/");
        @memset(long_path[4..], 'a');
        const long_entry = [_]BackupFileEntryRef{.{
            .rel_path = &long_path,
            .size = 16,
            .sha256 = dummy_hash_11,
        }};
        const encoded = try encodeBackupMeta(testing.allocator, 1, 1, 16, dummy_hash_22, &long_entry, &.{}, null);
        defer testing.allocator.free(encoded);
        try testing.expectError(
            error.InvalidBackupPath,
            decodeBackupMeta(testing.allocator, encoded, null, default_max_total_backup_bytes),
        );
    }

    // 5. Duplicate paths rejected!
    {
        const dup_entries = [_]BackupFileEntryRef{
            .{ .rel_path = "sst/sst_00000001.sst", .size = 16, .sha256 = dummy_hash_11 },
            .{ .rel_path = "sst/sst_00000001.sst", .size = 16, .sha256 = dummy_hash_11 },
        };
        const encoded = try encodeBackupMeta(testing.allocator, 1, 1, 16, dummy_hash_22, &dup_entries, &.{}, null);
        defer testing.allocator.free(encoded);
        try testing.expectError(
            error.DuplicateBackupPath,
            decodeBackupMeta(testing.allocator, encoded, null, default_max_total_backup_bytes),
        );
    }

    // 6. Total backup byte budget exceeded rejected!
    {
        const big_entry = [_]BackupFileEntryRef{.{
            .rel_path = "sst/sst_00000001.sst",
            .size = 5000,
            .sha256 = dummy_hash_11,
        }};
        const encoded = try encodeBackupMeta(testing.allocator, 1, 1, 100, dummy_hash_22, &big_entry, &.{}, null);
        defer testing.allocator.free(encoded);
        try testing.expectError(
            error.BackupBudgetExceeded,
            decodeBackupMeta(testing.allocator, encoded, null, 1024),
        );
    }

    // 7. Legacy unhashed ZDBBAK01 downgrade rejected!
    {
        var raw: [64]u8 = @splat(0);
        @memcpy(raw[0..8], "ZDBBAK01");
        try testing.expectError(
            error.CorruptBackupMeta,
            decodeBackupMeta(testing.allocator, &raw, null, default_max_total_backup_bytes),
        );
    }
}

test "Finding #10: in-place restore removes higher-numbered post-backup WAL and unlisted files so LsmEngine never resurrects post-backup writes" {
    const testing = std.testing;
    const partition = zdb_core.partition;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const live_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/live_db", .{&tmp.sub_path});
    defer testing.allocator.free(live_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "bak");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, live_dir);
    var clock = io_mod.RealClock.init(testing.io);
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    // Small WAL segment size so post-backup writes rotate to a higher-numbered WAL segment!
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 256,
        .max_memtable_bytes = 64 * 1024,
    };

    var pre_backup_epoch: u64 = 0;
    {
        var live_handle = try std.Io.Dir.cwd().openDir(testing.io, live_dir, .{ .iterate = true });
        defer live_handle.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, live_handle);
        defer posix.deinit();

        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        // Pre-backup write
        const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "pre-backup-state" } },
        });
        defer doc1.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc1,
        }, null)).deinit(testing.allocator);

        pre_backup_epoch = lsm.manifest.database_epoch;
        const bsum = try BackupManager.backupToStore(testing.allocator, &lsm, &client, "snap-rollback");
        defer bsum.deinit(testing.allocator);

        // Post-backup mutations that rotate into higher-numbered WAL segments without flushing
        const payload_pad = "POST-BACKUP-DATA-PADDING-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789";
        for (0..8) |i| {
            var mid_buf: [16]u8 = undefined;
            const mid = try std.fmt.bufPrint(&mid_buf, "post-{d}", .{i});
            var path_buf: [64]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&path_buf, "/orgs/acme/posts/post_{d}", .{i});
            const doc_post = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "title", .value = .{ .string = payload_pad } },
            });
            defer doc_post.deinit(testing.allocator);
            (try pe.mutate(.{
                .client_id = "c1",
                .mutation_id = mid,
                .op = .set,
                .path = try model.Path.parse(pstr),
                .payload = doc_post,
            }, null)).deinit(testing.allocator);
        }

        // Also update p1 after backup to verify rollback restores pre-backup value!
        const doc1_mut = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "post-backup-overwrite" } },
        });
        defer doc1_mut.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "post-overwrite",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc1_mut,
        }, null)).deinit(testing.allocator);

        // Confirm WAL actually rotated to a higher segment number (> 1).
        try testing.expect(lsm.wal.active_segment_id >= 2);
    }

    // Plant additional stray/unlisted files in `live_dir` before in-place restore.
    {
        var live_handle = try std.Io.Dir.cwd().openDir(testing.io, live_dir, .{ .iterate = true });
        defer live_handle.close(testing.io);
        const f1 = try live_handle.createFile(testing.io, "wal/wal_00009999.log", .{});
        f1.close(testing.io);
        const f2 = try live_handle.createFile(testing.io, "sst/sst_00009999.sst", .{});
        f2.close(testing.io);
        const f3 = try live_handle.createFile(testing.io, "CURRENT", .{});
        f3.close(testing.io);
        const f4 = try live_handle.createFile(testing.io, "stray.wal", .{});
        f4.close(testing.io);
    }

    // Perform IN-PLACE restore directly onto the non-empty `live_dir`!
    const rsum = try BackupManager.restoreFromStore(testing.allocator, testing.io, &client, "snap-rollback", live_dir);
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(pre_backup_epoch, rsum.previous_epoch);
    try testing.expectEqual(pre_backup_epoch + 1, rsum.new_epoch);

    // Verify all stray/higher-numbered post-backup files are GONE!
    {
        var live_handle = try std.Io.Dir.cwd().openDir(testing.io, live_dir, .{ .iterate = true });
        defer live_handle.close(testing.io);
        try testing.expectError(error.FileNotFound, live_handle.openFile(testing.io, "wal/wal_00009999.log", .{}));
        try testing.expectError(error.FileNotFound, live_handle.openFile(testing.io, "sst/sst_00009999.sst", .{}));
        try testing.expectError(error.FileNotFound, live_handle.openFile(testing.io, "CURRENT", .{}));
        try testing.expectError(error.FileNotFound, live_handle.openFile(testing.io, "stray.wal", .{}));
    }

    // Reopen LsmEngine + PartitionEngine on `live_dir`: post-backup writes MUST NOT resurrect!
    {
        var live_handle = try std.Io.Dir.cwd().openDir(testing.io, live_dir, .{ .iterate = true });
        defer live_handle.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, live_handle);
        defer posix.deinit();

        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        const p1_title = try pe.get(try model.Path.parse("/orgs/acme/posts/p1/title"), null, null);
        defer p1_title.deinit(testing.allocator);
        try testing.expectEqualStrings("pre-backup-state", p1_title.string);

        // None of the post-backup documents may survive!
        const post0 = try pe.get(try model.Path.parse("/orgs/acme/posts/post_0/title"), null, null);
        defer post0.deinit(testing.allocator);
        try testing.expect(post0 == .absent);

        const post7 = try pe.get(try model.Path.parse("/orgs/acme/posts/post_7/title"), null, null);
        defer post7.deinit(testing.allocator);
        try testing.expect(post7 == .absent);
    }

    // Also test mountpoint fallback (`replaceDirInPlace`) directly!
    {
        const mp_target = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/mp_target", .{&tmp.sub_path});
        defer testing.allocator.free(mp_target);
        const mp_staging = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/mp_staging", .{&tmp.sub_path});
        defer testing.allocator.free(mp_staging);

        try std.Io.Dir.cwd().createDirPath(testing.io, mp_target);
        try std.Io.Dir.cwd().createDirPath(testing.io, mp_staging);

        {
            var td = try std.Io.Dir.cwd().openDir(testing.io, mp_target, .{ .iterate = true });
            defer td.close(testing.io);
            try td.createDirPath(testing.io, "wal");
            const leftover = try td.createFile(testing.io, "wal/wal_00000099.log", .{});
            leftover.close(testing.io);
        }
        {
            var sd = try std.Io.Dir.cwd().openDir(testing.io, mp_staging, .{ .iterate = true });
            defer sd.close(testing.io);
            try sd.createDirPath(testing.io, "wal");
            const kept = try sd.createFile(testing.io, "wal/wal_00000001.log", .{});
            kept.close(testing.io);
        }

        try replaceDirInPlace(testing.allocator, testing.io, mp_staging, mp_target);

        var td = try std.Io.Dir.cwd().openDir(testing.io, mp_target, .{ .iterate = true });
        defer td.close(testing.io);
        try testing.expectError(error.FileNotFound, td.openFile(testing.io, "wal/wal_00000099.log", .{}));
        const ok_file = try td.openFile(testing.io, "wal/wal_00000001.log", .{});
        ok_file.close(testing.io);
    }
}

test "Finding #9: tampered backup objects and invalid HMAC signatures fail restore without corrupting target_dir" {
    const testing = std.testing;
    const partition = zdb_core.partition;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/arch_sig", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/src_sig", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/dst_sig", .{&tmp.sub_path});
    defer testing.allocator.free(dst_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "bak");
    defer client.deinit();
    try client.setSigningKey("super-secret-archive-hmac-key");

    // 1. Create source DB and take an HMAC-authenticated backup.
    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var clock = io_mod.RealClock.init(testing.io);
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), clock.clock(), ".", .{});
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "k", .value = .{ .string = "authentic-value" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        const bsum = try BackupManager.backupToStore(testing.allocator, &lsm, &client, "signed-snap");
        defer bsum.deinit(testing.allocator);
    }

    // Populate `dst_dir` with sentinel file so we can verify failed restores NEVER corrupt `dst_dir`.
    try std.Io.Dir.cwd().createDirPath(testing.io, dst_dir);
    {
        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        const sf = try dh.createFile(testing.io, "sentinel.txt", .{ .truncate = true });
        defer sf.close(testing.io);
        try sf.writePositionalAll(testing.io, "intact-before-restore", 0);
    }

    // 2. Wrong signing key fails with InvalidBackupSignature and leaves `dst_dir` untouched.
    {
        var wrong_client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "bak");
        defer wrong_client.deinit();
        try wrong_client.setSigningKey("wrong-key");
        try testing.expectError(
            error.InvalidBackupSignature,
            BackupManager.restoreFromStore(testing.allocator, testing.io, &wrong_client, "signed-snap", dst_dir),
        );
    }

    // 3. Missing signing key on signed backup fails with InvalidBackupSignature.
    {
        var unsigned_client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "bak");
        defer unsigned_client.deinit();
        try testing.expectError(
            error.InvalidBackupSignature,
            BackupManager.restoreFromStore(testing.allocator, testing.io, &unsigned_client, "signed-snap", dst_dir),
        );
    }

    // 4. Tamper 1 byte in MANIFEST -> fails with BackupIntegrityMismatch and leaves `dst_dir` untouched!
    const orig_manifest = try client.getObject(testing.allocator, "backups/signed-snap/MANIFEST");
    defer testing.allocator.free(orig_manifest);
    {
        const bad_manifest = try testing.allocator.dupe(u8, orig_manifest);
        defer testing.allocator.free(bad_manifest);
        bad_manifest[0] ^= 0xff;
        try client.putObject("backups/signed-snap/MANIFEST", bad_manifest);

        try testing.expectError(
            error.BackupIntegrityMismatch,
            BackupManager.restoreFromStore(testing.allocator, testing.io, &client, "signed-snap", dst_dir),
        );

        // Restore valid MANIFEST for next check
        try client.putObject("backups/signed-snap/MANIFEST", orig_manifest);
    }

    // 5. Tamper 1 byte in an SSTable -> fails with BackupIntegrityMismatch and leaves `dst_dir` untouched!
    const meta_raw = try client.getObject(testing.allocator, "backups/signed-snap/backup_meta.bin");
    defer testing.allocator.free(meta_raw);
    const desc = try decodeBackupMeta(testing.allocator, meta_raw, "super-secret-archive-hmac-key", default_max_total_backup_bytes);
    defer desc.deinit(testing.allocator);
    try testing.expect(desc.authenticated);
    try testing.expect(desc.sst_entries.len >= 1);

    const sst_key = try std.fmt.allocPrint(testing.allocator, "backups/signed-snap/{s}", .{desc.sst_entries[0].rel_path});
    defer testing.allocator.free(sst_key);
    const orig_sst = try client.getObject(testing.allocator, sst_key);
    defer testing.allocator.free(orig_sst);
    {
        const bad_sst = try testing.allocator.dupe(u8, orig_sst);
        defer testing.allocator.free(bad_sst);
        bad_sst[0] ^= 0x01;
        try client.putObject(sst_key, bad_sst);

        try testing.expectError(
            error.BackupIntegrityMismatch,
            BackupManager.restoreFromStore(testing.allocator, testing.io, &client, "signed-snap", dst_dir),
        );

        // Restore valid SSTable
        try client.putObject(sst_key, orig_sst);
    }

    // Verify `dst_dir/sentinel.txt` is STILL intact after all failed restores!
    {
        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        const sf = try dh.openFile(testing.io, "sentinel.txt", .{ .mode = .read_only });
        defer sf.close(testing.io);
        var buf: [64]u8 = undefined;
        const n = try sf.readPositionalAll(testing.io, &buf, 0);
        try testing.expectEqualStrings("intact-before-restore", buf[0..n]);
    }

    // 6. Now restore with valid signing key and authentic objects -> succeeds and replaces `dst_dir`!
    const rsum = try BackupManager.restoreFromStore(testing.allocator, testing.io, &client, "signed-snap", dst_dir);
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 2), rsum.new_epoch);

    // Sentinel file was cleanly replaced!
    {
        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        try testing.expectError(error.FileNotFound, dh.openFile(testing.io, "sentinel.txt", .{}));
    }
}

test "P0-5: generateImmutableBackupId produces unique safe IDs and restoreFromArchive restores by ID or path" {
    const testing = std.testing;
    const partition = zdb_core.partition;
    const security = zdb_core.security;

    const id1 = try generateImmutableBackupId(testing.allocator, 1, 1_735_300_000, 1);
    defer testing.allocator.free(id1);
    try testing.expectEqualStrings("auto-1-1735300000-1", id1);
    try testing.expect(isSafeBackupName(id1));

    const id2 = try generateImmutableBackupId(testing.allocator, 2, 1_735_300_005, 1);
    defer testing.allocator.free(id2);
    try testing.expectEqualStrings("auto-2-1735300005-1", id2);
    try testing.expect(!std.mem.eql(u8, id1, id2));

    // Negative timestamp clamps to 0 and remains valid
    const id_neg = try generateImmutableBackupId(testing.allocator, 1, -10, 7);
    defer testing.allocator.free(id_neg);
    try testing.expectEqualStrings("auto-1-0-7", id_neg);
    try testing.expect(isSafeBackupName(id_neg));

    // End-to-end restoreFromArchive via direct local backup path
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/arch_p05", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/src_p05", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/dst_p05", .{&tmp.sub_path});
    defer testing.allocator.free(dst_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-backups");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var clock = io_mod.RealClock.init(testing.io);
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), clock.clock(), ".", .{});
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "status", .value = .{ .string = "restored-ok" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        const bsum = try BackupManager.backupToStore(testing.allocator, &lsm, &client, id1);
        defer bsum.deinit(testing.allocator);
    }

    // Restore by direct path `<arch_dir>/zdb-backups/backups/<id1>`
    const direct_path = try std.fmt.allocPrint(testing.allocator, "{s}/zdb-backups/backups/{s}", .{ arch_dir, id1 });
    defer testing.allocator.free(direct_path);

    const rsum = try BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
        .backup_id_or_path = direct_path,
        .target_data_dir = dst_dir,
    });
    defer rsum.deinit(testing.allocator);
    try testing.expectEqualStrings(id1, rsum.backup_name);
    try testing.expectEqual(@as(u64, 2), rsum.new_epoch);
}
