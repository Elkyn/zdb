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
    InvalidWalSignature,
    BackupBudgetExceeded,
    InvalidTargetDir,
    MissingWalArchive,
    WalArchiveGap,
    TargetSeqNotReached,
    TargetTimeNotReached,
    TargetBeforeCheckpoint,
    LineageMismatch,
    DirSyncFailed,
    RestoreRollbackIncomplete,
};

pub const BackupOptions = struct {
    node_id: []const u8 = wal_archiver_mod.default_node_id,
    lineage_id: ?[]const u8 = null,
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
    bearer_token: ?[]const u8 = null,
    max_total_bytes: u64 = default_max_total_backup_bytes,
    target_time_ns: ?i64 = null,
    target_seq: ?u64 = null,
    replay_wal: bool = false,
    /// Optional explicit WAL archive node_id override. When empty (default), restore auto-derives
    /// `source_node_id` from the backup descriptor (falling back to `"node-1"` for legacy backups).
    node_id: []const u8 = "",
    /// When false (default), mixed lineage-less / lineage-bearing backup + WAL manifest pairs fail
    /// closed with `error.LineageMismatch`. Set to true only when intentionally restoring a legacy
    /// backup or legacy WAL archive alongside a lineage-bearing counterpart.
    allow_legacy_lineage: bool = false,
};

var g_backup_id_seq: std.atomic.Value(u64) = .init(1);
const backup_stream_chunk_bytes: usize = 64 * 1024;

/// Generates a collision-resistant, immutable backup identifier
/// `auto-{epoch}-{timestamp_ms}-{caller_seq}-{global_seq}-{rand_hex}` that never collides
/// across concurrent manual/scheduled backups, same-second requests, restarts, or leader failovers.
pub fn generateUniqueBackupId(
    allocator: Allocator,
    io: std.Io,
    epoch: u64,
    now_ms: i64,
    caller_seq: u64,
) Allocator.Error![]u8 {
    const ts_ms: u64 = if (now_ms > 0) @intCast(now_ms) else 0;
    const global_seq = g_backup_id_seq.fetchAdd(1, .monotonic);
    var rand_bytes: [6]u8 = undefined;
    io.random(&rand_bytes);
    const rand_hex = std.fmt.bytesToHex(rand_bytes, .lower);
    return std.fmt.allocPrint(
        allocator,
        "auto-{d}-{d}-{d}-{d}-{s}",
        .{ epoch, ts_ms, caller_seq, global_seq, &rand_hex },
    );
}

/// Generates a collision-resistant, immutable backup identifier using epoch, millisecond timestamp,
/// caller sequence, process-wide atomic counter, and cryptographic random suffix.
pub fn generateImmutableBackupId(
    allocator: Allocator,
    epoch: u64,
    now_sec: i64,
    seq: u64,
) Allocator.Error![]u8 {
    const io = std.Io.Threaded.global_single_threaded.io();
    const now_ms: i64 = if (now_sec > 0) blk: {
        const sub_ms: i64 = @intCast(@mod(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms), 1000));
        break :blk now_sec * 1000 + sub_ms;
    } else 0;
    return generateUniqueBackupId(allocator, io, epoch, now_ms, seq);
}

const meta_magic_v2: [8]u8 = "ZDBBAK02".*;
const meta_flag_hmac_sha256: u32 = 1 << 0;
const meta_flag_has_lineage: u32 = 1 << 1;
const meta_flag_has_checkpoint_ts: u32 = 1 << 2;
const meta_known_flags: u32 = meta_flag_hmac_sha256 | meta_flag_has_lineage | meta_flag_has_checkpoint_ts;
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
    source_node_id: []u8 = &.{},
    lineage_id: []u8 = &.{},
    checkpoint_ts_ns: i64 = 0,

    pub fn deinit(self: PreparedBackup, allocator: Allocator) void {
        allocator.free(self.backup_name);
        allocator.free(self.manifest_bytes);
        for (self.sst_files) |f| f.deinit(allocator);
        if (self.sst_files.len > 0) allocator.free(self.sst_files);
        for (self.wal_files) |f| f.deinit(allocator);
        if (self.wal_files.len > 0) allocator.free(self.wal_files);
        if (self.source_node_id.len > 0) allocator.free(self.source_node_id);
        if (self.lineage_id.len > 0) allocator.free(self.lineage_id);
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
    source_node_id: []const u8 = "",
    lineage_id: []const u8 = "",
    owned_source_node_id: ?[]u8 = null,
    owned_lineage_id: ?[]u8 = null,
    checkpoint_ts_ns: i64 = 0,

    pub fn deinit(self: BackupMetaDesc, allocator: Allocator) void {
        for (self.sst_entries) |e| e.deinit(allocator);
        allocator.free(self.sst_entries);
        for (self.wal_entries) |e| e.deinit(allocator);
        allocator.free(self.wal_entries);
        if (self.owned_source_node_id) |s| allocator.free(s);
        if (self.owned_lineage_id) |s| allocator.free(s);
    }
};

pub const BackupDescriptor = BackupMetaDesc;

pub const BackupManager = struct {
    /// Captures a consistent MVCC checkpoint and copies local MANIFEST/SST/WAL bytes into memory.
    /// Designed to run briefly under `engine_mutex` so network uploads can proceed lock-free.
    pub fn prepareBackupSnapshot(
        allocator: Allocator,
        lsm: *LsmEngine,
        backup_name: []const u8,
    ) !PreparedBackup {
        return prepareBackupSnapshotWithOptions(allocator, lsm, backup_name, .{});
    }

    pub fn prepareBackupSnapshotWithOptions(
        allocator: Allocator,
        lsm: *LsmEngine,
        backup_name: []const u8,
        opts: BackupOptions,
    ) !PreparedBackup {
        if (!isSafeBackupName(backup_name)) return error.InvalidBackupName;

        const effective_node = if (opts.node_id.len > 0) opts.node_id else wal_archiver_mod.default_node_id;
        if (!wal_archiver_mod.isSafeNodeId(effective_node)) return error.InvalidNodeId;

        const cp = try lsm.createCheckpoint(allocator);
        defer cp.deinit(allocator);

        const name_dup = try allocator.dupe(u8, backup_name);
        errdefer allocator.free(name_dup);
        const man_dup = try allocator.dupe(u8, cp.manifest_bytes);
        errdefer allocator.free(man_dup);
        const node_dup = try allocator.dupe(u8, effective_node);
        errdefer allocator.free(node_dup);

        const lineage_dup: []u8 = if (opts.lineage_id) |lid|
            (if (lid.len > 0) try allocator.dupe(u8, lid) else &.{})
        else
            (try wal_archiver_mod.readLineageIdFromStorageIO(allocator, lsm.io, lsm.dir)) orelse &.{};
        errdefer if (lineage_dup.len > 0) allocator.free(lineage_dup);

        var sst_files: std.ArrayList(PreparedFile) = .empty;
        errdefer {
            for (sst_files.items) |f| f.deinit(allocator);
            sst_files.deinit(allocator);
        }
        for (cp.segment_paths) |rel| {
            if (!isSafeBackupEntryPath(rel, "sst/")) return error.InvalidBackupPath;
            const rel_dup = try allocator.dupe(u8, rel);
            errdefer allocator.free(rel_dup);
            const disk_rel = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ lsm.store.base_dir, rel });
            defer allocator.free(disk_rel);
            const read_res = try readStorageFileChunked(allocator, lsm.io, disk_rel);
            errdefer allocator.free(read_res.bytes);
            try sst_files.append(allocator, .{ .rel_path = rel_dup, .bytes = read_res.bytes });
        }

        // Consistent cut: `LsmEngine.createCheckpoint` already flushed all data up to `cp.seq`
        // into immutable SSTables + `cp.manifest_bytes`. Never copy live WAL segments containing
        // post-`cp.seq` frames — emit a single empty 16-byte WAL header segment at `cp.wal_min_segment`.
        const checkpoint_ts_ns: i64 = if (cp.ts_ns > 0) cp.ts_ns else lsm.clock.nowNs();
        const empty_wal_seg_id: u64 = @max(@as(u64, 1), cp.wal_min_segment);
        const empty_wal_rel = try std.fmt.allocPrint(allocator, "wal/wal_{d:0>8}.log", .{empty_wal_seg_id});
        errdefer allocator.free(empty_wal_rel);
        const empty_wal_bytes = try allocator.alloc(u8, @intCast(storage.wal.wal_header_bytes));
        errdefer allocator.free(empty_wal_bytes);
        @memcpy(empty_wal_bytes[0..8], &storage.wal.wal_magic);
        std.mem.writeInt(u64, empty_wal_bytes[8..16], empty_wal_seg_id, .little);

        const wal_files = try allocator.alloc(PreparedFile, 1);
        wal_files[0] = .{ .rel_path = empty_wal_rel, .bytes = empty_wal_bytes };

        return .{
            .backup_name = name_dup,
            .database_epoch = cp.database_epoch,
            .checkpoint_seq = cp.seq,
            .manifest_bytes = man_dup,
            .sst_files = try sst_files.toOwnedSlice(allocator),
            .wal_files = wal_files,
            .source_node_id = node_dup,
            .lineage_id = lineage_dup,
            .checkpoint_ts_ns = checkpoint_ts_ns,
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

        const effective_node = if (prep.source_node_id.len > 0) prep.source_node_id else wal_archiver_mod.default_node_id;
        const desc_bytes = try encodeBackupMetaFull(
            allocator,
            prep.database_epoch,
            prep.checkpoint_seq,
            prep.checkpoint_ts_ns,
            prep.manifest_bytes.len,
            manifest_sha256,
            sst_entries,
            wal_entries,
            effective_node,
            prep.lineage_id,
            client.signing_key,
        );
        defer allocator.free(desc_bytes);
        {
            const meta_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.bin", .{prep.backup_name});
            defer allocator.free(meta_key);
            try client.putObject(meta_key, desc_bytes);
            total_bytes += desc_bytes.len;
        }
        {
            const json_meta = try encodeBackupMetaJsonAlloc(
                allocator,
                prep.backup_name,
                prep.database_epoch,
                prep.checkpoint_seq,
                prep.checkpoint_ts_ns,
                effective_node,
                prep.lineage_id,
            );
            defer allocator.free(json_meta);
            const json_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.json", .{prep.backup_name});
            defer allocator.free(json_key);
            try client.putObject(json_key, json_meta);
            total_bytes += json_meta.len;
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

    /// Streams a pinned `LsmEngine.Checkpoint` file-by-file from disk to `client` using bounded
    /// 64 KiB chunk reads (never buffering the entire database in RAM at once) while the checkpoint's
    /// retained `SstableReader` pins prevent background compaction from deleting SSTables mid-upload.
    pub fn streamBackupFromCheckpoint(
        allocator: Allocator,
        lsm: *LsmEngine,
        cp: *const storage.lsm.Checkpoint,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
    ) !BackupSummary {
        return streamBackupFromCheckpointWithOptions(allocator, lsm, cp, client, backup_name, .{});
    }

    pub fn streamBackupFromCheckpointWithOptions(
        allocator: Allocator,
        lsm: *LsmEngine,
        cp: *const storage.lsm.Checkpoint,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        opts: BackupOptions,
    ) !BackupSummary {
        if (!isSafeBackupName(backup_name)) return error.InvalidBackupName;

        const effective_node = if (opts.node_id.len > 0) opts.node_id else wal_archiver_mod.default_node_id;
        if (!wal_archiver_mod.isSafeNodeId(effective_node)) return error.InvalidNodeId;

        const lineage_owned: ?[]u8 = if (opts.lineage_id) |lid|
            (if (lid.len > 0) try allocator.dupe(u8, lid) else null)
        else
            try wal_archiver_mod.readLineageIdFromStorageIO(allocator, lsm.io, lsm.dir);
        defer if (lineage_owned) |s| allocator.free(s);
        const effective_lineage: []const u8 = lineage_owned orelse "";

        // Consistent-cut streamed backup: `LsmEngine.createCheckpoint` already flushed all data up
        // to `cp.seq` into pinned immutable SSTables + `cp.manifest_bytes`. Never copy live growing
        // WAL segments containing post-`cp.seq` frames — upload a single empty 16-byte WAL header
        // segment at `cp.wal_min_segment` (0 frames, exact consistent cut at `cp.seq`).
        if (cp.segment_paths.len + 1 > max_backup_files) return error.CorruptBackupMeta;

        try client.ensureBucket();
        var total_bytes: u64 = 0;

        var manifest_sha256: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(cp.manifest_bytes, &manifest_sha256, .{});
        {
            const man_key = try std.fmt.allocPrint(allocator, "backups/{s}/MANIFEST", .{backup_name});
            defer allocator.free(man_key);
            try client.putObject(man_key, cp.manifest_bytes);
            total_bytes += cp.manifest_bytes.len;
        }

        const sst_entries = try allocator.alloc(BackupFileEntryRef, cp.segment_paths.len);
        defer allocator.free(sst_entries);
        for (cp.segment_paths, 0..) |rel, i| {
            if (!isSafeBackupEntryPath(rel, "sst/")) return error.InvalidBackupPath;
            const disk_rel = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ lsm.store.base_dir, rel });
            defer allocator.free(disk_rel);
            const read_res = try readStorageFileChunked(allocator, lsm.io, disk_rel);
            defer allocator.free(read_res.bytes);

            const obj_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ backup_name, rel });
            defer allocator.free(obj_key);
            try client.putObject(obj_key, read_res.bytes);
            total_bytes += read_res.bytes.len;
            sst_entries[i] = .{
                .rel_path = rel,
                .size = read_res.bytes.len,
                .sha256 = read_res.sha256,
            };
        }

        const empty_wal_seg_id: u64 = @max(@as(u64, 1), cp.wal_min_segment);
        const empty_wal_rel = try std.fmt.allocPrint(allocator, "wal/wal_{d:0>8}.log", .{empty_wal_seg_id});
        defer allocator.free(empty_wal_rel);
        var empty_wal_hdr: [storage.wal.wal_header_bytes]u8 = undefined;
        @memcpy(empty_wal_hdr[0..8], &storage.wal.wal_magic);
        std.mem.writeInt(u64, empty_wal_hdr[8..16], empty_wal_seg_id, .little);
        var empty_wal_sha256: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&empty_wal_hdr, &empty_wal_sha256, .{});
        {
            const wal_key = try std.fmt.allocPrint(allocator, "backups/{s}/{s}", .{ backup_name, empty_wal_rel });
            defer allocator.free(wal_key);
            try client.putObject(wal_key, &empty_wal_hdr);
            total_bytes += empty_wal_hdr.len;
        }
        const wal_entries = [_]BackupFileEntryRef{.{
            .rel_path = empty_wal_rel,
            .size = empty_wal_hdr.len,
            .sha256 = empty_wal_sha256,
        }};

        const checkpoint_ts_ns: i64 = if (cp.ts_ns > 0) cp.ts_ns else lsm.clock.nowNs();
        const desc_bytes = try encodeBackupMetaFull(
            allocator,
            cp.database_epoch,
            cp.seq,
            checkpoint_ts_ns,
            cp.manifest_bytes.len,
            manifest_sha256,
            sst_entries,
            &wal_entries,
            effective_node,
            effective_lineage,
            client.signing_key,
        );
        defer allocator.free(desc_bytes);
        {
            const meta_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.bin", .{backup_name});
            defer allocator.free(meta_key);
            try client.putObject(meta_key, desc_bytes);
            total_bytes += desc_bytes.len;
        }
        {
            const json_meta = try encodeBackupMetaJsonAlloc(
                allocator,
                backup_name,
                cp.database_epoch,
                cp.seq,
                checkpoint_ts_ns,
                effective_node,
                effective_lineage,
            );
            defer allocator.free(json_meta);
            const json_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.json", .{backup_name});
            defer allocator.free(json_key);
            try client.putObject(json_key, json_meta);
            total_bytes += json_meta.len;
        }

        return .{
            .backup_name = try allocator.dupe(u8, backup_name),
            .database_epoch = cp.database_epoch,
            .checkpoint_seq = cp.seq,
            .sst_count = cp.segment_paths.len,
            .wal_count = wal_entries.len,
            .total_bytes_uploaded = total_bytes,
        };
    }

    /// Creates a consistent MVCC checkpoint (flushing active memtable to immutable SSTables and
    /// pinning all checkpointed `SstableReader`s against background compaction) and streams
    /// `MANIFEST`, `SegmentStore` SSTables, and `WAL` segments file-by-file to `client`
    /// under `backups/{backup_name}/`.
    pub fn backupToStore(
        allocator: Allocator,
        lsm: *LsmEngine,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
    ) !BackupSummary {
        return backupToStoreWithOptions(allocator, lsm, client, backup_name, .{});
    }

    pub fn backupToStoreWithOptions(
        allocator: Allocator,
        lsm: *LsmEngine,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        opts: BackupOptions,
    ) !BackupSummary {
        if (!isSafeBackupName(backup_name)) return error.InvalidBackupName;
        const cp = try lsm.createCheckpoint(allocator);
        defer cp.deinit(allocator);
        return streamBackupFromCheckpointWithOptions(allocator, lsm, &cp, client, backup_name, opts);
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
    /// by replaying CRC32C-verified archived WAL segments (`wal/<epoch>/<node_id>/<seg_id>.wal`)
    /// up to `target_seq` and/or `target_time_ns` before bumping `database_epoch` and committing atomically.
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
        return restoreFromStorePitrForNode(
            allocator,
            io,
            client,
            backup_name,
            target_data_dir,
            max_total_bytes,
            target_time_ns,
            target_seq,
            replay_wal,
            "",
        );
    }

    /// Node-scoped PITR restore failing closed on missing WAL archives, sequence gaps, lineage
    /// mismatch, targets before the base checkpoint, or unreachable `target_seq`/`target_time_ns`.
    pub fn restoreFromStorePitrForNode(
        allocator: Allocator,
        io: std.Io,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        target_data_dir: []const u8,
        max_total_bytes: u64,
        target_time_ns: ?i64,
        target_seq: ?u64,
        replay_wal: bool,
        node_id: []const u8,
    ) !RestoreSummary {
        return restoreFromStorePitrForNodeInternal(
            allocator,
            io,
            client,
            backup_name,
            target_data_dir,
            max_total_bytes,
            target_time_ns,
            target_seq,
            replay_wal,
            node_id,
            false,
        );
    }

    fn restoreFromStorePitrForNodeInternal(
        allocator: Allocator,
        io: std.Io,
        client: *const ObjectStoreClient,
        backup_name: []const u8,
        target_data_dir: []const u8,
        max_total_bytes: u64,
        target_time_ns: ?i64,
        target_seq: ?u64,
        replay_wal: bool,
        node_id: []const u8,
        allow_legacy_lineage: bool,
    ) !RestoreSummary {
        if (!isSafeBackupName(backup_name)) return error.InvalidBackupName;

        const clean_target = std.mem.trimEnd(u8, target_data_dir, "/");
        if (clean_target.len == 0 or std.mem.eql(u8, clean_target, ".") or std.mem.eql(u8, clean_target, "..")) {
            return error.InvalidTargetDir;
        }

        // 1. Download and strictly validate backup_meta.bin (bounded size, pre-alloc count checks,
        //    safe filename checks, lineage metadata, and optional HMAC-SHA256 verification).
        const meta_key = try std.fmt.allocPrint(allocator, "backups/{s}/backup_meta.bin", .{backup_name});
        defer allocator.free(meta_key);
        const meta_raw = try client.getObjectWithLimit(allocator, meta_key, max_backup_meta_bytes);
        defer allocator.free(meta_raw);

        const desc = try decodeBackupMeta(allocator, meta_raw, client.signing_key, max_total_bytes);
        defer desc.deinit(allocator);

        // Fail closed immediately if target_seq or target_time_ns precedes the base backup checkpoint!
        if (target_seq) |tseq| {
            if (tseq < desc.checkpoint_seq) {
                return error.TargetBeforeCheckpoint;
            }
        }
        if (target_time_ns) |tts| {
            if (desc.checkpoint_ts_ns > 0 and tts < desc.checkpoint_ts_ns) {
                return error.TargetBeforeCheckpoint;
            }
        }

        // Auto-derive WAL archive node_id from backup descriptor when caller did not specify one,
        // falling back to `"node-1"` only for legacy backups that omit `source_node_id`.
        const effective_node_id: []const u8 = if (node_id.len > 0)
            node_id
        else if (desc.source_node_id.len > 0)
            desc.source_node_id
        else
            wal_archiver_mod.default_node_id;
        if (!wal_archiver_mod.isSafeNodeId(effective_node_id)) return error.InvalidNodeId;

        // 2. Create a newly created private staging directory next to `clean_target`.
        const cwd = std.Io.Dir.cwd();
        if (std.fs.path.dirname(clean_target)) |parent| {
            if (parent.len > 0) {
                try cwd.createDirPath(io, parent);
            }
        }

        const ts_ms = nowTimestampMs(io);
        var rand_bytes: [6]u8 = undefined;
        io.random(&rand_bytes);
        const rand_hex = std.fmt.bytesToHex(rand_bytes, .lower);
        const staging_path = try std.fmt.allocPrint(allocator, "{s}.restore_staging.{d}_{s}", .{ clean_target, ts_ms, &rand_hex });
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
            {
                // Open in single-fdatasync mode so restore never writes a stale `wal_durable.meta`
                // that would freeze `has_durable_meta = true` when zdb-server later boots single-fdatasync.
                var lsm = try LsmEngine.open(allocator, sio, real_clock.clock(), ".", .{
                    .wal_sync_durable_meta_per_commit = false,
                });
                defer lsm.close();

                prev_epoch = lsm.manifest.database_epoch;
                recovered_max_seq = if (lsm.next_seq > 0) lsm.next_seq - 1 else 0;

                if (target_time_ns != null or target_seq != null or replay_wal) {
                    const pitr_res = try replayArchivedWalForPitr(
                        allocator,
                        client,
                        &lsm,
                        prev_epoch,
                        effective_node_id,
                        desc.lineage_id,
                        recovered_max_seq,
                        target_time_ns,
                        target_seq,
                        &remaining_budget,
                        allow_legacy_lineage,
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
            }

            // Ensure no stale `wal_durable.meta` survives clean restore shutdown.
            sio.remove("wal/" ++ storage.wal.wal_durable_meta_filename) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };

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
        if (opts.bearer_token) |bt| {
            if (bt.len > 0) {
                try client.setBearerToken(bt);
            }
        }

        return restoreFromStorePitrForNodeInternal(
            allocator,
            io,
            &client,
            backup_name,
            opts.target_data_dir,
            opts.max_total_bytes,
            opts.target_time_ns,
            opts.target_seq,
            opts.replay_wal,
            opts.node_id,
            opts.allow_legacy_lineage,
        );
    }
};

const PitrReplayResult = struct {
    segments_replayed: usize = 0,
    frames_replayed: usize = 0,
    max_replayed_seq: u64 = 0,
};

fn validatePitrManifest(
    manifest: wal_archiver_mod.WalArchiveManifest,
    base_epoch: u64,
    expected_lineage_id: []const u8,
    allow_legacy_lineage: bool,
) !void {
    if (manifest.database_epoch != base_epoch) {
        return error.BackupIntegrityMismatch;
    }

    // Enforce strict lineage parity between the base backup descriptor and the WAL archive manifest:
    // - Distinct non-empty lineages always fail closed with `error.LineageMismatch`.
    // - Mixed lineage-bearing / lineage-less states fail closed unless `allow_legacy_lineage = true`.
    // - Legacy backups paired with legacy manifests (both empty) remain allowed.
    if (expected_lineage_id.len > 0 and manifest.lineage_id.len > 0) {
        if (!std.mem.eql(u8, expected_lineage_id, manifest.lineage_id)) {
            return error.LineageMismatch;
        }
    } else if (expected_lineage_id.len != manifest.lineage_id.len) {
        if (!allow_legacy_lineage) {
            return error.LineageMismatch;
        }
    }
}

fn validatePitrTargetTimeHorizon(
    manifest: wal_archiver_mod.WalArchiveManifest,
    sorted_segs: []const wal_archiver_mod.WalSegmentMeta,
    target_time_ns: ?i64,
) !void {
    if (target_time_ns) |tts| {
        var archive_max_ts_ns: i64 = manifest.max_ts_ns;
        for (sorted_segs) |seg| {
            if (seg.max_ts_ns > archive_max_ts_ns) archive_max_ts_ns = seg.max_ts_ns;
        }
        if (sorted_segs.len == 0 or archive_max_ts_ns < tts) {
            return error.TargetTimeNotReached;
        }
    }
}

fn walSegmentMetaLessThan(_: void, a: wal_archiver_mod.WalSegmentMeta, b: wal_archiver_mod.WalSegmentMeta) bool {
    return a.segment_id < b.segment_id;
}

fn replayArchivedWalForPitr(
    allocator: Allocator,
    client: *const ObjectStoreClient,
    lsm: *LsmEngine,
    base_epoch: u64,
    node_id: []const u8,
    expected_lineage_id: []const u8,
    base_seq: u64,
    target_time_ns: ?i64,
    target_seq: ?u64,
    remaining_budget: *u64,
    allow_legacy_lineage: bool,
) !PitrReplayResult {
    if (target_seq) |tseq| {
        if (tseq < base_seq) {
            return error.TargetBeforeCheckpoint;
        }
    }

    var result = PitrReplayResult{ .max_replayed_seq = base_seq };

    // Fail closed if PITR / WAL replay was requested but the WAL archive manifest is missing.
    var manifest = wal_archiver_mod.WalArchiver.loadManifestForNode(allocator, client, base_epoch, node_id) catch |err| switch (err) {
        error.NotFound => return error.MissingWalArchive,
        error.InvalidWalSignature => return error.InvalidWalSignature,
        error.CorruptWalArchive, error.InvalidWalManifest => return error.BackupIntegrityMismatch,
        else => return err,
    };
    defer manifest.deinit(allocator);

    try validatePitrManifest(manifest, base_epoch, expected_lineage_id, allow_legacy_lineage);

    var sorted_segs = try allocator.alloc(wal_archiver_mod.WalSegmentMeta, manifest.segments.len);
    defer allocator.free(sorted_segs);
    @memcpy(sorted_segs, manifest.segments);
    std.mem.sort(wal_archiver_mod.WalSegmentMeta, sorted_segs, {}, walSegmentMetaLessThan);

    // Fail closed if `target_time_ns` exceeds the WAL archive's observed time horizon!
    try validatePitrTargetTimeHorizon(manifest, sorted_segs, target_time_ns);

    var stop_replay = false;
    var manifest_reloaded = false;
    var seg_idx: usize = 0;
    while (seg_idx < sorted_segs.len) {
        if (stop_replay) break;
        const seg = sorted_segs[seg_idx];
        if (target_seq) |tseq| {
            if (result.max_replayed_seq >= tseq) break;
        }
        if (seg.max_seq <= result.max_replayed_seq) {
            seg_idx += 1;
            continue;
        }

        // Enforce strict sequence continuity across segments: reject missing WAL segment gaps!
        const seg_expected_seq = result.max_replayed_seq + 1;
        if (seg.min_seq > seg_expected_seq) {
            return error.WalArchiveGap;
        }
        if (target_seq) |tseq| {
            if (seg.min_seq > tseq) break;
        }
        if (target_time_ns) |tts| {
            if (seg.min_ts_ns > tts) break;
        }
        if (seg.byte_len > remaining_budget.*) return error.BackupBudgetExceeded;

        const seg_key = if (seg.object_key.len > 0) blk: {
            if (!wal_archiver_mod.isSafeWalObjectKey(seg.object_key)) return error.BackupIntegrityMismatch;
            break :blk try allocator.dupe(u8, seg.object_key);
        } else if (manifest.used_legacy_layout)
            try wal_archiver_mod.segmentObjectKeyAlloc(allocator, base_epoch, seg.segment_id)
        else
            try wal_archiver_mod.segmentObjectKeyForNodeAlloc(allocator, base_epoch, node_id, seg.segment_id);
        defer allocator.free(seg_key);
        const seg_limit: usize = @intCast(@min(seg.byte_len, wal_archiver_mod.max_wal_archive_segment_bytes));
        const raw = client.getObjectWithLimit(allocator, seg_key, seg_limit) catch |err| switch (err) {
            error.ResponseTooLarge => return error.BackupIntegrityMismatch,
            error.NotFound => {
                // If the source archived a newer version of this segment and superseded the old
                // versioned object while restore was running, reload the remote manifest ONCE and
                // retry fetching this segment with its refreshed metadata and `object_key`.
                if (manifest_reloaded) return error.BackupIntegrityMismatch;
                manifest_reloaded = true;
                const cur_seg_id = seg.segment_id;

                const new_manifest = wal_archiver_mod.WalArchiver.loadManifestForNode(allocator, client, base_epoch, node_id) catch |reload_err| switch (reload_err) {
                    error.NotFound => return error.MissingWalArchive,
                    error.InvalidWalSignature => return error.InvalidWalSignature,
                    error.CorruptWalArchive, error.InvalidWalManifest => return error.BackupIntegrityMismatch,
                    else => return reload_err,
                };
                errdefer new_manifest.deinit(allocator);

                try validatePitrManifest(new_manifest, base_epoch, expected_lineage_id, allow_legacy_lineage);

                const new_sorted = try allocator.alloc(wal_archiver_mod.WalSegmentMeta, new_manifest.segments.len);
                errdefer allocator.free(new_sorted);
                @memcpy(new_sorted, new_manifest.segments);
                std.mem.sort(wal_archiver_mod.WalSegmentMeta, new_sorted, {}, walSegmentMetaLessThan);

                // Re-validate `target_time_ns` horizon on the refreshed manifest BEFORE accepting it!
                try validatePitrTargetTimeHorizon(new_manifest, new_sorted, target_time_ns);

                var found_idx: ?usize = null;
                for (new_sorted, 0..) |cand, ci| {
                    if (cand.segment_id == cur_seg_id) {
                        found_idx = ci;
                        break;
                    }
                }
                const next_idx = found_idx orelse return error.BackupIntegrityMismatch;

                // Swap ownership cleanly (infallible from here through `continue`).
                manifest.deinit(allocator);
                allocator.free(sorted_segs);
                manifest = new_manifest;
                sorted_segs = new_sorted;
                seg_idx = next_idx;
                continue;
            },
            else => return err,
        };
        defer allocator.free(raw);

        if (raw.len != seg.byte_len or storage.wal.Crc32c.hash(raw) != seg.crc32c) {
            return error.BackupIntegrityMismatch;
        }
        const signing_required = if (client.signing_key) |sk| sk.len > 0 else false;
        if (seg.sha256) |expected_sha| {
            var actual_sha: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(raw, &actual_sha, .{});
            if (!std.crypto.timing_safe.eql([32]u8, actual_sha, expected_sha)) {
                return error.BackupIntegrityMismatch;
            }
        } else if (signing_required) {
            return error.InvalidWalSignature;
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

            // Enforce strict per-frame sequence continuity (`seq == expected_seq`)
            const expected_seq = result.max_replayed_seq + 1;
            if (seq != expected_seq) {
                return error.WalArchiveGap;
            }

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
        seg_idx += 1;
    }

    if (target_seq) |tseq| {
        if (result.max_replayed_seq < tseq) {
            return error.TargetSeqNotReached;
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

const RestoreFaultPoint = enum {
    /// 1. Existing-directory rename failure (`<target>` -> `<target>.restore_prev.<ts>` fails)
    existing_dir_rename_fail,
    /// 2. Staging promotion failure (`<staging>` -> `<target>` fails after `<target>` moved to `<prev>`)
    staging_promote_fail,
    /// 3. Parent-directory fsync failure (post-promotion parent/target dir fsync fails)
    parent_dir_fsync_fail,
    /// 4. SST/WAL subdirectory fsync failure during in-place commit
    subdir_fsync_fail,
    /// 5. Partial rollback failure (promotion fails AND rollback fails -> `error.RestoreRollbackIncomplete` + `.restore_prev` preserved)
    partial_rollback_fail,
    /// 6. Interrupted in-place restoration (entry promotion fails mid-way after >=1 staged entry moved)
    in_place_promote_interrupt,
};

fn commitStagedDirectory(
    allocator: Allocator,
    io: std.Io,
    staging_path: []const u8,
    target_path: []const u8,
) !void {
    return commitStagedDirectoryInternal(allocator, io, staging_path, target_path, null);
}

fn commitStagedDirectoryInternal(
    allocator: Allocator,
    io: std.Io,
    staging_path: []const u8,
    target_path: []const u8,
    fault_point: ?RestoreFaultPoint,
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
        if (fault_point == .parent_dir_fsync_fail) return error.DirSyncFailed;
        try fsyncParentDirPath(io, target_path);
        return;
    }

    // Target directory already exists: attempt crash-recoverable atomic rename swap first.
    // Move existing `<target>` -> `<target>.restore_prev.<ts>`, rename `<staging>` -> `<target>`,
    // fsync parent directory, and ONLY remove `<target>.restore_prev.<ts>` AFTER `<target>` is durably in place!
    const ts_ms = nowTimestampMs(io);
    var rand_bytes: [6]u8 = undefined;
    io.random(&rand_bytes);
    const rand_hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const prev_path = try std.fmt.allocPrint(allocator, "{s}.restore_prev.{d}_{s}", .{ target_path, ts_ms, &rand_hex });
    defer allocator.free(prev_path);

    if (fault_point == .existing_dir_rename_fail) {
        return error.RestoreFaultInjected;
    }

    cwd.rename(target_path, cwd, prev_path, io) catch |err| switch (err) {
        error.FileBusy,
        error.AccessDenied,
        error.PermissionDenied,
        error.CrossDevice,
        => {
            // Mountpoint / volume fallback: crash-recoverable in-place swap using `.restore_prev`
            // and `.restore_staging` inside `target_path` so failure rolls back instead of wiping!
            try replaceDirInPlaceInternal(allocator, io, staging_path, target_path, fault_point);
            return;
        },
        else => return err,
    };

    fsyncParentDirPath(io, target_path) catch |sync_err| {
        // Attempt rollback of `<prev>` -> `<target>`; preserve `<prev>` and report explicit error if rollback fails.
        cwd.rename(prev_path, cwd, target_path, io) catch return error.RestoreRollbackIncomplete;
        fsyncParentDirPath(io, target_path) catch return error.RestoreRollbackIncomplete;
        return sync_err;
    };

    const promote_res: anyerror!void = if (fault_point == .staging_promote_fail or fault_point == .partial_rollback_fail)
        error.RestoreFaultInjected
    else
        cwd.rename(staging_path, cwd, target_path, io);

    promote_res catch |err| {
        if (fault_point == .partial_rollback_fail) {
            return error.RestoreRollbackIncomplete;
        }
        cwd.rename(prev_path, cwd, target_path, io) catch return error.RestoreRollbackIncomplete;
        fsyncParentDirPath(io, target_path) catch return error.RestoreRollbackIncomplete;
        return err;
    };

    // Fsync parent directory BEFORE deleting `<target>.restore_prev.<ts>` so the new directory
    // is durably committed on disk first. If fsync fails, durable promotion is uncertain so
    // preserve `prev_path` and propagate the error!
    if (fault_point == .parent_dir_fsync_fail) {
        return error.DirSyncFailed;
    }
    try fsyncParentDirPath(io, target_path);
    cwd.deleteTree(io, prev_path) catch {};
}

/// Mountpoint-safe, crash-recoverable full replacement:
/// 1. Stages all verified files into `target_dir/.restore_staging.<ts>` BEFORE touching existing files.
/// 2. Atomically moves all existing entries in `target_dir` into `target_dir/.restore_prev.<ts>`.
/// 3. Atomically moves all staged entries from `.restore_staging` into `target_dir` (restoring from
///    `.restore_prev` on any failure, preserving `.restore_prev` and returning `error.RestoreRollbackIncomplete`
///    if rollback cannot finish!).
/// 4. Fsyncs `target_dir` and subdirectories and removes `.restore_prev` + `.restore_staging` ONLY AFTER
///    durable promotion is confirmed.
fn rollbackReplaceDirInPlace(
    io: std.Io,
    target_dir: std.Io.Dir,
    local_stage_name: []const u8,
    local_prev_name: []const u8,
    staged_entries: []const DirEntryInfo,
    moved_staged_count: usize,
    existing_entries: []const DirEntryInfo,
    moved_existing_count: usize,
) bool {
    var ok = true;
    if (moved_staged_count > 0) {
        if (target_dir.openDir(io, local_stage_name, .{ .iterate = true })) |lsd| {
            var sdir = lsd;
            defer sdir.close(io);
            for (staged_entries[0..moved_staged_count]) |e| {
                target_dir.rename(e.name, sdir, e.name, io) catch {
                    ok = false;
                };
            }
            fsyncDirHandle(sdir) catch {
                ok = false;
            };
        } else |_| {
            ok = false;
        }
    }
    if (moved_existing_count > 0) {
        if (target_dir.openDir(io, local_prev_name, .{ .iterate = true })) |lpd| {
            var pdir = lpd;
            defer pdir.close(io);
            for (existing_entries[0..moved_existing_count]) |e| {
                pdir.rename(e.name, target_dir, e.name, io) catch {
                    ok = false;
                };
            }
            fsyncDirHandle(pdir) catch {
                ok = false;
            };
        } else |_| {
            ok = false;
        }
    }
    fsyncDirHandle(target_dir) catch {
        ok = false;
    };
    return ok;
}

fn replaceDirInPlace(
    allocator: Allocator,
    io: std.Io,
    staging_path: []const u8,
    target_path: []const u8,
) !void {
    return replaceDirInPlaceInternal(allocator, io, staging_path, target_path, null);
}

fn replaceDirInPlaceInternal(
    allocator: Allocator,
    io: std.Io,
    staging_path: []const u8,
    target_path: []const u8,
    fault_point: ?RestoreFaultPoint,
) !void {
    const cwd = std.Io.Dir.cwd();
    var target_dir = try cwd.openDir(io, target_path, .{ .iterate = true });
    defer target_dir.close(io);

    const ts_ms = nowTimestampMs(io);
    var rand_bytes: [6]u8 = undefined;
    io.random(&rand_bytes);
    const rand_hex = std.fmt.bytesToHex(rand_bytes, .lower);
    const local_stage_name = try std.fmt.allocPrint(allocator, ".restore_staging.{d}_{s}", .{ ts_ms, &rand_hex });
    defer allocator.free(local_stage_name);
    const local_prev_name = try std.fmt.allocPrint(allocator, ".restore_prev.{d}_{s}", .{ ts_ms, &rand_hex });
    defer allocator.free(local_prev_name);

    // Collect existing entries inside `target_dir` BEFORE creating scratch subdirs.
    const existing_entries = try listDirEntries(allocator, io, target_dir);
    defer freeDirEntries(allocator, existing_entries);

    // 1. Copy/move all verified staged files into `target_dir/.restore_staging.<ts>` first
    //    (if this fails, existing files in `target_dir` are 100% untouched!).
    try target_dir.createDir(io, local_stage_name, .default_dir);
    var preserve_stage = false;
    defer if (!preserve_stage) {
        target_dir.deleteTree(io, local_stage_name) catch {};
    };
    {
        var staging_dir = try cwd.openDir(io, staging_path, .{ .iterate = true });
        defer staging_dir.close(io);
        var local_stage_dir = try target_dir.openDir(io, local_stage_name, .{ .iterate = true });
        defer local_stage_dir.close(io);
        try moveDirContents(allocator, io, staging_dir, local_stage_dir);
        try fsyncDirHandle(local_stage_dir);
    }

    const staged_entries = blk: {
        var local_stage_dir = try target_dir.openDir(io, local_stage_name, .{ .iterate = true });
        defer local_stage_dir.close(io);
        break :blk try listDirEntries(allocator, io, local_stage_dir);
    };
    defer freeDirEntries(allocator, staged_entries);

    // 2. Move every existing entry into `target_dir/.restore_prev.<ts>` (same filesystem -> atomic rename).
    try target_dir.createDir(io, local_prev_name, .default_dir);
    var moved_existing_count: usize = 0;
    var moved_staged_count: usize = 0;

    {
        var local_prev_dir = target_dir.openDir(io, local_prev_name, .{ .iterate = true }) catch |err| {
            target_dir.deleteTree(io, local_prev_name) catch {};
            return err;
        };
        defer local_prev_dir.close(io);
        for (existing_entries) |e| {
            target_dir.rename(e.name, local_prev_dir, e.name, io) catch |err| {
                const rb_ok = rollbackReplaceDirInPlace(io, target_dir, local_stage_name, local_prev_name, staged_entries, moved_staged_count, existing_entries, moved_existing_count);
                if (!rb_ok) {
                    preserve_stage = true;
                    return error.RestoreRollbackIncomplete;
                }
                target_dir.deleteTree(io, local_prev_name) catch {};
                return err;
            };
            moved_existing_count += 1;
        }
        fsyncDirHandle(local_prev_dir) catch |err| {
            const rb_ok = rollbackReplaceDirInPlace(io, target_dir, local_stage_name, local_prev_name, staged_entries, moved_staged_count, existing_entries, moved_existing_count);
            if (!rb_ok) {
                preserve_stage = true;
                return error.RestoreRollbackIncomplete;
            }
            target_dir.deleteTree(io, local_prev_name) catch {};
            return err;
        };
    }

    // 3. Promote every staged entry from `.restore_staging` into `target_dir` (same filesystem -> atomic rename).
    {
        var local_stage_dir = target_dir.openDir(io, local_stage_name, .{ .iterate = true }) catch |err| {
            const rb_ok = rollbackReplaceDirInPlace(io, target_dir, local_stage_name, local_prev_name, staged_entries, moved_staged_count, existing_entries, moved_existing_count);
            if (!rb_ok) {
                preserve_stage = true;
                return error.RestoreRollbackIncomplete;
            }
            target_dir.deleteTree(io, local_prev_name) catch {};
            return err;
        };
        defer local_stage_dir.close(io);
        for (staged_entries) |e| {
            const inject_interrupt = (fault_point == .in_place_promote_interrupt or fault_point == .partial_rollback_fail) and moved_staged_count >= 1;
            const move_res: anyerror!void = if (inject_interrupt)
                error.RestoreFaultInjected
            else
                local_stage_dir.rename(e.name, target_dir, e.name, io);

            move_res catch |err| {
                const rb_ok = if (fault_point == .partial_rollback_fail)
                    false
                else
                    rollbackReplaceDirInPlace(io, target_dir, local_stage_name, local_prev_name, staged_entries, moved_staged_count, existing_entries, moved_existing_count);
                if (!rb_ok) {
                    preserve_stage = true;
                    return error.RestoreRollbackIncomplete;
                }
                target_dir.deleteTree(io, local_prev_name) catch {};
                return err;
            };
            moved_staged_count += 1;
        }
    }

    // 4. Fsync target directory and subdirectories BEFORE removing `.restore_prev`!
    //    If any durability fsync fails, durable promotion is uncertain: PRESERVE `.restore_prev`
    //    (and `.restore_staging`) and propagate the error!
    if (fault_point == .parent_dir_fsync_fail) {
        preserve_stage = true;
        return error.DirSyncFailed;
    }
    fsyncDirHandle(target_dir) catch |err| {
        preserve_stage = true;
        return err;
    };
    inline for (.{ "sst", "wal" }) |sub_name| {
        if (target_dir.openDir(io, sub_name, .{ .iterate = true })) |d| {
            defer d.close(io);
            const sub_sync_res: error{DirSyncFailed}!void = if (fault_point == .subdir_fsync_fail)
                error.DirSyncFailed
            else
                fsyncDirHandle(d);
            sub_sync_res catch |err| {
                preserve_stage = true;
                return err;
            };
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => {
                preserve_stage = true;
                return err;
            },
        }
    }

    // 5. Cleanup scratch dirs ONLY AFTER new target is durably in place.
    target_dir.deleteTree(io, local_prev_name) catch {};
    target_dir.deleteTree(io, local_stage_name) catch {};
    preserve_stage = true;
    cwd.deleteTree(io, staging_path) catch {};
}

const DirEntryInfo = struct {
    name: []u8,
    is_dir: bool,
};

fn listDirEntries(allocator: Allocator, io: std.Io, dir: std.Io.Dir) ![]DirEntryInfo {
    var entries: std.ArrayList(DirEntryInfo) = .empty;
    errdefer {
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
    return entries.toOwnedSlice(allocator);
}

fn freeDirEntries(allocator: Allocator, entries: []DirEntryInfo) void {
    for (entries) |e| allocator.free(e.name);
    allocator.free(entries);
}

fn nowTimestampMs(io: std.Io) u64 {
    const ns = std.Io.Clock.real.now(io).nanoseconds;
    if (ns <= 0) return 0;
    return @intCast(@divFloor(ns, std.time.ns_per_ms));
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
                    try fsyncDirHandle(sub_dst);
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

fn fsyncDirHandle(dir: std.Io.Dir) error{DirSyncFailed}!void {
    if (builtin.os.tag == .windows) return;
    while (true) {
        const rc = std.posix.system.fsync(dir.handle);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.DirSyncFailed,
        }
    }
}

fn fsyncParentDirPath(io: std.Io, path: []const u8) !void {
    const parent = std.fs.path.dirname(path) orelse ".";
    const open_path = if (parent.len == 0) "." else parent;
    var dir = try std.Io.Dir.cwd().openDir(io, open_path, .{ .iterate = true });
    defer dir.close(io);
    try fsyncDirHandle(dir);
}

const ChunkedReadResult = struct {
    bytes: []u8,
    sha256: [32]u8,
};

/// Reads a storage file in bounded 64 KiB chunks while computing its SHA-256 digest incrementally.
fn readStorageFileChunked(allocator: Allocator, sio: io_mod.StorageIO, path: []const u8) !ChunkedReadResult {
    const h = try sio.open(path, .{ .read = true });
    defer sio.close(h);
    const sz = try sio.fileSize(h);
    const buf = try allocator.alloc(u8, @intCast(sz));
    errdefer allocator.free(buf);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var offset: usize = 0;
    while (offset < buf.len) {
        const want = @min(backup_stream_chunk_bytes, buf.len - offset);
        const n = try sio.preadAll(h, buf[offset .. offset + want], @intCast(offset));
        if (n == 0) return error.UnexpectedEof;
        hasher.update(buf[offset .. offset + n]);
        offset += n;
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return .{ .bytes = buf, .sha256 = digest };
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
    return encodeBackupMetaWithLineage(
        allocator,
        epoch,
        seq,
        manifest_size,
        manifest_sha256,
        sst_entries,
        wal_entries,
        "",
        "",
        signing_key,
    );
}

fn encodeBackupMetaWithLineage(
    allocator: Allocator,
    epoch: u64,
    seq: u64,
    manifest_size: u64,
    manifest_sha256: [32]u8,
    sst_entries: []const BackupFileEntryRef,
    wal_entries: []const BackupFileEntryRef,
    source_node_id: []const u8,
    lineage_id: []const u8,
    signing_key: ?[]const u8,
) Allocator.Error![]u8 {
    return encodeBackupMetaFull(
        allocator,
        epoch,
        seq,
        0,
        manifest_size,
        manifest_sha256,
        sst_entries,
        wal_entries,
        source_node_id,
        lineage_id,
        signing_key,
    );
}

fn encodeBackupMetaFull(
    allocator: Allocator,
    epoch: u64,
    seq: u64,
    checkpoint_ts_ns: i64,
    manifest_size: u64,
    manifest_sha256: [32]u8,
    sst_entries: []const BackupFileEntryRef,
    wal_entries: []const BackupFileEntryRef,
    source_node_id: []const u8,
    lineage_id: []const u8,
    signing_key: ?[]const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    const has_key = if (signing_key) |k| k.len > 0 else false;
    const has_lineage = (source_node_id.len > 0 or lineage_id.len > 0);
    const has_checkpoint_ts = checkpoint_ts_ns > 0;
    var flags: u32 = 0;
    if (has_key) flags |= meta_flag_hmac_sha256;
    if (has_lineage) flags |= meta_flag_has_lineage;
    if (has_checkpoint_ts) flags |= meta_flag_has_checkpoint_ts;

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

    if (has_lineage) {
        try codec.wire_codec.writeBytes(&buf, allocator, source_node_id);
        try codec.wire_codec.writeBytes(&buf, allocator, lineage_id);
    }

    if (has_checkpoint_ts) {
        try codec.wire_codec.writeU64Le(&buf, allocator, @bitCast(checkpoint_ts_ns));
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

fn encodeBackupMetaJsonAlloc(
    allocator: Allocator,
    backup_name: []const u8,
    epoch: u64,
    checkpoint_seq: u64,
    checkpoint_ts_ns: i64,
    source_node_id: []const u8,
    lineage_id: []const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "{\"version\":1,\"backup_name\":");
    try appendBackupJsonQuoted(&buf, allocator, backup_name);
    try buf.print(allocator, ",\"database_epoch\":{d},\"checkpoint_seq\":{d},\"checkpoint_ts_ns\":{d},\"source_node_id\":", .{
        epoch,
        checkpoint_seq,
        checkpoint_ts_ns,
    });
    try appendBackupJsonQuoted(&buf, allocator, source_node_id);
    try buf.appendSlice(allocator, ",\"lineage_id\":");
    try appendBackupJsonQuoted(&buf, allocator, lineage_id);
    try buf.append(allocator, '}');
    return buf.toOwnedSlice(allocator);
}

fn appendBackupJsonQuoted(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    try buf.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            else => {
                if (c < 0x20) {
                    try buf.print(allocator, "\\u{x:0>4}", .{c});
                } else {
                    try buf.append(allocator, c);
                }
            },
        }
    }
    try buf.append(allocator, '"');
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
    if ((flags & ~meta_known_flags) != 0) return error.CorruptBackupMeta;
    const has_hmac = (flags & meta_flag_hmac_sha256) != 0;
    const has_lineage = (flags & meta_flag_has_lineage) != 0;
    const has_checkpoint_ts = (flags & meta_flag_has_checkpoint_ts) != 0;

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

    var owned_node_id: ?[]u8 = null;
    errdefer if (owned_node_id) |s| allocator.free(s);
    var owned_lineage_id: ?[]u8 = null;
    errdefer if (owned_lineage_id) |s| allocator.free(s);

    if (has_lineage) {
        const node_len = codec.wire_codec.readU32Le(payload, &pos) catch return error.CorruptBackupMeta;
        if (node_len > 128 or node_len > payload.len - pos) return error.CorruptBackupMeta;
        const node_slice = payload[pos .. pos + node_len];
        pos += node_len;
        if (node_len > 0) {
            if (!wal_archiver_mod.isSafeNodeId(node_slice)) return error.CorruptBackupMeta;
            owned_node_id = try allocator.dupe(u8, node_slice);
        }

        const lin_len = codec.wire_codec.readU32Le(payload, &pos) catch return error.CorruptBackupMeta;
        if (lin_len > 128 or lin_len > payload.len - pos) return error.CorruptBackupMeta;
        const lin_slice = payload[pos .. pos + lin_len];
        pos += lin_len;
        if (lin_len > 0) {
            if (!wal_archiver_mod.isSafeLineageId(lin_slice)) return error.CorruptBackupMeta;
            owned_lineage_id = try allocator.dupe(u8, lin_slice);
        }
    }

    var checkpoint_ts_ns: i64 = 0;
    if (has_checkpoint_ts) {
        const raw_ts = codec.wire_codec.readU64Le(payload, &pos) catch return error.CorruptBackupMeta;
        checkpoint_ts_ns = @bitCast(raw_ts);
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
        .source_node_id = owned_node_id orelse "",
        .lineage_id = owned_lineage_id orelse "",
        .owned_source_node_id = owned_node_id,
        .owned_lineage_id = owned_lineage_id,
        .checkpoint_ts_ns = checkpoint_ts_ns,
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

test "malicious BackupMeta with huge file_count, bad paths, or legacy magic is rejected before allocation" {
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

test "in-place restore removes higher-numbered post-backup WAL and unlisted files so LsmEngine never resurrects post-backup writes" {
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

test "tampered backup objects and invalid HMAC signatures fail restore without corrupting target_dir" {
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

test "generateImmutableBackupId produces collision-resistant safe IDs and restoreFromArchive restores by ID or path" {
    const testing = std.testing;
    const partition = zdb_core.partition;
    const security = zdb_core.security;

    const id1 = try generateImmutableBackupId(testing.allocator, 1, 1_735_300_000, 1);
    defer testing.allocator.free(id1);
    try testing.expect(std.mem.startsWith(u8, id1, "auto-1-1735300000"));
    try testing.expect(isSafeBackupName(id1));

    // Same epoch, same second, same caller seq -> MUST NOT collide (global atomic seq + random hex)!
    const id1_same_sec = try generateImmutableBackupId(testing.allocator, 1, 1_735_300_000, 1);
    defer testing.allocator.free(id1_same_sec);
    try testing.expect(isSafeBackupName(id1_same_sec));
    try testing.expect(!std.mem.eql(u8, id1, id1_same_sec));

    const id2 = try generateImmutableBackupId(testing.allocator, 2, 1_735_300_005, 1);
    defer testing.allocator.free(id2);
    try testing.expect(std.mem.startsWith(u8, id2, "auto-2-1735300005"));
    try testing.expect(!std.mem.eql(u8, id1, id2));

    // Negative timestamp clamps to 0 and remains valid & collision-resistant
    const id_neg = try generateImmutableBackupId(testing.allocator, 1, -10, 7);
    defer testing.allocator.free(id_neg);
    try testing.expect(std.mem.startsWith(u8, id_neg, "auto-1-0-7-"));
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

test "Fail-closed PITR rejects MissingWalArchive, WalArchiveGap, and TargetSeqNotReached" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_fc_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_fc_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_fc_dst", .{&tmp.sub_path});
    defer testing.allocator.free(dst_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-fc");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 160,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    };

    var base_epoch: u64 = 0;
    const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        base_epoch = lsm.manifest.database_epoch;

        var arch = try wal_archiver_mod.WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, base_epoch, .{
            .node_id = "node-fc",
            .clock_override = sim_clock.clock(),
        });
        defer arch.deinit();

        _ = try lsm.applyBatch(&.{.{ .key = "k0", .value = "base" }}, &.{}, true);
        const bsum = try BackupManager.backupToStore(testing.allocator, &lsm, &client, "fc-base");
        defer bsum.deinit(testing.allocator);

        // 1. Before any WAL archive exists -> PITR MUST fail closed with MissingWalArchive!
        try testing.expectError(
            error.MissingWalArchive,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "fc-base",
                .target_data_dir = dst_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-fc",
                .replay_wal = true,
                .node_id = "node-fc",
            }),
        );
        try testing.expectError(
            error.MissingWalArchive,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "fc-base",
                .target_data_dir = dst_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-fc",
                .target_seq = 2,
                .node_id = "node-fc",
            }),
        );

        // 2. Write across 3+ WAL segments and archive under node-fc
        for (1..7) |i| {
            var kbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "k{d}", .{i});
            _ = try lsm.applyBatch(&.{.{ .key = k, .value = pad }}, &.{}, true);
        }
        try testing.expect(lsm.wal.activeSegmentId() >= 3);
        _ = try arch.archiveOnce();
    }

    // 3. Requesting target_seq beyond max archived seq -> MUST fail closed with TargetSeqNotReached!
    try testing.expectError(
        error.TargetSeqNotReached,
        BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "fc-base",
            .target_data_dir = dst_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-fc",
            .target_seq = 999,
            .node_id = "node-fc",
        }),
    );

    // 4. Delete a middle segment from the manifest (creating a sequence gap!) -> MUST fail with WalArchiveGap!
    {
        const orig_man = try wal_archiver_mod.WalArchiver.loadManifestForNode(testing.allocator, &client, base_epoch, "node-fc");
        defer orig_man.deinit(testing.allocator);
        try testing.expect(orig_man.segments.len >= 3);

        // Drop segment index 1 (middle segment) and re-sign manifest CRC32C
        var gapped = try testing.allocator.alloc(wal_archiver_mod.WalSegmentMeta, orig_man.segments.len - 1);
        defer testing.allocator.free(gapped);
        gapped[0] = orig_man.segments[0];
        @memcpy(gapped[1..], orig_man.segments[2..]);

        const gap_man = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = base_epoch,
            .node_id = orig_man.node_id,
            .lineage_id = orig_man.lineage_id,
            .segments = gapped,
        };
        const gap_json = try gap_man.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(gap_json);
        const man_key = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, "node-fc");
        defer testing.allocator.free(man_key);
        try client.putObject(man_key, gap_json);

        try testing.expectError(
            error.WalArchiveGap,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "fc-base",
                .target_data_dir = dst_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-fc",
                .replay_wal = true,
                .node_id = "node-fc",
            }),
        );
    }
}

test "BackupDescriptor preserves source_node_id + lineage_id, auto-selects non-default node archive, and enforces LineageMismatch, TargetBeforeCheckpoint, TargetTimeNotReached" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f5_bak_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f5_bak_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_ok_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f5_bak_dst_ok", .{&tmp.sub_path});
    defer testing.allocator.free(dst_ok_dir);
    const dst_err_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f5_bak_dst_err", .{&tmp.sub_path});
    defer testing.allocator.free(dst_err_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-f5-pitr");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_750_000_000_000_000_000);
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 256,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    };

    var base_epoch: u64 = 0;
    var checkpoint_seq: u64 = 0;
    var ts_after_write: i64 = 0;
    var expected_lineage: []u8 = &.{};
    defer if (expected_lineage.len > 0) testing.allocator.free(expected_lineage);

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        base_epoch = lsm.manifest.database_epoch;

        // Initialize WalArchiver on non-default node `zdb-core-2` -> creates `{src_dir}/wal_lineage.id`
        var arch = try wal_archiver_mod.WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, base_epoch, .{
            .node_id = "zdb-core-2",
            .clock_override = sim_clock.clock(),
        });
        defer arch.deinit();
        expected_lineage = try testing.allocator.dupe(u8, arch.lineageId());
        try testing.expectEqual(@as(usize, wal_archiver_mod.wal_lineage_hex_len), expected_lineage.len);

        // Seed 3 base writes so checkpoint_seq >= 3
        _ = try lsm.applyBatch(&.{.{ .key = "base-1", .value = "v1" }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "base-2", .value = "v2" }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "base-3", .value = "v3" }}, &.{}, true);

        const bsum = try BackupManager.backupToStoreWithOptions(testing.allocator, &lsm, &client, "core2-snap", .{
            .node_id = "zdb-core-2",
        });
        defer bsum.deinit(testing.allocator);
        checkpoint_seq = bsum.checkpoint_seq;
        try testing.expectEqual(@as(u64, 3), checkpoint_seq);

        // Verify BackupDescriptor (`backup_meta.bin` and `backup_meta.json`) persisted source_node_id + lineage_id
        const meta_raw = try client.getObject(testing.allocator, "backups/core2-snap/backup_meta.bin");
        defer testing.allocator.free(meta_raw);
        const desc = try decodeBackupMeta(testing.allocator, meta_raw, null, default_max_total_backup_bytes);
        defer desc.deinit(testing.allocator);
        try testing.expectEqualStrings("zdb-core-2", desc.source_node_id);
        try testing.expectEqualStrings(expected_lineage, desc.lineage_id);

        const json_raw = try client.getObject(testing.allocator, "backups/core2-snap/backup_meta.json");
        defer testing.allocator.free(json_raw);
        try testing.expect(std.mem.find(u8, json_raw, "\"source_node_id\":\"zdb-core-2\"") != null);
        try testing.expect(std.mem.find(u8, json_raw, expected_lineage) != null);

        // Post-backup write archived under `zdb-core-2`
        sim_clock.advanceNs(5 * std.time.ns_per_s);
        ts_after_write = sim_clock.clock().nowNs();
        _ = try lsm.applyBatch(&.{.{ .key = "post-pitr", .value = "from-core-2" }}, &.{}, true);
        _ = try arch.archiveOnce();
    }

    // 1. Restore WITHOUT specifying `node_id` -> auto-derives `zdb-core-2` and replays WAL cleanly!
    {
        const rsum = try BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "core2-snap",
            .target_data_dir = dst_ok_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-f5-pitr",
            .target_time_ns = ts_after_write,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 4), rsum.recovered_max_seq);

        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_ok_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        const got = (try lsm.get("post-pitr", null)).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings("from-core-2", got);
    }

    // 2. Reject TargetBeforeCheckpoint when target_seq < checkpoint_seq!
    try testing.expectError(
        error.TargetBeforeCheckpoint,
        BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "core2-snap",
            .target_data_dir = dst_err_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-f5-pitr",
            .target_seq = checkpoint_seq - 1,
        }),
    );

    // 3. Reject TargetTimeNotReached when target_time_ns > archive_max_ts_ns!
    try testing.expectError(
        error.TargetTimeNotReached,
        BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "core2-snap",
            .target_data_dir = dst_err_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-f5-pitr",
            .target_time_ns = ts_after_write + 60 * std.time.ns_per_s,
        }),
    );

    // 4. Reject LineageMismatch when WAL archive manifest belongs to a different lineage!
    {
        const orig_man = try wal_archiver_mod.WalArchiver.loadManifestForNode(testing.allocator, &client, base_epoch, "zdb-core-2");
        defer orig_man.deinit(testing.allocator);
        const mismatched = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = orig_man.database_epoch,
            .node_id = "zdb-core-2",
            .lineage_id = "deadbeefdeadbeefdeadbeefdeadbeef",
            .max_ts_ns = orig_man.max_ts_ns,
            .segments = orig_man.segments,
        };
        const mjson = try mismatched.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(mjson);
        const man_key = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, "zdb-core-2");
        defer testing.allocator.free(man_key);
        try client.putObject(man_key, mjson);

        try testing.expectError(
            error.LineageMismatch,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "core2-snap",
                .target_data_dir = dst_err_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-f5-pitr",
                .replay_wal = true,
            }),
        );
    }
}

test "Consistent-cut streamed backup has zero post-checkpoint WAL overshoot, rejects target_time < checkpoint_ts_ns, and rejects lineage-less manifest" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_bak_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_bak_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_cut_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_bak_dst_cut", .{&tmp.sub_path});
    defer testing.allocator.free(dst_cut_dir);
    const dst_err_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_bak_dst_err", .{&tmp.sub_path});
    defer testing.allocator.free(dst_err_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-g4-bak");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_770_000_000_000_000_000);
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 256,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    };

    var base_epoch: u64 = 0;
    var cp_seq: u64 = 0;
    var cp_ts_ns: i64 = 0;

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        base_epoch = lsm.manifest.database_epoch;

        var arch = try wal_archiver_mod.WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, base_epoch, .{
            .node_id = "node-cut",
            .clock_override = sim_clock.clock(),
        });
        defer arch.deinit();

        // Pre-checkpoint writes (seqs 1..2)
        _ = try lsm.applyBatch(&.{.{ .key = "pre-1", .value = "ok-1" }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "pre-2", .value = "ok-2" }}, &.{}, true);

        // Capture pinned checkpoint at T0
        const cp = try lsm.createCheckpoint(testing.allocator);
        defer cp.deinit(testing.allocator);
        cp_seq = cp.seq;
        cp_ts_ns = cp.ts_ns;
        try testing.expectEqual(@as(u64, 2), cp_seq);
        try testing.expectEqual(@as(i64, 1_770_000_000_000_000_000), cp_ts_ns);

        // Concurrent post-checkpoint writes arrive into the live LSM & WAL BEFORE streaming completes!
        sim_clock.advanceNs(5 * std.time.ns_per_s);
        const pad = "POST-CHECKPOINT-CONCURRENT-WRITE-PADDING-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        _ = try lsm.applyBatch(&.{.{ .key = "pre-1", .value = "OVERWRITTEN-POST-CP" }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "post-only-1", .value = pad }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "post-only-2", .value = pad }}, &.{}, true);
        try testing.expect(lsm.next_seq - 1 > cp_seq);

        // Stream backup from the pinned checkpoint while live WAL already contains post-checkpoint frames!
        const bsum = try BackupManager.streamBackupFromCheckpointWithOptions(
            testing.allocator,
            &lsm,
            &cp,
            &client,
            "cut-snap",
            .{ .node_id = "node-cut" },
        );
        defer bsum.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), bsum.wal_count);
        try testing.expectEqual(cp_seq, bsum.checkpoint_seq);

        // Verify checkpoint_ts_ns persisted in BOTH backup_meta.bin and backup_meta.json,
        // and the backup WAL entry is strictly a 16-byte empty header (zero post-checkpoint frames!).
        const meta_raw = try client.getObject(testing.allocator, "backups/cut-snap/backup_meta.bin");
        defer testing.allocator.free(meta_raw);
        const desc = try decodeBackupMeta(testing.allocator, meta_raw, null, default_max_total_backup_bytes);
        defer desc.deinit(testing.allocator);
        try testing.expectEqual(cp_ts_ns, desc.checkpoint_ts_ns);
        try testing.expectEqual(@as(usize, 1), desc.wal_entries.len);
        try testing.expectEqual(storage.wal.wal_header_bytes, desc.wal_entries[0].size);

        const json_raw = try client.getObject(testing.allocator, "backups/cut-snap/backup_meta.json");
        defer testing.allocator.free(json_raw);
        try testing.expect(std.mem.find(u8, json_raw, "\"checkpoint_ts_ns\":1770000000000000000") != null);

        // Archive post-checkpoint WAL for PITR tests below
        _ = try arch.archiveOnce();
    }

    // 1. Base restore of streamed backup MUST recover to EXACT `checkpoint_seq` with ZERO post-checkpoint overshoot!
    {
        const rsum = try BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "cut-snap",
            .target_data_dir = dst_cut_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-g4-bak",
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(cp_seq, rsum.recovered_max_seq);

        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_cut_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();

        const pre1 = (try lsm.get("pre-1", null)).?;
        defer testing.allocator.free(pre1);
        try testing.expectEqualStrings("ok-1", pre1);
        const pre2 = (try lsm.get("pre-2", null)).?;
        defer testing.allocator.free(pre2);
        try testing.expectEqualStrings("ok-2", pre2);
        try testing.expect((try lsm.get("post-only-1", null)) == null);
        try testing.expect((try lsm.get("post-only-2", null)) == null);
    }

    // 2. PITR with `target_time_ns < desc.checkpoint_ts_ns` MUST fail closed with TargetBeforeCheckpoint!
    try testing.expectError(
        error.TargetBeforeCheckpoint,
        BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "cut-snap",
            .target_data_dir = dst_err_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-g4-bak",
            .target_time_ns = cp_ts_ns - 1,
        }),
    );

    // 3. Lineage-less WAL manifest MUST be rejected with LineageMismatch when backup has a lineage_id!
    {
        const orig_man = try wal_archiver_mod.WalArchiver.loadManifestForNode(testing.allocator, &client, base_epoch, "node-cut");
        defer orig_man.deinit(testing.allocator);
        const stripped = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = orig_man.database_epoch,
            .node_id = "node-cut",
            .lineage_id = "",
            .max_ts_ns = orig_man.max_ts_ns,
            .segments = orig_man.segments,
        };
        const sjson = try stripped.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(sjson);
        const man_key = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, "node-cut");
        defer testing.allocator.free(man_key);
        try client.putObject(man_key, sjson);

        try testing.expectError(
            error.LineageMismatch,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "cut-snap",
                .target_data_dir = dst_err_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-g4-bak",
                .replay_wal = true,
            }),
        );
    }
}

test "restoreFromArchive rejects mixed lineage-less/lineage-bearing states unless allow_legacy_lineage = true" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/h4_bak_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/h4_bak_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_ok_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/h4_bak_dst_ok", .{&tmp.sub_path});
    defer testing.allocator.free(dst_ok_dir);
    const dst_err_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/h4_bak_dst_err", .{&tmp.sub_path});
    defer testing.allocator.free(dst_err_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-h4-bak");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_785_000_000_000_000_000);
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 256,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    };

    var base_epoch: u64 = 0;
    const node_id = "node-h4-bak";

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        base_epoch = lsm.manifest.database_epoch;

        _ = try lsm.applyBatch(&.{.{ .key = "base", .value = "v0" }}, &.{}, true);

        // Take a legacy backup BEFORE `wal_lineage.id` exists (so desc.lineage_id == "")
        const legacy_bsum = try BackupManager.backupToStoreWithOptions(testing.allocator, &lsm, &client, "legacy-snap", .{
            .node_id = node_id,
        });
        defer legacy_bsum.deinit(testing.allocator);

        // Now initialize WalArchiver (creates wal_lineage.id) and archive post-backup write
        var arch = try wal_archiver_mod.WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, base_epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
        });
        defer arch.deinit();

        // Also take a lineage-bearing backup
        const lin_bsum = try BackupManager.backupToStoreWithOptions(testing.allocator, &lsm, &client, "lineage-snap", .{
            .node_id = node_id,
        });
        defer lin_bsum.deinit(testing.allocator);

        sim_clock.advanceNs(5 * std.time.ns_per_s);
        _ = try lsm.applyBatch(&.{.{ .key = "post", .value = "v1" }}, &.{}, true);
        _ = try arch.archiveOnce();
    }

    // 1. Legacy backup (`""`) + lineage-bearing manifest (`!= ""`) MUST fail closed by default!
    try testing.expectError(
        error.LineageMismatch,
        BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "legacy-snap",
            .target_data_dir = dst_err_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-h4-bak",
            .replay_wal = true,
        }),
    );

    // 2. With explicit `allow_legacy_lineage = true`, legacy backup + lineage-bearing manifest succeeds!
    {
        const rsum = try BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "legacy-snap",
            .target_data_dir = dst_ok_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-h4-bak",
            .replay_wal = true,
            .allow_legacy_lineage = true,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 2), rsum.recovered_max_seq);
    }

    // 3. Distinct non-empty lineages STILL fail closed even with `allow_legacy_lineage = true`!
    const orig_man = try wal_archiver_mod.WalArchiver.loadManifestForNode(testing.allocator, &client, base_epoch, node_id);
    defer orig_man.deinit(testing.allocator);
    const man_key = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, node_id);
    defer testing.allocator.free(man_key);
    {
        const other_man = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = orig_man.database_epoch,
            .node_id = node_id,
            .lineage_id = "cafebabecafebabecafebabecafebabe",
            .max_ts_ns = orig_man.max_ts_ns,
            .segments = orig_man.segments,
        };
        const ojson = try other_man.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(ojson);
        try client.putObject(man_key, ojson);

        try testing.expectError(
            error.LineageMismatch,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "lineage-snap",
                .target_data_dir = dst_err_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-h4-bak",
                .replay_wal = true,
                .allow_legacy_lineage = true,
            }),
        );
    }

    // 4. Both backup and manifest lineage-less (`""` + `""`) remains allowed by default!
    {
        const legacy_man = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = orig_man.database_epoch,
            .node_id = node_id,
            .lineage_id = "",
            .max_ts_ns = orig_man.max_ts_ns,
            .segments = orig_man.segments,
        };
        const ljson = try legacy_man.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(ljson);
        try client.putObject(man_key, ljson);

        const rsum = try BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "legacy-snap",
            .target_data_dir = dst_ok_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-h4-bak",
            .replay_wal = true,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 2), rsum.recovered_max_seq);
    }
}

test "replayArchivedWalForPitr reloads manifest ONCE on segment NotFound and fails closed if still missing" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/i3_pitr_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/i3_pitr_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_ok_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/i3_pitr_dst_ok", .{&tmp.sub_path});
    defer testing.allocator.free(dst_ok_dir);
    const dst_err_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/i3_pitr_dst_err", .{&tmp.sub_path});
    defer testing.allocator.free(dst_err_dir);

    const bucket = "zdb-i3-pitr";
    var local_client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, bucket);
    defer local_client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_795_000_000_000_000_000);
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 64 * 1024, // Keep writes in active segment 1 so v2 supersedes v1!
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    };

    var base_epoch: u64 = 0;
    const node_id = "node-i3-retry";
    var stale_man_json: []u8 = &.{};
    defer if (stale_man_json.len > 0) testing.allocator.free(stale_man_json);
    var fresh_man_json: []u8 = &.{};
    defer if (fresh_man_json.len > 0) testing.allocator.free(fresh_man_json);
    var v1_key: []u8 = &.{};
    defer if (v1_key.len > 0) testing.allocator.free(v1_key);

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        base_epoch = lsm.manifest.database_epoch;

        var arch = try wal_archiver_mod.WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &local_client, base_epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
            .superseded_grace_ns = 0,
        });
        defer arch.deinit();

        _ = try lsm.applyBatch(&.{.{ .key = "k0", .value = "base" }}, &.{}, true);
        const bsum = try BackupManager.backupToStoreWithOptions(testing.allocator, &lsm, &local_client, "i3-snap", .{
            .node_id = node_id,
        });
        defer bsum.deinit(testing.allocator);

        // Archive v1 of segment 1 and capture its stale manifest JSON + v1_key
        sim_clock.advanceNs(5 * std.time.ns_per_s);
        _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
        _ = try arch.archiveOnce();

        const man_key = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, node_id);
        defer testing.allocator.free(man_key);
        stale_man_json = try local_client.getObject(testing.allocator, man_key);
        const man1 = try wal_archiver_mod.WalArchiveManifest.decodeJson(testing.allocator, stale_man_json);
        defer man1.deinit(testing.allocator);
        v1_key = try testing.allocator.dupe(u8, man1.segments[0].object_key);

        // Grow segment 1 and archive v2 -> v1_key is deleted, manifest now points to v2_key!
        sim_clock.advanceNs(5 * std.time.ns_per_s);
        _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = "v2-fresh" }}, &.{}, true);
        _ = try arch.archiveOnce();
        try testing.expect((try local_client.headObject(v1_key)) == null);
        fresh_man_json = try local_client.getObject(testing.allocator, man_key);
    }

    const man_rel = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, node_id);
    defer testing.allocator.free(man_rel);

    const MockServer = struct {
        io: std.Io,
        allocator: Allocator,
        local_client: *const ObjectStoreClient,
        bucket_prefix: []const u8,
        man_key: []const u8,
        first_manifest: []const u8,
        second_manifest: []const u8,
        manifest_gets: std.atomic.Value(usize) = .init(0),
        stop: std.atomic.Value(bool) = .init(false),
        net_server: std.Io.net.Server,

        fn serve(self: *@This()) void {
            var fds = [_]std.posix.pollfd{.{
                .fd = self.net_server.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            while (!self.stop.load(.acquire)) {
                const ready = std.posix.poll(&fds, 20) catch break;
                if (ready == 0) continue;
                if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;
                const stream = self.net_server.accept(self.io) catch continue;
                defer stream.close(self.io);

                var req_buf: [4096]u8 = undefined;
                var total: usize = 0;
                while (total < req_buf.len) {
                    var iov = [_][]u8{req_buf[total..]};
                    const n = stream.read(self.io, &iov) catch break;
                    if (n == 0) break;
                    total += n;
                    if (std.mem.find(u8, req_buf[0..total], "\r\n\r\n") != null) break;
                }
                const line_end = std.mem.find(u8, req_buf[0..total], "\r\n") orelse continue;
                var toks = std.mem.splitScalar(u8, req_buf[0..line_end], ' ');
                _ = toks.next() orelse continue;
                const path = toks.next() orelse continue;
                if (!std.mem.startsWith(u8, path, self.bucket_prefix)) {
                    writeSimpleResp(self.io, stream, 404, "NotFound");
                    continue;
                }
                const key = path[self.bucket_prefix.len..];
                if (std.mem.eql(u8, key, self.man_key)) {
                    const count = self.manifest_gets.fetchAdd(1, .acq_rel);
                    const body = if (count == 0) self.first_manifest else self.second_manifest;
                    writeSimpleResp(self.io, stream, 200, body);
                    continue;
                }
                if (self.local_client.getObject(self.allocator, key)) |data| {
                    defer self.allocator.free(data);
                    writeSimpleResp(self.io, stream, 200, data);
                } else |_| {
                    writeSimpleResp(self.io, stream, 404, "NotFound");
                }
            }
        }

        fn writeSimpleResp(io_ctx: std.Io, stream: std.Io.net.Stream, status: u16, body: []const u8) void {
            var hdr_buf: [256]u8 = undefined;
            const reason = if (status == 200) "OK" else "Not Found";
            const hdr = std.fmt.bufPrint(
                &hdr_buf,
                "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                .{ status, reason, body.len },
            ) catch return;
            var wbuf: [4096]u8 = undefined;
            var w = stream.writer(io_ctx, &wbuf);
            w.interface.writeAll(hdr) catch return;
            if (body.len > 0) {
                w.interface.writeAll(body) catch return;
            }
            w.interface.flush() catch return;
        }
    };

    const bucket_prefix = try std.fmt.allocPrint(testing.allocator, "/{s}/", .{bucket});
    defer testing.allocator.free(bucket_prefix);

    // Case 1: First manifest is stale (points to deleted v1_key -> 404); single manifest reload
    // fetches fresh_man_json (v2_key -> 200) and PITR restore succeeds cleanly!
    {
        const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        const net_srv = try addr.listen(testing.io, .{ .reuse_address = true });
        const port = net_srv.socket.address.getPort();
        var mock = MockServer{
            .io = testing.io,
            .allocator = testing.allocator,
            .local_client = &local_client,
            .bucket_prefix = bucket_prefix,
            .man_key = man_rel,
            .first_manifest = stale_man_json,
            .second_manifest = fresh_man_json,
            .net_server = net_srv,
        };
        defer mock.net_server.deinit(testing.io);
        const srv_thread = try std.Thread.spawn(.{}, MockServer.serve, .{&mock});
        defer {
            mock.stop.store(true, .release);
            srv_thread.join();
        }

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);

        const rsum = try BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "i3-snap",
            .target_data_dir = dst_ok_dir,
            .archive_endpoint = endpoint,
            .archive_bucket = bucket,
            .replay_wal = true,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 2), mock.manifest_gets.load(.acquire));
        try testing.expectEqual(@as(u64, 3), rsum.recovered_max_seq);

        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_ok_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        const got2 = (try lsm.get("k2", null)).?;
        defer testing.allocator.free(got2);
        try testing.expectEqualStrings("v2-fresh", got2);
    }

    // Case 2: Refreshed manifest STILL points to missing v1_key -> retries manifest reload ONCE
    // (total 2 manifest GETs) and fails closed with BackupIntegrityMismatch!
    {
        const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        const net_srv = try addr.listen(testing.io, .{ .reuse_address = true });
        const port = net_srv.socket.address.getPort();
        var mock = MockServer{
            .io = testing.io,
            .allocator = testing.allocator,
            .local_client = &local_client,
            .bucket_prefix = bucket_prefix,
            .man_key = man_rel,
            .first_manifest = stale_man_json,
            .second_manifest = stale_man_json,
            .net_server = net_srv,
        };
        defer mock.net_server.deinit(testing.io);
        const srv_thread = try std.Thread.spawn(.{}, MockServer.serve, .{&mock});
        defer {
            mock.stop.store(true, .release);
            srv_thread.join();
        }

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);

        try testing.expectError(
            error.BackupIntegrityMismatch,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "i3-snap",
                .target_data_dir = dst_err_dir,
                .archive_endpoint = endpoint,
                .archive_bucket = bucket,
                .replay_wal = true,
            }),
        );
        try testing.expectEqual(@as(usize, 2), mock.manifest_gets.load(.acquire));
    }
}

test "pitr: replayArchivedWalForPitr re-validates target_time_ns horizon on refreshed manifest" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_horizon_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_horizon_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_err_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_horizon_dst_err", .{&tmp.sub_path});
    defer testing.allocator.free(dst_err_dir);

    const bucket = "zdb-pitr-horizon";
    var local_client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, bucket);
    defer local_client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_796_000_000_000_000_000);
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 64 * 1024,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    };

    var base_epoch: u64 = 0;
    const node_id = "node-pitr-horizon";
    var t1_ns: i64 = 0;
    var t2_ns: i64 = 0;
    var first_man_json: []u8 = &.{};
    defer if (first_man_json.len > 0) testing.allocator.free(first_man_json);
    var regressed_man_json: []u8 = &.{};
    defer if (regressed_man_json.len > 0) testing.allocator.free(regressed_man_json);
    var empty_seg_man_json: []u8 = &.{};
    defer if (empty_seg_man_json.len > 0) testing.allocator.free(empty_seg_man_json);

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        base_epoch = lsm.manifest.database_epoch;

        var arch = try wal_archiver_mod.WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &local_client, base_epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
            .superseded_grace_ns = 0,
        });
        defer arch.deinit();

        _ = try lsm.applyBatch(&.{.{ .key = "k0", .value = "base" }}, &.{}, true);
        const bsum = try BackupManager.backupToStoreWithOptions(testing.allocator, &lsm, &local_client, "pitr-horizon-snap", .{
            .node_id = node_id,
        });
        defer bsum.deinit(testing.allocator);

        // Archive v1 of segment 1 at t1
        sim_clock.advanceNs(5 * std.time.ns_per_s);
        t1_ns = sim_clock.current_ns;
        _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
        _ = try arch.archiveOnce();

        const man_key = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, node_id);
        defer testing.allocator.free(man_key);
        const v1_raw = try local_client.getObject(testing.allocator, man_key);
        defer testing.allocator.free(v1_raw);
        const man1 = try wal_archiver_mod.WalArchiveManifest.decodeJson(testing.allocator, v1_raw);
        defer man1.deinit(testing.allocator);

        // Archive v2 of segment 1 at t2 -> deletes v1_key so initial manifest triggers NotFound reload!
        sim_clock.advanceNs(10 * std.time.ns_per_s);
        t2_ns = sim_clock.current_ns;
        _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = "v2" }}, &.{}, true);
        _ = try arch.archiveOnce();
        try testing.expect((try local_client.headObject(man1.segments[0].object_key)) == null);

        const v2_raw = try local_client.getObject(testing.allocator, man_key);
        defer testing.allocator.free(v2_raw);
        const man2 = try wal_archiver_mod.WalArchiveManifest.decodeJson(testing.allocator, v2_raw);
        defer man2.deinit(testing.allocator);

        // First manifest: points to deleted v1_key (forces reload), claims horizon >= t2_ns so initial check passes.
        var first_segs = try testing.allocator.dupe(wal_archiver_mod.WalSegmentMeta, man1.segments);
        defer testing.allocator.free(first_segs);
        first_segs[0].max_ts_ns = t2_ns;
        const first_man = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = man1.database_epoch,
            .node_id = man1.node_id,
            .lineage_id = man1.lineage_id,
            .max_ts_ns = t2_ns,
            .segments = first_segs,
        };
        first_man_json = try first_man.encodeJsonAlloc(testing.allocator);

        // Refreshed manifest #1: points to existing v2_key, but its horizon regressed below target_time_ns (t1_ns < t2_ns).
        var regressed_segs = try testing.allocator.dupe(wal_archiver_mod.WalSegmentMeta, man2.segments);
        defer testing.allocator.free(regressed_segs);
        regressed_segs[0].max_ts_ns = t1_ns;
        const regressed_man = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = man2.database_epoch,
            .node_id = man2.node_id,
            .lineage_id = man2.lineage_id,
            .max_ts_ns = t1_ns,
            .segments = regressed_segs,
        };
        regressed_man_json = try regressed_man.encodeJsonAlloc(testing.allocator);

        // Refreshed manifest #2: empty segment list (even with max_ts_ns >= t2_ns) MUST fail closed with TargetTimeNotReached!
        const empty_man = wal_archiver_mod.WalArchiveManifest{
            .database_epoch = man2.database_epoch,
            .node_id = man2.node_id,
            .lineage_id = man2.lineage_id,
            .max_ts_ns = t2_ns,
            .segments = &.{},
        };
        empty_seg_man_json = try empty_man.encodeJsonAlloc(testing.allocator);
    }

    const man_rel = try wal_archiver_mod.manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, node_id);
    defer testing.allocator.free(man_rel);

    const MockServer = struct {
        io: std.Io,
        allocator: Allocator,
        local_client: *const ObjectStoreClient,
        bucket_prefix: []const u8,
        man_key: []const u8,
        first_manifest: []const u8,
        second_manifest: []const u8,
        manifest_gets: std.atomic.Value(usize) = .init(0),
        stop: std.atomic.Value(bool) = .init(false),
        net_server: std.Io.net.Server,

        fn serve(self: *@This()) void {
            var fds = [_]std.posix.pollfd{.{
                .fd = self.net_server.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            while (!self.stop.load(.acquire)) {
                const ready = std.posix.poll(&fds, 20) catch break;
                if (ready == 0) continue;
                if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;
                const stream = self.net_server.accept(self.io) catch continue;
                defer stream.close(self.io);

                var req_buf: [4096]u8 = undefined;
                var total: usize = 0;
                while (total < req_buf.len) {
                    var iov = [_][]u8{req_buf[total..]};
                    const n = stream.read(self.io, &iov) catch break;
                    if (n == 0) break;
                    total += n;
                    if (std.mem.find(u8, req_buf[0..total], "\r\n\r\n") != null) break;
                }
                const line_end = std.mem.find(u8, req_buf[0..total], "\r\n") orelse continue;
                var toks = std.mem.splitScalar(u8, req_buf[0..line_end], ' ');
                _ = toks.next() orelse continue;
                const path = toks.next() orelse continue;
                if (!std.mem.startsWith(u8, path, self.bucket_prefix)) {
                    writeSimpleResp(self.io, stream, 404, "NotFound");
                    continue;
                }
                const key = path[self.bucket_prefix.len..];
                if (std.mem.eql(u8, key, self.man_key)) {
                    const count = self.manifest_gets.fetchAdd(1, .acq_rel);
                    const body = if (count == 0) self.first_manifest else self.second_manifest;
                    writeSimpleResp(self.io, stream, 200, body);
                    continue;
                }
                if (self.local_client.getObject(self.allocator, key)) |data| {
                    defer self.allocator.free(data);
                    writeSimpleResp(self.io, stream, 200, data);
                } else |_| {
                    writeSimpleResp(self.io, stream, 404, "NotFound");
                }
            }
        }

        fn writeSimpleResp(io_ctx: std.Io, stream: std.Io.net.Stream, status: u16, body: []const u8) void {
            var hdr_buf: [256]u8 = undefined;
            const reason = if (status == 200) "OK" else "Not Found";
            const hdr = std.fmt.bufPrint(
                &hdr_buf,
                "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
                .{ status, reason, body.len },
            ) catch return;
            var wbuf: [4096]u8 = undefined;
            var w = stream.writer(io_ctx, &wbuf);
            w.interface.writeAll(hdr) catch return;
            if (body.len > 0) {
                w.interface.writeAll(body) catch return;
            }
            w.interface.flush() catch return;
        }
    };

    const bucket_prefix = try std.fmt.allocPrint(testing.allocator, "/{s}/", .{bucket});
    defer testing.allocator.free(bucket_prefix);

    // Case 1: Refreshed manifest has max_ts_ns < target_time_ns -> MUST fail closed with TargetTimeNotReached!
    {
        const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        const net_srv = try addr.listen(testing.io, .{ .reuse_address = true });
        const port = net_srv.socket.address.getPort();
        var mock = MockServer{
            .io = testing.io,
            .allocator = testing.allocator,
            .local_client = &local_client,
            .bucket_prefix = bucket_prefix,
            .man_key = man_rel,
            .first_manifest = first_man_json,
            .second_manifest = regressed_man_json,
            .net_server = net_srv,
        };
        defer mock.net_server.deinit(testing.io);
        const srv_thread = try std.Thread.spawn(.{}, MockServer.serve, .{&mock});
        defer {
            mock.stop.store(true, .release);
            srv_thread.join();
        }

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);

        try testing.expectError(
            error.TargetTimeNotReached,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "pitr-horizon-snap",
                .target_data_dir = dst_err_dir,
                .archive_endpoint = endpoint,
                .archive_bucket = bucket,
                .target_time_ns = t2_ns,
            }),
        );
        try testing.expectEqual(@as(usize, 2), mock.manifest_gets.load(.acquire));
    }

    // Case 2: Refreshed manifest has empty segments -> MUST fail closed with TargetTimeNotReached!
    {
        const addr = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        const net_srv = try addr.listen(testing.io, .{ .reuse_address = true });
        const port = net_srv.socket.address.getPort();
        var mock = MockServer{
            .io = testing.io,
            .allocator = testing.allocator,
            .local_client = &local_client,
            .bucket_prefix = bucket_prefix,
            .man_key = man_rel,
            .first_manifest = first_man_json,
            .second_manifest = empty_seg_man_json,
            .net_server = net_srv,
        };
        defer mock.net_server.deinit(testing.io);
        const srv_thread = try std.Thread.spawn(.{}, MockServer.serve, .{&mock});
        defer {
            mock.stop.store(true, .release);
            srv_thread.join();
        }

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);

        try testing.expectError(
            error.TargetTimeNotReached,
            BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "pitr-horizon-snap",
                .target_data_dir = dst_err_dir,
                .archive_endpoint = endpoint,
                .archive_bucket = bucket,
                .target_time_ns = t2_ns,
            }),
        );
        try testing.expectEqual(@as(usize, 2), mock.manifest_gets.load(.acquire));
    }
}

fn createPopulatedTestDb(allocator: Allocator, io: std.Io, dir_path: []const u8, key: []const u8, val: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, dir_path);
    var dir = try cwd.openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var posix_io = io_mod.PosixStorageIO.init(allocator, io, dir);
    defer posix_io.deinit();
    var real_clock = io_mod.RealClock.init(io);
    var lsm = try LsmEngine.open(allocator, posix_io.storageIO(), real_clock.clock(), ".", .{});
    defer lsm.close();
    var wb = WriteBatch.init(allocator);
    defer wb.deinit();
    try wb.put(key, val);
    _ = try lsm.applyWriteBatch(&wb, true);
    try lsm.flush();
}

fn readKeyFromTestDb(allocator: Allocator, io: std.Io, dir_path: []const u8, key: []const u8) !?[]u8 {
    const cwd = std.Io.Dir.cwd();
    var dir = try cwd.openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var posix_io = io_mod.PosixStorageIO.init(allocator, io, dir);
    defer posix_io.deinit();
    var real_clock = io_mod.RealClock.init(io);
    var lsm = try LsmEngine.open(allocator, posix_io.storageIO(), real_clock.clock(), ".", .{});
    defer lsm.close();
    return try lsm.get(key, null);
}

fn findPrefixEntryAlloc(allocator: Allocator, io: std.Io, parent_path: []const u8, prefix: []const u8) !?[]u8 {
    const cwd = std.Io.Dir.cwd();
    var dir = try cwd.openDir(io, parent_path, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (std.mem.startsWith(u8, entry.name, prefix)) {
            return try std.fmt.allocPrint(allocator, "{s}/{s}", .{ parent_path, entry.name });
        }
    }
    return null;
}

test "restore durability fault injection exercises all 6 failure modes and preserves recoverability + .restore_prev" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const base_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/fi", .{&tmp.sub_path});
    defer testing.allocator.free(base_dir);
    try std.Io.Dir.cwd().createDirPath(testing.io, base_dir);

    // 1. existing_dir_rename_fail: original DB remains intact at target, no .restore_prev created
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c1", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.1", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.RestoreFaultInjected,
            commitStagedDirectoryInternal(testing.allocator, testing.io, stage, target, .existing_dir_rename_fail),
        );
        const got = (try readKeyFromTestDb(testing.allocator, testing.io, target, "k")).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings("orig-db", got);
        const prev_opt = try findPrefixEntryAlloc(testing.allocator, testing.io, case_dir, "target.restore_prev.");
        try testing.expectEqual(@as(?[]u8, null), prev_opt);
    }

    // 2. staging_promote_fail: rollback restores original DB at target and removes .restore_prev
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c2", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.2", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.RestoreFaultInjected,
            commitStagedDirectoryInternal(testing.allocator, testing.io, stage, target, .staging_promote_fail),
        );
        const got = (try readKeyFromTestDb(testing.allocator, testing.io, target, "k")).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings("orig-db", got);
        const prev_opt = try findPrefixEntryAlloc(testing.allocator, testing.io, case_dir, "target.restore_prev.");
        try testing.expectEqual(@as(?[]u8, null), prev_opt);
    }

    // 3. parent_dir_fsync_fail: new DB is at target AND .restore_prev survives with original DB!
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c3", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.3", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.DirSyncFailed,
            commitStagedDirectoryInternal(testing.allocator, testing.io, stage, target, .parent_dir_fsync_fail),
        );
        const got_new = (try readKeyFromTestDb(testing.allocator, testing.io, target, "k")).?;
        defer testing.allocator.free(got_new);
        try testing.expectEqualStrings("new-db", got_new);

        const prev_path = (try findPrefixEntryAlloc(testing.allocator, testing.io, case_dir, "target.restore_prev.")).?;
        defer testing.allocator.free(prev_path);
        const got_prev = (try readKeyFromTestDb(testing.allocator, testing.io, prev_path, "k")).?;
        defer testing.allocator.free(got_prev);
        try testing.expectEqualStrings("orig-db", got_prev);
    }

    // 4. subdir_fsync_fail (SST/WAL dir fsync failure in replaceDirInPlaceInternal):
    //    new DB is in target AND target/.restore_prev.* survives with original DB!
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c4", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.4", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.DirSyncFailed,
            replaceDirInPlaceInternal(testing.allocator, testing.io, stage, target, .subdir_fsync_fail),
        );
        const got_new = (try readKeyFromTestDb(testing.allocator, testing.io, target, "k")).?;
        defer testing.allocator.free(got_new);
        try testing.expectEqualStrings("new-db", got_new);

        const prev_path = (try findPrefixEntryAlloc(testing.allocator, testing.io, target, ".restore_prev.")).?;
        defer testing.allocator.free(prev_path);
        const got_prev = (try readKeyFromTestDb(testing.allocator, testing.io, prev_path, "k")).?;
        defer testing.allocator.free(got_prev);
        try testing.expectEqualStrings("orig-db", got_prev);
    }

    // 5. partial_rollback_fail (both atomic rename path & in-place path):
    //    MUST return error.RestoreRollbackIncomplete AND preserve .restore_prev!
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c5a", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.5a", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.RestoreRollbackIncomplete,
            commitStagedDirectoryInternal(testing.allocator, testing.io, stage, target, .partial_rollback_fail),
        );
        const prev_path = (try findPrefixEntryAlloc(testing.allocator, testing.io, case_dir, "target.restore_prev.")).?;
        defer testing.allocator.free(prev_path);
        const got_prev = (try readKeyFromTestDb(testing.allocator, testing.io, prev_path, "k")).?;
        defer testing.allocator.free(got_prev);
        try testing.expectEqualStrings("orig-db", got_prev);

        const got_stage = (try readKeyFromTestDb(testing.allocator, testing.io, stage, "k")).?;
        defer testing.allocator.free(got_stage);
        try testing.expectEqualStrings("new-db", got_stage);
    }
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c5b", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.5b", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.RestoreRollbackIncomplete,
            replaceDirInPlaceInternal(testing.allocator, testing.io, stage, target, .partial_rollback_fail),
        );
        const prev_path = (try findPrefixEntryAlloc(testing.allocator, testing.io, target, ".restore_prev.")).?;
        defer testing.allocator.free(prev_path);
        const got_prev = (try readKeyFromTestDb(testing.allocator, testing.io, prev_path, "k")).?;
        defer testing.allocator.free(got_prev);
        try testing.expectEqualStrings("orig-db", got_prev);
    }

    // 6. in_place_promote_interrupt: in-place restoration interrupted after moving >=1 staged entry
    //    rolls back completely to original DB and cleans up .restore_prev + .restore_staging
    {
        const case_dir = try std.fmt.allocPrint(testing.allocator, "{s}/c6", .{base_dir});
        defer testing.allocator.free(case_dir);
        const target = try std.fmt.allocPrint(testing.allocator, "{s}/target", .{case_dir});
        defer testing.allocator.free(target);
        const stage = try std.fmt.allocPrint(testing.allocator, "{s}/target.restore_staging.6", .{case_dir});
        defer testing.allocator.free(stage);
        try createPopulatedTestDb(testing.allocator, testing.io, target, "k", "orig-db");
        try createPopulatedTestDb(testing.allocator, testing.io, stage, "k", "new-db");

        try testing.expectError(
            error.RestoreFaultInjected,
            replaceDirInPlaceInternal(testing.allocator, testing.io, stage, target, .in_place_promote_interrupt),
        );
        const got = (try readKeyFromTestDb(testing.allocator, testing.io, target, "k")).?;
        defer testing.allocator.free(got);
        try testing.expectEqualStrings("orig-db", got);
        const prev_opt = try findPrefixEntryAlloc(testing.allocator, testing.io, target, ".restore_prev.");
        try testing.expectEqual(@as(?[]u8, null), prev_opt);
        const stage_opt = try findPrefixEntryAlloc(testing.allocator, testing.io, target, ".restore_staging.");
        try testing.expectEqual(@as(?[]u8, null), stage_opt);
    }
}
