const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const obj_mod = @import("local_object_store.zig");

const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const wal_mod = storage.wal;
const Crc32c = wal_mod.Crc32c;
const ObjectStoreClient = obj_mod.ObjectStoreClient;

pub const max_wal_manifest_bytes: usize = 8 * 1024 * 1024;
pub const max_wal_archive_segment_bytes: usize = 64 * 1024 * 1024;

pub const WalArchiveError = error{
    CorruptWalArchive,
    CorruptWalSegment,
    InvalidWalManifest,
    OutOfMemory,
};

/// Monotonic sequence-range to archive-observation timestamp mapping for sub-segment PITR precision.
pub const SeqTimestampSpan = struct {
    min_seq: u64,
    max_seq: u64,
    ts_ns: i64,
};

/// Metadata recorded in `wal/<epoch>/wal_manifest.json` for each archived WAL segment.
pub const WalSegmentMeta = struct {
    segment_id: u64,
    min_seq: u64,
    max_seq: u64,
    min_ts_ns: i64,
    max_ts_ns: i64,
    crc32c: u32,
    byte_len: u64,
    sealed: bool = false,
    spans: []SeqTimestampSpan = &.{},

    pub fn deinit(self: WalSegmentMeta, allocator: Allocator) void {
        if (self.spans.len > 0) allocator.free(self.spans);
    }

    pub fn clone(self: WalSegmentMeta, allocator: Allocator) Allocator.Error!WalSegmentMeta {
        const spans_dup = if (self.spans.len > 0) try allocator.dupe(SeqTimestampSpan, self.spans) else &[_]SeqTimestampSpan{};
        return .{
            .segment_id = self.segment_id,
            .min_seq = self.min_seq,
            .max_seq = self.max_seq,
            .min_ts_ns = self.min_ts_ns,
            .max_ts_ns = self.max_ts_ns,
            .crc32c = self.crc32c,
            .byte_len = self.byte_len,
            .sealed = self.sealed,
            .spans = spans_dup,
        };
    }

    /// Resolves the observed archive timestamp (ns) for a WAL frame `seq` within this segment.
    pub fn timestampForSeq(self: WalSegmentMeta, seq: u64) i64 {
        if (self.spans.len == 0) return self.max_ts_ns;
        for (self.spans) |sp| {
            if (seq >= sp.min_seq and seq <= sp.max_seq) return sp.ts_ns;
        }
        if (seq < self.spans[0].min_seq) return self.min_ts_ns;
        return self.max_ts_ns;
    }
};

/// Epoch-scoped CRC32C-verified WAL archive manifest (`wal/<epoch>/wal_manifest.json`).
pub const WalArchiveManifest = struct {
    database_epoch: u64,
    manifest_crc32c: u32 = 0,
    segments: []WalSegmentMeta,

    pub fn deinit(self: WalArchiveManifest, allocator: Allocator) void {
        for (self.segments) |seg| seg.deinit(allocator);
        allocator.free(self.segments);
    }

    pub fn encodeJsonAlloc(self: *const WalArchiveManifest, allocator: Allocator) Allocator.Error![]u8 {
        const segments_json = try encodeSegmentsArrayJson(allocator, self.segments);
        defer allocator.free(segments_json);
        const crc = Crc32c.hash(segments_json);
        return std.fmt.allocPrint(
            allocator,
            "{{\"version\":1,\"database_epoch\":{d},\"manifest_crc32c\":{d},\"segments\":{s}}}",
            .{ self.database_epoch, crc, segments_json },
        );
    }

    pub fn decodeJson(allocator: Allocator, raw: []const u8) !WalArchiveManifest {
        if (raw.len == 0 or raw.len > max_wal_manifest_bytes) return error.InvalidWalManifest;

        const JsonSpan = struct {
            min_seq: u64,
            max_seq: u64,
            ts_ns: i64,
        };
        const JsonSegment = struct {
            segment_id: u64,
            min_seq: u64,
            max_seq: u64,
            min_ts_ns: i64,
            max_ts_ns: i64,
            crc32c: u32,
            byte_len: u64,
            sealed: bool = false,
            spans: ?[]const JsonSpan = null,
        };
        const JsonDoc = struct {
            version: u32,
            database_epoch: u64,
            manifest_crc32c: u32,
            segments: []const JsonSegment,
        };

        var parsed = std.json.parseFromSlice(JsonDoc, allocator, raw, .{
            .ignore_unknown_fields = true,
        }) catch return error.InvalidWalManifest;
        defer parsed.deinit();

        const doc = parsed.value;
        if (doc.version != 1) return error.InvalidWalManifest;

        const segs = try allocator.alloc(WalSegmentMeta, doc.segments.len);
        var init_count: usize = 0;
        errdefer {
            for (segs[0..init_count]) |s| s.deinit(allocator);
            allocator.free(segs);
        }

        for (doc.segments, 0..) |js, i| {
            const spans: []SeqTimestampSpan = if (js.spans) |jspans| blk: {
                if (jspans.len == 0) break :blk &.{};
                const out_sp = try allocator.alloc(SeqTimestampSpan, jspans.len);
                for (jspans, 0..) |sp, si| {
                    out_sp[si] = .{
                        .min_seq = sp.min_seq,
                        .max_seq = sp.max_seq,
                        .ts_ns = sp.ts_ns,
                    };
                }
                break :blk out_sp;
            } else &.{};

            segs[i] = .{
                .segment_id = js.segment_id,
                .min_seq = js.min_seq,
                .max_seq = js.max_seq,
                .min_ts_ns = js.min_ts_ns,
                .max_ts_ns = js.max_ts_ns,
                .crc32c = js.crc32c,
                .byte_len = js.byte_len,
                .sealed = js.sealed,
                .spans = spans,
            };
            init_count += 1;
        }

        // Verify manifest CRC32C over canonical segments encoding
        const canonical_segs = try encodeSegmentsArrayJson(allocator, segs);
        defer allocator.free(canonical_segs);
        if (Crc32c.hash(canonical_segs) != doc.manifest_crc32c) {
            return error.CorruptWalArchive;
        }

        return .{
            .database_epoch = doc.database_epoch,
            .manifest_crc32c = doc.manifest_crc32c,
            .segments = segs,
        };
    }
};

fn encodeSegmentsArrayJson(allocator: Allocator, segments: []const WalSegmentMeta) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, '[');
    for (segments, 0..) |seg, i| {
        if (i > 0) try buf.append(allocator, ',');
        const head = try std.fmt.allocPrint(
            allocator,
            "{{\"segment_id\":{d},\"min_seq\":{d},\"max_seq\":{d},\"min_ts_ns\":{d},\"max_ts_ns\":{d},\"crc32c\":{d},\"byte_len\":{d},\"sealed\":{s},\"spans\":[",
            .{
                seg.segment_id,
                seg.min_seq,
                seg.max_seq,
                seg.min_ts_ns,
                seg.max_ts_ns,
                seg.crc32c,
                seg.byte_len,
                if (seg.sealed) "true" else "false",
            },
        );
        defer allocator.free(head);
        try buf.appendSlice(allocator, head);
        for (seg.spans, 0..) |sp, si| {
            if (si > 0) try buf.append(allocator, ',');
            const sp_str = try std.fmt.allocPrint(
                allocator,
                "{{\"min_seq\":{d},\"max_seq\":{d},\"ts_ns\":{d}}}",
                .{ sp.min_seq, sp.max_seq, sp.ts_ns },
            );
            defer allocator.free(sp_str);
            try buf.appendSlice(allocator, sp_str);
        }
        try buf.appendSlice(allocator, "]}");
    }
    try buf.append(allocator, ']');
    return buf.toOwnedSlice(allocator);
}

pub fn segmentObjectKeyAlloc(allocator: Allocator, epoch: u64, segment_id: u64) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "wal/{d}/{d}.wal", .{ epoch, segment_id });
}

pub fn manifestObjectKeyAlloc(allocator: Allocator, epoch: u64) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "wal/{d}/wal_manifest.json", .{epoch});
}

pub const ScannedWalInfo = struct {
    segment_id: u64,
    valid_end_offset: usize,
    frame_count: usize,
    min_seq: u64,
    max_seq: u64,
};

/// Validates a WAL segment byte slice, checking the 16-byte WAL header and every frame's CRC32C.
/// - When `allow_torn_tail == true` (active live WAL segment): stops cleanly at an incomplete/torn tail
///   so only complete CRC-verified frames `[0..valid_end_offset]` are archived.
/// - When `allow_torn_tail == false` (sealed segment or archived segment verification): rejects any
///   truncation or CRC32C mismatch with `error.CorruptWalSegment`.
pub fn scanValidWalPrefix(raw: []const u8, expected_seg_id: ?u64, allow_torn_tail: bool) WalArchiveError!ScannedWalInfo {
    if (raw.len < wal_mod.wal_header_bytes) {
        if (allow_torn_tail) {
            return .{
                .segment_id = expected_seg_id orelse 0,
                .valid_end_offset = 0,
                .frame_count = 0,
                .min_seq = 0,
                .max_seq = 0,
            };
        }
        return error.CorruptWalSegment;
    }
    if (!std.mem.eql(u8, raw[0..8], &wal_mod.wal_magic)) {
        return error.CorruptWalSegment;
    }
    const hdr_seg_id = std.mem.readInt(u64, raw[8..16], .little);
    if (expected_seg_id) |exp| {
        if (hdr_seg_id != exp) return error.CorruptWalSegment;
    }

    var offset: usize = @intCast(wal_mod.wal_header_bytes);
    var frame_count: usize = 0;
    var min_seq: u64 = 0;
    var max_seq: u64 = 0;

    while (offset < raw.len) {
        if (raw.len - offset < wal_mod.frame_header_bytes) {
            if (allow_torn_tail) break;
            return error.CorruptWalSegment;
        }
        const raw_len = std.mem.readInt(u32, raw[offset..][0..4], .little);
        const payload_len: usize = @intCast(raw_len & ~wal_mod.frame_flag_synced);
        const expected_crc = std.mem.readInt(u32, raw[offset + 4 ..][0..4], .little);
        const seq = std.mem.readInt(u64, raw[offset + 8 ..][0..8], .little);

        if (payload_len > wal_mod.default_max_frame_bytes or
            offset + wal_mod.frame_header_bytes + payload_len > raw.len)
        {
            if (allow_torn_tail) break;
            return error.CorruptWalSegment;
        }

        const payload = raw[offset + wal_mod.frame_header_bytes .. offset + wal_mod.frame_header_bytes + payload_len];
        var hasher = Crc32c.init();
        hasher.update(raw[offset..][0..4]);
        hasher.update(raw[offset + 8 ..][0..8]);
        hasher.update(payload);
        if (hasher.final() != expected_crc) {
            if (allow_torn_tail) break;
            return error.CorruptWalSegment;
        }

        if (frame_count == 0 or seq < min_seq) min_seq = seq;
        if (seq > max_seq) max_seq = seq;
        frame_count += 1;
        offset += wal_mod.frame_header_bytes + payload_len;
    }

    return .{
        .segment_id = hdr_seg_id,
        .valid_end_offset = offset,
        .frame_count = frame_count,
        .min_seq = min_seq,
        .max_seq = max_seq,
    };
}

pub const WalArchiveStats = struct {
    segments_scanned: usize = 0,
    segments_uploaded: usize = 0,
    bytes_uploaded: u64 = 0,
    max_archived_seq: u64 = 0,
};

const ArchivedSegmentState = struct {
    segment_id: u64,
    min_seq: u64,
    max_seq: u64,
    min_ts_ns: i64,
    max_ts_ns: i64,
    crc32c: u32,
    byte_len: u64,
    sealed: bool,
    spans: std.ArrayList(SeqTimestampSpan) = .empty,

    fn deinit(self: *ArchivedSegmentState, allocator: Allocator) void {
        self.spans.deinit(allocator);
    }

    fn toMeta(self: *const ArchivedSegmentState) WalSegmentMeta {
        return .{
            .segment_id = self.segment_id,
            .min_seq = self.min_seq,
            .max_seq = self.max_seq,
            .min_ts_ns = self.min_ts_ns,
            .max_ts_ns = self.max_ts_ns,
            .crc32c = self.crc32c,
            .byte_len = self.byte_len,
            .sealed = self.sealed,
            .spans = self.spans.items,
        };
    }
};

/// Continuous incremental WAL archiver watching `{data_dir}/wal/wal_*.log` and uploading
/// CRC32C-verified WAL prefixes to `wal/<epoch>/<segment_id>.wal` alongside `wal/<epoch>/wal_manifest.json`.
/// Opens live WAL segments strictly read-only and never modifies or truncates active WAL files.
pub const WalArchiver = struct {
    allocator: Allocator,
    io: std.Io,
    data_dir: []u8,
    client: *const ObjectStoreClient,
    database_epoch: u64,
    real_clock: io_mod.RealClock,
    clock_override: ?io_mod.Clock = null,

    mutex: std.Io.Mutex = .init,
    archived: std.AutoHashMapUnmanaged(u64, ArchivedSegmentState) = .empty,
    stop_requested: std.atomic.Value(bool) = .init(false),
    bg_thread: ?std.Thread = null,
    poll_interval_ms: u64 = 1000,

    pub fn init(
        allocator: Allocator,
        io: std.Io,
        data_dir: []const u8,
        client: *const ObjectStoreClient,
        database_epoch: u64,
        clock_override: ?io_mod.Clock,
    ) Allocator.Error!WalArchiver {
        return .{
            .allocator = allocator,
            .io = io,
            .data_dir = try allocator.dupe(u8, data_dir),
            .client = client,
            .database_epoch = database_epoch,
            .real_clock = io_mod.RealClock.init(io),
            .clock_override = clock_override,
        };
    }

    pub fn deinit(self: *WalArchiver) void {
        self.stopBackground();
        var it = self.archived.valueIterator();
        while (it.next()) |st| st.deinit(self.allocator);
        self.archived.deinit(self.allocator);
        self.allocator.free(self.data_dir);
    }

    pub fn startBackground(self: *WalArchiver, interval_ms: u64) !void {
        if (self.bg_thread != null) return;
        self.poll_interval_ms = @max(@as(u64, 10), interval_ms);
        self.stop_requested.store(false, .release);
        self.bg_thread = try std.Thread.spawn(.{}, backgroundLoop, .{self});
    }

    pub fn stopBackground(self: *WalArchiver) void {
        self.stop_requested.store(true, .release);
        if (self.bg_thread) |t| {
            t.join();
            self.bg_thread = null;
        }
    }

    pub fn setDatabaseEpoch(self: *WalArchiver, new_epoch: u64) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.database_epoch == new_epoch) return;
        var it = self.archived.valueIterator();
        while (it.next()) |st| st.deinit(self.allocator);
        self.archived.clearRetainingCapacity();
        self.database_epoch = new_epoch;
    }

    fn nowNs(self: *WalArchiver) i64 {
        if (self.clock_override) |clk| return clk.nowNs();
        return self.real_clock.clock().nowNs();
    }

    fn backgroundLoop(self: *WalArchiver) void {
        while (!self.stop_requested.load(.acquire)) {
            _ = self.archiveOnce() catch {};
            var remaining = self.poll_interval_ms;
            while (remaining > 0 and !self.stop_requested.load(.acquire)) {
                const step = @min(remaining, 50);
                self.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(step)), .awake) catch {};
                remaining -= step;
            }
        }
    }

    /// Scans `{data_dir}/wal/` read-only, archives any new or grown sealed/active WAL segments
    /// (complete CRC32C-verified frames only) to `wal/<epoch>/<segment_id>.wal`, and atomically
    /// updates `wal/<epoch>/wal_manifest.json`.
    pub fn archiveOnce(self: *WalArchiver) !WalArchiveStats {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var stats = WalArchiveStats{};
        const wal_dir_path = try std.fmt.allocPrint(self.allocator, "{s}/wal", .{self.data_dir});
        defer self.allocator.free(wal_dir_path);

        var wal_dir = std.Io.Dir.cwd().openDir(self.io, wal_dir_path, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => return stats,
            else => return err,
        };
        defer wal_dir.close(self.io);

        const LocalSeg = struct {
            id: u64,
            name: []u8,
        };
        var local_segs: std.ArrayList(LocalSeg) = .empty;
        defer {
            for (local_segs.items) |s| self.allocator.free(s.name);
            local_segs.deinit(self.allocator);
        }

        var it = wal_dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind == .directory) continue;
            if (parseWalSegmentFilename(entry.name)) |seg_id| {
                try local_segs.append(self.allocator, .{
                    .id = seg_id,
                    .name = try self.allocator.dupe(u8, entry.name),
                });
            }
        }
        if (local_segs.items.len == 0) return stats;

        std.mem.sort(LocalSeg, local_segs.items, {}, struct {
            fn lessThan(_: void, a: LocalSeg, b: LocalSeg) bool {
                return a.id < b.id;
            }
        }.lessThan);

        const highest_seg_id = local_segs.items[local_segs.items.len - 1].id;
        const now_ns = self.nowNs();
        var manifest_dirty = false;
        var bucket_ensured = false;

        for (local_segs.items) |seg| {
            stats.segments_scanned += 1;
            const is_active = (seg.id == highest_seg_id);
            const is_sealed = !is_active;

            const raw = readWalFileReadOnly(self.allocator, self.io, wal_dir, seg.name) catch |err| switch (err) {
                error.FileNotFound => continue, // Deleted by compaction concurrently
                else => return err,
            };
            defer self.allocator.free(raw);

            const scan = try scanValidWalPrefix(raw, seg.id, is_active);
            if (scan.frame_count == 0 or scan.valid_end_offset <= wal_mod.wal_header_bytes) {
                continue;
            }

            const valid_slice = raw[0..scan.valid_end_offset];
            const seg_crc = Crc32c.hash(valid_slice);

            if (self.archived.getPtr(seg.id)) |prev| {
                if (prev.byte_len == valid_slice.len and prev.crc32c == seg_crc and prev.sealed == is_sealed) {
                    if (prev.max_seq > stats.max_archived_seq) stats.max_archived_seq = prev.max_seq;
                    continue;
                }
            }

            if (!bucket_ensured) {
                try self.client.ensureBucket();
                bucket_ensured = true;
            }

            const obj_key = try segmentObjectKeyAlloc(self.allocator, self.database_epoch, seg.id);
            defer self.allocator.free(obj_key);
            try self.client.putObject(obj_key, valid_slice);

            const gop = try self.archived.getOrPut(self.allocator, seg.id);
            if (!gop.found_existing) {
                gop.value_ptr.* = .{
                    .segment_id = seg.id,
                    .min_seq = scan.min_seq,
                    .max_seq = scan.max_seq,
                    .min_ts_ns = now_ns,
                    .max_ts_ns = now_ns,
                    .crc32c = seg_crc,
                    .byte_len = valid_slice.len,
                    .sealed = is_sealed,
                };
                try gop.value_ptr.spans.append(self.allocator, .{
                    .min_seq = scan.min_seq,
                    .max_seq = scan.max_seq,
                    .ts_ns = now_ns,
                });
            } else {
                const st = gop.value_ptr;
                if (scan.max_seq > st.max_seq) {
                    const span_min = @max(scan.min_seq, st.max_seq + 1);
                    try st.spans.append(self.allocator, .{
                        .min_seq = span_min,
                        .max_seq = scan.max_seq,
                        .ts_ns = now_ns,
                    });
                    st.max_seq = scan.max_seq;
                    if (now_ns > st.max_ts_ns) st.max_ts_ns = now_ns;
                }
                if (scan.min_seq < st.min_seq) st.min_seq = scan.min_seq;
                st.crc32c = seg_crc;
                st.byte_len = valid_slice.len;
                st.sealed = is_sealed;
            }

            stats.segments_uploaded += 1;
            stats.bytes_uploaded += valid_slice.len;
            if (scan.max_seq > stats.max_archived_seq) stats.max_archived_seq = scan.max_seq;
            manifest_dirty = true;
        }

        if (manifest_dirty) {
            try self.uploadManifestLocked();
        }

        return stats;
    }

    fn uploadManifestLocked(self: *WalArchiver) !void {
        var metas: std.ArrayList(WalSegmentMeta) = .empty;
        defer metas.deinit(self.allocator);

        var vit = self.archived.valueIterator();
        while (vit.next()) |st| {
            try metas.append(self.allocator, st.toMeta());
        }
        std.mem.sort(WalSegmentMeta, metas.items, {}, struct {
            fn lessThan(_: void, a: WalSegmentMeta, b: WalSegmentMeta) bool {
                return a.segment_id < b.segment_id;
            }
        }.lessThan);

        const manifest = WalArchiveManifest{
            .database_epoch = self.database_epoch,
            .segments = metas.items,
        };
        const json_bytes = try manifest.encodeJsonAlloc(self.allocator);
        defer self.allocator.free(json_bytes);

        const man_key = try manifestObjectKeyAlloc(self.allocator, self.database_epoch);
        defer self.allocator.free(man_key);
        try self.client.putObject(man_key, json_bytes);
    }

    /// Downloads and CRC32C-verifies `wal/<epoch>/wal_manifest.json` from `client`.
    pub fn loadManifest(
        allocator: Allocator,
        client: *const ObjectStoreClient,
        database_epoch: u64,
    ) !WalArchiveManifest {
        const man_key = try manifestObjectKeyAlloc(allocator, database_epoch);
        defer allocator.free(man_key);
        const raw = try client.getObjectWithLimit(allocator, man_key, max_wal_manifest_bytes);
        defer allocator.free(raw);
        return WalArchiveManifest.decodeJson(allocator, raw);
    }
};

fn parseWalSegmentFilename(name: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, name, "wal_") or !std.mem.endsWith(u8, name, ".log")) return null;
    const inner = name[4 .. name.len - 4];
    if (inner.len == 0) return null;
    return std.fmt.parseInt(u64, inner, 10) catch null;
}

fn readWalFileReadOnly(allocator: Allocator, io: std.Io, dir: std.Io.Dir, name: []const u8) ![]u8 {
    const f = try dir.openFile(io, name, .{ .mode = .read_only });
    defer f.close(io);
    const sz = try f.length(io);
    if (sz > max_wal_archive_segment_bytes) return error.CorruptWalSegment;
    const buf = try allocator.alloc(u8, @intCast(sz));
    errdefer allocator.free(buf);
    if (buf.len > 0) {
        const n = try f.readPositionalAll(io, buf, 0);
        if (n < buf.len) {
            return allocator.realloc(buf, n);
        }
    }
    return buf;
}

test "WalArchiver continuous incremental WAL archiving and true PITR restore to target_seq and target_time_ns" {
    const testing = std.testing;
    const model = zdb_core.model;
    const partition = zdb_core.partition;
    const security = zdb_core.security;
    const backup_restore = @import("backup_restore.zig");

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_seq_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_dst_seq", .{&tmp.sub_path});
    defer testing.allocator.free(dst_seq_dir);
    const dst_time_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_dst_time", .{&tmp.sub_path});
    defer testing.allocator.free(dst_time_dir);
    const dst_bad_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/pitr_dst_bad", .{&tmp.sub_path});
    defer testing.allocator.free(dst_bad_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-pitr");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    // Small WAL segment size so post-backup writes span multiple WAL segments!
    const lsm_cfg = storage.LsmConfig{
        .wal_segment_bytes = 384,
        .max_memtable_bytes = 64 * 1024,
    };

    var base_epoch: u64 = 0;
    var seq_t1: u64 = 0;
    var ts_t1: i64 = 0;
    var ts_t2: i64 = 0;

    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, sim_clock.clock());
        defer pe.deinit();

        base_epoch = lsm.manifest.database_epoch;

        // T0: seed base record p1 = "v1" and take base snapshot backup
        const doc_v1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "val", .value = .{ .string = "v1" } },
        });
        defer doc_v1.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-base",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/p1"),
            .payload = doc_v1,
        }, null)).deinit(testing.allocator);

        const bsum = try backup_restore.BackupManager.backupToStore(testing.allocator, &lsm, &client, "base-snap");
        defer bsum.deinit(testing.allocator);

        var archiver = try WalArchiver.init(testing.allocator, testing.io, src_dir, &client, base_epoch, sim_clock.clock());
        defer archiver.deinit();

        // T1: update p1 -> "v2" and create p2 (incremental active WAL archive!)
        sim_clock.advanceNs(10 * std.time.ns_per_s);
        ts_t1 = sim_clock.clock().nowNs();
        const doc_v2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "val", .value = .{ .string = "v2" } },
        });
        defer doc_v2.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-t1-a",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/p1"),
            .payload = doc_v2,
        }, null)).deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-t1-b",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/p2"),
            .payload = doc_v2,
        }, null)).deinit(testing.allocator);
        seq_t1 = lsm.next_seq - 1;

        const a1 = try archiver.archiveOnce();
        try testing.expect(a1.segments_uploaded >= 1);
        try testing.expectEqual(seq_t1, a1.max_archived_seq);

        // T2: write p3 and p4 with larger payload to force WAL rotation across multiple segments!
        sim_clock.advanceNs(10 * std.time.ns_per_s);
        ts_t2 = sim_clock.clock().nowNs();
        const pad_str = "PITR-PAYLOAD-DATA-PADDING-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789";
        const doc_p3 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "val", .value = .{ .string = "v3" } },
            .{ .key = "pad", .value = .{ .string = pad_str } },
        });
        defer doc_p3.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-t2-a",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/p3"),
            .payload = doc_p3,
        }, null)).deinit(testing.allocator);
        const doc_p4 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "val", .value = .{ .string = "v4" } },
            .{ .key = "pad", .value = .{ .string = pad_str } },
        });
        defer doc_p4.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-t2-b",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/p4"),
            .payload = doc_p4,
        }, null)).deinit(testing.allocator);
        try testing.expect(lsm.wal.active_segment_id >= 2);

        const a2 = try archiver.archiveOnce();
        try testing.expect(a2.segments_uploaded >= 1);

        // T3: accidental destructive delete of p1 + unwanted p5 (should be excluded by PITR to T1/T2!)
        sim_clock.advanceNs(10 * std.time.ns_per_s);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-t3-del-p1",
            .op = .delete,
            .path = try model.Path.parse("/orgs/acme/items/p1"),
        }, null)).deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m-t3-p5",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/p5"),
            .payload = doc_p4,
        }, null)).deinit(testing.allocator);

        const a3 = try archiver.archiveOnce();
        try testing.expect(a3.segments_uploaded >= 1);

        // Idempotent repeat call uploads 0 segments when nothing changed
        const a4 = try archiver.archiveOnce();
        try testing.expectEqual(@as(usize, 0), a4.segments_uploaded);
    }

    // Verify wal_manifest.json roundtrips and validates CRC32C
    {
        const man = try WalArchiver.loadManifest(testing.allocator, &client, base_epoch);
        defer man.deinit(testing.allocator);
        try testing.expectEqual(base_epoch, man.database_epoch);
        try testing.expect(man.segments.len >= 2);
        for (man.segments) |seg| {
            try testing.expect(seg.byte_len > wal_mod.wal_header_bytes);
            try testing.expect(seg.min_seq > 0 and seg.max_seq >= seg.min_seq);
            try testing.expect(seg.min_ts_ns >= ts_t1);
        }
    }

    // 1. PITR restore to `target_seq = seq_t1` -> p1="v2", p2="v2"; p3/p4/p5 MUST NOT exist!
    {
        const rsum = try backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "base-snap",
            .target_data_dir = dst_seq_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-pitr",
            .target_seq = seq_t1,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(base_epoch + 1, rsum.new_epoch);
        try testing.expect(rsum.wal_frames_replayed >= 2);
        try testing.expectEqual(seq_t1, rsum.recovered_max_seq);

        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_seq_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dh);
        defer posix.deinit();
        var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, sim_clock.clock());
        defer pe.deinit();

        const v_p1 = try pe.get(try model.Path.parse("/orgs/acme/items/p1/val"), null, null);
        defer v_p1.deinit(testing.allocator);
        try testing.expectEqualStrings("v2", v_p1.string);

        const v_p2 = try pe.get(try model.Path.parse("/orgs/acme/items/p2/val"), null, null);
        defer v_p2.deinit(testing.allocator);
        try testing.expectEqualStrings("v2", v_p2.string);

        try testing.expectEqual(model.Value.absent, try pe.get(try model.Path.parse("/orgs/acme/items/p3/val"), null, null));
        try testing.expectEqual(model.Value.absent, try pe.get(try model.Path.parse("/orgs/acme/items/p5/val"), null, null));
    }

    // 2. PITR restore to `target_time_ns = ts_t2` -> p1="v2", p2="v2", p3="v3", p4="v4"; T3 delete & p5 excluded!
    {
        const rsum = try backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "base-snap",
            .target_data_dir = dst_time_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-pitr",
            .target_time_ns = ts_t2,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expectEqual(base_epoch + 1, rsum.new_epoch);
        try testing.expect(rsum.wal_segments_replayed >= 2);
        try testing.expect(rsum.wal_frames_replayed >= 4);

        var dh = try std.Io.Dir.cwd().openDir(testing.io, dst_time_dir, .{ .iterate = true });
        defer dh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dh);
        defer posix.deinit();
        var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", lsm_cfg);
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, sim_clock.clock());
        defer pe.deinit();

        const v_p1 = try pe.get(try model.Path.parse("/orgs/acme/items/p1/val"), null, null);
        defer v_p1.deinit(testing.allocator);
        try testing.expectEqualStrings("v2", v_p1.string);

        const v_p3 = try pe.get(try model.Path.parse("/orgs/acme/items/p3/val"), null, null);
        defer v_p3.deinit(testing.allocator);
        try testing.expectEqualStrings("v3", v_p3.string);

        const v_p4 = try pe.get(try model.Path.parse("/orgs/acme/items/p4/val"), null, null);
        defer v_p4.deinit(testing.allocator);
        try testing.expectEqualStrings("v4", v_p4.string);

        // Accidental T3 delete of p1 and T3 write of p5 MUST NOT be present!
        try testing.expectEqual(model.Value.absent, try pe.get(try model.Path.parse("/orgs/acme/items/p5/val"), null, null));
    }

    // 3. Corrupt archived WAL segment -> PITR rejects with BackupIntegrityMismatch!
    {
        const man = try WalArchiver.loadManifest(testing.allocator, &client, base_epoch);
        defer man.deinit(testing.allocator);
        const seg_key = try segmentObjectKeyAlloc(testing.allocator, base_epoch, man.segments[man.segments.len - 1].segment_id);
        defer testing.allocator.free(seg_key);
        const bad_bytes = try client.getObject(testing.allocator, seg_key);
        defer testing.allocator.free(bad_bytes);
        bad_bytes[bad_bytes.len - 1] ^= 0xFF;
        try client.putObject(seg_key, bad_bytes);

        try testing.expectError(
            error.BackupIntegrityMismatch,
            backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "base-snap",
                .target_data_dir = dst_bad_dir,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-pitr",
                .replay_wal = true,
            }),
        );
    }
}
