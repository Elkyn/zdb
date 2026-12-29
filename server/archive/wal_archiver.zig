const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const obj_mod = @import("local_object_store.zig");
const logger = @import("../logger.zig");

const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const wal_mod = storage.wal;
const Crc32c = wal_mod.Crc32c;
const ObjectStoreClient = obj_mod.ObjectStoreClient;

pub const max_wal_manifest_bytes: usize = 8 * 1024 * 1024;
pub const max_wal_archive_segment_bytes: usize = 64 * 1024 * 1024;
pub const default_node_id: []const u8 = "node-1";
pub const wal_lineage_filename: []const u8 = "wal_lineage.id";
pub const wal_lineage_hex_len: usize = 32;

pub const WalArchiveError = error{
    CorruptWalArchive,
    CorruptWalSegment,
    InvalidWalManifest,
    InvalidWalSignature,
    InvalidNodeId,
    LineageMismatch,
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
    sha256: ?[32]u8 = null,
    byte_len: u64,
    sealed: bool = false,
    spans: []SeqTimestampSpan = &.{},
    object_key: []const u8 = "",
    owned_object_key: ?[]u8 = null,

    pub fn deinit(self: WalSegmentMeta, allocator: Allocator) void {
        if (self.spans.len > 0) allocator.free(self.spans);
        if (self.owned_object_key) |k| allocator.free(k);
    }

    pub fn clone(self: WalSegmentMeta, allocator: Allocator) Allocator.Error!WalSegmentMeta {
        const spans_dup = if (self.spans.len > 0) try allocator.dupe(SeqTimestampSpan, self.spans) else &[_]SeqTimestampSpan{};
        errdefer if (spans_dup.len > 0) allocator.free(spans_dup);
        const key_dup: ?[]u8 = if (self.object_key.len > 0) try allocator.dupe(u8, self.object_key) else null;
        return .{
            .segment_id = self.segment_id,
            .min_seq = self.min_seq,
            .max_seq = self.max_seq,
            .min_ts_ns = self.min_ts_ns,
            .max_ts_ns = self.max_ts_ns,
            .crc32c = self.crc32c,
            .sha256 = self.sha256,
            .byte_len = self.byte_len,
            .sealed = self.sealed,
            .spans = spans_dup,
            .object_key = key_dup orelse "",
            .owned_object_key = key_dup,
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

/// Epoch- and node-scoped CRC32C-verified WAL archive manifest (`wal/<epoch>/<node_id>/wal_manifest.json`).
pub const WalArchiveManifest = struct {
    database_epoch: u64,
    manifest_crc32c: u32 = 0,
    segments: []WalSegmentMeta,
    used_legacy_layout: bool = false,
    node_id: []const u8 = "",
    lineage_id: []const u8 = "",
    max_ts_ns: i64 = 0,
    owned_node_id: ?[]u8 = null,
    owned_lineage_id: ?[]u8 = null,

    pub fn deinit(self: WalArchiveManifest, allocator: Allocator) void {
        for (self.segments) |seg| seg.deinit(allocator);
        allocator.free(self.segments);
        if (self.owned_node_id) |s| allocator.free(s);
        if (self.owned_lineage_id) |s| allocator.free(s);
    }

    pub fn encodeJsonAlloc(self: *const WalArchiveManifest, allocator: Allocator) Allocator.Error![]u8 {
        return self.encodeJsonSignedAlloc(allocator, null);
    }

    pub fn encodeJsonSignedAlloc(
        self: *const WalArchiveManifest,
        allocator: Allocator,
        signing_key: ?[]const u8,
    ) Allocator.Error![]u8 {
        const segments_json = try encodeSegmentsArrayJson(allocator, self.segments);
        defer allocator.free(segments_json);
        const crc = Crc32c.hash(segments_json);

        var eff_max_ts: i64 = self.max_ts_ns;
        for (self.segments) |seg| {
            if (seg.max_ts_ns > eff_max_ts) eff_max_ts = seg.max_ts_ns;
        }

        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        try buf.print(allocator, "{{\"version\":1,\"database_epoch\":{d},\"node_id\":", .{self.database_epoch});
        try appendJsonQuoted(&buf, allocator, self.node_id);
        try buf.appendSlice(allocator, ",\"lineage_id\":");
        try appendJsonQuoted(&buf, allocator, self.lineage_id);
        try buf.print(
            allocator,
            ",\"max_ts_ns\":{d},\"manifest_crc32c\":{d},\"segments\":{s}",
            .{ eff_max_ts, crc, segments_json },
        );
        if (signing_key) |key| {
            if (key.len > 0) {
                const mac = computeWalManifestHmac(
                    key,
                    self.database_epoch,
                    self.node_id,
                    self.lineage_id,
                    eff_max_ts,
                    segments_json,
                );
                const mac_hex = std.fmt.bytesToHex(mac, .lower);
                try buf.print(allocator, ",\"manifest_hmac_sha256\":\"{s}\"", .{&mac_hex});
            }
        }
        try buf.append(allocator, '}');
        return buf.toOwnedSlice(allocator);
    }

    pub fn decodeJson(allocator: Allocator, raw: []const u8) !WalArchiveManifest {
        return decodeJsonVerified(allocator, raw, null);
    }

    pub fn decodeJsonVerified(allocator: Allocator, raw: []const u8, signing_key: ?[]const u8) !WalArchiveManifest {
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
            sha256: ?[]const u8 = null,
            byte_len: u64,
            sealed: bool = false,
            spans: ?[]const JsonSpan = null,
            object_key: ?[]const u8 = null,
        };
        const JsonDoc = struct {
            version: u32,
            database_epoch: u64,
            manifest_crc32c: u32,
            manifest_hmac_sha256: ?[]const u8 = null,
            node_id: ?[]const u8 = null,
            lineage_id: ?[]const u8 = null,
            max_ts_ns: ?i64 = null,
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

        var eff_max_ts: i64 = doc.max_ts_ns orelse 0;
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
            errdefer if (spans.len > 0) allocator.free(spans);

            const owned_obj_key: ?[]u8 = if (js.object_key) |ok| blk: {
                if (ok.len == 0) break :blk null;
                if (!isSafeWalObjectKey(ok)) return error.InvalidWalManifest;
                break :blk try allocator.dupe(u8, ok);
            } else null;
            errdefer if (owned_obj_key) |k| allocator.free(k);

            const parsed_sha: ?[32]u8 = if (js.sha256) |hex_str| blk: {
                if (hex_str.len == 0) break :blk null;
                break :blk parseHex32(hex_str) orelse return error.InvalidWalManifest;
            } else null;

            segs[i] = .{
                .segment_id = js.segment_id,
                .min_seq = js.min_seq,
                .max_seq = js.max_seq,
                .min_ts_ns = js.min_ts_ns,
                .max_ts_ns = js.max_ts_ns,
                .crc32c = js.crc32c,
                .sha256 = parsed_sha,
                .byte_len = js.byte_len,
                .sealed = js.sealed,
                .spans = spans,
                .object_key = owned_obj_key orelse "",
                .owned_object_key = owned_obj_key,
            };
            init_count += 1;
            if (js.max_ts_ns > eff_max_ts) eff_max_ts = js.max_ts_ns;
        }

        // Verify manifest CRC32C over canonical segments encoding
        const canonical_segs = try encodeSegmentsArrayJson(allocator, segs);
        defer allocator.free(canonical_segs);
        if (Crc32c.hash(canonical_segs) != doc.manifest_crc32c) {
            return error.CorruptWalArchive;
        }

        const node_id_slice: []const u8 = doc.node_id orelse "";
        const lineage_id_slice: []const u8 = doc.lineage_id orelse "";

        // When signing_key is configured, strictly verify HMAC-SHA256 and refuse unsigned manifests or segments.
        if (signing_key) |key| {
            if (key.len > 0) {
                const got_hex = doc.manifest_hmac_sha256 orelse return error.InvalidWalSignature;
                const got_mac = parseHex32(got_hex) orelse return error.InvalidWalSignature;
                const expected_mac = computeWalManifestHmac(
                    key,
                    doc.database_epoch,
                    node_id_slice,
                    lineage_id_slice,
                    eff_max_ts,
                    canonical_segs,
                );
                if (!std.crypto.timing_safe.eql([32]u8, got_mac, expected_mac)) {
                    return error.InvalidWalSignature;
                }
                for (segs) |seg| {
                    if (seg.sha256 == null) return error.InvalidWalSignature;
                }
            }
        }

        const owned_node: ?[]u8 = if (node_id_slice.len > 0) try allocator.dupe(u8, node_id_slice) else null;
        errdefer if (owned_node) |s| allocator.free(s);

        const owned_lineage: ?[]u8 = if (lineage_id_slice.len > 0) try allocator.dupe(u8, lineage_id_slice) else null;
        errdefer if (owned_lineage) |s| allocator.free(s);

        return .{
            .database_epoch = doc.database_epoch,
            .manifest_crc32c = doc.manifest_crc32c,
            .segments = segs,
            .node_id = owned_node orelse "",
            .lineage_id = owned_lineage orelse "",
            .max_ts_ns = eff_max_ts,
            .owned_node_id = owned_node,
            .owned_lineage_id = owned_lineage,
        };
    }
};

fn computeWalManifestHmac(
    key: []const u8,
    database_epoch: u64,
    node_id: []const u8,
    lineage_id: []const u8,
    max_ts_ns: i64,
    canonical_segments_json: []const u8,
) [32]u8 {
    var h = std.crypto.auth.hmac.sha2.HmacSha256.init(key);
    h.update("ZDB-WAL-MANIFEST-V1");
    var buf8: [8]u8 = undefined;
    var buf4: [4]u8 = undefined;
    std.mem.writeInt(u64, &buf8, database_epoch, .little);
    h.update(&buf8);
    std.mem.writeInt(u32, &buf4, @intCast(node_id.len), .little);
    h.update(&buf4);
    h.update(node_id);
    std.mem.writeInt(u32, &buf4, @intCast(lineage_id.len), .little);
    h.update(&buf4);
    h.update(lineage_id);
    std.mem.writeInt(i64, &buf8, max_ts_ns, .little);
    h.update(&buf8);
    std.mem.writeInt(u32, &buf4, @intCast(canonical_segments_json.len), .little);
    h.update(&buf4);
    h.update(canonical_segments_json);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn parseHex32(hex: []const u8) ?[32]u8 {
    if (hex.len != 64) return null;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

fn appendJsonQuoted(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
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
        try buf.append(allocator, ']');
        if (seg.object_key.len > 0) {
            try buf.appendSlice(allocator, ",\"object_key\":");
            try appendJsonQuoted(&buf, allocator, seg.object_key);
        }
        if (seg.sha256) |digest| {
            const hex = std.fmt.bytesToHex(digest, .lower);
            try buf.print(allocator, ",\"sha256\":\"{s}\"", .{&hex});
        }
        try buf.append(allocator, '}');
    }
    try buf.append(allocator, ']');
    return buf.toOwnedSlice(allocator);
}

pub fn isSafeNodeId(node_id: []const u8) bool {
    if (node_id.len == 0 or node_id.len > 128) return false;
    if (std.mem.eql(u8, node_id, ".") or std.mem.eql(u8, node_id, "..")) return false;
    for (node_id) |c| {
        if (c == '/' or c == '\\' or c == 0 or c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

pub fn isSafeLineageId(lineage_id: []const u8) bool {
    if (lineage_id.len == 0 or lineage_id.len > 128) return false;
    for (lineage_id) |c| {
        if (c == '/' or c == '\\' or c == '"' or c == 0 or c <= 0x20 or c >= 0x7f) return false;
    }
    return true;
}

pub fn isSafeWalObjectKey(key: []const u8) bool {
    if (key.len <= 8 or key.len > 512) return false;
    if (!std.mem.startsWith(u8, key, "wal/") or !std.mem.endsWith(u8, key, ".wal")) return false;
    for (key) |c| {
        if (c == '\\' or c == 0 or c < 0x20 or c >= 0x7f) return false;
    }
    var it = std.mem.splitScalar(u8, key, '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

/// Reads `{data_dir}/wal_lineage.id` if present, returning `null` if missing.
pub fn readLineageIdOptional(allocator: Allocator, io: std.Io, data_dir: []const u8) !?[]u8 {
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ data_dir, wal_lineage_filename });
    defer allocator.free(path);
    const f = std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer f.close(io);
    var buf: [256]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    const trimmed = std.mem.trim(u8, buf[0..n], " \t\r\n");
    if (!isSafeLineageId(trimmed)) return null;
    return try allocator.dupe(u8, trimmed);
}

/// Loads the persistent 16-byte random hex archive lineage ID from `{data_dir}/wal_lineage.id`,
/// atomically creating and fsyncing it on first initialization if missing.
pub fn loadOrCreateLineageId(allocator: Allocator, io: std.Io, data_dir: []const u8) ![]u8 {
    if (try readLineageIdOptional(allocator, io, data_dir)) |existing| {
        return existing;
    }
    try std.Io.Dir.cwd().createDirPath(io, data_dir);
    var dir = try std.Io.Dir.cwd().openDir(io, data_dir, .{ .iterate = true });
    defer dir.close(io);

    var rand_bytes: [16]u8 = undefined;
    io.random(&rand_bytes);
    const hex = std.fmt.bytesToHex(rand_bytes, .lower);

    const tmp_name = wal_lineage_filename ++ ".tmp";
    {
        const f = try dir.createFile(io, tmp_name, .{ .read = true, .truncate = true });
        errdefer {
            f.close(io);
            dir.deleteFile(io, tmp_name) catch {};
        }
        try f.writePositionalAll(io, &hex, 0);
        try f.sync(io);
        f.close(io);
    }
    try dir.rename(tmp_name, dir, wal_lineage_filename, io);
    return try allocator.dupe(u8, &hex);
}

/// Reads `{data_dir}/wal_lineage.id` through a `StorageIO` interface, returning `null` if missing.
pub fn readLineageIdFromStorageIO(allocator: Allocator, sio: io_mod.StorageIO, data_dir: []const u8) !?[]u8 {
    const path = if (data_dir.len == 0 or std.mem.eql(u8, data_dir, "."))
        try allocator.dupe(u8, wal_lineage_filename)
    else
        try std.fmt.allocPrint(allocator, "{s}/{s}", .{ data_dir, wal_lineage_filename });
    defer allocator.free(path);

    const h = sio.open(path, .{ .read = true }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer sio.close(h);

    var buf: [256]u8 = undefined;
    const n = try sio.preadAll(h, &buf, 0);
    const trimmed = std.mem.trim(u8, buf[0..n], " \t\r\n");
    if (!isSafeLineageId(trimmed)) return null;
    return try allocator.dupe(u8, trimmed);
}

/// Legacy epoch-only WAL segment object key (`wal/<epoch>/<segment_id>.wal`).
pub fn segmentObjectKeyAlloc(allocator: Allocator, epoch: u64, segment_id: u64) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "wal/{d}/{d}.wal", .{ epoch, segment_id });
}

/// Legacy epoch-only WAL manifest object key (`wal/<epoch>/wal_manifest.json`).
pub fn manifestObjectKeyAlloc(allocator: Allocator, epoch: u64) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "wal/{d}/wal_manifest.json", .{epoch});
}

/// Node/lineage-scoped WAL segment object key (`wal/<epoch>/<node_id>/<segment_id>.wal`).
pub fn segmentObjectKeyForNodeAlloc(
    allocator: Allocator,
    epoch: u64,
    node_id: []const u8,
    segment_id: u64,
) Allocator.Error![]u8 {
    if (node_id.len == 0) return segmentObjectKeyAlloc(allocator, epoch, segment_id);
    return std.fmt.allocPrint(allocator, "wal/{d}/{s}/{d}.wal", .{ epoch, node_id, segment_id });
}

/// Immutable versioned WAL segment object key (`wal/<epoch>/<node_id>/<segment_id>_v<byte_len>_<crc32c_hex>.wal`).
pub fn versionedSegmentObjectKeyForNodeAlloc(
    allocator: Allocator,
    epoch: u64,
    node_id: []const u8,
    segment_id: u64,
    byte_len: u64,
    crc32c: u32,
) Allocator.Error![]u8 {
    if (node_id.len == 0) {
        return std.fmt.allocPrint(allocator, "wal/{d}/{d}_v{d}_{x:0>8}.wal", .{ epoch, segment_id, byte_len, crc32c });
    }
    return std.fmt.allocPrint(allocator, "wal/{d}/{s}/{d}_v{d}_{x:0>8}.wal", .{ epoch, node_id, segment_id, byte_len, crc32c });
}

/// Strictly validates that `key` matches the EXACT immutable versioned segment key owned by
/// `(epoch, node_id, seg_id, byte_len, crc32c)`:
/// `wal/<epoch>/<node_id>/<seg_id>_v<byte_len>_<crc32c_hex>.wal` (or without `<node_id>/` if empty).
/// Refuses unversioned `.wal` files and keys belonging to another epoch, node, segment, size, or CRC.
pub fn isOwnedVersionedSegmentKey(
    key: []const u8,
    epoch: u64,
    node_id: []const u8,
    seg_id: u64,
    byte_len: u64,
    crc32c: u32,
) bool {
    if (!isSafeWalObjectKey(key)) return false;
    if (node_id.len > 0 and !isSafeNodeId(node_id)) return false;
    var buf: [512]u8 = undefined;
    const expected = if (node_id.len == 0)
        std.fmt.bufPrint(&buf, "wal/{d}/{d}_v{d}_{x:0>8}.wal", .{ epoch, seg_id, byte_len, crc32c }) catch return false
    else
        std.fmt.bufPrint(&buf, "wal/{d}/{s}/{d}_v{d}_{x:0>8}.wal", .{ epoch, node_id, seg_id, byte_len, crc32c }) catch return false;
    return std.mem.eql(u8, key, expected);
}

/// Node/lineage-scoped WAL manifest object key (`wal/<epoch>/<node_id>/wal_manifest.json`).
pub fn manifestObjectKeyForNodeAlloc(
    allocator: Allocator,
    epoch: u64,
    node_id: []const u8,
) Allocator.Error![]u8 {
    if (node_id.len == 0) return manifestObjectKeyAlloc(allocator, epoch);
    return std.fmt.allocPrint(allocator, "wal/{d}/{s}/wal_manifest.json", .{ epoch, node_id });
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
    return scanValidWalPrefixBounded(raw, expected_seg_id, allow_torn_tail, null);
}

/// Validates a WAL segment byte slice, checking the 16-byte WAL header, every frame's CRC32C,
/// and optionally enforcing `seq <= max_seq_limit` (durable archive fence).
pub fn scanValidWalPrefixBounded(
    raw: []const u8,
    expected_seg_id: ?u64,
    allow_torn_tail: bool,
    max_seq_limit: ?u64,
) WalArchiveError!ScannedWalInfo {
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

        if (max_seq_limit) |limit| {
            if (seq > limit) {
                if (allow_torn_tail) break;
                return error.CorruptWalSegment;
            }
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
    sha256: ?[32]u8 = null,
    byte_len: u64,
    sealed: bool,
    spans: std.ArrayList(SeqTimestampSpan) = .empty,
    object_key: []u8 = &.{},

    fn deinit(self: *ArchivedSegmentState, allocator: Allocator) void {
        self.spans.deinit(allocator);
        if (self.object_key.len > 0) allocator.free(self.object_key);
    }

    fn clone(self: *const ArchivedSegmentState, allocator: Allocator) Allocator.Error!ArchivedSegmentState {
        var spans_copy: std.ArrayList(SeqTimestampSpan) = .empty;
        errdefer spans_copy.deinit(allocator);
        if (self.spans.items.len > 0) {
            try spans_copy.appendSlice(allocator, self.spans.items);
        }
        const key_copy: []u8 = if (self.object_key.len > 0) try allocator.dupe(u8, self.object_key) else &.{};
        return .{
            .segment_id = self.segment_id,
            .min_seq = self.min_seq,
            .max_seq = self.max_seq,
            .min_ts_ns = self.min_ts_ns,
            .max_ts_ns = self.max_ts_ns,
            .crc32c = self.crc32c,
            .sha256 = self.sha256,
            .byte_len = self.byte_len,
            .sealed = self.sealed,
            .spans = spans_copy,
            .object_key = key_copy,
        };
    }

    fn toMeta(self: *const ArchivedSegmentState) WalSegmentMeta {
        return .{
            .segment_id = self.segment_id,
            .min_seq = self.min_seq,
            .max_seq = self.max_seq,
            .min_ts_ns = self.min_ts_ns,
            .max_ts_ns = self.max_ts_ns,
            .crc32c = self.crc32c,
            .sha256 = self.sha256,
            .byte_len = self.byte_len,
            .sealed = self.sealed,
            .spans = self.spans.items,
            .object_key = self.object_key,
            .owned_object_key = null,
        };
    }
};

const PendingDelete = struct {
    object_key: []u8,
    superseded_at_ns: i64,
};

pub const SealedArchivedCallback = *const fn (ctx: ?*anyopaque, max_sealed_seg_id: u64) void;

pub const WalArchiverOptions = struct {
    node_id: []const u8 = default_node_id,
    clock_override: ?io_mod.Clock = null,
    lsm: ?*storage.LsmEngine = null,
    wal: ?*wal_mod.Wal = null,
    on_sealed_archived: ?SealedArchivedCallback = null,
    on_sealed_archived_ctx: ?*anyopaque = null,
    allow_legacy_lineage_adopt: bool = false,
    superseded_grace_ns: i64 = 60 * std.time.ns_per_s,
};

/// Continuous incremental WAL archiver watching `{data_dir}/wal/wal_*.log` and uploading
/// CRC32C-verified WAL prefixes to `wal/<epoch>/<node_id>/<segment_id>.wal` alongside
/// `wal/<epoch>/<node_id>/wal_manifest.json`.
/// Reloads any existing remote manifest on startup so restarts never drop archive history,
/// skips unchanged active segments, logs errors with `archive_errors_total`, and advances
/// `LsmEngine`'s WAL archival pin once sealed segments are durably archived.
pub const WalArchiver = struct {
    allocator: Allocator,
    io: std.Io,
    data_dir: []u8,
    node_id: []u8,
    lineage_id: []u8 = &.{},
    client: *const ObjectStoreClient,
    database_epoch: u64,
    real_clock: io_mod.RealClock,
    clock_override: ?io_mod.Clock = null,

    lsm: ?*storage.LsmEngine = null,
    wal: ?*wal_mod.Wal = null,
    on_sealed_archived: ?SealedArchivedCallback = null,
    on_sealed_archived_ctx: ?*anyopaque = null,
    allow_legacy_lineage_adopt: bool = false,
    superseded_grace_ns: i64 = 60 * std.time.ns_per_s,

    mutex: std.Io.Mutex = .init,
    /// Strictly PUBLISHED archived segments (updated ONLY after `wal_manifest.json` PUT succeeds!).
    archived: std.AutoHashMapUnmanaged(u64, ArchivedSegmentState) = .empty,
    /// Ownership-validated superseded versioned segment keys awaiting restore grace-window expiration.
    pending_deletes: std.ArrayList(PendingDelete) = .empty,
    manifest_loaded: bool = false,
    manifest_dirty: bool = false,
    archive_errors_total: std.atomic.Value(u64) = .init(0),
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
        return initWithOptions(allocator, io, data_dir, client, database_epoch, .{
            .clock_override = clock_override,
        });
    }

    pub fn initWithOptions(
        allocator: Allocator,
        io: std.Io,
        data_dir: []const u8,
        client: *const ObjectStoreClient,
        database_epoch: u64,
        opts: WalArchiverOptions,
    ) Allocator.Error!WalArchiver {
        const effective_node = if (isSafeNodeId(opts.node_id)) opts.node_id else default_node_id;
        const dir_dup = try allocator.dupe(u8, data_dir);
        errdefer allocator.free(dir_dup);
        const node_dup = try allocator.dupe(u8, effective_node);
        errdefer allocator.free(node_dup);

        // Best-effort load/create persistent `{data_dir}/wal_lineage.id` on init (ensured again in `archiveOnce`).
        const lineage_dup: []u8 = loadOrCreateLineageId(allocator, io, data_dir) catch &.{};
        errdefer if (lineage_dup.len > 0) allocator.free(lineage_dup);

        if (opts.lsm) |lsm_ptr| {
            lsm_ptr.enableWalArchivalPin(true);
        }

        return .{
            .allocator = allocator,
            .io = io,
            .data_dir = dir_dup,
            .node_id = node_dup,
            .lineage_id = lineage_dup,
            .client = client,
            .database_epoch = database_epoch,
            .real_clock = io_mod.RealClock.init(io),
            .clock_override = opts.clock_override,
            .lsm = opts.lsm,
            .wal = opts.wal,
            .on_sealed_archived = opts.on_sealed_archived,
            .on_sealed_archived_ctx = opts.on_sealed_archived_ctx,
            .allow_legacy_lineage_adopt = opts.allow_legacy_lineage_adopt,
            .superseded_grace_ns = opts.superseded_grace_ns,
        };
    }

    pub fn deinit(self: *WalArchiver) void {
        self.stopBackground();
        var it = self.archived.valueIterator();
        while (it.next()) |st| st.deinit(self.allocator);
        self.archived.deinit(self.allocator);
        for (self.pending_deletes.items) |pd| self.allocator.free(pd.object_key);
        self.pending_deletes.deinit(self.allocator);
        if (self.lineage_id.len > 0) self.allocator.free(self.lineage_id);
        self.allocator.free(self.node_id);
        self.allocator.free(self.data_dir);
    }

    pub fn lineageId(self: *const WalArchiver) []const u8 {
        return self.lineage_id;
    }

    pub fn isManifestDirty(self: *const WalArchiver) bool {
        return self.manifest_dirty;
    }

    pub fn setNodeId(self: *WalArchiver, node_id: []const u8) !void {
        if (!isSafeNodeId(node_id)) return error.InvalidNodeId;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (std.mem.eql(u8, self.node_id, node_id)) return;
        const dup = try self.allocator.dupe(u8, node_id);
        self.allocator.free(self.node_id);
        self.node_id = dup;
        var it = self.archived.valueIterator();
        while (it.next()) |st| st.deinit(self.allocator);
        self.archived.clearRetainingCapacity();
        self.manifest_loaded = false;
        self.manifest_dirty = false;
    }

    pub fn attachLsm(self: *WalArchiver, lsm: *storage.LsmEngine) void {
        self.mutex.lockUncancelable(self.io);
        self.lsm = lsm;
        self.mutex.unlock(self.io);
        lsm.enableWalArchivalPin(true);
    }

    pub fn attachWal(self: *WalArchiver, wal: *wal_mod.Wal) void {
        self.mutex.lockUncancelable(self.io);
        self.wal = wal;
        self.mutex.unlock(self.io);
    }

    fn currentDurableFenceLocked(self: *const WalArchiver) ?wal_mod.DurableArchiveFence {
        if (self.wal) |w| return w.durableArchiveFence();
        if (self.lsm) |l| return l.wal.durableArchiveFence();
        return null;
    }

    pub fn setSealedArchivedCallback(
        self: *WalArchiver,
        cb: ?SealedArchivedCallback,
        ctx: ?*anyopaque,
    ) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.on_sealed_archived = cb;
        self.on_sealed_archived_ctx = ctx;
    }

    pub fn archiveErrorsTotal(self: *const WalArchiver) u64 {
        return self.archive_errors_total.load(.acquire);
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
        self.manifest_loaded = false;
        self.manifest_dirty = false;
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

    fn ensureLineageIdLocked(self: *WalArchiver) !void {
        if (self.lineage_id.len > 0) return;
        self.lineage_id = try loadOrCreateLineageId(self.allocator, self.io, self.data_dir);
    }

    fn ensureRemoteManifestLoadedLocked(self: *WalArchiver) !void {
        if (self.manifest_loaded) return;

        const man_key = try manifestObjectKeyForNodeAlloc(self.allocator, self.database_epoch, self.node_id);
        defer self.allocator.free(man_key);

        const raw = self.client.getObjectWithLimit(self.allocator, man_key, max_wal_manifest_bytes) catch |err| switch (err) {
            error.NotFound => {
                self.manifest_loaded = true;
                return;
            },
            else => return err,
        };
        defer self.allocator.free(raw);

        const existing = try WalArchiveManifest.decodeJsonVerified(self.allocator, raw, self.client.signing_key);
        defer existing.deinit(self.allocator);

        if (existing.database_epoch != self.database_epoch) {
            return error.CorruptWalArchive;
        }
        if (existing.lineage_id.len > 0) {
            if (self.lineage_id.len == 0) {
                self.lineage_id = try self.allocator.dupe(u8, existing.lineage_id);
            } else if (!std.mem.eql(u8, self.lineage_id, existing.lineage_id)) {
                return error.LineageMismatch;
            }
        } else if (self.lineage_id.len > 0 and !self.allow_legacy_lineage_adopt) {
            // Fail closed: never silently adopt a lineage-less remote manifest into our lineage
            // unless the operator explicitly opted into legacy lineage adoption.
            return error.LineageMismatch;
        }

        for (existing.segments) |seg| {
            const gop = try self.archived.getOrPut(self.allocator, seg.segment_id);
            if (!gop.found_existing) {
                var spans_list: std.ArrayList(SeqTimestampSpan) = .empty;
                errdefer spans_list.deinit(self.allocator);
                if (seg.spans.len > 0) {
                    try spans_list.appendSlice(self.allocator, seg.spans);
                }
                const key_dup: []u8 = if (seg.object_key.len > 0)
                    try self.allocator.dupe(u8, seg.object_key)
                else
                    &.{};
                gop.value_ptr.* = .{
                    .segment_id = seg.segment_id,
                    .min_seq = seg.min_seq,
                    .max_seq = seg.max_seq,
                    .min_ts_ns = seg.min_ts_ns,
                    .max_ts_ns = seg.max_ts_ns,
                    .crc32c = seg.crc32c,
                    .sha256 = seg.sha256,
                    .byte_len = seg.byte_len,
                    .sealed = seg.sealed,
                    .spans = spans_list,
                    .object_key = key_dup,
                };
            }
        }
        self.manifest_loaded = true;
    }

    /// Scans `{data_dir}/wal/` read-only, reloads any existing remote manifest on first run,
    /// archives any new or grown sealed/active WAL segments (complete CRC32C-verified frames only)
    /// to `wal/<epoch>/<node_id>/<segment_id>.wal`, atomically updates
    /// `wal/<epoch>/<node_id>/wal_manifest.json`, and ONLY advances the WAL archival pin watermark
    /// and published state AFTER manifest publication succeeds.
    pub fn archiveOnce(self: *WalArchiver) !WalArchiveStats {
        return self.archiveOnceInner() catch |err| {
            _ = self.archive_errors_total.fetchAdd(1, .monotonic);
            logger.err(self.io, "wal_archiver", "WAL archival cycle failed", &.{
                logger.Field.str("node_id", self.node_id),
                logger.Field.uint("epoch", self.database_epoch),
                logger.Field.str("error", @errorName(err)),
            });
            return err;
        };
    }

    fn archiveOnceInner(self: *WalArchiver) !WalArchiveStats {
        var max_archived_sealed_seg_id: u64 = 0;
        var lsm_to_notify: ?*storage.LsmEngine = null;
        var cb_to_notify: ?SealedArchivedCallback = null;
        var cb_ctx: ?*anyopaque = null;
        var stats = WalArchiveStats{};
        var superseded_keys: std.ArrayList([]u8) = .empty;
        defer {
            for (superseded_keys.items) |k| self.allocator.free(k);
            superseded_keys.deinit(self.allocator);
        }
        var due_deletes: std.ArrayList([]u8) = .empty;
        defer {
            for (due_deletes.items) |k| self.allocator.free(k);
            due_deletes.deinit(self.allocator);
        }

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);

            // 1. Ensure persistent archive lineage ID and seed published state from remote manifest.
            try self.ensureLineageIdLocked();
            try self.ensureRemoteManifestLoadedLocked();

            // Sample the atomic durable archive fence before reading WAL files so
            // WalArchiver NEVER reads or uploads un-synced frames from the OS page cache.
            const fence_opt = self.currentDurableFenceLocked();

            const wal_dir_path = try std.fmt.allocPrint(self.allocator, "{s}/wal", .{self.data_dir});
            defer self.allocator.free(wal_dir_path);

            var wal_dir_opt: ?std.Io.Dir = std.Io.Dir.cwd().openDir(self.io, wal_dir_path, .{ .iterate = true }) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return err,
            };
            defer if (wal_dir_opt) |*d| d.close(self.io);

            if (wal_dir_opt) |wal_dir| {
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

                // Stage ALL segment mutations in `pending_updates` and NEVER mutate `self.archived`
                // (published state) until `putObject(manifest_key, ...)` succeeds!
                var pending_updates: std.AutoHashMapUnmanaged(u64, ArchivedSegmentState) = .empty;
                defer {
                    var pit = pending_updates.valueIterator();
                    while (pit.next()) |pst| pst.deinit(self.allocator);
                    pending_updates.deinit(self.allocator);
                }

                var bucket_ensured = false;

                if (local_segs.items.len > 0) {
                    std.mem.sort(LocalSeg, local_segs.items, {}, struct {
                        fn lessThan(_: void, a: LocalSeg, b: LocalSeg) bool {
                            return a.id < b.id;
                        }
                    }.lessThan);

                    const highest_seg_id = local_segs.items[local_segs.items.len - 1].id;
                    const now_ns = self.nowNs();

                    for (local_segs.items) |seg| {
                        if (fence_opt) |fence| {
                            if (seg.id > fence.segment_id) continue;
                        }
                        stats.segments_scanned += 1;
                        const is_active = if (fence_opt) |fence|
                            (seg.id == fence.segment_id)
                        else
                            (seg.id == highest_seg_id);
                        const is_sealed = !is_active;

                        const max_read_bytes: ?u64 = if (fence_opt) |fence|
                            (if (is_active) fence.byte_offset else null)
                        else
                            null;

                        const raw = readWalFileReadOnlyBounded(self.allocator, self.io, wal_dir, seg.name, max_read_bytes) catch |err| switch (err) {
                            error.FileNotFound => continue, // Deleted by compaction concurrently
                            else => return err,
                        };
                        defer self.allocator.free(raw);

                        const capped_raw: []const u8 = if (fence_opt) |fence|
                            (if (is_active) raw[0..@min(raw.len, @as(usize, @intCast(fence.byte_offset)))] else raw)
                        else
                            raw;
                        const max_seq_limit: ?u64 = if (fence_opt) |fence| fence.seq else null;

                        const scan = try scanValidWalPrefixBounded(capped_raw, seg.id, is_active, max_seq_limit);
                        if (scan.frame_count == 0 or scan.valid_end_offset <= wal_mod.wal_header_bytes) {
                            continue;
                        }

                        const valid_slice = capped_raw[0..scan.valid_end_offset];
                        const seg_crc = Crc32c.hash(valid_slice);
                        var seg_sha256: [32]u8 = undefined;
                        std.crypto.hash.sha2.Sha256.hash(valid_slice, &seg_sha256, .{});

                        // Check against strictly PUBLISHED state (`self.archived`).
                        if (self.archived.getPtr(seg.id)) |prev| {
                            const sha_matches = if (prev.sha256) |psha| std.mem.eql(u8, &psha, &seg_sha256) else false;
                            const content_unchanged = (prev.byte_len == valid_slice.len and
                                prev.max_seq == scan.max_seq and
                                prev.crc32c == seg_crc and
                                sha_matches);
                            if (content_unchanged) {
                                if (prev.max_seq > stats.max_archived_seq) stats.max_archived_seq = prev.max_seq;
                                if (prev.sealed == is_sealed) {
                                    continue;
                                }
                                // Segment transitioned active -> sealed with identical bytes: stage in `pending_updates` only!
                                if (!prev.sealed and is_sealed) {
                                    var staged = try prev.clone(self.allocator);
                                    errdefer staged.deinit(self.allocator);
                                    staged.sealed = true;
                                    try pending_updates.put(self.allocator, seg.id, staged);
                                    self.manifest_dirty = true;
                                    continue;
                                }
                            }
                        }

                        if (!bucket_ensured) {
                            try self.client.ensureBucket();
                            bucket_ensured = true;
                        }

                        const obj_key = try versionedSegmentObjectKeyForNodeAlloc(
                            self.allocator,
                            self.database_epoch,
                            self.node_id,
                            seg.id,
                            valid_slice.len,
                            seg_crc,
                        );
                        var key_owned = true;
                        errdefer if (key_owned) self.allocator.free(obj_key);
                        try self.client.putObject(obj_key, valid_slice);

                        var staged: ArchivedSegmentState = if (self.archived.getPtr(seg.id)) |prev| blk: {
                            var copy = try prev.clone(self.allocator);
                            errdefer copy.deinit(self.allocator);
                            if (scan.max_seq > copy.max_seq) {
                                const span_min = @max(scan.min_seq, copy.max_seq + 1);
                                try copy.spans.append(self.allocator, .{
                                    .min_seq = span_min,
                                    .max_seq = scan.max_seq,
                                    .ts_ns = now_ns,
                                });
                                copy.max_seq = scan.max_seq;
                                if (now_ns > copy.max_ts_ns) copy.max_ts_ns = now_ns;
                            }
                            if (scan.min_seq < copy.min_seq) copy.min_seq = scan.min_seq;
                            copy.crc32c = seg_crc;
                            copy.sha256 = seg_sha256;
                            copy.byte_len = valid_slice.len;
                            copy.sealed = is_sealed;
                            if (prev.object_key.len > 0 and
                                !std.mem.eql(u8, prev.object_key, obj_key) and
                                isOwnedVersionedSegmentKey(
                                    prev.object_key,
                                    self.database_epoch,
                                    self.node_id,
                                    prev.segment_id,
                                    prev.byte_len,
                                    prev.crc32c,
                                ))
                            {
                                const old_dup = try self.allocator.dupe(u8, prev.object_key);
                                errdefer self.allocator.free(old_dup);
                                try superseded_keys.append(self.allocator, old_dup);
                            }
                            if (copy.object_key.len > 0) self.allocator.free(copy.object_key);
                            copy.object_key = obj_key;
                            key_owned = false;
                            break :blk copy;
                        } else blk: {
                            var fresh = ArchivedSegmentState{
                                .segment_id = seg.id,
                                .min_seq = scan.min_seq,
                                .max_seq = scan.max_seq,
                                .min_ts_ns = now_ns,
                                .max_ts_ns = now_ns,
                                .crc32c = seg_crc,
                                .sha256 = seg_sha256,
                                .byte_len = valid_slice.len,
                                .sealed = is_sealed,
                                .object_key = obj_key,
                            };
                            key_owned = false;
                            errdefer fresh.deinit(self.allocator);
                            try fresh.spans.append(self.allocator, .{
                                .min_seq = scan.min_seq,
                                .max_seq = scan.max_seq,
                                .ts_ns = now_ns,
                            });
                            break :blk fresh;
                        };
                        errdefer staged.deinit(self.allocator);

                        try pending_updates.put(self.allocator, seg.id, staged);

                        stats.segments_uploaded += 1;
                        stats.bytes_uploaded += valid_slice.len;
                        if (scan.max_seq > stats.max_archived_seq) stats.max_archived_seq = scan.max_seq;
                        self.manifest_dirty = true;
                    }
                }

                if (self.manifest_dirty or pending_updates.count() > 0) {
                    self.manifest_dirty = true;
                    if (!bucket_ensured) {
                        try self.client.ensureBucket();
                    }
                    // Upload manifest from merged view (`self.archived` + `pending_updates`).
                    // If this fails, `self.archived` is untouched, `self.manifest_dirty` stays `true`,
                    // and `lsm.setArchivedWalSegment(...)` is NEVER advanced!
                    try self.uploadManifestWithPendingLocked(&pending_updates);

                    // Manifest PUT succeeded! Commit `pending_updates` into `self.archived` infallibly.
                    try self.archived.ensureUnusedCapacity(self.allocator, pending_updates.count());
                    if (superseded_keys.items.len > 0) {
                        try self.pending_deletes.ensureUnusedCapacity(self.allocator, superseded_keys.items.len);
                    }
                    var pit = pending_updates.iterator();
                    while (pit.next()) |entry| {
                        const seg_id = entry.key_ptr.*;
                        const new_st = entry.value_ptr.*;
                        if (self.archived.getPtr(seg_id)) |old_st| {
                            old_st.deinit(self.allocator);
                            old_st.* = new_st;
                        } else {
                            self.archived.putAssumeCapacity(seg_id, new_st);
                        }
                    }
                    // Ownership of every `ArchivedSegmentState` transferred to `self.archived`; clear map without freeing spans.
                    pending_updates.clearRetainingCapacity();
                    self.manifest_dirty = false;

                    // Enqueue validated owned superseded keys with the commit timestamp so in-flight
                    // restores have a grace window before deletion.
                    if (superseded_keys.items.len > 0) {
                        const superseded_at_ns = self.nowNs();
                        for (superseded_keys.items) |old_key| {
                            self.pending_deletes.appendAssumeCapacity(.{
                                .object_key = old_key,
                                .superseded_at_ns = superseded_at_ns,
                            });
                        }
                        superseded_keys.clearRetainingCapacity();
                    }
                }

                var vit = self.archived.valueIterator();
                while (vit.next()) |st| {
                    if (st.sealed and st.segment_id > max_archived_sealed_seg_id) {
                        max_archived_sealed_seg_id = st.segment_id;
                    }
                }
                lsm_to_notify = self.lsm;
                cb_to_notify = self.on_sealed_archived;
                cb_ctx = self.on_sealed_archived_ctx;
            }

            // Collect any superseded objects whose restore grace window has elapsed.
            if (self.pending_deletes.items.len > 0) {
                const drain_now_ns = self.nowNs();
                var due_count: usize = 0;
                for (self.pending_deletes.items) |pd| {
                    const elapsed_ns: i128 = @as(i128, drain_now_ns) - @as(i128, pd.superseded_at_ns);
                    if (self.superseded_grace_ns <= 0 or elapsed_ns >= @as(i128, self.superseded_grace_ns)) {
                        due_count += 1;
                    }
                }
                if (due_count > 0) {
                    try due_deletes.ensureUnusedCapacity(self.allocator, due_count);
                    var write_idx: usize = 0;
                    for (self.pending_deletes.items) |pd| {
                        const elapsed_ns: i128 = @as(i128, drain_now_ns) - @as(i128, pd.superseded_at_ns);
                        if (self.superseded_grace_ns <= 0 or elapsed_ns >= @as(i128, self.superseded_grace_ns)) {
                            due_deletes.appendAssumeCapacity(pd.object_key);
                        } else {
                            self.pending_deletes.items[write_idx] = pd;
                            write_idx += 1;
                        }
                    }
                    self.pending_deletes.shrinkRetainingCapacity(write_idx);
                }
            }
        }

        // Best-effort cleanup of grace-expired, ownership-validated superseded versioned segment objects
        // OUTSIDE `self.mutex`.
        for (due_deletes.items) |old_key| {
            self.client.deleteObject(old_key) catch {};
        }

        // Notify LSM archival pin / callback OUTSIDE `self.mutex` only AFTER manifest is durably uploaded.
        if (max_archived_sealed_seg_id > 0) {
            if (lsm_to_notify) |lsm_ptr| {
                lsm_ptr.setArchivedWalSegment(max_archived_sealed_seg_id);
            }
            if (cb_to_notify) |cb| {
                cb(cb_ctx, max_archived_sealed_seg_id);
            }
        }

        return stats;
    }

    fn uploadManifestWithPendingLocked(
        self: *WalArchiver,
        pending_updates: *const std.AutoHashMapUnmanaged(u64, ArchivedSegmentState),
    ) !void {
        var metas: std.ArrayList(WalSegmentMeta) = .empty;
        defer metas.deinit(self.allocator);

        var max_ts_ns: i64 = 0;

        var vit = self.archived.iterator();
        while (vit.next()) |entry| {
            if (pending_updates.contains(entry.key_ptr.*)) continue;
            const meta = entry.value_ptr.toMeta();
            if (meta.max_ts_ns > max_ts_ns) max_ts_ns = meta.max_ts_ns;
            try metas.append(self.allocator, meta);
        }
        var pit = pending_updates.valueIterator();
        while (pit.next()) |st| {
            const meta = st.toMeta();
            if (meta.max_ts_ns > max_ts_ns) max_ts_ns = meta.max_ts_ns;
            try metas.append(self.allocator, meta);
        }

        std.mem.sort(WalSegmentMeta, metas.items, {}, struct {
            fn lessThan(_: void, a: WalSegmentMeta, b: WalSegmentMeta) bool {
                return a.segment_id < b.segment_id;
            }
        }.lessThan);

        const manifest = WalArchiveManifest{
            .database_epoch = self.database_epoch,
            .node_id = self.node_id,
            .lineage_id = self.lineage_id,
            .max_ts_ns = max_ts_ns,
            .segments = metas.items,
        };
        const json_bytes = try manifest.encodeJsonSignedAlloc(self.allocator, self.client.signing_key);
        defer self.allocator.free(json_bytes);

        const man_key = try manifestObjectKeyForNodeAlloc(self.allocator, self.database_epoch, self.node_id);
        defer self.allocator.free(man_key);
        try self.client.putObject(man_key, json_bytes);
    }

    /// Downloads and CRC32C-verifies `wal/<epoch>/<node_id>/wal_manifest.json` from `client`,
    /// falling back to legacy `wal/<epoch>/wal_manifest.json` if the node-scoped manifest is absent.
    pub fn loadManifestForNode(
        allocator: Allocator,
        client: *const ObjectStoreClient,
        database_epoch: u64,
        node_id: []const u8,
    ) !WalArchiveManifest {
        if (node_id.len > 0) {
            if (!isSafeNodeId(node_id)) return error.InvalidNodeId;
            const node_key = try manifestObjectKeyForNodeAlloc(allocator, database_epoch, node_id);
            defer allocator.free(node_key);
            if (client.getObjectWithLimit(allocator, node_key, max_wal_manifest_bytes)) |raw| {
                defer allocator.free(raw);
                var man = try WalArchiveManifest.decodeJsonVerified(allocator, raw, client.signing_key);
                man.used_legacy_layout = false;
                return man;
            } else |err| switch (err) {
                error.NotFound => {}, // Fall back to legacy path below
                else => return err,
            }
        }

        const legacy_key = try manifestObjectKeyAlloc(allocator, database_epoch);
        defer allocator.free(legacy_key);
        const raw = try client.getObjectWithLimit(allocator, legacy_key, max_wal_manifest_bytes);
        defer allocator.free(raw);
        var man = try WalArchiveManifest.decodeJsonVerified(allocator, raw, client.signing_key);
        man.used_legacy_layout = true;
        return man;
    }

    /// Downloads and CRC32C-verifies the default node's WAL manifest (`node-1`), falling back to legacy layout.
    pub fn loadManifest(
        allocator: Allocator,
        client: *const ObjectStoreClient,
        database_epoch: u64,
    ) !WalArchiveManifest {
        return loadManifestForNode(allocator, client, database_epoch, default_node_id);
    }
};

fn parseWalSegmentFilename(name: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, name, "wal_") or !std.mem.endsWith(u8, name, ".log")) return null;
    const inner = name[4 .. name.len - 4];
    if (inner.len == 0) return null;
    return std.fmt.parseInt(u64, inner, 10) catch null;
}

fn readWalFileReadOnlyBounded(
    allocator: Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    name: []const u8,
    max_read_bytes: ?u64,
) ![]u8 {
    const f = try dir.openFile(io, name, .{ .mode = .read_only });
    defer f.close(io);
    const sz = try f.length(io);
    if (sz > max_wal_archive_segment_bytes) return error.CorruptWalSegment;
    const read_sz: u64 = if (max_read_bytes) |cap| @min(sz, cap) else sz;
    const buf = try allocator.alloc(u8, @intCast(read_sz));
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

        var archiver = try WalArchiver.init(testing.allocator, testing.io, src_dir, &client, base_epoch, sim_clock.clock());
        defer archiver.deinit();

        const bsum = try backup_restore.BackupManager.backupToStore(testing.allocator, &lsm, &client, "base-snap");
        defer bsum.deinit(testing.allocator);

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
        const last_seg = man.segments[man.segments.len - 1];
        const seg_key = if (last_seg.object_key.len > 0)
            try testing.allocator.dupe(u8, last_seg.object_key)
        else
            try segmentObjectKeyForNodeAlloc(testing.allocator, base_epoch, default_node_id, last_seg.segment_id);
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

test "WalArchiver reloads manifest on restart, namespaces by node_id, skips unchanged active segments, and advances LSM WAL pin" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c3_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/c3_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-c3");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer sh.close(testing.io);
    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
    defer posix.deinit();
    var sim_clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
        .wal_segment_bytes = 128,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    });
    defer lsm.close();

    const epoch = lsm.manifest.database_epoch;
    const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    const CbState = struct {
        last_sealed: u64 = 0,
        fn onSealed(ctx: ?*anyopaque, seg_id: u64) void {
            const st: *@This() = @ptrCast(@alignCast(ctx.?));
            st.last_sealed = seg_id;
        }
    };
    var cb_state = CbState{};

    // Phase 1: Archiver #1 attached to LSM with node_id="node-alpha"
    {
        var arch1 = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = "node-alpha",
            .clock_override = sim_clock.clock(),
            .lsm = &lsm,
            .on_sealed_archived = CbState.onSealed,
            .on_sealed_archived_ctx = &cb_state,
        });
        defer arch1.deinit();

        try testing.expect(lsm.isWalArchivalPinEnabled());

        // Write across multiple segments and flush -> sealed segments MUST remain pinned until arch1 runs!
        _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = pad }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = pad }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "k3", .value = pad }}, &.{}, true);
        try lsm.flush();
        try testing.expect(lsm.wal.activeSegmentId() >= 2);
        {
            const segs_before = try lsm.wal.listSegments(testing.allocator);
            defer wal_mod.Wal.freeSegments(testing.allocator, segs_before);
            try testing.expectEqual(@as(u64, 1), segs_before[0].id);
        }

        // Archive once: uploads segments under wal/<epoch>/node-alpha/ AND unpins sealed segments in LSM!
        const st1 = try arch1.archiveOnce();
        try testing.expect(st1.segments_uploaded >= 2);
        try testing.expect(cb_state.last_sealed >= 1);
        try testing.expectEqual(cb_state.last_sealed, lsm.archivedWalSegmentId());

        // Sealed segment 1 was automatically pruned from local disk after archival!
        {
            const segs_after = try lsm.wal.listSegments(testing.allocator);
            defer wal_mod.Wal.freeSegments(testing.allocator, segs_after);
            try testing.expect(segs_after[0].id > 1);
        }

        // Repeat archiveOnce with unchanged active segment -> 0 uploads!
        const st2 = try arch1.archiveOnce();
        try testing.expectEqual(@as(usize, 0), st2.segments_uploaded);
    }

    // Phase 2: Restart WalArchiver (new instance #2) after local segment 1 is already deleted!
    // Write new data into a higher segment, archive -> remote manifest MUST STILL retain segment 1!
    {
        var arch2 = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = "node-alpha",
            .clock_override = sim_clock.clock(),
            .lsm = &lsm,
        });
        defer arch2.deinit();

        sim_clock.advanceNs(5 * std.time.ns_per_s);
        _ = try lsm.applyBatch(&.{.{ .key = "k4", .value = pad }}, &.{}, true);
        _ = try lsm.applyBatch(&.{.{ .key = "k5", .value = pad }}, &.{}, true);

        const st3 = try arch2.archiveOnce();
        try testing.expect(st3.segments_uploaded >= 1);
        try testing.expectEqual(@as(u64, 0), arch2.archiveErrorsTotal());
    }

    // Verify node-alpha manifest still contains segment 1 AND the new higher segments!
    {
        const man = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, "node-alpha");
        defer man.deinit(testing.allocator);
        try testing.expect(!man.used_legacy_layout);
        try testing.expectEqual(@as(u64, 1), man.segments[0].segment_id);
        try testing.expect(man.segments.len >= 3);
        try testing.expectEqual(@as(u64, 5), man.segments[man.segments.len - 1].max_seq);

        // Node-beta has no manifest (strict namespace isolation!)
        try testing.expectError(
            error.NotFound,
            WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, "node-beta"),
        );
    }

    // Verify legacy fallback in loadManifestForNode when only legacy wal/<epoch>/wal_manifest.json exists
    {
        const legacy_man = WalArchiveManifest{
            .database_epoch = 99,
            .segments = &.{},
        };
        const legacy_json = try legacy_man.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(legacy_json);
        const legacy_key = try manifestObjectKeyAlloc(testing.allocator, 99);
        defer testing.allocator.free(legacy_key);
        try client.putObject(legacy_key, legacy_json);

        const loaded = try WalArchiver.loadManifestForNode(testing.allocator, &client, 99, "node-any");
        defer loaded.deinit(testing.allocator);
        try testing.expect(loaded.used_legacy_layout);
        try testing.expectEqual(@as(u64, 99), loaded.database_epoch);
    }

    // Verify observable error counter when remote manifest is corrupted
    {
        const bad_key = try manifestObjectKeyForNodeAlloc(testing.allocator, epoch, "node-corrupt");
        defer testing.allocator.free(bad_key);
        try client.putObject(bad_key, "{corrupt-json");

        var arch_bad = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = "node-corrupt",
        });
        defer arch_bad.deinit();
        try testing.expectError(error.InvalidWalManifest, arch_bad.archiveOnce());
        try testing.expectEqual(@as(u64, 1), arch_bad.archiveErrorsTotal());
    }
}

test "WalArchiver manifest upload failure keeps WAL archival pin unchanged and retries cleanly on next cycle" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f5_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f5_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-f5");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer sh.close(testing.io);
    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
    defer posix.deinit();
    var sim_clock = io_mod.SimClock.init(1_700_000_000_000_000_000);

    var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
        .wal_segment_bytes = 128,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    });
    defer lsm.close();

    const epoch = lsm.manifest.database_epoch;
    const node_id = "zdb-core-2";
    const pad = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
        .node_id = node_id,
        .clock_override = sim_clock.clock(),
        .lsm = &lsm,
    });
    defer arch.deinit();

    try testing.expectEqual(@as(usize, wal_lineage_hex_len), arch.lineageId().len);

    // Write across multiple WAL segments and flush so segment 1 is sealed & pinned
    _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = pad }}, &.{}, true);
    _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = pad }}, &.{}, true);
    _ = try lsm.applyBatch(&.{.{ .key = "k3", .value = pad }}, &.{}, true);
    try lsm.flush();
    try testing.expect(lsm.wal.activeSegmentId() >= 2);

    // Inject manifest upload failure by placing a directory at the atomic manifest temp path
    // (`wal/<epoch>/<node_id>/wal_manifest.json.tmp`) so segment PUTs succeed while manifest PUT fails!
    const blocker_dir = try std.fmt.allocPrint(
        testing.allocator,
        "{s}/zdb-f5/wal/{d}/{s}/wal_manifest.json.tmp",
        .{ arch_dir, epoch, node_id },
    );
    defer testing.allocator.free(blocker_dir);
    try std.Io.Dir.cwd().createDirPath(testing.io, blocker_dir);

    // Cycle 1: manifest PUT MUST fail; published state & LSM WAL archival pin MUST NOT advance!
    try testing.expectError(error.IsDir, arch.archiveOnce());
    try testing.expectEqual(@as(u64, 1), arch.archiveErrorsTotal());
    try testing.expect(arch.isManifestDirty());
    try testing.expectEqual(@as(u64, 0), lsm.archivedWalSegmentId());
    {
        const segs = try lsm.wal.listSegments(testing.allocator);
        defer wal_mod.Wal.freeSegments(testing.allocator, segs);
        try testing.expectEqual(@as(u64, 1), segs[0].id);
    }
    try testing.expectError(
        error.NotFound,
        WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id),
    );

    // Remove manifest failure blocker -> Cycle 2 MUST retry manifest publication cleanly and advance pin!
    try std.Io.Dir.cwd().deleteTree(testing.io, blocker_dir);

    const st2 = try arch.archiveOnce();
    try testing.expect(st2.segments_uploaded >= 2);
    try testing.expect(!arch.isManifestDirty());
    try testing.expect(lsm.archivedWalSegmentId() >= 1);
    {
        const segs = try lsm.wal.listSegments(testing.allocator);
        defer wal_mod.Wal.freeSegments(testing.allocator, segs);
        try testing.expect(segs[0].id > 1);
    }

    const man = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
    defer man.deinit(testing.allocator);
    try testing.expectEqualStrings(node_id, man.node_id);
    try testing.expectEqualStrings(arch.lineageId(), man.lineage_id);
    try testing.expect(man.max_ts_ns > 0);
    try testing.expectEqual(@as(u64, 1), man.segments[0].segment_id);
}

test "Immutable versioned segment objects stay intact when manifest PUT fails, and mismatched remote lineage fails closed" {
    const testing = std.testing;
    const backup_restore = @import("backup_restore.zig");
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_wal_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_wal_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const other_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_wal_other", .{&tmp.sub_path});
    defer testing.allocator.free(other_dir);
    const dst_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/g4_wal_dst", .{&tmp.sub_path});
    defer testing.allocator.free(dst_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-g4");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    try std.Io.Dir.cwd().createDirPath(testing.io, other_dir);
    var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer sh.close(testing.io);
    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
    defer posix.deinit();
    var sim_clock = io_mod.SimClock.init(1_760_000_000_000_000_000);

    var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
        .wal_segment_bytes = 64 * 1024, // Keep all writes in active segment 1 so segment 1 grows in-place!
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    });
    defer lsm.close();

    const epoch = lsm.manifest.database_epoch;
    const node_id = "node-g4";

    var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
        .node_id = node_id,
        .clock_override = sim_clock.clock(),
    });
    defer arch.deinit();

    // Base write + backup at T0
    _ = try lsm.applyBatch(&.{.{ .key = "k0", .value = "base" }}, &.{}, true);
    const bsum = try backup_restore.BackupManager.backupToStoreWithOptions(testing.allocator, &lsm, &client, "g4-base", .{
        .node_id = node_id,
    });
    defer bsum.deinit(testing.allocator);

    // T1: write k1 into active segment 1 and archive cleanly
    sim_clock.advanceNs(5 * std.time.ns_per_s);
    const seq_t1 = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
    const st1 = try arch.archiveOnce();
    try testing.expectEqual(@as(usize, 1), st1.segments_uploaded);

    const man_before = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
    defer man_before.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), man_before.segments.len);
    const old_obj_key = try testing.allocator.dupe(u8, man_before.segments[0].object_key);
    defer testing.allocator.free(old_obj_key);
    try testing.expect(std.mem.find(u8, old_obj_key, "_v") != null);

    // T2: grow active segment 1 with k2, then inject manifest PUT failure!
    sim_clock.advanceNs(5 * std.time.ns_per_s);
    _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = "v2-unmanifested" }}, &.{}, true);

    const blocker_dir = try std.fmt.allocPrint(
        testing.allocator,
        "{s}/zdb-g4/wal/{d}/{s}/wal_manifest.json.tmp",
        .{ arch_dir, epoch, node_id },
    );
    defer testing.allocator.free(blocker_dir);
    try std.Io.Dir.cwd().createDirPath(testing.io, blocker_dir);

    // archiveOnce uploads the NEW immutable versioned segment object, then fails on manifest PUT!
    try testing.expectError(error.IsDir, arch.archiveOnce());

    // PREVIOUS manifest STILL points to untouched PREVIOUS immutable versioned object key and is 100% restorable!
    const man_after_fail = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
    defer man_after_fail.deinit(testing.allocator);
    try testing.expectEqualStrings(old_obj_key, man_after_fail.segments[0].object_key);

    const rsum = try backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
        .backup_id_or_path = "g4-base",
        .target_data_dir = dst_dir,
        .archive_endpoint = arch_dir,
        .archive_bucket = "zdb-g4",
        .target_seq = seq_t1,
    });
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(seq_t1, rsum.recovered_max_seq);

    // Cleanup blocker dir
    try std.Io.Dir.cwd().deleteTree(testing.io, blocker_dir);

    // Strict seed lineage: a second DB in `other_dir` with its own distinct `wal_lineage.id`
    // attempting to seed from `node-g4`'s remote manifest MUST fail closed with LineageMismatch!
    var rogue_arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, other_dir, &client, epoch, .{
        .node_id = node_id,
        .clock_override = sim_clock.clock(),
    });
    defer rogue_arch.deinit();
    try testing.expect(!std.mem.eql(u8, arch.lineageId(), rogue_arch.lineageId()));
    try testing.expectError(error.LineageMismatch, rogue_arch.archiveOnce());
}

test "strict legacy lineage seeding fails closed by default and superseded _v*.wal objects are deleted after manifest commit" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/h4_wal_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/h4_wal_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-h4");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer sh.close(testing.io);
    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
    defer posix.deinit();
    var sim_clock = io_mod.SimClock.init(1_780_000_000_000_000_000);

    var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
        .wal_segment_bytes = 64 * 1024, // Keep writes in active segment 1 so it grows in place
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    });
    defer lsm.close();

    const epoch = lsm.manifest.database_epoch;
    const node_id = "node-h4";

    // 1. Seed a legacy remote manifest with empty `lineage_id`
    try client.ensureBucket();
    const legacy_man = WalArchiveManifest{
        .database_epoch = epoch,
        .node_id = node_id,
        .lineage_id = "",
        .segments = &.{},
    };
    const legacy_json = try legacy_man.encodeJsonAlloc(testing.allocator);
    defer testing.allocator.free(legacy_json);
    const man_key = try manifestObjectKeyForNodeAlloc(testing.allocator, epoch, node_id);
    defer testing.allocator.free(man_key);
    try client.putObject(man_key, legacy_json);

    _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);

    // 2. Default WalArchiver (`allow_legacy_lineage_adopt = false`) MUST fail closed with LineageMismatch!
    {
        var strict_arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
        });
        defer strict_arch.deinit();
        try testing.expect(strict_arch.lineageId().len > 0);
        try testing.expectError(error.LineageMismatch, strict_arch.archiveOnce());
        try testing.expectEqual(@as(u64, 1), strict_arch.archiveErrorsTotal());
    }

    // 3. Opt-in `allow_legacy_lineage_adopt = true` adopts the legacy manifest cleanly and writes our lineage_id
    var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
        .node_id = node_id,
        .clock_override = sim_clock.clock(),
        .allow_legacy_lineage_adopt = true,
        .superseded_grace_ns = 0,
    });
    defer arch.deinit();

    const st1 = try arch.archiveOnce();
    try testing.expectEqual(@as(usize, 1), st1.segments_uploaded);

    const man1 = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
    defer man1.deinit(testing.allocator);
    try testing.expectEqualStrings(arch.lineageId(), man1.lineage_id);
    try testing.expectEqual(@as(usize, 1), man1.segments.len);
    const v1_key = try testing.allocator.dupe(u8, man1.segments[0].object_key);
    defer testing.allocator.free(v1_key);
    try testing.expect(std.mem.find(u8, v1_key, "_v") != null);
    try testing.expect((try client.headObject(v1_key)) != null);

    // 4. Grow active segment 1 and commit a new versioned _v*.wal object -> superseded v1_key MUST be deleted!
    sim_clock.advanceNs(5 * std.time.ns_per_s);
    _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = "v2-grows-seg1" }}, &.{}, true);
    const st2 = try arch.archiveOnce();
    try testing.expectEqual(@as(usize, 1), st2.segments_uploaded);

    const man2 = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
    defer man2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), man2.segments.len);
    const v2_key = man2.segments[0].object_key;
    try testing.expect(!std.mem.eql(u8, v1_key, v2_key));
    try testing.expect((try client.headObject(v2_key)) != null);
    try testing.expect((try client.headObject(v1_key)) == null);
}

test "WalArchiver enforces ownership validation and 60s restore grace window before deleting superseded WAL segments" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // 1. Direct unit checks for `isOwnedVersionedSegmentKey`
    try testing.expect(isOwnedVersionedSegmentKey(
        "wal/7/node-a/12_v4096_01ab23cd.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    // Unversioned `.wal` key MUST be rejected
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/7/node-a/12.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    // Foreign node key MUST be rejected
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/7/node-b/12_v4096_01ab23cd.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    // Foreign epoch key MUST be rejected
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/8/node-a/12_v4096_01ab23cd.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    // Mismatched segment id / byte_len / crc32c MUST be rejected
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/7/node-a/13_v4096_01ab23cd.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/7/node-a/12_v4097_01ab23cd.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/7/node-a/12_v4096_deadbeef.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));
    // Path traversal MUST be rejected
    try testing.expect(!isOwnedVersionedSegmentKey(
        "wal/7/../node-a/12_v4096_01ab23cd.wal",
        7,
        "node-a",
        12,
        4096,
        0x01ab23cd,
    ));

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/i3_wal_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/i3_wal_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-i3");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer sh.close(testing.io);
    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
    defer posix.deinit();
    var sim_clock = io_mod.SimClock.init(1_790_000_000_000_000_000);

    var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
        .wal_segment_bytes = 64 * 1024, // Keep writes in active segment 1 so it grows in place
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
    });
    defer lsm.close();

    const epoch = lsm.manifest.database_epoch;
    const node_id = "node-i3";

    // 2. Grace window test (default 60s): superseded key retained until 60s elapses, then deleted!
    {
        var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
        });
        defer arch.deinit();
        try testing.expectEqual(@as(i64, 60 * std.time.ns_per_s), arch.superseded_grace_ns);

        _ = try lsm.applyBatch(&.{.{ .key = "k1", .value = "v1" }}, &.{}, true);
        _ = try arch.archiveOnce();

        const man1 = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
        defer man1.deinit(testing.allocator);
        const v1_key = try testing.allocator.dupe(u8, man1.segments[0].object_key);
        defer testing.allocator.free(v1_key);
        try testing.expect((try client.headObject(v1_key)) != null);

        // Supersede segment 1 at T+5s -> v1_key MUST STILL exist immediately after commit!
        sim_clock.advanceNs(5 * std.time.ns_per_s);
        _ = try lsm.applyBatch(&.{.{ .key = "k2", .value = "v2" }}, &.{}, true);
        _ = try arch.archiveOnce();

        const man2 = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
        defer man2.deinit(testing.allocator);
        const v2_key = try testing.allocator.dupe(u8, man2.segments[0].object_key);
        defer testing.allocator.free(v2_key);
        try testing.expect(!std.mem.eql(u8, v1_key, v2_key));
        try testing.expect((try client.headObject(v2_key)) != null);
        try testing.expect((try client.headObject(v1_key)) != null);

        // At +59s after supersede: v1_key MUST STILL be retained!
        sim_clock.advanceNs(59 * std.time.ns_per_s);
        const st_mid = try arch.archiveOnce();
        try testing.expectEqual(@as(usize, 0), st_mid.segments_uploaded);
        try testing.expect((try client.headObject(v1_key)) != null);

        // At +60s after supersede: v1_key MUST be deleted (even with 0 new WAL writes)!
        sim_clock.advanceNs(1 * std.time.ns_per_s);
        const st_done = try arch.archiveOnce();
        try testing.expectEqual(@as(usize, 0), st_done.segments_uploaded);
        try testing.expect((try client.headObject(v1_key)) == null);
        try testing.expect((try client.headObject(v2_key)) != null);
    }

    // 3. Ownership-safe refusal: if remote manifest points segment 1 at an unversioned `.wal` key
    //    or a foreign-node key, WalArchiver MUST NEVER delete those objects when superseding segment 1!
    const lineage_id = (try readLineageIdOptional(testing.allocator, testing.io, src_dir)).?;
    defer testing.allocator.free(lineage_id);

    const man_key = try manifestObjectKeyForNodeAlloc(testing.allocator, epoch, node_id);
    defer testing.allocator.free(man_key);

    // Case 3a: unversioned `.wal` key
    {
        const unversioned_key = try segmentObjectKeyForNodeAlloc(testing.allocator, epoch, node_id, 1);
        defer testing.allocator.free(unversioned_key);
        try client.putObject(unversioned_key, "legacy-unversioned-bytes");

        var segs = [_]WalSegmentMeta{.{
            .segment_id = 1,
            .min_seq = 1,
            .max_seq = 1,
            .min_ts_ns = sim_clock.clock().nowNs(),
            .max_ts_ns = sim_clock.clock().nowNs(),
            .crc32c = 0x11111111,
            .byte_len = 24,
            .sealed = false,
            .object_key = unversioned_key,
        }};
        const seeded = WalArchiveManifest{
            .database_epoch = epoch,
            .node_id = node_id,
            .lineage_id = lineage_id,
            .max_ts_ns = segs[0].max_ts_ns,
            .segments = &segs,
        };
        const raw = try seeded.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(raw);
        try client.putObject(man_key, raw);

        var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
            .superseded_grace_ns = 0,
        });
        defer arch.deinit();

        const st = try arch.archiveOnce();
        try testing.expectEqual(@as(usize, 1), st.segments_uploaded);
        // Unversioned object MUST remain untouched!
        try testing.expect((try client.headObject(unversioned_key)) != null);
    }

    // Case 3b: foreign-node versioned key
    {
        const foreign_key = try versionedSegmentObjectKeyForNodeAlloc(testing.allocator, epoch, "foreign-node", 1, 24, 0x22222222);
        defer testing.allocator.free(foreign_key);
        try client.putObject(foreign_key, "foreign-node-wal-bytes!!");

        var segs = [_]WalSegmentMeta{.{
            .segment_id = 1,
            .min_seq = 1,
            .max_seq = 1,
            .min_ts_ns = sim_clock.clock().nowNs(),
            .max_ts_ns = sim_clock.clock().nowNs(),
            .crc32c = 0x22222222,
            .byte_len = 24,
            .sealed = false,
            .object_key = foreign_key,
        }};
        const seeded = WalArchiveManifest{
            .database_epoch = epoch,
            .node_id = node_id,
            .lineage_id = lineage_id,
            .max_ts_ns = segs[0].max_ts_ns,
            .segments = &segs,
        };
        const raw = try seeded.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(raw);
        try client.putObject(man_key, raw);

        var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
            .node_id = node_id,
            .clock_override = sim_clock.clock(),
            .superseded_grace_ns = 0,
        });
        defer arch.deinit();

        const st = try arch.archiveOnce();
        try testing.expectEqual(@as(usize, 1), st.segments_uploaded);
        // Foreign-node object MUST remain untouched!
        try testing.expect((try client.headObject(foreign_key)) != null);
    }
}

test "WalArchiver enforces durableArchiveFence and never uploads un-synced OS page-cache frames" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/k6_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/k6_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-k6");
    defer client.deinit();

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer sh.close(testing.io);
    var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
    defer posix.deinit();
    var sim_clock = io_mod.SimClock.init(1_800_000_000_000_000_000);

    var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
        .wal_segment_bytes = 64 * 1024,
        .max_memtable_bytes = 64 * 1024,
        .auto_compact_on_flush = false,
        .wal_sync_durable_meta_per_commit = false,
    });
    defer lsm.close();

    const epoch = lsm.manifest.database_epoch;
    const node_id = "node-k6";

    var arch = try WalArchiver.initWithOptions(testing.allocator, testing.io, src_dir, &client, epoch, .{
        .node_id = node_id,
        .clock_override = sim_clock.clock(),
        .lsm = &lsm,
    });
    defer arch.deinit();

    // 1. Durable write seq 1 (`sync = true`) -> archived cleanly!
    const seq1 = try lsm.applyBatch(&.{.{ .key = "k1", .value = "durable-v1" }}, &.{}, true);
    const st1 = try arch.archiveOnce();
    try testing.expectEqual(@as(usize, 1), st1.segments_uploaded);
    try testing.expectEqual(seq1, st1.max_archived_seq);

    // 2. Un-synced write seq 2 (`sync = false`) lands in OS page cache BEFORE fdatasync:
    //    `durableArchiveFence()` MUST still point at seq 1, and `WalArchiver` MUST NOT upload seq 2!
    const seq2 = try lsm.applyBatch(&.{.{ .key = "k2", .value = "unsynced-page-cache-v2" }}, &.{}, false);
    try testing.expectEqual(seq1 + 1, seq2);
    try testing.expectEqual(seq1, lsm.wal.durableArchiveFence().seq);

    const st2 = try arch.archiveOnce();
    try testing.expectEqual(@as(usize, 0), st2.segments_uploaded);
    try testing.expectEqual(seq1, st2.max_archived_seq);

    {
        const man = try WalArchiver.loadManifestForNode(testing.allocator, &client, epoch, node_id);
        defer man.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), man.segments.len);
        try testing.expectEqual(seq1, man.segments[0].max_seq);
    }

    // 3. After `syncWal()` completes `fdatasync`, `durableArchiveFence()` advances to seq 2 and
    //    `WalArchiver` archives seq 2 cleanly!
    try lsm.syncWal(1);
    try testing.expectEqual(seq2, lsm.wal.durableArchiveFence().seq);

    const st3 = try arch.archiveOnce();
    try testing.expectEqual(@as(usize, 1), st3.segments_uploaded);
    try testing.expectEqual(seq2, st3.max_archived_seq);
}

test "WalArchiver HMAC-SHA256 manifest + segment SHA-256 verification refuses tampered and unsigned WAL during PITR" {
    const testing = std.testing;
    const model = zdb_core.model;
    const partition = zdb_core.partition;
    const security = zdb_core.security;
    const backup_restore = @import("backup_restore.zig");

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const arch_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/signed_arch", .{&tmp.sub_path});
    defer testing.allocator.free(arch_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/signed_src", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_ok_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/signed_ok", .{&tmp.sub_path});
    defer testing.allocator.free(dst_ok_dir);
    const dst_tamper_man = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/signed_tamper_man", .{&tmp.sub_path});
    defer testing.allocator.free(dst_tamper_man);
    const dst_unsigned = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/signed_unsigned", .{&tmp.sub_path});
    defer testing.allocator.free(dst_unsigned);
    const dst_tamper_seg = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/signed_tamper_seg", .{&tmp.sub_path});
    defer testing.allocator.free(dst_tamper_seg);

    const signing_key = "zdb-pitr-hmac-signing-key-256bits!!";

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, arch_dir, "zdb-signed-pitr");
    defer client.deinit();
    try client.setSigningKey(signing_key);

    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var sim_clock = io_mod.SimClock.init(1_710_000_000_000_000_000);
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var base_epoch: u64 = 0;
    {
        var sh = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
        defer sh.close(testing.io);
        var posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, sh);
        defer posix.deinit();
        var lsm = try storage.LsmEngine.open(testing.allocator, posix.storageIO(), sim_clock.clock(), ".", .{
            .wal_segment_bytes = 512,
            .max_memtable_bytes = 64 * 1024,
        });
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, sim_clock.clock());
        defer pe.deinit();

        base_epoch = lsm.manifest.database_epoch;

        const doc_v1 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .string = "base" } }});
        defer doc_v1.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m0",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/k1"),
            .payload = doc_v1,
        }, null)).deinit(testing.allocator);

        var archiver = try WalArchiver.init(testing.allocator, testing.io, src_dir, &client, base_epoch, sim_clock.clock());
        defer archiver.deinit();

        const bsum = try backup_restore.BackupManager.backupToStore(testing.allocator, &lsm, &client, "signed-base");
        defer bsum.deinit(testing.allocator);

        sim_clock.advanceNs(5 * std.time.ns_per_s);
        const doc_v2 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .string = "post-backup" } }});
        defer doc_v2.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/items/k2"),
            .payload = doc_v2,
        }, null)).deinit(testing.allocator);

        const st = try archiver.archiveOnce();
        try testing.expect(st.segments_uploaded >= 1);
    }

    // 1. Valid signed backup + signed WAL manifest + SHA-256 verified segments -> PITR succeeds!
    {
        const rsum = try backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
            .backup_id_or_path = "signed-base",
            .target_data_dir = dst_ok_dir,
            .archive_endpoint = arch_dir,
            .archive_bucket = "zdb-signed-pitr",
            .signing_key = signing_key,
            .replay_wal = true,
        });
        defer rsum.deinit(testing.allocator);
        try testing.expect(rsum.wal_frames_replayed >= 1);
    }

    // Save original signed manifest JSON for subsequent negative tests
    const man_key = try manifestObjectKeyForNodeAlloc(testing.allocator, base_epoch, default_node_id);
    defer testing.allocator.free(man_key);
    const orig_man_json = try client.getObject(testing.allocator, man_key);
    defer testing.allocator.free(orig_man_json);

    // 2. Wrong signing key or tampered manifest (even with valid CRC32C) -> rejected with InvalidWalSignature!
    {
        var man = try WalArchiveManifest.decodeJsonVerified(testing.allocator, orig_man_json, signing_key);
        defer man.deinit(testing.allocator);

        // Wrong key directly on decodeJsonVerified
        try testing.expectError(
            error.InvalidWalSignature,
            WalArchiveManifest.decodeJsonVerified(testing.allocator, orig_man_json, "wrong-signing-key-for-wal-archive!!"),
        );

        // Tamper max_ts_ns while keeping valid CRC32C & wrong HMAC -> PITR refuses!
        man.max_ts_ns += 1;
        const tampered_json = try man.encodeJsonSignedAlloc(testing.allocator, "attacker-key-12345678901234567890");
        defer testing.allocator.free(tampered_json);
        try client.putObject(man_key, tampered_json);

        try testing.expectError(
            error.InvalidWalSignature,
            backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "signed-base",
                .target_data_dir = dst_tamper_man,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-signed-pitr",
                .signing_key = signing_key,
                .replay_wal = true,
            }),
        );
    }

    // 3. Unsigned WAL manifest (no manifest_hmac_sha256) -> refused when signing_key is configured!
    {
        var man = try WalArchiveManifest.decodeJsonVerified(testing.allocator, orig_man_json, signing_key);
        defer man.deinit(testing.allocator);
        const unsigned_json = try man.encodeJsonAlloc(testing.allocator);
        defer testing.allocator.free(unsigned_json);
        try client.putObject(man_key, unsigned_json);

        try testing.expectError(
            error.InvalidWalSignature,
            backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "signed-base",
                .target_data_dir = dst_unsigned,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-signed-pitr",
                .signing_key = signing_key,
                .replay_wal = true,
            }),
        );
    }

    // 4. Restore original signed manifest, tamper segment bytes -> rejected before replay!
    {
        try client.putObject(man_key, orig_man_json);
        const man = try WalArchiver.loadManifestForNode(testing.allocator, &client, base_epoch, default_node_id);
        defer man.deinit(testing.allocator);
        const seg = man.segments[man.segments.len - 1];
        const bad_seg = try client.getObject(testing.allocator, seg.object_key);
        defer testing.allocator.free(bad_seg);
        bad_seg[0] ^= 0xAA;
        try client.putObject(seg.object_key, bad_seg);

        try testing.expectError(
            error.BackupIntegrityMismatch,
            backup_restore.BackupManager.restoreFromArchive(testing.allocator, testing.io, .{
                .backup_id_or_path = "signed-base",
                .target_data_dir = dst_tamper_seg,
                .archive_endpoint = arch_dir,
                .archive_bucket = "zdb-signed-pitr",
                .signing_key = signing_key,
                .replay_wal = true,
            }),
        );
    }
}
