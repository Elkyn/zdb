const std = @import("std");
const archive = @import("archive/mod.zig");
const logger = @import("logger.zig");

fn writeStdout(io: std.Io, text: []const u8) void {
    if (@import("builtin").is_test) return;
    var wbuf: [1024]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &wbuf);
    w.interface.writeAll(text) catch return;
    w.interface.flush() catch {};
}

pub fn printRestoreUsage(io: std.Io) void {
    writeStdout(io,
        \\USAGE:
        \\  zdb-server restore <backup_id_or_path> --data-dir <dir> [OPTIONS]
        \\
        \\OPTIONS:
        \\  --data-dir <dir>              Target database data directory (env: ZDB_DATA_DIR)
        \\  --archive-endpoint <url|dir>  HTTP/HTTPS S3 endpoint or local archive dir (env: ZDB_ARCHIVE_ENDPOINT)
        \\  --archive-bucket <name>       Archive bucket name (default: zdb-backups, env: ZDB_ARCHIVE_BUCKET)
        \\  --signing-key <key>                Optional HMAC-SHA256 verification key (alias: --archive-signing-key, env: ZDB_ARCHIVE_SIGNING_KEY)
        \\  --signing-key-file <path>          Optional file containing HMAC-SHA256 key (alias: --archive-signing-key-file, env: ZDB_ARCHIVE_SIGNING_KEY_FILE)
        \\  --archive-bearer-token <tok>       Optional OAuth2/GCS bearer token (env: ZDB_ARCHIVE_BEARER_TOKEN)
        \\  --archive-access-key-id <id>       Optional AWS SigV4 access key ID (env: ZDB_ARCHIVE_ACCESS_KEY_ID / AWS_ACCESS_KEY_ID)
        \\  --archive-secret-access-key <key>  Optional AWS SigV4 secret key (env: ZDB_ARCHIVE_SECRET_ACCESS_KEY / AWS_SECRET_ACCESS_KEY)
        \\  --archive-region <region>          AWS SigV4 region (default: us-east-1, env: ZDB_ARCHIVE_REGION / AWS_REGION)
        \\  --archive-session-token <tok>      Optional AWS STS session token (env: ZDB_ARCHIVE_SESSION_TOKEN / AWS_SESSION_TOKEN)
        \\  --node-id <id>                Override WAL archive node ID (default: auto-derived from backup descriptor)
        \\  --target-time <ts>            PITR target UTC time: ISO-8601 (YYYY-MM-DDTHH:MM:SS[.fff]Z),
        \\                                Unix seconds, or Unix nanoseconds (>1e15); implies --replay-wal
        \\  --target-seq <u64>            PITR target WAL sequence number; implies --replay-wal
        \\  --replay-wal                  Replay archived WAL segments after restoring the base backup
        \\  -h, --help                    Show this help message
        \\
        \\EXAMPLES:
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --archive-endpoint http://127.0.0.1:9000
        \\  zdb-server restore ./archive/zdb-backups/backups/auto-1-1735300000-1 --data-dir ./zdb_data
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --target-time 2026-12-27T18:00:00Z
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --target-seq 4200
        \\  zdb-server restore auto-1-1735300000-1 --data-dir ./zdb_data --replay-wal --node-id zdb-core-2
        \\
    );
}

fn isLeapYear(year: u32) bool {
    return (year % 4 == 0 and year % 100 != 0) or (year % 400 == 0);
}

fn daysInMonth(year: u32, month: u32) u32 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 0,
    };
}

fn parseFixedDigits(slice: []const u8) error{InvalidTargetTime}!u32 {
    if (slice.len == 0) return error.InvalidTargetTime;
    var acc: u32 = 0;
    for (slice) |c| {
        if (c < '0' or c > '9') return error.InvalidTargetTime;
        acc = acc * 10 + @as(u32, c - '0');
    }
    return acc;
}

/// Parses a PITR `--target-time` CLI value into Unix epoch nanoseconds (`i64`).
/// Accepts:
/// - Unix seconds (unsigned integer <= 1e15)
/// - Unix nanoseconds (unsigned integer > 1e15)
/// - ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `YYYY-MM-DDTHH:MM:SS.f..fZ`, 1-9 fractional digits)
pub fn parseTargetTimeNs(raw: []const u8) error{InvalidTargetTime}!i64 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (s.len == 0) return error.InvalidTargetTime;

    var all_digits = true;
    for (s) |c| {
        if (c < '0' or c > '9') {
            all_digits = false;
            break;
        }
    }
    if (all_digits) {
        const v = std.fmt.parseInt(i64, s, 10) catch return error.InvalidTargetTime;
        if (v > 1_000_000_000_000_000) {
            return v;
        }
        return std.math.mul(i64, v, std.time.ns_per_s) catch return error.InvalidTargetTime;
    }

    // ISO-8601 UTC: YYYY-MM-DDTHH:MM:SS[.f...]Z
    if (s.len < 20) return error.InvalidTargetTime;
    if (s[s.len - 1] != 'Z' and s[s.len - 1] != 'z') return error.InvalidTargetTime;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't') or s[13] != ':' or s[16] != ':') {
        return error.InvalidTargetTime;
    }

    const year = try parseFixedDigits(s[0..4]);
    const month = try parseFixedDigits(s[5..7]);
    const day = try parseFixedDigits(s[8..10]);
    const hour = try parseFixedDigits(s[11..13]);
    const minute = try parseFixedDigits(s[14..16]);
    const second = try parseFixedDigits(s[17..19]);

    if (year < 1970 or year > 2262) return error.InvalidTargetTime;
    if (month < 1 or month > 12) return error.InvalidTargetTime;
    if (day < 1 or day > daysInMonth(year, month)) return error.InvalidTargetTime;
    if (hour > 23 or minute > 59 or second > 59) return error.InvalidTargetTime;

    var frac_ns: i64 = 0;
    if (s.len > 20) {
        if (s[19] != '.') return error.InvalidTargetTime;
        const frac = s[20 .. s.len - 1];
        if (frac.len == 0 or frac.len > 9) return error.InvalidTargetTime;
        var scale: i64 = 100_000_000;
        for (frac) |c| {
            if (c < '0' or c > '9') return error.InvalidTargetTime;
            frac_ns += @as(i64, c - '0') * scale;
            scale = @divTrunc(scale, 10);
        }
    }

    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01 UTC).
    const y_adj: i64 = @as(i64, year) - @as(i64, if (month <= 2) 1 else 0);
    const era: i64 = @divFloor(y_adj, 400);
    const yoe: i64 = y_adj - era * 400;
    const m_adj: i64 = @as(i64, month) + (if (month > 2) @as(i64, -3) else @as(i64, 9));
    const doy: i64 = @divTrunc(153 * m_adj + 2, 5) + @as(i64, day) - 1;
    const doe: i64 = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    const days_since_epoch: i64 = era * 146097 + doe - 719468;

    const total_sec: i64 = days_since_epoch * 86400 +
        @as(i64, hour) * 3600 +
        @as(i64, minute) * 60 +
        @as(i64, second);
    const sec_ns = std.math.mul(i64, total_sec, std.time.ns_per_s) catch return error.InvalidTargetTime;
    return std.math.add(i64, sec_ns, frac_ns) catch return error.InvalidTargetTime;
}

pub const RestoreCliArgs = struct {
    show_help: bool = false,
    backup_id_or_path: ?[]const u8 = null,
    data_dir: []const u8 = "./zdb_data",
    archive_endpoint: []const u8 = "",
    archive_bucket: []const u8 = "zdb-backups",
    signing_key: ?[]const u8 = null,
    signing_key_file: ?[]const u8 = null,
    bearer_token: ?[]const u8 = null,
    access_key_id: []const u8 = "",
    secret_access_key: []const u8 = "",
    region: []const u8 = "us-east-1",
    session_token: []const u8 = "",
    node_id: []const u8 = "",
    target_time_ns: ?i64 = null,
    target_seq: ?u64 = null,
    replay_wal: bool = false,
};

pub fn parseRestoreCliArgs(
    io: ?std.Io,
    argv: []const []const u8,
    env_map: ?*const std.process.Environ.Map,
) !RestoreCliArgs {
    var parsed = RestoreCliArgs{
        .data_dir = if (env_map) |em| (em.get("ZDB_DATA_DIR") orelse "./zdb_data") else "./zdb_data",
        .archive_endpoint = if (env_map) |em| (em.get("ZDB_ARCHIVE_ENDPOINT") orelse "") else "",
        .archive_bucket = if (env_map) |em| (em.get("ZDB_ARCHIVE_BUCKET") orelse "zdb-backups") else "zdb-backups",
        .signing_key = if (env_map) |em| em.get("ZDB_ARCHIVE_SIGNING_KEY") else null,
        .signing_key_file = if (env_map) |em| em.get("ZDB_ARCHIVE_SIGNING_KEY_FILE") else null,
        .bearer_token = if (env_map) |em| em.get("ZDB_ARCHIVE_BEARER_TOKEN") else null,
        .access_key_id = if (env_map) |em| (em.get("ZDB_ARCHIVE_ACCESS_KEY_ID") orelse em.get("AWS_ACCESS_KEY_ID") orelse "") else "",
        .secret_access_key = if (env_map) |em| (em.get("ZDB_ARCHIVE_SECRET_ACCESS_KEY") orelse em.get("AWS_SECRET_ACCESS_KEY") orelse "") else "",
        .region = if (env_map) |em| (em.get("ZDB_ARCHIVE_REGION") orelse em.get("AWS_REGION") orelse "us-east-1") else "us-east-1",
        .session_token = if (env_map) |em| (em.get("ZDB_ARCHIVE_SESSION_TOKEN") orelse em.get("AWS_SESSION_TOKEN") orelse "") else "",
    };

    var i: usize = 0;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            parsed.show_help = true;
            return parsed;
        }
        if (std.mem.startsWith(u8, arg, "--")) {
            const body = arg[2..];
            var key = body;
            var val_opt: ?[]const u8 = null;
            if (std.mem.findScalar(u8, body, '=')) |eq| {
                key = body[0..eq];
                val_opt = body[eq + 1 ..];
            }

            // Boolean flags (must not consume the next positional argument)
            if (std.mem.eql(u8, key, "replay-wal")) {
                if (val_opt) |v| {
                    if (std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1")) {
                        parsed.replay_wal = true;
                    } else if (std.mem.eql(u8, v, "false") or std.mem.eql(u8, v, "0")) {
                        parsed.replay_wal = false;
                    } else {
                        if (io) |live_io| {
                            logger.err(live_io, "restore", "invalid boolean value for --replay-wal", &.{logger.Field.str("value", v)});
                        }
                        return error.InvalidFlagValue;
                    }
                } else {
                    parsed.replay_wal = true;
                }
                continue;
            }

            const val = val_opt orelse blk: {
                if (i + 1 >= argv.len) {
                    if (io) |live_io| {
                        logger.err(live_io, "restore", "missing value for flag", &.{logger.Field.str("flag", arg)});
                    }
                    return error.MissingFlagValue;
                }
                i += 1;
                break :blk argv[i];
            };
            if (std.mem.eql(u8, key, "data-dir")) {
                parsed.data_dir = val;
            } else if (std.mem.eql(u8, key, "archive-endpoint")) {
                parsed.archive_endpoint = val;
            } else if (std.mem.eql(u8, key, "archive-bucket")) {
                parsed.archive_bucket = val;
            } else if (std.mem.eql(u8, key, "signing-key") or std.mem.eql(u8, key, "archive-signing-key")) {
                parsed.signing_key = val;
                parsed.signing_key_file = null;
            } else if (std.mem.eql(u8, key, "signing-key-file") or std.mem.eql(u8, key, "archive-signing-key-file")) {
                parsed.signing_key_file = val;
                parsed.signing_key = null;
            } else if (std.mem.eql(u8, key, "archive-bearer-token")) {
                parsed.bearer_token = val;
            } else if (std.mem.eql(u8, key, "archive-access-key-id")) {
                parsed.access_key_id = val;
            } else if (std.mem.eql(u8, key, "archive-secret-access-key")) {
                parsed.secret_access_key = val;
            } else if (std.mem.eql(u8, key, "archive-region")) {
                if (val.len > 0) parsed.region = val;
            } else if (std.mem.eql(u8, key, "archive-session-token")) {
                parsed.session_token = val;
            } else if (std.mem.eql(u8, key, "node-id")) {
                parsed.node_id = val;
            } else if (std.mem.eql(u8, key, "target-time")) {
                parsed.target_time_ns = parseTargetTimeNs(val) catch |err| {
                    if (io) |live_io| {
                        logger.err(live_io, "restore", "invalid --target-time value (expected ISO-8601 UTC YYYY-MM-DDTHH:MM:SS[.fff]Z, Unix sec, or Unix ns)", &.{
                            logger.Field.str("value", val),
                            logger.Field.str("error", @errorName(err)),
                        });
                    }
                    return err;
                };
                parsed.replay_wal = true;
            } else if (std.mem.eql(u8, key, "target-seq")) {
                parsed.target_seq = std.fmt.parseInt(u64, val, 10) catch |err| {
                    if (io) |live_io| {
                        logger.err(live_io, "restore", "invalid --target-seq value (expected unsigned 64-bit integer)", &.{
                            logger.Field.str("value", val),
                            logger.Field.str("error", @errorName(err)),
                        });
                    }
                    return error.InvalidTargetSeq;
                };
                parsed.replay_wal = true;
            } else {
                if (io) |live_io| {
                    logger.err(live_io, "restore", "unknown restore flag", &.{logger.Field.str("flag", arg)});
                }
                return error.InvalidFlag;
            }
        } else if (parsed.backup_id_or_path == null) {
            parsed.backup_id_or_path = arg;
        } else {
            if (io) |live_io| {
                logger.err(live_io, "restore", "unexpected positional argument", &.{logger.Field.str("arg", arg)});
            }
            return error.InvalidFlag;
        }
    }

    if (parsed.target_time_ns != null or parsed.target_seq != null) {
        parsed.replay_wal = true;
    }

    return parsed;
}

const max_restore_secret_file_bytes: usize = 64 * 1024;

fn readTrimmedSecretFileAlloc(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    if (path.len == 0) return error.SecretFileReadFailed;
    const f = std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch return error.SecretFileReadFailed;
    defer f.close(io);
    const sz = f.length(io) catch return error.SecretFileReadFailed;
    if (sz > max_restore_secret_file_bytes) return error.SecretFileReadFailed;
    const raw = try allocator.alloc(u8, @intCast(sz));
    defer {
        if (raw.len > 0) std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    if (raw.len > 0) {
        const n = f.readPositionalAll(io, raw, 0) catch return error.SecretFileReadFailed;
        if (n != raw.len) return error.SecretFileReadFailed;
    }
    const trimmed = std.mem.trimEnd(u8, raw, "\r\n");
    return try allocator.dupe(u8, trimmed);
}

pub fn runRestoreSubcommand(
    allocator: std.mem.Allocator,
    io: std.Io,
    argv: []const []const u8,
    env_map: *const std.process.Environ.Map,
) !void {
    const parsed = try parseRestoreCliArgs(io, argv, env_map);
    if (parsed.show_help) {
        printRestoreUsage(io);
        return;
    }

    const target_backup = parsed.backup_id_or_path orelse {
        printRestoreUsage(io);
        return error.MissingBackupId;
    };

    var owned_signing_key: ?[]u8 = null;
    defer if (owned_signing_key) |k| {
        if (k.len > 0) std.crypto.secureZero(u8, k);
        allocator.free(k);
    };
    if (parsed.signing_key_file) |sk_path| {
        owned_signing_key = readTrimmedSecretFileAlloc(allocator, io, sk_path) catch |err| {
            logger.err(io, "restore", "failed to read archive signing key file", &.{
                logger.Field.str("path", sk_path),
                logger.Field.str("error", @errorName(err)),
            });
            return err;
        };
    }
    const effective_signing_key: ?[]const u8 = owned_signing_key orelse parsed.signing_key;

    const use_sigv4 = parsed.access_key_id.len > 0 and
        parsed.secret_access_key.len > 0 and
        (std.mem.startsWith(u8, parsed.archive_endpoint, "http://") or
            std.mem.startsWith(u8, parsed.archive_endpoint, "https://"));

    const summary = (if (use_sigv4) blk_sv4: {
        const bucket = if (parsed.archive_bucket.len > 0) parsed.archive_bucket else "zdb-backups";
        var client = archive.ObjectStoreClient.initHttp(allocator, io, parsed.archive_endpoint, bucket) catch |err| {
            break :blk_sv4 err;
        };
        defer client.deinit();
        if (effective_signing_key) |sk| {
            if (sk.len > 0) client.setSigningKey(sk) catch |err| break :blk_sv4 err;
        }
        if (parsed.bearer_token) |bt| {
            if (bt.len > 0) client.setBearerToken(bt) catch |err| break :blk_sv4 err;
        }
        client.setSigV4Credentials(.{
            .access_key_id = parsed.access_key_id,
            .secret_access_key = parsed.secret_access_key,
            .region = if (parsed.region.len > 0) parsed.region else "us-east-1",
            .session_token = parsed.session_token,
        }) catch |err| break :blk_sv4 err;
        break :blk_sv4 archive.BackupManager.restoreFromStorePitrForNode(
            allocator,
            io,
            &client,
            target_backup,
            parsed.data_dir,
            archive.backup_restore.default_max_total_backup_bytes,
            parsed.target_time_ns,
            parsed.target_seq,
            parsed.replay_wal,
            parsed.node_id,
        );
    } else archive.BackupManager.restoreFromArchive(allocator, io, .{
        .backup_id_or_path = target_backup,
        .target_data_dir = parsed.data_dir,
        .archive_endpoint = parsed.archive_endpoint,
        .archive_bucket = parsed.archive_bucket,
        .signing_key = effective_signing_key,
        .bearer_token = parsed.bearer_token,
        .node_id = parsed.node_id,
        .target_time_ns = parsed.target_time_ns,
        .target_seq = parsed.target_seq,
        .replay_wal = parsed.replay_wal,
    })) catch |err| {
        logger.err(io, "restore", "backup restore failed", &.{
            logger.Field.str("backup", target_backup),
            logger.Field.str("data_dir", parsed.data_dir),
            logger.Field.str("error", @errorName(err)),
        });
        return err;
    };
    defer summary.deinit(allocator);

    logger.info(io, "restore", "backup restore complete", &.{
        logger.Field.str("backup", summary.backup_name),
        logger.Field.str("data_dir", parsed.data_dir),
        logger.Field.uint("previous_epoch", summary.previous_epoch),
        logger.Field.uint("new_epoch", summary.new_epoch),
        logger.Field.uint("sst_count", summary.sst_count),
        logger.Field.uint("wal_count", summary.wal_count),
        logger.Field.uint("partitions_updated", summary.partitions_updated),
        logger.Field.uint("wal_segments_replayed", summary.wal_segments_replayed),
        logger.Field.uint("wal_frames_replayed", summary.wal_frames_replayed),
        logger.Field.uint("recovered_max_seq", summary.recovered_max_seq),
    });

    var out_buf: [1024]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &out_buf,
        "Restore complete: backup={s} data_dir={s} epoch={d}->{d} ssts={d} wals={d} partitions_updated={d} wal_segments_replayed={d} wal_frames_replayed={d} recovered_max_seq={d}\n",
        .{
            summary.backup_name,
            parsed.data_dir,
            summary.previous_epoch,
            summary.new_epoch,
            summary.sst_count,
            summary.wal_count,
            summary.partitions_updated,
            summary.wal_segments_replayed,
            summary.wal_frames_replayed,
            summary.recovered_max_seq,
        },
    ) catch "Restore complete.\n";
    writeStdout(io, msg);
}

test "parseTargetTimeNs parses Unix seconds, Unix nanoseconds, and ISO-8601 UTC timestamps" {
    const testing = std.testing;

    // Unix seconds (<= 1e15)
    try testing.expectEqual(@as(i64, 0), try parseTargetTimeNs("0"));
    try testing.expectEqual(@as(i64, 1_735_300_000 * std.time.ns_per_s), try parseTargetTimeNs("1735300000"));
    try testing.expectEqual(@as(i64, 1_798_397_038 * std.time.ns_per_s), try parseTargetTimeNs(" 1798397038 "));

    // Unix nanoseconds (> 1e15)
    try testing.expectEqual(@as(i64, 1_000_000_000_000_001), try parseTargetTimeNs("1000000000000001"));
    try testing.expectEqual(@as(i64, 1_735_300_000_123_456_789), try parseTargetTimeNs("1735300000123456789"));

    // ISO-8601 UTC without fractional seconds
    try testing.expectEqual(@as(i64, 0), try parseTargetTimeNs("1970-01-01T00:00:00Z"));
    // 2000-02-29 (leap day divisible by 400): 11016 days since 1970-01-01
    const leap_2000_sec: i64 = 11016 * 86400 + 12 * 3600 + 34 * 60 + 56;
    try testing.expectEqual(leap_2000_sec * std.time.ns_per_s, try parseTargetTimeNs("2000-02-29T12:34:56Z"));
    // 2026-12-27T18:43:58Z: 20814 days since 1970-01-01
    const dec_2026_sec: i64 = 20814 * 86400 + 18 * 3600 + 43 * 60 + 58;
    try testing.expectEqual(dec_2026_sec * std.time.ns_per_s, try parseTargetTimeNs("2026-12-27T18:43:58Z"));

    // ISO-8601 UTC with fractional seconds (1 to 9 digits, lowercase t/z supported)
    try testing.expectEqual(
        dec_2026_sec * std.time.ns_per_s + 500_000_000,
        try parseTargetTimeNs("2026-12-27T18:43:58.5Z"),
    );
    try testing.expectEqual(
        dec_2026_sec * std.time.ns_per_s + 123_000_000,
        try parseTargetTimeNs("2026-12-27T18:43:58.123Z"),
    );
    try testing.expectEqual(
        dec_2026_sec * std.time.ns_per_s + 123_456_789,
        try parseTargetTimeNs("2026-12-27t18:43:58.123456789z"),
    );

    // Invalid inputs
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs(""));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("-100"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("1000000000000000")); // overflow as sec
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-02-29T00:00:00Z")); // non-leap year
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2100-02-29T00:00:00Z")); // century non-leap
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-04-31T00:00:00Z")); // April has 30 days
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-13-01T00:00:00Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T24:00:00Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:60:00Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:60Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58")); // missing Z
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58+02:00"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58.Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("2026-12-27T18:43:58.1234567890Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("1969-12-31T23:59:59Z"));
    try testing.expectError(error.InvalidTargetTime, parseTargetTimeNs("not-a-timestamp"));
}

test "parseRestoreCliArgs parses PITR flags (--target-time, --target-seq, --replay-wal)" {
    const testing = std.testing;

    // --target-time implies replay_wal
    {
        const p = try parseRestoreCliArgs(null, &.{
            "auto-1-1735300000-1",
            "--data-dir",
            "./db",
            "--target-time",
            "2026-12-27T18:43:58.250Z",
        }, null);
        try testing.expectEqualStrings("auto-1-1735300000-1", p.backup_id_or_path.?);
        try testing.expectEqualStrings("./db", p.data_dir);
        try testing.expect(p.replay_wal);
        try testing.expectEqual(@as(?u64, null), p.target_seq);
        const expected_ns: i64 = (20814 * 86400 + 18 * 3600 + 43 * 60 + 58) * std.time.ns_per_s + 250_000_000;
        try testing.expectEqual(@as(?i64, expected_ns), p.target_time_ns);
    }

    // --target-seq implies replay_wal
    {
        const p = try parseRestoreCliArgs(null, &.{
            "auto-1-1735300000-1",
            "--target-seq=4200",
        }, null);
        try testing.expect(p.replay_wal);
        try testing.expectEqual(@as(?u64, 4200), p.target_seq);
        try testing.expectEqual(@as(?i64, null), p.target_time_ns);
    }

    // --replay-wal boolean flag before positional backup ID must not consume backup ID
    {
        const p = try parseRestoreCliArgs(null, &.{
            "--replay-wal",
            "auto-1-1735300000-1",
            "--node-id",
            "zdb-core-2",
        }, null);
        try testing.expect(p.replay_wal);
        try testing.expectEqualStrings("auto-1-1735300000-1", p.backup_id_or_path.?);
        try testing.expectEqualStrings("zdb-core-2", p.node_id);
    }

    // --node-id=VALUE form
    {
        const p = try parseRestoreCliArgs(null, &.{
            "auto-1-1735300000-1",
            "--node-id=zdb-core-3",
        }, null);
        try testing.expectEqualStrings("zdb-core-3", p.node_id);
    }

    // Invalid --target-seq rejected
    try testing.expectError(
        error.InvalidTargetSeq,
        parseRestoreCliArgs(null, &.{ "auto-1", "--target-seq", "notanumber" }, null),
    );
}

test "parseRestoreCliArgs parses AWS SigV4 flags and env var fallbacks" {
    const testing = std.testing;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();

    try env.put("AWS_ACCESS_KEY_ID", "AKIARESTOREENV");
    try env.put("AWS_SECRET_ACCESS_KEY", "secret-restore-env");
    try env.put("AWS_REGION", "eu-west-1");
    try env.put("AWS_SESSION_TOKEN", "sts-env");

    const from_env = try parseRestoreCliArgs(null, &.{ "snap-01", "--data-dir", "./db" }, &env);
    try testing.expectEqualStrings("AKIARESTOREENV", from_env.access_key_id);
    try testing.expectEqualStrings("secret-restore-env", from_env.secret_access_key);
    try testing.expectEqualStrings("eu-west-1", from_env.region);
    try testing.expectEqualStrings("sts-env", from_env.session_token);

    const from_cli = try parseRestoreCliArgs(null, &.{
        "snap-01",
        "--data-dir",
        "./db",
        "--archive-access-key-id=AKIACLI",
        "--archive-secret-access-key",
        "secret-cli",
        "--archive-region=ap-southeast-1",
        "--archive-session-token=sts-cli",
        "--archive-signing-key=hmac-k",
    }, &env);
    try testing.expectEqualStrings("AKIACLI", from_cli.access_key_id);
    try testing.expectEqualStrings("secret-cli", from_cli.secret_access_key);
    try testing.expectEqualStrings("ap-southeast-1", from_cli.region);
    try testing.expectEqualStrings("sts-cli", from_cli.session_token);
    try testing.expectEqualStrings("hmac-k", from_cli.signing_key.?);
    try testing.expectEqual(@as(?[]const u8, null), from_cli.signing_key_file);

    // Signing key file flags (--archive-signing-key-file, --signing-key-file) and ZDB_ARCHIVE_SIGNING_KEY_FILE env fallback
    try env.put("ZDB_ARCHIVE_SIGNING_KEY_FILE", "/run/secrets/archive_hmac.key");
    const from_env_file = try parseRestoreCliArgs(null, &.{ "snap-01", "--data-dir", "./db" }, &env);
    try testing.expectEqualStrings("/run/secrets/archive_hmac.key", from_env_file.signing_key_file.?);

    const from_cli_file = try parseRestoreCliArgs(null, &.{
        "snap-01",
        "--archive-signing-key-file=/etc/zdb/hmac.sec",
    }, &env);
    try testing.expectEqualStrings("/etc/zdb/hmac.sec", from_cli_file.signing_key_file.?);
    try testing.expectEqual(@as(?[]const u8, null), from_cli_file.signing_key);

    const from_alias_file = try parseRestoreCliArgs(null, &.{
        "snap-01",
        "--signing-key-file",
        "/etc/zdb/hmac2.sec",
    }, &env);
    try testing.expectEqualStrings("/etc/zdb/hmac2.sec", from_alias_file.signing_key_file.?);
}
