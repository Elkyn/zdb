const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Level = enum(u8) {
    debug = 0,
    info = 1,
    warn = 2,
    err = 3,

    pub fn toString(self: Level) []const u8 {
        return switch (self) {
            .debug => "debug",
            .info => "info",
            .warn => "warn",
            .err => "error",
        };
    }

    pub fn toUpperPadded(self: Level) []const u8 {
        return switch (self) {
            .debug => "DEBUG",
            .info => "INFO ",
            .warn => "WARN ",
            .err => "ERROR",
        };
    }

    pub fn fromString(s: []const u8) error{InvalidLogLevel}!Level {
        if (std.ascii.eqlIgnoreCase(s, "debug")) return .debug;
        if (std.ascii.eqlIgnoreCase(s, "info")) return .info;
        if (std.ascii.eqlIgnoreCase(s, "warn") or std.ascii.eqlIgnoreCase(s, "warning")) return .warn;
        if (std.ascii.eqlIgnoreCase(s, "error") or std.ascii.eqlIgnoreCase(s, "err")) return .err;
        return error.InvalidLogLevel;
    }
};

pub const Format = enum(u8) {
    json = 0,
    pretty = 1,

    pub fn fromString(s: []const u8) error{InvalidLogFormat}!Format {
        if (std.ascii.eqlIgnoreCase(s, "json")) return .json;
        if (std.ascii.eqlIgnoreCase(s, "pretty") or std.ascii.eqlIgnoreCase(s, "text")) return .pretty;
        return error.InvalidLogFormat;
    }

    pub fn toString(self: Format) []const u8 {
        return switch (self) {
            .json => "json",
            .pretty => "pretty",
        };
    }
};

pub const FieldValue = union(enum) {
    str: []const u8,
    int: i64,
    uint: u64,
    boolean: bool,
};

pub const Field = struct {
    key: []const u8,
    value: FieldValue,

    pub fn str(key: []const u8, val: []const u8) Field {
        return .{ .key = key, .value = .{ .str = val } };
    }

    pub fn int(key: []const u8, val: i64) Field {
        return .{ .key = key, .value = .{ .int = val } };
    }

    pub fn uint(key: []const u8, val: u64) Field {
        return .{ .key = key, .value = .{ .uint = val } };
    }

    pub fn boolean(key: []const u8, val: bool) Field {
        return .{ .key = key, .value = .{ .boolean = val } };
    }
};

var g_stderr_mutex: std.Io.Mutex = .init;
var g_format: std.atomic.Value(u8) = .init(@backingInt(Format.json));
var g_min_level: std.atomic.Value(u8) = .init(@backingInt(Level.info));

/// Configures the process-wide default log format and minimum level.
pub fn configureGlobal(format: Format, min_level: Level) void {
    g_format.store(@backingInt(format), .release);
    g_min_level.store(@backingInt(min_level), .release);
}

pub fn globalFormat() Format {
    return std.enums.fromInt(Format, g_format.load(.acquire)) orelse .json;
}

pub fn globalMinLevel() Level {
    return std.enums.fromInt(Level, g_min_level.load(.acquire)) orelse .info;
}

/// Structured logger supporting machine-readable JSON lines (default) and human-readable pretty output (`--dev`).
/// Thread-safe via a shared stderr mutex so concurrent worker threads never interleave lines.
pub const Logger = struct {
    io: std.Io,
    format: Format = .json,
    min_level: Level = .info,
    mutex: *std.Io.Mutex = &g_stderr_mutex,

    pub fn init(io: std.Io, format: Format, min_level: Level) Logger {
        return .{
            .io = io,
            .format = format,
            .min_level = min_level,
            .mutex = &g_stderr_mutex,
        };
    }

    pub fn fromGlobal(io: std.Io) Logger {
        return init(io, globalFormat(), globalMinLevel());
    }

    pub fn debug(self: Logger, component: []const u8, msg: []const u8, fields: []const Field) void {
        self.log(.debug, component, msg, fields);
    }

    pub fn info(self: Logger, component: []const u8, msg: []const u8, fields: []const Field) void {
        self.log(.info, component, msg, fields);
    }

    pub fn warn(self: Logger, component: []const u8, msg: []const u8, fields: []const Field) void {
        self.log(.warn, component, msg, fields);
    }

    pub fn err(self: Logger, component: []const u8, msg: []const u8, fields: []const Field) void {
        self.log(.err, component, msg, fields);
    }

    pub fn log(self: Logger, level: Level, component: []const u8, msg: []const u8, fields: []const Field) void {
        if (@backingInt(level) < @backingInt(self.min_level)) return;

        const now_ns = std.Io.Clock.real.now(self.io).nanoseconds;
        const ts_ms: i64 = @intCast(std.math.clamp(
            @divFloor(now_ns, std.time.ns_per_ms),
            std.math.minInt(i64),
            std.math.maxInt(i64),
        ));

        var stack_buf: [4096]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&stack_buf);
        const line = formatRecordAlloc(fba.allocator(), ts_ms, level, self.format, component, msg, fields) catch blk: {
            // Fallback to heap if the log entry exceeds 4 KiB
            break :blk formatRecordAlloc(std.heap.page_allocator, ts_ms, level, self.format, component, msg, fields) catch return;
        };
        const used_page = @intFromPtr(line.ptr) < @intFromPtr(&stack_buf[0]) or
            @intFromPtr(line.ptr) >= @intFromPtr(&stack_buf[0]) + stack_buf.len;
        defer if (used_page) std.heap.page_allocator.free(line);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var wbuf: [1024]u8 = undefined;
        var w = std.Io.File.stderr().writer(self.io, &wbuf);
        w.interface.writeAll(line) catch return;
        w.interface.flush() catch {};
    }
};

/// Process-wide convenience helpers using global format/level settings.
pub fn info(io: std.Io, component: []const u8, msg: []const u8, fields: []const Field) void {
    Logger.fromGlobal(io).info(component, msg, fields);
}

pub fn warn(io: std.Io, component: []const u8, msg: []const u8, fields: []const Field) void {
    Logger.fromGlobal(io).warn(component, msg, fields);
}

pub fn err(io: std.Io, component: []const u8, msg: []const u8, fields: []const Field) void {
    Logger.fromGlobal(io).err(component, msg, fields);
}

pub fn debug(io: std.Io, component: []const u8, msg: []const u8, fields: []const Field) void {
    Logger.fromGlobal(io).debug(component, msg, fields);
}

/// Writes an unformatted line directly to stderr under the logger mutex (for startup banners).
pub fn writeBannerStderr(io: std.Io, text: []const u8) void {
    g_stderr_mutex.lockUncancelable(io);
    defer g_stderr_mutex.unlock(io);
    var wbuf: [1024]u8 = undefined;
    var w = std.Io.File.stderr().writer(io, &wbuf);
    w.interface.writeAll(text) catch return;
    w.interface.flush() catch {};
}

/// Pure formatting helper (always ends with `\n`) suitable for deterministic unit tests.
pub fn formatRecordAlloc(
    allocator: Allocator,
    ts_ms: i64,
    level: Level,
    format: Format,
    component: []const u8,
    msg: []const u8,
    fields: []const Field,
) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    switch (format) {
        .json => {
            try out.print(allocator, "{{\"ts\":{d},\"level\":\"{s}\",\"component\":", .{ ts_ms, level.toString() });
            try appendJsonString(&out, allocator, component);
            try out.appendSlice(allocator, ",\"msg\":");
            try appendJsonString(&out, allocator, msg);
            for (fields) |f| {
                try out.append(allocator, ',');
                try appendJsonString(&out, allocator, f.key);
                try out.append(allocator, ':');
                switch (f.value) {
                    .str => |s| try appendJsonString(&out, allocator, s),
                    .int => |v| try out.print(allocator, "{d}", .{v}),
                    .uint => |v| try out.print(allocator, "{d}", .{v}),
                    .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
                }
            }
            try out.appendSlice(allocator, "}\n");
        },
        .pretty => {
            const sec_day: u64 = @intCast(@mod(@divFloor(ts_ms, 1000), 86400));
            const hh = sec_day / 3600;
            const mm = (sec_day % 3600) / 60;
            const ss = sec_day % 60;
            try out.print(
                allocator,
                "[{d:0>2}:{d:0>2}:{d:0>2}] {s} [{s}] {s}",
                .{ hh, mm, ss, level.toUpperPadded(), component, msg },
            );
            for (fields) |f| {
                try out.print(allocator, " {s}=", .{f.key});
                switch (f.value) {
                    .str => |s| try appendPrettyString(&out, allocator, s),
                    .int => |v| try out.print(allocator, "{d}", .{v}),
                    .uint => |v| try out.print(allocator, "{d}", .{v}),
                    .boolean => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
                }
            }
            try out.append(allocator, '\n');
        },
    }

    return out.toOwnedSlice(allocator);
}

fn appendJsonString(out: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    try out.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                try out.print(allocator, "\\u{x:0>4}", .{c});
            },
            else => try out.append(allocator, c),
        }
    }
    try out.append(allocator, '"');
}

fn appendPrettyString(out: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    var needs_quotes = s.len == 0;
    for (s) |c| {
        if (c <= 0x20 or c == '"' or c == '\\' or c == 0x7f) {
            needs_quotes = true;
            break;
        }
    }
    if (needs_quotes) {
        try appendJsonString(out, allocator, s);
    } else {
        try out.appendSlice(allocator, s);
    }
}

test "Logger JSON formatting escapes special characters and produces valid JSON" {
    const testing = std.testing;
    const line = try formatRecordAlloc(
        testing.allocator,
        1_735_300_000_123,
        .info,
        .json,
        "server",
        "listening on \"0.0.0.0:7654\"\nnewline",
        &.{
            Field.str("mode", "single-node"),
            Field.uint("port", 7654),
            Field.int("delta", -5),
            Field.boolean("dev", true),
        },
    );
    defer testing.allocator.free(line);

    try testing.expect(std.mem.endsWith(u8, line, "\n"));
    const trimmed = line[0 .. line.len - 1];
    // Must parse cleanly as strict JSON
    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, trimmed, .{});
    defer parsed.deinit();

    const obj = parsed.value.object;
    try testing.expectEqual(@as(i64, 1_735_300_000_123), obj.get("ts").?.integer);
    try testing.expectEqualStrings("info", obj.get("level").?.string);
    try testing.expectEqualStrings("server", obj.get("component").?.string);
    try testing.expectEqualStrings("listening on \"0.0.0.0:7654\"\nnewline", obj.get("msg").?.string);
    try testing.expectEqualStrings("single-node", obj.get("mode").?.string);
    try testing.expectEqual(@as(i64, 7654), obj.get("port").?.integer);
    try testing.expectEqual(@as(i64, -5), obj.get("delta").?.integer);
    try testing.expectEqual(true, obj.get("dev").?.bool);
}

test "Logger pretty formatting renders compact human-readable line" {
    const testing = std.testing;
    const line = try formatRecordAlloc(
        testing.allocator,
        3661_000, // 01:01:01 UTC
        .warn,
        .pretty,
        "gateway",
        "dev mode active",
        &.{
            Field.str("listen", "127.0.0.1:7654"),
            Field.boolean("anonymous", true),
        },
    );
    defer testing.allocator.free(line);

    try testing.expectEqualStrings(
        "[01:01:01] WARN  [gateway] dev mode active listen=127.0.0.1:7654 anonymous=true\n",
        line,
    );
}
