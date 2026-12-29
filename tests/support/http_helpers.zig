const std = @import("std");
const testing = std.testing;
const core = @import("core");
const server = @import("server");

const model = core.model;
const security = core.security;
const wire = core.codec.wire_codec;
const http_ws = server.http_ws;
const Value = model.Value;

pub fn sendAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

pub fn readAllRaw(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&buf};
        const n = stream.read(io, &iov) catch break;
        if (n == 0) break;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

pub fn readAllHttp(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    return readAllRaw(allocator, stream, io);
}

pub fn readUntilHttpEnd(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) !usize {
    var tmp: [4096]u8 = undefined;
    while (true) {
        if (std.mem.find(u8, buf.items, "\r\n\r\n")) |idx| return idx + 4;
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try buf.appendSlice(allocator, tmp[0..n]);
    }
}

pub fn consumeHead(buf: *std.ArrayList(u8), n: usize) void {
    if (n >= buf.items.len) {
        buf.clearRetainingCapacity();
        return;
    }
    const rem = buf.items.len - n;
    std.mem.copyForwards(u8, buf.items[0..rem], buf.items[n..]);
    buf.items.len = rem;
}

pub const HttpResp = struct {
    raw: []u8,
    status: u16,
    headers: []const u8,
    body: []const u8,

    pub fn deinit(self: HttpResp, allocator: std.mem.Allocator) void {
        allocator.free(self.raw);
    }
};

pub const KeepAliveHttpResp = struct {
    status: u16,
    headers: []u8,
    body: []u8,

    pub fn deinit(self: KeepAliveHttpResp, allocator: std.mem.Allocator) void {
        allocator.free(self.headers);
        allocator.free(self.body);
    }
};

pub fn sendRawHttp(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    raw_req: []const u8,
) !HttpResp {
    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);

    try sendAll(stream, io, raw_req);
    const raw = try readAllRaw(allocator, stream, io);
    errdefer allocator.free(raw);

    const hdr_end = std.mem.find(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const first_crlf = std.mem.find(u8, raw, "\r\n") orelse return error.InvalidHttpResponse;
    const status_line = raw[0..first_crlf];
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    _ = parts.next();
    const code_str = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, code_str, 10);

    return .{
        .raw = raw,
        .status = status,
        .headers = raw[0..hdr_end],
        .body = raw[hdr_end + 4 ..],
    };
}

pub fn sendHttpJsonBearer(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    bearer: ?[]const u8,
    body: []const u8,
) !HttpResp {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(allocator, "{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n", .{
        method,
        target,
        body.len,
    });
    if (bearer) |tok| {
        try req.print(allocator, "Authorization: Bearer {s}\r\n", .{tok});
    }
    try req.appendSlice(allocator, "\r\n");
    if (body.len > 0) try req.appendSlice(allocator, body);
    return sendRawHttp(allocator, io, addr, req.items);
}

pub fn sendHttpJsonHeaders(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    extra_headers: []const u8,
    body: []const u8,
) !HttpResp {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(allocator, "{s} {s} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n{s}\r\n", .{
        method,
        target,
        body.len,
        extra_headers,
    });
    if (body.len > 0) try req.appendSlice(allocator, body);
    return sendRawHttp(allocator, io, addr, req.items);
}

pub fn sendHttpJsonWithHost(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    method: []const u8,
    target: []const u8,
    host_hdr: []const u8,
    extra_headers: []const u8,
    body: []const u8,
) !HttpResp {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(
        allocator,
        "{s} {s} HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n{s}\r\n",
        .{ method, target, host_hdr, body.len, extra_headers },
    );
    if (body.len > 0) try req.appendSlice(allocator, body);
    return sendRawHttp(allocator, io, addr, req.items);
}

pub fn readOneHttpResponse(
    allocator: std.mem.Allocator,
    rx: *std.ArrayList(u8),
    stream: std.Io.net.Stream,
    io: std.Io,
) !KeepAliveHttpResp {
    var tmp: [4096]u8 = undefined;
    var hdr_end: ?usize = std.mem.find(u8, rx.items, "\r\n\r\n");
    while (hdr_end == null) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
        hdr_end = std.mem.find(u8, rx.items, "\r\n\r\n");
    }
    const hend = hdr_end.? + 4;
    const headers_copy = try allocator.dupe(u8, rx.items[0..hend]);
    errdefer allocator.free(headers_copy);

    var lines = std.mem.splitSequence(u8, headers_copy, "\r\n");
    const status_line = lines.next() orelse return error.InvalidHttpResponse;
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    _ = parts.next();
    const status_str = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, status_str, 10);

    var content_len: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_len = try std.fmt.parseInt(usize, val, 10);
        }
    }

    while (rx.items.len < hend + content_len) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
    }

    const body_copy = try allocator.dupe(u8, rx.items[hend .. hend + content_len]);
    consumeHead(rx, hend + content_len);

    return .{
        .status = status,
        .headers = headers_copy,
        .body = body_copy,
    };
}

pub fn readHttpResponseOnStream(allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) !HttpResp {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [4096]u8 = undefined;
    var hdr_end: ?usize = null;
    var content_len: usize = 0;

    while (true) {
        var iov = [_][]u8{&buf};
        const n = stream.read(io, &iov) catch break;
        if (n == 0) break;
        try out.appendSlice(allocator, buf[0..n]);
        if (hdr_end == null) {
            if (std.mem.find(u8, out.items, "\r\n\r\n")) |idx| {
                hdr_end = idx + 4;
                var lines = std.mem.splitSequence(u8, out.items[0..idx], "\r\n");
                _ = lines.next();
                while (lines.next()) |ln| {
                    if (std.mem.findScalar(u8, ln, ':')) |c| {
                        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, ln[0..c], " \t"), "content-length")) {
                            content_len = std.fmt.parseInt(usize, std.mem.trim(u8, ln[c + 1 ..], " \t"), 10) catch 0;
                        }
                    }
                }
            }
        }
        if (hdr_end) |he| {
            if (out.items.len >= he + content_len) break;
        }
    }

    const raw = try out.toOwnedSlice(allocator);
    errdefer allocator.free(raw);
    const he = std.mem.find(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const first_crlf = std.mem.find(u8, raw, "\r\n") orelse return error.InvalidHttpResponse;
    var parts = std.mem.splitScalar(u8, raw[0..first_crlf], ' ');
    _ = parts.next();
    const code_str = parts.next() orelse return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, code_str, 10);

    return .{
        .raw = raw,
        .status = status,
        .headers = raw[0..he],
        .body = raw[he + 4 ..],
    };
}

pub fn sendWsHandshakeStatus(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    path: []const u8,
    host_hdr: []const u8,
    origin_hdr: ?[]const u8,
) !u16 {
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(allocator);
    try req.print(
        allocator,
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
        .{ path, host_hdr },
    );
    if (origin_hdr) |orig| {
        try req.print(allocator, "Origin: {s}\r\n", .{orig});
    }
    try req.appendSlice(allocator, "\r\n");

    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);
    try sendAll(stream, io, req.items);

    var buf: [1024]u8 = undefined;
    var total: usize = 0;
    while (std.mem.find(u8, buf[0..total], "\r\n\r\n") == null) {
        var iov = [_][]u8{buf[total..]};
        const n = try stream.read(io, &iov);
        if (n == 0) break;
        total += n;
        if (total == buf.len) break;
    }
    const first_crlf = std.mem.find(u8, buf[0..total], "\r\n") orelse return error.InvalidHttpResponse;
    var parts = std.mem.splitScalar(u8, buf[0..first_crlf], ' ');
    _ = parts.next();
    const code_str = parts.next() orelse return error.InvalidHttpResponse;
    return std.fmt.parseInt(u16, code_str, 10);
}

pub fn sendMaskedWsBinary(stream: std.Io.net.Stream, io: std.Io, payload: []const u8) !void {
    const mask_key = [4]u8{ 0x13, 0x37, 0xCA, 0xFE };
    var hdr: [14]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x82; // FIN + binary
    if (payload.len < 126) {
        hdr[1] = 0x80 | @as(u8, @intCast(payload.len));
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 0x80 | 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 0x80 | 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }
    @memcpy(hdr[hlen..][0..4], &mask_key);
    hlen += 4;

    const masked = try testing.allocator.alloc(u8, payload.len);
    defer testing.allocator.free(masked);
    for (payload, 0..) |b, i| masked[i] = b ^ mask_key[i & 3];

    try sendAll(stream, io, hdr[0..hlen]);
    if (masked.len > 0) try sendAll(stream, io, masked);
}

pub fn readNextWsPayload(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, stream: std.Io.net.Stream, io: std.Io) ![]u8 {
    var tmp: [4096]u8 = undefined;
    while (true) {
        if (http_ws.parseWsFrame(buf.items)) |parsed| {
            const out = try allocator.dupe(u8, parsed.payload);
            consumeHead(buf, parsed.total_len);
            return out;
        } else |err| switch (err) {
            error.NeedMoreData => {},
            else => return err,
        }
        var fds = [_]std.posix.pollfd{.{ .fd = stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = try std.posix.poll(&fds, 5000);
        if (ready == 0) return error.Timeout;
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try buf.appendSlice(allocator, tmp[0..n]);
    }
}

pub fn readNextWsPayloadTimeout(
    rx: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    stream: std.Io.net.Stream,
    io: std.Io,
    timeout_ms: i32,
) !?[]u8 {
    var tmp: [4096]u8 = undefined;
    var waited_ms: i32 = 0;
    while (true) {
        if (http_ws.parseWsFrame(rx.items)) |parsed| {
            const copy = try allocator.dupe(u8, parsed.payload);
            consumeHead(rx, parsed.total_len);
            return copy;
        } else |err| switch (err) {
            error.NeedMoreData => {},
            else => return err,
        }

        if (waited_ms >= timeout_ms) return null;
        const step = @min(@as(i32, 20), timeout_ms - waited_ms);
        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&fds, step);
        if (ready == 0) {
            waited_ms += step;
            continue;
        }
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
    }
}

pub fn connectAndUpgradeWs(
    allocator: std.mem.Allocator,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    ws_path: []const u8,
    rx: *std.ArrayList(u8),
) !std.Io.net.Stream {
    const s = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    errdefer s.close(io);
    const req = try std.fmt.allocPrint(
        allocator,
        "GET {s} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        .{ws_path},
    );
    defer allocator.free(req);
    try sendAll(s, io, req);

    var tmp: [1024]u8 = undefined;
    while (std.mem.find(u8, rx.items, "\r\n\r\n") == null) {
        var iov = [_][]u8{&tmp};
        const n = try s.read(io, &iov);
        if (n == 0) return error.UnexpectedEof;
        try rx.appendSlice(allocator, tmp[0..n]);
    }
    const hend = std.mem.find(u8, rx.items, "\r\n\r\n").? + 4;
    try testing.expect(std.mem.find(u8, rx.items[0..hend], "101 Switching Protocols") != null);
    consumeHead(rx, hend);
    return s;
}

pub fn encodeMutateSetFrame(
    allocator: std.mem.Allocator,
    req_id: u32,
    client_id: []const u8,
    mutation_id: []const u8,
    path_str: []const u8,
    payload: Value,
) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    try wire.writeBytes(&buf, allocator, client_id);
    try wire.writeBytes(&buf, allocator, mutation_id);
    try wire.writeU64Le(&buf, allocator, 0);
    try buf.append(allocator, 0);
    try buf.append(allocator, @backingInt(model.MutationOp.set));
    try wire.writeBytes(&buf, allocator, path_str);
    try wire.encodeValue(&buf, allocator, payload);
    try wire.writeU64Le(&buf, allocator, 0);
    try wire.writeU64Le(&buf, allocator, 0);
    return wire.encodeFrame(allocator, .mutate_req, 0, req_id, buf.items);
}

pub fn encodeExactGetFrame(allocator: std.mem.Allocator, req_id: u32, path_str: []const u8) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    try wire.writeBytes(&buf, allocator, path_str);
    try buf.append(allocator, 0x20);
    try wire.writeU32Le(&buf, allocator, 0);
    try wire.writeU32Le(&buf, allocator, 0);
    try wire.writeU32Le(&buf, allocator, 0);
    try wire.writeU32Le(&buf, allocator, 0);
    return wire.encodeFrame(allocator, .query_req, 0, req_id, buf.items);
}

pub fn makeJwt(allocator: std.mem.Allocator, secret: []const u8, uid: []const u8, is_admin: bool, exp_sec: i64) ![]u8 {
    const claims = if (is_admin)
        try std.fmt.allocPrint(allocator, "{{\"sub\":\"{s}\",\"role\":\"admin\",\"exp\":{d}}}", .{ uid, exp_sec })
    else
        try std.fmt.allocPrint(allocator, "{{\"sub\":\"{s}\",\"role\":\"user\",\"exp\":{d}}}", .{ uid, exp_sec });
    defer allocator.free(claims);
    return security.signCompactJwt(allocator, "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}", claims, .{ .HS256 = secret });
}

pub fn decodeChangeEventWire(payload: []const u8, pos: *usize, allocator: std.mem.Allocator) !struct {
    revision: u64,
    ordinal: u32,
    path: []u8,
} {
    const pid = try wire.readBytesSlice(payload, pos);
    _ = pid;
    const rev = try wire.readU64Le(payload, pos);
    const ord = try wire.readU32Le(payload, pos);
    _ = try wire.readU64Le(payload, pos);
    _ = try wire.readBytesSlice(payload, pos);
    const rpath = try wire.readBytesDup(payload, pos, allocator);
    errdefer allocator.free(rpath);
    if (pos.* >= payload.len) return error.UnexpectedEof;
    pos.* += 1;
    const cf_count = try wire.readU32Le(payload, pos);
    for (0..cf_count) |_| {
        _ = try wire.readBytesSlice(payload, pos);
    }
    const before_val = try wire.decodeValue(payload, pos, allocator);
    before_val.deinit(allocator);
    const after_val = try wire.decodeValue(payload, pos, allocator);
    after_val.deinit(allocator);
    return .{ .revision = rev, .ordinal = ord, .path = rpath };
}
