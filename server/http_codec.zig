const std = @import("std");
const Allocator = std.mem.Allocator;
const core = @import("core");
const io_mod = core.io;
const config_mod = @import("config.zig");

pub const ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const max_ws_frame_bytes: usize = 8 * 1024 * 1024;
pub const default_http_write_timeout_ms: i64 = 10_000;

pub const ParsedHttpHead = struct {
    method: []const u8,
    path_no_query: []const u8,
    query: []const u8,
    content_length: usize,
    is_websocket: bool,
    keep_alive: bool,
    sec_websocket_key: ?[]const u8,
    sec_websocket_version: ?[]const u8 = null,
    has_conn_upgrade: bool = false,
    accept: ?[]const u8,
    bearer_token: ?[]const u8,
    host: ?[]const u8 = null,
    origin: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    x_zdb_studio: ?[]const u8 = null,
};

pub const ParsedAuthority = struct {
    host: []const u8,
    port: ?u16,
};

pub fn isValidHttpHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or
            c == '!' or c == '#' or c == '$' or c == '%' or c == '&' or
            c == '\'' or c == '*' or c == '+' or c == '-' or c == '.' or
            c == '^' or c == '_' or c == '`' or c == '|' or c == '~';
        if (!ok) return false;
    }
    return true;
}

pub fn isValidHttpHeaderValue(val: []const u8) bool {
    for (val) |c| {
        if (c == 0 or c == '\r' or c == '\n' or c == 0x7f) return false;
        if (c < 0x20 and c != '\t') return false;
    }
    return true;
}

pub fn hasInvalidLineEndingInHeader(buf: []const u8) bool {
    for (buf, 0..) |c, i| {
        if (c == '\n') {
            if (i == 0 or buf[i - 1] != '\r') return true;
        } else if (c == '\r') {
            if (i + 1 < buf.len and buf[i + 1] != '\n') return true;
        }
    }
    return false;
}

pub fn parseAuthority(raw: []const u8) ?ParsedAuthority {
    @setRuntimeSafety(true);
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) return null;
    if (trimmed[0] == '[') {
        const end = std.mem.findScalar(u8, trimmed, ']') orelse return null;
        const host = trimmed[1..end];
        if (host.len == 0) return null;
        const tail = trimmed[end + 1 ..];
        if (tail.len == 0) return .{ .host = host, .port = null };
        if (tail[0] != ':' or tail.len == 1) return null;
        const port = std.fmt.parseInt(u16, tail[1..], 10) catch return null;
        if (port == 0) return null;
        return .{ .host = host, .port = port };
    }
    if (std.mem.findScalarLast(u8, trimmed, ':')) |colon| {
        if (std.mem.findScalar(u8, trimmed[0..colon], ':') != null) return null;
        const host = trimmed[0..colon];
        if (host.len == 0) return null;
        const port_str = trimmed[colon + 1 ..];
        if (port_str.len == 0) return null;
        const port = std.fmt.parseInt(u16, port_str, 10) catch return null;
        if (port == 0) return null;
        return .{ .host = host, .port = port };
    }
    return .{ .host = trimmed, .port = null };
}

pub fn isStrictLoopbackHostName(host: []const u8) bool {
    return std.mem.eql(u8, host, "127.0.0.1") or
        std.ascii.eqlIgnoreCase(host, "localhost") or
        std.mem.eql(u8, host, "::1");
}

pub fn isAllowedLoopbackHost(host_hdr: ?[]const u8) bool {
    const h = host_hdr orelse return false;
    const parsed = parseAuthority(h) orelse return false;
    return isStrictLoopbackHostName(parsed.host);
}

pub fn isAllowedRpcContentType(ct: []const u8) bool {
    const media = std.mem.trim(u8, if (std.mem.findScalar(u8, ct, ';')) |semi| ct[0..semi] else ct, " \t");
    return std.ascii.eqlIgnoreCase(media, "application/octet-stream") or
        std.ascii.eqlIgnoreCase(media, "application/x-zdb-frame");
}

const ParsedOrigin = struct {
    is_https: bool,
    host: []const u8,
    port: ?u16,
    effective_port: u16,
};

fn parseOrigin(raw: []const u8) ?ParsedOrigin {
    @setRuntimeSafety(true);
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0 or std.ascii.eqlIgnoreCase(trimmed, "null")) return null;

    var is_https = false;
    var default_port: u16 = 80;
    var rest: []const u8 = "";
    if (std.ascii.startsWithIgnoreCase(trimmed, "http://")) {
        is_https = false;
        default_port = 80;
        rest = trimmed["http://".len..];
    } else if (std.ascii.startsWithIgnoreCase(trimmed, "https://")) {
        is_https = true;
        default_port = 443;
        rest = trimmed["https://".len..];
    } else {
        return null;
    }

    // RFC 6454 Origin must contain only scheme://host[:port] — reject path/query/fragment/userinfo/wildcard/control chars.
    for (rest) |c| {
        if (c == '/' or c == '?' or c == '#' or c == '@' or c == '*' or c <= 0x20 or c >= 0x7f) return null;
    }
    const auth = parseAuthority(rest) orelse return null;
    return .{
        .is_https = is_https,
        .host = auth.host,
        .port = auth.port,
        .effective_port = auth.port orelse default_port,
    };
}

fn isSameOriginParsed(
    origin_parsed: ParsedOrigin,
    host_hdr: ?[]const u8,
    listen_addr: []const u8,
    bound_port: u16,
) bool {
    const default_port: u16 = if (origin_parsed.is_https) 443 else 80;

    if (host_hdr) |h| {
        const host_auth = parseAuthority(h) orelse return false;
        // Enforce exact host match against the Host header (do not conflate 127.0.0.1 vs localhost vs ::1).
        if (!std.ascii.eqlIgnoreCase(origin_parsed.host, host_auth.host)) return false;

        if (host_auth.port) |hp| {
            // Normalize implicit default ports (http://example.com <-> example.com:80, https://example.com <-> example.com:443)
            // and require exact match for explicit ports (https://example.com:8443 <-> example.com:8443).
            return origin_parsed.effective_port == hp;
        }
        // Host header has no explicit port: accept matching implicit default port (e.g. TLS reverse proxy)
        // or the server's exact bound port when loopback/direct.
        if (origin_parsed.port == null) return true;
        if (origin_parsed.effective_port == default_port) return true;
        if (bound_port != 0 and origin_parsed.effective_port == bound_port) return true;
        return false;
    }

    const is_loopback_listener = config_mod.isLoopbackListenAddr(listen_addr);
    const origin_is_loopback = isStrictLoopbackHostName(origin_parsed.host);
    if (is_loopback_listener and origin_is_loopback) {
        const expected_port: ?u16 = if (bound_port != 0)
            bound_port
        else if (parseAuthority(listen_addr)) |la|
            la.port
        else
            null;
        if (expected_port) |ep| {
            return origin_parsed.effective_port == ep;
        }
    }
    return false;
}

/// Returns true if `origin` is a valid same-host `http://` or `https://` origin matching `Host`
/// (supporting TLS termination / reverse proxies with default-port normalization).
pub fn isSameOrigin(origin: []const u8, host_hdr: ?[]const u8, listen_addr: []const u8, bound_port: u16) bool {
    const parsed = parseOrigin(origin) orelse return false;
    return isSameOriginParsed(parsed, host_hdr, listen_addr, bound_port);
}

/// Returns true if `origin` is either same-host (`http://` or `https://` matching `Host`)
/// OR exactly matches an explicit origin in `allowed_origins_csv` (comma-separated, trimmed, `*` wildcard rejected).
pub fn isOriginAllowed(
    origin: []const u8,
    host_hdr: ?[]const u8,
    listen_addr: []const u8,
    bound_port: u16,
    allowed_origins_csv: []const u8,
) bool {
    @setRuntimeSafety(true);
    const parsed = parseOrigin(origin) orelse return false;
    if (isSameOriginParsed(parsed, host_hdr, listen_addr, bound_port)) return true;

    if (allowed_origins_csv.len > 0) {
        var it = std.mem.splitScalar(u8, allowed_origins_csv, ',');
        while (it.next()) |raw_entry| {
            const entry = std.mem.trim(u8, raw_entry, " \t\r\n");
            if (entry.len == 0 or std.mem.findScalar(u8, entry, '*') != null) continue;
            const allowed = parseOrigin(entry) orelse continue;
            if (allowed.is_https == parsed.is_https and
                std.ascii.eqlIgnoreCase(allowed.host, parsed.host) and
                allowed.effective_port == parsed.effective_port)
            {
                return true;
            }
        }
    }
    return false;
}

pub fn isAllowedAdminOrigin(origin: []const u8, host_hdr: ?[]const u8, listen_addr: []const u8, bound_port: u16) bool {
    return isOriginAllowed(origin, host_hdr, listen_addr, bound_port, "");
}

/// Strict RFC 9112 HTTP/1.1 & HTTP/1.0 head parser with request-smuggling defenses:
/// rejects Transfer-Encoding, duplicate Content-Length, obs-fold, bare CR/LF,
/// duplicate/empty Host, duplicate Origin/Authorization/Content-Type/Sec-WebSocket-Key,
/// and HTTP/1.1 requests missing Host.
pub fn parseHttpHead(head: []const u8) !ParsedHttpHead {
    @setRuntimeSafety(true);
    if (head.len < 4 or !std.mem.endsWith(u8, head, "\r\n\r\n")) return error.InvalidHttp;
    if (hasInvalidLineEndingInHeader(head)) return error.InvalidHttp;

    var lines = std.mem.splitSequence(u8, head[0 .. head.len - 4], "\r\n");
    const req_line = lines.next() orelse return error.InvalidHttp;
    if (req_line.len == 0) return error.InvalidHttp;
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.InvalidHttp;
    const target = parts.next() orelse return error.InvalidHttp;
    const version = parts.next() orelse return error.InvalidHttp;
    if (parts.next() != null) return error.InvalidHttp;
    if (!isValidHttpHeaderName(method) or target.len == 0) return error.InvalidHttp;
    for (target) |c| {
        if (c <= 0x20 or c >= 0x7f) return error.InvalidHttp;
    }
    const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
    const is_http10 = std.mem.eql(u8, version, "HTTP/1.0");
    if (!is_http11 and !is_http10) return error.InvalidHttp;

    var path_no_query = target;
    var query_str: []const u8 = "";
    if (std.mem.findScalar(u8, target, '?')) |qidx| {
        path_no_query = target[0..qidx];
        query_str = target[qidx + 1 ..];
    }

    var content_length: usize = 0;
    var seen_content_length = false;
    var seen_host = false;
    var seen_authorization = false;
    var seen_content_type = false;
    var seen_sec_ws_key = false;
    var seen_sec_ws_ver = false;
    var has_upgrade_ws = false;
    var has_conn_close = false;
    var has_conn_keep_alive = false;
    var has_conn_upgrade = false;
    var sec_key: ?[]const u8 = null;
    var sec_ws_ver: ?[]const u8 = null;
    var accept: ?[]const u8 = null;
    var bearer_token: ?[]const u8 = null;
    var host: ?[]const u8 = null;
    var origin: ?[]const u8 = null;
    var content_type: ?[]const u8 = null;
    var x_zdb_studio: ?[]const u8 = null;

    while (lines.next()) |line| {
        if (line.len == 0) return error.InvalidHttp;
        // RFC 9112 §5.2: Reject obsolete line folding (obs-fold)
        if (line[0] == ' ' or line[0] == '\t') return error.InvalidHttp;
        const colon = std.mem.findScalar(u8, line, ':') orelse return error.InvalidHttp;
        // RFC 9112 §5.1: No whitespace allowed between field-name and colon
        const name = line[0..colon];
        if (!isValidHttpHeaderName(name)) return error.InvalidHttp;
        const raw_val = line[colon + 1 ..];
        if (!isValidHttpHeaderValue(raw_val)) return error.InvalidHttp;
        const val = std.mem.trim(u8, raw_val, " \t");

        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            // Strictly reject Transfer-Encoding to eliminate CL.TE / TE.CL / TE.TE request smuggling.
            return error.InvalidHttp;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (seen_content_length) return error.InvalidHttp;
            seen_content_length = true;
            if (val.len == 0) return error.InvalidHttp;
            for (val) |c| {
                if (c < '0' or c > '9') return error.InvalidHttp;
            }
            content_length = std.fmt.parseInt(usize, val, 10) catch return error.InvalidHttp;
        } else if (std.ascii.eqlIgnoreCase(name, "upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
            var toks = std.mem.splitScalar(u8, val, ',');
            while (toks.next()) |raw_tok| {
                const tok = std.mem.trim(u8, raw_tok, " \t");
                if (std.ascii.eqlIgnoreCase(tok, "close")) has_conn_close = true;
                if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) has_conn_keep_alive = true;
                if (std.ascii.eqlIgnoreCase(tok, "upgrade")) has_conn_upgrade = true;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "sec-websocket-key")) {
            if (seen_sec_ws_key) return error.InvalidHttp;
            seen_sec_ws_key = true;
            sec_key = val;
        } else if (std.ascii.eqlIgnoreCase(name, "sec-websocket-version")) {
            if (seen_sec_ws_ver) return error.InvalidHttp;
            seen_sec_ws_ver = true;
            sec_ws_ver = val;
        } else if (std.ascii.eqlIgnoreCase(name, "accept")) {
            accept = val;
        } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            if (seen_authorization) return error.InvalidHttp;
            seen_authorization = true;
            if (val.len > 7 and std.ascii.eqlIgnoreCase(val[0..7], "Bearer ")) {
                bearer_token = std.mem.trim(u8, val[7..], " \t");
            }
        } else if (std.ascii.eqlIgnoreCase(name, "host")) {
            if (seen_host or val.len == 0) return error.InvalidHttp;
            seen_host = true;
            host = val;
        } else if (std.ascii.eqlIgnoreCase(name, "origin")) {
            if (origin != null) return error.InvalidHttp;
            origin = val;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (seen_content_type) return error.InvalidHttp;
            seen_content_type = true;
            content_type = val;
        } else if (std.ascii.eqlIgnoreCase(name, "x-zdb-studio")) {
            x_zdb_studio = val;
        }
    }

    // RFC 9112 §3.2: HTTP/1.1 requests MUST include a non-empty Host header.
    if (is_http11 and !seen_host) return error.InvalidHttp;

    const keep_alive = if (is_http10)
        (has_conn_keep_alive and !has_conn_close)
    else
        !has_conn_close;

    const is_ws_ver_13 = if (sec_ws_ver) |v| std.mem.eql(u8, v, "13") else false;
    const is_websocket = has_upgrade_ws and has_conn_upgrade and is_ws_ver_13 and std.mem.eql(u8, method, "GET");

    return .{
        .method = method,
        .path_no_query = path_no_query,
        .query = query_str,
        .content_length = content_length,
        .is_websocket = is_websocket,
        .keep_alive = keep_alive,
        .sec_websocket_key = sec_key,
        .sec_websocket_version = sec_ws_ver,
        .has_conn_upgrade = has_conn_upgrade,
        .accept = accept,
        .bearer_token = bearer_token,
        .host = host,
        .origin = origin,
        .content_type = content_type,
        .x_zdb_studio = x_zdb_studio,
    };
}

pub fn writeHttpResponse(
    stream: std.Io.net.Stream,
    io: std.Io,
    status_code: u16,
    content_type: []const u8,
    body: []const u8,
) !void {
    return writeHttpResponseBounded(stream, io, status_code, content_type, body, false, null, default_http_write_timeout_ms);
}

pub fn writeHttpResponseWithKeepAlive(
    stream: std.Io.net.Stream,
    io: std.Io,
    status_code: u16,
    content_type: []const u8,
    body: []const u8,
    keep_alive: bool,
) !void {
    return writeHttpResponseBounded(stream, io, status_code, content_type, body, keep_alive, null, default_http_write_timeout_ms);
}

pub fn writeHttpResponseBounded(
    stream: std.Io.net.Stream,
    io: std.Io,
    status_code: u16,
    content_type: []const u8,
    body: []const u8,
    keep_alive: bool,
    stop: ?*const std.atomic.Value(bool),
    timeout_ms: i64,
) !void {
    @setRuntimeSafety(true);
    const reason: []const u8 = switch (status_code) {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        else => "Error",
    };
    const is_html = std.mem.startsWith(u8, content_type, "text/html");
    const conn_hdr: []const u8 = if (keep_alive) "keep-alive" else "close";
    var hdr_buf: [1024]u8 = undefined;
    const hdr = if (is_html)
        try std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\nConnection: {s}\r\n\r\n",
            .{ status_code, reason, content_type, body.len, conn_hdr },
        )
    else
        try std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: {s}\r\n\r\n",
            .{ status_code, reason, content_type, body.len, conn_hdr },
        );

    var real_clk = io_mod.RealClock.init(io);
    const clk = real_clk.clock();
    const eff_timeout_ms = if (timeout_ms > 0) timeout_ms else default_http_write_timeout_ms;
    const deadline_ns = clk.nowNs() +| eff_timeout_ms *| std.time.ns_per_ms;

    if (body.len > 0) {
        const iovs = [_]std.posix.iovec_const{
            .{ .base = hdr.ptr, .len = hdr.len },
            .{ .base = body.ptr, .len = body.len },
        };
        try writeIovecsBoundedWithStop(stream.socket.handle, &iovs, clk, deadline_ns, stop);
    } else {
        const iovs = [_]std.posix.iovec_const{
            .{ .base = hdr.ptr, .len = hdr.len },
        };
        try writeIovecsBoundedWithStop(stream.socket.handle, &iovs, clk, deadline_ns, stop);
    }
}

pub fn consumePrefix(list: *std.ArrayList(u8), n: usize) void {
    if (n == 0) return;
    if (n >= list.items.len) {
        list.clearRetainingCapacity();
        return;
    }
    const rem = list.items.len - n;
    std.mem.copyForwards(u8, list.items[0..rem], list.items[n..]);
    list.items.len = rem;
}

pub fn extractQueryParam(query_str: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query_str, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) {
            return pair[eq + 1 ..];
        }
    }
    return null;
}

pub fn extractQueryParamAlloc(allocator: Allocator, query_str: []const u8, key: []const u8) Allocator.Error!?[]u8 {
    if (query_str.len == 0) return null;
    var it = std.mem.splitScalar(u8, query_str, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (!std.mem.eql(u8, pair[0..eq], key)) continue;
        const raw_val = pair[eq + 1 ..];
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var i: usize = 0;
        while (i < raw_val.len) {
            if (raw_val[i] == '%' and i + 2 < raw_val.len) {
                if (std.fmt.parseInt(u8, raw_val[i + 1 .. i + 3], 16)) |byte| {
                    try out.append(allocator, byte);
                    i += 3;
                    continue;
                } else |_| {}
            }
            try out.append(allocator, raw_val[i]);
            i += 1;
        }
        return try out.toOwnedSlice(allocator);
    }
    return null;
}

// --- RFC 6455 WebSocket Framing ---

pub fn computeWsAccept(client_key: []const u8, out: *[28]u8) void {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(client_key);
    hasher.update(ws_guid);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    _ = std.base64.standard.Encoder.encode(out, &digest);
}

pub const ParsedWsFrame = struct {
    fin: bool,
    opcode: u4,
    masked: bool,
    mask_key: [4]u8,
    payload: []const u8,
    total_len: usize,
};

pub fn unmaskWsPayloadInPlace(buf: []u8, mask_key: [4]u8) void {
    @setRuntimeSafety(true);
    const m32: u32 = std.mem.readInt(u32, &mask_key, .little);
    const m64: u64 = @as(u64, m32) | (@as(u64, m32) << 32);
    var i: usize = 0;
    while (i + 8 <= buf.len) : (i += 8) {
        const word = std.mem.readInt(u64, buf[i..][0..8], .little) ^ m64;
        std.mem.writeInt(u64, buf[i..][0..8], word, .little);
    }
    while (i < buf.len) : (i += 1) {
        buf[i] ^= mask_key[i & 3];
    }
}

pub fn parseWsFrame(buf: []const u8) error{ NeedMoreData, FrameTooLarge, InvalidFrame }!ParsedWsFrame {
    @setRuntimeSafety(true);
    if (buf.len < 2) return error.NeedMoreData;
    const b0 = buf[0];
    const b1 = buf[1];
    // RFC 6455 §5.2: Reject non-zero RSV1/RSV2/RSV3 bits (no extensions negotiated).
    if ((b0 & 0x70) != 0) return error.InvalidFrame;
    const fin = (b0 & 0x80) != 0;
    const opcode: u4 = @intCast(b0 & 0x0F);
    const masked = (b1 & 0x80) != 0;
    var len: u64 = b1 & 0x7F;
    var pos: usize = 2;

    if (len == 126) {
        if (buf.len < pos + 2) return error.NeedMoreData;
        len = std.mem.readInt(u16, buf[pos..][0..2], .big);
        pos += 2;
    } else if (len == 127) {
        if (buf.len < pos + 8) return error.NeedMoreData;
        len = std.mem.readInt(u64, buf[pos..][0..8], .big);
        pos += 8;
    }
    if (len > max_ws_frame_bytes) return error.FrameTooLarge;
    // RFC 6455 §5.5: Control frames (opcodes 0x8..0xF) MUST NOT be fragmented and MUST have payload <= 125 bytes.
    if (opcode >= 0x8 and (!fin or len > 125)) return error.InvalidFrame;

    var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (buf.len < pos + 4) return error.NeedMoreData;
        @memcpy(&mask_key, buf[pos..][0..4]);
        pos += 4;
    }
    const plen: usize = @intCast(len);
    if (buf.len < pos + plen) return error.NeedMoreData;

    return .{
        .fin = fin,
        .opcode = opcode,
        .masked = masked,
        .mask_key = mask_key,
        .payload = buf[pos .. pos + plen],
        .total_len = pos + plen,
    };
}

pub fn writeIovecsBounded(
    fd: std.posix.fd_t,
    iovs_in: []const std.posix.iovec_const,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed }!void {
    return writeIovecsBoundedWithStop(fd, iovs_in, clock, deadline_ns, null);
}

pub fn writeIovecsBoundedWithStop(
    fd: std.posix.fd_t,
    iovs_in: []const std.posix.iovec_const,
    clock: io_mod.Clock,
    deadline_ns: i64,
    stop: ?*const std.atomic.Value(bool),
) error{ WriteTimeout, ConnectionClosed }!void {
    @setRuntimeSafety(true);
    var iovs: [2]std.posix.iovec_const = undefined;
    std.debug.assert(iovs_in.len <= iovs.len);
    var count: usize = 0;
    for (iovs_in) |v| {
        if (v.len > 0) {
            iovs[count] = v;
            count += 1;
        }
    }
    if (count == 0) return;

    var idx: usize = 0;
    var need_poll = false;
    while (idx < count) {
        if (stop) |s| {
            if (s.load(.acquire)) return error.ConnectionClosed;
        }
        const now_ns = clock.nowNs();
        if (now_ns >= deadline_ns) return error.WriteTimeout;
        if (need_poll) {
            const rem_ns = deadline_ns - now_ns;
            const rem_ms: i32 = @intCast(@min(@max(@divFloor(rem_ns, std.time.ns_per_ms), 1), 100));
            var fds = [_]std.posix.pollfd{.{
                .fd = fd,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};
            const ready = std.posix.poll(&fds, rem_ms) catch return error.ConnectionClosed;
            if (ready == 0) continue;
            if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0 and
                (fds[0].revents & std.posix.POLL.OUT) == 0)
            {
                return error.ConnectionClosed;
            }
            need_poll = false;
        }

        const msg: std.posix.msghdr_const = .{
            .name = null,
            .namelen = 0,
            .iov = @ptrCast(&iovs[idx]),
            .iovlen = @intCast(count - idx),
            .control = null,
            .controllen = 0,
            .flags = 0,
        };
        const flags = std.posix.MSG.NOSIGNAL | std.posix.MSG.DONTWAIT;
        const rc = std.posix.system.sendmsg(fd, &msg, flags);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                var n: usize = @intCast(rc);
                if (n == 0) return error.ConnectionClosed;
                while (idx < count and n > 0) {
                    if (n >= iovs[idx].len) {
                        n -= iovs[idx].len;
                        idx += 1;
                    } else {
                        iovs[idx].base += n;
                        iovs[idx].len -= n;
                        n = 0;
                    }
                }
                if (idx < count) {
                    need_poll = true;
                }
            },
            .AGAIN => {
                need_poll = true;
            },
            .INTR => continue,
            else => return error.ConnectionClosed,
        }
    }
}

pub fn writeAllBounded(
    fd: std.posix.fd_t,
    data: []const u8,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed }!void {
    return writeAllBoundedWithStop(fd, data, clock, deadline_ns, null);
}

pub fn writeAllBoundedWithStop(
    fd: std.posix.fd_t,
    data: []const u8,
    clock: io_mod.Clock,
    deadline_ns: i64,
    stop: ?*const std.atomic.Value(bool),
) error{ WriteTimeout, ConnectionClosed }!void {
    if (data.len == 0) return;
    const iovs = [_]std.posix.iovec_const{.{
        .base = data.ptr,
        .len = data.len,
    }};
    return writeIovecsBoundedWithStop(fd, &iovs, clock, deadline_ns, stop);
}

pub fn writeWsFrameBounded(
    stream: std.Io.net.Stream,
    opcode: u4,
    payload: []const u8,
    clock: io_mod.Clock,
    deadline_ns: i64,
) error{ WriteTimeout, ConnectionClosed }!void {
    var hdr: [10]u8 = undefined;
    var hlen: usize = 2;
    hdr[0] = 0x80 | @as(u8, opcode);
    if (payload.len < 126) {
        hdr[1] = @intCast(payload.len);
    } else if (payload.len <= std.math.maxInt(u16)) {
        hdr[1] = 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hlen = 4;
    } else {
        hdr[1] = 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hlen = 10;
    }
    if (payload.len > 0) {
        const iovs = [_]std.posix.iovec_const{
            .{ .base = &hdr, .len = hlen },
            .{ .base = payload.ptr, .len = payload.len },
        };
        try writeIovecsBounded(stream.socket.handle, &iovs, clock, deadline_ns);
    } else {
        const iovs = [_]std.posix.iovec_const{
            .{ .base = &hdr, .len = hlen },
        };
        try writeIovecsBounded(stream.socket.handle, &iovs, clock, deadline_ns);
    }
}

test "http_codec rejects duplicate security headers, requires RFC 6455 WS version 13 + Connection Upgrade + RSV=0, and bounds slow writes" {
    const testing = std.testing;

    // 1. Duplicate Authorization, Content-Type, Sec-WebSocket-Key rejected
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /v1/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("POST /v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\n\r\n"),
    );
    try testing.expectError(
        error.InvalidHttp,
        parseHttpHead("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: aaa\r\nSec-WebSocket-Key: bbb\r\n\r\n"),
    );

    // 2. WS upgrade requires Connection: Upgrade AND Sec-WebSocket-Version: 13
    const no_conn_upg = try parseHttpHead("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    try testing.expect(!no_conn_upg.is_websocket);

    const wrong_ver = try parseHttpHead("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 8\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    try testing.expect(!wrong_ver.is_websocket);

    const valid_ws = try parseHttpHead("GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    try testing.expect(valid_ws.is_websocket);

    // 3. Reject non-zero RSV bits in WebSocket frames
    const rsv1_frame = [_]u8{ 0xC2, 0x80, 0, 0, 0, 0 }; // FIN | RSV1 | binary
    try testing.expectError(error.InvalidFrame, parseWsFrame(&rsv1_frame));
    const rsv2_frame = [_]u8{ 0xA2, 0x80, 0, 0, 0, 0 }; // FIN | RSV2 | binary
    try testing.expectError(error.InvalidFrame, parseWsFrame(&rsv2_frame));
    const rsv3_frame = [_]u8{ 0x92, 0x80, 0, 0, 0, 0 }; // FIN | RSV3 | binary
    try testing.expectError(error.InvalidFrame, parseWsFrame(&rsv3_frame));

    // 4. HTML response CSP forbids unsafe-inline in script-src and writeHttpResponseBounded honors stop flag
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var srv = try addr.listen(testing.io, .{ .reuse_address = true });
    defer srv.deinit(testing.io);
    const connect_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(srv.socket.address.getPort()) };

    const client = try connect_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
    defer client.close(testing.io);
    const accepted = try srv.accept(testing.io);
    defer accepted.close(testing.io);

    // Pre-stopped flag interrupts writeHttpResponseBounded immediately
    var stopped = std.atomic.Value(bool).init(true);
    try testing.expectError(
        error.ConnectionClosed,
        writeHttpResponseBounded(accepted, testing.io, 200, "text/html; charset=utf-8", "<html></html>", false, &stopped, 5000),
    );

    var running = std.atomic.Value(bool).init(false);
    try writeHttpResponseBounded(accepted, testing.io, 200, "text/html; charset=utf-8", "<html></html>", false, &running, 5000);
    var rbuf: [1024]u8 = undefined;
    var iov = [_][]u8{&rbuf};
    const n = try client.read(testing.io, &iov);
    const resp = rbuf[0..n];
    try testing.expect(std.mem.find(u8, resp, "script-src 'self';") != null);
    try testing.expect(std.mem.find(u8, resp, "script-src 'self' 'unsafe-inline'") == null);
}

test "http_codec isOriginAllowed supports https same-host behind TLS proxies, default port normalization, and exact allowed_origins (rejecting *)" {
    const testing = std.testing;

    // 1. Same-host http:// and https:// with implicit and explicit default ports
    try testing.expect(isOriginAllowed("https://zdb.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("https://zdb.example.com", "zdb.example.com:443", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("https://zdb.example.com:443", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("http://zdb.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("http://zdb.example.com", "zdb.example.com:80", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("http://zdb.example.com:80", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("https://zdb.example.com:8443", "zdb.example.com:8443", "0.0.0.0:7654", 7654, ""));
    try testing.expect(isOriginAllowed("https://127.0.0.1:7654", "127.0.0.1:7654", "127.0.0.1:7654", 7654, ""));

    // 2. Reject port mismatches, cross-host, null, userinfo, paths/queries, non-http/https schemes
    try testing.expect(!isOriginAllowed("https://evil.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("http://zdb.example.com", "zdb.example.com:443", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("https://zdb.example.com", "zdb.example.com:80", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("https://zdb.example.com:8443", "zdb.example.com:9443", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("null", "zdb.example.com", "0.0.0.0:7654", 7654, "https://spa.example.com"));
    try testing.expect(!isOriginAllowed("https://user@zdb.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("https://zdb.example.com/path", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("https://zdb.example.com?q=1", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("wss://zdb.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, ""));
    try testing.expect(!isOriginAllowed("file:///etc/passwd", "zdb.example.com", "0.0.0.0:7654", 7654, ""));

    // 3. Explicit allowed_origins CSV allows exact cross-origin SPA while rejecting others and rejecting '*'
    const allowed_csv = " https://spa.example.com , https://admin.example.com:8443 , * ";
    try testing.expect(isOriginAllowed("https://spa.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, allowed_csv));
    try testing.expect(isOriginAllowed("https://spa.example.com:443", "zdb.example.com", "0.0.0.0:7654", 7654, allowed_csv));
    try testing.expect(isOriginAllowed("https://admin.example.com:8443", "zdb.example.com", "0.0.0.0:7654", 7654, allowed_csv));
    try testing.expect(!isOriginAllowed("http://spa.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, allowed_csv));
    try testing.expect(!isOriginAllowed("https://evil.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, allowed_csv));
    try testing.expect(!isOriginAllowed("https://evil.example.com", "zdb.example.com", "0.0.0.0:7654", 7654, "*"));
}
