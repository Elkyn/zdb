const std = @import("std");
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

/// Pure-Zig AWS Signature Version 4 (SigV4) request signer for S3-compatible object stores
/// (AWS S3, Cloudflare R2, MinIO, GCS S3-interop, Garage, Ceph RGW).
/// 100% pure Zig with zero C FFI dependencies.
pub const Credentials = struct {
    access_key_id: []const u8,
    secret_access_key: []const u8,
    region: []const u8 = "us-east-1",
    service: []const u8 = "s3",
    session_token: []const u8 = "",

    pub fn isConfigured(self: Credentials) bool {
        return self.access_key_id.len > 0 and self.secret_access_key.len > 0;
    }
};

pub const HeaderEntry = struct {
    /// Lowercase header name (e.g. `"host"`, `"range"`, `"x-amz-date"`).
    name: []const u8,
    /// Trimmed header value.
    value: []const u8,
};

pub const SignedHeaders = struct {
    /// Host header value signed and sent on the wire (`host` or `host:port`).
    host: []u8,
    /// Basic ISO-8601 UTC timestamp (`YYYYMMDDTHHMMSSZ`).
    amz_date: [16]u8,
    /// Lowercase hex SHA-256 of the request payload (64 hex chars).
    content_sha256: [64]u8,
    /// Optional AWS STS session token (`x-amz-security-token`).
    security_token: ?[]u8,
    /// Complete `Authorization` header value (`AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`).
    authorization: []u8,

    pub fn deinit(self: SignedHeaders, allocator: Allocator) void {
        allocator.free(self.host);
        if (self.security_token) |tok| {
            std.crypto.secureZero(u8, tok);
            allocator.free(tok);
        }
        allocator.free(self.authorization);
    }
};

pub const empty_payload_sha256_hex: [64]u8 =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".*;

/// Formats an HTTP `Host` header value matching RFC 9110 / AWS SigV4 rules:
/// omits default ports (80 for HTTP, 443 for HTTPS) and brackets IPv6 literals.
pub fn formatHostHeaderAlloc(
    allocator: Allocator,
    host: []const u8,
    port: u16,
    is_https: bool,
) Allocator.Error![]u8 {
    const default_port: u16 = if (is_https) 443 else 80;
    const is_ipv6 = std.mem.findScalar(u8, host, ':') != null and
        !(host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']');
    if (port == default_port) {
        if (is_ipv6) return std.fmt.allocPrint(allocator, "[{s}]", .{host});
        return allocator.dupe(u8, host);
    }
    if (is_ipv6) return std.fmt.allocPrint(allocator, "[{s}]:{d}", .{ host, port });
    return std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, port });
}

/// Formats Unix epoch seconds (UTC) into AWS SigV4 `YYYYMMDDTHHMMSSZ` (16 bytes).
pub fn formatAmzDate(unix_sec: i64) [16]u8 {
    const clamped: i64 = if (unix_sec < 0) 0 else unix_sec;
    const days: i64 = @divFloor(clamped, 86400);
    const sod: u64 = @intCast(@mod(clamped, 86400));

    const hour: u64 = sod / 3600;
    const minute: u64 = (sod % 3600) / 60;
    const second: u64 = sod % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian calendar).
    const z: i64 = days + 719468;
    const era: i64 = @divFloor(z, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const day: u64 = doy - (153 * mp + 2) / 5 + 1;
    const month: u64 = if (mp < 10) mp + 3 else mp - 9;
    const year: u64 = @intCast(y + @as(i64, if (month <= 2) 1 else 0));

    var out: [16]u8 = undefined;
    _ = std.fmt.bufPrint(
        &out,
        "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}Z",
        .{ year, month, day, hour, minute, second },
    ) catch unreachable;
    return out;
}

/// Computes lowercase hex SHA-256 of `data` (64 ASCII bytes).
pub fn sha256Hex(data: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(data, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

fn isUnreservedUriByte(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or
        (c >= 'a' and c <= 'z') or
        (c >= '0' and c <= '9') or
        c == '-' or c == '_' or c == '.' or c == '~';
}

fn hexDigitValue(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

const upper_hex = "0123456789ABCDEF";

/// Percent-encodes a string according to AWS SigV4 URI encoding rules (RFC 3986 unreserved
/// characters remain unencoded; hex digits are uppercase). When `encode_slash` is false,
/// `'/'` is preserved (used for S3 canonical URI paths).
pub fn uriEncodeAlloc(
    allocator: Allocator,
    input: []const u8,
    encode_slash: bool,
) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);

    for (input) |c| {
        if (isUnreservedUriByte(c) or (!encode_slash and c == '/')) {
            try out.append(allocator, c);
        } else {
            try out.append(allocator, '%');
            try out.append(allocator, upper_hex[c >> 4]);
            try out.append(allocator, upper_hex[c & 0x0F]);
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Percent-decodes `%XX` sequences in `input` (leaving malformed `%` sequences literal).
pub fn percentDecodeAlloc(allocator: Allocator, input: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, input.len);

    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '%' and i + 2 < input.len) {
            if (hexDigitValue(input[i + 1])) |hi| {
                if (hexDigitValue(input[i + 2])) |lo| {
                    try out.append(allocator, (hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        try out.append(allocator, input[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

/// Canonicalizes an S3 request path: ensures a leading `'/'` and URI-encodes each path segment
/// (preserving `'/'`).
pub fn canonicalUriAlloc(allocator: Allocator, raw_path: []const u8) Allocator.Error![]u8 {
    if (raw_path.len == 0) return allocator.dupe(u8, "/");
    const encoded = try uriEncodeAlloc(allocator, raw_path, false);
    if (encoded[0] == '/') return encoded;
    defer allocator.free(encoded);
    return std.fmt.allocPrint(allocator, "/{s}", .{encoded});
}

const QueryPair = struct {
    key: []u8,
    val: []u8,

    fn deinit(self: QueryPair, allocator: Allocator) void {
        allocator.free(self.key);
        allocator.free(self.val);
    }

    fn lessThan(_: void, a: QueryPair, b: QueryPair) bool {
        const ko = std.mem.order(u8, a.key, b.key);
        if (ko != .eq) return ko == .lt;
        return std.mem.order(u8, a.val, b.val) == .lt;
    }
};

/// Canonicalizes an HTTP query string according to AWS SigV4:
/// splits on `&`, percent-decodes then SigV4-URI-encodes each key and value, sorts
/// lexicographically by `(key, value)`, and joins as `key=value&...`.
pub fn canonicalQueryStringAlloc(allocator: Allocator, raw_query: []const u8) Allocator.Error![]u8 {
    if (raw_query.len == 0) return allocator.dupe(u8, "");

    var pairs: std.ArrayList(QueryPair) = .empty;
    defer {
        for (pairs.items) |p| p.deinit(allocator);
        pairs.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw_query, '&');
    while (it.next()) |part| {
        if (part.len == 0) continue;
        var raw_k = part;
        var raw_v: []const u8 = "";
        if (std.mem.findScalar(u8, part, '=')) |eq| {
            raw_k = part[0..eq];
            raw_v = part[eq + 1 ..];
        }
        const dec_k = try percentDecodeAlloc(allocator, raw_k);
        defer allocator.free(dec_k);
        const dec_v = try percentDecodeAlloc(allocator, raw_v);
        defer allocator.free(dec_v);

        const enc_k = try uriEncodeAlloc(allocator, dec_k, true);
        errdefer allocator.free(enc_k);
        const enc_v = try uriEncodeAlloc(allocator, dec_v, true);
        errdefer allocator.free(enc_v);

        try pairs.append(allocator, .{ .key = enc_k, .val = enc_v });
    }

    std.mem.sort(QueryPair, pairs.items, {}, QueryPair.lessThan);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (pairs.items, 0..) |p, idx| {
        if (idx > 0) try out.append(allocator, '&');
        try out.appendSlice(allocator, p.key);
        try out.append(allocator, '=');
        try out.appendSlice(allocator, p.val);
    }
    return out.toOwnedSlice(allocator);
}

fn hmacSha256(key: []const u8, data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    HmacSha256.create(&out, data, key);
    return out;
}

/// Derives the AWS SigV4 signing key:
/// `HMAC(HMAC(HMAC(HMAC("AWS4" + secret, date), region), service), "aws4_request")`.
pub fn deriveSigningKey(
    allocator: Allocator,
    secret_access_key: []const u8,
    date_stamp: []const u8,
    region: []const u8,
    service: []const u8,
) Allocator.Error![32]u8 {
    const k_secret = try std.fmt.allocPrint(allocator, "AWS4{s}", .{secret_access_key});
    defer {
        std.crypto.secureZero(u8, k_secret);
        allocator.free(k_secret);
    }

    var k_date = hmacSha256(k_secret, date_stamp);
    defer std.crypto.secureZero(u8, &k_date);

    var k_region = hmacSha256(&k_date, region);
    defer std.crypto.secureZero(u8, &k_region);

    var k_service = hmacSha256(&k_region, service);
    defer std.crypto.secureZero(u8, &k_service);

    return hmacSha256(&k_service, "aws4_request");
}

const OwnedHeader = struct {
    name: []u8,
    value: []u8,

    fn deinit(self: OwnedHeader, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.value);
    }

    fn lessThan(_: void, a: OwnedHeader, b: OwnedHeader) bool {
        return std.mem.order(u8, a.name, b.name) == .lt;
    }
};

fn trimAndCollapseSpacesAlloc(allocator: Allocator, raw: []const u8) Allocator.Error![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, trimmed.len);
    var in_space = false;
    for (trimmed) |c| {
        if (c == ' ' or c == '\t') {
            if (!in_space) {
                try out.append(allocator, ' ');
                in_space = true;
            }
        } else {
            try out.append(allocator, c);
            in_space = false;
        }
    }
    return out.toOwnedSlice(allocator);
}

pub const CanonicalResult = struct {
    canonical_request: []u8,
    signed_headers: []u8,

    pub fn deinit(self: CanonicalResult, allocator: Allocator) void {
        allocator.free(self.canonical_request);
        allocator.free(self.signed_headers);
    }
};

/// Builds the AWS SigV4 Canonical Request and semicolon-delimited `SignedHeaders` list
/// for an arbitrary slice of headers (lowercased & sorted automatically).
pub fn buildCanonicalRequestAlloc(
    allocator: Allocator,
    method: []const u8,
    raw_path: []const u8,
    raw_query: []const u8,
    headers: []const HeaderEntry,
    payload_sha256_hex: []const u8,
) Allocator.Error!CanonicalResult {
    const canon_uri = try canonicalUriAlloc(allocator, raw_path);
    defer allocator.free(canon_uri);
    const canon_query = try canonicalQueryStringAlloc(allocator, raw_query);
    defer allocator.free(canon_query);

    var norm_hdrs = try allocator.alloc(OwnedHeader, headers.len);
    var init_len: usize = 0;
    defer {
        for (norm_hdrs[0..init_len]) |h| h.deinit(allocator);
        allocator.free(norm_hdrs);
    }

    for (headers, 0..) |h, i| {
        const lower_name = try allocator.alloc(u8, h.name.len);
        errdefer allocator.free(lower_name);
        for (h.name, 0..) |c, ci| lower_name[ci] = std.ascii.toLower(c);
        const clean_val = try trimAndCollapseSpacesAlloc(allocator, h.value);
        norm_hdrs[i] = .{ .name = lower_name, .value = clean_val };
        init_len += 1;
    }
    std.mem.sort(OwnedHeader, norm_hdrs, {}, OwnedHeader.lessThan);

    var signed_hdrs: std.ArrayList(u8) = .empty;
    errdefer signed_hdrs.deinit(allocator);
    var canon_hdrs: std.ArrayList(u8) = .empty;
    defer canon_hdrs.deinit(allocator);

    for (norm_hdrs, 0..) |h, i| {
        if (i > 0) try signed_hdrs.append(allocator, ';');
        try signed_hdrs.appendSlice(allocator, h.name);
        try canon_hdrs.appendSlice(allocator, h.name);
        try canon_hdrs.append(allocator, ':');
        try canon_hdrs.appendSlice(allocator, h.value);
        try canon_hdrs.append(allocator, '\n');
    }

    const signed_headers_owned = try signed_hdrs.toOwnedSlice(allocator);
    errdefer allocator.free(signed_headers_owned);

    const canon_req = try std.fmt.allocPrint(
        allocator,
        "{s}\n{s}\n{s}\n{s}\n{s}\n{s}",
        .{
            method,
            canon_uri,
            canon_query,
            canon_hdrs.items,
            signed_headers_owned,
            payload_sha256_hex,
        },
    );

    return .{
        .canonical_request = canon_req,
        .signed_headers = signed_headers_owned,
    };
}

/// Builds the AWS SigV4 String-to-Sign (`AWS4-HMAC-SHA256`).
pub fn buildStringToSignAlloc(
    allocator: Allocator,
    amz_date: []const u8,
    date_stamp: []const u8,
    region: []const u8,
    service: []const u8,
    canonical_request: []const u8,
) Allocator.Error![]u8 {
    const canon_hash = sha256Hex(canonical_request);
    return std.fmt.allocPrint(
        allocator,
        "AWS4-HMAC-SHA256\n{s}\n{s}/{s}/{s}/aws4_request\n{s}",
        .{ amz_date, date_stamp, region, service, &canon_hash },
    );
}

/// Computes the AWS SigV4 `Authorization` header value for an explicit header set and timestamp.
pub fn signCustomRequestAlloc(
    allocator: Allocator,
    creds: Credentials,
    method: []const u8,
    raw_path: []const u8,
    raw_query: []const u8,
    headers: []const HeaderEntry,
    payload_sha256_hex: []const u8,
    amz_date: []const u8,
) Allocator.Error![]u8 {
    const region = if (creds.region.len > 0) creds.region else "us-east-1";
    const service = if (creds.service.len > 0) creds.service else "s3";
    const date_stamp = amz_date[0..8];

    const canon = try buildCanonicalRequestAlloc(
        allocator,
        method,
        raw_path,
        raw_query,
        headers,
        payload_sha256_hex,
    );
    defer canon.deinit(allocator);

    const sts = try buildStringToSignAlloc(
        allocator,
        amz_date,
        date_stamp,
        region,
        service,
        canon.canonical_request,
    );
    defer allocator.free(sts);

    var signing_key = try deriveSigningKey(
        allocator,
        creds.secret_access_key,
        date_stamp,
        region,
        service,
    );
    defer std.crypto.secureZero(u8, &signing_key);

    const sig_bytes = hmacSha256(&signing_key, sts);
    const sig_hex = std.fmt.bytesToHex(sig_bytes, .lower);

    return std.fmt.allocPrint(
        allocator,
        "AWS4-HMAC-SHA256 Credential={s}/{s}/{s}/{s}/aws4_request, SignedHeaders={s}, Signature={s}",
        .{
            creds.access_key_id,
            date_stamp,
            region,
            service,
            canon.signed_headers,
            &sig_hex,
        },
    );
}

/// Signs an S3 HTTP request at an explicit Unix UTC timestamp (`unix_sec`), returning all
/// required AWS SigV4 headers (`Host`, `x-amz-date`, `x-amz-content-sha256`, optional
/// `x-amz-security-token`, and `Authorization`).
pub fn signRequestAt(
    allocator: Allocator,
    creds: Credentials,
    method: []const u8,
    host_header: []const u8,
    raw_path: []const u8,
    raw_query: []const u8,
    payload: []const u8,
    unix_sec: i64,
) Allocator.Error!SignedHeaders {
    const amz_date = formatAmzDate(unix_sec);
    const content_sha256 = if (payload.len == 0) empty_payload_sha256_hex else sha256Hex(payload);

    var hdr_buf: [4]HeaderEntry = undefined;
    hdr_buf[0] = .{ .name = "host", .value = host_header };
    hdr_buf[1] = .{ .name = "x-amz-content-sha256", .value = &content_sha256 };
    hdr_buf[2] = .{ .name = "x-amz-date", .value = &amz_date };
    var hdr_count: usize = 3;
    if (creds.session_token.len > 0) {
        hdr_buf[3] = .{ .name = "x-amz-security-token", .value = creds.session_token };
        hdr_count = 4;
    }

    const host_dup = try allocator.dupe(u8, host_header);
    errdefer allocator.free(host_dup);

    const tok_dup: ?[]u8 = if (creds.session_token.len > 0)
        try allocator.dupe(u8, creds.session_token)
    else
        null;
    errdefer if (tok_dup) |t| {
        std.crypto.secureZero(u8, t);
        allocator.free(t);
    };

    const auth = try signCustomRequestAlloc(
        allocator,
        creds,
        method,
        raw_path,
        raw_query,
        hdr_buf[0..hdr_count],
        &content_sha256,
        &amz_date,
    );

    return .{
        .host = host_dup,
        .amz_date = amz_date,
        .content_sha256 = content_sha256,
        .security_token = tok_dup,
        .authorization = auth,
    };
}

/// Signs an S3 HTTP request using the current real UTC wall-clock time from `io`.
pub fn signRequest(
    allocator: Allocator,
    io: std.Io,
    creds: Credentials,
    method: []const u8,
    host_header: []const u8,
    raw_path: []const u8,
    raw_query: []const u8,
    payload: []const u8,
) Allocator.Error!SignedHeaders {
    const now_ns = std.Io.Clock.real.now(io).nanoseconds;
    const now_sec: i64 = @intCast(@divFloor(now_ns, std.time.ns_per_s));
    return signRequestAt(allocator, creds, method, host_header, raw_path, raw_query, payload, now_sec);
}

// --- Unit Tests & Official AWS SigV4 Known-Answer Vectors ---

test "SigV4 UTC timestamp formatting and host header formatting" {
    const testing = std.testing;

    // 1970-01-01T00:00:00Z
    try testing.expectEqualStrings("19700101T000000Z", &formatAmzDate(0));
    // 2013-05-24T00:00:00Z (AWS S3 SigV4 doc reference timestamp)
    try testing.expectEqualStrings("20130524T000000Z", &formatAmzDate(1369353600));
    // 2015-08-30T12:36:00Z (AWS SigV4 general test suite timestamp)
    try testing.expectEqualStrings("20150830T123600Z", &formatAmzDate(1440938160));
    // 2000-02-29T23:59:59Z (leap day divisible by 400)
    try testing.expectEqualStrings("20000229T235959Z", &formatAmzDate(11016 * 86400 + 86399));

    // Host header formatting (omit default ports 80/443, keep custom ports, bracket IPv6)
    const h1 = try formatHostHeaderAlloc(testing.allocator, "s3.us-east-1.amazonaws.com", 443, true);
    defer testing.allocator.free(h1);
    try testing.expectEqualStrings("s3.us-east-1.amazonaws.com", h1);

    const h2 = try formatHostHeaderAlloc(testing.allocator, "127.0.0.1", 9000, false);
    defer testing.allocator.free(h2);
    try testing.expectEqualStrings("127.0.0.1:9000", h2);

    const h3 = try formatHostHeaderAlloc(testing.allocator, "::1", 9000, false);
    defer testing.allocator.free(h3);
    try testing.expectEqualStrings("[::1]:9000", h3);

    const h4 = try formatHostHeaderAlloc(testing.allocator, "archive.local", 80, false);
    defer testing.allocator.free(h4);
    try testing.expectEqualStrings("archive.local", h4);
}

test "SigV4 official AWS S3 GET Object known-answer vector" {
    // Official AWS S3 SigV4 documentation example:
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    // Example: GET Object (/test.txt, range:bytes=0-9, 20130524T000000Z)
    const testing = std.testing;
    const creds = Credentials{
        .access_key_id = "AKIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .region = "us-east-1",
        .service = "s3",
    };
    const headers = [_]HeaderEntry{
        .{ .name = "Host", .value = "examplebucket.s3.amazonaws.com" },
        .{ .name = "Range", .value = "bytes=0-9" },
        .{ .name = "x-amz-content-sha256", .value = &empty_payload_sha256_hex },
        .{ .name = "x-amz-date", .value = "20130524T000000Z" },
    };

    const canon = try buildCanonicalRequestAlloc(
        testing.allocator,
        "GET",
        "/test.txt",
        "",
        &headers,
        &empty_payload_sha256_hex,
    );
    defer canon.deinit(testing.allocator);

    try testing.expectEqualStrings("host;range;x-amz-content-sha256;x-amz-date", canon.signed_headers);
    try testing.expectEqualStrings(
        "GET\n" ++
            "/test.txt\n" ++
            "\n" ++
            "host:examplebucket.s3.amazonaws.com\n" ++
            "range:bytes=0-9\n" ++
            "x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n" ++
            "x-amz-date:20130524T000000Z\n" ++
            "\n" ++
            "host;range;x-amz-content-sha256;x-amz-date\n" ++
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        canon.canonical_request,
    );

    const canon_hash = sha256Hex(canon.canonical_request);
    try testing.expectEqualStrings(
        "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972",
        &canon_hash,
    );

    const auth = try signCustomRequestAlloc(
        testing.allocator,
        creds,
        "GET",
        "/test.txt",
        "",
        &headers,
        &empty_payload_sha256_hex,
        "20130524T000000Z",
    );
    defer testing.allocator.free(auth);

    try testing.expectEqualStrings(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        auth,
    );
}

test "SigV4 official AWS S3 PUT Object and GET Bucket List known-answer vectors" {
    const testing = std.testing;
    const creds = Credentials{
        .access_key_id = "AKIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .region = "us-east-1",
        .service = "s3",
    };

    // Official AWS S3 Example: PUT Object (/test$file.text, payload "Welcome to Amazon S3.")
    {
        const payload = "Welcome to Amazon S3.";
        const payload_hash = sha256Hex(payload);
        try testing.expectEqualStrings(
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
            &payload_hash,
        );
        const headers = [_]HeaderEntry{
            .{ .name = "date", .value = "Fri, 24 May 2013 00:00:00 GMT" },
            .{ .name = "host", .value = "examplebucket.s3.amazonaws.com" },
            .{ .name = "x-amz-content-sha256", .value = &payload_hash },
            .{ .name = "x-amz-date", .value = "20130524T000000Z" },
            .{ .name = "x-amz-storage-class", .value = "REDUCED_REDUNDANCY" },
        };
        const auth = try signCustomRequestAlloc(
            testing.allocator,
            creds,
            "PUT",
            "/test$file.text",
            "",
            &headers,
            &payload_hash,
            "20130524T000000Z",
        );
        defer testing.allocator.free(auth);
        try testing.expectEqualStrings(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
            auth,
        );
    }

    // Official AWS S3 Example: GET Bucket (List Objects with query sorting: max-keys=2&prefix=J)
    {
        const signed = try signRequestAt(
            testing.allocator,
            creds,
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/",
            "prefix=J&max-keys=2", // deliberately unsorted to verify canonical query sorting
            "",
            1369353600, // 2013-05-24T00:00:00Z
        );
        defer signed.deinit(testing.allocator);

        try testing.expectEqualStrings("20130524T000000Z", &signed.amz_date);
        try testing.expectEqualStrings(&empty_payload_sha256_hex, &signed.content_sha256);
        try testing.expect(signed.security_token == null);
        try testing.expectEqualStrings(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            signed.authorization,
        );
    }
}

test "SigV4 signRequestAt includes x-amz-security-token when session_token is provided and canonicalizes query encoding" {
    const testing = std.testing;
    const creds = Credentials{
        .access_key_id = "ASIAIOSFODNN7EXAMPLE",
        .secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        .region = "eu-west-1",
        .service = "s3",
        .session_token = "AQoDYXdzEJr///example-token",
    };

    const signed = try signRequestAt(
        testing.allocator,
        creds,
        "PUT",
        "zdb-archive.s3.eu-west-1.amazonaws.com",
        "/zdb-backups/backups/snap-1/MANIFEST",
        "list-type=2&prefix=wal/1/",
        "manifest-bytes",
        1735300000,
    );
    defer signed.deinit(testing.allocator);

    try testing.expectEqualStrings("AQoDYXdzEJr///example-token", signed.security_token.?);
    try testing.expect(std.mem.find(u8, signed.authorization, "Credential=ASIAIOSFODNN7EXAMPLE/20241227/eu-west-1/s3/aws4_request") != null);
    try testing.expect(std.mem.find(u8, signed.authorization, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token") != null);

    // Canonical query string encodes '/' as '%2F' and sorts parameters deterministically
    const cq1 = try canonicalQueryStringAlloc(testing.allocator, "prefix=wal/1/&list-type=2");
    defer testing.allocator.free(cq1);
    const cq2 = try canonicalQueryStringAlloc(testing.allocator, "list-type=2&prefix=wal%2f1%2F");
    defer testing.allocator.free(cq2);
    try testing.expectEqualStrings("list-type=2&prefix=wal%2F1%2F", cq1);
    try testing.expectEqualStrings(cq1, cq2);
}
