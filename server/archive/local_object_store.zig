const std = @import("std");
const Allocator = std.mem.Allocator;
const net_util = @import("../net_util.zig");
const sigv4 = @import("sigv4.zig");

pub const SigV4Credentials = sigv4.Credentials;

pub const ObjectStoreError = error{
    NotFound,
    InvalidPath,
    InvalidEndpoint,
    HttpError,
    TlsFailed,
    ResponseTooLarge,
    HeadersTooLarge,
    RequestTimedOut,
    UnexpectedEof,
    OutOfMemory,
};

pub const EndpointScheme = enum {
    http,
    https,

    pub fn defaultPort(self: EndpointScheme) u16 {
        return switch (self) {
            .http => 80,
            .https => 443,
        };
    }

    pub fn name(self: EndpointScheme) []const u8 {
        return switch (self) {
            .http => "http",
            .https => "https",
        };
    }
};

pub const ParsedEndpoint = struct {
    scheme: EndpointScheme,
    host: []const u8,
    port: u16,
};

pub const StreamDownloadResult = struct {
    bytes_written: u64,
    sha256: [32]u8,
};

pub const default_io_timeout_ms: u32 = 30_000;
pub const default_max_response_header_bytes: usize = 64 * 1024;
pub const default_max_response_body_bytes: usize = 64 * 1024 * 1024;

const max_http_header_bytes: usize = 32 * 1024;
const max_http_body_bytes: usize = 64 * 1024 * 1024;
const stream_chunk_bytes: usize = 16 * 1024;

const WorkerSlot = struct {
    thread: std.Thread,
    done: std.atomic.Value(bool) = .init(false),
};

/// Local HTTP S3/GCS-compatible object store emulator backed by a local directory.
/// Strictly localhost/local-dir only — zero live cloud calls.
pub const LocalObjectStoreServer = struct {
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    net_server: std.Io.net.Server,
    bound_port: u16,
    stop_requested: std.atomic.Value(bool) = .init(false),
    dir_mutex: std.Io.Mutex = .init,
    threads_mutex: std.Io.Mutex = .init,
    conn_threads: std.ArrayList(*WorkerSlot) = .empty,

    pub fn start(
        allocator: Allocator,
        io: std.Io,
        root_path: []const u8,
        listen_addr: []const u8,
    ) !*LocalObjectStoreServer {
        try std.Io.Dir.cwd().createDirPath(io, root_path);
        var base_dir = try std.Io.Dir.cwd().openDir(io, root_path, .{ .iterate = true });
        errdefer base_dir.close(io);

        const addr = try parseListenAddress(listen_addr);
        const net_server = try addr.listen(io, .{
            .reuse_address = true,
            .kernel_backlog = 128,
        });

        const self = try allocator.create(LocalObjectStoreServer);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .base_dir = base_dir,
            .net_server = net_server,
            .bound_port = net_server.socket.address.getPort(),
        };
        return self;
    }

    pub fn endpointAlloc(self: *const LocalObjectStoreServer, allocator: Allocator) Allocator.Error![]u8 {
        return std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{self.bound_port});
    }

    pub fn requestStop(self: *LocalObjectStoreServer) void {
        self.stop_requested.store(true, .release);
    }

    fn reapFinishedThreads(self: *LocalObjectStoreServer) void {
        self.threads_mutex.lockUncancelable(self.io);
        defer self.threads_mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.conn_threads.items.len) {
            const slot = self.conn_threads.items[i];
            if (slot.done.load(.acquire)) {
                slot.thread.join();
                self.allocator.destroy(slot);
                _ = self.conn_threads.swapRemove(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn serve(self: *LocalObjectStoreServer) void {
        var fds = [_]std.posix.pollfd{.{
            .fd = self.net_server.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};

        while (!self.stop_requested.load(.acquire)) {
            self.reapFinishedThreads();
            const ready = std.posix.poll(&fds, 50) catch break;
            if (ready == 0) continue;
            if ((fds[0].revents & std.posix.POLL.IN) == 0) continue;

            const stream = self.net_server.accept(self.io) catch continue;
            const slot = self.allocator.create(WorkerSlot) catch {
                stream.close(self.io);
                continue;
            };
            slot.* = .{ .thread = undefined };
            self.threads_mutex.lockUncancelable(self.io);
            self.conn_threads.ensureUnusedCapacity(self.allocator, 1) catch {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            slot.thread = std.Thread.spawn(.{}, handleConn, .{ self, stream, slot }) catch {
                self.threads_mutex.unlock(self.io);
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            self.conn_threads.appendAssumeCapacity(slot);
            self.threads_mutex.unlock(self.io);
        }
    }

    pub fn destroy(self: *LocalObjectStoreServer) void {
        self.requestStop();
        self.threads_mutex.lockUncancelable(self.io);
        const slots = self.conn_threads.toOwnedSlice(self.allocator) catch &.{};
        self.threads_mutex.unlock(self.io);

        for (slots) |slot| {
            slot.thread.join();
            self.allocator.destroy(slot);
        }
        if (slots.len > 0) self.allocator.free(slots);

        self.net_server.deinit(self.io);
        self.base_dir.close(self.io);
        self.allocator.destroy(self);
    }

    fn handleConn(self: *LocalObjectStoreServer, stream: std.Io.net.Stream, slot: *WorkerSlot) void {
        defer slot.done.store(true, .release);
        defer stream.close(self.io);
        const allocator = self.allocator;

        var raw_buf: std.ArrayList(u8) = .empty;
        defer raw_buf.deinit(allocator);

        var tmp: [4096]u8 = undefined;
        var hdr_end: ?usize = null;

        while (hdr_end == null) {
            if (self.stop_requested.load(.acquire)) return;
            var fds = [_]std.posix.pollfd{.{
                .fd = stream.socket.handle,
                .events = std.posix.POLL.IN,
                .revents = 0,
            }};
            const ready = std.posix.poll(&fds, 50) catch return;
            if (ready == 0) continue;

            var iov = [_][]u8{&tmp};
            const n = stream.read(self.io, &iov) catch return;
            if (n == 0) return;
            raw_buf.appendSlice(allocator, tmp[0..n]) catch return;
            if (raw_buf.items.len > max_http_header_bytes) {
                writeHttpResp(stream, self.io, 431, "text/plain", "Headers Too Large", null, false) catch {};
                return;
            }
            if (std.mem.find(u8, raw_buf.items, "\r\n\r\n")) |idx| {
                hdr_end = idx + 4;
            }
        }

        const hend = hdr_end.?;
        // Duplicate headers before reading body so `raw_buf` growth cannot free slices held by `req` (CWE-416).
        const head_copy = allocator.dupe(u8, raw_buf.items[0..hend]) catch return;
        defer allocator.free(head_copy);
        const req = parseHttpReq(head_copy) catch {
            writeHttpResp(stream, self.io, 400, "text/plain", "Bad Request", null, false) catch {};
            return;
        };

        if (req.content_length > max_http_body_bytes) {
            writeHttpResp(stream, self.io, 413, "text/plain", "Payload Too Large", null, false) catch {};
            return;
        }
        while (raw_buf.items.len < hend + req.content_length) {
            const remaining = (hend + req.content_length) - raw_buf.items.len;
            const to_read = @min(tmp.len, remaining);
            var iov = [_][]u8{tmp[0..to_read]};
            const n = stream.read(self.io, &iov) catch return;
            if (n == 0) break;
            raw_buf.appendSlice(allocator, tmp[0..n]) catch return;
        }
        const body = raw_buf.items[hend..@min(raw_buf.items.len, hend + req.content_length)];

        // Healthcheck endpoint (useful for docker-compose / local smoke checks)
        if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path, "/healthz")) {
            writeHttpResp(stream, self.io, 200, "application/json", "{\"status\":\"ok\"}", null, false) catch {};
            return;
        }

        const trimmed = std.mem.trimStart(u8, req.path, "/");
        if (trimmed.len == 0) {
            writeHttpResp(stream, self.io, 400, "text/plain", "Bucket required", null, false) catch {};
            return;
        }

        const slash_opt = std.mem.findScalar(u8, trimmed, '/');
        const bucket = if (slash_opt) |idx| trimmed[0..idx] else trimmed;
        const obj_key = if (slash_opt) |idx| trimmed[idx + 1 ..] else "";

        if (!isSafePathSegment(bucket)) {
            writeHttpResp(stream, self.io, 400, "text/plain", "Invalid bucket", null, false) catch {};
            return;
        }

        // Bucket-level operations: HEAD /{bucket}, PUT /{bucket}, or GET /{bucket}?list-type=2&prefix=...
        if (obj_key.len == 0) {
            if (std.mem.eql(u8, req.method, "HEAD")) {
                self.dir_mutex.lockUncancelable(self.io);
                const exists = blk: {
                    var bdir = openNoFollowSubdir(self.io, self.base_dir, bucket, false) catch |err| switch (err) {
                        error.FileNotFound => break :blk false,
                        else => {
                            self.dir_mutex.unlock(self.io);
                            writeHttpResp(stream, self.io, 500, "text/plain", "", null, true) catch {};
                            return;
                        },
                    };
                    bdir.close(self.io);
                    break :blk true;
                };
                self.dir_mutex.unlock(self.io);
                if (exists) {
                    writeHttpResp(stream, self.io, 200, "text/plain", "", null, true) catch {};
                } else {
                    writeHttpResp(stream, self.io, 404, "text/plain", "", null, true) catch {};
                }
                return;
            }
            if (std.mem.eql(u8, req.method, "PUT")) {
                self.dir_mutex.lockUncancelable(self.io);
                defer self.dir_mutex.unlock(self.io);
                var bdir = openNoFollowSubdir(self.io, self.base_dir, bucket, true) catch {
                    writeHttpResp(stream, self.io, 500, "text/plain", "Mkdir Failed", null, false) catch {};
                    return;
                };
                bdir.close(self.io);
                writeHttpResp(stream, self.io, 200, "text/plain", "", null, false) catch {};
                return;
            }
            if (std.mem.eql(u8, req.method, "GET")) {
                const raw_prefix = extractQueryParam(req.query, "prefix") orelse "";
                const prefix = sigv4.percentDecodeAlloc(allocator, raw_prefix) catch return;
                defer allocator.free(prefix);
                self.dir_mutex.lockUncancelable(self.io);
                const keys = listBucketObjects(allocator, self.io, self.base_dir, bucket, prefix) catch |err| {
                    self.dir_mutex.unlock(self.io);
                    if (err == error.FileNotFound) {
                        writeHttpResp(stream, self.io, 404, "text/plain", "NoSuchBucket", null, false) catch {};
                    } else {
                        writeHttpResp(stream, self.io, 500, "text/plain", "List Failed", null, false) catch {};
                    }
                    return;
                };
                self.dir_mutex.unlock(self.io);
                defer {
                    for (keys) |k| allocator.free(k);
                    allocator.free(keys);
                }

                const xml = renderListXml(allocator, bucket, prefix, keys) catch return;
                defer allocator.free(xml);
                writeHttpResp(stream, self.io, 200, "application/xml", xml, null, false) catch {};
                return;
            }
            writeHttpResp(stream, self.io, 405, "text/plain", "Method Not Allowed", null, false) catch {};
            return;
        }

        if (!isSafeRelativePath(obj_key)) {
            writeHttpResp(stream, self.io, 400, "text/plain", "Invalid object key", null, false) catch {};
            return;
        }

        const rel_path = std.fmt.allocPrint(allocator, "{s}/{s}", .{ bucket, obj_key }) catch return;
        defer allocator.free(rel_path);

        if (std.mem.eql(u8, req.method, "PUT")) {
            self.dir_mutex.lockUncancelable(self.io);
            defer self.dir_mutex.unlock(self.io);
            writeFileAtomic(allocator, self.io, self.base_dir, rel_path, body) catch {
                writeHttpResp(stream, self.io, 500, "text/plain", "Put Failed", null, false) catch {};
                return;
            };
            var etag_buf: [32]u8 = undefined;
            const etag = formatEtag(&etag_buf, body);
            writeHttpResp(stream, self.io, 200, "application/octet-stream", "", etag, false) catch {};
            return;
        }

        if (std.mem.eql(u8, req.method, "GET") or std.mem.eql(u8, req.method, "HEAD")) {
            const is_head = std.mem.eql(u8, req.method, "HEAD");
            self.dir_mutex.lockUncancelable(self.io);
            const data = readFileAll(allocator, self.io, self.base_dir, rel_path) catch |err| {
                self.dir_mutex.unlock(self.io);
                if (err == error.FileNotFound) {
                    writeHttpResp(stream, self.io, 404, "text/plain", "NoSuchKey", null, is_head) catch {};
                } else {
                    writeHttpResp(stream, self.io, 500, "text/plain", "Get Failed", null, is_head) catch {};
                }
                return;
            };
            self.dir_mutex.unlock(self.io);
            defer allocator.free(data);

            var etag_buf: [32]u8 = undefined;
            const etag = formatEtag(&etag_buf, data);
            writeHttpResp(stream, self.io, 200, "application/octet-stream", data, etag, is_head) catch {};
            return;
        }

        if (std.mem.eql(u8, req.method, "DELETE")) {
            self.dir_mutex.lockUncancelable(self.io);
            defer self.dir_mutex.unlock(self.io);
            deleteFileNoFollow(self.io, self.base_dir, rel_path) catch |err| {
                if (err == error.FileNotFound) {
                    writeHttpResp(stream, self.io, 404, "text/plain", "NoSuchKey", null, false) catch {};
                } else {
                    writeHttpResp(stream, self.io, 500, "text/plain", "Delete Failed", null, false) catch {};
                }
                return;
            };
            writeHttpResp(stream, self.io, 204, "text/plain", "", null, false) catch {};
            return;
        }

        writeHttpResp(stream, self.io, 405, "text/plain", "Method Not Allowed", null, false) catch {};
    }
};

/// ObjectStoreClient supporting HTTP/HTTPS S3/GCS calls (via `std.http.Client` with real TLS
/// certificate-chain + SNI hostname verification for `https://`) and direct local-dir fallback.
pub const ObjectStoreClient = struct {
    pub const Mode = union(enum) {
        http: struct {
            scheme: EndpointScheme,
            host: []u8,
            port: u16,
            bucket: []u8,
        },
        local_dir: struct {
            root_path: []u8,
            bucket: []u8,
        },
    };

    pub const HttpConfig = struct {
        /// Optional raw `Authorization` header value (e.g. `"Bearer <token>"`).
        authorization: ?[]const u8 = null,
        /// Optional bearer token formatted as `"Bearer <token>"` when `authorization` is null.
        bearer_token: ?[]const u8 = null,
        /// Optional AWS Signature Version 4 credentials for S3-compatible endpoints.
        /// Takes precedence over static `authorization` / `bearer_token` when configured.
        sigv4: ?SigV4Credentials = null,
        /// Optional HMAC-SHA256 signing key for authenticating backup descriptors.
        signing_key: ?[]const u8 = null,
        /// Socket read/write timeout and overall request deadline in milliseconds (default 30s).
        io_timeout_ms: u32 = default_io_timeout_ms,
        /// Strict maximum HTTP response header size in bytes (default 64 KiB).
        max_header_bytes: usize = default_max_response_header_bytes,
        /// Strict maximum HTTP response body size in bytes (default 64 MiB).
        max_body_bytes: usize = default_max_response_body_bytes,
    };

    const OwnedSigV4 = struct {
        access_key_id: []u8,
        secret_access_key: []u8,
        region: []u8,
        service: []u8,
        session_token: []u8,

        fn cloneFrom(allocator: Allocator, creds: SigV4Credentials) !OwnedSigV4 {
            if (!isSafeHeaderValue(creds.access_key_id) or
                !isSafeHeaderValue(creds.region) or
                !isSafeHeaderValue(creds.service) or
                !isSafeHeaderValue(creds.session_token))
            {
                return error.InvalidEndpoint;
            }
            const ak = try allocator.dupe(u8, creds.access_key_id);
            errdefer {
                std.crypto.secureZero(u8, ak);
                allocator.free(ak);
            }
            const sk = try allocator.dupe(u8, creds.secret_access_key);
            errdefer {
                std.crypto.secureZero(u8, sk);
                allocator.free(sk);
            }
            const reg = try allocator.dupe(u8, if (creds.region.len > 0) creds.region else "us-east-1");
            errdefer allocator.free(reg);
            const svc = try allocator.dupe(u8, if (creds.service.len > 0) creds.service else "s3");
            errdefer allocator.free(svc);
            const tok = try allocator.dupe(u8, creds.session_token);
            return .{
                .access_key_id = ak,
                .secret_access_key = sk,
                .region = reg,
                .service = svc,
                .session_token = tok,
            };
        }

        fn deinit(self: OwnedSigV4, allocator: Allocator) void {
            std.crypto.secureZero(u8, self.access_key_id);
            allocator.free(self.access_key_id);
            std.crypto.secureZero(u8, self.secret_access_key);
            allocator.free(self.secret_access_key);
            allocator.free(self.region);
            allocator.free(self.service);
            if (self.session_token.len > 0) std.crypto.secureZero(u8, self.session_token);
            allocator.free(self.session_token);
        }

        fn asCredentials(self: *const OwnedSigV4) SigV4Credentials {
            return .{
                .access_key_id = self.access_key_id,
                .secret_access_key = self.secret_access_key,
                .region = self.region,
                .service = self.service,
                .session_token = self.session_token,
            };
        }
    };

    allocator: Allocator,
    io: std.Io,
    mode: Mode,
    authorization: ?[]u8 = null,
    sigv4_creds: ?OwnedSigV4 = null,
    signing_key: ?[]u8 = null,
    io_timeout_ms: u32 = default_io_timeout_ms,
    max_header_bytes: usize = default_max_response_header_bytes,
    max_body_bytes: usize = default_max_response_body_bytes,

    pub fn initHttp(
        allocator: Allocator,
        io: std.Io,
        endpoint_url: []const u8,
        bucket: []const u8,
    ) !ObjectStoreClient {
        return initHttpWithConfig(allocator, io, endpoint_url, bucket, .{});
    }

    pub fn initHttpWithConfig(
        allocator: Allocator,
        io: std.Io,
        endpoint_url: []const u8,
        bucket: []const u8,
        cfg: HttpConfig,
    ) !ObjectStoreClient {
        if (!isSafePathSegment(bucket)) return error.InvalidPath;
        const parsed = try parseEndpointUrl(endpoint_url);
        const host_dup = try allocator.dupe(u8, parsed.host);
        errdefer allocator.free(host_dup);
        const bucket_dup = try allocator.dupe(u8, bucket);
        errdefer allocator.free(bucket_dup);

        var auth_dup: ?[]u8 = null;
        errdefer if (auth_dup) |a| {
            std.crypto.secureZero(u8, a);
            allocator.free(a);
        };
        if (cfg.authorization) |raw_auth| {
            if (!isSafeHeaderValue(raw_auth)) return error.InvalidEndpoint;
            auth_dup = try allocator.dupe(u8, raw_auth);
        } else if (cfg.bearer_token) |tok| {
            if (tok.len == 0 or !isSafeHeaderValue(tok)) return error.InvalidEndpoint;
            auth_dup = try std.fmt.allocPrint(allocator, "Bearer {s}", .{tok});
        }

        var sigv4_owned: ?OwnedSigV4 = null;
        errdefer if (sigv4_owned) |s| s.deinit(allocator);
        if (cfg.sigv4) |creds| {
            if (creds.isConfigured()) {
                sigv4_owned = try OwnedSigV4.cloneFrom(allocator, creds);
            }
        }

        var key_dup: ?[]u8 = null;
        errdefer if (key_dup) |k| {
            std.crypto.secureZero(u8, k);
            allocator.free(k);
        };
        if (cfg.signing_key) |k| {
            if (k.len > 0) {
                key_dup = try allocator.dupe(u8, k);
            }
        }

        return .{
            .allocator = allocator,
            .io = io,
            .mode = .{ .http = .{
                .scheme = parsed.scheme,
                .host = host_dup,
                .port = parsed.port,
                .bucket = bucket_dup,
            } },
            .authorization = auth_dup,
            .sigv4_creds = sigv4_owned,
            .signing_key = key_dup,
            .io_timeout_ms = if (cfg.io_timeout_ms == 0) default_io_timeout_ms else cfg.io_timeout_ms,
            .max_header_bytes = @max(@as(usize, 512), cfg.max_header_bytes),
            .max_body_bytes = cfg.max_body_bytes,
        };
    }

    pub fn initLocalDir(
        allocator: Allocator,
        io: std.Io,
        root_path: []const u8,
        bucket: []const u8,
    ) Allocator.Error!ObjectStoreClient {
        const root_dup = try allocator.dupe(u8, root_path);
        errdefer allocator.free(root_dup);
        const bucket_dup = try allocator.dupe(u8, bucket);
        return .{
            .allocator = allocator,
            .io = io,
            .mode = .{ .local_dir = .{
                .root_path = root_dup,
                .bucket = bucket_dup,
            } },
        };
    }

    pub fn setBearerToken(self: *ObjectStoreClient, token: []const u8) !void {
        if (token.len == 0 or !isSafeHeaderValue(token)) return error.InvalidEndpoint;
        const next = try std.fmt.allocPrint(self.allocator, "Bearer {s}", .{token});
        if (self.authorization) |old| {
            std.crypto.secureZero(u8, old);
            self.allocator.free(old);
        }
        self.authorization = next;
    }

    pub fn setAuthorizationHeader(self: *ObjectStoreClient, value: []const u8) !void {
        if (value.len == 0 or !isSafeHeaderValue(value)) return error.InvalidEndpoint;
        const next = try self.allocator.dupe(u8, value);
        if (self.authorization) |old| {
            std.crypto.secureZero(u8, old);
            self.allocator.free(old);
        }
        self.authorization = next;
    }

    pub fn setSigningKey(self: *ObjectStoreClient, key: []const u8) Allocator.Error!void {
        const next: ?[]u8 = if (key.len > 0) try self.allocator.dupe(u8, key) else null;
        if (self.signing_key) |old| {
            std.crypto.secureZero(u8, old);
            self.allocator.free(old);
        }
        self.signing_key = next;
    }

    pub fn setSigV4Credentials(self: *ObjectStoreClient, creds: SigV4Credentials) !void {
        const next: ?OwnedSigV4 = if (creds.isConfigured())
            try OwnedSigV4.cloneFrom(self.allocator, creds)
        else
            null;
        if (self.sigv4_creds) |old| {
            old.deinit(self.allocator);
        }
        self.sigv4_creds = next;
    }

    pub fn deinit(self: *ObjectStoreClient) void {
        if (self.authorization) |a| {
            std.crypto.secureZero(u8, a);
            self.allocator.free(a);
            self.authorization = null;
        }
        if (self.sigv4_creds) |s| {
            s.deinit(self.allocator);
            self.sigv4_creds = null;
        }
        if (self.signing_key) |k| {
            std.crypto.secureZero(u8, k);
            self.allocator.free(k);
            self.signing_key = null;
        }
        switch (self.mode) {
            .http => |h| {
                self.allocator.free(h.host);
                self.allocator.free(h.bucket);
            },
            .local_dir => |ld| {
                self.allocator.free(ld.root_path);
                self.allocator.free(ld.bucket);
            },
        }
    }

    pub fn ensureBucket(self: *const ObjectStoreClient) !void {
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}", .{h.bucket});
                defer self.allocator.free(path);
                // Real GCS/S3 buckets are typically pre-provisioned (and GCS rejects `PUT /<bucket>`
                // without `x-goog-project-id` with 400). Probe with `HEAD /<bucket>` first so
                // existing cloud buckets succeed without requiring bucket-create permissions.
                // Propagate transport errors and non-404 HTTP errors (401/403/5xx) directly;
                // ONLY attempt `PUT /<bucket>` creation when `HEAD` explicitly returns 404.
                const head_meta = try self.executeHttp(.HEAD, path, null, &.{}, .discard, null);
                if (head_meta.status >= 200 and head_meta.status < 300) return;
                if (head_meta.status != 404) return error.HttpError;

                const meta = try self.executeHttp(.PUT, path, null, &.{}, .discard, null);
                if (meta.status == 409) return; // BucketAlreadyOwnedByYou
                if (meta.status >= 400) return error.HttpError;
            },
            .local_dir => |ld| {
                try std.Io.Dir.cwd().createDirPath(self.io, ld.root_path);
                var root_dir = try std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true });
                defer root_dir.close(self.io);
                var bdir = try openNoFollowSubdir(self.io, root_dir, ld.bucket, true);
                bdir.close(self.io);
            },
        }
    }

    pub fn putObject(self: *const ObjectStoreClient, key: []const u8, data: []const u8) !void {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                const meta = try self.executeHttp(.PUT, path, null, data, .discard, null);
                if (meta.status >= 400) return error.HttpError;
            },
            .local_dir => |ld| {
                try std.Io.Dir.cwd().createDirPath(self.io, ld.root_path);
                var root_dir = try std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true });
                defer root_dir.close(self.io);
                var bdir = try openNoFollowSubdir(self.io, root_dir, ld.bucket, true);
                defer bdir.close(self.io);
                try writeFileAtomic(self.allocator, self.io, bdir, key, data);
            },
        }
    }

    pub fn getObject(self: *const ObjectStoreClient, allocator: Allocator, key: []const u8) ![]u8 {
        return self.getObjectWithLimit(allocator, key, self.max_body_bytes);
    }

    pub fn getObjectWithLimit(
        self: *const ObjectStoreClient,
        allocator: Allocator,
        key: []const u8,
        max_bytes: usize,
    ) ![]u8 {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        const effective_limit = @min(max_bytes, self.max_body_bytes);
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                var out: []u8 = &.{};
                var has_out = false;
                errdefer if (has_out) allocator.free(out);
                const meta = try self.executeHttp(
                    .GET,
                    path,
                    null,
                    &.{},
                    .{ .memory = .{ .allocator = allocator, .out = &out, .allocated = &has_out } },
                    effective_limit,
                );
                if (meta.status == 404) {
                    if (has_out) allocator.free(out);
                    return error.NotFound;
                }
                if (meta.status >= 400) {
                    if (has_out) allocator.free(out);
                    return error.HttpError;
                }
                return out;
            },
            .local_dir => |ld| {
                var root_dir = std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true }) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer root_dir.close(self.io);
                var bdir = openNoFollowSubdir(self.io, root_dir, ld.bucket, false) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer bdir.close(self.io);
                return readFileAllBounded(allocator, self.io, bdir, key, effective_limit) catch |err| switch (err) {
                    error.FileNotFound => error.NotFound,
                    else => err,
                };
            },
        }
    }

    /// Streams an object directly into `dest_file` using a constant-size stack buffer while computing
    /// SHA-256 on the fly and strictly enforcing `max_bytes`.
    pub fn getObjectToFile(
        self: *const ObjectStoreClient,
        key: []const u8,
        dest_file: std.Io.File,
        max_bytes: u64,
    ) !StreamDownloadResult {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        const effective_limit: u64 = @min(max_bytes, @as(u64, self.max_body_bytes));
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                var digest: [32]u8 = undefined;
                var written: u64 = 0;
                const meta = try self.executeHttp(
                    .GET,
                    path,
                    null,
                    &.{},
                    .{ .file = .{
                        .file = dest_file,
                        .sha256 = &digest,
                        .bytes_written = &written,
                    } },
                    effective_limit,
                );
                if (meta.status == 404) return error.NotFound;
                if (meta.status >= 400) return error.HttpError;
                return .{
                    .bytes_written = written,
                    .sha256 = digest,
                };
            },
            .local_dir => |ld| {
                var root_dir = std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true }) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer root_dir.close(self.io);
                var bdir = openNoFollowSubdir(self.io, root_dir, ld.bucket, false) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer bdir.close(self.io);
                const src = openFileNoFollow(self.io, bdir, key) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer src.close(self.io);

                const sz = try src.length(self.io);
                if (sz > effective_limit) return error.ResponseTooLarge;

                var hasher = std.crypto.hash.sha2.Sha256.init(.{});
                var buf: [stream_chunk_bytes]u8 = undefined;
                var offset: u64 = 0;
                while (offset < sz) {
                    const remaining = sz - offset;
                    const want: usize = @intCast(@min(@as(u64, buf.len), remaining));
                    const n = try src.readPositionalAll(self.io, buf[0..want], offset);
                    if (n == 0) return error.UnexpectedEof;
                    if (offset + n > effective_limit) return error.ResponseTooLarge;
                    hasher.update(buf[0..n]);
                    try dest_file.writePositionalAll(self.io, buf[0..n], offset);
                    offset += n;
                }
                var digest: [32]u8 = undefined;
                hasher.final(&digest);
                return .{
                    .bytes_written = offset,
                    .sha256 = digest,
                };
            },
        }
    }

    pub fn headObject(self: *const ObjectStoreClient, key: []const u8) !?u64 {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                const meta = try self.executeHttp(.HEAD, path, null, &.{}, .discard, null);
                if (meta.status == 404) return null;
                if (meta.status >= 400) return error.HttpError;
                return meta.content_length;
            },
            .local_dir => |ld| {
                var root_dir = std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true }) catch |err| switch (err) {
                    error.FileNotFound => return null,
                    else => return err,
                };
                defer root_dir.close(self.io);
                var bdir = openNoFollowSubdir(self.io, root_dir, ld.bucket, false) catch |err| switch (err) {
                    error.FileNotFound => return null,
                    else => return err,
                };
                defer bdir.close(self.io);
                const f = openFileNoFollow(self.io, bdir, key) catch |err| switch (err) {
                    error.FileNotFound => return null,
                    else => return err,
                };
                defer f.close(self.io);
                return try f.length(self.io);
            },
        }
    }

    pub fn deleteObject(self: *const ObjectStoreClient, key: []const u8) !void {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                const meta = try self.executeHttp(.DELETE, path, null, &.{}, .discard, null);
                if (meta.status == 404) return error.NotFound;
                if (meta.status >= 400) return error.HttpError;
            },
            .local_dir => |ld| {
                var root_dir = std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true }) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer root_dir.close(self.io);
                var bdir = openNoFollowSubdir(self.io, root_dir, ld.bucket, false) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer bdir.close(self.io);
                deleteFileNoFollow(self.io, bdir, key) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
            },
        }
    }

    pub fn listObjects(self: *const ObjectStoreClient, allocator: Allocator, prefix: []const u8) ![][]u8 {
        if (!isSafeHeaderValue(prefix)) return error.InvalidPath;
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}", .{h.bucket});
                defer self.allocator.free(path);
                const query = if (self.sigv4_creds != null) blk_q: {
                    const enc_prefix = try sigv4.uriEncodeAlloc(self.allocator, prefix, true);
                    defer self.allocator.free(enc_prefix);
                    break :blk_q try std.fmt.allocPrint(self.allocator, "list-type=2&prefix={s}", .{enc_prefix});
                } else try std.fmt.allocPrint(self.allocator, "list-type=2&prefix={s}", .{prefix});
                defer self.allocator.free(query);
                var body: []u8 = &.{};
                var allocated = false;
                defer if (allocated) self.allocator.free(body);
                const meta = try self.executeHttp(
                    .GET,
                    path,
                    query,
                    &.{},
                    .{ .memory = .{ .allocator = self.allocator, .out = &body, .allocated = &allocated } },
                    self.max_body_bytes,
                );
                if (meta.status == 404) return try allocator.alloc([]u8, 0);
                if (meta.status >= 400) return error.HttpError;
                return parseListXmlKeys(allocator, body);
            },
            .local_dir => |ld| {
                var dir = std.Io.Dir.cwd().openDir(self.io, ld.root_path, .{ .iterate = true }) catch |err| switch (err) {
                    error.FileNotFound => return try allocator.alloc([]u8, 0),
                    else => return err,
                };
                defer dir.close(self.io);
                return listBucketObjects(allocator, self.io, dir, ld.bucket, prefix) catch |err| switch (err) {
                    error.FileNotFound => try allocator.alloc([]u8, 0),
                    else => err,
                };
            },
        }
    }

    const HttpMeta = struct {
        status: u16,
        content_length: u64,
    };

    const StreamSink = union(enum) {
        discard,
        memory: struct {
            allocator: Allocator,
            out: *[]u8,
            allocated: *bool,
        },
        file: struct {
            file: std.Io.File,
            sha256: *[32]u8,
            bytes_written: *u64,
        },
    };

    fn executeHttp(
        self: *const ObjectStoreClient,
        method: std.http.Method,
        path: []const u8,
        query: ?[]const u8,
        req_body: []const u8,
        sink: StreamSink,
        max_body_override: ?u64,
    ) !HttpMeta {
        const h = self.mode.http;
        if (h.scheme == .https and std.http.Client.disable_tls) {
            return error.TlsFailed;
        }

        const effective_max_body: u64 = @min(
            @as(u64, self.max_body_bytes),
            max_body_override orelse @as(u64, self.max_body_bytes),
        );

        const uri = std.Uri{
            .scheme = h.scheme.name(),
            .host = .{ .raw = h.host },
            .port = h.port,
            .path = .{ .raw = path },
            .query = if (query) |q| .{ .raw = q } else null,
        };

        var http_client: std.http.Client = .{
            .allocator = self.allocator,
            .io = self.io,
            .read_buffer_size = self.max_header_bytes,
        };
        defer http_client.deinit();

        var headers: std.http.Client.Request.Headers = .{
            .accept_encoding = .omit,
        };
        var signed_opt: ?sigv4.SignedHeaders = null;
        defer if (signed_opt) |s| s.deinit(self.allocator);
        var extra_hdr_buf: [3]std.http.Header = undefined;
        var extra_hdr_len: usize = 0;

        if (self.sigv4_creds) |*creds| {
            const host_hdr = try sigv4.formatHostHeaderAlloc(self.allocator, h.host, h.port, h.scheme == .https);
            defer self.allocator.free(host_hdr);
            signed_opt = try sigv4.signRequest(
                self.allocator,
                self.io,
                creds.asCredentials(),
                @tagName(method),
                host_hdr,
                path,
                query orelse "",
                req_body,
            );
            const signed = &signed_opt.?;
            headers.host = .{ .override = signed.host };
            headers.authorization = .{ .override = signed.authorization };
            extra_hdr_buf[0] = .{ .name = "x-amz-date", .value = &signed.amz_date };
            extra_hdr_buf[1] = .{ .name = "x-amz-content-sha256", .value = &signed.content_sha256 };
            extra_hdr_len = 2;
            if (signed.security_token) |tok| {
                extra_hdr_buf[2] = .{ .name = "x-amz-security-token", .value = tok };
                extra_hdr_len = 3;
            }
        } else if (self.authorization) |auth| {
            headers.authorization = .{ .override = auth };
        }

        const start_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const deadline_ns = start_ns + @as(i96, self.io_timeout_ms) * std.time.ns_per_ms;

        var req = http_client.request(method, uri, .{
            .keep_alive = false,
            .redirect_behavior = .not_allowed,
            .headers = headers,
            .extra_headers = extra_hdr_buf[0..extra_hdr_len],
        }) catch |err| {
            if (h.scheme == .https) {
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    error.TlsInitializationFailed,
                    error.CertificateBundleLoadFailure,
                    => error.TlsFailed,
                    else => err,
                };
            }
            return err;
        };
        defer {
            if (req.connection) |conn| conn.closing = true;
            req.deinit();
        }

        var watchdog: ?SocketDeadlineWatchdog = if (req.connection) |conn| .{
            .io = self.io,
            .stream = conn.stream_reader.stream,
            .timeout_ms = self.io_timeout_ms,
        } else null;
        if (watchdog) |*wd| wd.startBestEffort();
        defer if (watchdog) |*wd| wd.stop();

        if (req_body.len > 0 or method == .PUT) {
            req.transfer_encoding = .{ .content_length = req_body.len };
            var bw = req.sendBodyUnflushed(&.{}) catch |err| return mapWriteErr(&req, &watchdog, err);
            if (req_body.len > 0) {
                bw.writer.writeAll(req_body) catch |err| return mapWriteErr(&req, &watchdog, err);
            }
            bw.end() catch |err| return mapWriteErr(&req, &watchdog, err);
            req.connection.?.flush() catch |err| return mapWriteErr(&req, &watchdog, err);
        } else {
            req.sendBodiless() catch |err| return mapWriteErr(&req, &watchdog, err);
        }

        if (req.connection) |conn| {
            if (conn.stream_reader.interface.bufferedLen() == 0) {
                try waitSocketReadable(conn.stream_reader.stream.socket.handle, deadline_ns, self.io);
            }
        }

        var response = req.receiveHead(&.{}) catch |err| switch (err) {
            error.HttpHeadersOversize => return error.HeadersTooLarge,
            error.OutOfMemory => return error.OutOfMemory,
            error.ReadFailed => return mapReadErr(&req, &watchdog, deadline_ns, self.io),
            error.WriteFailed => return mapWriteErr(&req, &watchdog, err),
            else => return error.HttpError,
        };

        const status: u16 = @backingInt(response.head.status);
        const declared_len: ?u64 = response.head.content_length;

        if (method == .HEAD or status == 204 or status == 304 or status >= 400 or sink == .discard) {
            if (req.connection) |conn| conn.closing = true;
            return .{
                .status = status,
                .content_length = declared_len orelse 0,
            };
        }

        // Enforce strict pre-allocation cap before allocating any buffer.
        if (declared_len) |clen| {
            if (clen > effective_max_body) {
                if (req.connection) |conn| conn.closing = true;
                return error.ResponseTooLarge;
            }
        }

        var transfer_buf: [8192]u8 = undefined;
        const body_reader = response.reader(&transfer_buf);

        switch (sink) {
            .discard => unreachable,
            .memory => |mem_sink| {
                var list: std.ArrayList(u8) = .empty;
                errdefer list.deinit(mem_sink.allocator);
                if (declared_len) |clen| {
                    if (clen > 0) {
                        const cap: usize = @intCast(clen);
                        try list.ensureTotalCapacityPrecise(mem_sink.allocator, cap);
                    }
                }

                var chunk: [stream_chunk_bytes]u8 = undefined;
                var total_read: u64 = 0;
                while (true) {
                    if (std.Io.Clock.awake.now(self.io).nanoseconds > deadline_ns) {
                        if (req.connection) |conn| conn.closing = true;
                        return error.RequestTimedOut;
                    }
                    const remaining_plus_one: u64 = (effective_max_body - total_read) +| 1;
                    const want: usize = @intCast(@min(@as(u64, chunk.len), remaining_plus_one));
                    const n = body_reader.readSliceShort(chunk[0..want]) catch {
                        if (req.connection) |conn| conn.closing = true;
                        return mapBodyErr(&response, &req, &watchdog, deadline_ns, self.io);
                    };
                    if (n == 0) break;
                    if (total_read + n > effective_max_body) {
                        if (req.connection) |conn| conn.closing = true;
                        return error.ResponseTooLarge;
                    }
                    try list.appendSlice(mem_sink.allocator, chunk[0..n]);
                    total_read += n;
                    if (n < want) break;
                }

                if (declared_len) |expected| {
                    if (total_read != expected) {
                        if (req.connection) |conn| conn.closing = true;
                        return if (isWatchdogTimedOut(&watchdog)) error.RequestTimedOut else error.UnexpectedEof;
                    }
                }

                mem_sink.out.* = try list.toOwnedSlice(mem_sink.allocator);
                mem_sink.allocated.* = true;
                return .{
                    .status = status,
                    .content_length = declared_len orelse total_read,
                };
            },
            .file => |file_sink| {
                var hasher = std.crypto.hash.sha2.Sha256.init(.{});
                var chunk: [stream_chunk_bytes]u8 = undefined;
                var total_read: u64 = 0;
                while (true) {
                    if (std.Io.Clock.awake.now(self.io).nanoseconds > deadline_ns) {
                        if (req.connection) |conn| conn.closing = true;
                        return error.RequestTimedOut;
                    }
                    const remaining_plus_one: u64 = (effective_max_body - total_read) +| 1;
                    const want: usize = @intCast(@min(@as(u64, chunk.len), remaining_plus_one));
                    const n = body_reader.readSliceShort(chunk[0..want]) catch {
                        if (req.connection) |conn| conn.closing = true;
                        return mapBodyErr(&response, &req, &watchdog, deadline_ns, self.io);
                    };
                    if (n == 0) break;
                    if (total_read + n > effective_max_body) {
                        if (req.connection) |conn| conn.closing = true;
                        return error.ResponseTooLarge;
                    }
                    hasher.update(chunk[0..n]);
                    try file_sink.file.writePositionalAll(self.io, chunk[0..n], total_read);
                    total_read += n;
                    if (n < want) break;
                }

                if (declared_len) |expected| {
                    if (total_read != expected) {
                        if (req.connection) |conn| conn.closing = true;
                        return if (isWatchdogTimedOut(&watchdog)) error.RequestTimedOut else error.UnexpectedEof;
                    }
                }

                hasher.final(file_sink.sha256);
                file_sink.bytes_written.* = total_read;
                return .{
                    .status = status,
                    .content_length = declared_len orelse total_read,
                };
            },
        }
    }
};

const SocketDeadlineWatchdog = net_util.SocketDeadlineWatchdog;
const isWatchdogTimedOut = net_util.isWatchdogTimedOut;
const waitSocketReadable = net_util.waitSocketReadable;

fn mapWriteErr(
    req: *const std.http.Client.Request,
    watchdog: *const ?SocketDeadlineWatchdog,
    err: anyerror,
) ObjectStoreError {
    if (isWatchdogTimedOut(watchdog)) return error.RequestTimedOut;
    if (req.connection) |conn| {
        if (conn.stream_writer.err) |werr| {
            if (werr == error.Timeout or werr == error.WouldBlock) return error.RequestTimedOut;
        }
    }
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.HttpError,
    };
}

fn mapReadErr(
    req: *const std.http.Client.Request,
    watchdog: *const ?SocketDeadlineWatchdog,
    deadline_ns: i96,
    io: std.Io,
) ObjectStoreError {
    if (isWatchdogTimedOut(watchdog)) return error.RequestTimedOut;
    if (req.connection) |conn| {
        if (conn.getReadError()) |rerr| {
            if (rerr == error.Timeout or rerr == error.WouldBlock) return error.RequestTimedOut;
        }
    }
    if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return error.RequestTimedOut;
    return error.UnexpectedEof;
}

fn mapBodyErr(
    response: *const std.http.Client.Response,
    req: *const std.http.Client.Request,
    watchdog: *const ?SocketDeadlineWatchdog,
    deadline_ns: i96,
    io: std.Io,
) ObjectStoreError {
    if (isWatchdogTimedOut(watchdog)) return error.RequestTimedOut;
    if (response.bodyErr()) |berr| {
        if (berr == error.HttpChunkInvalid) return error.HttpError;
        if (berr == error.HttpChunkTruncated) return error.UnexpectedEof;
    }
    return mapReadErr(req, watchdog, deadline_ns, io);
}

fn isSafeHeaderValue(val: []const u8) bool {
    for (val) |c| {
        if (c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

// --- Helpers ---

pub fn parseEndpointUrl(url: []const u8) error{InvalidEndpoint}!ParsedEndpoint {
    if (url.len == 0) return error.InvalidEndpoint;
    for (url) |c| {
        if (c == '\r' or c == '\n' or c == 0 or c == ' ' or c == '\t') return error.InvalidEndpoint;
    }

    var scheme: EndpointScheme = .http;
    var rest = url;
    if (std.mem.startsWith(u8, rest, "https://")) {
        scheme = .https;
        rest = rest["https://".len..];
    } else if (std.mem.startsWith(u8, rest, "http://")) {
        scheme = .http;
        rest = rest["http://".len..];
    } else if (std.mem.find(u8, rest, "://") != null) {
        // Explicitly reject unknown/unsupported schemes (e.g. ftp://, file://, gopher://).
        return error.InvalidEndpoint;
    }

    if (std.mem.findScalar(u8, rest, '/')) |slash| {
        rest = rest[0..slash];
    }
    if (std.mem.findScalar(u8, rest, '?')) |q| {
        rest = rest[0..q];
    }
    if (std.mem.findScalar(u8, rest, '#')) |hash| {
        rest = rest[0..hash];
    }
    if (rest.len == 0) return error.InvalidEndpoint;
    if (std.mem.findScalar(u8, rest, '@') != null) return error.InvalidEndpoint;

    if (rest[0] == '[') {
        const close = std.mem.findScalar(u8, rest, ']') orelse return error.InvalidEndpoint;
        const host = rest[1..close];
        if (host.len == 0) return error.InvalidEndpoint;
        const after = rest[close + 1 ..];
        if (after.len == 0) {
            return .{ .scheme = scheme, .host = host, .port = scheme.defaultPort() };
        }
        if (after[0] != ':') return error.InvalidEndpoint;
        const port = std.fmt.parseInt(u16, after[1..], 10) catch return error.InvalidEndpoint;
        if (port == 0) return error.InvalidEndpoint;
        return .{ .scheme = scheme, .host = host, .port = port };
    }

    const colon = std.mem.findScalarLast(u8, rest, ':') orelse {
        return .{ .scheme = scheme, .host = rest, .port = scheme.defaultPort() };
    };
    const host = rest[0..colon];
    const port_str = rest[colon + 1 ..];
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidEndpoint;
    if (host.len == 0 or port == 0) return error.InvalidEndpoint;
    if (std.mem.findScalar(u8, host, ':') != null) return error.InvalidEndpoint;
    return .{ .scheme = scheme, .host = host, .port = port };
}

pub const parseListenAddress = net_util.parseListenAddress;

pub fn parseConnectAddress(addr_str: []const u8) !std.Io.net.IpAddress {
    if (std.mem.startsWith(u8, addr_str, "localhost:")) {
        const port = try std.fmt.parseInt(u16, addr_str["localhost:".len..], 10);
        return .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    }
    return std.Io.net.IpAddress.parseLiteral(addr_str);
}

/// Resolves a `host:port` endpoint supporting numeric IPv4/IPv6 literals, `localhost`,
/// and DNS hostnames (e.g., Docker/K8s service names `zdb-core:9090`, `archive-emulator:9000`).
pub fn resolveConnectAddress(io: std.Io, addr_str: []const u8) !std.Io.net.IpAddress {
    if (std.Io.net.IpAddress.parseLiteral(addr_str)) |ip| {
        return ip;
    } else |_| {}

    const parsed = try splitHostPort(addr_str);
    if (std.ascii.eqlIgnoreCase(parsed.host, "localhost")) {
        return .{ .ip4 = std.Io.net.Ip4Address.loopback(parsed.port) };
    }

    if (std.Io.net.IpAddress.resolve(io, parsed.host, parsed.port)) |ip| {
        return ip;
    } else |_| {}

    const hn = try std.Io.net.HostName.init(parsed.host);
    var res_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var res_queue: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&res_buf);
    try hn.lookup(io, &res_queue, .{ .port = parsed.port });

    var ipv4_fallback: ?std.Io.net.IpAddress = null;
    while (res_queue.getOneUncancelable(io)) |item| {
        switch (item) {
            .address => |ip| {
                if (ip == .ip4) return ip;
                if (ipv4_fallback == null) ipv4_fallback = ip;
            },
            .canonical_name => {},
        }
    } else |_| {}

    return ipv4_fallback orelse error.UnknownHostName;
}

pub fn splitHostPort(addr_str: []const u8) !struct { host: []const u8, port: u16 } {
    if (addr_str.len == 0) return error.InvalidEndpoint;
    if (addr_str[0] == '[') {
        const close = std.mem.findScalar(u8, addr_str, ']') orelse return error.InvalidEndpoint;
        if (close + 1 >= addr_str.len or addr_str[close + 1] != ':') return error.InvalidEndpoint;
        const port = std.fmt.parseInt(u16, addr_str[close + 2 ..], 10) catch return error.InvalidEndpoint;
        return .{ .host = addr_str[1..close], .port = port };
    }
    const colon = std.mem.findScalarLast(u8, addr_str, ':') orelse return error.InvalidEndpoint;
    const host = addr_str[0..colon];
    const port = std.fmt.parseInt(u16, addr_str[colon + 1 ..], 10) catch return error.InvalidEndpoint;
    if (host.len == 0) return error.InvalidEndpoint;
    return .{ .host = host, .port = port };
}

const ParsedHttp = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    content_length: usize,
};

fn parseHttpReq(head: []const u8) !ParsedHttp {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const req_line = lines.next() orelse return error.InvalidHttp;
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.InvalidHttp;
    const target = parts.next() orelse return error.InvalidHttp;

    var path = target;
    var query: []const u8 = "";
    if (std.mem.findScalar(u8, target, '?')) |qidx| {
        path = target[0..qidx];
        query = target[qidx + 1 ..];
    }

    var content_length: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(k, "content-length")) {
            content_length = std.fmt.parseInt(usize, v, 10) catch return error.InvalidHttp;
        }
    }

    return .{
        .method = method,
        .path = path,
        .query = query,
        .content_length = content_length,
    };
}

fn writeHttpResp(
    stream: std.Io.net.Stream,
    io: std.Io,
    status: u16,
    content_type: []const u8,
    body: []const u8,
    etag: ?[]const u8,
    head_only: bool,
) !void {
    const reason: []const u8 = switch (status) {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        else => "Internal Server Error",
    };
    var hdr_buf: [512]u8 = undefined;
    const hdr = if (etag) |et|
        try std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nETag: \"{s}\"\r\nConnection: close\r\n\r\n",
            .{ status, reason, content_type, body.len, et },
        )
    else
        try std.fmt.bufPrint(
            &hdr_buf,
            "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ status, reason, content_type, body.len },
        );

    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(hdr);
    if (!head_only and body.len > 0) {
        try w.interface.writeAll(body);
    }
    try w.interface.flush();
}

fn formatEtag(buf: *[32]u8, data: []const u8) []const u8 {
    const crc = std.hash.Crc32.hash(data);
    return std.fmt.bufPrint(buf, "{x:0>8}", .{crc}) catch "00000000";
}

fn isSafePathSegment(seg: []const u8) bool {
    if (seg.len == 0) return false;
    if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    if (std.mem.findScalar(u8, seg, '\x00') != null) return false;
    return true;
}

fn isSafeRelativePath(path: []const u8) bool {
    if (path.len == 0 or path[0] == '/') return false;
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (!isSafePathSegment(seg)) return false;
    }
    return true;
}

/// Opens a single child directory segment strictly without following symlinks (`O_NOFOLLOW`),
/// optionally creating missing segments. Any symlink segment is rejected with `error.SymlinkNotAllowed`.
fn openChildDirNoFollow(
    io: std.Io,
    parent: std.Io.Dir,
    seg: []const u8,
    create_missing: bool,
) !std.Io.Dir {
    if (!isSafePathSegment(seg)) return error.InvalidPath;
    return parent.openDir(io, seg, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
        error.SymLinkLoop => return error.SymlinkNotAllowed,
        error.NotDir => {
            if (parent.statFile(io, seg, .{ .follow_symlinks = false })) |st| {
                if (st.kind == .sym_link) return error.SymlinkNotAllowed;
            } else |_| {}
            return error.NotDir;
        },
        error.FileNotFound => {
            if (!create_missing) return error.FileNotFound;
            parent.createDir(io, seg, .default_dir) catch |mk_err| switch (mk_err) {
                error.PathAlreadyExists => {},
                else => return mk_err,
            };
            return parent.openDir(io, seg, .{ .iterate = true, .follow_symlinks = false }) catch |open_err| switch (open_err) {
                error.SymLinkLoop => error.SymlinkNotAllowed,
                error.NotDir => blk: {
                    if (parent.statFile(io, seg, .{ .follow_symlinks = false })) |st| {
                        if (st.kind == .sym_link) break :blk error.SymlinkNotAllowed;
                    } else |_| {}
                    break :blk error.NotDir;
                },
                else => open_err,
            };
        },
        else => return err,
    };
}

/// Walks every `/` segment of `rel_dir_path` below `base_dir` with `follow_symlinks = false`,
/// rejecting any symlink component with `error.SymlinkNotAllowed`. Caller owns the returned `Dir`.
fn openNoFollowSubdir(
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_dir_path: []const u8,
    create_missing: bool,
) !std.Io.Dir {
    if (!isSafeRelativePath(rel_dir_path)) return error.InvalidPath;
    var cur = base_dir;
    var owns_cur = false;
    errdefer if (owns_cur) cur.close(io);

    var it = std.mem.splitScalar(u8, rel_dir_path, '/');
    while (it.next()) |seg| {
        const next = try openChildDirNoFollow(io, cur, seg, create_missing);
        if (owns_cur) cur.close(io);
        cur = next;
        owns_cur = true;
    }
    return cur;
}

const ResolvedParent = struct {
    dir: std.Io.Dir,
    owns_dir: bool,
    leaf: []const u8,

    fn deinit(self: ResolvedParent, io: std.Io) void {
        if (self.owns_dir) self.dir.close(io);
    }
};

fn resolveParentNoFollow(
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
    create_missing: bool,
) !ResolvedParent {
    if (!isSafeRelativePath(rel_path)) return error.InvalidPath;
    if (std.mem.findScalarLast(u8, rel_path, '/')) |slash| {
        const parent_rel = rel_path[0..slash];
        const leaf = rel_path[slash + 1 ..];
        const pdir = try openNoFollowSubdir(io, base_dir, parent_rel, create_missing);
        return .{ .dir = pdir, .owns_dir = true, .leaf = leaf };
    }
    return .{ .dir = base_dir, .owns_dir = false, .leaf = rel_path };
}

fn openFileNoFollow(
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
) !std.Io.File {
    const rp = try resolveParentNoFollow(io, base_dir, rel_path, false);
    defer rp.deinit(io);
    return rp.dir.openFile(io, rp.leaf, .{
        .mode = .read_only,
        .follow_symlinks = false,
        .allow_directory = false,
    }) catch |err| switch (err) {
        error.SymLinkLoop => error.SymlinkNotAllowed,
        else => err,
    };
}

fn deleteFileNoFollow(
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
) !void {
    const rp = try resolveParentNoFollow(io, base_dir, rel_path, false);
    defer rp.deinit(io);
    const st = rp.dir.statFile(io, rp.leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.SymLinkLoop => return error.SymlinkNotAllowed,
        else => return err,
    };
    switch (st.kind) {
        .sym_link => return error.SymlinkNotAllowed,
        .directory => return error.IsDir,
        .file => {},
        else => return error.SymlinkNotAllowed,
    }
    try rp.dir.deleteFile(io, rp.leaf);
}

fn writeFileAtomic(
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
    data: []const u8,
) !void {
    const rp = try resolveParentNoFollow(io, base_dir, rel_path, true);
    defer rp.deinit(io);

    // Reject a pre-existing symlink or directory at the target leaf.
    if (rp.dir.statFile(io, rp.leaf, .{ .follow_symlinks = false })) |st| {
        switch (st.kind) {
            .sym_link => return error.SymlinkNotAllowed,
            .directory => return error.IsDir,
            .file => {},
            else => return error.SymlinkNotAllowed,
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        error.SymLinkLoop => return error.SymlinkNotAllowed,
        else => return err,
    }

    const tmp_leaf = try std.fmt.allocPrint(allocator, "{s}.tmp", .{rp.leaf});
    defer allocator.free(tmp_leaf);

    // Inspect `<leaf>.tmp` without following symlinks: reject planted symlinks (CWE-61)
    // and directories (returning `error.IsDir`), reclaiming only a stale regular file.
    if (rp.dir.statFile(io, tmp_leaf, .{ .follow_symlinks = false })) |st| {
        switch (st.kind) {
            .sym_link => return error.SymlinkNotAllowed,
            .directory => return error.IsDir,
            .file => {
                rp.dir.deleteFile(io, tmp_leaf) catch |del_err| switch (del_err) {
                    error.FileNotFound => {},
                    else => return del_err,
                };
            },
            else => return error.SymlinkNotAllowed,
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        error.SymLinkLoop => return error.SymlinkNotAllowed,
        else => return err,
    }

    // Use `O_CREAT | O_EXCL` (`exclusive = true`) so even a concurrent TOCTOU symlink
    // planted at `<leaf>.tmp` can NEVER be followed or truncated.
    const f = rp.dir.createFile(io, tmp_leaf, .{
        .read = true,
        .truncate = true,
        .exclusive = true,
    }) catch |err| switch (err) {
        error.PathAlreadyExists => {
            if (rp.dir.statFile(io, tmp_leaf, .{ .follow_symlinks = false })) |st| {
                if (st.kind == .sym_link) return error.SymlinkNotAllowed;
                if (st.kind == .directory) return error.IsDir;
            } else |_| {}
            return error.PathAlreadyExists;
        },
        error.SymLinkLoop => return error.SymlinkNotAllowed,
        else => return err,
    };
    errdefer {
        f.close(io);
        rp.dir.deleteFile(io, tmp_leaf) catch {};
    }
    if (data.len > 0) {
        try f.writePositionalAll(io, data, 0);
    }
    try f.sync(io);
    f.close(io);
    try rp.dir.rename(tmp_leaf, rp.dir, rp.leaf, io);
}

fn readFileAll(
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
) ![]u8 {
    return readFileAllBounded(allocator, io, base_dir, rel_path, max_http_body_bytes);
}

fn readFileAllBounded(
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
    max_bytes: usize,
) ![]u8 {
    const f = try openFileNoFollow(io, base_dir, rel_path);
    defer f.close(io);
    const sz = try f.length(io);
    if (sz > max_bytes) return error.ResponseTooLarge;
    const buf = try allocator.alloc(u8, @intCast(sz));
    errdefer allocator.free(buf);
    if (buf.len > 0) {
        const n = try f.readPositionalAll(io, buf, 0);
        if (n != buf.len) return error.UnexpectedEof;
    }
    return buf;
}

fn listBucketObjects(
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    bucket: []const u8,
    prefix: []const u8,
) ![][]u8 {
    var bdir = try openNoFollowSubdir(io, base_dir, bucket, false);
    defer bdir.close(io);

    var keys: std.ArrayList([]u8) = .empty;
    errdefer {
        for (keys.items) |k| allocator.free(k);
        keys.deinit(allocator);
    }

    try walkDirRecursive(allocator, io, bdir, "", prefix, &keys);
    std.mem.sort([]u8, keys.items, {}, struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    return keys.toOwnedSlice(allocator);
}

fn walkDirRecursive(
    allocator: Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    rel_prefix: []const u8,
    filter_prefix: []const u8,
    out: *std.ArrayList([]u8),
) !void {
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".tmp")) continue;
        const full_rel = if (rel_prefix.len == 0)
            try allocator.dupe(u8, entry.name)
        else
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ rel_prefix, entry.name });
        errdefer allocator.free(full_rel);

        switch (entry.kind) {
            .directory => {
                var sub = dir.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                    error.SymLinkLoop => {
                        allocator.free(full_rel);
                        continue;
                    },
                    else => return err,
                };
                defer sub.close(io);
                try walkDirRecursive(allocator, io, sub, full_rel, filter_prefix, out);
                allocator.free(full_rel);
            },
            .file => {
                if (filter_prefix.len == 0 or std.mem.startsWith(u8, full_rel, filter_prefix)) {
                    try out.append(allocator, full_rel);
                } else {
                    allocator.free(full_rel);
                }
            },
            else => {
                allocator.free(full_rel);
            },
        }
    }
}

fn extractQueryParam(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], name)) {
            return pair[eq + 1 ..];
        }
    }
    return null;
}

fn renderListXml(
    allocator: Allocator,
    bucket: []const u8,
    prefix: []const u8,
    keys: []const []const u8,
) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.print(
        allocator,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{s}</Name><Prefix>{s}</Prefix>",
        .{ bucket, prefix },
    );
    for (keys) |k| {
        try buf.print(allocator, "<Contents><Key>{s}</Key></Contents>", .{k});
    }
    try buf.appendSlice(allocator, "</ListBucketResult>");
    return buf.toOwnedSlice(allocator);
}

fn parseListXmlKeys(allocator: Allocator, xml: []const u8) Allocator.Error![][]u8 {
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |k| allocator.free(k);
        out.deinit(allocator);
    }

    var pos: usize = 0;
    while (std.mem.findPos(u8, xml, pos, "<Key>")) |start| {
        const kstart = start + "<Key>".len;
        const kend = std.mem.findPos(u8, xml, kstart, "</Key>") orelse break;
        try out.append(allocator, try allocator.dupe(u8, xml[kstart..kend]));
        pos = kend + "</Key>".len;
    }
    return out.toOwnedSlice(allocator);
}

test "resolveConnectAddress and local_dir listObjects FD cleanup" {
    const testing = std.testing;
    const ip1 = try resolveConnectAddress(testing.io, "127.0.0.1:9000");
    try testing.expectEqual(@as(u16, 9000), ip1.getPort());
    const ip2 = try resolveConnectAddress(testing.io, "localhost:9090");
    try testing.expectEqual(@as(u16, 9090), ip2.getPort());

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const root_path = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/obj_ld", .{&tmp.sub_path});
    defer testing.allocator.free(root_path);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, root_path, "bkt");
    defer client.deinit();
    try client.ensureBucket();
    try client.putObject("a/b.txt", "hi");
    const items = try client.listObjects(testing.allocator, "a/");
    defer {
        for (items) |k| testing.allocator.free(k);
        testing.allocator.free(items);
    }
    try testing.expectEqual(@as(usize, 1), items.len);
    try testing.expectEqualStrings("a/b.txt", items[0]);
}

test "parseEndpointUrl preserves scheme, default ports (443/80), and rejects unknown schemes" {
    const testing = std.testing;

    const https_default = try parseEndpointUrl("https://archive.example.com");
    try testing.expectEqual(EndpointScheme.https, https_default.scheme);
    try testing.expectEqualStrings("archive.example.com", https_default.host);
    try testing.expectEqual(@as(u16, 443), https_default.port);

    const https_custom = try parseEndpointUrl("https://archive.example.com:8443/v1/prefix");
    try testing.expectEqual(EndpointScheme.https, https_custom.scheme);
    try testing.expectEqualStrings("archive.example.com", https_custom.host);
    try testing.expectEqual(@as(u16, 8443), https_custom.port);

    const http_default = try parseEndpointUrl("http://archive.local");
    try testing.expectEqual(EndpointScheme.http, http_default.scheme);
    try testing.expectEqualStrings("archive.local", http_default.host);
    try testing.expectEqual(@as(u16, 80), http_default.port);

    const ipv6_https = try parseEndpointUrl("https://[::1]/bucket");
    try testing.expectEqual(EndpointScheme.https, ipv6_https.scheme);
    try testing.expectEqualStrings("::1", ipv6_https.host);
    try testing.expectEqual(@as(u16, 443), ipv6_https.port);

    try testing.expectError(error.InvalidEndpoint, parseEndpointUrl("ftp://archive.example.com"));
    try testing.expectError(error.InvalidEndpoint, parseEndpointUrl("file:///etc/passwd"));
    try testing.expectError(error.InvalidEndpoint, parseEndpointUrl("https://"));
    try testing.expectError(error.InvalidEndpoint, parseEndpointUrl("https://archive.example.com:0"));
    try testing.expectError(error.InvalidEndpoint, parseEndpointUrl("http://bad\r\nhost:80"));
    try testing.expectError(error.InvalidEndpoint, parseEndpointUrl("https://user:pass@archive.example.com"));
}

test "https:// endpoint fails TLS against plaintext TCP peer and never transmits plaintext HTTP" {
    const testing = std.testing;
    const addr = try parseListenAddress("127.0.0.1:0");
    var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
    defer listener.deinit(testing.io);
    const port = listener.socket.address.getPort();

    const PeerResult = struct {
        saw_connection: bool = false,
        first_byte: u8 = 0,
        saw_plaintext_http_or_secret: bool = false,
    };
    var result = PeerResult{};

    const server_thread = try std.Thread.spawn(.{}, struct {
        fn run(io: std.Io, srv: *std.Io.net.Server, res: *PeerResult) void {
            const stream = srv.accept(io) catch return;
            defer stream.close(io);
            res.saw_connection = true;

            var buf: [512]u8 = undefined;
            var iov = [_][]u8{&buf};
            const n = stream.read(io, &iov) catch return;
            if (n > 0) {
                res.first_byte = buf[0];
                const wire = buf[0..n];
                if (std.mem.find(u8, wire, "PUT ") != null or
                    std.mem.find(u8, wire, "GET ") != null or
                    std.mem.find(u8, wire, "HTTP/1.1") != null or
                    std.mem.find(u8, wire, "TOP-SECRET-DB-BYTES") != null)
                {
                    res.saw_plaintext_http_or_secret = true;
                }
            }
            // Reply with plaintext HTTP instead of TLS ServerHello.
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npwn!") catch {};
            w.interface.flush() catch {};
        }
    }.run, .{ testing.io, &listener, &result });

    const endpoint = try std.fmt.allocPrint(testing.allocator, "https://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(endpoint);

    var client = try ObjectStoreClient.initHttp(testing.allocator, testing.io, endpoint, "zdb-backups");
    defer client.deinit();

    const put_res = client.putObject("secret/sst_00000001.sst", "TOP-SECRET-DB-BYTES");
    server_thread.join();

    try testing.expectError(error.TlsFailed, put_res);
    try testing.expect(result.saw_connection);
    // Byte 0x16 is a TLS Handshake record (ClientHello), never plaintext HTTP ASCII.
    try testing.expectEqual(@as(u8, 0x16), result.first_byte);
    try testing.expect(!result.saw_plaintext_http_or_secret);
}

test "ObjectStoreClient sends configured Authorization bearer header" {
    const testing = std.testing;
    const addr = try parseListenAddress("127.0.0.1:0");
    var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
    defer listener.deinit(testing.io);
    const port = listener.socket.address.getPort();

    var saw_expected_auth = false;
    const server_thread = try std.Thread.spawn(.{}, struct {
        fn run(io: std.Io, srv: *std.Io.net.Server, ok: *bool) void {
            const stream = srv.accept(io) catch return;
            defer stream.close(io);
            var buf: [2048]u8 = undefined;
            var total: usize = 0;
            while (total < buf.len) {
                var iov = [_][]u8{buf[total..]};
                const n = stream.read(io, &iov) catch break;
                if (n == 0) break;
                total += n;
                if (std.mem.find(u8, buf[0..total], "\r\n\r\n") != null) break;
            }
            const req_bytes = buf[0..total];
            if (std.mem.find(u8, req_bytes, "authorization: Bearer archive-tok-123\r\n") != null or
                std.mem.find(u8, req_bytes, "Authorization: Bearer archive-tok-123\r\n") != null)
            {
                ok.* = true;
            }
            writeHttpResp(stream, io, 200, "application/octet-stream", "ok", null, false) catch {};
        }
    }.run, .{ testing.io, &listener, &saw_expected_auth });

    const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(endpoint);

    var client = try ObjectStoreClient.initHttpWithConfig(testing.allocator, testing.io, endpoint, "bkt", .{
        .bearer_token = "archive-tok-123",
    });
    defer client.deinit();

    const body = try client.getObject(testing.allocator, "k.bin");
    defer testing.allocator.free(body);
    server_thread.join();

    try testing.expect(saw_expected_auth);
    try testing.expectEqualStrings("ok", body);
    try testing.expectError(error.InvalidEndpoint, client.setBearerToken("bad\r\ninjected"));
}

test "oversized Content-Length, endless chunked response, oversized headers, and stalled peer are rejected" {
    const testing = std.testing;

    // 1. Declared Content-Length exceeding cap is rejected BEFORE allocation.
    {
        const addr = try parseListenAddress("127.0.0.1:0");
        var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
        defer listener.deinit(testing.io);
        const port = listener.socket.address.getPort();

        const t = try std.Thread.spawn(.{}, struct {
            fn run(io: std.Io, srv: *std.Io.net.Server) void {
                const stream = srv.accept(io) catch return;
                defer stream.close(io);
                var req_buf: [1024]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = stream.read(io, &iov) catch {};
                var wbuf: [256]u8 = undefined;
                var w = stream.writer(io, &wbuf);
                w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\nConnection: close\r\n\r\n") catch {};
                w.interface.flush() catch {};
            }
        }.run, .{ testing.io, &listener });

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);
        var client = try ObjectStoreClient.initHttpWithConfig(testing.allocator, testing.io, endpoint, "bkt", .{
            .max_body_bytes = 1024,
            .io_timeout_ms = 2000,
        });
        defer client.deinit();

        const res = client.getObject(testing.allocator, "huge.bin");
        t.join();
        try testing.expectError(error.ResponseTooLarge, res);
    }

    // 2. Endless chunked response is terminated at cap without OOM.
    {
        const addr = try parseListenAddress("127.0.0.1:0");
        var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
        defer listener.deinit(testing.io);
        const port = listener.socket.address.getPort();

        const t = try std.Thread.spawn(.{}, struct {
            fn run(io: std.Io, srv: *std.Io.net.Server) void {
                const stream = srv.accept(io) catch return;
                defer stream.close(io);
                var req_buf: [1024]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = stream.read(io, &iov) catch {};
                var wbuf: [1024]u8 = undefined;
                var w = stream.writer(io, &wbuf);
                w.interface.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n") catch return;
                const payload: [512]u8 = @splat('A');
                for (0..100) |_| {
                    w.interface.writeAll("200\r\n") catch break;
                    w.interface.writeAll(&payload) catch break;
                    w.interface.writeAll("\r\n") catch break;
                    w.interface.flush() catch break;
                }
            }
        }.run, .{ testing.io, &listener });

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);
        var client = try ObjectStoreClient.initHttpWithConfig(testing.allocator, testing.io, endpoint, "bkt", .{
            .max_body_bytes = 2048,
            .io_timeout_ms = 2000,
        });
        defer client.deinit();

        const res = client.getObject(testing.allocator, "endless.bin");
        t.join();
        try testing.expectError(error.ResponseTooLarge, res);
    }

    // 3. Oversized HTTP response headers rejected at max_header_bytes.
    {
        const addr = try parseListenAddress("127.0.0.1:0");
        var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
        defer listener.deinit(testing.io);
        const port = listener.socket.address.getPort();

        const t = try std.Thread.spawn(.{}, struct {
            fn run(io: std.Io, srv: *std.Io.net.Server) void {
                const stream = srv.accept(io) catch return;
                defer stream.close(io);
                var req_buf: [1024]u8 = undefined;
                var iov = [_][]u8{&req_buf};
                _ = stream.read(io, &iov) catch {};
                var wbuf: [1024]u8 = undefined;
                var w = stream.writer(io, &wbuf);
                w.interface.writeAll("HTTP/1.1 200 OK\r\n") catch return;
                const pad: [128]u8 = @splat('X');
                for (0..16) |_| {
                    w.interface.writeAll("X-Pad: ") catch break;
                    w.interface.writeAll(&pad) catch break;
                    w.interface.writeAll("\r\n") catch break;
                }
                w.interface.writeAll("\r\n") catch {};
                w.interface.flush() catch {};
            }
        }.run, .{ testing.io, &listener });

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);
        var client = try ObjectStoreClient.initHttpWithConfig(testing.allocator, testing.io, endpoint, "bkt", .{
            .max_header_bytes = 1024,
            .io_timeout_ms = 2000,
        });
        defer client.deinit();

        const res = client.getObject(testing.allocator, "big_hdr.bin");
        t.join();
        try testing.expectError(error.HeadersTooLarge, res);
    }

    // 4. Stalled peer hits socket read deadline cleanly without hanging.
    {
        const addr = try parseListenAddress("127.0.0.1:0");
        var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
        defer listener.deinit(testing.io);
        const port = listener.socket.address.getPort();

        var release_server = std.atomic.Value(bool).init(false);
        const t = try std.Thread.spawn(.{}, struct {
            fn run(io: std.Io, srv: *std.Io.net.Server, done: *std.atomic.Value(bool)) void {
                const stream = srv.accept(io) catch return;
                defer stream.close(io);
                while (!done.load(.acquire)) {
                    var fds = [_]std.posix.pollfd{.{
                        .fd = stream.socket.handle,
                        .events = std.posix.POLL.IN,
                        .revents = 0,
                    }};
                    _ = std.posix.poll(&fds, 20) catch break;
                }
            }
        }.run, .{ testing.io, &listener, &release_server });

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);
        var client = try ObjectStoreClient.initHttpWithConfig(testing.allocator, testing.io, endpoint, "bkt", .{
            .io_timeout_ms = 200,
        });
        defer client.deinit();

        const res = client.getObject(testing.allocator, "stalled.bin");
        release_server.store(true, .release);
        t.join();
        try testing.expect(std.meta.isError(res));
    }
}

test "ensureBucket does NOT fall back to PUT on 401/403/500 and only creates bucket on HEAD 404" {
    const testing = std.testing;

    // 1. HEAD returning 401, 403, or 500 MUST return HttpError immediately without sending PUT!
    const fail_statuses = [_]u16{ 401, 403, 500 };
    for (fail_statuses) |status_code| {
        const addr = try parseListenAddress("127.0.0.1:0");
        var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
        defer listener.deinit(testing.io);
        const port = listener.socket.address.getPort();

        var saw_requests = std.atomic.Value(usize).init(0);
        var saw_put = std.atomic.Value(bool).init(false);
        var stop_srv = std.atomic.Value(bool).init(false);

        const t = try std.Thread.spawn(.{}, struct {
            fn run(
                io: std.Io,
                srv: *std.Io.net.Server,
                code: u16,
                reqs: *std.atomic.Value(usize),
                got_put: *std.atomic.Value(bool),
                stop: *std.atomic.Value(bool),
            ) void {
                while (!stop.load(.acquire)) {
                    var fds = [_]std.posix.pollfd{.{
                        .fd = srv.socket.handle,
                        .events = std.posix.POLL.IN,
                        .revents = 0,
                    }};
                    const ready = std.posix.poll(&fds, 20) catch break;
                    if (ready == 0) continue;
                    const stream = srv.accept(io) catch break;
                    defer stream.close(io);
                    var buf: [1024]u8 = undefined;
                    var iov = [_][]u8{&buf};
                    const n = stream.read(io, &iov) catch continue;
                    _ = reqs.fetchAdd(1, .acq_rel);
                    if (n >= 4 and std.mem.startsWith(u8, buf[0..n], "PUT ")) {
                        got_put.store(true, .release);
                    }
                    writeHttpResp(stream, io, code, "text/plain", "", null, true) catch {};
                }
            }
        }.run, .{ testing.io, &listener, status_code, &saw_requests, &saw_put, &stop_srv });

        const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
        defer testing.allocator.free(endpoint);
        var client = try ObjectStoreClient.initHttp(testing.allocator, testing.io, endpoint, "auth-bkt");
        defer client.deinit();

        const res = client.ensureBucket();
        stop_srv.store(true, .release);
        t.join();

        try testing.expectError(error.HttpError, res);
        try testing.expectEqual(@as(usize, 1), saw_requests.load(.acquire));
        try testing.expect(!saw_put.load(.acquire));
    }

    // 2. LocalObjectStoreServer: HEAD returns 404 for missing bucket -> PUT creates it -> second HEAD returns 200!
    {
        var tmp = testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        const root = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/f25_srv", .{&tmp.sub_path});
        defer testing.allocator.free(root);

        const srv = try LocalObjectStoreServer.start(testing.allocator, testing.io, root, "127.0.0.1:0");
        defer srv.destroy();
        const srv_thread = try std.Thread.spawn(.{}, LocalObjectStoreServer.serve, .{srv});
        defer {
            srv.requestStop();
            srv_thread.join();
        }

        const endpoint = try srv.endpointAlloc(testing.allocator);
        defer testing.allocator.free(endpoint);
        var client = try ObjectStoreClient.initHttp(testing.allocator, testing.io, endpoint, "f25-bucket");
        defer client.deinit();

        // First call: HEAD -> 404, falls back to PUT -> 200
        try client.ensureBucket();
        // Second call: HEAD -> 200, succeeds directly without PUT
        try client.ensureBucket();
        try client.putObject("ok.txt", "hello");
        const got = try client.getObject(testing.allocator, "ok.txt");
        defer testing.allocator.free(got);
        try testing.expectEqualStrings("hello", got);
    }
}

test "ObjectStoreClient signs PUT/GET/HEAD/DELETE/LIST requests with AWS SigV4 (precedence over static bearer)" {
    const testing = std.testing;
    const addr = try parseListenAddress("127.0.0.1:0");
    var listener = try addr.listen(testing.io, .{ .reuse_address = true, .kernel_backlog = 8 });
    defer listener.deinit(testing.io);
    const port = listener.socket.address.getPort();

    const Capture = struct {
        requests_seen: usize = 0,
        all_have_sigv4: bool = true,
        all_have_date: bool = true,
        all_have_sha256: bool = true,
        all_have_sec_token: bool = true,
        saw_static_bearer: bool = false,
        put_payload_hash_ok: bool = false,
    };
    var cap = Capture{};

    const t = try std.Thread.spawn(.{}, struct {
        fn run(io: std.Io, srv: *std.Io.net.Server, c: *Capture) void {
            const expected_put_hash = sigv4.sha256Hex("hello-sigv4");
            for (0..4) |_| {
                const stream = srv.accept(io) catch return;
                defer stream.close(io);
                var buf: [4096]u8 = undefined;
                var total: usize = 0;
                while (total < buf.len) {
                    var iov = [_][]u8{buf[total..]};
                    const n = stream.read(io, &iov) catch break;
                    if (n == 0) break;
                    total += n;
                    if (std.mem.find(u8, buf[0..total], "\r\n\r\n") != null) break;
                }
                const raw = buf[0..total];
                c.requests_seen += 1;
                const has_sigv4 = std.mem.find(u8, raw, "AWS4-HMAC-SHA256 Credential=AKIATEST/") != null and
                    std.mem.find(u8, raw, "/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature=") != null;
                if (!has_sigv4) c.all_have_sigv4 = false;
                if (std.mem.find(u8, raw, "x-amz-date: ") == null) c.all_have_date = false;
                if (std.mem.find(u8, raw, "x-amz-content-sha256: ") == null) c.all_have_sha256 = false;
                if (std.mem.find(u8, raw, "x-amz-security-token: sts-tok-99\r\n") == null) c.all_have_sec_token = false;
                if (std.mem.find(u8, raw, "Bearer should-not-be-used") != null) c.saw_static_bearer = true;

                if (std.mem.startsWith(u8, raw, "PUT ")) {
                    if (std.mem.find(u8, raw, &expected_put_hash) != null) c.put_payload_hash_ok = true;
                    writeHttpResp(stream, io, 200, "application/octet-stream", "", null, false) catch {};
                } else if (std.mem.startsWith(u8, raw, "HEAD ")) {
                    writeHttpResp(stream, io, 200, "application/octet-stream", "hello-sigv4", null, true) catch {};
                } else if (std.mem.startsWith(u8, raw, "GET ")) {
                    writeHttpResp(stream, io, 200, "application/octet-stream", "hello-sigv4", null, false) catch {};
                } else if (std.mem.startsWith(u8, raw, "DELETE ")) {
                    writeHttpResp(stream, io, 204, "text/plain", "", null, false) catch {};
                }
            }
        }
    }.run, .{ testing.io, &listener, &cap });

    const endpoint = try std.fmt.allocPrint(testing.allocator, "http://127.0.0.1:{d}", .{port});
    defer testing.allocator.free(endpoint);

    var client = try ObjectStoreClient.initHttpWithConfig(testing.allocator, testing.io, endpoint, "zdb-backups", .{
        .bearer_token = "should-not-be-used",
        .sigv4 = .{
            .access_key_id = "AKIATEST",
            .secret_access_key = "secret-key-test",
            .region = "eu-west-1",
            .session_token = "sts-tok-99",
        },
    });
    defer client.deinit();

    try client.putObject("backups/s1/MANIFEST", "hello-sigv4");
    try testing.expectEqual(@as(?u64, 11), try client.headObject("backups/s1/MANIFEST"));
    const body = try client.getObject(testing.allocator, "backups/s1/MANIFEST");
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("hello-sigv4", body);
    try client.deleteObject("backups/s1/MANIFEST");
    t.join();

    try testing.expectEqual(@as(usize, 4), cap.requests_seen);
    try testing.expect(cap.all_have_sigv4);
    try testing.expect(cap.all_have_date);
    try testing.expect(cap.all_have_sha256);
    try testing.expect(cap.all_have_sec_token);
    try testing.expect(!cap.saw_static_bearer);
    try testing.expect(cap.put_payload_hash_ok);
}

test "local_dir archive containment rejects planted .tmp symlinks, target symlinks, and symlinked subdirectories (CWE-61)" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Create an external directory & sentinel file outside the archive root.
    try tmp.dir.createDir(testing.io, "outside", .default_dir);
    {
        const sf = try tmp.dir.createFile(testing.io, "outside/sentinel.txt", .{ .truncate = true });
        defer sf.close(testing.io);
        try sf.writePositionalAll(testing.io, "UNTOUCHED-SENTINEL", 0);
    }

    const outside_abs = try tmp.dir.realPathFileAlloc(testing.io, "outside", testing.allocator);
    defer testing.allocator.free(outside_abs);
    const sentinel_abs = try std.fmt.allocPrint(testing.allocator, "{s}/sentinel.txt", .{outside_abs});
    defer testing.allocator.free(sentinel_abs);

    const archive_root = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/archive", .{&tmp.sub_path});
    defer testing.allocator.free(archive_root);

    var client = try ObjectStoreClient.initLocalDir(testing.allocator, testing.io, archive_root, "zdb-bkt");
    defer client.deinit();
    try client.ensureBucket();

    const bkt_path = try std.fmt.allocPrint(testing.allocator, "{s}/zdb-bkt", .{archive_root});
    defer testing.allocator.free(bkt_path);
    var bdir = try std.Io.Dir.cwd().openDir(testing.io, bkt_path, .{ .iterate = true });
    defer bdir.close(testing.io);

    // 1. Plant a symlink at `<key>.tmp` pointing to external sentinel file -> putObject MUST fail closed!
    try bdir.symLink(testing.io, sentinel_abs, "victim.bin.tmp", .{});
    try testing.expectError(error.SymlinkNotAllowed, client.putObject("victim.bin", "OVERWRITTEN"));
    try testing.expectError(error.NotFound, client.getObject(testing.allocator, "victim.bin"));

    // 2. Plant a symlink directly at `<key>` pointing to external sentinel file -> put/get/head/delete MUST fail closed!
    try bdir.symLink(testing.io, sentinel_abs, "linked.bin", .{});
    try testing.expectError(error.SymlinkNotAllowed, client.putObject("linked.bin", "OVERWRITTEN"));
    try testing.expectError(error.SymlinkNotAllowed, client.getObject(testing.allocator, "linked.bin"));
    try testing.expectError(error.SymlinkNotAllowed, client.headObject("linked.bin"));
    try testing.expectError(error.SymlinkNotAllowed, client.deleteObject("linked.bin"));
    {
        const sink_file = try tmp.dir.createFile(testing.io, "sink.bin", .{ .read = true, .truncate = true });
        defer sink_file.close(testing.io);
        try testing.expectError(error.SymlinkNotAllowed, client.getObjectToFile("linked.bin", sink_file, 1024));
    }

    // 3. Plant a symlinked subdirectory pointing to `outside/` -> put/get/head/delete MUST fail closed!
    try bdir.symLink(testing.io, outside_abs, "escape_dir", .{});
    try testing.expectError(error.SymlinkNotAllowed, client.putObject("escape_dir/sentinel.txt", "PWNED"));
    try testing.expectError(error.SymlinkNotAllowed, client.getObject(testing.allocator, "escape_dir/sentinel.txt"));
    try testing.expectError(error.SymlinkNotAllowed, client.headObject("escape_dir/sentinel.txt"));
    try testing.expectError(error.SymlinkNotAllowed, client.deleteObject("escape_dir/sentinel.txt"));
    {
        const sink_file = try tmp.dir.createFile(testing.io, "sink2.bin", .{ .read = true, .truncate = true });
        defer sink_file.close(testing.io);
        try testing.expectError(error.SymlinkNotAllowed, client.getObjectToFile("escape_dir/sentinel.txt", sink_file, 1024));
    }

    // 4. listObjects must never leak or traverse symlinked files/dirs outside the archive.
    try client.putObject("safe/ok.bin", "hello");
    const listed = try client.listObjects(testing.allocator, "");
    defer {
        for (listed) |k| testing.allocator.free(k);
        testing.allocator.free(listed);
    }
    try testing.expectEqual(@as(usize, 1), listed.len);
    try testing.expectEqualStrings("safe/ok.bin", listed[0]);

    // 5. Verify external sentinel file remains 100% intact!
    const sentinel_read = try readFileAllBounded(testing.allocator, testing.io, tmp.dir, "outside/sentinel.txt", 1024);
    defer testing.allocator.free(sentinel_read);
    try testing.expectEqualStrings("UNTOUCHED-SENTINEL", sentinel_read);
}
