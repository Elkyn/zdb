const std = @import("std");
const Allocator = std.mem.Allocator;

pub const ObjectStoreError = error{
    NotFound,
    InvalidPath,
    InvalidEndpoint,
    HttpError,
    UnexpectedEof,
    OutOfMemory,
};

const max_http_header_bytes: usize = 32 * 1024;
const max_http_body_bytes: usize = 64 * 1024 * 1024;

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
            slot.thread = std.Thread.spawn(.{}, handleConn, .{ self, stream, slot }) catch {
                self.allocator.destroy(slot);
                stream.close(self.io);
                continue;
            };
            self.threads_mutex.lockUncancelable(self.io);
            self.conn_threads.append(self.allocator, slot) catch {
                slot.thread.detach();
                self.allocator.destroy(slot);
            };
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
        const req = parseHttpReq(raw_buf.items[0..hend]) catch {
            writeHttpResp(stream, self.io, 400, "text/plain", "Bad Request", null, false) catch {};
            return;
        };

        if (req.content_length > max_http_body_bytes) {
            writeHttpResp(stream, self.io, 413, "text/plain", "Payload Too Large", null, false) catch {};
            return;
        }
        while (raw_buf.items.len < hend + req.content_length) {
            var iov = [_][]u8{&tmp};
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

        // Bucket-level operations: PUT /{bucket} or GET /{bucket}?list-type=2&prefix=...
        if (obj_key.len == 0) {
            if (std.mem.eql(u8, req.method, "PUT")) {
                self.dir_mutex.lockUncancelable(self.io);
                defer self.dir_mutex.unlock(self.io);
                self.base_dir.createDirPath(self.io, bucket) catch {
                    writeHttpResp(stream, self.io, 500, "text/plain", "Mkdir Failed", null, false) catch {};
                    return;
                };
                writeHttpResp(stream, self.io, 200, "text/plain", "", null, false) catch {};
                return;
            }
            if (std.mem.eql(u8, req.method, "GET")) {
                const prefix = extractQueryParam(req.query, "prefix") orelse "";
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
            self.base_dir.deleteFile(self.io, rel_path) catch |err| {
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

/// ObjectStoreClient supporting both real localhost HTTP S3/GCS calls and direct local-dir fallback.
pub const ObjectStoreClient = struct {
    pub const Mode = union(enum) {
        http: struct {
            host: []u8,
            port: u16,
            bucket: []u8,
        },
        local_dir: struct {
            root_path: []u8,
            bucket: []u8,
        },
    };

    allocator: Allocator,
    io: std.Io,
    mode: Mode,

    pub fn initHttp(
        allocator: Allocator,
        io: std.Io,
        endpoint_url: []const u8,
        bucket: []const u8,
    ) !ObjectStoreClient {
        const parsed = try parseEndpointUrl(endpoint_url);
        const host_dup = try allocator.dupe(u8, parsed.host);
        errdefer allocator.free(host_dup);
        const bucket_dup = try allocator.dupe(u8, bucket);
        return .{
            .allocator = allocator,
            .io = io,
            .mode = .{ .http = .{
                .host = host_dup,
                .port = parsed.port,
                .bucket = bucket_dup,
            } },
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

    pub fn deinit(self: *ObjectStoreClient) void {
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
                const resp = try self.httpRequest("PUT", path, &.{});
                defer resp.deinit(self.allocator);
                if (resp.status >= 400) return error.HttpError;
            },
            .local_dir => |ld| {
                const full = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ ld.root_path, ld.bucket });
                defer self.allocator.free(full);
                try std.Io.Dir.cwd().createDirPath(self.io, full);
            },
        }
    }

    pub fn putObject(self: *const ObjectStoreClient, key: []const u8, data: []const u8) !void {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                const resp = try self.httpRequest("PUT", path, data);
                defer resp.deinit(self.allocator);
                if (resp.status >= 400) return error.HttpError;
            },
            .local_dir => |ld| {
                const bpath = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ ld.root_path, ld.bucket });
                defer self.allocator.free(bpath);
                try std.Io.Dir.cwd().createDirPath(self.io, bpath);
                var bdir = try std.Io.Dir.cwd().openDir(self.io, bpath, .{ .iterate = true });
                defer bdir.close(self.io);
                try writeFileAtomic(self.allocator, self.io, bdir, key, data);
            },
        }
    }

    pub fn getObject(self: *const ObjectStoreClient, allocator: Allocator, key: []const u8) ![]u8 {
        if (!isSafeRelativePath(key)) return error.InvalidPath;
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}/{s}", .{ h.bucket, key });
                defer self.allocator.free(path);
                const resp = try self.httpRequest("GET", path, &.{});
                errdefer resp.deinit(self.allocator);
                if (resp.status == 404) {
                    resp.deinit(self.allocator);
                    return error.NotFound;
                }
                if (resp.status >= 400) {
                    resp.deinit(self.allocator);
                    return error.HttpError;
                }
                const out = try allocator.dupe(u8, resp.body);
                resp.deinit(self.allocator);
                return out;
            },
            .local_dir => |ld| {
                const bpath = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ ld.root_path, ld.bucket });
                defer self.allocator.free(bpath);
                var bdir = std.Io.Dir.cwd().openDir(self.io, bpath, .{ .iterate = true }) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
                defer bdir.close(self.io);
                return readFileAll(allocator, self.io, bdir, key) catch |err| switch (err) {
                    error.FileNotFound => error.NotFound,
                    else => err,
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
                const resp = try self.httpRequest("HEAD", path, &.{});
                defer resp.deinit(self.allocator);
                if (resp.status == 404) return null;
                if (resp.status >= 400) return error.HttpError;
                return resp.content_length;
            },
            .local_dir => |ld| {
                const full = try std.fmt.allocPrint(self.allocator, "{s}/{s}/{s}", .{ ld.root_path, ld.bucket, key });
                defer self.allocator.free(full);
                const f = std.Io.Dir.cwd().openFile(self.io, full, .{ .mode = .read_only }) catch |err| switch (err) {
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
                const resp = try self.httpRequest("DELETE", path, &.{});
                defer resp.deinit(self.allocator);
                if (resp.status == 404) return error.NotFound;
                if (resp.status >= 400) return error.HttpError;
            },
            .local_dir => |ld| {
                const full = try std.fmt.allocPrint(self.allocator, "{s}/{s}/{s}", .{ ld.root_path, ld.bucket, key });
                defer self.allocator.free(full);
                std.Io.Dir.cwd().deleteFile(self.io, full) catch |err| switch (err) {
                    error.FileNotFound => return error.NotFound,
                    else => return err,
                };
            },
        }
    }

    pub fn listObjects(self: *const ObjectStoreClient, allocator: Allocator, prefix: []const u8) ![][]u8 {
        switch (self.mode) {
            .http => |h| {
                const path = try std.fmt.allocPrint(self.allocator, "/{s}?list-type=2&prefix={s}", .{ h.bucket, prefix });
                defer self.allocator.free(path);
                const resp = try self.httpRequest("GET", path, &.{});
                defer resp.deinit(self.allocator);
                if (resp.status == 404) return try allocator.alloc([]u8, 0);
                if (resp.status >= 400) return error.HttpError;
                return parseListXmlKeys(allocator, resp.body);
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

    const HttpResponse = struct {
        status: u16,
        content_length: u64,
        body: []u8,

        fn deinit(self: HttpResponse, allocator: Allocator) void {
            allocator.free(self.body);
        }
    };

    fn httpRequest(
        self: *const ObjectStoreClient,
        method: []const u8,
        path: []const u8,
        body: []const u8,
    ) !HttpResponse {
        const h = self.mode.http;
        const addr_str = try std.fmt.allocPrint(self.allocator, "{s}:{d}", .{ h.host, h.port });
        defer self.allocator.free(addr_str);
        const addr = try resolveConnectAddress(self.io, addr_str);

        const stream = try addr.connect(self.io, .{ .mode = .stream, .protocol = .tcp });
        defer stream.close(self.io);

        const req_hdr = try std.fmt.allocPrint(
            self.allocator,
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ method, path, h.host, h.port, body.len },
        );
        defer self.allocator.free(req_hdr);

        var wbuf: [4096]u8 = undefined;
        var w = stream.writer(self.io, &wbuf);
        try w.interface.writeAll(req_hdr);
        if (body.len > 0) {
            try w.interface.writeAll(body);
        }
        try w.interface.flush();

        var rx: std.ArrayList(u8) = .empty;
        defer rx.deinit(self.allocator);
        var tmp: [4096]u8 = undefined;
        while (true) {
            var iov = [_][]u8{&tmp};
            const n = try stream.read(self.io, &iov);
            if (n == 0) break;
            try rx.appendSlice(self.allocator, tmp[0..n]);
        }

        const hdr_end_idx = std.mem.find(u8, rx.items, "\r\n\r\n") orelse return error.UnexpectedEof;
        const hdr_bytes = rx.items[0..hdr_end_idx];
        const resp_body = rx.items[hdr_end_idx + 4 ..];

        var lines = std.mem.splitSequence(u8, hdr_bytes, "\r\n");
        const status_line = lines.next() orelse return error.HttpError;
        var sp = std.mem.splitScalar(u8, status_line, ' ');
        _ = sp.next();
        const code_str = sp.next() orelse return error.HttpError;
        const status = std.fmt.parseInt(u16, code_str, 10) catch return error.HttpError;

        var content_length: u64 = resp_body.len;
        while (lines.next()) |line| {
            const colon = std.mem.findScalar(u8, line, ':') orelse continue;
            const k = std.mem.trim(u8, line[0..colon], " \t");
            const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(k, "content-length")) {
                content_length = std.fmt.parseInt(u64, v, 10) catch content_length;
            }
        }

        const owned_body = if (std.mem.eql(u8, method, "HEAD"))
            try self.allocator.alloc(u8, 0)
        else
            try self.allocator.dupe(u8, resp_body);

        return .{
            .status = status,
            .content_length = content_length,
            .body = owned_body,
        };
    }
};

// --- Helpers ---

pub fn parseEndpointUrl(url: []const u8) error{InvalidEndpoint}!struct { host: []const u8, port: u16 } {
    var rest = url;
    if (std.mem.startsWith(u8, rest, "http://")) {
        rest = rest["http://".len..];
    } else if (std.mem.startsWith(u8, rest, "https://")) {
        rest = rest["https://".len..];
    }
    if (std.mem.findScalar(u8, rest, '/')) |slash| {
        rest = rest[0..slash];
    }
    if (rest.len == 0) return error.InvalidEndpoint;

    const colon = std.mem.findScalarLast(u8, rest, ':') orelse {
        return .{ .host = rest, .port = 80 };
    };
    const host = rest[0..colon];
    const port_str = rest[colon + 1 ..];
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidEndpoint;
    if (host.len == 0) return error.InvalidEndpoint;
    return .{ .host = host, .port = port };
}

pub fn parseListenAddress(listen: []const u8) !std.Io.net.IpAddress {
    if (std.mem.startsWith(u8, listen, ":")) {
        const port = try std.fmt.parseInt(u16, listen[1..], 10);
        return .{ .ip4 = std.Io.net.Ip4Address.unspecified(port) };
    }
    if (std.mem.startsWith(u8, listen, "localhost:")) {
        const port = try std.fmt.parseInt(u16, listen["localhost:".len..], 10);
        return .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    }
    return std.Io.net.IpAddress.parseLiteral(listen);
}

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

fn writeFileAtomic(
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
    data: []const u8,
) !void {
    if (std.mem.findScalarLast(u8, rel_path, '/')) |slash| {
        const parent = rel_path[0..slash];
        if (parent.len > 0) {
            try base_dir.createDirPath(io, parent);
        }
    }
    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{rel_path});
    defer allocator.free(tmp_path);

    const f = try base_dir.createFile(io, tmp_path, .{ .read = true, .truncate = true });
    errdefer {
        f.close(io);
        base_dir.deleteFile(io, tmp_path) catch {};
    }
    if (data.len > 0) {
        try f.writePositionalAll(io, data, 0);
    }
    try f.sync(io);
    f.close(io);
    try base_dir.rename(tmp_path, base_dir, rel_path, io);
}

fn readFileAll(
    allocator: Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    rel_path: []const u8,
) ![]u8 {
    const f = try base_dir.openFile(io, rel_path, .{ .mode = .read_only });
    defer f.close(io);
    const sz = try f.length(io);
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
    var bdir = try base_dir.openDir(io, bucket, .{ .iterate = true });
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
                var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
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
