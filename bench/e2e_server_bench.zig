const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const stats_mod = @import("stats.zig");

const model = zdb_core.model;
const wire = zdb_core.codec.wire_codec;
const io_mod = zdb_core.io;
const security = zdb_core.security;

const Path = model.Path;
const Value = model.Value;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const LatencyRecorder = stats_mod.LatencyRecorder;

pub const E2eConfig = struct {
    smoke: bool = false,
    json: bool = false,
    server_url: ?[]const u8 = null,
    server_bin: []const u8 = "./zig-out/bin/zdb-server",
    read_clients: usize = 8,
    write_clients: usize = 16,
    subscribers: usize = 16,
    seed_docs: usize = 5_000,
    seed: u64 = 0x5A4442_E2E01,
};

pub const E2eBenchReport = struct {
    id: u8,
    name: []const u8,
    clients: usize,
    ops: u64,
    elapsed_ms: f64,
    ops_per_sec: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    max_us: f64,
    detail: []u8,

    pub fn deinit(self: E2eBenchReport, allocator: Allocator) void {
        allocator.free(self.detail);
    }
};

pub const E2eBenchSummary = struct {
    smoke: bool,
    target_url: []u8,
    auto_spawned: bool,
    total_elapsed_ms: f64,
    reports: []E2eBenchReport,

    pub fn deinit(self: E2eBenchSummary, allocator: Allocator) void {
        allocator.free(self.target_url);
        for (self.reports) |r| r.deinit(allocator);
        allocator.free(self.reports);
    }
};

const ParsedServerTarget = struct {
    host: []u8,
    port: u16,
    ws_path: []u8,

    fn deinit(self: ParsedServerTarget, allocator: Allocator) void {
        allocator.free(self.host);
        allocator.free(self.ws_path);
    }
};

const ManagedServer = struct {
    allocator: Allocator,
    io: std.Io,
    child: ?std.process.Child = null,
    data_dir: ?[]u8 = null,
    target: ParsedServerTarget,
    auto_spawned: bool,

    fn startOrConnect(allocator: Allocator, io: std.Io, cfg: E2eConfig) !ManagedServer {
        if (cfg.server_url) |url| {
            const target = try parseServerUrl(allocator, url);
            errdefer target.deinit(allocator);
            try waitForHealthz(allocator, io, target.host, target.port, 10_000);
            return .{
                .allocator = allocator,
                .io = io,
                .child = null,
                .data_dir = null,
                .target = target,
                .auto_spawned = false,
            };
        }

        // Auto-spawn local zdb-server on an ephemeral loopback port
        const port = try pickFreeLoopbackPort(io);
        var real_clock = io_mod.RealClock.init(io);
        const now_ns: u64 = @bitCast(real_clock.clock().nowNs());

        const data_dir = try std.fmt.allocPrint(allocator, ".zig-cache/zdb_e2e_bench_{d}", .{now_ns});
        errdefer allocator.free(data_dir);
        try std.Io.Dir.cwd().createDirPath(io, data_dir);
        errdefer std.Io.Dir.cwd().deleteTree(io, data_dir) catch {};

        const listen_arg = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{port});
        defer allocator.free(listen_arg);

        const argv = [_][]const u8{
            cfg.server_bin,
            "--dev",
            "--listen",
            listen_arg,
            "--data-dir",
            data_dir,
        };
        var child = std.process.spawn(io, .{
            .argv = &argv,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        }) catch |err| {
            std.debug.print(
                "Failed to spawn '{s}': {s}. Build it first with `zig build server` or pass --server-url=ws://127.0.0.1:PORT/ws\n",
                .{ cfg.server_bin, @errorName(err) },
            );
            return err;
        };
        errdefer child.kill(io);

        try waitForHealthz(allocator, io, "127.0.0.1", port, 15_000);

        return .{
            .allocator = allocator,
            .io = io,
            .child = child,
            .data_dir = data_dir,
            .target = .{
                .host = try allocator.dupe(u8, "127.0.0.1"),
                .port = port,
                .ws_path = try allocator.dupe(u8, "/ws"),
            },
            .auto_spawned = true,
        };
    }

    fn deinit(self: *ManagedServer) void {
        if (self.child) |*c| {
            c.kill(self.io);
            self.child = null;
        }
        if (self.data_dir) |dd| {
            std.Io.Dir.cwd().deleteTree(self.io, dd) catch {};
            self.allocator.free(dd);
            self.data_dir = null;
        }
        self.target.deinit(self.allocator);
    }
};

/// Real TCP + RFC 6455 Binary WebSocket client speaking ZDB v1 wire frames (`0x5A44`).
const WsClient = struct {
    allocator: Allocator,
    io: std.Io,
    stream: std.Io.net.Stream,
    rx_buf: std.ArrayList(u8) = .empty,
    tx_buf: std.ArrayList(u8) = .empty,
    frag_buf: std.ArrayList(u8) = .empty,
    next_req_id: u32 = 1,

    fn connect(allocator: Allocator, io: std.Io, host: []const u8, port: u16, ws_path: []const u8) !WsClient {
        const addr = try resolveTcpAddr(host, port);
        const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
        errdefer stream.close(io);

        enableTcpNoDelay(stream.socket.handle);

        var req_buf: [512]u8 = undefined;
        const req = try std.fmt.bufPrint(
            &req_buf,
            "GET {s} HTTP/1.1\r\n" ++
                "Host: {s}:{d}\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
                "Sec-WebSocket-Version: 13\r\n\r\n",
            .{ ws_path, host, port },
        );
        try writeStreamAll(stream, io, req);

        var client = WsClient{
            .allocator = allocator,
            .io = io,
            .stream = stream,
        };
        errdefer client.close();

        var tmp: [1024]u8 = undefined;
        while (true) {
            if (std.mem.find(u8, client.rx_buf.items, "\r\n\r\n")) |idx| {
                const hdr = client.rx_buf.items[0 .. idx + 4];
                if (std.mem.find(u8, hdr, "101 Switching Protocols") == null) {
                    return error.WebSocketHandshakeFailed;
                }
                consumePrefix(&client.rx_buf, idx + 4);
                break;
            }
            var iov = [_][]u8{&tmp};
            const n = try stream.read(io, &iov);
            if (n == 0) return error.UnexpectedEof;
            try client.rx_buf.appendSlice(allocator, tmp[0..n]);
            if (client.rx_buf.items.len > 64 * 1024) return error.HeadersTooLarge;
        }

        return client;
    }

    fn close(self: *WsClient) void {
        self.sendRawWsFrame(0x8, &.{}) catch {};
        self.stream.close(self.io);
        self.rx_buf.deinit(self.allocator);
        self.tx_buf.deinit(self.allocator);
        self.frag_buf.deinit(self.allocator);
    }

    fn allocReqId(self: *WsClient) u32 {
        const id = self.next_req_id;
        self.next_req_id +%= 1;
        if (self.next_req_id == 0) self.next_req_id = 1;
        return id;
    }

    fn sendWireFrame(self: *WsClient, msg_type: wire.MsgType, req_id: u32, payload: []const u8) !void {
        const zdb_frame = try wire.encodeFrame(self.allocator, msg_type, 0, req_id, payload);
        defer self.allocator.free(zdb_frame);
        try self.sendRawWsFrame(0x2, zdb_frame);
    }

    fn sendRawWsFrame(self: *WsClient, opcode: u4, payload: []const u8) !void {
        self.tx_buf.clearRetainingCapacity();
        var hdr: [14]u8 = undefined;
        var hlen: usize = 2;
        hdr[0] = 0x80 | @as(u8, opcode);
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
        const mask = [4]u8{ 0x5A, 0x44, 0xB3, 0x19 };
        @memcpy(hdr[hlen .. hlen + 4], &mask);
        hlen += 4;

        try self.tx_buf.ensureUnusedCapacity(self.allocator, hlen + payload.len);
        self.tx_buf.appendSliceAssumeCapacity(hdr[0..hlen]);
        const start = self.tx_buf.items.len;
        self.tx_buf.items.len += payload.len;
        for (payload, 0..) |b, i| {
            self.tx_buf.items[start + i] = b ^ mask[i & 3];
        }
        try writeStreamAll(self.stream, self.io, self.tx_buf.items);
    }

    /// Reads the next complete binary WebSocket payload (a ZDB v1 wire frame).
    /// Caller owns the returned slice (`allocator.free`).
    fn recvWireFrame(self: *WsClient, allocator: Allocator) ![]u8 {
        var tmp: [8192]u8 = undefined;
        while (true) {
            const parsed = parseWsFrame(self.rx_buf.items) catch |err| switch (err) {
                error.NeedMoreData => {
                    var iov = [_][]u8{&tmp};
                    const n = try self.stream.read(self.io, &iov);
                    if (n == 0) return error.UnexpectedEof;
                    try self.rx_buf.appendSlice(self.allocator, tmp[0..n]);
                    continue;
                },
                else => return err,
            };

            switch (parsed.opcode) {
                0x8 => { // Close
                    consumePrefix(&self.rx_buf, parsed.total_len);
                    return error.ConnectionClosed;
                },
                0x9 => { // Ping -> Pong
                    const ping_copy = try self.allocator.dupe(u8, parsed.payload);
                    defer self.allocator.free(ping_copy);
                    consumePrefix(&self.rx_buf, parsed.total_len);
                    try self.sendRawWsFrame(0xA, ping_copy);
                    continue;
                },
                0xA => { // Pong
                    consumePrefix(&self.rx_buf, parsed.total_len);
                    continue;
                },
                0x1, 0x2, 0x0 => {
                    if (parsed.fin and self.frag_buf.items.len == 0) {
                        const out = try allocator.dupe(u8, parsed.payload);
                        consumePrefix(&self.rx_buf, parsed.total_len);
                        return out;
                    }
                    try self.frag_buf.appendSlice(self.allocator, parsed.payload);
                    const is_fin = parsed.fin;
                    consumePrefix(&self.rx_buf, parsed.total_len);
                    if (is_fin) {
                        const out = try allocator.dupe(u8, self.frag_buf.items);
                        self.frag_buf.clearRetainingCapacity();
                        return out;
                    }
                },
                else => {
                    consumePrefix(&self.rx_buf, parsed.total_len);
                    return error.InvalidFrame;
                },
            }
        }
    }

    /// Sends a request frame and waits for the matching response frame (skipping any
    /// interleaved async `subscribe_delta` push frames if present).
    fn rpcRoundTrip(self: *WsClient, allocator: Allocator, msg_type: wire.MsgType, payload: []const u8) ![]u8 {
        const req_id = self.allocReqId();
        try self.sendWireFrame(msg_type, req_id, payload);
        while (true) {
            const frame = try self.recvWireFrame(allocator);
            const hdr = wire.FrameHeader.decode(frame) catch |err| {
                allocator.free(frame);
                return err;
            };
            if (hdr.msg_type == .subscribe_delta and hdr.request_id != req_id) {
                allocator.free(frame);
                continue;
            }
            if (hdr.msg_type == .error_resp) {
                defer allocator.free(frame);
                var pos: usize = wire.header_size;
                if (wire.decodeErrorResp(frame, &pos, allocator)) |er| {
                    defer er.deinit(allocator);
                    std.debug.print("E2E RPC error ({s}): {s} ({s})\n", .{ er.code.name(), er.message, er.detail });
                } else |_| {}
                return error.ServerReturnedError;
            }
            return frame;
        }
    }
};

// ============================================================================
// Public Entry Point
// ============================================================================

pub fn runE2eSuite(allocator: Allocator, io: std.Io, cfg_in: E2eConfig) !E2eBenchSummary {
    var cfg = cfg_in;
    if (cfg.smoke) {
        if (cfg.seed_docs > 500) cfg.seed_docs = 500;
        if (cfg.write_clients > 8) cfg.write_clients = 8;
        if (cfg.subscribers > 8) cfg.subscribers = 8;
    }

    var real_clock = io_mod.RealClock.init(io);
    const wall = real_clock.clock();
    const total_start_ns = wall.nowNs();

    var srv = try ManagedServer.startOrConnect(allocator, io, cfg);
    defer srv.deinit();

    const target_url = try std.fmt.allocPrint(
        allocator,
        "ws://{s}:{d}{s}",
        .{ srv.target.host, srv.target.port, srv.target.ws_path },
    );
    errdefer allocator.free(target_url);

    // Setup: register composite index (status ASC, score DESC) on /orgs/$orgId/posts/$postId and seed docs
    try setupIndexAndSeedDataset(allocator, io, srv.target, cfg);

    var reports: std.ArrayList(E2eBenchReport) = .empty;
    errdefer {
        for (reports.items) |r| r.deinit(allocator);
        reports.deinit(allocator);
    }

    // 1a. E2E Point-Get (exact_get) — Single Client
    try reports.append(allocator, try runE2ePointGetSingle(allocator, io, srv.target, cfg, wall));

    // 1b. E2E Point-Get (exact_get) — Multi-Client Concurrent
    try reports.append(allocator, try runE2ePointGetConcurrent(allocator, io, srv.target, cfg, wall));

    // 2a. E2E Writes (mutate_req) — Single Client
    try reports.append(allocator, try runE2eWritesSingle(allocator, io, srv.target, cfg, wall));

    // 2b. E2E Writes (mutate_req) — Multi-Client Concurrent (GroupCommitQueue + WAL)
    try reports.append(allocator, try runE2eWritesConcurrent(allocator, io, srv.target, cfg, wall));

    // 3. E2E Indexed Query (query_req) — Filtered + Sorted Top-20
    try reports.append(allocator, try runE2eIndexedQuery(allocator, io, srv.target, cfg, wall));

    // 4. E2E Deep Cursor Pagination (PageCursor physical seek)
    try reports.append(allocator, try runE2eDeepCursorPagination(allocator, io, srv.target, cfg, wall));

    // 5. E2E Realtime WebSocket Fan-Out (1 writer + N active WS subscribers)
    try reports.append(allocator, try runE2eRealtimeFanout(allocator, io, srv.target, cfg, wall));

    // 6. E2E Authenticated HS256 JWT + RLS (auth_req + RLS write + RLS indexed query)
    try reports.append(allocator, try runE2eAuthJwtRls(allocator, io, cfg, wall));

    const total_elapsed_ns = elapsedNs(wall, total_start_ns);
    return .{
        .smoke = cfg.smoke,
        .target_url = target_url,
        .auto_spawned = srv.auto_spawned,
        .total_elapsed_ms = @as(f64, @floatFromInt(total_elapsed_ns)) / 1_000_000.0,
        .reports = try reports.toOwnedSlice(allocator),
    };
}

// ============================================================================
// Setup: Composite Index + Concurrent Seeding
// ============================================================================

fn setupIndexAndSeedDataset(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
) !void {
    // 1. Register composite index `(status ASC, score DESC)` via admin_index_req (id=0 idempotent)
    {
        var ws = try WsClient.connect(allocator, io, target.host, target.port, target.ws_path);
        defer ws.close();

        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(allocator);
        try p.append(allocator, 0); // action = add
        try wire.writeU32Le(&p, allocator, 0); // auto id (idempotent)
        try wire.writeBytes(&p, allocator, "e2e_posts_status_score");
        try wire.writeBytes(&p, allocator, "/orgs/$orgId/posts/$postId");
        try p.append(allocator, @backingInt(IndexKind.composite));
        try p.append(allocator, @backingInt(IndexState.ready));
        try wire.writeU32Le(&p, allocator, 0); // default max_array_index_elements
        try wire.writeU32Le(&p, allocator, 2); // 2 fields
        try wire.writeBytes(&p, allocator, "status");
        try p.append(allocator, @backingInt(SortDirection.asc));
        try wire.writeBytes(&p, allocator, "score");
        try p.append(allocator, @backingInt(SortDirection.desc));

        const resp = try ws.rpcRoundTrip(allocator, .admin_index_req, p.items);
        defer allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        if (hdr.msg_type != .admin_index_resp) return error.UnexpectedResponse;
    }

    // 2. Seed `cfg.seed_docs` across 8 concurrent WS clients so seeding 5,000 docs is fast
    const n_seed_workers: usize = @min(@as(usize, 8), @max(cfg.seed_docs, 1));
    const SeedWorkerCtx = struct {
        allocator: Allocator,
        io: std.Io,
        target: ParsedServerTarget,
        worker_id: usize,
        start_idx: usize,
        end_idx: usize,
        err: ?anyerror = null,

        fn run(ctx: *@This()) void {
            ctx.runInner() catch |e| {
                ctx.err = e;
            };
        }

        fn runInner(ctx: *@This()) !void {
            var ws = try WsClient.connect(ctx.allocator, ctx.io, ctx.target.host, ctx.target.port, ctx.target.ws_path);
            defer ws.close();

            var pbuf: [64]u8 = undefined;
            var mbuf: [48]u8 = undefined;
            var payload_buf: std.ArrayList(u8) = .empty;
            defer payload_buf.deinit(ctx.allocator);

            for (ctx.start_idx..ctx.end_idx) |i| {
                const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
                const mstr = try std.fmt.bufPrint(&mbuf, "seed-p-{d}", .{i});
                const st: []const u8 = if (i % 2 == 0) "open" else "closed";
                const score: i64 = @intCast((i * 7919 + 17) % 100_000);

                const doc = try model.buildCanonicalObject(ctx.allocator, &.{
                    .{ .key = "score", .value = .{ .int64 = score } },
                    .{ .key = "status", .value = .{ .string = st } },
                    .{ .key = "title", .value = .{ .string = "E2E benchmark post record payload" } },
                });
                defer doc.deinit(ctx.allocator);

                payload_buf.clearRetainingCapacity();
                try wire.encodeMutationEnvelope(&payload_buf, ctx.allocator, .{
                    .client_id = "e2e-seeder",
                    .mutation_id = mstr,
                    .op = .set,
                    .path = try Path.parse(pstr),
                    .payload = doc,
                });
                const resp = try ws.rpcRoundTrip(ctx.allocator, .mutate_req, payload_buf.items);
                ctx.allocator.free(resp);
            }
        }
    };

    const ctxs = try allocator.alloc(SeedWorkerCtx, n_seed_workers);
    defer allocator.free(ctxs);
    const threads = try allocator.alloc(?std.Thread, n_seed_workers);
    defer allocator.free(threads);
    @memset(threads, null);

    const per_worker = (cfg.seed_docs + n_seed_workers - 1) / n_seed_workers;
    errdefer joinAllThreads(threads);

    for (0..n_seed_workers) |wi| {
        const s = @min(wi * per_worker, cfg.seed_docs);
        const e = @min(s + per_worker, cfg.seed_docs);
        ctxs[wi] = .{
            .allocator = allocator,
            .io = io,
            .target = target,
            .worker_id = wi,
            .start_idx = s,
            .end_idx = e,
        };
        threads[wi] = try std.Thread.spawn(.{}, SeedWorkerCtx.run, .{&ctxs[wi]});
    }
    joinAllThreads(threads);
    for (ctxs) |c| {
        if (c.err) |e| return e;
    }
}

// ============================================================================
// Benchmark 1a: E2E Point-Get (`exact_get`) — Single Client
// ============================================================================

fn runE2ePointGetSingle(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    var ws = try WsClient.connect(allocator, io, target.host, target.port, target.ws_path);
    defer ws.close();

    const ops: usize = if (cfg.smoke) 200 else 1_000;
    var lat = try LatencyRecorder.initCapacity(allocator, ops);
    defer lat.deinit();

    var rng = io_mod.Rng.init(cfg.seed ^ 0x1001);
    var pbuf: [64]u8 = undefined;
    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    const start_ns = wall.nowNs();
    for (0..ops) |_| {
        const idx = rng.uintLessThan(usize, cfg.seed_docs);
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{idx});
        req_buf.clearRetainingCapacity();
        try encodeExactGetReq(&req_buf, allocator, pstr);

        const t0 = wall.nowNs();
        const resp = try ws.rpcRoundTrip(allocator, .query_req, req_buf.items);
        const dt = elapsedNs(wall, t0);
        defer allocator.free(resp);

        var pos: usize = wire.header_size;
        _ = try wire.readU64Le(resp, &pos); // snap_rev
        _ = try wire.readU64Le(resp, &pos); // epoch
        const cnt = try wire.readU64Le(resp, &pos);
        if (cnt != 1) return error.UnexpectedRecordCount;

        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start_ns);
    const sum = lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "1 WS client, {d} exact_get RPCs over {d} seeded docs",
        .{ ops, cfg.seed_docs },
    );
    return .{
        .id = 1,
        .name = "E2E Point-Get (exact_get, 1 client)",
        .clients = 1,
        .ops = ops,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(ops, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 1b: E2E Point-Get (`exact_get`) — Concurrent Multi-Client
// ============================================================================

fn runE2ePointGetConcurrent(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    const n_clients: usize = @max(cfg.read_clients, 1);
    const ops_per_client: usize = if (cfg.smoke) 80 else 400;

    var ready_count = std.atomic.Value(usize).init(0);
    var go_flag = std.atomic.Value(bool).init(false);
    var failed_flag = std.atomic.Value(bool).init(false);

    const Worker = struct {
        allocator: Allocator,
        io: std.Io,
        target: ParsedServerTarget,
        seed_docs: usize,
        ops: usize,
        seed: u64,
        wall: io_mod.Clock,
        ready_count: *std.atomic.Value(usize),
        go_flag: *std.atomic.Value(bool),
        failed_flag: *std.atomic.Value(bool),
        lat: LatencyRecorder,
        err: ?anyerror = null,

        fn run(w: *@This()) void {
            w.runInner() catch |e| {
                w.err = e;
                w.failed_flag.store(true, .release);
            };
        }

        fn runInner(w: *@This()) !void {
            var ws = try WsClient.connect(w.allocator, w.io, w.target.host, w.target.port, w.target.ws_path);
            defer ws.close();

            _ = w.ready_count.fetchAdd(1, .acq_rel);
            while (!w.go_flag.load(.acquire)) {
                std.Thread.yield() catch {};
            }

            var rng = io_mod.Rng.init(w.seed);
            var pbuf: [64]u8 = undefined;
            var req_buf: std.ArrayList(u8) = .empty;
            defer req_buf.deinit(w.allocator);

            for (0..w.ops) |_| {
                const idx = rng.uintLessThan(usize, w.seed_docs);
                const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{idx});
                req_buf.clearRetainingCapacity();
                try encodeExactGetReq(&req_buf, w.allocator, pstr);

                const t0 = w.wall.nowNs();
                const resp = try ws.rpcRoundTrip(w.allocator, .query_req, req_buf.items);
                const dt = elapsedNs(w.wall, t0);
                w.allocator.free(resp);
                try w.lat.recordNs(dt);
            }
        }
    };

    const workers = try allocator.alloc(Worker, n_clients);
    defer allocator.free(workers);
    var init_w: usize = 0;
    defer for (workers[0..init_w]) |*w| w.lat.deinit();

    for (0..n_clients) |ci| {
        workers[ci] = .{
            .allocator = allocator,
            .io = io,
            .target = target,
            .seed_docs = cfg.seed_docs,
            .ops = ops_per_client,
            .seed = cfg.seed ^ (@as(u64, ci + 1) *% 0x9E3779B97F4A7C15),
            .wall = wall,
            .ready_count = &ready_count,
            .go_flag = &go_flag,
            .failed_flag = &failed_flag,
            .lat = try LatencyRecorder.initCapacity(allocator, ops_per_client),
        };
        init_w += 1;
    }

    const threads = try allocator.alloc(?std.Thread, n_clients);
    defer allocator.free(threads);
    @memset(threads, null);
    errdefer {
        go_flag.store(true, .release);
        joinAllThreads(threads);
    }
    for (0..n_clients) |ci| {
        threads[ci] = try std.Thread.spawn(.{}, Worker.run, .{&workers[ci]});
    }

    // Wait for all clients to finish TCP+WS handshake before starting timer
    while (ready_count.load(.acquire) < n_clients) {
        if (failed_flag.load(.acquire)) break;
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 1) catch {};
        }
    }

    const start_ns = wall.nowNs();
    go_flag.store(true, .release);
    joinAllThreads(threads);
    const elapsed = elapsedNs(wall, start_ns);

    for (workers) |w| {
        if (w.err) |e| return e;
    }

    const total_ops = n_clients * ops_per_client;
    var merged = try LatencyRecorder.initCapacity(allocator, total_ops);
    defer merged.deinit();
    for (workers) |w| {
        try merged.merge(&w.lat);
    }
    const sum = merged.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "{d} concurrent WS clients x {d} exact_get RPCs",
        .{ n_clients, ops_per_client },
    );
    return .{
        .id = 2,
        .name = "E2E Point-Get (exact_get, concurrent)",
        .clients = n_clients,
        .ops = total_ops,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(total_ops, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 2a: E2E Writes (`mutate_req`) — Single Client
// ============================================================================

fn runE2eWritesSingle(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    var ws = try WsClient.connect(allocator, io, target.host, target.port, target.ws_path);
    defer ws.close();

    const ops: usize = if (cfg.smoke) 50 else 200;
    var lat = try LatencyRecorder.initCapacity(allocator, ops);
    defer lat.deinit();

    var pbuf: [64]u8 = undefined;
    var mbuf: [48]u8 = undefined;
    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    const start_ns = wall.nowNs();
    for (0..ops) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/wbench/users/single_{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "w-single-{d}", .{i});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "counter", .value = .{ .int64 = @intCast(i) } },
            .{ .key = "name", .value = .{ .string = "e2e-write-single" } },
        });
        defer doc.deinit(allocator);

        req_buf.clearRetainingCapacity();
        try wire.encodeMutationEnvelope(&req_buf, allocator, .{
            .client_id = "e2e-w-single",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        });

        const t0 = wall.nowNs();
        const resp = try ws.rpcRoundTrip(allocator, .mutate_req, req_buf.items);
        const dt = elapsedNs(wall, t0);
        defer allocator.free(resp);

        var pos: usize = wire.header_size;
        const rcpt = try wire.decodeMutationReceipt(resp, &pos, allocator);
        defer rcpt.deinit(allocator);
        if (rcpt.status != .ok) return error.MutationFailed;

        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start_ns);
    const sum = lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "1 WS client, {d} durable mutate_req RPCs (WAL+LSM)",
        .{ops},
    );
    return .{
        .id = 3,
        .name = "E2E Writes (mutate_req, 1 client)",
        .clients = 1,
        .ops = ops,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(ops, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 2b: E2E Writes (`mutate_req`) — Concurrent Multi-Client
// ============================================================================

fn runE2eWritesConcurrent(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    const n_clients: usize = @max(cfg.write_clients, 1);
    const ops_per_client: usize = if (cfg.smoke) 25 else 50;

    var ready_count = std.atomic.Value(usize).init(0);
    var go_flag = std.atomic.Value(bool).init(false);
    var failed_flag = std.atomic.Value(bool).init(false);

    const Worker = struct {
        allocator: Allocator,
        io: std.Io,
        target: ParsedServerTarget,
        worker_id: usize,
        ops: usize,
        wall: io_mod.Clock,
        ready_count: *std.atomic.Value(usize),
        go_flag: *std.atomic.Value(bool),
        failed_flag: *std.atomic.Value(bool),
        lat: LatencyRecorder,
        err: ?anyerror = null,

        fn run(w: *@This()) void {
            w.runInner() catch |e| {
                w.err = e;
                w.failed_flag.store(true, .release);
            };
        }

        fn runInner(w: *@This()) !void {
            var ws = try WsClient.connect(w.allocator, w.io, w.target.host, w.target.port, w.target.ws_path);
            defer ws.close();

            _ = w.ready_count.fetchAdd(1, .acq_rel);
            while (!w.go_flag.load(.acquire)) {
                std.Thread.yield() catch {};
            }

            var pbuf: [64]u8 = undefined;
            var mbuf: [48]u8 = undefined;
            var cbuf: [32]u8 = undefined;
            const cid = try std.fmt.bufPrint(&cbuf, "e2e-w-{d}", .{w.worker_id});
            var req_buf: std.ArrayList(u8) = .empty;
            defer req_buf.deinit(w.allocator);

            for (0..w.ops) |i| {
                const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/wbench/users/c{d}_{d}", .{ w.worker_id, i });
                const mstr = try std.fmt.bufPrint(&mbuf, "wc-{d}-{d}", .{ w.worker_id, i });
                const doc = try model.buildCanonicalObject(w.allocator, &.{
                    .{ .key = "counter", .value = .{ .int64 = @intCast(i) } },
                    .{ .key = "worker", .value = .{ .int64 = @intCast(w.worker_id) } },
                });
                defer doc.deinit(w.allocator);

                req_buf.clearRetainingCapacity();
                try wire.encodeMutationEnvelope(&req_buf, w.allocator, .{
                    .client_id = cid,
                    .mutation_id = mstr,
                    .op = .set,
                    .path = try Path.parse(pstr),
                    .payload = doc,
                });

                const t0 = w.wall.nowNs();
                const resp = try ws.rpcRoundTrip(w.allocator, .mutate_req, req_buf.items);
                const dt = elapsedNs(w.wall, t0);
                w.allocator.free(resp);
                try w.lat.recordNs(dt);
            }
        }
    };

    const workers = try allocator.alloc(Worker, n_clients);
    defer allocator.free(workers);
    var init_w: usize = 0;
    defer for (workers[0..init_w]) |*w| w.lat.deinit();

    for (0..n_clients) |ci| {
        workers[ci] = .{
            .allocator = allocator,
            .io = io,
            .target = target,
            .worker_id = ci,
            .ops = ops_per_client,
            .wall = wall,
            .ready_count = &ready_count,
            .go_flag = &go_flag,
            .failed_flag = &failed_flag,
            .lat = try LatencyRecorder.initCapacity(allocator, ops_per_client),
        };
        init_w += 1;
    }

    const threads = try allocator.alloc(?std.Thread, n_clients);
    defer allocator.free(threads);
    @memset(threads, null);
    errdefer {
        go_flag.store(true, .release);
        joinAllThreads(threads);
    }
    for (0..n_clients) |ci| {
        threads[ci] = try std.Thread.spawn(.{}, Worker.run, .{&workers[ci]});
    }

    while (ready_count.load(.acquire) < n_clients) {
        if (failed_flag.load(.acquire)) break;
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 1) catch {};
        }
    }

    const start_ns = wall.nowNs();
    go_flag.store(true, .release);
    joinAllThreads(threads);
    const elapsed = elapsedNs(wall, start_ns);

    for (workers) |w| {
        if (w.err) |e| return e;
    }

    const total_ops = n_clients * ops_per_client;
    var merged = try LatencyRecorder.initCapacity(allocator, total_ops);
    defer merged.deinit();
    for (workers) |w| {
        try merged.merge(&w.lat);
    }
    const sum = merged.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "{d} concurrent WS clients x {d} durable mutate_req RPCs",
        .{ n_clients, ops_per_client },
    );
    return .{
        .id = 4,
        .name = "E2E Writes (mutate_req, concurrent)",
        .clients = n_clients,
        .ops = total_ops,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(total_ops, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 3: E2E Indexed Query (`query_req`) — Filtered + Sorted Top-20
// ============================================================================

fn runE2eIndexedQuery(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    var ws = try WsClient.connect(allocator, io, target.host, target.port, target.ws_path);
    defer ws.close();

    const ops: usize = if (cfg.smoke) 60 else 300;
    var lat = try LatencyRecorder.initCapacity(allocator, ops);
    defer lat.deinit();

    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);
    try encodeStatusScoreQueryReq(&req_buf, allocator, "/orgs/acme/posts", "open", 20, null);

    const start_ns = wall.nowNs();
    for (0..ops) |_| {
        const t0 = wall.nowNs();
        const resp = try ws.rpcRoundTrip(allocator, .query_req, req_buf.items);
        const dt = elapsedNs(wall, t0);
        defer allocator.free(resp);

        const decoded = try decodeQueryRespCursor(allocator, resp);
        defer if (decoded.next_cursor) |pc| pc.deinit(allocator);
        if (decoded.items_len != 20) return error.UnexpectedQueryResultCount;

        try lat.recordNs(dt);
    }
    const elapsed = elapsedNs(wall, start_ns);
    const sum = lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "status=='open' ORDER BY score DESC LIMIT 20 over {d} docs",
        .{cfg.seed_docs},
    );
    return .{
        .id = 5,
        .name = "E2E Indexed Query (top-20)",
        .clients = 1,
        .ops = ops,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(ops, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 4: E2E Deep Cursor Pagination (`PageCursor` physical seek)
// ============================================================================

fn runE2eDeepCursorPagination(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    var ws = try WsClient.connect(allocator, io, target.host, target.port, target.ws_path);
    defer ws.close();

    const page_size: u32 = if (cfg.smoke) 25 else 50;
    const expected_open_docs: usize = (cfg.seed_docs + 1) / 2;

    var lat = LatencyRecorder.init(allocator);
    defer lat.deinit();

    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    var cursor: ?wire.PageCursor = null;
    defer if (cursor) |pc| pc.deinit(allocator);

    var pages: u64 = 0;
    var total_docs: usize = 0;
    var first_page_us: f64 = 0.0;
    var last_page_us: f64 = 0.0;

    const start_ns = wall.nowNs();
    while (true) {
        req_buf.clearRetainingCapacity();
        try encodeStatusScoreQueryReq(&req_buf, allocator, "/orgs/acme/posts", "open", page_size, cursor);

        const t0 = wall.nowNs();
        const resp = try ws.rpcRoundTrip(allocator, .query_req, req_buf.items);
        const dt = elapsedNs(wall, t0);
        defer allocator.free(resp);

        const decoded = try decodeQueryRespCursor(allocator, resp);
        if (cursor) |old_pc| old_pc.deinit(allocator);
        cursor = decoded.next_cursor;

        try lat.recordNs(dt);
        if (pages == 0) first_page_us = @as(f64, @floatFromInt(dt)) / 1000.0;
        last_page_us = @as(f64, @floatFromInt(dt)) / 1000.0;

        pages += 1;
        total_docs += decoded.items_len;
        if (cursor == null or decoded.items_len == 0) break;
    }
    const elapsed = elapsedNs(wall, start_ns);
    const sum = lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "{d} pages ({d}/{d} docs, limit={d}), page1={d:.1}us last_page={d:.1}us",
        .{ pages, total_docs, expected_open_docs, page_size, first_page_us, last_page_us },
    );
    return .{
        .id = 6,
        .name = "E2E Deep Cursor Pagination (PageCursor)",
        .clients = 1,
        .ops = pages,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(pages, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 5: E2E Realtime WebSocket Fan-Out (1 Writer + N Active Subscribers)
// ============================================================================

fn runE2eRealtimeFanout(
    allocator: Allocator,
    io: std.Io,
    target: ParsedServerTarget,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    const n_subs: usize = @max(cfg.subscribers, 1);
    const warmup_writes: usize = 5;
    const n_writes: usize = if (cfg.smoke) 20 else 120;
    const total_writes: usize = warmup_writes + n_writes;

    var ready_subs = std.atomic.Value(usize).init(0);
    var round_received = std.atomic.Value(usize).init(0);
    var write_start_ns = std.atomic.Value(i64).init(0);
    var stop_flag = std.atomic.Value(bool).init(false);
    var failed_flag = std.atomic.Value(bool).init(false);

    const SubWorker = struct {
        allocator: Allocator,
        io: std.Io,
        target: ParsedServerTarget,
        warmup_writes: usize,
        total_writes: usize,
        wall: io_mod.Clock,
        ready_subs: *std.atomic.Value(usize),
        round_received: *std.atomic.Value(usize),
        write_start_ns: *std.atomic.Value(i64),
        stop_flag: *std.atomic.Value(bool),
        failed_flag: *std.atomic.Value(bool),
        last_recv_ns: std.atomic.Value(i64) = std.atomic.Value(i64).init(0),
        lat: LatencyRecorder,
        err: ?anyerror = null,

        fn run(s: *@This()) void {
            s.runInner() catch |e| {
                s.err = e;
                s.failed_flag.store(true, .release);
            };
        }

        fn runInner(s: *@This()) !void {
            var ws = try WsClient.connect(s.allocator, s.io, s.target.host, s.target.port, s.target.ws_path);
            defer ws.close();

            // Subscribe to direct_collection /orgs/fanout/posts
            var sp: std.ArrayList(u8) = .empty;
            defer sp.deinit(s.allocator);
            try wire.writeBytes(&sp, s.allocator, "/orgs/fanout/posts");
            try sp.append(s.allocator, 1); // direct_collection
            try sp.append(s.allocator, 0); // has_cursor = false

            const ack = try ws.rpcRoundTrip(s.allocator, .subscribe_req, sp.items);
            defer s.allocator.free(ack);
            const ack_hdr = try wire.FrameHeader.decode(ack);
            if (ack_hdr.msg_type != .subscribe_ack) return error.SubscribeFailed;

            _ = s.ready_subs.fetchAdd(1, .acq_rel);

            var received: usize = 0;
            while (received < s.total_writes and !s.stop_flag.load(.acquire)) {
                const frame = try ws.recvWireFrame(s.allocator);
                const recv_ns = s.wall.nowNs();
                defer s.allocator.free(frame);

                const hdr = try wire.FrameHeader.decode(frame);
                if (hdr.msg_type != .subscribe_delta) continue;

                if (received >= s.warmup_writes) {
                    const t0 = s.write_start_ns.load(.acquire);
                    const dt: u64 = if (recv_ns > t0) @intCast(recv_ns - t0) else 1;
                    try s.lat.recordNs(dt);
                    s.last_recv_ns.store(recv_ns, .release);
                }
                received += 1;
                _ = s.round_received.fetchAdd(1, .acq_rel);
            }
        }
    };

    const subs = try allocator.alloc(SubWorker, n_subs);
    defer allocator.free(subs);
    var init_s: usize = 0;
    defer for (subs[0..init_s]) |*s| s.lat.deinit();

    for (0..n_subs) |si| {
        subs[si] = .{
            .allocator = allocator,
            .io = io,
            .target = target,
            .warmup_writes = warmup_writes,
            .total_writes = total_writes,
            .wall = wall,
            .ready_subs = &ready_subs,
            .round_received = &round_received,
            .write_start_ns = &write_start_ns,
            .stop_flag = &stop_flag,
            .failed_flag = &failed_flag,
            .lat = try LatencyRecorder.initCapacity(allocator, n_writes),
        };
        init_s += 1;
    }

    const threads = try allocator.alloc(?std.Thread, n_subs);
    defer allocator.free(threads);
    @memset(threads, null);
    errdefer {
        stop_flag.store(true, .release);
        joinAllThreads(threads);
    }
    for (0..n_subs) |si| {
        threads[si] = try std.Thread.spawn(.{}, SubWorker.run, .{&subs[si]});
    }

    // Wait for all N subscribers to receive SUBSCRIBE_ACK
    while (ready_subs.load(.acquire) < n_subs) {
        if (failed_flag.load(.acquire)) {
            stop_flag.store(true, .release);
            joinAllThreads(threads);
            for (subs) |s| {
                if (s.err) |e| return e;
            }
            return error.SubscribeFailed;
        }
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 1) catch {};
        }
    }

    var writer = try WsClient.connect(allocator, io, target.host, target.port, target.ws_path);
    defer writer.close();

    const total_deliveries = n_writes * n_subs;
    var fanout_lat = try LatencyRecorder.initCapacity(allocator, total_deliveries);
    defer fanout_lat.deinit();

    var pbuf: [64]u8 = undefined;
    var mbuf: [48]u8 = undefined;
    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    var start_ns: i64 = wall.nowNs();
    for (0..total_writes) |round| {
        if (round == warmup_writes) {
            start_ns = wall.nowNs();
        }
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/fanout/posts/f_{d}", .{round});
        const mstr = try std.fmt.bufPrint(&mbuf, "fanout-{d}", .{round});
        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "round", .value = .{ .int64 = @intCast(round) } },
            .{ .key = "status", .value = .{ .string = "live" } },
        });
        defer doc.deinit(allocator);

        req_buf.clearRetainingCapacity();
        try wire.encodeMutationEnvelope(&req_buf, allocator, .{
            .client_id = "e2e-fanout-writer",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        });

        round_received.store(0, .release);
        write_start_ns.store(wall.nowNs(), .release);

        const resp = try writer.rpcRoundTrip(allocator, .mutate_req, req_buf.items);
        const commit_done_ns = wall.nowNs();
        allocator.free(resp);

        // Wait for all N subscribers to receive this round's SUBSCRIBE_DELTA
        const wait_deadline = wall.nowNs() + 10 * std.time.ns_per_s;
        while (round_received.load(.acquire) < n_subs) {
            if (failed_flag.load(.acquire)) {
                stop_flag.store(true, .release);
                joinAllThreads(threads);
                for (subs) |s| {
                    if (s.err) |e| return e;
                }
                return error.SubscriberFailed;
            }
            if (wall.nowNs() >= wait_deadline) {
                stop_flag.store(true, .release);
                joinAllThreads(threads);
                return error.FanoutDeliveryTimeout;
            }
            std.Thread.yield() catch {};
        }

        if (round >= warmup_writes) {
            for (subs) |*s| {
                const recv_ns = s.last_recv_ns.load(.acquire);
                const post_ack_skew_dt: u64 = if (recv_ns > commit_done_ns) @intCast(recv_ns - commit_done_ns) else 0;
                try fanout_lat.recordNs(post_ack_skew_dt);
            }
        }
    }
    const elapsed = elapsedNs(wall, start_ns);

    joinAllThreads(threads);
    for (subs) |s| {
        if (s.err) |e| return e;
    }

    var merged = try LatencyRecorder.initCapacity(allocator, total_deliveries);
    defer merged.deinit();
    for (subs) |s| {
        try merged.merge(&s.lat);
    }
    const sum = merged.summarize();
    const fanout_sum = fanout_lat.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "1 writer -> {d} active WS subscribers x {d} commits (+{d} warmup) = {d} end-to-end deltas, post_ack_skew_p99_us={d:.1}",
        .{ n_subs, n_writes, warmup_writes, total_deliveries, fanout_sum.p99_us },
    );
    return .{
        .id = 7,
        .name = "E2E Realtime WS Fan-Out (commit->delta)",
        .clients = n_subs + 1,
        .ops = total_deliveries,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(total_deliveries, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

// ============================================================================
// Benchmark 6 (E8): E2E Authenticated HS256 JWT + RLS (Auth + Write + Query)
// ============================================================================

fn runE2eAuthJwtRls(
    allocator: Allocator,
    io: std.Io,
    cfg: E2eConfig,
    wall: io_mod.Clock,
) !E2eBenchReport {
    const jwt_secret = "zdb-e2e-bench-hs256-secret-key-32b";
    const jwt_issuer = "https://auth.zdb.bench";
    const jwt_audience = "zdb-api";

    // Spawn a dedicated short-lived HS256 JWT-authenticated zdb-server (NO --dev)
    const port = try pickFreeLoopbackPort(io);
    const now_ns_u64: u64 = @bitCast(wall.nowNs());
    const data_dir = try std.fmt.allocPrint(allocator, ".zig-cache/zdb_e2e_auth_rls_{d}", .{now_ns_u64});
    defer {
        std.Io.Dir.cwd().deleteTree(io, data_dir) catch {};
        allocator.free(data_dir);
    }
    try std.Io.Dir.cwd().createDirPath(io, data_dir);

    const listen_arg = try std.fmt.allocPrint(allocator, "127.0.0.1:{d}", .{port});
    defer allocator.free(listen_arg);

    const argv = [_][]const u8{
        cfg.server_bin,
        "--listen",
        listen_arg,
        "--data-dir",
        data_dir,
        "--jwt-hs256-secret",
        jwt_secret,
        "--jwt-issuer",
        jwt_issuer,
        "--jwt-audience",
        jwt_audience,
    };
    var child = std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch |err| {
        std.debug.print(
            "Failed to spawn authenticated server '{s}' for E8: {s}. Build it first with `zig build server`.\n",
            .{ cfg.server_bin, @errorName(err) },
        );
        return err;
    };
    defer child.kill(io);

    try waitForHealthz(allocator, io, "127.0.0.1", port, 15_000);

    // Mint real HS256 JWTs for admin, alice (org alpha), and bob (org beta)
    const now_sec: i64 = @divFloor(wall.nowNs(), std.time.ns_per_s);
    const exp_sec = now_sec + 3600;
    const jwt_header = "{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"default\"}";

    const admin_claims = try std.fmt.allocPrint(
        allocator,
        "{{\"sub\":\"admin\",\"role\":\"admin\",\"iss\":\"{s}\",\"aud\":\"{s}\",\"exp\":{d}}}",
        .{ jwt_issuer, jwt_audience, exp_sec },
    );
    defer allocator.free(admin_claims);
    const admin_jwt = try security.signCompactJwt(allocator, jwt_header, admin_claims, .{ .HS256 = jwt_secret });
    defer allocator.free(admin_jwt);

    const alice_claims = try std.fmt.allocPrint(
        allocator,
        "{{\"sub\":\"alice\",\"iss\":\"{s}\",\"aud\":\"{s}\",\"exp\":{d}}}",
        .{ jwt_issuer, jwt_audience, exp_sec },
    );
    defer allocator.free(alice_claims);
    const alice_jwt = try security.signCompactJwt(allocator, jwt_header, alice_claims, .{ .HS256 = jwt_secret });
    defer allocator.free(alice_jwt);

    const bob_claims = try std.fmt.allocPrint(
        allocator,
        "{{\"sub\":\"bob\",\"iss\":\"{s}\",\"aud\":\"{s}\",\"exp\":{d}}}",
        .{ jwt_issuer, jwt_audience, exp_sec },
    );
    defer allocator.free(bob_claims);
    const bob_jwt = try security.signCompactJwt(allocator, jwt_header, bob_claims, .{ .HS256 = jwt_secret });
    defer allocator.free(bob_jwt);

    // 1. Configure RLS policy & org memberships via authenticated Admin HTTP endpoints
    try httpAdminPostJson(
        allocator,
        io,
        "127.0.0.1",
        port,
        "/admin/rls",
        admin_jwt,
        "{\"pattern\":\"/orgs/$orgId/posts/$postId\"," ++
            "\"can_get\":\"isMember($orgId)\"," ++
            "\"can_list\":\"isMember($orgId)\"," ++
            "\"can_create\":\"isMember($orgId) && newRecord.owner == auth.uid\"," ++
            "\"can_update\":\"isMember($orgId) && record.owner == auth.uid && newRecord.owner == auth.uid\"," ++
            "\"can_delete\":\"isMember($orgId) && record.owner == auth.uid\"}",
    );
    try httpAdminPostJson(
        allocator,
        io,
        "127.0.0.1",
        port,
        "/admin/memberships",
        admin_jwt,
        "{\"org_id\":\"alpha\",\"uid\":\"alice\",\"role\":\"editor\"}",
    );
    try httpAdminPostJson(
        allocator,
        io,
        "127.0.0.1",
        port,
        "/admin/memberships",
        admin_jwt,
        "{\"org_id\":\"beta\",\"uid\":\"bob\",\"role\":\"editor\"}",
    );

    // 2. Register composite index `(status ASC, score DESC)` via authenticated admin WS
    {
        var admin_ws = try WsClient.connect(allocator, io, "127.0.0.1", port, "/ws");
        defer admin_ws.close();
        try authenticateWsClient(&admin_ws, allocator, admin_jwt);

        var p: std.ArrayList(u8) = .empty;
        defer p.deinit(allocator);
        try p.append(allocator, 0); // action = add
        try wire.writeU32Le(&p, allocator, 0); // auto id
        try wire.writeBytes(&p, allocator, "e8_rls_posts_status_score");
        try wire.writeBytes(&p, allocator, "/orgs/$orgId/posts/$postId");
        try p.append(allocator, @backingInt(IndexKind.composite));
        try p.append(allocator, @backingInt(IndexState.ready));
        try wire.writeU32Le(&p, allocator, 0);
        try wire.writeU32Le(&p, allocator, 2);
        try wire.writeBytes(&p, allocator, "status");
        try p.append(allocator, @backingInt(SortDirection.asc));
        try wire.writeBytes(&p, allocator, "score");
        try p.append(allocator, @backingInt(SortDirection.desc));

        const resp = try admin_ws.rpcRoundTrip(allocator, .admin_index_req, p.items);
        defer allocator.free(resp);
        const hdr = try wire.FrameHeader.decode(resp);
        if (hdr.msg_type != .admin_index_resp) return error.UnexpectedResponse;
    }

    // 3. Seed alpha (alice) and beta (bob) documents under active RLS
    const seed_per_org: usize = if (cfg.smoke) 24 else 100;
    try seedRlsOrgDocs(allocator, io, "127.0.0.1", port, alice_jwt, "alpha", "alice", seed_per_org);
    try seedRlsOrgDocs(allocator, io, "127.0.0.1", port, bob_jwt, "beta", "bob", seed_per_org);

    // 4. Verify negative RLS isolation: alice MUST be denied writing to org beta
    {
        var check_ws = try WsClient.connect(allocator, io, "127.0.0.1", port, "/ws");
        defer check_ws.close();
        try authenticateWsClient(&check_ws, allocator, alice_jwt);

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
            .{ .key = "score", .value = .{ .int64 = 1 } },
            .{ .key = "status", .value = .{ .string = "open" } },
        });
        defer doc.deinit(allocator);

        var mbuf: std.ArrayList(u8) = .empty;
        defer mbuf.deinit(allocator);
        try wire.encodeMutationEnvelope(&mbuf, allocator, .{
            .client_id = "e8-neg-check",
            .mutation_id = "neg-beta-1",
            .op = .set,
            .path = try Path.parse("/orgs/beta/posts/forbidden"),
            .payload = doc,
        });
        const req_id = check_ws.allocReqId();
        try check_ws.sendWireFrame(.mutate_req, req_id, mbuf.items);
        const frame = try check_ws.recvWireFrame(allocator);
        defer allocator.free(frame);
        const hdr = try wire.FrameHeader.decode(frame);
        var denied = false;
        if (hdr.msg_type == .error_resp) {
            denied = true;
        } else if (hdr.msg_type == .mutate_resp) {
            var pos: usize = wire.header_size;
            const rcpt = try wire.decodeMutationReceipt(frame, &pos, allocator);
            defer rcpt.deinit(allocator);
            if (rcpt.status != .ok) denied = true;
        }
        if (!denied) return error.RlsIsolationViolation;
    }

    // 5. Measure concurrent authenticated JWT verification + RLS write + RLS indexed query
    const n_clients: usize = if (cfg.smoke) @min(@max(cfg.read_clients, 1), 4) else @max(cfg.read_clients, 1);
    const rounds_per_client: usize = if (cfg.smoke) 10 else 25;
    const ops_per_client: usize = rounds_per_client * 3; // auth_req + mutate_req + query_req

    var ready_count = std.atomic.Value(usize).init(0);
    var go_flag = std.atomic.Value(bool).init(false);
    var failed_flag = std.atomic.Value(bool).init(false);

    const AuthWorker = struct {
        allocator: Allocator,
        io: std.Io,
        port: u16,
        worker_id: usize,
        rounds: usize,
        jwt: []const u8,
        org: []const u8,
        owner: []const u8,
        wall: io_mod.Clock,
        ready_count: *std.atomic.Value(usize),
        go_flag: *std.atomic.Value(bool),
        failed_flag: *std.atomic.Value(bool),
        lat: LatencyRecorder,
        err: ?anyerror = null,

        fn run(w: *@This()) void {
            w.runInner() catch |e| {
                w.err = e;
                w.failed_flag.store(true, .release);
            };
        }

        fn runInner(w: *@This()) !void {
            var ws = try WsClient.connect(w.allocator, w.io, "127.0.0.1", w.port, "/ws");
            defer ws.close();

            _ = w.ready_count.fetchAdd(1, .acq_rel);
            while (!w.go_flag.load(.acquire)) {
                std.Thread.yield() catch {};
            }

            var pbuf: [80]u8 = undefined;
            var mbuf: [48]u8 = undefined;
            var cbuf: [32]u8 = undefined;
            var col_buf: [64]u8 = undefined;
            const cid = try std.fmt.bufPrint(&cbuf, "e8-w-{d}", .{w.worker_id});
            const col_path = try std.fmt.bufPrint(&col_buf, "/orgs/{s}/posts", .{w.org});

            var req_buf: std.ArrayList(u8) = .empty;
            defer req_buf.deinit(w.allocator);

            for (0..w.rounds) |r| {
                // (a) Real HS256 JWT verification via auth_req
                {
                    const t0 = w.wall.nowNs();
                    try authenticateWsClient(&ws, w.allocator, w.jwt);
                    try w.lat.recordNs(elapsedNs(w.wall, t0));
                }

                // (b) RLS-checked write (`isMember($orgId) && record.owner == auth.uid`)
                {
                    const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/{s}/posts/w{d}_{d}", .{ w.org, w.worker_id, r });
                    const mstr = try std.fmt.bufPrint(&mbuf, "e8-{d}-{d}", .{ w.worker_id, r });
                    const doc = try model.buildCanonicalObject(w.allocator, &.{
                        .{ .key = "owner", .value = .{ .string = w.owner } },
                        .{ .key = "score", .value = .{ .int64 = @intCast(50_000 + r) } },
                        .{ .key = "status", .value = .{ .string = "open" } },
                    });
                    defer doc.deinit(w.allocator);

                    req_buf.clearRetainingCapacity();
                    try wire.encodeMutationEnvelope(&req_buf, w.allocator, .{
                        .client_id = cid,
                        .mutation_id = mstr,
                        .op = .set,
                        .path = try Path.parse(pstr),
                        .payload = doc,
                    });

                    const t0 = w.wall.nowNs();
                    const resp = try ws.rpcRoundTrip(w.allocator, .mutate_req, req_buf.items);
                    const dt = elapsedNs(w.wall, t0);
                    defer w.allocator.free(resp);

                    var pos: usize = wire.header_size;
                    const rcpt = try wire.decodeMutationReceipt(resp, &pos, w.allocator);
                    defer rcpt.deinit(w.allocator);
                    if (rcpt.status != .ok) return error.MutationFailed;
                    try w.lat.recordNs(dt);
                }

                // (c) RLS-checked indexed query (`can_list: isMember($orgId)` + composite index)
                {
                    req_buf.clearRetainingCapacity();
                    try encodeStatusScoreQueryReq(&req_buf, w.allocator, col_path, "open", 10, null);

                    const t0 = w.wall.nowNs();
                    const resp = try ws.rpcRoundTrip(w.allocator, .query_req, req_buf.items);
                    const dt = elapsedNs(w.wall, t0);
                    defer w.allocator.free(resp);

                    const decoded = try decodeQueryRespCursor(w.allocator, resp);
                    defer if (decoded.next_cursor) |pc| pc.deinit(w.allocator);
                    if (decoded.items_len != 10) return error.UnexpectedQueryResultCount;
                    try w.lat.recordNs(dt);
                }
            }
        }
    };

    const workers = try allocator.alloc(AuthWorker, n_clients);
    defer allocator.free(workers);
    var init_w: usize = 0;
    defer for (workers[0..init_w]) |*w| w.lat.deinit();

    for (0..n_clients) |ci| {
        const is_alice = (ci % 2 == 0);
        workers[ci] = .{
            .allocator = allocator,
            .io = io,
            .port = port,
            .worker_id = ci,
            .rounds = rounds_per_client,
            .jwt = if (is_alice) alice_jwt else bob_jwt,
            .org = if (is_alice) "alpha" else "beta",
            .owner = if (is_alice) "alice" else "bob",
            .wall = wall,
            .ready_count = &ready_count,
            .go_flag = &go_flag,
            .failed_flag = &failed_flag,
            .lat = try LatencyRecorder.initCapacity(allocator, ops_per_client),
        };
        init_w += 1;
    }

    const threads = try allocator.alloc(?std.Thread, n_clients);
    defer allocator.free(threads);
    @memset(threads, null);
    errdefer {
        go_flag.store(true, .release);
        joinAllThreads(threads);
    }
    for (0..n_clients) |ci| {
        threads[ci] = try std.Thread.spawn(.{}, AuthWorker.run, .{&workers[ci]});
    }

    while (ready_count.load(.acquire) < n_clients) {
        if (failed_flag.load(.acquire)) break;
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 1) catch {};
        }
    }

    const start_ns = wall.nowNs();
    go_flag.store(true, .release);
    joinAllThreads(threads);
    const elapsed = elapsedNs(wall, start_ns);

    for (workers) |w| {
        if (w.err) |e| return e;
    }

    const total_ops = n_clients * ops_per_client;
    var merged = try LatencyRecorder.initCapacity(allocator, total_ops);
    defer merged.deinit();
    for (workers) |w| {
        try merged.merge(&w.lat);
    }
    const sum = merged.summarize();

    const detail = try std.fmt.allocPrint(
        allocator,
        "{d} HS256 JWT clients x {d} rounds (auth_req + RLS write + RLS top-10 query; cross-org denial verified)",
        .{ n_clients, rounds_per_client },
    );
    return .{
        .id = 8,
        .name = "E2E Auth JWT + RLS (auth+write+query)",
        .clients = n_clients,
        .ops = total_ops,
        .elapsed_ms = @as(f64, @floatFromInt(elapsed)) / 1_000_000.0,
        .ops_per_sec = stats_mod.calcThroughput(total_ops, elapsed),
        .p50_us = sum.p50_us,
        .p95_us = sum.p95_us,
        .p99_us = sum.p99_us,
        .max_us = sum.max_us,
        .detail = detail,
    };
}

fn joinAllThreads(threads: []?std.Thread) void {
    for (threads) |*slot| {
        if (slot.*) |t| {
            slot.* = null;
            t.join();
        }
    }
}

fn authenticateWsClient(ws: *WsClient, allocator: Allocator, jwt: []const u8) !void {
    var p: std.ArrayList(u8) = .empty;
    defer p.deinit(allocator);
    try wire.writeBytes(&p, allocator, jwt);
    const resp = try ws.rpcRoundTrip(allocator, .auth_req, p.items);
    defer allocator.free(resp);
    const hdr = try wire.FrameHeader.decode(resp);
    if (hdr.msg_type != .auth_resp) return error.UnexpectedResponse;
    if (resp.len <= wire.header_size or resp[wire.header_size] != 1) return error.AuthRejected;
}

fn seedRlsOrgDocs(
    allocator: Allocator,
    io: std.Io,
    host: []const u8,
    port: u16,
    jwt: []const u8,
    org: []const u8,
    owner: []const u8,
    count: usize,
) !void {
    var ws = try WsClient.connect(allocator, io, host, port, "/ws");
    defer ws.close();
    try authenticateWsClient(&ws, allocator, jwt);

    var pbuf: [80]u8 = undefined;
    var mbuf: [48]u8 = undefined;
    var req_buf: std.ArrayList(u8) = .empty;
    defer req_buf.deinit(allocator);

    for (0..count) |i| {
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/{s}/posts/d{d}", .{ org, i });
        const mstr = try std.fmt.bufPrint(&mbuf, "seed-{s}-{d}", .{ org, i });
        const st: []const u8 = if (i % 2 == 0) "open" else "closed";
        const score: i64 = @intCast((i * 7919 + 31) % 50_000);

        const doc = try model.buildCanonicalObject(allocator, &.{
            .{ .key = "owner", .value = .{ .string = owner } },
            .{ .key = "score", .value = .{ .int64 = score } },
            .{ .key = "status", .value = .{ .string = st } },
        });
        defer doc.deinit(allocator);

        req_buf.clearRetainingCapacity();
        try wire.encodeMutationEnvelope(&req_buf, allocator, .{
            .client_id = "e8-seeder",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        });
        const resp = try ws.rpcRoundTrip(allocator, .mutate_req, req_buf.items);
        defer allocator.free(resp);
        var pos: usize = wire.header_size;
        const rcpt = try wire.decodeMutationReceipt(resp, &pos, allocator);
        defer rcpt.deinit(allocator);
        if (rcpt.status != .ok) return error.MutationFailed;
    }
}

fn httpAdminPostJson(
    allocator: Allocator,
    io: std.Io,
    host: []const u8,
    port: u16,
    path: []const u8,
    bearer_jwt: []const u8,
    json_body: []const u8,
) !void {
    const addr = try resolveTcpAddr(host, port);
    const stream = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);

    const req = try std.fmt.allocPrint(
        allocator,
        "POST {s} HTTP/1.1\r\n" ++
            "Host: {s}:{d}\r\n" ++
            "Authorization: Bearer {s}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "X-ZDB-Studio: 1\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Connection: close\r\n\r\n" ++
            "{s}",
        .{ path, host, port, bearer_jwt, json_body.len, json_body },
    );
    defer allocator.free(req);
    try writeStreamAll(stream, io, req);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(allocator);
    var tmp: [1024]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&tmp};
        const n = try stream.read(io, &iov);
        if (n == 0) break;
        try resp.appendSlice(allocator, tmp[0..n]);
        if (resp.items.len > 64 * 1024) return error.ResponseTooLarge;
    }
    if (std.mem.find(u8, resp.items, "HTTP/1.1 200") == null) {
        std.debug.print("E8 admin HTTP POST {s} failed:\n{s}\n", .{ path, resp.items });
        return error.AdminHttpFailed;
    }
}

// ============================================================================
// Wire Encoders / Decoders & Helpers
// ============================================================================

fn encodeExactGetReq(buf: *std.ArrayList(u8), allocator: Allocator, path: []const u8) !void {
    try wire.writeBytes(buf, allocator, path);
    try buf.append(allocator, 0x20); // exact_get
    try wire.writeU32Le(buf, allocator, 0); // filters
    try wire.writeU32Le(buf, allocator, 0); // order_by
    try wire.writeU32Le(buf, allocator, 0); // projection
    try wire.writeU32Le(buf, allocator, 0); // include_refs
}

fn encodeStatusScoreQueryReq(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    collection: []const u8,
    status_val: []const u8,
    limit: u32,
    page_cursor: ?wire.PageCursor,
) !void {
    try wire.writeBytes(buf, allocator, collection);
    var flags: u8 = 0x08; // has_limit
    if (page_cursor != null) flags |= 0x10; // has_page_cursor
    try buf.append(allocator, flags);

    // 1 filter: status == status_val
    try wire.writeU32Le(buf, allocator, 1);
    try wire.writeBytes(buf, allocator, "status");
    try buf.append(allocator, @backingInt(wire.FilterOp.eq));
    try wire.encodeValue(buf, allocator, .{ .string = status_val });

    // 1 order_by: score DESC
    try wire.writeU32Le(buf, allocator, 1);
    try wire.writeBytes(buf, allocator, "score");
    try buf.append(allocator, @backingInt(SortDirection.desc));

    try wire.writeU32Le(buf, allocator, limit);
    if (page_cursor) |pc| {
        try wire.encodePageCursor(buf, allocator, pc);
    }

    try wire.writeU32Le(buf, allocator, 0); // projection
    try wire.writeU32Le(buf, allocator, 0); // include_refs
}

const DecodedQueryRespCursor = struct {
    items_len: usize,
    next_cursor: ?wire.PageCursor,
};

fn decodeQueryRespCursor(allocator: Allocator, frame: []const u8) !DecodedQueryRespCursor {
    const hdr = try wire.FrameHeader.decode(frame);
    if (hdr.msg_type != .query_resp) return error.UnexpectedResponse;
    var pos: usize = wire.header_size;
    _ = try wire.readU64Le(frame, &pos); // snapshot_revision
    _ = try wire.readU64Le(frame, &pos); // database_epoch
    _ = try wire.readU64Le(frame, &pos); // count
    const items_len = try wire.readU32Le(frame, &pos);

    for (0..items_len) |_| {
        _ = try wire.readBytesSlice(frame, &pos); // partition_id
        _ = try wire.readBytesSlice(frame, &pos); // path
        _ = try wire.readU64Le(frame, &pos); // revision
        _ = try wire.readU64Le(frame, &pos); // generation
        if (pos >= frame.len) return error.UnexpectedEof;
        pos += 1; // deleted
        const val = try wire.decodeValue(frame, &pos, allocator);
        val.deinit(allocator);
    }

    if (pos >= frame.len) return error.UnexpectedEof;
    const has_pc = frame[pos] != 0;
    pos += 1;
    const next_pc: ?wire.PageCursor = if (has_pc)
        try wire.decodePageCursor(frame, &pos, allocator)
    else
        null;

    return .{
        .items_len = items_len,
        .next_cursor = next_pc,
    };
}

const ParsedWsFrame = struct {
    fin: bool,
    opcode: u4,
    payload: []const u8,
    total_len: usize,
};

fn parseWsFrame(buf: []const u8) error{ NeedMoreData, FrameTooLarge, InvalidFrame }!ParsedWsFrame {
    if (buf.len < 2) return error.NeedMoreData;
    const b0 = buf[0];
    const b1 = buf[1];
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
    if (len > 16 * 1024 * 1024) return error.FrameTooLarge;
    if (masked) {
        if (buf.len < pos + 4) return error.NeedMoreData;
        pos += 4;
    }
    const plen: usize = @intCast(len);
    if (buf.len < pos + plen) return error.NeedMoreData;

    return .{
        .fin = fin,
        .opcode = opcode,
        .payload = buf[pos .. pos + plen],
        .total_len = pos + plen,
    };
}

fn parseServerUrl(allocator: Allocator, url: []const u8) !ParsedServerTarget {
    var rest = url;
    if (std.mem.startsWith(u8, rest, "ws://")) {
        rest = rest["ws://".len..];
    } else if (std.mem.startsWith(u8, rest, "http://")) {
        rest = rest["http://".len..];
    } else if (std.mem.startsWith(u8, rest, "wss://") or std.mem.startsWith(u8, rest, "https://")) {
        return error.TlsNotSupportedInBench;
    }

    var host_port = rest;
    var ws_path: []const u8 = "/ws";
    if (std.mem.findScalar(u8, rest, '/')) |slash| {
        host_port = rest[0..slash];
        const p = rest[slash..];
        ws_path = if (p.len > 1) p else "/ws";
    }

    var host: []const u8 = host_port;
    var port: u16 = 7654;
    if (std.mem.findScalarLast(u8, host_port, ':')) |colon| {
        host = host_port[0..colon];
        port = try std.fmt.parseInt(u16, host_port[colon + 1 ..], 10);
    }
    if (host.len == 0) host = "127.0.0.1";

    const hdup = try allocator.dupe(u8, host);
    errdefer allocator.free(hdup);
    const pdup = try allocator.dupe(u8, ws_path);
    return .{
        .host = hdup,
        .port = port,
        .ws_path = pdup,
    };
}

fn resolveTcpAddr(host: []const u8, port: u16) !std.Io.net.IpAddress {
    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        return .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    }
    var buf: [128]u8 = undefined;
    const lit = try std.fmt.bufPrint(&buf, "{s}:{d}", .{ host, port });
    return std.Io.net.IpAddress.parseLiteral(lit);
}

fn pickFreeLoopbackPort(io: std.Io) !u16 {
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var srv = try addr.listen(io, .{ .reuse_address = true });
    const port = srv.socket.address.getPort();
    srv.deinit(io);
    return port;
}

fn waitForHealthz(allocator: Allocator, io: std.Io, host: []const u8, port: u16, timeout_ms: u64) !void {
    const addr = try resolveTcpAddr(host, port);
    var real_clock = io_mod.RealClock.init(io);
    const deadline_ns = real_clock.clock().nowNs() + @as(i64, @intCast(timeout_ms)) * std.time.ns_per_ms;

    while (real_clock.clock().nowNs() < deadline_ns) {
        if (addr.connect(io, .{ .mode = .stream, .protocol = .tcp })) |stream| {
            defer stream.close(io);
            writeStreamAll(stream, io, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n") catch {
                {
                    var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
                    _ = std.posix.poll(&pfd, 20) catch {};
                }
                continue;
            };
            var resp: std.ArrayList(u8) = .empty;
            defer resp.deinit(allocator);
            var tmp: [512]u8 = undefined;
            while (true) {
                var iov = [_][]u8{&tmp};
                const n = stream.read(io, &iov) catch break;
                if (n == 0) break;
                resp.appendSlice(allocator, tmp[0..n]) catch break;
                if (std.mem.find(u8, resp.items, "200 OK") != null) return;
            }
            if (std.mem.find(u8, resp.items, "200 OK") != null) return;
        } else |_| {}
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 20) catch {};
        }
    }
    return error.ServerHealthzTimeout;
}

fn enableTcpNoDelay(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

fn writeStreamAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

fn consumePrefix(list: *std.ArrayList(u8), n: usize) void {
    if (n == 0) return;
    if (n >= list.items.len) {
        list.clearRetainingCapacity();
        return;
    }
    const rem = list.items.len - n;
    std.mem.copyForwards(u8, list.items[0..rem], list.items[n..]);
    list.items.len = rem;
}

inline fn elapsedNs(wall: io_mod.Clock, start_ns: i64) u64 {
    const end_ns = wall.nowNs();
    return if (end_ns > start_ns) @intCast(end_ns - start_ns) else 1;
}

// ============================================================================
// Report Rendering (Human Table + JSON)
// ============================================================================

pub fn renderHumanReport(buf: *std.ArrayList(u8), allocator: Allocator, s: E2eBenchSummary) !void {
    try buf.print(
        allocator,
        "\n====================================================================================================================\n" ++
            "ZDB Live-Server E2E Benchmark Suite | mode={s} | target={s} ({s}) | total={d:.1} ms\n" ++
            "====================================================================================================================\n",
        .{
            if (s.smoke) "smoke" else "full",
            s.target_url,
            if (s.auto_spawned) "auto-spawned" else "external",
            s.total_elapsed_ms,
        },
    );

    try buf.print(
        allocator,
        "{s:<3} | {s:<42} | {s:>7} | {s:>7} | {s:>10} | {s:>9} | {s:>9} | {s:>9} | {s:>9}\n",
        .{ "ID", "E2E Benchmark", "Clients", "Ops", "Ops/sec", "p50 (us)", "p95 (us)", "p99 (us)", "max (us)" },
    );
    try buf.appendSlice(allocator, "----+--------------------------------------------+---------+---------+------------+-----------+-----------+-----------+----------\n");

    for (s.reports) |r| {
        try buf.print(
            allocator,
            "{d:>3} | {s:<42} | {d:>7} | {d:>7} | {d:>10.1} | {d:>9.2} | {d:>9.2} | {d:>9.2} | {d:>9.2}\n",
            .{ r.id, r.name, r.clients, r.ops, r.ops_per_sec, r.p50_us, r.p95_us, r.p99_us, r.max_us },
        );
    }

    try buf.appendSlice(allocator, "\nE2E Benchmark Details:\n");
    for (s.reports) |r| {
        try buf.print(allocator, "  [E{d}] {s}\n", .{ r.id, r.detail });
    }
}

fn appendJsonEscaped(buf: *std.ArrayList(u8), allocator: Allocator, s: []const u8) !void {
    for (s) |ch| {
        switch (ch) {
            '"' => try buf.appendSlice(allocator, "\\\""),
            '\\' => try buf.appendSlice(allocator, "\\\\"),
            '\n' => try buf.appendSlice(allocator, "\\n"),
            '\r' => try buf.appendSlice(allocator, "\\r"),
            '\t' => try buf.appendSlice(allocator, "\\t"),
            else => try buf.append(allocator, ch),
        }
    }
}

pub fn renderJsonReport(buf: *std.ArrayList(u8), allocator: Allocator, s: E2eBenchSummary) !void {
    try buf.print(
        allocator,
        "{{\n  \"mode\": \"{s}\",\n  \"target_url\": \"{s}\",\n  \"auto_spawned\": {s},\n  \"total_elapsed_ms\": {d:.3},\n  \"e2e_benchmarks\": [\n",
        .{
            if (s.smoke) "smoke" else "full",
            s.target_url,
            if (s.auto_spawned) "true" else "false",
            s.total_elapsed_ms,
        },
    );
    for (s.reports, 0..) |r, idx| {
        if (idx > 0) try buf.appendSlice(allocator, ",\n");
        try buf.print(
            allocator,
            "    {{\"id\": {d}, \"name\": \"{s}\", \"clients\": {d}, \"ops\": {d}, \"elapsed_ms\": {d:.3}, \"ops_per_sec\": {d:.2}, \"p50_us\": {d:.3}, \"p95_us\": {d:.3}, \"p99_us\": {d:.3}, \"max_us\": {d:.3}, \"detail\": \"",
            .{ r.id, r.name, r.clients, r.ops, r.elapsed_ms, r.ops_per_sec, r.p50_us, r.p95_us, r.p99_us, r.max_us },
        );
        try appendJsonEscaped(buf, allocator, r.detail);
        try buf.appendSlice(allocator, "\"}");
    }
    try buf.appendSlice(allocator, "\n  ]\n}");
}
