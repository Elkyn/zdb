const std = @import("std");

/// Parses a `host:port`, `localhost:port`, or `:port` listen address into a concrete `IpAddress`.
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

/// Disables Nagle's algorithm on a TCP socket for low-latency small-frame RPC/WS traffic.
pub fn enableTcpNoDelay(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

/// Non-blocking TCP connect with a bounded wall-clock timeout (`timeout_ms`).
/// Avoids long OS SYN retransmission stalls when connecting to blackholed peers.
pub fn connectTcpWithTimeout(addr: std.Io.net.IpAddress, timeout_ms: i32) error{ ConnectFailed, ConnectTimeout }!std.Io.net.Stream {
    const posix = std.posix;
    var sa_in: posix.sockaddr.in = undefined;
    var sa_in6: posix.sockaddr.in6 = undefined;
    var family: u32 = undefined;
    var sa_ptr: *const posix.sockaddr = undefined;
    var sa_len: posix.socklen_t = undefined;

    switch (addr) {
        .ip4 => |v4| {
            family = posix.AF.INET;
            sa_in = .{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = @bitCast(v4.bytes),
                .zero = @splat(0),
            };
            sa_ptr = @ptrCast(&sa_in);
            sa_len = @sizeOf(posix.sockaddr.in);
        },
        .ip6 => |v6| {
            family = posix.AF.INET6;
            sa_in6 = .{
                .family = posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, v6.port),
                .flowinfo = v6.flow,
                .addr = v6.bytes,
                .scope_id = v6.interface.index,
            };
            sa_ptr = @ptrCast(&sa_in6);
            sa_len = @sizeOf(posix.sockaddr.in6);
        },
    }

    const sock_rc = posix.system.socket(family, posix.SOCK.STREAM, posix.IPPROTO.TCP);
    if (posix.errno(sock_rc) != .SUCCESS) return error.ConnectFailed;
    const fd: posix.socket_t = @intCast(sock_rc);
    errdefer _ = posix.system.close(fd);

    const orig_flags_rc = posix.system.fcntl(fd, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(orig_flags_rc) != .SUCCESS) return error.ConnectFailed;
    const orig_flags: u32 = @bitCast(@as(i32, @intCast(orig_flags_rc)));
    const nonblock_bit: u32 = @bitCast(posix.O{ .NONBLOCK = true });
    _ = posix.system.fcntl(fd, posix.F.SETFL, @as(usize, orig_flags | nonblock_bit));

    const conn_rc = posix.system.connect(fd, sa_ptr, sa_len);
    switch (posix.errno(conn_rc)) {
        .SUCCESS => {},
        .INPROGRESS, .AGAIN => {
            var pfd = [_]posix.pollfd{.{
                .fd = fd,
                .events = posix.POLL.OUT,
                .revents = 0,
            }};
            const ready = posix.poll(&pfd, timeout_ms) catch return error.ConnectFailed;
            if (ready == 0) return error.ConnectTimeout;
            var so_err: c_int = 0;
            var so_len: posix.socklen_t = @sizeOf(c_int);
            const gso_rc = posix.system.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&so_err), &so_len);
            if (posix.errno(gso_rc) != .SUCCESS or so_err != 0) return error.ConnectFailed;
        },
        else => return error.ConnectFailed,
    }

    // Restore blocking mode so subsequent Stream reads/writes honor socket timeouts.
    _ = posix.system.fcntl(fd, posix.F.SETFL, @as(usize, orig_flags & ~nonblock_bit));
    return .{ .socket = .{ .handle = fd, .address = addr } };
}

/// Writes `data` completely to `stream` and flushes.
pub fn writeStreamAll(stream: std.Io.net.Stream, io: std.Io, data: []const u8) !void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(data);
    try w.interface.flush();
}

/// Non-blocking scatter-gather socket write with a bounded wall-clock deadline (`timeout_ms`)
/// and optional cooperative `stop` flag. Uses `MSG_DONTWAIT | MSG_NOSIGNAL` + `poll(POLLOUT)`
/// so a stalled peer socket can never block a shared thread indefinitely.
pub fn writeIovecsBoundedWithStop(
    fd: std.posix.fd_t,
    io: std.Io,
    iovs_in: []const std.posix.iovec_const,
    timeout_ms: u32,
    stop: ?*const std.atomic.Value(bool),
) error{ WriteTimeout, ConnectionClosed }!void {
    @setRuntimeSafety(true);
    var iovs: [4]std.posix.iovec_const = undefined;
    std.debug.assert(iovs_in.len <= iovs.len);
    var count: usize = 0;
    for (iovs_in) |v| {
        if (v.len > 0) {
            iovs[count] = v;
            count += 1;
        }
    }
    if (count == 0) return;

    const deadline_ns: i96 = std.Io.Clock.awake.now(io).nanoseconds +
        @as(i96, timeout_ms) * std.time.ns_per_ms;

    var idx: usize = 0;
    var need_poll = false;
    while (idx < count) {
        if (stop) |s| {
            if (s.load(.acquire)) return error.ConnectionClosed;
        }
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= deadline_ns) return error.WriteTimeout;
        if (need_poll) {
            const rem_ns = deadline_ns - now_ns;
            const rem_ms_i96 = @divFloor(rem_ns, std.time.ns_per_ms);
            const rem_ms: i32 = @intCast(@min(@max(rem_ms_i96, @as(i96, 1)), @as(i96, 50)));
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

/// Reads exactly `buf.len` bytes from `stream`, polling periodically so `stop` can interrupt cleanly.
pub fn readExactPoll(
    stream: std.Io.net.Stream,
    io: std.Io,
    stop: *const std.atomic.Value(bool),
    buf: []u8,
) !void {
    var filled: usize = 0;
    while (filled < buf.len) {
        if (stop.load(.acquire)) return error.ConnectionClosed;
        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&fds, 25) catch return error.InputOutput;
        if (ready == 0) continue;
        if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0 and
            (fds[0].revents & std.posix.POLL.IN) == 0)
        {
            return error.ConnectionClosed;
        }
        var iov = [_][]u8{buf[filled..]};
        const n = stream.read(io, &iov) catch return error.ConnectionClosed;
        if (n == 0) return error.UnexpectedEof;
        filled += n;
    }
}

/// Reads exactly `buf.len` bytes from `stream` with both a stop flag and cumulative idle timeout (`timeout_ms`).
pub fn readExactPollTimeout(
    stream: std.Io.net.Stream,
    io: std.Io,
    stop: *const std.atomic.Value(bool),
    buf: []u8,
    timeout_ms: u32,
) !void {
    var filled: usize = 0;
    var waited_ms: u32 = 0;
    while (filled < buf.len) {
        if (stop.load(.acquire)) return error.ConnectionClosed;
        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = std.posix.poll(&fds, 25) catch return error.InputOutput;
        if (ready == 0) {
            waited_ms += 25;
            if (waited_ms >= timeout_ms) return error.ConnectionClosed;
            continue;
        }
        if ((fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0 and
            (fds[0].revents & std.posix.POLL.IN) == 0)
        {
            return error.ConnectionClosed;
        }
        var iov = [_][]u8{buf[filled..]};
        const n = stream.read(io, &iov) catch return error.ConnectionClosed;
        if (n == 0) return error.UnexpectedEof;
        filled += n;
    }
}

/// Concurrent deadline watchdog that shuts down a socket when `timeout_ms` elapses.
pub const SocketDeadlineWatchdog = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    timeout_ms: u32,
    timed_out: std.atomic.Value(bool) = .init(false),
    future: ?std.Io.Future(void) = null,

    pub fn start(self: *SocketDeadlineWatchdog) error{DeadlineUnavailable}!void {
        self.future = self.io.concurrent(run, .{self}) catch return error.DeadlineUnavailable;
    }

    pub fn startBestEffort(self: *SocketDeadlineWatchdog) void {
        self.future = self.io.concurrent(run, .{self}) catch null;
    }

    pub fn stop(self: *SocketDeadlineWatchdog) void {
        if (self.future) |*f| {
            f.cancel(self.io);
            self.future = null;
        }
    }

    fn run(self: *SocketDeadlineWatchdog) void {
        self.io.sleep(.fromMilliseconds(self.timeout_ms), .awake) catch return;
        self.timed_out.store(true, .release);
        self.stream.shutdown(self.io, .both) catch {};
    }
};

pub fn isWatchdogTimedOut(watchdog: *const ?SocketDeadlineWatchdog) bool {
    if (watchdog.*) |*wd| return wd.timed_out.load(.acquire);
    return false;
}

/// Waits until `fd` becomes readable or `deadline_ns` (awake clock) expires.
pub fn waitSocketReadable(
    fd: std.posix.socket_t,
    deadline_ns: i96,
    io: std.Io,
) error{ RequestTimedOut, HttpError }!void {
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    if (now_ns >= deadline_ns) return error.RequestTimedOut;
    const rem_ms_i96 = @divTrunc(deadline_ns - now_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
    const timeout_ms: i32 = @intCast(@min(rem_ms_i96, @as(i96, std.math.maxInt(i32))));
    var fds = [_]std.posix.pollfd{.{
        .fd = fd,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const ready = std.posix.poll(&fds, timeout_ms) catch return error.HttpError;
    if (ready == 0) return error.RequestTimedOut;
}
