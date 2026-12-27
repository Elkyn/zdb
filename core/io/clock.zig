const std = @import("std");

/// Deterministic / Real clock abstraction.
pub const Clock = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        nowNs: *const fn (ptr: *anyopaque) i64,
    };

    pub fn nowNs(self: Clock) i64 {
        return self.vtable.nowNs(self.ptr);
    }
};

/// Real wall-clock / monotonic clock backed by Zig 0.17.1 `std.Io`.
pub const RealClock = struct {
    io: std.Io,
    kind: std.Io.Clock = .real,

    pub fn init(io: std.Io) RealClock {
        return .{ .io = io, .kind = .real };
    }

    pub fn clock(self: *RealClock) Clock {
        return .{
            .ptr = self,
            .vtable = &.{ .nowNs = nowNsImpl },
        };
    }

    fn nowNsImpl(ptr: *anyopaque) i64 {
        const self: *RealClock = @ptrCast(@alignCast(ptr));
        const ts = self.kind.now(self.io);
        return @intCast(std.math.clamp(ts.nanoseconds, std.math.minInt(i64), std.math.maxInt(i64)));
    }
};

/// Deterministic simulated clock for DST.
pub const SimClock = struct {
    current_ns: i64 = 1_700_000_000_000_000_000,

    pub fn init(initial_ns: i64) SimClock {
        return .{ .current_ns = initial_ns };
    }

    pub fn clock(self: *SimClock) Clock {
        return .{
            .ptr = self,
            .vtable = &.{ .nowNs = nowNsImpl },
        };
    }

    pub fn advanceNs(self: *SimClock, delta_ns: i64) void {
        if (delta_ns > 0) {
            self.current_ns +|= delta_ns;
        }
    }

    pub fn advanceMs(self: *SimClock, delta_ms: i64) void {
        self.advanceNs(delta_ms *| 1_000_000);
    }

    pub fn setNs(self: *SimClock, ts_ns: i64) void {
        self.current_ns = ts_ns;
    }

    fn nowNsImpl(ptr: *anyopaque) i64 {
        const self: *SimClock = @ptrCast(@alignCast(ptr));
        return self.current_ns;
    }
};

test "SimClock and RealClock" {
    const testing = std.testing;
    var sim = SimClock.init(1000);
    const clk = sim.clock();
    try testing.expectEqual(@as(i64, 1000), clk.nowNs());
    sim.advanceMs(5);
    try testing.expectEqual(@as(i64, 5_001_000), clk.nowNs());

    var real = RealClock.init(testing.io);
    try testing.expect(real.clock().nowNs() > 0);
}
