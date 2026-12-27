const std = @import("std");
const Allocator = std.mem.Allocator;

pub const NodeId = u32;

pub const NetMessage = struct {
    from: NodeId,
    to: NodeId,
    payload: []u8,

    pub fn deinit(self: NetMessage, allocator: Allocator) void {
        allocator.free(self.payload);
    }
};

pub const NetworkError = error{
    ConnectionRefused,
    BrokenPipe,
    TimedOut,
    WouldBlock,
    InvalidNode,
    OutOfMemory,
};

/// Virtualized message-passing NetworkIO interface for Consensus, Gateway<->Core RPC, and DST.
pub const NetworkIO = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        send: *const fn (ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void,
        pollRecv: *const fn (ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage,
        tick: *const fn (ptr: *anyopaque) void,
    };

    pub fn send(self: NetworkIO, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        return self.vtable.send(self.ptr, from, to, payload);
    }

    pub fn pollRecv(self: NetworkIO, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        return self.vtable.pollRecv(self.ptr, node, allocator);
    }

    pub fn tick(self: NetworkIO) void {
        self.vtable.tick(self.ptr);
    }
};
