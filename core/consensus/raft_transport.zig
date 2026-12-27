const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");
const raft_log = @import("raft_log.zig");

const wire = codec.wire_codec;
const NetworkIO = io_mod.NetworkIO;
const NetworkError = io_mod.NetworkError;
const NodeId = io_mod.NodeId;
const NetMessage = io_mod.NetMessage;
const Crc32c = storage.wal.Crc32c;
const EntryKind = raft_log.EntryKind;
const LogEntry = raft_log.LogEntry;

pub const rpc_magic: u32 = 0x5A524654; // "ZRFT"
pub const rpc_version: u8 = 2;

pub const TransportError = error{
    InvalidMagic,
    UnsupportedVersion,
    UnknownMsgType,
    CorruptChecksum,
    UnexpectedEof,
    InvalidEncoding,
    OutOfMemory,
};

pub const RaftMsgType = enum(u8) {
    request_vote_req = 1,
    request_vote_resp = 2,
    append_entries_req = 3,
    append_entries_resp = 4,
    install_snapshot_req = 5,
    install_snapshot_resp = 6,
    read_index_req = 7,
    read_index_resp = 8,
    client_proposal_req = 9,
    client_proposal_resp = 10,
};

pub const RequestVoteReq = struct {
    term: u64,
    candidate_id: NodeId,
    last_log_index: u64,
    last_log_term: u64,
    is_pre_vote: bool = false,
};

pub const RequestVoteResp = struct {
    term: u64,
    vote_granted: bool,
    is_pre_vote: bool = false,
};

pub const AppendEntriesReq = struct {
    term: u64,
    leader_id: NodeId,
    prev_log_index: u64,
    prev_log_term: u64,
    leader_commit: u64,
    security_version: u64,
    heartbeat_seq: u64,
    entries: []const LogEntry,

    pub fn deinit(self: AppendEntriesReq, allocator: Allocator) void {
        for (self.entries) |e| e.deinit(allocator);
        allocator.free(self.entries);
    }
};

pub const AppendEntriesResp = struct {
    term: u64,
    success: bool,
    match_index: u64,
    conflict_index: u64 = 0,
    conflict_term: u64 = 0,
    heartbeat_seq: u64 = 0,
};

pub const InstallSnapshotReq = struct {
    term: u64,
    leader_id: NodeId,
    last_included_index: u64,
    last_included_term: u64,
    offset: u64 = 0,
    done: bool = true,
    data: []const u8,

    pub fn deinit(self: InstallSnapshotReq, allocator: Allocator) void {
        allocator.free(self.data);
    }
};

pub const InstallSnapshotResp = struct {
    term: u64,
    last_included_index: u64,
    success: bool,
    next_offset: u64 = 0,
    done: bool = true,
};

pub const ReadIndexReq = struct {
    request_id: u64,
    from_node: NodeId,
};

pub const ReadIndexResp = struct {
    request_id: u64,
    ok: bool,
    read_index: u64,
    leader_hint: ?NodeId,
    security_version: u64,
};

pub const ClientProposalReq = struct {
    request_id: u64,
    kind: EntryKind,
    data: []const u8,

    pub fn deinit(self: ClientProposalReq, allocator: Allocator) void {
        allocator.free(self.data);
    }
};

pub const ClientProposalResp = struct {
    request_id: u64,
    ok: bool,
    leader_hint: ?NodeId,
    log_index: u64,
    revision: u64,
    generation: u64,
    error_code: u16,
    payload: []const u8,

    pub fn deinit(self: ClientProposalResp, allocator: Allocator) void {
        allocator.free(self.payload);
    }
};

pub const RaftRpcMessage = union(RaftMsgType) {
    request_vote_req: RequestVoteReq,
    request_vote_resp: RequestVoteResp,
    append_entries_req: AppendEntriesReq,
    append_entries_resp: AppendEntriesResp,
    install_snapshot_req: InstallSnapshotReq,
    install_snapshot_resp: InstallSnapshotResp,
    read_index_req: ReadIndexReq,
    read_index_resp: ReadIndexResp,
    client_proposal_req: ClientProposalReq,
    client_proposal_resp: ClientProposalResp,

    pub fn deinit(self: RaftRpcMessage, allocator: Allocator) void {
        switch (self) {
            .append_entries_req => |m| m.deinit(allocator),
            .install_snapshot_req => |m| m.deinit(allocator),
            .client_proposal_req => |m| m.deinit(allocator),
            .client_proposal_resp => |m| m.deinit(allocator),
            else => {},
        }
    }
};

pub const DecodedEnvelope = struct {
    from: NodeId,
    to: NodeId,
    msg: RaftRpcMessage,

    pub fn deinit(self: DecodedEnvelope, allocator: Allocator) void {
        self.msg.deinit(allocator);
    }
};

pub fn encodeRpc(allocator: Allocator, msg: RaftRpcMessage) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try wire.writeU32Le(&buf, allocator, rpc_magic);
    try buf.append(allocator, rpc_version);
    try buf.append(allocator, @backingInt(std.meta.activeTag(msg)));

    switch (msg) {
        .request_vote_req => |m| {
            try wire.writeU64Le(&buf, allocator, m.term);
            try wire.writeU32Le(&buf, allocator, m.candidate_id);
            try wire.writeU64Le(&buf, allocator, m.last_log_index);
            try wire.writeU64Le(&buf, allocator, m.last_log_term);
            try buf.append(allocator, @intFromBool(m.is_pre_vote));
        },
        .request_vote_resp => |m| {
            try wire.writeU64Le(&buf, allocator, m.term);
            try buf.append(allocator, @intFromBool(m.vote_granted));
            try buf.append(allocator, @intFromBool(m.is_pre_vote));
        },
        .append_entries_req => |m| {
            try wire.writeU64Le(&buf, allocator, m.term);
            try wire.writeU32Le(&buf, allocator, m.leader_id);
            try wire.writeU64Le(&buf, allocator, m.prev_log_index);
            try wire.writeU64Le(&buf, allocator, m.prev_log_term);
            try wire.writeU64Le(&buf, allocator, m.leader_commit);
            try wire.writeU64Le(&buf, allocator, m.security_version);
            try wire.writeU64Le(&buf, allocator, m.heartbeat_seq);
            try wire.writeU32Le(&buf, allocator, @intCast(m.entries.len));
            for (m.entries) |e| {
                try wire.writeU64Le(&buf, allocator, e.index);
                try wire.writeU64Le(&buf, allocator, e.term);
                try buf.append(allocator, @backingInt(e.kind));
                try wire.writeBytes(&buf, allocator, e.data);
            }
        },
        .append_entries_resp => |m| {
            try wire.writeU64Le(&buf, allocator, m.term);
            try buf.append(allocator, @intFromBool(m.success));
            try wire.writeU64Le(&buf, allocator, m.match_index);
            try wire.writeU64Le(&buf, allocator, m.conflict_index);
            try wire.writeU64Le(&buf, allocator, m.conflict_term);
            try wire.writeU64Le(&buf, allocator, m.heartbeat_seq);
        },
        .install_snapshot_req => |m| {
            try wire.writeU64Le(&buf, allocator, m.term);
            try wire.writeU32Le(&buf, allocator, m.leader_id);
            try wire.writeU64Le(&buf, allocator, m.last_included_index);
            try wire.writeU64Le(&buf, allocator, m.last_included_term);
            try wire.writeU64Le(&buf, allocator, m.offset);
            try buf.append(allocator, @intFromBool(m.done));
            try wire.writeBytes(&buf, allocator, m.data);
        },
        .install_snapshot_resp => |m| {
            try wire.writeU64Le(&buf, allocator, m.term);
            try wire.writeU64Le(&buf, allocator, m.last_included_index);
            try buf.append(allocator, @intFromBool(m.success));
            try wire.writeU64Le(&buf, allocator, m.next_offset);
            try buf.append(allocator, @intFromBool(m.done));
        },
        .read_index_req => |m| {
            try wire.writeU64Le(&buf, allocator, m.request_id);
            try wire.writeU32Le(&buf, allocator, m.from_node);
        },
        .read_index_resp => |m| {
            try wire.writeU64Le(&buf, allocator, m.request_id);
            try buf.append(allocator, @intFromBool(m.ok));
            try wire.writeU64Le(&buf, allocator, m.read_index);
            try writeOptNodeId(&buf, allocator, m.leader_hint);
            try wire.writeU64Le(&buf, allocator, m.security_version);
        },
        .client_proposal_req => |m| {
            try wire.writeU64Le(&buf, allocator, m.request_id);
            try buf.append(allocator, @backingInt(m.kind));
            try wire.writeBytes(&buf, allocator, m.data);
        },
        .client_proposal_resp => |m| {
            try wire.writeU64Le(&buf, allocator, m.request_id);
            try buf.append(allocator, @intFromBool(m.ok));
            try writeOptNodeId(&buf, allocator, m.leader_hint);
            try wire.writeU64Le(&buf, allocator, m.log_index);
            try wire.writeU64Le(&buf, allocator, m.revision);
            try wire.writeU64Le(&buf, allocator, m.generation);
            try wire.writeU16Le(&buf, allocator, m.error_code);
            try wire.writeBytes(&buf, allocator, m.payload);
        },
    }

    const crc = Crc32c.hash(buf.items);
    try wire.writeU32Le(&buf, allocator, crc);
    return buf.toOwnedSlice(allocator);
}

pub fn decodeRpc(allocator: Allocator, bytes: []const u8) TransportError!RaftRpcMessage {
    if (bytes.len < 10) return error.UnexpectedEof;
    const body = bytes[0 .. bytes.len - 4];
    const expected_crc = std.mem.readInt(u32, bytes[bytes.len - 4 ..][0..4], .little);
    if (Crc32c.hash(body) != expected_crc) return error.CorruptChecksum;

    var pos: usize = 0;
    const magic = wire.readU32Le(body, &pos) catch return error.UnexpectedEof;
    if (magic != rpc_magic) return error.InvalidMagic;
    if (pos >= body.len) return error.UnexpectedEof;
    const ver = body[pos];
    pos += 1;
    if (ver != rpc_version) return error.UnsupportedVersion;
    if (pos >= body.len) return error.UnexpectedEof;
    const msg_type = std.enums.fromInt(RaftMsgType, body[pos]) orelse return error.UnknownMsgType;
    pos += 1;

    switch (msg_type) {
        .request_vote_req => {
            const term = readU64(body, &pos) catch return error.UnexpectedEof;
            const cand = readU32(body, &pos) catch return error.UnexpectedEof;
            const lli = readU64(body, &pos) catch return error.UnexpectedEof;
            const llt = readU64(body, &pos) catch return error.UnexpectedEof;
            const pre = try readBool(body, &pos);
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .request_vote_req = .{
                .term = term,
                .candidate_id = cand,
                .last_log_index = lli,
                .last_log_term = llt,
                .is_pre_vote = pre,
            } };
        },
        .request_vote_resp => {
            const term = readU64(body, &pos) catch return error.UnexpectedEof;
            const granted = try readBool(body, &pos);
            const pre = try readBool(body, &pos);
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .request_vote_resp = .{
                .term = term,
                .vote_granted = granted,
                .is_pre_vote = pre,
            } };
        },
        .append_entries_req => {
            const term = readU64(body, &pos) catch return error.UnexpectedEof;
            const leader_id = readU32(body, &pos) catch return error.UnexpectedEof;
            const pli = readU64(body, &pos) catch return error.UnexpectedEof;
            const plt = readU64(body, &pos) catch return error.UnexpectedEof;
            const lc = readU64(body, &pos) catch return error.UnexpectedEof;
            const sec_ver = readU64(body, &pos) catch return error.UnexpectedEof;
            const hb_seq = readU64(body, &pos) catch return error.UnexpectedEof;
            const count = readU32(body, &pos) catch return error.UnexpectedEof;
            if (@as(u64, count) * 21 > body.len - pos) return error.InvalidEncoding;

            const entries = try allocator.alloc(LogEntry, count);
            var init_count: usize = 0;
            errdefer {
                for (entries[0..init_count]) |e| e.deinit(allocator);
                allocator.free(entries);
            }
            for (0..count) |i| {
                const idx = readU64(body, &pos) catch return error.UnexpectedEof;
                const eterm = readU64(body, &pos) catch return error.UnexpectedEof;
                if (pos >= body.len) return error.UnexpectedEof;
                const ekind = std.enums.fromInt(EntryKind, body[pos]) orelse return error.InvalidEncoding;
                pos += 1;
                const data = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.UnexpectedEof,
                };
                entries[i] = .{
                    .index = idx,
                    .term = eterm,
                    .kind = ekind,
                    .data = data,
                };
                init_count += 1;
            }
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .append_entries_req = .{
                .term = term,
                .leader_id = leader_id,
                .prev_log_index = pli,
                .prev_log_term = plt,
                .leader_commit = lc,
                .security_version = sec_ver,
                .heartbeat_seq = hb_seq,
                .entries = entries,
            } };
        },
        .append_entries_resp => {
            const term = readU64(body, &pos) catch return error.UnexpectedEof;
            const success = try readBool(body, &pos);
            const match_idx = readU64(body, &pos) catch return error.UnexpectedEof;
            const conf_idx = readU64(body, &pos) catch return error.UnexpectedEof;
            const conf_term = readU64(body, &pos) catch return error.UnexpectedEof;
            const hb_seq = readU64(body, &pos) catch return error.UnexpectedEof;
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .append_entries_resp = .{
                .term = term,
                .success = success,
                .match_index = match_idx,
                .conflict_index = conf_idx,
                .conflict_term = conf_term,
                .heartbeat_seq = hb_seq,
            } };
        },
        .install_snapshot_req => {
            const term = readU64(body, &pos) catch return error.UnexpectedEof;
            const leader_id = readU32(body, &pos) catch return error.UnexpectedEof;
            const lii = readU64(body, &pos) catch return error.UnexpectedEof;
            const lit = readU64(body, &pos) catch return error.UnexpectedEof;
            const offset = readU64(body, &pos) catch return error.UnexpectedEof;
            const done = try readBool(body, &pos);
            const data = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.UnexpectedEof,
            };
            errdefer allocator.free(data);
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .install_snapshot_req = .{
                .term = term,
                .leader_id = leader_id,
                .last_included_index = lii,
                .last_included_term = lit,
                .offset = offset,
                .done = done,
                .data = data,
            } };
        },
        .install_snapshot_resp => {
            const term = readU64(body, &pos) catch return error.UnexpectedEof;
            const lii = readU64(body, &pos) catch return error.UnexpectedEof;
            const success = try readBool(body, &pos);
            var next_offset: u64 = 0;
            var done: bool = true;
            if (pos < body.len) {
                next_offset = readU64(body, &pos) catch return error.UnexpectedEof;
                done = try readBool(body, &pos);
            }
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .install_snapshot_resp = .{
                .term = term,
                .last_included_index = lii,
                .success = success,
                .next_offset = next_offset,
                .done = done,
            } };
        },
        .read_index_req => {
            const req_id = readU64(body, &pos) catch return error.UnexpectedEof;
            const from_node = readU32(body, &pos) catch return error.UnexpectedEof;
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .read_index_req = .{
                .request_id = req_id,
                .from_node = from_node,
            } };
        },
        .read_index_resp => {
            const req_id = readU64(body, &pos) catch return error.UnexpectedEof;
            const ok = try readBool(body, &pos);
            const ridx = readU64(body, &pos) catch return error.UnexpectedEof;
            const hint = try readOptNodeId(body, &pos);
            const sec_ver = readU64(body, &pos) catch return error.UnexpectedEof;
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .read_index_resp = .{
                .request_id = req_id,
                .ok = ok,
                .read_index = ridx,
                .leader_hint = hint,
                .security_version = sec_ver,
            } };
        },
        .client_proposal_req => {
            const req_id = readU64(body, &pos) catch return error.UnexpectedEof;
            if (pos >= body.len) return error.UnexpectedEof;
            const kind = std.enums.fromInt(EntryKind, body[pos]) orelse return error.InvalidEncoding;
            pos += 1;
            const data = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.UnexpectedEof,
            };
            errdefer allocator.free(data);
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .client_proposal_req = .{
                .request_id = req_id,
                .kind = kind,
                .data = data,
            } };
        },
        .client_proposal_resp => {
            const req_id = readU64(body, &pos) catch return error.UnexpectedEof;
            const ok = try readBool(body, &pos);
            const hint = try readOptNodeId(body, &pos);
            const lidx = readU64(body, &pos) catch return error.UnexpectedEof;
            const rev = readU64(body, &pos) catch return error.UnexpectedEof;
            const gen = readU64(body, &pos) catch return error.UnexpectedEof;
            const ecode = wire.readU16Le(body, &pos) catch return error.UnexpectedEof;
            const payload = wire.readBytesDup(body, &pos, allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.UnexpectedEof,
            };
            errdefer allocator.free(payload);
            if (pos != body.len) return error.InvalidEncoding;
            return .{ .client_proposal_resp = .{
                .request_id = req_id,
                .ok = ok,
                .leader_hint = hint,
                .log_index = lidx,
                .revision = rev,
                .generation = gen,
                .error_code = ecode,
                .payload = payload,
            } };
        },
    }
}

pub fn sendRpc(
    allocator: Allocator,
    net: NetworkIO,
    from: NodeId,
    to: NodeId,
    msg: RaftRpcMessage,
) (NetworkError || Allocator.Error)!void {
    const raw = try encodeRpc(allocator, msg);
    defer allocator.free(raw);
    try net.send(from, to, raw);
}

pub fn pollRecvRpc(
    allocator: Allocator,
    net: NetworkIO,
    node: NodeId,
) !?DecodedEnvelope {
    const raw = (try net.pollRecv(node, allocator)) orelse return null;
    defer raw.deinit(allocator);
    const msg = try decodeRpc(allocator, raw.payload);
    return .{
        .from = raw.from,
        .to = raw.to,
        .msg = msg,
    };
}

/// Thread-safe in-process `NetworkIO` channel bus for multi-threaded local Raft clusters
/// (and deterministic zero-fault unit tests).
pub const ChannelNetworkIO = struct {
    const MutexType = if (builtin.os.tag == .freestanding)
        struct {
            pub const init: @This() = .{};
            pub fn lockUncancelable(_: *@This(), _: std.Io) void {}
            pub fn unlock(_: *@This(), _: std.Io) void {}
        }
    else
        std.Io.Mutex;

    allocator: Allocator,
    io: std.Io,
    mutex: MutexType = .init,
    queues: std.AutoHashMapUnmanaged(NodeId, std.ArrayList(NetMessage)) = .empty,
    blocked: std.AutoHashMapUnmanaged(u64, void) = .empty,

    pub fn init(allocator: Allocator, io: std.Io) ChannelNetworkIO {
        return .{
            .allocator = allocator,
            .io = io,
        };
    }

    pub fn deinit(self: *ChannelNetworkIO) void {
        var it = self.queues.valueIterator();
        while (it.next()) |q| {
            for (q.items) |m| m.deinit(self.allocator);
            q.deinit(self.allocator);
        }
        self.queues.deinit(self.allocator);
        self.blocked.deinit(self.allocator);
    }

    pub fn networkIO(self: *ChannelNetworkIO) NetworkIO {
        return .{
            .ptr = self,
            .vtable = &.{
                .send = sendImpl,
                .pollRecv = pollRecvImpl,
                .tick = tickImpl,
            },
        };
    }

    pub fn setLinkBlocked(self: *ChannelNetworkIO, from: NodeId, to: NodeId, is_blocked: bool) Allocator.Error!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const key = (@as(u64, from) << 32) | @as(u64, to);
        if (is_blocked) {
            try self.blocked.put(self.allocator, key, {});
        } else {
            _ = self.blocked.remove(key);
        }
    }

    fn sendImpl(ptr: *anyopaque, from: NodeId, to: NodeId, payload: []const u8) NetworkError!void {
        const self: *ChannelNetworkIO = @ptrCast(@alignCast(ptr));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const key = (@as(u64, from) << 32) | @as(u64, to);
        if (self.blocked.contains(key)) return;

        const gop = try self.queues.getOrPut(self.allocator, to);
        if (!gop.found_existing) {
            gop.value_ptr.* = .empty;
        }
        const dup = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(dup);
        try gop.value_ptr.append(self.allocator, .{
            .from = from,
            .to = to,
            .payload = dup,
        });
    }

    fn pollRecvImpl(ptr: *anyopaque, node: NodeId, allocator: Allocator) NetworkError!?NetMessage {
        const self: *ChannelNetworkIO = @ptrCast(@alignCast(ptr));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        const q = self.queues.getPtr(node) orelse return null;
        if (q.items.len == 0) return null;
        const msg = q.orderedRemove(0);
        const dup = allocator.dupe(u8, msg.payload) catch {
            self.allocator.free(msg.payload);
            return error.OutOfMemory;
        };
        self.allocator.free(msg.payload);
        return .{
            .from = msg.from,
            .to = msg.to,
            .payload = dup,
        };
    }

    fn tickImpl(_: *anyopaque) void {}
};

fn writeOptNodeId(buf: *std.ArrayList(u8), allocator: Allocator, v: ?NodeId) Allocator.Error!void {
    if (v) |n| {
        try buf.append(allocator, 1);
        try wire.writeU32Le(buf, allocator, n);
    } else {
        try buf.append(allocator, 0);
    }
}

fn readOptNodeId(input: []const u8, pos: *usize) TransportError!?NodeId {
    if (pos.* >= input.len) return error.UnexpectedEof;
    const flag = input[pos.*];
    pos.* += 1;
    if (flag == 0) {
        return null;
    } else if (flag == 1) {
        return readU32(input, pos) catch return error.UnexpectedEof;
    } else {
        return error.InvalidEncoding;
    }
}

fn readBool(input: []const u8, pos: *usize) TransportError!bool {
    if (pos.* >= input.len) return error.UnexpectedEof;
    const b = input[pos.*];
    pos.* += 1;
    return switch (b) {
        0 => false,
        1 => true,
        else => error.InvalidEncoding,
    };
}

fn readU32(input: []const u8, pos: *usize) wire.WireError!u32 {
    return wire.readU32Le(input, pos);
}

fn readU64(input: []const u8, pos: *usize) wire.WireError!u64 {
    return wire.readU64Le(input, pos);
}

test "RaftTransport RPC binary framing roundtrips and checksum verification" {
    const testing = std.testing;
    var ch = ChannelNetworkIO.init(testing.allocator, testing.io);
    defer ch.deinit();
    const nio = ch.networkIO();

    const entries = [_]LogEntry{
        .{ .index = 4, .term = 2, .kind = .command, .data = "set:/orgs/acme/posts/p1" },
        .{ .index = 5, .term = 2, .kind = .security_mutation, .data = "revoke:alice" },
    };
    try sendRpc(testing.allocator, nio, 1, 2, .{ .append_entries_req = .{
        .term = 2,
        .leader_id = 1,
        .prev_log_index = 3,
        .prev_log_term = 1,
        .leader_commit = 3,
        .security_version = 7,
        .heartbeat_seq = 42,
        .entries = &entries,
    } });

    const env = (try pollRecvRpc(testing.allocator, nio, 2)).?;
    defer env.deinit(testing.allocator);
    try testing.expectEqual(@as(NodeId, 1), env.from);
    try testing.expectEqual(@as(NodeId, 2), env.to);
    try testing.expect(env.msg == .append_entries_req);
    try testing.expectEqual(@as(u64, 7), env.msg.append_entries_req.security_version);
    try testing.expectEqual(@as(u64, 42), env.msg.append_entries_req.heartbeat_seq);
    try testing.expectEqual(@as(usize, 2), env.msg.append_entries_req.entries.len);
    try testing.expectEqualStrings("revoke:alice", env.msg.append_entries_req.entries[1].data);

    // Corrupt checksum detection
    const raw = try encodeRpc(testing.allocator, .{ .read_index_resp = .{
        .request_id = 9,
        .ok = true,
        .read_index = 12,
        .leader_hint = 1,
        .security_version = 3,
    } });
    defer testing.allocator.free(raw);
    try testing.expectEqual(rpc_version, raw[4]);

    // Wave 8 I3-raft: Incompatible Wave 6 (v1) frame with valid CRC32C MUST be rejected with UnsupportedVersion!
    const v1_frame = try testing.allocator.dupe(u8, raw);
    defer testing.allocator.free(v1_frame);
    v1_frame[4] = 1;
    const v1_crc = Crc32c.hash(v1_frame[0 .. v1_frame.len - 4]);
    std.mem.writeInt(u32, v1_frame[v1_frame.len - 4 ..][0..4], v1_crc, .little);
    try testing.expectError(error.UnsupportedVersion, decodeRpc(testing.allocator, v1_frame));

    raw[raw.len - 1] ^= 0xFF;
    try testing.expectError(error.CorruptChecksum, decodeRpc(testing.allocator, raw));
}
