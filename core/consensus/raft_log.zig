const std = @import("std");
const Allocator = std.mem.Allocator;
const codec = @import("../codec/mod.zig");
const io_mod = @import("../io/mod.zig");
const storage = @import("../storage/mod.zig");

const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const Crc32c = storage.wal.Crc32c;

pub const hard_state_meta_key: []const u8 = "raft_hard_state";
pub const applied_index_meta_key: []const u8 = "raft_applied_index";
pub const log_key_prefix: []const u8 = "raft_log:";
pub const snap_installing_meta_key: []const u8 = "__raft_snap_installing__";

pub const RaftLogError = error{
    CorruptRaftState,
    LogIndexMismatch,
    IndexCompacted,
    OutOfMemory,
};

pub const EntryKind = enum(u8) {
    noop = 0,
    command = 1,
    security_mutation = 2,
    index_admin = 3,
};

pub const LogEntry = struct {
    index: u64,
    term: u64,
    kind: EntryKind = .command,
    data: []const u8,

    pub fn clone(self: LogEntry, allocator: Allocator) Allocator.Error!LogEntry {
        return .{
            .index = self.index,
            .term = self.term,
            .kind = self.kind,
            .data = try allocator.dupe(u8, self.data),
        };
    }

    pub fn deinit(self: LogEntry, allocator: Allocator) void {
        allocator.free(self.data);
    }
};

pub const HardState = struct {
    current_term: u64 = 0,
    voted_for: ?u32 = null,
    raft_applied_index: u64 = 0,
    snapshot_index: u64 = 0,
    snapshot_term: u64 = 0,

    pub fn encode(self: HardState) [45]u8 {
        var buf: [45]u8 = undefined;
        std.mem.writeInt(u64, buf[0..8], self.current_term, .little);
        if (self.voted_for) |vf| {
            buf[8] = 1;
            std.mem.writeInt(u32, buf[9..13], vf, .little);
        } else {
            buf[8] = 0;
            std.mem.writeInt(u32, buf[9..13], 0, .little);
        }
        std.mem.writeInt(u64, buf[13..21], self.raft_applied_index, .little);
        std.mem.writeInt(u64, buf[21..29], self.snapshot_index, .little);
        std.mem.writeInt(u64, buf[29..37], self.snapshot_term, .little);
        const crc = Crc32c.hash(buf[0..37]);
        std.mem.writeInt(u32, buf[37..41], crc, .little);
        // Magic tail for extra validation
        @memcpy(buf[41..45], "RHST");
        return buf;
    }

    pub fn decode(bytes: []const u8) RaftLogError!HardState {
        if (bytes.len != 45) return error.CorruptRaftState;
        if (!std.mem.eql(u8, bytes[41..45], "RHST")) return error.CorruptRaftState;
        const expected_crc = std.mem.readInt(u32, bytes[37..41], .little);
        if (Crc32c.hash(bytes[0..37]) != expected_crc) return error.CorruptRaftState;
        const has_vote = bytes[8];
        if (has_vote > 1) return error.CorruptRaftState;
        const raw_vf = std.mem.readInt(u32, bytes[9..13], .little);
        return .{
            .current_term = std.mem.readInt(u64, bytes[0..8], .little),
            .voted_for = if (has_vote == 1) raw_vf else null,
            .raft_applied_index = std.mem.readInt(u64, bytes[13..21], .little),
            .snapshot_index = std.mem.readInt(u64, bytes[21..29], .little),
            .snapshot_term = std.mem.readInt(u64, bytes[29..37], .little),
        };
    }
};

/// Checks if a `0x05` meta_key belongs to Raft internal persistence (`raft_hard_state`, `raft_applied_index`, or `raft_log:*`),
/// so snapshot capture/installation never clobbers a node's own Raft hard state, applied watermark, or log.
pub fn isRaftInternalMetaKey(meta_key: []const u8) bool {
    return std.mem.eql(u8, meta_key, hard_state_meta_key) or
        std.mem.eql(u8, meta_key, applied_index_meta_key) or
        std.mem.startsWith(u8, meta_key, log_key_prefix);
}

/// Persistent Raft log + HardState stored atomically in `LsmEngine` under `0x05 | group_id | ...`.
pub const RaftLog = struct {
    allocator: Allocator,
    lsm: *LsmEngine,
    group_id: []u8,
    sync_writes: bool,
    hard_state: HardState = .{},
    entries: std.ArrayList(LogEntry) = .empty,

    pub fn open(
        allocator: Allocator,
        lsm: *LsmEngine,
        group_id: []const u8,
        sync_writes: bool,
    ) anyerror!RaftLog {
        const gid = try allocator.dupe(u8, group_id);
        errdefer allocator.free(gid);

        var self = RaftLog{
            .allocator = allocator,
            .lsm = lsm,
            .group_id = gid,
            .sync_writes = sync_writes,
        };
        errdefer self.deinit();

        try self.reload();
        return self;
    }

    pub fn deinit(self: *RaftLog) void {
        self.clearEntries();
        self.entries.deinit(self.allocator);
        self.allocator.free(self.group_id);
    }

    fn clearEntries(self: *RaftLog) void {
        for (self.entries.items) |e| e.deinit(self.allocator);
        self.entries.clearRetainingCapacity();
    }

    /// Reloads `HardState` and persisted log entries from `LsmEngine` (used on open and crash recovery).
    pub fn reload(self: *RaftLog) anyerror!void {
        self.clearEntries();
        self.hard_state = .{};

        const hs_key = try storage_codec.encodeMetaKey(self.allocator, self.group_id, hard_state_meta_key);
        defer self.allocator.free(hs_key);
        if (try self.lsm.getWithAllocator(self.allocator, hs_key, null)) |raw| {
            defer self.allocator.free(raw);
            self.hard_state = try HardState.decode(raw);
        }

        const marker_key = try storage_codec.encodeMetaKey(self.allocator, self.group_id, snap_installing_meta_key);
        defer self.allocator.free(marker_key);
        const snap_install_in_progress = if (try self.lsm.getWithAllocator(self.allocator, marker_key, null)) |raw| blk: {
            self.allocator.free(raw);
            break :blk true;
        } else false;

        const start_key = try encodeLogRangeStart(self.allocator, self.group_id);
        defer self.allocator.free(start_key);
        const end_key = try encodeLogRangeEnd(self.allocator, self.group_id);
        defer self.allocator.free(end_key);

        var it = try self.lsm.iterator(start_key, end_key, null);
        defer it.deinit();

        while (try it.next()) |kv| {
            const idx = try decodeLogIndexFromKey(self.allocator, kv.key, self.group_id);
            if (idx <= self.hard_state.snapshot_index) continue;
            const entry = try decodeLogEntryValue(self.allocator, idx, kv.value);
            errdefer entry.deinit(self.allocator);
            // Enforce contiguous index invariant on normal recovery; tolerate partial log gaps
            // while `__raft_snap_installing__` is present so interrupted cleanup can finish.
            const expected_idx = self.hard_state.snapshot_index + self.entries.items.len + 1;
            if (entry.index != expected_idx) {
                if (snap_install_in_progress) {
                    entry.deinit(self.allocator);
                    break;
                }
                return error.CorruptRaftState;
            }
            try self.entries.append(self.allocator, entry);
        }
    }

    pub fn currentTerm(self: *const RaftLog) u64 {
        return self.hard_state.current_term;
    }

    pub fn votedFor(self: *const RaftLog) ?u32 {
        return self.hard_state.voted_for;
    }

    pub fn appliedIndex(self: *const RaftLog) u64 {
        return self.hard_state.raft_applied_index;
    }

    pub fn snapshotIndex(self: *const RaftLog) u64 {
        return self.hard_state.snapshot_index;
    }

    pub fn snapshotTerm(self: *const RaftLog) u64 {
        return self.hard_state.snapshot_term;
    }

    pub fn lastIndex(self: *const RaftLog) u64 {
        return self.hard_state.snapshot_index + self.entries.items.len;
    }

    pub fn lastTerm(self: *const RaftLog) u64 {
        if (self.entries.items.len == 0) return self.hard_state.snapshot_term;
        return self.entries.items[self.entries.items.len - 1].term;
    }

    pub fn termAt(self: *const RaftLog, index: u64) ?u64 {
        if (index == 0) return 0;
        if (index == self.hard_state.snapshot_index) return self.hard_state.snapshot_term;
        if (index < self.hard_state.snapshot_index) return null;
        const offset = index - self.hard_state.snapshot_index - 1;
        if (offset >= self.entries.items.len) return null;
        return self.entries.items[@intCast(offset)].term;
    }

    pub fn getEntry(self: *const RaftLog, index: u64) ?LogEntry {
        if (index <= self.hard_state.snapshot_index) return null;
        const offset = index - self.hard_state.snapshot_index - 1;
        if (offset >= self.entries.items.len) return null;
        return self.entries.items[@intCast(offset)];
    }

    pub fn sliceFrom(self: *const RaftLog, allocator: Allocator, start_index: u64, max_entries: usize) Allocator.Error![]LogEntry {
        if (start_index <= self.hard_state.snapshot_index or start_index > self.lastIndex()) {
            return allocator.alloc(LogEntry, 0);
        }
        const offset: usize = @intCast(start_index - self.hard_state.snapshot_index - 1);
        const avail = self.entries.items.len - offset;
        const take = @min(avail, max_entries);
        const out = try allocator.alloc(LogEntry, take);
        var init_count: usize = 0;
        errdefer {
            for (out[0..init_count]) |e| e.deinit(allocator);
            allocator.free(out);
        }
        for (self.entries.items[offset .. offset + take], 0..) |e, i| {
            out[i] = try e.clone(allocator);
            init_count += 1;
        }
        return out;
    }

    pub fn setHardState(self: *RaftLog, term: u64, voted_for: ?u32) anyerror!void {
        var next = self.hard_state;
        next.current_term = term;
        next.voted_for = voted_for;
        try self.persistHardState(next);
    }

    pub fn setAppliedIndex(self: *RaftLog, applied_idx: u64) anyerror!void {
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        const next = try self.stageAppliedIndexUpdate(&wb, applied_idx);
        _ = try self.lsm.applyWriteBatch(&wb, self.sync_writes);
        self.commitStagedHardState(next);
    }

    pub fn stageAppliedIndexUpdate(self: *const RaftLog, wb: *WriteBatch, applied_idx: u64) Allocator.Error!HardState {
        var next = self.hard_state;
        next.raft_applied_index = applied_idx;
        try self.stageHardState(wb, next);
        try self.stageAppliedIndexMeta(wb, applied_idx);
        return next;
    }

    pub fn commitStagedHardState(self: *RaftLog, next: HardState) void {
        self.hard_state = next;
    }

    pub fn persistHardState(self: *RaftLog, next: HardState) anyerror!void {
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();
        try self.stageHardState(&wb, next);
        _ = try self.lsm.applyWriteBatch(&wb, self.sync_writes);
        self.hard_state = next;
    }

    /// Appends a single new entry at `lastIndex() + 1` and persists it atomically.
    pub fn appendEntry(self: *RaftLog, term: u64, kind: EntryKind, data: []const u8) anyerror!LogEntry {
        const next_idx = self.lastIndex() + 1;
        const entry = LogEntry{
            .index = next_idx,
            .term = term,
            .kind = kind,
            .data = data,
        };
        try self.appendEntries(&.{entry});
        return self.entries.items[self.entries.items.len - 1];
    }

    /// Appends contiguous entries starting at `lastIndex() + 1` atomically in a single WAL batch.
    pub fn appendEntries(self: *RaftLog, entries: []const LogEntry) anyerror!void {
        if (entries.len == 0) return;

        var expected_idx = self.lastIndex() + 1;
        for (entries) |e| {
            if (e.index != expected_idx) return error.LogIndexMismatch;
            expected_idx += 1;
        }

        var owned: std.ArrayList(LogEntry) = .empty;
        errdefer {
            for (owned.items) |e| e.deinit(self.allocator);
            owned.deinit(self.allocator);
        }

        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        for (entries) |e| {
            const k = try encodeLogKey(self.allocator, self.group_id, e.index);
            defer self.allocator.free(k);
            const v = try encodeLogEntryValue(self.allocator, e);
            defer self.allocator.free(v);
            try wb.put(k, v);
            try owned.append(self.allocator, try e.clone(self.allocator));
        }

        _ = try self.lsm.applyWriteBatch(&wb, self.sync_writes);
        try self.entries.appendSlice(self.allocator, owned.items);
        owned.deinit(self.allocator);
    }

    /// Truncates all log entries with `index >= from_index` atomically from LSM and memory.
    pub fn truncateFrom(self: *RaftLog, from_index: u64) anyerror!void {
        if (from_index <= self.hard_state.snapshot_index) return error.IndexCompacted;
        if (from_index > self.lastIndex()) return;

        const offset: usize = @intCast(from_index - self.hard_state.snapshot_index - 1);
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        for (self.entries.items[offset..]) |e| {
            const k = try encodeLogKey(self.allocator, self.group_id, e.index);
            defer self.allocator.free(k);
            try wb.delete(k);
        }
        _ = try self.lsm.applyWriteBatch(&wb, self.sync_writes);

        for (self.entries.items[offset..]) |e| e.deinit(self.allocator);
        self.entries.shrinkRetainingCapacity(offset);
    }

    /// Applies leader entries starting after `prev_log_index`:
    /// detects conflicts, truncates conflicting suffix, and appends new entries in one atomic `WriteBatch`.
    pub fn appendFromLeader(self: *RaftLog, prev_log_index: u64, entries: []const LogEntry) anyerror!void {
        if (entries.len == 0) return;
        if (prev_log_index < self.hard_state.snapshot_index) return error.IndexCompacted;

        var first_new_pos: usize = 0;
        var truncate_at: ?u64 = null;

        for (entries, 0..) |e, i| {
            const expected_idx = prev_log_index + 1 + i;
            if (e.index != expected_idx) return error.LogIndexMismatch;

            if (self.termAt(e.index)) |existing_term| {
                if (existing_term != e.term) {
                    truncate_at = e.index;
                    first_new_pos = i;
                    break;
                }
                first_new_pos = i + 1;
            } else {
                first_new_pos = i;
                break;
            }
        }

        if (truncate_at == null and first_new_pos >= entries.len) {
            return; // all entries already match
        }

        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        var keep_len = self.entries.items.len;
        if (truncate_at) |t_idx| {
            const offset: usize = @intCast(t_idx - self.hard_state.snapshot_index - 1);
            for (self.entries.items[offset..]) |e| {
                const k = try encodeLogKey(self.allocator, self.group_id, e.index);
                defer self.allocator.free(k);
                try wb.delete(k);
            }
            keep_len = offset;
        }

        const to_append = entries[first_new_pos..];
        var owned: std.ArrayList(LogEntry) = .empty;
        errdefer {
            for (owned.items) |e| e.deinit(self.allocator);
            owned.deinit(self.allocator);
        }

        for (to_append) |e| {
            const k = try encodeLogKey(self.allocator, self.group_id, e.index);
            defer self.allocator.free(k);
            const v = try encodeLogEntryValue(self.allocator, e);
            defer self.allocator.free(v);
            try wb.put(k, v);
            try owned.append(self.allocator, try e.clone(self.allocator));
        }

        _ = try self.lsm.applyWriteBatch(&wb, self.sync_writes);

        for (self.entries.items[keep_len..]) |e| e.deinit(self.allocator);
        self.entries.shrinkRetainingCapacity(keep_len);
        try self.entries.appendSlice(self.allocator, owned.items);
        owned.deinit(self.allocator);
    }

    pub const StagedCompaction = struct {
        active: bool = false,
        drop_count: usize = 0,
        next_hs: HardState = .{},
    };

    /// Stages log compaction, `HardState` (`snapshot_index`, `snapshot_term`, `raft_applied_index`),
    /// and `raft_applied_index` metadata into `wb` so snapshot data installation and Raft compaction
    /// commit in a single atomic `WriteBatch`.
    pub fn stageCompactUpTo(
        self: *const RaftLog,
        wb: *WriteBatch,
        snap_index: u64,
        snap_term: u64,
    ) Allocator.Error!StagedCompaction {
        if (snap_index <= self.hard_state.snapshot_index) {
            return .{ .active = false };
        }

        const retain_suffix = if (self.termAt(snap_index)) |t| t == snap_term else false;
        const drop_count: usize = if (retain_suffix) blk: {
            var c: usize = 0;
            for (self.entries.items) |e| {
                if (e.index <= snap_index) {
                    c += 1;
                } else {
                    break;
                }
            }
            break :blk c;
        } else self.entries.items.len;

        for (self.entries.items[0..drop_count]) |e| {
            const k = try encodeLogKey(self.allocator, self.group_id, e.index);
            defer self.allocator.free(k);
            try wb.delete(k);
        }

        var next_hs = self.hard_state;
        next_hs.snapshot_index = snap_index;
        next_hs.snapshot_term = snap_term;
        if (next_hs.raft_applied_index < snap_index) {
            next_hs.raft_applied_index = snap_index;
        }
        try self.stageHardState(wb, next_hs);
        try self.stageAppliedIndexMeta(wb, next_hs.raft_applied_index);

        return .{
            .active = true,
            .drop_count = drop_count,
            .next_hs = next_hs,
        };
    }

    pub fn commitStagedCompaction(self: *RaftLog, staged: StagedCompaction) void {
        if (!staged.active) return;
        for (self.entries.items[0..staged.drop_count]) |e| e.deinit(self.allocator);
        if (staged.drop_count >= self.entries.items.len) {
            self.entries.clearRetainingCapacity();
        } else if (staged.drop_count > 0) {
            const rem = self.entries.items.len - staged.drop_count;
            std.mem.copyForwards(LogEntry, self.entries.items[0..rem], self.entries.items[staged.drop_count..]);
            self.entries.shrinkRetainingCapacity(rem);
        }
        self.hard_state = staged.next_hs;
    }

    /// Compacts log entries `<= snap_index` atomically, advancing `snapshot_index` and `snapshot_term`.
    /// Per Raft Section 7 (InstallSnapshot rule 6-7): only retains entries `> snap_index` if `termAt(snap_index) == snap_term`;
    /// otherwise (including `snap_index > lastIndex()` or conflicting term at `snap_index`), discards the entire log
    /// and resets `snapshot_index` / `snapshot_term` / `raft_applied_index` atomically.
    pub fn compactUpTo(self: *RaftLog, snap_index: u64, snap_term: u64) anyerror!void {
        if (snap_index <= self.hard_state.snapshot_index) return;

        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        const staged = try self.stageCompactUpTo(&wb, snap_index, snap_term);
        _ = try self.lsm.applyWriteBatch(&wb, self.sync_writes);
        self.commitStagedCompaction(staged);
    }

    /// Finds the first log index in `term` (for fast AppendEntries conflict backtracking).
    pub fn firstIndexOfTerm(self: *const RaftLog, term: u64) u64 {
        for (self.entries.items) |e| {
            if (e.term == term) return e.index;
        }
        return self.hard_state.snapshot_index + 1;
    }

    fn stageHardState(self: *const RaftLog, wb: *WriteBatch, hs: HardState) Allocator.Error!void {
        const hs_key = try storage_codec.encodeMetaKey(self.allocator, self.group_id, hard_state_meta_key);
        defer self.allocator.free(hs_key);
        const enc = hs.encode();
        try wb.put(hs_key, &enc);
    }

    fn stageAppliedIndexMeta(self: *const RaftLog, wb: *WriteBatch, applied_idx: u64) Allocator.Error!void {
        const key = try storage_codec.encodeMetaKey(self.allocator, self.group_id, applied_index_meta_key);
        defer self.allocator.free(key);
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, applied_idx, .big);
        try wb.put(key, &buf);
    }
};

pub fn encodeLogKey(allocator: Allocator, group_id: []const u8, index: u64) Allocator.Error![]u8 {
    var meta_buf: [log_key_prefix.len + 8]u8 = undefined;
    @memcpy(meta_buf[0..log_key_prefix.len], log_key_prefix);
    std.mem.writeInt(u64, meta_buf[log_key_prefix.len..][0..8], index, .big);
    return storage_codec.encodeMetaKey(allocator, group_id, &meta_buf);
}

pub fn encodeLogRangeStart(allocator: Allocator, group_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
    try storage_codec.encodeBytes(&buf, allocator, group_id);
    try storage_codec.encodeBytesNoTerm(&buf, allocator, log_key_prefix);
    return buf.toOwnedSlice(allocator);
}

pub fn encodeLogRangeEnd(allocator: Allocator, group_id: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, @backingInt(storage_codec.KeyFamily.meta));
    try storage_codec.encodeBytes(&buf, allocator, group_id);
    try storage_codec.encodeBytesNoTerm(&buf, allocator, log_key_prefix);
    try buf.append(allocator, 0xFF);
    return buf.toOwnedSlice(allocator);
}

fn decodeLogIndexFromKey(allocator: Allocator, key: []const u8, expected_group_id: []const u8) anyerror!u64 {
    if (key.len == 0 or key[0] != @backingInt(storage_codec.KeyFamily.meta)) {
        return error.CorruptRaftState;
    }
    var pos: usize = 1;
    const gid = try storage_codec.decodeBytes(key, &pos, allocator);
    defer allocator.free(gid);
    if (!std.mem.eql(u8, gid, expected_group_id)) return error.CorruptRaftState;
    const meta_name = try storage_codec.decodeBytes(key, &pos, allocator);
    defer allocator.free(meta_name);
    if (meta_name.len != log_key_prefix.len + 8 or !std.mem.startsWith(u8, meta_name, log_key_prefix)) {
        return error.CorruptRaftState;
    }
    return std.mem.readInt(u64, meta_name[log_key_prefix.len..][0..8], .big);
}

fn encodeLogEntryValue(allocator: Allocator, e: LogEntry) Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, 9 + e.data.len);
    std.mem.writeInt(u64, out[0..8], e.term, .little);
    out[8] = @backingInt(e.kind);
    if (e.data.len > 0) @memcpy(out[9..], e.data);
    return out;
}

fn decodeLogEntryValue(allocator: Allocator, index: u64, val: []const u8) anyerror!LogEntry {
    if (val.len < 9) return error.CorruptRaftState;
    const term = std.mem.readInt(u64, val[0..8], .little);
    const kind = std.enums.fromInt(EntryKind, val[8]) orelse return error.CorruptRaftState;
    const data = try allocator.dupe(u8, val[9..]);
    return .{
        .index = index,
        .term = term,
        .kind = kind,
        .data = data,
    };
}

test "RaftLog persistence, conflict truncation, crash recovery, and compaction" {
    const testing = std.testing;
    var rng = io_mod.Rng.init(111);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    {
        var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "raft_log_test", .{});
        defer lsm.close();

        var log = try RaftLog.open(testing.allocator, &lsm, "__raft__", true);
        defer log.deinit();

        try log.setHardState(2, 1);
        _ = try log.appendEntry(1, .command, "cmd-1");
        _ = try log.appendEntry(1, .command, "cmd-2");
        _ = try log.appendEntry(2, .command, "cmd-3-stale");
        try testing.expectEqual(@as(u64, 3), log.lastIndex());
        try testing.expectEqual(@as(u64, 2), log.lastTerm());

        // Leader conflict overwrite at index 3
        try log.appendFromLeader(2, &.{
            .{ .index = 3, .term = 3, .kind = .command, .data = "cmd-3-leader" },
            .{ .index = 4, .term = 3, .kind = .noop, .data = "" },
        });
        try log.setHardState(3, null);
        try log.setAppliedIndex(3);
    }

    // Reopen after simulated restart/crash
    {
        try sim_io.crash();
        var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "raft_log_test", .{});
        defer lsm.close();

        var log = try RaftLog.open(testing.allocator, &lsm, "__raft__", true);
        defer log.deinit();

        try testing.expectEqual(@as(u64, 3), log.currentTerm());
        try testing.expectEqual(@as(?u32, null), log.votedFor());
        try testing.expectEqual(@as(u64, 3), log.appliedIndex());
        try testing.expectEqual(@as(u64, 4), log.lastIndex());
        try testing.expectEqualStrings("cmd-3-leader", log.getEntry(3).?.data);
        try testing.expectEqual(EntryKind.noop, log.getEntry(4).?.kind);

        try log.compactUpTo(2, 1);
        try testing.expectEqual(@as(u64, 2), log.snapshotIndex());
        try testing.expectEqual(@as(u64, 1), log.snapshotTerm());
        try testing.expectEqual(@as(?u64, null), log.termAt(1));
        try testing.expectEqual(@as(?u64, 1), log.termAt(2));
        try testing.expectEqual(@as(?u64, 3), log.termAt(3));
        try testing.expectEqual(@as(u64, 4), log.lastIndex());
    }
}

test "RaftLog compactUpTo discards conflicting suffix and isRaftInternalMetaKey covers applied index" {
    const testing = std.testing;
    try testing.expect(isRaftInternalMetaKey(hard_state_meta_key));
    try testing.expect(isRaftInternalMetaKey(applied_index_meta_key));
    try testing.expect(isRaftInternalMetaKey("raft_log:00000001"));
    try testing.expect(!isRaftInternalMetaKey("security_version"));
    try testing.expect(!isRaftInternalMetaKey("raft_acl_member:acme"));

    var rng = io_mod.Rng.init(222);
    var clock = io_mod.SimClock.init(1_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "raft_log_suffix_test", .{});
    defer lsm.close();

    var log = try RaftLog.open(testing.allocator, &lsm, "__raft__", true);
    defer log.deinit();

    _ = try log.appendEntry(1, .command, "stale-1");
    _ = try log.appendEntry(1, .command, "stale-2");
    _ = try log.appendEntry(1, .command, "stale-3");
    _ = try log.appendEntry(1, .command, "stale-4");
    try testing.expectEqual(@as(u64, 4), log.lastIndex());

    // Snapshot at index 3, term 2 conflicts with entry 3 (term 1) -> must discard entry 4 too!
    try log.compactUpTo(3, 2);
    try testing.expectEqual(@as(u64, 3), log.snapshotIndex());
    try testing.expectEqual(@as(u64, 2), log.snapshotTerm());
    try testing.expectEqual(@as(u64, 3), log.lastIndex());
    try testing.expectEqual(@as(u64, 2), log.lastTerm());
    try testing.expectEqual(@as(?LogEntry, null), log.getEntry(4));

    try log.reload();
    try testing.expectEqual(@as(u64, 3), log.lastIndex());
    try testing.expectEqual(@as(?LogEntry, null), log.getEntry(4));
}
