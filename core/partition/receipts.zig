const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const journal_mod = @import("change_journal.zig");

const MutationReceipt = model.MutationReceipt;
const storage_codec = codec.storage_codec;
const WriteBatch = storage.WriteBatch;
const LsmEngine = storage.LsmEngine;

pub const ReceiptCheck = union(enum) {
    hit: MutationReceipt,
    miss: void,
    expired: void,

    pub fn deinit(self: ReceiptCheck, allocator: Allocator) void {
        switch (self) {
            .hit => |r| r.deinit(allocator),
            .miss, .expired => {},
        }
    }
};

/// Reads and writes idempotency receipts (`0x04 | partition_id | client_id | mutation_id -> MutationReceipt`)
/// and checks `gc_floor_revision` (`0x05`) to prevent silent duplicate application or resurrection.
pub const Receipts = struct {
    pub fn lookup(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        snapshot_seq: ?u64,
    ) anyerror!?MutationReceipt {
        const key = try storage_codec.encodeReceiptKey(allocator, partition_id, client_id, mutation_id);
        defer allocator.free(key);
        const raw = (try lsm.getWithAllocator(allocator, key, snapshot_seq)) orelse return null;
        defer allocator.free(raw);
        return try storage_codec.decodeReceiptValue(allocator, raw);
    }

    pub fn checkIdempotencyOrExpired(
        allocator: Allocator,
        lsm: *const LsmEngine,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        base_revision: u64,
        snapshot_seq: ?u64,
    ) anyerror!ReceiptCheck {
        if (try lookup(allocator, lsm, partition_id, client_id, mutation_id, snapshot_seq)) |receipt| {
            return .{ .hit = receipt };
        }
        if (base_revision != 0) {
            const gc_floor = try journal_mod.ChangeJournal.readGcFloor(allocator, lsm, partition_id, snapshot_seq);
            if (base_revision < gc_floor) {
                return .expired;
            }
        }
        return .miss;
    }

    pub fn putToBatch(
        allocator: Allocator,
        batch: *WriteBatch,
        partition_id: []const u8,
        client_id: []const u8,
        mutation_id: []const u8,
        receipt: MutationReceipt,
    ) Allocator.Error!void {
        const key = try storage_codec.encodeReceiptKey(allocator, partition_id, client_id, mutation_id);
        defer allocator.free(key);
        const val = try storage_codec.encodeReceiptValue(allocator, receipt);
        defer allocator.free(val);
        try batch.put(key, val);
    }
};
