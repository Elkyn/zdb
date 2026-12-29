const std = @import("std");
const Allocator = std.mem.Allocator;
const Path = @import("path.zig").Path;
const Value = @import("value.zig").Value;
const ErrorCode = @import("record.zig").ErrorCode;

pub const max_client_id_bytes: usize = 64;
pub const max_mutation_id_bytes: usize = 64;

pub const MutationOp = enum(u8) {
    set = 0,
    patch = 1,
    increment = 2,
    compare_and_set = 3,
    delete = 4,
    tx = 5,
};

pub const ReadSetEntry = struct {
    path: Path,
    expected_revision: u64,
    expected_generation: u64,
};

pub const RangeReadEntry = struct {
    index_id: u32,
    start_key: []const u8,
    end_key: []const u8,
    snapshot_revision: u64,
};

pub const TxSubOp = struct {
    op: MutationOp, // must not be .tx
    path: Path,
    record_generation: ?u64 = null,
    payload: Value = .absent,
    cas_expected_revision: u64 = 0,
    cas_expected_generation: u64 = 0,
};

pub const TxPayload = struct {
    partition_id: []const u8,
    read_set: []const ReadSetEntry = &.{},
    range_reads: []const RangeReadEntry = &.{},
    ops: []const TxSubOp,
};

pub const MutationEnvelope = struct {
    client_id: []const u8,
    mutation_id: []const u8,
    base_revision: u64 = 0,
    record_generation: ?u64 = null,
    op: MutationOp,
    path: Path,
    payload: Value = .absent,
    cas_expected_revision: u64 = 0,
    cas_expected_generation: u64 = 0,
    tx: ?TxPayload = null,

    pub fn validateEnvelope(self: MutationEnvelope) error{InvalidArgument}!void {
        if (self.client_id.len == 0 or self.client_id.len > max_client_id_bytes) return error.InvalidArgument;
        if (self.mutation_id.len == 0 or self.mutation_id.len > max_mutation_id_bytes) return error.InvalidArgument;
        if (self.op == .tx) {
            const t = self.tx orelse return error.InvalidArgument;
            if (t.partition_id.len == 0) return error.InvalidArgument;
            if (t.ops.len == 0) return error.InvalidArgument;
            for (t.ops) |sub| {
                if (sub.op == .tx) return error.InvalidArgument;
            }
        }
    }
};

pub const MutationReceipt = struct {
    revision: u64,
    generation: u64,
    status: ErrorCode,
    result: Value = .absent,
    request_hash: ?[32]u8 = null,

    pub fn clone(self: MutationReceipt, allocator: Allocator) Allocator.Error!MutationReceipt {
        return .{
            .revision = self.revision,
            .generation = self.generation,
            .status = self.status,
            .result = try self.result.clone(allocator),
            .request_hash = self.request_hash,
        };
    }

    pub fn deinit(self: MutationReceipt, allocator: Allocator) void {
        self.result.deinit(allocator);
    }
};

pub const ChangeOp = enum(u8) {
    insert = 0,
    update = 1,
    delete = 2,
    view_exit = 3,
    view_invalidate = 4,
};

pub const ChangeEvent = struct {
    partition_id: []const u8,
    revision: u64,
    ordinal: u32,
    tx_id: u64,
    mutation_id: []const u8,
    record_path: Path,
    op: ChangeOp,
    changed_fields: []const []const u8,
    before_indexed_fields: Value,
    after_or_delta: Value,

    pub fn clone(self: ChangeEvent, allocator: Allocator) Allocator.Error!ChangeEvent {
        const pid = try allocator.dupe(u8, self.partition_id);
        errdefer allocator.free(pid);
        const mid = try allocator.dupe(u8, self.mutation_id);
        errdefer allocator.free(mid);
        const rpath = try self.record_path.clone(allocator);
        errdefer rpath.deinit(allocator);

        const cf = try allocator.alloc([]const u8, self.changed_fields.len);
        var cf_init: usize = 0;
        errdefer {
            for (cf[0..cf_init]) |s| allocator.free(s);
            allocator.free(cf);
        }
        for (self.changed_fields, 0..) |s, i| {
            cf[i] = try allocator.dupe(u8, s);
            cf_init += 1;
        }

        const before = try self.before_indexed_fields.clone(allocator);
        errdefer before.deinit(allocator);
        const after = try self.after_or_delta.clone(allocator);

        return .{
            .partition_id = pid,
            .revision = self.revision,
            .ordinal = self.ordinal,
            .tx_id = self.tx_id,
            .mutation_id = mid,
            .record_path = rpath,
            .op = self.op,
            .changed_fields = cf,
            .before_indexed_fields = before,
            .after_or_delta = after,
        };
    }

    pub fn deinit(self: ChangeEvent, allocator: Allocator) void {
        allocator.free(self.partition_id);
        allocator.free(self.mutation_id);
        self.record_path.deinit(allocator);
        for (self.changed_fields) |s| allocator.free(s);
        allocator.free(self.changed_fields);
        self.before_indexed_fields.deinit(allocator);
        self.after_or_delta.deinit(allocator);
    }
};

test "MutationEnvelope validation" {
    const testing = std.testing;
    const env = MutationEnvelope{
        .client_id = "client-1",
        .mutation_id = "mut-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = .{ .int64 = 1 },
    };
    try env.validateEnvelope();

    const bad_env = MutationEnvelope{
        .client_id = "",
        .mutation_id = "mut-1",
        .op = .set,
        .path = Path.root,
    };
    try testing.expectError(error.InvalidArgument, bad_env.validateEnvelope());

    const empty_tx = MutationEnvelope{
        .client_id = "client-1",
        .mutation_id = "tx-empty",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{},
        },
    };
    try testing.expectError(error.InvalidArgument, empty_tx.validateEnvelope());
}
