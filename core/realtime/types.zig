const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");

const ErrorCode = model.ErrorCode;
const SubscribeResyncReason = codec.wire_codec.SubscribeResyncReason;

pub const SubscriptionKind = enum(u8) {
    exact_path = 0,
    direct_collection = 1,
};

pub const ResyncSignal = struct {
    code: ErrorCode,
    reason: SubscribeResyncReason,
    message: []const u8,
};

pub const max_replay_events: usize = 2048;
pub const max_replay_bytes: usize = 4 * 1024 * 1024;
pub const max_replay_scanned_keys: usize = 8192;
pub const max_snapshot_scanned_keys: usize = 4096;
pub const max_snapshot_records: usize = 1024;
pub const max_snapshot_bytes: usize = 4 * 1024 * 1024;
