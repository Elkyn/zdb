const std = @import("std");
const Allocator = std.mem.Allocator;

pub const PlanKind = enum(u8) {
    primary_scan = 0,
    index_scan = 1,
    multi_range_index_scan = 2,
    array_index_scan = 3,
    short_circuit_denied = 4,
    fulltext_index_scan = 5,
    vector_index_scan = 6,
    hybrid_rrf_scan = 7,
    aggregate_scan = 8,
    geo_index_scan = 9,
    collection_group_scan = 10,
};

pub const ExplainReport = struct {
    plan_kind: PlanKind,
    index_id: ?u32 = null,
    index_name: ?[]const u8 = null,
    records_scanned: usize = 0,
    results_returned: usize = 0,
    rls_filtered: usize = 0,
    elapsed_us: u64 = 0,
    estimated_cost: usize = 0,
    unindexed_scan_warning: bool = false,

    pub fn deinit(self: ExplainReport, allocator: Allocator) void {
        if (self.index_name) |n| allocator.free(n);
    }

    pub fn clone(self: ExplainReport, allocator: Allocator) Allocator.Error!ExplainReport {
        const name_dup = if (self.index_name) |n| try allocator.dupe(u8, n) else null;
        return .{
            .plan_kind = self.plan_kind,
            .index_id = self.index_id,
            .index_name = name_dup,
            .records_scanned = self.records_scanned,
            .results_returned = self.results_returned,
            .rls_filtered = self.rls_filtered,
            .elapsed_us = self.elapsed_us,
            .estimated_cost = self.estimated_cost,
            .unindexed_scan_warning = self.unindexed_scan_warning,
        };
    }
};
