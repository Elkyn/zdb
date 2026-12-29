const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");

const IndexKind = model.IndexKind;
const IndexField = model.IndexField;
const SortDirection = model.SortDirection;

pub const default_max_scan_records: usize = 1_000;
pub const default_max_count_scan_records: u32 = 100_000;
pub const default_max_rls_filtered_per_branch: usize = 4_096;
pub const default_max_count_rls_filtered_per_branch: usize = 32_768;
pub const default_max_results: usize = 1_000;
pub const default_max_partitions: usize = 1;
pub const default_max_or_branches: usize = 32;

pub const CostBudget = struct {
    max_scan_records: usize = default_max_scan_records,
    max_count_scan_records: u32 = default_max_count_scan_records,
    max_rls_filtered_per_branch: usize = default_max_rls_filtered_per_branch,
    max_count_rls_filtered_per_branch: usize = default_max_count_rls_filtered_per_branch,
    max_results: usize = default_max_results,
    max_partitions: usize = default_max_partitions,
    max_or_branches: usize = default_max_or_branches,
    /// When 0 (default), any query with secondary filters or non-path `order_by`
    /// fails fast with `INDEX_REQUIRED` if no compatible `READY` index exists.
    unindexed_scan_threshold: usize = 0,
};

pub const QueryBudget = CostBudget;

pub const SuggestedIndex = struct {
    name: []const u8,
    collection_pattern: []const u8,
    kind: IndexKind,
    fields: []const IndexField,
    vector_dims: u32 = 0,
    vector_metric: model.VectorMetric = .cosine,

    pub fn kindStr(self: SuggestedIndex) []const u8 {
        return switch (self.kind) {
            .scalar => "scalar",
            .composite => "composite",
            .array_contains => "array_contains",
            .fulltext => "fulltext",
            .vector => "vector",
        };
    }

    pub fn deinit(self: SuggestedIndex, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }

    pub fn clone(self: SuggestedIndex, allocator: Allocator) Allocator.Error!SuggestedIndex {
        const name = try allocator.dupe(u8, self.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, self.collection_pattern);
        errdefer allocator.free(pat);
        const fields = try allocator.alloc(IndexField, self.fields.len);
        var init_count: usize = 0;
        errdefer {
            for (fields[0..init_count]) |f| allocator.free(f.name);
            allocator.free(fields);
        }
        for (self.fields, 0..) |f, i| {
            fields[i] = .{
                .name = try allocator.dupe(u8, f.name),
                .direction = f.direction,
            };
            init_count += 1;
        }
        return .{
            .name = name,
            .collection_pattern = pat,
            .kind = self.kind,
            .fields = fields,
            .vector_dims = self.vector_dims,
            .vector_metric = self.vector_metric,
        };
    }
};
