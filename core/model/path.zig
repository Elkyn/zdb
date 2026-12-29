const std = @import("std");
const Allocator = std.mem.Allocator;

pub const max_depth: usize = 32;
pub const max_segment_bytes: usize = 512;

pub const PathError = error{
    InvalidPath,
    OutOfMemory,
};

/// Validated canonical ZDB path.
/// Grammar:
/// - Must start with '/'
/// - No trailing '/' (except root "/")
/// - No empty segments ("//")
/// - No "." or ".." segments
/// - Valid UTF-8 without '\0'
/// - Max depth 32 segments (root "/" has depth 0)
/// - Max segment length 512 bytes
pub const Path = struct {
    bytes: []const u8,

    pub const root: Path = .{ .bytes = "/" };

    pub fn parse(raw: []const u8) PathError!Path {
        if (raw.len == 0 or raw[0] != '/') return error.InvalidPath;
        if (raw.len == 1) return .{ .bytes = raw };
        if (raw[raw.len - 1] == '/') return error.InvalidPath;
        if (!std.unicode.utf8ValidateSlice(raw)) return error.InvalidPath;

        var seg_count: usize = 0;
        var start: usize = 1;
        var i: usize = 1;
        while (i <= raw.len) : (i += 1) {
            if (i == raw.len or raw[i] == '/') {
                const seg = raw[start..i];
                if (seg.len == 0 or seg.len > max_segment_bytes) return error.InvalidPath;
                if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return error.InvalidPath;
                seg_count += 1;
                if (seg_count > max_depth) return error.InvalidPath;
                start = i + 1;
            } else if (raw[i] == 0) {
                return error.InvalidPath;
            }
        }
        return .{ .bytes = raw };
    }

    pub fn clone(self: Path, allocator: Allocator) Allocator.Error!Path {
        const dup = try allocator.dupe(u8, self.bytes);
        return .{ .bytes = dup };
    }

    pub fn deinit(self: Path, allocator: Allocator) void {
        allocator.free(self.bytes);
    }

    pub fn isRoot(self: Path) bool {
        return self.bytes.len == 1 and self.bytes[0] == '/';
    }

    pub fn eql(self: Path, other: Path) bool {
        return std.mem.eql(u8, self.bytes, other.bytes);
    }

    pub fn order(self: Path, other: Path) std.math.Order {
        return std.mem.order(u8, self.bytes, other.bytes);
    }

    pub fn depth(self: Path) usize {
        if (self.isRoot()) return 0;
        var count: usize = 0;
        var it = self.segments();
        while (it.next() != null) {
            count += 1;
        }
        return count;
    }

    pub fn segments(self: Path) SegmentIterator {
        return .{
            .bytes = self.bytes,
            .pos = if (self.isRoot()) self.bytes.len else 1,
        };
    }

    pub fn parent(self: Path) ?Path {
        if (self.isRoot()) return null;
        if (std.mem.findScalarLast(u8, self.bytes, '/')) |idx| {
            if (idx == 0) return Path.root;
            return .{ .bytes = self.bytes[0..idx] };
        }
        return null;
    }

    pub fn basename(self: Path) []const u8 {
        if (self.isRoot()) return "";
        const idx = std.mem.findScalarLast(u8, self.bytes, '/') orelse return self.bytes;
        return self.bytes[idx + 1 ..];
    }

    pub fn joinSegment(self: Path, allocator: Allocator, segment: []const u8) PathError!Path {
        if (segment.len == 0 or segment.len > max_segment_bytes) return error.InvalidPath;
        if (std.mem.findScalar(u8, segment, '/') != null) return error.InvalidPath;
        if (std.mem.findScalar(u8, segment, 0) != null) return error.InvalidPath;
        if (std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return error.InvalidPath;
        if (!std.unicode.utf8ValidateSlice(segment)) return error.InvalidPath;
        if (self.depth() + 1 > max_depth) return error.InvalidPath;

        const total_len = if (self.isRoot()) 1 + segment.len else self.bytes.len + 1 + segment.len;
        const buf = try allocator.alloc(u8, total_len);
        if (self.isRoot()) {
            buf[0] = '/';
            @memcpy(buf[1..], segment);
        } else {
            @memcpy(buf[0..self.bytes.len], self.bytes);
            buf[self.bytes.len] = '/';
            @memcpy(buf[self.bytes.len + 1 ..], segment);
        }
        return .{ .bytes = buf };
    }

    /// Segment-boundary-safe prefix check.
    /// "/orgs/acme" matches "/orgs/acme" and "/orgs/acme/posts/p1", but NOT "/orgs/acme2".
    pub fn hasPrefix(self: Path, prefix: Path) bool {
        if (prefix.isRoot()) return true;
        if (self.bytes.len < prefix.bytes.len) return false;
        if (!std.mem.startsWith(u8, self.bytes, prefix.bytes)) return false;
        return self.bytes.len == prefix.bytes.len or self.bytes[prefix.bytes.len] == '/';
    }

    /// Returns true if `self` is a direct child of `parent_path`.
    pub fn isDirectChildOf(self: Path, parent_path: Path) bool {
        const p = self.parent() orelse return false;
        return p.eql(parent_path);
    }

    /// Returns the relative subpath segments (without leading '/') if `self` is under `boundary`.
    /// Returns "" if `self.eql(boundary)`. Returns null if `self` is not under `boundary`.
    pub fn relativeSubpath(self: Path, boundary: Path) ?[]const u8 {
        if (!self.hasPrefix(boundary)) return null;
        if (self.bytes.len == boundary.bytes.len) return "";
        if (boundary.isRoot()) return self.bytes[1..];
        return self.bytes[boundary.bytes.len + 1 ..];
    }

    /// Returns prefix of `self` containing the first `n` segments.
    pub fn prefixSegments(self: Path, n: usize) Path {
        if (n == 0 or self.isRoot()) return Path.root;
        var count: usize = 0;
        var i: usize = 1;
        while (i < self.bytes.len) : (i += 1) {
            if (self.bytes[i] == '/') {
                count += 1;
                if (count == n) return .{ .bytes = self.bytes[0..i] };
            }
        }
        return self;
    }

    pub const SegmentIterator = struct {
        bytes: []const u8,
        pos: usize,

        pub fn next(self: *SegmentIterator) ?[]const u8 {
            if (self.pos >= self.bytes.len) return null;
            const start = self.pos;
            while (self.pos < self.bytes.len and self.bytes[self.pos] != '/') : (self.pos += 1) {}
            const seg = self.bytes[start..self.pos];
            if (self.pos < self.bytes.len and self.bytes[self.pos] == '/') {
                self.pos += 1;
            }
            return seg;
        }
    };
};

/// Deterministic FNV-1a 64-bit hash of UTF-8 `id` bytes modulo `num_buckets`.
/// Identical across Zig, TypeScript, Swift, and Kotlin.
pub fn fnv1a64(bytes: []const u8) u64 {
    const offset_basis: u64 = 0xcbf29ce484222325;
    const prime: u64 = 0x100000001b3;
    var h: u64 = offset_basis;
    for (bytes) |b| {
        h ^= @as(u64, b);
        h *%= prime;
    }
    return h;
}

pub fn bucket(id: []const u8, num_buckets: u32) u32 {
    if (num_buckets <= 1) return 0;
    return @intCast(fnv1a64(id) % @as(u64, num_buckets));
}

pub const PatternSegment = union(enum) {
    literal: []const u8,
    param: []const u8,
};

pub const BoundaryRule = struct {
    pattern: []const u8,
    segments: []const PatternSegment,
    /// Name of the `$var` segment that supplies the base partition_id,
    /// or literal partition_id if `partition_is_literal` is true.
    partition_source: []const u8,
    partition_is_literal: bool = false,
    /// Optional `$var` segment used for deterministic FNV-1a bucketing.
    bucket_var: ?[]const u8 = null,
    bucket_count: u32 = 0,
    literal_count: usize = 0,

    pub fn deinit(self: BoundaryRule, allocator: Allocator) void {
        allocator.free(self.pattern);
        for (self.segments) |seg| {
            switch (seg) {
                .literal => |s| allocator.free(s),
                .param => |s| allocator.free(s),
            }
        }
        allocator.free(self.segments);
        allocator.free(self.partition_source);
        if (self.bucket_var) |bv| allocator.free(bv);
    }
};

pub const ResolvedBoundary = struct {
    partition_id: []const u8,
    boundary_path: Path,
    subpath: []const u8,
    rule_pattern: []const u8,

    pub fn deinit(self: ResolvedBoundary, allocator: Allocator) void {
        allocator.free(self.partition_id);
    }
};

pub const BoundaryError = error{
    InvalidPattern,
    NoMatchingBoundary,
    OutOfMemory,
};

/// Ordered registry of RECORD boundary patterns.
/// Resolves any path via longest / most-specific pattern match.
pub const BoundaryRegistry = struct {
    allocator: Allocator,
    rules: std.ArrayList(BoundaryRule),
    /// When enabled, paths that don't match an explicit boundary rule automatically resolve
    /// using Firestore-style alternating collection/doc depth (`/col/doc`, `/a/b/col/doc`,
    /// odd depths >= 3 treated as document subpaths), partitioned by the root segment.
    auto_boundary: bool = false,

    pub fn init(allocator: Allocator) BoundaryRegistry {
        return .{
            .allocator = allocator,
            .rules = .empty,
        };
    }

    pub fn deinit(self: *BoundaryRegistry) void {
        for (self.rules.items) |r| r.deinit(self.allocator);
        self.rules.deinit(self.allocator);
    }

    pub fn addRule(
        self: *BoundaryRegistry,
        pattern: []const u8,
        partition_source: []const u8,
        partition_is_literal: bool,
        bucket_var: ?[]const u8,
        bucket_count: u32,
    ) BoundaryError!void {
        if (pattern.len < 2 or pattern[0] != '/' or pattern[pattern.len - 1] == '/') {
            return error.InvalidPattern;
        }
        if (!std.unicode.utf8ValidateSlice(pattern)) return error.InvalidPattern;

        var segs: std.ArrayList(PatternSegment) = .empty;
        errdefer {
            for (segs.items) |s| switch (s) {
                .literal => |v| self.allocator.free(v),
                .param => |v| self.allocator.free(v),
            };
            segs.deinit(self.allocator);
        }

        var literal_count: usize = 0;
        var it = std.mem.splitScalar(u8, pattern[1..], '/');
        while (it.next()) |seg| {
            if (seg.len == 0 or seg.len > max_segment_bytes) return error.InvalidPattern;
            if (seg[0] == '$') {
                if (seg.len < 2) return error.InvalidPattern;
                const name = try self.allocator.dupe(u8, seg[1..]);
                errdefer self.allocator.free(name);
                try segs.append(self.allocator, .{ .param = name });
            } else {
                literal_count += 1;
                const lit = try self.allocator.dupe(u8, seg);
                errdefer self.allocator.free(lit);
                try segs.append(self.allocator, .{ .literal = lit });
            }
        }
        if (segs.items.len == 0 or segs.items.len > max_depth) return error.InvalidPattern;

        const pat_copy = try self.allocator.dupe(u8, pattern);
        errdefer self.allocator.free(pat_copy);
        const psrc_copy = try self.allocator.dupe(u8, partition_source);
        errdefer self.allocator.free(psrc_copy);
        const bvar_copy = if (bucket_var) |bv| try self.allocator.dupe(u8, bv) else null;
        errdefer if (bvar_copy) |bv| self.allocator.free(bv);

        try self.rules.ensureUnusedCapacity(self.allocator, 1);
        const owned_segs = try segs.toOwnedSlice(self.allocator);
        self.rules.appendAssumeCapacity(.{
            .pattern = pat_copy,
            .segments = owned_segs,
            .partition_source = psrc_copy,
            .partition_is_literal = partition_is_literal,
            .bucket_var = bvar_copy,
            .bucket_count = bucket_count,
            .literal_count = literal_count,
        });
    }

    /// Idempotently registers or updates a boundary rule by `pattern`.
    pub fn addOrReplaceRule(
        self: *BoundaryRegistry,
        pattern: []const u8,
        partition_source: []const u8,
        partition_is_literal: bool,
        bucket_var: ?[]const u8,
        bucket_count: u32,
    ) BoundaryError!void {
        for (self.rules.items, 0..) |r, idx| {
            if (std.mem.eql(u8, r.pattern, pattern)) {
                const old = self.rules.orderedRemove(idx);
                old.deinit(self.allocator);
                break;
            }
        }
        try self.addRule(pattern, partition_source, partition_is_literal, bucket_var, bucket_count);
    }

    /// Creates a zero-config registry using uniform Firestore-style auto-boundaries
    /// (even depth = document record, odd depth >= 3 = field subpath, partitioned by root segment).
    /// Explicit boundary rules can be registered opt-in for custom sharding or per-tenant partitioning.
    pub fn initAuto(allocator: Allocator) BoundaryRegistry {
        var reg = BoundaryRegistry.init(allocator);
        reg.auto_boundary = true;
        return reg;
    }

    /// Creates a registry pre-populated with example `/orgs/$orgId/...` boundary patterns
    /// (used primarily by core/cluster unit tests) plus `auto_boundary` fallback.
    pub fn initDefault(allocator: Allocator, message_buckets: u32) BoundaryError!BoundaryRegistry {
        var reg = BoundaryRegistry.init(allocator);
        errdefer reg.deinit();
        reg.auto_boundary = true;
        try reg.addRule("/orgs/$orgId", "orgId", false, null, 0);
        try reg.addRule("/orgs/$orgId/users/$userId", "orgId", false, null, 0);
        try reg.addRule("/orgs/$orgId/posts/$postId", "orgId", false, null, 0);
        try reg.addRule("/orgs/$orgId/messages/$messageId", "orgId", false, "messageId", message_buckets);
        return reg;
    }

    /// Resolves `path` to its owning RECORD boundary and `partition_id`.
    /// Caller owns `ResolvedBoundary.partition_id` (freed via `ResolvedBoundary.deinit`).
    pub fn resolve(self: *const BoundaryRegistry, allocator: Allocator, path: Path) BoundaryError!ResolvedBoundary {
        var path_segs: [max_depth][]const u8 = undefined;
        var path_seg_len: usize = 0;
        var it = path.segments();
        while (it.next()) |s| {
            if (path_seg_len >= max_depth) return error.NoMatchingBoundary;
            path_segs[path_seg_len] = s;
            path_seg_len += 1;
        }

        var best_idx: ?usize = null;
        for (self.rules.items, 0..) |rule, idx| {
            if (path_seg_len < rule.segments.len) continue;
            var matched = true;
            for (rule.segments, 0..) |rseg, i| {
                switch (rseg) {
                    .literal => |lit| {
                        if (!std.mem.eql(u8, path_segs[i], lit)) {
                            matched = false;
                            break;
                        }
                    },
                    .param => {},
                }
            }
            if (!matched) continue;
            if (best_idx) |bi| {
                const best = self.rules.items[bi];
                if (rule.segments.len > best.segments.len or
                    (rule.segments.len == best.segments.len and rule.literal_count > best.literal_count))
                {
                    best_idx = idx;
                }
            } else {
                best_idx = idx;
            }
        }

        const rule = if (best_idx) |bi| self.rules.items[bi] else {
            if (self.auto_boundary and path_seg_len >= 2) {
                const doc_depth: usize = if ((path_seg_len & 1) == 0) path_seg_len else path_seg_len - 1;
                const partition_id = try allocator.dupe(u8, path_segs[0]);
                const boundary_path = path.prefixSegments(doc_depth);
                const subpath = path.relativeSubpath(boundary_path) orelse "";
                return .{
                    .partition_id = partition_id,
                    .boundary_path = boundary_path,
                    .subpath = subpath,
                    .rule_pattern = "/auto",
                };
            }
            return error.NoMatchingBoundary;
        };

        var base_partition: ?[]const u8 = if (rule.partition_is_literal) rule.partition_source else null;
        var bucket_val: ?[]const u8 = null;

        for (rule.segments, 0..) |rseg, i| {
            switch (rseg) {
                .param => |pname| {
                    if (!rule.partition_is_literal and std.mem.eql(u8, pname, rule.partition_source)) {
                        base_partition = path_segs[i];
                    }
                    if (rule.bucket_var) |bv| {
                        if (std.mem.eql(u8, pname, bv)) {
                            bucket_val = path_segs[i];
                        }
                    }
                },
                .literal => {},
            }
        }

        const part_base = base_partition orelse return error.NoMatchingBoundary;
        const partition_id = if (rule.bucket_var != null and rule.bucket_count > 1) blk: {
            const bval = bucket_val orelse return error.NoMatchingBoundary;
            const b = bucket(bval, rule.bucket_count);
            break :blk try std.fmt.allocPrint(allocator, "{s}#b{d}", .{ part_base, b });
        } else try allocator.dupe(u8, part_base);

        const boundary_path = path.prefixSegments(rule.segments.len);
        const subpath = path.relativeSubpath(boundary_path) orelse "";

        return .{
            .partition_id = partition_id,
            .boundary_path = boundary_path,
            .subpath = subpath,
            .rule_pattern = rule.pattern,
        };
    }

    /// Resolves the `partition_id` for a collection/subscription target path.
    /// Priority:
    /// 1. Explicit boundary rule whose collection prefix matches `target_path`
    ///    (e.g. rule `/workspaces/$wsId/tasks/$taskId` for collection `/workspaces/ws1/tasks` -> `"ws1"`).
    /// 2. Explicit boundary rule matching `target_path` directly (e.g. `/orgs/$orgId` for `/orgs/acme`).
    /// 3. Zero-config `auto_boundary` fallback (`segs[0]`) when enabled and `target_path` is non-root.
    pub fn resolveCollectionPartition(self: *const BoundaryRegistry, allocator: Allocator, target_path: Path) BoundaryError![]u8 {
        var segs: [max_depth][]const u8 = undefined;
        var seg_len: usize = 0;
        var it = target_path.segments();
        while (it.next()) |s| {
            if (seg_len >= max_depth) return error.NoMatchingBoundary;
            segs[seg_len] = s;
            seg_len += 1;
        }
        if (seg_len == 0) return error.NoMatchingBoundary;

        // 1. Explicit rule whose parent collection prefix matches `target_path`
        //    (pick the most specific matching rule by literal_count, matching `resolve()`).
        var best_rule_idx: ?usize = null;
        for (self.rules.items, 0..) |rule, idx| {
            if (rule.segments.len != seg_len + 1) continue;
            var matched = true;
            for (rule.segments[0..seg_len], 0..) |rseg, i| {
                switch (rseg) {
                    .literal => |lit| {
                        if (!std.mem.eql(u8, lit, segs[i])) {
                            matched = false;
                            break;
                        }
                    },
                    .param => {},
                }
            }
            if (!matched) continue;
            if (best_rule_idx) |bi| {
                if (rule.literal_count > self.rules.items[bi].literal_count) {
                    best_rule_idx = idx;
                }
            } else {
                best_rule_idx = idx;
            }
        }
        if (best_rule_idx) |bi| {
            const rule = self.rules.items[bi];
            if (rule.partition_is_literal) return allocator.dupe(u8, rule.partition_source);
            for (rule.segments[0..seg_len], 0..) |rseg, i| {
                switch (rseg) {
                    .param => |pname| {
                        if (std.mem.eql(u8, pname, rule.partition_source)) {
                            return allocator.dupe(u8, segs[i]);
                        }
                    },
                    .literal => {},
                }
            }
        }

        // 2. Explicit rule matching `target_path` directly (without auto_boundary fallback)
        var saved = self.*;
        saved.auto_boundary = false;
        if (saved.resolve(allocator, target_path)) |res| {
            defer res.deinit(allocator);
            return allocator.dupe(u8, res.partition_id);
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NoMatchingBoundary => {},
            else => return err,
        }

        // 3. Zero-config auto-boundary fallback
        if (self.auto_boundary) {
            return allocator.dupe(u8, segs[0]);
        }
        return error.NoMatchingBoundary;
    }

    /// Matches a path pattern against a path for exact depth (useful for schemas / RLS).
    pub fn matchPatternExact(pattern: []const u8, path: Path) bool {
        if (pattern.len == 0 or pattern[0] != '/') return false;
        if (pattern.len == 1) return path.isRoot();
        var pat_it = std.mem.splitScalar(u8, pattern[1..], '/');
        var path_it = path.segments();
        while (true) {
            const p_seg = pat_it.next();
            const v_seg = path_it.next();
            if (p_seg == null and v_seg == null) return true;
            if (p_seg == null or v_seg == null) return false;
            const ps = p_seg.?;
            const vs = v_seg.?;
            if (ps.len > 0 and ps[0] == '$') continue;
            if (std.mem.eql(u8, ps, "*")) continue;
            if (!std.mem.eql(u8, ps, vs)) return false;
        }
    }

    /// Matches an index `collection_pattern` against a concrete `record_path`.
    /// Accepts BOTH full record patterns (even segments, e.g. `"/soak/$id"`, `"/orgs/$orgId/posts/$postId"`)
    /// AND collection patterns (odd segments, e.g. `"/soak"`, `"/orgs/$orgId/posts"`), matching the
    /// QueryPlanner's collection-prefix semantics so indexes created with collection paths always stay
    /// populated on writes, backfills, online index builds, fulltext, and global indexes.
    pub fn matchCollectionOrRecordPattern(pattern: []const u8, record_path: Path) bool {
        if (pattern.len == 0 or pattern[0] != '/') return false;
        if (pattern.len == 1) return record_path.isRoot();
        var pat_it = std.mem.splitScalar(u8, pattern[1..], '/');
        var path_it = record_path.segments();
        var pat_segs: usize = 0;
        while (true) {
            const p_seg = pat_it.next();
            const v_seg = path_it.next();
            if (p_seg == null and v_seg == null) return true;
            if (p_seg == null) {
                // Collection pattern (odd segments) + exactly 1 trailing record ID segment
                return (pat_segs % 2 == 1) and (v_seg != null) and (path_it.next() == null);
            }
            if (v_seg == null) return false;
            pat_segs += 1;
            const ps = p_seg.?;
            const vs = v_seg.?;
            if (ps.len > 0 and ps[0] == '$') continue;
            if (std.mem.eql(u8, ps, "*")) continue;
            if (!std.mem.eql(u8, ps, vs)) return false;
        }
    }

    /// Validates a single collection segment ID for `collectionGroup(collection_id)`.
    pub fn isValidCollectionGroupId(cid: []const u8) bool {
        if (cid.len == 0 or cid.len > max_segment_bytes) return false;
        if (!std.unicode.utf8ValidateSlice(cid)) return false;
        if (std.mem.eql(u8, cid, ".") or std.mem.eql(u8, cid, "..") or std.mem.eql(u8, cid, "*") or std.mem.eql(u8, cid, "**")) return false;
        if (cid[0] == '$') return false;
        for (cid) |c| {
            if (c == '/' or c == 0) return false;
        }
        return true;
    }

    /// Extracts `collection_id` from a canonical collection-group index pattern:
    /// `"**/{collection_id}"` or `"**/{collection_id}/$docId"`.
    /// Returns `null` if `pattern` is not a valid collection-group pattern.
    pub fn extractCollectionGroupId(pattern: []const u8) ?[]const u8 {
        if (!std.mem.startsWith(u8, pattern, "**/")) return null;
        const rest = pattern[3..];
        if (rest.len == 0) return null;
        if (std.mem.findScalar(u8, rest, '/')) |slash_idx| {
            const cid = rest[0..slash_idx];
            const tail = rest[slash_idx + 1 ..];
            if (tail.len == 0 or std.mem.findScalar(u8, tail, '/') != null) return null;
            if (!isValidCollectionGroupId(cid)) return null;
            // Trailing segment must be a wildcard `$var` or `*`
            if (!(tail[0] == '$' and tail.len > 1) and !std.mem.eql(u8, tail, "*")) return null;
            return cid;
        } else {
            if (!isValidCollectionGroupId(rest)) return null;
            return rest;
        }
    }

    /// Matches a record path against a collection-group pattern (`**/comments` or `**/comments/$id`).
    /// Requires direct parent basename == `collection_id` and non-root parent (`depth >= 2`).
    pub fn matchCollectionGroupPattern(pattern: []const u8, record_path: Path) bool {
        const cid = extractCollectionGroupId(pattern) orelse return false;
        const parent = record_path.parent() orelse return false;
        if (parent.isRoot()) return false;
        return std.mem.eql(u8, parent.basename(), cid);
    }

    /// Checks whether `record_path` is an exact record boundary (zero-allocation check).
    pub fn isRecordBoundary(self: *const BoundaryRegistry, record_path: Path) bool {
        if (record_path.isRoot()) return false;
        const d = record_path.depth();
        if (d < 2) return false;
        for (self.rules.items) |rule| {
            if (matchPatternExact(rule.pattern, record_path)) return true;
        }
        return (d % 2) == 0;
    }
};

test "Path grammar and utilities" {
    const testing = std.testing;
    const p = try Path.parse("/orgs/acme/posts/p1/likes");
    try testing.expectEqual(@as(usize, 5), p.depth());
    try testing.expectEqualStrings("likes", p.basename());
    try testing.expectEqualStrings("/orgs/acme/posts/p1", p.parent().?.bytes);
    try testing.expect(p.hasPrefix(try Path.parse("/orgs/acme")));
    try testing.expect(!p.hasPrefix(try Path.parse("/orgs/acm")));
    try testing.expectEqualStrings("likes", p.relativeSubpath(try Path.parse("/orgs/acme/posts/p1")).?);
    try testing.expectEqualStrings("", p.relativeSubpath(p).?);
    try testing.expect(p.relativeSubpath(try Path.parse("/orgs/other")) == null);

    try testing.expect((try Path.parse("/")).isRoot());
    try testing.expectEqual(@as(usize, 0), Path.root.depth());
    try testing.expect(Path.root.parent() == null);

    try testing.expectError(error.InvalidPath, Path.parse(""));
    try testing.expectError(error.InvalidPath, Path.parse("orgs/acme"));
    try testing.expectError(error.InvalidPath, Path.parse("/orgs/acme/"));
    try testing.expectError(error.InvalidPath, Path.parse("/orgs//acme"));
    try testing.expectError(error.InvalidPath, Path.parse("/orgs/./acme"));
    try testing.expectError(error.InvalidPath, Path.parse("/orgs/../acme"));
    try testing.expectError(error.InvalidPath, Path.parse("/orgs/\x00acme"));
}

test "BoundaryRegistry longest match and FNV-1a bucketing" {
    const testing = std.testing;
    var reg = try BoundaryRegistry.initDefault(testing.allocator, 16);
    defer reg.deinit();

    const r1 = try reg.resolve(testing.allocator, try Path.parse("/orgs/acme/posts/p1/likes"));
    defer r1.deinit(testing.allocator);
    try testing.expectEqualStrings("acme", r1.partition_id);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", r1.boundary_path.bytes);
    try testing.expectEqualStrings("likes", r1.subpath);

    // Collection-pattern vs record-pattern matching for secondary indexes
    try testing.expect(BoundaryRegistry.matchCollectionOrRecordPattern("/soak", try Path.parse("/soak/d_0")));
    try testing.expect(BoundaryRegistry.matchCollectionOrRecordPattern("/soak/$id", try Path.parse("/soak/d_0")));
    try testing.expect(!BoundaryRegistry.matchCollectionOrRecordPattern("/soak", try Path.parse("/soak/d_0/sub/x")));
    try testing.expect(BoundaryRegistry.matchCollectionOrRecordPattern("/orgs/$orgId/posts", try Path.parse("/orgs/acme/posts/p1")));
    try testing.expect(BoundaryRegistry.matchCollectionOrRecordPattern("/orgs/$orgId/posts/$postId", try Path.parse("/orgs/acme/posts/p1")));
    try testing.expect(!BoundaryRegistry.matchCollectionOrRecordPattern("/orgs/$orgId/posts", try Path.parse("/orgs/acme/posts/p1/comments/c1")));
    try testing.expect(!BoundaryRegistry.matchCollectionOrRecordPattern("/soak/$id", try Path.parse("/soak/d_0/extra")));

    const r2 = try reg.resolve(testing.allocator, try Path.parse("/orgs/acme/messages/m42"));
    defer r2.deinit(testing.allocator);
    const expected_b = bucket("m42", 16);
    const expected_pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{expected_b});
    defer testing.allocator.free(expected_pid);
    try testing.expectEqualStrings(expected_pid, r2.partition_id);
    try testing.expectEqualStrings("/orgs/acme/messages/m42", r2.boundary_path.bytes);
    try testing.expectEqualStrings("", r2.subpath);

    // Known FNV-1a 64-bit vector for "foobar": 0x85944171f73967e8
    try testing.expectEqual(@as(u64, 0x85944171f73967e8), fnv1a64("foobar"));
}

test "BoundaryRegistry.initAuto resolves arbitrary nested collections uniformly and supports opt-in overrides" {
    const testing = std.testing;
    var reg = BoundaryRegistry.initAuto(testing.allocator);
    defer reg.deinit();

    // Even depth = document record across arbitrary collections (including under /orgs/...)
    const r_task = try reg.resolve(testing.allocator, try Path.parse("/tasks/t1"));
    defer r_task.deinit(testing.allocator);
    try testing.expectEqualStrings("tasks", r_task.partition_id);
    try testing.expectEqualStrings("/tasks/t1", r_task.boundary_path.bytes);
    try testing.expectEqualStrings("", r_task.subpath);

    const r_org_task = try reg.resolve(testing.allocator, try Path.parse("/orgs/acme/tasks/t1"));
    defer r_org_task.deinit(testing.allocator);
    try testing.expectEqualStrings("orgs", r_org_task.partition_id);
    try testing.expectEqualStrings("/orgs/acme/tasks/t1", r_org_task.boundary_path.bytes);
    try testing.expectEqualStrings("", r_org_task.subpath);

    // Odd depth >= 3 = field subpath of parent document
    const r_sub = try reg.resolve(testing.allocator, try Path.parse("/orgs/acme/tasks/t1/title"));
    defer r_sub.deinit(testing.allocator);
    try testing.expectEqualStrings("orgs", r_sub.partition_id);
    try testing.expectEqualStrings("/orgs/acme/tasks/t1", r_sub.boundary_path.bytes);
    try testing.expectEqualStrings("title", r_sub.subpath);

    // Explicit opt-in boundary overrides partition routing & bucketing cleanly
    try reg.addRule("/orgs/$orgId/messages/$messageId", "orgId", false, "messageId", 8);
    const r_msg = try reg.resolve(testing.allocator, try Path.parse("/orgs/acme/messages/m1"));
    defer r_msg.deinit(testing.allocator);
    const expected_pid = try std.fmt.allocPrint(testing.allocator, "acme#b{d}", .{bucket("m1", 8)});
    defer testing.allocator.free(expected_pid);
    try testing.expectEqualStrings(expected_pid, r_msg.partition_id);
    try testing.expectEqualStrings("/orgs/acme/messages/m1", r_msg.boundary_path.bytes);

    // Collection-group ID validation rejects ".", "..", "*", "**", "$var", empty
    try testing.expect(BoundaryRegistry.isValidCollectionGroupId("comments"));
    try testing.expect(!BoundaryRegistry.isValidCollectionGroupId(""));
    try testing.expect(!BoundaryRegistry.isValidCollectionGroupId("."));
    try testing.expect(!BoundaryRegistry.isValidCollectionGroupId(".."));
    try testing.expect(!BoundaryRegistry.isValidCollectionGroupId("*"));
    try testing.expect(!BoundaryRegistry.isValidCollectionGroupId("**"));
    try testing.expect(!BoundaryRegistry.isValidCollectionGroupId("$id"));
}
