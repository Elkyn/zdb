const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const query = @import("../query/mod.zig");
const partition = @import("../partition/mod.zig");

const Path = model.Path;
const Value = model.Value;
const ChangeEvent = model.ChangeEvent;
const QueryFilter = query.QueryFilter;
const FilterOp = query.FilterOp;
const storage_codec = codec.storage_codec;

pub const SubscriptionClass = enum(u8) {
    class_a = 0,
    class_b = 1,
    class_c = 2,
};

pub const SubscriptionSpec = struct {
    sub_id: u64,
    class: SubscriptionClass,
    partition_id: []const u8,
    collection_prefix: Path,
    exact_path: ?Path = null,
    is_wide_wildcard: bool = false,
    filters: []const QueryFilter = &.{},
};

const IndexedPredBinding = struct {
    col_key: []u8,
    field_name: []u8,
    pred_key: []u8,
};

const SubEntry = struct {
    sub_id: u64,
    class: SubscriptionClass,
    partition_id: []u8,
    collection_prefix: Path,
    exact_path: ?Path,
    is_wide_wildcard: bool,
    in_collection_bucket: bool,
    col_key: []u8,
    pred_bindings: []IndexedPredBinding,

    fn deinit(self: *SubEntry, allocator: Allocator) void {
        allocator.free(self.partition_id);
        self.collection_prefix.deinit(allocator);
        if (self.exact_path) |ep| ep.deinit(allocator);
        allocator.free(self.col_key);
        for (self.pred_bindings) |pb| {
            allocator.free(pb.col_key);
            allocator.free(pb.field_name);
            allocator.free(pb.pred_key);
        }
        allocator.free(self.pred_bindings);
    }
};

/// Inverted candidate subscription index mapping
/// `(partition_id, collection_prefix, field_predicates)` -> candidate subscription IDs.
/// Ensures writes only evaluate relevant subscriptions and tracks `subscription_candidates_per_write`
/// and `subscription_fanout`.
pub const SubscriptionIndex = struct {
    allocator: Allocator,
    entries: std.AutoHashMapUnmanaged(u64, *SubEntry) = .empty,

    // Exact path index (Class A exact_path)
    by_exact_path: std.StringHashMapUnmanaged(std.ArrayList(u64)) = .empty,

    // Collection-level index (Class A direct_collection, Class B without eq/in predicates, Class C collection)
    by_collection: std.StringHashMapUnmanaged(std.ArrayList(u64)) = .empty,

    // Ancestor wildcard index (Class C wide wildcards / shallow=false subtree watches)
    by_wildcard_prefix: std.StringHashMapUnmanaged(std.ArrayList(u64)) = .empty,

    // Field-predicate inverted index: `partition_id \x00 collection_prefix \x00 field_name \x00 enc_val` -> []sub_id
    by_field_predicate: std.StringHashMapUnmanaged(std.ArrayList(u64)) = .empty,

    // Watched field names per collection key for fast event extraction
    watched_fields_by_col: std.StringHashMapUnmanaged(std.ArrayList(WatchedFieldCount)) = .empty,

    // Metrics
    total_writes_evaluated: u64 = 0,
    total_candidates_evaluated: u64 = 0,
    total_fanout_deliveries: u64 = 0,

    const WatchedFieldCount = struct {
        field_name: []u8,
        ref_count: usize,
    };

    pub fn init(allocator: Allocator) SubscriptionIndex {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *SubscriptionIndex) void {
        var eit = self.entries.valueIterator();
        while (eit.next()) |ep| {
            ep.*.deinit(self.allocator);
            self.allocator.destroy(ep.*);
        }
        self.entries.deinit(self.allocator);

        deinitBucketMap(self.allocator, &self.by_exact_path);
        deinitBucketMap(self.allocator, &self.by_collection);
        deinitBucketMap(self.allocator, &self.by_wildcard_prefix);
        deinitBucketMap(self.allocator, &self.by_field_predicate);

        var wfit = self.watched_fields_by_col.iterator();
        while (wfit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            for (e.value_ptr.items) |wf| self.allocator.free(wf.field_name);
            e.value_ptr.deinit(self.allocator);
        }
        self.watched_fields_by_col.deinit(self.allocator);
    }

    pub fn subscriptionCount(self: *const SubscriptionIndex) usize {
        return self.entries.count();
    }

    pub fn subscriptionCandidatesPerWrite(self: *const SubscriptionIndex) f64 {
        if (self.total_writes_evaluated == 0) return 0.0;
        return @as(f64, @floatFromInt(self.total_candidates_evaluated)) /
            @as(f64, @floatFromInt(self.total_writes_evaluated));
    }

    pub fn subscriptionFanout(self: *const SubscriptionIndex) f64 {
        if (self.total_writes_evaluated == 0) return 0.0;
        return @as(f64, @floatFromInt(self.total_fanout_deliveries)) /
            @as(f64, @floatFromInt(self.total_writes_evaluated));
    }

    pub fn recordFanout(self: *SubscriptionIndex, delivered_count: usize) void {
        self.total_fanout_deliveries += @intCast(delivered_count);
    }

    pub fn registerSubscription(self: *SubscriptionIndex, spec: SubscriptionSpec) anyerror!void {
        if (self.entries.contains(spec.sub_id)) {
            _ = self.unregisterSubscription(spec.sub_id);
        }

        const pid_dup = try self.allocator.dupe(u8, spec.partition_id);
        errdefer self.allocator.free(pid_dup);
        const col_dup = try spec.collection_prefix.clone(self.allocator);
        errdefer col_dup.deinit(self.allocator);
        const exact_dup = if (spec.exact_path) |ep| try ep.clone(self.allocator) else null;
        errdefer if (exact_dup) |ep| ep.deinit(self.allocator);

        const col_key = try buildCollectionKey(self.allocator, spec.partition_id, spec.collection_prefix.bytes);
        errdefer self.allocator.free(col_key);

        var pred_bindings: std.ArrayList(IndexedPredBinding) = .empty;
        errdefer {
            for (pred_bindings.items) |pb| {
                self.allocator.free(pb.col_key);
                self.allocator.free(pb.field_name);
                self.allocator.free(pb.pred_key);
            }
            pred_bindings.deinit(self.allocator);
        }

        // Extract selective equality / in / array_contains predicates for the inverted field index
        var has_selective_pred = false;
        if (spec.exact_path == null and !spec.is_wide_wildcard) {
            for (spec.filters) |f| {
                if (std.mem.eql(u8, f.field, "__path__")) continue;
                switch (f.op) {
                    .eq, .array_contains => {
                        if (f.value != .absent) {
                            const pkey = try buildPredicateKey(self.allocator, col_key, f.field, f.value);
                            errdefer self.allocator.free(pkey);
                            try pred_bindings.append(self.allocator, .{
                                .col_key = try self.allocator.dupe(u8, col_key),
                                .field_name = try self.allocator.dupe(u8, f.field),
                                .pred_key = pkey,
                            });
                            has_selective_pred = true;
                        }
                    },
                    .in, .array_contains_any => {
                        if (f.value == .array and f.value.array.len > 0 and f.value.array.len <= 32) {
                            for (f.value.array) |cand| {
                                if (cand == .absent) continue;
                                const pkey = try buildPredicateKey(self.allocator, col_key, f.field, cand);
                                errdefer self.allocator.free(pkey);
                                try pred_bindings.append(self.allocator, .{
                                    .col_key = try self.allocator.dupe(u8, col_key),
                                    .field_name = try self.allocator.dupe(u8, f.field),
                                    .pred_key = pkey,
                                });
                            }
                            has_selective_pred = true;
                        }
                    },
                    else => {},
                }
                if (has_selective_pred) break; // One selective field predicate bucket is sufficient to partition candidates
            }
        }

        const in_collection_bucket = (spec.exact_path == null and !spec.is_wide_wildcard and !has_selective_pred);

        const entry = try self.allocator.create(SubEntry);
        errdefer self.allocator.destroy(entry);

        const owned_bindings = try pred_bindings.toOwnedSlice(self.allocator);
        entry.* = .{
            .sub_id = spec.sub_id,
            .class = spec.class,
            .partition_id = pid_dup,
            .collection_prefix = col_dup,
            .exact_path = exact_dup,
            .is_wide_wildcard = spec.is_wide_wildcard,
            .in_collection_bucket = in_collection_bucket,
            .col_key = col_key,
            .pred_bindings = owned_bindings,
        };

        try self.entries.put(self.allocator, spec.sub_id, entry);
        errdefer _ = self.entries.remove(spec.sub_id);

        if (spec.exact_path) |ep| {
            try addToBucket(self.allocator, &self.by_exact_path, ep.bytes, spec.sub_id);
        } else if (spec.is_wide_wildcard) {
            try addToBucket(self.allocator, &self.by_wildcard_prefix, col_key, spec.sub_id);
        } else if (has_selective_pred) {
            for (owned_bindings) |pb| {
                try addToBucket(self.allocator, &self.by_field_predicate, pb.pred_key, spec.sub_id);
                try self.incWatchedField(pb.col_key, pb.field_name);
            }
        } else {
            try addToBucket(self.allocator, &self.by_collection, col_key, spec.sub_id);
        }
    }

    pub fn unregisterSubscription(self: *SubscriptionIndex, sub_id: u64) bool {
        const kv = self.entries.fetchRemove(sub_id) orelse return false;
        const entry = kv.value;

        if (entry.exact_path) |ep| {
            removeFromBucket(self.allocator, &self.by_exact_path, ep.bytes, sub_id);
        } else if (entry.is_wide_wildcard) {
            removeFromBucket(self.allocator, &self.by_wildcard_prefix, entry.col_key, sub_id);
        } else if (entry.in_collection_bucket) {
            removeFromBucket(self.allocator, &self.by_collection, entry.col_key, sub_id);
        } else {
            for (entry.pred_bindings) |pb| {
                removeFromBucket(self.allocator, &self.by_field_predicate, pb.pred_key, sub_id);
                self.decWatchedField(pb.col_key, pb.field_name);
            }
        }

        entry.deinit(self.allocator);
        self.allocator.destroy(entry);
        return true;
    }

    /// Looks up deduplicated candidate subscription IDs relevant to `ev`.
    /// Updates `total_writes_evaluated` and `total_candidates_evaluated`.
    pub fn lookupCandidates(self: *SubscriptionIndex, allocator: Allocator, ev: ChangeEvent) Allocator.Error![]u64 {
        self.total_writes_evaluated += 1;

        const has_collection = self.by_collection.count() > 0;
        const has_field_preds = self.watched_fields_by_col.count() > 0;
        const has_wildcards = self.by_wildcard_prefix.count() > 0;

        const exact_bucket = self.by_exact_path.get(ev.record_path.bytes);

        // Fast-path: exact-path subscribers only (no dedup hashmap or ancestor key allocs needed)
        if (!has_collection and !has_field_preds and !has_wildcards) {
            if (exact_bucket) |bucket| {
                const dup = try allocator.dupe(u64, bucket.items);
                self.total_candidates_evaluated += @intCast(dup.len);
                return dup;
            }
            return try allocator.alloc(u64, 0);
        }

        // Note: `registerSubscription` places every subscription into exclusively ONE of
        // {by_exact_path, by_collection, by_field_predicate, by_wildcard_prefix}.
        // Furthermore, exact_path, collection, and wildcard ancestor buckets are each
        // internally deduplicated and visited at most once per unique key, so they are
        // mutually disjoint and NEVER require a `seen` HashSet. Only `by_field_predicate`
        // can hit the same subscription across multiple predicate buckets (e.g. `in`,
        // `array_contains`, or before+after image matches), so `seen` is lazily initialized
        // ONLY when a second matching predicate bucket is encountered.
        var col_stack_buf: [512]u8 = undefined;
        var col_key_opt: ?StackKey = null;
        defer if (col_key_opt) |ck| ck.deinit(self.allocator);

        var col_bucket: ?std.ArrayList(u64) = null;
        var wfields_opt: ?std.ArrayList(WatchedFieldCount) = null;

        if (has_collection or has_field_preds) {
            if (ev.record_path.parent()) |parent| {
                const ck = try buildCollectionKeyStack(self.allocator, &col_stack_buf, ev.partition_id, parent.bytes);
                col_key_opt = ck;
                if (has_collection) {
                    col_bucket = self.by_collection.get(ck.slice);
                }
                if (has_field_preds) {
                    wfields_opt = self.watched_fields_by_col.get(ck.slice);
                }
            }
        }

        // Fast-path when neither field predicates nor wildcards contribute for this event:
        // exact_bucket and col_bucket are disjoint, so a single exact-sized allocation suffices.
        if (wfields_opt == null and !has_wildcards) {
            const exact_len: usize = if (exact_bucket) |b| b.items.len else 0;
            const col_len: usize = if (col_bucket) |b| b.items.len else 0;
            const total = exact_len + col_len;
            if (total == 0) return try allocator.alloc(u64, 0);
            const out_slice = try allocator.alloc(u64, total);
            if (exact_bucket) |b| {
                @memcpy(out_slice[0..exact_len], b.items);
            }
            if (col_bucket) |b| {
                @memcpy(out_slice[exact_len..][0..col_len], b.items);
            }
            self.total_candidates_evaluated += @intCast(total);
            return out_slice;
        }

        var out: std.ArrayList(u64) = .empty;
        errdefer out.deinit(allocator);

        // 1. Exact-path subscribers (unique & disjoint from all other index maps)
        if (exact_bucket) |bucket| {
            try out.appendSlice(allocator, bucket.items);
        }

        // 2. Direct collection subscribers (unique & disjoint from all other index maps)
        if (col_bucket) |bucket| {
            try out.appendSlice(allocator, bucket.items);
        }

        // 3. Field-predicate subscribers (disjoint from exact/collection/wildcard; lazy dedup
        // only when >= 2 predicate buckets match)
        if (wfields_opt) |wfields| {
            const col_key = col_key_opt.?.slice;
            var pred_dedup: PredDedupState = .{};
            defer pred_dedup.deinit(allocator);
            for (wfields.items) |wf| {
                // Check before-image values (so exiting items are notified!)
                if (ev.before_indexed_fields == .object) {
                    try self.collectFieldCandidates(
                        allocator,
                        col_key,
                        wf.field_name,
                        partition.index_manager.getFieldByName(ev.before_indexed_fields, wf.field_name),
                        &pred_dedup,
                        &out,
                    );
                }
                // Check after-image values (so entering/updating items are notified!)
                if (ev.after_or_delta == .object) {
                    try self.collectFieldCandidates(
                        allocator,
                        col_key,
                        wf.field_name,
                        partition.index_manager.getFieldByName(ev.after_or_delta, wf.field_name),
                        &pred_dedup,
                        &out,
                    );
                }
            }
        }

        // 4. Ancestor wide-wildcard subscribers (each sub registered under a single prefix;
        // ancestor walk visits strictly distinct prefixes, disjoint from all other index maps)
        if (has_wildcards) {
            var anc_stack_buf: [512]u8 = undefined;
            var cur_opt: ?Path = ev.record_path.parent();
            while (cur_opt) |anc| {
                const anc_key = try buildCollectionKeyStack(self.allocator, &anc_stack_buf, ev.partition_id, anc.bytes);
                defer anc_key.deinit(self.allocator);
                if (self.by_wildcard_prefix.get(anc_key.slice)) |bucket| {
                    try out.appendSlice(allocator, bucket.items);
                }
                cur_opt = anc.parent();
            }
        }

        self.total_candidates_evaluated += @intCast(out.items.len);
        return out.toOwnedSlice(allocator);
    }

    const PredDedupState = struct {
        first_bucket: ?[]const u64 = null,
        seen: std.AutoHashMapUnmanaged(u64, void) = .empty,

        fn deinit(self: *PredDedupState, allocator: Allocator) void {
            self.seen.deinit(allocator);
        }

        fn appendBucket(
            self: *PredDedupState,
            allocator: Allocator,
            items: []const u64,
            out: *std.ArrayList(u64),
        ) Allocator.Error!void {
            if (items.len == 0) return;
            if (self.first_bucket == null) {
                try out.appendSlice(allocator, items);
                self.first_bucket = items;
                return;
            }
            if (self.seen.count() == 0) {
                const first = self.first_bucket.?;
                try self.seen.ensureTotalCapacity(allocator, @intCast(first.len + items.len));
                for (first) |sid| {
                    self.seen.putAssumeCapacity(sid, {});
                }
            }
            try out.ensureUnusedCapacity(allocator, items.len);
            for (items) |sid| {
                const gop = try self.seen.getOrPut(allocator, sid);
                if (!gop.found_existing) {
                    out.appendAssumeCapacity(sid);
                }
            }
        }
    };

    fn collectFieldCandidates(
        self: *const SubscriptionIndex,
        allocator: Allocator,
        col_key: []const u8,
        field_name: []const u8,
        fv: Value,
        pred_dedup: *PredDedupState,
        out: *std.ArrayList(u64),
    ) Allocator.Error!void {
        if (fv == .absent) return;

        // Scalar / exact value match
        if (buildPredicateKey(self.allocator, col_key, field_name, fv)) |pkey| {
            defer self.allocator.free(pkey);
            if (self.by_field_predicate.get(pkey)) |bucket| {
                try pred_dedup.appendBucket(allocator, bucket.items, out);
            }
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {},
        }

        // Array elements for `array_contains` predicates
        if (fv == .array) {
            for (fv.array) |elem| {
                if (elem == .absent) continue;
                if (buildPredicateKey(self.allocator, col_key, field_name, elem)) |pkey| {
                    defer self.allocator.free(pkey);
                    if (self.by_field_predicate.get(pkey)) |bucket| {
                        try pred_dedup.appendBucket(allocator, bucket.items, out);
                    }
                } else |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {},
                }
            }
        }
    }

    fn incWatchedField(self: *SubscriptionIndex, col_key: []const u8, field_name: []const u8) Allocator.Error!void {
        if (self.watched_fields_by_col.getPtr(col_key)) |list| {
            for (list.items) |*wf| {
                if (std.mem.eql(u8, wf.field_name, field_name)) {
                    wf.ref_count += 1;
                    return;
                }
            }
            const fn_dup = try self.allocator.dupe(u8, field_name);
            errdefer self.allocator.free(fn_dup);
            try list.append(self.allocator, .{ .field_name = fn_dup, .ref_count = 1 });
        } else {
            const ck_dup = try self.allocator.dupe(u8, col_key);
            errdefer self.allocator.free(ck_dup);
            const fn_dup = try self.allocator.dupe(u8, field_name);
            errdefer self.allocator.free(fn_dup);
            var list: std.ArrayList(WatchedFieldCount) = .empty;
            errdefer list.deinit(self.allocator);
            try list.append(self.allocator, .{ .field_name = fn_dup, .ref_count = 1 });
            try self.watched_fields_by_col.put(self.allocator, ck_dup, list);
        }
    }

    fn decWatchedField(self: *SubscriptionIndex, col_key: []const u8, field_name: []const u8) void {
        const list = self.watched_fields_by_col.getPtr(col_key) orelse return;
        for (list.items, 0..) |*wf, i| {
            if (std.mem.eql(u8, wf.field_name, field_name)) {
                if (wf.ref_count > 1) {
                    wf.ref_count -= 1;
                } else {
                    self.allocator.free(wf.field_name);
                    _ = list.swapRemove(i);
                }
                break;
            }
        }
        if (list.items.len == 0) {
            if (self.watched_fields_by_col.fetchRemove(col_key)) |removed| {
                self.allocator.free(removed.key);
                var rlist = removed.value;
                rlist.deinit(self.allocator);
            }
        }
    }
};

const StackKey = struct {
    slice: []const u8,
    heap_owned: ?[]u8 = null,

    fn deinit(self: StackKey, allocator: Allocator) void {
        if (self.heap_owned) |h| allocator.free(h);
    }
};

fn encodeBytesIntoBuf(dst: []u8, pos: *usize, bytes: []const u8) bool {
    var rest = bytes;
    if (std.mem.findScalar(u8, rest, 0x00)) |first_zero| {
        if (pos.* + first_zero + 2 > dst.len) return false;
        if (first_zero > 0) {
            @memcpy(dst[pos.*..][0..first_zero], rest[0..first_zero]);
            pos.* += first_zero;
        }
        dst[pos.*] = 0x00;
        dst[pos.* + 1] = 0xFF;
        pos.* += 2;
        rest = rest[first_zero + 1 ..];
        while (std.mem.findScalar(u8, rest, 0x00)) |zero_idx| {
            if (pos.* + zero_idx + 2 > dst.len) return false;
            if (zero_idx > 0) {
                @memcpy(dst[pos.*..][0..zero_idx], rest[0..zero_idx]);
                pos.* += zero_idx;
            }
            dst[pos.*] = 0x00;
            dst[pos.* + 1] = 0xFF;
            pos.* += 2;
            rest = rest[zero_idx + 1 ..];
        }
        if (pos.* + rest.len + 2 > dst.len) return false;
        if (rest.len > 0) {
            @memcpy(dst[pos.*..][0..rest.len], rest);
            pos.* += rest.len;
        }
        dst[pos.*] = 0x00;
        dst[pos.* + 1] = 0x00;
        pos.* += 2;
        return true;
    } else {
        if (pos.* + rest.len + 2 > dst.len) return false;
        if (rest.len > 0) {
            @memcpy(dst[pos.*..][0..rest.len], rest);
            pos.* += rest.len;
        }
        dst[pos.*] = 0x00;
        dst[pos.* + 1] = 0x00;
        pos.* += 2;
        return true;
    }
}

fn buildCollectionKeyStack(
    allocator: Allocator,
    stack_buf: *[512]u8,
    partition_id: []const u8,
    col_path: []const u8,
) Allocator.Error!StackKey {
    var pos: usize = 0;
    if (encodeBytesIntoBuf(stack_buf, &pos, partition_id) and
        encodeBytesIntoBuf(stack_buf, &pos, col_path))
    {
        return .{ .slice = stack_buf[0..pos], .heap_owned = null };
    }
    const heap = try buildCollectionKey(allocator, partition_id, col_path);
    return .{ .slice = heap, .heap_owned = heap };
}

fn buildCollectionKey(allocator: Allocator, partition_id: []const u8, col_path: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try storage_codec.encodeBytes(&buf, allocator, partition_id);
    try storage_codec.encodeBytes(&buf, allocator, col_path);
    return buf.toOwnedSlice(allocator);
}

fn buildPredicateKey(
    allocator: Allocator,
    col_key: []const u8,
    field_name: []const u8,
    val: Value,
) storage_codec.StorageCodecError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, col_key);
    try storage_codec.encodeBytes(&buf, allocator, field_name);
    try storage_codec.encodeKeyValue(&buf, allocator, val);
    return buf.toOwnedSlice(allocator);
}

fn addToBucket(
    allocator: Allocator,
    map: *std.StringHashMapUnmanaged(std.ArrayList(u64)),
    key: []const u8,
    sub_id: u64,
) Allocator.Error!void {
    if (map.getPtr(key)) |list| {
        for (list.items) |existing| {
            if (existing == sub_id) return;
        }
        try list.append(allocator, sub_id);
    } else {
        const key_dup = try allocator.dupe(u8, key);
        errdefer allocator.free(key_dup);
        var list: std.ArrayList(u64) = .empty;
        errdefer list.deinit(allocator);
        try list.append(allocator, sub_id);
        try map.put(allocator, key_dup, list);
    }
}

fn removeFromBucket(
    allocator: Allocator,
    map: *std.StringHashMapUnmanaged(std.ArrayList(u64)),
    key: []const u8,
    sub_id: u64,
) void {
    if (map.getPtr(key)) |list| {
        for (list.items, 0..) |id, i| {
            if (id == sub_id) {
                _ = list.swapRemove(i);
                break;
            }
        }
        if (list.items.len == 0) {
            if (map.fetchRemove(key)) |removed| {
                allocator.free(removed.key);
                var rlist = removed.value;
                rlist.deinit(allocator);
            }
        }
    }
}

fn deinitBucketMap(allocator: Allocator, map: *std.StringHashMapUnmanaged(std.ArrayList(u64))) void {
    var it = map.iterator();
    while (it.next()) |e| {
        allocator.free(e.key_ptr.*);
        e.value_ptr.deinit(allocator);
    }
    map.deinit(allocator);
}

test "SubscriptionIndex routes writes only to matching candidate subscriptions and tracks metrics" {
    const testing = std.testing;
    var idx = SubscriptionIndex.init(testing.allocator);
    defer idx.deinit();

    // Sub 1: Class B on status == "open"
    try idx.registerSubscription(.{
        .sub_id = 1,
        .class = .class_b,
        .partition_id = "acme",
        .collection_prefix = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "open" } }},
    });
    // Sub 2: Class B on status == "closed"
    try idx.registerSubscription(.{
        .sub_id = 2,
        .class = .class_b,
        .partition_id = "acme",
        .collection_prefix = try Path.parse("/orgs/acme/posts"),
        .filters = &.{.{ .field = "status", .op = .eq, .value = .{ .string = "closed" } }},
    });
    // Sub 3: Class A exact path /orgs/acme/posts/p99
    try idx.registerSubscription(.{
        .sub_id = 3,
        .class = .class_a,
        .partition_id = "acme",
        .collection_prefix = try Path.parse("/orgs/acme/posts"),
        .exact_path = try Path.parse("/orgs/acme/posts/p99"),
    });
    // Sub 4: Class C wide wildcard on /orgs/acme
    try idx.registerSubscription(.{
        .sub_id = 4,
        .class = .class_c,
        .partition_id = "acme",
        .collection_prefix = try Path.parse("/orgs/acme"),
        .is_wide_wildcard = true,
    });

    const doc_open = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "open" } },
    });
    defer doc_open.deinit(testing.allocator);

    const ev1 = ChangeEvent{
        .partition_id = "acme",
        .revision = 1,
        .ordinal = 0,
        .tx_id = 1,
        .mutation_id = "m1",
        .record_path = try Path.parse("/orgs/acme/posts/p1"),
        .op = .insert,
        .changed_fields = &.{},
        .before_indexed_fields = .absent,
        .after_or_delta = doc_open,
    };

    const cands1 = try idx.lookupCandidates(testing.allocator, ev1);
    defer testing.allocator.free(cands1);
    // Should match Sub 1 (status=open) and Sub 4 (wildcard), NOT Sub 2 (status=closed) or Sub 3 (exact p99)
    try testing.expectEqual(@as(usize, 2), cands1.len);
    idx.recordFanout(2);

    // Transition open -> closed notifies BOTH Sub 1 (exit) and Sub 2 (enter) plus Sub 4 (wildcard)
    const doc_closed = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "status", .value = .{ .string = "closed" } },
    });
    defer doc_closed.deinit(testing.allocator);

    const ev2 = ChangeEvent{
        .partition_id = "acme",
        .revision = 2,
        .ordinal = 0,
        .tx_id = 2,
        .mutation_id = "m2",
        .record_path = try Path.parse("/orgs/acme/posts/p1"),
        .op = .update,
        .changed_fields = &.{},
        .before_indexed_fields = doc_open,
        .after_or_delta = doc_closed,
    };
    const cands2 = try idx.lookupCandidates(testing.allocator, ev2);
    defer testing.allocator.free(cands2);
    try testing.expectEqual(@as(usize, 3), cands2.len);
    idx.recordFanout(3);

    try testing.expectApproxEqAbs(@as(f64, 2.5), idx.subscriptionCandidatesPerWrite(), 0.001);
    try testing.expectApproxEqAbs(@as(f64, 2.5), idx.subscriptionFanout(), 0.001);

    try testing.expect(idx.unregisterSubscription(2));
    try testing.expectEqual(@as(usize, 3), idx.subscriptionCount());
}
