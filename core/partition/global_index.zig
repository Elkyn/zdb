const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");
const pe_mod = @import("partition_engine.zig");

const Path = model.Path;
const Value = model.Value;
const BoundaryRegistry = model.BoundaryRegistry;
const IndexField = model.IndexField;
const SortDirection = model.SortDirection;
const ChangeEvent = model.ChangeEvent;
const storage_codec = codec.storage_codec;
const ChangeJournal = journal_mod.ChangeJournal;
const PartitionEngine = pe_mod.PartitionEngine;

pub const GlobalIndexDef = struct {
    id: u32,
    name: []const u8,
    collection_pattern: []const u8,
    fields: []const IndexField,
};

pub const GlobalAggKind = enum(u8) {
    count = 0,
    sum = 1,
};

pub const GlobalAggDef = struct {
    id: u32,
    name: []const u8,
    collection_pattern: []const u8,
    kind: GlobalAggKind,
    field: ?[]const u8 = null, // required for .sum
    group_by_field: ?[]const u8 = null,
};

pub const GlobalAggValue = struct {
    count: i64 = 0,
    sum_int: i64 = 0,
    sum_float: f64 = 0.0,
    has_float: bool = false,

    pub fn asFloat(self: GlobalAggValue) f64 {
        return @as(f64, @floatFromInt(self.sum_int)) + self.sum_float;
    }
};

pub const GlobalInvalidationEvent = struct {
    kind: enum { index, aggregation },
    target_id: u32,
    partition_id: []const u8,
    revision: u64,
    record_path: Path,
};

pub const GlobalInvalidationHook = struct {
    ptr: *anyopaque,
    onInvalidate: *const fn (ptr: *anyopaque, ev: GlobalInvalidationEvent) void,
};

pub const GlobalIndexHit = struct {
    partition_id: []const u8,
    path: Path,
    payload: Value,

    pub fn deinit(self: GlobalIndexHit, allocator: Allocator) void {
        allocator.free(self.partition_id);
        self.path.deinit(allocator);
        self.payload.deinit(allocator);
    }
};

pub const PartitionFeedLag = struct {
    partition_id: []const u8,
    processed_revision: u64,
    latest_revision: u64,
    lag_revisions: u64,
};

pub const GlobalStepOutcome = struct {
    events_processed: usize,
    total_lag_revisions: u64,
    max_lag_revisions: u64,
    invalidations_emitted: usize,
    rebuilt_partitions: usize,
};

const OwnedGlobalIndex = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    fields: []IndexField,
    // path.bytes -> encoded sort key
    path_to_key: std.StringHashMapUnmanaged([]u8) = .empty,
    // encoded sort key -> entry
    entries: std.StringHashMapUnmanaged(Entry) = .empty,

    const Entry = struct {
        partition_id: []u8,
        path: Path,
        payload: Value,

        fn deinit(self: Entry, allocator: Allocator) void {
            allocator.free(self.partition_id);
            self.path.deinit(allocator);
            self.payload.deinit(allocator);
        }
    };

    fn fromDef(allocator: Allocator, def: GlobalIndexDef) Allocator.Error!OwnedGlobalIndex {
        const name = try allocator.dupe(u8, def.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, def.collection_pattern);
        errdefer allocator.free(pat);
        const fields = try allocator.alloc(IndexField, def.fields.len);
        var init_c: usize = 0;
        errdefer {
            for (fields[0..init_c]) |f| allocator.free(f.name);
            allocator.free(fields);
        }
        for (def.fields, 0..) |f, i| {
            fields[i] = .{
                .name = try allocator.dupe(u8, f.name),
                .direction = f.direction,
            };
            init_c += 1;
        }
        return .{
            .id = def.id,
            .name = name,
            .collection_pattern = pat,
            .fields = fields,
        };
    }

    fn deinit(self: *OwnedGlobalIndex, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);

        var pit = self.path_to_key.iterator();
        while (pit.next()) |e| {
            allocator.free(e.key_ptr.*);
            allocator.free(e.value_ptr.*);
        }
        self.path_to_key.deinit(allocator);

        var eit = self.entries.iterator();
        while (eit.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.entries.deinit(allocator);
    }

    fn removePath(self: *OwnedGlobalIndex, allocator: Allocator, path_bytes: []const u8) void {
        if (self.path_to_key.fetchRemove(path_bytes)) |kv| {
            if (self.entries.fetchRemove(kv.value)) |ekv| {
                allocator.free(ekv.key);
                ekv.value.deinit(allocator);
            }
            allocator.free(kv.key);
            allocator.free(kv.value);
        }
    }

    fn clearPartition(self: *OwnedGlobalIndex, allocator: Allocator, partition_id: []const u8) Allocator.Error!void {
        var to_remove: std.ArrayList([]u8) = .empty;
        defer {
            for (to_remove.items) |p| allocator.free(p);
            to_remove.deinit(allocator);
        }
        var eit = self.entries.valueIterator();
        while (eit.next()) |entry| {
            if (std.mem.eql(u8, entry.partition_id, partition_id)) {
                try to_remove.append(allocator, try allocator.dupe(u8, entry.path.bytes));
            }
        }
        for (to_remove.items) |p| {
            self.removePath(allocator, p);
        }
    }

    fn upsertRecord(
        self: *OwnedGlobalIndex,
        allocator: Allocator,
        partition_id: []const u8,
        path: Path,
        payload_opt: ?Value,
    ) anyerror!bool {
        const had_before = self.path_to_key.contains(path.bytes);
        self.removePath(allocator, path.bytes);

        const payload = payload_opt orelse return had_before;
        if (payload != .object) return had_before;

        const sort_key = (try encodeGlobalIndexKey(allocator, self.fields, payload, path)) orelse return had_before;
        errdefer allocator.free(sort_key);

        const pk_dup = try allocator.dupe(u8, path.bytes);
        errdefer allocator.free(pk_dup);
        const sk_dup = try allocator.dupe(u8, sort_key);
        errdefer allocator.free(sk_dup);

        const entry = Entry{
            .partition_id = try allocator.dupe(u8, partition_id),
            .path = try path.clone(allocator),
            .payload = try payload.clone(allocator),
        };
        errdefer entry.deinit(allocator);

        try self.entries.put(allocator, sort_key, entry);
        errdefer _ = self.entries.remove(sort_key);
        try self.path_to_key.put(allocator, pk_dup, sk_dup);
        return true;
    }
};

const OwnedGlobalAgg = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    kind: GlobalAggKind,
    field: ?[]u8,
    group_by_field: ?[]u8,

    // group_key -> GlobalAggValue
    totals: std.StringHashMapUnmanaged(GlobalAggValue) = .empty,
    // partition_id -> (group_key -> GlobalAggValue) for clean partition rebuild/migration
    by_partition: std.StringHashMapUnmanaged(std.StringHashMapUnmanaged(GlobalAggValue)) = .empty,

    fn fromDef(allocator: Allocator, def: GlobalAggDef) Allocator.Error!OwnedGlobalAgg {
        const name = try allocator.dupe(u8, def.name);
        errdefer allocator.free(name);
        const pat = try allocator.dupe(u8, def.collection_pattern);
        errdefer allocator.free(pat);
        const fld = if (def.field) |f| try allocator.dupe(u8, f) else null;
        errdefer if (fld) |f| allocator.free(f);
        const gb = if (def.group_by_field) |g| try allocator.dupe(u8, g) else null;
        return .{
            .id = def.id,
            .name = name,
            .collection_pattern = pat,
            .kind = def.kind,
            .field = fld,
            .group_by_field = gb,
        };
    }

    fn deinit(self: *OwnedGlobalAgg, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        if (self.field) |f| allocator.free(f);
        if (self.group_by_field) |g| allocator.free(g);

        var tit = self.totals.keyIterator();
        while (tit.next()) |k| allocator.free(k.*);
        self.totals.deinit(allocator);

        var pit = self.by_partition.iterator();
        while (pit.next()) |pe| {
            allocator.free(pe.key_ptr.*);
            var git = pe.value_ptr.keyIterator();
            while (git.next()) |gk| allocator.free(gk.*);
            pe.value_ptr.deinit(allocator);
        }
        self.by_partition.deinit(allocator);
    }

    fn clearPartition(self: *OwnedGlobalAgg, allocator: Allocator, partition_id: []const u8) void {
        if (self.by_partition.fetchRemove(partition_id)) |kv| {
            var map = kv.value;
            var git = map.iterator();
            while (git.next()) |ge| {
                if (self.totals.getPtr(ge.key_ptr.*)) |tot| {
                    tot.count -= ge.value_ptr.count;
                    tot.sum_int -= ge.value_ptr.sum_int;
                    tot.sum_float -= ge.value_ptr.sum_float;
                }
                allocator.free(ge.key_ptr.*);
            }
            map.deinit(allocator);
            allocator.free(kv.key);
        }
    }

    fn applyDelta(
        self: *OwnedGlobalAgg,
        allocator: Allocator,
        partition_id: []const u8,
        before_doc: Value,
        after_doc: Value,
    ) anyerror!bool {
        var changed = false;

        if (before_doc == .object) {
            const gk = try extractGroupKey(allocator, before_doc, self.group_by_field);
            defer allocator.free(gk);
            try self.addContribution(allocator, partition_id, gk, before_doc, -1);
            changed = true;
        }
        if (after_doc == .object) {
            const gk = try extractGroupKey(allocator, after_doc, self.group_by_field);
            defer allocator.free(gk);
            try self.addContribution(allocator, partition_id, gk, after_doc, 1);
            changed = true;
        }
        return changed;
    }

    fn addContribution(
        self: *OwnedGlobalAgg,
        allocator: Allocator,
        partition_id: []const u8,
        group_key: []const u8,
        doc: Value,
        sign: i64,
    ) Allocator.Error!void {
        var dc: i64 = 0;
        var di: i64 = 0;
        var df: f64 = 0.0;
        var is_float = false;

        switch (self.kind) {
            .count => {
                dc = sign;
            },
            .sum => {
                const fname = self.field orelse return;
                const fv = index_mod.getFieldByName(doc, fname);
                switch (fv) {
                    .int64 => |v| {
                        dc = sign;
                        di = sign * v;
                    },
                    .float64 => |v| {
                        dc = sign;
                        df = @as(f64, @floatFromInt(sign)) * v;
                        is_float = true;
                    },
                    else => return,
                }
            },
        }

        // Update global total
        if (self.totals.getPtr(group_key)) |tot| {
            tot.count += dc;
            tot.sum_int += di;
            tot.sum_float += df;
            if (is_float) tot.has_float = true;
        } else {
            const kdup = try allocator.dupe(u8, group_key);
            errdefer allocator.free(kdup);
            try self.totals.put(allocator, kdup, .{
                .count = dc,
                .sum_int = di,
                .sum_float = df,
                .has_float = is_float,
            });
        }

        // Update per-partition bucket
        const pgop = try self.by_partition.getOrPut(allocator, partition_id);
        if (!pgop.found_existing) {
            pgop.key_ptr.* = try allocator.dupe(u8, partition_id);
            pgop.value_ptr.* = .empty;
        }
        if (pgop.value_ptr.getPtr(group_key)) |ptot| {
            ptot.count += dc;
            ptot.sum_int += di;
            ptot.sum_float += df;
            if (is_float) ptot.has_float = true;
        } else {
            const gk_dup = try allocator.dupe(u8, group_key);
            errdefer allocator.free(gk_dup);
            try pgop.value_ptr.put(allocator, gk_dup, .{
                .count = dc,
                .sum_int = di,
                .sum_float = df,
                .has_float = is_float,
            });
        }
    }
};

const PartitionCursorState = struct {
    partition_id: []u8,
    processed_revision: u64 = 0,
    latest_revision: u64 = 0,

    fn deinit(self: *PartitionCursorState, allocator: Allocator) void {
        allocator.free(self.partition_id);
        allocator.destroy(self);
    }

    fn lag(self: *const PartitionCursorState) u64 {
        return if (self.latest_revision > self.processed_revision)
            self.latest_revision - self.processed_revision
        else
            0;
    }
};

pub const PartitionSource = struct {
    partition_id: []const u8,
    storage_partition_id: []const u8,
    engine: *PartitionEngine,
};

/// Asynchronous cross-partition Global Secondary Index & Incremental Global Aggregation engine.
/// - Consumes per-partition `ChangeJournal` (`0x03`) streams incrementally (with automatic MVCC snapshot
///   backfill if `CursorExpired` due to GC).
/// - Exposes per-partition and aggregate `lag_revisions`.
/// - Serves bounded sorted global index queries and incremental global `count` / `sum` aggregations.
/// - Emits Class C invalidation hooks (`GlobalInvalidationHook`) on tracked index/aggregation changes.
pub const GlobalIndexManager = struct {
    allocator: Allocator,
    indexes: std.ArrayList(OwnedGlobalIndex) = .empty,
    aggs: std.ArrayList(OwnedGlobalAgg) = .empty,
    feeds: std.StringHashMapUnmanaged(*PartitionCursorState) = .empty,
    hooks: std.ArrayList(GlobalInvalidationHook) = .empty,

    pub fn init(allocator: Allocator) GlobalIndexManager {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *GlobalIndexManager) void {
        for (self.indexes.items) |*idx| idx.deinit(self.allocator);
        self.indexes.deinit(self.allocator);

        for (self.aggs.items) |*agg| agg.deinit(self.allocator);
        self.aggs.deinit(self.allocator);

        var fit = self.feeds.valueIterator();
        while (fit.next()) |fp| fp.*.deinit(self.allocator);
        self.feeds.deinit(self.allocator);

        self.hooks.deinit(self.allocator);
    }

    pub fn addGlobalIndex(self: *GlobalIndexManager, def: GlobalIndexDef) Allocator.Error!void {
        const owned = try OwnedGlobalIndex.fromDef(self.allocator, def);
        errdefer @constCast(&owned).deinit(self.allocator);
        try self.indexes.append(self.allocator, owned);
    }

    pub fn addGlobalAggregation(self: *GlobalIndexManager, def: GlobalAggDef) Allocator.Error!void {
        const owned = try OwnedGlobalAgg.fromDef(self.allocator, def);
        errdefer @constCast(&owned).deinit(self.allocator);
        try self.aggs.append(self.allocator, owned);
    }

    pub fn addInvalidationHook(self: *GlobalIndexManager, hook: GlobalInvalidationHook) Allocator.Error!void {
        try self.hooks.append(self.allocator, hook);
    }

    pub fn lagRevisions(self: *const GlobalIndexManager, partition_id: []const u8) u64 {
        const f = self.feeds.get(partition_id) orelse return 0;
        return f.lag();
    }

    pub fn totalLagRevisions(self: *const GlobalIndexManager) u64 {
        var sum: u64 = 0;
        var it = self.feeds.valueIterator();
        while (it.next()) |fp| sum += fp.*.lag();
        return sum;
    }

    pub fn maxLagRevisions(self: *const GlobalIndexManager) u64 {
        var m: u64 = 0;
        var it = self.feeds.valueIterator();
        while (it.next()) |fp| m = @max(m, fp.*.lag());
        return m;
    }

    /// Updates observed latest revision for `partition_id` without advancing processed state
    /// (allowing callers/DST to observe non-zero `lag_revisions` before async catch-up).
    pub fn observeRevision(self: *GlobalIndexManager, partition_id: []const u8, latest_rev: u64) Allocator.Error!void {
        const state = try self.getOrCreateFeed(partition_id);
        if (latest_rev > state.latest_revision) {
            state.latest_revision = latest_rev;
        }
    }

    /// Incrementally consumes up to `max_events` from `pe`'s `ChangeJournal` for `partition_id`.
    /// Falls back to MVCC snapshot backfill if `ChangeJournal` retention expired (`error.CursorExpired`).
    pub fn stepPartition(
        self: *GlobalIndexManager,
        route_partition_id: []const u8,
        storage_partition_id: []const u8,
        pe: *PartitionEngine,
        max_events: usize,
    ) anyerror!GlobalStepOutcome {
        const state = try self.getOrCreateFeed(route_partition_id);
        const latest_rev = try pe.currentRevision(storage_partition_id, null);
        state.latest_revision = @max(state.latest_revision, latest_rev);

        if (state.processed_revision >= latest_rev) {
            return .{
                .events_processed = 0,
                .total_lag_revisions = self.totalLagRevisions(),
                .max_lag_revisions = self.maxLagRevisions(),
                .invalidations_emitted = 0,
                .rebuilt_partitions = 0,
            };
        }

        const events = ChangeJournal.scanFrom(
            self.allocator,
            pe.lsm,
            storage_partition_id,
            state.processed_revision,
            null,
        ) catch |err| switch (err) {
            error.CursorExpired => {
                try self.rebuildPartitionFromSnapshot(route_partition_id, storage_partition_id, pe);
                return .{
                    .events_processed = 0,
                    .total_lag_revisions = self.totalLagRevisions(),
                    .max_lag_revisions = self.maxLagRevisions(),
                    .invalidations_emitted = 0,
                    .rebuilt_partitions = 1,
                };
            },
            else => return err,
        };
        defer ChangeJournal.freeEvents(self.allocator, events);

        const limit = @max(@as(usize, 1), max_events);
        var take = @min(events.len, limit);
        if (take > 0 and take < events.len and events[take - 1].revision == events[take].revision) {
            if (events[0].revision == events[take].revision) {
                // Single revision spans more than `limit` ordinals: consume all ordinals of this revision atomically
                while (take < events.len and events[take].revision == events[0].revision) : (take += 1) {}
            } else {
                // Back off to the end of the previous complete revision
                const split_rev = events[take].revision;
                while (take > 0 and events[take - 1].revision == split_rev) : (take -= 1) {}
            }
        }

        var inv_count: usize = 0;
        var last_rev = state.processed_revision;

        for (events[0..take]) |ev| {
            inv_count += try self.applyChangeEvent(route_partition_id, ev);
            if (ev.revision > last_rev) last_rev = ev.revision;
        }

        if (take == events.len) {
            state.processed_revision = latest_rev;
        } else if (take > 0) {
            state.processed_revision = last_rev;
        }

        return .{
            .events_processed = take,
            .total_lag_revisions = self.totalLagRevisions(),
            .max_lag_revisions = self.maxLagRevisions(),
            .invalidations_emitted = inv_count,
            .rebuilt_partitions = 0,
        };
    }

    pub fn stepAll(
        self: *GlobalIndexManager,
        sources: []const PartitionSource,
        max_events_per_partition: usize,
    ) anyerror!GlobalStepOutcome {
        var total_ev: usize = 0;
        var total_inv: usize = 0;
        var total_reb: usize = 0;
        for (sources) |src| {
            const out = try self.stepPartition(
                src.partition_id,
                src.storage_partition_id,
                src.engine,
                max_events_per_partition,
            );
            total_ev += out.events_processed;
            total_inv += out.invalidations_emitted;
            total_reb += out.rebuilt_partitions;
        }
        return .{
            .events_processed = total_ev,
            .total_lag_revisions = self.totalLagRevisions(),
            .max_lag_revisions = self.maxLagRevisions(),
            .invalidations_emitted = total_inv,
            .rebuilt_partitions = total_reb,
        };
    }

    /// Queries a global secondary index in total key order (bounded by `limit`).
    /// Optional `eq_prefix` matches leading index fields via equality.
    pub fn queryGlobalIndex(
        self: *const GlobalIndexManager,
        allocator: Allocator,
        index_id: u32,
        eq_prefix: []const Value,
        limit: usize,
    ) Allocator.Error![]GlobalIndexHit {
        const idx = self.findIndex(index_id) orelse return allocator.alloc(GlobalIndexHit, 0);

        const KvRef = struct {
            key: []const u8,
            entry: OwnedGlobalIndex.Entry,
        };
        var sorted: std.ArrayList(KvRef) = .empty;
        defer sorted.deinit(allocator);

        var prefix_buf: std.ArrayList(u8) = .empty;
        defer prefix_buf.deinit(allocator);
        const check_len = @min(eq_prefix.len, idx.fields.len);
        for (0..check_len) |i| {
            storage_codec.encodeKeyValueDirected(&prefix_buf, allocator, eq_prefix[i], idx.fields[i].direction) catch return error.OutOfMemory;
        }

        var it = idx.entries.iterator();
        while (it.next()) |e| {
            if (prefix_buf.items.len > 0) {
                if (e.key_ptr.*.len < prefix_buf.items.len or
                    !std.mem.eql(u8, e.key_ptr.*[0..prefix_buf.items.len], prefix_buf.items))
                {
                    continue;
                }
            }
            try sorted.append(allocator, .{ .key = e.key_ptr.*, .entry = e.value_ptr.* });
        }

        std.mem.sort(KvRef, sorted.items, {}, struct {
            fn lessThan(_: void, a: KvRef, b: KvRef) bool {
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.lessThan);

        const take = @min(limit, sorted.items.len);
        const out = try allocator.alloc(GlobalIndexHit, take);
        var init_c: usize = 0;
        errdefer {
            for (out[0..init_c]) |h| h.deinit(allocator);
            allocator.free(out);
        }
        for (sorted.items[0..take], 0..) |item, i| {
            const pid = try allocator.dupe(u8, item.entry.partition_id);
            errdefer allocator.free(pid);
            const path = try item.entry.path.clone(allocator);
            errdefer path.deinit(allocator);
            const pay = try item.entry.payload.clone(allocator);
            out[i] = .{ .partition_id = pid, .path = path, .payload = pay };
            init_c += 1;
        }
        return out;
    }

    pub fn readAggregate(self: *const GlobalIndexManager, agg_id: u32, group_key: ?[]const u8) GlobalAggValue {
        for (self.aggs.items) |*agg| {
            if (agg.id == agg_id) {
                const key = group_key orelse "*";
                return agg.totals.get(key) orelse .{};
            }
        }
        return .{};
    }

    fn applyChangeEvent(self: *GlobalIndexManager, route_pid: []const u8, ev: ChangeEvent) anyerror!usize {
        var inv_count: usize = 0;
        const after_opt: ?Value = if (ev.after_or_delta == .absent) null else ev.after_or_delta;

        for (self.indexes.items) |*idx| {
            if (!BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, ev.record_path)) continue;
            const changed = try idx.upsertRecord(self.allocator, route_pid, ev.record_path, after_opt);
            if (changed) {
                self.emitInvalidation(.{
                    .kind = .index,
                    .target_id = idx.id,
                    .partition_id = route_pid,
                    .revision = ev.revision,
                    .record_path = ev.record_path,
                });
                inv_count += 1;
            }
        }

        for (self.aggs.items) |*agg| {
            if (!BoundaryRegistry.matchCollectionOrRecordPattern(agg.collection_pattern, ev.record_path)) continue;
            const changed = try agg.applyDelta(self.allocator, route_pid, ev.before_indexed_fields, ev.after_or_delta);
            if (changed) {
                self.emitInvalidation(.{
                    .kind = .aggregation,
                    .target_id = agg.id,
                    .partition_id = route_pid,
                    .revision = ev.revision,
                    .record_path = ev.record_path,
                });
                inv_count += 1;
            }
        }
        return inv_count;
    }

    fn rebuildPartitionFromSnapshot(
        self: *GlobalIndexManager,
        route_pid: []const u8,
        storage_pid: []const u8,
        pe: *PartitionEngine,
    ) anyerror!void {
        for (self.indexes.items) |*idx| {
            try idx.clearPartition(self.allocator, route_pid);
        }
        for (self.aggs.items) |*agg| {
            agg.clearPartition(self.allocator, route_pid);
        }

        const snap = try pe.openSnapshot();
        defer pe.releaseSnapshot(snap);

        const snap_rev = try pe.currentRevision(storage_pid, snap.seq);

        var start_buf: std.ArrayList(u8) = .empty;
        defer start_buf.deinit(self.allocator);
        try start_buf.append(self.allocator, @backingInt(storage_codec.KeyFamily.record));
        try storage_codec.encodeBytes(&start_buf, self.allocator, storage_pid);

        var end_buf: std.ArrayList(u8) = .empty;
        defer end_buf.deinit(self.allocator);
        try end_buf.append(self.allocator, @backingInt(storage_codec.KeyFamily.record));
        try storage_codec.encodeBytesNoTerm(&end_buf, self.allocator, storage_pid);
        try end_buf.appendSlice(self.allocator, &.{ 0x00, 0x01 });

        var it = try pe.lsm.iterator(start_buf.items, end_buf.items, snap.seq);
        defer it.deinit();

        while (try it.next()) |kv| {
            const parsed = try pe_mod.decodeRecordKey(self.allocator, kv.key);
            defer {
                self.allocator.free(parsed.partition_id);
                parsed.path.deinit(self.allocator);
            }
            const rec = try storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value);
            defer rec.deinit(self.allocator);
            if (rec.deleted) continue;

            for (self.indexes.items) |*idx| {
                if (BoundaryRegistry.matchCollectionOrRecordPattern(idx.collection_pattern, rec.path)) {
                    _ = try idx.upsertRecord(self.allocator, route_pid, rec.path, rec.payload);
                }
            }
            for (self.aggs.items) |*agg| {
                if (BoundaryRegistry.matchCollectionOrRecordPattern(agg.collection_pattern, rec.path)) {
                    _ = try agg.applyDelta(self.allocator, route_pid, .absent, rec.payload);
                }
            }
        }

        const state = try self.getOrCreateFeed(route_pid);
        state.processed_revision = snap_rev;
        state.latest_revision = @max(state.latest_revision, snap_rev);
    }

    fn emitInvalidation(self: *const GlobalIndexManager, ev: GlobalInvalidationEvent) void {
        for (self.hooks.items) |h| {
            h.onInvalidate(h.ptr, ev);
        }
    }

    fn getOrCreateFeed(self: *GlobalIndexManager, partition_id: []const u8) Allocator.Error!*PartitionCursorState {
        if (self.feeds.get(partition_id)) |st| return st;
        const st = try self.allocator.create(PartitionCursorState);
        errdefer self.allocator.destroy(st);
        const pid = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(pid);
        st.* = .{ .partition_id = pid };
        try self.feeds.put(self.allocator, pid, st);
        return st;
    }

    fn findIndex(self: *const GlobalIndexManager, index_id: u32) ?*const OwnedGlobalIndex {
        for (self.indexes.items) |*idx| {
            if (idx.id == index_id) return idx;
        }
        return null;
    }
};

fn encodeGlobalIndexKey(
    allocator: Allocator,
    fields: []const IndexField,
    payload: Value,
    path: Path,
) anyerror!?[]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    for (fields) |f| {
        const val = index_mod.getFieldByName(payload, f.name);
        if (val == .absent) return null;
        try storage_codec.encodeKeyValueDirected(&buf, allocator, val, f.direction);
    }
    try storage_codec.encodeBytes(&buf, allocator, path.bytes);
    return try buf.toOwnedSlice(allocator);
}

fn extractGroupKey(allocator: Allocator, doc: Value, group_by_field: ?[]const u8) Allocator.Error![]u8 {
    const fname = group_by_field orelse return allocator.dupe(u8, "*");
    const v = index_mod.getFieldByName(doc, fname);
    return switch (v) {
        .string => |s| allocator.dupe(u8, s),
        .int64 => |i| std.fmt.allocPrint(allocator, "{d}", .{i}),
        .boolean => |b| allocator.dupe(u8, if (b) "true" else "false"),
        .null => allocator.dupe(u8, "null"),
        else => allocator.dupe(u8, "*"),
    };
}

test "GlobalIndexManager async ChangeJournal consumption, lag_revisions, global index, incremental aggregations, and Class C invalidation" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(313);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var b = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer b.deinit();
    var s = model.SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var sim1 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim1.deinit();
    var lsm1 = try storage.LsmEngine.open(testing.allocator, sim1.storageIO(), clock.clock(), "gi_p1", .{});
    defer lsm1.close();
    var pe1 = try PartitionEngine.init(testing.allocator, &lsm1, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe1.deinit();

    var sim2 = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim2.deinit();
    var lsm2 = try storage.LsmEngine.open(testing.allocator, sim2.storageIO(), clock.clock(), "gi_p2", .{});
    defer lsm2.close();
    var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe2.deinit();

    var gi = GlobalIndexManager.init(testing.allocator);
    defer gi.deinit();

    try gi.addGlobalIndex(.{
        .id = 1,
        .name = "global_posts_score_desc",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .fields = &.{.{ .name = "score", .direction = .desc }},
    });
    try gi.addGlobalAggregation(.{
        .id = 10,
        .name = "global_posts_count",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .count,
        .group_by_field = "category",
    });
    try gi.addGlobalAggregation(.{
        .id = 11,
        .name = "global_posts_score_sum",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .sum,
        .field = "score",
    });

    var hook_hits: usize = 0;
    const HookCtx = struct {
        fn onInv(ptr: *anyopaque, _: GlobalInvalidationEvent) void {
            const cnt: *usize = @ptrCast(@alignCast(ptr));
            cnt.* += 1;
        }
    };
    try gi.addInvalidationHook(.{ .ptr = &hook_hits, .onInvalidate = HookCtx.onInv });

    // Write across acme and beta partitions
    {
        const d1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "category", .value = .{ .string = "news" } },
            .{ .key = "score", .value = .{ .int64 = 50 } },
        });
        defer d1.deinit(testing.allocator);
        (try pe1.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = d1 }, null)).deinit(testing.allocator);

        const d2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "category", .value = .{ .string = "news" } },
            .{ .key = "score", .value = .{ .int64 = 120 } },
        });
        defer d2.deinit(testing.allocator);
        (try pe2.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/beta/posts/p2"), .payload = d2 }, null)).deinit(testing.allocator);

        const d3 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "category", .value = .{ .string = "tech" } },
            .{ .key = "score", .value = .{ .int64 = 80 } },
        });
        defer d3.deinit(testing.allocator);
        (try pe2.mutate(.{ .client_id = "c1", .mutation_id = "m3", .op = .set, .path = try Path.parse("/orgs/beta/posts/p3"), .payload = d3 }, null)).deinit(testing.allocator);
    }

    try gi.observeRevision("acme", 1);
    try gi.observeRevision("beta", 2);
    try testing.expectEqual(@as(u64, 3), gi.totalLagRevisions());

    const sources = [_]PartitionSource{
        .{ .partition_id = "acme", .storage_partition_id = "acme", .engine = &pe1 },
        .{ .partition_id = "beta", .storage_partition_id = "beta", .engine = &pe2 },
    };

    const step_out = try gi.stepAll(&sources, 10);
    try testing.expectEqual(@as(usize, 3), step_out.events_processed);
    try testing.expectEqual(@as(u64, 0), gi.totalLagRevisions());
    try testing.expect(hook_hits >= 3);

    const hits = try gi.queryGlobalIndex(testing.allocator, 1, &.{}, 10);
    defer {
        for (hits) |h| h.deinit(testing.allocator);
        testing.allocator.free(hits);
    }
    try testing.expectEqual(@as(usize, 3), hits.len);
    try testing.expectEqualStrings("/orgs/beta/posts/p2", hits[0].path.bytes);
    try testing.expectEqualStrings("/orgs/beta/posts/p3", hits[1].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p1", hits[2].path.bytes);

    try testing.expectEqual(@as(i64, 2), gi.readAggregate(10, "news").count);
    try testing.expectEqual(@as(i64, 1), gi.readAggregate(10, "tech").count);
    try testing.expectEqual(@as(i64, 250), gi.readAggregate(11, null).sum_int);

    // Update p1 score 50 -> 200 and verify incremental update
    const d1_up = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "category", .value = .{ .string = "news" } },
        .{ .key = "score", .value = .{ .int64 = 200 } },
    });
    defer d1_up.deinit(testing.allocator);
    (try pe1.mutate(.{ .client_id = "c1", .mutation_id = "m4", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = d1_up }, null)).deinit(testing.allocator);

    _ = try gi.stepAll(&sources, 10);
    try testing.expectEqual(@as(u64, 0), gi.totalLagRevisions());
    try testing.expectEqual(@as(i64, 400), gi.readAggregate(11, null).sum_int);
}

test "GlobalIndexManager stepPartition processes all ordinals of multi-op revisions without skipping" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const storage = @import("../storage/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(414);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var b = try BoundaryRegistry.initDefault(testing.allocator, 4);
    defer b.deinit();
    var s = model.SchemaRegistry.init(testing.allocator);
    defer s.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var sim = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();
    var lsm = try storage.LsmEngine.open(testing.allocator, sim.storageIO(), clock.clock(), "gi_multi_ord", .{});
    defer lsm.close();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &b, &s, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var gi = GlobalIndexManager.init(testing.allocator);
    defer gi.deinit();
    try gi.addGlobalAggregation(.{
        .id = 1,
        .name = "posts_count",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .count,
    });

    // Rev 1: 1 op
    const d1 = try model.buildCanonicalObject(testing.allocator, &.{.{ .key = "v", .value = .{ .int64 = 1 } }});
    defer d1.deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = d1 }, null)).deinit(testing.allocator);

    // Rev 2: multi-op TX with 3 ordinals (0, 1, 2)
    (try pe.mutate(.{
        .client_id = "c",
        .mutation_id = "m2",
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = "acme",
            .ops = &.{
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = d1 },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = d1 },
                .{ .op = .set, .path = try Path.parse("/orgs/acme/posts/p4"), .payload = d1 },
            },
        },
    }, null)).deinit(testing.allocator);

    // Step with max_events = 2 -> stops at rev 1 (1 event) instead of splitting rev 2
    const s1_out = try gi.stepPartition("acme", "acme", &pe, 2);
    try testing.expectEqual(@as(usize, 1), s1_out.events_processed);
    try testing.expectEqual(@as(i64, 1), gi.readAggregate(1, null).count);

    // Next step with max_events = 2 -> processes all 3 ordinals of rev 2 atomically
    const s2_out = try gi.stepPartition("acme", "acme", &pe, 2);
    try testing.expectEqual(@as(usize, 3), s2_out.events_processed);
    try testing.expectEqual(@as(i64, 4), gi.readAggregate(1, null).count);
    try testing.expectEqual(@as(u64, 0), gi.totalLagRevisions());
}
