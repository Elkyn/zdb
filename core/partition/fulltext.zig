const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");
const pe_mod = @import("partition_engine.zig");

const SyncRwLock = storage.block_cache.SyncRwLock;

const Path = model.Path;
const Value = model.Value;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const BoundaryRegistry = model.BoundaryRegistry;
const ChangeEvent = model.ChangeEvent;
const storage_codec = codec.storage_codec;
const ChangeJournal = journal_mod.ChangeJournal;
const PartitionEngine = pe_mod.PartitionEngine;

pub const MatchMode = enum {
    all_terms,
    any_term,
};

pub const max_search_candidates: usize = 65_536;
pub const max_search_comparisons: usize = 1_000_000;
pub const SearchError = Allocator.Error || error{BudgetExceeded};

const PostingSet = std.StringHashMapUnmanaged(void);

pub const InvalidationEvent = struct {
    sub_id: ?u64,
    partition_id: []const u8,
    revision: u64,
    record_path: Path,
    changed_tokens: []const []const u8,
};

pub const InvalidationHook = struct {
    ptr: *anyopaque,
    onInvalidate: *const fn (ptr: *anyopaque, ev: InvalidationEvent) void,
};

pub const JournalStepOutcome = struct {
    events_processed: usize,
    from_revision: u64,
    to_revision: u64,
    lag_revisions: u64,
    invalidations_emitted: usize,
    rebuilt_from_snapshot: bool = false,
};

const OwnedFtDef = struct {
    id: u32,
    name: []u8,
    collection_pattern: []u8,
    fields: []IndexField,

    fn fromDef(allocator: Allocator, def: IndexDef) Allocator.Error!OwnedFtDef {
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
            fields[i] = .{ .name = try allocator.dupe(u8, f.name), .direction = f.direction };
            init_c += 1;
        }
        return .{
            .id = def.id,
            .name = name,
            .collection_pattern = pat,
            .fields = fields,
        };
    }

    fn deinit(self: OwnedFtDef, allocator: Allocator) void {
        allocator.free(self.name);
        allocator.free(self.collection_pattern);
        for (self.fields) |f| allocator.free(f.name);
        allocator.free(self.fields);
    }
};

const PartitionInverted = struct {
    processed_rev: u64 = 0,
    // token -> set of owned record paths (O(1) insert/remove/intersect)
    postings: std.StringHashMapUnmanaged(PostingSet) = .empty,
    // record_path -> list of owned tokens
    doc_tokens: std.StringHashMapUnmanaged([][]u8) = .empty,

    fn clear(self: *PartitionInverted, allocator: Allocator) void {
        var pit = self.postings.iterator();
        while (pit.next()) |e| {
            allocator.free(e.key_ptr.*);
            var kit = e.value_ptr.keyIterator();
            while (kit.next()) |p| allocator.free(p.*);
            e.value_ptr.deinit(allocator);
        }
        self.postings.clearRetainingCapacity();

        var dit = self.doc_tokens.iterator();
        while (dit.next()) |e| {
            allocator.free(e.key_ptr.*);
            for (e.value_ptr.*) |t| allocator.free(t);
            allocator.free(e.value_ptr.*);
        }
        self.doc_tokens.clearRetainingCapacity();
    }

    fn deinit(self: *PartitionInverted, allocator: Allocator) void {
        self.clear(allocator);
        self.postings.deinit(allocator);
        self.doc_tokens.deinit(allocator);
    }
};

const FtWatch = struct {
    sub_id: u64,
    partition_id: []u8,
    tokens: [][]u8,

    fn deinit(self: FtWatch, allocator: Allocator) void {
        allocator.free(self.partition_id);
        for (self.tokens) |t| allocator.free(t);
        allocator.free(self.tokens);
    }
};

/// Async tokenized inverted full-text index updated incrementally from `ChangeJournal`.
/// Tracks `lag_revisions`, supports `search(partition_id, query_text, allocator)`, and
/// emits Class C invalidation hooks when documents matching indexed/watched tokens change.
pub const FulltextIndex = struct {
    allocator: Allocator,
    pe: *PartitionEngine,
    rwlock: SyncRwLock = .init,
    defs: std.ArrayList(OwnedFtDef) = .empty,
    partitions: std.StringHashMapUnmanaged(*PartitionInverted) = .empty,
    hooks: std.ArrayList(InvalidationHook) = .empty,
    watches: std.AutoHashMapUnmanaged(u64, FtWatch) = .empty,
    lag_revisions: u64 = 0,

    pub fn init(allocator: Allocator, pe: *PartitionEngine) FulltextIndex {
        return .{
            .allocator = allocator,
            .pe = pe,
        };
    }

    pub fn deinit(self: *FulltextIndex) void {
        for (self.defs.items) |d| d.deinit(self.allocator);
        self.defs.deinit(self.allocator);

        var pit = self.partitions.iterator();
        while (pit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            e.value_ptr.*.deinit(self.allocator);
            self.allocator.destroy(e.value_ptr.*);
        }
        self.partitions.deinit(self.allocator);

        self.hooks.deinit(self.allocator);

        var wit = self.watches.valueIterator();
        while (wit.next()) |w| w.deinit(self.allocator);
        self.watches.deinit(self.allocator);
    }

    pub fn hasDefId(self: *const FulltextIndex, index_id: u32) bool {
        @constCast(&self.rwlock).lockShared();
        defer @constCast(&self.rwlock).unlockShared();
        for (self.defs.items) |existing| {
            if (existing.id == index_id) return true;
        }
        return false;
    }

    /// Returns true if any registered def in `self.defs` is no longer active in `index_mgr`.
    pub fn hasRemovedDef(self: *const FulltextIndex, index_mgr: *const index_mod.IndexManager) bool {
        @constCast(&self.rwlock).lockShared();
        defer @constCast(&self.rwlock).unlockShared();
        for (self.defs.items) |d| {
            const live = index_mgr.getIndex(d.id) orelse return true;
            if (live.kind != .fulltext or live.state == .dropping) return true;
        }
        return false;
    }

    pub fn registerIndex(self: *FulltextIndex, def: IndexDef) !void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        try self.registerIndexLocked(def);
    }

    fn registerIndexLocked(self: *FulltextIndex, def: IndexDef) !void {
        if (def.kind != .fulltext) return error.InvalidIndexKind;
        for (self.defs.items) |existing| {
            if (existing.id == def.id) return;
        }
        try self.defs.append(self.allocator, try OwnedFtDef.fromDef(self.allocator, def));
    }

    pub fn syncFromIndexManager(self: *FulltextIndex) !void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        try self.syncFromIndexManagerLocked();
    }

    fn syncFromIndexManagerLocked(self: *FulltextIndex) !void {
        for (self.pe.index_mgr.indexes.items) |*idx| {
            if (idx.kind == .fulltext and idx.state != .dropping) {
                try self.registerIndexLocked(idx.asView());
            }
        }
    }

    pub fn addInvalidationHook(self: *FulltextIndex, hook: InvalidationHook) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        try self.hooks.append(self.allocator, hook);
    }

    pub fn removeInvalidationHook(self: *FulltextIndex, ptr: *anyopaque) void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        for (self.hooks.items, 0..) |h, i| {
            if (h.ptr == ptr) {
                _ = self.hooks.orderedRemove(i);
                return;
            }
        }
    }

    pub fn registerWatch(self: *FulltextIndex, sub_id: u64, partition_id: []const u8, query_text: []const u8) !void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const toks = try tokenizeAlloc(self.allocator, query_text);
        errdefer freeTokenSlice(self.allocator, toks);
        const pid_dup = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(pid_dup);

        if (self.watches.fetchRemove(sub_id)) |old| {
            old.value.deinit(self.allocator);
        }
        try self.watches.put(self.allocator, sub_id, .{
            .sub_id = sub_id,
            .partition_id = pid_dup,
            .tokens = toks,
        });
    }

    pub fn unregisterWatch(self: *FulltextIndex, sub_id: u64) bool {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const kv = self.watches.fetchRemove(sub_id) orelse return false;
        kv.value.deinit(self.allocator);
        return true;
    }

    pub fn processedRevision(self: *const FulltextIndex, partition_id: []const u8) u64 {
        @constCast(&self.rwlock).lockShared();
        defer @constCast(&self.rwlock).unlockShared();
        return self.processedRevisionLocked(partition_id);
    }

    fn processedRevisionLocked(self: *const FulltextIndex, partition_id: []const u8) u64 {
        const part = self.partitions.get(partition_id) orelse return 0;
        return part.processed_rev;
    }

    /// Computes and updates `self.lag_revisions` for `partition_id`.
    pub fn lagRevisions(self: *FulltextIndex, partition_id: []const u8) anyerror!u64 {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const live_rev = try self.pe.currentRevision(partition_id, null);
        const proc_rev = self.processedRevisionLocked(partition_id);
        const lag = live_rev -| proc_rev;
        self.lag_revisions = lag;
        return lag;
    }

    /// Directly indexes or removes a single document in `partition_id` under exclusive lock
    /// (used by `OnlineIndexBuilder` during throttled `.fulltext` backfill/replay).
    pub fn indexDocumentDirect(
        self: *FulltextIndex,
        partition_id: []const u8,
        record_path: Path,
        doc_opt: ?Value,
        revision: u64,
    ) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const part = try self.getOrCreatePartition(partition_id);
        _ = try self.applyDocumentUpdate(partition_id, part, record_path, doc_opt, revision);
    }

    /// Advances `processed_rev` for `partition_id` monotonically under exclusive lock.
    pub fn advanceProcessedRevision(
        self: *FulltextIndex,
        partition_id: []const u8,
        rev: u64,
    ) Allocator.Error!void {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        const part = try self.getOrCreatePartition(partition_id);
        if (rev > part.processed_rev) {
            part.processed_rev = rev;
        }
    }

    /// Consumes up to `max_events` revisions from `ChangeJournal` for `partition_id`,
    /// updating the inverted index and firing Class C invalidation hooks on token changes.
    pub fn processJournalStep(
        self: *FulltextIndex,
        partition_id: []const u8,
        max_events: usize,
    ) anyerror!JournalStepOutcome {
        self.rwlock.lock();
        defer self.rwlock.unlock();
        try self.syncFromIndexManagerLocked();

        const part = try self.getOrCreatePartition(partition_id);
        const live_rev = try self.pe.currentRevision(partition_id, null);
        const gc_floor = try self.pe.gcFloorRevision(partition_id, null);

        var rebuilt = false;
        if (part.processed_rev < gc_floor) {
            try self.rebuildPartitionFromSnapshot(partition_id, part);
            rebuilt = true;
        }

        const from_rev = part.processed_rev;
        if (from_rev >= live_rev) {
            self.lag_revisions = 0;
            return .{
                .events_processed = 0,
                .from_revision = from_rev,
                .to_revision = from_rev,
                .lag_revisions = 0,
                .invalidations_emitted = 0,
                .rebuilt_from_snapshot = rebuilt,
            };
        }

        const limit = @max(@as(usize, 1), max_events);
        const target_rev = @min(live_rev, from_rev + @as(u64, @intCast(limit)));

        const events = ChangeJournal.scanRange(
            self.allocator,
            self.pe.lsm,
            partition_id,
            from_rev,
            target_rev,
            null,
        ) catch |err| switch (err) {
            error.CursorExpired => {
                try self.rebuildPartitionFromSnapshot(partition_id, part);
                const new_live = try self.pe.currentRevision(partition_id, null);
                const lag = new_live -| part.processed_rev;
                self.lag_revisions = lag;
                return .{
                    .events_processed = 0,
                    .from_revision = from_rev,
                    .to_revision = part.processed_rev,
                    .lag_revisions = lag,
                    .invalidations_emitted = 0,
                    .rebuilt_from_snapshot = true,
                };
            },
            else => return err,
        };
        defer ChangeJournal.freeEvents(self.allocator, events);

        var inv_count: usize = 0;
        for (events) |ev| {
            const new_doc_opt: ?Value = if (ev.op != .delete and ev.after_or_delta == .object) ev.after_or_delta else null;
            inv_count += try self.applyDocumentUpdate(partition_id, part, ev.record_path, new_doc_opt, ev.revision);
        }

        part.processed_rev = target_rev;
        const latest_live = try self.pe.currentRevision(partition_id, null);
        const lag = latest_live -| part.processed_rev;
        self.lag_revisions = lag;

        return .{
            .events_processed = events.len,
            .from_revision = from_rev,
            .to_revision = target_rev,
            .lag_revisions = lag,
            .invalidations_emitted = inv_count,
            .rebuilt_from_snapshot = rebuilt,
        };
    }

    pub fn catchUp(self: *FulltextIndex, partition_id: []const u8, batch_size: usize) anyerror!u64 {
        var total: u64 = 0;
        while (true) {
            const step = try self.processJournalStep(partition_id, batch_size);
            total += step.events_processed;
            if (step.lag_revisions == 0) return total;
        }
    }

    /// Searches indexed documents in `partition_id` matching all tokens in `query_text`.
    /// Caller owns returned slice and each `Path` (`freeSearchResults(allocator, paths)`).
    pub fn search(
        self: *const FulltextIndex,
        partition_id: []const u8,
        query_text: []const u8,
        allocator: Allocator,
    ) Allocator.Error![]Path {
        return self.searchWithMode(partition_id, query_text, .all_terms, allocator);
    }

    pub fn searchWithMode(
        self: *const FulltextIndex,
        partition_id: []const u8,
        query_text: []const u8,
        mode: MatchMode,
        allocator: Allocator,
    ) Allocator.Error![]Path {
        return self.searchWithModeImpl(partition_id, query_text, mode, max_search_candidates, false, allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.BudgetExceeded => unreachable,
        };
    }

    /// Searches indexed documents in `partition_id` with a strict candidate/work budget.
    /// Returns `error.BudgetExceeded` if matching postings exceed `max_candidates` (capped at
    /// `max_search_candidates`) or comparisons exceed `max_search_comparisons`.
    pub fn searchWithModeBounded(
        self: *const FulltextIndex,
        partition_id: []const u8,
        query_text: []const u8,
        mode: MatchMode,
        max_candidates: usize,
        allocator: Allocator,
    ) SearchError![]Path {
        return self.searchWithModeImpl(
            partition_id,
            query_text,
            mode,
            @min(max_candidates, max_search_candidates),
            true,
            allocator,
        );
    }

    fn searchWithModeImpl(
        self: *const FulltextIndex,
        partition_id: []const u8,
        query_text: []const u8,
        mode: MatchMode,
        max_candidates: usize,
        fail_on_budget: bool,
        allocator: Allocator,
    ) SearchError![]Path {
        @constCast(&self.rwlock).lockShared();
        defer @constCast(&self.rwlock).unlockShared();

        const part = self.partitions.get(partition_id) orelse return try allocator.alloc(Path, 0);
        // `tokenizeAlloc` deduplicates tokens (e.g. "common common common" -> ["common"]).
        const q_tokens = try tokenizeAlloc(allocator, query_text);
        defer freeTokenSlice(allocator, q_tokens);

        if (q_tokens.len == 0) {
            return try allocator.alloc(Path, 0);
        }

        const eff_cap = @min(max_candidates, max_search_candidates);

        var result_paths: std.ArrayList([]const u8) = .empty;
        defer result_paths.deinit(allocator);

        switch (mode) {
            .all_terms => {
                // Collect posting sets and pick the smallest one as the driving set.
                const posting_sets = try allocator.alloc(*const PostingSet, q_tokens.len);
                defer allocator.free(posting_sets);
                var min_idx: usize = 0;
                for (q_tokens, 0..) |tok, i| {
                    const pset = part.postings.getPtr(tok) orelse return try allocator.alloc(Path, 0);
                    if (pset.count() == 0) return try allocator.alloc(Path, 0);
                    posting_sets[i] = pset;
                    if (pset.count() < posting_sets[min_idx].count()) {
                        min_idx = i;
                    }
                }

                const base_set = posting_sets[min_idx];
                if (posting_sets.len == 1) {
                    // Single deduplicated token: return directly in O(N) without self-intersection.
                    if (fail_on_budget and base_set.count() > eff_cap) return error.BudgetExceeded;
                    const reserve = @min(base_set.count(), eff_cap);
                    try result_paths.ensureTotalCapacity(allocator, reserve);
                    var kit = base_set.keyIterator();
                    while (kit.next()) |k| {
                        if (result_paths.items.len >= eff_cap) break;
                        result_paths.appendAssumeCapacity(k.*);
                    }
                } else {
                    var comparisons: usize = 0;
                    var kit = base_set.keyIterator();
                    while (kit.next()) |k| {
                        const p_bytes = k.*;
                        var in_all = true;
                        for (posting_sets, 0..) |pset, i| {
                            if (i == min_idx) continue;
                            comparisons += 1;
                            if (comparisons > max_search_comparisons) {
                                if (fail_on_budget) return error.BudgetExceeded;
                                in_all = false;
                                break;
                            }
                            if (!pset.contains(p_bytes)) {
                                in_all = false;
                                break;
                            }
                        }
                        if (comparisons > max_search_comparisons) break;
                        if (in_all) {
                            if (result_paths.items.len >= eff_cap) {
                                if (fail_on_budget) return error.BudgetExceeded;
                                break;
                            }
                            try result_paths.append(allocator, p_bytes);
                        }
                    }
                }
            },
            .any_term => {
                if (q_tokens.len == 1) {
                    if (part.postings.getPtr(q_tokens[0])) |pset| {
                        if (fail_on_budget and pset.count() > eff_cap) return error.BudgetExceeded;
                        const reserve = @min(pset.count(), eff_cap);
                        try result_paths.ensureTotalCapacity(allocator, reserve);
                        var kit = pset.keyIterator();
                        while (kit.next()) |k| {
                            if (result_paths.items.len >= eff_cap) break;
                            result_paths.appendAssumeCapacity(k.*);
                        }
                    }
                } else {
                    var seen: std.StringHashMapUnmanaged(void) = .empty;
                    defer seen.deinit(allocator);
                    var comparisons: usize = 0;
                    outer: for (q_tokens) |tok| {
                        const pset = part.postings.getPtr(tok) orelse continue;
                        var kit = pset.keyIterator();
                        while (kit.next()) |k| {
                            comparisons += 1;
                            if (comparisons > max_search_comparisons) {
                                if (fail_on_budget) return error.BudgetExceeded;
                                break :outer;
                            }
                            const p_bytes = k.*;
                            const gop = try seen.getOrPut(allocator, p_bytes);
                            if (!gop.found_existing) {
                                if (result_paths.items.len >= eff_cap) {
                                    if (fail_on_budget) return error.BudgetExceeded;
                                    break :outer;
                                }
                                try result_paths.append(allocator, p_bytes);
                            }
                        }
                    }
                }
            },
        }

        std.mem.sort([]const u8, result_paths.items, {}, struct {
            fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);

        const out = try allocator.alloc(Path, result_paths.items.len);
        var init_c: usize = 0;
        errdefer {
            for (out[0..init_c]) |p| p.deinit(allocator);
            allocator.free(out);
        }
        for (result_paths.items, 0..) |pb, i| {
            const dup = try allocator.dupe(u8, pb);
            out[i] = .{ .bytes = dup };
            init_c += 1;
        }
        return out;
    }

    pub fn freeSearchResults(allocator: Allocator, paths: []Path) void {
        for (paths) |p| p.deinit(allocator);
        allocator.free(paths);
    }

    fn rebuildPartitionFromSnapshot(self: *FulltextIndex, partition_id: []const u8, part: *PartitionInverted) anyerror!void {
        part.clear(self.allocator);

        const snap = try self.pe.openSnapshot();
        defer self.pe.releaseSnapshot(snap);
        const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);

        var start: std.ArrayList(u8) = .empty;
        defer start.deinit(self.allocator);
        try start.append(self.allocator, @backingInt(storage_codec.KeyFamily.record));
        try storage_codec.encodeBytes(&start, self.allocator, partition_id);

        var end: std.ArrayList(u8) = .empty;
        defer end.deinit(self.allocator);
        try end.append(self.allocator, @backingInt(storage_codec.KeyFamily.record));
        try storage_codec.encodeBytesNoTerm(&end, self.allocator, partition_id);
        try end.appendSlice(self.allocator, &.{ 0x00, 0x01 });

        var it = try self.pe.lsm.iterator(start.items, end.items, snap.seq);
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
            _ = try self.applyDocumentUpdate(partition_id, part, rec.path, rec.payload, snap_rev);
        }
        part.processed_rev = snap_rev;
    }

    fn applyDocumentUpdate(
        self: *FulltextIndex,
        partition_id: []const u8,
        part: *PartitionInverted,
        record_path: Path,
        new_doc_opt: ?Value,
        revision: u64,
    ) Allocator.Error!usize {
        // 1. Extract new tokens for matching fulltext indexes
        const new_tokens = if (new_doc_opt) |doc|
            try self.extractTokensForRecord(record_path, doc)
        else
            try self.allocator.alloc([]u8, 0);
        var new_tokens_owned = true;
        defer if (new_tokens_owned) freeTokenSlice(self.allocator, new_tokens);

        // 2. Remove old tokens from inverted postings
        var old_tokens: [][]u8 = &.{};
        var old_tokens_owned = false;
        defer if (old_tokens_owned) freeTokenSlice(self.allocator, old_tokens);

        if (part.doc_tokens.fetchRemove(record_path.bytes)) |removed| {
            self.allocator.free(removed.key);
            old_tokens = removed.value;
            old_tokens_owned = true;
            for (old_tokens) |tok| {
                if (part.postings.getPtr(tok)) |pset| {
                    if (pset.fetchRemove(record_path.bytes)) |rm| {
                        self.allocator.free(rm.key);
                    }
                    // Prune empty posting sets immediately so vocabulary churn on a single
                    // document cannot retain unbounded dead token keys in RAM.
                    if (pset.count() == 0) {
                        if (part.postings.fetchRemove(tok)) |rm_tok| {
                            var empty_set = rm_tok.value;
                            empty_set.deinit(self.allocator);
                            self.allocator.free(rm_tok.key);
                        }
                    }
                }
            }
        }

        // 3. Compute symmetric difference of tokens in O(T_old + T_new) only when hooks exist
        var changed: std.ArrayList([]const u8) = .empty;
        defer changed.deinit(self.allocator);
        var changed_set: std.StringHashMapUnmanaged(void) = .empty;
        defer changed_set.deinit(self.allocator);

        if (self.hooks.items.len > 0) {
            var old_set: std.StringHashMapUnmanaged(void) = .empty;
            defer old_set.deinit(self.allocator);
            try old_set.ensureTotalCapacity(self.allocator, @intCast(old_tokens.len));
            for (old_tokens) |ot| {
                old_set.putAssumeCapacity(ot, {});
            }

            var new_set: std.StringHashMapUnmanaged(void) = .empty;
            defer new_set.deinit(self.allocator);
            try new_set.ensureTotalCapacity(self.allocator, @intCast(new_tokens.len));
            for (new_tokens) |nt| {
                new_set.putAssumeCapacity(nt, {});
            }

            for (old_tokens) |ot| {
                if (!new_set.contains(ot)) {
                    try changed.append(self.allocator, ot);
                    try changed_set.put(self.allocator, ot, {});
                }
            }
            for (new_tokens) |nt| {
                if (!old_set.contains(nt)) {
                    try changed.append(self.allocator, nt);
                    try changed_set.put(self.allocator, nt, {});
                }
            }
        }

        // 4. Insert new tokens into postings + doc_tokens
        if (new_tokens.len > 0) {
            for (new_tokens) |tok| {
                const pset = try getOrCreatePostingSet(self.allocator, &part.postings, tok);
                const gop = try pset.getOrPut(self.allocator, record_path.bytes);
                if (!gop.found_existing) {
                    errdefer _ = pset.remove(record_path.bytes);
                    gop.key_ptr.* = try self.allocator.dupe(u8, record_path.bytes);
                }
            }
            const pkey = try self.allocator.dupe(u8, record_path.bytes);
            errdefer self.allocator.free(pkey);
            try part.doc_tokens.put(self.allocator, pkey, new_tokens);
            new_tokens_owned = false;
        }

        if (changed.items.len == 0 or self.hooks.items.len == 0) {
            return 0;
        }

        // 5. Notify Class C hooks (per matching watch if watches exist, or wildcard sub_id=null)
        var emitted: usize = 0;
        var matched_watch = false;
        var wit = self.watches.valueIterator();
        while (wit.next()) |watch| {
            if (!std.mem.eql(u8, watch.partition_id, partition_id)) continue;
            var overlaps = false;
            for (watch.tokens) |wt| {
                if (changed_set.contains(wt)) {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps) continue;
            matched_watch = true;
            for (self.hooks.items) |hook| {
                hook.onInvalidate(hook.ptr, .{
                    .sub_id = watch.sub_id,
                    .partition_id = partition_id,
                    .revision = revision,
                    .record_path = record_path,
                    .changed_tokens = changed.items,
                });
                emitted += 1;
            }
        }

        if (self.watches.count() == 0 or !matched_watch) {
            // Also emit general invalidation event when no watch matched (or no watches registered)
            if (self.watches.count() == 0) {
                for (self.hooks.items) |hook| {
                    hook.onInvalidate(hook.ptr, .{
                        .sub_id = null,
                        .partition_id = partition_id,
                        .revision = revision,
                        .record_path = record_path,
                        .changed_tokens = changed.items,
                    });
                    emitted += 1;
                }
            }
        }

        return emitted;
    }

    fn extractTokensForRecord(self: *const FulltextIndex, record_path: Path, doc: Value) Allocator.Error![][]u8 {
        if (doc != .object) return try self.allocator.alloc([]u8, 0);

        var uniq: std.StringHashMapUnmanaged(void) = .empty;
        defer uniq.deinit(self.allocator);
        var list: std.ArrayList([]u8) = .empty;
        errdefer {
            for (list.items) |t| self.allocator.free(t);
            list.deinit(self.allocator);
        }

        for (self.defs.items) |def| {
            if (!BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, record_path)) continue;
            if (def.fields.len == 0) {
                // Index all string fields in object
                try collectValueTokens(self.allocator, doc, &uniq, &list);
            } else {
                for (def.fields) |f| {
                    const fv = index_mod.getFieldByName(doc, f.name);
                    if (fv != .absent) {
                        try collectValueTokens(self.allocator, fv, &uniq, &list);
                    }
                }
            }
        }

        return list.toOwnedSlice(self.allocator);
    }

    fn getOrCreatePartition(self: *FulltextIndex, partition_id: []const u8) Allocator.Error!*PartitionInverted {
        if (self.partitions.get(partition_id)) |p| return p;
        const p = try self.allocator.create(PartitionInverted);
        errdefer self.allocator.destroy(p);
        p.* = .{};
        const kdup = try self.allocator.dupe(u8, partition_id);
        errdefer self.allocator.free(kdup);
        try self.partitions.put(self.allocator, kdup, p);
        return p;
    }
};

pub fn tokenizeAlloc(allocator: Allocator, text: []const u8) Allocator.Error![][]u8 {
    var uniq: std.StringHashMapUnmanaged(void) = .empty;
    defer uniq.deinit(allocator);
    var list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (list.items) |t| allocator.free(t);
        list.deinit(allocator);
    }

    try tokenizeIntoSet(allocator, text, &uniq, &list);
    return list.toOwnedSlice(allocator);
}

pub fn freeTokenSlice(allocator: Allocator, toks: [][]u8) void {
    for (toks) |t| allocator.free(t);
    allocator.free(toks);
}

fn tokenizeIntoSet(
    allocator: Allocator,
    text: []const u8,
    set: *std.StringHashMapUnmanaged(void),
    list: *std.ArrayList([]u8),
) Allocator.Error!void {
    var tok: std.ArrayList(u8) = .empty;
    defer tok.deinit(allocator);

    for (text) |c| {
        const is_alnum = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c >= 0x80;
        if (is_alnum) {
            const lc = if (c >= 'A' and c <= 'Z') c + 32 else c;
            if (tok.items.len < 128) {
                try tok.append(allocator, lc);
            }
        } else if (tok.items.len > 0) {
            if (!set.contains(tok.items)) {
                const dup = try allocator.dupe(u8, tok.items);
                errdefer allocator.free(dup);
                try set.put(allocator, dup, {});
                try list.append(allocator, dup);
            }
            tok.clearRetainingCapacity();
        }
    }
    if (tok.items.len > 0) {
        if (!set.contains(tok.items)) {
            const dup = try allocator.dupe(u8, tok.items);
            errdefer allocator.free(dup);
            try set.put(allocator, dup, {});
            try list.append(allocator, dup);
        }
    }
}

fn collectValueTokens(
    allocator: Allocator,
    val: Value,
    set: *std.StringHashMapUnmanaged(void),
    list: *std.ArrayList([]u8),
) Allocator.Error!void {
    switch (val) {
        .string => |s| try tokenizeIntoSet(allocator, s, set, list),
        .array => |items| {
            for (items) |it| {
                try collectValueTokens(allocator, it, set, list);
            }
        },
        .object => |fields| {
            for (fields) |f| {
                try collectValueTokens(allocator, f.value, set, list);
            }
        },
        else => {},
    }
}

fn getOrCreatePostingSet(
    allocator: Allocator,
    postings: *std.StringHashMapUnmanaged(PostingSet),
    tok: []const u8,
) Allocator.Error!*PostingSet {
    const gop = try postings.getOrPut(allocator, tok);
    if (!gop.found_existing) {
        errdefer _ = postings.remove(tok);
        gop.key_ptr.* = try allocator.dupe(u8, tok);
        gop.value_ptr.* = .empty;
    }
    return gop.value_ptr;
}

test "FulltextIndex async ChangeJournal ingestion, lag_revisions, search, and Class C invalidation hook" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(505);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();

    try ft.registerIndex(.{
        .id = 99,
        .name = "posts_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{
            .{ .name = "title" },
            .{ .name = "body" },
        },
        .state = .ready,
    });

    const HookRecorder = struct {
        count: usize = 0,
        last_sub_id: ?u64 = null,
        last_rev: u64 = 0,

        fn onInv(ptr: *anyopaque, ev: InvalidationEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.count += 1;
            self.last_sub_id = ev.sub_id;
            self.last_rev = ev.revision;
        }
    };
    var rec = HookRecorder{};
    try ft.addInvalidationHook(.{ .ptr = &rec, .onInvalidate = HookRecorder.onInv });
    try ft.registerWatch(77, "acme", "zig database");

    // Write 3 posts
    const p1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Zero external dependencies in core." } },
        .{ .key = "title", .value = .{ .string = "Zig Database Engine" } },
    });
    defer p1.deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m1", .op = .set, .path = try Path.parse("/orgs/acme/posts/p1"), .payload = p1 }, null)).deinit(testing.allocator);

    const p2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Fast cooking recipes for dinner." } },
        .{ .key = "title", .value = .{ .string = "Pasta Guide" } },
    });
    defer p2.deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m2", .op = .set, .path = try Path.parse("/orgs/acme/posts/p2"), .payload = p2 }, null)).deinit(testing.allocator);

    const p3 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Deterministic simulation testing in Zig." } },
        .{ .key = "title", .value = .{ .string = "ZDB Storage" } },
    });
    defer p3.deinit(testing.allocator);
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m3", .op = .set, .path = try Path.parse("/orgs/acme/posts/p3"), .payload = p3 }, null)).deinit(testing.allocator);

    try testing.expectEqual(@as(u64, 3), try ft.lagRevisions("acme"));

    // Step 2 events -> lag drops to 1
    const s1 = try ft.processJournalStep("acme", 2);
    try testing.expectEqual(@as(usize, 2), s1.events_processed);
    try testing.expectEqual(@as(u64, 1), s1.lag_revisions);
    try testing.expectEqual(@as(usize, 1), rec.count); // only p1 matched watch "zig database"; p2 did not!

    // Step remaining -> lag drops to 0
    const s2 = try ft.processJournalStep("acme", 2);
    try testing.expectEqual(@as(usize, 1), s2.events_processed);
    try testing.expectEqual(@as(u64, 0), s2.lag_revisions);
    try testing.expectEqual(@as(usize, 2), rec.count); // p3 matched "zig"

    // Search "zig" -> p1, p3
    {
        const hits = try ft.search("acme", "zig", testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, hits);
        try testing.expectEqual(@as(usize, 2), hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", hits[0].bytes);
        try testing.expectEqualStrings("/orgs/acme/posts/p3", hits[1].bytes);
    }

    // Search "zig database" -> p1 only
    {
        const hits = try ft.search("acme", "ZIG database", testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, hits);
        try testing.expectEqual(@as(usize, 1), hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", hits[0].bytes);
    }

    // Delete p1 -> after catchUp, search returns empty and hook fires
    (try pe.mutate(.{ .client_id = "c1", .mutation_id = "m4", .op = .delete, .path = try Path.parse("/orgs/acme/posts/p1") }, null)).deinit(testing.allocator);
    _ = try ft.catchUp("acme", 4);
    try testing.expectEqual(@as(u64, 0), ft.lag_revisions);
    try testing.expectEqual(@as(usize, 3), rec.count);

    {
        const hits = try ft.search("acme", "zig database", testing.allocator);
        defer FulltextIndex.freeSearchResults(testing.allocator, hits);
        try testing.expectEqual(@as(usize, 0), hits.len);
    }
}

test "FulltextIndex 10k-doc single-token and multi-token all_terms search is O(N) and respects budget cap" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(707);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_10k", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();

    try ft.registerIndex(.{
        .id = 100,
        .name = "posts_ft_10k",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });

    const part = try ft.getOrCreatePartition("acme");
    const doc_common = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "common payload" } },
    });
    defer doc_common.deinit(testing.allocator);
    const doc_both = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "common rare payload" } },
    });
    defer doc_both.deinit(testing.allocator);

    var path_buf: [64]u8 = undefined;
    for (0..10_000) |i| {
        const p_str = try std.fmt.bufPrint(&path_buf, "/orgs/acme/posts/p{d:0>5}", .{i});
        const p = try Path.parse(p_str);
        const doc = if (i < 5_000) doc_both else doc_common;
        _ = try ft.applyDocumentUpdate("acme", part, p, doc, i + 1);
    }

    // 1. Single-token "common" all_terms search -> 10,000 hits in < 2000 ms (using ArenaAllocator like Executor;
    //    old quadratic intersection took > 10,000 ms)
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
        const hits = try ft.searchWithMode("acme", "common", .all_terms, arena.allocator());
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(testing.io).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expectEqual(@as(usize, 10_000), hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p00000", hits[0].bytes);
        try testing.expectEqualStrings("/orgs/acme/posts/p09999", hits[9_999].bytes);
        try testing.expect(elapsed_ms < 2000);
    }

    // 2. Duplicate-token "common common common" deduplicates to 1 token -> 10,000 hits in < 2000 ms
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
        const hits = try ft.searchWithMode("acme", "common common common", .all_terms, arena.allocator());
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(testing.io).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expectEqual(@as(usize, 10_000), hits.len);
        try testing.expect(elapsed_ms < 2000);
    }

    // 3. Two-token "common rare" all_terms search -> 5,000 hits in < 2000 ms
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
        const hits = try ft.searchWithMode("acme", "common rare", .all_terms, arena.allocator());
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(testing.io).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expectEqual(@as(usize, 5_000), hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p00000", hits[0].bytes);
        try testing.expectEqualStrings("/orgs/acme/posts/p04999", hits[4_999].bytes);
        try testing.expect(elapsed_ms < 2000);
    }

    // 4. Bounded search rejects exceeding max_candidates with error.BudgetExceeded
    try testing.expectError(
        error.BudgetExceeded,
        ft.searchWithModeBounded("acme", "common", .all_terms, 100, testing.allocator),
    );
    try testing.expectError(
        error.BudgetExceeded,
        ft.searchWithModeBounded("acme", "common rare", .all_terms, 100, testing.allocator),
    );
}

test "FulltextIndex vocabulary churn prunes empty posting sets and updates in O(T)" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9902);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_churn", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var sec_tracker = security.SecurityVersionTracker.init(1);
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, &sec_tracker, .{}, clock.clock());
    defer pe.deinit();

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();
    try ft.registerIndex(.{
        .id = 1,
        .name = "posts_body_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body", .direction = .asc }},
        .state = .ready,
    });

    const p = try Path.parse("/orgs/acme/posts/p1");
    // Replace a single doc 5 times with 1,000 fresh disjoint tokens each round -> must NOT accumulate 5,000 posting sets!
    for (0..5) |round| {
        var body_buf: std.ArrayList(u8) = .empty;
        defer body_buf.deinit(testing.allocator);
        for (0..1_000) |w| {
            try body_buf.print(testing.allocator, "r{d}w{d} ", .{ round, w });
        }
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = body_buf.items } },
        });
        defer doc.deinit(testing.allocator);
        try ft.indexDocumentDirect("acme", p, doc, round + 1);

        const part = ft.partitions.get("acme").?;
        try testing.expectEqual(@as(usize, 1_000), part.postings.count());
    }

    // Delete the single document -> ALL posting sets and token keys must be pruned to 0!
    const part = ft.partitions.get("acme").?;
    _ = try ft.applyDocumentUpdate("acme", part, p, null, 6);
    try testing.expectEqual(@as(usize, 0), part.postings.count());
    try testing.expectEqual(@as(usize, 0), part.doc_tokens.count());
}
