const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");
const pe_mod = @import("partition_engine.zig");
const query_ast = @import("../query/ast.zig");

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
pub const max_fulltext_tokens_per_doc: usize = 16_384;
pub const SearchError = Allocator.Error || error{BudgetExceeded};

const PostingSet = std.AutoHashMapUnmanaged(u32, u32);

pub const TermTf = struct {
    token: []const u8,
    tf: u32,
};

pub const DocTermStats = struct {
    dl: u32 = 0,
    terms: []TermTf = &.{},

    pub fn deinit(self: DocTermStats, allocator: Allocator) void {
        for (self.terms) |t| allocator.free(t.token);
        if (self.terms.len > 0) allocator.free(self.terms);
    }
};

pub const Bm25Hit = struct {
    path: Path,
    score: f32,

    pub fn deinit(self: Bm25Hit, allocator: Allocator) void {
        self.path.deinit(allocator);
    }
};

const CollectionInverted = struct {
    doc_count: u64 = 0,
    total_tokens: u64 = 0,
    postings: std.StringHashMapUnmanaged(PostingSet) = .empty,

    fn deinit(self: *CollectionInverted, allocator: Allocator) void {
        var pit = self.postings.iterator();
        while (pit.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.postings.deinit(allocator);
    }
};

fn extractDirectCollection(path: []const u8) []const u8 {
    if (path.len <= 1 or path[0] != '/' or path[path.len - 1] == '/') return "";
    var i: usize = path.len - 1;
    while (i > 0) : (i -= 1) {
        if (path[i] == '/') return path[0..i];
    }
    return "/";
}

fn removePostingEntry(
    allocator: Allocator,
    postings: *std.StringHashMapUnmanaged(PostingSet),
    token: []const u8,
    doc_id: u32,
) void {
    if (postings.getPtr(token)) |pset| {
        _ = pset.remove(doc_id);
        if (pset.count() == 0) {
            if (postings.fetchRemove(token)) |rm_tok| {
                var empty_set = rm_tok.value;
                empty_set.deinit(allocator);
                allocator.free(rm_tok.key);
            }
        }
    }
}

fn stageTermsIntoPostings(
    allocator: Allocator,
    postings: *std.StringHashMapUnmanaged(PostingSet),
    doc_id: u32,
    terms: []const TermTf,
) Allocator.Error!void {
    var staged: usize = 0;
    errdefer {
        for (terms[0..staged]) |tt| {
            if (postings.getPtr(tt.token)) |pset| {
                if (pset.get(doc_id)) |tf| {
                    if (tf == 0) removePostingEntry(allocator, postings, tt.token, doc_id);
                }
            }
        }
    }
    for (terms) |tt| {
        const gop_tok = try postings.getOrPut(allocator, tt.token);
        const created_tok = !gop_tok.found_existing;
        if (created_tok) {
            errdefer _ = postings.remove(tt.token);
            gop_tok.key_ptr.* = try allocator.dupe(u8, tt.token);
            gop_tok.value_ptr.* = .empty;
        }
        errdefer if (created_tok) {
            if (postings.fetchRemove(tt.token)) |rm_tok| {
                var empty_set = rm_tok.value;
                empty_set.deinit(allocator);
                allocator.free(rm_tok.key);
            }
        };

        const pset = gop_tok.value_ptr;
        const gop = try pset.getOrPut(allocator, doc_id);
        if (!gop.found_existing) {
            // Sentinel 0 marks newly staged entries (all committed TFs are >= 1) so rollback
            // removes only newly added postings and leaves existing entries untouched.
            gop.value_ptr.* = 0;
        }
        staged += 1;
    }
}

fn rollbackStagedTerms(
    allocator: Allocator,
    postings: *std.StringHashMapUnmanaged(PostingSet),
    doc_id: u32,
    terms: []const TermTf,
) void {
    for (terms) |tt| {
        if (postings.getPtr(tt.token)) |pset| {
            if (pset.get(doc_id)) |tf| {
                if (tf == 0) removePostingEntry(allocator, postings, tt.token, doc_id);
            }
        }
    }
}

fn commitStagedTerms(
    allocator: Allocator,
    postings: *std.StringHashMapUnmanaged(PostingSet),
    doc_id: u32,
    old_terms: []const TermTf,
    new_terms: []const TermTf,
) void {
    for (old_terms) |ot| {
        if (postings.getPtr(ot.token)) |pset| {
            if (pset.getPtr(doc_id)) |tf_ptr| {
                tf_ptr.* = 0;
            }
        }
    }
    for (new_terms) |tt| {
        if (postings.getPtr(tt.token)) |pset| {
            if (pset.getPtr(doc_id)) |tf_ptr| {
                tf_ptr.* = tt.tf;
            }
        }
    }
    for (old_terms) |ot| {
        if (postings.getPtr(ot.token)) |pset| {
            if (pset.get(doc_id)) |tf| {
                if (tf == 0) removePostingEntry(allocator, postings, ot.token, doc_id);
            }
        }
    }
}

fn removeDocFromCollectionInverted(
    allocator: Allocator,
    by_collection: *std.StringHashMapUnmanaged(CollectionInverted),
    direct_col: []const u8,
    doc_id: u32,
    stats: DocTermStats,
) void {
    if (stats.terms.len == 0 or stats.dl == 0) return;
    if (direct_col.len == 0) return;

    const col = by_collection.getPtr(direct_col) orelse return;
    col.doc_count -|= 1;
    col.total_tokens -|= stats.dl;
    for (stats.terms) |tt| {
        removePostingEntry(allocator, &col.postings, tt.token, doc_id);
    }
    if (col.doc_count == 0) {
        if (by_collection.fetchRemove(direct_col)) |rm| {
            var removed_col = rm.value;
            removed_col.deinit(allocator);
            allocator.free(rm.key);
        }
    }
}

fn clearCollectionInverted(
    allocator: Allocator,
    by_collection: *std.StringHashMapUnmanaged(CollectionInverted),
) void {
    var cit = by_collection.iterator();
    while (cit.next()) |e| {
        allocator.free(e.key_ptr.*);
        e.value_ptr.deinit(allocator);
    }
    by_collection.clearRetainingCapacity();
}

const ScopedInverted = struct {
    doc_count: u64 = 0,
    total_tokens: u64 = 0,
    postings: std.StringHashMapUnmanaged(PostingSet) = .empty,
    doc_entries: std.AutoHashMapUnmanaged(u32, DocTermStats) = .empty,
    by_collection: std.StringHashMapUnmanaged(CollectionInverted) = .empty,

    fn clear(self: *ScopedInverted, allocator: Allocator) void {
        var pit = self.postings.iterator();
        while (pit.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.postings.clearRetainingCapacity();

        var dit = self.doc_entries.valueIterator();
        while (dit.next()) |v| {
            v.deinit(allocator);
        }
        self.doc_entries.clearRetainingCapacity();
        clearCollectionInverted(allocator, &self.by_collection);
        self.doc_count = 0;
        self.total_tokens = 0;
    }

    fn deinit(self: *ScopedInverted, allocator: Allocator) void {
        self.clear(allocator);
        self.postings.deinit(allocator);
        self.doc_entries.deinit(allocator);
        self.by_collection.deinit(allocator);
    }

    fn removeDoc(self: *ScopedInverted, allocator: Allocator, doc_id: u32, direct_col: []const u8) ?DocTermStats {
        const removed = self.doc_entries.fetchRemove(doc_id) orelse return null;
        const old_stats = removed.value;
        self.doc_count -|= 1;
        self.total_tokens -|= old_stats.dl;
        removeDocFromCollectionInverted(allocator, &self.by_collection, direct_col, doc_id, old_stats);
        for (old_stats.terms) |tt| {
            removePostingEntry(allocator, &self.postings, tt.token, doc_id);
        }
        return old_stats;
    }
};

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
    doc_count: u64 = 0,
    total_tokens: u64 = 0,
    // Dense u32 doc-id interning tables (recycled via free_doc_ids on delete)
    doc_paths: std.ArrayListUnmanaged(?[]u8) = .empty,
    doc_lengths: std.ArrayListUnmanaged(u32) = .empty,
    doc_scopes: std.ArrayListUnmanaged(?u32) = .empty,
    free_doc_ids: std.ArrayListUnmanaged(u32) = .empty,
    // path_bytes (borrowed from doc_paths.items[doc_id].?) -> doc_id
    path_to_id: std.StringHashMapUnmanaged(u32) = .empty,
    // Interned direct-collection scope IDs (reclaimed via free_scope_ids when live count reaches 0)
    scope_names: std.ArrayListUnmanaged(?[]u8) = .empty,
    scope_live_counts: std.ArrayListUnmanaged(u32) = .empty,
    free_scope_ids: std.ArrayListUnmanaged(u32) = .empty,
    scope_to_id: std.StringHashMapUnmanaged(u32) = .empty,
    // token -> (doc_id -> term frequency tf)
    postings: std.StringHashMapUnmanaged(PostingSet) = .empty,
    // doc_id -> DocTermStats (dl + owned (token, tf) slice)
    doc_tokens: std.AutoHashMapUnmanaged(u32, DocTermStats) = .empty,
    // direct-collection inverted index scopes for O(df_collection) BM25 & RLS candidate queries
    by_collection: std.StringHashMapUnmanaged(CollectionInverted) = .empty,
    // per-field inverted index scopes for field-restricted Okapi BM25
    by_field: std.StringHashMapUnmanaged(ScopedInverted) = .empty,

    inline fn docPath(self: *const PartitionInverted, doc_id: u32) []const u8 {
        return self.doc_paths.items[doc_id].?;
    }

    inline fn docLength(self: *const PartitionInverted, scope_opt: ?*const ScopedInverted, doc_id: u32) u64 {
        if (scope_opt) |sc| {
            return if (sc.doc_entries.get(doc_id)) |ds| ds.dl else 1;
        }
        const dl = self.doc_lengths.items[doc_id];
        return if (dl > 0) dl else 1;
    }

    fn clear(self: *PartitionInverted, allocator: Allocator) void {
        var pit = self.postings.iterator();
        while (pit.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.postings.clearRetainingCapacity();

        var dit = self.doc_tokens.valueIterator();
        while (dit.next()) |v| {
            v.deinit(allocator);
        }
        self.doc_tokens.clearRetainingCapacity();
        clearCollectionInverted(allocator, &self.by_collection);

        var fit = self.by_field.iterator();
        while (fit.next()) |e| {
            allocator.free(e.key_ptr.*);
            e.value_ptr.deinit(allocator);
        }
        self.by_field.clearRetainingCapacity();

        self.path_to_id.clearRetainingCapacity();
        for (self.doc_paths.items) |p_opt| {
            if (p_opt) |p| allocator.free(p);
        }
        self.doc_paths.clearRetainingCapacity();
        self.doc_lengths.clearRetainingCapacity();
        self.doc_scopes.clearRetainingCapacity();
        self.free_doc_ids.clearRetainingCapacity();

        self.scope_to_id.clearRetainingCapacity();
        for (self.scope_names.items) |s_opt| {
            if (s_opt) |s| allocator.free(s);
        }
        self.scope_names.clearRetainingCapacity();
        self.scope_live_counts.clearRetainingCapacity();
        self.free_scope_ids.clearRetainingCapacity();

        self.doc_count = 0;
        self.total_tokens = 0;
    }

    fn deinit(self: *PartitionInverted, allocator: Allocator) void {
        self.clear(allocator);
        self.postings.deinit(allocator);
        self.doc_tokens.deinit(allocator);
        self.by_collection.deinit(allocator);
        self.by_field.deinit(allocator);
        self.path_to_id.deinit(allocator);
        self.doc_paths.deinit(allocator);
        self.doc_lengths.deinit(allocator);
        self.doc_scopes.deinit(allocator);
        self.free_doc_ids.deinit(allocator);
        self.scope_to_id.deinit(allocator);
        self.scope_names.deinit(allocator);
        self.scope_live_counts.deinit(allocator);
        self.free_scope_ids.deinit(allocator);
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
                        result_paths.appendAssumeCapacity(part.docPath(k.*));
                    }
                } else {
                    var comparisons: usize = 0;
                    var kit = base_set.keyIterator();
                    while (kit.next()) |k| {
                        const doc_id = k.*;
                        var in_all = true;
                        for (posting_sets, 0..) |pset, i| {
                            if (i == min_idx) continue;
                            comparisons += 1;
                            if (comparisons > max_search_comparisons) {
                                if (fail_on_budget) return error.BudgetExceeded;
                                in_all = false;
                                break;
                            }
                            if (!pset.contains(doc_id)) {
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
                            try result_paths.append(allocator, part.docPath(doc_id));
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
                            result_paths.appendAssumeCapacity(part.docPath(k.*));
                        }
                    }
                } else {
                    var seen: std.AutoHashMapUnmanaged(u32, void) = .empty;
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
                            const doc_id = k.*;
                            const gop = try seen.getOrPut(allocator, doc_id);
                            if (!gop.found_existing) {
                                if (result_paths.items.len >= eff_cap) {
                                    if (fail_on_budget) return error.BudgetExceeded;
                                    break :outer;
                                }
                                try result_paths.append(allocator, part.docPath(doc_id));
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

    pub fn freeBm25Hits(allocator: Allocator, hits: []Bm25Hit) void {
        for (hits) |h| h.deinit(allocator);
        allocator.free(hits);
    }

    /// Okapi BM25 ranking over `FulltextIndex` (per-field scope when `field_opt != null`,
    /// or global multi-field scope when `field_opt == null`).
    /// Returns up to `max_hits` results sorted deterministically by `(score DESC, path ASC)`.
    pub fn searchBm25Bounded(
        self: *const FulltextIndex,
        partition_id: []const u8,
        query_text: []const u8,
        field_opt: ?[]const u8,
        mode: MatchMode,
        k1: f32,
        b: f32,
        max_hits: usize,
        allocator: Allocator,
    ) SearchError![]Bm25Hit {
        const q_tokens = try tokenizeAlloc(allocator, query_text);
        defer freeTokenSlice(allocator, q_tokens);
        const qmode: query_ast.FulltextMatchMode = if (mode == .any_term) .any_term else .all_terms;
        return self.searchBm25BoundedScoped(
            allocator,
            partition_id,
            field_opt,
            q_tokens,
            qmode,
            k1,
            b,
            max_hits,
            null,
            false,
            true,
        );
    }

    /// Collection-scoped bounded Okapi BM25 ranking over `FulltextIndex`.
    /// - Filters candidate paths by `collection_path` prefix (and `shallow` direct-child check)
    ///   BEFORE scoring & truncating.
    /// - Computes collection-scoped `n_docs`, `avgdl`, and per-token `df` strictly over documents
    ///   matching `(collection_path, shallow)` when `collection_path != null` so sibling collections
    ///   never leak term-frequency statistics into BM25 scores.
    /// - When `field != null` and `!use_global_fallback` (declared-field index), requires an exact
    ///   `part.by_field` entry and returns empty immediately if absent (never falls back to global).
    /// - When `field == null` or `use_global_fallback == true` (all-fields index), reads
    ///   `part.postings` / `part.doc_tokens` directly so another collection's `by_field` never shadows it.
    /// - Uses bounded Top-K min-heap retention (`O(N log K)` time, `O(K)` retained hits).
    pub fn searchBm25BoundedScoped(
        self: *const FulltextIndex,
        allocator: Allocator,
        partition_id: []const u8,
        field: ?[]const u8,
        query_tokens: []const []const u8,
        match_mode: query_ast.FulltextMatchMode,
        k1: f32,
        b: f32,
        max_hits: usize,
        collection_path: ?[]const u8,
        shallow: bool,
        use_global_fallback: bool,
    ) SearchError![]Bm25Hit {
        @constCast(&self.rwlock).lockShared();
        defer @constCast(&self.rwlock).unlockShared();

        const part = self.partitions.get(partition_id) orelse return try allocator.alloc(Bm25Hit, 0);
        if (query_tokens.len == 0 or max_hits == 0) return try allocator.alloc(Bm25Hit, 0);

        // Deduplicate query_tokens to avoid double-scoring or duplicate posting lookups.
        var uniq_toks: std.ArrayList([]const u8) = .empty;
        defer uniq_toks.deinit(allocator);
        try uniq_toks.ensureTotalCapacity(allocator, query_tokens.len);
        for (query_tokens) |tok| {
            if (tok.len == 0) continue;
            var dup = false;
            for (uniq_toks.items) |prev| {
                if (std.mem.eql(u8, prev, tok)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) uniq_toks.appendAssumeCapacity(tok);
        }
        if (uniq_toks.items.len == 0) return try allocator.alloc(Bm25Hit, 0);

        const scope_opt: ?*const ScopedInverted = if (field != null and !use_global_fallback) blk_f: {
            const fld = field.?;
            if (fld.len == 0) return try allocator.alloc(Bm25Hit, 0);
            break :blk_f part.by_field.getPtr(fld) orelse return try allocator.alloc(Bm25Hit, 0);
        } else null;

        const scope_postings: *const std.StringHashMapUnmanaged(PostingSet) = if (scope_opt) |sc| &sc.postings else &part.postings;
        const scope_collections: *const std.StringHashMapUnmanaged(CollectionInverted) = if (scope_opt) |sc| &sc.by_collection else &part.by_collection;

        var comparisons: usize = 0;
        var n_docs: u64 = 0;
        var total_toks: u64 = 0;

        var single_map: [1]*const std.StringHashMapUnmanaged(PostingSet) = undefined;
        var multi_maps: std.ArrayList(*const std.StringHashMapUnmanaged(PostingSet)) = .empty;
        defer multi_maps.deinit(allocator);
        var posting_maps: []const *const std.StringHashMapUnmanaged(PostingSet) = &.{};

        const use_partition_wide = if (collection_path) |cp|
            (!shallow and (cp.len == 0 or std.mem.eql(u8, cp, "/")))
        else
            true;

        if (use_partition_wide) {
            n_docs = if (scope_opt) |sc| sc.doc_count else part.doc_count;
            total_toks = if (scope_opt) |sc| sc.total_tokens else part.total_tokens;
            single_map[0] = scope_postings;
            posting_maps = single_map[0..1];
        } else {
            const raw_cp = collection_path.?;
            const lookup_cp = if (raw_cp.len == 0) "/" else raw_cp;
            if (shallow) {
                const col = scope_collections.getPtr(lookup_cp) orelse return try allocator.alloc(Bm25Hit, 0);
                n_docs = col.doc_count;
                total_toks = col.total_tokens;
                single_map[0] = &col.postings;
                posting_maps = single_map[0..1];
            } else {
                var cit = scope_collections.iterator();
                while (cit.next()) |ce| {
                    comparisons += 1;
                    if (comparisons > max_search_comparisons) return error.BudgetExceeded;
                    const k = ce.key_ptr.*;
                    if (std.mem.eql(u8, k, lookup_cp) or (k.len > lookup_cp.len and std.mem.startsWith(u8, k, lookup_cp) and k[lookup_cp.len] == '/')) {
                        try multi_maps.append(allocator, &ce.value_ptr.postings);
                        n_docs += ce.value_ptr.doc_count;
                        total_toks += ce.value_ptr.total_tokens;
                    }
                }
                if (multi_maps.items.len == 0) return try allocator.alloc(Bm25Hit, 0);
                posting_maps = multi_maps.items;
            }
        }

        if (n_docs == 0 or total_toks == 0) return try allocator.alloc(Bm25Hit, 0);
        const avgdl: f64 = @as(f64, @floatFromInt(total_toks)) / @as(f64, @floatFromInt(n_docs));
        const k1_f: f64 = k1;
        const b_f: f64 = b;

        const ScoredPath = struct {
            path: []const u8,
            score: f32,

            fn isBetter(a: @This(), b_item: @This()) bool {
                if (a.score != b_item.score) return a.score > b_item.score;
                return std.mem.order(u8, a.path, b_item.path) == .lt;
            }

            fn worstFirst(_: void, a: @This(), b_item: @This()) std.math.Order {
                if (a.score != b_item.score) return std.math.order(a.score, b_item.score);
                return std.mem.order(u8, b_item.path, a.path);
            }
        };

        var top_k: std.PriorityQueue(ScoredPath, void, ScoredPath.worstFirst) = .empty;
        defer top_k.deinit(allocator);
        const top_k_reserve = @min(max_hits, @as(usize, @intCast(@min(n_docs, 256))));
        if (top_k_reserve > 0) {
            try top_k.ensureTotalCapacity(allocator, top_k_reserve);
        }

        const q_toks = uniq_toks.items;
        const q_dfs = try allocator.alloc(u64, q_toks.len);
        defer allocator.free(q_dfs);
        const idfs = try allocator.alloc(f64, q_toks.len);
        defer allocator.free(idfs);

        switch (match_mode) {
            .all_terms => {
                for (q_toks, 0..) |tok, i| {
                    var scoped_df: u64 = 0;
                    for (posting_maps) |pmap| {
                        if (pmap.getPtr(tok)) |ps| {
                            scoped_df += ps.count();
                        }
                    }
                    if (scoped_df == 0) return try allocator.alloc(Bm25Hit, 0);
                    q_dfs[i] = scoped_df;
                }
                precomputeOkapiIdf(q_dfs, n_docs, idfs);

                const psets = try allocator.alloc(*const PostingSet, q_toks.len);
                defer allocator.free(psets);
                const doc_tfs = try allocator.alloc(u32, q_toks.len);
                defer allocator.free(doc_tfs);
                var matched_count: usize = 0;
                for (posting_maps) |pmap| {
                    var min_idx: usize = 0;
                    var has_all = true;
                    for (q_toks, 0..) |tok, i| {
                        const ps = pmap.getPtr(tok) orelse {
                            has_all = false;
                            break;
                        };
                        if (ps.count() == 0) {
                            has_all = false;
                            break;
                        }
                        psets[i] = ps;
                        if (ps.count() < psets[min_idx].count()) min_idx = i;
                    }
                    if (!has_all) continue;

                    const base_set = psets[min_idx];
                    var it = base_set.iterator();
                    while (it.next()) |e| {
                        const doc_id = e.key_ptr.*;
                        var in_all = true;
                        for (psets, 0..) |ps, i| {
                            comparisons += 1;
                            if (comparisons > max_search_comparisons) return error.BudgetExceeded;
                            const tf_u32 = if (i == min_idx) e.value_ptr.* else (ps.get(doc_id) orelse {
                                in_all = false;
                                break;
                            });
                            doc_tfs[i] = tf_u32;
                        }
                        if (in_all) {
                            matched_count += 1;
                            if (matched_count > max_search_candidates) return error.BudgetExceeded;
                            const dl: u64 = part.docLength(scope_opt, doc_id);
                            const total_score = computeOkapiBm25WithIdfs(doc_tfs, idfs, avgdl, dl, k1_f, b_f);
                            const cand = ScoredPath{ .path = part.docPath(doc_id), .score = @floatCast(total_score) };
                            if (top_k.items.len < max_hits) {
                                try top_k.push(allocator, cand);
                            } else if (ScoredPath.isBetter(cand, top_k.peek().?)) {
                                _ = top_k.pop();
                                try top_k.push(allocator, cand);
                            }
                        }
                    }
                }
            },
            .any_term => {
                var max_tok_df: usize = 0;
                for (q_toks, 0..) |tok, i| {
                    var scoped_df: u64 = 0;
                    for (posting_maps) |pmap| {
                        if (pmap.getPtr(tok)) |ps| {
                            scoped_df += ps.count();
                        }
                    }
                    q_dfs[i] = scoped_df;
                    if (scoped_df > max_tok_df) max_tok_df = @intCast(@min(scoped_df, max_search_candidates));
                }
                precomputeOkapiIdf(q_dfs, n_docs, idfs);

                if (q_toks.len == 1) {
                    if (q_dfs[0] > 0) {
                        var matched_count: usize = 0;
                        for (posting_maps) |pmap| {
                            const ps = pmap.getPtr(q_toks[0]) orelse continue;
                            var it = ps.iterator();
                            while (it.next()) |e| {
                                comparisons += 1;
                                if (comparisons > max_search_comparisons) return error.BudgetExceeded;
                                matched_count += 1;
                                if (matched_count > max_search_candidates) return error.BudgetExceeded;
                                const doc_id = e.key_ptr.*;
                                const dl: u64 = part.docLength(scope_opt, doc_id);
                                const single_tf = [_]u32{e.value_ptr.*};
                                const total_score = computeOkapiBm25WithIdfs(&single_tf, idfs[0..1], avgdl, dl, k1_f, b_f);
                                const cand = ScoredPath{ .path = part.docPath(doc_id), .score = @floatCast(total_score) };
                                if (top_k.items.len < max_hits) {
                                    try top_k.push(allocator, cand);
                                } else if (ScoredPath.isBetter(cand, top_k.peek().?)) {
                                    _ = top_k.pop();
                                    try top_k.push(allocator, cand);
                                }
                            }
                        }
                    }
                } else {
                    var acc: std.AutoHashMapUnmanaged(u32, f64) = .empty;
                    defer acc.deinit(allocator);
                    const acc_reserve = @min(max_tok_df, 16_384);
                    if (acc_reserve > 0) {
                        try acc.ensureTotalCapacity(allocator, @intCast(acc_reserve));
                    }
                    const k1_plus_1 = k1_f + 1.0;
                    for (q_toks, 0..) |tok, ti| {
                        if (q_dfs[ti] == 0) continue;
                        const idf = idfs[ti];
                        for (posting_maps) |pmap| {
                            const ps = pmap.getPtr(tok) orelse continue;
                            var it = ps.iterator();
                            while (it.next()) |e| {
                                comparisons += 1;
                                if (comparisons > max_search_comparisons) return error.BudgetExceeded;
                                const doc_id = e.key_ptr.*;
                                const tf_f: f64 = @floatFromInt(e.value_ptr.*);
                                const dl_f: f64 = @floatFromInt(part.docLength(scope_opt, doc_id));
                                const denom_base: f64 = k1_f * (1.0 - b_f + b_f * (dl_f / avgdl));
                                const contrib = idf * ((tf_f * k1_plus_1) / (tf_f + denom_base));
                                const gop = try acc.getOrPut(allocator, doc_id);
                                if (!gop.found_existing) {
                                    if (acc.count() > max_search_candidates) return error.BudgetExceeded;
                                    gop.value_ptr.* = contrib;
                                } else {
                                    gop.value_ptr.* += contrib;
                                }
                            }
                        }
                    }
                    var ait = acc.iterator();
                    while (ait.next()) |e| {
                        const cand = ScoredPath{ .path = part.docPath(e.key_ptr.*), .score = @floatCast(e.value_ptr.*) };
                        if (top_k.items.len < max_hits) {
                            try top_k.push(allocator, cand);
                        } else if (ScoredPath.isBetter(cand, top_k.peek().?)) {
                            _ = top_k.pop();
                            try top_k.push(allocator, cand);
                        }
                    }
                }
            },
        }

        const out_len = top_k.items.len;
        if (out_len == 0) return try allocator.alloc(Bm25Hit, 0);

        const ordered = try allocator.alloc(ScoredPath, out_len);
        defer allocator.free(ordered);
        var fill_idx: usize = out_len;
        while (top_k.items.len > 0) {
            fill_idx -= 1;
            ordered[fill_idx] = top_k.pop().?;
        }

        const out = try allocator.alloc(Bm25Hit, out_len);
        var init_c: usize = 0;
        errdefer {
            for (out[0..init_c]) |h| h.deinit(allocator);
            allocator.free(out);
        }
        for (ordered, 0..) |s, i| {
            out[i] = .{
                .path = .{ .bytes = try allocator.dupe(u8, s.path) },
                .score = s.score,
            };
            init_c += 1;
        }
        return out;
    }

    /// Collects deduplicated candidate paths matching `query_text` (in `field_opt` or global scope)
    /// WITHOUT pre-RLS ranking, for strict post-RLS BM25 IDF scoring.
    pub fn collectStrictRlsCandidates(
        self: *const FulltextIndex,
        partition_id: []const u8,
        query_text: []const u8,
        field_opt: ?[]const u8,
        mode: MatchMode,
        allocator: Allocator,
    ) SearchError![]Path {
        const q_tokens = try tokenizeAlloc(allocator, query_text);
        defer freeTokenSlice(allocator, q_tokens);
        const qmode: query_ast.FulltextMatchMode = if (mode == .any_term) .any_term else .all_terms;
        const raw_paths = try self.collectStrictRlsCandidatesScoped(
            allocator,
            partition_id,
            field_opt,
            q_tokens,
            qmode,
            null,
            false,
            true,
            max_search_candidates,
            max_search_comparisons,
        );
        errdefer {
            for (raw_paths) |p| allocator.free(p);
            allocator.free(raw_paths);
        }
        const out = try allocator.alloc(Path, raw_paths.len);
        for (raw_paths, 0..) |pb, i| {
            out[i] = .{ .bytes = pb };
        }
        allocator.free(raw_paths);
        return out;
    }

    /// Collects deduplicated candidate path slices matching `query_tokens` (in `field` or global
    /// fallback scope), filtered by `(collection_path, shallow)` under `rwlock.lockShared()`, with
    /// strict `max_candidates` and `max_comparisons` budgets (`error.BudgetExceeded`).
    pub fn collectStrictRlsCandidatesScoped(
        self: *const FulltextIndex,
        allocator: Allocator,
        partition_id: []const u8,
        field: ?[]const u8,
        query_tokens: []const []const u8,
        match_mode: query_ast.FulltextMatchMode,
        collection_path: ?[]const u8,
        shallow: bool,
        use_global_fallback: bool,
        max_candidates: usize,
        max_comparisons: usize,
    ) SearchError![]const []u8 {
        @constCast(&self.rwlock).lockShared();
        defer @constCast(&self.rwlock).unlockShared();

        const part = self.partitions.get(partition_id) orelse return try allocator.alloc([]u8, 0);
        if (query_tokens.len == 0) return try allocator.alloc([]u8, 0);

        var uniq_toks: std.ArrayList([]const u8) = .empty;
        defer uniq_toks.deinit(allocator);
        try uniq_toks.ensureTotalCapacity(allocator, query_tokens.len);
        for (query_tokens) |tok| {
            if (tok.len == 0) continue;
            var dup = false;
            for (uniq_toks.items) |prev| {
                if (std.mem.eql(u8, prev, tok)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) uniq_toks.appendAssumeCapacity(tok);
        }
        if (uniq_toks.items.len == 0) return try allocator.alloc([]u8, 0);

        const scope_opt: ?*const ScopedInverted = if (field != null and !use_global_fallback) blk_f: {
            const fld = field.?;
            if (fld.len == 0) return try allocator.alloc([]u8, 0);
            break :blk_f part.by_field.getPtr(fld) orelse return try allocator.alloc([]u8, 0);
        } else null;
        const scope_postings: *const std.StringHashMapUnmanaged(PostingSet) = if (scope_opt) |sc| &sc.postings else &part.postings;
        const scope_collections: *const std.StringHashMapUnmanaged(CollectionInverted) = if (scope_opt) |sc| &sc.by_collection else &part.by_collection;

        var comparisons: usize = 0;
        var single_map: [1]*const std.StringHashMapUnmanaged(PostingSet) = undefined;
        var multi_maps: std.ArrayList(*const std.StringHashMapUnmanaged(PostingSet)) = .empty;
        defer multi_maps.deinit(allocator);
        var posting_maps: []const *const std.StringHashMapUnmanaged(PostingSet) = &.{};

        const use_partition_wide = if (collection_path) |cp|
            (!shallow and (cp.len == 0 or std.mem.eql(u8, cp, "/")))
        else
            true;

        if (use_partition_wide) {
            single_map[0] = scope_postings;
            posting_maps = single_map[0..1];
        } else {
            const raw_cp = collection_path.?;
            const lookup_cp = if (raw_cp.len == 0) "/" else raw_cp;
            if (shallow) {
                const col = scope_collections.getPtr(lookup_cp) orelse return try allocator.alloc([]u8, 0);
                single_map[0] = &col.postings;
                posting_maps = single_map[0..1];
            } else {
                var cit = scope_collections.iterator();
                while (cit.next()) |ce| {
                    comparisons += 1;
                    if (comparisons > max_comparisons) return error.BudgetExceeded;
                    const k = ce.key_ptr.*;
                    if (std.mem.eql(u8, k, lookup_cp) or (k.len > lookup_cp.len and std.mem.startsWith(u8, k, lookup_cp) and k[lookup_cp.len] == '/')) {
                        try multi_maps.append(allocator, &ce.value_ptr.postings);
                    }
                }
                if (multi_maps.items.len == 0) return try allocator.alloc([]u8, 0);
                posting_maps = multi_maps.items;
            }
        }

        var result_paths: std.ArrayList([]const u8) = .empty;
        defer result_paths.deinit(allocator);

        const q_toks = uniq_toks.items;

        switch (match_mode) {
            .all_terms => {
                const psets = try allocator.alloc(*const PostingSet, q_toks.len);
                defer allocator.free(psets);
                for (posting_maps) |pmap| {
                    var min_idx: usize = 0;
                    var has_all = true;
                    for (q_toks, 0..) |tok, i| {
                        const ps = pmap.getPtr(tok) orelse {
                            has_all = false;
                            break;
                        };
                        if (ps.count() == 0) {
                            has_all = false;
                            break;
                        }
                        psets[i] = ps;
                        if (ps.count() < psets[min_idx].count()) min_idx = i;
                    }
                    if (!has_all) continue;

                    var kit = psets[min_idx].keyIterator();
                    while (kit.next()) |k| {
                        comparisons += 1;
                        if (comparisons > max_comparisons) return error.BudgetExceeded;
                        const doc_id = k.*;
                        var ok = true;
                        for (psets, 0..) |ps, i| {
                            if (i == min_idx) continue;
                            comparisons += 1;
                            if (comparisons > max_comparisons) return error.BudgetExceeded;
                            if (!ps.contains(doc_id)) {
                                ok = false;
                                break;
                            }
                        }
                        if (ok) {
                            if (result_paths.items.len >= max_candidates) return error.BudgetExceeded;
                            try result_paths.append(allocator, part.docPath(doc_id));
                        }
                    }
                }
            },
            .any_term => {
                var seen: std.AutoHashMapUnmanaged(u32, void) = .empty;
                defer seen.deinit(allocator);
                for (posting_maps) |pmap| {
                    for (q_toks) |tok| {
                        const ps = pmap.getPtr(tok) orelse continue;
                        var kit = ps.keyIterator();
                        while (kit.next()) |k| {
                            comparisons += 1;
                            if (comparisons > max_comparisons) return error.BudgetExceeded;
                            const doc_id = k.*;
                            const gop = try seen.getOrPut(allocator, doc_id);
                            if (!gop.found_existing) {
                                if (result_paths.items.len >= max_candidates) return error.BudgetExceeded;
                                try result_paths.append(allocator, part.docPath(doc_id));
                            }
                        }
                    }
                }
            },
        }

        std.mem.sort([]const u8, result_paths.items, {}, struct {
            fn lessThan(_: void, a: []const u8, b_item: []const u8) bool {
                return std.mem.order(u8, a, b_item) == .lt;
            }
        }.lessThan);

        const out = try allocator.alloc([]u8, result_paths.items.len);
        var init_c: usize = 0;
        errdefer {
            for (out[0..init_c]) |p| allocator.free(p);
            allocator.free(out);
        }
        for (result_paths.items, 0..) |pb, i| {
            out[i] = try allocator.dupe(u8, pb);
            init_c += 1;
        }
        return out;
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
        // 1. Single-pass extraction of per-field + global (token, tf) stats for matching fulltext defs
        const FieldStatPair = struct {
            name: []const u8,
            stats: DocTermStats,
            created_field: bool = false,
            created_col: bool = false,
            staged_postings: bool = false,
            staged_col: bool = false,
        };
        var field_stats: std.ArrayList(FieldStatPair) = .empty;
        defer {
            for (field_stats.items) |fs| {
                fs.stats.deinit(self.allocator);
            }
            field_stats.deinit(self.allocator);
        }

        var new_global: DocTermStats = .{};
        var new_global_owned = true;
        defer if (new_global_owned) new_global.deinit(self.allocator);

        if (new_doc_opt) |doc| {
            if (doc == .object) {
                var seen_fields: std.StringHashMapUnmanaged(void) = .empty;
                defer seen_fields.deinit(self.allocator);
                var has_all_fields_def = false;

                for (self.defs.items) |def| {
                    if (!BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, record_path)) continue;
                    if (def.fields.len == 0) {
                        has_all_fields_def = true;
                    } else {
                        for (def.fields) |f| {
                            const fgop = try seen_fields.getOrPut(self.allocator, f.name);
                            if (fgop.found_existing) continue;
                            const fv = index_mod.getFieldByName(doc, f.name);
                            if (fv == .absent) continue;
                            const fstats = try collectValueTokenStats(self.allocator, fv);
                            errdefer fstats.deinit(self.allocator);
                            if (fstats.terms.len > 0 and fstats.dl > 0) {
                                try field_stats.append(self.allocator, .{ .name = f.name, .stats = fstats });
                            } else {
                                fstats.deinit(self.allocator);
                            }
                        }
                    }
                }

                if (has_all_fields_def) {
                    new_global = try collectValueTokenStats(self.allocator, doc);
                } else if (field_stats.items.len == 1) {
                    // Single declared field: clone stats directly without re-tokenizing
                    const src = field_stats.items[0].stats;
                    const cloned_terms = try self.allocator.alloc(TermTf, src.terms.len);
                    var ci: usize = 0;
                    errdefer {
                        for (cloned_terms[0..ci]) |t| self.allocator.free(t.token);
                        self.allocator.free(cloned_terms);
                    }
                    for (src.terms, 0..) |tt, idx| {
                        cloned_terms[idx] = .{ .token = try self.allocator.dupe(u8, tt.token), .tf = tt.tf };
                        ci += 1;
                    }
                    new_global = .{ .dl = src.dl, .terms = cloned_terms };
                } else if (field_stats.items.len > 1) {
                    // Multiple declared fields: merge already-tokenized per-field stats without re-tokenizing
                    var global_counts: std.StringHashMapUnmanaged(u32) = .empty;
                    defer {
                        var kit = global_counts.keyIterator();
                        while (kit.next()) |k| self.allocator.free(k.*);
                        global_counts.deinit(self.allocator);
                    }
                    var global_dl: u32 = 0;
                    for (field_stats.items) |fs| {
                        global_dl +|= fs.stats.dl;
                        for (fs.stats.terms) |tt| {
                            if (global_counts.getPtr(tt.token)) |tf_ptr| {
                                tf_ptr.* +|= tt.tf;
                            } else if (global_counts.count() < max_fulltext_tokens_per_doc) {
                                const dup = try self.allocator.dupe(u8, tt.token);
                                errdefer self.allocator.free(dup);
                                try global_counts.put(self.allocator, dup, tt.tf);
                            }
                        }
                    }
                    if (global_counts.count() > 0 and global_dl > 0) {
                        const terms = try self.allocator.alloc(TermTf, global_counts.count());
                        var ti: usize = 0;
                        var it = global_counts.iterator();
                        while (it.next()) |e| {
                            terms[ti] = .{ .token = e.key_ptr.*, .tf = e.value_ptr.* };
                            ti += 1;
                        }
                        global_counts.clearRetainingCapacity();
                        new_global = .{ .dl = global_dl, .terms = terms };
                    }
                }
            }
        }

        // 2. Compute symmetric difference of tokens in O(T_old + T_new) only when hooks exist
        //    (done before mutating `part` so OOM here leaves index completely untouched).
        const existing_doc_id = part.path_to_id.get(record_path.bytes);
        const new_global_non_empty = new_global.terms.len > 0 and new_global.dl > 0;
        if (!new_global_non_empty and existing_doc_id == null) {
            return 0;
        }

        var changed: std.ArrayList([]const u8) = .empty;
        defer changed.deinit(self.allocator);
        var changed_set: std.StringHashMapUnmanaged(void) = .empty;
        defer changed_set.deinit(self.allocator);

        if (self.hooks.items.len > 0) {
            const existing_terms: []const TermTf = if (existing_doc_id) |did|
                (if (part.doc_tokens.get(did)) |og| og.terms else &.{})
            else
                &.{};

            var old_set: std.StringHashMapUnmanaged(void) = .empty;
            defer old_set.deinit(self.allocator);
            try old_set.ensureTotalCapacity(self.allocator, @intCast(existing_terms.len));
            for (existing_terms) |ot| {
                old_set.putAssumeCapacity(ot.token, {});
            }

            var new_set: std.StringHashMapUnmanaged(void) = .empty;
            defer new_set.deinit(self.allocator);
            try new_set.ensureTotalCapacity(self.allocator, @intCast(new_global.terms.len));
            for (new_global.terms) |nt| {
                new_set.putAssumeCapacity(nt.token, {});
            }

            for (existing_terms) |ot| {
                if (!new_set.contains(ot.token)) {
                    try changed.append(self.allocator, ot.token);
                    try changed_set.put(self.allocator, ot.token, {});
                }
            }
            for (new_global.terms) |nt| {
                if (!old_set.contains(nt.token)) {
                    try changed.append(self.allocator, nt.token);
                    try changed_set.put(self.allocator, nt.token, {});
                }
            }
        }

        // 3. Fallible staging phase: allocate interned doc_id/scope_id and stage all new postings,
        //    collections, fields, and doc_tokens/doc_entries capacity BEFORE mutating or removing
        //    any existing entries. Any OOM here rolls back with zero allocations and leaves any
        //    existing document intact!
        const direct_col = extractDirectCollection(record_path.bytes);

        const old_scope_id: ?u32 = if (existing_doc_id) |did| part.doc_scopes.items[did] else null;
        var doc_id: u32 = existing_doc_id orelse 0;
        var new_path_dup: ?[]u8 = null;
        var staged_reused_id: ?u32 = null;
        var staged_appended_slot = false;
        var staged_reused_scope_id: ?u32 = null;
        var staged_appended_scope = false;
        var target_scope_id: ?u32 = null;
        var staged_global_postings = false;
        var created_global_col = false;
        var staged_global_col = false;
        errdefer {
            for (field_stats.items) |*fs| {
                if (part.by_field.getPtr(fs.name)) |sc| {
                    if (fs.staged_col) {
                        if (sc.by_collection.getPtr(direct_col)) |col| {
                            rollbackStagedTerms(self.allocator, &col.postings, doc_id, fs.stats.terms);
                        }
                    }
                    if (fs.created_col) {
                        if (sc.by_collection.fetchRemove(direct_col)) |rm_c| {
                            var empty_col = rm_c.value;
                            empty_col.deinit(self.allocator);
                            self.allocator.free(rm_c.key);
                        }
                    }
                    if (fs.staged_postings) {
                        rollbackStagedTerms(self.allocator, &sc.postings, doc_id, fs.stats.terms);
                    }
                    if (fs.created_field) {
                        if (part.by_field.fetchRemove(fs.name)) |rm_f| {
                            var empty_sc = rm_f.value;
                            empty_sc.deinit(self.allocator);
                            self.allocator.free(rm_f.key);
                        }
                    }
                }
            }
            if (staged_global_col) {
                if (part.by_collection.getPtr(direct_col)) |col| {
                    rollbackStagedTerms(self.allocator, &col.postings, doc_id, new_global.terms);
                }
            }
            if (created_global_col) {
                if (part.by_collection.fetchRemove(direct_col)) |rm_c| {
                    var empty_col = rm_c.value;
                    empty_col.deinit(self.allocator);
                    self.allocator.free(rm_c.key);
                }
            }
            if (staged_global_postings) {
                rollbackStagedTerms(self.allocator, &part.postings, doc_id, new_global.terms);
            }
            if (staged_reused_scope_id) |rsid| {
                const sname = part.scope_names.items[rsid].?;
                _ = part.scope_to_id.remove(sname);
                self.allocator.free(sname);
                part.scope_names.items[rsid] = null;
                part.scope_live_counts.items[rsid] = 0;
                part.free_scope_ids.appendAssumeCapacity(rsid);
            }
            if (staged_appended_scope) {
                const popped = part.scope_names.pop().?.?;
                _ = part.scope_live_counts.pop();
                _ = part.scope_to_id.remove(popped);
                self.allocator.free(popped);
            }
            if (new_path_dup) |pk| {
                self.allocator.free(pk);
                new_path_dup = null;
            }
            if (staged_appended_slot) {
                _ = part.doc_paths.pop();
                _ = part.doc_lengths.pop();
                _ = part.doc_scopes.pop();
            }
            if (staged_reused_id) |rid| {
                part.free_doc_ids.appendAssumeCapacity(rid);
            }
        }

        if (new_global_non_empty) {
            if (existing_doc_id == null) {
                try part.path_to_id.ensureUnusedCapacity(self.allocator, 1);
                try part.doc_tokens.ensureUnusedCapacity(self.allocator, 1);
                new_path_dup = try self.allocator.dupe(u8, record_path.bytes);

                if (part.free_doc_ids.items.len > 0) {
                    doc_id = part.free_doc_ids.pop().?;
                    staged_reused_id = doc_id;
                } else {
                    try part.doc_paths.ensureUnusedCapacity(self.allocator, 1);
                    try part.doc_lengths.ensureUnusedCapacity(self.allocator, 1);
                    try part.doc_scopes.ensureUnusedCapacity(self.allocator, 1);
                    doc_id = @intCast(part.doc_paths.items.len);
                    part.doc_paths.appendAssumeCapacity(null);
                    part.doc_lengths.appendAssumeCapacity(0);
                    part.doc_scopes.appendAssumeCapacity(null);
                    staged_appended_slot = true;
                }
            }

            if (direct_col.len > 0) {
                if (part.scope_to_id.get(direct_col)) |sid| {
                    target_scope_id = sid;
                } else if (part.free_scope_ids.items.len > 0) {
                    try part.scope_to_id.ensureUnusedCapacity(self.allocator, 1);
                    const sdup = try self.allocator.dupe(u8, direct_col);
                    const sid = part.free_scope_ids.pop().?;
                    part.scope_names.items[sid] = sdup;
                    part.scope_live_counts.items[sid] = 0;
                    part.scope_to_id.putAssumeCapacityNoClobber(sdup, sid);
                    target_scope_id = sid;
                    staged_reused_scope_id = sid;
                } else {
                    try part.scope_names.ensureUnusedCapacity(self.allocator, 1);
                    try part.scope_live_counts.ensureUnusedCapacity(self.allocator, 1);
                    try part.scope_to_id.ensureUnusedCapacity(self.allocator, 1);
                    const sdup = try self.allocator.dupe(u8, direct_col);
                    const sid: u32 = @intCast(part.scope_names.items.len);
                    part.scope_names.appendAssumeCapacity(sdup);
                    part.scope_live_counts.appendAssumeCapacity(0);
                    part.scope_to_id.putAssumeCapacityNoClobber(sdup, sid);
                    target_scope_id = sid;
                    staged_appended_scope = true;
                }
            }

            try stageTermsIntoPostings(self.allocator, &part.postings, doc_id, new_global.terms);
            staged_global_postings = true;

            if (direct_col.len > 0) {
                const cgop = try part.by_collection.getOrPut(self.allocator, direct_col);
                if (!cgop.found_existing) {
                    errdefer _ = part.by_collection.remove(direct_col);
                    cgop.key_ptr.* = try self.allocator.dupe(u8, direct_col);
                    cgop.value_ptr.* = .{};
                    created_global_col = true;
                }
                try stageTermsIntoPostings(self.allocator, &cgop.value_ptr.postings, doc_id, new_global.terms);
                staged_global_col = true;
            }
        } else {
            // Deleting an existing doc: reserve free-list capacity before infallible commit.
            try part.free_doc_ids.ensureUnusedCapacity(self.allocator, 1);
        }

        if (old_scope_id != null and old_scope_id != target_scope_id) {
            // Reserve recycled scope-id capacity before infallible commit in case old scope hits 0 live docs.
            try part.free_scope_ids.ensureUnusedCapacity(self.allocator, 1);
        }

        for (field_stats.items) |*fs| {
            if (fs.stats.terms.len == 0 or fs.stats.dl == 0) continue;
            const sgop = try part.by_field.getOrPut(self.allocator, fs.name);
            if (!sgop.found_existing) {
                errdefer _ = part.by_field.remove(fs.name);
                sgop.key_ptr.* = try self.allocator.dupe(u8, fs.name);
                sgop.value_ptr.* = .{};
                fs.created_field = true;
            }
            const sc = sgop.value_ptr;
            try stageTermsIntoPostings(self.allocator, &sc.postings, doc_id, fs.stats.terms);
            fs.staged_postings = true;

            if (direct_col.len > 0) {
                const cgop = try sc.by_collection.getOrPut(self.allocator, direct_col);
                if (!cgop.found_existing) {
                    errdefer _ = sc.by_collection.remove(direct_col);
                    cgop.key_ptr.* = try self.allocator.dupe(u8, direct_col);
                    cgop.value_ptr.* = .{};
                    fs.created_col = true;
                }
                try stageTermsIntoPostings(self.allocator, &cgop.value_ptr.postings, doc_id, fs.stats.terms);
                fs.staged_col = true;
            }

            if (!sc.doc_entries.contains(doc_id)) {
                try sc.doc_entries.ensureUnusedCapacity(self.allocator, 1);
            }
        }

        // 4. Infallible commit phase (zero allocations): publish interned doc slot, swap
        //    doc_tokens/doc_entries, commit staged postings & collection stats, and prune
        //    removed old tokens, stale fields, and recycled doc IDs.
        var old_global: DocTermStats = .{};
        var old_global_owned = false;
        defer if (old_global_owned) old_global.deinit(self.allocator);

        if (new_global_non_empty) {
            if (new_path_dup) |pk| {
                part.doc_paths.items[doc_id] = pk;
                part.path_to_id.putAssumeCapacityNoClobber(pk, doc_id);
                new_path_dup = null;
            }
            part.doc_lengths.items[doc_id] = new_global.dl;
            part.doc_scopes.items[doc_id] = target_scope_id;
            if (old_scope_id != target_scope_id) {
                if (old_scope_id) |old_sid| {
                    part.scope_live_counts.items[old_sid] -= 1;
                    if (part.scope_live_counts.items[old_sid] == 0) {
                        const old_name = part.scope_names.items[old_sid].?;
                        _ = part.scope_to_id.remove(old_name);
                        self.allocator.free(old_name);
                        part.scope_names.items[old_sid] = null;
                        part.free_scope_ids.appendAssumeCapacity(old_sid);
                    }
                }
                if (target_scope_id) |new_sid| {
                    part.scope_live_counts.items[new_sid] += 1;
                }
            }

            if (part.doc_tokens.getPtr(doc_id)) |entry_ptr| {
                old_global = entry_ptr.*;
                old_global_owned = true;
                entry_ptr.* = new_global;
                new_global_owned = false;
            } else {
                part.doc_tokens.putAssumeCapacityNoClobber(doc_id, new_global);
                new_global_owned = false;
            }
        } else {
            if (part.doc_tokens.fetchRemove(doc_id)) |removed| {
                old_global = removed.value;
                old_global_owned = true;
            }
        }

        if (old_global_owned) {
            part.doc_count -|= 1;
            part.total_tokens -|= old_global.dl;
        }
        if (new_global_non_empty) {
            part.doc_count += 1;
            part.total_tokens += new_global.dl;
        }

        const old_global_terms: []const TermTf = if (old_global_owned) old_global.terms else &.{};
        const new_global_terms: []const TermTf = if (new_global_non_empty) new_global.terms else &.{};
        commitStagedTerms(self.allocator, &part.postings, doc_id, old_global_terms, new_global_terms);

        if (new_global_non_empty and direct_col.len > 0) {
            const col = part.by_collection.getPtr(direct_col).?;
            commitStagedTerms(self.allocator, &col.postings, doc_id, old_global_terms, new_global_terms);
            if (old_global_owned) {
                col.doc_count -|= 1;
                col.total_tokens -|= old_global.dl;
            }
            col.doc_count += 1;
            col.total_tokens += new_global.dl;
        } else if (old_global_owned) {
            removeDocFromCollectionInverted(self.allocator, &part.by_collection, direct_col, doc_id, old_global);
        }

        // 4b. Commit staged per-field stats and remove stale fields from previous document version
        for (field_stats.items) |*fs| {
            if (fs.stats.terms.len == 0 or fs.stats.dl == 0) continue;
            const sc = part.by_field.getPtr(fs.name).?;
            var old_fs: DocTermStats = .{};
            var has_old_fs = false;
            if (sc.doc_entries.getPtr(doc_id)) |entry_ptr| {
                old_fs = entry_ptr.*;
                has_old_fs = true;
                entry_ptr.* = fs.stats;
            } else {
                sc.doc_entries.putAssumeCapacityNoClobber(doc_id, fs.stats);
            }
            if (has_old_fs) {
                sc.doc_count -|= 1;
                sc.total_tokens -|= old_fs.dl;
            }
            sc.doc_count += 1;
            sc.total_tokens += fs.stats.dl;

            const old_f_terms: []const TermTf = if (has_old_fs) old_fs.terms else &.{};
            commitStagedTerms(self.allocator, &sc.postings, doc_id, old_f_terms, fs.stats.terms);
            if (direct_col.len > 0) {
                const col = sc.by_collection.getPtr(direct_col).?;
                commitStagedTerms(self.allocator, &col.postings, doc_id, old_f_terms, fs.stats.terms);
                if (has_old_fs) {
                    col.doc_count -|= 1;
                    col.total_tokens -|= old_fs.dl;
                }
                col.doc_count += 1;
                col.total_tokens += fs.stats.dl;
            }
            if (has_old_fs) old_fs.deinit(self.allocator);
            fs.stats = .{};
        }

        if (old_global_owned and part.by_field.count() > 0) {
            var has_empty_field = false;
            var fit = part.by_field.iterator();
            while (fit.next()) |fe| {
                var updated_this_field = false;
                for (field_stats.items) |fs| {
                    if (std.mem.eql(u8, fs.name, fe.key_ptr.*)) {
                        updated_this_field = true;
                        break;
                    }
                }
                if (!updated_this_field) {
                    if (fe.value_ptr.removeDoc(self.allocator, doc_id, direct_col)) |old_fs| {
                        old_fs.deinit(self.allocator);
                    }
                }
                if (fe.value_ptr.doc_count == 0 and fe.value_ptr.postings.count() == 0) {
                    has_empty_field = true;
                }
            }
            while (has_empty_field) {
                has_empty_field = false;
                var efit = part.by_field.iterator();
                while (efit.next()) |fe| {
                    if (fe.value_ptr.doc_count == 0 and fe.value_ptr.postings.count() == 0) {
                        const ef_name = fe.key_ptr.*;
                        if (part.by_field.fetchRemove(ef_name)) |rm_f| {
                            var sc = rm_f.value;
                            sc.deinit(self.allocator);
                            self.allocator.free(rm_f.key);
                        }
                        has_empty_field = true;
                        break;
                    }
                }
            }
        }

        if (!new_global_non_empty) {
            // Recycle deleted document slot so churn never grows doc_paths/doc_lengths unboundedly
            _ = part.path_to_id.remove(record_path.bytes);
            if (part.doc_paths.items[doc_id]) |p| {
                self.allocator.free(p);
                part.doc_paths.items[doc_id] = null;
            }
            part.doc_lengths.items[doc_id] = 0;
            part.doc_scopes.items[doc_id] = null;
            if (old_scope_id) |old_sid| {
                part.scope_live_counts.items[old_sid] -= 1;
                if (part.scope_live_counts.items[old_sid] == 0) {
                    const old_name = part.scope_names.items[old_sid].?;
                    _ = part.scope_to_id.remove(old_name);
                    self.allocator.free(old_name);
                    part.scope_names.items[old_sid] = null;
                    part.free_scope_ids.appendAssumeCapacity(old_sid);
                }
            }
            part.free_doc_ids.appendAssumeCapacity(doc_id);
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

    fn extractTokenStatsForRecord(self: *const FulltextIndex, record_path: Path, doc: Value, only_field: ?[]const u8) Allocator.Error!DocTermStats {
        if (doc != .object) return .{};

        var counts: std.StringHashMapUnmanaged(u32) = .empty;
        defer {
            var kit = counts.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            counts.deinit(self.allocator);
        }
        var dl: u32 = 0;

        if (only_field) |fld| {
            const fv = index_mod.getFieldByName(doc, fld);
            if (fv != .absent) {
                try collectValueTokenCounts(self.allocator, fv, &counts, &dl);
            }
        } else {
            for (self.defs.items) |def| {
                if (!BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, record_path)) continue;
                if (def.fields.len == 0) {
                    try collectValueTokenCounts(self.allocator, doc, &counts, &dl);
                } else {
                    for (def.fields) |f| {
                        const fv = index_mod.getFieldByName(doc, f.name);
                        if (fv != .absent) {
                            try collectValueTokenCounts(self.allocator, fv, &counts, &dl);
                        }
                    }
                }
            }
        }

        if (counts.count() == 0 or dl == 0) return .{};
        const terms = try self.allocator.alloc(TermTf, counts.count());
        var i: usize = 0;
        var it = counts.iterator();
        while (it.next()) |e| {
            terms[i] = .{ .token = e.key_ptr.*, .tf = e.value_ptr.* };
            i += 1;
        }
        counts.clearRetainingCapacity(); // ownership of keys transferred to `terms`
        return .{ .dl = dl, .terms = terms };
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
    var tok_buf: [128]u8 = undefined;
    var tok_len: usize = 0;

    for (text) |c| {
        const is_alnum = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c >= 0x80;
        if (is_alnum) {
            const lc = if (c >= 'A' and c <= 'Z') c + 32 else c;
            if (tok_len < 128) {
                tok_buf[tok_len] = lc;
                tok_len += 1;
            }
        } else if (tok_len > 0) {
            const tok_slice = tok_buf[0..tok_len];
            if (!set.contains(tok_slice)) {
                const dup = try allocator.dupe(u8, tok_slice);
                errdefer allocator.free(dup);
                try set.put(allocator, dup, {});
                try list.append(allocator, dup);
            }
            tok_len = 0;
        }
    }
    if (tok_len > 0) {
        const tok_slice = tok_buf[0..tok_len];
        if (!set.contains(tok_slice)) {
            const dup = try allocator.dupe(u8, tok_slice);
            errdefer allocator.free(dup);
            try set.put(allocator, dup, {});
            try list.append(allocator, dup);
        }
    }
}

pub fn collectValueTokenStats(allocator: Allocator, val: Value) Allocator.Error!DocTermStats {
    var counts: std.StringHashMapUnmanaged(u32) = .empty;
    defer {
        var kit = counts.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        counts.deinit(allocator);
    }
    var dl: u32 = 0;
    try collectValueTokenCounts(allocator, val, &counts, &dl);
    if (counts.count() == 0 or dl == 0) return .{};
    const terms = try allocator.alloc(TermTf, counts.count());
    var i: usize = 0;
    var it = counts.iterator();
    while (it.next()) |e| {
        terms[i] = .{ .token = e.key_ptr.*, .tf = e.value_ptr.* };
        i += 1;
    }
    counts.clearRetainingCapacity();
    return .{ .dl = dl, .terms = terms };
}

fn addTokenCount(
    allocator: Allocator,
    tok_slice: []const u8,
    counts: *std.StringHashMapUnmanaged(u32),
    dl: *u32,
) Allocator.Error!void {
    dl.* +|= 1;
    if (counts.getPtr(tok_slice)) |tf_ptr| {
        tf_ptr.* +|= 1;
    } else if (counts.count() < max_fulltext_tokens_per_doc) {
        const dup = try allocator.dupe(u8, tok_slice);
        errdefer allocator.free(dup);
        try counts.put(allocator, dup, 1);
    }
}

fn tokenizeIntoCounts(
    allocator: Allocator,
    text: []const u8,
    counts: *std.StringHashMapUnmanaged(u32),
    dl: *u32,
) Allocator.Error!void {
    var tok_buf: [128]u8 = undefined;
    var tok_len: usize = 0;

    for (text) |c| {
        const is_alnum = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c >= 0x80;
        if (is_alnum) {
            const lc = if (c >= 'A' and c <= 'Z') c + 32 else c;
            if (tok_len < 128) {
                tok_buf[tok_len] = lc;
                tok_len += 1;
            }
        } else if (tok_len > 0) {
            try addTokenCount(allocator, tok_buf[0..tok_len], counts, dl);
            tok_len = 0;
        }
    }
    if (tok_len > 0) {
        try addTokenCount(allocator, tok_buf[0..tok_len], counts, dl);
    }
}

pub fn collectValueTokenCounts(
    allocator: Allocator,
    val: Value,
    counts: *std.StringHashMapUnmanaged(u32),
    dl: *u32,
) Allocator.Error!void {
    switch (val) {
        .string => |s| try tokenizeIntoCounts(allocator, s, counts, dl),
        .array => |items| {
            for (items) |it| {
                try collectValueTokenCounts(allocator, it, counts, dl);
            }
        },
        .object => |fields| {
            for (fields) |f| {
                try collectValueTokenCounts(allocator, f.value, counts, dl);
            }
        },
        else => {},
    }
}

fn streamTextQueryTfs(
    text: []const u8,
    q_tokens: []const []const u8,
    out_tfs: []u32,
    dl: *u32,
) void {
    var tok_buf: [128]u8 = undefined;
    var tok_len: usize = 0;

    for (text) |c| {
        const is_alnum = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c >= 0x80;
        if (is_alnum) {
            const lc = if (c >= 'A' and c <= 'Z') c + 32 else c;
            if (tok_len < 128) {
                tok_buf[tok_len] = lc;
                tok_len += 1;
            }
        } else if (tok_len > 0) {
            dl.* +|= 1;
            const tok_slice = tok_buf[0..tok_len];
            for (q_tokens, out_tfs) |qt, *tf| {
                if (qt.len == tok_slice.len and std.mem.eql(u8, qt, tok_slice)) {
                    tf.* +|= 1;
                }
            }
            tok_len = 0;
        }
    }
    if (tok_len > 0) {
        dl.* +|= 1;
        const tok_slice = tok_buf[0..tok_len];
        for (q_tokens, out_tfs) |qt, *tf| {
            if (qt.len == tok_slice.len and std.mem.eql(u8, qt, tok_slice)) {
                tf.* +|= 1;
            }
        }
    }
}

/// Zero-allocation streaming query-TF extractor over `val`.
/// Accumulates total document token length into `dl` and per-query-token frequencies into `out_tfs`
/// (caller must initialize `out_tfs`, typically `@memset(out_tfs, 0)`, with `out_tfs.len == q_tokens.len`).
/// Matches `collectValueTokenCounts` tokenization rules (ASCII case-folding, 128-byte cap) without
/// allocating a per-document token HashMap.
pub fn collectQueryTokenTfs(
    val: Value,
    q_tokens: []const []const u8,
    out_tfs: []u32,
    dl: *u32,
) void {
    std.debug.assert(q_tokens.len == out_tfs.len);
    switch (val) {
        .string => |s| streamTextQueryTfs(s, q_tokens, out_tfs, dl),
        .array => |items| {
            for (items) |it| {
                collectQueryTokenTfs(it, q_tokens, out_tfs, dl);
            }
        },
        .object => |fields| {
            for (fields) |f| {
                collectQueryTokenTfs(f.value, q_tokens, out_tfs, dl);
            }
        },
        else => {},
    }
}

/// Precomputes Okapi BM25 IDF values for `q_dfs` over a corpus of `n_docs` documents.
/// Entries with `df == 0` (or when `n_docs == 0`) are set to `0.0`.
pub fn precomputeOkapiIdf(q_dfs: []const u64, n_docs: u64, out_idfs: []f64) void {
    std.debug.assert(q_dfs.len == out_idfs.len);
    if (n_docs == 0) {
        @memset(out_idfs, 0.0);
        return;
    }
    const n_f: f64 = @floatFromInt(n_docs);
    for (q_dfs, out_idfs) |df, *out| {
        if (df == 0) {
            out.* = 0.0;
        } else {
            const df_f: f64 = @floatFromInt(df);
            out.* = @log(1.0 + (n_f - df_f + 0.5) / (df_f + 0.5));
        }
    }
}

/// Computes exact Okapi BM25 score using precomputed `q_idfs` (from `precomputeOkapiIdf`),
/// eliminating per-document `@log` calls. Bit-for-bit identical arithmetic to `computeOkapiBm25`.
pub fn computeOkapiBm25WithIdfs(
    q_tfs: []const u32,
    q_idfs: []const f64,
    avgdl: f64,
    dl: u64,
    k1: f64,
    b: f64,
) f64 {
    std.debug.assert(q_tfs.len == q_idfs.len);
    if (avgdl <= 0.0 or dl == 0) return 0.0;
    const dl_f: f64 = @floatFromInt(dl);
    const denom_base = k1 * (1.0 - b + b * (dl_f / avgdl));
    const k1_plus_1 = k1 + 1.0;
    var score: f64 = 0.0;
    for (q_tfs, q_idfs) |tf, idf| {
        if (tf == 0 or idf == 0.0) continue;
        const tf_f: f64 = @floatFromInt(tf);
        score += idf * ((tf_f * k1_plus_1) / (tf_f + denom_base));
    }
    return score;
}

/// Computes exact Okapi BM25 score for a document given query term frequencies `q_tfs`,
/// document frequencies `q_dfs`, corpus size `n_docs`, average document length `avgdl`,
/// document length `dl`, and BM25 parameters `(k1, b)`.
pub fn computeOkapiBm25(
    q_tfs: []const u32,
    q_dfs: []const u64,
    n_docs: u64,
    avgdl: f64,
    dl: u32,
    k1: f32,
    b: f32,
) f32 {
    if (n_docs == 0 or avgdl <= 0.0 or dl == 0) return 0.0;
    const n_f: f64 = @floatFromInt(n_docs);
    const dl_f: f64 = @floatFromInt(dl);
    const k1_f: f64 = k1;
    const b_f: f64 = b;
    const denom_base = k1_f * (1.0 - b_f + b_f * (dl_f / avgdl));
    var score: f64 = 0.0;
    for (q_tfs, q_dfs) |tf, df| {
        if (tf == 0 or df == 0) continue;
        const df_f: f64 = @floatFromInt(df);
        const tf_f: f64 = @floatFromInt(tf);
        const idf = @log(1.0 + (n_f - df_f + 0.5) / (df_f + 0.5));
        score += idf * ((tf_f * (k1_f + 1.0)) / (tf_f + denom_base));
    }
    return @floatCast(score);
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

test "FulltextIndex scoped RLS candidates, BM25 collection filter, all-fields fallback, and >16384 total tokens" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9903);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_scoped", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();

    // Register an ALL-FIELDS fulltext index (fields.len == 0) on posts and notes
    try ft.registerIndex(.{
        .id = 1,
        .name = "posts_all_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    });
    try ft.registerIndex(.{
        .id = 2,
        .name = "notes_all_ft",
        .collection_pattern = "/orgs/$orgId/notes/$noteId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    });

    const doc_post_1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "zig database engine" } },
    });
    defer doc_post_1.deinit(testing.allocator);
    const doc_post_2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "zig zig zig engine" } },
    });
    defer doc_post_2.deinit(testing.allocator);
    const doc_note_1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "zig zig zig zig zig engine" } },
    });
    defer doc_note_1.deinit(testing.allocator);

    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/posts/p1"), doc_post_1, 1);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/posts/p2"), doc_post_2, 2);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/notes/n1"), doc_note_1, 3);

    const q_toks = [_][]const u8{"zig"};

    // 1. All-fields fallback: field = "body" with use_global_fallback=true reads part.postings directly
    //    AND collection_path = "/orgs/acme/posts" filters out /orgs/acme/notes/n1 BEFORE scoring/truncating!
    {
        const hits = try ft.searchBm25BoundedScoped(
            testing.allocator,
            "acme",
            "body",
            &q_toks,
            .all_terms,
            1.2,
            0.75,
            1,
            "/orgs/acme/posts",
            false,
            true,
        );
        defer FulltextIndex.freeBm25Hits(testing.allocator, hits);
        try testing.expectEqual(@as(usize, 1), hits.len);
        // Without collection filtering, notes/n1 would win top-1; with collection_path="/orgs/acme/posts", posts/p2 wins!
        try testing.expectEqualStrings("/orgs/acme/posts/p2", hits[0].path.bytes);
    }

    // 2. collectStrictRlsCandidatesScoped filters by collection_path AND enforces budget caps
    {
        const cands = try ft.collectStrictRlsCandidatesScoped(
            testing.allocator,
            "acme",
            "body",
            &q_toks,
            .all_terms,
            "/orgs/acme/posts",
            false,
            true,
            10,
            100,
        );
        defer {
            for (cands) |p| testing.allocator.free(p);
            testing.allocator.free(cands);
        }
        try testing.expectEqual(@as(usize, 2), cands.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", cands[0]);
        try testing.expectEqualStrings("/orgs/acme/posts/p2", cands[1]);
    }
    // Exceeding max_candidates returns BudgetExceeded
    try testing.expectError(
        error.BudgetExceeded,
        ft.collectStrictRlsCandidatesScoped(testing.allocator, "acme", "body", &q_toks, .all_terms, "/orgs/acme/posts", false, true, 1, 100),
    );
    // Exceeding max_comparisons returns BudgetExceeded
    try testing.expectError(
        error.BudgetExceeded,
        ft.collectStrictRlsCandidatesScoped(testing.allocator, "acme", "body", &q_toks, .all_terms, "/orgs/acme/posts", false, true, 10, 1),
    );

    // 3. Long document with >16,384 total token occurrences still indexes late unique term ("needle")
    var long_buf: std.ArrayList(u8) = .empty;
    defer long_buf.deinit(testing.allocator);
    for (0..17_000) |_| {
        try long_buf.appendSlice(testing.allocator, "repeat ");
    }
    try long_buf.appendSlice(testing.allocator, "needle");

    const long_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = long_buf.items } },
    });
    defer long_doc.deinit(testing.allocator);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/posts/p_long"), long_doc, 4);

    const needle_toks = [_][]const u8{"needle"};
    const needle_cands = try ft.collectStrictRlsCandidatesScoped(
        testing.allocator,
        "acme",
        null,
        &needle_toks,
        .all_terms,
        "/orgs/acme/posts",
        false,
        true,
        10,
        100,
    );
    defer {
        for (needle_cands) |p| testing.allocator.free(p);
        testing.allocator.free(needle_cands);
    }
    try testing.expectEqual(@as(usize, 1), needle_cands.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p_long", needle_cands[0]);
}

test "FulltextIndex strict field scoping, cross-collection non-shadowing, shallow filter, and BM25 side-channel isolation" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9904);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_t2", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    var ft = FulltextIndex.init(testing.allocator, &pe);
    defer ft.deinit();

    // Collection 1 ("posts"): declared-field fulltext index on ["title", "subtitle"]
    try ft.registerIndex(.{
        .id = 1,
        .name = "posts_declared_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{ .{ .name = "title" }, .{ .name = "subtitle" } },
        .state = .ready,
    });
    // Collection 2 ("notes"): all-fields fulltext index (fields.len == 0)
    try ft.registerIndex(.{
        .id = 2,
        .name = "notes_all_ft",
        .collection_pattern = "/orgs/$orgId/notes/$noteId",
        .kind = .fulltext,
        .fields = &.{},
        .state = .ready,
    });
    // Subcollection ("posts/$postId/comments/$commentId"): declared-field index on ["title"]
    try ft.registerIndex(.{
        .id = 3,
        .name = "comments_ft",
        .collection_pattern = "/orgs/$orgId/posts/$postId/comments/$commentId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title" }},
        .state = .ready,
    });
    // Sibling collection ("secrets"): declared-field index on ["title"]
    try ft.registerIndex(.{
        .id = 4,
        .name = "secrets_ft",
        .collection_pattern = "/orgs/$orgId/secrets/$secretId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title" }},
        .state = .ready,
    });

    const post1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "quantum database" } },
    });
    defer post1.deinit(testing.allocator);
    const post2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "ordinary article about trees" } },
    });
    defer post2.deinit(testing.allocator);
    // Note has "quantum" in "title", indexed ONLY via all-fields index (not in by_field["title"])
    const note1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "quantum notes guide" } },
    });
    defer note1.deinit(testing.allocator);
    // Subcollection comment with very high TF for "quantum"
    const comment1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "quantum quantum quantum quantum quantum" } },
    });
    defer comment1.deinit(testing.allocator);

    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/posts/p1"), post1, 1);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/posts/p2"), post2, 2);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/notes/n1"), note1, 3);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/posts/p1/comments/c1"), comment1, 4);

    const q_quantum = [_][]const u8{"quantum"};

    // (a) Declared-field index queried on empty field "subtitle" (use_global_fallback=false) returns 0,
    //     NEVER falling back to part.postings where "quantum" exists in "title"!
    {
        const bm_hits = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "subtitle", &q_quantum, .all_terms, 1.2, 0.75, 10, "/orgs/acme/posts", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, bm_hits);
        try testing.expectEqual(@as(usize, 0), bm_hits.len);

        const cands = try ft.collectStrictRlsCandidatesScoped(testing.allocator, "acme", "subtitle", &q_quantum, .all_terms, "/orgs/acme/posts", true, false, 10, 100);
        defer {
            for (cands) |p| testing.allocator.free(p);
            testing.allocator.free(cands);
        }
        try testing.expectEqual(@as(usize, 0), cands.len);
    }

    // (b) Cross-collection by_field["title"] (populated by posts) does NOT shadow all-fields index on notes
    //     when use_global_fallback == true!
    {
        const bm_hits = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "title", &q_quantum, .all_terms, 1.2, 0.75, 10, "/orgs/acme/notes", true, true);
        defer FulltextIndex.freeBm25Hits(testing.allocator, bm_hits);
        try testing.expectEqual(@as(usize, 1), bm_hits.len);
        try testing.expectEqualStrings("/orgs/acme/notes/n1", bm_hits[0].path.bytes);

        const cands = try ft.collectStrictRlsCandidatesScoped(testing.allocator, "acme", "title", &q_quantum, .all_terms, "/orgs/acme/notes", true, true, 10, 100);
        defer {
            for (cands) |p| testing.allocator.free(p);
            testing.allocator.free(cands);
        }
        try testing.expectEqual(@as(usize, 1), cands.len);
        try testing.expectEqualStrings("/orgs/acme/notes/n1", cands[0]);
    }

    // (c) shallow == true excludes subcollection comments BEFORE Top-K truncation!
    var baseline_all_terms_score: f32 = 0.0;
    var baseline_any_term_score: f32 = 0.0;
    {
        // With shallow=false and max_hits=1, high-TF comment c1 wins Top-1
        const deep_hits = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "title", &q_quantum, .all_terms, 1.2, 0.75, 1, "/orgs/acme/posts", false, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, deep_hits);
        try testing.expectEqual(@as(usize, 1), deep_hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1/comments/c1", deep_hits[0].path.bytes);

        // With shallow=true and max_hits=1, subcollection c1 is excluded BEFORE Top-K so direct child p1 wins!
        const shallow_hits = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "title", &q_quantum, .all_terms, 1.2, 0.75, 1, "/orgs/acme/posts", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, shallow_hits);
        try testing.expectEqual(@as(usize, 1), shallow_hits.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", shallow_hits[0].path.bytes);
        baseline_all_terms_score = shallow_hits[0].score;

        const shallow_any = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "title", &q_quantum, .any_term, 1.2, 0.75, 1, "/orgs/acme/posts", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, shallow_any);
        try testing.expectEqual(@as(usize, 1), shallow_any.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", shallow_any[0].path.bytes);
        baseline_any_term_score = shallow_any[0].score;

        // collectStrictRlsCandidatesScoped with shallow=true also excludes subcollection c1
        const shallow_cands = try ft.collectStrictRlsCandidatesScoped(testing.allocator, "acme", "title", &q_quantum, .all_terms, "/orgs/acme/posts", true, false, 10, 100);
        defer {
            for (shallow_cands) |p| testing.allocator.free(p);
            testing.allocator.free(shallow_cands);
        }
        try testing.expectEqual(@as(usize, 1), shallow_cands.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", shallow_cands[0]);
    }

    // (d) Sibling collection docs in "/orgs/acme/secrets" MUST NOT alter bm25_score of "/orgs/acme/posts"!
    const secret_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "quantum classified payload with many extra tokens to skew avgdl and df" } },
    });
    defer secret_doc.deinit(testing.allocator);
    for (0..25) |i| {
        var sbuf: [64]u8 = undefined;
        const sp = try std.fmt.bufPrint(&sbuf, "/orgs/acme/secrets/s{d}", .{i});
        try ft.indexDocumentDirect("acme", try Path.parse(sp), secret_doc, 10 + i);
    }

    {
        const after_all = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "title", &q_quantum, .all_terms, 1.2, 0.75, 1, "/orgs/acme/posts", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, after_all);
        try testing.expectEqual(@as(usize, 1), after_all.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", after_all[0].path.bytes);
        try testing.expectEqual(baseline_all_terms_score, after_all[0].score);

        const after_any = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "title", &q_quantum, .any_term, 1.2, 0.75, 1, "/orgs/acme/posts", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, after_any);
        try testing.expectEqual(@as(usize, 1), after_any.len);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", after_any[0].path.bytes);
        try testing.expectEqual(baseline_any_term_score, after_any[0].score);
    }
}

test "FulltextIndex O(1) incremental collection-scoped BM25 stats with 10k sibling docs and zero leaks on churn" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    try testing.expectEqualStrings("/orgs/acme/articles", extractDirectCollection("/orgs/acme/articles/a1"));
    try testing.expectEqualStrings("/", extractDirectCollection("/doc1"));
    try testing.expectEqualStrings("", extractDirectCollection("/"));

    var rng = io_mod.Rng.init(9905);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_o1_col_stats", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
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
        .id = 1,
        .name = "articles_ft",
        .collection_pattern = "/orgs/$orgId/articles/$articleId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });
    try ft.registerIndex(.{
        .id = 2,
        .name = "logs_ft",
        .collection_pattern = "/orgs/$orgId/logs/$logId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });
    try ft.registerIndex(.{
        .id = 3,
        .name = "article_notes_ft",
        .collection_pattern = "/orgs/$orgId/articles/$articleId/notes/$noteId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });

    const a1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "needle alpha beta" } },
    });
    defer a1.deinit(testing.allocator);
    const a2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "needle needle gamma delta epsilon" } },
    });
    defer a2.deinit(testing.allocator);
    const a3 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "ordinary article without target" } },
    });
    defer a3.deinit(testing.allocator);
    const sub_note = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "needle needle needle subnote" } },
    });
    defer sub_note.deinit(testing.allocator);

    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1"), a1, 1);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a2"), a2, 2);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a3"), a3, 3);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1/notes/n1"), sub_note, 4);

    // Exact expected BM25 scores for shallow "/orgs/acme/articles":
    // 3 direct docs: dl(a1)=3 (tf=1), dl(a2)=5 (tf=2), dl(a3)=4 (tf=0); total_tokens=12, avgdl=4.0, df("needle")=2
    const exp_a1_shallow = computeOkapiBm25(&.{1}, &.{2}, 3, 4.0, 3, 1.2, 0.75);
    const exp_a2_shallow = computeOkapiBm25(&.{2}, &.{2}, 3, 4.0, 5, 1.2, 0.75);
    // Exact expected BM25 scores for recursive "/orgs/acme/articles" (includes subnote: dl=4, tf=3):
    // 4 recursive docs: total_tokens=16, avgdl=4.0, df("needle")=3
    const exp_sub_recursive = computeOkapiBm25(&.{3}, &.{3}, 4, 4.0, 4, 1.2, 0.75);

    // Populate 10,000 docs in sibling collection "/orgs/acme/logs/*"
    const sibling_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "sibling telemetry log entry with unrelated payload tokens" } },
    });
    defer sibling_doc.deinit(testing.allocator);

    const part = ft.partitions.get("acme").?;
    var pbuf: [64]u8 = undefined;
    for (0..10_000) |i| {
        const p_str = try std.fmt.bufPrint(&pbuf, "/orgs/acme/logs/l{d:0>5}", .{i});
        _ = try ft.applyDocumentUpdate("acme", part, try Path.parse(p_str), sibling_doc, 10 + i);
    }

    // Verify direct-collection inverted entries directly (ZERO ancestor prefix bloat)
    const body_scope = part.by_field.getPtr("body").?;
    try testing.expectEqual(@as(usize, 3), body_scope.by_collection.count());
    try testing.expect(body_scope.by_collection.get("/orgs/acme") == null);
    try testing.expect(body_scope.by_collection.get("/orgs") == null);
    try testing.expect(body_scope.by_collection.get("/") == null);
    const art_col = body_scope.by_collection.getPtr("/orgs/acme/articles").?;
    try testing.expectEqual(@as(u64, 3), art_col.doc_count);
    try testing.expectEqual(@as(u64, 12), art_col.total_tokens);
    try testing.expectEqual(@as(usize, 2), art_col.postings.get("needle").?.count());
    const sub_col = body_scope.by_collection.getPtr("/orgs/acme/articles/a1/notes").?;
    try testing.expectEqual(@as(u64, 1), sub_col.doc_count);
    try testing.expectEqual(@as(u64, 4), sub_col.total_tokens);
    try testing.expectEqual(@as(usize, 1), sub_col.postings.get("needle").?.count());

    // Verify searchBm25BoundedScoped returns exact collection-scoped scores without scanning 10k sibling docs
    const q_needle = [_][]const u8{"needle"};
    {
        const hits_all = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_needle, .all_terms, 1.2, 0.75, 10, "/orgs/acme/articles", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, hits_all);
        try testing.expectEqual(@as(usize, 2), hits_all.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", hits_all[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", hits_all[1].path.bytes);
        try testing.expectApproxEqAbs(exp_a2_shallow, hits_all[0].score, 1e-6);
        try testing.expectApproxEqAbs(exp_a1_shallow, hits_all[1].score, 1e-6);

        const hits_any = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_needle, .any_term, 1.2, 0.75, 10, "/orgs/acme/articles", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, hits_any);
        try testing.expectEqual(@as(usize, 2), hits_any.len);
        try testing.expectApproxEqAbs(exp_a2_shallow, hits_any[0].score, 1e-6);
        try testing.expectApproxEqAbs(exp_a1_shallow, hits_any[1].score, 1e-6);

        // Global fallback scope (use_global_fallback=true) also matches exact collection-scoped BM25 scores
        const hits_global = try ft.searchBm25BoundedScoped(testing.allocator, "acme", null, &q_needle, .all_terms, 1.2, 0.75, 10, "/orgs/acme/articles", true, true);
        defer FulltextIndex.freeBm25Hits(testing.allocator, hits_global);
        try testing.expectEqual(@as(usize, 2), hits_global.len);
        try testing.expectApproxEqAbs(exp_a2_shallow, hits_global[0].score, 1e-6);
        try testing.expectApproxEqAbs(exp_a1_shallow, hits_global[1].score, 1e-6);

        // Recursive search includes subnote with exact recursive stats
        const hits_rec = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_needle, .all_terms, 1.2, 0.75, 10, "/orgs/acme/articles", false, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, hits_rec);
        try testing.expectEqual(@as(usize, 3), hits_rec.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1/notes/n1", hits_rec[0].path.bytes);
        try testing.expectApproxEqAbs(exp_sub_recursive, hits_rec[0].score, 1e-6);

        // Non-existent collection returns empty immediately in O(1)
        const hits_missing = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_needle, .all_terms, 1.2, 0.75, 10, "/orgs/acme/nonexistent", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, hits_missing);
        try testing.expectEqual(@as(usize, 0), hits_missing.len);
    }

    // Update a2 to remove "needle" -> df drops to 1 and score updates accurately
    const a2_updated = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "replaced content gamma" } },
    });
    defer a2_updated.deinit(testing.allocator);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a2"), a2_updated, 20_000);
    const art_col_after = body_scope.by_collection.getPtr("/orgs/acme/articles").?;
    try testing.expectEqual(@as(usize, 1), art_col_after.postings.get("needle").?.count());
    try testing.expectEqual(@as(u64, 10), art_col_after.total_tokens);

    // Delete all articles & subnote -> "/orgs/acme/articles" and subcollection entries are pruned cleanly
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1"), null, 20_001);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a2"), null, 20_002);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a3"), null, 20_003);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1/notes/n1"), null, 20_004);
    try testing.expect(part.by_collection.get("/orgs/acme/articles") == null);
    try testing.expect(part.by_collection.get("/orgs/acme/articles/a1/notes") == null);
    try testing.expect(body_scope.by_collection.get("/orgs/acme/articles") == null);
    try testing.expect(body_scope.by_collection.get("/orgs/acme/articles/a1/notes") == null);
}

test "FulltextIndex direct-collection postings skip 10k shared-token sibling docs and support recursive subcollections" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9906);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_shared_sib", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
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
        .id = 1,
        .name = "articles_ft",
        .collection_pattern = "/orgs/$orgId/articles/$articleId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });
    try ft.registerIndex(.{
        .id = 2,
        .name = "other_ft",
        .collection_pattern = "/orgs/$orgId/other/$otherId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });
    try ft.registerIndex(.{
        .id = 3,
        .name = "articles_sub_ft",
        .collection_pattern = "/orgs/$orgId/articles/$articleId/sub/$subId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "body" }},
        .state = .ready,
    });

    const a1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared alpha" } },
    });
    defer a1.deinit(testing.allocator);
    const a2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared shared beta gamma" } },
    });
    defer a2.deinit(testing.allocator);
    const sub1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared shared shared sub" } },
    });
    defer sub1.deinit(testing.allocator);
    const sibling_shared = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared sibling noisy payload tokens" } },
    });
    defer sibling_shared.deinit(testing.allocator);

    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1"), a1, 1);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a2"), a2, 2);
    try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1/sub/s1"), sub1, 3);

    // Populate 10,000 docs in sibling collection "/orgs/acme/other" sharing the EXACT query token "shared"
    const part = ft.partitions.get("acme").?;
    var pbuf: [64]u8 = undefined;
    for (0..10_000) |i| {
        const p_str = try std.fmt.bufPrint(&pbuf, "/orgs/acme/other/o{d:0>5}", .{i});
        _ = try ft.applyDocumentUpdate("acme", part, try Path.parse(p_str), sibling_shared, 10 + i);
    }

    // Verify strictly 3 direct-collection entries (zero ancestor prefix amplification)
    const body_scope = part.by_field.getPtr("body").?;
    try testing.expectEqual(@as(usize, 3), part.by_collection.count());
    try testing.expectEqual(@as(usize, 3), body_scope.by_collection.count());
    try testing.expect(part.by_collection.get("/orgs/acme") == null);
    try testing.expect(part.by_collection.get("/orgs") == null);
    try testing.expect(part.by_collection.get("/") == null);
    try testing.expect(part.by_collection.get("/orgs/acme/articles/a1") == null);
    try testing.expectEqual(@as(usize, 10_000), body_scope.by_collection.getPtr("/orgs/acme/other").?.postings.get("shared").?.count());
    try testing.expectEqual(@as(usize, 2), body_scope.by_collection.getPtr("/orgs/acme/articles").?.postings.get("shared").?.count());
    try testing.expectEqual(@as(usize, 1), body_scope.by_collection.getPtr("/orgs/acme/articles/a1/sub").?.postings.get("shared").?.count());

    const q_shared = [_][]const u8{"shared"};

    // Tight max_comparisons=5 (<< 10,000 sibling postings) proves ZERO sibling postings are touched!
    {
        const shallow_cands = try ft.collectStrictRlsCandidatesScoped(
            testing.allocator,
            "acme",
            "body",
            &q_shared,
            .all_terms,
            "/orgs/acme/articles",
            true,
            false,
            10,
            5,
        );
        defer {
            for (shallow_cands) |p| testing.allocator.free(p);
            testing.allocator.free(shallow_cands);
        }
        try testing.expectEqual(@as(usize, 2), shallow_cands.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", shallow_cands[0]);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", shallow_cands[1]);

        const shallow_any_cands = try ft.collectStrictRlsCandidatesScoped(
            testing.allocator,
            "acme",
            null,
            &q_shared,
            .any_term,
            "/orgs/acme/articles",
            true,
            true,
            10,
            5,
        );
        defer {
            for (shallow_any_cands) |p| testing.allocator.free(p);
            testing.allocator.free(shallow_any_cands);
        }
        try testing.expectEqual(@as(usize, 2), shallow_any_cands.len);

        // shallow=false includes subcollection /orgs/acme/articles/a1/sub/s1 while STILL skipping 10,000 sibling postings!
        // Note: scanning the 3 by_collection entries counts against max_comparisons (3 collections + 3 docs = 6 <= 10 << 10,000).
        const rec_cands = try ft.collectStrictRlsCandidatesScoped(
            testing.allocator,
            "acme",
            "body",
            &q_shared,
            .all_terms,
            "/orgs/acme/articles",
            false,
            false,
            10,
            10,
        );
        defer {
            for (rec_cands) |p| testing.allocator.free(p);
            testing.allocator.free(rec_cands);
        }
        try testing.expectEqual(@as(usize, 3), rec_cands.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", rec_cands[0]);
        try testing.expectEqualStrings("/orgs/acme/articles/a1/sub/s1", rec_cands[1]);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", rec_cands[2]);

        // Recursive by_collection scan itself is strictly bounded by max_comparisons (< 3 collections -> BudgetExceeded)
        try testing.expectError(error.BudgetExceeded, ft.collectStrictRlsCandidatesScoped(
            testing.allocator,
            "acme",
            "body",
            &q_shared,
            .all_terms,
            "/orgs/acme/articles",
            false,
            false,
            10,
            2,
        ));
    }

    // Exact BM25 scores for shallow (2 docs: dl=2 tf=1, dl=4 tf=2 -> avgdl=3.0, df=2)
    // and recursive (3 docs: +sub dl=4 tf=3 -> total=10, avgdl=10/3, df=3) unaffected by 10,000 sibling "shared" docs!
    const exp_a1_shallow = computeOkapiBm25(&.{1}, &.{2}, 2, 3.0, 2, 1.2, 0.75);
    const exp_a2_shallow = computeOkapiBm25(&.{2}, &.{2}, 2, 3.0, 4, 1.2, 0.75);
    const exp_sub_rec = computeOkapiBm25(&.{3}, &.{3}, 3, 10.0 / 3.0, 4, 1.2, 0.75);
    const exp_a2_rec = computeOkapiBm25(&.{2}, &.{3}, 3, 10.0 / 3.0, 4, 1.2, 0.75);
    const exp_a1_rec = computeOkapiBm25(&.{1}, &.{3}, 3, 10.0 / 3.0, 2, 1.2, 0.75);

    {
        const shallow_hits = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_shared, .all_terms, 1.2, 0.75, 10, "/orgs/acme/articles", true, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, shallow_hits);
        try testing.expectEqual(@as(usize, 2), shallow_hits.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", shallow_hits[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", shallow_hits[1].path.bytes);
        try testing.expectApproxEqAbs(exp_a2_shallow, shallow_hits[0].score, 1e-6);
        try testing.expectApproxEqAbs(exp_a1_shallow, shallow_hits[1].score, 1e-6);

        const rec_all = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_shared, .all_terms, 1.2, 0.75, 10, "/orgs/acme/articles", false, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, rec_all);
        try testing.expectEqual(@as(usize, 3), rec_all.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1/sub/s1", rec_all[0].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/articles/a2", rec_all[1].path.bytes);
        try testing.expectEqualStrings("/orgs/acme/articles/a1", rec_all[2].path.bytes);
        try testing.expectApproxEqAbs(exp_sub_rec, rec_all[0].score, 1e-6);
        try testing.expectApproxEqAbs(exp_a2_rec, rec_all[1].score, 1e-6);
        try testing.expectApproxEqAbs(exp_a1_rec, rec_all[2].score, 1e-6);

        const rec_any = try ft.searchBm25BoundedScoped(testing.allocator, "acme", "body", &q_shared, .any_term, 1.2, 0.75, 10, "/orgs/acme/articles", false, false);
        defer FulltextIndex.freeBm25Hits(testing.allocator, rec_any);
        try testing.expectEqual(@as(usize, 3), rec_any.len);
        try testing.expectEqualStrings("/orgs/acme/articles/a1/sub/s1", rec_any[0].path.bytes);
        try testing.expectApproxEqAbs(exp_sub_rec, rec_any[0].score, 1e-6);
    }
}

test "FulltextIndex OOM rollback atomicity across PartitionInverted and ScopedInverted leaves zero leaks and exact stats" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9907);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_oom", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const base_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared baseline body text" } },
        .{ .key = "title", .value = .{ .string = "shared baseline title" } },
    });
    defer base_doc.deinit(testing.allocator);

    const new_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared fresh delta epsilon zeta" } },
        .{ .key = "title", .value = .{ .string = "shared novel alpha beta" } },
    });
    defer new_doc.deinit(testing.allocator);

    // Exhaustively inject OOM at every allocation point for inserting into both an existing
    // collection (/orgs/acme/articles/a2) and a brand-new collection (/orgs/acme/fresh/f1).
    const test_paths = [_][]const u8{
        "/orgs/acme/articles/a2",
        "/orgs/acme/fresh/f1",
    };

    for (test_paths) |target_path_str| {
        const target_path = try Path.parse(target_path_str);
        var fail_offset: usize = 0;
        var hit_oom_count: usize = 0;
        while (true) : (fail_offset += 1) {
            var failing = testing.FailingAllocator.init(testing.allocator, .{});
            var ft = FulltextIndex.init(failing.allocator(), &pe);
            defer {
                failing.fail_index = std.math.maxInt(usize);
                ft.deinit();
            }

            try ft.registerIndex(.{
                .id = 1,
                .name = "articles_ft",
                .collection_pattern = "/orgs/$orgId/articles/$articleId",
                .kind = .fulltext,
                .fields = &.{ .{ .name = "title" }, .{ .name = "body" } },
                .state = .ready,
            });
            try ft.registerIndex(.{
                .id = 2,
                .name = "fresh_ft",
                .collection_pattern = "/orgs/$orgId/fresh/$freshId",
                .kind = .fulltext,
                .fields = &.{ .{ .name = "title" }, .{ .name = "body" } },
                .state = .ready,
            });

            try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/articles/a1"), base_doc, 1);

            const part = ft.partitions.get("acme").?;
            const base_part_docs = part.doc_count;
            const base_part_tokens = part.total_tokens;
            const base_part_postings = part.postings.count();
            const base_title_docs = part.by_field.getPtr("title").?.doc_count;
            const base_title_tokens = part.by_field.getPtr("title").?.total_tokens;
            const base_body_docs = part.by_field.getPtr("body").?.doc_count;
            const base_body_tokens = part.by_field.getPtr("body").?.total_tokens;

            // Arm OOM at exact `alloc_index + fail_offset`
            failing.fail_index = failing.alloc_index + fail_offset;
            const res = ft.indexDocumentDirect("acme", target_path, new_doc, 2);
            failing.fail_index = std.math.maxInt(usize);

            if (res) |_| {
                // Succeeded once fail_offset exceeds total allocations for this insert
                try testing.expectEqual(base_part_docs + 1, part.doc_count);
                try testing.expectEqual(base_title_docs + 1, part.by_field.getPtr("title").?.doc_count);
                try testing.expectEqual(base_body_docs + 1, part.by_field.getPtr("body").?.doc_count);
                break;
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                hit_oom_count += 1;

                // Assert ZERO drifted stats and ZERO leftover postings/collections after OOM rollback!
                try testing.expectEqual(base_part_docs, part.doc_count);
                try testing.expectEqual(base_part_tokens, part.total_tokens);
                try testing.expectEqual(base_part_postings, part.postings.count());
                try testing.expectEqual(@as(usize, 1), part.doc_tokens.count());
                try testing.expectEqual(@as(usize, 1), part.path_to_id.count());
                try testing.expectEqual(@as(usize, 1), part.by_collection.count());
                try testing.expect(part.path_to_id.get(target_path_str) == null);
                try testing.expect(part.by_collection.get("/orgs/acme/fresh") == null);

                const art_global = part.by_collection.getPtr("/orgs/acme/articles").?;
                try testing.expectEqual(@as(u64, 1), art_global.doc_count);
                try testing.expectEqual(base_part_tokens, art_global.total_tokens);
                try testing.expectEqual(@as(usize, 1), art_global.postings.get("shared").?.count());
                try testing.expect(art_global.postings.get("novel") == null);
                try testing.expect(art_global.postings.get("zeta") == null);

                const title_sc = part.by_field.getPtr("title").?;
                try testing.expectEqual(base_title_docs, title_sc.doc_count);
                try testing.expectEqual(base_title_tokens, title_sc.total_tokens);
                try testing.expectEqual(@as(usize, 1), title_sc.by_collection.count());
                try testing.expectEqual(@as(u64, 1), title_sc.by_collection.getPtr("/orgs/acme/articles").?.doc_count);
                try testing.expect(title_sc.postings.get("novel") == null);

                const body_sc = part.by_field.getPtr("body").?;
                try testing.expectEqual(base_body_docs, body_sc.doc_count);
                try testing.expectEqual(base_body_tokens, body_sc.total_tokens);
                try testing.expectEqual(@as(usize, 1), body_sc.by_collection.count());
                try testing.expectEqual(@as(u64, 1), body_sc.by_collection.getPtr("/orgs/acme/articles").?.doc_count);
                try testing.expect(body_sc.postings.get("zeta") == null);
            }
        }
        try testing.expect(hit_oom_count > 10);
    }
}

test "FulltextIndex OOM rollback preserves existing document intact on replacement" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9911);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_oom_repl", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const old_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "shared oldtitle legacy" } },
        .{ .key = "body", .value = .{ .string = "shared oldbody alpha" } },
    });
    defer old_doc.deinit(testing.allocator);

    // Replacement changes tf of "shared", removes "oldtitle"/"oldbody"/"legacy"/"alpha",
    // drops "title" field, updates "body", and adds a brand-new "summary" field.
    const repl_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "shared shared shared newbody omega" } },
        .{ .key = "summary", .value = .{ .string = "fresh summary zeta" } },
    });
    defer repl_doc.deinit(testing.allocator);

    const doc_path = try Path.parse("/orgs/acme/articles/a1");
    var fail_offset: usize = 0;
    var hit_oom_count: usize = 0;
    while (true) : (fail_offset += 1) {
        var failing = testing.FailingAllocator.init(testing.allocator, .{});
        var ft = FulltextIndex.init(failing.allocator(), &pe);
        defer {
            failing.fail_index = std.math.maxInt(usize);
            ft.deinit();
        }

        try ft.registerIndex(.{
            .id = 1,
            .name = "articles_ft",
            .collection_pattern = "/orgs/$orgId/articles/$articleId",
            .kind = .fulltext,
            .fields = &.{ .{ .name = "title" }, .{ .name = "body" }, .{ .name = "summary" } },
            .state = .ready,
        });

        try ft.indexDocumentDirect("acme", doc_path, old_doc, 1);

        const part = ft.partitions.get("acme").?;
        const doc_id = part.path_to_id.get(doc_path.bytes).?;
        const orig_part_tokens = part.total_tokens;
        const orig_shared_tf = part.postings.get("shared").?.get(doc_id).?;
        const orig_body_shared_tf = part.by_field.getPtr("body").?.postings.get("shared").?.get(doc_id).?;

        failing.fail_index = failing.alloc_index + fail_offset;
        const res = ft.indexDocumentDirect("acme", doc_path, repl_doc, 2);
        failing.fail_index = std.math.maxInt(usize);

        if (res) |_| {
            // Replacement succeeded: verify new fields/tokens committed and stale field/tokens pruned
            try testing.expectEqual(@as(u64, 1), part.doc_count);
            try testing.expectEqual(doc_id, part.path_to_id.get(doc_path.bytes).?);
            try testing.expect(part.by_field.get("title") == null);
            try testing.expect(part.postings.get("oldbody") == null);
            try testing.expect(part.postings.get("oldtitle") == null);
            try testing.expectEqual(@as(u32, 3), part.postings.get("shared").?.get(doc_id).?);
            try testing.expectEqual(@as(u32, 3), part.by_field.getPtr("body").?.postings.get("shared").?.get(doc_id).?);
            try testing.expect(part.by_field.getPtr("summary").?.postings.get("zeta") != null);
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            hit_oom_count += 1;

            // Existing document MUST remain 100% intact across global, collection, and per-field scopes!
            try testing.expectEqual(@as(u64, 1), part.doc_count);
            try testing.expectEqual(orig_part_tokens, part.total_tokens);
            try testing.expectEqual(doc_id, part.path_to_id.get(doc_path.bytes).?);
            try testing.expectEqual(orig_shared_tf, part.postings.get("shared").?.get(doc_id).?);
            try testing.expect(part.postings.get("oldtitle") != null);
            try testing.expect(part.postings.get("oldbody") != null);
            try testing.expect(part.postings.get("newbody") == null);
            try testing.expect(part.postings.get("zeta") == null);

            const art_col = part.by_collection.getPtr("/orgs/acme/articles").?;
            try testing.expectEqual(@as(u64, 1), art_col.doc_count);
            try testing.expectEqual(orig_part_tokens, art_col.total_tokens);
            try testing.expectEqual(orig_shared_tf, art_col.postings.get("shared").?.get(doc_id).?);
            try testing.expect(art_col.postings.get("newbody") == null);

            const title_sc = part.by_field.getPtr("title").?;
            try testing.expectEqual(@as(u64, 1), title_sc.doc_count);
            try testing.expect(title_sc.postings.get("oldtitle") != null);

            const body_sc = part.by_field.getPtr("body").?;
            try testing.expectEqual(@as(u64, 1), body_sc.doc_count);
            try testing.expectEqual(orig_body_shared_tf, body_sc.postings.get("shared").?.get(doc_id).?);
            try testing.expect(body_sc.postings.get("oldbody") != null);
            try testing.expect(body_sc.postings.get("newbody") == null);

            try testing.expect(part.by_field.get("summary") == null);
        }
    }
    try testing.expect(hit_oom_count > 10);
}

test "BM25 precomputeOkapiIdf + computeOkapiBm25WithIdfs bit-for-bit equivalence and streaming collectQueryTokenTfs" {
    const testing = std.testing;

    // 1. Bit-for-bit equivalence between computeOkapiBm25 and precomputeOkapiIdf + computeOkapiBm25WithIdfs
    const dfs = [_]u64{ 0, 1, 2, 17, 500, 1000 };
    const tfs_cases = [_][6]u32{
        .{ 0, 0, 0, 0, 0, 0 },
        .{ 5, 1, 0, 3, 2, 1 },
        .{ 1, 10, 4, 0, 7, 2 },
        .{ 0, 2, 2, 2, 0, 9 },
    };
    const n_docs_cases = [_]u64{ 0, 1, 500, 1000, 10_000 };
    const dls = [_]u32{ 0, 1, 5, 42, 300 };
    const k1: f32 = 1.2;
    const b: f32 = 0.75;

    var idfs: [6]f64 = undefined;
    for (n_docs_cases) |n_docs| {
        precomputeOkapiIdf(&dfs, n_docs, &idfs);
        for (tfs_cases) |tfs| {
            for (dls) |dl| {
                const expected = computeOkapiBm25(&tfs, &dfs, n_docs, 24.5, dl, k1, b);
                const got: f32 = @floatCast(computeOkapiBm25WithIdfs(&tfs, &idfs, 24.5, dl, @as(f64, k1), @as(f64, b)));
                try testing.expectEqual(@as(u32, @bitCast(expected)), @as(u32, @bitCast(got)));
            }
        }
    }

    // 2. Streaming collectQueryTokenTfs matches collectValueTokenCounts across nested Value + 128-byte cap
    const long_tok: [140]u8 = @splat('a');
    const long_tok_128: [128]u8 = @splat('a');
    const tags = [_]Value{
        .{ .string = "Zig_Lang zig! RUST" },
        .{ .string = &long_tok },
    };
    const nested = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "Database ZIG engine, fast database!" } },
        .{ .key = "tags", .value = .{ .array = &tags } },
    });
    defer nested.deinit(testing.allocator);

    const q_tokens = [_][]const u8{ "zig", "database", "missing", &long_tok_128 };
    var stream_tfs = [_]u32{ 0, 0, 0, 0 };
    var stream_dl: u32 = 0;
    collectQueryTokenTfs(nested, &q_tokens, &stream_tfs, &stream_dl);

    var counts: std.StringHashMapUnmanaged(u32) = .empty;
    defer {
        var kit = counts.keyIterator();
        while (kit.next()) |k| testing.allocator.free(k.*);
        counts.deinit(testing.allocator);
    }
    var ref_dl: u32 = 0;
    try collectValueTokenCounts(testing.allocator, nested, &counts, &ref_dl);

    try testing.expectEqual(ref_dl, stream_dl);
    for (q_tokens, 0..) |qt, i| {
        try testing.expectEqual(counts.get(qt) orelse 0, stream_tfs[i]);
    }
}

test "FulltextIndex u32 doc-id interning recycles IDs on churn with exact BM25 and zero leaks" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9973);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_docid_recycle", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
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
        .id = 1,
        .name = "articles_ft",
        .collection_pattern = "/orgs/$orgId/articles/$articleId",
        .kind = .fulltext,
        .fields = &.{ .{ .name = "title" }, .{ .name = "body" } },
        .state = .ready,
    });

    const doc_v1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "zig storage engine rocks" } },
        .{ .key = "title", .value = .{ .string = "zig guide" } },
    });
    defer doc_v1.deinit(testing.allocator);

    const doc_v2 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "zig zig fast storage" } },
        .{ .key = "title", .value = .{ .string = "zig advanced" } },
    });
    defer doc_v2.deinit(testing.allocator);

    // Insert 20 docs, update half, delete all 20, then re-insert 20 new docs across 5 rounds.
    // Recycled u32 doc_id slots keep `doc_paths.items.len` strictly bounded at 20!
    var rev: u64 = 1;
    var pbuf: [64]u8 = undefined;
    for (0..5) |round| {
        for (0..20) |i| {
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/articles/r{d}_a{d:0>2}", .{ round, i });
            try ft.indexDocumentDirect("acme", try Path.parse(pstr), doc_v1, rev);
            rev += 1;
        }
        for (0..10) |i| {
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/articles/r{d}_a{d:0>2}", .{ round, i });
            try ft.indexDocumentDirect("acme", try Path.parse(pstr), doc_v2, rev);
            rev += 1;
        }
        if (round < 4) {
            for (0..20) |i| {
                const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/articles/r{d}_a{d:0>2}", .{ round, i });
                try ft.indexDocumentDirect("acme", try Path.parse(pstr), null, rev);
                rev += 1;
            }
        }
    }

    const part = ft.partitions.get("acme").?;
    try testing.expectEqual(@as(u64, 20), part.doc_count);
    try testing.expectEqual(@as(usize, 20), part.doc_paths.items.len);
    try testing.expectEqual(@as(usize, 0), part.free_doc_ids.items.len);
    try testing.expectEqual(@as(usize, 20), part.path_to_id.count());

    // Verify deterministic BM25 ranking: r4_a00..r4_a09 (higher TF for "zig") rank above r4_a10..r4_a19,
    // with exact lexicographical path tie-breaking.
    const hits = try ft.searchBm25Bounded("acme", "zig storage", null, .all_terms, 1.2, 0.75, 20, testing.allocator);
    defer FulltextIndex.freeBm25Hits(testing.allocator, hits);
    try testing.expectEqual(@as(usize, 20), hits.len);
    try testing.expectEqualStrings("/orgs/acme/articles/r4_a00", hits[0].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/articles/r4_a09", hits[9].path.bytes);
    try testing.expect(hits[0].score > hits[10].score);
    try testing.expectEqualStrings("/orgs/acme/articles/r4_a10", hits[10].path.bytes);
    try testing.expectEqualStrings("/orgs/acme/articles/r4_a19", hits[19].path.bytes);
}

test "FulltextIndex reclaims empty wildcard scopes across 100 distinct parent paths and rolls back reused scope on OOM" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(9981);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try storage.LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ft_scope_reclaim", .{});
    defer lsm.close();
    var boundaries = try BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "body", .value = .{ .string = "wildcard scope reclamation test" } },
    });
    defer doc.deinit(testing.allocator);

    // 1. Insert & delete across 100 distinct parent paths under a wildcard fulltext index
    {
        var ft = FulltextIndex.init(testing.allocator, &pe);
        defer ft.deinit();

        try ft.registerIndex(.{
            .id = 1,
            .name = "wildcard_notes_ft",
            .collection_pattern = "/orgs/$orgId/projects/$projId/notes/$noteId",
            .kind = .fulltext,
            .fields = &.{.{ .name = "body" }},
            .state = .ready,
        });

        var rev: u64 = 1;
        var pbuf: [96]u8 = undefined;
        for (0..100) |i| {
            const pstr1 = try std.fmt.bufPrint(&pbuf, "/orgs/acme/projects/p{d:0>3}/notes/n1", .{i});
            try ft.indexDocumentDirect("acme", try Path.parse(pstr1), doc, rev);
            rev += 1;

            const part = ft.partitions.get("acme").?;
            try testing.expectEqual(@as(usize, 1), part.scope_to_id.count());
            try testing.expectEqual(@as(usize, 1), part.scope_names.items.len);
            try testing.expectEqual(@as(u32, 1), part.scope_live_counts.items[0]);

            // Add a second doc in the same scope, delete the first -> scope remains alive with count 1
            var pbuf2: [96]u8 = undefined;
            const pstr2 = try std.fmt.bufPrint(&pbuf2, "/orgs/acme/projects/p{d:0>3}/notes/n2", .{i});
            try ft.indexDocumentDirect("acme", try Path.parse(pstr2), doc, rev);
            rev += 1;
            try testing.expectEqual(@as(u32, 2), part.scope_live_counts.items[0]);

            try ft.indexDocumentDirect("acme", try Path.parse(pstr1), null, rev);
            rev += 1;
            try testing.expectEqual(@as(usize, 1), part.scope_to_id.count());
            try testing.expectEqual(@as(u32, 1), part.scope_live_counts.items[0]);

            // Delete second doc -> scope count drops to 0 and scope is immediately reclaimed
            try ft.indexDocumentDirect("acme", try Path.parse(pstr2), null, rev);
            rev += 1;
            try testing.expectEqual(@as(usize, 0), part.scope_to_id.count());
            try testing.expectEqual(@as(usize, 1), part.scope_names.items.len);
            try testing.expect(part.scope_names.items[0] == null);
            try testing.expectEqual(@as(u32, 0), part.scope_live_counts.items[0]);
            try testing.expectEqual(@as(usize, 1), part.free_scope_ids.items.len);
        }

        const part = ft.partitions.get("acme").?;
        try testing.expectEqual(@as(u64, 0), part.doc_count);
        try testing.expectEqual(@as(usize, 0), part.scope_to_id.count());
        try testing.expectEqual(@as(usize, 1), part.scope_names.items.len);
        try testing.expectEqual(@as(usize, 1), part.free_scope_ids.items.len);
    }

    // 2. OOM rollback when reusing a recycled scope slot leaves scope tables clean with zero leaks
    {
        var fail_offset: usize = 0;
        var oom_hits: usize = 0;
        while (true) : (fail_offset += 1) {
            var failing = testing.FailingAllocator.init(testing.allocator, .{});
            var ft = FulltextIndex.init(failing.allocator(), &pe);
            defer {
                failing.fail_index = std.math.maxInt(usize);
                ft.deinit();
            }

            try ft.registerIndex(.{
                .id = 1,
                .name = "wildcard_notes_ft",
                .collection_pattern = "/orgs/$orgId/projects/$projId/notes/$noteId",
                .kind = .fulltext,
                .fields = &.{.{ .name = "body" }},
                .state = .ready,
            });

            // Create and delete a scope so slot 0 sits in free_scope_ids
            try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/projects/p0/notes/n1"), doc, 1);
            try ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/projects/p0/notes/n1"), null, 2);

            const part = ft.partitions.get("acme").?;
            try testing.expectEqual(@as(usize, 0), part.scope_to_id.count());
            try testing.expectEqual(@as(usize, 1), part.free_scope_ids.items.len);

            failing.fail_index = failing.alloc_index + fail_offset;
            const res = ft.indexDocumentDirect("acme", try Path.parse("/orgs/acme/projects/p1/notes/n1"), doc, 3);
            failing.fail_index = std.math.maxInt(usize);

            if (res) |_| {
                try testing.expectEqual(@as(usize, 1), part.scope_to_id.count());
                try testing.expectEqual(@as(usize, 1), part.scope_names.items.len);
                try testing.expectEqual(@as(u32, 1), part.scope_live_counts.items[0]);
                try testing.expectEqual(@as(usize, 0), part.free_scope_ids.items.len);
                break;
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                oom_hits += 1;
                try testing.expectEqual(@as(usize, 0), part.scope_to_id.count());
                try testing.expectEqual(@as(usize, 1), part.scope_names.items.len);
                try testing.expect(part.scope_names.items[0] == null);
                try testing.expectEqual(@as(u32, 0), part.scope_live_counts.items[0]);
                try testing.expectEqual(@as(usize, 1), part.free_scope_ids.items.len);
            }
        }
        try testing.expect(oom_hits >= 3);
    }
}
