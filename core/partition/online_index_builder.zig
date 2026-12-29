const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("../model/mod.zig");
const codec = @import("../codec/mod.zig");
const storage = @import("../storage/mod.zig");
const index_mod = @import("index_manager.zig");
const journal_mod = @import("change_journal.zig");
const pe_mod = @import("partition_engine.zig");

const Path = model.Path;
const Value = model.Value;
const IndexDef = model.IndexDef;
const IndexState = model.IndexState;
const BoundaryRegistry = model.BoundaryRegistry;
const ChangeEvent = model.ChangeEvent;
const storage_codec = codec.storage_codec;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const Snapshot = storage.Snapshot;
const IndexManager = index_mod.IndexManager;
const ChangeJournal = journal_mod.ChangeJournal;
const PartitionEngine = pe_mod.PartitionEngine;

pub const BuildConfig = struct {
    max_records_per_step: usize = 512,
    max_batch_bytes: usize = 8 * 1024 * 1024,
    validate_on_complete: bool = true,
};

pub const BuildPhase = enum(u8) {
    backfilling = 0,
    replaying = 1,
    validating = 2,
    ready = 3,
    failed = 4,
};

pub const StepOutcome = struct {
    index_id: u32,
    phase: BuildPhase,
    records_processed: usize,
    replayed_events: usize,
    snapshot_revision: u64,
    replay_revision: u64,
    done: bool,
    validation_errors: usize = 0,
    indexed_entries: usize = 0,
    error_name: ?[]const u8 = null,
};

/// Live progress snapshot for an online index build job, exposed for `ServerRuntime` metrics & APIs.
pub const JobProgress = struct {
    partition_id: []const u8,
    index_id: u32,
    state: BuildPhase,
    scanned_records: u64,
    indexed_entries: u64,
    replayed_events: u64,
    snapshot_revision: u64,
    replay_revision: u64,
    retries: u32,
    error_name: ?[]const u8 = null,
};

const BuildJob = struct {
    partition_id: []u8,
    index_id: u32,
    phase: BuildPhase = .backfilling,
    snapshot: ?Snapshot = null,
    snapshot_rev: u64 = 0,
    last_backfill_path: ?[]u8 = null,
    replay_rev: u64 = 0,
    total_backfilled: u64 = 0,
    total_indexed_entries: u64 = 0,
    total_replayed: u64 = 0,
    retries: u32 = 0,
    error_name: ?[]const u8 = null,

    fn deinit(self: *BuildJob, allocator: Allocator, pe: *PartitionEngine) void {
        if (self.snapshot) |snap| {
            pe.releaseSnapshot(snap);
            self.snapshot = null;
        }
        allocator.free(self.partition_id);
        if (self.last_backfill_path) |p| allocator.free(p);
    }

    fn progress(self: *const BuildJob) JobProgress {
        return .{
            .partition_id = self.partition_id,
            .index_id = self.index_id,
            .state = self.phase,
            .scanned_records = self.total_backfilled,
            .indexed_entries = self.total_indexed_entries,
            .replayed_events = self.total_replayed,
            .snapshot_revision = self.snapshot_rev,
            .replay_revision = self.replay_rev,
            .retries = self.retries,
            .error_name = self.error_name,
        };
    }
};

/// Online secondary index builder executing the `BUILDING -> backfill(R) -> replay(R+1..live) -> validate -> READY`
/// protocol with throttled steps (`max_records_per_step`), crash-resume checkpoints in `0x05`,
/// explicit `.failed` error propagation, and atomic `.ready` state transition so `Planner` never observes an incomplete index.
pub const OnlineIndexBuilder = struct {
    allocator: Allocator,
    pe: *PartitionEngine,
    config: BuildConfig,
    jobs: std.ArrayList(*BuildJob) = .empty,
    next_job_cursor: usize = 0,

    pub fn init(allocator: Allocator, pe: *PartitionEngine, config: BuildConfig) OnlineIndexBuilder {
        return .{
            .allocator = allocator,
            .pe = pe,
            .config = config,
        };
    }

    pub fn deinit(self: *OnlineIndexBuilder) void {
        for (self.jobs.items) |job| {
            job.deinit(self.allocator, self.pe);
            self.allocator.destroy(job);
        }
        self.jobs.deinit(self.allocator);
    }

    /// Registers an index in `.building` state (persisted to `0x05`) and starts an online backfill job.
    /// If the index is already registered in `IndexManager`, ensures its state is `.building` before starting.
    pub fn startBuild(
        self: *OnlineIndexBuilder,
        partition_id: []const u8,
        def: IndexDef,
    ) anyerror!void {
        if (self.findJob(partition_id, def.id) != null) return;

        var build_def = def;
        build_def.state = .building;

        if (self.pe.index_mgr.getIndex(def.id) == null) {
            try self.pe.index_mgr.addIndex(build_def);
        } else {
            try self.pe.index_mgr.setIndexState(def.id, .building);
        }

        const snap = try self.pe.openSnapshot();
        errdefer self.pe.releaseSnapshot(snap);
        const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);

        const job = try self.allocator.create(BuildJob);
        errdefer self.allocator.destroy(job);
        job.* = .{
            .partition_id = try self.allocator.dupe(u8, partition_id),
            .index_id = def.id,
            .phase = .backfilling,
            .snapshot = snap,
            .snapshot_rev = snap_rev,
            .replay_rev = snap_rev,
        };
        errdefer allocatorFreeJobFields(self.allocator, job);

        try self.persistStateAndCheckpoint(job, .building);
        try self.jobs.append(self.allocator, job);
    }

    /// Attempts to resume any `.building` index build job persisted in `0x05` after a crash/reopen.
    /// Returns true if a job was resumed (or already active), false if no checkpoint existed.
    pub fn resumeFromDisk(
        self: *OnlineIndexBuilder,
        partition_id: []const u8,
        index_id: u32,
    ) anyerror!bool {
        if (self.findJob(partition_id, index_id) != null) return true;
        if (self.pe.index_mgr.getIndex(index_id) == null) return false;

        try self.pe.index_mgr.loadIndexStates(self.pe.lsm, partition_id, null);
        const idx_def = self.pe.index_mgr.getIndex(index_id) orelse return false;
        if (idx_def.state != .building) return false;

        const ckpt = try self.loadCheckpoint(partition_id, index_id);
        defer if (ckpt) |c| {
            if (c.last_path) |p| self.allocator.free(p);
        };

        const snap = try self.pe.openSnapshot();
        errdefer self.pe.releaseSnapshot(snap);
        const snap_rev = try self.pe.currentRevision(partition_id, snap.seq);

        const job = try self.allocator.create(BuildJob);
        errdefer self.allocator.destroy(job);

        if (ckpt) |c| {
            if (c.phase == .failed) {
                self.pe.releaseSnapshot(snap);
                job.* = .{
                    .partition_id = try self.allocator.dupe(u8, partition_id),
                    .index_id = index_id,
                    .phase = .failed,
                    .snapshot = null,
                    .snapshot_rev = c.snapshot_rev,
                    .replay_rev = c.replay_rev,
                    .total_backfilled = c.total_backfilled,
                    .total_replayed = c.total_replayed,
                    .retries = c.retries,
                    .error_name = "PreviousBuildFailed",
                };
                try self.jobs.append(self.allocator, job);
                return true;
            }
            const gc_floor = try self.pe.gcFloorRevision(partition_id, null);
            if (c.snapshot_rev < gc_floor) {
                // Snapshot revision expired before crash; restart backfill cleanly at fresh snapshot.
                job.* = .{
                    .partition_id = try self.allocator.dupe(u8, partition_id),
                    .index_id = index_id,
                    .phase = .backfilling,
                    .snapshot = snap,
                    .snapshot_rev = snap_rev,
                    .replay_rev = snap_rev,
                    .retries = c.retries + 1,
                };
            } else {
                const owned_last_path: ?[]u8 = if (c.last_path) |p| try self.allocator.dupe(u8, p) else null;
                errdefer if (owned_last_path) |p| self.allocator.free(p);

                // Resume scan from last_backfill_path under fresh snapshot `snap`, then replay
                // ChangeJournal from `min(c.snapshot_rev, snap_rev)` (or `c.replay_rev`) up to live
                // so any concurrent updates on keys `< last_path` are reconciled idempotently.
                const resume_phase: BuildPhase = if (c.phase == .replaying or c.phase == .validating) .replaying else .backfilling;
                const resume_replay_rev: u64 = if (resume_phase == .replaying)
                    @min(c.replay_rev, snap_rev)
                else
                    @min(c.snapshot_rev, snap_rev);

                job.* = .{
                    .partition_id = try self.allocator.dupe(u8, partition_id),
                    .index_id = index_id,
                    .phase = resume_phase,
                    .snapshot = if (resume_phase == .backfilling) snap else null,
                    .snapshot_rev = resume_replay_rev,
                    .last_backfill_path = owned_last_path,
                    .replay_rev = resume_replay_rev,
                    .total_backfilled = c.total_backfilled,
                    .total_replayed = c.total_replayed,
                    .retries = c.retries + 1,
                };
                if (resume_phase != .backfilling) {
                    self.pe.releaseSnapshot(snap);
                }
            }
        } else {
            job.* = .{
                .partition_id = try self.allocator.dupe(u8, partition_id),
                .index_id = index_id,
                .phase = .backfilling,
                .snapshot = snap,
                .snapshot_rev = snap_rev,
                .replay_rev = snap_rev,
                .retries = 1,
            };
        }

        try self.persistStateAndCheckpoint(job, .building);
        try self.jobs.append(self.allocator, job);
        return true;
    }

    pub fn activeJobPhase(self: *const OnlineIndexBuilder, partition_id: []const u8, index_id: u32) ?BuildPhase {
        const job = self.findJob(partition_id, index_id) orelse return null;
        return job.phase;
    }

    pub fn jobProgress(self: *const OnlineIndexBuilder, partition_id: []const u8, index_id: u32) ?JobProgress {
        const job = self.findJob(partition_id, index_id) orelse return null;
        return job.progress();
    }

    pub fn allJobProgressAlloc(self: *const OnlineIndexBuilder, allocator: Allocator) Allocator.Error![]JobProgress {
        const out = try allocator.alloc(JobProgress, self.jobs.items.len);
        for (self.jobs.items, 0..) |job, i| {
            out[i] = job.progress();
        }
        return out;
    }

    pub fn hasActiveJobs(self: *const OnlineIndexBuilder) bool {
        for (self.jobs.items) |job| {
            if (job.phase != .ready and job.phase != .failed) return true;
        }
        return false;
    }

    /// Executes one throttled step (up to `config.max_records_per_step`) for `(partition_id, index_id)`.
    pub fn step(self: *OnlineIndexBuilder, partition_id: []const u8, index_id: u32) anyerror!StepOutcome {
        return self.stepChunk(partition_id, index_id, null);
    }

    /// Executes one resumable, bounded-batch chunk (default `config.max_records_per_step`, e.g. 512)
    /// so `ServerRuntime` can acquire and release `engine_mutex` between chunks.
    /// Any error (`ArrayIndexLimitExceeded`, `OutOfMemory`, etc.) transitions the job to `.failed`,
    /// releases its MVCC snapshot, records `error_name`, leaves the index non-`.ready`, and propagates `err`.
    pub fn stepChunk(
        self: *OnlineIndexBuilder,
        partition_id: []const u8,
        index_id: u32,
        max_records_override: ?usize,
    ) anyerror!StepOutcome {
        const job = self.findJob(partition_id, index_id) orelse return error.JobNotFound;
        if (job.phase == .failed) return error.IndexBuildFailed;
        const def = self.pe.index_mgr.getIndex(index_id) orelse {
            self.markJobFailed(job, error.IndexNotFound);
            return error.IndexNotFound;
        };
        const batch_limit = @max(@as(usize, 1), max_records_override orelse self.config.max_records_per_step);
        return self.stepInner(job, def, batch_limit) catch |err| {
            self.markJobFailed(job, err);
            return err;
        };
    }

    /// Drives one bounded chunk on the next active background build job (round-robin across queued jobs).
    /// Returns `null` when no active (`.backfilling` / `.replaying` / `.validating`) jobs remain.
    /// On error, the failing job is marked `.failed` (so future `runStep` calls move on to other jobs)
    /// and the error is propagated to the caller.
    pub fn runStep(self: *OnlineIndexBuilder, max_records_override: ?usize) anyerror!?StepOutcome {
        const n = self.jobs.items.len;
        if (n == 0) return null;
        var checked: usize = 0;
        while (checked < n) : (checked += 1) {
            const idx = (self.next_job_cursor + checked) % n;
            const job = self.jobs.items[idx];
            if (job.phase == .ready or job.phase == .failed) continue;
            self.next_job_cursor = (idx + 1) % n;
            return try self.stepChunk(job.partition_id, job.index_id, max_records_override);
        }
        return null;
    }

    fn markJobFailed(self: *OnlineIndexBuilder, job: *BuildJob, err: anyerror) void {
        if (job.snapshot) |snap| {
            self.pe.releaseSnapshot(snap);
            job.snapshot = null;
        }
        job.phase = .failed;
        job.error_name = @errorName(err);
        // Never allow a failed build to appear `.ready` in IndexManager.
        self.pe.index_mgr.setIndexState(job.index_id, .building) catch {};
        // Best-effort durable checkpoint recording `.failed` phase (ignore secondary errors on OOM/ENOSPC).
        self.persistStateAndCheckpoint(job, .building) catch {};
    }

    fn stepInner(self: *OnlineIndexBuilder, job: *BuildJob, def: IndexDef, batch_limit: usize) anyerror!StepOutcome {
        const partition_id = job.partition_id;
        const index_id = job.index_id;

        switch (job.phase) {
            .ready => {
                return .{
                    .index_id = index_id,
                    .phase = .ready,
                    .records_processed = 0,
                    .replayed_events = 0,
                    .snapshot_revision = job.snapshot_rev,
                    .replay_revision = job.replay_rev,
                    .done = true,
                };
            },
            .failed => return error.IndexBuildFailed,
            .backfilling => {
                if (job.snapshot == null) {
                    const snap = try self.pe.openSnapshot();
                    job.snapshot = snap;
                    const srev = try self.pe.currentRevision(partition_id, snap.seq);
                    if (job.snapshot_rev == 0) job.snapshot_rev = srev;
                    job.replay_rev = @min(job.replay_rev, srev);
                }

                const snap_seq = job.snapshot.?.seq;
                const bounds = try encodePartitionRecordRange(self.allocator, partition_id);
                defer {
                    self.allocator.free(bounds.start);
                    self.allocator.free(bounds.end);
                }

                const seek_start = if (job.last_backfill_path) |lp| blk: {
                    const p = Path.parse(lp) catch break :blk try self.allocator.dupe(u8, bounds.start);
                    const k = try storage_codec.encodeRecordKey(self.allocator, partition_id, p);
                    errdefer self.allocator.free(k);
                    // Append 0x00 so seek starts strictly after `last_backfill_path`.
                    const k_next = try self.allocator.alloc(u8, k.len + 1);
                    @memcpy(k_next[0..k.len], k);
                    k_next[k.len] = 0x00;
                    self.allocator.free(k);
                    break :blk k_next;
                } else try self.allocator.dupe(u8, bounds.start);
                defer self.allocator.free(seek_start);

                var wb = WriteBatch.init(self.allocator);
                defer wb.deinit();

                const byte_budget = @max(@as(usize, 1024), self.config.max_batch_bytes);
                var batch_bytes: usize = 0;
                var processed: usize = 0;
                var entries_written: usize = 0;
                var last_path_seen: ?[]u8 = null;
                defer if (last_path_seen) |p| self.allocator.free(p);
                var reached_eof = true;
                const ft_opt = if (def.kind == .fulltext)
                    try self.pe.syncBuiltInFulltextIndex()
                else
                    null;
                const vec_opt = if (def.kind == .vector)
                    try self.pe.syncBuiltInVectorIndex()
                else
                    null;

                {
                    var it = try self.pe.lsm.iterator(seek_start, bounds.end, snap_seq);
                    defer it.deinit();

                    while (try it.next()) |kv| {
                        if (processed >= batch_limit or (processed > 0 and batch_bytes >= byte_budget)) {
                            reached_eof = false;
                            break;
                        }
                        const parsed = try pe_mod.decodeRecordKey(self.allocator, kv.key);
                        defer {
                            self.allocator.free(parsed.partition_id);
                            parsed.path.deinit(self.allocator);
                        }

                        const matched_bf = if (def.collection_group)
                            BoundaryRegistry.matchCollectionGroupPattern(def.collection_pattern, parsed.path)
                        else
                            BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, parsed.path);
                        if (!matched_bf) {
                            if (last_path_seen) |prev| self.allocator.free(prev);
                            last_path_seen = try self.allocator.dupe(u8, parsed.path.bytes);
                            processed += 1;
                            continue;
                        }
                        const rec = try storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value);
                        defer rec.deinit(self.allocator);
                        if (rec.deleted) {
                            if (last_path_seen) |prev| self.allocator.free(prev);
                            last_path_seen = try self.allocator.dupe(u8, parsed.path.bytes);
                            processed += 1;
                            continue;
                        }

                        if (def.kind == .fulltext) {
                            if (ft_opt) |ft| {
                                try ft.indexDocumentDirect(partition_id, rec.path, rec.payload, rec.revision);
                                entries_written += 1;
                            }
                            if (last_path_seen) |prev| self.allocator.free(prev);
                            last_path_seen = try self.allocator.dupe(u8, parsed.path.bytes);
                            processed += 1;
                            continue;
                        }
                        if (def.kind == .vector) {
                            if (vec_opt) |vi| {
                                try vi.indexDocumentDirect(partition_id, rec.path, rec.payload, rec.revision);
                                entries_written += 1;
                            }
                            if (last_path_seen) |prev| self.allocator.free(prev);
                            last_path_seen = try self.allocator.dupe(u8, parsed.path.bytes);
                            processed += 1;
                            continue;
                        }

                        const keys = try IndexManager.buildRecordIndexKeys(self.allocator, partition_id, rec.path, rec.payload, def);
                        defer {
                            for (keys) |k| self.allocator.free(k);
                            self.allocator.free(keys);
                        }
                        var rec_bytes: usize = 0;
                        for (keys) |k| rec_bytes +|= 9 + k.len;

                        // Stop cleanly BEFORE exceeding `max_batch_bytes` when prior records are already staged
                        if (processed > 0 and entries_written > 0 and batch_bytes +| rec_bytes > byte_budget) {
                            reached_eof = false;
                            break;
                        }

                        if (last_path_seen) |prev| self.allocator.free(prev);
                        last_path_seen = try self.allocator.dupe(u8, parsed.path.bytes);
                        processed += 1;

                        for (keys) |k| {
                            try wb.put(k, &.{});
                            entries_written += 1;
                            batch_bytes +|= 9 + k.len;
                        }
                    }
                }

                if (last_path_seen) |lp| {
                    if (job.last_backfill_path) |old| self.allocator.free(old);
                    job.last_backfill_path = try self.allocator.dupe(u8, lp);
                }
                job.total_backfilled += processed;
                job.total_indexed_entries += entries_written;

                if (reached_eof) {
                    if (ft_opt) |ft| {
                        try ft.advanceProcessedRevision(partition_id, job.snapshot_rev);
                    }
                    if (vec_opt) |vi| {
                        try vi.advanceProcessedRevision(partition_id, job.snapshot_rev);
                    }
                    job.phase = .replaying;
                    if (job.snapshot) |snap| {
                        self.pe.releaseSnapshot(snap);
                        job.snapshot = null;
                    }
                }

                try self.writeCheckpointToBatch(&wb, job);
                if (wb.entries.items.len > 0) {
                    _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                }

                // Keep IndexManager state strictly .building throughout backfill
                try self.pe.index_mgr.setIndexState(index_id, .building);

                return .{
                    .index_id = index_id,
                    .phase = job.phase,
                    .records_processed = processed,
                    .replayed_events = 0,
                    .snapshot_revision = job.snapshot_rev,
                    .replay_revision = job.replay_rev,
                    .done = false,
                    .indexed_entries = entries_written,
                };
            },
            .replaying => {
                const live_rev = try self.pe.currentRevision(partition_id, null);
                if (job.replay_rev >= live_rev) {
                    job.phase = .validating;
                    try self.persistStateAndCheckpoint(job, .building);
                    return .{
                        .index_id = index_id,
                        .phase = .validating,
                        .records_processed = 0,
                        .replayed_events = 0,
                        .snapshot_revision = job.snapshot_rev,
                        .replay_revision = job.replay_rev,
                        .done = false,
                    };
                }

                const target_rev = @min(live_rev, job.replay_rev + @as(u64, @intCast(batch_limit)));
                const events = ChangeJournal.scanRange(
                    self.allocator,
                    self.pe.lsm,
                    partition_id,
                    job.replay_rev,
                    target_rev,
                    null,
                ) catch |err| switch (err) {
                    error.CursorExpired => {
                        // GC advanced past replay_rev: restart backfill cleanly with a new snapshot.
                        try self.restartJobFromScratch(job);
                        return .{
                            .index_id = index_id,
                            .phase = job.phase,
                            .records_processed = 0,
                            .replayed_events = 0,
                            .snapshot_revision = job.snapshot_rev,
                            .replay_revision = job.replay_rev,
                            .done = false,
                        };
                    },
                    else => return err,
                };
                defer ChangeJournal.freeEvents(self.allocator, events);

                var wb = WriteBatch.init(self.allocator);
                defer wb.deinit();

                const byte_budget = @max(@as(usize, 1024), self.config.max_batch_bytes);
                var batch_bytes: usize = 0;
                var replay_entries_written: usize = 0;
                var replayed_count: usize = 0;
                var completed_rev: u64 = job.replay_rev;
                var stopped_early_for_budget = false;
                const ft_opt = if (def.kind == .fulltext)
                    try self.pe.syncBuiltInFulltextIndex()
                else
                    null;
                const vec_opt = if (def.kind == .vector)
                    try self.pe.syncBuiltInVectorIndex()
                else
                    null;

                var ev_idx: usize = 0;
                while (ev_idx < events.len) : (ev_idx += 1) {
                    const ev = events[ev_idx];
                    // Enforce byte budget cleanly at revision boundaries so `replay_rev` stays atomic
                    if (replayed_count > 0 and ev.revision > completed_rev and batch_bytes >= byte_budget) {
                        stopped_early_for_budget = true;
                        break;
                    }

                    const matched_rp = if (def.collection_group)
                        BoundaryRegistry.matchCollectionGroupPattern(def.collection_pattern, ev.record_path)
                    else
                        BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, ev.record_path);
                    if (!matched_rp) {
                        replayed_count += 1;
                        if (ev_idx + 1 >= events.len or events[ev_idx + 1].revision != ev.revision) {
                            completed_rev = ev.revision;
                        }
                        continue;
                    }
                    const old_doc: ?Value = if (ev.before_indexed_fields == .object) ev.before_indexed_fields else null;
                    const new_doc: ?Value = if (ev.after_or_delta == .object) ev.after_or_delta else null;

                    if (def.kind == .fulltext) {
                        if (ft_opt) |ft| {
                            const live_doc: ?Value = if (ev.op != .delete) new_doc else null;
                            try ft.indexDocumentDirect(partition_id, ev.record_path, live_doc, ev.revision);
                            replay_entries_written += 1;
                        }
                        replayed_count += 1;
                        if (ev_idx + 1 >= events.len or events[ev_idx + 1].revision != ev.revision) {
                            completed_rev = ev.revision;
                        }
                        continue;
                    }
                    if (def.kind == .vector) {
                        if (vec_opt) |vi| {
                            const live_doc: ?Value = if (ev.op != .delete) new_doc else null;
                            try vi.indexDocumentDirect(partition_id, ev.record_path, live_doc, ev.revision);
                            replay_entries_written += 1;
                        }
                        replayed_count += 1;
                        if (ev_idx + 1 >= events.len or events[ev_idx + 1].revision != ev.revision) {
                            completed_rev = ev.revision;
                        }
                        continue;
                    }

                    const old_keys = try IndexManager.buildRecordIndexKeys(self.allocator, partition_id, ev.record_path, old_doc, def);
                    defer freeKeys(self.allocator, old_keys);
                    const new_keys = try IndexManager.buildRecordIndexKeys(self.allocator, partition_id, ev.record_path, new_doc, def);
                    defer freeKeys(self.allocator, new_keys);

                    var ev_bytes: usize = 0;
                    for (old_keys) |ok| {
                        if (!containsKey(new_keys, ok)) ev_bytes +|= 9 + ok.len;
                    }
                    for (new_keys) |nk| {
                        if (!containsKey(old_keys, nk)) ev_bytes +|= 9 + nk.len;
                    }

                    if (replayed_count > 0 and ev.revision > completed_rev and batch_bytes +| ev_bytes > byte_budget) {
                        stopped_early_for_budget = true;
                        break;
                    }
                    // If a single multi-op revision alone exceeds `byte_budget`, flush idempotent 0x02 entries mid-revision
                    if (wb.entries.items.len > 0 and batch_bytes +| ev_bytes > byte_budget) {
                        _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                        wb.clear();
                        batch_bytes = 0;
                    }

                    for (old_keys) |ok| {
                        if (!containsKey(new_keys, ok)) {
                            try wb.delete(ok);
                            batch_bytes +|= 9 + ok.len;
                        }
                    }
                    for (new_keys) |nk| {
                        if (!containsKey(old_keys, nk)) {
                            try wb.put(nk, &.{});
                            replay_entries_written += 1;
                            batch_bytes +|= 9 + nk.len;
                        }
                    }

                    replayed_count += 1;
                    if (ev_idx + 1 >= events.len or events[ev_idx + 1].revision != ev.revision) {
                        completed_rev = ev.revision;
                    }
                }

                job.replay_rev = if (stopped_early_for_budget) completed_rev else target_rev;
                job.total_replayed += replayed_count;
                job.total_indexed_entries += replay_entries_written;
                if (ft_opt) |ft| {
                    try ft.advanceProcessedRevision(partition_id, job.replay_rev);
                }
                if (vec_opt) |vi| {
                    try vi.advanceProcessedRevision(partition_id, job.replay_rev);
                }

                const latest_live = try self.pe.currentRevision(partition_id, null);
                if (job.replay_rev >= latest_live) {
                    job.phase = .validating;
                }

                try self.writeCheckpointToBatch(&wb, job);
                _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                try self.pe.index_mgr.setIndexState(index_id, .building);

                return .{
                    .index_id = index_id,
                    .phase = job.phase,
                    .records_processed = 0,
                    .replayed_events = replayed_count,
                    .snapshot_revision = job.snapshot_rev,
                    .replay_revision = job.replay_rev,
                    .done = false,
                    .indexed_entries = replay_entries_written,
                };
            },
            .validating => {
                // Ensure no new writes slipped in before validation/promotion.
                const live_rev = try self.pe.currentRevision(partition_id, null);
                if (job.replay_rev < live_rev) {
                    job.phase = .replaying;
                    return .{
                        .index_id = index_id,
                        .phase = .replaying,
                        .records_processed = 0,
                        .replayed_events = 0,
                        .snapshot_revision = job.snapshot_rev,
                        .replay_revision = job.replay_rev,
                        .done = false,
                    };
                }

                var val_errors: usize = 0;
                if (def.kind == .fulltext) {
                    if (try self.pe.syncBuiltInFulltextIndex()) |ft| {
                        _ = try ft.catchUp(partition_id, batch_limit);
                    }
                } else if (def.kind == .vector) {
                    if (try self.pe.syncBuiltInVectorIndex()) |vi| {
                        try vi.markDefSynced(partition_id, index_id);
                        _ = try vi.catchUp(partition_id, batch_limit);
                    }
                } else if (self.config.validate_on_complete) {
                    val_errors = try self.validateAndRepairIndex(partition_id, def);
                }

                // Re-check live revision after validation; if concurrent writes landed, replay them first.
                const post_val_rev = try self.pe.currentRevision(partition_id, null);
                if (post_val_rev > job.replay_rev) {
                    job.phase = .replaying;
                    return .{
                        .index_id = index_id,
                        .phase = .replaying,
                        .records_processed = 0,
                        .replayed_events = 0,
                        .snapshot_revision = job.snapshot_rev,
                        .replay_revision = job.replay_rev,
                        .done = false,
                        .validation_errors = val_errors,
                    };
                }

                // Atomically promote index_state:<id> -> .ready and delete build checkpoint in 0x05.
                var wb = WriteBatch.init(self.allocator);
                defer wb.deinit();

                const state_key = try indexStateMetaKey(self.allocator, partition_id, index_id);
                defer self.allocator.free(state_key);
                const state_val = [1]u8{@backingInt(IndexState.ready)};
                try wb.put(state_key, &state_val);

                const ckpt_key = try indexCheckpointMetaKey(self.allocator, partition_id, index_id);
                defer self.allocator.free(ckpt_key);
                try wb.delete(ckpt_key);

                _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                try self.pe.index_mgr.setIndexState(index_id, .ready);
                if (def.kind == .vector) {
                    if (try self.pe.syncBuiltInVectorIndex()) |vi| {
                        try vi.markDefSynced(partition_id, index_id);
                    }
                }
                job.phase = .ready;

                return .{
                    .index_id = index_id,
                    .phase = .ready,
                    .records_processed = 0,
                    .replayed_events = 0,
                    .snapshot_revision = job.snapshot_rev,
                    .replay_revision = job.replay_rev,
                    .done = true,
                    .validation_errors = val_errors,
                };
            },
        }
    }

    /// Runs `step()` until the index transitions to `.ready`.
    pub fn runToCompletion(self: *OnlineIndexBuilder, partition_id: []const u8, index_id: u32) anyerror!StepOutcome {
        while (true) {
            const res = try self.step(partition_id, index_id);
            if (res.done) return res;
        }
    }

    fn restartJobFromScratch(self: *OnlineIndexBuilder, job: *BuildJob) anyerror!void {
        if (job.snapshot) |old| {
            self.pe.releaseSnapshot(old);
            job.snapshot = null;
        }
        const snap = try self.pe.openSnapshot();
        errdefer self.pe.releaseSnapshot(snap);
        const srev = try self.pe.currentRevision(job.partition_id, snap.seq);

        if (job.last_backfill_path) |p| {
            self.allocator.free(p);
            job.last_backfill_path = null;
        }
        job.snapshot = snap;
        job.snapshot_rev = srev;
        job.replay_rev = srev;
        job.phase = .backfilling;
        job.retries += 1;
        try self.persistStateAndCheckpoint(job, .building);
    }

    /// Verifies that `0x02` entries for `(partition_id, def.id)` match the live `0x01` snapshot
    /// 1-to-1 (repairing any discrepancies if a crash occurred mid-replay) and returns mismatch count found.
    fn validateAndRepairIndex(self: *OnlineIndexBuilder, partition_id: []const u8, def: IndexDef) anyerror!usize {
        const snap = try self.pe.openSnapshot();
        defer self.pe.releaseSnapshot(snap);

        var expected: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = expected.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            expected.deinit(self.allocator);
        }

        {
            const rec_bounds = try encodePartitionRecordRange(self.allocator, partition_id);
            defer {
                self.allocator.free(rec_bounds.start);
                self.allocator.free(rec_bounds.end);
            }
            var rit = try self.pe.lsm.iterator(rec_bounds.start, rec_bounds.end, snap.seq);
            defer rit.deinit();

            while (try rit.next()) |kv| {
                const parsed = try pe_mod.decodeRecordKey(self.allocator, kv.key);
                defer {
                    self.allocator.free(parsed.partition_id);
                    parsed.path.deinit(self.allocator);
                }
                const matched_val = if (def.collection_group)
                    BoundaryRegistry.matchCollectionGroupPattern(def.collection_pattern, parsed.path)
                else
                    BoundaryRegistry.matchCollectionOrRecordPattern(def.collection_pattern, parsed.path);
                if (!matched_val) continue;
                const rec = try storage_codec.decodeRecordValue(self.allocator, parsed.partition_id, parsed.path, kv.value);
                defer rec.deinit(self.allocator);
                if (rec.deleted) continue;

                const keys = try IndexManager.buildRecordIndexKeys(self.allocator, partition_id, rec.path, rec.payload, def);
                defer {
                    for (keys) |k| self.allocator.free(k);
                    self.allocator.free(keys);
                }
                for (keys) |k| {
                    if (!expected.contains(k)) {
                        const kd = try self.allocator.dupe(u8, k);
                        try expected.put(self.allocator, kd, {});
                    }
                }
            }
        }

        var actual: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var kit = actual.keyIterator();
            while (kit.next()) |k| self.allocator.free(k.*);
            actual.deinit(self.allocator);
        }

        {
            const idx_bounds = try encodeIndexIdRange(self.allocator, partition_id, def.id);
            defer {
                self.allocator.free(idx_bounds.start);
                self.allocator.free(idx_bounds.end);
            }
            var iit = try self.pe.lsm.iterator(idx_bounds.start, idx_bounds.end, snap.seq);
            defer iit.deinit();

            while (try iit.next()) |kv| {
                if (!actual.contains(kv.key)) {
                    const kd = try self.allocator.dupe(u8, kv.key);
                    try actual.put(self.allocator, kd, {});
                }
            }
        }

        const byte_budget = @max(@as(usize, 1024), self.config.max_batch_bytes);
        var repair_bytes: usize = 0;
        var mismatches: usize = 0;
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        var eit = expected.keyIterator();
        while (eit.next()) |ek| {
            if (!actual.contains(ek.*)) {
                mismatches += 1;
                const esz = 9 + ek.*.len;
                if (wb.entries.items.len > 0 and repair_bytes +| esz > byte_budget) {
                    _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                    wb.clear();
                    repair_bytes = 0;
                }
                try wb.put(ek.*, &.{});
                repair_bytes +|= esz;
            }
        }
        var ait = actual.keyIterator();
        while (ait.next()) |ak| {
            if (!expected.contains(ak.*)) {
                mismatches += 1;
                const esz = 9 + ak.*.len;
                if (wb.entries.items.len > 0 and repair_bytes +| esz > byte_budget) {
                    _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
                    wb.clear();
                    repair_bytes = 0;
                }
                try wb.delete(ak.*);
                repair_bytes +|= esz;
            }
        }

        if (wb.entries.items.len > 0) {
            _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
        }
        return mismatches;
    }

    fn findJob(self: *const OnlineIndexBuilder, partition_id: []const u8, index_id: u32) ?*BuildJob {
        for (self.jobs.items) |job| {
            if (job.index_id == index_id and std.mem.eql(u8, job.partition_id, partition_id)) {
                return job;
            }
        }
        return null;
    }

    fn persistStateAndCheckpoint(self: *OnlineIndexBuilder, job: *const BuildJob, state: IndexState) anyerror!void {
        var wb = WriteBatch.init(self.allocator);
        defer wb.deinit();

        const state_key = try indexStateMetaKey(self.allocator, job.partition_id, job.index_id);
        defer self.allocator.free(state_key);
        const state_val = [1]u8{@backingInt(state)};
        try wb.put(state_key, &state_val);

        try self.writeCheckpointToBatch(&wb, job);
        _ = try self.pe.lsm.applyWriteBatch(&wb, self.pe.sync_wal);
    }

    fn writeCheckpointToBatch(self: *OnlineIndexBuilder, wb: *WriteBatch, job: *const BuildJob) Allocator.Error!void {
        const ckpt_key = try indexCheckpointMetaKey(self.allocator, job.partition_id, job.index_id);
        defer self.allocator.free(ckpt_key);

        var val: std.ArrayList(u8) = .empty;
        defer val.deinit(self.allocator);

        try val.append(self.allocator, @backingInt(job.phase));
        try storage_codec.encodeU64Be(&val, self.allocator, job.snapshot_rev);
        try storage_codec.encodeU64Be(&val, self.allocator, job.replay_rev);
        try storage_codec.encodeU64Be(&val, self.allocator, job.total_backfilled);
        try storage_codec.encodeU64Be(&val, self.allocator, job.total_replayed);
        try storage_codec.encodeU32Be(&val, self.allocator, job.retries);
        const lp = job.last_backfill_path orelse "";
        try storage_codec.encodeU32Be(&val, self.allocator, @intCast(lp.len));
        try val.appendSlice(self.allocator, lp);

        try wb.put(ckpt_key, val.items);
    }

    const DecodedCkpt = struct {
        phase: BuildPhase,
        snapshot_rev: u64,
        replay_rev: u64,
        total_backfilled: u64,
        total_replayed: u64,
        retries: u32,
        last_path: ?[]u8,
    };

    fn loadCheckpoint(self: *const OnlineIndexBuilder, partition_id: []const u8, index_id: u32) anyerror!?DecodedCkpt {
        const ckpt_key = try indexCheckpointMetaKey(self.allocator, partition_id, index_id);
        defer self.allocator.free(ckpt_key);
        const raw = (try self.pe.lsm.getWithAllocator(self.allocator, ckpt_key, null)) orelse return null;
        defer self.allocator.free(raw);

        if (raw.len < 1 + 8 * 4 + 4 + 4) return null;
        const phase = std.enums.fromInt(BuildPhase, raw[0]) orelse return null;
        var pos: usize = 1;
        const snap_rev = std.mem.readInt(u64, raw[pos..][0..8], .big);
        pos += 8;
        const replay_rev = std.mem.readInt(u64, raw[pos..][0..8], .big);
        pos += 8;
        const total_bf = std.mem.readInt(u64, raw[pos..][0..8], .big);
        pos += 8;
        const total_rp = std.mem.readInt(u64, raw[pos..][0..8], .big);
        pos += 8;
        const retries = std.mem.readInt(u32, raw[pos..][0..4], .big);
        pos += 4;
        const lp_len = std.mem.readInt(u32, raw[pos..][0..4], .big);
        pos += 4;
        if (pos + lp_len > raw.len) return null;
        const lp: ?[]u8 = if (lp_len > 0) try self.allocator.dupe(u8, raw[pos .. pos + lp_len]) else null;

        return .{
            .phase = phase,
            .snapshot_rev = snap_rev,
            .replay_rev = replay_rev,
            .total_backfilled = total_bf,
            .total_replayed = total_rp,
            .retries = retries,
            .last_path = lp,
        };
    }
};

fn allocatorFreeJobFields(allocator: Allocator, job: *BuildJob) void {
    allocator.free(job.partition_id);
    if (job.last_backfill_path) |p| allocator.free(p);
}

fn indexStateMetaKey(allocator: Allocator, partition_id: []const u8, index_id: u32) Allocator.Error![]u8 {
    const meta_name = try std.fmt.allocPrint(allocator, "index_state:{d}", .{index_id});
    defer allocator.free(meta_name);
    return storage_codec.encodeMetaKey(allocator, partition_id, meta_name);
}

fn indexCheckpointMetaKey(allocator: Allocator, partition_id: []const u8, index_id: u32) Allocator.Error![]u8 {
    const meta_name = try std.fmt.allocPrint(allocator, "index_build_ckpt:{d}", .{index_id});
    defer allocator.free(meta_name);
    return storage_codec.encodeMetaKey(allocator, partition_id, meta_name);
}

fn encodePartitionRecordRange(allocator: Allocator, partition_id: []const u8) Allocator.Error!struct { start: []u8, end: []u8 } {
    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try start.append(allocator, @backingInt(storage_codec.KeyFamily.record));
    try storage_codec.encodeBytes(&start, allocator, partition_id);

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try end.append(allocator, @backingInt(storage_codec.KeyFamily.record));
    try storage_codec.encodeBytesNoTerm(&end, allocator, partition_id);
    try end.appendSlice(allocator, &.{ 0x00, 0x01 });

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn encodeIndexIdRange(allocator: Allocator, partition_id: []const u8, index_id: u32) Allocator.Error!struct { start: []u8, end: []u8 } {
    var start: std.ArrayList(u8) = .empty;
    errdefer start.deinit(allocator);
    try start.append(allocator, @backingInt(storage_codec.KeyFamily.index));
    try storage_codec.encodeBytes(&start, allocator, partition_id);
    try storage_codec.encodeU32Be(&start, allocator, index_id);

    var end: std.ArrayList(u8) = .empty;
    errdefer end.deinit(allocator);
    try end.append(allocator, @backingInt(storage_codec.KeyFamily.index));
    try storage_codec.encodeBytes(&end, allocator, partition_id);
    if (index_id < std.math.maxInt(u32)) {
        try storage_codec.encodeU32Be(&end, allocator, index_id + 1);
    } else {
        try storage_codec.encodeU32Be(&end, allocator, index_id);
        try end.append(allocator, 0xFF);
    }

    return .{
        .start = try start.toOwnedSlice(allocator),
        .end = try end.toOwnedSlice(allocator),
    };
}

fn containsKey(haystack: []const []u8, needle: []const u8) bool {
    for (haystack) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

fn freeKeys(allocator: Allocator, keys: [][]u8) void {
    for (keys) |k| allocator.free(k);
    allocator.free(keys);
}

test "OnlineIndexBuilder backfills throttled, replays concurrent writes, supports crash-resume, and transitions to READY" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(301);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    const idx_def = IndexDef{
        .id = 10,
        .name = "posts_likes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .desc }},
        .state = .building,
    };

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    {
        var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ob_test", .{});
        defer lsm.close();

        var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        // Seed 5 initial posts before index exists
        for (1..6) |i| {
            var pbuf: [64]u8 = undefined;
            var mbuf: [32]u8 = undefined;
            const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
            const mstr = try std.fmt.bufPrint(&mbuf, "seed-{d}", .{i});
            const doc = try model.buildCanonicalObject(testing.allocator, &.{
                .{ .key = "likes", .value = .{ .int64 = @intCast(i * 10) } },
            });
            defer doc.deinit(testing.allocator);
            (try pe.mutate(.{
                .client_id = "c1",
                .mutation_id = mstr,
                .op = .set,
                .path = try Path.parse(pstr),
                .payload = doc,
            }, null)).deinit(testing.allocator);
        }

        var builder = OnlineIndexBuilder.init(testing.allocator, &pe, .{ .max_records_per_step = 2 });
        defer builder.deinit();

        try builder.startBuild("acme", idx_def);
        try testing.expectEqual(IndexState.building, pe.index_mgr.getIndex(10).?.state);

        // Step 1: backfill 2 records (still building)
        const s1 = try builder.step("acme", 10);
        try testing.expect(!s1.done);
        try testing.expectEqual(BuildPhase.backfilling, s1.phase);
        try testing.expectEqual(IndexState.building, pe.index_mgr.getIndex(10).?.state);

        // Concurrent mutations while backfill is in progress
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "conc-upd",
            .op = .increment,
            .path = try Path.parse("/orgs/acme/posts/p1/likes"),
            .payload = .{ .int64 = 500 },
        }, null)).deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "conc-del",
            .op = .delete,
            .path = try Path.parse("/orgs/acme/posts/p2"),
        }, null)).deinit(testing.allocator);
        const doc6 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "likes", .value = .{ .int64 = 250 } },
        });
        defer doc6.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "conc-ins",
            .op = .set,
            .path = try Path.parse("/orgs/acme/posts/p6"),
            .payload = doc6,
        }, null)).deinit(testing.allocator);
    }

    // Simulate restart/crash-resume in a new LsmEngine + PartitionEngine + OnlineIndexBuilder
    {
        var lsm2 = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ob_test", .{});
        defer lsm2.close();

        var pe2 = try PartitionEngine.init(testing.allocator, &lsm2, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe2.deinit();
        try pe2.index_mgr.addIndex(idx_def);

        var builder2 = OnlineIndexBuilder.init(testing.allocator, &pe2, .{ .max_records_per_step = 2 });
        defer builder2.deinit();

        const resumed = try builder2.resumeFromDisk("acme", 10);
        try testing.expect(resumed);
        try testing.expectEqual(IndexState.building, pe2.index_mgr.getIndex(10).?.state);

        const done_res = try builder2.runToCompletion("acme", 10);
        try testing.expect(done_res.done);
        try testing.expectEqual(BuildPhase.ready, done_res.phase);
        try testing.expectEqual(IndexState.ready, pe2.index_mgr.getIndex(10).?.state);

        // Verify persisted index state is .ready on disk
        try pe2.index_mgr.setIndexState(10, .building);
        try pe2.index_mgr.loadIndexStates(&lsm2, "acme", null);
        try testing.expectEqual(IndexState.ready, pe2.index_mgr.getIndex(10).?.state);

        // Verify 0x02 entries: p1 (510), p6 (250), p5 (50), p4 (40), p3 (30); p2 deleted
        const bounds = try encodeIndexIdRange(testing.allocator, "acme", 10);
        defer {
            testing.allocator.free(bounds.start);
            testing.allocator.free(bounds.end);
        }
        const entries = try lsm2.scan(bounds.start, bounds.end, null, testing.allocator);
        defer storage.freeScanResults(testing.allocator, entries);
        try testing.expectEqual(@as(usize, 5), entries.len);

        const top_path = try IndexManager.decodeIndexKeyPath(testing.allocator, entries[0].key, idx_def);
        defer top_path.deinit(testing.allocator);
        try testing.expectEqualStrings("/orgs/acme/posts/p1", top_path.bytes);
    }
}

test "OnlineIndexBuilder stepChunk/runStep progress stats and error propagation into .failed state" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(302);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ob_err_test", .{});
    defer lsm.close();
    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();
    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed 5 normal posts and 1 post with a 10-element tags array (exceeding index max_array_index_elements=4)
    for (0..5) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/ok_{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "ok-{d}", .{i});
        const tags = [_]Value{ .{ .string = "zig" }, .{ .string = "zdb" } };
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "likes", .value = .{ .int64 = @intCast(i + 1) } },
            .{ .key = "tags", .value = .{ .array = &tags } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = mstr,
            .op = .set,
            .path = try Path.parse(pstr),
            .payload = doc,
        }, null)).deinit(testing.allocator);
    }

    var big_tags: [10]Value = undefined;
    for (0..10) |i| big_tags[i] = .{ .int64 = @intCast(i) };
    const bad_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "likes", .value = .{ .int64 = 99 } },
        .{ .key = "tags", .value = .{ .array = &big_tags } },
    });
    defer bad_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "bad-arr",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/z_bad"),
        .payload = bad_doc,
    }, null)).deinit(testing.allocator);

    var builder = OnlineIndexBuilder.init(testing.allocator, &pe, .{ .max_records_per_step = 2 });
    defer builder.deinit();

    // Job 1: valid scalar index (should complete cleanly via runStep)
    try builder.startBuild("acme", .{
        .id = 101,
        .name = "posts_likes_ok",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "likes", .direction = .asc }},
        .state = .building,
    });

    // Job 2: array_contains index with max_array_index_elements = 4 (MUST fail on z_bad!)
    try builder.startBuild("acme", .{
        .id = 102,
        .name = "posts_tags_limited",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .array_contains,
        .fields = &.{.{ .name = "tags", .direction = .asc }},
        .state = .building,
        .max_array_index_elements = 4,
    });

    try testing.expect(builder.hasActiveJobs());

    var saw_array_limit_err = false;
    var steps: usize = 0;
    while (steps < 30) : (steps += 1) {
        const res = builder.runStep(2) catch |err| {
            try testing.expectEqual(error.ArrayIndexLimitExceeded, err);
            saw_array_limit_err = true;
            continue;
        };
        if (res == null) break;
    }

    try testing.expect(saw_array_limit_err);
    try testing.expect(!builder.hasActiveJobs());

    // Job 101 succeeded with accurate progress stats
    const p101 = builder.jobProgress("acme", 101).?;
    try testing.expectEqual(BuildPhase.ready, p101.state);
    try testing.expectEqual(@as(u64, 6), p101.scanned_records);
    try testing.expectEqual(@as(u64, 6), p101.indexed_entries);
    try testing.expect(p101.error_name == null);
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(101).?.state);

    // Job 102 transitioned to `.failed` (NEVER `.ready`), recorded `error_name`, and released its MVCC snapshot!
    const p102 = builder.jobProgress("acme", 102).?;
    try testing.expectEqual(BuildPhase.failed, p102.state);
    try testing.expectEqualStrings("ArrayIndexLimitExceeded", p102.error_name.?);
    try testing.expectEqual(IndexState.building, pe.index_mgr.getIndex(102).?.state);
    try testing.expectEqual(@as(usize, 0), lsm.mvcc.snapshots.items.len);

    // Subsequent stepChunk on failed job returns error.IndexBuildFailed
    try testing.expectError(error.IndexBuildFailed, builder.stepChunk("acme", 102, 2));

    // allJobProgressAlloc returns both jobs
    const all_prog = try builder.allJobProgressAlloc(testing.allocator);
    defer testing.allocator.free(all_prog);
    try testing.expectEqual(@as(usize, 2), all_prog.len);
}

test "OnlineIndexBuilder enforces max_batch_bytes in backfill and replay phases" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    try testing.expectEqual(@as(usize, 8 * 1024 * 1024), (BuildConfig{}).max_batch_bytes);

    var rng = io_mod.Rng.init(4005);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "oib_d5_bytes", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed 12 docs with ~600-byte indexed string field
    var big_label: [600]u8 = undefined;
    for (0..12) |i| {
        @memset(&big_label, @as(u8, 'a' + @as(u8, @intCast(i))));
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "seed-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "label", .value = .{ .string = &big_label } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = mstr, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    // Large max_records_per_step (512), tight max_batch_bytes (2048): MUST split into multiple backfill steps!
    var builder = OnlineIndexBuilder.init(testing.allocator, &pe, .{
        .max_records_per_step = 512,
        .max_batch_bytes = 2048,
        .validate_on_complete = true,
    });
    defer builder.deinit();

    try builder.startBuild("acme", .{
        .id = 201,
        .name = "posts_label_bytes",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .scalar,
        .fields = &.{.{ .name = "label", .direction = .asc }},
        .state = .building,
    });

    // First backfill step MUST stop early due to max_batch_bytes (< 12 records!)
    const s1 = try builder.step("acme", 201);
    try testing.expectEqual(BuildPhase.backfilling, s1.phase);
    try testing.expect(s1.records_processed > 0 and s1.records_processed < 12);

    // Write 6 more large docs concurrently so replay phase also exercises max_batch_bytes!
    for (12..18) |i| {
        @memset(&big_label, @as(u8, 'A' + @as(u8, @intCast(i - 12))));
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d:0>2}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "live-{d}", .{i});
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "label", .value = .{ .string = &big_label } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = mstr, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    var replay_steps: usize = 0;
    var guard: usize = 0;
    while (guard < 50) : (guard += 1) {
        const out = try builder.step("acme", 201);
        if (out.replayed_events > 0) replay_steps += 1;
        if (out.done) break;
    }

    try testing.expect(replay_steps >= 2);
    try testing.expectEqual(BuildPhase.ready, builder.activeJobPhase("acme", 201).?);
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(201).?.state);
}

test "OnlineIndexBuilder builds .fulltext index cleanly through backfill, replay, and READY" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(305);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ob_ft_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    // Seed 5 documents BEFORE fulltext index exists
    for (0..5) |i| {
        var pbuf: [64]u8 = undefined;
        var mbuf: [32]u8 = undefined;
        const pstr = try std.fmt.bufPrint(&pbuf, "/orgs/acme/posts/p{d}", .{i});
        const mstr = try std.fmt.bufPrint(&mbuf, "seed-ft-{d}", .{i});
        const title: []const u8 = if (i == 2) "Online Fulltext Quantum Search" else "Ordinary Note";
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = title } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{ .client_id = "c1", .mutation_id = mstr, .op = .set, .path = try Path.parse(pstr), .payload = doc }, null)).deinit(testing.allocator);
    }

    var builder = OnlineIndexBuilder.init(testing.allocator, &pe, .{
        .max_records_per_step = 2,
        .validate_on_complete = true,
    });
    defer builder.deinit();

    try builder.startBuild("acme", .{
        .id = 301,
        .name = "posts_ft_online",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .fulltext,
        .fields = &.{.{ .name = "title" }},
        .state = .building,
    });

    // Step 1 backfills first 2 docs (still .building)
    const s1 = try builder.step("acme", 301);
    try testing.expectEqual(BuildPhase.backfilling, s1.phase);

    // Write a concurrent matching document mid-build so replay phase captures it too
    const live_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "Concurrent Quantum Update" } },
    });
    defer live_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "live-ft-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p9"),
        .payload = live_doc,
    }, null)).deinit(testing.allocator);

    const done_out = try builder.runToCompletion("acme", 301);
    try testing.expect(done_out.done);
    try testing.expectEqual(BuildPhase.ready, done_out.phase);
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(301).?.state);
    try testing.expect(try pe.isIndexOnlineBuildComplete(pe.index_mgr.getIndex(301).?, "acme"));

    const ft = pe.activeFulltextIndex().?;
    const hits = try ft.search("acme", "quantum", testing.allocator);
    defer @import("fulltext.zig").FulltextIndex.freeSearchResults(testing.allocator, hits);
    try testing.expectEqual(@as(usize, 2), hits.len);
    try testing.expectEqualStrings("/orgs/acme/posts/p2", hits[0].bytes);
    try testing.expectEqualStrings("/orgs/acme/posts/p9", hits[1].bytes);
}

test "OnlineIndexBuilder .vector build marks def synced without redundant full rebuild" {
    const testing = std.testing;
    const io_mod = @import("../io/mod.zig");
    const security = @import("../security/mod.zig");

    var rng = io_mod.Rng.init(306);
    var clock = io_mod.SimClock.init(1_700_000_000_000_000_000);
    var sim_io = io_mod.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim_io.deinit();

    var lsm = try LsmEngine.open(testing.allocator, sim_io.storageIO(), clock.clock(), "ob_vec_test", .{});
    defer lsm.close();

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var pe = try PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe.deinit();

    const v1_arr = [_]Value{ .{ .float64 = 1.0 }, .{ .float64 = 0.0 }, .{ .float64 = 0.0 }, .{ .float64 = 0.0 } };
    const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "emb", .value = .{ .array = &v1_arr } },
    });
    defer doc1.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "seed-v1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/posts/p1"),
        .payload = doc1,
    }, null)).deinit(testing.allocator);

    var builder = OnlineIndexBuilder.init(testing.allocator, &pe, .{ .max_records_per_step = 4 });
    defer builder.deinit();

    try builder.startBuild("acme", .{
        .id = 302,
        .name = "posts_vec_online",
        .collection_pattern = "/orgs/$orgId/posts/$postId",
        .kind = .vector,
        .fields = &.{.{ .name = "emb", .direction = .asc }},
        .state = .building,
        .vector_dims = 4,
        .vector_metric = .cosine,
    });

    const done_out = try builder.runToCompletion("acme", 302);
    try testing.expect(done_out.done);
    try testing.expectEqual(BuildPhase.ready, done_out.phase);
    try testing.expectEqual(IndexState.ready, pe.index_mgr.getIndex(302).?.state);

    const vi = pe.owned_vector.?;
    try testing.expectEqual(@as(u64, 0), vi.rebuild_count);
    try testing.expectEqual(@as(usize, 1), vi.activeVectorCount("acme", 302));
    try testing.expectEqual(pe.index_mgr.catalogGeneration(), vi.partitions.get("acme").?.synced_catalog_gen);

    // Subsequent unrelated commit hits O(1) fast path without triggering any rebuild
    const other_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "name", .value = .{ .string = "alice" } },
    });
    defer other_doc.deinit(testing.allocator);
    (try pe.mutate(.{
        .client_id = "c1",
        .mutation_id = "other-1",
        .op = .set,
        .path = try Path.parse("/orgs/acme/users/u1"),
        .payload = other_doc,
    }, null)).deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 0), vi.rebuild_count);
    try testing.expectEqual(@as(u64, 2), vi.partitions.get("acme").?.processed_rev);
}
