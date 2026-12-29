const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const archive = @import("archive/mod.zig");
const logger = @import("logger.zig");
const http_ws = @import("http_ws.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const partition = zdb_core.partition;

const IndexDef = model.IndexDef;
const ServerRuntime = http_ws.ServerRuntime;
const openArchiveClient = ServerRuntime.openArchiveClient;

pub fn startWalArchiver(self: *ServerRuntime) anyerror!void {
    const cfg = self.config;
    const bucket = cfg.archive_bucket;

    const client = try self.allocator.create(archive.ObjectStoreClient);
    errdefer self.allocator.destroy(client);
    client.* = openArchiveClient(self.allocator, self.io, cfg, bucket) catch |err| {
        logger.err(self.io, "wal_archiver", "failed to initialize archive object store client", &.{
            logger.Field.str("endpoint", cfg.archive_endpoint),
            logger.Field.str("error", @errorName(err)),
        });
        return err;
    };
    errdefer client.deinit();

    const arch = try self.allocator.create(archive.WalArchiver);
    errdefer self.allocator.destroy(arch);
    arch.* = archive.WalArchiver.initWithOptions(
        self.allocator,
        self.io,
        cfg.data_dir,
        client,
        self.lsm.manifest.database_epoch,
        .{
            .node_id = cfg.node_id,
            .lsm = &self.lsm,
        },
    ) catch |err| {
        logger.err(self.io, "wal_archiver", "failed to initialize WAL archiver", &.{
            logger.Field.str("error", @errorName(err)),
        });
        return err;
    };
    errdefer {
        self.lsm.enableWalArchivalPin(false);
        arch.deinit();
    }
    arch.attachLsm(&self.lsm);
    self.lsm.enableWalArchivalPin(true);

    arch.startBackground(1000) catch |err| {
        logger.err(self.io, "wal_archiver", "failed to start WAL archiver background thread", &.{
            logger.Field.str("error", @errorName(err)),
        });
        return err;
    };

    self.wal_archive_client = client;
    self.wal_archiver = arch;
}

pub fn discoverActivePartitionsLocked(self: *const ServerRuntime, allocator: Allocator) anyerror![][]u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |p| allocator.free(p);
        out.deinit(allocator);
    }

    const meta_start = [_]u8{@backingInt(codec.storage_codec.KeyFamily.meta)};
    const meta_end = [_]u8{@backingInt(codec.storage_codec.KeyFamily.meta) + 1};

    var it = try self.lsm.iterator(&meta_start, &meta_end, null);
    defer it.deinit();
    var scratch_arena = std.heap.ArenaAllocator.init(allocator);
    defer scratch_arena.deinit();
    while (try it.next()) |kv| {
        _ = scratch_arena.reset(.retain_capacity);
        const scratch = scratch_arena.allocator();
        var kpos: usize = 1;
        const pid = codec.storage_codec.decodeBytes(kv.key, &kpos, scratch) catch continue;
        if (pid.len == 0 or std.mem.eql(u8, pid, partition.IndexManager.catalog_partition_id)) continue;
        if (!seen.contains(pid)) {
            const dup = try allocator.dupe(u8, pid);
            errdefer allocator.free(dup);
            try seen.put(allocator, dup, {});
            try out.append(allocator, dup);
        }
    }

    return out.toOwnedSlice(allocator);
}

pub fn resumePersistedBuildingIndexesLocked(self: *ServerRuntime) void {
    const pids = self.discoverActivePartitionsLocked(self.allocator) catch |err| {
        logger.err(self.io, "index_builder", "failed to discover active partitions for index resume", &.{
            logger.Field.str("error", @errorName(err)),
        });
        return;
    };
    defer {
        for (pids) |p| self.allocator.free(p);
        self.allocator.free(pids);
    }
    const defs = self.partition_engine.index_mgr.listIndexesAlloc(self.allocator) catch return;
    defer self.allocator.free(defs);
    for (defs) |d| {
        if (d.state != .building) continue;
        if (pids.len == 0) {
            _ = self.online_index_builder.resumeFromDisk("default", d.id) catch {};
        } else {
            for (pids) |pid| {
                _ = self.online_index_builder.resumeFromDisk(pid, d.id) catch {};
            }
        }
    }
}

pub fn enqueueOnlineIndexBuildLocked(self: *ServerRuntime, def: IndexDef, explicit_partition_id: ?[]const u8) !void {
    if (explicit_partition_id) |pid| {
        if (pid.len > 0) {
            try self.online_index_builder.startBuild(pid, def);
            return;
        }
    }
    const pids = try self.discoverActivePartitionsLocked(self.allocator);
    defer {
        for (pids) |p| self.allocator.free(p);
        self.allocator.free(pids);
    }
    if (pids.len == 0) {
        try self.online_index_builder.startBuild("default", def);
        return;
    }
    for (pids) |pid| {
        try self.online_index_builder.startBuild(pid, def);
    }
}

pub fn wakeIndexBuilder(self: *ServerRuntime) void {
    self.index_builder_wake_mutex.lockUncancelable(self.io);
    self.index_builder_signaled = true;
    self.index_builder_cond.signal(self.io);
    self.index_builder_wake_mutex.unlock(self.io);
}

pub fn indexBuilderLoop(self: *ServerRuntime) void {
    while (true) {
        self.index_builder_wake_mutex.lockUncancelable(self.io);
        while (!self.backup_stop.load(.acquire) and !self.index_builder_signaled) {
            self.index_builder_cond.waitUncancelable(self.io, &self.index_builder_wake_mutex);
        }
        self.index_builder_signaled = false;
        const stopping = self.backup_stop.load(.acquire);
        self.index_builder_wake_mutex.unlock(self.io);
        if (stopping) return;

        while (!self.backup_stop.load(.acquire)) {
            var raft_promote_index_id: ?u32 = null;
            var raft_promote_name_buf: [128]u8 = undefined;
            var raft_promote_name_len: usize = 0;

            self.lockEngineExclusiveDrained();
            const step_res = self.online_index_builder.runStep(512);
            if (step_res) |maybe_out| {
                if (maybe_out) |out| {
                    if (out.done and out.phase == .ready) {
                        var any_other_active = false;
                        var any_failed = false;
                        for (self.online_index_builder.jobs.items) |j| {
                            if (j.index_id == out.index_id) {
                                if (j.phase == .failed) {
                                    any_failed = true;
                                } else if (j.phase != .ready) {
                                    any_other_active = true;
                                }
                            }
                        }
                        if (any_other_active or any_failed) {
                            self.partition_engine.index_mgr.setIndexState(out.index_id, .building) catch {};
                        } else if (self.partition_engine.index_mgr.getIndex(out.index_id)) |ready_def| {
                            if (self.raft_engine != null) {
                                // Keep local catalog state `.building` until Raft commits `.ready` cluster-wide.
                                self.partition_engine.index_mgr.setIndexState(out.index_id, .building) catch {};
                                raft_promote_index_id = out.index_id;
                                raft_promote_name_len = @min(ready_def.name.len, raft_promote_name_buf.len);
                                @memcpy(raft_promote_name_buf[0..raft_promote_name_len], ready_def.name[0..raft_promote_name_len]);
                            } else {
                                if (self.partition_engine.index_mgr.persistIndexDef(&self.lsm, ready_def, self.partition_engine.sync_wal)) |_| {
                                    self.refreshAtomicHealthSnapshotLocked();
                                    logger.info(self.io, "index_builder", "online index build completed", &.{
                                        logger.Field.uint("index_id", out.index_id),
                                        logger.Field.str("name", ready_def.name),
                                    });
                                } else |perr| {
                                    // Never report `.ready` in memory if durable persistence failed!
                                    self.partition_engine.index_mgr.setIndexState(out.index_id, .building) catch {};
                                    logger.err(self.io, "index_builder", "failed to persist READY index state; keeping index in building state", &.{
                                        logger.Field.uint("index_id", out.index_id),
                                        logger.Field.str("name", ready_def.name),
                                        logger.Field.str("error", @errorName(perr)),
                                    });
                                }
                            }
                        }
                    }
                }
            } else |err| {
                logger.err(self.io, "index_builder", "online index build step failed", &.{
                    logger.Field.str("error", @errorName(err)),
                });
            }
            const still_active = self.online_index_builder.hasActiveJobs();
            self.unlockEngineExclusive();

            if (raft_promote_index_id) |promote_id| {
                if (self.raft_engine) |re| {
                    const promote_res = re.proposeAndAwaitAdminCommand(.{ .set_index_state = .{
                        .partition_id = partition.IndexManager.catalog_partition_id,
                        .index_id = promote_id,
                        .state = .ready,
                    } }, 5000);
                    if (promote_res) |r| {
                        switch (r) {
                            .applied => {
                                logger.info(self.io, "index_builder", "replicated online index build READY via Raft", &.{
                                    logger.Field.uint("index_id", promote_id),
                                    logger.Field.str("name", raft_promote_name_buf[0..raft_promote_name_len]),
                                });
                            },
                            .not_leader => {
                                logger.info(self.io, "index_builder", "local online index backfill completed on follower; awaiting leader READY commit", &.{
                                    logger.Field.uint("index_id", promote_id),
                                });
                            },
                            .timeout => {
                                logger.err(self.io, "index_builder", "Raft proposal timeout promoting online index to READY", &.{
                                    logger.Field.uint("index_id", promote_id),
                                });
                            },
                        }
                    } else |perr| {
                        logger.err(self.io, "index_builder", "failed to propose Raft READY state for online index", &.{
                            logger.Field.uint("index_id", promote_id),
                            logger.Field.str("error", @errorName(perr)),
                        });
                    }
                }
            }

            if (!still_active) break;
            std.Thread.yield() catch {};
        }
    }
}

pub fn scheduledGcLoop(self: *ServerRuntime) void {
    const interval_ms: u64 = self.config.gc_interval_sec * 1000;
    var elapsed_ms: u64 = 0;
    while (!self.backup_stop.load(.acquire)) {
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 100) catch {};
        }
        elapsed_ms += 100;
        if (elapsed_ms < interval_ms) continue;
        elapsed_ms = 0;
        if (self.backup_stop.load(.acquire)) break;

        if (self.raft_engine) |re| {
            self.lockEngineShared();
            const pids = self.discoverActivePartitionsLocked(self.allocator) catch |err| {
                self.unlockEngineShared();
                logger.err(self.io, "gc", "background GC partition discovery failed", &.{
                    logger.Field.str("error", @errorName(err)),
                });
                continue;
            };
            self.unlockEngineShared();
            defer {
                for (pids) |p| self.allocator.free(p);
                self.allocator.free(pids);
            }

            var agg = partition.gc.GcCycleStats{};
            for (pids) |pid| {
                if (self.backup_stop.load(.acquire)) break;
                const gid: u32 = if (re.groupCount() > 1) re.groupForPartition(pid) else 0;
                if (re.groupStatus(gid).role == .leader) {
                    self.lockEngineShared();
                    const cur_floor = self.partition_engine.gcFloorRevision(pid, null) catch 0;
                    const safe_floor = self.gc_manager.computeSafeTargetFloor(pid, null) catch cur_floor;
                    const sweep_pending = zdb_core.consensus.raft.hasReceiptSweepPending(self.allocator, &self.lsm, pid) catch false;
                    self.unlockEngineShared();
                    if (safe_floor > cur_floor or sweep_pending) {
                        _ = re.proposeAndAwaitCommandOnGroup(gid, .{ .advance_gc_floor = .{
                            .partition_id = pid,
                            .new_gc_floor = @max(safe_floor, cur_floor),
                        } }, 5000) catch |perr| {
                            logger.warn(self.io, "gc", "failed to replicate advance_gc_floor via Raft", &.{
                                logger.Field.str("partition_id", pid),
                                logger.Field.str("error", @errorName(perr)),
                            });
                        };
                    }
                }
                // Physically sweep ONLY up to the Raft-replicated `gc_floor_revision`.
                self.lockEngineExclusiveDrained();
                const s_res = self.gc_manager.sweepUpToReplicatedFloor(pid);
                self.unlockEngineExclusive();
                if (s_res) |s| {
                    agg.journal_deleted += s.journal_deleted;
                    agg.receipts_deleted += s.receipts_deleted;
                    agg.tombstones_deleted += s.tombstones_deleted;
                    agg.snapshots_expired += s.snapshots_expired;
                    agg.new_gc_floor = @max(agg.new_gc_floor, s.new_gc_floor);
                    if (s.has_more) agg.has_more = true;
                } else |err| {
                    logger.err(self.io, "gc", "background Raft GC sweep failed", &.{
                        logger.Field.str("partition_id", pid),
                        logger.Field.str("error", @errorName(err)),
                    });
                }
            }
            self.lockEngineExclusiveDrained();
            if (self.gc_manager.collectDroppedIndexes(null)) |d| {
                agg.dropped_index_keys_deleted += d.keys_deleted;
                agg.dropped_indexes_removed += d.indexes_removed;
                if (d.has_more) agg.has_more = true;
            } else |_| {}
            self.refreshAtomicHealthSnapshotLocked();
            self.unlockEngineExclusive();

            if (agg.journal_deleted > 0 or agg.receipts_deleted > 0 or agg.tombstones_deleted > 0 or
                agg.dropped_index_keys_deleted > 0 or agg.dropped_indexes_removed > 0 or agg.snapshots_expired > 0)
            {
                logger.info(self.io, "gc", "background Raft GC cycle completed", &.{
                    logger.Field.uint("journal_deleted", agg.journal_deleted),
                    logger.Field.uint("receipts_deleted", agg.receipts_deleted),
                    logger.Field.uint("tombstones_deleted", agg.tombstones_deleted),
                    logger.Field.uint("dropped_index_keys_deleted", agg.dropped_index_keys_deleted),
                    logger.Field.uint("dropped_indexes_removed", agg.dropped_indexes_removed),
                    logger.Field.uint("snapshots_expired", agg.snapshots_expired),
                });
            }
            continue;
        }

        self.lockEngineExclusiveDrained();
        const pids = self.discoverActivePartitionsLocked(self.allocator) catch |err| {
            self.unlockEngineExclusive();
            logger.err(self.io, "gc", "background GC partition discovery failed", &.{
                logger.Field.str("error", @errorName(err)),
            });
            continue;
        };
        const const_pids = self.allocator.alloc([]const u8, pids.len) catch {
            for (pids) |p| self.allocator.free(p);
            self.allocator.free(pids);
            self.unlockEngineExclusive();
            continue;
        };
        for (pids, 0..) |p, i| const_pids[i] = p;

        const stats_res = self.gc_manager.runCycleAllPartitions(const_pids);
        self.refreshAtomicHealthSnapshotLocked();
        self.unlockEngineExclusive();

        self.allocator.free(const_pids);
        for (pids) |p| self.allocator.free(p);
        self.allocator.free(pids);

        if (stats_res) |st| {
            if (st.journal_deleted > 0 or st.receipts_deleted > 0 or st.tombstones_deleted > 0 or
                st.dropped_index_keys_deleted > 0 or st.dropped_indexes_removed > 0 or st.snapshots_expired > 0)
            {
                logger.info(self.io, "gc", "background GC cycle completed", &.{
                    logger.Field.uint("journal_deleted", st.journal_deleted),
                    logger.Field.uint("receipts_deleted", st.receipts_deleted),
                    logger.Field.uint("tombstones_deleted", st.tombstones_deleted),
                    logger.Field.uint("dropped_index_keys_deleted", st.dropped_index_keys_deleted),
                    logger.Field.uint("dropped_indexes_removed", st.dropped_indexes_removed),
                    logger.Field.uint("snapshots_expired", st.snapshots_expired),
                });
            }
        } else |err| {
            logger.err(self.io, "gc", "background GC cycle failed", &.{
                logger.Field.str("error", @errorName(err)),
            });
        }
    }
}

pub fn refreshRaftStatusSnapshot(self: *ServerRuntime) void {
    const re = self.raft_engine orelse return;
    const groups = re.allGroupStatusesAlloc(self.allocator) catch return;
    defer self.allocator.free(groups);

    self.lockEngineShared();
    const lstats = self.lsm.stats();
    const lsm_healthy = !self.lsm.isPoisoned();
    self.unlockEngineShared();

    var all_healthy = lsm_healthy;
    for (groups) |g| {
        if (!g.healthy) all_healthy = false;
    }

    if (groups.len > 0) {
        const g0 = groups[0];
        self.cached_raft_role_atomic.store(@backingInt(g0.role), .release);
        self.cached_raft_term_atomic.store(g0.term, .release);
        self.cached_raft_leader_atomic.store(g0.leader_id orelse 0, .release);
        self.cached_raft_applied_atomic.store(g0.applied_index, .release);
        self.cached_raft_snapshot_atomic.store(g0.snapshot_index, .release);
    }
    self.cached_epoch_atomic.store(lstats.database_epoch, .release);
    self.cached_seq_atomic.store(lstats.current_seq, .release);
    self.ready_atomic.store(all_healthy, .release);

    self.raft_snap_mutex.lockUncancelable(self.io);
    defer self.raft_snap_mutex.unlock(self.io);
    self.cached_raft_groups.clearRetainingCapacity();
    self.cached_raft_groups.appendSlice(self.allocator, groups) catch {};
}

pub fn raftStatusRefreshLoop(self: *ServerRuntime) void {
    while (!self.backup_stop.load(.acquire)) {
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 50) catch {};
        }
        if (self.backup_stop.load(.acquire)) break;
        self.refreshRaftStatusSnapshot();
    }
}

pub fn realtimeTickLoop(self: *ServerRuntime) void {
    while (!self.backup_stop.load(.acquire)) {
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 25) catch {};
        }
        if (self.backup_stop.load(.acquire)) break;
        if (self.active_ws_conns.load(.acquire) == 0) continue;
        if (self.lsm.isWalPipelineActive()) continue;
        self.lockEngineShared();
        const has_subs = self.realtime_engine.activeCount() > 0;
        self.unlockEngineShared();
        if (has_subs) {
            self.broadcastPendingDeltas();
        }
    }
}

pub fn scheduledBackupLoop(self: *ServerRuntime) void {
    const interval_ms: u64 = self.config.backup_interval_sec * 1000;
    var elapsed_ms: u64 = 0;
    var backup_seq: u64 = 1;
    while (!self.backup_stop.load(.acquire)) {
        {
            var pfd = [_]std.posix.pollfd{.{ .fd = -1, .events = 0, .revents = 0 }};
            _ = std.posix.poll(&pfd, 50) catch {};
        }
        elapsed_ms += 50;
        if (elapsed_ms < interval_ms) continue;
        elapsed_ms = 0;
        if (self.backup_stop.load(.acquire)) break;

        // In Raft mode, only the Group 0 leader runs scheduled backups
        if (self.raft_engine) |re| {
            if (re.status().role != .leader) continue;
        }

        const bucket = self.config.archive_bucket;
        const epoch = self.cached_epoch_atomic.load(.acquire);
        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
        const seq = backup_seq;
        backup_seq += 1;

        const name = archive.backup_restore.generateImmutableBackupId(self.allocator, epoch, now_sec, seq) catch |err| {
            logger.err(self.io, "backup", "failed to generate immutable backup id", &.{
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            continue;
        };
        defer self.allocator.free(name);

        var client = openArchiveClient(self.allocator, self.io, self.config, bucket) catch |err| {
            logger.err(self.io, "backup", "failed to initialize archive object store client", &.{
                logger.Field.str("backup_id", name),
                logger.Field.str("endpoint", self.config.archive_endpoint),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            continue;
        };
        defer client.deinit();

        // Capture pinned MVCC checkpoint under a brief shared lock, then release the engine
        // lock before streaming SSTable/WAL files so concurrent reads & writes never stall.
        self.lockEngineShared();
        const cp = self.lsm.createCheckpoint(self.allocator) catch |err| {
            self.unlockEngineShared();
            logger.err(self.io, "backup", "failed to create pinned backup checkpoint", &.{
                logger.Field.str("backup_id", name),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            continue;
        };
        self.unlockEngineShared();
        defer cp.deinit(self.allocator);

        const lineage_id = archive.wal_archiver.loadOrCreateLineageId(self.allocator, self.io, self.config.data_dir) catch |err| {
            logger.err(self.io, "backup", "failed to load or create backup lineage id", &.{
                logger.Field.str("backup_id", name),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            continue;
        };
        defer self.allocator.free(lineage_id);

        const sum = archive.BackupManager.streamBackupFromCheckpointWithOptions(
            self.allocator,
            &self.lsm,
            &cp,
            &client,
            name,
            .{ .node_id = self.config.node_id, .lineage_id = lineage_id },
        ) catch |err| {
            logger.err(self.io, "backup", "failed to stream backup snapshot", &.{
                logger.Field.str("backup_id", name),
                logger.Field.str("error", @errorName(err)),
            });
            self.metrics.recordBackupFailure(self.io);
            continue;
        };
        defer sum.deinit(self.allocator);

        self.metrics.recordBackupSuccess(self.io);
        logger.info(self.io, "backup", "scheduled backup completed", &.{
            logger.Field.str("backup_id", sum.backup_name),
            logger.Field.uint("database_epoch", sum.database_epoch),
            logger.Field.uint("sst_count", sum.sst_count),
            logger.Field.uint("bytes", sum.total_bytes_uploaded),
        });
    }
}
