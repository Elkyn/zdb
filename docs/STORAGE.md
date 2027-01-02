# Storage and recovery

Hemefox keeps the write-ahead log (WAL), sorted tables and manifest in the data directory. A write batch can span record, index, journal, receipt and metadata keys. Hemefox assigns the batch one storage sequence. Partition revisions are separate application-level counters.

## Opening the data directory

Run one process per data directory. Each Hemefox server and embedded POSIX engine takes a nonblocking exclusive lock on the directory before reading the manifest or repairing a WAL. Shared handles, table views, iterators and checkpoints can extend the lifetime of the lock. Close them all before reopening. Closing a C handle retires its ID immediately. The last in-flight request releases the resources it still uses. A second open returns `DirectoryBusy`. Stop the other owner before retrying. The kernel releases the lock on process exit. There is no lock file to remove.

Use local storage with advisory directory locks, directory sync and atomic rename. The final component must be a directory, with no symlink. The parent must be readable. On a dedicated volume mounted at `/data`, use a directory such as `/data/records` and give the service permission to list `/data`. Restore also needs permission to create a sibling directory. A custom `StorageIo` provider must enforce single ownership when it can share persistent files between processes.

## When a write is durable

The log records the batch before the storage engine publishes its entries. A synchronous completion waits for the log flush. Group commit lets several writes share that flush. After a group with multiple writers, the server can wait up to 450 µs for the next group to form. A steady stream from one writer incurs no batching delay. Groups admit a FIFO prefix of at most 64 requests and an estimated 1 MiB. A larger first request runs alone and remains subject to the request limits. The storage engine supports multiple detached batches. The server releases the exclusive engine lock for disk I/O and waits for the previous flush before admitting the next exclusive batch. This allows one outstanding flush on that path. Ordinary readers see at most the durable sequence during a pending durable write. A job-local guard permits internal work on the applied sequence. The guard does not acknowledge writes to clients.

In embedded code, `apply_write_batch_deferred_sync` returns the applied sequence. Ordinary readers cannot see those writes until `sync_wal` or a later successful sync makes the whole prefix durable. A synchronous write during an open pipeline batch returns `WriteStall`. The same error occurs when a deferred group fills the immutable MemTable queue and the oldest table still needs a sync. Finish the pending group before retrying. Aborting after applying entries blocks further operations until reopen. An explicitly asynchronous write (`sync_wal=false`) may be visible before sync and can be lost on a crash. Do not use this mode for durable acknowledgements. Switching between asynchronous and deferred writes requires a successful sync first. Otherwise the engine returns `WriteStall` and preserves the current snapshot. Before publishing an automatic MemTable flush, Hemefox synchronizes any asynchronous WAL prefix covered by that table.

Every detached ticket owns its engine until the caller consumes it with `sync()` or `abort()`. Consume tickets in submission order. A later flush waits for its predecessors, so starting it on the same thread while holding an earlier ticket can stall indefinitely. An abort poisons the engine and wakes waiting writers.

An explicit `flush()` returns `WriteStall` while a WAL ticket is outstanding. Once the required writes are durable, a full immutable queue is drained by at least one slot before freezing another table. During a flush the engine copies up to 256 rows at a time. It starts a new chunk after 128 KiB, finishing the current row first. The MemTable mutex is released before writing each chunk. Bloom filter construction retains eight bytes of hash data per distinct key and another eight for each extracted prefix.

An interrupted submission may have committed. Reuse the same client ID and mutation ID when retrying. After a storage error, check the device and filesystem before reopening. A successful read from the OS cache does not establish that a failing device retained the data. Restore a verified backup on healthy media if persistence is in doubt.

For embedded diagnostics, `last_wal_failure()` reports the most recent write failure on that handle. It includes the underlying cause, the highest sequence fully written and the phase (`Rotation`, `Append`, `CommitSync` or `SidecarSync`). A rotation failure precedes the incoming group. A completed append followed by a sync failure leaves the outcome uncertain. The diagnostic is shared by all callers and persists after a successful retry. Use receipts to resolve the outcome of a particular mutation.

### Recovery modes

A durable group can contain one or more atomic batches. Recovery checks frame lengths, sequence numbers and CRC32C. It can retain a contiguous prefix of complete unacknowledged batches. It never skips a damaged frame to apply later data. Replaying a complete tail includes a file sync before readers, receipts or the archiver can see it.

| Setting | Recorded sequence | Commit order |
| --- | --- | --- |
| Server and benchmark default | Two alternating checksummed slots in the 64-byte WAL segment header | Write the frames and the next slot, then sync the segment once |
| `--durable-watermark` or `HEMEFOX_DURABLE_WATERMARK=true` | Two alternating checksummed slots in `wal_durable.meta` | Write and sync the frames, then write and sync the separate watermark |

The embedded `LsmConfig` defaults to the separate watermark. Both modes protect the sequence reached by an explicit `sync_wal`, including earlier asynchronous writes. Reopening an existing WAL requires successful replay before it accepts new writes. Detaching a flush ticket requires an open pipeline batch.

The highest valid recorded sequence is a lower bound on the prefix that must survive. In the one-sync mode the slot can reach disk **before** some of the frames in a group. This can force the database to refuse startup after a power cut, even for a group that the client never saw acknowledged. The separate watermark avoids advancing the sidecar before the log sync. The two inline slots share a header and can be lost together. A sidecar can reveal loss of the latest log and its marker when the remaining files fall short of its sequence. Inline mode has no independent copy of that sequence outside the log. Either mode can refuse an interrupted group if a later sync-marked frame survives beyond a gap. A frame flag alone never proves that a sync completed.

Both modes refuse startup with `CorruptWal` if a required frame is missing or damaged, or a hole precedes an intact later sync-marked frame. This includes zeroed headers, invalid lengths and checksum mismatches. A damaged sequence slot can also prevent repair. Reaching the end of a file or clean padding beyond a surviving slot cannot prove that every frame in a group survived. For an ambiguous active slot, Hemefox requires the recorded generation, version and checksum to confirm the exact next slot at the end of replay. Damage confined to the tag or one 32-bit sequence word can pass that check. A recognized predecessor with a damaged tag leaves the newer intact slot authoritative. For a sealed segment, the next segment’s checked base can also confirm the end of an otherwise intact log. With a damaged slot, a zero-length header followed by nonzero data cannot establish a complete prefix. Hemefox refuses to open without rewriting those bytes. To bound recovery work, the search for later marked frames checks plausible sequence numbers and refuses repair if candidate payload checksums would cover more than twice the remaining bytes.

Each log segment is synced and published before its `active_<number>_<base>_<checksum>.head` marker. The marker records the segment ID and the last sequence before its first frame. It stays in the directory until the segment is pruned. In separate-watermark mode the first segment and its sidecar both become durable before the marker. An interrupted first open can therefore finish by verifying the unmarked segment and publishing the missing metadata.

Recovery verifies the physical log prefix independently of the sequence already covered by sorted tables. After the first successful WAL initialization the manifest records that a log must exist. Opening that directory with no segments fails, even if the whole WAL directory is gone.

Startup checks each live table’s size, entry count, sequence range, key bounds and unbounded deletions against the manifest. It checks the first and last data blocks against the index, decoding single-block files once. Other data blocks are verified on access. Higher levels must have ordered lower and upper bounds. Range deletion metadata is decoded through a 128 KiB buffer. The decoded keys remain resident with the reader. The checks and WAL replay must succeed before orphaned tables can be removed. A missing manifest alongside existing logs or tables prevents startup.
A separate-watermark log with a published head requires its sidecar even when opened through the standalone WAL API. An unpacked checkpoint with only a bare log header and no published head can initialize a fresh watermark. No combination of local checksums can establish that independently lost or replaced copies of **all** recovery evidence were once present.

When the server reports `WAL recovery refused`, read `segment_id`, `byte_offset`, `reason`, `verified_seq` and `required_seq`. The last two fields describe how far replay got and the lower bound it had to reach. If the first retained segment starts ahead of the flushed prefix, `verified_seq` is zero and `manifest_floor` gives the separate coverage recorded in the manifest. When a directory or header failure prevents reading the watermark, `required_seq` can be `unknown`. A numeric zero is also valid for an empty prefix. For `SegmentIo`, inspect the accompanying OS error. The byte offset points to the requested header, payload or repair range. An incomplete prefix alone cannot distinguish media damage from a group interrupted during sync.

If recovery refuses to open, preserve the whole directory and restore a verified backup to a fresh directory on healthy storage. Replay verified archives to the desired recovery point. Do not delete a marker, edit the watermark or trim the log by hand.

### Backup names and publication

Use 1 to 128 ASCII letters, digits, dots, underscores or hyphens for checkpoint names and node IDs. A single dot and a double dot are reserved. Give each checkpoint a unique name. The first writer creates `backups/<name>/MANIFEST` to reserve the name. It adds tables, WAL files and a JSON summary before publishing `backup_meta.bin`. Only that final binary descriptor makes the backup available for restore. The server never replaces a checkpoint object. A second writer receives HTTP 409 (`backup_exists`). If an upload fails midway, use a fresh name and retain the incomplete prefix for inspection. Delete abandoned files only after confirming the writer has stopped and no complete backup uses that name.

Checkpoint capture waits for outstanding commits and takes the write lock. If a flush or compaction is running, the worker finishes that operation and hands the maintenance lock to the checkpoint before starting another. The checkpoint syncs the log, flushes frozen tables and pins the files for upload. Writers resume before upload starts. The pause depends on the backlog and disk latency.

The built-in backup writer accepts at most 16 GiB across the manifest, tables and log files. HTTP restore uses the same limit. The restore CLI accepts a separate total with `--max-bytes`. Raising it does not change what the writer can create. Each transfer, including the JSON summary, is limited to 64 MiB by default. A checkpoint can contain up to 4,096 table and log files combined. The binary descriptor is limited to 4 MiB. Backup checks table lengths and the restore budget before reserving the name. HTTP 413 (`backup_too_large`) means one of these limits was exceeded. Long-lived snapshots can keep enough versions of one key to put a table over the limit. Release unneeded snapshots, compact and check the resulting sizes before retrying.

Local clients open the archive root on first use and keep its directory handle until the last duplicate closes. Each path component is opened relative to its parent without following symbolic links. Use a physical path. On macOS the system aliases `/tmp` and `/var` are mapped directly to their locations under `/private`. Only the service account should be able to modify the archive directories. Each upload writes an exclusive temporary file, syncs its contents and syncs the containing directory after publication.

Local archives require hard links within the archive filesystem. For HTTP storage, require [conditional PUT](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) with `If-None-Match: *`, including when signing with SigV4. An endpoint that ignores this header cannot protect a name from competing writes. This rule applies to checkpoints. A continuous archive has a separate, replaceable WAL manifest and needs a single writer per epoch and node.

If a descriptor write returns HTTP 504 (`outcome_unknown`), inspect the descriptor and verify every referenced object before deciding whether to retry with a fresh ID. A timeout can leave a complete backup on the server. The default HTTP deadline is 30 seconds per request, including connection setup and data transfer. A checkpoint upload holds one complete table in memory and may also allocate an HTTP request buffer. Restore streams file downloads to disk and hashes each piece as it arrives. Requests that return a byte array, including descriptor reads, keep the response body in memory up to the configured limit.

### Measuring capture and archive work

Build from a clean checkout with `node bench/compare/build_release.mjs`. Run `node bench/compare/run_storage_maintenance.mjs > maintenance.json` and verify it with `node bench/compare/run_storage_maintenance.mjs --verify maintenance.json`. Use an idle local disk. These measurements require successful primary syncs.

- Checkpoint capture times the entire call, including work outside the write gate. Each of six trials starts in a fresh directory. Eight successive captures each follow a durable batch of 1,024 records with 1 KiB values. The compaction trigger is four files. Background maintenance stays off so the backlog is reproducible. The engine reopens and verifies all 8,192 records. This measures capture without contention or upload.
- In each of six additional trials, four captures leave four level-zero files. A fifth durable batch stays in memory. One task starts a compaction. A second task starts a checkpoint while compaction holds the maintenance lock. A third task starts a durable 1 KiB write once the checkpoint holds the write lock and is waiting for maintenance. The driver checks that the checkpoint waited, captured sequence 5 and excluded the write at sequence 6. Reopening must recover all 5,121 records. The timer for each operation includes its own lock waits and disk work.
- Archive polling measures one active WAL segment, a local object directory and 21 durable writes per run. The scheduler clock advances one second per write. The elapsed timer measures the actual poll call. Four trials alternate which setting runs first for each payload. The verifier reconstructs each publication from the frame length and the ten-second deadline. Transfer counts include segment bodies only. The largest unpublished count is measured immediately after a poll. Network latency and remote storage charges are outside this measurement.

From a checkout with full Git history, run `node bench/compare/verify_storage_set.mjs --historical` to check the published reports. It recalculates the four reports, checks their shared build and benchmark executable, and compares the storage tables with the samples. It hashes the measured input files in the recorded Git tree. Omit `--historical` to require that your checkout matches the recorded commit as well. After replacing the reports, use `--update-tables` to regenerate the tables for a matching checkout.

The [54 checkpoint captures and 336 archive polls](../bench/results/storage-maintenance.json) at commit `ef3fb15b0411` ran on an Apple M5 Max with 48 GiB of memory and an internal 2 TB APFS SSD. The macOS arm64 release build used Blood 0.0.28, Arm CRC32C, full file sync and a separate durable watermark. Each row in the first two tables summarizes six calls.

| L0 files at start | Fastest (ms) | Median (ms) | Slowest (ms) | Captures in trial order (ms) |
| ---: | ---: | ---: | ---: | --- |
| 0 | 13.705 | 14.879 | 18.570 | 13.705 / 15.113 / 18.570 / 14.644 / 15.996 / 14.532 |
| 1 | 14.013 | 14.930 | 15.654 | 14.013 / 14.594 / 15.582 / 14.926 / 15.654 / 14.934 |
| 2 | 13.800 | 16.017 | 16.960 | 13.800 / 14.966 / 16.960 / 16.506 / 16.934 / 15.528 |
| 3 | 14.001 | 17.202 | 19.535 | 14.001 / 15.387 / 19.535 / 17.765 / 17.493 / 16.912 |
| 4 | 13.773 | 17.417 | 17.823 | 13.773 / 14.990 / 17.811 / 17.419 / 17.823 / 17.416 |
| 5 | 13.925 | 17.600 | 18.490 | 13.925 / 15.544 / 18.490 / 17.715 / 17.485 / 17.881 |
| 6 | 14.827 | 17.402 | 19.771 | 14.827 / 16.794 / 17.832 / 17.438 / 19.771 / 17.365 |
| 7 | 14.965 | 17.603 | 24.862 | 14.965 / 16.396 / 18.517 / 17.781 / 17.424 / 24.862 |

The three operations below overlap. Their times cannot be added. The write latency includes waiting for the checkpoint and syncing the write itself.

| Overlapping operation | Fastest (ms) | Median (ms) | Slowest (ms) | Calls in trial order (ms) |
| --- | ---: | ---: | ---: | --- |
| Compaction | 34.944 | 37.001 | 38.150 | 37.961 / 38.150 / 38.048 / 34.944 / 36.006 / 36.040 |
| Checkpoint | 54.546 | 55.568 | 57.534 | 57.464 / 57.534 / 56.474 / 54.621 / 54.663 / 54.546 |
| Durable write | 61.496 | 62.528 | 65.486 | 64.243 / 65.486 / 63.419 / 61.637 / 61.544 / 61.496 |

Each archive row reports one run of 21 polls. The counts and byte totals repeat across four trials. Elapsed times show the minimum, median and maximum of the four trial totals for time inside the polling calls. Lag counts consecutive durable writes still missing from the published archive.

| Value | Upload threshold | Uploads | New bytes | Segment bytes sent | Max lag (writes) | Min / median / max (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 4 KiB | Every change | 21 | 86,788 | 954,828 | 0 | 360.887 / 375.361 / 381.689 |
| 4 KiB | 256 KiB | 3 | 86,788 | 136,404 | 9 | 66.852 / 67.312 / 68.189 |
| 64 KiB | Every change | 21 | 1,377,028 | 15,147,468 | 0 | 412.844 / 418.820 / 493.813 |
| 64 KiB | 256 KiB | 6 | 1,377,028 | 4,327,848 | 3 | 127.096 / 130.439 / 134.257 |

### Continuous archiving

A checkpoint blocked by storage pressure increments `zdb_backup_deferrals_total` for each attempt. A manual HTTP or RPC request returns a busy response. It does not increment `zdb_backup_failures_total`. A scheduled backup that exhausts its retries counts as one failure.

Send `POST /admin/backup` with an empty body or `{}` to request a generated ID. To supply a name, send `{"backup_id":"nightly-01"}`. Use up to 128 ASCII letters, digits, periods, underscores or hyphens. A single or double period is invalid. An invalid body returns HTTP 400 before checkpoint capture. A file or snapshot outside the transfer budget returns HTTP 413 with `backup_too_large`.

HTTP 503 with `write_busy` during checkpoint capture means no upload started. Retry when the write backlog clears.

Use the backup API for a running database. It captures a consistent checkpoint. When WAL archiving is configured, the engine pins the log at open, before startup writes or the first flush. This protects flushed segments during restart until the archiver verifies the remote prefix. The archiver requires an attached engine or WAL. It samples the retained interval, byte offset and sequence together after all configured syncs complete. It reads through that offset, validates every frame in the prefix and exports immutable segment headers and frames. The mutable local slots stay on the host. It checks that the retained files cover consecutive segment IDs and sequences through the recorded watermark, even if the active segment has no frames. New data must extend the previously archived bytes. A missing file or shortened prefix stops publication and leaves the retention point unchanged.

While an archive reader holds a segment, cleanup records a pending prune and returns. Appends and rotations continue. The next flush or background archive poll retries with the current retention limits. A crash can leave obsolete files separated by a gap below the manifest floor. The archiver starts with the contiguous suffix and still checks its starting sequence against the remote manifest. A successful manifest upload allows pruning through the last archived sealed segment. Check `wal_prune_errors_total` for cleanup failures. The engine keeps the last error in `LsmStats.last_prune_error` and retries obsolete segments and leftover markers on subsequent passes.

The background worker rechecks an unchanged durable interval every 30 seconds. At each poll it can delete up to 16 obsolete objects after the 60-second grace period. A cleanup-only poll leaves the upload timer and published sequence unchanged. Explicit archive requests always perform the full check. The worker retries failed deletes in deadline order and records each failure in `archive_delete_errors_total`. It retains at most 1,024 object keys in memory. An overflow increments `archive_delete_queue_overflows_total` and leaves the extra object in storage. Archiving continues.

Reconcile unused objects after overflow or restart. Pause archive publishers and restores for the affected namespace, let active readers finish and inventory the bucket. Keep all checkpoints, roots, history pages, timelines and the segment versions they reference. Only consider older, smaller versions of the same segment under the same epoch and node. Wait at least 60 seconds and inventory again. Keep every object referenced in either pass. If any manifest or page is missing, unverified or changed, stop and repeat the inventory before removing anything.

The server polls every two seconds. A changed active segment uploads its entire durable prefix, so a small write can trigger a multi-megabyte upload. Compare the increases in `archive_segment_bytes_uploaded_total` (completed segment PUT bodies, including repeats) and `archive_new_bytes_published_total` (new segment bytes in published manifests). Both counters exclude metadata and transport overhead.

Set `--archive-min-bytes=262144` to group small extensions of the same active file. The worker checks for 256 KiB of growth or ten seconds since the previous successful check, whichever comes first. The default is zero, which sends any change at the next poll. Allow for polling, transfer and retry time when planning for a lost host. The interval is a scheduling target, so monitor the published sequence. A rotation, a change to the retained prefix or a failed pass forces revalidation at the next poll. The worker also checks for deferred growth when shutting down. This option never changes local commit durability.

The archive keeps a root manifest under `wal/<epoch>/<node>/wal_manifest.json`. Version 1 stores all entries inline. Version 2 references immutable pages by SHA-256. A history page holds up to 64 complete segments. A timeline page holds up to 4,096 sequence ranges with their archive observation times. An observation records when the archiver saw a durable range, which can be later than the client commit. For an exact batch boundary, select a sequence number.

The archiver uploads pages before publishing the new root. CRC32C protects the manifest. With a signing key, HMAC-SHA256 also covers the page references and restore verifies the content digests. Configure the same key for archive and restore. Retain every object reachable from any backup or current root. Expiring log pages by age alone can make older checkpoints unusable.

The archiver checks every segment against the object size limit before starting an upload. If a segment is too large, the log records `segment_too_large` with the measured and allowed byte counts. The local WAL stays pinned. Increase the transfer limit to cover that segment, then let the archiver retry.

For HTTP and HTTPS file downloads, the client writes and hashes each received piece. A single large HTTP chunk does not have to fit in memory. Body reads request up to 16 KiB at a time. The decoder retains up to 128 bytes of a split size line and counts at most 64 KiB of framing per response, including trailers. The configured response limit still applies to the decoded bytes. Requests that return a byte array hold the complete decoded body.

Each manifest or page must fit within 8 MiB and the configured object response limit. A root can reference at most 4,096 history pages, and each segment can reference at most 4,096 timeline pages. Publication stops before exceeding those limits. The WAL stays pinned, so monitor free space and archive failures. Plan a new checkpoint and a separate archive lineage before reaching a limit. Restore skips history covered by the checkpoint, validates the selected pages and charges downloaded history and timeline pages against the restore byte budget.

Point-in-time restore validates each downloaded segment before replay in a private directory. It groups up to 64 frames or 1 MiB of payload per sync. A larger frame receives its own barrier. Restore syncs the final group in each segment, checks the durable sequence and stops at the requested target before publishing the restored directory. A failed barrier aborts publication.

Restore uses the server’s 64 MiB level-one target. If compaction debt blocks writes, it compacts the private staging copy before replaying another group or writing epochs. A stalled step that cannot move data stops the restore. Before publication the engine sets a new epoch on the database and every restored partition. It reads the destination manifest under the publication lock. It writes durable batches bounded by the smaller of 1 MiB and the WAL frame limit. A failed batch leaves the live database untouched.

If the manifest cannot be read, check permissions and disk health. Preserve a corrupt, oversized or non-file manifest and restore to a new directory with a verified `last_served_epoch`. The manifest limit is 64 MiB. If the source or highest served epoch is already the maximum 64-bit integer, changing directories cannot produce a higher epoch. Keep the destination offline.

### Choosing a restore destination

Pass a checkpoint ID and `--endpoint`, set `HEMEFOX_BACKUP_ENDPOINT`, or supply the full local path ending in `<bucket>/backups/<id>`. A bare ID never selects an archive under the destination. Choose a fresh directory outside the local archive root. Neither path may contain the other. Hemefox checks these paths before downloading and again under the publication lock. Use physical directories for the restore target and its ancestors. HTTP restore requires separate archive and restore roots and checks that the destination has the configured restore root as an ancestor. Keep the parent directories under the operator's control throughout restore.

Send a JSON object to `POST /admin/restore` on a node with `--restore-root` configured. Use a fresh destination inside that root, separate from the running database. The server rejects unknown keys and multiple names for one field before staging any data.

| Field | Accepted value |
| --- | --- |
| `backup_id` | Required checkpoint name. The alias `backup` is accepted. |
| `target_data_dir` | Required path. The aliases `target_dir` and `data_dir` are accepted. |
| `last_served_epoch` | Optional JSON integer from 1 through 18446744073709551614. Supply the highest epoch clients have seen, especially when switching directories or hosts. |
| `replay_wal` | Boolean, default `false`. Enable to replay subsequent archived writes. |
| `node_id` | Optional source node for the archived log. |
| `allow_legacy_lineage` | Boolean, default `false`. Signed S3 requests require lineage metadata. |
| `archive_bucket` | Omit, use `null` or match the configured bucket. |
| `archive_endpoint` | Omit or use `null`. Only the configured endpoint is used. |

For a signed S3 restore, the CLI and HTTP endpoint require both an access key ID and a secret access key. They reject incomplete credentials and `--allow-legacy-lineage` for SigV4. Local restores ignore AWS credentials in the environment.

Use the restore CLI with `--target-seq` or `--target-time` to stop at a specific sequence or timestamp. HTTP rejects `target_seq` and `target_time_ns`. Omitting `replay_wal` restores only the checkpoint. A quoted value such as `"true"` or a JSON null returns HTTP 400.

For HTTP restore with `"replay_wal":true`, the default WAL source is the node recorded in the checkpoint. The receiving server can have a different node ID. Supply `node_id` only when selecting a specific archive. Use 1–128 ASCII letters, digits, periods, underscores or hyphens, excluding `.` and `..`. The recorded lineage must still match.

A successful HTTP or CLI restore reports the checkpoint epoch in `previous_epoch`. The field `replaced_epoch` identifies the old destination epoch, or `null` if the destination had no manifest. The published `new_epoch` exceeds both, as well as any supplied `last_served_epoch`. Check `recovered_max_seq`, `wal_segments_replayed` and `wal_frames_replayed` before switching traffic. The response also includes `sst_count`, `wal_count` and `partitions_updated`.

Before moving traffic between directories or hosts, record the highest database epoch that clients have seen. Supply that integer as `--last-served-epoch` on the CLI or `last_served_epoch` in the HTTP body. For example, if the last deployment served epoch 527, pass `--last-served-epoch 527` even for a new empty destination. Read `new_epoch` as an unsigned 64-bit integer and save it for the next cutover. JavaScript’s `JSON.parse` can round epochs above `Number.MAX_SAFE_INTEGER`. Use a lossless JSON parser that preserves the decimal digits and send the exact integer in the next request.

Each restore adds a random positive increment of up to 2⁴⁸ to the largest known epoch. This reduces the chance of reuse for independent restores. Only the supplied floor can guarantee ordering across paths with no shared history. Serialize cutovers, because each destination lock covers a single restore location. A client with a different epoch must refresh its snapshot.

### Interrupted restore

| HTTP status | Code | Next step |
| --- | --- | --- |
| 400 | `invalid_argument` | Check the target directory and credentials. Choose a target at or after the checkpoint. |
| 404 | `backup_not_found` | Check the identifier, bucket and referenced objects. |
| 404 | `wal_not_found` | Check the requested node ID and archive for missing history or a sequence gap. |
| 409 | `directory_busy` | Stop the process using the destination or wait for another publication to finish. |
| 400 | `restore_integrity_failed` | Verify the descriptor, file hashes, lineage and signing key. |
| 400 | `target_not_reached` | Supply WAL history through the requested time or sequence, or choose a reachable target. |
| 400 | `restore_failed` | Check restore arguments and the requested WAL history. |
| 409 | `invalid_destination_manifest` | Preserve the old directory. Check the damaged, non-file or oversized manifest (64 MiB limit). Restore to a new directory with a verified `last_served_epoch`. |
| 409 | `restore_epoch_exhausted` | No higher epoch fits in 64 bits. Keep the destination offline. Check the source and destination epochs before planning recovery. |
| 409 | `interrupted_restore` | Inspect the staging and previous directories before proceeding. |
| 413 | `backup_too_large` | Check the 4 MiB descriptor limit, 64 MiB WAL segment limit, per-object limit and total budget. |
| 500 | `restore_storage_failed` | Inspect free space, file permissions and server logs. |
| 500 | `outcome_unknown` | A directory sync or rollback failed. The target may have changed. Keep it offline and inspect the reported path. |
| 500 | `restored_cleanup_required` | The new directory is durable. Check the remaining files and the parent directory before starting the service. |
| 502 | `archive_unavailable` | Check connectivity and archive credentials. |
| 503 | `restore_write_stalled` | The staged engine could not compact enough data to admit a write. The destination is unchanged. |
| 503 | `restore_preparation_failed` | Check directory sync support and disk health. |

A WAL segment declared above 64 MiB or the configured object limit, whichever is smaller, is rejected before download. A segment whose contents exceed a smaller declared size fails integrity verification.

The CLI reports `RestoredCleanupRequired` and the path when cleanup fails. After `outcome_unknown` or `restored_cleanup_required`, do not repeat the restore against that target automatically.

Restore into an unused path whenever possible. Stop any process using the target before replacing it. A restore takes the parent lock exclusively during publication and also locks the existing target. An open on a sibling can briefly return `DirectoryBusy` during this interval.

Restore checks ownership before download when the parent already exists. It releases the locks during transfer and verification. A scratch folder named `<target>.restore_download.*` does not block a normal open. If interrupted, remove this folder only after checking that no restore process is using it. Restore rechecks ownership before moving the verified files into staging. A busy directory at either check stops the restore.

HTTP 503 with `restore_preparation_failed` means a directory sync failed before promotion or the previous target was durably restored. The target is unchanged.

A crash between renames can leave the target absent. An interrupted in-place replacement on a mount can leave files from both generations. Opening the database checks for `<target>.restore_prev.*` and `<target>.restore_staging.*` beside it and for `.restore_prev.*` or `.restore_staging.*` inside it. A new destination keeps a separate `<target>.restore_staging.publish_*` marker until the rename has reached disk. Marker lookup follows the filesystem’s case and normalization rules even while the destination is absent. If any remain, `InterruptedRestore` stops startup, including creation of a new empty database.

1. Keep the service stopped. Preserve the target and all staging and previous directories together.
2. Restore a verified backup and its archived log into a fresh path. Do not combine individual files from different generations.
3. Open that path in isolation. Verify the database epoch, recovery point, application records and authorization rules. Point the stopped service at the verified path before restarting it.

### Switching durability modes

To change modes, stop the server cleanly and restart it with the new setting. Hemefox validates the previous evidence first. A change in log format rotates the active segment before accepting new writes. The old lower bound remains in force until the new segment and watermark are durable.

When creating a directory Hemefox syncs its entry in the parent. Startup resolves the data and WAL paths and syncs each directory and its ancestors on the same device. It stops before crossing to a different device. The process must be able to open those directories for synchronization. Routine manifest replacement syncs the containing directory. These barriers complete publication after a process exits between rename and directory sync. If a required sync fails, open fails.

### File synchronization

| Host | Data-file synchronization | Directory synchronization |
| --- | --- | --- |
| macOS on Apple silicon | `fcntl(F_FULLFSYNC)`, with `fsync` only when full sync is unavailable | `Fs.sync_dir_os` |
| Linux on x86-64-v3 | `fdatasync`, with `fsync` if the operation is unavailable | `Fs.sync_dir_os` |

`Fs.sync_dir_os` asks the operating system to persist directory entries. Its success reports completion of that OS operation. It provides no separate confirmation from the device’s write cache. These calls depend on the filesystem and device honoring flush requests. A disk benchmark must identify the filesystem, storage type, sync setting and whether the engine also synchronizes a separate durable-sequence metadata file. An asynchronous load or an in-memory simulation has a different durability contract. The benchmark option `--io=sim` uses the compiled checksum provider with a simulated disk. Use POSIX I/O for host storage measurements.

`scripts/build.sh tools` selects Arm CRC or SSE4.2 when the build host advertises the instructions. `BLOOD_CPU=generic scripts/build.sh tools` selects the portable checksum for a binary that must run on other CPUs. Linux x86-64 release builds use `BLOOD_CPU=x86-64-v3 scripts/build.sh tools` on a compatible builder. Both use the same POSIX I/O and disk format. Both executables run `--verify-crc` during the build. This compares the compiled provider with portable CRC32C and checks the WAL and table formats in both directions. A checksum detects accidental corruption. It does not authenticate a backup.

### Embedded builds

`scripts/build.sh bindings` selects the same CRC provider for C and Node, links static and dynamic C clients and checks the provider, configuration errors, exclusive ownership and reopening. It runs the Node binding tests as well. The WebAssembly library and direct `blood build zdb_cabi` builds use portable checksums. Call `zdb_crc32c_provider()` to verify the linked C library. It returns 0 for portable, 1 for Arm, 2 for SSE4.2 and −1 on a failed self-test.

Embedded access defaults to `allow_anonymous=true` and `sync_wal=true`. Without a JWT secret the caller can supply a JSON identity directly. Only trusted local code should construct those identities. To require signed tokens, set `allow_anonymous=false`, supply `jwt_hs256_secret`, and configure `jwt_issuer` and `jwt_audience`. Secrets shorter than 32 bytes are rejected. Keep the secret outside source control. The embedded API rejects unknown or duplicate settings, mistyped values and issuer or audience settings without a secret.

The configuration JSON, authentication context, path and each policy string have a 64 KiB limit. An unsigned local identity accepts `uid`, `authenticated` and `claims`. Unknown or repeated keys in the identity envelope, policy, membership, index definition or field options are rejected. Index definitions accept up to 16 fields. Some kinds have tighter limits. Omit vector and geographic options for other index kinds. A change pull accepts partition IDs of 1–256 bytes. Each wire request, encoded value and index definition has a 16 MiB limit. The embedded configuration accepts `max_payload_bytes` between 1 and 16,777,216 inclusive. Both the embedded engine and server default to 256 KiB per record and cap the effective limit at 1 MiB. Leave space for the request metadata and frame header within the wire limit.

Readers can share a handle. Mutations, policy changes and index updates wait for active readers. Closing the handle prevents new calls from acquiring the engine. Calls already using it can finish. The data directory stays locked until the last call releases it.

`zdb_register_policy` validates the rule before publishing it. An optional `memberships` array supplies `org_id`, `uid` and `role` strings for each initial grant. One synchronous WAL batch commits the policy, grants and security version. `WRITE_BUSY` means none of that batch was submitted. After `OUTCOME_UNKNOWN`, reopen the engine and check the catalog before retrying.

#### Creating an index

Standalone creation persists the `Building` definition before writing the first secondary key. Once every partition is covered, a second catalog commit publishes `Ready`. If a batch returns `WRITE_BUSY`, back off and repeat the same ID and definition. A stopped build can already own keys. Reopening preserves that ownership. To abandon it, drop the index and use a new ID. A dropped ID remains retired after cleanup.

Use `zdb_drop_index_page(handle, index_id, &has_more)` in an embedded application. On `OK`, repeat while `has_more` is 1. The final call returns 0 in that byte. An unknown ID also returns `OK` with 0. Each page scans at most 4,096 index keys and removes up to 500 entries, including build checkpoints. The sweep seeks to the retiring ID in each partition and skips the rest of that partition after the ID passes. Its scan count includes matching keys and up to two boundary keys per partition. On `WRITE_BUSY` the index may already be retired. Back off and retry the same ID. Only read the output byte after `OK`.

In Node, call `client.dropIndexPage(indexId)` until it returns `false`. Each call is synchronous. Yield to the event loop between pages if the process also handles requests. An interrupted drop can resume after reopening the database. The native binding throws `ZDB_INVALID_ARGUMENT` for an ID outside 1 through 4,294,967,295 and `ZDB_CLOSED` for a closed handle. For `WRITE_BUSY` use the same retry rule as in C. Retired IDs cannot be registered again.

#### Resuming a change pull

Start after a complete revision with `zdb_pull_changes_auth`. Use the same identity bytes as `zdb_mutate_auth`. The shorter `zdb_pull_changes` call requests anonymous access. If a response sets `has_more`, pass **both** its revision and its last ordinal to `zdb_pull_changes_cursor`. The ordinal counts from zero. `UINT32_MAX` marks a complete revision. A transaction can span pages, and the last visible event may precede the page boundary.

Pass `UINT64_MAX` as the starting revision to read from the beginning. The engine ignores the ordinal for that request. To reject a cursor from a different database epoch, use `zdb_pull_changes_checked` with a pointer to the expected epoch. Authentication runs first. An epoch mismatch returns `FORCE_RESYNC` before a retention error can be reported.

`zdb_validate_auth` checks the supplied JWT or trusted JSON identity and returns an `AuthResp` frame. It leaves the handle unchanged. Pass the identity to each operation. The Swift, Kotlin and Node embedded clients retain a validated identity on the client and send it on each call. Failed reauthentication prevents further data access until authentication succeeds.

The TypeScript embedded client takes `pullChanges(partitionId, afterRevision, expectedEpoch?, afterOrdinal?, authCtx?)`. The raw Node addon takes `pullChanges(handle, partitionId, afterRevision, authCtx?, afterOrdinal?, expectedEpoch?, flags?)`. Supply the token or JSON identity as a string or UTF-8 buffer. Use `bigint` for revisions and epochs above `Number.MAX_SAFE_INTEGER`. Pass ordinals as integers between 0 and 4,294,967,295.

A batch scans up to 2,048 events or 4 MiB of encoded entries. A single large entry can exceed the byte target. A pull can skip up to four batches of hidden events. **Every empty authenticated page requires a fresh authorized snapshot**, including a page from an empty partition. Both cases echo the normalized position, set the retention floor to zero and clear `has_more`. An initial `UINT64_MAX` request returns revision 0 and ordinal `UINT32_MAX` on such a page regardless of the supplied ordinal. This prevents an empty response from disclosing hidden activity. On `snapshotRequired`, a changed epoch or an expired cursor, refresh the local view from a snapshot before resuming. After a masked pull, clients can resume from the lowest snapshot revision across all refreshed scopes in the same epoch. Advance only if every scope completed and that minimum exceeds the saved revision. A zero revision or an unversioned miss keeps the old position, including a partial event ordinal. Retrying that position can return the same empty page.

On the wire, the events are followed by a one-byte `has_more` and a little-endian `u32` ordinal. An extra byte of 1 requests a fresh snapshot. To receive the generation of each authorized record, set request flag `0x0001` or use `zdb_pull_changes_ex` with `flags = 1`. A nonempty page then appends byte 2 and one little-endian `u64` per event. A zero means the generation is unknown. Empty pages retain the base layout. See [change pulls](SPEC_CODECS.md#change-pulls).

An idle authenticated reconnect can require reading the full local cache. The clients first replay the relevant queries. Each remaining live path requires an exact read. The remote clients issue up to eight exact reads at a time. They retry a transient read once within the same session. A changed epoch, identity or invalid continuation prevents publication. After a failed reconnect, the next attempt rechecks authorization and can repeat the reads. See the [idle reconnect measurements](BENCHMARKS.md#idle-reconnects).

| Embedded open failure | C status | Node error code | Action |
|---|---|---|---|
| Invalid directory or configuration | `ZDB_STATUS_INVALID_ARGUMENT` (20) | `ZDB_INVALID_ARGUMENT` | Check the directory and options in [zdb.h](../ffi/include/zdb.h). |
| Directory in use | `ZDB_STATUS_DIRECTORY_BUSY` (256) | `ZDB_DIRECTORY_BUSY` | Close the other handle or retry later. |
| Restore interrupted | `ZDB_STATUS_INTERRUPTED_RESTORE` (257) | `ZDB_INTERRUPTED_RESTORE` | Follow the recovery steps above. |
| Corrupt write-ahead log | `ZDB_STATUS_CORRUPT_WAL` (258) | `ZDB_CORRUPT_WAL` | Preserve the directory. Restore a verified copy to a new path. |
| Failed manifest or table integrity check | `ZDB_STATUS_CORRUPT_STORAGE` (259) | `ZDB_CORRUPT_STORAGE` | Preserve the files and restore to a separate directory. |
| Other open failure | `ZDB_STATUS_INTERNAL_ERROR` (255) | `ZDB_OPEN_FAILED` | Check the server log, filesystem and data directory permissions. |

### Range coverage cost

The [range measurements](../bench/results/range-coverage.json) at commit `ef3fb15b0411` time one in-memory check for a covering deletion at a snapshot. The data is from an Apple M5 Max, 48 GiB, macOS arm64, Blood 0.0.28 release build. Values are median nanoseconds per lookup over six paired trials of 4,096 probes each, with alternating execution order. At eight ranges the engine scans directly. The comparison loop scans every interval at every size.

| Ranges | Shape | Engine ns | Direct scan ns |
| ---: | --- | ---: | ---: |
| 8 | Disjoint | 31.6 | 27.5 |
| 8 | Overlapping | 31.1 | 29.0 |
| 128 | Disjoint | 63.2 | 369.4 |
| 128 | Overlapping | 156.9 | 430.1 |
| 2,048 | Disjoint | 122.3 | 5369.7 |
| 2,048 | Overlapping | 940.6 | 6301.6 |
| 8,192 | Disjoint | 167.6 | 20644.1 |
| 8,192 | Overlapping | 2259.7 | 21805.2 |

Each range has a different start key and sequence. Disjoint ranges cover every other key. Overlapping ranges each cover half the key space. One third of probes use an earlier snapshot. The timed loop includes generating the key, selecting the snapshot and accumulating a checksum. Insertion, disk I/O and document lookup are excluded. The report records one construction time per fixture. The checker recomputes the sums independently.

```sh
node bench/compare/build_release.mjs
node bench/compare/run_range_coverage.mjs > build/range-coverage.json
node bench/compare/run_range_coverage.mjs --verify build/range-coverage.json
```

## Batch and entry sizes

The maximum encoded WAL batch is 32 MiB. A smaller frame limit can be set when opening an embedded database. It applies to new writes. Recovery uses the format limit to validate earlier frames, including later sync markers after a damaged frame. The segment rotation target defaults to 16 MiB. A single commit group can exceed this target. The WAL, archiver and restore reader share a 64 MiB file limit. Recovery rejects oversized files before reading frames. Group commit splits its queue before assigning sequences, at 64 batches or 64 MiB minus 64 bytes of header space. It never splits an individual batch. A caller assembling a group explicitly must stay within the same byte limit or handle `FrameTooLarge`.

One key and value together must fit in a 16 MiB uncompressed data block after reserving 25 bytes for the entry header and restart information. An oversized entry returns `FrameTooLarge` before the engine allocates a sequence or appends data. The check applies to each entry separately. Each endpoint of a range deletion is limited to 16 MiB. The same checks apply during replay. The HTTP and WebSocket interfaces have their own [message limits](REALTIME.md#delivery-and-limits).

A flush or compaction error after a confirmed commit does not reverse the commit. Check `maintenance_errors_total` and `LsmStats.last_maintenance_error` when investigating a backlog.

## Lookup and compaction

The active MemTable uses a skip list. Each node has a 16-byte header, one 8-byte offset per level, and adjacent key and value bytes. Offsets survive growth of the arena. Entries with the same user key are ordered by descending sequence. A point tombstone removes a particular key.

At 1,024 entries a table can add a hash index of 32-bit offsets to its newest nodes. It keeps one offset per distinct key and charges the slot array to the table. A lookup compares the entire key, checks its sequence and applies covering range tombstones. Older snapshots can seek in the ordered list. The index is discarded if a probe exceeds 32 slots, an offset no longer fits or the next array would exceed the byte budget. All versions remain in the skip list.

A document can appear in a record, a receipt and an event within one write batch. For values of 160 bytes to 256 KiB, the MemTable can store a shared span from an earlier raw value in the same batch. The span points to immutable arena bytes and never references another span. If there is no match, values of at least 256 bytes within this range are eligible for LZ4. Either encoding must save at least a quarter of the value. A read callback borrows an uncompressed value directly, or borrows one temporary decode buffer for a compressed value. Rotation starts at the configured resident byte threshold or four times that size in logical bytes, whichever comes first. A batch can cross either threshold. WAL records keep the original bytes and SSTables compress their own blocks independently.

Range deletes cover a half-open interval. An empty end deletes through the last key. A read uses the highest covering sequence visible to its snapshot. Up to eight ranges use a linear scan. Larger sets use an AVL tree ordered by start key, with a maximum end and sequence bounds for each subtree. The tree contains offsets into the owned entries and is rebuilt when opening a table. Overlapping intervals can require visiting several subtrees. MemTables, SST readers, iterators and compaction use the same coverage check.

Flush writes frozen entries and range tombstones in chunks of at most 256 records, targeting 128 KiB. A larger record can occupy its own chunk. The writer releases the table lock before checksumming or writing the chunk. A table containing only range tombstones still records its sequence bounds and participates in snapshot reads. Empty batches advance the log sequence without discarding the segments needed to recover it.

The SST builder combines adjacent blocks into writes of up to 64 KiB. Larger blocks are written directly. It drains the final bytes before the file sync and the directory sync.

A manifest change publishes a new `SstView` under the engine state lock. The view maps each manifest file to its open reader slot. A lookup checks the file ID before retaining the reader. Disk reads run after the state lock is released. Compaction can retire an old file while a reader still holds it. Its last reader closes the file.

The block cache stores verified table blocks. Each shard owns its byte allowance and two recency lists. A first access admits a block to the probationary list. A hit promotes it when the protected list can hold it. A pinned block survives eviction until the consumer releases it. The byte limit applies to cache residency. It does not bound bytes still pinned by concurrent readers.

Point reads compute a Bloom probe once per key and reuse it across candidate files. A cached block with restart points can carry a small directory of two-byte offsets. The directory shares the block’s eviction and pin lifetime, and its allocation counts against the shard limit. A lookup checks the complete key before taking an offset. A collision falls back to the ordered restart search. Both paths evaluate the snapshot sequence and covering range deletions.

Secondary scans can pin the primary sources for their partition once per scan. A `PointReadView` retains at most 256 files and 1 MiB of key bounds, including the requested range. If the view would exceed that limit, the executor performs individual LSM lookups at the same snapshot. Both paths check point and range tombstones. Neither stores document results for future queries.

An embedded `get_pinned_with_callback` callback can hold both the engine state lock and a MemTable lock. Consume the borrowed bytes promptly. Do not block or reenter the engine from that callback.

The background worker alternates between flushing immutable tables and compacting files when both queues have work. A server write group waits for L0 or compaction debt to fall below its limit before taking the engine lock. Reaching the limit inside an open group can return `WriteStall`. The standalone server syncs the accepted prefix before replying. A remaining mutation that was never submitted returns HTTP 503 (`write_busy`) or the wire code `WRITE_BUSY` (26). Retry it with the same mutation ID after backing off. An uncertain outcome needs separate handling.

`POST /admin/raft/compact` advances each group's log snapshot independently. `compacted_groups` counts the groups that advanced. `snapshot_index` is the final group's position. HTTP 503 with `write_busy` indicates storage pressure. HTTP 500 with `compaction_failed` calls for checking storage health. Earlier groups can already have advanced. Repeating the operation skips completed work.

### Full-text and vector indexes

The partition revision and its records must come from the same snapshot. Catch-up applies journal pages under an index lock or builds a private image and swaps it into place. Publication checks that the definitions still match. If a concurrent definition change prevents publication, retry the query with a fresh snapshot.

Each image records its indexed fields and build parameters. Before it installs a new full-text or vector index, the builder brings sibling indexes of that type to the same revision. A reader pinned to an older revision must retry if its image is no longer available. Changing a compatible definition from `Building` to `Ready` does not rescan the partition. Adding or replacing a definition at the current revision scans primary records once for the affected indexes. A missing image or expired journal can require a complete rebuild.

A direct search returns `IndexNotFound` until its image has been loaded. Call `catch_up_to_revision` with the revision and sequence from the same snapshot before searching. An initialized index with no matches returns an empty result. For full-text and vector indexes, `validate_and_repair_index` checks the revision and definition. With `repair=false`, a mismatch returns `ValidationMismatch` without changing the image. With `repair=true`, a successful rebuild counts as one repair.

When a sibling is behind, the builder can replay up to 32 events and 512 KiB under the write lock. A larger gap, an incomplete transaction or a busy replay lock defers installation. The worker retains the completed scan and brings the sibling up to date from a pinned snapshot outside the lock. It checks the revision again at installation. Writes can still wait for a backfill page, checkpoint sync or the final swap. The [publication benchmark](BENCHMARKS.md#recorded-results) measures those lock holds separately from replay.

Sustained writes can keep an index in `Building`. The worker logs the index ID and deferral count at 8 attempts, then at 16, 32 and each subsequent doubling. The count belongs to one partition build and resets on restart. Inspect `JobProgress.alignment_deferrals` and `alignment_pending` for that partition. If the count continues to rise, throttle bulk writers during publication. Restarting discards the private image and starts another scan.

### Catalog recovery

Before the first install batch, a Raft snapshot reader checks stored index layouts, state rows, schema rules and retained schema versions. It compiles the access policies and checks partition assignments. Duplicate policy paths, conflicting assignments or incompatible index definitions stop installation. A replicated `Ready` request can coexist with a locally pending build. That index remains in `Building` until local coverage is complete.

A move or split rejects a conflicting index ID, layout or name before replacing data. Delta replay commits each record and its secondary keys in the same WAL frame. The revision checkpoint follows the data frames. Keep the destination out of service until the transfer completes. An interrupted transfer can leave a durable prefix, and the same delta can be replayed from the preceding checkpoint.

A catalog recovery error includes the numeric ID when available. `IndexEncoding` identifies unreadable metadata, `IndexLayout` an invalid definition and `IndexConflict` a catalog collision.

### Raft apply and storage pressure

Each changed record shares a WAL frame with its applied position. A group of committed commands can sync several frames together. Only the applying job can read the pending writes. The engine updates search indexes and notifies listeners after the sync. An administrative command syncs its frame and all earlier frames before publishing shared policy, membership, schema or retention changes.

The engine ends a group after 256 log positions, at a 4 MiB target for pending events and index updates, or before a foreground MemTable rotation. It finishes the current command even if that command exceeds the target. Rejections, replays and no-ops also require a durable position. See the [single-voter measurements](BENCHMARKS.md#durable-raft-groups).

The partition commit latency sample starts when applying a mutation or subtree deletion. It ends after durability, synchronous index work and listener notification. A grouped command can spend part of this time waiting for later commands and for earlier notifications. Deferred indexing and network delivery happen outside this interval.

If apply pauses, the engine syncs the accepted prefix before reporting results. A later failed sync preserves the last confirmed position. The node steps down and reports an unknown outcome until recovery. Use the original client and mutation IDs to resolve uncertain writes.

Under storage pressure, submitted frames keep their log positions. Only the remaining proposals receive `WRITE_BUSY`. A follower retries a refused vote or append before processing later messages. A candidate becomes leader after persisting the no-op for its term.

### Background compaction

If manual garbage collection returns `write_busy`, retry the operation to resume. Earlier cleanup pages can already be durable.

When using the Blood LSM directly with `background_compaction=true`, start `run_background_worker_loop` before serving writes and call `stop_background_worker` on shutdown. Without a worker a caller waiting for capacity may block indefinitely. Finish any outstanding group before retrying.

Background compaction carries unused fractional rate credits between retries. If an allowed job consumes more than its available credit, the next job waits for the debt to clear. A timed wakeup lets a throttled worker retry even when foreground writes have stalled.

## Measuring writes

`LsmStats.physical_bytes_written` includes completed WAL writes and SST output. The WAL counts successful full writes of frames, headers, sequence slots, preallocation, rollback zeroes and recovery scrubs. A later sync or publication error does not undo those bytes. Incomplete writes, manifest changes, filesystem metadata and device-internal writes are outside this metric. The default 16 MiB segment is prepared under the WAL lock. Zero-filling a new segment can cause a latency spike at rollover.

The embedded benchmark reports the sum of measured physical bytes divided by the sum of measured logical bytes across W2, W3, W11 and W12. It records physical bytes written before each timed interval separately in `setup_physical_bytes`. The measured interval includes flush and compaction work performed in that interval. W3 seeds its fixture records before starting the timer. Its timed flush can also write that data. The JSON report includes the setup, physical and logical counters for each contributing workload and each W2 index count. `node bench/compare/check_workloads.mjs --all benchmark.log` recomputes their sums and ratios from a complete run with `--all --json`. Compare these ratios only with identical accounting boundaries.

The `commit_latency_*` fields measure synchronous foreground operations in W2, W3 and W12, in microseconds. W3 includes the patch call. W12 includes payload construction, retries and any compaction triggered by a stall. Use these percentiles to estimate caller latency. They include work outside the storage barrier.

The embedded report counts all completed file barriers during setup, execution and cleanup under `file_barriers`. The `primary` field counts successful `F_FULLFSYNC` or `fdatasync` operations. The `fallback` field counts successful `fsync` calls after an unsupported primary operation. The `failed` field counts barriers that returned an error. These counters exclude directory operations and separately launched servers.

W10 measures asynchronous offline processing, including receipt hits and conflicts. The fixture uses a 64 KiB MemTable. Rotating a full table can force a WAL sync within a timed operation. The throughput interval also includes one explicit sync at the end. Individual latency samples exclude that last sync. `w10_automatic_wal_syncs` and `w10_explicit_wal_syncs` count successful WAL prefix syncs between those boundaries. `w10_watermark_syncs` counts successful syncs on the separate watermark file. Segment creation, preallocation, truncation and directory syncs are outside these counters. W1 measures `cache_hit_ratio` from block hits and misses during direct LSM reads. These are warm reads. A preceding synthetic RAM mirror workload falls back to the LSM on a miss and can populate its block cache. The mirror runs only in the benchmark harness. W12 uses 100 keys when `--records` is at most 2,000 and the requested count above that threshold. The JSON output reports the actual number in `w12_working_set`.

### WAL rollover

Run `node bench/compare/build_release.mjs` and `node bench/compare/run_wal_rollover.mjs` from the repository root. Verify saved measurements with `node bench/compare/run_wal_rollover.mjs --verify bench/results/wal-rollover.json --historical`. The driver checks segment counts, WAL byte totals and barrier counts. Run from a clean commit and save the report under `build/`. The `--allow-dirty` flag is for local diagnostics. Each inline append requires one file barrier and each separate-watermark append requires two. A rollover adds three more in these preallocated workloads. The benchmark checks each append after stopping its timer, then verifies the setup and replay counts independently. It computes nearest-rank percentiles from the pooled observations. The [build record](BENCHMARKS.md) links the compiler and executable hashes to a Git archive. It runs four pairs per workload, alternating the first mode in each pair. The benchmark times synchronous, single-key WAL appends. Each batch overwrites a five-byte key with a fixed-size value. It excludes opening the first segment, building the input and replay verification. Reopening each log must reproduce the contents and order of every batch.

The [raw samples](../bench/results/wal-rollover.json) at commit `ef3fb15b0411` come from one Apple M5 Max with 48 GiB RAM and an internal 2 TB SSD using APFS. The host ran macOS, Darwin 25.4.0 arm64, with Blood 0.0.28 in release mode. Of 23,412 file barriers, 23,412 used `F_FULLFSYNC`, 0 fell back to `fsync` and 0 failed. The smaller segments exercise frequent rotation. The larger segments use the server default. The two workloads also have different value sizes. Only compare durability modes within the same workload.

| Segment | Value | Watermark | Appends | Rotations | Ordinary p50 / p95 / p99 / max (ms) | Rotating p50 / p95 / p99 / max (ms) |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 64 KiB | 16 KiB | Inline | 616 | 204 | 3.80 / 4.22 / 4.26 / 4.31 | 19.73 / 20.25 / 23.89 / 26.14 |
| 64 KiB | 16 KiB | Separate | 616 | 204 | 6.97 / 7.98 / 8.07 / 8.96 | 22.96 / 24.12 / 27.12 / 28.18 |
| 16 MiB | 256 KiB | Inline | 6,556 | 104 | 3.86 / 4.22 / 4.30 / 8.67 | 27.96 / 29.12 / 33.76 / 35.00 |
| 16 MiB | 256 KiB | Separate | 6,556 | 104 | 7.03 / 8.06 / 8.21 / 12.96 | 31.94 / 33.29 / 35.05 / 35.92 |

Rollover includes sealing the previous file, preparing and syncing the next segment, publishing its marker and committing the incoming frame. Tail percentiles come from a single host and can vary with other disk activity. These timings exclude document processing, network requests and replication.

## Iterator lifetime

An iterator or point view opened on applied data ahead of the durable sequence is bound to the creating job and its active guard. Until the sequence becomes durable, reads and changes to the bounds outside that scope return `VisibilityExpired`. Entering another guard does not revive the old scope. Close the handles when finished.

Open the iterator over the enclosing half-open range. An empty upper bound means no upper limit. A narrower bound can later widen up to the original limit. A seek outside the enclosing range returns `OutsideSnapshot`. Close the iterator and open a wider one to include files pruned during construction.

- `next` transfers ownership of the key and value to the caller.
- `next_borrowed` lends the current entry until the next mutable operation. Copy any data that must outlive the borrow.
- `set_end_key_owned` takes an existing buffer. `set_end_key_in_place` rejects growth beyond its current capacity with `InsufficientCapacity` and leaves the bound unchanged.
- `reseek` repositions the pinned sources. After a storage failure, further reads return `RepositionRequired` until a complete reposition succeeds.

Live MemTable reads copy visible entries in chunks. A refill examines at most 256 nodes under one lock, including versions that are too new. Later chunks target 64 records or 128 KiB. A single large record may exceed the byte target. The lock is released before query evaluation.

## Verification

Run these from the workspace root with Blood 0.0.28.

```sh
blood check --all-errors
blood test --release --timeout 600 -k SstView -k PointReadView -k BlockCache \
  -k Manifest -k MemTable -k MVCC -k reseek -k WAL -k 'CRC-32C' -k 'Checksum provider' -k Posix -k compaction
blood test --release --timeout 600 -k 'Storage ' -k '128 seeds' -k '128-seed' -k 'LSM DST' -k archive -k restore -k PITR
blood test --release --timeout 600 -k 'directory ownership' -k 'retired SSTs' -k 'failed commit sync' \
  -k 'C ABI close' -k 'directory lock' -k 'power cut after each' -k 'WalArchiver'
```

The LSM simulation runs 256 deterministic seeds per WAL mode. Each run cuts power between operations at steps 8 and 18. Half of the seeds reorder individual 128-byte pages. After each successful recovery the engine must contain all confirmed writes and at most a consecutive prefix of later writes. A second fixture records disk state after every filesystem change and barrier during first open, six two-key writes, rotation, two flushes and compaction. Each WAL mode runs 12 scenarios with different survival of directory entries, pending pages and torn writes. On reopen, both keys must agree. The database must retain the confirmed prefix and accept a new durable batch. A partial write with ambiguous durability evidence can instead cause an explicit recovery refusal. A separate restore test fails the last replay barrier and verifies that the target directory and its contents remain in place.

The fault-injection tests exercise storage errors, including `OutOfMemory` returned by a storage provider. Fixed-capacity tests exercise allocation-free rejection. These cases do not simulate a process-wide heap allocation failure. In this compiler release general vector growth can trap on allocator exhaustion.
