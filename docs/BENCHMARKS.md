# Benchmarking Hemefox

Use the embedded workloads to measure a storage operation or a query plan. Use the WebSocket workloads to include request encoding, scheduling, transport and delivery. Compare results only when the fixture, durability, authorization and unit of work match.

## Run the suite

You need Blood 0.0.28, Clang and Node.js 24. From the repository root, build on the machine you want to measure. The build checks that the selected CPU checksum instructions and portable code read the same WAL and table bytes.

```sh
scripts/build.sh tools
mkdir -p build/results
build/bin/hemefox-bench --smoke --all --json > build/results/smoke.log
node bench/compare/check_workloads.mjs --all build/results/smoke.log
```

Remove `--smoke` to collect measurements. Use a quiet machine and run the two sync modes separately.

```sh
build/bin/hemefox-bench --all --json > build/results/inline.log
build/bin/hemefox-bench --all --durable-watermark --json > build/results/separate.log
node bench/compare/check_workloads.mjs --both build/results/inline.log build/results/separate.log
```

The logs contain human-readable rows and delimited JSON summaries. The checker validates operation counts, percentile ordering, durability labels, byte totals and sync counters. Keep the entire log, including the run settings. A smoke run checks the harness. Its sample counts are too small for a speed claim.

Choose `--workload=5` to isolate one embedded workload or `--e2e` to run only the server tests. The default server binary is `build/bin/hemefox`. Set `--server-bin=PATH` to use another build. Use a disposable server for `--server-url` because the tests write fixtures. E8 starts a managed server with its own policy.

## Verify a build

Install the [TypeScript SDK](../sdks/typescript/README.md) development dependencies. From a clean checkout, run `node bench/compare/build_release.mjs` and `node bench/compare/verify_release.mjs`. The latter writes `build/evidence/verification.json`. It records command arguments, exit status, output and timestamps, with local paths replaced by `$ROOT` and `$TMPDIR`. Check the [saved output](../bench/results/verification.json) with `node bench/compare/verify_release.mjs --verify bench/results/verification.json`.

The verifier checks uncached Blood release results, SDK type checking and tests, both durability modes across all 26 smoke workloads, and five forced resyncs. Each executable has its own digest and checksum verification result. The offline check examines recorded data. To reproduce the measurements, check out the recorded commit in a fresh working directory and run the commands there.

## Embedded workloads

| ID | Timed work | Interpretation |
| --- | --- | --- |
| W1 | Warm point lookup | Direct LSM read after a separately timed map lookup. Cache hit ratio uses changes in block-cache hits and misses over the LSM interval. |
| W2 | Insert and patch | Synchronous writes with 0, 5, 20 and 30 indexes. Inspect each index count separately. |
| W3 | One-field patch | Synchronous update of a 32 KiB record. |
| W4, W5 | Sorted top 20 | W4 has no row policy. W5 applies a selective policy. |
| W6 | Idle connection state | Connection registration and release in memory. Cumulative allocated bytes per context and process RSS change measure different things. |
| W7, W8 | Selective subscriptions and broadcast | Asynchronous writes, event matching, outbound filtering and local queue drains. There are no TCP clients in these two runs. |
| W9 | Reconnect after a retention gap | Journal catch-up and a fallback snapshot for an expired cursor. |
| W10 | Offline mutation replay | Asynchronous apply, receipt hits and conflicts. Throughput includes automatic WAL barriers and one final explicit sync. Individual operation timings exclude the final sync. |
| W11 | Subtree deletion | A synchronous range deletion and flush followed by compaction. Throughput counts covered records. Latency samples describe the delete and individual maintenance steps. |
| W12 | Continuous load | 60% synchronous writes, 30% point reads and 10% queries with compaction and garbage collection. |
| W13 | Vector retrieval | In-memory 128-dimensional cosine search for ten neighbors. |
| W14 | Field filters | Prefix, tag and existence predicates. |
| W15 | Aggregation | Grouping, sum and average with row filtering. |
| W16 | Hybrid retrieval | Reciprocal rank fusion of BM25 and HNSW results with row filtering. |
| W17 | Geographic search | Hilbert range scan, distance check and row filtering. |
| W18 | Collection group | Fan-out across partitions and per-record authorization. |

Only W2, W3 and W12 contribute to the aggregate commit latency distribution. With the default 1,000 offline attempts and 64 KiB MemTable, W10 records eight automatic WAL syncs plus the final sync. Separate watermark mode adds nine watermark syncs. See [storage measurements](STORAGE.md) for byte accounting, file barriers, failure handling and rollover percentiles.

## WebSocket workloads

| ID | Unit counted | Measurement |
| --- | --- | --- |
| E1, E2 | Point read | One client and concurrent clients |
| E3, E4 | Confirmed mutation | One writer and concurrent writers |
| E5 | Query | Indexed top 20 |
| E6 | Page | Deep pagination with a continuation cursor |
| E7 | Delivered delta | Writer starts a mutation to subscriber receipt. Includes commit time. Post-acknowledgment skew is reported separately. |
| E8 | Protocol operation | Each round separately times JWT authentication, an authorized write and an authorized indexed query. The combined distribution mixes the three operations. |

E7 counts one delivery per subscriber. Its throughput depends on subscriber count, so keep `--e2e-subscribers` fixed across runs. Report the client count and whether TLS, JWT and row filtering were active. E8 uses an isolated access policy and checks both allowed and denied access before timing.

## Comparing engines

Use the [comparison drivers](../bench/compare/README.md) for other databases. Keep record bytes, batch size, index count, result count, warm-up, client concurrency and cache state fixed. Record the engine revision, compiler, CPU, RAM, filesystem, storage medium and sync policy. A simulated disk (`--io=sim`) is useful for repeatable execution checks. Exclude it from host-storage results.

For local disk tests the default mode syncs the WAL with its inline sequence watermark. The `--durable-watermark` mode syncs a separate sequence file after the WAL. On macOS the storage layer requests `F_FULLFSYNC`. On Linux it requests `fdatasync`. See [file synchronization](STORAGE.md#file-synchronization) for fallback behavior.

Report median throughput from repeated runs alongside latency percentiles and operation counts. Alternate engine order. If a run loses a reply, returns the wrong row count or fails the durability checks, keep the error and exclude the run from speed comparisons. Do not infer a cold-cache result from restarting the database process. The operating system can retain file pages.


## Reproduce a recorded build

From a clean checkout, run `node bench/compare/build_release.mjs`. It archives the current commit, builds both release executables in a fresh directory and puts them in `build/bin`. Keep `measured-build.json` beside them. Build output goes under `build/`, which Git ignores. Redirect new measurements there too.

The record contains the commit and tree IDs, SHA-256 digests of the archive, inputs and executables, Blood version, CPU setting, build command, times and checksum test output. The input digest includes the workspace manifest and lock file, build script, Blood sources, TypeScript client sources and comparison drivers. The WAL, gateway and partition verifiers check the recorded build against the report, including the executable hash and timing order. This checks internal consistency. Independent reproduction still requires the source commit and compiler. A locally supplied executable with no matching build record is suitable for diagnosis only.

## Indexed writes as partition count grows

The [raw results](../bench/results/index-partitions.json) measure one authenticated Node.js v26.13.0 client updating the same row over loopback HTTP on a single server. Each 171-byte JSON request changes the text and a 16-dimensional embedding. Hemefox verifies an HS256 token, enforces an owner policy and maintains full-text and cosine vector indexes. The client measures from the start of the HTTP call through response decoding. Server and client share an Apple M5 Max with 48 GiB RAM, Darwin 25.4.0 arm64 and an internal 2 TB APFS SSD. Each write waits for the WAL barrier using the default macOS mode.

| Index coverage | Partitions | Writes | Partition visits | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Active only | 1 | 512 | 512 | 4.169 | 5.124 | 5.451 |
| Active only | 32 | 512 | 512 | 4.194 | 5.121 | 5.345 |
| Active only | 256 | 512 | 512 | 4.270 | 5.225 | 6.070 |
| Active only | 1,024 | 512 | 512 | 4.148 | 5.105 | 5.385 |
| All | 1 | 512 | 512 | 4.145 | 5.105 | 5.813 |
| All | 32 | 512 | 512 | 4.120 | 5.156 | 6.425 |
| All | 256 | 512 | 512 | 4.165 | 5.039 | 6.461 |
| All | 1,024 | 512 | 512 | 4.153 | 5.148 | 6.037 |

The first four rows use indexes scoped to `/p0000`. The next four use `/$bucket/$id` so every partition has both indexes. Each trial starts a fresh server, seeds one row per partition, checks a denied write and warms the active row with 32 updates. The server must record one maintenance visit for each matching seed and each warmup. The client verifies the final text and vector searches, including an idle partition when the wildcard covers more than one. The driver runs 256 sequential updates at each partition count in ascending order and repeats in descending order. Percentiles use the nearest rank across both runs. Each timed update visited one partition for search maintenance. Replaying the last receipt added no visits. Both search error counters stayed at zero. The other partitions were idle. These measurements exclude TLS, concurrent writers, cold starts and index creation.

```sh
node bench/compare/build_release.mjs
node bench/compare/run_index_partitions.mjs > build/partitions.json
node bench/compare/run_index_partitions.mjs --verify build/partitions.json
```

## Searching during index catch-up

Run the following commands from a clean checkout with two or more worker threads available.

```sh
node bench/compare/build_release.mjs
mkdir -p build/results
node bench/compare/run_index_catchup.mjs > build/results/catchup.json
node bench/compare/run_index_catchup.mjs --verify build/results/catchup.json
node bench/compare/run_index_catchup.mjs --verify-tables bench/results/index-catchup.json
```

The runner alternates the two index types and the order of the direct and executor measurements. It launches six processes per index and measurement, 24 in all. Each process starts a fresh on-disk database. It builds one index over 1,024 rows and appends 4,096 records and their journal events with eight events per revision. Setup uses 128 records per durable batch and a separate WAL metadata barrier. Setup and final row verification are outside the measured interval.

### Direct index searches

One reader requests ten results without a pause. Full-text queries search 32 titles containing `anchor`. Vector queries rotate through the initial 1,024 embeddings and use 32-dimensional cosine distance, M = 8, construction beam 32 and search beam 64. These internal index operations omit query planning, row policies, document loading and the network. Use W5, W16 and the WebSocket suite for those costs.

The reader takes 512 samples before and after catch-up. During catch-up it times every search started while the writer runs, including the last one if it finishes later. The index accepts up to 64 full-text events or 16 vector events per page, with a 1 MiB encoded input target. It finishes the current transaction even if a target is exceeded and keeps one event for the following page. Each publication holds the image mutex. A new reader that sees an active or waiting writer waits for one handoff, with a 10 ms timeout. It then competes for the same mutex. The timeout does not bound the search latency.

These samples exclude `catch_up_to_revision`. If the current image already covers the target revision and catalog generation, a query can skip the replay queue. A search still checks the exact requested revision before using an image.

The report gives the median of six per-process p99 estimates in each phase, the longest observed search during catch-up and the median time to reach revision 640. Read the sample counts alongside p99. Small samples make tail estimates sensitive to a single delay. Peak resident memory covers the whole process through the final search, including database setup.

### Queries waiting for replay

A second set of processes runs authenticated queries through `Executor.execute`. Two readers start together and request the newly committed revision, 640. One updates the index while the other waits. The timer includes planning, replay or the wait for replay, policy checks, ranking and fetching records. It excludes request encoding, transport and response serialization.

Each process first runs 128 queries at revision 128, then the two queries that need revision 640, then 128 more queries at revision 640. The policy checks `record.owner == auth.uid`. Every sixteenth row belongs to a different user. The harness checks the index plan, revision and ownership of all ten results for each query. It records both overlapping durations directly. The table shows the median shorter and longer durations across the six pairs, the longest single query and the median p99 for each warm phase.

### Recorded results

The [recorded trials](../bench/results/index-catchup.json) used commit `df59b2e`, Blood 0.0.28, Apple M5 Max, 48 GiB RAM and Internal APFS SSD on darwin 25.4.0 arm64. All 2,088 file barriers used `F_FULLFSYNC` without a fallback or failure.

| Direct index | Catch-up ms | p99 before µs | p99 during µs | p99 after µs | Longest during µs | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---:|
| Full-text | 16.52 | 1.27 | 3.29 | 0.83 | 403.71 | 24.80 |
| Vector | 141.95 | 44.67 | 1159.17 | 28.74 | 1588.46 | 18.94 |

The smallest samples during catch-up contained 6,587 full-text searches and 242 vector searches.

| Authenticated query | p99 before µs | Shorter during ms | Longer during ms | Longest during ms | p99 after µs |
|---|---:|---:|---:|---:|---:|
| Full-text | 58.05 | 17.07 | 17.07 | 17.78 | 103.94 |
| Vector | 41.86 | 137.65 | 137.65 | 140.48 | 136.70 |
