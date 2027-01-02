<a href="assets/hemefox-logo.png"><img src="assets/hemefox.png" width="84" height="84" align="right" alt="Hemefox logo"></a>

# Benchmarking Hemefox

Use the embedded workloads to measure a storage operation or a query plan. Use the WebSocket workloads to include request encoding, scheduling, transport and delivery. Compare results only when the fixture, durability, authorization and unit of work match.

Jump to the [paired results](#paired-results), [authenticated delivery](#delivery-results), [six local engines](#local-results) or [Compute Engine measurements](#cloud-vm-results).

## Run the suite

You need Blood 0.0.28, Git, Clang 16 or newer and Node.js 24 or newer. From the repository root, build on the machine you want to measure. The build checks that the selected CPU checksum instructions and portable code read the same WAL and table bytes.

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

Install the [TypeScript SDK](../sdks/typescript/README.md) development dependencies. From a clean checkout, run `node bench/compare/build_release.mjs` and `node bench/compare/verify_release.mjs`. The latter writes `build/evidence/verification.json`. It records command arguments, exit status, output and timestamps, with local paths replaced by `$ROOT` and `$TMPDIR`. Check the [saved output](../bench/results/verification.json) with `node bench/compare/verify_release.mjs --verify bench/results/verification.json --historical`.

The verifier checks uncached Blood release results, SDK type checking and tests, both durability modes across all 26 smoke workloads, and five forced resyncs. Each executable has its own digest and checksum verification result. The offline check examines recorded data. To reproduce the measurements, check out the recorded commit in a fresh working directory and run the commands there.

## Embedded workloads

| ID | Timed work | Interpretation |
| --- | --- | --- |
| W1 | Warm point lookup | Direct LSM read after a separately timed map lookup. Cache hit ratio uses changes in block-cache hits and misses over the LSM interval. |
| W2 | Insert and patch | Synchronous writes with 0, 5, 20 and 30 indexes. Inspect each index count separately. |
| W3 | One-field patch | Synchronous update of a 32 KiB record. |
| W4, W5 | Sorted top 20 | W4 has no row policy. W5 applies a selective policy. |
| W6 | Idle connection state | Connection registration and release in memory. Cumulative allocated bytes per context and process RSS change measure different things. |
| W7, W8 | Selective subscriptions and broadcast | Stock runs use asynchronous writes, matching and queue retirement. Use `--authorized-delivery` to measure a synchronous commit and member-authorized delivery. Both modes run inside the process. |
| W9 | Reconnect after a retention gap | Journal catch-up and a fallback snapshot for an expired cursor. |
| W10 | Offline mutation replay | Asynchronous apply, receipt hits and conflicts. Throughput includes automatic WAL barriers and one final explicit sync. Individual operation timings exclude the final sync. |
| W11 | Subtree deletion | A synchronous range deletion and flush followed by compaction. Throughput counts covered records. Latency samples describe the delete and individual maintenance steps. |
| W12 | Continuous load | 60% synchronous writes, 30% point reads and 10% queries. Check compaction every ten operations. Run a GC step every twenty operations with a 64-key inspection limit and 50 retained revisions. |
| W13 | Vector retrieval | In-memory 128-dimensional cosine search for ten neighbors. |
| W14 | Field filters | Prefix, tag and existence predicates. |
| W15 | Aggregation | Grouping, sum and average with row filtering. |
| W16 | Hybrid retrieval | Reciprocal rank fusion of BM25 and HNSW results with row filtering. |
| W17 | Geographic search | Hilbert range scan, distance check and row filtering. |
| W18 | Collection group | Fan-out across partitions and per-record authorization. |

Only W2, W3 and W12 contribute to the aggregate commit latency distribution. With the default 1,000 offline attempts and 64 KiB MemTable, W10 records seven automatic WAL syncs plus the final sync. Separate watermark mode adds eight watermark syncs. See [storage measurements](STORAGE.md) for byte accounting, file barriers, failure handling and rollover percentiles.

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

## Hemefox and Zig on one machine

Use Node.js 24 or later, Blood 0.0.28 and Zig 0.17.1. The reference build reads commit `8d57d98` from Git. If the object is in another checkout, set `ZIG_REFERENCE_REPO` to its path. Both builds extract private copies under `build/`.

```sh
node bench/compare/build_release.mjs
node bench/compare/build_reference.mjs
node bench/compare/run_paired.mjs > build/paired.json
node bench/compare/run_delivery.mjs > build/delivery.json
node bench/compare/run_paired.mjs --verify build/paired.json
node bench/compare/run_delivery.mjs --verify build/delivery.json
```

The paired run starts each embedded workload in its own process with a fresh directory. The WebSocket suite uses the same Hemefox client binary for both servers. E1 through E7 use a loopback development server. E8 starts a separate server with HS256 JWT verification, membership checks and row policies. Each pair alternates which engine runs first. Before each launch, at least 90% of aggregate CPU time must be idle over a one-second interval. The driver retains every completed timing and stops if it cannot get a quiet interval in a minute.

Both engines use their release builds, the same default seed and an inline WAL watermark. Synchronous writes request `F_FULLFSYNC` on macOS or `fdatasync` on Linux. The embedded Hemefox driver rejects any fallback or failed file barrier when recording a comparison. The Zig driver and the WebSocket client do not expose fallback counts. W10 replays asynchronous mutations through a final explicit sync. Automatic barriers depend on how quickly each MemTable fills.

Four details affect interpretation.

- W1 times 10,000 direct LSM reads over 2,000 seeded records. Both drivers time the RAM mirror separately. W6 counts registered contexts. Its two memory counters measure different things, so only rates are compared.
- Hemefox retains mutation results in retry receipts. Zig records an absent result for these mutations. W3 and W11 therefore write different numbers of bytes for identical input documents.
- W12 caps GC inspections at 64 keys per step in both engines. Hemefox uses the same resumable collector as the server. Sweeps that delete rows, elapsed time, compaction count and write amplification are included in the raw data.
- W16 returns ten results per query in both engines. A document found by both search indexes needs one primary read and policy decision in Hemefox. The two engines count filtered candidates differently.

The median paired rate favored Hemefox on 21 of 26 workloads, using the authorized delivery rows for W7 and W8. Zig led on subtree deletion (W11), collection-group queries (W18), concurrent point reads (E2), single-client writes (E3) and subscriber delivery (E7). Both engines won at least one pair on each of those workloads. The measurements do not separate disk time from the rest of each operation.

For E7 the median per-run p99 delay after the write acknowledgment was 97.55 µs for Hemefox and 101.10 µs for Zig. The E7 row below includes the commit as well.

### Paired results

Hemefox `f24d617d1b20` and Zig `8d57d98003d3` ran on the same Apple M5 Max (18 logical CPUs, 48 GiB RAM), Darwin 25.4.0 arm64, APFS SSD. The lowest aggregate idle CPU reading in the second before a measured process started was 90.7%.

Each row uses six pairs. Rates are median operations per second. The p99 columns are medians of per-run percentiles in microseconds. The ratio is the median of the six Hemefox/Zig rate ratios. The range includes every pair. A ratio over 1 favors Hemefox. [Full measurements](../bench/results/paired.json) include the build hashes, arguments and counters.

| ID | Operation | Hemefox/s | Zig/s | Hemefox p99 µs | Zig p99 µs | Rate ratio | Pair range |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| W1 | Exact LSM read | 850,819.2 | 556,641.2 | 1.7 | 3 | 1.548 | 1.367–1.776 |
| W2 | Index write sweep | 225.9 | 222.9 | 18,022.4 | 31,916 | 1.016 | 0.994–1.043 |
| W3 | 32 KiB patch | 184.5 | 126.5 | 43,122.7 | 54,263.8 | 1.458 | 1.426–1.520 |
| W4 | Indexed top 20 | 29,474.8 | 23,508.4 | 46.8 | 60.5 | 1.257 | 0.970–1.320 |
| W5 | Selective RLS top 20 | 7,303.4 | 5,099.9 | 212 | 383 | 1.429 | 1.402–1.568 |
| W6 | Register idle context | 12,667,437.4 | 7,160,762.7 | 0.1 | 1 | 1.751 | 1.341–2.093 |
| W7 | Mixed subscriptions¹ | 2,461.3 | 1,862 | 800.8 | 12,582.9 | — | — |
| W8 | Broadcast¹ | 782.7 | 371.1 | 2,074.8 | 4,145.2 | — | — |
| W9 | Reconnect | 71,895.9 | 66,247.3 | 40 | 37.5 | 1.079 | 0.926–1.254 |
| W10 | Offline replay | 6,914.3 | 6,514.3 | 99.1 | 82.2 | 1.058 | 1.031–1.094 |
| W11 | Subtree records removed | 45,838.8 | 47,678.6 | 27,370.5 | 25,755.6 | 0.987 | 0.888–1.065 |
| W12 | Mixed load | 239.1 | 220.4 | 18,022.4 | 19,005.4 | 1.089 | 1.072–1.092 |
| W13 | HNSW 128D | 28,339.3 | 27,178.1 | 44.5 | 47.5 | 1.044 | 1.033–1.052 |
| W14 | Field filters | 2,967.7 | 2,020.3 | 1,047.6 | 1,650.7 | 1.453 | 1.178–2.218 |
| W15 | Aggregation | 1,427.6 | 1,041.2 | 1,988.6 | 3,522.6 | 1.374 | 1.315–1.427 |
| W16 | Hybrid RRF | 2,524.2 | 1,764.5 | 952.3 | 1,703.9 | 1.425 | 1.231–1.595 |
| W17 | Geographic search | 2,537.8 | 2,087.1 | 1,069.1 | 1,507.3 | 1.213 | 1.197–1.477 |
| W18 | Collection group | 3,343.3 | 3,399.6 | 667.6 | 565.2 | 0.980 | 0.522–1.027 |
| E1 | Point read, 1 client | 28,130.8 | 26,474.5 | 59.6 | 66.3 | 1.064 | 1.009–1.170 |
| E2 | Point read, 8 clients | 79,844.1 | 80,446.5 | 185.3 | 182.3 | 0.978 | 0.791–1.133 |
| E3 | Write, 1 client | 270.4 | 276.7 | 4,341.8 | 4,587.5 | 0.963 | 0.939–1.002 |
| E4 | Write, 16 clients | 3,300.9 | 2,004 | 8,233 | 8,585.2 | 1.644 | 1.585–1.842 |
| E5 | Indexed top 20 | 13,519.3 | 11,316.6 | 127 | 182.3 | 1.260 | 1.106–1.635 |
| E6 | Cursor page | 9,052.3 | 5,986 | 140.1 | 340.7 | 1.493 | 1.144–1.758 |
| E7 | Subscriber delta | 3,987.8 | 4,012.6 | 4,374.5 | 4,472.8 | 0.994 | 0.991–1.025 |
| E8 | JWT, write and query² | 4,527.4 | 2,947.8 | 8,413.2 | 8,323.1 | 1.549 | 1.477–1.596 |

¹ W7 and W8 measure the stock queue paths. W7 maintains five top-k views in Hemefox and one in Zig. These rates do not measure authorized delivery. See the separate delivery trials below.

² E8 counts each JWT refresh, RLS write and RLS query as one operation. Both servers also rejected a cross-organization write and verified via an authorized read that the target was unchanged before timing.

W13 used 10,000 vectors of 128 dimensions, k = 10 and ef = 64. Both engines reported recall@10 of 89.5%.

## Authorized realtime delivery

The stock embedded drivers retire queue entries before delivery. For the delivery test, both engines use 4,096 authenticated subscriptions, the default per-tenant quota. Each writer waits for a durable sequence advance. Every drain applies the membership policy, and the driver verifies event and view-delta counts. A resync, a failed registration or a missing delivery invalidates the sample. This measures local dispatch through the authorized drain. For socket delivery, use E7.

The [Zig driver patch](../bench/compare/zig_delivery.patch) changes only W7 and W8 in the archived benchmark source. It leaves the engine and the stock binaries intact. W7 uses 2,048 exact paths and 2,048 subscribers to one shared top-ten query. W8 targets one hot record with 3,276 matching subscriptions and 820 nonmatching subscriptions.

Hemefox led all six W7 pairs. Each engine led three W8 pairs. The W8 median ratio favors Hemefox, with substantial variation across trials.

### Delivery results

Hemefox `f24d617d1b20` and Zig `8d57d98003d3` ran on Apple M5 Max with 48 GiB RAM, Darwin 25.4.0 arm64, APFS SSD. Both requested `F_FULLFSYNC` with inline WAL watermarks. Hemefox recorded no file sync fallback or failure. The Zig driver checks the durable sequence after every write and does not record the OS fallback count.

The [24 process runs](../bench/results/delivery.json) form six pairs per workload. The table reports median writes per second, median per-process p99 in milliseconds and the median paired rate ratio (Hemefox divided by Zig). A ratio above 1 favors Hemefox. The range covers all six pairs.

| Workload | Writes | Events | View deltas | Hemefox/s | Zig/s | Hemefox p99 ms | Zig p99 ms | Rate ratio | Pair range |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Paths and one top-10 query | 150 | 10240 | 614400 | 126.93 | 120.31 | 20.64 | 21.04 | 1.06 | 1.01–1.12 |
| 80% matching paths | 10 | 32760 | 0 | 130.98 | 125.87 | 8.48 | 8.70 | 1.04 | 0.96–1.61 |

## Verify the published tables

These checks recompute each pair and validate the source against its Git commit. Run them from a checkout with the measured commits in its history.

```sh
node bench/compare/run_paired.mjs --verify-tables bench/results/paired.json --historical
node bench/compare/run_delivery.mjs --verify-tables bench/results/delivery.json --historical
```

## Local database comparisons

One Node.js process tests one engine at a time. Each engine occupies each of six positions once. Adjacent Hemefox and Zig runs alternate order. Every run starts with a fresh database and uses 10,000 documents. Setup time is excluded. The driver checks the selected index, warms the connections with 200 point reads and 30 queries, then measures reads, queries and inserts. Each query returns the 20 highest scores for open documents in the requested score interval. The client checks all 20 documents and their order. It reads back every measured insert.

Columns marked 1 and 16 give the number of active clients. Each waits for one reply before sending the next request. Both database servers use the same Hemefox TypeScript SDK over loopback WebSockets with anonymous development access. PostgreSQL and Redis use loopback TCP. SQLite runs one worker and connection per client. RocksDB runs asynchronous sessions inside the Node.js process. These are application rates. Transport costs and the work that each database does for a commit differ.

Hemefox and Zig request `F_FULLFSYNC` with the WAL watermark in the batch. PostgreSQL runs with `fsync=on`, `synchronous_commit=on` and `wal_sync_method=fsync_writethrough`. Redis uses AOF with `appendfsync always` and indexes every status in a sorted set. SQLite uses WAL, `synchronous=FULL` and `fullfsync=ON`. RocksDB writes primary and secondary keys in one `WriteBatch` with `sync=true`. The driver records the requested sync settings. It cannot independently confirm the physical flush of every engine.

Fan-out uses 100 sequential changes to one document with 16 subscribers. The timer starts before the write. The next write waits for its acknowledgment and one decoded copy at each subscriber. Hemefox and Zig deliver document deltas. PostgreSQL sends the updated document in a transactional notification. Redis publishes it in the transaction that updates the value and its index. Redis subscribers can receive the event before the writer sees its acknowledgment. Dashes indicate engines without a subscription adapter.

For [installation and individual commands](../bench/compare/README.md), see the driver guide. Run the recorded schedule with the following commands.

```sh
node bench/compare/build_release.mjs
node bench/compare/build_reference.mjs
npm ci --ignore-scripts --prefix bench/compare
node bench/compare/run_engine_set.mjs > build/engines.json
node bench/compare/run_engine_set.mjs --verify build/engines.json
node bench/compare/run_engine_set.mjs --verify-tables bench/results/engines.json --historical
```

### Local results

Hemefox `f24d617d1b20` and Zig `8d57d98` ran alongside PostgreSQL 16.16, Redis 8.6.10, SQLite 3.54.0, RocksDB 11.13.2. The client used Node.js v26.13.0 on Apple M5 Max (18 logical CPUs, 48 GiB RAM), Darwin 25.4.0 arm64, APFS SSD. [All samples](../bench/results/engines.json) include durations, counts, driver versions and sync settings.

Median operations per second across six runs. Parentheses give the number of clients. Fan-out counts deliveries per second.

| Engine | Get (1) | Get (16) | Top 20 (1) | Top 20 (16) | Insert (1) | Insert (16) | Fan-out |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hemefox | 20,293.5 | 132,474.5 | 16,305 | 45,840.6 | 277 | 3,333.8 | 3,981.5 |
| Zig 8d57d98 | 20,722.9 | 134,114.4 | 14,143.6 | 46,390.3 | 281.6 | 2,076.3 | 3,983.6 |
| PostgreSQL | 20,933.3 | 104,317.9 | 11,222 | 47,761.8 | 273.9 | 2,111.4 | 4,023 |
| Redis | 26,620.1 | 153,711.2 | 13,665.1 | 41,580.5 | 276.5 | 2,035.2 | 4,005.1 |
| SQLite | 67,691.9 | 194,147.7 | 28,823.6 | 94,035.8 | 248.8 | 247.1 | — |
| RocksDB | 78,768 | 186,929.2 | 10,050.4 | 20,049.4 | 277.2 | 708.1 | — |

Median of six per-run p99 latencies in milliseconds.

| Engine | Get (1) | Get (16) | Top 20 (1) | Top 20 (16) | Insert (1) | Insert (16) | Fan-out |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hemefox | 0.109 | 0.276 | 0.086 | 0.953 | 4.319 | 7.95 | 4.498 |
| Zig 8d57d98 | 0.109 | 0.279 | 0.096 | 1.025 | 4.252 | 8.446 | 4.373 |
| PostgreSQL | 0.082 | 0.473 | 0.117 | 1.635 | 4.309 | 11.493 | 4.492 |
| Redis | 0.074 | 0.2 | 0.1 | 1.319 | 4.238 | 10.052 | 4.244 |
| SQLite | 0.037 | 0.165 | 0.058 | 0.286 | 4.612 | 1,543.086 | — |
| RocksDB | 0.024 | 0.168 | 0.333 | 1.935 | 4.195 | 31.973 | — |

Each of the two runs uses 100,000 documents, 16 clients and a 32 MiB block cache. Point reads and top-20 queries use separate server restarts. The OS page cache can stay warm. Disk usage includes WAL files, indexes and metadata. Each value is the mean of the two observations.

| Engine | Disk MiB | Point reads/s | Point p99 ms | Top 20/s | Top 20 p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hemefox | 674 | 97,000.3 | 0.334 | 21,968.3 | 3.017 |
| Zig 8d57d98 | 455.2 | 95,644.8 | 0.551 | 23,111.7 | 3.189 |

## Google Cloud

The client and all six engines ran on one fresh Compute Engine VM, one engine at a time. Requests stayed on loopback. These results describe a Linux application and its attached persistent disk, without a WAN hop or TLS. The six-engine workloads use the same documents, operation counts, validation and concurrency as the [local comparison](#local-database-comparisons). Hemefox and Zig request `fdatasync`. PostgreSQL uses `fsync=on`, `synchronous_commit=on` and `wal_sync_method=fdatasync`. SQLite uses WAL with `synchronous=FULL`. Redis uses AOF with `appendfsync always`. RocksDB uses synchronous WAL batches.

The six-engine runs use local test clients with no application row policies. The separate E8 WebSocket workload uses HS256 JWTs, membership checks and row policies. It counts each token refresh, write and query as one operation. The E7 latency distribution includes commit time.

Zig had the higher median paired rate on six of eight WebSocket workloads. Hemefox served more cursor pages in every E6 pair. The E5 indexed query varied with run order. Hemefox led four of the six pairs, including all three in which Zig ran first. Zig had the higher median rate when each engine’s six runs were considered separately.

There are no Firestore or Firebase Realtime Database results. Cloud Billing denied `billing.resourceAssociations.create` on the billing account for the disposable project. The [billing permission](https://cloud.google.com/billing/docs/how-to/modify-project) is required to link that project. It remained unbilled and was marked for deletion. Neither database service was enabled in the existing project.

To check the raw Linux results, the inventory and the tables below, run these commands from the project root.

```sh
node bench/cloud/vm.mjs --verify bench/results/gcp.json
node bench/cloud/report.mjs
```

### Cloud VM results

One `n2-standard-4` VM in `us-central1-a` ran the client and servers on Intel Cascade Lake (4 vCPUs, 16 GiB visible RAM), Linux 6.1.0-59-cloud-amd64 x86-64, `debian-12-bookworm-v20261222`, ext4 on a 50 GiB `pd-ssd` boot disk. Hemefox `e8b4f6566c7c` and Zig `8d57d98` used native Linux release builds. The client ran Node.js v26.13.0. The other engines were PostgreSQL 15.20 (Debian 15.20-0+deb12u1), Redis 7.0.15, SQLite 3.54.0, RocksDB 11.13.2. The lowest CPU idle reading in the second before a process launch was 99.0%.

Median operations per second across six runs. Parentheses give the number of clients. Fan-out counts deliveries per second.

| Engine | Get (1) | Get (16) | Top 20 (1) | Top 20 (16) | Insert (1) | Insert (16) | Fan-out |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hemefox | 16,731.5 | 26,585.4 | 4,837.5 | 7,652.1 | 1,833.1 | 9,186.6 | 16,670.2 |
| Zig 8d57d98 | 16,288.2 | 28,301.1 | 4,443.1 | 7,601.2 | 2,014.4 | 11,799.7 | 17,807.6 |
| PostgreSQL | 8,575.8 | 15,248.3 | 2,868.2 | 6,544 | 1,855.7 | 14,526.7 | 15,445.5 |
| Redis | 16,665.9 | 28,029.5 | 5,360.2 | 9,531.4 | 853.9 | 6,703.9 | 11,050.2 |
| SQLite | 18,460.1 | 41,863.5 | 5,443.7 | 12,399.6 | 921.2 | 1,085.2 | — |
| RocksDB | 23,775 | 48,210.2 | 2,167.9 | 3,701.5 | 957.1 | 2,474.1 | — |

Median of six per-run p99 latencies in milliseconds.

| Engine | Get (1) | Get (16) | Top 20 (1) | Top 20 (16) | Insert (1) | Insert (16) | Fan-out |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Hemefox | 0.127 | 1.449 | 0.408 | 8.575 | 0.697 | 2.861 | 1.268 |
| Zig 8d57d98 | 0.119 | 1.348 | 0.388 | 8.15 | 0.67 | 1.823 | 1.447 |
| PostgreSQL | 0.273 | 3.332 | 0.564 | 11.716 | 0.712 | 2.081 | 1.895 |
| Redis | 0.143 | 1.41 | 0.375 | 8.456 | 1.514 | 4.758 | 2.083 |
| SQLite | 0.149 | 1.808 | 0.288 | 8.14 | 1.888 | 182.12 | — |
| RocksDB | 0.089 | 0.849 | 1.661 | 14.511 | 1.35 | 8.752 | — |

The following WebSocket rates use six alternating pairs and the same Hemefox client executable. Each rate ratio divides the Hemefox rate by the Zig rate in one pair. The last two columns show the median and range of the six ratios. Both E8 servers rejected a cross-organization write and verified via an authorized read that the target was unchanged before timing.

| ID | Operation | Hemefox/s | Zig/s | Hemefox p99 µs | Zig p99 µs | Rate ratio | Range |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| E1 | Get, 1 client | 26,442.9 | 35,258 | 62 | 46.1 | 0.754 | 0.685–0.991 |
| E2 | Get, 8 clients | 70,586.5 | 105,516.3 | 545.3 | 103.7 | 0.659 | 0.492–0.714 |
| E3 | Write, 1 client | 1,904.5 | 2,077 | 753.7 | 688.1 | 0.927 | 0.799–1.008 |
| E4 | Write, 16 clients | 10,874.8 | 12,212.7 | 1,978.4 | 1,814.5 | 0.896 | 0.888–0.915 |
| E5 | Indexed top 20 | 13,329.8 | 13,942.9 | 159.7 | 151.6 | 1.116 | 0.558–1.302 |
| E6 | Cursor page | 7,958.3 | 5,762.2 | 244.7 | 438.3 | 1.409 | 1.206–2.075 |
| E7 | Subscriber delivery | 19,818.1 | 21,375.1 | 954.4 | 878.6 | 0.893 | 0.787–0.964 |
| E8 | JWT, write and query | 14,366.7 | 17,364.4 | 1,814.5 | 2,359.3 | 0.828 | 0.754–0.850 |

The [raw measurements](../bench/results/gcp.json) include all 36 engine runs and 12 WebSocket runs. The [resource inventory](../bench/results/gcp-inventory.json) lists the VM, disk, firewall rule, subnet, network and two associated routes for each deployment. It covers two setup attempts that stopped before timing and the measured deployment. The final inventory matched the starting inventory. See [the VM runbook](../bench/cloud/README.md) for the commands and scope of the checks.

## Reproduce a recorded build

From a clean checkout, run `node bench/compare/build_release.mjs`. It archives the current commit, builds both release executables in a fresh directory and puts them in `build/bin`. Keep `measured-build.json` beside them. Build output goes under `build/`, which Git ignores. Redirect new measurements there too.

The record contains the commit and tree IDs, SHA-256 digests of the archive, inputs and executables, Blood version, CPU setting, build command, times and checksum test output. The input digest includes the workspace manifest and lock file, build script, Blood sources, TypeScript client sources and comparison drivers. Verifiers check the executable digest and timing order, then recompute the input digest from the recorded Git tree. Add `--historical` as the last argument to check results from another revision. Release checks also require a match to the current checkout. Independent reproduction still requires the source commit and compiler. A locally supplied executable with no matching build record is suitable for diagnosis only.

## Indexed writes as partition count grows

Measured at `f24d617d1b20` with Node.js v26.13.0 on Apple M5 Max, Darwin 25.4.0, arm64, APFS, SSD. Across all storage processes the measured intervals recorded 4,096 `F_FULLFSYNC` calls, 0 `fdatasync` calls, 0 `fsync` fallbacks and 0 failed file barriers. The WAL used an inline watermark with 4,096 segment syncs and 0 separate watermark syncs. These counts include background I/O.

The [raw results](../bench/results/index-partitions.json) measure one authenticated client updating the same row over loopback HTTP on a single server. Each 171-byte JSON request changes the text and a 16-dimensional embedding. Hemefox verifies an HS256 token, enforces an owner policy and maintains full-text and cosine vector indexes. The client measures from the start of the HTTP call through response decoding. Server and client share a machine with 48 GiB of RAM and an internal 2 TB SSD.

| Index coverage | Partitions | Writes | Partition visits | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Active only | 1 | 512 | 512 | 4.168 | 5.092 | 5.267 |
| Active only | 32 | 512 | 512 | 4.082 | 4.842 | 5.526 |
| Active only | 256 | 512 | 512 | 4.030 | 4.637 | 4.987 |
| Active only | 1,024 | 512 | 512 | 4.040 | 4.392 | 4.915 |
| All | 1 | 512 | 512 | 4.009 | 4.589 | 5.016 |
| All | 32 | 512 | 512 | 4.037 | 4.642 | 5.139 |
| All | 256 | 512 | 512 | 4.073 | 4.924 | 5.287 |
| All | 1,024 | 512 | 512 | 4.082 | 4.531 | 4.921 |

The first four rows use indexes scoped to `/p0000`. The next four use `/$bucket/$id` so every partition has both indexes. Each trial starts a fresh server, seeds one row per partition, checks a denied write and warms the active row with 32 updates. The server must record one maintenance visit for each matching seed and each warmup. The client verifies the final text and vector searches, including an idle partition when the wildcard covers more than one. The driver runs 256 sequential updates at each partition count in ascending order and repeats in descending order. Percentiles use the nearest rank across both runs. Each timed update visited one partition for search maintenance. Replaying the last receipt added no visits. Both search error counters stayed at zero. The other partitions were idle. These measurements exclude TLS, concurrent writers, cold starts and index creation.

```sh
node bench/compare/build_release.mjs
node bench/compare/run_index_partitions.mjs > build/partitions.json
node bench/compare/run_index_partitions.mjs --verify build/partitions.json
node bench/compare/verify_deployments.mjs --historical
```

The last command checks the published partition and [gateway](REALTIME.md#measuring-subscription-latency) tables against the samples from one build. To publish new results, collect all five files on the same machine with that build, replace the corresponding files in `bench/results/` and run `node bench/compare/verify_deployments.mjs --update-tables`. Run the verifier with no arguments for the release check.

## Idle reconnects

Run from a clean checkout with Blood and Node on `PATH`.

```sh
node bench/compare/build_release.mjs
mkdir -p build/results
node bench/compare/run_idle_reconnect.mjs > build/results/idle.json
node bench/compare/run_idle_reconnect.mjs --verify build/results/idle.json
```

The TypeScript client reopens a WebSocket on IPv4 loopback, authenticates with a signed JWT and receives an empty change page. To avoid disclosing hidden activity, an authenticated empty page always requires a snapshot. The benchmark has no active watches. Every live cached path therefore needs a fresh read under the owner policy. Up to eight reads run concurrently.

Timing starts before connecting and ends after publishing the refreshed partition to `MemoryStorage`. The cache and server are warm. Each record has an owner and 128 ASCII bytes of data. Setup commits 50 records per transaction, checks that a second user sees an empty result with revision zero and populates the cache from authorized journal pages. The runner discards one warm-up and checks every record after each timed reconnect. These measurements exclude TLS, network transit beyond loopback, persistent client storage and offline write replay.

The [five timed trials per size](../bench/results/idle-reconnect.json) used commit `f24d617`, Blood 0.0.28, Node v26.13.0, Apple M5 Max, 48 GiB RAM and an internal APFS SSD on Darwin 25.4.0 arm64. Each trial issued one pull and reached eight concurrent reads.

| Cached records | Exact reads | Median ms | Minimum ms | Maximum ms |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 100 | 2.673 | 2.581 | 3.149 |
| 1,000 | 1,000 | 16.511 | 12.051 | 17.121 |
| 10,000 | 10,000 | 116.756 | 115.018 | 124.452 |

## Verifying published results

Use the full Git history to verify the recorded source trees. Verification checks the measured input files against the current checkout by default. Append `--historical` when checking results from an earlier commit. This still verifies the original tree, input digests, raw samples and calculations. Release checks require matching inputs. Updating a table requires a measurement from the current inputs.

## Durable Raft groups

A single voter accepts groups of 1, 8 or 64 authenticated writes on local disk. Each write sets a record with a 128-byte data field, an integer and the owner ID. The first group creates the records. The next 31 update the same keys with distinct mutation IDs. The owner policy checks creation and update permissions. A verified caller context is supplied directly. This test excludes token parsing, network traffic, replication to other voters and client-side batching delays.

The proposal timer covers validation, encoding and the durable Raft log append. Apply measures one Raft step, including the state-machine changes and their WAL barrier. Total time also includes polling and checking every result. Command construction and leader election take place outside the timers. Every trial closes the database, reopens it and checks the durable log position, partition revision, values and row revisions.

The server defaults to `inline`. Each barrier writes the watermark in the WAL segment header and syncs the file once. With `--durable-watermark` (`sidecar`), each barrier syncs the segment, then writes and syncs a separate watermark file. A group crosses two barriers, one for proposal and one for apply.

The harness rotates the order of the three group sizes and alternates which watermark mode runs first. Each row pools 192 groups from six freshly created databases. The median and nearest-rank p95 describe latency per group. Throughput is the median of the six trial rates, calculated from the sum of the timed group durations. The 32 MiB MemTable keeps foreground rotation outside these trials.

```sh
node bench/compare/build_release.mjs
node bench/compare/run_raft_apply.mjs > build/raft-apply.json
node bench/compare/run_raft_apply.mjs --verify build/raft-apply.json
node bench/compare/run_raft_apply.mjs --verify-tables bench/results/raft-apply.json --historical
```

### Single-voter results

The [raw samples](../bench/results/raft-apply.json) use commit `f24d617`, Blood 0.0.28, Apple M5 Max, 48 GiB RAM and Internal APFS SSD on darwin 25.4.0 arm64.

| Watermark | Records/group | File syncs/group | Proposal p50 ms | Apply p50 ms | Total p50 ms | Total p95 ms | Records/s |
|---|---:|---:|---:|---:|---:|---:|---:|
| inline | 1 | 2 | 3.75 | 3.76 | 7.02 | 8.07 | 138 |
| inline | 8 | 2 | 3.78 | 3.93 | 7.94 | 8.10 | 1,049 |
| inline | 64 | 2 | 3.91 | 5.09 | 8.99 | 10.01 | 7,099 |
| sidecar | 1 | 4 | 6.98 | 7.02 | 13.98 | 16.04 | 73 |
| sidecar | 8 | 4 | 7.01 | 7.90 | 14.94 | 15.92 | 549 |
| sidecar | 64 | 4 | 7.97 | 8.91 | 16.89 | 18.04 | 3,815 |

All 3,816 file syncs used `F_FULLFSYNC` with no fallback or failure. The timed groups accounted for 3,456 of them. Every group synced the Raft log once and the applied changes once. The sidecar mode also synced a watermark file at each step.

## Searching during index catch-up

Run the following commands from a clean checkout with two or more worker threads available.

```sh
node bench/compare/build_release.mjs
mkdir -p build/results
node bench/compare/run_index_catchup.mjs > build/results/catchup.json
node bench/compare/run_index_catchup.mjs --verify build/results/catchup.json
node bench/compare/run_index_catchup.mjs --verify-tables bench/results/index-catchup.json --historical
```

The runner alternates the two index types and the order of the direct and executor measurements. It launches six processes per index for each of three measurements, 36 in all. Each process starts a fresh on-disk database. It builds one index over 1,024 rows and appends 4,096 records and their journal events with eight events per revision. Setup uses 128 records per durable batch and a separate WAL metadata barrier. Setup and final row verification are outside the measured interval.

### Direct index searches

One reader requests ten results without a pause. Full-text queries search 32 titles containing `anchor`. Vector queries rotate through the initial 1,024 embeddings and use 32-dimensional cosine distance, M = 8, construction beam 32 and search beam 64. These internal index operations omit query planning, row policies, document loading and the network. Use W5, W16 and the WebSocket suite for those costs.

The reader takes 512 samples before and after catch-up. It times every search started while the writer runs, even if it finishes later.

For a long replay on a small index, a writer copies the published image under the mutex. It applies journal pages to the private copy, then swaps the finished image under the mutex. Readers can search the previous revision during replay. The catalog and revision checks prevent publication over a changed definition or a newer revision. A damaged page discards the private copy. The copy itself can stall a search, so the table includes both p99 and the longest observed read.

The vector copy needs at least 32 revisions of lag and at least one revision per 16 slots, rounded down. Full-text needs at least 128 revisions and one per eight slots, counting the global and named scopes. Both paths limit copies to 4,096 slots, 32 named indexes and an estimated 8 MiB of existing index data. Full-text also limits a scope to 8,192 distinct posting lists and uses incremental publication when invalidation hooks are registered. These estimates bound the decision to copy. They do not cap the final index size or process RSS.

Private replay targets 256 events per page. Incremental publication targets 64 full-text events or 16 vector events and holds the image mutex while applying each page. All paths use a 1 MiB encoded page target and finish each transaction even if it exceeds a target. A reader facing an active or waiting writer waits for one handoff with a 10 ms timeout before competing for the mutex. That timeout does not bound search latency.

These samples exclude `catch_up_to_revision`. If the current image already covers the target revision and catalog generation, a query can skip the replay queue. A search still checks the exact requested revision before using an image.

The report gives the median of six per-process p99 estimates in each phase, the longest observed search during catch-up and the median time to reach revision 640. Read the sample counts alongside p99. Small samples make tail estimates sensitive to a single delay. Peak resident memory covers the whole process through the final search, including database setup.

### Paired queries during index catch-up

A second set of processes runs authenticated queries through `Executor.execute`. Two readers leave a common start gate and request the newly committed revision, 640. The timer covers planning, any replay or contention, policy checks, ranking and fetching records. The harness does not record which reader applied changes or how much time either spent waiting. It excludes request encoding, transport and response serialization.

Each process first runs 128 queries at revision 128, then the two queries that need revision 640, then 128 more queries at revision 640. The policy checks `record.owner == auth.uid`. Every sixteenth row belongs to a different user. The harness checks the index plan, revision and ownership of all ten results for each query. It times each query separately. The table shows the median shorter and longer durations across the six pairs, the longest single query and the median p99 for each warm phase.

### Online index installation

Run `build/bin/hemefox-bench --handoff-fulltext` or `--handoff-vector` for one local build. A second index scans 128 records per page. The first index starts 4,096 events behind. The worker times each step after acquiring the exclusive lock through its release, including durable checkpoint writes. The benchmark adds eight records after the first index catches up and checks both indexes after installation. The run uses prepared record and journal batches on disk. It excludes the network and authentication.

### Recorded results

The [recorded trials](../bench/results/index-catchup.json) used commit `f24d617`, Blood 0.0.28, Apple M5 Max, 48 GiB RAM and Internal APFS SSD on darwin 25.4.0 arm64. All 4,164 file barriers used `F_FULLFSYNC` without a fallback or failure.

| Direct index | Catch-up ms | p99 before µs | p99 during µs | p99 after µs | Longest during µs | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---:|
| Full-text | 19.63 | 1.73 | 1.61 | 1.21 | 827.54 | 22.49 |
| Vector | 102.82 | 57.47 | 28.10 | 17.36 | 239.08 | 15.23 |

The smallest samples during catch-up contained 14,346 full-text searches and 6,549 vector searches.

| Authenticated query | p99 before µs | Shorter during ms | Longer during ms | Longest during ms | p99 after µs |
|---|---:|---:|---:|---:|---:|
| Full-text | 79.81 | 19.02 | 19.03 | 20.54 | 72.19 |
| Vector | 31.49 | 116.41 | 116.43 | 117.15 | 29.76 |

The online builder adds a second index over 5,120 records. The first index is 4,096 changes behind. After replay, one transaction adds eight records before the worker reacquires the write lock. Each trial checks both indexes at revision 641, with 5,128 rows each and one backfill pass.

The table gives medians of six trials per type. Build time includes the interleaved transaction and ends at local completion, before catalog publication. The last column is the maximum lock hold across all 43 worker steps in each trial, including checkpoint syncs. These are storage timings on one process. Client latency also depends on queueing and transport.

| Second index | Build ms | Replay outside lock ms | Defer under lock µs | Install under lock ms | Longest step under lock ms |
|---|---:|---:|---:|---:|---:|
| Full-text | 349.18 | 20.26 | 49.58 | 6.94 | 10.05 |
| Vector | 693.09 | 101.26 | 52.75 | 7.86 | 48.98 |
