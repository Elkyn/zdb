<a href="../../docs/assets/hemefox-logo.png"><img src="../../docs/assets/hemefox.png" width="84" height="84" align="right" alt="Hemefox logo"></a>

# Compare database engines

Run a single workload to investigate a query or run the complete schedule to compare releases. The [benchmark report](../../docs/BENCHMARKS.md) lists operation counts, tail latencies, builds and hardware. Use the [Compute Engine runbook](../cloud/README.md) for a disposable Linux VM.

## Build both engines

Use a clean Git checkout with Blood 0.0.28, Clang 16 or newer, Git, Node.js 24 or newer and Zig 0.17.1 on `PATH`. The recorded clients used Node.js 26.13.0. For all six engines, add PostgreSQL's `initdb` and `postgres` plus `redis-server` to `PATH`. Run as a regular user. SQLite comes with Node.js. The lockfile pins the PostgreSQL, Redis and RocksDB drivers.

Run the commands from the repository root. The reference builder reads Git object `8d57d98` and extracts it under `build/`. Set `ZIG_REFERENCE_REPO` to another checkout containing that object if necessary. Neither builder changes the source checkout.

```sh
npm ci --prefix bench/compare --ignore-scripts
node bench/compare/build_release.mjs
node bench/compare/build_reference.mjs
```

The Hemefox builder checks the release binaries against the CRC32C, WAL and sorted-table fixtures. The Zig builder produces the unmodified ReleaseFast server and benchmark, plus a separate driver for authenticated delivery. [Its patch](zig_delivery.patch) changes the two subscription workloads in a private archive. The engine is identical in both Zig runs.

## Check the drivers

```sh
node --test bench/compare/*.test.mjs bench/cloud/*.test.mjs
node bench/compare/run_node_compare.mjs --engines hemefox,zig,pg,redis,sqlite,rocksdb --smoke
node bench/compare/run_cold_disk_compare.mjs --engines hemefox,zig --smoke
```

For a Hemefox-only check, build with `scripts/build.sh tools` and omit `--engines`. The drivers use fresh local data by default. Keep `PG_URL`, `REDIS_URL` and external target flags unset for local comparisons.

## Record a comparison

Run on an idle machine. The three drivers take a shared lock and wait for at least 90% aggregate CPU idle time over one second before each measured process. Keep every completed sample. A busy host, incorrect result or missing delivery stops the run.

```sh
node bench/compare/run_paired.mjs > build/paired.json
node bench/compare/run_delivery.mjs > build/delivery.json
node bench/compare/run_engine_set.mjs > build/engines.json
node bench/compare/run_paired.mjs --verify build/paired.json
node bench/compare/run_delivery.mjs --verify build/delivery.json
node bench/compare/run_engine_set.mjs --verify build/engines.json
```

- **Paired workloads** run six alternating pairs. Each W workload gets a fresh process. One Hemefox client binary runs E1 through E8 against both servers. E8 uses signed JWTs and row policies. It verifies cross-organization denial before recording any rates.
- **Authenticated delivery** runs six pairs each for W7 and W8. Both drivers register 4,096 subscriptions and drain the authorized events. The stock queue timings are separate in the [paired results](../../docs/BENCHMARKS.md#paired-results).
- **Six engines** run in six orders, reversing each adjacent pair of rounds. Every engine appears in every position once. The driver then measures Hemefox and Zig after process restarts in both orders.

## What the Node.js client measures

All engines receive the same 10,000 [documents](fixtures.mjs). Setup creates a primary lookup and an index for open documents ordered by descending score. After warmup, each client waits for one result before sending its next request. The driver measures point reads, indexed top-20 results and durable inserts at one and 16 clients. It validates the full documents, order, insert acknowledgments and readback. For fan-out, each of 100 changes must reach 16 subscribers before the next change starts.

| Engine | Access | Commit configuration |
| --- | --- | --- |
| Hemefox and Zig | Same TypeScript client, loopback WebSockets | WAL group commit and inline watermark. Request `F_FULLFSYNC` on macOS or `fdatasync` on Linux. |
| PostgreSQL | Loopback TCP, JSONB and B-tree index | `fsync=on` and `synchronous_commit=on` with `fsync_writethrough` on macOS or `fdatasync` on Linux |
| Redis | Loopback TCP, string values and sorted sets | AOF with `appendfsync always` |
| SQLite | Worker and connection per client | WAL with `synchronous=FULL` and `fullfsync=ON` |
| RocksDB | In-process asynchronous sessions | One WAL-backed synchronous batch for document and index keys |

These are application rates. The transports, disk barriers and subscription protocols differ. The six-engine comparison runs on loopback without TLS or application row policies. PostgreSQL uses transactional notifications and Redis uses publish/subscribe. A Redis subscriber can see the event before the writer receives its acknowledgment. See [latency and durability details](../../docs/BENCHMARKS.md#local-database-comparisons).

## Read after a restart

```sh
node bench/compare/run_cold_disk_compare.mjs --engines hemefox,zig --json-only > build/restart.json
```

The default fixture has 100,000 documents with a deterministic 2,048-byte base64 field. Its fields alone exceed the 32 MiB block cache. Each managed server exits after seeding. Point reads and indexed queries run after separate restarts. The operating system may keep pages in memory. The measurements describe a cold process cache and an uncontrolled OS cache.

To keep a dataset, use one engine and an empty directory. Use the same engine and record count for the read phase.

```sh
data="$(mktemp -d)"
node bench/compare/run_cold_disk_compare.mjs --phase seed --data-dir "$data"
node bench/compare/run_cold_disk_compare.mjs --phase read --data-dir "$data"
```

Run either individual driver with `--help` for dataset, binary and connection options. Use external URLs only with disposable services. External runs write data and cannot control the server's process cache or durability. SQLite `NORMAL` is available for a separate diagnostic run. It is excluded from the recorded schedule.

## Recorded rates

These are the [local trials](../results/engines.json), [paired workloads](../results/paired.json), [authorized delivery runs](../results/delivery.json) and [Compute Engine trials](../results/gcp.json). All compare Hemefox with Zig `8d57d98`. Each operation rate is per second. The Google Cloud test ran on one VM. Cloud Billing denied `billing.resourceAssociations.create` for the disposable project, so Firestore and Firebase Realtime Database were not measured. The [resource diff](../results/gcp-inventory.json) covers all deployments.

<!-- benchmark-tables -->
<details>
<summary>Mac · Six engines</summary>

Apple M5 Max, 18 logical CPUs, 48 GiB RAM, macOS on APFS SSD. Hemefox and Zig requested F_FULLFSYNC. Six runs per engine with 10,000 documents, 16 clients and local development access. Fan-out counts deliveries to 16 subscribers. SQLite and RocksDB run in process and have no subscription adapter.

| Database | Get/s | Top 20/s | Insert/s | Deliveries/s |
| --- | ---: | ---: | ---: | ---: |
| Hemefox | 133,880.6 | 47,058.1 | 3,256.4 | 3,988.2 |
| Zig 8d57d98 | 133,294.9 | 45,185.9 | 2,063.6 | 3,982.7 |
| PostgreSQL | 106,162.5 | 49,851.3 | 2,145.8 | 3,998 |
| Redis | 152,966.3 | 41,348.7 | 2,114.5 | 4,003.7 |
| SQLite | 193,936.8 | 93,514.4 | 234.8 | — |
| RocksDB | 185,692.3 | 20,050.4 | 697.9 | — |

</details>

<details>
<summary>GCP · Six engines</summary>

Compute Engine us-central1-a, n2-standard-4, Intel Cascade Lake, 4 vCPUs, 16 GiB RAM, Debian 12 on a 50 GiB SSD persistent disk. Hemefox and Zig requested fdatasync. Six runs per engine with 10,000 documents, 16 clients and local development access. Fan-out counts deliveries to 16 subscribers. SQLite and RocksDB run in process and have no subscription adapter.

| Database | Get/s | Top 20/s | Insert/s | Deliveries/s |
| --- | ---: | ---: | ---: | ---: |
| Hemefox | 26,585.4 | 7,652.1 | 9,186.6 | 16,670.2 |
| Zig 8d57d98 | 28,301.1 | 7,601.2 | 11,799.7 | 17,807.6 |
| PostgreSQL | 15,248.3 | 6,544 | 14,526.7 | 15,445.5 |
| Redis | 28,029.5 | 9,531.4 | 6,703.9 | 11,050.2 |
| SQLite | 41,863.5 | 12,399.6 | 1,085.2 | — |
| RocksDB | 48,210.2 | 3,701.5 | 2,474.1 | — |

</details>

<details>
<summary>Mac · Embedded</summary>

Apple M5 Max, 18 logical CPUs, 48 GiB RAM, macOS on APFS SSD. Hemefox and Zig requested F_FULLFSYNC. Six alternating pairs. Rates are medians. Ratios divide Hemefox by Zig within each pair and show the median and the full range. W7 and W8 count writes with 4,096 authenticated subscriptions and checked deliveries. Both drivers use one shared query for W7. W13 recall was 89.5% for both engines.

| Workload | Hemefox/s | Zig/s | Pair ratio | Range |
| --- | ---: | ---: | ---: | ---: |
| W1 · Exact LSM read | 901,302.4 | 579,443.1 | 1.546 | 1.396–1.879 |
| W2 · Index write sweep | 229.8 | 224.2 | 1.026 | 1.013–1.035 |
| W3 · 32 KiB patch | 186.1 | 127.9 | 1.460 | 1.429–1.492 |
| W4 · Indexed top 20 | 30,052.7 | 27,275.1 | 1.191 | 1.044–1.495 |
| W5 · Selective RLS top 20 | 7,554.4 | 5,075.6 | 1.499 | 1.370–1.553 |
| W6 · Register idle context | 12,730,828.8 | 7,152,739.4 | 1.774 | 0.910–2.032 |
| W7 · Mixed subscriptions | 126.7 | 119.4 | 1.057 | 0.943–1.171 |
| W8 · Broadcast | 136.3 | 127.7 | 1.070 | 0.701–1.109 |
| W9 · Reconnect | 70,406.7 | 63,795.9 | 1.087 | 1.039–1.272 |
| W10 · Offline replay | 6,920 | 6,620.4 | 1.037 | 0.923–1.116 |
| W11 · Subtree records removed | 45,439.8 | 48,134.6 | 0.950 | 0.867–1.032 |
| W12 · Mixed load | 242.6 | 220.8 | 1.090 | 1.067–1.102 |
| W13 · HNSW 128D | 28,470.1 | 27,456.3 | 1.038 | 1.035–1.047 |
| W14 · Field filters | 2,965.7 | 2,032.3 | 1.457 | 1.446–2.149 |
| W15 · Aggregation | 1,385.9 | 1,050.1 | 1.318 | 1.207–1.365 |
| W16 · Hybrid RRF | 2,611.4 | 1,752.1 | 1.487 | 1.442–1.543 |
| W17 · Geographic search | 2,547.6 | 2,217.9 | 1.149 | 0.787–1.296 |
| W18 · Collection group | 3,295.6 | 3,310.7 | 0.985 | 0.716–1.360 |

</details>

<details>
<summary>Mac · WebSocket</summary>

Apple M5 Max, 18 logical CPUs, 48 GiB RAM, macOS on APFS SSD. Hemefox and Zig requested F_FULLFSYNC. Six alternating pairs. Rates are medians. Ratios divide Hemefox by Zig within each pair and show the median and the full range. One client executable drove both servers over loopback without TLS. E7 includes commit time. E8 counts JWT refresh, authorized write and authorized query separately.

| Workload | Hemefox/s | Zig/s | Pair ratio | Range |
| --- | ---: | ---: | ---: | ---: |
| E1 · Point read, 1 client | 28,571 | 26,514.1 | 1.086 | 0.975–1.115 |
| E2 · Point read, 8 clients | 80,027.1 | 81,508.4 | 0.976 | 0.922–1.139 |
| E3 · Write, 1 client | 275.2 | 283.6 | 0.970 | 0.948–0.979 |
| E4 · Write, 16 clients | 3,404.5 | 2,021 | 1.658 | 1.608–1.737 |
| E5 · Indexed top 20 | 13,011.6 | 11,226.1 | 1.166 | 1.081–1.304 |
| E6 · Cursor page | 8,767.3 | 6,556.1 | 1.416 | 0.803–1.559 |
| E7 · Subscriber delta | 4,017.2 | 4,029.2 | 0.997 | 0.980–1.008 |
| E8 · JWT, write and query | 4,783.1 | 2,904.8 | 1.646 | 1.516–1.772 |

</details>

<details>
<summary>GCP · WebSocket</summary>

Compute Engine us-central1-a, n2-standard-4, Intel Cascade Lake, 4 vCPUs, 16 GiB RAM, Debian 12 on a 50 GiB SSD persistent disk. Hemefox and Zig requested fdatasync. Six alternating pairs. Rates are medians. Ratios divide Hemefox by Zig within each pair and show the median and the full range. One client executable drove both servers over loopback without TLS. E7 includes commit time. E8 counts JWT refresh, authorized write and authorized query separately.

| Workload | Hemefox/s | Zig/s | Pair ratio | Range |
| --- | ---: | ---: | ---: | ---: |
| E1 · Point read, 1 client | 26,442.9 | 35,258 | 0.754 | 0.685–0.991 |
| E2 · Point read, 8 clients | 70,586.5 | 105,516.3 | 0.659 | 0.492–0.714 |
| E3 · Write, 1 client | 1,904.5 | 2,077 | 0.927 | 0.799–1.008 |
| E4 · Write, 16 clients | 10,874.8 | 12,212.7 | 0.896 | 0.888–0.915 |
| E5 · Indexed top 20 | 13,329.8 | 13,942.9 | 1.116 | 0.558–1.302 |
| E6 · Cursor page | 7,958.3 | 5,762.2 | 1.409 | 1.206–2.075 |
| E7 · Subscriber delta | 19,818.1 | 21,375.1 | 0.893 | 0.787–0.964 |
| E8 · JWT, write and query | 14,366.7 | 17,364.4 | 0.828 | 0.754–0.850 |

</details>
<!-- /benchmark-tables -->
