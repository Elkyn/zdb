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
| Hemefox | 132,474.5 | 45,840.6 | 3,333.8 | 3,981.5 |
| Zig 8d57d98 | 134,114.4 | 46,390.3 | 2,076.3 | 3,983.6 |
| PostgreSQL | 104,317.9 | 47,761.8 | 2,111.4 | 4,023 |
| Redis | 153,711.2 | 41,580.5 | 2,035.2 | 4,005.1 |
| SQLite | 194,147.7 | 94,035.8 | 247.1 | — |
| RocksDB | 186,929.2 | 20,049.4 | 708.1 | — |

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
| W1 · Exact LSM read | 850,819.2 | 556,641.2 | 1.548 | 1.367–1.776 |
| W2 · Index write sweep | 225.9 | 222.9 | 1.016 | 0.994–1.043 |
| W3 · 32 KiB patch | 184.5 | 126.5 | 1.458 | 1.426–1.520 |
| W4 · Indexed top 20 | 29,474.8 | 23,508.4 | 1.257 | 0.970–1.320 |
| W5 · Selective RLS top 20 | 7,303.4 | 5,099.9 | 1.429 | 1.402–1.568 |
| W6 · Register idle context | 12,667,437.4 | 7,160,762.7 | 1.751 | 1.341–2.093 |
| W7 · Mixed subscriptions | 126.9 | 120.3 | 1.057 | 1.013–1.122 |
| W8 · Broadcast | 131 | 125.9 | 1.043 | 0.965–1.613 |
| W9 · Reconnect | 71,895.9 | 66,247.3 | 1.079 | 0.926–1.254 |
| W10 · Offline replay | 6,914.3 | 6,514.3 | 1.058 | 1.031–1.094 |
| W11 · Subtree records removed | 45,838.8 | 47,678.6 | 0.987 | 0.888–1.065 |
| W12 · Mixed load | 239.1 | 220.4 | 1.089 | 1.072–1.092 |
| W13 · HNSW 128D | 28,339.3 | 27,178.1 | 1.044 | 1.033–1.052 |
| W14 · Field filters | 2,967.7 | 2,020.3 | 1.453 | 1.178–2.218 |
| W15 · Aggregation | 1,427.6 | 1,041.2 | 1.374 | 1.315–1.427 |
| W16 · Hybrid RRF | 2,524.2 | 1,764.5 | 1.425 | 1.231–1.595 |
| W17 · Geographic search | 2,537.8 | 2,087.1 | 1.213 | 1.197–1.477 |
| W18 · Collection group | 3,343.3 | 3,399.6 | 0.980 | 0.522–1.027 |

</details>

<details>
<summary>Mac · WebSocket</summary>

Apple M5 Max, 18 logical CPUs, 48 GiB RAM, macOS on APFS SSD. Hemefox and Zig requested F_FULLFSYNC. Six alternating pairs. Rates are medians. Ratios divide Hemefox by Zig within each pair and show the median and the full range. One client executable drove both servers over loopback without TLS. E7 includes commit time. E8 counts JWT refresh, authorized write and authorized query separately.

| Workload | Hemefox/s | Zig/s | Pair ratio | Range |
| --- | ---: | ---: | ---: | ---: |
| E1 · Point read, 1 client | 28,130.8 | 26,474.5 | 1.064 | 1.009–1.170 |
| E2 · Point read, 8 clients | 79,844.1 | 80,446.5 | 0.978 | 0.791–1.133 |
| E3 · Write, 1 client | 270.4 | 276.7 | 0.963 | 0.939–1.002 |
| E4 · Write, 16 clients | 3,300.9 | 2,004 | 1.644 | 1.585–1.842 |
| E5 · Indexed top 20 | 13,519.3 | 11,316.6 | 1.260 | 1.106–1.635 |
| E6 · Cursor page | 9,052.3 | 5,986 | 1.493 | 1.144–1.758 |
| E7 · Subscriber delta | 3,987.8 | 4,012.6 | 0.994 | 0.991–1.025 |
| E8 · JWT, write and query | 4,527.4 | 2,947.8 | 1.549 | 1.477–1.596 |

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
