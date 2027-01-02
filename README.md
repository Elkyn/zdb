<a href="docs/assets/hemefox-logo.png"><img src="docs/assets/hemefox.png" width="104" height="104" align="right" alt="Hemefox logo"></a>

# Hemefox

Hemefox is a realtime document database written in [Blood](https://github.com/anomalyco/blood). Store documents at paths, query their fields, and subscribe to changes over WebSockets. Run the engine inside an application, start a standalone server or replicate partitions across Raft cores.

A task at `/projects/atlas/tasks/t1` belongs to a collection you can filter and watch. The same document can appear in a collection-group query across projects. Row-level policies control which records a caller can read or change.

## Start locally

Use Blood 0.0.28 with Git and Clang 16 or newer on x86-64 or ARM64 Linux, or on Apple Silicon macOS. Run the commands from the repository root. For a local compiler installation, run `export PATH="$(scripts/setup_blood.sh):$PATH"` first.

```sh
scripts/build.sh server
build/bin/hemefox --dev --data-dir ./hemefox_data
```

Open [Studio](http://127.0.0.1:7654/studio) to inspect records and queries. The development server listens on loopback, allows anonymous access and permits local administration. Use an empty directory and keep this mode private.

## Write and query a document

In a second terminal at the repository root, run this example with Node.js 22.18 or newer. It imports the TypeScript SDK directly from the checkout.

```sh
node --input-type=module <<'JS'
import { HemefoxClient } from "./sdks/typescript/src/client.ts"

const db = new HemefoxClient({ url: "ws://127.0.0.1:7654/ws" })
await db.connect()
try {
  const tasks = db.collection("/projects/atlas/tasks")
  await tasks.doc("t1").set({ title: "Review design", done: false })
  const open = await tasks.where("done", "==", false).limit(10).get()
  for (const row of open) console.log(row.path, row.payload.title)
} finally {
  await db.close()
}
JS
```

A fresh directory prints `/projects/atlas/tasks/t1 Review design`. Development mode allows small unindexed scans. In the default server configuration a query that needs a missing index returns an index requirement. Use `explain()` to inspect the plan.

## Watch changes

Keep the client connected for the lifetime of a subscription. A watch can deliver a snapshot, incremental changes or a request to resynchronize. On resync, discard the old local view and fetch a fresh snapshot. See [subscription recovery](docs/REALTIME.md) for cursor, token refresh and queue limits.

```ts
const stop = await db.collection("/projects/atlas/tasks").watch(event => {
  console.log(event.type, event.resync ?? event.snapshot ?? event.deltas)
})
// Call when the view closes.
await stop()
```

## How it works

- **Storage.** A write batch enters a write-ahead log before publication. The LSM engine stores recent versions in memory and flushes sorted tables to disk. Snapshots pin the versions required for consistent reads. [Durability and recovery](docs/STORAGE.md)
- **Queries.** The planner chooses indexes for scalar filters, composite ordering, arrays, full-text search, vector proximity and geographic ranges. Hybrid queries combine ranked results. [Query semantics and work limits](docs/SPEC_SEMANTIC_CONTRACT.md)
- **Access control.** Configure a JWT verifier and read and write policies before serving clients. Ordinary authenticated requests without an applicable allow rule are denied. Keep administrative credentials on trusted hosts. [Authentication](docs/AUTH_PROVIDERS.md)
- **Deployment.** A single binary serves HTTP, WebSockets and Studio. Gateways can route clients to replicated cores. Terminate public TLS at a trusted proxy and restrict private listeners to the cluster. [Deployment and backup](docs/DEPLOY_TOPOLOGIES.md)

## Benchmarks

On an Apple M5 Max, Hemefox had the higher median paired rate in 21 of 26 workloads against Zig `8d57d98`. Zig led subtree deletion, collection-group queries, concurrent point reads, single-client writes and subscriber delivery. On a four-vCPU Linux VM, Zig led six of the eight WebSocket workloads. Hemefox led indexed queries by paired ratio and served more cursor pages in every pair.

The six-engine comparison measures the client, database and local transport together. The GCP runs used one VM without TLS. The disposable project's billing link was denied, so there are no Firestore or Firebase Realtime Database measurements. See the [workloads, latency percentiles and hardware](docs/BENCHMARKS.md), [reproduction commands](bench/compare/README.md) and [deployment inventory](bench/results/gcp-inventory.json).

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

## Build and test

```sh
blood check --all-errors
blood test --release --timeout 600
scripts/build.sh tools
build/bin/hemefox-bench --all --smoke --json
```

`scripts/build.sh bindings` builds the C, Node and WebAssembly artifacts. See the [TypeScript SDK](sdks/typescript/README.md), [React hooks](sdks/react/README.md), [Swift](sdks/swift/README.md), [Kotlin](sdks/kotlin/README.md), [Kanban example](examples/kanban-realtime/README.md), [command-line tools](cli/README.md), [benchmark guide](docs/BENCHMARKS.md) and [engine comparisons](bench/compare/README.md).

See the [contributor guide](CONTRIBUTING.md) for the full test suite and the [security policy](SECURITY.md) for private reporting. Hemefox is licensed under [Apache 2.0](LICENSE).
