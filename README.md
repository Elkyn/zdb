<a href="docs/assets/hemefox-logo.png"><img src="docs/assets/hemefox.png" width="104" height="104" align="right" alt="Hemefox logo"></a>

# Hemefox

Hemefox is a realtime document database written in [Blood](https://github.com/anomalyco/blood). Store documents at paths, query their fields, and subscribe to changes over WebSockets. Run the engine inside an application, start a standalone server or replicate partitions across Raft cores.

A task at `/projects/atlas/tasks/t1` belongs to a collection you can filter and watch. The same document can appear in a collection-group query across projects. Row-level policies control which records a caller can read or change.

## Start locally

Build with Blood 0.0.28 from the repository root.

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

## Build and test

```sh
blood check --all-errors
blood test --release --timeout 600
scripts/build.sh tools
build/bin/hemefox-bench --all --smoke --json
```

`scripts/build.sh bindings` builds the C, Node and WebAssembly artifacts. See the [TypeScript SDK](sdks/typescript/README.md), [command-line tools](cli/README.md), [benchmark guide](docs/BENCHMARKS.md) and [engine comparisons](bench/compare/README.md).

Hemefox is licensed under [Apache 2.0](LICENSE).
