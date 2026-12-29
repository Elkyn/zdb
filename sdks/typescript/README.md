# `@zdb/sdk`

TypeScript SDK for [ZDB](https://ludoviclafole.github.io/zdb/) — zero-dependency binary WebSocket client, immutable typed query handles, offline-first local sync engine (IndexedDB / OPFS + WebAssembly overlay), and Node.js N-API embedded client.

- **Documentation**: https://ludoviclafole.github.io/zdb/
- **Repository**: https://github.com/ludoviclafole/zdb
- **Runtime**: Node.js `>= 22.0.0` or modern browsers (ESM)

## Install

```bash
npm install @zdb/sdk
```

## Quickstart (Immutable Collection & Document Handles)

`db.collection<T>(path)` returns an immutable handle — every `.where()`, `.orderBy()`, and `.limit()` returns a new handle without mutating the base collection reference, making query branching safe by default.

```ts
import { ZdbClient } from "@zdb/sdk";

interface Task {
  title: string;
  status: "todo" | "done";
  priority: number;
}

const db = new ZdbClient({
  url: "ws://127.0.0.1:7654/ws",
  token: process.env.ZDB_TOKEN,
});
await db.connect();

const tasks = db.collection<Task>("/tasks");

// Write documents
await tasks.doc("t1").set({ title: "Ship v0.1", status: "todo", priority: 1 });
await tasks.doc("t1").patch({ status: "done" });

// Immutable query branching
const openTasks = tasks.where("status", "==", "todo");
const urgentOpen = openTasks.where("priority", "<=", 2).orderBy("priority", "asc").limit(20);

const page = await urgentOpen.list();
console.log(page.data);

// Live filtered subscription
const unwatch = await openTasks.orderBy("priority", "asc").watch((event) => {
  if (event.type === "snapshot" && event.snapshot) {
    console.log("Initial snapshot:", event.snapshot.length);
  } else if (event.type === "delta") {
    console.log("Live delta:", event.deltas);
  }
});

// Cleanup
await unwatch();
await db.close();
```

## Offline-First Usage

`OfflineZdbClient` combines a normalized persistent cache, FIFO outbox, and 0 ms optimistic RAM overlay. It uses uniform Firestore-style auto-boundaries by default (even path depth = document record, odd depth `>= 3` = field subpath, partitioned by root segment), matching `zdb-server`.

```ts
import { OfflineZdbClient } from "@zdb/sdk/offline";

const offline = new OfflineZdbClient({
  url: "ws://127.0.0.1:7654/ws",
  token: process.env.ZDB_TOKEN,
  onConflict: (ctx) => ctx.retryWith({ ...(ctx.serverValue as object), ...(ctx.localValue as object) }),
});

await offline.init();

const tasks = offline.collection<{ title: string; status: string }>("/tasks");

// Works immediately even while offline (queued in durable outbox + applied to local overlay)
await tasks.doc("t2").set({ title: "Draft release notes", status: "todo" });

// 0 ms synchronous read from the local optimistic overlay
const local = tasks.where("status", "==", "todo").listSync();
console.log(local.data);

// Watch local + server state with honest freshness metadata
const stop = await tasks.watch((env) => {
  console.log({ source: env.source, pendingWrites: env.pendingWrites, items: env.data });
});

// Reconnect drains the outbox idempotently and pulls missed partition journal deltas
const report = await offline.reconnect();
console.log("Synced events:", report.pulledEventsCount);

await stop();
await offline.close();
```

Custom per-tenant sharding or bucketing rules can be passed opt-in via `boundaries`:

```ts
const offline = new OfflineZdbClient({
  url: "ws://127.0.0.1:7654/ws",
  boundaries: [
    { pattern: "/orgs/$orgId/messages/$messageId", partitionSource: "orgId", bucketVar: "messageId", bucketCount: 8 },
  ],
});
```

## Node.js Embedded Client (N-API)

For zero-network in-process Node.js workloads (CLI tools, local services, tests), use `@zdb/sdk/node-napi` backed by the native Zig `zdb_napi.node` addon (`zig build napi` from the repository root):

```ts
import { ZdbEmbeddedClient } from "@zdb/sdk/node-napi";

const db = ZdbEmbeddedClient.open("./zdb_data", { allowAnonymous: true });
await db.doc("/tasks/t1").set({ title: "Embedded task", done: false });
const rec = db.getDirect("/tasks/t1");
console.log(rec);
db.close();
```

## Package Subpaths

| Subpath | Description |
| :--- | :--- |
| `@zdb/sdk` | `ZdbClient`, query builder/refs, wire helpers, and core types |
| `@zdb/sdk/types` | Shared types, error codes, tagged values (`zdbRef`, `zdbTimestamp`, `zdbInt64`, `zdbFloat64`) |
| `@zdb/sdk/wire` | Binary frame & value codec (`encodeValue`, `decodeValue`, `compareValues`, `bucketFnv1a`) |
| `@zdb/sdk/builder` | Immutable `ZdbCollectionRef` / `ZdbDocRef` and `ZdbBuilder` |
| `@zdb/sdk/offline` | `OfflineZdbClient`, `BoundaryRegistryTs`, storage adapters, outbox, overlay, WASM bridge |
| `@zdb/sdk/node-napi` | `ZdbEmbeddedClient` for the native Node-API addon |

## Build & Test

From the repository root (after `zig build server napi wasm`):

```bash
# Build ESM + declarations into dist/
npm --prefix sdks/typescript run build

# Run the TypeScript SDK test suite
node --test sdks/typescript/test/*.test.ts

# Or inside sdks/typescript/
cd sdks/typescript && npm test
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
