# Hemefox for TypeScript

Use `HemefoxClient` to read and write records over WebSocket. `OfflineHemefoxClient` adds a cache and a queue of pending mutations. On Node.js, `HemefoxEmbeddedClient` can open a local data directory in the same process.

## Build from source

The compiled package requires Node.js 22 or newer. To run TypeScript directly from the checkout, use Node.js 22.18 or newer. Building the server requires Blood 0.0.28. Run these commands from the repository root. The native compiler and C toolchain are only required for the local engine and integration tests.

```sh
scripts/build.sh server
scripts/build.sh bindings
cd sdks/typescript
npm install --no-package-lock
npm run build -- --require-dts
npm test
```

The examples import the JavaScript generated under `sdks/typescript/dist`. Run them from `sdks/typescript`.

## Read and write a record

Start a server using the [quickstart](../../README.md). A protected database needs a token with permission to create and read the task. Use `wss://` for a remote server.

```js
import { HemefoxClient } from "./dist/client.js";

const db = new HemefoxClient({
  url: process.env.HEMEFOX_URL ?? "ws://127.0.0.1:7654/ws",
  token: process.env.HEMEFOX_TOKEN,
});
await db.connect();
try {
  const task = db.collection("/tasks").doc("t1");
  await task.set({ title: "Check the backup", done: false });
  const result = await task.get();
  console.log(result);
} finally {
  await db.close();
}
```

## Subscribe to changes

With the same connected client, call `watch` and retain the unsubscribe function. Query methods return new handles, so a filter on `open` leaves `tasks` unchanged. Configure an index for `done` if the server requires one.

```js
const tasks = db.collection("/tasks");
const open = tasks.where("done", "==", false);
const stop = await open.watch((event) => {
  if (event.type === "snapshot") console.log(event.snapshot);
  if (event.type === "delta") console.log(event.deltas);
});

// When the view closes
await stop();
```

## Resume offline work

```js
import { OfflineHemefoxClient } from "./dist/offline/index.js";

const client = new OfflineHemefoxClient({
  url: process.env.HEMEFOX_URL ?? "ws://127.0.0.1:7654/ws",
  token: process.env.HEMEFOX_TOKEN,
  maxSyncPullPages: 100,
});
await client.init();
const report = await client.reconnect();
if (report.incomplete) console.warn("Sync pending", report.failedPaths);
console.log(client.collection("/tasks").listSync().data);
await client.close();
```

Use a persistent storage adapter if queued writes must survive process exit. The memory adapter lasts for the lifetime of its instance. `listSync()` reads the local view, including pending changes. Check `pendingWrites` and `complete` before treating a result as current.

A reconnect resumes from each partition’s saved revision and ordinal. When a page cap or a stalled cursor leaves a backlog, `incomplete` is true and `pulledPartitions` excludes the unfinished partition. Reconnect again to continue.

An empty authenticated pull requires a fresh snapshot. The client stages the affected partition’s queries and exact reads before writing them. This emits `onResync` with reason `snapshot_required` and advances the cursor to the oldest snapshot revision shared by all refreshed scopes. A missing revision, a masked zero or an unchanged revision keeps the previous cursor and its event ordinal. Other partitions continue normally. If the partition has only tombstones, the client skips exact reads of those deleted rows. With automatic boundaries and no custom rules, it can refresh the collection named by the partition. If no scope can be established, it reports `incomplete`. An epoch change requires rebuilding the whole view. See [change pulls](../../docs/STORAGE.md#resuming-a-change-pull) for the wire contract. The client sends up to eight independent exact reads at a time. This also applies to an idle reconnect.

The client requests record generations on change pulls. If a cached record has generation zero, read the record from the server before using a generation precondition. The server can supply the generation even when the change is the first one this device has seen.

### Recovering an interrupted refresh

Use one live client per storage directory or browser database. The SDK serializes cache writes on one adapter instance. If several tabs or processes need the same store, coordinate ownership before opening it.

Before clearing an expired cursor or changing epochs, the client saves the affected partitions, collection requests and exact paths. A restart resumes this work on `reconnect()`. Each paginated request must stay on one revision in one epoch. If a page changes revision, the client discards the staged partition and tries that scope again on the next connection. Other completed partitions can resume independently.

A reset can retain up to 256 collection requests and 4,096 additional exact paths. The client reports `QUERY_TOO_EXPENSIVE` if it cannot save the required reads. After a reset, point reads and filtered, limited or shallow requests alone cannot establish an initial journal cursor. With a complete unfiltered collection the cursor can start at the lowest revision shared by all successful reads.

During a snapshot refresh the SDK keeps the staged rows in memory and writes a recovery record containing the replacements, query coverage, owner and checkpoint. Allow extra memory and disk space for that second copy. If storage fails, close and reopen the client. On startup it finishes any recorded refresh before exposing the cache. An interrupted first OPFS write can leave an empty recovery file. Startup removes this uncommitted file and keeps the previous view. If a nonempty recovery record is unreadable, startup fails and preserves the file. A permission denial during a partition refresh discards that partition’s cached payloads.

If reopening repeatedly fails because the recovery record is damaged, close every client using the store. Import `discardInterruptedRefresh` from `./dist/offline/index.js` and call `await discardInterruptedRefresh(storage)` on a fresh adapter for the same store. This explicit operation clears **all cached rows, query coverage, retry plans and checkpoints**. It keeps the identity and pending writes. It returns `false` if there was no recovery record. If the operation fails, fix the storage error and retry it before opening the client. Reconnect with the same identity to fetch fresh data.

A custom `StorageBackend` must replace each key atomically, preserve acknowledged writes in order and reject storage errors. Return `null` from `get` only for a missing key. The optional `applyCacheUpdates` operation must accept the same batch again after an interruption. Recovery depends on the storage provider retaining acknowledged writes. Browser storage can be evicted.

## Open a local database

```js
import { HemefoxEmbeddedClient } from "./dist/node_napi.js";

const db = HemefoxEmbeddedClient.open("./tasks-data");
try {
  await db.at("/tasks/t1").set({ title: "Check the backup", done: false });
  console.log(db.getDirect("/tasks/t1"));
} finally {
  db.close();
}
```

The example uses the default trusted local configuration. For a signed identity, set `allowAnonymous: false`, `jwtHs256Secret`, `jwtIssuer` and `jwtAudience` when opening the database. Call `await db.authenticate(token)` before reading or writing. The client supplies the validated token on each operation. A failed authentication blocks data access until a subsequent authentication succeeds. Keep signing keys on a trusted host.

`pullChanges(partitionId, afterRevision, expectedEpoch?, afterOrdinal?, authCtx?)` returns a bounded page. Use `bigint` for 64-bit positions. Pass the last ordinal alongside the revision if a transaction spans pages. A `snapshotRequired` response needs a fresh authorized view.

## License

[Apache-2.0](../../LICENSE)
