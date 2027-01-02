import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import http from "node:http";
import { fileURLToPath } from "node:url";
import {
  ABSENT,
  ChangeOp,
  FilterOp,
  SortDirection,
  ErrorCode,
  IndexKind,
  IndexState,
  MutationOp,
  RefStatus,
  ZdbError,
  zdbRef,
  type ChangeEvent,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type ResultEnvelope,
  type SyncPullResp,
  type ZdbValue,
} from "../src/types.ts";
import { ZdbClient } from "../src/client.ts";
import { evalQueryRecords, getFieldByPath, getRecordSubpath, projectPayload } from "../src/offline/cache.ts";
import { ZdbEmbeddedClient } from "../src/node_napi.ts";
import {
  IndexedDbStorageAdapter,
  HybridWebStorageAdapter,
  discardInterruptedRefresh,
  readPersistedIdentity,
  MemoryPersistenceAdapter,
  OfflineZdbClient,
  NormalizedRecordCache,
  OpfsStorageAdapter,
  WasmWorkerClient,
  attachWasmWorkerPort,
  decodeJsonBytes,
  encodeJsonBytes,
  type OfflineTransport,
  type TransferableWorkerLike,
  type WorkerPortLike,
} from "../src/offline/index.ts";

class MockOfflineServerTransport implements OfflineTransport {
  readonly defaultClientId = "mock-client";
  private nextMut = 1;
  databaseEpoch = 1n;
  securityVersion = 1n;
  revision = 0n;
  readonly records = new Map<string, RecordEnvelope>();
  readonly changeLog: ChangeEvent[] = [];
  readonly receipts = new Map<string, MutationReceipt>();
  readonly authTokens: string[] = [];
  readonly mutateCalls: MutationEnvelope[] = [];
  failFirstMutateTransient = false;
  private transientFailedOnce = false;
  forceResyncOnPull = false;

  nextMutationId(): string {
    return `mock-${this.nextMut++}`;
  }

  async authenticate(token: string) {
    this.authTokens.push(token);
    return {
      authenticated: true,
      subject: "alice",
      securityVersion: this.securityVersion,
    };
  }

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    if (req.exactGet) {
      const rec = this.records.get(req.path);
      const items = rec && !rec.deleted ? [rec] : [];
      return {
        snapshotRevision: this.revision,
        databaseEpoch: this.databaseEpoch,
        count: BigInt(items.length),
        items,
        nextPageCursor: null,
        includedRefs: [],
      };
    }
    const items: RecordEnvelope[] = [];
    for (const r of this.records.values()) {
      if (!r.deleted && r.path.startsWith(req.path + "/")) {
        items.push(r);
      }
    }
    items.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    return {
      snapshotRevision: this.revision,
      databaseEpoch: this.databaseEpoch,
      count: BigInt(items.length),
      items,
      nextPageCursor: null,
      includedRefs: [],
    };
  }

  async executeExplain(): Promise<never> {
    throw new Error("not used");
  }

  async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    this.mutateCalls.push(env);
    if (this.failFirstMutateTransient && !this.transientFailedOnce) {
      this.transientFailedOnce = true;
      throw new Error("ECONNRESET transient disconnect");
    }

    const receiptKey = `${env.clientId}:${env.mutationId}`;
    const existingReceipt = this.receipts.get(receiptKey);
    if (existingReceipt) {
      return existingReceipt;
    }

    const existing = this.records.get(env.path);
    if (env.recordGeneration !== undefined && env.recordGeneration !== null) {
      if (env.recordGeneration === 0n) {
        if (existing && !existing.deleted) {
          throw new ZdbError(ErrorCode.GENERATION_MISMATCH, "record already exists");
        }
      } else {
        if (!existing) {
          throw new ZdbError(ErrorCode.GENERATION_MISMATCH, "record missing");
        }
        if (existing.deleted) {
          if (existing.generation === env.recordGeneration) {
            throw new ZdbError(ErrorCode.RECORD_DELETED, "record was deleted");
          }
          throw new ZdbError(ErrorCode.GENERATION_MISMATCH, "generation mismatch");
        }
        if (existing.generation !== env.recordGeneration) {
          throw new ZdbError(ErrorCode.GENERATION_MISMATCH, "generation mismatch");
        }
      }
    }

    this.revision += 1n;
    const prevLive = existing !== undefined && !existing.deleted;
    let nextGen = existing ? (existing.deleted ? existing.generation + 1n : existing.generation) : 1n;
    let nextDeleted = false;
    let nextPayload: Record<string, ZdbValue> =
      prevLive && typeof existing.payload === "object" && existing.payload !== null
        ? { ...(existing.payload as Record<string, ZdbValue>) }
        : {};

    if (env.op === MutationOp.SET) {
      nextPayload = { ...(env.payload as Record<string, ZdbValue>) };
    } else if (env.op === MutationOp.PATCH) {
      if (!prevLive) {
        throw new ZdbError(existing?.deleted ? ErrorCode.RECORD_DELETED : ErrorCode.NOT_FOUND, "missing");
      }
      for (const [k, v] of Object.entries(env.payload as Record<string, ZdbValue>)) {
        if (v === ABSENT) delete nextPayload[k];
        else nextPayload[k] = v;
      }
      nextGen = existing.generation;
    } else if (env.op === MutationOp.DELETE) {
      nextDeleted = true;
      nextPayload = {};
      nextGen = existing ? existing.generation : 0n;
    }

    const updated: RecordEnvelope = {
      partitionId: "acme",
      path: env.path,
      revision: this.revision,
      generation: nextGen,
      deleted: nextDeleted,
      payload: nextPayload,
    };
    this.records.set(env.path, updated);
    this.changeLog.push({
      partitionId: "acme",
      generation: nextGen,
      revision: this.revision,
      ordinal: 0,
      txId: this.revision,
      mutationId: env.mutationId,
      recordPath: env.path,
      op: nextDeleted ? ChangeOp.DELETE : prevLive ? ChangeOp.UPDATE : ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: nextDeleted ? ABSENT : nextPayload,
    });

    const receipt: MutationReceipt = {
      revision: this.revision,
      generation: nextGen,
      status: ErrorCode.OK,
      result: ABSENT,
    };
    this.receipts.set(receiptKey, receipt);
    return receipt;
  }

  async executeTx(): Promise<MutationReceipt> {
    throw new Error("not used");
  }

  async pullChanges(
    _partitionId: string,
    afterRevision: bigint | number,
    expectedEpoch?: bigint | number,
  ): Promise<SyncPullResp> {
    const after = BigInt(afterRevision);
    if (this.forceResyncOnPull || (expectedEpoch !== undefined && BigInt(expectedEpoch) !== this.databaseEpoch)) {
      throw new ZdbError(ErrorCode.FORCE_RESYNC, "database_epoch changed");
    }
    const events = this.changeLog.filter((e) => e.revision > after);
    return {
      databaseEpoch: this.databaseEpoch,
      currentRevision: this.revision,
      gcFloorRevision: 0n,
      securityVersion: this.securityVersion,
      events,
      hasMore: false,
      lastOrdinal: 0xffffffff,
    };
  }

  serverDelete(pathStr: string): void {
    const existing = this.records.get(pathStr);
    this.revision += 1n;
    const gen = existing ? existing.generation : 1n;
    this.records.set(pathStr, {
      partitionId: "acme",
      path: pathStr,
      revision: this.revision,
      generation: gen,
      deleted: true,
      payload: {},
    });
    this.changeLog.push({
      partitionId: "acme",
      revision: this.revision,
      ordinal: 0,
      txId: this.revision,
      mutationId: `srv-del-${this.revision}`,
      recordPath: pathStr,
      generation: gen,
      op: ChangeOp.DELETE,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: ABSENT,
    });
  }

  simulateBackupRestore(newEpoch: bigint, resetRecords: RecordEnvelope[]): void {
    this.databaseEpoch = newEpoch;
    this.records.clear();
    this.changeLog.length = 0;
    this.receipts.clear();
    this.revision = 0n;
    for (const r of resetRecords) {
      if (r.revision > this.revision) this.revision = r.revision;
      this.records.set(r.path, r);
    }
  }
}

test("Offline airplane mode: 0ms RAM optimistic overlay, persistence across restart, and honest ResultEnvelope", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-off-1-"));
  const persistFile = path.join(tmpDir, "offline_store.json");
  try {
    const server = new MockOfflineServerTransport();
    await server.executeMutate({
      clientId: "seed",
      mutationId: "seed-1",
      op: MutationOp.SET,
      path: "/orgs/acme/posts/p1",
      payload: { title: "Initial", likes: 10n, status: "open" },
    });

    const storage1 = new MemoryPersistenceAdapter({ filePath: persistFile });
    const client1 = new OfflineZdbClient({
      clientId: "c1",
      transport: server,
      storage: storage1,
      online: true,
    });

    // Sync initial state online
    const onlineRes = await client1.at("/orgs/acme/posts/p1").get();
    assert.equal(onlineRes.source, "server");
    assert.equal(onlineRes.pendingWrites, false);
    assert.deepEqual((onlineRes.data as Record<string, ZdbValue>).likes, 10n);

    // Watch reactive stream
    const watchedEvents: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
    const unwatch = await client1.at("/orgs/acme/posts/p1").watch((ev) => {
      watchedEvents.push(ev);
    });

    // Enter airplane mode
    await client1.simulateOffline();

    // Perform offline mutations
    await client1.at("/orgs/acme/posts/p1").patch({ title: "Edited Offline" });
    await client1.at("/orgs/acme/posts/p1/likes").increment(5n);
    await client1.at("/orgs/acme/posts/p2").set({ title: "New Offline Post", likes: 1n, status: "open" });

    // Hot synchronous RAM reads (0 FFI/WASM calls, sub-millisecond)
    const t0 = performance.now();
    for (let i = 0; i < 500; i++) {
      const syncEnv = client1.at("/orgs/acme/posts/p1").getSync();
      assert.equal(syncEnv.source, "cache");
      assert.equal(syncEnv.pendingWrites, true);
      assert.equal((syncEnv.data as Record<string, ZdbValue>).title, "Edited Offline");
      assert.equal((syncEnv.data as Record<string, ZdbValue>).likes, 15n);
    }
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 100, `500 RAM mirror reads should be near-instant, took ${elapsedMs}ms`);

    const listEnv = await client1.at("/orgs/acme/posts").where("status", "==", "open").get();
    assert.equal(listEnv.source, "cache");
    assert.equal(listEnv.pendingWrites, true);
    assert.equal((listEnv.data as RecordEnvelope[]).length, 2);

    // Watcher received immediate optimistic notifications
    const lastWatched = watchedEvents[watchedEvents.length - 1];
    assert.equal(lastWatched.source, "cache");
    assert.equal(lastWatched.pendingWrites, true);
    assert.equal((lastWatched.data as Record<string, ZdbValue>).likes, 15n);

    await unwatch();
    await client1.close();

    // Simulate app restart from persisted file
    const storage2 = new MemoryPersistenceAdapter({ filePath: persistFile });
    const client2 = new OfflineZdbClient({
      clientId: "c1",
      transport: server,
      storage: storage2,
      online: false,
    });
    await client2.init();
    assert.equal(client2.getOutbox().pendingCount(), 3);

    const restored = client2.at("/orgs/acme/posts/p1").getSync();
    assert.equal(restored.source, "cache");
    assert.equal(restored.pendingWrites, true);
    assert.equal((restored.data as Record<string, ZdbValue>).title, "Edited Offline");
    assert.equal((restored.data as Record<string, ZdbValue>).likes, 15n);

    await client2.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("Idempotent reconnect flush, JWT refresh, and duplicate ACK tolerance", async () => {
  const server = new MockOfflineServerTransport();
  let tokenCounter = 1;
  const client = new OfflineZdbClient({
    clientId: "c-idem",
    transport: server,
    refreshToken: async () => `jwt-v${tokenCounter++}`,
    online: false,
  });
  await client.init();

  await client.at("/orgs/acme/posts/p1").set({ title: "First" }, { mutationId: "m-fixed-1" });
  await client.at("/orgs/acme/posts/p2").set({ title: "Second" }, { mutationId: "m-fixed-2" });

  // Simulate transient failure on first flush attempt (halts FIFO safely)
  server.failFirstMutateTransient = true;
  const report1 = await client.reconnect();
  assert.equal(report1.refreshedJwt, true);
  assert.equal(report1.drain.haltedOnTransientError, true);
  assert.equal(client.getOutbox().pendingCount(), 2);

  // Retry reconnect: flushes both idempotently
  const report2 = await client.reconnect();
  assert.equal(report2.drain.haltedOnTransientError, false);
  assert.equal(report2.drain.acked.length, 2);
  assert.equal(client.getOutbox().pendingCount(), 0);
  assert.deepEqual(server.authTokens, ["jwt-v1", "jwt-v2"]);

  // Duplicate ACK tolerance: acknowledging already-acked mutationId is a clean no-op
  const dupAck = await client.getOutbox().acknowledge("m-fixed-1");
  assert.equal(dupAck, undefined);

  // Re-sending same mutationId directly to server returns same cached receipt idempotently
  const r1 = await server.executeMutate({
    clientId: "c-idem",
    mutationId: "m-fixed-1",
    op: MutationOp.SET,
    path: "/orgs/acme/posts/p1",
    payload: { title: "First" },
  });
  assert.equal(r1.revision, 1n);

  const liveRead = await client.at("/orgs/acme/posts/p1").get();
  assert.equal(liveRead.source, "server");
  assert.equal(liveRead.pendingWrites, false);
  assert.deepEqual(liveRead.data, { title: "First" });

  await client.close();
});

test("Tombstone generation conflict rejection on reconnect prevents silent resurrection", async () => {
  const server = new MockOfflineServerTransport();
  await server.executeMutate({
    clientId: "seed",
    mutationId: "seed-alice",
    op: MutationOp.SET,
    path: "/orgs/acme/users/alice",
    payload: { name: "Alice", role: "member" },
  });

  const rejections: Array<{ code: ErrorCode; mutationId: string }> = [];
  const client = new OfflineZdbClient({
    clientId: "c-tomb",
    transport: server,
    online: true,
    onOutboxReject: (ev) => rejections.push({ code: ev.code, mutationId: ev.entry.mutationId }),
  });

  const initial = await client.at("/orgs/acme/users/alice").get();
  assert.deepEqual(initial.data, { name: "Alice", role: "member" });
  const watchedStates: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
  const unwatch = await client.at("/orgs/acme/users/alice").watch((ev) => watchedStates.push(ev));

  // Client goes offline; meanwhile server deletes /orgs/acme/users/alice (tombstone gen = 1)
  await client.simulateOffline();
  server.serverDelete("/orgs/acme/users/alice");

  // Offline client tries to patch with expected recordGeneration = 1
  await client.at("/orgs/acme/users/alice").patch(
    { name: "Alice Renamed Offline" },
    { recordGeneration: 1n },
  );
  assert.equal(client.at("/orgs/acme/users/alice").getSync().pendingWrites, true);

  // Reconnect: server rejects with RECORD_DELETED; overlay rolls back cleanly without resurrection
  const syncReport = await client.reconnect();
  assert.equal(syncReport.drain.rejected.length, 1);
  assert.equal(syncReport.drain.rejected[0].code, ErrorCode.RECORD_DELETED);
  assert.equal(rejections.length, 1);
  assert.equal(rejections[0].code, ErrorCode.RECORD_DELETED);
  assert.equal(client.getOutbox().pendingCount(), 0);

  const afterSync = client.at("/orgs/acme/users/alice").getSync();
  assert.equal(afterSync.data, ABSENT);
  assert.equal(afterSync.pendingWrites, false);
  assert.equal(server.records.get("/orgs/acme/users/alice")?.deleted, true);

  const finalWatched = watchedStates[watchedStates.length - 1];
  assert.equal(finalWatched.data, ABSENT);
  assert.equal(finalWatched.source, "server");

  await unwatch();
  await client.close();
});

test("database_epoch backup-restore change triggers clean snapshot reset", async () => {
  const server = new MockOfflineServerTransport();
  await server.executeMutate({
    clientId: "seed",
    mutationId: "seed-1",
    op: MutationOp.SET,
    path: "/orgs/acme/posts/p1",
    payload: { title: "Before Backup" },
  });
  await server.executeMutate({
    clientId: "seed",
    mutationId: "seed-2",
    op: MutationOp.SET,
    path: "/orgs/acme/posts/p2",
    payload: { title: "Will Be Rolled Back" },
  });

  const epochResets: bigint[] = [];
  const client = new OfflineZdbClient({
    clientId: "c-epoch",
    transport: server,
    online: true,
    onEpochReset: (ep) => epochResets.push(ep),
  });

  const watchedLists: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
  const unwatch = await client.at("/orgs/acme/posts").watchCollection((ev) => watchedLists.push(ev));
  assert.equal(client.at("/orgs/acme/posts").listSync().data.length, 2);

  await client.simulateOffline();

  // Server restores from older backup -> database_epoch bumps from 1 to 2, p2 is gone!
  server.simulateBackupRestore(2n, [
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/p1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { title: "Restored Snapshot" },
    },
  ]);

  const report = await client.reconnect();
  assert.equal(report.epochReset, true);
  assert.ok(epochResets.length >= 1);
  assert.equal(client.getCache().getDatabaseEpoch(), 2n);

  const listAfter = client.at("/orgs/acme/posts").listSync().data;
  assert.equal(listAfter.length, 1);
  assert.equal(listAfter[0].path, "/orgs/acme/posts/p1");
  assert.deepEqual(listAfter[0].payload, { title: "Restored Snapshot" });

  await unwatch();
  await client.close();
});

test("Browser cache eviction recovery for Memory, IndexedDB, and OPFS adapters", async () => {
  // 1. MemoryPersistenceAdapter eviction recovery preserving outbox
  const mem = new MemoryPersistenceAdapter();
  const server = new MockOfflineServerTransport();
  await server.executeMutate({
    clientId: "seed",
    mutationId: "s1",
    op: MutationOp.SET,
    path: "/orgs/acme/posts/p1",
    payload: { title: "Cached" },
  });

  const c1 = new OfflineZdbClient({ clientId: "ev1", transport: server, storage: mem, online: true });
  await c1.at("/orgs/acme/posts/p1").get();
  await c1.simulateOffline();
  await c1.at("/orgs/acme/posts/p2").set({ title: "Pending Write" });

  // Simulate Safari/Chrome evicting records while leaving manifest & outbox intact
  await mem.simulateEviction("drop_records");

  const evictedEvents: string[] = [];
  const c2 = new OfflineZdbClient({
    clientId: "ev1",
    transport: server,
    storage: mem,
    online: false,
    onStorageEviction: (r) => evictedEvents.push(r.reason ?? "evicted"),
  });
  const report = await c2.init();
  assert.equal(report.intact, false);
  assert.equal(report.resetPerformed, true);
  assert.equal(evictedEvents.length, 1);

  // Stale cached p1 is gone (recoverable miss), while pending outbox p2 is preserved!
  assert.equal(c2.at("/orgs/acme/posts/p1").getSync().data, ABSENT);
  assert.equal(c2.getOutbox().pendingCount(), 1);
  assert.deepEqual(c2.at("/orgs/acme/posts/p2").getSync().data, { title: "Pending Write" });
  await c2.close();

  // 2. IndexedDbStorageAdapter structural mock + eviction check
  let idbCursorCount = 0;
  const idbStores = new Map<string, Map<string, unknown>>();
  const mockIdbFactory = {
    open(_name: string) {
      const makeDb = () => {
        const db = {
          objectStoreNames: { contains: (n: string) => idbStores.has(n) },
          createObjectStore(n: string) {
            idbStores.set(n, new Map());
            return makeStore(n);
          },
          transaction(names: string | string[], _mode: "readonly" | "readwrite") {
            void names;
            const tx = {
              objectStore: (n: string) => makeStore(n, tx),
              oncomplete: null as ((ev: unknown) => void) | null,
              onerror: null as ((ev: unknown) => void) | null,
              onabort: null as ((ev: unknown) => void) | null,
              _pending: 0,
              _scheduled: false,
            };
            return tx;
          },
          close() {},
        };
        function makeStore(
          name: string,
          tx?: { oncomplete: ((ev: unknown) => void) | null; _pending: number; _scheduled: boolean },
        ) {
          const map = idbStores.get(name)!;
          const makeReq = <T>(fn: () => T) => {
            const r = {
              result: undefined as unknown as T,
              error: null,
              onsuccess: null as ((ev: unknown) => void) | null,
              onerror: null as ((ev: unknown) => void) | null,
            };
            if (tx) tx._pending++;
            queueMicrotask(() => {
              r.result = fn();
              r.onsuccess?.({});
              if (tx) {
                tx._pending--;
                if (tx._pending === 0 && !tx._scheduled) {
                  tx._scheduled = true;
                  queueMicrotask(() => {
                    if (tx._pending === 0) tx.oncomplete?.({});
                  });
                }
              }
            });
            return r;
          };
          return {
            get: (k: string) => makeReq(() => map.get(k)),
            put: (v: unknown, k?: string) => makeReq(() => { map.set(k!, v); return k; }),
            delete: (k: string) => makeReq(() => { map.delete(k); return undefined; }),
            clear: () => makeReq(() => { map.clear(); return undefined; }),
            openCursor: () => {
              idbCursorCount++;
              const iter = Array.from(map.entries());
              let idx = 0;
              const r = {
                result: null as { key: unknown; value: unknown; continue(): void } | null,
                error: null,
                onsuccess: null as ((ev: unknown) => void) | null,
                onerror: null as ((ev: unknown) => void) | null,
              };
              const step = () => {
                if (idx >= iter.length) {
                  r.result = null;
                } else {
                  const [k, v] = iter[idx++];
                  r.result = { key: k, value: v, continue: () => queueMicrotask(step) };
                }
                r.onsuccess?.({});
              };
              queueMicrotask(step);
              return r;
            },
          };
        }
        return db;
      };
      const req = {
        result: undefined as unknown as ReturnType<typeof makeDb>,
        error: null,
        onsuccess: null as ((ev: unknown) => void) | null,
        onerror: null as ((ev: unknown) => void) | null,
        onupgradeneeded: null as ((ev: unknown) => void) | null,
      };
      queueMicrotask(() => {
        req.result = makeDb();
        req.onupgradeneeded?.({});
        req.onsuccess?.({});
      });
      return req;
    },
  };

  const idb = new IndexedDbStorageAdapter("test_idb", mockIdbFactory);
  await idb.set("records", "/orgs/acme/posts/p1", new Uint8Array([1, 2, 3]));
  assert.equal((await idb.checkIntegrityOrReset()).intact, true);
  // Evict coverage/record directly in underlying IDB store
  idbStores.get("records")!.clear();
  const idbEvict = await idb.checkIntegrityOrReset();
  assert.equal(idbEvict.intact, false);
  assert.equal(idbEvict.resetPerformed, true);
  await idb.close();

  // 3. OpfsStorageAdapter structural mock + eviction check
  type MockFile = { data: Uint8Array };
  type MockDir = Map<string, MockFile | MockDir>;
  const rootOpfs: MockDir = new Map();
  let interruptClose = false;
  let interruptRemove = false;
  let opfsRecordScans = 0;
  function wrapDir(name: string, dir: MockDir) {
    return {
      kind: "directory" as const,
      name,
      async getDirectoryHandle(subName: string, opts?: { create?: boolean }) {
        let child = dir.get(subName);
        if (!child) {
          if (!opts?.create) throw Object.assign(new Error("NotFound"), { name: "NotFoundError" });
          child = new Map();
          dir.set(subName, child);
        }
        return wrapDir(subName, child as MockDir);
      },
      async getFileHandle(fileName: string, opts?: { create?: boolean }) {
        let file = dir.get(fileName) as MockFile | undefined;
        if (!file) {
          if (!opts?.create) throw Object.assign(new Error("NotFound"), { name: "NotFoundError" });
          file = { data: new Uint8Array(0) };
          dir.set(fileName, file);
        }
        return {
          kind: "file" as const,
          name: fileName,
          async getFile() {
            return { arrayBuffer: async () => file!.data.slice().buffer };
          },
          async createWritable() {
            let buffered: Uint8Array = new Uint8Array();
            return {
              async write(d: Uint8Array) { buffered = d.slice(); },
              async close() {
                if (interruptClose) {
                  interruptClose = false;
                  throw new Error("interrupted close");
                }
                file!.data = buffered;
              },
            };
          },
        };
      },
      async removeEntry(entryName: string) {
        if (interruptRemove && entryName === "queryCoverage") throw new Error("interrupted clear");
        dir.delete(entryName);
      },
      async *entries() {
        if (name === "records") opfsRecordScans++;
        for (const [k, v] of dir.entries()) {
          if (v instanceof Map) {
            yield [k, wrapDir(k, v)] as [string, ReturnType<typeof wrapDir>];
          } else {
            yield [
              k,
              {
                kind: "file" as const,
                name: k,
                async getFile() {
                  return { arrayBuffer: async () => v.data.slice().buffer };
                },
                async createWritable() {
                  return {
                    async write(d: Uint8Array) { v.data = d.slice(); },
                    async close() {},
                  };
                },
              },
            ] as [string, { kind: "file"; name: string; getFile: () => Promise<{ arrayBuffer: () => Promise<ArrayBuffer> }>; createWritable: () => Promise<{ write: (d: Uint8Array) => Promise<void>; close: () => Promise<void> }> }];
          }
        }
      },
    };
  }

  const opfs = new OpfsStorageAdapter("test_opfs", async () => wrapDir("root", rootOpfs));
  await opfs.set("records", "/orgs/acme/posts/p1", new Uint8Array([4, 5, 6]));
  assert.equal((await opfs.checkIntegrityOrReset()).intact, true);
  // Evict records folder directly
  const baseDir = rootOpfs.get("test_opfs") as MockDir;
  (baseDir.get("records") as MockDir).clear();
  const opfsEvict = await opfs.checkIntegrityOrReset();
  assert.equal(opfsEvict.intact, false);
  assert.equal(opfsEvict.resetPerformed, true);
  await opfs.applyCacheUpdates([
    { namespace: "records", key: "one", value: Uint8Array.of(1) },
    { namespace: "queryCoverage", key: "gone", value: null },
  ]);
  assert.equal((await opfs.checkIntegrityOrReset()).intact, true);
  await opfs.close();
  const openStorage = () => new OpfsStorageAdapter("opfs_refresh", async () => wrapDir("root", rootOpfs));
  const original = openStorage();
  const initial = new NormalizedRecordCache(original);
  await initial.load();
  const row: RecordEnvelope = {
    path: "/notes/a", partitionId: "notes", generation: 1n, revision: 4n, deleted: false, payload: { text: "before" },
  };
  await initial.putRecord(row);
  await initial.updatePartitionCursor("notes", 4n, 1n, 1n);
  const updated = new Map([[row.path, { ...row, revision: 6n }]]);
  const seed = initial.preparePartitionRefresh("notes", initial.getAuthGeneration());
  interruptClose = true;
  await assert.rejects(seed.publish(updated, [], 1n), /interrupted close/);
  assert.equal((await original.get("meta", "cache_refresh_v1"))?.byteLength, 0);

  // A crash after creating the file but before committing a single
  // byte leaves the old view intact and permits a normal retry.
  const after = openStorage();
  const recovered = new NormalizedRecordCache(after);
  assert.equal((await recovered.load()).evicted, false);
  assert.equal(await after.get("meta", "cache_refresh_v1"), null);
  assert.equal(recovered.getRecord(row.path)?.revision, 4n);
  const retry = recovered.preparePartitionRefresh("notes", recovered.getAuthGeneration());
  assert.equal(await retry.publish(updated, [], 1n), true);
  assert.equal(recovered.getRecord(row.path)?.revision, 6n);

  // Nonempty invalid bytes could describe an unfinished publication.
  // Do not clear the marker or serve an unverified view.
  await after.set("meta", "cache_refresh_v1", Uint8Array.of(123));
  await assert.rejects(recovered.load());
  assert.equal(recovered.getRecord(row.path), undefined);
  assert.deepEqual(await after.get("meta", "cache_refresh_v1"), Uint8Array.of(123));

  const legacyOwner = {
    endpoint: "https://example.org", database: "test", issuer: "example",
    audience: "test", subject: "alice", tenantId: "tenant",
  };
  await after.set("meta", "cache_meta_v1", encodeJsonBytes({ identity: legacyOwner }));
  await after.set("outbox", "edit", Uint8Array.of(8, 13));
  await after.set("meta", "quarantine", Uint8Array.of(21));
  interruptRemove = true;
  await assert.rejects(discardInterruptedRefresh(after), /interrupted clear/);
  interruptRemove = false;
  const failed = openStorage();
  await assert.rejects(new NormalizedRecordCache(failed).load());
  assert.ok(await failed.get("meta", "cache_refresh_v1"));
  assert.equal(await discardInterruptedRefresh(failed), true);
  assert.equal(await discardInterruptedRefresh(failed), false);
  assert.equal(await failed.get("meta", "cache_meta_v1"), null);
  assert.deepEqual(await readPersistedIdentity(failed, true), legacyOwner);
  assert.deepEqual(await failed.get("outbox", "edit"), Uint8Array.of(8, 13));
  assert.deepEqual(await failed.get("meta", "quarantine"), Uint8Array.of(21));
  assert.deepEqual(await failed.entries("records"), []);
  assert.deepEqual(await failed.entries("queryCoverage"), []);
  assert.equal((await new NormalizedRecordCache(failed).load()).evicted, false);
  await failed.close();

  const originalIdb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const hybrid = (() => {
    try {
      Object.defineProperty(globalThis, "indexedDB", { configurable: true, value: mockIdbFactory });
      Object.defineProperty(globalThis, "navigator", {
        configurable: true, value: { storage: { getDirectory: async () => wrapDir("root", rootOpfs) } },
      });
      return new HybridWebStorageAdapter("hybrid");
    } finally {
      for (const [name, descriptor] of [["indexedDB", originalIdb], ["navigator", originalNavigator]] as const) {
        if (descriptor) Object.defineProperty(globalThis, name, descriptor);
        else Reflect.deleteProperty(globalThis, name);
      }
    }
  })();
  for (const write of [
    () => hybrid.set("records", "/a", Uint8Array.of(3)),
    () => hybrid.set("queryCoverage", "q", Uint8Array.of(1)),
    () => hybrid.applyCacheUpdates([
      { namespace: "records", key: "/b", value: Uint8Array.of(5) },
      { namespace: "queryCoverage", key: "p", value: Uint8Array.of(8) },
    ]),
    () => hybrid.delete("records", "/b"),
    () => hybrid.clearNamespace("queryCoverage"),
  ]) {
    opfsRecordScans = idbCursorCount = 0;
    await write();
    assert.equal(opfsRecordScans, 1);
    assert.equal(idbCursorCount, 1);
    assert.equal((await hybrid.checkIntegrityOrReset()).intact, true);
  }
  assert.deepEqual(await hybrid.get("records", "/a"), Uint8Array.of(3));
  await hybrid.close();

  const broken = new OpfsStorageAdapter("broken", async () => { throw new Error("storage unavailable"); });
  await assert.rejects(broken.get("meta", "cache_refresh_v1"), /storage unavailable/);
  await assert.rejects(broken.delete("meta", "cache_refresh_v1"), /storage unavailable/);
  await broken.close();
});

test("Transferable ArrayBuffer Web Worker roundtrip over MessageChannel", async () => {
  const channel = new MessageChannel();
  attachWasmWorkerPort(channel.port2 as unknown as WorkerPortLike);

  const workerPort = channel.port1 as unknown as TransferableWorkerLike;
  const workerClient = new WasmWorkerClient({ worker: workerPort });

  assert.equal(workerClient.isUsingWorker(), true);
  assert.equal(await workerClient.version(), 1);

  // Verify Transferable ArrayBuffer detachment on dispatchCommand
  const { response, transferred } = await workerClient.dispatchCommand(1, new Uint8Array(0));
  assert.equal(transferred, true);
  assert.equal(new DataView(response.buffer, response.byteOffset, 4).getUint32(0, true), 1);

  assert.equal(await workerClient.valueCompare(9007199254740993n, 9007199254740992.0), 1);
  const bRes = await workerClient.bucketFnv1a("foobar", 16);
  assert.equal(bRes.hash, 0x85944171f73967e8n);

  const recOut = await workerClient.reconcileOverlay(
    [
      {
        partitionId: "acme",
        path: "/orgs/acme/posts/p1",
        revision: 1n,
        generation: 1n,
        deleted: false,
        payload: { count: 10n },
      },
    ],
    [
      {
        clientId: "w1",
        mutationId: "wm1",
        baseRevision: 1n,
        recordGeneration: 1n,
        op: MutationOp.INCREMENT,
        path: "/orgs/acme/posts/p1/count",
        payload: 7n,
      },
    ],
  );
  assert.deepEqual(recOut.opStatuses, [ErrorCode.OK]);
  assert.equal((recOut.records[0].payload as Record<string, ZdbValue>).count, 17n);

  await workerClient.close();
  channel.port1.close();
  channel.port2.close();
});

test("E2E live hemefox WebSocket + batch include ref resolution + offline reconnect", async () => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const serverBin = process.env.HEMEFOX_SERVER_BIN ?? path.resolve(here, "../../../build/bin/hemefox");
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-e2e-srv-"));

  const child = spawn(
    serverBin,
    [
      "--mode=single-node",
      "--listen=127.0.0.1:0",
      `--data-dir=${dataDir}`,
      "--allow-anonymous-dev",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  try {
    const port = await new Promise<number>((resolve, reject) => {
      let stderrText = "";
      const timer = setTimeout(() => reject(new Error(`Server startup timeout: ${stderrText}`)), 10_000);
      child.stderr.on("data", (chunk: Buffer) => {
        stderrText += chunk.toString("utf8");
        const m = stderrText.match(/(?:bound port |"port":)(\d+)/);
        if (m) {
          clearTimeout(timer);
          resolve(Number(m[1]));
        }
      });
      child.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`hemefox exited early (${code}): ${stderrText}`));
      });
    });

    const wsUrl = `ws://127.0.0.1:${port}/ws`;

    // Seed author and posts via raw ZdbClient & register composite index
    const admin = new ZdbClient({ url: wsUrl, clientId: "admin-1" });
    await admin.connect();
    await admin.registerIndex({
      id: 1,
      name: "posts_status_score",
      collectionPattern: "/orgs/$orgId/posts/$postId",
      kind: IndexKind.COMPOSITE,
      state: IndexState.READY,
      fields: [
        { name: "status", direction: "asc" },
        { name: "score", direction: "desc" },
      ],
    });
    await admin.at("/orgs/acme/users/u1").set({ name: "Alice", tier: "pro" });
    await admin.at("/orgs/acme/posts/p1").set({
      title: "Alpha",
      status: "open",
      score: 10n,
      author: zdbRef("/orgs/acme/users/u1"),
    });
    await admin.at("/orgs/acme/posts/p2").set({
      title: "Beta",
      status: "open",
      score: 25n,
      author: zdbRef("/orgs/acme/users/u1"),
    });
    await admin.close();

    // Connect OfflineZdbClient over live WebSocket
    const offline = new OfflineZdbClient({
      url: wsUrl,
      clientId: "offline-e2e",
      online: true,
    });
    await offline.connect();

    // Online query with batch include("author")
    const onlineQ = await offline
      .at("/orgs/acme/posts")
      .where("status", "==", "open")
      .orderBy("score", "desc")
      .limit(10)
      .include("author")
      .get();

    assert.equal(onlineQ.source, "server");
    assert.equal(onlineQ.pendingWrites, false);
    const onlineItems = onlineQ.data as RecordEnvelope[];
    assert.equal(onlineItems.length, 2);
    assert.equal(onlineItems[0].path, "/orgs/acme/posts/p2");
    assert.equal(onlineItems[1].path, "/orgs/acme/posts/p1");
    assert.equal(onlineQ.includedRefs?.length, 1);
    assert.equal(onlineQ.includedRefs?.[0].path, "/orgs/acme/users/u1");
    assert.equal(onlineQ.includedRefs?.[0].status, RefStatus.OK);
    assert.deepEqual(onlineQ.includedRefs?.[0].record?.payload, { name: "Alice", tier: "pro" });

    // Go offline and verify cached query + batch include ref resolution + optimistic write
    await offline.simulateOffline();

    await offline.at("/orgs/acme/posts/p3").set({
      title: "Offline Gamma",
      status: "open",
      score: 50n,
      author: zdbRef("/orgs/acme/users/u1"),
    });

    const cachedQ = await offline
      .at("/orgs/acme/posts")
      .where("status", "==", "open")
      .orderBy("score", "desc")
      .limit(10)
      .include("author")
      .get();

    assert.equal(cachedQ.source, "cache");
    assert.equal(cachedQ.pendingWrites, true);
    const cachedItems = cachedQ.data as RecordEnvelope[];
    assert.equal(cachedItems.length, 3);
    assert.equal(cachedItems[0].path, "/orgs/acme/posts/p3");
    assert.equal(cachedQ.includedRefs?.length, 1);
    assert.equal(cachedQ.includedRefs?.[0].status, RefStatus.OK);
    assert.deepEqual(cachedQ.includedRefs?.[0].record?.payload, { name: "Alice", tier: "pro" });

    // Reconnect and flush p3 to live hemefox
    const syncReport = await offline.reconnect();
    assert.equal(syncReport.drain.acked.length, 1);
    assert.equal(offline.getOutbox().pendingCount(), 0);
    await offline.close();

    // Verify with a fresh online ZdbClient that p3 is durably committed on hemefox
    const verifier = new ZdbClient({ url: wsUrl, clientId: "verifier" });
    await verifier.connect();
    const serverP3 = await verifier.at("/orgs/acme/posts/p3").get();
    assert.equal(serverP3.source, "server");
    assert.equal((serverP3.data as Record<string, ZdbValue>).title, "Offline Gamma");
    await verifier.close();
  } finally {
    child.kill("SIGKILL");
    await new Promise<void>((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) {
        resolve();
        return;
      }
      child.once("exit", () => resolve());
    });
    await fs.rm(dataDir, { recursive: true, force: true });
  }
});

test("Lost-ACK INCREMENT against real ZdbEmbeddedClient never double-applies", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-lost-ack-"));
  const embedded = ZdbEmbeddedClient.open(tmpDir, { allowAnonymous: true, clientId: "emb-1" });
  try {
    await embedded.at("/orgs/acme/posts/p1").set({ likes: 10n });

    let dropNextAck = false;
    const lostAckTransport: OfflineTransport = {
      defaultClientId: "lost-ack-client",
      nextMutationId: () => embedded.nextMutationId(),
      executeQuery: (req) => embedded.executeQuery(req),
      executeExplain: (req) => embedded.executeExplain(req),
      executeTx: (tx) => embedded.executeTx(tx),
      pullChanges: (pid, afterRev, epoch, ordinal) => embedded.pullChanges(pid, afterRev, epoch, ordinal),
      async executeMutate(env) {
        const receipt = await embedded.executeMutate(env);
        if (dropNextAck) {
          dropNextAck = false;
          throw new Error("ECONNRESET: socket closed before ACK delivered");
        }
        return receipt;
      },
    };

    const client = new OfflineZdbClient({
      clientId: "lost-ack-client",
      transport: lostAckTransport,
      online: true,
    });

    // Seed client cache at rev 1 (likes = 10)
    const initial = await client.at("/orgs/acme/posts/p1").get();
    assert.equal((initial.data as Record<string, ZdbValue>).likes, 10);

    // Client sends INCREMENT(+5n): server commits rev 2 (likes = 15), but ACK is lost!
    dropNextAck = true;
    await client.at("/orgs/acme/posts/p1/likes").increment(5n);
    assert.equal(client.getOutbox().pendingCount(), 1);
    assert.equal((client.at("/orgs/acme/posts/p1").getSync().data as Record<string, ZdbValue>).likes, 15);

    // Suppose client also happens to read rev 2 (likes = 15) from server before reconnect drains outbox
    await client.executeQuery({ path: "/orgs/acme/posts/p1", exactGet: true });
    assert.equal(client.getCache().getRecord("/orgs/acme/posts/p1")?.revision, 2n);

    // Reconnect drains the pending INCREMENT idempotently -> server returns rev 2 receipt;
    // confirmed cache and mirror MUST remain 15 (never 20!)
    const report = await client.reconnect();
    assert.equal(report.drain.acked.length, 1);
    assert.equal(client.getOutbox().pendingCount(), 0);

    const afterReconnect = client.at("/orgs/acme/posts/p1").getSync();
    assert.equal(afterReconnect.pendingWrites, false);
    assert.equal((afterReconnect.data as Record<string, ZdbValue>).likes, 15);

    const serverDirect = embedded.getDirect("/orgs/acme/posts/p1") as Record<string, ZdbValue>;
    assert.equal(serverDirect.likes, 15);

    // Also verify case where cache was still at rev 1 before reconnect()
    dropNextAck = true;
    await client.at("/orgs/acme/posts/p1/likes").increment(3n);
    assert.equal(client.getOutbox().pendingCount(), 1);
    await client.reconnect();
    assert.equal((client.at("/orgs/acme/posts/p1").getSync().data as Record<string, ZdbValue>).likes, 18);
    assert.equal((embedded.getDirect("/orgs/acme/posts/p1") as Record<string, ZdbValue>).likes, 18);

    await client.close();
  } finally {
    embedded.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("Multi-partition database_epoch rollback & Step 2 flush retention", async () => {
  class MultiPartServerTransport extends MockOfflineServerTransport {
    private partitionFromPath(p: string): string {
      const segs = p.split("/").filter(Boolean);
      return segs[1] ?? "acme";
    }

    override async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
      const res = await super.executeMutate(env);
      const pid = this.partitionFromPath(env.path);
      const rec = this.records.get(env.path);
      if (rec) {
        this.records.set(env.path, { ...rec, partitionId: pid });
      }
      const lastEv = this.changeLog[this.changeLog.length - 1];
      if (lastEv && lastEv.recordPath === env.path) {
        this.changeLog[this.changeLog.length - 1] = { ...lastEv, partitionId: pid };
      }
      return res;
    }

    override async pullChanges(
      partitionId: string,
      afterRevision: bigint | number,
      expectedEpoch?: bigint | number,
    ): Promise<SyncPullResp> {
      if (expectedEpoch !== undefined && BigInt(expectedEpoch) !== this.databaseEpoch) {
        throw new ZdbError(ErrorCode.FORCE_RESYNC, "database_epoch changed");
      }
      const after = BigInt(afterRevision);
      const events = this.changeLog.filter(
        (e) => e.partitionId === partitionId && e.revision > after,
      );
      return {
        databaseEpoch: this.databaseEpoch,
        currentRevision: this.revision,
        gcFloorRevision: 0n,
        securityVersion: this.securityVersion,
        events,
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    }
  }

  const server = new MultiPartServerTransport();
  await server.executeMutate({
    clientId: "seed",
    mutationId: "s-a1",
    op: MutationOp.SET,
    path: "/orgs/orgA/posts/a1",
    payload: { title: "OrgA v1" },
  });
  await server.executeMutate({
    clientId: "seed",
    mutationId: "s-b1",
    op: MutationOp.SET,
    path: "/orgs/orgB/posts/b1",
    payload: { title: "OrgB v1" },
  });

  const client = new OfflineZdbClient({
    clientId: "multi-part-c",
    transport: server,
    online: true,
    boundaries: [{ pattern: "/orgs/$orgId/posts/$postId", partitionSource: "orgId" }],
  });

  // Watch BOTH partitions so both are tracked at epoch 1
  const unwatchA = await client.at("/orgs/orgA/posts").watchCollection(() => {});
  const unwatchB = await client.at("/orgs/orgB/posts").watchCollection(() => {});
  assert.equal(client.at("/orgs/orgA/posts").listSync().data.length, 1);
  assert.equal(client.at("/orgs/orgB/posts").listSync().data.length, 1);

  // Go offline and stage a write in orgB (no watch on /orgs/orgB/posts/b_flushed directly,
  // and also check an unwatched path /orgs/orgC/posts/c_flushed!)
  await client.simulateOffline();
  await client.at("/orgs/orgB/posts/b_flushed").set({ title: "Flushed In Step 2" });
  await client.at("/orgs/orgC/posts/c_flushed").set({ title: "Unwatched Flushed In Step 2" });

  // Server restores backup -> epoch bumps 1 -> 2 across all partitions
  server.simulateBackupRestore(2n, [
    {
      partitionId: "orgA",
      path: "/orgs/orgA/posts/a1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { title: "OrgA Restored Epoch 2" },
    },
    {
      partitionId: "orgB",
      path: "/orgs/orgB/posts/b1",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { title: "OrgB Restored Epoch 2" },
    },
  ]);

  // Reconnect: Step 2 flushes b_flushed & c_flushed into epoch 2;
  // Step 4 detects epoch change on orgA and MUST reset + pull ALL partitions (orgA, orgB, orgC)
  // AND retain Step 2 flushed writes!
  const report = await client.reconnect();
  assert.equal(report.epochReset, true);
  assert.equal(report.newDatabaseEpoch, 2n);
  assert.ok(report.pulledPartitions.includes("orgA"));
  assert.ok(report.pulledPartitions.includes("orgB"));
  assert.ok(report.pulledPartitions.includes("orgC"));

  const orgAList = client.at("/orgs/orgA/posts").listSync().data;
  const orgBList = client.at("/orgs/orgB/posts").listSync().data;
  assert.equal(orgAList.length, 1);
  assert.deepEqual(orgAList[0].payload, { title: "OrgA Restored Epoch 2" });
  assert.equal(orgBList.length, 2);
  assert.deepEqual(
    orgBList.find((r) => r.path === "/orgs/orgB/posts/b_flushed")?.payload,
    { title: "Flushed In Step 2" },
  );
  assert.deepEqual(client.at("/orgs/orgC/posts/c_flushed").getSync().data, {
    title: "Unwatched Flushed In Step 2",
  });

  await unwatchA();
  await unwatchB();
  await client.close();
});

test("Corrupt cache JSON bytes self-heal on init() while preserving outbox", async () => {
  const storage = new MemoryPersistenceAdapter();
  const server = new MockOfflineServerTransport();
  await server.executeMutate({
    clientId: "seed",
    mutationId: "s1",
    op: MutationOp.SET,
    path: "/orgs/acme/posts/p1",
    payload: { title: "Valid Before Corruption" },
  });

  const c1 = new OfflineZdbClient({ clientId: "corrupt-1", transport: server, storage, online: true });
  await c1.at("/orgs/acme/posts/p1").get();
  await c1.simulateOffline();
  await c1.at("/orgs/acme/posts/p2").set({ title: "Must Survive Corrupt Cache" });
  await c1.close();

  // Case A: Corrupt JSON bytes in "records" while integrity manifest matches keys
  await storage.set("records", "/orgs/acme/posts/p1", new TextEncoder().encode("{corrupt json!!!"));

  const evictionReports: string[] = [];
  const c2 = new OfflineZdbClient({
    clientId: "corrupt-1",
    transport: server,
    storage,
    online: false,
    onStorageEviction: (r) => evictionReports.push(r.reason ?? ""),
  });
  const reportA = await c2.init();
  assert.equal(reportA.intact, false);
  assert.equal(reportA.resetPerformed, true);
  assert.ok(evictionReports[0].includes("corrupt_cache_data"));
  assert.equal(c2.at("/orgs/acme/posts/p1").getSync().data, ABSENT);
  assert.equal(c2.getOutbox().pendingCount(), 1);
  assert.deepEqual(c2.at("/orgs/acme/posts/p2").getSync().data, {
    title: "Must Survive Corrupt Cache",
  });
  await c2.close();

  // Case B: Corrupt JSON bytes in "meta" cache_meta_v1
  await storage.set("meta", "cache_meta_v1", new TextEncoder().encode("not-valid-json"));
  const c3 = new OfflineZdbClient({
    clientId: "corrupt-1",
    transport: server,
    storage,
    online: false,
  });
  const reportB = await c3.init();
  assert.equal(reportB.intact, false);
  assert.equal(reportB.resetPerformed, true);
  assert.equal(c3.getOutbox().pendingCount(), 1);
  await c3.close();
});

test("reconnect() Step 5 applies wasmBridge.reconcileOverlay output to mirror", async () => {
  const channel = new MessageChannel();
  attachWasmWorkerPort(channel.port2 as unknown as WorkerPortLike);
  const wasmClient = new WasmWorkerClient({
    worker: channel.port1 as unknown as TransferableWorkerLike,
  });

  // Spy/wrap wasmClient.reconcileOverlay to verify its output is consumed by ReactiveMirror
  let wasmCallCount = 0;
  const origReconcile = wasmClient.reconcileOverlay.bind(wasmClient);
  wasmClient.reconcileOverlay = async (records, outbox, rules) => {
    wasmCallCount += 1;
    const res = await origReconcile(records, outbox, rules);
    // Tag payload via WASM path so we can prove mirror holds WASM-produced state (not JS mirror.reconcile)
    return {
      opStatuses: res.opStatuses,
      records: res.records.map((r) =>
        r.path === "/orgs/acme/posts/p_wasm"
          ? { ...r, payload: { ...(r.payload as Record<string, ZdbValue>), reconciledByWasm: true } }
          : r,
      ),
    };
  };

  const server = new MockOfflineServerTransport();
  const client = new OfflineZdbClient({
    clientId: "wasm-step5",
    transport: server,
    wasmBridge: wasmClient,
    online: false,
  });
  await client.init();

  await client.at("/orgs/acme/posts/p_wasm").set({ title: "Pending WASM" });

  // Force transient failure during drain so p_wasm remains in outbox for Step 5
  server.failFirstMutateTransient = true;
  const report = await client.reconnect();
  assert.equal(report.drain.haltedOnTransientError, true);
  assert.equal(wasmCallCount, 1);

  const mirrorRec = client.getMirror().getRecordSync("/orgs/acme/posts/p_wasm");
  assert.ok(mirrorRec);
  assert.equal((mirrorRec.payload as Record<string, ZdbValue>).reconciledByWasm, true);
  assert.equal(client.at("/orgs/acme/posts/p_wasm").getSync().pendingWrites, true);

  await client.close();
  await wasmClient.close();
  channel.port1.close();
  channel.port2.close();
});

test("Persistence & restart hygiene: unique mutationId, N-API restart, auto-boundary, JSON tag safety, IDB oncomplete & CLI exit code", async () => {
  // 1. Offline restart with identical clientId + same storage MUST preserve BOTH writes
  const sharedStorage = new MemoryPersistenceAdapter();
  const c1 = new OfflineZdbClient({ clientId: "fixed-device", storage: sharedStorage, online: false });
  await c1.init();
  await c1.at("/orgs/a").set({ name: "First" });
  assert.equal(c1.getOutbox().pendingCount(), 1);
  await c1.close();

  const c2 = new OfflineZdbClient({ clientId: "fixed-device", storage: sharedStorage, online: false });
  await c2.init();
  await c2.at("/orgs/b").set({ name: "Second" });
  assert.equal(c2.getOutbox().pendingCount(), 2);

  // 2. Outbox collision with different payload throws; identical retry is idempotent
  const existing = c2.getOutbox().getPending()[0];
  const retrySame = await c2.getOutbox().enqueue({
    clientId: existing.clientId,
    mutationId: existing.mutationId,
    baseRevision: existing.baseRevision,
    recordGeneration: existing.recordGeneration,
    op: existing.op,
    path: existing.path,
    payload: existing.payload,
  });
  assert.equal(retrySame.mutationId, existing.mutationId);
  await assert.rejects(
    () =>
      c2.getOutbox().enqueue({
        clientId: existing.clientId,
        mutationId: existing.mutationId,
        baseRevision: 0n,
        recordGeneration: null,
        op: MutationOp.SET,
        path: "/orgs/different",
        payload: { name: "Collision" },
      }),
    /collision/i,
  );

  // 3. Offline auto_boundary parity: schemaless `/books/1` succeeds locally (never INVALID_PATH 19)
  const bookReceipt = await c2.at("/books/1").set({ title: "Dune" });
  assert.equal(bookReceipt.status, ErrorCode.OK);
  const bookDoc = await c2.at("/books/1").get();
  assert.equal((bookDoc.data as Record<string, unknown>).title, "Dune");
  await c2.close();

  // 4. N-API embedded restart with default or fixed clientId never drops second write via receipt dedup
  const napiDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-napi-restart-"));
  try {
    const e1 = ZdbEmbeddedClient.open(napiDir, { clientId: "fixed-napi" });
    await e1.at("/orgs/acme/posts/p1").set({ v: "session-1" });
    e1.close();

    const e2 = ZdbEmbeddedClient.open(napiDir, { clientId: "fixed-napi" });
    await e2.at("/orgs/acme/posts/p1").set({ v: "session-2" });
    const got = await e2.at("/orgs/acme/posts/p1").get();
    assert.equal((got.data as Record<string, unknown>).v, "session-2");
    e2.close();
  } finally {
    await fs.rm(napiDir, { recursive: true, force: true });
  }

  // 5. __zdbJson tag injection in user data roundtrips safely
  const hostile = { __zdbJson: "bigint", v: "not-a-bigint-at-all", nested: { __zdbJson: "ref", path: 123 } };
  const decoded = decodeJsonBytes<Record<string, unknown>>(encodeJsonBytes(hostile));
  assert.deepEqual(decoded, hostile);

  // 6. IndexedDbStorageAdapter waits for tx.oncomplete and rejects on tx.onabort
  const idbStores = new Map<string, Map<string, unknown>>();
  let abortWrites = false;
  let onCompleteFired = false;
  const factory = {
    open(_name: string) {
      const makeDb = () => {
        const db = {
          objectStoreNames: { contains: (n: string) => idbStores.has(n) },
          createObjectStore(n: string) {
            idbStores.set(n, new Map());
            return makeStore(n);
          },
          transaction(_names: string | string[], mode: "readonly" | "readwrite") {
            const tx = {
              objectStore: (n: string) => makeStore(n, tx, mode),
              oncomplete: null as ((ev: unknown) => void) | null,
              onerror: null as ((ev: unknown) => void) | null,
              onabort: null as ((ev: unknown) => void) | null,
            };
            return tx;
          },
          close() {},
        };
        function makeStore(
          name: string,
          tx?: { oncomplete: ((ev: unknown) => void) | null; onabort: ((ev: unknown) => void) | null },
          mode?: "readonly" | "readwrite",
        ) {
          const map = idbStores.get(name)!;
          const makeReq = <T>(fn: () => T) => {
            const r = {
              result: undefined as unknown as T,
              error: null,
              onsuccess: null as ((ev: unknown) => void) | null,
              onerror: null as ((ev: unknown) => void) | null,
            };
            queueMicrotask(() => {
              r.result = fn();
              r.onsuccess?.({});
              if (tx && mode === "readwrite") {
                setTimeout(() => {
                  if (abortWrites) {
                    tx.onabort?.({});
                  } else {
                    onCompleteFired = true;
                    tx.oncomplete?.({});
                  }
                }, 5);
              }
            });
            return r;
          };
          return {
            get: (k: string) => makeReq(() => map.get(k)),
            put: (v: unknown, k?: string) => makeReq(() => { map.set(k!, v); return k; }),
            delete: (k: string) => makeReq(() => { map.delete(k); return undefined; }),
            clear: () => makeReq(() => { map.clear(); return undefined; }),
            openCursor: () => {
              const r = {
                result: null as { key: unknown; value: unknown; continue(): void } | null,
                error: null,
                onsuccess: null as ((ev: unknown) => void) | null,
                onerror: null as ((ev: unknown) => void) | null,
              };
              queueMicrotask(() => r.onsuccess?.({}));
              return r;
            },
          };
        }
        return db;
      };
      const req = {
        result: undefined as unknown as ReturnType<typeof makeDb>,
        error: null,
        onsuccess: null as ((ev: unknown) => void) | null,
        onerror: null as ((ev: unknown) => void) | null,
        onupgradeneeded: null as ((ev: unknown) => void) | null,
      };
      queueMicrotask(() => {
        req.result = makeDb();
        req.onupgradeneeded?.({});
        req.onsuccess?.({});
      });
      return req;
    },
  };
  const idb = IndexedDbStorageAdapter.forUser("alice", "zdb_test_tx", factory);
  await idb.set("outbox", "k1", new Uint8Array([9]));
  assert.equal(onCompleteFired, true);
  abortWrites = true;
  await assert.rejects(() => idb.set("outbox", "k2", new Uint8Array([8])), /aborted/i);

  // 7. CLI `zdb.mjs apply` exits non-zero on server ErrorResp (e.g. PERMISSION_DENIED code 13)
  const cliDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-cli-err-"));
  const zdbJsonPath = path.join(cliDir, "zdb.json");
  await fs.writeFile(
    zdbJsonPath,
    JSON.stringify({
      indexes: [
        {
          id: 1,
          name: "idx_perm",
          collection_pattern: "/orgs/$orgId/posts/$postId",
          kind: "scalar",
          state: "ready",
          fields: [{ name: "status", direction: "asc" }],
        },
      ],
    }),
  );
  const srv = http.createServer((_req, res) => {
    // Wire ErrorResp frame: magic 0x5A44, ver 1, msgType 255, reqId 100, payload=[code=13 (u16 LE), msgLen=6, "denied"]
    const msg = Buffer.from("denied");
    const payload = Buffer.alloc(2 + 4 + msg.length);
    payload.writeUInt16LE(13, 0);
    payload.writeUInt32LE(msg.length, 2);
    msg.copy(payload, 6);
    const hdr = Buffer.alloc(16);
    hdr.writeUInt16LE(0x5A44, 0);
    hdr.writeUInt8(1, 2);
    hdr.writeUInt8(255, 3);
    hdr.writeUInt32LE(100, 8);
    hdr.writeUInt32LE(payload.length, 12);
    res.writeHead(200, { "Content-Type": "application/octet-stream" });
    res.end(Buffer.concat([hdr, payload]));
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address() as { port: number };
  try {
    const cliPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../cli/zdb.mjs");
    const exitCode = await new Promise<number>((resolve) => {
      const child = spawn(process.execPath, [cliPath, "apply", "-f", zdbJsonPath, "--url", `http://127.0.0.1:${addr.port}`]);
      child.on("close", (code) => resolve(code ?? 1));
    });
    assert.notEqual(exitCode, 0, "CLI must exit non-zero on PERMISSION_DENIED ErrorResp");
  } finally {
    srv.close();
    await fs.rm(cliDir, { recursive: true, force: true });
  }
});

test("OfflineZdbClient.collection() and .doc() support offline+online .watch(), honest ResultEnvelopes, and 0ms sync reads", async () => {
  type Note = { title: string; score: number };
  const transport = new MockOfflineServerTransport();
  const storage = new MemoryPersistenceAdapter();
  const client = new OfflineZdbClient({
    transport,
    storage,
    online: true,
    identity: { tenantId: "acme", subject: "alice" },
  });
  await client.init();

  const colEvents: ResultEnvelope<RecordEnvelope<Note>[]>[] = [];
  const docEvents: ResultEnvelope<Note | typeof ABSENT>[] = [];

  // 1. Both collection.watch() and collection.doc(id).watch() must work seamlessly on OfflineZdbClient!
  const unsubCol = await client
    .collection<Note>("/orgs/acme/posts")
    .orderBy("score", "asc")
    .watch((env) => {
      colEvents.push(env);
    });
  const n1Ref = client.collection<Note>("/orgs/acme/posts").doc("n1");
  const unsubDoc = await n1Ref.watch((env) => {
    docEvents.push(env);
  });

  // Online write via doc ref
  await n1Ref.set({ title: "First", score: 10 });
  const gotOnline = await client.doc<Note>("/orgs/acme/posts/n1").get();
  assert.notEqual(gotOnline, ABSENT);
  if (gotOnline !== ABSENT) {
    assert.equal(gotOnline.title, "First");
    assert.equal(gotOnline.score, 10);
  }
  assert.ok(colEvents.some((e) => e.data.length === 1 && e.data[0].path === "/orgs/acme/posts/n1"));
  assert.ok(docEvents.some((e) => e.data !== ABSENT && e.data.title === "First"));

  // 2. Go offline: mutations through collection.doc() produce honest pendingWrites=true envelopes & sync reads!
  await client.simulateOffline();
  await client.collection<Note>("/orgs/acme/posts").doc("n2").set({ title: "Offline Note", score: 5 });
  await n1Ref.update({ title: "First Updated Offline" });

  const syncList = client.collection<Note>("/orgs/acme/posts").orderBy("score", "asc").listSync();
  assert.equal(syncList.pendingWrites, true);
  assert.equal(syncList.data.length, 2);
  assert.equal(syncList.data[0].path, "/orgs/acme/posts/n2");
  assert.equal(syncList.data[1].path, "/orgs/acme/posts/n1");

  const asyncListEnv = await client.collection<Note>("/orgs/acme/posts").list();
  assert.equal(asyncListEnv.pendingWrites, true);
  assert.equal(asyncListEnv.data.length, 2);

  const syncDoc = n1Ref.getSync();
  assert.equal(syncDoc.pendingWrites, true);
  assert.notEqual(syncDoc.data, ABSENT);
  if (syncDoc.data !== ABSENT) {
    assert.equal(syncDoc.data.title, "First Updated Offline");
  }

  const asyncDocEnv = await n1Ref.getEnvelope();
  assert.equal(asyncDocEnv.pendingWrites, true);
  assert.notEqual(asyncDocEnv.data, ABSENT);
  if (asyncDocEnv.data !== ABSENT) {
    assert.equal(asyncDocEnv.data.title, "First Updated Offline");
  }

  // Reactive watchers must have received the offline optimistic updates
  const lastCol = colEvents[colEvents.length - 1];
  assert.equal(lastCol.data.length, 2);
  assert.equal(lastCol.pendingWrites, true);
  const lastDoc = docEvents[docEvents.length - 1];
  assert.notEqual(lastDoc.data, ABSENT);
  if (lastDoc.data !== ABSENT) {
    assert.equal(lastDoc.data.title, "First Updated Offline");
  }

  // 3. Reconnect drains outbox & clears pendingWrites across watchers and refs
  const report = await client.reconnect();
  assert.equal(report.drain.acked.length, 2);
  assert.equal(report.drain.rejected.length, 0);

  const finalDocs = await client.collection<Note>("/orgs/acme/posts").get();
  assert.equal(finalDocs.length, 2);
  const byPath = new Map(finalDocs.map((d) => [d.path, d.payload]));
  assert.equal(byPath.get("/orgs/acme/posts/n2")?.title, "Offline Note");
  assert.equal(byPath.get("/orgs/acme/posts/n1")?.title, "First Updated Offline");

  const finalSyncSorted = client.collection<Note>("/orgs/acme/posts").orderBy("score", "asc").listSync();
  assert.equal(finalSyncSorted.pendingWrites, false);
  assert.equal(finalSyncSorted.data[0].path, "/orgs/acme/posts/n2");
  assert.equal(finalSyncSorted.data[1].path, "/orgs/acme/posts/n1");

  const finalEnv = await n1Ref.getEnvelope();
  assert.equal(finalEnv.pendingWrites, false);
  assert.equal(finalEnv.source, "server");

  await unsubCol();
  await unsubDoc();
  await client.close();
});

test("LocalCache.applyQueryResponse handles empty exact-read for missing, deleted, subpath, stale response, and persisted reopen", async () => {
  const storage = new MemoryPersistenceAdapter();
  const transport = new MockOfflineServerTransport();
  const client = new OfflineZdbClient({
    clientId: "exact-empty-c1",
    transport,
    storage,
    online: false,
  });
  await client.init();
  const cache = client.getCache();

  // 1. Missing record: empty exactGet records tombstone at snapshotRevision without throwing
  await cache.applyQueryResponse(
    { path: "/orgs/acme/posts/missing", exactGet: true },
    {
      snapshotRevision: 5n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  const missingRec = cache.getRecord("/orgs/acme/posts/missing");
  assert.ok(missingRec, "missing boundary exactGet should store a tombstone envelope");
  assert.equal(missingRec.deleted, true);
  assert.equal(missingRec.revision, 5n);
  assert.equal(client.at("/orgs/acme/posts/missing").getSync().data, ABSENT);

  // 2. Deleted record: empty exactGet at newer revision tombstones previously cached live record
  await cache.putRecord({
    partitionId: "orgs",
    path: "/orgs/acme/posts/deleted",
    revision: 3n,
    generation: 2n,
    deleted: false,
    payload: { title: "Previously Alive" },
  });
  await cache.applyQueryResponse(
    { path: "/orgs/acme/posts/deleted", exactGet: true },
    {
      snapshotRevision: 7n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  const deletedRec = cache.getRecord("/orgs/acme/posts/deleted");
  assert.ok(deletedRec);
  assert.equal(deletedRec.deleted, true);
  assert.equal(deletedRec.revision, 7n);
  assert.equal(deletedRec.generation, 2n);
  assert.equal(client.at("/orgs/acme/posts/deleted").getSync().data, ABSENT);

  // 3. Subpath: empty exactGet on a field subpath MUST NOT tombstone the parent boundary record
  await cache.putRecord({
    partitionId: "orgs",
    path: "/orgs/acme/posts/subdoc",
    revision: 4n,
    generation: 1n,
    deleted: false,
    payload: { title: "Parent Intact" },
  });
  await cache.applyQueryResponse(
    { path: "/orgs/acme/posts/subdoc/missingField", exactGet: true },
    {
      snapshotRevision: 9n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  const subdocRec = cache.getRecord("/orgs/acme/posts/subdoc");
  assert.ok(subdocRec);
  assert.equal(subdocRec.deleted, false);
  assert.equal(subdocRec.revision, 4n);
  assert.deepEqual(subdocRec.payload, { title: "Parent Intact" });

  // 4. Stale empty exactGet MUST NOT overwrite a newer local record revision (and must not crash on `tomb`)
  await cache.putRecord({
    partitionId: "orgs",
    path: "/orgs/acme/posts/fresh",
    revision: 20n,
    generation: 3n,
    deleted: false,
    payload: { title: "Newer Local Revision" },
  });
  await cache.applyQueryResponse(
    { path: "/orgs/acme/posts/fresh", exactGet: true },
    {
      snapshotRevision: 10n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  const freshRec = cache.getRecord("/orgs/acme/posts/fresh");
  assert.ok(freshRec);
  assert.equal(freshRec.deleted, false);
  assert.equal(freshRec.revision, 20n);
  assert.equal(freshRec.generation, 3n);
  assert.deepEqual(freshRec.payload, { title: "Newer Local Revision" });

  await client.close();

  // 5. Persisted cache reopen preserves tombstones and unaffected/newer live records identically
  const reopened = new OfflineZdbClient({
    clientId: "exact-empty-c2",
    transport,
    storage,
    online: false,
  });
  await reopened.init();
  const rCache = reopened.getCache();

  const rMissing = rCache.getRecord("/orgs/acme/posts/missing");
  assert.ok(rMissing);
  assert.equal(rMissing.deleted, true);
  assert.equal(rMissing.revision, 5n);

  const rDeleted = rCache.getRecord("/orgs/acme/posts/deleted");
  assert.ok(rDeleted);
  assert.equal(rDeleted.deleted, true);
  assert.equal(rDeleted.revision, 7n);
  assert.equal(rDeleted.generation, 2n);

  const rSubdoc = rCache.getRecord("/orgs/acme/posts/subdoc");
  assert.ok(rSubdoc);
  assert.equal(rSubdoc.deleted, false);
  assert.deepEqual(rSubdoc.payload, { title: "Parent Intact" });

  const rFresh = rCache.getRecord("/orgs/acme/posts/fresh");
  assert.ok(rFresh);
  assert.equal(rFresh.deleted, false);
  assert.equal(rFresh.revision, 20n);
  assert.deepEqual(rFresh.payload, { title: "Newer Local Revision" });

  await reopened.close();
});

test("Embedded auth validates locally, scopes each query, and locks after a failed switch", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "hemefox-identity-"));
  const engine = ZdbEmbeddedClient.open(dir, { allowAnonymous: false });
  const alice = JSON.stringify({ uid: "alice", authenticated: true });
  const bob = JSON.stringify({ uid: "bob", authenticated: true });
  try {
    engine.registerIndex({
      id: 1, name: "notes_by_owner", collectionPattern: "/notes/$id", kind: IndexKind.SCALAR,
      state: IndexState.READY, fields: [{ name: "owner", direction: "asc" }],
    });
    engine.registerPolicy("/notes/$id", {
      canGet: "record.owner == auth.uid", canList: "record.owner == auth.uid",
      canCreate: "auth != null && newRecord.owner == auth.uid",
    });
    assert.equal((await engine.authenticate(alice)).subject, "alice");
    await engine.at("/notes/a").set({ owner: "alice" });
    const list = { path: "/notes" };
    assert.equal((await engine.executeQuery(list)).items.length, 1);
    assert.equal((await engine.executeQuery(list, bob)).items.length, 0);
    const first = engine.pullChanges("notes", (1n << 64n) - 1n);
    assert.equal(first.events.length, 1);
    assert.throws(() => engine.pullChanges("notes", 0, first.databaseEpoch + 1n),
      (e) => e instanceof ZdbError && e.code === ErrorCode.FORCE_RESYNC);
    await assert.rejects(engine.authenticate("invalid"),
      (e) => e instanceof ZdbError && e.code === ErrorCode.PERMISSION_DENIED);
    await assert.rejects(engine.executeQuery(list), (e) => e instanceof ZdbError && e.code === ErrorCode.PERMISSION_DENIED);
    assert.equal((await engine.authenticate(bob)).subject, "bob");
    assert.equal((await engine.executeQuery(list)).items.length, 0);
    assert.equal(engine.pullChanges("notes", 0).snapshotRequired, true);
  } finally {
    engine.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("offline filters, order, projection and resume use the server's field paths", () => {
  const row = (id: string, payload: ZdbValue): RecordEnvelope => ({
    partitionId: "posts", path: "/posts/" + id, revision: 1n, generation: 1n, deleted: false, payload,
  });
  const rows = [
    row("a", { meta: { tier: "pro", rank: 3, internal: true } }),
    row("b", { meta: { tier: "pro", rank: 2, internal: false } }),
    row("c", { "meta.tier": "basic", meta: { tier: "pro", rank: 1 } }),
    row("d", { meta: { tier: "pro" } }),
  ];
  const q: QueryRequest = {
    path: "/posts", limit: 1, projection: ["meta.rank", "meta.rank"],
    filters: [{ field: "meta.tier", op: FilterOp.EQ, value: "pro" }],
    orderBy: [{ field: "meta.rank", direction: SortDirection.ASC }],
  };
  const page = evalQueryRecords(rows, q);
  assert.deepEqual(page.items.map(r => r.path), ["/posts/b"]);
  assert.deepEqual(page.items[0].payload, { meta: { rank: 2 } });
  assert.deepEqual(page.nextPageCursor?.lastSortTuple, [2]);
  const next = evalQueryRecords(rows, { ...q, pageCursor: page.nextPageCursor });
  assert.deepEqual(next.items.map(r => r.path), ["/posts/a"]);
  assert.equal(next.nextPageCursor, undefined);
  assert.equal(getFieldByPath(rows[2].payload, "meta.tier"), "basic");
  assert.equal(getFieldByPath(rows[2].payload, "meta/tier"), ABSENT);
  assert.equal(getRecordSubpath(rows[2].payload, "meta/tier"), "pro");
  assert.equal(getRecordSubpath(rows[0].payload, "meta.tier"), ABSENT);
  assert.deepEqual(projectPayload(rows[0].payload, ["meta.rank", "meta"]), rows[0].payload);
  assert.deepEqual(projectPayload(rows[0].payload, ["meta.missing", "meta.rank.absent"]), {});
});

test("reconnect cannot apply a stale acknowledgement to a recreated record", async () => {
  class RecreatingServer extends MockOfflineServerTransport {
    override async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
      const ack = await super.executeMutate(env);
      this.serverDelete(env.path);
      await super.executeMutate({
        clientId: "other", mutationId: "replacement", op: MutationOp.SET,
        path: env.path, payload: { title: "Replacement" },
      });
      return ack;
    }
  }
  const target = "/orgs/acme/posts/p1";
  const server = new RecreatingServer();
  const client = new OfflineZdbClient({ clientId: "first", transport: server, online: false });
  await client.init();
  try {
    await client.at(target).set({ title: "First" }, { mutationId: "initial" });
    await client.reconnect();
    const row = client.getCache().getRecord(target);
    assert.equal(row?.revision, 3n);
    assert.equal(row?.generation, 2n);
    assert.deepEqual(row?.payload, { title: "Replacement" });
  } finally {
    await client.close();
  }
});
