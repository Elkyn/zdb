import test from "node:test";
import assert from "node:assert/strict";
import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  FilterOp,
  IndexKind,
  IndexState,
  MutationOp,
  SortDirection,
  SubscriptionKind,
  ValueTag,
  ZdbError,
  zdbFloat64,
  zdbInt64,
  type ChangeEvent,
  type ConnectionState,
  type ConnectionStateListener,
  type Cursor,
  type IndexDef,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type SubscribeAck,
  type SubscribeQuerySpec,
  type SyncPullResp,
  type ZdbValue,
} from "../src/types.ts";
import {
  MsgType,
  compareValues,
  decodeFrame,
  decodeSyncPullResp,
  decodeValue,
  encodeAdminIndexReq,
  encodeFrame,
  encodeQueryReq,
  encodeSubscribeReq,
  encodeSyncPullReq,
  encodeValue,
} from "../src/wire.ts";
import {
  ZdbBuilder,
  ZdbCollectionRef,
  ZdbDocRef,
  type WatchCallback,
  type WatchEvent,
  type ZdbTransport,
} from "../src/builder.ts";
import { ZdbClient, computeReconnectDelayMs } from "../src/client.ts";
import {
  IndexedDbStorage,
  MemoryPersistenceAdapter,
  MemoryStorage,
  OfflineZdbClient,
  NormalizedRecordCache,
  evalQueryRecords,
  type OfflineResyncEvent,
  type OfflineTransport,
} from "../src/offline/index.ts";

// --- 1. Wire Protocol: sync_pull (revision, ordinal) cursor + hasMore ---

test("Wire codec: encodeSyncPullReq omits ordinal when undefined and appends u8(1)+u32le when defined", () => {
  const withoutOrd = encodeSyncPullReq(1, "acme", 10n, 2n);
  const withOrd = encodeSyncPullReq(1, "acme", 10n, 2n, 7);

  const fWithout = decodeFrame(withoutOrd);
  const fWith = decodeFrame(withOrd);
  assert.equal(fWithout.header.msgType, MsgType.SYNC_PULL_REQ);
  assert.equal(fWith.header.msgType, MsgType.SYNC_PULL_REQ);
  assert.equal(fWith.payload.length, fWithout.payload.length + 5);
  assert.equal(fWith.payload[fWithout.payload.length], 1);
  const view = new DataView(fWith.payload.buffer, fWith.payload.byteOffset, fWith.payload.byteLength);
  assert.equal(view.getUint32(fWithout.payload.length + 1, true), 7);
});

test("Wire codec: decodeSyncPullResp handles legacy payloads and trailing hasMore + lastOrdinal", () => {
  // Build minimal SyncPullResp payload: epoch(8) + curRev(8) + gcFloor(8) + secVer(8) + count(4)=0
  const legacyPayload = new Uint8Array(36);
  const lv = new DataView(legacyPayload.buffer);
  lv.setBigUint64(0, 3n, true);
  lv.setBigUint64(8, 42n, true);
  lv.setBigUint64(16, 10n, true);
  lv.setBigUint64(24, 5n, true);
  lv.setUint32(32, 0, true);

  const legacyDecoded = decodeSyncPullResp(legacyPayload);
  assert.equal(legacyDecoded.databaseEpoch, 3n);
  assert.equal(legacyDecoded.currentRevision, 42n);
  assert.equal(legacyDecoded.gcFloorRevision, 10n);
  assert.equal(legacyDecoded.securityVersion, 5n);
  assert.equal(legacyDecoded.events.length, 0);
  assert.equal(legacyDecoded.hasMore, false);
  assert.equal(legacyDecoded.lastOrdinal, 0xffffffff);

  // Extended payload with trailing hasMore=1, lastOrdinal=19
  const extPayload = new Uint8Array(41);
  extPayload.set(legacyPayload, 0);
  extPayload[36] = 1;
  new DataView(extPayload.buffer).setUint32(37, 19, true);

  const extDecoded = decodeSyncPullResp(extPayload);
  assert.equal(extDecoded.hasMore, true);
  assert.equal(extDecoded.lastOrdinal, 19);
});

// --- 2. OfflineZdbClient multi-page sync_pull loop + max-pages cap ---

test("Offline sync pull: OfflineZdbClient loops across hasMore pages with (revision, ordinal) cursor", async () => {
  const pullCalls: Array<{ rev: bigint; ordinal: number | undefined }> = [];
  const allEvents: ChangeEvent[] = [
    {
      partitionId: "acme",
      revision: 5n,
      ordinal: 0,
      txId: 5n,
      mutationId: "m1",
      recordPath: "/orgs/acme/posts/p1",
      op: ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "P1" },
    },
    {
      partitionId: "acme",
      revision: 5n,
      ordinal: 1,
      txId: 5n,
      mutationId: "m1",
      recordPath: "/orgs/acme/posts/p2",
      op: ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "P2" },
    },
    {
      partitionId: "acme",
      revision: 5n,
      ordinal: 2,
      txId: 5n,
      mutationId: "m1",
      recordPath: "/orgs/acme/posts/p3",
      op: ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "P3" },
    },
    {
      partitionId: "acme",
      revision: 6n,
      ordinal: 0,
      txId: 6n,
      mutationId: "m2",
      recordPath: "/orgs/acme/posts/p4",
      op: ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "P4" },
    },
  ];

  const transport: OfflineTransport = {
    defaultClientId: "c-multi",
    nextMutationId: () => "m-x",
    async executeQuery(): Promise<QueryResponse> {
      return {
        snapshotRevision: 1n,
        databaseEpoch: 1n,
        count: 0n,
        items: [],
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate() {
      throw new Error("unused");
    },
    async executeTx() {
      throw new Error("unused");
    },
    async pullChanges(_pid, afterRevision, _expectedEpoch, afterOrdinal): Promise<SyncPullResp> {
      const rev = BigInt(afterRevision);
      pullCalls.push({ rev, ordinal: afterOrdinal });
      const remaining = allEvents.filter((e) => {
        if (e.revision > rev) return true;
        if (e.revision === rev && afterOrdinal !== undefined && e.ordinal > afterOrdinal) return true;
        return false;
      });
      const page = remaining.slice(0, 2);
      const hasMore = remaining.length > 2;
      const last = page[page.length - 1];
      return {
        databaseEpoch: 1n,
        currentRevision: last ? last.revision : 6n,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: page,
        hasMore,
        lastOrdinal: hasMore && last ? last.ordinal : 0xffffffff,
      };
    },
  };

  const client = new OfflineZdbClient({
    clientId: "c-multi",
    transport,
    storage: new MemoryStorage(),
    online: true,
  });

  // Seed partition tracking via initial query
  await client.at("/orgs/acme/posts").list();
  const report = await client.reconnect();

  assert.equal(report.pulledEventsCount, 4);
  assert.deepEqual(pullCalls, [
    { rev: 1n, ordinal: undefined },
    { rev: 5n, ordinal: 1 },
  ]);
  assert.equal(client.at("/orgs/acme/posts").listSync().data.length, 4);
  assert.deepEqual(client.at("/orgs/acme/posts/p3").getSync().data, { title: "P3" });
  assert.deepEqual(client.at("/orgs/acme/posts/p4").getSync().data, { title: "P4" });
  await client.close();

  // Verify safety maxSyncPullPages cap stops infinite loop on buggy servers
  let buggyCalls = 0;
  const buggyTransport: OfflineTransport = {
    ...transport,
    async pullChanges(_pid, afterRevision): Promise<SyncPullResp> {
      buggyCalls += 1;
      const nextRev = BigInt(afterRevision) + 1n;
      return {
        databaseEpoch: 1n,
        currentRevision: nextRev,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: [],
        hasMore: true,
        lastOrdinal: 0,
      };
    },
  };
  const capped = new OfflineZdbClient({
    clientId: "c-cap",
    transport: buggyTransport,
    storage: new MemoryStorage(),
    online: true,
    maxSyncPullPages: 5,
  });
  await capped.at("/orgs/acme/posts").list();
  const limited = await capped.reconnect();
  assert.equal(buggyCalls, 5);
  assert.equal(limited.incomplete, true);
  assert.deepEqual(limited.pulledPartitions, []);
  assert.deepEqual(capped.getCache().getPartitionCheckpoint("orgs"), { revision: 6n, ordinal: 0 });
  await capped.close();

  for (const reset of [false, true]) {
    let requests = 0;
    const stalled = new OfflineZdbClient({
      clientId: "stalled", storage: new MemoryStorage(), online: true,
      transport: {
        ...transport,
        async pullChanges(_id, rev) {
          if (reset && ++requests === 1) throw new ZdbError(ErrorCode.FORCE_RESYNC, "resync");
          return {
            databaseEpoch: 1n, currentRevision: BigInt(rev), lastOrdinal: 0xffffffff,
            gcFloorRevision: 0n, securityVersion: 1n, events: [], hasMore: true,
          };
        },
      },
    });
    await stalled.at("/notes").list();
    const report = await stalled.reconnect();
    assert.equal(report.incomplete, true);
    assert.equal(report.epochReset, reset);
    assert.deepEqual(report.pulledPartitions, []);
    if (reset) assert.equal(requests, 2);
    await stalled.close();
  }
});

// --- 3. CURSOR_EXPIRED paginated snapshot resync (no infinite 0n loop!) ---

test("Offline CURSOR_EXPIRED: performs paginated snapshot resync and resumes syncPull from fresh snapshotRevision", async () => {
  const gcFloor = 50n;
  const snapshotRev = 55n;
  const snapshotDocs: RecordEnvelope[] = [
    { partitionId: "acme", path: "/orgs/acme/posts/p1", revision: 51n, generation: 1n, deleted: false, payload: { title: "Doc 1" } },
    { partitionId: "acme", path: "/orgs/acme/posts/p2", revision: 52n, generation: 1n, deleted: false, payload: { title: "Doc 2" } },
    { partitionId: "acme", path: "/orgs/acme/posts/p3", revision: 53n, generation: 1n, deleted: false, payload: { title: "Doc 3" } },
    { partitionId: "acme", path: "/orgs/acme/posts/p4", revision: 54n, generation: 1n, deleted: false, payload: { title: "Doc 4" } },
    { partitionId: "acme", path: "/orgs/acme/posts/p5", revision: 55n, generation: 1n, deleted: false, payload: { title: "Doc 5" } },
  ];
  const postSnapshotEvent: ChangeEvent = {
    partitionId: "acme",
    revision: 56n,
    ordinal: 0,
    txId: 56n,
    mutationId: "m-56",
    recordPath: "/orgs/acme/posts/p6",
    op: ChangeOp.INSERT,
    changedFields: [],
    beforeIndexedFields: ABSENT,
    afterOrDelta: { title: "Doc 6 Concurrent" },
  };

  let initialMode = true;
  const pullRevsSeen: bigint[] = [];
  let snapshotQueryPages = 0;

  const transport: OfflineTransport = {
    defaultClientId: "c-gc",
    nextMutationId: () => "m-gc",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      if (initialMode) {
        return {
          snapshotRevision: 5n,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            { partitionId: "acme", path: "/orgs/acme/posts/stale", revision: 5n, generation: 1n, deleted: false, payload: { title: "Stale" } },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      snapshotQueryPages += 1;
      const startIdx = req.pageCursor
        ? snapshotDocs.findIndex((d) => d.path === req.pageCursor!.lastPath) + 1
        : 0;
      const pageItems = snapshotDocs.slice(startIdx, startIdx + 2);
      const hasMore = startIdx + 2 < snapshotDocs.length;
      const nextPageCursor: PageCursor | null = hasMore
        ? {
            databaseEpoch: 1n,
            queryHash: 1n,
            securityVersion: 1n,
            snapshotRevision: snapshotRev,
            lastSortTuple: [],
            lastPath: pageItems[pageItems.length - 1].path,
          }
        : null;
      return {
        snapshotRevision: snapshotRev,
        databaseEpoch: 1n,
        count: BigInt(pageItems.length),
        items: pageItems,
        nextPageCursor,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate() {
      throw new Error("unused");
    },
    async executeTx() {
      throw new Error("unused");
    },
    async pullChanges(_pid, afterRevision): Promise<SyncPullResp> {
      const rev = BigInt(afterRevision);
      pullRevsSeen.push(rev);
      if (rev < gcFloor) {
        throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "change journal retention expired");
      }
      const events = rev < 56n ? [postSnapshotEvent] : [];
      return {
        databaseEpoch: 1n,
        currentRevision: 56n,
        gcFloorRevision: gcFloor,
        securityVersion: 1n,
        events,
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  const resyncEvents: OfflineResyncEvent[] = [];
  const client = new OfflineZdbClient({
    clientId: "c-gc",
    transport,
    storage: new MemoryStorage(),
    online: true,
    onResync: (ev) => resyncEvents.push(ev),
  });

  // Establish initial cache at rev 5 (before GC moves floor to 50)
  const initialList = await client.at("/orgs/acme/posts").list();
  assert.equal(initialList.data.length, 1);

  await client.simulateOffline();
  initialMode = false;

  // Reconnect hits CURSOR_EXPIRED at rev 5 -> MUST NOT call syncPull(0n)!
  const report = await client.reconnect();
  assert.equal(report.resynced, true);
  assert.equal(snapshotQueryPages, 3); // 5 docs paged 2+2+1
  assert.deepEqual(pullRevsSeen, [5n, 55n]); // Initial stale rev 5, then fresh snapshotRevision 55 (NEVER 0n!)
  assert.equal(resyncEvents.length, 1);
  assert.equal(resyncEvents[0].reason, "cursor_expired");
  assert.equal(resyncEvents[0].resyncedRecordsCount, 5);

  const synced = client.at("/orgs/acme/posts").listSync().data;
  assert.equal(synced.length, 6); // 5 snapshot docs + 1 concurrent delta at rev 56 (stale doc removed!)
  assert.ok(!synced.some((d) => d.path === "/orgs/acme/posts/stale"));
  assert.ok(synced.some((d) => d.path === "/orgs/acme/posts/p6"));

  await client.close();
});

// --- 4. onConflict resolver + auto-reconnect backoff + connectionState + storage safety ---

test("Offline onConflict: resolves conflicts via retryWith and discard without quarantining", async () => {
  let serverGen = 2n;
  let serverRev = 5n;
  let serverDoc: Record<string, ZdbValue> = { title: "Server Title", body: "Server Body" };

  const transport: OfflineTransport = {
    defaultClientId: "c-conf",
    nextMutationId: () => "m-conf",
    async executeQuery(): Promise<QueryResponse> {
      return {
        snapshotRevision: serverRev,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "acme",
            path: "/orgs/acme/posts/p1",
            revision: serverRev,
            generation: serverGen,
            deleted: false,
            payload: { ...serverDoc },
          },
        ],
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
      if (env.recordGeneration !== undefined && env.recordGeneration !== null && env.recordGeneration !== serverGen) {
        throw new ZdbError(ErrorCode.GENERATION_MISMATCH, "generation mismatch");
      }
      serverRev += 1n;
      serverDoc = { ...(env.payload as Record<string, ZdbValue>) };
      return {
        revision: serverRev,
        generation: serverGen,
        status: ErrorCode.OK,
        result: ABSENT,
      };
    },
    async executeTx() {
      throw new Error("unused");
    },
    async pullChanges(): Promise<SyncPullResp> {
      return {
        databaseEpoch: 1n,
        currentRevision: serverRev,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: [
          {
            partitionId: "acme",
            revision: serverRev,
            ordinal: 0,
            txId: serverRev,
            mutationId: "srv",
            recordPath: "/orgs/acme/posts/p1",
            op: ChangeOp.UPDATE,
            changedFields: [],
            beforeIndexedFields: ABSENT,
            afterOrDelta: { ...serverDoc },
          },
        ],
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  // Case A: retryWith merges local + server
  serverGen = 1n;
  let conflictSeen = false;
  const rejectedA: ErrorCode[] = [];
  const clientA = new OfflineZdbClient({
    clientId: "c-conf-a",
    transport,
    storage: new MemoryStorage(),
    online: true,
    onOutboxReject: (e) => rejectedA.push(e.code),
    onConflict: ({ localValue, serverValue, retryWith }) => {
      conflictSeen = true;
      const merged: Record<string, ZdbValue> = {
        ...(serverValue as Record<string, ZdbValue>),
        title: (localValue as Record<string, ZdbValue>).title,
      };
      return retryWith(merged);
    },
  });
  // Cache doc at gen=1 while online, then go offline while server advances to gen=2
  await clientA.at("/orgs/acme/posts/p1").get();
  await clientA.simulateOffline();
  serverGen = 2n;

  await clientA.at("/orgs/acme/posts/p1").set({ title: "Local Title" }, { recordGeneration: 1n });
  const repA = await clientA.reconnect();
  assert.equal(conflictSeen, true);
  assert.equal(rejectedA.length, 0);
  assert.equal(repA.drain.acked.length, 1);
  assert.equal(repA.drain.rejected.length, 0);
  assert.deepEqual(serverDoc, { title: "Local Title", body: "Server Body" });
  await clientA.close();

  // Case B: discard removes mutation cleanly without rejecting
  const rejectedB: ErrorCode[] = [];
  const clientB = new OfflineZdbClient({
    clientId: "c-conf-b",
    transport,
    storage: new MemoryStorage(),
    online: true,
    onOutboxReject: (e) => rejectedB.push(e.code),
    onConflict: ({ discard }) => {
      discard();
    },
  });
  await clientB.at("/orgs/acme/posts/p1").get();
  await clientB.simulateOffline();
  serverGen = 3n;

  await clientB.at("/orgs/acme/posts/p1").set({ title: "Will Discard" }, { recordGeneration: 2n });
  const repB = await clientB.reconnect();
  assert.equal(rejectedB.length, 0);
  assert.equal(repB.drain.rejected.length, 0);
  assert.equal(repB.drain.discarded?.length, 1);
  assert.equal(clientB.getOutbox().pendingCount(), 0);
  assert.equal(clientB.getOutbox().getRejected().length, 0);
  await clientB.close();
});

test("Auto-reconnect backoff + connectionState + default storage exports", async () => {
  // Verify exponential backoff + jitter math
  const d0Min = computeReconnectDelayMs(0, { initialDelayMs: 100, maxDelayMs: 1000, multiplier: 2, jitterFactor: 0.25 }, () => 0);
  const d0Max = computeReconnectDelayMs(0, { initialDelayMs: 100, maxDelayMs: 1000, multiplier: 2, jitterFactor: 0.25 }, () => 1);
  assert.equal(d0Min, 75);
  assert.equal(d0Max, 125);
  const d5Mid = computeReconnectDelayMs(5, { initialDelayMs: 100, maxDelayMs: 1000, multiplier: 2, jitterFactor: 0.25 }, () => 0.5);
  assert.equal(d5Mid, 1000); // capped at maxDelayMs

  // Verify OfflineZdbClient auto-reconnects when transport drops unexpectedly
  const connListeners = new Set<ConnectionStateListener>();
  let connectAttempts = 0;
  let transportState: ConnectionState = "disconnected";
  const flakyTransport: OfflineTransport = {
    defaultClientId: "c-flaky",
    nextMutationId: () => "m-f",
    getConnectionState: () => transportState,
    onConnectionStateChange: (cb) => {
      connListeners.add(cb);
      return () => connListeners.delete(cb);
    },
    async connect() {
      connectAttempts += 1;
      if (connectAttempts === 2) {
        throw new Error("transient reconnect failure");
      }
      transportState = "connected";
      for (const l of connListeners) l("connected");
    },
    async executeQuery(): Promise<QueryResponse> {
      return { snapshotRevision: 1n, databaseEpoch: 1n, count: 0n, items: [], nextPageCursor: null, includedRefs: [] };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate() {
      throw new Error("unused");
    },
    async executeTx() {
      throw new Error("unused");
    },
  };

  const states: ConnectionState[] = [];
  const client = new OfflineZdbClient({
    clientId: "c-flaky",
    transport: flakyTransport,
    storage: new MemoryStorage(),
    online: false,
    autoReconnect: { enabled: true, initialDelayMs: 15, maxDelayMs: 40, jitterFactor: 0 },
  });
  client.onConnectionStateChange((s) => states.push(s));

  await client.connect();
  assert.equal(client.connectionState, "connected");

  // Simulate unexpected socket drop -> should enter "reconnecting", fail attempt #2, succeed attempt #3!
  transportState = "disconnected";
  for (const l of connListeners) l("disconnected");
  assert.equal(client.connectionState, "reconnecting");

  for (let i = 0; i < 40; i++) {
    if (client.connectionState === "connected" && connectAttempts >= 3) break;
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(client.connectionState, "connected");
  assert.ok(connectAttempts >= 3);
  assert.ok(states.includes("connecting"));
  assert.ok(states.includes("reconnecting"));

  await client.close();
  assert.equal(client.connectionState, "disconnected");

  // Verify clean storage aliases and fallback warning
  assert.equal(typeof IndexedDbStorage, "function");
  assert.equal(typeof MemoryStorage, "function");
  const warnings: string[] = [];
  const origWarn = console.warn;
  console.warn = (...args: unknown[]) => warnings.push(args.map(String).join(" "));
  try {
    const fallbackClient = new OfflineZdbClient({ clientId: "c-warn" });
    assert.ok(warnings.some((w) => w.includes("MemoryStorage")));
    await fallbackClient.close();
  } finally {
    console.warn = origWarn;
  }
});

// --- 5. INT64 vs FLOAT64 encoding + zdbInt64 / zdbFloat64 wrappers ---

test("Value codec: safe JS integers encode as INT64 and decode as JS number; >2^53 stay bigint; floats stay FLOAT64", () => {
  const safeInts = [0, 1, -1, 42, -999999, Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER];
  for (const n of safeInts) {
    const encoded = encodeValue(n);
    assert.equal(encoded[0], ValueTag.INT64, `expected INT64 tag for safe integer ${n}`);
    const decoded = decodeValue(encoded);
    assert.equal(typeof decoded, "number");
    assert.equal(decoded, n);
  }

  const floats = [1.5, -0.25, -0, Number.NaN, Infinity, -Infinity, 9007199254740992];
  for (const f of floats) {
    const encoded = encodeValue(f);
    assert.equal(encoded[0], ValueTag.FLOAT64, `expected FLOAT64 tag for float ${f}`);
    const decoded = decodeValue(encoded);
    assert.equal(typeof decoded, "number");
    if (Number.isNaN(f)) {
      assert.ok(Number.isNaN(decoded as number));
    } else {
      assert.equal(Object.is(decoded, f), true);
    }
  }

  // Explicit wrappers
  const forcedFloat = encodeValue(zdbFloat64(1.0));
  assert.equal(forcedFloat[0], ValueTag.FLOAT64);
  assert.equal(decodeValue(forcedFloat), 1.0);

  const forcedIntBig = encodeValue(zdbInt64(9007199254740993n));
  assert.equal(forcedIntBig[0], ValueTag.INT64);
  assert.equal(typeof decodeValue(forcedIntBig), "bigint");
  assert.equal(decodeValue(forcedIntBig), 9007199254740993n);

  const forcedIntNum = encodeValue(zdbInt64(7));
  assert.equal(forcedIntNum[0], ValueTag.INT64);
  assert.equal(typeof decodeValue(forcedIntNum), "number");
  assert.equal(decodeValue(forcedIntNum), 7);

  assert.throws(() => zdbInt64(1.5), RangeError);
  assert.equal(compareValues(zdbInt64(42), zdbFloat64(42.0)), 0);
  assert.equal(compareValues(zdbInt64(42), 42n), 0);
  assert.equal(compareValues(zdbInt64(42), 42), 0);
});

// --- 6. err.suggestedIndex, ensureIndex, typed collection<T>/doc<T>, or/fulltext ---

test("ZdbError parses suggestedIndex (including kind) and ensureIndex is idempotent", async () => {
  const detailJson = JSON.stringify({
    name: "idx_posts_tags",
    collection_pattern: "/orgs/$orgId/posts/$postId",
    kind: "array_contains",
    fields: [{ name: "tags", direction: "asc" }],
  });
  const err = new ZdbError(ErrorCode.INDEX_REQUIRED, "missing index", detailJson);
  assert.ok(err.suggestedIndex);
  assert.equal(err.suggestedIndex.name, "idx_posts_tags");
  assert.equal(err.suggestedIndex.collection_pattern, "/orgs/$orgId/posts/$postId");
  assert.equal(err.suggestedIndex.kind, "array_contains");
  assert.deepEqual(err.suggestedIndex.fields, [{ name: "tags", direction: "asc" }]);

  // Test ensureIndex() with mocked registerIndex / listIndexes on ZdbClient
  const client = new ZdbClient({ url: "ws://127.0.0.1:1/ws" });
  const registered: IndexDef[] = [];
  const seenSentIds: number[] = [];
  let serverNextId = 1;

  (client as unknown as { registerIndex: (d: IndexDef) => Promise<IndexDef[]> }).registerIndex = async (def) => {
    seenSentIds.push(def.id);
    if (registered.some((r) => r.name === def.name)) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "index already exists");
    }
    const allocatedId = def.id === 0 ? serverNextId++ : def.id;
    registered.push({ ...def, id: allocatedId });
    return [...registered];
  };
  (client as unknown as { listIndexes: () => Promise<IndexDef[]> }).listIndexes = async () => [...registered];

  // 1. Always sends id=0 for server-side atomic allocation (never racy client-side nextId guessing)
  const afterFirst = await client.ensureIndex(err.suggestedIndex);
  assert.equal(afterFirst.length, 1);
  assert.equal(seenSentIds[0], 0);
  assert.equal(afterFirst[0].id, 1);
  assert.equal(afterFirst[0].kind, "array_contains");

  // 2. Second call with same suggestedIndex is idempotent (no error, still 1 index)
  const afterSecond = await client.ensureIndex(err.suggestedIndex);
  assert.equal(afterSecond.length, 1);

  // 3. Another index without id also sends id=0 and gets server-allocated id=2
  const afterThird = await client.ensureIndex({
    name: "idx_posts_status",
    collectionPattern: "/orgs/$orgId/posts/$postId",
    fields: [{ name: "status", direction: "asc" }],
  });
  assert.equal(afterThird.length, 2);
  assert.equal(seenSentIds[2], 0);
  assert.equal(afterThird[1].id, 2);
});

test("Typed collection<T>() / doc<T>() + .or() + .fulltext() wire & local evaluation", async () => {
  interface Post {
    title: string;
    body: string;
    status: string;
    score: number;
  }

  const stored = new Map<string, RecordEnvelope>();
  const capturedQueries: QueryRequest[] = [];

  const transport: ZdbTransport = {
    defaultClientId: "c-typed",
    nextMutationId: () => "m-t",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      capturedQueries.push(req);
      if (req.exactGet) {
        const rec = stored.get(req.path);
        return {
          snapshotRevision: 1n,
          databaseEpoch: 1n,
          count: rec ? 1n : 0n,
          items: rec ? [rec] : [],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      const res = evalQueryRecords(stored.values(), req);
      return {
        snapshotRevision: 1n,
        databaseEpoch: 1n,
        count: BigInt(res.count),
        items: res.items,
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
      if (env.op === MutationOp.SET) {
        stored.set(env.path, {
          partitionId: "acme",
          path: env.path,
          revision: 1n,
          generation: 1n,
          deleted: false,
          payload: env.payload ?? {},
        });
      } else if (env.op === MutationOp.PATCH) {
        const prev = stored.get(env.path);
        if (prev) {
          stored.set(env.path, {
            ...prev,
            revision: prev.revision + 1n,
            payload: { ...(prev.payload as Record<string, ZdbValue>), ...(env.payload as Record<string, ZdbValue>) },
          });
        }
      } else if (env.op === MutationOp.DELETE) {
        stored.delete(env.path);
      }
      return { revision: 1n, generation: 1n, status: ErrorCode.OK, result: ABSENT };
    },
    async executeTx() {
      throw new Error("unused");
    },
  };

  const posts = new ZdbCollectionRef<Post>(transport, "/orgs/acme/posts");
  const p1Doc: ZdbDocRef<Post> = posts.doc("p1");
  await p1Doc.set({ title: "Rust & Zig Guide", body: "Systems programming deep dive", status: "open", score: 10 });
  await posts.doc("p2").set({ title: "TypeScript SDK", body: "Offline sync architecture", status: "draft", score: 20 });
  await posts.doc("p3").set({ title: "Zig Networking", body: "Low-latency realtime engine", status: "archived", score: 30 });

  await p1Doc.update({ score: 15 });
  const gotP1 = await p1Doc.get();
  assert.notEqual(gotP1, ABSENT);
  if (gotP1 !== ABSENT) {
    assert.equal(gotP1.title, "Rust & Zig Guide");
    assert.equal(gotP1.score, 15);
  }

  // .or() query (callback & clause list)
  const orItems = await new ZdbCollectionRef<Post>(transport, "/orgs/acme/posts")
    .or(
      (b) => b.where("status", "==", "open"),
      (b) => b.where("score", ">=", 30),
    )
    .orderBy("score", "desc")
    .get();
  assert.deepEqual(
    orItems.map((r) => r.path),
    ["/orgs/acme/posts/p3", "/orgs/acme/posts/p1"],
  );

  // .fulltext() query
  const ftItems = await new ZdbCollectionRef<Post>(transport, "/orgs/acme/posts")
    .fulltext("title", "zig")
    .orderBy("score", "asc")
    .get();
  assert.deepEqual(
    ftItems.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p3"],
  );

  // Verify wire encoding sets flag bits 0x40 (orGroups) and 0x80 (fulltext) only when present
  const plainReqFrame = decodeFrame(encodeQueryReq(1, { path: "/orgs/acme/posts" }));
  const extReq = capturedQueries[capturedQueries.length - 2]; // has orGroups
  const orFrame = decodeFrame(encodeQueryReq(2, extReq));
  const ftReq = capturedQueries[capturedQueries.length - 1]; // has fulltext
  const ftFrame = decodeFrame(encodeQueryReq(3, ftReq));

  // flags byte is immediately after string path (4 + pathLen)
  const flagsOffset = 4 + "/orgs/acme/posts".length;
  assert.equal(plainReqFrame.payload[flagsOffset] & 0xc0, 0);
  assert.equal(orFrame.payload[flagsOffset] & 0x40, 0x40);
  assert.equal(ftFrame.payload[flagsOffset] & 0x80, 0x80);
  assert.ok(orFrame.payload.length > plainReqFrame.payload.length);
  assert.ok(ftFrame.payload.length > plainReqFrame.payload.length);
});

// --- 7. .where().orderBy().limit().watch() wire spec + client-side defense-in-depth ---

test("Live watch: sends querySpec on wire AND filters/sorts/limits deltas client-side", async () => {
  // 1. Verify encodeSubscribeReq wire backwards compatibility
  const plainSub = decodeFrame(encodeSubscribeReq(1, "/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION));
  const querySpec: SubscribeQuerySpec = {
    filters: [{ field: "status", op: FilterOp.EQ, value: "open" }],
    orderBy: [{ field: "score", direction: SortDirection.DESC }],
    limit: 2,
  };
  const filteredSub = decodeFrame(
    encodeSubscribeReq(1, "/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION, undefined, querySpec),
  );
  assert.ok(filteredSub.payload.length > plainSub.payload.length);
  assert.equal(filteredSub.payload[plainSub.payload.length], 1); // has_query_spec flag

  // 2. Test ZdbBuilder.where().orderBy().limit().watch() against a Class-A-only server
  // that ignores querySpec and sends ALL collection docs & deltas unfiltered!
  let pushedCb: WatchCallback | null = null;
  let receivedSpec: SubscribeQuerySpec | undefined;

  const mockTransport: ZdbTransport = {
    defaultClientId: "c-watch",
    nextMutationId: () => "m-w",
    async executeQuery() {
      throw new Error("unused");
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate() {
      throw new Error("unused");
    },
    async executeTx() {
      throw new Error("unused");
    },
    async subscribe(_path, _kind, cb, _cursor, spec) {
      pushedCb = cb;
      receivedSpec = spec;
      const cursor: Cursor = {
        databaseEpoch: 1n,
        partitionId: "acme",
        revision: 1n,
        queryHash: 0n,
        securityVersion: 1n,
        partitionCursors: [],
      };
      const ack: SubscribeAck = {
        subscriptionId: 99n,
        cursor,
        snapshot: [
          { partitionId: "acme", path: "/orgs/acme/posts/p1", revision: 1n, generation: 1n, deleted: false, payload: { status: "open", score: 10 } },
          { partitionId: "acme", path: "/orgs/acme/posts/p2", revision: 1n, generation: 1n, deleted: false, payload: { status: "closed", score: 999 } },
          { partitionId: "acme", path: "/orgs/acme/posts/p3", revision: 1n, generation: 1n, deleted: false, payload: { status: "open", score: 30 } },
          { partitionId: "acme", path: "/orgs/acme/posts/p4", revision: 1n, generation: 1n, deleted: false, payload: { status: "open", score: 20 } },
        ],
        deltas: [],
      };
      return { ack, unsubscribe: async () => {} };
    },
  };

  const events: WatchEvent[] = [];
  const builder = new ZdbBuilder(mockTransport, "/orgs/acme/posts")
    .where("status", "==", "open")
    .orderBy("score", "desc")
    .limit(2);

  const unsub = await builder.watch((ev) => events.push(ev));

  // Verify wire querySpec was passed to subscribe
  assert.ok(receivedSpec);
  assert.equal(receivedSpec.filters?.length, 1);
  assert.equal(receivedSpec.orderBy?.length, 1);
  assert.equal(receivedSpec.limit, 2);

  // Initial snapshot MUST be filtered (p2 excluded), sorted desc (p3=30, p4=20, p1=10), and limited to 2 ([p3, p4])!
  assert.equal(events.length, 1);
  assert.equal(events[0].type, "snapshot");
  assert.deepEqual(
    events[0].snapshot?.map((r) => r.path),
    ["/orgs/acme/posts/p3", "/orgs/acme/posts/p4"],
  );

  // Push delta for non-matching doc (status: "closed") -> MUST be suppressed!
  pushedCb!({
    type: "delta",
    subscriptionId: 99n,
    deltas: [
      {
        partitionId: "acme",
        revision: 2n,
        ordinal: 0,
        txId: 2n,
        mutationId: "m2",
        recordPath: "/orgs/acme/posts/p5",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { status: "closed", score: 500 },
      },
    ],
  });
  assert.equal(events.length, 1, "irrelevant delta must not trigger watcher callback");

  // Push delta changing p3 from status="open" to status="closed" -> p3 leaves view (DELETE) and p1 promotes into top-2 (INSERT)!
  pushedCb!({
    type: "delta",
    subscriptionId: 99n,
    deltas: [
      {
        partitionId: "acme",
        revision: 3n,
        ordinal: 0,
        txId: 3n,
        mutationId: "m3",
        recordPath: "/orgs/acme/posts/p3",
        op: ChangeOp.UPDATE,
        changedFields: ["status"],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { status: "closed", score: 30 },
      },
    ],
  });
  assert.equal(events.length, 2);
  assert.equal(events[1].type, "delta");
  assert.deepEqual(
    events[1].snapshot?.map((r) => r.path),
    ["/orgs/acme/posts/p4", "/orgs/acme/posts/p1"],
  );
  const delEv = events[1].deltas?.find((d) => d.recordPath === "/orgs/acme/posts/p3");
  const insEv = events[1].deltas?.find((d) => d.recordPath === "/orgs/acme/posts/p1");
  assert.equal(delEv?.op, ChangeOp.DELETE);
  assert.equal(insEv?.op, ChangeOp.INSERT);

  await unsub();
});

test("Sync pull validates unsigned cursor bounds and the masked snapshot flag", () => {
  for (const n of [-1, 0.5, NaN, Infinity, 2 ** 32]) {
    assert.throws(() => encodeSyncPullReq(1, "p", 0n, undefined, n));
  }
  for (const n of [-1n, 1n << 64n, Number.MAX_SAFE_INTEGER + 1, 0.5, NaN]) {
    assert.throws(() => encodeSyncPullReq(1, "p", n as bigint));
    assert.throws(() => encodeSyncPullReq(1, "p", 0n, n as bigint));
  }
  const masked = new Uint8Array(42);
  masked[41] = 1;
  assert.equal(decodeSyncPullResp(masked).snapshotRequired, true);
  assert.equal(decodeSyncPullResp(masked.subarray(0, 41)).snapshotRequired, undefined);
  for (let i = 37; i < 41; i++) assert.throws(() => decodeSyncPullResp(masked.subarray(0, i)));
  for (const i of [16, 36, 41]) {
    const bad = masked.slice();
    bad[i] = i === 41 ? 2 : 1;
    assert.throws(() => decodeSyncPullResp(bad));
  }
});

test("SyncPull generation extensions preserve unknowns and bind receipts to one revision", async () => {
  const request = decodeFrame(encodeSyncPullReq(1, "x", 0n, undefined, undefined, true));
  assert.equal(request.header.flags, 1);
  assert.equal(decodeFrame(encodeSyncPullReq(1, "x", 0n)).header.flags, 0);
  const bytes = Buffer.from("AQAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAABAAAAAQAAAHgBAAAAAAAAAAAAAAABAAAAAAAAAAEAAAAxBgAAAC94LzFfMAAAAAAAAAoCAAAABAAAAGRhdGEHAAAAAAUAAABvd25lcgYBAAAAcwD/////AgcAAAAAAAAA", "base64");
  const page = decodeSyncPullResp(bytes);
  const base = decodeSyncPullResp(bytes.subarray(0, -9));
  assert.equal(page.events[0].generation, 7n);
  assert.equal(base.events[0].generation, undefined);
  for (let missing = 1; missing < 9; missing++) {
    assert.throws(() => decodeSyncPullResp(bytes.subarray(0, -missing)));
  }
  bytes[bytes.length - 8] = 0;
  assert.equal(decodeSyncPullResp(bytes).events[0].generation, undefined);
  bytes[bytes.length - 9] = 1;
  assert.throws(() => decodeSyncPullResp(bytes));
  const cache = new NormalizedRecordCache(new MemoryStorage());
  await cache.load();
  await cache.applyChangeEvent(base.events[0]);
  const path = base.events[0].recordPath;
  assert.equal(cache.getRecord(path)?.generation, 0n);
  await cache.confirmGeneration(path, 0n, 5n, cache.getAuthGeneration());
  assert.equal(cache.getRecord(path)?.generation, 0n);
  await cache.confirmGeneration(path, 1n, 7n, cache.getAuthGeneration());
  assert.equal(cache.getRecord(path)?.generation, 7n);
  await cache.applyChangeEvent({ ...page.events[0], revision: 9n, generation: 11n });
  await cache.confirmGeneration(path, 1n, 7n, cache.getAuthGeneration());
  assert.equal(cache.getRecord(path)?.generation, 11n);
});
