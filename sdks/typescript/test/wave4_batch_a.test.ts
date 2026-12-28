import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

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
  type ChangeEvent,
  type Cursor,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type ResultEnvelope,
  type SubscribeAck,
  type SubscribeQuerySpec,
  type SyncPullResp,
  type ZdbValue,
} from "../src/types.ts";
import {
  MsgType,
  decodeFrame,
  decodeSubscribeDelta,
  decodeValue,
  encodeFrame,
  encodeSubscribeReq,
  encodeValue,
} from "../src/wire.ts";
import { ZdbBuilder, ZdbCollectionRef, type WatchCallback, type WatchEvent, type ZdbTransport } from "../src/builder.ts";
import { normalizeEnsureIndexInput } from "../src/client.ts";
import {
  BoundaryRegistryTs,
  MemoryPersistenceAdapter,
  MemoryStorage,
  NormalizedRecordCache,
  OfflineZdbClient,
  type OfflineResyncEvent,
  type OfflineTransport,
} from "../src/offline/index.ts";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function makeCursor(rev = 1n): Cursor {
  return {
    databaseEpoch: 1n,
    partitionId: "acme",
    revision: rev,
    queryHash: 0n,
    securityVersion: 1n,
    partitionCursors: [],
  };
}

// --- 1. C4: Mid-transaction crash recovery with persisted (revision, ordinal) checkpoint ---

test("C4: Mid-transaction crash recovery persists (revision, ordinal) checkpoint and resumes with zero skipped events", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-c4-crash-"));
  const persistFile = path.join(tmpDir, "c4_state.json");
  try {
    const allEvents: ChangeEvent[] = [
      {
        partitionId: "acme",
        revision: 5n,
        ordinal: 0,
        txId: 5n,
        mutationId: "tx5",
        recordPath: "/orgs/acme/posts/p1",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Tx5-Ord0" },
      },
      {
        partitionId: "acme",
        revision: 5n,
        ordinal: 1,
        txId: 5n,
        mutationId: "tx5",
        recordPath: "/orgs/acme/posts/p2",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Tx5-Ord1" },
      },
      {
        partitionId: "acme",
        revision: 5n,
        ordinal: 2,
        txId: 5n,
        mutationId: "tx5",
        recordPath: "/orgs/acme/posts/p3",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Tx5-Ord2" },
      },
      {
        partitionId: "acme",
        revision: 5n,
        ordinal: 3,
        txId: 5n,
        mutationId: "tx5",
        recordPath: "/orgs/acme/posts/p4",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Tx5-Ord3" },
      },
      {
        partitionId: "acme",
        revision: 6n,
        ordinal: 0,
        txId: 6n,
        mutationId: "tx6",
        recordPath: "/orgs/acme/posts/p5",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Tx6-Ord0" },
      },
    ];

    const pullCalls: Array<{ rev: bigint; ordinal: number | undefined }> = [];
    let crashOnSecondPage = true;

    const transport: OfflineTransport = {
      defaultClientId: "c4-client",
      nextMutationId: () => "m-c4",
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

        if (crashOnSecondPage && pullCalls.length === 2) {
          crashOnSecondPage = false;
          throw new Error("ECONNRESET: simulated mid-transaction crash between page 1 and page 2");
        }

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

    // Session 1: seed partition at rev 1, then reconnect crashes AFTER page 1 (rev=5, lastOrdinal=1)
    const storage1 = new MemoryPersistenceAdapter({ filePath: persistFile });
    const client1 = new OfflineZdbClient({
      clientId: "c4-client",
      transport,
      storage: storage1,
      online: true,
    });
    await client1.at("/orgs/acme/posts").list();
    await assert.rejects(() => client1.reconnect(), /simulated mid-transaction crash/);

    // Verify checkpoint persisted as (5n, 1) — NEVER (5n, null)!
    assert.deepEqual(client1.getCache().getPartitionCheckpoint("acme"), {
      revision: 5n,
      ordinal: 1,
    });
    await client1.close();

    // Session 2: cold restart from disk -> MUST load checkpoint (5n, 1) and resume at ordinal > 1!
    const storage2 = new MemoryPersistenceAdapter({ filePath: persistFile });
    const client2 = new OfflineZdbClient({
      clientId: "c4-client",
      transport,
      storage: storage2,
      online: true,
    });
    await client2.init();
    assert.deepEqual(client2.getCache().getPartitionCheckpoint("acme"), {
      revision: 5n,
      ordinal: 1,
    });

    const report = await client2.reconnect();
    assert.equal(report.pulledEventsCount, 3); // ord 2, ord 3 of rev 5 + ord 0 of rev 6

    // Check exact pull sequence:
    // 1. Session 1 page 1: (1n, undefined) -> received ord 0,1 of rev 5, persisted (5n, 1)
    // 2. Session 1 page 2: (5n, 1) -> crashed!
    // 3. Session 2 page 1: (5n, 1) -> received ord 2,3 of rev 5, persisted (5n, 3)
    // 4. Session 2 page 2: (5n, 3) -> received ord 0 of rev 6 with lastOrdinal=0xffffffff -> persisted (6n, null)!
    assert.deepEqual(pullCalls, [
      { rev: 1n, ordinal: undefined },
      { rev: 5n, ordinal: 1 },
      { rev: 5n, ordinal: 1 },
      { rev: 5n, ordinal: 3 },
    ]);

    // Once whole revision completes (lastOrdinal === 0xffffffff), checkpoint advances to (6n, null)!
    assert.deepEqual(client2.getCache().getPartitionCheckpoint("acme"), {
      revision: 6n,
      ordinal: null,
    });

    // ZERO skipped events: all 5 records exist!
    const allDocs = client2.at("/orgs/acme/posts").listSync().data;
    assert.equal(allDocs.length, 5);
    for (let i = 1; i <= 5; i++) {
      assert.ok(allDocs.some((d) => d.path === `/orgs/acme/posts/p${i}`), `missing p${i}`);
    }
    await client2.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

// --- 2. C4: Watermark isolation — narrow get() / filtered query() MUST NOT advance journal cursor ---

test("C4: Narrow point-get and filtered/limited queries MUST NOT advance partition journal sync watermark", async () => {
  const pullCalls: Array<{ rev: bigint; ordinal: number | undefined }> = [];
  const journalEvents: ChangeEvent[] = [
    {
      partitionId: "acme",
      revision: 7n,
      ordinal: 0,
      txId: 7n,
      mutationId: "m7",
      recordPath: "/orgs/acme/posts/p-other",
      op: ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "Other Post Missed If Watermark Jumped", status: "archived" },
    },
    {
      partitionId: "acme",
      revision: 10n,
      ordinal: 0,
      txId: 10n,
      mutationId: "m10",
      recordPath: "/orgs/acme/posts/p-urgent",
      op: ChangeOp.INSERT,
      changedFields: [],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "Urgent Post", status: "urgent" },
    },
  ];

  const transport: OfflineTransport = {
    defaultClientId: "c4-iso",
    nextMutationId: () => "m-iso",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      if (req.exactGet) {
        return {
          snapshotRevision: 10n,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: req.path,
              revision: 10n,
              generation: 1n,
              deleted: false,
              payload: { title: "Urgent Post", status: "urgent" },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      if (req.filters && req.filters.length > 0) {
        return {
          snapshotRevision: 12n,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: "/orgs/acme/posts/p-urgent",
              revision: 10n,
              generation: 1n,
              deleted: false,
              payload: { title: "Urgent Post", status: "urgent" },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      return {
        snapshotRevision: 5n,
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
      const events = journalEvents.filter((e) => e.revision > rev);
      return {
        databaseEpoch: 1n,
        currentRevision: 12n,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events,
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  // Case A: Fresh client does ONLY a narrow get() at snapshotRevision=10 and a filtered query at rev=12
  const clientA = new OfflineZdbClient({
    clientId: "c4-iso-a",
    transport,
    storage: new MemoryStorage(),
    online: true,
  });
  await clientA.at("/orgs/acme/posts/p-urgent").get();
  assert.deepEqual(clientA.getCache().getPartitionCheckpoint("acme"), { revision: 0n, ordinal: null });
  await clientA.at("/orgs/acme/posts").where("status", "==", "urgent").list();
  assert.deepEqual(clientA.getCache().getPartitionCheckpoint("acme"), { revision: 0n, ordinal: null });
  assert.equal(clientA.getCache().getPartitionRevision("acme"), 12n); // observed high-water mark

  await clientA.reconnect();
  assert.deepEqual(pullCalls[0], { rev: 0n, ordinal: undefined });
  assert.deepEqual(clientA.at("/orgs/acme/posts/p-other").getSync().data, {
    title: "Other Post Missed If Watermark Jumped",
    status: "archived",
  });
  await clientA.close();

  // Case B: Client with established journal checkpoint at rev 5 does narrow get() at rev 10 & filtered query at rev 12
  pullCalls.length = 0;
  const clientB = new OfflineZdbClient({
    clientId: "c4-iso-b",
    transport,
    storage: new MemoryStorage(),
    online: true,
  });
  await clientB.at("/orgs/acme/posts").list(); // unfiltered full list establishes checkpoint at rev 5
  assert.deepEqual(clientB.getCache().getPartitionCheckpoint("acme"), { revision: 5n, ordinal: null });

  await clientB.at("/orgs/acme/posts/p-urgent").get(); // rev 10 narrow get
  await clientB.at("/orgs/acme/posts").where("status", "==", "urgent").list(); // rev 12 filtered query
  assert.deepEqual(clientB.getCache().getPartitionCheckpoint("acme"), { revision: 5n, ordinal: null });

  await clientB.reconnect();
  assert.deepEqual(pullCalls[0], { rev: 5n, ordinal: undefined });
  assert.deepEqual(clientB.at("/orgs/acme/posts/p-other").getSync().data, {
    title: "Other Post Missed If Watermark Jumped",
    status: "archived",
  });
  await clientB.close();
});

// --- 3. C2-SDK: RECEIPT_EXPIRED routes through onConflict without silently discarding ---

test("C2-SDK: RECEIPT_EXPIRED routes to onConflict with fresh server record and retries with a new mutationId", async () => {
  const sentMutationIds: string[] = [];
  let serverDoc: Record<string, ZdbValue> = { title: "Server Latest", body: "Fresh Server Body" };
  let serverRev = 10n;
  let serverGen = 3n;

  const expiredMutationIds = new Set<string>(["old-expired-mut-1", "old-expired-mut-2"]);

  const transport: OfflineTransport = {
    defaultClientId: "c2-client",
    nextMutationId: () => "m-unused",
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
      sentMutationIds.push(env.mutationId);
      if (expiredMutationIds.has(env.mutationId)) {
        if (env.mutationId === "old-expired-mut-1") {
          throw new ZdbError(ErrorCode.RECEIPT_EXPIRED, "idempotency receipt expired");
        }
        return {
          revision: serverRev,
          generation: serverGen,
          status: ErrorCode.RECEIPT_EXPIRED,
          result: ABSENT,
        };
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
            mutationId: sentMutationIds[sentMutationIds.length - 1] ?? "",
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

  // Case A: thrown ZdbError(RECEIPT_EXPIRED) -> onConflict rebases & retries with fresh mutationId
  const seenCodes: ErrorCode[] = [];
  const rejected: ErrorCode[] = [];
  const clientA = new OfflineZdbClient({
    clientId: "c2-client",
    transport,
    storage: new MemoryStorage(),
    online: false,
    onOutboxReject: (e) => rejected.push(e.code),
    onConflict: ({ code, localValue, serverValue, retryWith }) => {
      seenCodes.push(code);
      return retryWith({
        ...(serverValue as Record<string, ZdbValue>),
        title: (localValue as Record<string, ZdbValue>).title,
      });
    },
  });
  await clientA.init();
  await clientA.at("/orgs/acme/posts/p1").set(
    { title: "User Offline Edit Preserved" },
    { mutationId: "old-expired-mut-1" },
  );

  const reportA = await clientA.reconnect();
  assert.deepEqual(seenCodes, [ErrorCode.RECEIPT_EXPIRED]);
  assert.equal(rejected.length, 0);
  assert.equal(reportA.drain.acked.length, 1);
  assert.equal(reportA.drain.rejected.length, 0);
  assert.equal(sentMutationIds[0], "old-expired-mut-1");
  assert.notEqual(sentMutationIds[1], "old-expired-mut-1", "retry MUST use a fresh mutationId");
  assert.deepEqual(serverDoc, {
    title: "User Offline Edit Preserved",
    body: "Fresh Server Body",
  });
  await clientA.close();

  // Case B: receipt.status === RECEIPT_EXPIRED -> onConflict discard() cleanly removes without reject
  seenCodes.length = 0;
  const clientB = new OfflineZdbClient({
    clientId: "c2-client-b",
    transport,
    storage: new MemoryStorage(),
    online: false,
    onOutboxReject: (e) => rejected.push(e.code),
    onConflict: ({ code, discard }) => {
      seenCodes.push(code);
      return discard();
    },
  });
  await clientB.init();
  await clientB.at("/orgs/acme/posts/p1").set(
    { title: "Discarded Expired Edit" },
    { mutationId: "old-expired-mut-2" },
  );
  const reportB = await clientB.reconnect();
  assert.deepEqual(seenCodes, [ErrorCode.RECEIPT_EXPIRED]);
  assert.equal(rejected.length, 0);
  assert.equal(reportB.drain.discarded?.length, 1);
  assert.equal(clientB.getOutbox().pendingCount(), 0);
  await clientB.close();
});

// --- 4. C8-SDK: VIEW_EXIT never tombstones shared offline cache; VIEW_INVALIDATE never resets epoch ---

test("C8-SDK: VIEW_EXIT removes record from filtered view only without tombstoning shared offline cache, and VIEW_INVALIDATE requeries single watch without epoch reset", async () => {
  const todoCards: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/card-1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { title: "Ship Wave 4", status: "todo" },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/card-2",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { title: "Write Docs", status: "todo" },
    },
  ];
  let serverTodoSnapshot = [...todoCards];
  const watchCallbacks = new Map<string, WatchCallback>();
  const queryCalls: QueryRequest[] = [];

  const transport: OfflineTransport = {
    defaultClientId: "c8-offline",
    nextMutationId: () => "m-c8",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      queryCalls.push(req);
      if (req.exactGet) {
        const found = todoCards.find((r) => r.path === req.path);
        return {
          snapshotRevision: 2n,
          databaseEpoch: 7n,
          count: found ? 1n : 0n,
          items: found ? [found] : [],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      return {
        snapshotRevision: 5n,
        databaseEpoch: 7n,
        count: BigInt(serverTodoSnapshot.length),
        items: serverTodoSnapshot,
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
    async subscribe(subPath, _kind, cb, _cursor, spec) {
      const key = `${subPath}:${JSON.stringify(spec ?? null)}`;
      watchCallbacks.set(key, cb);
      return {
        ack: {
          subscriptionId: BigInt(watchCallbacks.size),
          cursor: { ...makeCursor(2n), databaseEpoch: 7n },
          snapshot: [],
          deltas: [],
        },
        unsubscribe: async () => {
          watchCallbacks.delete(key);
        },
      };
    },
  };

  const epochResets: bigint[] = [];
  const client = new OfflineZdbClient({
    clientId: "c8-offline",
    transport,
    storage: new MemoryStorage(),
    online: true,
    onEpochReset: (ep) => epochResets.push(ep),
  });

  // Also cache an unrelated record to prove VIEW_INVALIDATE does NOT wipe the cache
  await client.getCache().putRecord({
    partitionId: "acme",
    path: "/orgs/acme/users/u1",
    revision: 1n,
    generation: 1n,
    deleted: false,
    payload: { name: "Alice" },
  });

  const todoEvents: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
  const unwatchTodo = await client
    .at("/orgs/acme/posts")
    .where("status", "==", "todo")
    .watch((ev) => todoEvents.push(ev));

  const todoCb = Array.from(watchCallbacks.values())[0];
  assert.ok(todoCb, "todo filtered subscription should be registered");
  assert.equal((todoEvents[todoEvents.length - 1].data as RecordEnvelope[]).length, 2);

  // 1. Push ChangeOp.VIEW_EXIT with ABSENT payload for card-1 (e.g. Kanban card moved todo -> done)
  todoCb({
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 3n,
        ordinal: 0,
        txId: 3n,
        mutationId: "move-card-1",
        recordPath: "/orgs/acme/posts/card-1",
        op: ChangeOp.VIEW_EXIT,
        changedFields: ["status"],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
    ],
  });
  await new Promise((r) => setTimeout(r, 20));

  // card-1 MUST be removed from the todo filtered view...
  const afterExitView = todoEvents[todoEvents.length - 1].data as RecordEnvelope[];
  assert.deepEqual(
    afterExitView.map((r) => r.path),
    ["/orgs/acme/posts/card-2"],
  );
  // ...AND MUST remain ALIVE (NOT deleted/tombstoned!) in the shared offline cache!
  const sharedCard1 = client.getCache().getRecord("/orgs/acme/posts/card-1");
  assert.ok(sharedCard1, "card-1 must remain in shared offline cache");
  assert.equal(sharedCard1.deleted, false, "VIEW_EXIT must NEVER tombstone shared offline cache");
  assert.deepEqual(sharedCard1.payload, { title: "Ship Wave 4", status: "todo" });

  // 2. Push ChangeOp.VIEW_INVALIDATE on todo subscription -> targeted re-query ONLY, NO database_epoch reset!
  const queriesBeforeInv = queryCalls.length;
  serverTodoSnapshot = [
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/card-3",
      revision: 5n,
      generation: 1n,
      deleted: false,
      payload: { title: "Fresh After Invalidate", status: "todo" },
    },
  ];
  todoCb({
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 5n,
        ordinal: 0,
        txId: 5n,
        mutationId: "inv-1",
        recordPath: "/orgs/acme/posts",
        op: ChangeOp.VIEW_INVALIDATE,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
    ],
  });
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(queryCalls.length, queriesBeforeInv + 1, "VIEW_INVALIDATE must trigger a targeted re-query");
  assert.equal(epochResets.length, 0, "VIEW_INVALIDATE must NEVER trigger database_epoch reset");
  assert.equal(client.getCache().getDatabaseEpoch(), 7n, "databaseEpoch must remain intact");
  assert.deepEqual(
    client.getCache().getRecord("/orgs/acme/users/u1")?.payload,
    { name: "Alice" },
    "unrelated cached records must survive VIEW_INVALIDATE",
  );
  const afterInvView = todoEvents[todoEvents.length - 1].data as RecordEnvelope[];
  assert.deepEqual(
    afterInvView.map((r) => r.path),
    ["/orgs/acme/posts/card-3"],
  );

  await unwatchTodo();
  await client.close();
});

test("C8-SDK: ZdbBuilder filtered watch handles VIEW_EXIT and VIEW_INVALIDATE + wire decode validates ChangeOp 3 & 4", async () => {
  // 1. Wire decode test for ChangeOp.VIEW_EXIT (3) and ChangeOp.VIEW_INVALIDATE (4)
  const buildDeltaPayload = (opCode: number): Uint8Array => {
    const parts: Uint8Array[] = [];
    const pushU8 = (v: number) => parts.push(new Uint8Array([v]));
    const pushU32 = (v: number) => {
      const b = new Uint8Array(4);
      new DataView(b.buffer).setUint32(0, v, true);
      parts.push(b);
    };
    const pushU64 = (v: bigint) => {
      const b = new Uint8Array(8);
      new DataView(b.buffer).setBigUint64(0, v, true);
      parts.push(b);
    };
    const pushStr = (s: string) => {
      const enc = new TextEncoder().encode(s);
      pushU32(enc.length);
      parts.push(enc);
    };
    pushU64(1n); // subscriptionId
    pushU64(1n); // databaseEpoch
    pushU64(1n); // securityVersion
    pushU32(1); // count
    pushStr("acme");
    pushU64(9n); // revision
    pushU32(0); // ordinal
    pushU64(9n); // txId
    pushStr("m-op");
    pushStr("/orgs/acme/posts/p1");
    pushU8(opCode);
    pushU32(0); // changedFields
    pushU8(ValueTag.ABSENT);
    pushU8(ValueTag.ABSENT);
    const total = parts.reduce((acc, p) => acc + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  };

  assert.equal(decodeSubscribeDelta(buildDeltaPayload(ChangeOp.VIEW_EXIT)).deltas[0].op, ChangeOp.VIEW_EXIT);
  assert.equal(decodeSubscribeDelta(buildDeltaPayload(ChangeOp.VIEW_INVALIDATE)).deltas[0].op, ChangeOp.VIEW_INVALIDATE);
  assert.throws(() => decodeSubscribeDelta(buildDeltaPayload(99)), (e: unknown) => e instanceof ZdbError);

  // 2. ZdbBuilder filtered watch preserves VIEW_EXIT and re-queries on VIEW_INVALIDATE
  let pushedCb: WatchCallback | null = null;
  let requeryCount = 0;
  const transport: ZdbTransport = {
    defaultClientId: "b-c8",
    nextMutationId: () => "m",
    async executeQuery(): Promise<QueryResponse> {
      requeryCount += 1;
      return {
        snapshotRevision: 10n,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "acme",
            path: "/orgs/acme/posts/p2",
            revision: 10n,
            generation: 1n,
            deleted: false,
            payload: { status: "todo" },
          },
        ],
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
    async subscribe(_p, _k, cb) {
      pushedCb = cb;
      const ack: SubscribeAck = {
        subscriptionId: 5n,
        cursor: makeCursor(1n),
        snapshot: [
          {
            partitionId: "acme",
            path: "/orgs/acme/posts/p1",
            revision: 1n,
            generation: 1n,
            deleted: false,
            payload: { status: "todo" },
          },
        ],
        deltas: [],
      };
      return { ack, unsubscribe: async () => {} };
    },
  };

  const events: WatchEvent[] = [];
  const unsub = await new ZdbBuilder(transport, "/orgs/acme/posts")
    .where("status", "==", "todo")
    .watch((ev) => events.push(ev));

  pushedCb!({
    type: "delta",
    subscriptionId: 5n,
    deltas: [
      {
        partitionId: "acme",
        revision: 2n,
        ordinal: 0,
        txId: 2n,
        mutationId: "m-exit",
        recordPath: "/orgs/acme/posts/p1",
        op: ChangeOp.VIEW_EXIT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
    ],
  });
  assert.equal(events.length, 2);
  assert.equal(events[1].deltas?.[0].op, ChangeOp.VIEW_EXIT);
  assert.equal(events[1].snapshot?.length, 0);

  pushedCb!({
    type: "delta",
    subscriptionId: 5n,
    deltas: [
      {
        partitionId: "acme",
        revision: 10n,
        ordinal: 0,
        txId: 10n,
        mutationId: "m-inv",
        recordPath: "/orgs/acme/posts",
        op: ChangeOp.VIEW_INVALIDATE,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
    ],
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(requeryCount, 1);
  assert.equal(events.length, 3);
  assert.equal(events[2].type, "snapshot");
  assert.deepEqual(
    events[2].snapshot?.map((r) => r.path),
    ["/orgs/acme/posts/p2"],
  );
  await unsub();
});

// --- 5. D7: Safe INT64 <-> JS number, >2^53 <-> bigint, and SubscribeQuerySpec countOnly wire encoding ---

test("D7: Safe INT64 round-trips as JS number in typed collection<T>(), large INT64 > 2^53 stays bigint, and SubscribeQuerySpec encodes countOnly", async () => {
  // 1. Wire round-trip across safe and unsafe INT64 boundaries
  const safeVal = decodeValue(encodeValue({ score: 42, neg: -9007199254740991, maxSafe: 9007199254740991 })) as Record<
    string,
    unknown
  >;
  assert.equal(typeof safeVal.score, "number");
  assert.equal(safeVal.score, 42);
  assert.equal(typeof safeVal.neg, "number");
  assert.equal(safeVal.neg, Number.MIN_SAFE_INTEGER);
  assert.equal(typeof safeVal.maxSafe, "number");
  assert.equal(safeVal.maxSafe, Number.MAX_SAFE_INTEGER);

  const bigVal = decodeValue(
    encodeValue({ overMax: 9007199254740992n, huge: 9223372036854775807n, underMin: -9007199254740992n }),
  ) as Record<string, unknown>;
  assert.equal(typeof bigVal.overMax, "bigint");
  assert.equal(bigVal.overMax, 9007199254740992n);
  assert.equal(typeof bigVal.huge, "bigint");
  assert.equal(bigVal.huge, 9223372036854775807n);
  assert.equal(typeof bigVal.underMin, "bigint");
  assert.equal(bigVal.underMin, -9007199254740992n);

  // 2. Typed collection<{ score: number }>() runtime contract through wire encode/decode
  interface Scored {
    score: number;
  }
  const wireStored = new Map<string, Uint8Array>();
  const wireTransport: ZdbTransport = {
    defaultClientId: "d7",
    nextMutationId: () => "m-d7",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      const raw = wireStored.get(req.path);
      return {
        snapshotRevision: 1n,
        databaseEpoch: 1n,
        count: raw ? 1n : 0n,
        items: raw
          ? [
              {
                partitionId: "acme",
                path: req.path,
                revision: 1n,
                generation: 1n,
                deleted: false,
                payload: decodeValue(raw),
              },
            ]
          : [],
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
      wireStored.set(env.path, encodeValue(env.payload ?? ABSENT));
      return { revision: 1n, generation: 1n, status: ErrorCode.OK, result: ABSENT };
    },
    async executeTx() {
      throw new Error("unused");
    },
  };
  const col = new ZdbCollectionRef<Scored>(wireTransport, "/orgs/acme/scores");
  await col.doc("s1").set({ score: 123 });
  const got = await col.doc("s1").get();
  assert.notEqual(got, ABSENT);
  if (got !== ABSENT) {
    assert.equal(typeof got.score, "number");
    assert.equal(got.score + 1, 124);
  }

  // 3. SubscribeQuerySpec trailing countOnly: u8
  const baseSpec: SubscribeQuerySpec = {
    filters: [{ field: "status", op: FilterOp.EQ, value: "open" }],
  };
  const countSpec: SubscribeQuerySpec = {
    filters: [{ field: "status", op: FilterOp.EQ, value: "open" }],
    countOnly: true,
  };
  const baseFrame = decodeFrame(
    encodeSubscribeReq(1, "/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION, undefined, baseSpec),
  );
  const countFrame = decodeFrame(
    encodeSubscribeReq(1, "/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION, undefined, countSpec),
  );
  assert.equal(countFrame.payload.length, baseFrame.payload.length + 1);
  assert.equal(countFrame.payload[countFrame.payload.length - 1], 1);
});

// --- 6. D5-CLI: zdb index create sends id=0, defaults to building, supports --sync/--online/--wait ---

test("D5-CLI: zdb index create sends id=0, defaults to state=building, and supports --sync and --wait", async () => {
  const cliPath = path.join(repoRoot, "cli/zdb.mjs");
  const receivedReqs: Array<{ action: number; id: number; name: string; state: number }> = [];
  let listPollCount = 0;

  const encodeAdminResp = (reqId: number, idx: { id: number; name: string; pat: string; state: number }): Buffer => {
    const chunks: Buffer[] = [];
    const writeStr = (s: string) => {
      const b = Buffer.from(s, "utf8");
      const l = Buffer.alloc(4);
      l.writeUInt32LE(b.length, 0);
      chunks.push(l, b);
    };
    chunks.push(Buffer.from([1])); // ok
    const cnt = Buffer.alloc(4);
    cnt.writeUInt32LE(1, 0);
    chunks.push(cnt);
    const idBuf = Buffer.alloc(4);
    idBuf.writeUInt32LE(idx.id, 0);
    chunks.push(idBuf);
    writeStr(idx.name);
    writeStr(idx.pat);
    chunks.push(Buffer.from([IndexKind.SCALAR, idx.state]));
    const fcnt = Buffer.alloc(4);
    fcnt.writeUInt32LE(1, 0);
    chunks.push(fcnt);
    writeStr("status");
    chunks.push(Buffer.from([SortDirection.ASC]));
    const payload = Buffer.concat(chunks);
    return Buffer.from(encodeFrame(MsgType.ADMIN_INDEX_RESP, reqId, payload));
  };

  let createdName = "";
  let createdState = IndexState.BUILDING;
  const srv = http.createServer((req, res) => {
    const bodyChunks: Buffer[] = [];
    req.on("data", (c: Buffer) => bodyChunks.push(c));
    req.on("end", () => {
      const buf = Buffer.concat(bodyChunks);
      const reqId = buf.readUInt32LE(8);
      const action = buf.readUInt8(16);
      const id = buf.readUInt32LE(17);
      const nameLen = buf.readUInt32LE(21);
      const name = buf.subarray(25, 25 + nameLen).toString("utf8");
      const patOff = 25 + nameLen;
      const patLen = buf.readUInt32LE(patOff);
      const stateOff = patOff + 4 + patLen + 1;
      const state = buf.readUInt8(stateOff);
      receivedReqs.push({ action, id, name, state });

      if (action === 0) {
        createdName = name;
        createdState = state;
      } else if (action === 3) {
        listPollCount += 1;
        if (listPollCount >= 2) {
          createdState = IndexState.READY;
        }
      }
      const resp = encodeAdminResp(reqId, {
        id: 77,
        name: createdName || "idx_test",
        pat: "/orgs/$orgId/posts/$postId",
        state: createdState,
      });
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(resp);
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const port = (srv.address() as net.AddressInfo).port;
  const url = `http://127.0.0.1:${port}`;

  try {
    // 1. Default create -> sends id=0 and state=building (0), never calls list first!
    const r1 = await execFileAsync(process.execPath, [
      cliPath,
      "index",
      "create",
      "/orgs/$orgId/posts/$postId",
      "status",
      "--name",
      "idx_online_default",
      "--url",
      url,
    ]);
    assert.equal(receivedReqs.length, 1, "must not make racy pre-flight list request");
    assert.equal(receivedReqs[0].action, 0);
    assert.equal(receivedReqs[0].id, 0);
    assert.equal(receivedReqs[0].state, IndexState.BUILDING);
    assert.match(r1.stdout, /#77/);
    assert.match(r1.stdout, /building/);

    // 2. --sync -> sends id=0 and state=ready (1)
    receivedReqs.length = 0;
    const r2 = await execFileAsync(process.execPath, [
      cliPath,
      "index",
      "create",
      "/orgs/$orgId/posts/$postId",
      "status",
      "--sync",
      "--name",
      "idx_sync_ready",
      "--url",
      url,
    ]);
    assert.equal(receivedReqs.length, 1);
    assert.equal(receivedReqs[0].id, 0);
    assert.equal(receivedReqs[0].state, IndexState.READY);
    assert.match(r2.stdout, /ready/);

    // 3. --wait -> sends id=0, state=building, then polls list until ready!
    receivedReqs.length = 0;
    listPollCount = 0;
    const r3 = await execFileAsync(process.execPath, [
      cliPath,
      "index",
      "create",
      "/orgs/$orgId/posts/$postId",
      "status",
      "--wait",
      "--name",
      "idx_wait_ready",
      "--url",
      url,
    ]);
    assert.equal(receivedReqs[0].action, 0);
    assert.equal(receivedReqs[0].id, 0);
    assert.equal(receivedReqs[0].state, IndexState.BUILDING);
    assert.ok(listPollCount >= 2, "expected --wait to poll until index reached ready");
    assert.match(r3.stdout, /ready/);
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 7. F8-TS: Multi-collection partition checkpoint isolation & online ensureIndex({ state: "building" }) ---

test("F8-TS: sibling collection cached at rev 5 + full query of /posts at rev 50 does NOT skip rev 30 comment update", async () => {
  const pullCalls: Array<{ pid: string; afterRev: bigint; afterOrdinal: number | undefined }> = [];
  const serverComments = new Map<string, RecordEnvelope>([
    [
      "/orgs/acme/comments/c1",
      {
        partitionId: "acme",
        path: "/orgs/acme/comments/c1",
        revision: 5n,
        generation: 1n,
        deleted: false,
        payload: { body: "v1-at-rev5" },
      },
    ],
  ]);
  const serverPosts: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/p1",
      revision: 50n,
      generation: 1n,
      deleted: false,
      payload: { title: "Post at rev 50" },
    },
  ];
  const journalEvents: ChangeEvent[] = [
    {
      partitionId: "acme",
      revision: 30n,
      ordinal: 0,
      txId: 30n,
      mutationId: "m-c1-30",
      recordPath: "/orgs/acme/comments/c1",
      op: ChangeOp.UPDATE,
      changedFields: ["body"],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { body: "v2-at-rev30" },
    },
    {
      partitionId: "acme",
      revision: 50n,
      ordinal: 0,
      txId: 50n,
      mutationId: "m-p1-50",
      recordPath: "/orgs/acme/posts/p1",
      op: ChangeOp.INSERT,
      changedFields: ["title"],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { title: "Post at rev 50" },
    },
  ];

  const transport: OfflineTransport = {
    defaultClientId: "f8-ts-client",
    nextMutationId: () => "f8-m1",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      if (req.exactGet && req.path === "/orgs/acme/comments/c1") {
        const rec = serverComments.get(req.path)!;
        return {
          snapshotRevision: 5n,
          databaseEpoch: 1n,
          count: 1n,
          items: [rec],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      if (!req.exactGet && req.path === "/orgs/acme/posts") {
        return {
          snapshotRevision: 50n,
          databaseEpoch: 1n,
          count: BigInt(serverPosts.length),
          items: serverPosts,
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      return {
        snapshotRevision: 50n,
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
    async pullChanges(partitionId, afterRevision, _expectedEpoch, afterOrdinal): Promise<SyncPullResp> {
      const after = typeof afterRevision === "bigint" ? afterRevision : BigInt(afterRevision);
      pullCalls.push({ pid: partitionId, afterRev: after, afterOrdinal });
      const matching = journalEvents.filter((ev) => ev.revision > after);
      return {
        databaseEpoch: 1n,
        currentRevision: 50n,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: matching,
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  const client = new OfflineZdbClient({
    transport,
    storage: new MemoryPersistenceAdapter(),
    warnOnMemoryFallback: false,
    boundaryRules: [{ pattern: "/orgs/$orgId/comments/$commentId", partitionSource: "orgId" }],
  });
  await client.init();

  // 1. Cache /orgs/acme/comments/c1 at rev 5 (no partition checkpoint yet)
  const c1Initial = await client.at("/orgs/acme/comments/c1").get();
  assert.deepEqual(c1Initial.data, { body: "v1-at-rev5" });

  // 2. Full unfiltered query of sibling collection /orgs/acme/posts returns at rev 50
  const postsList = await client.at("/orgs/acme/posts").list();
  assert.equal(postsList.data.length, 1);

  // 3. Reconnect MUST NOT skip rev 30 update on /orgs/acme/comments/c1!
  await client.simulateOffline();
  await client.reconnect();

  assert.ok(pullCalls.length >= 1, "expected sync_pull for acme");
  assert.ok(
    pullCalls[0].afterRev <= 5n,
    `expected partition checkpoint clamped <= 5n, got ${pullCalls[0].afterRev}`,
  );

  await client.simulateOffline();
  const c1After = await client.at("/orgs/acme/comments/c1").get();
  assert.deepEqual(c1After.data, { body: "v2-at-rev30" });

  // 4. Reverse order: full query of /posts at rev 50 first, then sibling /comments/c1 cached at rev 5
  const storage2 = new MemoryPersistenceAdapter();
  const boundaries2 = BoundaryRegistryTs.createDefault();
  boundaries2.addRule({ pattern: "/orgs/$orgId/comments/$commentId", partitionSource: "orgId" });
  const cache2 = new NormalizedRecordCache(storage2, boundaries2);
  await cache2.load();
  await cache2.applyQueryResponse(
    { path: "/orgs/acme/posts" },
    {
      snapshotRevision: 50n,
      databaseEpoch: 1n,
      count: 1n,
      items: serverPosts,
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  assert.equal(cache2.getPartitionCheckpoint("acme").revision, 50n);
  await cache2.putRecord(serverComments.get("/orgs/acme/comments/c1")!);
  assert.equal(
    cache2.getPartitionCheckpoint("acme").revision,
    5n,
    "caching an older sibling collection record must clamp collection-bootstrapped checkpoint",
  );

  // 5. ensureIndex input normalization allows { state: "building" } cleanly for online creation
  const onlineDef = normalizeEnsureIndexInput({
    name: "idx_online_comments",
    collection_pattern: "/orgs/$orgId/comments/$commentId",
    fields: [{ name: "createdAt", direction: "desc" }],
    state: "building",
  });
  assert.equal(onlineDef.id, 0);
  assert.equal(onlineDef.state, IndexState.BUILDING);
});

test("G6-TS: shallow and depth-limited queries MUST NOT bootstrap or advance partition checkpoints over older cached descendants", async () => {
  const storage = new MemoryPersistenceAdapter();
  const boundaries = BoundaryRegistryTs.createDefault();
  boundaries.addRule({ pattern: "/orgs/$orgId/projects/$projId", partitionSource: "orgId" });
  boundaries.addRule({ pattern: "/orgs/$orgId/projects/$projId/tasks/$taskId", partitionSource: "orgId" });

  const cache = new NormalizedRecordCache(storage, boundaries);
  await cache.load();

  // 1. Seed an older descendant record at rev 5 (no partition checkpoint yet)
  await cache.putRecord({
    partitionId: "acme",
    path: "/orgs/acme/projects/p1/tasks/t1",
    revision: 5n,
    generation: 1n,
    deleted: false,
    payload: { title: "OldTask-v1" },
  });
  assert.deepEqual(cache.getPartitionCheckpoint("acme"), { revision: 0n, ordinal: null });

  // 2. A shallow: true query at rev 50 MUST NOT bootstrap the partition checkpoint to 50
  await cache.applyQueryResponse(
    { path: "/orgs/acme/projects", shallow: true },
    {
      snapshotRevision: 50n,
      databaseEpoch: 1n,
      count: 1n,
      items: [
        {
          partitionId: "acme",
          path: "/orgs/acme/projects/p1",
          revision: 50n,
          generation: 1n,
          deleted: false,
          payload: { name: "Proj1" },
        },
      ],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  assert.deepEqual(
    cache.getPartitionCheckpoint("acme"),
    { revision: 0n, ordinal: null },
    "shallow: true query must NOT bootstrap partition checkpoint",
  );

  // 3. A depth: 1 query at rev 60 MUST NOT bootstrap or advance the partition checkpoint to 60
  await cache.applyQueryResponse(
    { path: "/orgs/acme/projects", depth: 1 },
    {
      snapshotRevision: 60n,
      databaseEpoch: 1n,
      count: 1n,
      items: [
        {
          partitionId: "acme",
          path: "/orgs/acme/projects/p1",
          revision: 60n,
          generation: 1n,
          deleted: false,
          payload: { name: "Proj1-v2" },
        },
      ],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  assert.deepEqual(
    cache.getPartitionCheckpoint("acme"),
    { revision: 0n, ordinal: null },
    "depth-limited query must NOT bootstrap partition checkpoint",
  );

  // 4. Even after a full unfiltered query bootstraps a sibling collection, shallow/depth queries never advance past it
  await cache.applyQueryResponse(
    { path: "/orgs/acme/posts" },
    {
      snapshotRevision: 20n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  // Clamped to 5n because /orgs/acme/projects/p1/tasks/t1 is outside /orgs/acme/posts
  assert.equal(cache.getPartitionCheckpoint("acme").revision, 5n);

  await cache.applyQueryResponse(
    { path: "/orgs/acme/projects", shallow: true },
    {
      snapshotRevision: 99n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  await cache.applyQueryResponse(
    { path: "/orgs/acme/projects", depth: 1 },
    {
      snapshotRevision: 100n,
      databaseEpoch: 1n,
      count: 0n,
      items: [],
      nextPageCursor: null,
      includedRefs: [],
    },
  );
  assert.equal(
    cache.getPartitionCheckpoint("acme").revision,
    5n,
    "shallow/depth queries must never advance existing checkpoint over older cached descendants",
  );
});

test("H4-ts: CURSOR_EXPIRED resync with shallow parent query preserves nested descendant and never sets shallow partition checkpoint", async () => {
  // 1. Direct unit check: markQueryCoverageComplete with shallow: true or depth !== undefined
  //    MUST NEVER bootstrap a partition checkpoint even on an empty cache!
  {
    const boundaries = BoundaryRegistryTs.createDefault();
    boundaries.addRule({
      pattern: "/orgs/$orgId/posts/$postId/comments/$commentId",
      partitionSource: "orgId",
      partitionIsLiteral: false,
      bucketVar: null,
      bucketCount: 0,
    });
    const cache = new NormalizedRecordCache(new MemoryStorage(), boundaries);
    await cache.load();
    await cache.markQueryCoverageComplete(
      { path: "/orgs/acme/posts", shallow: true },
      50n,
      1n,
      ["/orgs/acme/posts/p1"],
      "acme",
    );
    assert.deepEqual(
      cache.getPartitionCheckpoint("acme"),
      { revision: 0n, ordinal: null },
      "markQueryCoverageComplete with shallow: true must NEVER bootstrap a partition checkpoint",
    );
    await cache.markQueryCoverageComplete(
      { path: "/orgs/acme/posts", depth: 1 },
      60n,
      1n,
      ["/orgs/acme/posts/p1"],
      "acme",
    );
    assert.deepEqual(
      cache.getPartitionCheckpoint("acme"),
      { revision: 0n, ordinal: null },
      "markQueryCoverageComplete with depth !== undefined must NEVER bootstrap a partition checkpoint",
    );
  }

  // 2. End-to-end CURSOR_EXPIRED resync with a shallow parent query on /orgs/acme/posts
  //    while both /orgs/acme/posts/p1 AND nested descendant /orgs/acme/posts/p1/comments/c1 are cached:
  //    c1 MUST be explicitly refetched & preserved (never skipped by shallow parent coverage)
  //    and NO shallow query may set a partition checkpoint!
  const queriesSeen: QueryRequest[] = [];
  let postRev = 5n;
  let commentRev = 5n;
  let commentBody = "comment-v1";
  let expireCursor = false;

  const transport: OfflineTransport = {
    defaultClientId: "h4-ts-client",
    nextMutationId: () => "m-h4",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      queriesSeen.push({ ...req });
      if (req.exactGet && req.path === "/orgs/acme/posts/p1/comments/c1") {
        return {
          snapshotRevision: commentRev,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: "/orgs/acme/posts/p1/comments/c1",
              revision: commentRev,
              generation: 1n,
              deleted: false,
              payload: { body: commentBody },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      if (!req.exactGet && req.path === "/orgs/acme/posts") {
        // Shallow query returns ONLY direct child p1 — NOT nested descendant comments/c1!
        const items: RecordEnvelope[] = [
          {
            partitionId: "acme",
            path: "/orgs/acme/posts/p1",
            revision: postRev,
            generation: 1n,
            deleted: false,
            payload: { title: `Post-${postRev}` },
          },
        ];
        if (!req.shallow && req.depth === undefined) {
          items.push({
            partitionId: "acme",
            path: "/orgs/acme/posts/p1/comments/c1",
            revision: commentRev,
            generation: 1n,
            deleted: false,
            payload: { body: commentBody },
          });
        }
        return {
          snapshotRevision: postRev,
          databaseEpoch: 1n,
          count: BigInt(items.length),
          items,
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      return {
        snapshotRevision: postRev,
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
    async pullChanges(): Promise<SyncPullResp> {
      if (expireCursor) {
        throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "journal cursor expired");
      }
      return {
        databaseEpoch: 1n,
        currentRevision: postRev,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: [],
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  const client = new OfflineZdbClient({
    clientId: "h4-ts-client",
    transport,
    storage: new MemoryStorage(),
    online: true,
    boundaryRules: [
      {
        pattern: "/orgs/$orgId/posts/$postId/comments/$commentId",
        partitionSource: "orgId",
        partitionIsLiteral: false,
        bucketVar: null,
        bucketCount: 0,
      },
    ],
  });
  await client.init();

  // Cache /orgs/acme/posts/p1 via shallow parent query AND nested descendant /orgs/acme/posts/p1/comments/c1
  // directly in the cache (simulating a descendant populated via sync/ref without its own covered query).
  const initialPosts = await client.at("/orgs/acme/posts").shallow().list();
  assert.equal(initialPosts.data.length, 1);
  assert.equal(initialPosts.data[0].path, "/orgs/acme/posts/p1");
  await client.getCache().putRecord({
    partitionId: "acme",
    path: "/orgs/acme/posts/p1/comments/c1",
    revision: 5n,
    generation: 1n,
    deleted: false,
    payload: { body: "comment-v1" },
  });
  assert.deepEqual(
    client.getCache().getPartitionCheckpoint("acme"),
    { revision: 0n, ordinal: null },
    "shallow parent query must not establish a partition checkpoint",
  );

  // Advance server state and trigger CURSOR_EXPIRED resync on reconnect
  await client.simulateOffline();
  postRev = 55n;
  commentRev = 55n;
  commentBody = "comment-v2-preserved";
  expireCursor = true;
  queriesSeen.length = 0;

  const report = await client.reconnect();
  assert.equal(report.resynced, true);

  // Verify shallow parent query was replayed as shallow AND nested descendant c1 was explicitly refetched!
  assert.ok(
    queriesSeen.some((q) => !q.exactGet && q.path === "/orgs/acme/posts" && q.shallow === true),
    "expected shallow parent query to be replayed as shallow",
  );
  assert.ok(
    queriesSeen.some((q) => q.exactGet === true && q.path === "/orgs/acme/posts/p1/comments/c1"),
    "expected nested descendant c1 to be explicitly refetched during shallow parent resync",
  );

  // Verify BOTH p1 and nested descendant c1 are preserved in cache after resync!
  await client.simulateOffline();
  const p1After = await client.at("/orgs/acme/posts/p1").get();
  assert.deepEqual(p1After.data, { title: "Post-55" });
  const c1After = await client.at("/orgs/acme/posts/p1/comments/c1").get();
  assert.deepEqual(c1After.data, { body: "comment-v2-preserved" });

  // Verify NO shallow query set a partition checkpoint!
  assert.deepEqual(
    client.getCache().getPartitionCheckpoint("acme"),
    { revision: 0n, ordinal: null },
    "shallow parent resync must NEVER set a partition checkpoint",
  );

  await client.close();
});

test("I3-ts: CURSOR_EXPIRED resync surfaces incomplete/failedPaths when descendant exactGet fails and self-heals on next reconnect", async () => {
  const descendantPath = "/orgs/acme/posts/p1/comments/c1";
  let failDescendantGet = true;
  let descendantGetAttempts = 0;
  let expireCursor = false;
  let postRev = 5n;
  let commentRev = 5n;
  let commentBody = "comment-v1";

  const transport: OfflineTransport = {
    defaultClientId: "i3-ts-client",
    nextMutationId: () => "m-i3",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      if (req.exactGet && req.path === descendantPath) {
        descendantGetAttempts += 1;
        if (failDescendantGet) {
          throw new Error("ECONNRESET: transient failure fetching nested descendant");
        }
        return {
          snapshotRevision: commentRev,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: descendantPath,
              revision: commentRev,
              generation: 1n,
              deleted: false,
              payload: { body: commentBody },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      if (!req.exactGet && req.path === "/orgs/acme/posts") {
        return {
          snapshotRevision: postRev,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: "/orgs/acme/posts/p1",
              revision: postRev,
              generation: 1n,
              deleted: false,
              payload: { title: `Post-${postRev}` },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      return {
        snapshotRevision: postRev,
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
    async pullChanges(): Promise<SyncPullResp> {
      if (expireCursor) {
        expireCursor = false;
        throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "journal cursor expired");
      }
      return {
        databaseEpoch: 1n,
        currentRevision: postRev,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: [],
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  const resyncEvents: OfflineResyncEvent[] = [];
  const client = new OfflineZdbClient({
    clientId: "i3-ts-client",
    transport,
    storage: new MemoryStorage(),
    online: true,
    onResync: (ev) => resyncEvents.push(ev),
    boundaryRules: [
      {
        pattern: "/orgs/$orgId/posts/$postId/comments/$commentId",
        partitionSource: "orgId",
        partitionIsLiteral: false,
        bucketVar: null,
        bucketCount: 0,
      },
    ],
  });
  await client.init();

  // Seed shallow parent query + nested descendant in local cache
  await client.at("/orgs/acme/posts").shallow().list();
  await client.getCache().putRecord({
    partitionId: "acme",
    path: descendantPath,
    revision: 5n,
    generation: 1n,
    deleted: false,
    payload: { body: "comment-v1" },
  });

  // Go offline, advance server, trigger CURSOR_EXPIRED while descendant GET fails
  await client.simulateOffline();
  postRev = 42n;
  commentRev = 42n;
  commentBody = "comment-v2-self-healed";
  expireCursor = true;
  failDescendantGet = true;
  descendantGetAttempts = 0;

  // Reconnect #1: descendant GET fails (initial + 1 retry = 2 attempts) -> MUST report incomplete: true + failedPaths!
  const report1 = await client.reconnect();
  assert.equal(report1.resynced, true);
  assert.equal(report1.incomplete, true);
  assert.deepEqual(report1.failedPaths, [descendantPath]);
  assert.equal(descendantGetAttempts, 2, "expected 1 initial attempt + 1 retry on transient error");
  assert.equal(resyncEvents.length, 1);
  assert.equal(resyncEvents[0].incomplete, true);
  assert.deepEqual(resyncEvents[0].failedPaths, [descendantPath]);
  assert.deepEqual(client.getPendingResyncPaths(), [descendantPath]);
  // Cache was reset on CURSOR_EXPIRED so descendant is not yet present
  assert.equal(client.getCache().getRecord(descendantPath), undefined);

  // Reconnect #2: transport recovers (no CURSOR_EXPIRED needed!) -> pendingResyncPaths automatically retried!
  await client.simulateOffline();
  failDescendantGet = false;
  descendantGetAttempts = 0;

  const report2 = await client.reconnect();
  assert.equal(report2.incomplete, false);
  assert.deepEqual(report2.failedPaths, []);
  assert.equal(descendantGetAttempts, 1);
  assert.deepEqual(client.getPendingResyncPaths(), []);

  // Verify descendant c1 was automatically recovered into cache!
  await client.simulateOffline();
  const c1After = await client.at(descendantPath).get();
  assert.deepEqual(c1After.data, { body: "comment-v2-self-healed" });
  const p1After = await client.at("/orgs/acme/posts/p1").get();
  assert.deepEqual(p1After.data, { title: "Post-42" });

  await client.close();
});

test("J3-ts: Simulated crash/restart mid-resync reloads durable pendingResyncPaths and recovers descendant cleanly on reconnect", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-j3-crash-resync-"));
  const persistFile = path.join(tmpDir, "j3_resync_state.json");
  const descendantPath = "/orgs/acme/posts/p1/comments/c1";
  const postPath = "/orgs/acme/posts/p1";

  try {
    let postRev = 5n;
    let commentRev = 5n;
    let commentBody = "comment-v1";
    let expireCursor = false;
    let crashMidResync = false;
    let crashedMidResync!: () => void;
    const midResyncReached = new Promise<void>((resolve) => {
      crashedMidResync = resolve;
    });
    let releaseHungQuery!: () => void;
    const hungQueryPromise = new Promise<void>((resolve) => {
      releaseHungQuery = resolve;
    });

    const makeTransport = (): OfflineTransport => ({
      defaultClientId: "j3-crash-client",
      nextMutationId: () => "m-j3-crash",
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        if (req.exactGet && req.path === descendantPath) {
          if (crashMidResync) {
            crashMidResync = false;
            crashedMidResync();
            // Simulate abrupt tab/process crash before exactGet finishes or end-of-resync persist runs
            await hungQueryPromise;
            throw new Error("aborted crashed client");
          }
          return {
            snapshotRevision: commentRev,
            databaseEpoch: 2n,
            count: 1n,
            items: [
              {
                partitionId: "acme",
                path: descendantPath,
                revision: commentRev,
                generation: 1n,
                deleted: false,
                payload: { body: commentBody },
              },
            ],
            nextPageCursor: null,
            includedRefs: [],
          };
        }
        if (req.exactGet && req.path === postPath) {
          return {
            snapshotRevision: postRev,
            databaseEpoch: 2n,
            count: 1n,
            items: [
              {
                partitionId: "acme",
                path: postPath,
                revision: postRev,
                generation: 1n,
                deleted: false,
                payload: { title: `Post-${postRev}` },
              },
            ],
            nextPageCursor: null,
            includedRefs: [],
          };
        }
        if (!req.exactGet && req.path === "/orgs/acme/posts") {
          return {
            snapshotRevision: postRev,
            databaseEpoch: postRev === 5n ? 1n : 2n,
            count: 1n,
            items: [
              {
                partitionId: "acme",
                path: postPath,
                revision: postRev,
                generation: 1n,
                deleted: false,
                payload: { title: `Post-${postRev}` },
              },
            ],
            nextPageCursor: null,
            includedRefs: [],
          };
        }
        return {
          snapshotRevision: postRev,
          databaseEpoch: 2n,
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
      async pullChanges(): Promise<SyncPullResp> {
        if (expireCursor) {
          expireCursor = false;
          throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "journal cursor expired");
        }
        return {
          databaseEpoch: 2n,
          currentRevision: postRev,
          gcFloorRevision: 0n,
          securityVersion: 1n,
          events: [],
          hasMore: false,
          lastOrdinal: 0xffffffff,
        };
      },
    });

    const boundaryRules = [
      {
        pattern: "/orgs/$orgId/posts/$postId/comments/$commentId",
        partitionSource: "orgId",
        partitionIsLiteral: false,
        bucketVar: null,
        bucketCount: 0,
      },
    ];

    // Session 1: seed shallow parent + nested descendant, then crash mid-resync after resetForEpochChange!
    const storage1 = new MemoryPersistenceAdapter({ filePath: persistFile });
    const client1 = new OfflineZdbClient({
      clientId: "j3-crash-client",
      transport: makeTransport(),
      storage: storage1,
      online: true,
      boundaryRules,
    });
    await client1.init();
    await client1.at("/orgs/acme/posts").shallow().list();
    await client1.getCache().putRecord({
      partitionId: "acme",
      path: descendantPath,
      revision: 5n,
      generation: 1n,
      deleted: false,
      payload: { body: "comment-v1" },
    });

    await client1.simulateOffline();
    postRev = 55n;
    commentRev = 55n;
    commentBody = "comment-v2-after-crash";
    expireCursor = true;
    crashMidResync = true;

    const client1Reconnect = client1.reconnect().catch(() => {});
    await midResyncReached;

    // Immediately instantiate a fresh OfflineZdbClient over the same persisted file BEFORE client1 finishes!
    const storage2 = new MemoryPersistenceAdapter({ filePath: persistFile });
    const client2 = new OfflineZdbClient({
      clientId: "j3-crash-client",
      transport: makeTransport(),
      storage: storage2,
      online: true,
      boundaryRules,
    });
    await client2.init();

    // Durable retry intent persisted BEFORE resetForEpochChange MUST survive the mid-resync crash!
    assert.ok(
      client2.getPendingResyncPaths().includes(descendantPath),
      `expected persisted pendingResyncPaths to contain ${descendantPath}, got ${JSON.stringify(client2.getPendingResyncPaths())}`,
    );
    assert.equal(
      client2.getCache().getRecord(descendantPath),
      undefined,
      "descendant should not be in cache yet after crash mid-resync",
    );

    // Reconnect on fresh instance recovers the descendant cleanly and clears pendingResyncPaths
    const report2 = await client2.reconnect();
    assert.equal(report2.incomplete, false);
    assert.deepEqual(report2.failedPaths, []);
    assert.deepEqual(client2.getPendingResyncPaths(), []);

    await client2.simulateOffline();
    const recoveredComment = await client2.at(descendantPath).get();
    assert.deepEqual(recoveredComment.data, { body: "comment-v2-after-crash" });
    const recoveredPost = await client2.at(postPath).get();
    assert.deepEqual(recoveredPost.data, { title: "Post-55" });

    // Clean up hung client1
    await client1.close();
    releaseHungQuery();
    await client1Reconnect;
    await client2.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("J3-ts: Permanent PERMISSION_DENIED/RECORD_DELETED drops path from pendingResyncPaths and evicts from cache instead of retrying forever", async () => {
  const deniedPath = "/orgs/acme/posts/p1/comments/secret-c1";
  const deletedPath = "/orgs/acme/posts/p1/comments/deleted-c2";
  const allowedPath = "/orgs/acme/posts/p1/comments/ok-c3";
  let expireCursor = false;
  let deniedAttempts = 0;
  let deletedAttempts = 0;
  let allowedAttempts = 0;

  const transport: OfflineTransport = {
    defaultClientId: "j3-perm-client",
    nextMutationId: () => "m-j3-perm",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      if (req.exactGet && req.path === deniedPath) {
        deniedAttempts += 1;
        throw new ZdbError(ErrorCode.PERMISSION_DENIED, "access revoked");
      }
      if (req.exactGet && req.path === deletedPath) {
        deletedAttempts += 1;
        throw new ZdbError(ErrorCode.RECORD_DELETED, "record permanently deleted");
      }
      if (req.exactGet && req.path === allowedPath) {
        allowedAttempts += 1;
        return {
          snapshotRevision: 20n,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: allowedPath,
              revision: 20n,
              generation: 1n,
              deleted: false,
              payload: { body: "still-allowed" },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      if (!req.exactGet && req.path === "/orgs/acme/posts") {
        return {
          snapshotRevision: 20n,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: "/orgs/acme/posts/p1",
              revision: 20n,
              generation: 1n,
              deleted: false,
              payload: { title: "Post-20" },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      return {
        snapshotRevision: 20n,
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
    async pullChanges(): Promise<SyncPullResp> {
      if (expireCursor) {
        expireCursor = false;
        throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "cursor expired");
      }
      return {
        databaseEpoch: 1n,
        currentRevision: 20n,
        gcFloorRevision: 0n,
        securityVersion: 1n,
        events: [],
        hasMore: false,
        lastOrdinal: 0xffffffff,
      };
    },
  };

  const storage = new MemoryStorage();
  const client = new OfflineZdbClient({
    clientId: "j3-perm-client",
    transport,
    storage,
    online: true,
    boundaryRules: [
      {
        pattern: "/orgs/$orgId/posts/$postId/comments/$commentId",
        partitionSource: "orgId",
        partitionIsLiteral: false,
        bucketVar: null,
        bucketCount: 0,
      },
    ],
  });
  await client.init();

  await client.at("/orgs/acme/posts").shallow().list();
  for (const [p, body] of [
    [deniedPath, "top-secret"],
    [deletedPath, "will-be-deleted"],
    [allowedPath, "ok-v1"],
  ] as const) {
    await client.getCache().putRecord({
      partitionId: "acme",
      path: p,
      revision: 5n,
      generation: 1n,
      deleted: false,
      payload: { body },
    });
  }

  // Reconnect #1: CURSOR_EXPIRED triggers resync; secret-c1 -> PERMISSION_DENIED, deleted-c2 -> RECORD_DELETED
  await client.simulateOffline();
  expireCursor = true;
  const report1 = await client.reconnect();
  assert.equal(report1.resynced, true);
  assert.equal(report1.incomplete, false);
  assert.deepEqual(report1.failedPaths, []);
  assert.equal(deniedAttempts, 1, "permanent PERMISSION_DENIED must not be retried");
  assert.equal(deletedAttempts, 1, "permanent RECORD_DELETED must not be retried");
  assert.equal(allowedAttempts, 1);
  assert.deepEqual(
    client.getPendingResyncPaths(),
    [],
    "permanently denied/deleted paths must be dropped from pendingResyncPaths",
  );

  // Verify evicted from local cache (both RAM & offline read) while allowedPath was recovered
  await client.simulateOffline();
  assert.equal((await client.at(deniedPath).get()).data, ABSENT);
  assert.equal((await client.at(deletedPath).get()).data, ABSENT);
  assert.deepEqual((await client.at(allowedPath).get()).data, { body: "still-allowed" });

  // Reconnect #2: MUST NOT retry deniedPath or deletedPath forever!
  deniedAttempts = 0;
  deletedAttempts = 0;
  allowedAttempts = 0;
  const report2 = await client.reconnect();
  assert.equal(report2.incomplete, false);
  assert.equal(deniedAttempts, 0, "next reconnect must NOT retry permanently denied path");
  assert.equal(deletedAttempts, 0, "next reconnect must NOT retry permanently deleted path");
  assert.equal(allowedAttempts, 0);

  await client.close();
});

test("J3-ts: Failed or pagination-exhausted collection resync surfaces incomplete: true with collection path in failedPaths", async () => {
  // Case A: Collection query throws during CURSOR_EXPIRED resync
  {
    let expireCursor = false;
    let failCollection = false;
    const resyncEvents: OfflineResyncEvent[] = [];

    const transport: OfflineTransport = {
      defaultClientId: "j3-col-fail",
      nextMutationId: () => "m-j3-col-fail",
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        if (!req.exactGet && req.path === "/orgs/acme/posts") {
          if (failCollection) {
            throw new Error("ECONNRESET: collection resync failed");
          }
          return {
            snapshotRevision: 5n,
            databaseEpoch: 1n,
            count: 1n,
            items: [
              {
                partitionId: "acme",
                path: "/orgs/acme/posts/p1",
                revision: 5n,
                generation: 1n,
                deleted: false,
                payload: { title: "Post-5" },
              },
            ],
            nextPageCursor: null,
            includedRefs: [],
          };
        }
        return {
          snapshotRevision: 10n,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "acme",
              path: req.path,
              revision: 10n,
              generation: 1n,
              deleted: false,
              payload: { title: "Post-10" },
            },
          ],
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
      async pullChanges(): Promise<SyncPullResp> {
        if (expireCursor) {
          expireCursor = false;
          throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "cursor expired");
        }
        return {
          databaseEpoch: 1n,
          currentRevision: 10n,
          gcFloorRevision: 0n,
          securityVersion: 1n,
          events: [],
          hasMore: false,
          lastOrdinal: 0xffffffff,
        };
      },
    };

    const client = new OfflineZdbClient({
      clientId: "j3-col-fail",
      transport,
      storage: new MemoryStorage(),
      online: true,
      onResync: (ev) => resyncEvents.push(ev),
    });
    await client.init();
    await client.at("/orgs/acme/posts").list();

    await client.simulateOffline();
    expireCursor = true;
    failCollection = true;

    const report = await client.reconnect();
    assert.equal(report.resynced, true);
    assert.equal(report.incomplete, true, "failed collection resync MUST report incomplete: true");
    assert.ok(
      report.failedPaths?.includes("/orgs/acme/posts"),
      `expected failedPaths to include /orgs/acme/posts, got ${JSON.stringify(report.failedPaths)}`,
    );
    assert.equal(resyncEvents.length, 1);
    assert.equal(resyncEvents[0].incomplete, true);
    assert.ok(resyncEvents[0].failedPaths?.includes("/orgs/acme/posts"));
    await client.close();
  }

  // Case B: Collection query exhausts maxSyncPullPages (!res.completed)
  {
    let expireCursor = false;
    let infinitePages = false;
    const resyncEvents: OfflineResyncEvent[] = [];

    const transport: OfflineTransport = {
      defaultClientId: "j3-col-budget",
      nextMutationId: () => "m-j3-col-budget",
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        if (!req.exactGet && req.path === "/orgs/acme/posts") {
          return {
            snapshotRevision: 10n,
            databaseEpoch: 1n,
            count: 1n,
            items: [
              {
                partitionId: "acme",
                path: "/orgs/acme/posts/p1",
                revision: 10n,
                generation: 1n,
                deleted: false,
                payload: { title: "Post-10" },
              },
            ],
            nextPageCursor: infinitePages
              ? { lastPath: "/orgs/acme/posts/p1", lastSortValues: [] }
              : null,
            includedRefs: [],
          };
        }
        return {
          snapshotRevision: 10n,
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
      async pullChanges(): Promise<SyncPullResp> {
        if (expireCursor) {
          expireCursor = false;
          throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "cursor expired");
        }
        return {
          databaseEpoch: 1n,
          currentRevision: 10n,
          gcFloorRevision: 0n,
          securityVersion: 1n,
          events: [],
          hasMore: false,
          lastOrdinal: 0xffffffff,
        };
      },
    };

    const client = new OfflineZdbClient({
      clientId: "j3-col-budget",
      transport,
      storage: new MemoryStorage(),
      online: true,
      maxSyncPullPages: 2,
      onResync: (ev) => resyncEvents.push(ev),
    });
    await client.init();
    await client.at("/orgs/acme/posts").list();

    await client.simulateOffline();
    expireCursor = true;
    infinitePages = true;

    const report = await client.reconnect();
    assert.equal(report.resynced, true);
    assert.equal(
      report.incomplete,
      true,
      "pagination-budget-exhausted collection resync MUST report incomplete: true",
    );
    assert.ok(
      report.failedPaths?.includes("/orgs/acme/posts"),
      `expected failedPaths to include /orgs/acme/posts, got ${JSON.stringify(report.failedPaths)}`,
    );
    assert.equal(resyncEvents.length, 1);
    assert.equal(resyncEvents[0].incomplete, true);
    assert.ok(resyncEvents[0].failedPaths?.includes("/orgs/acme/posts"));
    await client.close();
  }
});
