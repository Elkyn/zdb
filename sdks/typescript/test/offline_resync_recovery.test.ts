import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  IndexState,
  MutationOp,
  ZdbError,
  type ChangeEvent,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type SyncPullResp,
  type ZdbValue,
} from "../src/types.ts";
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

// --- 1. Mid-transaction crash recovery with persisted (revision, ordinal) checkpoint ---

test("Mid-transaction crash recovery persists (revision, ordinal) checkpoint and resumes with zero skipped events", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-c4-crash-"));
  const persistFile = path.join(tmpDir, "c4_state.json");
  try {
    const allEvents: ChangeEvent[] = [
      {
        partitionId: "orgs",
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
        partitionId: "orgs",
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
        partitionId: "orgs",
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
        partitionId: "orgs",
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
        partitionId: "orgs",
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
    assert.deepEqual(client1.getCache().getPartitionCheckpoint("orgs"), {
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
    assert.deepEqual(client2.getCache().getPartitionCheckpoint("orgs"), {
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
    assert.deepEqual(client2.getCache().getPartitionCheckpoint("orgs"), {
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

// --- 2. Watermark isolation — narrow get() / filtered query() must not advance journal cursor ---

test("Narrow point-get and filtered/limited queries MUST NOT advance partition journal sync watermark", async () => {
  const pullCalls: Array<{ rev: bigint; ordinal: number | undefined }> = [];
  const journalEvents: ChangeEvent[] = [
    {
      partitionId: "orgs",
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
      partitionId: "orgs",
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
              partitionId: "orgs",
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
              partitionId: "orgs",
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
  assert.deepEqual(clientA.getCache().getPartitionCheckpoint("orgs"), { revision: 0n, ordinal: null });
  await clientA.at("/orgs/acme/posts").where("status", "==", "urgent").list();
  assert.deepEqual(clientA.getCache().getPartitionCheckpoint("orgs"), { revision: 0n, ordinal: null });
  assert.equal(clientA.getCache().getPartitionRevision("orgs"), 12n); // observed high-water mark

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
  assert.deepEqual(clientB.getCache().getPartitionCheckpoint("orgs"), { revision: 5n, ordinal: null });

  await clientB.at("/orgs/acme/posts/p-urgent").get(); // rev 10 narrow get
  await clientB.at("/orgs/acme/posts").where("status", "==", "urgent").list(); // rev 12 filtered query
  assert.deepEqual(clientB.getCache().getPartitionCheckpoint("orgs"), { revision: 5n, ordinal: null });

  await clientB.reconnect();
  assert.deepEqual(pullCalls[0], { rev: 5n, ordinal: undefined });
  assert.deepEqual(clientB.at("/orgs/acme/posts/p-other").getSync().data, {
    title: "Other Post Missed If Watermark Jumped",
    status: "archived",
  });
  await clientB.close();
});

// --- 3. RECEIPT_EXPIRED routes through onConflict without silently discarding ---

test("RECEIPT_EXPIRED routes to onConflict with fresh server record and retries with a new mutationId", async () => {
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
  assert.deepEqual([...seenCodes], [ErrorCode.RECEIPT_EXPIRED]);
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
  assert.deepEqual([...seenCodes], [ErrorCode.RECEIPT_EXPIRED]);
  assert.equal(rejected.length, 0);
  assert.equal(reportB.drain.discarded?.length, 1);
  assert.equal(clientB.getOutbox().pendingCount(), 0);
  await clientB.close();
});


// --- 4. Multi-collection partition checkpoint isolation & online ensureIndex({ state: "building" }) ---

test("Sibling collection cached at rev 5 + full query of /posts at rev 50 does NOT skip rev 30 comment update", async () => {
  const pullCalls: Array<{ pid: string; afterRev: bigint; afterOrdinal: number | undefined }> = [];
  const serverComments = new Map<string, RecordEnvelope>([
    [
      "/orgs/acme/comments/c1",
      {
        partitionId: "orgs",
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
      partitionId: "orgs",
      path: "/orgs/acme/posts/p1",
      revision: 50n,
      generation: 1n,
      deleted: false,
      payload: { title: "Post at rev 50" },
    },
  ];
  const journalEvents: ChangeEvent[] = [
    {
      partitionId: "orgs",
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
      partitionId: "orgs",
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
    defaultClientId: "sibling-ckpt-client",
    nextMutationId: () => "sibling-ckpt-m1",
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

  assert.ok(pullCalls.length >= 1, "expected sync_pull for orgs");
  assert.ok(
    pullCalls[0].afterRev <= 5n,
    `expected partition checkpoint clamped <= 5n, got ${pullCalls[0].afterRev}`,
  );

  await client.simulateOffline();
  const c1After = await client.at("/orgs/acme/comments/c1").get();
  assert.deepEqual(c1After.data, { body: "v2-at-rev30" });

  // 4. Reverse order: full query of /posts at rev 50 first, then sibling /comments/c1 cached at rev 5
  const storage2 = new MemoryPersistenceAdapter();
  const boundaries2 = BoundaryRegistryTs.createAuto();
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
  assert.equal(cache2.getPartitionCheckpoint("orgs").revision, 50n);
  await cache2.putRecord(serverComments.get("/orgs/acme/comments/c1")!);
  assert.equal(
    cache2.getPartitionCheckpoint("orgs").revision,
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

test("Shallow and depth-limited queries MUST NOT bootstrap or advance partition checkpoints over older cached descendants", async () => {
  const storage = new MemoryPersistenceAdapter();
  const boundaries = BoundaryRegistryTs.createAuto();

  const cache = new NormalizedRecordCache(storage, boundaries);
  await cache.load();

  // 1. Seed an older descendant record at rev 5 (no partition checkpoint yet)
  await cache.putRecord({
    partitionId: "orgs",
    path: "/orgs/acme/projects/p1/tasks/t1",
    revision: 5n,
    generation: 1n,
    deleted: false,
    payload: { title: "OldTask-v1" },
  });
  assert.deepEqual(cache.getPartitionCheckpoint("orgs"), { revision: 0n, ordinal: null });

  // 2. A shallow: true query at rev 50 MUST NOT bootstrap the partition checkpoint to 50
  await cache.applyQueryResponse(
    { path: "/orgs/acme/projects", shallow: true },
    {
      snapshotRevision: 50n,
      databaseEpoch: 1n,
      count: 1n,
      items: [
        {
          partitionId: "orgs",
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
    cache.getPartitionCheckpoint("orgs"),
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
          partitionId: "orgs",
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
    cache.getPartitionCheckpoint("orgs"),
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
  assert.equal(cache.getPartitionCheckpoint("orgs").revision, 5n);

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
    cache.getPartitionCheckpoint("orgs").revision,
    5n,
    "shallow/depth queries must never advance existing checkpoint over older cached descendants",
  );
});

test("A shallow query alone cannot advance the partition cursor, a complete refresh can", async () => {
  // 1. Direct unit check: markQueryCoverageComplete with shallow: true or depth !== undefined
  //    MUST NEVER bootstrap a partition checkpoint even on an empty cache!
  {
    const boundaries = BoundaryRegistryTs.createAuto();
    const cache = new NormalizedRecordCache(new MemoryStorage(), boundaries);
    await cache.load();
    await cache.markQueryCoverageComplete(
      { path: "/orgs/acme/posts", shallow: true },
      50n,
      1n,
      ["/orgs/acme/posts/p1"],
      "orgs",
    );
    assert.deepEqual(
      cache.getPartitionCheckpoint("orgs"),
      { revision: 0n, ordinal: null },
      "markQueryCoverageComplete with shallow: true must NEVER bootstrap a partition checkpoint",
    );
    await cache.markQueryCoverageComplete(
      { path: "/orgs/acme/posts", depth: 1 },
      60n,
      1n,
      ["/orgs/acme/posts/p1"],
      "orgs",
    );
    assert.deepEqual(
      cache.getPartitionCheckpoint("orgs"),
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
  let masked = false;
  let maskedPulls = 0;

  const transport: OfflineTransport = {
    defaultClientId: "shallow-resync-client",
    nextMutationId: () => "shallow-resync-m1",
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
      if (masked) {
        maskedPulls++;
        return {
          databaseEpoch: 1n, currentRevision: 0n, gcFloorRevision: 0n, securityVersion: 1n,
          events: [], hasMore: false, lastOrdinal: 0xffffffff, snapshotRequired: true,
        };
      }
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
    clientId: "shallow-resync-client",
    transport,
    storage: new MemoryStorage(),
    online: true,
    boundaryRules: [
      {
        pattern: "/orgs/$orgId/posts/$postId",
        partitionSource: "orgId",
        partitionIsLiteral: false,
        bucketVar: null,
        bucketCount: 0,
      },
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

  // A masked page on the follow-up pull must not create a resync loop.
  masked = true;
  expireCursor = false;
  postRev = 75n;
  commentRev = 75n;
  commentBody = "after masked batch";
  const refreshed = await client.reconnect();
  assert.equal(refreshed.resynced, true);
  assert.equal(refreshed.incomplete, false);
  assert.equal(refreshed.epochReset, false);
  assert.equal(maskedPulls, 1);
  // Both the shallow parent and its nested descendant were refreshed.
  assert.deepEqual(client.getCache().getPartitionCheckpoint("acme"), { revision: 75n, ordinal: null });
  await client.simulateOffline();
  const fresh = await client.at("/orgs/acme/posts/p1/comments/c1").get();
  assert.deepEqual(fresh.data, { body: "after masked batch" });

  await client.close();
});

test("CURSOR_EXPIRED resync surfaces incomplete/failedPaths when descendant exactGet fails and self-heals on next reconnect", async () => {
  const descendantPath = "/orgs/acme/posts/p1/comments/c1";
  let failDescendantGet = true;
  let descendantGetAttempts = 0;
  let expireCursor = false;
  let postRev = 5n;
  let commentRev = 5n;
  let commentBody = "comment-v1";

  const transport: OfflineTransport = {
    defaultClientId: "incomplete-resync-client",
    nextMutationId: () => "incomplete-resync-m1",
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
    clientId: "incomplete-resync-client",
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

test("Simulated crash/restart mid-resync reloads durable pendingResyncPaths and recovers descendant cleanly on reconnect", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-crash-resync-"));
  const persistFile = path.join(tmpDir, "resync_state.json");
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
      defaultClientId: "crash-resync-client",
      nextMutationId: () => "m-crash-resync",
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
      clientId: "crash-resync-client",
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
      clientId: "crash-resync-client",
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

test("Permanent PERMISSION_DENIED/RECORD_DELETED drops path from pendingResyncPaths and evicts from cache instead of retrying forever", async () => {
  const deniedPath = "/orgs/acme/posts/p1/comments/secret-c1";
  const deletedPath = "/orgs/acme/posts/p1/comments/deleted-c2";
  const allowedPath = "/orgs/acme/posts/p1/comments/ok-c3";
  let expireCursor = false;
  let deniedAttempts = 0;
  let deletedAttempts = 0;
  let allowedAttempts = 0;

  const transport: OfflineTransport = {
    defaultClientId: "perm-evict-client",
    nextMutationId: () => "m-perm-evict",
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
    clientId: "perm-evict-client",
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

test("Failed or pagination-exhausted collection resync surfaces incomplete: true with collection path in failedPaths", async () => {
  // Case A: Collection query throws during CURSOR_EXPIRED resync
  {
    let expireCursor = false;
    let failCollection = false;
    const resyncEvents: OfflineResyncEvent[] = [];

    const transport: OfflineTransport = {
      defaultClientId: "col-fail-client",
      nextMutationId: () => "m-col-fail",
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
      clientId: "col-fail-client",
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
      defaultClientId: "col-budget-client",
      nextMutationId: () => "m-col-budget",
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
              ? {
                  databaseEpoch: 1n,
                  queryHash: 0n,
                  securityVersion: 1n,
                  snapshotRevision: 10n,
                  lastSortTuple: [],
                  lastPath: "/orgs/acme/posts/p1",
                }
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
      clientId: "col-budget-client",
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

test("A masked partition refresh advances the journal only after every page succeeds", async () => {
  const row = (path: string, rev: bigint, pid = "notes"): RecordEnvelope => ({
    partitionId: pid, path, revision: rev, generation: 1n, deleted: false, payload: { title: String(rev) },
  });
  const storage = new MemoryStorage();
  const events: OfflineResyncEvent[] = [];
  const calls: string[] = [];
  let resets = 0;
  let mode = "initial";
  const transport: OfflineTransport = {
    defaultClientId: "scopes",
    nextMutationId: () => "unused",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      calls.push(req.path);
      const second = Boolean(req.pageCursor);
      const initial = mode === "initial";
      if (second && mode === "failed") throw new Error("disconnected between pages");
      if (mode === "denied") {
        await client.getCache().putRecord(row("/notes/during-fetch", 18n));
        throw new ZdbError(ErrorCode.PERMISSION_DENIED, "partition no longer readable");
      }
      const revision = initial ? 4n : 15n;
      const item = row(second ? "/notes/b" : "/notes/a", revision, mode === "foreign" ? "other" : "notes");
      return {
        databaseEpoch: mode === "epoch" && second ? 2n : 1n,
        snapshotRevision: revision, count: 1n, items: [item], includedRefs: [],
        nextPageCursor: initial || second ? null : {
          databaseEpoch: 1n, queryHash: 2n, securityVersion: 1n, snapshotRevision: revision,
          lastSortTuple: [], lastPath: item.path,
        },
      };
    },
    async executeExplain() { throw new Error("unused"); },
    async executeMutate() { throw new Error("unused"); },
    async executeTx() { throw new Error("unused"); },
    async pullChanges(pid, revision, _epoch, ordinal) {
      return {
        databaseEpoch: 1n, currentRevision: pid === "notes" ? BigInt(revision) : 95n,
        gcFloorRevision: 0n, securityVersion: 1n, events: [], hasMore: false,
        snapshotRequired: pid === "notes", lastOrdinal: ordinal ?? 0xffffffff,
      };
    },
  };
  const open = () => new OfflineZdbClient({
    clientId: "scopes", storage, transport, online: true,
    onEpochReset() { resets++; }, onResync(ev) { events.push(ev); },
  });
  let client = open();
  await client.at("/notes").list();
  const seed = client.getCache();
  await seed.updatePartitionCursor("notes", 5n, 1n, 1n, undefined, 8);
  await seed.putRecord(row("/other/x", 90n, "other"));
  for (const attempt of ["failed", "foreign", "epoch", "success"]) {
    mode = attempt;
    calls.length = 0;
    const report = await client.reconnect();
    const ok = attempt === "success";
    assert.equal(report.epochReset, false);
    assert.equal(report.incomplete, !ok);
    assert.deepEqual(report.pulledPartitions.sort(), ok ? ["notes", "other"] : ["other"]);
    assert.deepEqual(report.failedPaths, ok ? [] : ["/notes"]);
    assert.equal(events.at(-1)?.reason, "snapshot_required");
    assert.equal(events.at(-1)?.partitionId, "notes");
    assert.equal(resets, 0);
    assert.equal(calls.length, attempt === "foreign" ? 1 : 2);
    assert.ok(calls.every((path) => path === "/notes"));
    await client.close();
    client = open();
    await client.init();
    const cache = client.getCache();
    assert.equal(cache.getRecord("/notes/a")?.revision, ok ? 15n : 4n);
    assert.equal(cache.getRecord("/notes/b")?.revision, ok ? 15n : undefined);
    assert.equal(cache.getRecord("/other/x")?.revision, 90n);
    assert.deepEqual(cache.getPartitionCheckpoint("notes"), ok ? { revision: 15n, ordinal: null } : { revision: 5n, ordinal: 8 });
    assert.deepEqual(cache.getPartitionCheckpoint("other"), { revision: 95n, ordinal: null });
  }
  mode = "denied";
  await assert.rejects(client.reconnect(), { code: ErrorCode.PERMISSION_DENIED });
  await client.close();
  client = open();
  await client.init();
  for (const path of ["/notes/a", "/notes/b", "/notes/during-fetch"]) {
    assert.equal(client.getCache().getRecord(path)?.deleted, true);
  }
  assert.equal(client.getCache().checkQueryCoverage({ path: "/notes" }).complete, false);
  assert.equal(client.getCache().getRecord("/other/x")?.revision, 90n);
  await client.close();
});

test("Masked pulls resume past a full hidden window at the minimum usable revision", async () => {
  for (const older of [9005n, 5n, 0n, null]) {
    const storage = new MemoryStorage();
    const pulls: bigint[] = [];
    let reads = 0;
    const row = (path: string, rev: bigint): RecordEnvelope => ({
      partitionId: "notes", path, revision: rev, generation: 1n, deleted: false, payload: { title: path },
    });
    const transport: OfflineTransport = {
      defaultClientId: "masked-window",
      nextMutationId: () => "unused",
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        assert.equal(req.exactGet, true);
        reads++;
        const revision = req.path === "/notes/b" ? older : 9100n;
        if (revision === null) throw new ZdbError(ErrorCode.NOT_FOUND, "missing");
        return {
          databaseEpoch: 1n, snapshotRevision: revision, count: revision ? 1n : 0n,
          items: revision ? [row(req.path, revision)] : [], includedRefs: [], nextPageCursor: null,
        };
      },
      async executeExplain() { throw new Error("unused"); },
      async executeMutate() { throw new Error("unused"); },
      async executeTx() { throw new Error("unused"); },
      async pullChanges(id, revision, _epoch, ordinal) {
        assert.equal(id, "notes");
        pulls.push(BigInt(revision));
        const masked = BigInt(revision) < 9005n;
        return {
          databaseEpoch: 1n, currentRevision: masked ? BigInt(revision) : 9101n,
          gcFloorRevision: 0n, securityVersion: 1n, events: [], hasMore: false,
          snapshotRequired: masked, lastOrdinal: ordinal ?? 0xffffffff,
        };
      },
    };
    const open = () => new OfflineZdbClient({ clientId: "masked-window", storage, transport, online: true });
    const first = open();
    await first.init();
    const cache = first.getCache();
    await cache.putRecord(row("/notes/a", 4n));
    await cache.putRecord(row("/notes/b", 4n));
    await cache.updatePartitionCursor("notes", 5n, 1n, 1n, undefined, 8);
    assert.equal((await first.reconnect()).incomplete, false);
    const expected = older === 9005n ? { revision: older, ordinal: null } : { revision: 5n, ordinal: 8 };
    assert.deepEqual(cache.getPartitionCheckpoint("notes"), expected);
    await first.close();
    const second = open();
    await second.init();
    assert.deepEqual(second.getCache().getPartitionCheckpoint("notes"), expected);
    assert.equal(second.getCache().getRecord("/notes/b")?.deleted, !older);
    assert.equal(reads, 2);
    if (older === 9005n) {
      assert.equal(second.getCache().getPartitionRevision("notes"), 9005n);
      assert.equal((await second.reconnect()).incomplete, false);
      assert.deepEqual(pulls, [5n, 9005n]);
      assert.equal(reads, 2);
    }
    await second.close();
  }
});

test("A committed refresh survives interruption after every store write without exposing a mixed view", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "hemefox-refresh-"));
  const row = (name: string, revision: bigint, partitionId = "notes"): RecordEnvelope => ({
    path: `/${partitionId}/${name}`, revision, generation: 1n, deleted: false, partitionId,
    payload: { value: revision, bytes: new Uint8Array([3, 5, 8]) },
  });
  const query = { path: "/notes" };
  try {
    for (const bulk of [false, true]) {
      const count = bulk ? 4 : 8;
      for (let fault = 0; fault <= count; fault++) {
        const filePath = path.join(root, `state-${bulk}-${fault}.json`);
        const storage = new MemoryStorage({ filePath });
        // Exercise both the built-in batch and custom adapters with only individual writes.
        if (!bulk) Object.defineProperty(storage, "applyCacheUpdates", { value: undefined });
        const cache = new NormalizedRecordCache(storage);
        await cache.load();
        await cache.applyQueryResponse(query, {
          items: [row("a", 4n), row("gone", 4n)], databaseEpoch: 1n, snapshotRevision: 4n,
          count: 2n, nextPageCursor: null, includedRefs: [],
        });
        await cache.markQueryCoverageComplete({ path: "/notes/gone", exactGet: true }, 4n, 1n, ["/notes/gone"], "notes");
        await cache.updatePartitionCursor("notes", 5n, 1n, 1n, undefined, 8);
        await cache.putRecord(row("keep", 80n, "other"));
        await storage.set("outbox", "pending", Uint8Array.of(1, 2));
        const seed = cache.preparePartitionRefresh("notes", cache.getAuthGeneration());
        const set = storage.set.bind(storage);
        const remove = storage.delete.bind(storage);
        let writes = 0;
        const stop = () => { if (++writes === fault) throw new Error("disk interrupted"); };
        if (bulk) {
          const commit = storage.applyCacheUpdates.bind(storage);
          storage.applyCacheUpdates = async (updates) => {
            assert.equal(updates.length, 5);
            await commit(updates);
            stop();
          };
        }
        storage.set = async (...args) => {
          if (fault === 0) throw new Error("disk interrupted");
          await set(...args);
          stop();
        };
        storage.delete = async (...args) => { await remove(...args); stop(); };
        await assert.rejects(seed.publish(
          new Map([["/notes/a", row("a", 10n)], ["/notes/b", row("b", 10n)]]),
          [{ request: query, paths: ["/notes/a", "/notes/b"], revision: 10n }], 1n,
        ), /disk interrupted/);
        assert.equal(cache.checkQueryCoverage(query).complete, false);

        // Discard the adapter as well as the in-memory cache, without close().
        const recovered = new MemoryStorage({ filePath });
        for (let reopen = 0; reopen < 2; reopen++) {
          const fresh = new NormalizedRecordCache(recovered);
          assert.equal((await fresh.load()).evicted, false);
          const committed = fault > 0;
          const expected = committed ? 10n : 4n;
          assert.equal(fresh.getRecord("/notes/a")?.revision, expected);
          assert.equal(fresh.getRecord("/notes/b")?.revision, committed ? 10n : undefined);
          assert.equal(fresh.getRecord("/notes/gone")?.deleted, committed);
          assert.equal(fresh.getRecord("/other/keep")?.revision, 80n);
          assert.equal(fresh.checkQueryCoverage(query).revision, expected);
          assert.equal(fresh.checkQueryCoverage(query).complete, true);
          assert.equal(fresh.listCoveredQueries().length, committed ? 1 : 2);
          assert.deepEqual(fresh.getPartitionCheckpoint("notes"), committed ? { revision: 10n, ordinal: null } : { revision: 5n, ordinal: 8 });
          assert.deepEqual(await recovered.get("outbox", "pending"), Uint8Array.of(1, 2));
          assert.equal(await recovered.get("meta", "cache_refresh_v1"), null);
        }
      }
    }
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});

test("A path denial and a later write keep the same order after reopening the cache", async () => {
  const storage = new MemoryStorage();
  const cache = new NormalizedRecordCache(storage);
  await cache.load();
  const row: RecordEnvelope = {
    path: "/notes/x", partitionId: "notes", revision: 4n, generation: 1n, deleted: false, payload: { text: "old" },
  };
  await cache.putRecord(row);
  const gen = cache.getAuthGeneration();
  await cache.markQueryCoverageComplete({ path: row.path, exactGet: true }, 4n, 1n, [row.path], "notes");
  const replacement = { ...row, revision: 6n, payload: { text: "current" } };
  await Promise.all([cache.invalidateDeniedPath(row.path, gen), cache.putRecord(replacement, gen)]);
  const reopened = new NormalizedRecordCache(storage);
  await reopened.load();
  assert.deepEqual(reopened.getRecord(row.path), replacement);
  assert.equal(reopened.listCoveredQueries().length, 0);
  await reopened.invalidateDeniedPath(row.path, reopened.getAuthGeneration());
  const final = new NormalizedRecordCache(storage);
  await final.load();
  assert.equal(final.getRecord(row.path)?.deleted, true);
  assert.deepEqual(final.getRecord(row.path)?.payload, {});
});

test("Reset discards drifting pages, then reopens both scopes and pulls from their minimum revision", async () => {
  for (const reason of ["cursor", "force", "epoch"]) {
    const storage = new MemoryStorage();
    const pulls: bigint[] = [];
    const reads: string[] = [];
    const row = (path: string, revision: bigint): RecordEnvelope => ({
      partitionId: "acme", path, generation: 1n, revision, payload: { value: Number(revision) }, deleted: false,
    });
    const response = (rev: bigint, items: RecordEnvelope[]): QueryResponse => ({
      databaseEpoch: 2n, snapshotRevision: rev, items, count: BigInt(items.length),
      nextPageCursor: null, includedRefs: [],
    });
    let drift = true;
    const transport: OfflineTransport = {
      defaultClientId: "rebuild",
      nextMutationId: () => "unused",
      async executeExplain() { throw new Error("unused"); },
      async executeMutate() { throw new Error("unused"); },
      async executeTx() { throw new Error("unused"); },
      async executeQuery(req) {
        reads.push(req.path);
        if (req.path === "/acme/comments") {
          assert.equal(req.shallow, true);
          return response(13n, [row("/acme/comments/c", 13n)]);
        }
        assert.equal(req.path, "/acme/posts");
        if (req.pageCursor) {
          assert.equal(req.pageCursor.snapshotRevision, 10n);
          const revision = drift ? 12n : 10n;
          return response(revision, [row("/acme/posts/b", revision)]);
        }
        return {
          ...response(10n, [row("/acme/posts/a", 9n)]),
          nextPageCursor: {
            snapshotRevision: 10n, lastPath: "/acme/posts/a", lastSortTuple: [],
            databaseEpoch: 2n, securityVersion: 1n, queryHash: 44n,
          },
        };
      },
      async pullChanges(id, revision) {
        assert.equal(id, "acme");
        pulls.push(BigInt(revision));
        if (pulls.length === 1 && reason !== "epoch") {
          throw new ZdbError(reason === "cursor" ? ErrorCode.CURSOR_EXPIRED : ErrorCode.FORCE_RESYNC, reason);
        }
        const replay = BigInt(revision) === 10n;
        return {
          databaseEpoch: 2n, currentRevision: 13n, gcFloorRevision: 8n, securityVersion: 1n,
          events: replay ? [{
            partitionId: id, revision: 11n, ordinal: 0, txId: 11n, mutationId: "update-11",
            recordPath: "/acme/posts/a", op: ChangeOp.UPDATE, changedFields: ["value"],
            beforeIndexedFields: ABSENT, afterOrDelta: { value: 11 },
          }] : [],
          hasMore: false, lastOrdinal: 0xffffffff,
        };
      },
    };
    const open = () => new OfflineZdbClient({ clientId: "rebuild", storage, transport, online: true });
    let client = open();
    await client.init();
    const cache = client.getCache();
    await cache.updatePartitionCursor("acme", 4n, 1n, 1n);
    await cache.markQueryCoverageComplete({ path: "/acme/posts" }, 4n, 1n, [], "acme");
    await cache.markQueryCoverageComplete({ path: "/acme/comments", shallow: true }, 4n, 1n, [], "acme");
    const failed = await client.reconnect();
    assert.equal(failed.incomplete, true);
    assert.deepEqual(failed.failedPaths, ["/acme/posts"]);
    assert.deepEqual(failed.pulledPartitions, []);
    assert.deepEqual(pulls, [4n]);
    assert.equal(cache.getRecord("/acme/posts/a"), undefined);
    assert.equal(cache.getPartitionCheckpoint("acme").revision, 0n);
    assert.equal(cache.listCoveredQueries().length, 0);
    await client.close();

    drift = false;
    reads.length = 0;
    client = open();
    await client.init();
    const completed = await client.reconnect();
    assert.equal(completed.incomplete, false);
    assert.deepEqual(pulls, [4n, 10n]);
    assert.deepEqual(reads, ["/acme/posts", "/acme/posts", "/acme/comments"]);
    assert.deepEqual(client.getCache().getRecord("/acme/posts/a")?.payload, { value: 11 });
    assert.equal(client.getCache().getRecord("/acme/comments/c")?.revision, 13n);
    assert.equal(client.getCache().listCoveredQueries().length, 2);
    await client.close();
  }
});

test("Masked refresh skips deleted exact coverage and validates a scope before reporting success", async () => {
  for (const mode of ["tombstone", "auto", "custom"]) {
    const reads: string[] = [];
    const transport: OfflineTransport = {
      defaultClientId: "scopes", nextMutationId: () => "unused",
      async executeExplain() { throw new Error("unused"); },
      async executeMutate() { throw new Error("unused"); },
      async executeTx() { throw new Error("unused"); },
      async executeQuery(req) {
        reads.push(req.path);
        const item = {
          partitionId: "notes", path: "/notes/live", revision: 11n, generation: 1n, deleted: false, payload: {},
        };
        return {
          databaseEpoch: 1n, snapshotRevision: 16n, count: 1n,
          items: [item], nextPageCursor: null, includedRefs: [],
        };
      },
      async pullChanges() {
        return {
          databaseEpoch: 1n, currentRevision: 4n, gcFloorRevision: 0n, securityVersion: 1n,
          events: [], hasMore: false, snapshotRequired: true, lastOrdinal: 0xffffffff,
        };
      },
    };
    const client = new OfflineZdbClient({
      clientId: "scopes", storage: new MemoryStorage(), transport, online: true,
      boundaries: mode === "custom" ? [{ pattern: "/orgs/$id/tasks/$task", partitionSource: "id" }] : [],
    });
    await client.init();
    const cache = client.getCache();
    if (mode === "tombstone") {
      for (const key of ["gone", "live"]) {
        const path = "/notes/" + key;
        await cache.putRecord({
          partitionId: "notes", path, revision: 4n, generation: 1n, deleted: key === "gone", payload: {},
        });
        await cache.markQueryCoverageComplete({ path, exactGet: true }, 4n, 1n, [path], "notes");
      }
    }
    await cache.updatePartitionCursor("notes", 4n, 1n, 1n, undefined, 9);
    const report = await client.reconnect();
    assert.equal(report.incomplete, mode === "custom");
    assert.deepEqual(report.pulledPartitions, mode === "custom" ? [] : ["notes"]);
    assert.deepEqual(reads, mode === "custom" ? [] : [mode === "tombstone" ? "/notes/live" : "/notes"]);
    assert.deepEqual(cache.getPartitionCheckpoint("notes"), mode === "custom"
      ? { revision: 4n, ordinal: 9 } : { revision: 16n, ordinal: null });
    if (mode === "tombstone") assert.equal(cache.getRecord("/notes/gone")?.deleted, true);
    await client.close();
  }
});

test("An interrupted epoch reset resumes from the saved plan before another read or delta", async () => {
  for (const cut of ["before", "records", "queryCoverage"]) {
    const storage = new MemoryStorage();
    const row = (id: string, revision: bigint): RecordEnvelope => ({
      partitionId: "messages", path: "/messages/" + id, revision, generation: 1n, deleted: false,
      payload: { value: Number(revision) },
    });
    const transport: OfflineTransport = {
      defaultClientId: "reopen", nextMutationId: () => "unused",
      async executeExplain() { throw new Error("unused"); },
      async executeMutate() { throw new Error("unused"); },
      async executeTx() { throw new Error("unused"); },
      async executeQuery(req) {
        assert.equal(req.path, "/messages");
        assert.equal(req.limit, 2);
        return {
          databaseEpoch: 2n, snapshotRevision: 5n, items: [row("a", 5n)], count: 1n,
          includedRefs: [], nextPageCursor: null,
        };
      },
      async pullChanges(id, rev) {
        assert.equal(id, "messages");
        if (BigInt(rev) === 4n) throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "expired");
        return {
          databaseEpoch: 2n, currentRevision: 5n, gcFloorRevision: 0n, securityVersion: 1n,
          events: [], hasMore: false, lastOrdinal: 0xffffffff,
        };
      },
    };
    const open = () => new OfflineZdbClient({ clientId: "reopen", transport, storage, online: true });
    const first = open();
    await first.init();
    await first.getCache().putRecord(row("a", 4n));
    await first.getCache().updatePartitionCursor("messages", 4n, 1n, 1n);
    await first.getCache().markQueryCoverageComplete(
      { path: "/messages", limit: 2 }, 4n, 1n, ["/messages/a"], "messages");
    const clear = storage.clearNamespace.bind(storage);
    storage.clearNamespace = async (key) => {
      if (cut === "before") throw new Error("cut power");
      await clear(key);
      if (cut === key) throw new Error("cut power");
    };
    await assert.rejects(first.reconnect(), /cut power/);
    storage.clearNamespace = clear;
    await first.close();
    const retry = open();
    await retry.init();
    assert.equal(retry.getCache().getRecord("/messages/a"), undefined);
    assert.deepEqual(retry.getPendingResyncPaths(), ["/messages/a"]);
    const [a, b] = await Promise.all([retry.reconnect(), retry.reconnect()]);
    assert.equal(a.incomplete || b.incomplete, false);
    assert.equal(retry.getCache().getRecord("/messages/a")?.revision, 5n);
    assert.deepEqual(retry.getPendingResyncPaths(), []);
    assert.equal(await storage.get("meta", "pending_resync_paths_v1"), null);
    await retry.close();
  }
});

test("Exact refresh windows drain before denial and retry only an interrupted read", async () => {
  let mode: "retry" | "deny" | "stale" = "retry";
  const row = (path: string, revision: bigint): RecordEnvelope => ({
    path, revision, partitionId: "notes", deleted: false, generation: 1n, payload: { text: path },
  });
  const inputs = Array.from({ length: 20 }, (_, i) => row("/notes/" + String(i).padStart(2, "0"), 1n));
  const calls = new Map<string, number>();
  let busy = 0, peak = 0;
  const transport: OfflineTransport = {
    defaultClientId: "parallel", nextMutationId: () => "unused",
    async executeQuery(req) {
      assert.equal(req.exactGet, true);
      const path = req.path;
      const attempt = 1 + (calls.get(path) ?? 0);
      calls.set(path, attempt);
      peak = Math.max(peak, ++busy);
      try {
        await new Promise<void>(resolve => setImmediate(resolve));
        if (path === "/notes/02" && (mode === "deny" || (mode === "retry" && attempt === 1))) {
          throw new Error("connection reset");
        }
        if (path === "/notes/07" && mode === "deny") {
          throw new ZdbError(ErrorCode.PERMISSION_DENIED, "revoked");
        }
        const revision = mode === "retry" ? 6n : 12n;
        return {
          databaseEpoch: mode === "stale" && path === "/notes/12" ? 2n : 1n, snapshotRevision: revision,
          count: 1n, items: [row(path, revision)], includedRefs: [], nextPageCursor: null,
        };
      } finally { busy--; }
    },
    async executeExplain() { throw new Error("unused"); },
    async executeMutate() { throw new Error("unused"); },
    async executeTx() { throw new Error("unused"); },
    async pullChanges(_, revision) {
      return { databaseEpoch: 1n, currentRevision: BigInt(revision), gcFloorRevision: 0n,
        securityVersion: 1n, events: [], hasMore: false, snapshotRequired: true, lastOrdinal: 0xffffffff };
    },
  };
  const client = new OfflineZdbClient({ storage: new MemoryStorage(), transport, online: true, clientId: "parallel" });
  await client.init();
  const cache = client.getCache();
  await cache.putRecords(inputs);
  await cache.updatePartitionCursor("notes", 1n, 1n, 1n);
  assert.equal((await client.reconnect()).incomplete, false);
  assert.equal(peak, 8);
  assert.equal(calls.size, 20);
  assert.equal(calls.get("/notes/02"), 2);
  assert.equal([...calls.values()].reduce((a, b) => a + b), 21);
  assert.equal(cache.getPartitionCheckpoint("notes").revision, 6n);
  mode = "stale";
  calls.clear();
  assert.equal((await client.reconnect()).incomplete, true);
  assert.equal(cache.getPartitionCheckpoint("notes").revision, 6n);
  assert.ok(inputs.every(item => cache.getRecord(item.path)?.revision === 6n));
  mode = "deny";
  calls.clear();
  await assert.rejects(client.reconnect(), { code: ErrorCode.PERMISSION_DENIED });
  assert.equal(calls.size, 8);
  assert.equal(busy, 0);
  assert.ok(inputs.every(item => cache.getRecord(item.path)?.deleted));
  await client.close();
});
