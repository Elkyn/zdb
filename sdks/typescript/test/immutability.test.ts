import test from "node:test";
import assert from "node:assert/strict";
import {
  ABSENT,
  FilterOp,
  SortDirection,
  SubscriptionKind,
  type ExplainReport,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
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
  ZdbBuilder,
  ZdbCollectionRef,
  type WatchCallback,
  type WatchEvent,
  type ZdbTransport,
} from "../src/builder.ts";
import {
  MemoryPersistenceAdapter,
  OfflineZdbClient,
  evalQueryRecords,
  type OfflineTransport,
} from "../src/offline/index.ts";

interface Post {
  title: string;
  body: string;
  status: "open" | "closed" | "draft";
  score: number;
  authorRef?: string;
}

function makePageCursor(lastPath: string, lastScore: number): PageCursor {
  return {
    databaseEpoch: 1n,
    queryHash: 99n,
    securityVersion: 1n,
    snapshotRevision: 5n,
    lastSortTuple: [lastScore],
    lastPath,
  };
}

function createRecordingTransport(records: RecordEnvelope<ZdbValue>[]): {
  transport: ZdbTransport;
  queries: QueryRequest[];
  explains: QueryRequest[];
  subscribes: Array<{ path: string; kind: SubscriptionKind; querySpec?: SubscribeQuerySpec }>;
} {
  const queries: QueryRequest[] = [];
  const explains: QueryRequest[] = [];
  const subscribes: Array<{ path: string; kind: SubscriptionKind; querySpec?: SubscribeQuerySpec }> = [];
  let nextMut = 1;
  let nextSubId = 1n;

  const snapshotRequest = (req: QueryRequest): QueryRequest => ({
    ...req,
    filters: req.filters ? req.filters.map((f) => ({ ...f })) : undefined,
    orGroups: req.orGroups ? req.orGroups.map((g) => g.map((f) => ({ ...f }))) : undefined,
    fulltext: req.fulltext ? { ...req.fulltext } : undefined,
    orderBy: req.orderBy ? req.orderBy.map((o) => ({ ...o })) : undefined,
    projection: req.projection ? [...req.projection] : undefined,
    includeRefs: req.includeRefs ? [...req.includeRefs] : undefined,
    pageCursor: req.pageCursor
      ? { ...req.pageCursor, lastSortTuple: [...req.pageCursor.lastSortTuple] }
      : undefined,
  });

  const transport: ZdbTransport = {
    defaultClientId: "immutability-test-client",
    nextMutationId: () => `mut-${nextMut++}`,
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      queries.push(snapshotRequest(req));
      const evaluated = evalQueryRecords(records, req);
      return {
        snapshotRevision: 10n,
        databaseEpoch: 1n,
        count: BigInt(evaluated.count),
        items: req.countOnly ? [] : evaluated.items,
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain(req: QueryRequest): Promise<ExplainReport> {
      explains.push(snapshotRequest(req));
      return {
        planKind: 0,
        indexId: null,
        indexName: "",
        recordsScanned: BigInt(records.length),
        resultsReturned: BigInt(records.length),
        rlsFiltered: 0n,
        elapsedUs: 0n,
        estimatedCost: 0n,
      };
    },
    async executeMutate(_env: MutationEnvelope): Promise<MutationReceipt> {
      return {
        revision: 11n,
        generation: 1n,
        status: 0,
        result: ABSENT,
      };
    },
    async executeTx() {
      throw new Error("unused");
    },
    async subscribe(
      subPath: string,
      kind: SubscriptionKind,
      _cb: WatchCallback<ZdbValue>,
      _cursor,
      querySpec?: SubscribeQuerySpec,
    ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }> {
      subscribes.push({
        path: subPath,
        kind,
        querySpec: querySpec
          ? {
              filters: querySpec.filters ? querySpec.filters.map((f) => ({ ...f })) : undefined,
              orGroups: querySpec.orGroups ? querySpec.orGroups.map((g) => g.map((f) => ({ ...f }))) : undefined,
              orderBy: querySpec.orderBy ? querySpec.orderBy.map((o) => ({ ...o })) : undefined,
              limit: querySpec.limit,
              fulltext: querySpec.fulltext ? { ...querySpec.fulltext } : undefined,
              countOnly: querySpec.countOnly,
            }
          : undefined,
      });
      const subId = nextSubId++;
      return {
        ack: {
          subscriptionId: subId,
          cursor: {
            databaseEpoch: 1n,
            partitionId: "p0",
            revision: 10n,
            queryHash: 0n,
            securityVersion: 1n,
            partitionCursors: [{ partitionId: "p0", revision: 10n }],
          },
          snapshot: records,
          deltas: [],
        },
        unsubscribe: async () => {},
      };
    },
  };

  return { transport, queries, explains, subscribes };
}

type SeedPost = {
  title: string;
  body: string;
  status: "open" | "closed" | "draft";
  score: number;
  authorRef: string;
};

function seedPosts(): RecordEnvelope<ZdbValue>[] {
  const mk = (id: string, payload: SeedPost): RecordEnvelope<ZdbValue> => ({
    partitionId: "p0",
    path: `/orgs/acme/posts/${id}`,
    revision: 1n,
    generation: 1n,
    deleted: false,
    payload,
  });
  return [
    mk("p1", { title: "Zig LSM Engine", body: "Storage deep dive", status: "open", score: 10, authorRef: "/users/u1" }),
    mk("p2", { title: "TypeScript SDK", body: "Offline sync guide", status: "open", score: 60, authorRef: "/users/u2" }),
    mk("p3", { title: "Zig Raft Sync", body: "Consensus internals", status: "open", score: 95, authorRef: "/users/u3" }),
    mk("p4", { title: "Draft Roadmap", body: "Upcoming features", status: "draft", score: 80, authorRef: "/users/u1" }),
    mk("p5", { title: "Closed Archive", body: "Legacy Zig notes", status: "closed", score: 40, authorRef: "/users/u2" }),
  ];
}

test("ZdbCollectionRef is 100% immutable across all modifiers and terminal methods", async () => {
  const { transport, queries, explains, subscribes } = createRecordingTransport(seedPosts());
  const posts = new ZdbCollectionRef<Post>(transport, "/orgs/acme/posts");

  const cursorA = makePageCursor("/orgs/acme/posts/p1", 10);
  const qWhere = posts.where("status", "==", "open");
  const qOrder = posts.orderBy("score", "desc");
  const qLimit = posts.limit(2);
  const qInclude = posts.include("authorRef");
  const qCursor = posts.cursor(cursorA);
  const qFulltext = posts.fulltext("title", "zig");
  const qOr = posts.or(
    (b) => b.where("status", "==", "draft"),
    (b) => b.where("score", ">=", 90),
  );
  const qSelect = posts.select("title", "score");
  const qShallow = posts.shallow(true);
  const qDepth = posts.depth(2);

  // Every chaining modifier returns a brand-new handle distinct from base
  for (const derived of [qWhere, qOrder, qLimit, qInclude, qCursor, qFulltext, qOr, qSelect, qShallow, qDepth]) {
    assert.notStrictEqual(derived, posts);
    assert.equal(derived.path, posts.path);
  }

  // Execute queries on all sibling handles
  const whereRes = await qWhere.get();
  assert.deepEqual(
    whereRes.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p2", "/orgs/acme/posts/p3"],
  );

  const orderRes = await qOrder.get();
  assert.deepEqual(
    orderRes.map((r) => r.path),
    [
      "/orgs/acme/posts/p3",
      "/orgs/acme/posts/p4",
      "/orgs/acme/posts/p2",
      "/orgs/acme/posts/p5",
      "/orgs/acme/posts/p1",
    ],
  );

  const limitRes = await qLimit.list();
  assert.equal(limitRes.data.length, 2);

  await qInclude.list();
  await qCursor.list();
  const ftRes = await qFulltext.get();
  assert.deepEqual(
    ftRes.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p3"],
  );

  const orRes = await qOr.get();
  assert.deepEqual(
    orRes.map((r) => r.path),
    ["/orgs/acme/posts/p3", "/orgs/acme/posts/p4"],
  );

  await qSelect.list();
  await qShallow.explain();
  await qDepth.explain();

  // Calling .count() on base posts must NOT mutate posts with countOnly=true!
  const baseCount = await posts.count();
  assert.equal(baseCount.data, 5n);

  // Base posts must still be completely uncontaminated on .get(), .list(), and .watch()
  const baseGet = await posts.get();
  assert.equal(baseGet.length, 5);
  const baseList = await posts.list();
  assert.equal(baseList.data.length, 5);

  const baseReqAfterCount = queries[queries.length - 1];
  assert.equal(baseReqAfterCount.filters, undefined);
  assert.equal(baseReqAfterCount.orGroups, undefined);
  assert.equal(baseReqAfterCount.fulltext, undefined);
  assert.equal(baseReqAfterCount.orderBy, undefined);
  assert.equal(baseReqAfterCount.limit, undefined);
  assert.equal(baseReqAfterCount.includeRefs, undefined);
  assert.equal(baseReqAfterCount.pageCursor, undefined);
  assert.equal(baseReqAfterCount.projection, undefined);
  assert.equal(baseReqAfterCount.shallow, undefined);
  assert.equal(baseReqAfterCount.depth, undefined);
  assert.equal(baseReqAfterCount.countOnly, undefined);

  // Verify each individual request carried ONLY its own modifier
  const includeReq = queries[3];
  assert.deepEqual(includeReq.includeRefs, ["authorRef"]);
  assert.equal(includeReq.filters, undefined);
  assert.equal(includeReq.limit, undefined);

  const cursorReq = queries[4];
  assert.deepEqual(cursorReq.pageCursor, cursorA);
  assert.equal(cursorReq.includeRefs, undefined);
  assert.equal(cursorReq.filters, undefined);

  const selectReq = queries[7];
  assert.deepEqual(selectReq.projection, ["title", "score"]);
  assert.equal(selectReq.orGroups, undefined);
  assert.equal(selectReq.fulltext, undefined);

  assert.equal(explains[0].shallow, true);
  assert.equal(explains[0].depth, undefined);
  assert.equal(explains[1].shallow, false);
  assert.equal(explains[1].depth, 2);

  // Verify watch() on sibling queries sends isolated SubscribeQuerySpecs & isolated snapshots
  const watchBaseEvents: WatchEvent<Post>[] = [];
  const watchWhereEvents: WatchEvent<Post>[] = [];
  const watchFtEvents: WatchEvent<Post>[] = [];

  const unsubBase = await posts.watch((ev) => watchBaseEvents.push(ev));
  const unsubWhere = await qWhere.watch((ev) => watchWhereEvents.push(ev));
  const unsubFt = await qFulltext.watch((ev) => watchFtEvents.push(ev));

  assert.equal(subscribes[0].querySpec, undefined);
  assert.deepEqual(subscribes[1].querySpec?.filters, [{ field: "status", op: FilterOp.EQ, value: "open" }]);
  assert.equal(subscribes[1].querySpec?.fulltext, undefined);
  assert.deepEqual(subscribes[2].querySpec?.fulltext, { field: "title", query: "zig" });
  assert.equal(subscribes[2].querySpec?.filters, undefined);

  assert.equal(watchBaseEvents[0].snapshot?.length, 5);
  assert.deepEqual(
    watchWhereEvents[0].snapshot?.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p2", "/orgs/acme/posts/p3"],
  );
  assert.deepEqual(
    watchFtEvents[0].snapshot?.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p3"],
  );

  await unsubBase();
  await unsubWhere();
  await unsubFt();
});

test("ZdbCollectionRef branching off a partially-configured query isolates all sibling branches", async () => {
  const { transport, queries } = createRecordingTransport(seedPosts());
  const posts = new ZdbCollectionRef<Post>(transport, "/orgs/acme/posts");

  const openPosts = posts.where("status", "==", "open");
  const q1 = openPosts.orderBy("score", "desc").limit(10);
  const q2 = openPosts.where("score", ">=", 50).limit(5);
  const q3 = openPosts.orderBy("score", "asc").limit(2).include("authorRef");

  // Interleave executions across all branches and parent handles
  const r1 = await q1.get();
  const r2 = await q2.get();
  const r3 = await q3.list();
  const rOpenCount = await openPosts.count();
  const rOpen = await openPosts.get();
  const rAll = await posts.get();

  assert.deepEqual(
    r1.map((r) => r.path),
    ["/orgs/acme/posts/p3", "/orgs/acme/posts/p2", "/orgs/acme/posts/p1"],
  );
  assert.deepEqual(
    r2.map((r) => r.path),
    ["/orgs/acme/posts/p2", "/orgs/acme/posts/p3"],
  );
  assert.deepEqual(
    r3.data.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p2"],
  );
  assert.equal(rOpenCount.data, 3n);
  assert.deepEqual(
    rOpen.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p2", "/orgs/acme/posts/p3"],
  );
  assert.equal(rAll.length, 5);

  // Inspect wire-level QueryRequests to verify zero leakage between siblings
  assert.deepEqual(queries[0].filters, [{ field: "status", op: FilterOp.EQ, value: "open" }]);
  assert.deepEqual(queries[0].orderBy, [{ field: "score", direction: SortDirection.DESC }]);
  assert.equal(queries[0].limit, 10);
  assert.equal(queries[0].includeRefs, undefined);

  assert.deepEqual(queries[1].filters, [
    { field: "status", op: FilterOp.EQ, value: "open" },
    { field: "score", op: FilterOp.GE, value: 50 },
  ]);
  assert.equal(queries[1].orderBy, undefined);
  assert.equal(queries[1].limit, 5);

  assert.deepEqual(queries[2].filters, [{ field: "status", op: FilterOp.EQ, value: "open" }]);
  assert.deepEqual(queries[2].orderBy, [{ field: "score", direction: SortDirection.ASC }]);
  assert.equal(queries[2].limit, 2);
  assert.deepEqual(queries[2].includeRefs, ["authorRef"]);

  // openPosts countOnly must not leak into subsequent openPosts.get()
  assert.equal(queries[3].countOnly, true);
  assert.equal(queries[4].countOnly, false);
  assert.deepEqual(queries[4].filters, [{ field: "status", op: FilterOp.EQ, value: "open" }]);
  assert.equal(queries[4].orderBy, undefined);
  assert.equal(queries[4].limit, undefined);

  // Base posts must remain pristine
  assert.equal(queries[5].filters, undefined);
  assert.equal(queries[5].countOnly, undefined);
});

test("ZdbBuilder stays backwards-compatible (mutable fluent) and clone() deep-copies all fields", async () => {
  const { transport, queries } = createRecordingTransport(seedPosts());
  const b1 = new ZdbBuilder<Post>(transport, "/orgs/acme/posts");
  const ret = b1
    .where("status", "==", "open")
    .or((f) => f.where("score", ">=", 10))
    .fulltext("title", "zig")
    .orderBy("score", "asc")
    .limit(5)
    .shallow(true)
    .depth(1)
    .select("title")
    .include("authorRef")
    .cursor(makePageCursor("/orgs/acme/posts/p1", 10));

  // Backwards-compatible fluent chaining returns same instance
  assert.strictEqual(ret, b1);

  const b2 = b1.clone();
  assert.notStrictEqual(b2, b1);

  // Mutating clone must not mutate original
  b2.where("score", ">=", 50)
    .or((f) => f.where("status", "==", "draft"))
    .fulltext("body", "consensus")
    .orderBy("title", "desc")
    .limit(1)
    .shallow(false)
    .depth(3)
    .select("score")
    .include("otherRef")
    .cursor(makePageCursor("/orgs/acme/posts/p2", 60));

  await b1.list();
  await b2.list();

  assert.equal(queries[0].filters?.length, 1);
  assert.equal(queries[0].orGroups?.length, 1);
  assert.deepEqual(queries[0].fulltext, { field: "title", query: "zig" });
  assert.equal(queries[0].orderBy?.length, 1);
  assert.equal(queries[0].limit, 5);
  assert.equal(queries[0].shallow, true);
  assert.equal(queries[0].depth, 1);
  assert.deepEqual(queries[0].projection, ["title"]);
  assert.deepEqual(queries[0].includeRefs, ["authorRef"]);
  assert.equal(queries[0].pageCursor?.lastPath, "/orgs/acme/posts/p1");

  assert.equal(queries[1].filters?.length, 2);
  assert.equal(queries[1].orGroups?.length, 2);
  assert.deepEqual(queries[1].fulltext, { field: "body", query: "consensus" });
  assert.equal(queries[1].orderBy?.length, 2);
  assert.equal(queries[1].limit, 1);
  assert.equal(queries[1].shallow, false);
  assert.equal(queries[1].depth, 3);
  assert.deepEqual(queries[1].projection, ["title", "score"]);
  assert.deepEqual(queries[1].includeRefs, ["authorRef", "otherRef"]);
  assert.equal(queries[1].pageCursor?.lastPath, "/orgs/acme/posts/p2");
});

class MockOfflineImmutabilityTransport implements OfflineTransport {
  readonly defaultClientId = "offline-imm-client";
  private nextMut = 1;
  revision = 0n;
  readonly records = new Map<string, RecordEnvelope>();
  readonly queries: QueryRequest[] = [];

  nextMutationId(): string {
    return `omut-${this.nextMut++}`;
  }

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    this.queries.push({
      ...req,
      filters: req.filters ? req.filters.map((f) => ({ ...f })) : undefined,
      orGroups: req.orGroups ? req.orGroups.map((g) => g.map((f) => ({ ...f }))) : undefined,
      fulltext: req.fulltext ? { ...req.fulltext } : undefined,
      orderBy: req.orderBy ? req.orderBy.map((o) => ({ ...o })) : undefined,
      projection: req.projection ? [...req.projection] : undefined,
      includeRefs: req.includeRefs ? [...req.includeRefs] : undefined,
      pageCursor: req.pageCursor
        ? { ...req.pageCursor, lastSortTuple: [...req.pageCursor.lastSortTuple] }
        : undefined,
    });
    const all = Array.from(this.records.values()).filter((r) => !r.deleted);
    if (req.exactGet) {
      const rec = this.records.get(req.path);
      const items = rec && !rec.deleted ? [rec] : [];
      return {
        snapshotRevision: this.revision,
        databaseEpoch: 1n,
        count: BigInt(items.length),
        items,
        nextPageCursor: null,
        includedRefs: [],
      };
    }
    const evaluated = evalQueryRecords(all, req);
    return {
      snapshotRevision: this.revision,
      databaseEpoch: 1n,
      count: BigInt(evaluated.count),
      items: req.countOnly ? [] : evaluated.items,
      nextPageCursor: null,
      includedRefs: [],
    };
  }

  async executeExplain(): Promise<ExplainReport> {
    return {
      planKind: 0,
      indexId: null,
      indexName: "",
      recordsScanned: 0n,
      resultsReturned: 0n,
      rlsFiltered: 0n,
      elapsedUs: 0n,
      estimatedCost: 0n,
    };
  }

  async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    this.revision += 1n;
    const prev = this.records.get(env.path);
    const generation = prev ? prev.generation : 1n;
    this.records.set(env.path, {
      partitionId: "p0",
      path: env.path,
      revision: this.revision,
      generation,
      deleted: false,
      payload: env.payload ?? ABSENT,
    });
    return {
      revision: this.revision,
      generation,
      status: 0,
      result: ABSENT,
    };
  }

  async executeTx(): Promise<MutationReceipt> {
    throw new Error("unused");
  }

  async syncPull(): Promise<SyncPullResp> {
    return {
      databaseEpoch: 1n,
      currentRevision: this.revision,
      gcFloorRevision: 0n,
      securityVersion: 1n,
      events: [],
      hasMore: false,
      lastOrdinal: 0,
    };
  }
}

test("OfflineZdbCollectionRef is 100% immutable across listSync(), get(), list(), count(), watch(), and branching", async () => {
  const transport = new MockOfflineImmutabilityTransport();
  const storage = new MemoryPersistenceAdapter();
  const client = new OfflineZdbClient({
    transport,
    storage,
    online: true,
    identity: { tenantId: "acme", subject: "alice" },
  });
  await client.init();

  const posts = client.collection<Post>("/orgs/acme/posts");
  await posts.doc("p1").set({ title: "Zig LSM Engine", body: "Storage deep dive", status: "open", score: 10 });
  await posts.doc("p2").set({ title: "TypeScript SDK", body: "Offline sync guide", status: "open", score: 60 });
  await posts.doc("p3").set({ title: "Zig Raft Sync", body: "Consensus internals", status: "open", score: 95 });
  await posts.doc("p4").set({ title: "Draft Roadmap", body: "Upcoming features", status: "draft", score: 80 });
  await posts.doc("p5").set({ title: "Closed Archive", body: "Legacy Zig notes", status: "closed", score: 40 });

  // Verify doc().getSync() works alongside collection refs
  const p1Sync = posts.doc("p1").getSync();
  assert.notEqual(p1Sync.data, ABSENT);
  if (p1Sync.data !== ABSENT) {
    assert.equal(p1Sync.data.title, "Zig LSM Engine");
  }

  // Derive sibling & branched queries from a single base handle
  const openPosts = posts.where("status", "==", "open");
  const q1 = openPosts.orderBy("score", "desc").limit(2);
  const q2 = openPosts.where("score", ">=", 50).orderBy("score", "asc").limit(5);
  const qFt = posts.fulltext("title", "zig").orderBy("score", "asc");
  const qOr = posts
    .or(
      (b) => b.where("status", "==", "draft"),
      (b) => b.where("score", ">=", 90),
    )
    .orderBy("score", "desc");
  const qMeta = posts
    .include("authorRef")
    .select("title", "score")
    .shallow(true)
    .depth(2)
    .cursor(makePageCursor("/orgs/acme/posts/p1", 10));

  assert.notStrictEqual(openPosts, posts);
  assert.notStrictEqual(q1, openPosts);
  assert.notStrictEqual(q2, openPosts);
  assert.notStrictEqual(qFt, posts);
  assert.notStrictEqual(qOr, posts);
  assert.notStrictEqual(qMeta, posts);

  // 0ms listSync() across all handles must stay completely isolated
  assert.deepEqual(
    q1.listSync().data.map((r) => r.path),
    ["/orgs/acme/posts/p3", "/orgs/acme/posts/p2"],
  );
  assert.deepEqual(
    q2.listSync().data.map((r) => r.path),
    ["/orgs/acme/posts/p2", "/orgs/acme/posts/p3"],
  );
  assert.deepEqual(
    qFt.listSync().data.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p3"],
  );
  assert.deepEqual(
    qOr.listSync().data.map((r) => r.path),
    ["/orgs/acme/posts/p3", "/orgs/acme/posts/p4"],
  );
  assert.deepEqual(
    openPosts.listSync().data.map((r) => r.path),
    ["/orgs/acme/posts/p1", "/orgs/acme/posts/p2", "/orgs/acme/posts/p3"],
  );
  assert.equal(posts.listSync().data.length, 5);

  // Calling .count() on base posts & openPosts must NOT contaminate them!
  const baseCount = await posts.count();
  const openCount = await openPosts.count();
  assert.equal(baseCount.data, 5n);
  assert.equal(openCount.data, 3n);

  // Subsequent listSync(), get(), and list() on posts and openPosts must still return full records
  assert.equal(posts.listSync().data.length, 5);
  assert.equal((await posts.get()).length, 5);
  assert.equal((await openPosts.list()).data.length, 3);

  // Check transport request from qMeta vs subsequent base posts.list()
  await qMeta.list();
  const qMetaReq = transport.queries[transport.queries.length - 1];
  assert.deepEqual(qMetaReq.includeRefs, ["authorRef"]);
  assert.deepEqual(qMetaReq.projection, ["title", "score"]);
  assert.equal(qMetaReq.shallow, true);
  assert.equal(qMetaReq.depth, 2);
  assert.equal(qMetaReq.pageCursor?.lastPath, "/orgs/acme/posts/p1");

  await posts.list();
  const baseReq = transport.queries[transport.queries.length - 1];
  assert.deepEqual(baseReq.filters, []);
  assert.equal(baseReq.orGroups, undefined);
  assert.equal(baseReq.fulltext, undefined);
  assert.deepEqual(baseReq.orderBy, []);
  assert.equal(baseReq.limit, undefined);
  assert.equal(baseReq.shallow, false);
  assert.equal(baseReq.depth, undefined);
  assert.deepEqual(baseReq.projection, []);
  assert.deepEqual(baseReq.includeRefs, []);
  assert.equal(baseReq.pageCursor, undefined);
  assert.equal(baseReq.countOnly, false);

  // Concurrent watch() on posts, openPosts, q1, q2 stay completely independent under new writes
  const baseWatchEvents: ResultEnvelope<RecordEnvelope<Post>[]>[] = [];
  const q1WatchEvents: ResultEnvelope<RecordEnvelope<Post>[]>[] = [];
  const q2WatchEvents: ResultEnvelope<RecordEnvelope<Post>[]>[] = [];

  const unsubBase = await posts.watch((env) => baseWatchEvents.push(env));
  const unsubQ1 = await q1.watch((env) => q1WatchEvents.push(env));
  const unsubQ2 = await q2.watch((env) => q2WatchEvents.push(env));

  // Go offline and write a high-scoring open post — each watcher should evaluate its own query independently
  await client.simulateOffline();
  await posts.doc("p6").set({ title: "New Top Post", body: "Offline insert", status: "open", score: 120 });

  assert.equal(baseWatchEvents[baseWatchEvents.length - 1].data.length, 6);
  assert.deepEqual(
    q1WatchEvents[q1WatchEvents.length - 1].data.map((r) => r.path),
    ["/orgs/acme/posts/p6", "/orgs/acme/posts/p3"],
  );
  assert.deepEqual(
    q2WatchEvents[q2WatchEvents.length - 1].data.map((r) => r.path),
    ["/orgs/acme/posts/p2", "/orgs/acme/posts/p3", "/orgs/acme/posts/p6"],
  );
  assert.equal(posts.doc("p6").getSync().pendingWrites, true);

  await unsubBase();
  await unsubQ1();
  await unsubQ2();
  await client.close();
});
