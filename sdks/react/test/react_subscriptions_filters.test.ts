import assert from "node:assert/strict";
import test from "node:test";
import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  FilterOp,
  GeoQueryKind,
  SubscriptionKind,
  ZdbError,
  zdbFloat64,
  zdbInt64,
  zdbRef,
  zdbTimestamp,
  type ConnectionState,
  type ConnectionStateListener,
  type Cursor,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type SubscribeAck,
  type ZdbValue,
} from "../../typescript/src/types.ts";
import type { WatchCallback, ZdbTransport } from "../../typescript/src/builder.ts";
import { ZdbReactiveStore, valuesEqual } from "../src/store.ts";

function makeMockCursor(): Cursor {
  return {
    databaseEpoch: 1n,
    partitionId: "acme",
    revision: 1n,
    queryHash: 0n,
    securityVersion: 1n,
    partitionCursors: [],
  };
}

test("React store: array_contains (underscore), array-contains (hyphen), and FilterOp.ARRAY_CONTAINS all filter properly", async () => {
  const docs: RecordEnvelope[] = [
    { partitionId: "acme", path: "/orgs/acme/posts/p1", revision: 1n, generation: 1n, deleted: false, payload: { title: "Has Zig", tags: ["zig", "db"] } },
    { partitionId: "acme", path: "/orgs/acme/posts/p2", revision: 2n, generation: 1n, deleted: false, payload: { title: "No Zig", tags: ["rust"] } },
    { partitionId: "acme", path: "/orgs/acme/posts/p3", revision: 3n, generation: 1n, deleted: false, payload: { title: "No Tags Field" } },
  ];

  const transport: ZdbTransport = {
    defaultClientId: "react-arr",
    nextMutationId: () => "m-arr",
    async executeQuery(): Promise<QueryResponse> {
      // Simulate server returning all docs so client-side filter MUST enforce predicate
      return {
        snapshotRevision: 3n,
        databaseEpoch: 1n,
        count: BigInt(docs.length),
        items: docs,
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
      return { revision: 4n, generation: 1n, status: ErrorCode.OK, result: ABSENT };
    },
    async executeTx() {
      throw new Error("unused");
    },
  };

  const store = new ZdbReactiveStore(transport);

  for (const op of ["array_contains", "array-contains", FilterOp.ARRAY_CONTAINS] as const) {
    const opts = {
      where: [{ field: "tags", op, value: "zig" }],
      realtime: false,
    };
    const unsub = store.subscribeQuery("/orgs/acme/posts", opts, () => {});
    for (let i = 0; i < 20; i++) {
      if (!store.getQuerySnapshot("/orgs/acme/posts", opts).loading) break;
      await new Promise((r) => setTimeout(r, 10));
    }

    const snap = store.getQuerySnapshot<{ title: string; tags: string[] }>("/orgs/acme/posts", opts);
    assert.equal(snap.error, null);
    assert.equal(snap.items.length, 1, `operator ${String(op)} must reject non-matching docs`);
    assert.equal(snap.items[0].path, "/orgs/acme/posts/p1");

    // Optimistic non-matching write must ALSO be rejected by array_contains!
    const p = store.mutateOptimistic("set", "/orgs/acme/posts/p4", { title: "Non matching", tags: ["go"] });
    assert.equal(
      store.getQuerySnapshot("/orgs/acme/posts", opts).items.length,
      1,
      `optimistic non-matching doc must be rejected for ${String(op)}`,
    );
    await p;
    unsub();
  }

  store.dispose();
});

test("React store: ChangeEvent delta derives valid bigint generation instead of undefined d.generation", async () => {
  const subState: { pushEvent: WatchCallback | null } = { pushEvent: null };
  const transport: ZdbTransport = {
    defaultClientId: "react-gen",
    nextMutationId: () => "m-gen",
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
    async subscribe(_path, _kind, cb) {
      subState.pushEvent = cb;
      const ack: SubscribeAck = {
        subscriptionId: 1n,
        cursor: makeMockCursor(),
        snapshot: [],
        deltas: [],
      };
      return { ack, unsubscribe: async () => {} };
    },
  };

  const store = new ZdbReactiveStore(transport);
  const unsub = store.subscribeQuery("/orgs/acme/posts", { realtime: true }, () => {});
  for (let i = 0; i < 20; i++) {
    if (subState.pushEvent) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const pushEvent = subState.pushEvent;
  assert.ok(pushEvent);

  // INSERT -> generation = 1n
  pushEvent({
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 2n,
        ordinal: 0,
        txId: 2n,
        mutationId: "m1",
        recordPath: "/orgs/acme/posts/p1",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "v1" },
      },
    ],
  });
  let snap = store.getQuerySnapshot<{ title: string }>("/orgs/acme/posts", { realtime: true });
  assert.equal(snap.items.length, 1);
  assert.equal(snap.items[0].generation, 1n);

  // DELETE then re-INSERT -> generation increments to 2n
  pushEvent({
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 3n,
        ordinal: 0,
        txId: 3n,
        mutationId: "m2",
        recordPath: "/orgs/acme/posts/p1",
        op: ChangeOp.DELETE,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
      {
        partitionId: "acme",
        revision: 4n,
        ordinal: 0,
        txId: 4n,
        mutationId: "m3",
        recordPath: "/orgs/acme/posts/p1",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "v2" },
      },
    ],
  });
  snap = store.getQuerySnapshot<{ title: string }>("/orgs/acme/posts", { realtime: true });
  assert.equal(snap.items.length, 1);
  assert.equal(snap.items[0].generation, 2n);
  assert.equal(snap.items[0].data.title, "v2");

  unsub();
  store.dispose();
});

test("React store: subscribeDoc uses EXACT_PATH get + EXACT_PATH subscribe (never parent collection scan)", async () => {
  const queryReqs: QueryRequest[] = [];
  const subCalls: Array<{ path: string; kind: SubscriptionKind }> = [];
  let docWatchCb: WatchCallback | null = null;

  const transport: ZdbTransport = {
    defaultClientId: "react-doc",
    nextMutationId: () => "m-doc",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      queryReqs.push(req);
      return {
        snapshotRevision: 5n,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "acme",
            path: req.path,
            revision: 5n,
            generation: 2n,
            deleted: false,
            payload: { title: "Exact Doc" },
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
      return { revision: 6n, generation: 2n, status: ErrorCode.OK, result: ABSENT };
    },
    async executeTx() {
      throw new Error("unused");
    },
    async subscribe(path, kind, cb) {
      subCalls.push({ path, kind });
      docWatchCb = cb;
      return {
        ack: { subscriptionId: 7n, cursor: makeMockCursor(), snapshot: [], deltas: [] },
        unsubscribe: async () => {},
      };
    },
  };

  const store = new ZdbReactiveStore(transport);
  const unsub = store.subscribeDoc("/orgs/acme/posts/p1", { realtime: true }, () => {});

  for (let i = 0; i < 20; i++) {
    if (!store.getDocSnapshot("/orgs/acme/posts/p1").loading && subCalls.length > 0) break;
    await new Promise((r) => setTimeout(r, 10));
  }

  // Must have called exactGet on the exact document path, NEVER listing "/orgs/acme/posts"!
  assert.equal(queryReqs.length, 1);
  assert.equal(queryReqs[0].path, "/orgs/acme/posts/p1");
  assert.equal(queryReqs[0].exactGet, true);
  assert.equal(subCalls.length, 1);
  assert.equal(subCalls[0].path, "/orgs/acme/posts/p1");
  assert.equal(subCalls[0].kind, SubscriptionKind.EXACT_PATH);

  const loaded = store.getDocSnapshot<{ title: string }>("/orgs/acme/posts/p1");
  assert.deepEqual(loaded.data, { title: "Exact Doc" });
  assert.equal(loaded.revision, 5n);
  assert.equal(loaded.generation, 2n);
  assert.equal(loaded.subError, null);

  // Optimistic patch on exact doc appears synchronously
  const mutP = store.mutateOptimistic("patch", "/orgs/acme/posts/p1", { title: "Optimistic Edit" });
  const opt = store.getDocSnapshot<{ title: string }>("/orgs/acme/posts/p1");
  assert.equal(opt.pending, true);
  assert.equal(opt.data?.title, "Optimistic Edit");
  await mutP;

  // Live delta updates doc directly
  docWatchCb!({
    type: "delta",
    subscriptionId: 7n,
    deltas: [
      {
        partitionId: "acme",
        revision: 7n,
        ordinal: 0,
        txId: 7n,
        mutationId: "remote-1",
        recordPath: "/orgs/acme/posts/p1",
        op: ChangeOp.UPDATE,
        changedFields: ["title"],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Remote Update" },
      },
    ],
  });
  const afterDelta = store.getDocSnapshot<{ title: string }>("/orgs/acme/posts/p1");
  assert.equal(afterDelta.data?.title, "Remote Update");
  assert.equal(afterDelta.revision, 7n);
  assert.equal(afterDelta.generation, 2n);

  unsub();
  store.dispose();
});

test("React store: exposes subError on subscription failure and reactive connectionState", async () => {
  let connState: ConnectionState = "connected";
  const connListeners = new Set<ConnectionStateListener>();
  const setConnState = (next: ConnectionState) => {
    connState = next;
    for (const l of connListeners) l(next);
  };

  const transport: ZdbTransport = {
    defaultClientId: "react-suberr",
    nextMutationId: () => "m-se",
    getConnectionState: () => connState,
    onConnectionStateChange: (cb) => {
      connListeners.add(cb);
      return () => connListeners.delete(cb);
    },
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      return {
        snapshotRevision: 1n,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "acme",
            path: req.exactGet ? req.path : `${req.path}/p1`,
            revision: 1n,
            generation: 1n,
            deleted: false,
            payload: { title: "Initial Data" },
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
    async subscribe() {
      throw new ZdbError(ErrorCode.BATCH_LIMIT_EXCEEDED, "max subscriptions exceeded");
    },
  };

  const store = new ZdbReactiveStore(transport);
  const seenConnStates: ConnectionState[] = [];
  const unsubConn = store.subscribeConnectionState(() => {
    seenConnStates.push(store.getConnectionState());
  });

  const unsubQ = store.subscribeQuery("/orgs/acme/posts", { realtime: true }, () => {});
  const unsubD = store.subscribeDoc("/orgs/acme/posts/p1", { realtime: true }, () => {});

  for (let i = 0; i < 20; i++) {
    const q = store.getQuerySnapshot("/orgs/acme/posts", { realtime: true });
    const d = store.getDocSnapshot("/orgs/acme/posts/p1", { realtime: true });
    if (q.subError && d.subError) break;
    await new Promise((r) => setTimeout(r, 10));
  }

  const qSnap = store.getQuerySnapshot("/orgs/acme/posts", { realtime: true });
  const dSnap = store.getDocSnapshot("/orgs/acme/posts/p1", { realtime: true });
  assert.equal(qSnap.error, null);
  assert.equal(qSnap.items.length, 1);
  assert.ok(qSnap.subError instanceof ZdbError);
  assert.equal((qSnap.subError as ZdbError).code, ErrorCode.BATCH_LIMIT_EXCEEDED);
  assert.equal(qSnap.connectionState, "connected");

  assert.equal(dSnap.error, null);
  assert.ok(dSnap.data !== null);
  assert.ok(dSnap.subError instanceof ZdbError);
  assert.equal(dSnap.connectionState, "connected");

  // Transition connectionState -> propagates to store, query snapshot, and doc snapshot
  setConnState("reconnecting");
  assert.equal(store.getConnectionState(), "reconnecting");
  assert.equal(store.getQuerySnapshot("/orgs/acme/posts", { realtime: true }).connectionState, "reconnecting");
  assert.equal(store.getDocSnapshot("/orgs/acme/posts/p1", { realtime: true }).connectionState, "reconnecting");

  setConnState("disconnected");
  setConnState("connected");
  assert.deepEqual(seenConnStates, ["reconnecting", "disconnected", "connected"]);

  unsubConn();
  unsubQ();
  unsubD();
  store.dispose();
});

test("React store: VIEW_EXIT removes card from filtered query only without affecting sibling views, and VIEW_INVALIDATE refreshes single query only", async () => {
  const callbacks = new Map<string, WatchCallback>();
  let todoQueryCalls = 0;
  let doneQueryCalls = 0;
  let todoServerItems: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/cards/c1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { title: "Card 1", status: "todo" },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/cards/c2",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { title: "Card 2", status: "todo" },
    },
  ];
  const doneServerItems: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/cards/c1",
      revision: 3n,
      generation: 1n,
      deleted: false,
      payload: { title: "Card 1", status: "done" },
    },
  ];

  const transport: ZdbTransport = {
    defaultClientId: "react-c8",
    nextMutationId: () => "m-c8",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      if (req.exactGet) {
        return {
          snapshotRevision: 3n,
          databaseEpoch: 1n,
          count: 1n,
          items: [doneServerItems[0]],
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      const statusVal = req.filters?.find((f) => f.field === "status")?.value;
      if (statusVal === "todo") {
        todoQueryCalls += 1;
        return {
          snapshotRevision: 3n,
          databaseEpoch: 1n,
          count: BigInt(todoServerItems.length),
          items: todoServerItems,
          nextPageCursor: null,
          includedRefs: [],
        };
      }
      doneQueryCalls += 1;
      return {
        snapshotRevision: 3n,
        databaseEpoch: 1n,
        count: BigInt(doneServerItems.length),
        items: doneServerItems,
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
    async subscribe(subPath, kind, cb, _cursor, spec) {
      const statusVal = spec?.filters?.find((f) => f.field === "status")?.value;
      const key = kind === SubscriptionKind.EXACT_PATH ? `doc:${subPath}` : `col:${String(statusVal)}`;
      callbacks.set(key, cb);
      return {
        ack: { subscriptionId: BigInt(callbacks.size), cursor: makeMockCursor(), snapshot: [], deltas: [] },
        unsubscribe: async () => {
          callbacks.delete(key);
        },
      };
    },
  };

  const store = new ZdbReactiveStore(transport);
  const todoOpts = { where: [{ field: "status", op: "==" as const, value: "todo" }], realtime: true };
  const doneOpts = { where: [{ field: "status", op: "==" as const, value: "done" }], realtime: true };

  const unsubTodo = store.subscribeQuery("/orgs/acme/cards", todoOpts, () => {});
  const unsubDone = store.subscribeQuery("/orgs/acme/cards", doneOpts, () => {});
  const unsubDoc = store.subscribeDoc("/orgs/acme/cards/c1", { realtime: true }, () => {});

  for (let i = 0; i < 30; i++) {
    if (callbacks.size === 3) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(callbacks.size, 3);
  assert.equal(store.getQuerySnapshot("/orgs/acme/cards", todoOpts).items.length, 2);
  assert.equal(store.getQuerySnapshot("/orgs/acme/cards", doneOpts).items.length, 1);
  assert.ok(store.getDocSnapshot("/orgs/acme/cards/c1").data !== null);

  // 1. Push VIEW_EXIT for c1 on the `todo` subscription ONLY
  callbacks.get("col:todo")!({
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 4n,
        ordinal: 0,
        txId: 4n,
        mutationId: "move-c1",
        recordPath: "/orgs/acme/cards/c1",
        op: ChangeOp.VIEW_EXIT,
        changedFields: ["status"],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
    ],
  });

  // `todo` view removes c1, while `done` view and `subscribeDoc` for c1 remain intact!
  assert.deepEqual(
    store.getQuerySnapshot("/orgs/acme/cards", todoOpts).items.map((it) => it.path),
    ["/orgs/acme/cards/c2"],
  );
  assert.deepEqual(
    store.getQuerySnapshot("/orgs/acme/cards", doneOpts).items.map((it) => it.path),
    ["/orgs/acme/cards/c1"],
  );
  assert.deepEqual(store.getDocSnapshot("/orgs/acme/cards/c1").data, { title: "Card 1", status: "done" });

  // 2. Push VIEW_INVALIDATE on `todo` subscription -> re-queries `todo` ONLY, never `done`!
  const doneCallsBefore = doneQueryCalls;
  const todoCallsBefore = todoQueryCalls;
  todoServerItems = [
    {
      partitionId: "acme",
      path: "/orgs/acme/cards/c3",
      revision: 5n,
      generation: 1n,
      deleted: false,
      payload: { title: "Card 3", status: "todo" },
    },
  ];
  callbacks.get("col:todo")!({
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 5n,
        ordinal: 0,
        txId: 5n,
        mutationId: "inv-todo",
        recordPath: "/orgs/acme/cards",
        op: ChangeOp.VIEW_INVALIDATE,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: ABSENT,
      },
    ],
  });

  for (let i = 0; i < 30; i++) {
    const cur = store.getQuerySnapshot("/orgs/acme/cards", todoOpts);
    if (cur.items.length === 1 && cur.items[0].path === "/orgs/acme/cards/c3") break;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(todoQueryCalls, todoCallsBefore + 1);
  assert.equal(doneQueryCalls, doneCallsBefore, "VIEW_INVALIDATE must NOT re-query unrelated subscriptions");
  assert.deepEqual(
    store.getQuerySnapshot("/orgs/acme/cards", todoOpts).items.map((it) => it.path),
    ["/orgs/acme/cards/c3"],
  );

  unsubTodo();
  unsubDone();
  unsubDoc();
  store.dispose();
});

test("React store: Mode 3 DX operators (startsWith, array-contains-any, not-in, exists) work in live subscriptions & optimistic updates", async () => {
  const docs: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/items/i1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { slug: "zig-db", status: "open", tags: ["zig", "fast"], note: null },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/items/i2",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { slug: "zig-sdk", status: "draft", tags: ["ts", "react"] },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/items/i3",
      revision: 3n,
      generation: 1n,
      deleted: false,
      payload: { slug: "rust-cli", status: "closed", tags: ["rust"], note: "done" },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/items/i4",
      revision: 4n,
      generation: 1n,
      deleted: false,
      payload: { slug: "zig-nostatus", tags: ["zig"] },
    },
  ];

  const capturedSpecs: Array<unknown> = [];
  const transport: ZdbTransport = {
    defaultClientId: "react-dx",
    nextMutationId: () => "m-dx",
    async executeQuery(): Promise<QueryResponse> {
      return {
        snapshotRevision: 4n,
        databaseEpoch: 1n,
        count: BigInt(docs.length),
        items: docs,
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeExplain() {
      throw new Error("unused");
    },
    async executeMutate(): Promise<MutationReceipt> {
      return { revision: 5n, generation: 1n, status: ErrorCode.OK, result: ABSENT };
    },
    async executeTx() {
      throw new Error("unused");
    },
    async subscribe(_path, _kind, _cb, _cursor, spec) {
      capturedSpecs.push(spec);
      return {
        ack: { subscriptionId: 1n, cursor: makeMockCursor(), snapshot: docs, deltas: [] },
        unsubscribe: async () => {},
      };
    },
  };

  const store = new ZdbReactiveStore(transport);

  async function runQuery(where: Array<{ field: string; op: any; value: ZdbValue }>) {
    const opts = { where, realtime: true };
    const unsub = store.subscribeQuery("/orgs/acme/items", opts, () => {});
    for (let i = 0; i < 20; i++) {
      if (!store.getQuerySnapshot("/orgs/acme/items", opts).loading) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    const snap = store.getQuerySnapshot("/orgs/acme/items", opts);
    unsub();
    return snap;
  }

  // startsWith
  const swSnap = await runQuery([{ field: "slug", op: "startsWith", value: "zig-" }]);
  assert.deepEqual(
    swSnap.items.map((x) => x.path).sort(),
    ["/orgs/acme/items/i1", "/orgs/acme/items/i2", "/orgs/acme/items/i4"],
  );

  // array-contains-any
  const acaSnap = await runQuery([{ field: "tags", op: "array-contains-any", value: ["react", "rust"] }]);
  assert.deepEqual(
    acaSnap.items.map((x) => x.path).sort(),
    ["/orgs/acme/items/i2", "/orgs/acme/items/i3"],
  );

  // not-in: rejects absent field (i4), excludes draft/closed (i2, i3) -> only i1
  const notInSnap = await runQuery([{ field: "status", op: "not-in", value: ["draft", "closed"] }]);
  assert.deepEqual(
    notInSnap.items.map((x) => x.path),
    ["/orgs/acme/items/i1"],
  );

  // exists: true matches note: null (i1) & note: "done" (i3); exists: false matches absent (i2, i4)
  const exTrue = await runQuery([{ field: "note", op: "exists", value: true }]);
  assert.deepEqual(
    exTrue.items.map((x) => x.path).sort(),
    ["/orgs/acme/items/i1", "/orgs/acme/items/i3"],
  );
  const exFalse = await runQuery([{ field: "note", op: "exists", value: false }]);
  assert.deepEqual(
    exFalse.items.map((x) => x.path).sort(),
    ["/orgs/acme/items/i2", "/orgs/acme/items/i4"],
  );

  // Verify wire FilterOp codes were sent to transport.subscribe
  assert.equal(capturedSpecs.length, 5);
  assert.equal((capturedSpecs[0] as any).filters[0].op, FilterOp.STARTS_WITH);
  assert.equal((capturedSpecs[1] as any).filters[0].op, FilterOp.ARRAY_CONTAINS_ANY);
  assert.equal((capturedSpecs[2] as any).filters[0].op, FilterOp.NOT_IN);
  assert.equal((capturedSpecs[3] as any).filters[0].op, FilterOp.EXISTS);

  store.dispose();
});

test("React store: rejects realtime subscriptions on hybrid/vector/aggregate/geo/collectionGroup while supporting one-shot queries", async () => {
  let subscribeCalls = 0;
  const capturedReqs: QueryRequest[] = [];
  const transport: ZdbTransport = {
    defaultClientId: "react-adv",
    nextMutationId: () => "m-adv",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      capturedReqs.push(req);
      if (req.aggregate) {
        return {
          snapshotRevision: 10n,
          databaseEpoch: 1n,
          count: 0n,
          items: [],
          nextPageCursor: null,
          includedRefs: [],
          groups: [{ key: { dept: "eng" }, values: { total: 300 } }],
        };
      }
      return {
        snapshotRevision: 10n,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "p0",
            path: "/orgs/acme/docs/d1",
            revision: 10n,
            generation: 1n,
            deleted: false,
            payload: { title: "Hit" },
            score: 0.91,
            bm25Score: 2.4,
            geoDistanceM: 120.5,
          },
        ],
        nextPageCursor: null,
        includedRefs: [],
        scores: [0.91],
        bm25Scores: [2.4],
        geoDistancesM: [120.5],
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
    async subscribe() {
      subscribeCalls++;
      throw new Error("should never be called for unsupported realtime modes");
    },
  };

  const store = new ZdbReactiveStore(transport);

  // Realtime=true on aggregate -> surfaces ZdbError(INVALID_ARGUMENT) in subError and never calls subscribe()
  const liveAggOpts = {
    aggregate: { aggs: { total: { op: "sum" as const, field: "amount" } }, groupBy: ["dept"] },
    realtime: true,
  };
  const unsub1 = store.subscribeQuery("/orgs/acme/orders", liveAggOpts, () => {});
  for (let i = 0; i < 20; i++) {
    const s = store.getQuerySnapshot("/orgs/acme/orders", liveAggOpts);
    if (!s.loading && s.subError) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const liveSnap = store.getQuerySnapshot("/orgs/acme/orders", liveAggOpts);
  assert.equal(subscribeCalls, 0);
  assert.ok(liveSnap.subError instanceof ZdbError);
  assert.equal(liveSnap.subError.code, ErrorCode.INVALID_ARGUMENT);
  assert.deepEqual(liveSnap.groups, [{ key: { dept: "eng" }, values: { total: 300 } }]);
  unsub1();

  // One-shot (realtime: false) hybrid query returns scores & bm25Scores with subError === null
  const oneShotHybridOpts = {
    fulltext: { field: "body", query: "zig" },
    vector: { field: "emb", values: [1, 0] },
    hybrid: { rrfK: 60 },
    realtime: false,
  };
  const unsub2 = store.subscribeQuery("/orgs/acme/docs", oneShotHybridOpts, () => {});
  for (let i = 0; i < 20; i++) {
    if (!store.getQuerySnapshot("/orgs/acme/docs", oneShotHybridOpts).loading) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const hybSnap = store.getQuerySnapshot("/orgs/acme/docs", oneShotHybridOpts);
  assert.equal(subscribeCalls, 0);
  assert.equal(hybSnap.subError, null);
  assert.equal(hybSnap.error, null);
  assert.deepEqual(hybSnap.scores, [0.91]);
  assert.deepEqual(hybSnap.bm25Scores, [2.4]);
  assert.equal(hybSnap.items[0].score, 0.91);
  assert.equal(hybSnap.items[0].geoDistanceM, 120.5);
  unsub2();

  // Realtime=true on collectionGroup -> rejected cleanly
  const cgOpts = { collectionGroup: { collectionId: "comments", scopePrefix: "/orgs/acme" }, realtime: true };
  const unsub3 = store.subscribeQuery("/", cgOpts, () => {});
  for (let i = 0; i < 20; i++) {
    const s = store.getQuerySnapshot("/", cgOpts);
    if (!s.loading && s.subError) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const cgSnap = store.getQuerySnapshot("/", cgOpts);
  assert.equal(subscribeCalls, 0);
  assert.ok(cgSnap.subError instanceof ZdbError);
  assert.equal(cgSnap.subError.code, ErrorCode.INVALID_ARGUMENT);
  assert.equal(capturedReqs[capturedReqs.length - 1].collectionGroup?.collectionId, "comments");
  unsub3();

  store.dispose();
});

test("React store: canonical structural valuesEqual handles timestamps, refs, bytes, arrays, objects, and int64/float64 equality", async () => {
  // Direct unit checks on canonical valuesEqual
  assert.equal(valuesEqual(zdbTimestamp(1_700_000_000_000n), zdbTimestamp(1_700_000_000_000n)), true);
  assert.equal(valuesEqual(zdbTimestamp(1_700_000_000_000n), zdbTimestamp(1_700_000_000_001n)), false);
  assert.equal(valuesEqual(zdbRef("/orgs/acme/users/u1"), zdbRef("/orgs/acme/users/u1")), true);
  assert.equal(valuesEqual(zdbRef("/orgs/acme/users/u1"), zdbRef("/orgs/acme/users/u2")), false);
  assert.equal(valuesEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3])), true);
  assert.equal(valuesEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4])), false);
  assert.equal(valuesEqual(zdbInt64(42), zdbFloat64(42.0)), true);
  assert.equal(valuesEqual(42n, 42.0), true);
  assert.equal(valuesEqual([1, { a: 2n, b: zdbRef("/x/1") }], [1.0, { b: zdbRef("/x/1"), a: zdbInt64(2) }]), true);
  assert.equal(valuesEqual({ x: 1, y: [2, 3] }, { y: [2, 4], x: 1 }), false);
  assert.equal(valuesEqual("42", 42), false);

  // Verify React store local `where` filtering uses structural equality for refs, timestamps, bytes, and nested objects
  const ts1 = zdbTimestamp(1000n);
  const docs: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/events/e1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: {
        author: zdbRef("/orgs/acme/users/alice"),
        createdAt: zdbTimestamp(1000n),
        sig: new Uint8Array([9, 8, 7]),
        meta: { level: 3n, tag: "v1" },
      },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/events/e2",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: {
        author: zdbRef("/orgs/acme/users/bob"),
        createdAt: zdbTimestamp(2000n),
        sig: new Uint8Array([1, 2, 3]),
        meta: { level: 5n, tag: "v2" },
      },
    },
  ];
  const transport: ZdbTransport = {
    defaultClientId: "react-eq",
    nextMutationId: () => "m-eq",
    async executeQuery(): Promise<QueryResponse> {
      return { snapshotRevision: 2n, databaseEpoch: 1n, count: 2n, items: docs, nextPageCursor: null, includedRefs: [] };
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
  const store = new ZdbReactiveStore(transport);
  const opts = {
    where: [
      { field: "author", op: "==" as const, value: zdbRef("/orgs/acme/users/alice") },
      { field: "createdAt", op: "==" as const, value: ts1 },
      { field: "sig", op: "==" as const, value: new Uint8Array([9, 8, 7]) },
      { field: "meta", op: "==" as const, value: { tag: "v1", level: 3 } },
    ],
    realtime: false,
  };
  const unsub = store.subscribeQuery("/orgs/acme/events", opts, () => {});
  for (let i = 0; i < 20; i++) {
    if (!store.getQuerySnapshot("/orgs/acme/events", opts).loading) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const snap = store.getQuerySnapshot("/orgs/acme/events", opts);
  assert.deepEqual(
    snap.items.map((it) => it.path),
    ["/orgs/acme/events/e1"],
  );
  unsub();
  store.dispose();
});

test("React store: metadata arrays (distances, scores, bm25Scores, geoDistancesM) remain 1:1 aligned after local filter/sort/slice", async () => {
  const docs: RecordEnvelope[] = [
    {
      partitionId: "p0",
      path: "/orgs/acme/places/p_zebra",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { name: "Zebra", active: true },
    },
    {
      partitionId: "p0",
      path: "/orgs/acme/places/p_hidden",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { name: "Hidden", active: false },
    },
    {
      partitionId: "p0",
      path: "/orgs/acme/places/p_alpha",
      revision: 3n,
      generation: 1n,
      deleted: false,
      payload: { name: "Alpha", active: true },
    },
    {
      partitionId: "p0",
      path: "/orgs/acme/places/p_mid",
      revision: 4n,
      generation: 1n,
      deleted: false,
      payload: { name: "Mid", active: true },
    },
  ];
  const transport: ZdbTransport = {
    defaultClientId: "react-meta",
    nextMutationId: () => "m-meta",
    async executeQuery(): Promise<QueryResponse> {
      return {
        snapshotRevision: 4n,
        databaseEpoch: 1n,
        count: 4n,
        items: docs,
        nextPageCursor: null,
        includedRefs: [],
        distances: [0.4, 0.9, Number.NaN, 0.2],
        scores: [0.55, 0.1, 0.95, 0.75],
        bm25Scores: [1.1, 0.2, 4.4, 2.2],
        geoDistancesM: [400, 900, 100, 200],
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
  };

  const store = new ZdbReactiveStore(transport);
  // Filter out p_hidden, sort by name ASC -> [Alpha, Mid, Zebra], slice limit 2 -> [Alpha, Mid]
  const opts = {
    where: [{ field: "active", op: "==" as const, value: true }],
    orderBy: [{ field: "name", direction: "asc" as const }],
    limit: 2,
    hybrid: { rrfK: 60 },
  };
  const unsub = store.subscribeQuery("/orgs/acme/places", opts, () => {});
  for (let i = 0; i < 20; i++) {
    if (!store.getQuerySnapshot("/orgs/acme/places", opts).loading) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const snap = store.getQuerySnapshot("/orgs/acme/places", opts);
  assert.deepEqual(
    snap.items.map((it) => it.path),
    ["/orgs/acme/places/p_alpha", "/orgs/acme/places/p_mid"],
  );
  // Metadata arrays MUST match [p_alpha, p_mid] order and length!
  assert.deepEqual(snap.scores, [0.95, 0.75]);
  assert.deepEqual(snap.bm25Scores, [4.4, 2.2]);
  assert.deepEqual(snap.geoDistancesM, [100, 200]);
  assert.equal(snap.distances?.length, 2);
  assert.equal(Number.isNaN(snap.distances![0]), true);
  assert.equal(snap.distances![1], 0.2);
  // Per-item distance omits NaN cleanly
  assert.equal(snap.items[0].distance, undefined);
  assert.equal(snap.items[1].distance, 0.2);
  assert.equal(snap.items[0].score, 0.95);
  assert.equal(snap.items[1].score, 0.75);
  assert.equal(snap.items[0].geoDistanceM, 100);
  assert.equal(snap.items[1].geoDistanceM, 200);
  unsub();
  store.dispose();
});

test("React store: defaults realtime to false for one-shot modes (hybrid/vector/aggregate/geo/collectionGroup) unless explicitly enabled", async () => {
  let subscribeCalls = 0;
  const transport: ZdbTransport = {
    defaultClientId: "react-oneshot",
    nextMutationId: () => "m-os",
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
    async subscribe() {
      subscribeCalls++;
      throw new Error("subscribe should not be called");
    },
  };

  const store = new ZdbReactiveStore(transport);
  const oneShotModes = [
    { fulltext: { field: "body", query: "zig" }, hybrid: { rrfK: 60 } },
    { vector: { field: "emb", values: [1, 0] } },
    { aggregate: { aggs: { cnt: { op: "count" as const } } } },
    { geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 0, lng: 0, radiusMeters: 100 } } },
    { collectionGroup: { collectionId: "comments" } },
  ];

  for (const opts of oneShotModes) {
    // Omitting `realtime` defaults to false -> works cleanly out-of-the-box with subError === null!
    const unsub = store.subscribeQuery("/orgs/acme/docs", opts, () => {});
    for (let i = 0; i < 20; i++) {
      if (!store.getQuerySnapshot("/orgs/acme/docs", opts).loading) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    const snap = store.getQuerySnapshot("/orgs/acme/docs", opts);
    assert.equal(snap.error, null);
    assert.equal(snap.subError, null);
    assert.equal(subscribeCalls, 0);
    unsub();

    // Explicitly passing `realtime: true` still rejects cleanly with INVALID_ARGUMENT!
    const liveOpts = { ...opts, realtime: true };
    const unsubLive = store.subscribeQuery("/orgs/acme/docs", liveOpts, () => {});
    for (let i = 0; i < 20; i++) {
      const s = store.getQuerySnapshot("/orgs/acme/docs", liveOpts);
      if (!s.loading && s.subError) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    const liveSnap = store.getQuerySnapshot("/orgs/acme/docs", liveOpts);
    assert.ok(liveSnap.subError instanceof ZdbError);
    assert.equal(liveSnap.subError.code, ErrorCode.INVALID_ARGUMENT);
    assert.equal(subscribeCalls, 0);
    unsubLive();
  }

  store.dispose();
});

test("React store: M15 __path__ where filtering & orderBy sorting + M16 canonical type-tagged queryKey", async () => {
  const docs: RecordEnvelope[] = [
    { partitionId: "orgs", path: "/orgs/acme/items/b", revision: 1n, generation: 1n, deleted: false, payload: { label: "B" } },
    { partitionId: "orgs", path: "/orgs/acme/items/a", revision: 1n, generation: 1n, deleted: false, payload: { label: "A" } },
    { partitionId: "orgs", path: "/orgs/acme/items/c", revision: 1n, generation: 1n, deleted: false, payload: { label: "C" } },
  ];
  const transport: ZdbTransport = {
    defaultClientId: "react-m15-m16",
    nextMutationId: () => "m-15",
    async executeQuery(): Promise<QueryResponse> {
      return {
        snapshotRevision: 1n,
        databaseEpoch: 1n,
        count: BigInt(docs.length),
        items: docs,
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
  };

  const store = new ZdbReactiveStore(transport);

  // M16: bigint 1n MUST NOT collide with string "1n", number 1, or object { $t: "bigint", v: "1" }
  const kBigint = store.queryKey("/orgs/acme/items", { where: [{ field: "n", op: "==", value: 1n }] });
  const kString = store.queryKey("/orgs/acme/items", { where: [{ field: "n", op: "==", value: "1n" }] });
  const kNum = store.queryKey("/orgs/acme/items", { where: [{ field: "n", op: "==", value: 1 }] });
  const kObj = store.queryKey("/orgs/acme/items", {
    where: [{ field: "n", op: "==", value: { $t: "bigint", v: "1" } }],
  });
  const kBytes = store.queryKey("/orgs/acme/items", {
    where: [{ field: "n", op: "==", value: new Uint8Array([1, 2]) }],
  });
  const kArr = store.queryKey("/orgs/acme/items", { where: [{ field: "n", op: "==", value: [1, 2] }] });
  const allKeys = new Set([kBigint, kString, kNum, kObj, kBytes, kArr]);
  assert.equal(allKeys.size, 6, "All distinct typed filter values must produce distinct queryKeys");

  // Reordered object keys produce identical canonical queryKey
  const kOrd1 = store.queryKey("/orgs/acme/items", { where: [{ field: "m", op: "==", value: { a: 1, b: 2 } }] });
  const kOrd2 = store.queryKey("/orgs/acme/items", { where: [{ field: "m", op: "==", value: { b: 2, a: 1 } }] });
  assert.equal(kOrd1, kOrd2);

  // M15: Filter and sort by __path__
  const pathOpts = {
    where: [{ field: "__path__", op: ">" as const, value: "/orgs/acme/items/a" }],
    orderBy: [{ field: "__path__", direction: "desc" as const }],
    realtime: false,
  };
  const unsub = store.subscribeQuery("/orgs/acme/items", pathOpts, () => {});
  for (let i = 0; i < 20; i++) {
    if (!store.getQuerySnapshot("/orgs/acme/items", pathOpts).loading) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const snap = store.getQuerySnapshot("/orgs/acme/items", pathOpts);
  assert.equal(snap.error, null);
  assert.deepEqual(
    snap.items.map((it) => it.path),
    ["/orgs/acme/items/c", "/orgs/acme/items/b"],
  );
  unsub();
  store.dispose();
});
