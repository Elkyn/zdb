import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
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
  SortDirection,
  SubscriptionKind,
  ValueTag,
  ZdbError,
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
import {
  MemoryStorage,
  OfflineZdbClient,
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

// --- 1. VIEW_EXIT never tombstones shared offline cache; VIEW_INVALIDATE never resets epoch ---

test("VIEW_EXIT removes record from filtered view only without tombstoning shared offline cache, and VIEW_INVALIDATE requeries single watch without epoch reset", async () => {
  const todoCards: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/card-1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { title: "Ship release", status: "todo" },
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
  assert.deepEqual(sharedCard1.payload, { title: "Ship release", status: "todo" });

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

test("ZdbBuilder filtered watch handles VIEW_EXIT and VIEW_INVALIDATE + wire decode validates ChangeOp 3 & 4", async () => {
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

// --- 2. Safe INT64 <-> JS number, >2^53 <-> bigint, and SubscribeQuerySpec countOnly wire encoding ---

test("Safe INT64 round-trips as JS number in typed collection<T>(), large INT64 > 2^53 stays bigint, and SubscribeQuerySpec encodes countOnly", async () => {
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

// --- 3. CLI zdb index create sends id=0, defaults to building, supports --sync/--online/--wait ---

test("CLI zdb index create sends id=0, defaults to state=building, and supports --sync and --wait", async () => {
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
  let createdState: number = IndexState.BUILDING;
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
