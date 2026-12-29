import test from "node:test";
import assert from "node:assert/strict";
import {
  ABSENT,
  ErrorCode,
  FilterOp,
  MutationOp,
  SortDirection,
  zdbRef,
  zdbTimestamp,
  type MutationEnvelope,
  type QueryRequest,
  type RecordEnvelope,
  type ZdbValue,
} from "../src/types.ts";
import { bucketFnv1a, compareValues, fnv1a64 } from "../src/wire.ts";
import { ZdbEmbeddedClient } from "../src/node_napi.ts";
import {
  BoundaryRegistryTs,
  WasmWorkerClient,
  ZdbWasmModule,
  applyMutationToRecordMap,
  evalQueryRecords,
} from "../src/offline/index.ts";

function compareBytesLex(a: Uint8Array, b: Uint8Array): -1 | 0 | 1 {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
}

test("Cross-boundary valueCompare & storage key byte order across TS, N-API, and WASM", async () => {
  const wasm = await ZdbWasmModule.load();
  assert.equal(wasm.version(), 1);

  // Strictly ordered equivalence groups matching SPEC §3.1 and §3.4.1
  const orderedGroups: ZdbValue[][] = [
    [ABSENT],
    [null],
    [false],
    [true],
    [-Infinity],
    [-1e308],
    [-9223372036854775808n, -9223372036854775808.0],
    [-9223372036854775807n],
    [-9007199254740993n],
    [-9007199254740992n, -9007199254740992.0],
    [-1.5],
    [-1n, -1.0],
    [-0.0001],
    [-Number.MIN_VALUE],
    [0n, 0.0, -0.0],
    [Number.MIN_VALUE],
    [0.5],
    [5n, 5.0],
    [9007199254740992n, 9007199254740992.0],
    [9007199254740993n],
    [9007199254740994n],
    [9223372036854775807n],
    [1e308],
    [Infinity],
    [Number.NaN, 0 / 0],
    [zdbTimestamp(-1n)],
    [zdbTimestamp(0n)],
    [zdbTimestamp(1700000000000000n)],
    [""],
    ["a"],
    ["a\0"],
    ["a\0\0"],
    ["a\0b"],
    ["ab"],
    ["é"],
    ["🚀"],
    [new Uint8Array([])],
    [new Uint8Array([0x00])],
    [new Uint8Array([0x00, 0xff])],
    [new Uint8Array([0x01])],
    [zdbRef("/orgs/acme/users/u1")],
    [zdbRef("/orgs/acme/users/u2")],
    [[]],
    [[1n], [1.0]],
    [[1n, 2n]],
    [[1n, 2n, 3n]],
    [{}],
    [{ a: 1n }, { a: 1.0, missing: ABSENT }],
    [{ a: 1n, b: 2n }],
    [{ a: 1n, b: 2n, c: 3n }],
  ];

  for (let gi = 0; gi < orderedGroups.length; gi++) {
    for (let gj = 0; gj < orderedGroups.length; gj++) {
      const expected: -1 | 0 | 1 = gi < gj ? -1 : gi > gj ? 1 : 0;
      for (const a of orderedGroups[gi]) {
        for (const b of orderedGroups[gj]) {
          const tsCmp = compareValues(a, b);
          const napiCmp = ZdbEmbeddedClient.valueCompare(a, b);
          const wasmCmp = wasm.valueCompare(a, b);

          assert.equal(tsCmp, expected, `TS compareValues failed for group ${gi} vs ${gj}`);
          assert.equal(napiCmp, expected, `N-API valueCompare failed for group ${gi} vs ${gj}`);
          assert.equal(wasmCmp, expected, `WASM valueCompare failed for group ${gi} vs ${gj}`);

          // Storage key byte order check for all non-absent values
          if (a !== ABSENT && b !== ABSENT) {
            const kaAsc = wasm.encodeStorageKey({ mode: "value", value: a, direction: SortDirection.ASC });
            const kbAsc = wasm.encodeStorageKey({ mode: "value", value: b, direction: SortDirection.ASC });
            assert.equal(
              compareBytesLex(kaAsc, kbAsc),
              expected,
              `ASC storage key byte order mismatch for group ${gi} vs ${gj}`,
            );

            const kaDesc = wasm.encodeStorageKey({ mode: "value", value: a, direction: SortDirection.DESC });
            const kbDesc = wasm.encodeStorageKey({ mode: "value", value: b, direction: SortDirection.DESC });
            const invExpected = expected === 0 ? 0 : expected === -1 ? 1 : -1;
            assert.equal(
              compareBytesLex(kaDesc, kbDesc),
              invExpected,
              `DESC storage key byte order mismatch for group ${gi} vs ${gj}`,
            );
          }
        }
      }
    }
  }
});

test("Storage key record and composite index byte order via WASM", async () => {
  const wasm = await ZdbWasmModule.load();

  // Record keys: /orgs/acme/posts/p1 < /orgs/acme/posts/p2 < /orgs/acme2/posts/p1
  const rk1 = wasm.encodeStorageKey({ mode: "record", partitionId: "acme", path: "/orgs/acme/posts/p1" });
  const rk2 = wasm.encodeStorageKey({ mode: "record", partitionId: "acme", path: "/orgs/acme/posts/p2" });
  const rk3 = wasm.encodeStorageKey({ mode: "record", partitionId: "acme2", path: "/orgs/acme2/posts/p1" });
  assert.equal(rk1[0], 0x01);
  assert.equal(compareBytesLex(rk1, rk2), -1);
  assert.equal(compareBytesLex(rk2, rk3), -1);

  // Composite index: status ASC, score DESC, path ASC
  const ik1 = wasm.encodeStorageKey({
    mode: "index",
    partitionId: "acme",
    indexId: 1,
    components: [
      { value: "open", direction: SortDirection.ASC },
      { value: 100n, direction: SortDirection.DESC },
    ],
    path: "/orgs/acme/posts/p1",
  });
  const ik2 = wasm.encodeStorageKey({
    mode: "index",
    partitionId: "acme",
    indexId: 1,
    components: [
      { value: "open", direction: SortDirection.ASC },
      { value: 50.0, direction: SortDirection.DESC },
    ],
    path: "/orgs/acme/posts/p2",
  });
  const ik3 = wasm.encodeStorageKey({
    mode: "index",
    partitionId: "acme",
    indexId: 1,
    components: [
      { value: "open", direction: SortDirection.ASC },
      { value: 50n, direction: SortDirection.DESC },
    ],
    path: "/orgs/acme/posts/p3",
  });
  assert.equal(ik1[0], 0x02);
  assert.equal(compareBytesLex(ik1, ik2), -1); // score 100 before 50 under DESC
  assert.equal(compareBytesLex(ik2, ik3), -1); // equal score 50.0 == 50n -> path p2 < p3
});

test("Cross-boundary FNV-1a 64-bit hash and bucket parity across TS, N-API, and WASM", async () => {
  const wasm = await ZdbWasmModule.load();
  const workerClient = new WasmWorkerClient();

  assert.equal(fnv1a64("foobar"), 0x85944171f73967e8n);
  const foobarWasm = wasm.bucketFnv1a("foobar", 16);
  assert.equal(foobarWasm.hash, 0x85944171f73967e8n);

  const ids: Array<string | Uint8Array> = [
    "",
    "foobar",
    "m42",
    "msg-alpha-001",
    "user-🚀-99",
    new Uint8Array([0x00, 0x61, 0x00, 0xff, 0x42]),
  ];
  const bucketCounts = [1, 2, 8, 16, 64, 128];

  for (const id of ids) {
    for (const n of bucketCounts) {
      const tsBucket = bucketFnv1a(id, n);
      const napiBucket = ZdbEmbeddedClient.bucketFnv1a(id, n);
      const wasmRes = wasm.bucketFnv1a(id, n);
      const workerRes = await workerClient.bucketFnv1a(id, n);

      assert.equal(tsBucket, napiBucket);
      assert.equal(tsBucket, wasmRes.bucket);
      assert.equal(tsBucket, workerRes.bucket);
      assert.equal(wasmRes.hash, fnv1a64(id));
      assert.equal(workerRes.hash, fnv1a64(id));
    }
  }
  await workerClient.close();
});

test("WASM eval_query and reconcile_overlay parity with TS offline engine", async () => {
  const wasm = await ZdbWasmModule.load();

  const baseRecords: RecordEnvelope[] = [
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/p1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { status: "open", score: 10n, tags: ["a", "b"] },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/p2",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { status: "open", score: 25.5, tags: ["b"] },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/p3",
      revision: 3n,
      generation: 1n,
      deleted: false,
      payload: { status: "closed", score: 100n },
    },
    {
      partitionId: "acme",
      path: "/orgs/acme/posts/p4",
      revision: 4n,
      generation: 2n,
      deleted: true,
      payload: {},
    },
  ];

  // 1. eval_query parity (absent field != "open" must NOT match p3 if field is missing, etc.)
  const req: QueryRequest = {
    path: "/orgs/acme/posts",
    shallow: true,
    filters: [
      { field: "status", op: FilterOp.EQ, value: "open" },
      { field: "tags", op: FilterOp.ARRAY_CONTAINS, value: "b" },
    ],
    orderBy: [{ field: "score", direction: SortDirection.DESC }],
    limit: 5,
  };

  const wasmQ = wasm.evalQuery(req, baseRecords);
  const tsQ = evalQueryRecords(baseRecords, req);
  assert.equal(wasmQ.count, tsQ.count);
  assert.equal(wasmQ.items.length, tsQ.items.length);
  assert.deepEqual(
    wasmQ.items.map((r) => r.path),
    tsQ.items.map((r) => r.path),
  );
  assert.deepEqual(wasmQ.items[0].payload, tsQ.items[0].payload);

  // 2. reconcile_overlay parity
  const outbox: MutationEnvelope[] = [
    {
      clientId: "c1",
      mutationId: "m1",
      baseRevision: 4n,
      recordGeneration: 1n,
      op: MutationOp.PATCH,
      path: "/orgs/acme/posts/p1",
      payload: { status: "closed", extra: null, tags: ABSENT },
    },
    {
      clientId: "c1",
      mutationId: "m2",
      baseRevision: 4n,
      recordGeneration: null,
      op: MutationOp.INCREMENT,
      path: "/orgs/acme/posts/p1/score",
      payload: 5n,
    },
    {
      clientId: "c1",
      mutationId: "m3",
      baseRevision: 4n,
      recordGeneration: 2n,
      op: MutationOp.PATCH,
      path: "/orgs/acme/posts/p4",
      payload: { status: "open" },
    },
  ];

  const wasmRec = wasm.reconcileOverlay(baseRecords, outbox);
  const boundaries = BoundaryRegistryTs.createAuto();
  const tsMap = new Map<string, RecordEnvelope>(baseRecords.map((r) => [r.path, r]));
  const tsStatuses = outbox.map((m) =>
    applyMutationToRecordMap(tsMap, boundaries, {
      op: m.op,
      path: m.path,
      recordGeneration: m.recordGeneration ?? null,
      payload: m.payload ?? ABSENT,
      casExpectedRevision: m.casExpectedRevision,
      casExpectedGeneration: m.casExpectedGeneration,
    }),
  );

  assert.deepEqual(wasmRec.opStatuses, [
    ErrorCode.OK,
    ErrorCode.OK,
    ErrorCode.RECORD_DELETED,
  ]);
  assert.deepEqual(wasmRec.opStatuses, tsStatuses);

  const wasmP1 = wasmRec.records.find((r) => r.path === "/orgs/acme/posts/p1");
  const tsP1 = tsMap.get("/orgs/acme/posts/p1");
  assert.ok(wasmP1 && tsP1);
  assert.deepEqual(wasmP1.payload, tsP1.payload);
});

test("BoundaryRegistryTs.createAuto matches uniform auto-boundary resolution and opt-in custom rules", () => {
  const auto = BoundaryRegistryTs.createAuto();

  // Even depth -> document record, partitioned by root segment
  assert.deepEqual(auto.resolve("/tasks/t1"), {
    partitionId: "tasks",
    boundaryPath: "/tasks/t1",
    subpath: "",
    rulePattern: "/auto",
  });
  assert.deepEqual(auto.resolve("/orgs/acme/posts/p1"), {
    partitionId: "orgs",
    boundaryPath: "/orgs/acme/posts/p1",
    subpath: "",
    rulePattern: "/auto",
  });
  // Odd depth >= 3 -> field subpath on parent document record
  assert.deepEqual(auto.resolve("/orgs/acme/posts/p1/title"), {
    partitionId: "orgs",
    boundaryPath: "/orgs/acme/posts/p1",
    subpath: "title",
    rulePattern: "/auto",
  });
  // Collection partition resolution (including depth-1 root collections)
  assert.equal(auto.resolveCollectionPartition("/tasks"), "tasks");
  assert.equal(auto.resolveCollectionPartition("/orgs/acme/posts"), "orgs");

  // Opt-in custom rule overrides auto-boundary for per-org sharding & bucketing
  auto.addRule({
    pattern: "/orgs/$orgId/messages/$messageId",
    partitionSource: "orgId",
    bucketVar: "messageId",
    bucketCount: 8,
  });
  const msgRes = auto.resolve("/orgs/acme/messages/m42");
  assert.ok(msgRes);
  assert.equal(msgRes.boundaryPath, "/orgs/acme/messages/m42");
  assert.equal(msgRes.partitionId, `acme#b${bucketFnv1a("m42", 8)}`);
  assert.equal(auto.resolveCollectionPartition("/orgs/acme/messages"), "acme");
});
