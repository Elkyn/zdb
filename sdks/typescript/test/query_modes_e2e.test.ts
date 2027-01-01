import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { ZdbClient } from "../src/client.ts";
import {
  agg,
  matchesFulltextQuery,
  matchesQueryFilter,
  tokenizeFulltext,
  ZdbBuilder,
  ZdbCollectionGroupRef,
  type WatchCallback,
  type ZdbTransport,
} from "../src/builder.ts";
import {
  evalQueryRecords,
  matchesFilter as matchesOfflineFilter,
  NormalizedRecordCache,
} from "../src/offline/cache.ts";
import { MemoryStorage } from "../src/offline/idb_opfs_adapter.ts";
import { OfflineZdbClient } from "../src/offline/sync.ts";
import {
  ABSENT,
  AggOp,
  ChangeOp,
  ErrorCode,
  FilterOp,
  FulltextMatchMode,
  GeoCurve,
  GeoQueryKind,
  IndexKind,
  IndexState,
  SortDirection,
  ValueTag,
  VectorMetric,
  ZdbError,
  type IndexDef,
  type MutationEnvelope,
  type PageCursor,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
} from "../src/types.ts";
import {
  ByteWriter,
  decodeAdminIndexResp,
  decodeFrame,
  decodeQueryResp,
  encodeAdminIndexReq,
  encodeQueryReq,
  encodeSubscribeReq,
  normalizeFilterOp,
} from "../src/wire.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const SERVER_BIN = process.env.HEMEFOX_SERVER_BIN ?? path.join(REPO_ROOT, "build", "bin", "hemefox");

function base64url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function signHs256(payload: Record<string, unknown>, secret: string): string {
  const hdr = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = base64url(JSON.stringify(payload));
  const sig = base64url(crypto.createHmac("sha256", secret).update(`${hdr}.${body}`).digest());
  return `${hdr}.${body}.${sig}`;
}

async function waitReady(port: number, timeoutMs = 10000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/readyz`);
      if (r.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 60));
  }
  throw new Error(`hemefox on port ${port} did not become ready`);
}

async function adminPost(port: number, route: string, body: unknown, token?: string) {
  const res = await fetch(`http://127.0.0.1:${port}${route}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, text, json };
}

function makeDummyTransport(capture: QueryRequest[] = []): ZdbTransport {
  return {
    defaultClientId: "unit-client",
    nextMutationId: () => "m1",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      capture.push(req);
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
    },
    async executeMutate() {
      throw new Error("unused");
    },
    async executeTx() {
      throw new Error("unused");
    },
    async subscribe() {
      throw new Error("subscribe should not be called");
    },
  };
}

// ============================================================================
// Unit Tests: Wire Codec, Local Filter Parity, Builder Ergonomics & Guards
// ============================================================================

test("Mode 3 unit: FilterOp normalization, wire encoding, and Zig-identical local evaluation", () => {
  assert.equal(normalizeFilterOp("startsWith"), FilterOp.STARTS_WITH);
  assert.equal(normalizeFilterOp("starts_with"), FilterOp.STARTS_WITH);
  assert.equal(normalizeFilterOp("array-contains-any"), FilterOp.ARRAY_CONTAINS_ANY);
  assert.equal(normalizeFilterOp("array_contains_any"), FilterOp.ARRAY_CONTAINS_ANY);
  assert.equal(normalizeFilterOp("not-in"), FilterOp.NOT_IN);
  assert.equal(normalizeFilterOp("not_in"), FilterOp.NOT_IN);
  assert.equal(normalizeFilterOp("exists"), FilterOp.EXISTS);

  assert.equal(FilterOp.STARTS_WITH, 8);
  assert.equal(FilterOp.ARRAY_CONTAINS_ANY, 9);
  assert.equal(FilterOp.NOT_IN, 10);
  assert.equal(FilterOp.EXISTS, 11);

  const docWithNull = { name: "alice", status: null, tags: ["zig", "db"] };
  const docAbsent = { name: "bob", tags: ["rust"] };

  for (const evalFn of [matchesQueryFilter, matchesOfflineFilter]) {
    // EXISTS handles absent vs null identically to Zig executor.zig:103-107
    assert.equal(evalFn(docWithNull, "/u/1", { field: "status", op: FilterOp.EXISTS, value: true }), true);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "status", op: FilterOp.EXISTS, value: false }), false);
    assert.equal(evalFn(docAbsent, "/u/2", { field: "status", op: FilterOp.EXISTS, value: true }), false);
    assert.equal(evalFn(docAbsent, "/u/2", { field: "status", op: FilterOp.EXISTS, value: false }), true);
    assert.equal(evalFn(docAbsent, "/u/2", { field: "status", op: FilterOp.EXISTS, value: "yes" }), false);

    // NOT_IN: absent field evaluates to false (Zig executor.zig:109), null evaluates to true when not in list
    assert.equal(evalFn(docAbsent, "/u/2", { field: "status", op: FilterOp.NOT_IN, value: ["draft", "archived"] }), false);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "status", op: FilterOp.NOT_IN, value: ["draft", "archived"] }), true);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "status", op: FilterOp.NOT_IN, value: [null, "draft"] }), false);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "name", op: FilterOp.NOT_IN, value: ["bob", "charlie"] }), true);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "name", op: FilterOp.NOT_IN, value: ["alice", "bob"] }), false);

    // STARTS_WITH
    assert.equal(evalFn(docWithNull, "/u/1", { field: "name", op: FilterOp.STARTS_WITH, value: "ali" }), true);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "name", op: FilterOp.STARTS_WITH, value: "bob" }), false);
    assert.equal(evalFn(docAbsent, "/u/2", { field: "missing", op: FilterOp.STARTS_WITH, value: "a" }), false);

    // ARRAY_CONTAINS_ANY
    assert.equal(evalFn(docWithNull, "/u/1", { field: "tags", op: FilterOp.ARRAY_CONTAINS_ANY, value: ["go", "zig"] }), true);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "tags", op: FilterOp.ARRAY_CONTAINS_ANY, value: ["go", "rust"] }), false);
    assert.equal(evalFn(docWithNull, "/u/1", { field: "tags", op: FilterOp.ARRAY_CONTAINS_ANY, value: [] }), false);
    assert.equal(evalFn(docAbsent, "/u/2", { field: "missing", op: FilterOp.ARRAY_CONTAINS_ANY, value: ["zig"] }), false);
  }

  // SubscribeReq encodes all 4 Mode 3 filter ops cleanly
  const subFrame = encodeSubscribeReq(7, "/items", 1, undefined, {
    filters: [
      { field: "name", op: FilterOp.STARTS_WITH, value: "pre" },
      { field: "tags", op: FilterOp.ARRAY_CONTAINS_ANY, value: ["a", "b"] },
      { field: "status", op: FilterOp.NOT_IN, value: ["deleted"] },
      { field: "deletedAt", op: FilterOp.EXISTS, value: false },
    ],
  });
  const decSub = decodeFrame(subFrame);
  assert.equal(decSub.header.requestId, 7);
  assert.ok(decSub.payload.length > 20);
});

test("Modes 1, 2, 4, 5 unit: QueryReq ext_flags & QueryResp resp_ext_flags wire codecs + AdminIndexReq v3 trailer", () => {
  // Combined ext_flags: 0x01 | 0x02 | 0x04 | 0x08 | 0x10 = 0x1F
  const qFrame = encodeQueryReq(101, {
    path: "/orgs/acme",
    fulltext: { field: "body", query: "zig search" },
    vector: { field: "emb", values: [1, 0], metric: "cosine" },
    hybrid: { rrfK: 60, bm25Weight: 1.5, vectorWeight: 0.5, bm25K1: 1.2, bm25B: 0.75, matchMode: "any" },
    aggregate: {
      groupBy: ["dept"],
      aggs: [
        { alias: "cnt", op: AggOp.COUNT },
        { alias: "total", op: AggOp.SUM, field: "amount" },
      ],
      groupLimit: 10,
      groupOrderBy: [{ field: "total", direction: SortDirection.DESC }],
    },
    geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 48.8566, lng: 2.3522, radiusMeters: 1000 } },
    collectionGroup: { collectionId: "comments", scopePrefix: "/orgs/acme", minDepth: 4, maxDepth: 8 },
  });
  const decQ = decodeFrame(qFrame);
  assert.equal(decQ.header.requestId, 101);
  assert.ok(decQ.payload.length > 80);

  // Validate non-finite rejections
  assert.throws(() =>
    encodeQueryReq(102, {
      path: "/x",
      hybrid: { bm25Weight: Number.NaN },
    }),
  );
  assert.throws(() =>
    encodeQueryReq(103, {
      path: "/x",
      geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: Number.POSITIVE_INFINITY, lng: 0, radiusMeters: 10 } },
    }),
  );

  // Synthesize QueryResp payload with ALL 4 resp_ext_flags bits (0x01 | 0x02 | 0x04 | 0x08 = 0x0F)
  const w = new ByteWriter(512);
  w.writeU64Le(12n); // snapshotRevision
  w.writeU64Le(3n); // databaseEpoch
  w.writeU64Le(1n); // count
  w.writeU32Le(1); // items.len = 1
  w.writeString("p0");
  w.writeString("/docs/d1");
  w.writeU64Le(12n);
  w.writeU64Le(1n);
  w.writeU8(0); // deleted = false
  w.writeU8(ValueTag.OBJECT);
  w.writeU32Le(0);
  w.writeU8(0); // hasPc = false
  w.writeU32Le(0); // includedRefs = 0
  // resp_ext_flags = 0x0F
  w.writeU8(0x0f);
  // 0x01: distances
  w.writeU32Le(1);
  w.writeF32Le(0.125);
  // 0x02: hybrid scores (with bm25_score)
  w.writeU8(0x01); // score_flags: has_bm25_score
  w.writeU32Le(1);
  w.writeF32Le(0.875);
  w.writeF32Le(3.5);
  // 0x04: AggregateResult with 2 groups: one with absent key, one with null key!
  w.writeU32Le(2); // group_count
  w.writeU32Le(1); // alias_count
  w.writeString("cnt");
  w.writeU32Le(1); // gb_count
  w.writeString("dept");
  // Group 0: key = ABSENT (omitted from JS object!), agg = 5
  w.writeU8(ValueTag.ABSENT);
  w.writeU8(ValueTag.INT64);
  w.writeSafeInt64Le(5);
  // Group 1: key = NULL (preserved as null!), agg = 2
  w.writeU8(ValueTag.NULL);
  w.writeU8(ValueTag.INT64);
  w.writeSafeInt64Le(2);
  // 0x08: geo_distances_m
  w.writeU32Le(1);
  w.writeF32Le(420.5);

  const resp = decodeQueryResp(w.finish());
  assert.deepEqual(resp.distances, [0.125]);
  assert.equal(resp.items[0].distance, 0.125);
  assert.deepEqual(resp.scores, [0.875]);
  assert.deepEqual(resp.bm25Scores, [3.5]);
  assert.equal(resp.items[0].score, 0.875);
  assert.equal(resp.items[0].bm25Score, 3.5);
  assert.deepEqual(resp.geoDistancesM, [420.5]);
  assert.equal(resp.items[0].geoDistanceM, 420.5);
  assert.ok(resp.groups && resp.groups.length === 2);
  assert.deepEqual(resp.groups[0].key, {});
  assert.equal("dept" in resp.groups[0].key, false, "absent group key must be omitted");
  assert.equal(resp.groups[0].values.cnt, 5);
  assert.deepEqual(resp.groups[1].key, { dept: null });
  assert.equal(resp.groups[1].key.dept, null, "null group key must be preserved");
  assert.equal(resp.groups[1].values.cnt, 2);

  // AdminIndexReq v3 trailer: GEO + collectionGroup
  const geoIdxFrame = encodeAdminIndexReq(201, 0, {
    id: 0,
    name: "idx_geo",
    collectionPattern: "**/places/$id",
    kind: IndexKind.GEO,
    geoCurve: GeoCurve.HILBERT64,
    geoMinLevel: 5,
    geoMaxLevel: 18,
    collectionGroup: true,
    fields: [{ name: "loc" }],
  });
  const decGeoIdx = decodeFrame(geoIdxFrame);
  // Last 4 bytes must be v3_flags (0x06), curve (0), min_level (5), max_level (18)
  const tail = decGeoIdx.payload.subarray(decGeoIdx.payload.length - 4);
  assert.deepEqual(Array.from(tail), [0x06, 0, 5, 18]);

  // ZdbError preserves collection_group / collectionGroup on suggestedIndex
  const err = new ZdbError(
    ErrorCode.INDEX_REQUIRED,
    "index required",
    JSON.stringify({
      name: "idx_cg_comments",
      collection_pattern: "**/comments/$id",
      kind: "scalar",
      fields: [{ name: "status", direction: "asc" }],
      collection_group: true,
    }),
  );
  assert.equal(err.suggestedIndex?.collection_group, true);
  assert.equal(err.suggestedIndex?.collectionGroup, true);
});

test("Builder guards: watch() rejects hybrid/vector/aggregate/collectionGroup/geo & collectionGroup is read-only", async () => {
  const captured: QueryRequest[] = [];
  const transport = makeDummyTransport(captured);

  await assert.rejects(
    () => new ZdbBuilder(transport, "/docs").fulltext("body", "zig").hybrid().watch(() => {}),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  await assert.rejects(
    () => new ZdbBuilder(transport, "/docs").nearVector("emb", [1, 0]).watch(() => {}),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  await assert.rejects(
    () => new ZdbBuilder(transport, "/docs").aggregate({ cnt: agg.count() }).watch(() => {}),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  await assert.rejects(
    () => new ZdbBuilder(transport, "/").collectionGroup("comments").watch(() => {}),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  await assert.rejects(
    () => new ZdbBuilder(transport, "/places").nearGeo("loc", { lat: 0, lng: 0, radiusMeters: 100 }).watch(() => {}),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );

  // ZdbCollectionGroupRef is strictly read-only & immutable
  const cg = new ZdbCollectionGroupRef(transport, "comments", { scopePrefix: "/orgs/acme", minDepth: 4, maxDepth: 6 });
  assert.equal("doc" in cg, false);
  assert.equal("set" in cg, false);
  assert.equal("delete" in cg, false);
  assert.equal("watch" in cg, false);

  const cg1 = cg.where("status", "==", "open").limit(5);
  const cg2 = cg.where("status", "==", "closed").limit(10);
  await cg1.list();
  await cg2.list();
  assert.equal(captured.length, 2);
  assert.equal(captured[0].path, "/orgs/acme");
  assert.equal(captured[0].collectionGroup?.collectionId, "comments");
  assert.equal(captured[0].limit, 5);
  assert.equal(captured[1].limit, 10);
  assert.equal(captured[0].filters?.[0].value, "open");
  assert.equal(captured[1].filters?.[0].value, "closed");
});

test("Wire parity & validation: golden frames, canonical ALL_TERMS default, integer ranges, fulltext matchMode, NaN distance normalization", () => {
  const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

  // Cross-SDK golden frames (must match Kotlin & Swift byte-for-byte!)
  const hybridFrame = encodeQueryReq(42, {
    path: "/docs",
    fulltext: { field: "body", query: "zig" },
    vector: { field: "emb", values: [1.0, 0.0], metric: VectorMetric.COSINE },
    hybrid: {}, // Default matchMode MUST be ALL_TERMS (0)
    limit: 5,
  });
  assert.equal(
    toHex(hybridFrame),
    "445a0103000000002a00000065000000050000002f646f637388000000000000000005000000000000000000000004000000626f6479030000007a69670303000000656d6200000000020000000000803f00000000003c0000000000803f0000803f9a99993f0000403f0000000000000000040000",
  );
  // Last byte is ft_match_mode = 0 (ALL_TERMS)
  assert.equal(hybridFrame[hybridFrame.length - 1], FulltextMatchMode.ALL_TERMS);

  const aggFrame = encodeQueryReq(43, {
    path: "/orders",
    aggregate: {
      groupBy: ["dept"],
      aggs: [
        { alias: "cnt", op: AggOp.COUNT },
        { alias: "sum_amt", op: AggOp.SUM, field: "amount" },
      ],
      groupLimit: 10,
      groupOrderBy: [{ field: "sum_amt", direction: SortDirection.DESC }],
    },
  });
  assert.equal(
    toHex(aggFrame),
    "445a0103000000002b00000062000000070000002f6f72646572730000000000000000000000000000000000040100000004000000646570740200000003000000636e7400000700000073756d5f616d74010106000000616d6f756e74010a000000010000000700000073756d5f616d7401",
  );

  const geoFrame = encodeQueryReq(44, {
    path: "/places",
    geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 48.5, lng: 2.25, radiusMeters: 1000.0 } },
    limit: 10,
  });
  assert.equal(
    toHex(geoFrame),
    "445a0103000000002c00000041000000070000002f706c616365730800000000000000000a000000000000000000000008030000006c6f6300000000000040484000000000000002400000000000408f40",
  );

  const cgFrame = encodeQueryReq(45, {
    path: "/orgs/acme",
    collectionGroup: { collectionId: "comments", scopePrefix: "/orgs/acme", minDepth: 4, maxDepth: 6 },
  });
  assert.equal(
    toHex(cgFrame),
    "445a0103000000002d000000400000000a0000002f6f7267732f61636d6500000000000000000000000000000000001008000000636f6d6d656e7473010a0000002f6f7267732f61636d650104000600",
  );

  // Plain fulltext with matchMode 'any' without hybrid() MUST throw INVALID_ARGUMENT
  assert.throws(
    () => encodeQueryReq(50, { path: "/docs", fulltext: { field: "body", query: "zig", matchMode: "any" } }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  assert.throws(
    () =>
      encodeQueryReq(51, {
        path: "/docs",
        fulltext: { field: "body", query: "zig", matchMode: FulltextMatchMode.ANY_TERM },
      }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  // Plain fulltext with matchMode 'all' is allowed
  assert.doesNotThrow(() =>
    encodeQueryReq(52, { path: "/docs", fulltext: { field: "body", query: "zig", matchMode: "all" } }),
  );

  // Integer range validation: never silently truncate u16/u32!
  const invalidReqs: QueryRequest[] = [
    { path: "/", collectionGroup: { collectionId: "comments", maxDepth: 65536 } },
    { path: "/", collectionGroup: { collectionId: "comments", minDepth: 1 } },
    { path: "/", collectionGroup: { collectionId: "comments", maxDepth: 33 } },
    { path: "/", collectionGroup: { collectionId: "comments", minDepth: 8, maxDepth: 4 } },
    { path: "/docs", hybrid: { rrfK: 0 } },
    { path: "/docs", hybrid: { rrfK: 10001 } },
    { path: "/docs", hybrid: { rrfK: 1.5 } },
    { path: "/docs", hybrid: { candidateMultiplier: 0 } },
    { path: "/docs", hybrid: { candidateMultiplier: 17 } },
    { path: "/docs", hybrid: { bm25K: 1001 } },
    { path: "/docs", hybrid: { vectorK: -1 } },
    { path: "/orders", aggregate: { aggs: [{ alias: "cnt", op: AggOp.COUNT }], groupLimit: 0 } },
    { path: "/orders", aggregate: { aggs: [{ alias: "cnt", op: AggOp.COUNT }], groupLimit: 0x100000000 } },
  ];
  for (const badReq of invalidReqs) {
    assert.throws(
      () => encodeQueryReq(60, badReq),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
      `Expected INVALID_ARGUMENT for ${JSON.stringify(badReq)}`,
    );
  }

  // Missing vector distance (NaN) normalization: keep array alignment, omit per-record doc.distance on NaN
  const w = new ByteWriter(256);
  w.writeU64Le(10n);
  w.writeU64Le(1n);
  w.writeU64Le(2n);
  w.writeU32Le(2); // 2 items
  for (const id of ["d1", "d2"]) {
    w.writeString("p0");
    w.writeString(`/docs/${id}`);
    w.writeU64Le(10n);
    w.writeU64Le(1n);
    w.writeU8(0);
    w.writeU8(ValueTag.OBJECT);
    w.writeU32Le(0);
  }
  w.writeU8(0); // no pageCursor
  w.writeU32Le(0); // no refs
  w.writeU8(0x01); // distances only
  w.writeU32Le(2);
  w.writeF32Le(0.25);
  w.writeF32Le(Number.NaN); // lexical-only hybrid hit
  const resp = decodeQueryResp(w.finish());
  assert.equal(resp.distances?.length, 2);
  assert.equal(resp.distances![0], 0.25);
  assert.equal(Number.isNaN(resp.distances![1]), true);
  assert.equal(resp.items[0].distance, 0.25);
  assert.equal(resp.items[1].distance, undefined, "NaN lexical-only hit must not set doc.distance");
});

test("Offline evaluation: real Mode 4 Geo & Mode 5 CollectionGroup, and explicit rejection of hybrid/vector/aggregate", async () => {
  const cachedPlaces: RecordEnvelope[] = [
    {
      partitionId: "p0",
      path: "/orgs/acme/places/origin",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { name: "Origin", loc: { lat: 0, lng: 0 } },
    },
    {
      partitionId: "p0",
      path: "/orgs/acme/places/one_deg_east",
      revision: 2n,
      generation: 1n,
      deleted: false,
      payload: { name: "Far", loc: { lat: 0, lon: 1 } },
    },
    {
      partitionId: "p0",
      path: "/orgs/acme/places/fiji",
      revision: 3n,
      generation: 1n,
      deleted: false,
      payload: { name: "Fiji", loc: { type: "Point", coordinates: [178.065, -17.7134] } },
    },
    {
      partitionId: "p0",
      path: "/orgs/acme/places/samoa",
      revision: 4n,
      generation: 1n,
      deleted: false,
      payload: { name: "Samoa", loc: { lat: -13.759, lng: -172.1046 } },
    },
  ];

  // Astra check #1: 10m geo radius at (0, 0) vs (0, 1) returns ONLY 1 record with geoDistancesM
  const geoNearRes = evalQueryRecords(cachedPlaces, {
    path: "/orgs/acme/places",
    geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 0, lng: 0, radiusMeters: 10 } },
  });
  assert.deepEqual(
    geoNearRes.items.map((r) => r.path),
    ["/orgs/acme/places/origin"],
  );
  assert.ok(geoNearRes.geoDistancesM && geoNearRes.geoDistancesM.length === 1);
  assert.ok(geoNearRes.geoDistancesM[0] < 1e-6);
  assert.equal(geoNearRes.items[0].geoDistanceM, geoNearRes.geoDistancesM[0]);

  // Anti-meridian withinBox (minLng=170 > maxLng=-170) matches GeoJSON Point Fiji + Samoa
  const wrapBoxRes = evalQueryRecords(cachedPlaces, {
    path: "/orgs/acme/places",
    geo: { field: "loc", kind: GeoQueryKind.WITHIN_BOX, box: { minLat: -20, minLng: 170, maxLat: 20, maxLng: -170 } },
  });
  assert.deepEqual(
    wrapBoxRes.items.map((r) => r.path),
    ["/orgs/acme/places/fiji", "/orgs/acme/places/samoa"],
  );

  // Astra check #2: `comments` collectionGroup over cached `places` returns empty!
  const emptyCgRes = evalQueryRecords(cachedPlaces, {
    path: "/",
    collectionGroup: { collectionId: "comments" },
  });
  assert.equal(emptyCgRes.items.length, 0);

  // CollectionGroup matches across parents, enforces even-segment record boundaries, scopePrefix & depth
  const mixedRecords: RecordEnvelope[] = [
    ...cachedPlaces,
    { partitionId: "acme", path: "/orgs/acme/posts/p1/comments/c1", revision: 5n, generation: 1n, deleted: false, payload: { body: "a" } },
    { partitionId: "beta", path: "/orgs/beta/posts/p2/comments/c2", revision: 6n, generation: 1n, deleted: false, payload: { body: "b" } },
    { partitionId: "acme", path: "/comments/root_c1", revision: 7n, generation: 1n, deleted: false, payload: { body: "r" } },
    // Odd-segment non-record path should NOT match collectionGroup!
    { partitionId: "acme", path: "/orgs/acme/comments/odd_doc/extra", revision: 8n, generation: 1n, deleted: false, payload: { body: "bad" } },
  ];
  const allComments = evalQueryRecords(mixedRecords, {
    path: "/",
    collectionGroup: { collectionId: "comments" },
  });
  assert.deepEqual(
    allComments.items.map((r) => r.path),
    ["/comments/root_c1", "/orgs/acme/posts/p1/comments/c1", "/orgs/beta/posts/p2/comments/c2"],
  );
  const scopedComments = evalQueryRecords(mixedRecords, {
    path: "/orgs/acme",
    collectionGroup: { collectionId: "comments", scopePrefix: "/orgs/acme", minDepth: 6, maxDepth: 6 },
  });
  assert.deepEqual(
    scopedComments.items.map((r) => r.path),
    ["/orgs/acme/posts/p1/comments/c1"],
  );

  // Astra check #3: offline hybrid/vector/aggregate throws ZdbError(INVALID_ARGUMENT) cleanly!
  const offlineClient = new OfflineZdbClient({ storage: new MemoryStorage(), online: false });
  await offlineClient.init();
  try {
    await offlineClient.getCache().putRecords(cachedPlaces);
    offlineClient.getMirror().reconcile([]);

    await assert.rejects(
      () =>
        offlineClient.executeQuery({
          path: "/orgs/acme/places",
          fulltext: { field: "name", query: "origin" },
          hybrid: { bm25Only: true },
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(
      () =>
        offlineClient.executeQuery({
          path: "/orgs/acme/places",
          vector: { field: "emb", values: [1, 0] },
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(
      () =>
        offlineClient.executeQuery({
          path: "/orgs/acme/places",
          aggregate: { aggs: [{ alias: "cnt", op: AggOp.COUNT }] },
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
    );

    // Offline client executes Geo & CollectionGroup cleanly!
    const offGeo = await offlineClient.executeQuery({
      path: "/orgs/acme/places",
      geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 0, lng: 0, radiusMeters: 10 } },
    });
    assert.deepEqual(
      offGeo.items.map((r) => r.path),
      ["/orgs/acme/places/origin"],
    );
    assert.ok(offGeo.geoDistancesM && offGeo.geoDistancesM.length === 1);
  } finally {
    await offlineClient.close();
  }
});

// ============================================================================
// Live E2E Tests against real hemefox (All 5 Query Modes + Wire + HTTP + RLS)
// ============================================================================

test(
  "E2E Live Server (Prod + JWT + RLS): All 5 Query Modes across Wire & HTTP",
  { skip: !fs.existsSync(SERVER_BIN) },
  async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-qmodes-e2e-"));
    const port = 20100 + Math.floor(Math.random() * 800);
    const jwtSecret = "zdb-query-modes-e2e-hs256-secret-32b!";
    const secretFile = path.join(tmpDir, "jwt.sec");
    fs.writeFileSync(secretFile, jwtSecret, { mode: 0o600 });

    const srv = spawn(
      SERVER_BIN,
      [
        `--data-dir=${path.join(tmpDir, "data")}`,
        `--listen=127.0.0.1:${port}`,
        `--jwt-hs256-secret-file=${secretFile}`,
        "--jwt-issuer=zdb-qm",
        "--jwt-audience=zdb",
      ],
      { stdio: "ignore" },
    );

    try {
      await waitReady(port);
      const now = Math.floor(Date.now() / 1000);
      const adminJwt = signHs256(
        { sub: "admin", role: "admin", roles: ["admin"], iss: "zdb-qm", aud: "zdb", iat: now, exp: now + 3600 },
        jwtSecret,
      );
      const aliceJwt = signHs256(
        { sub: "alice", role: "member", iss: "zdb-qm", aud: "zdb", iat: now, exp: now + 3600 },
        jwtSecret,
      );
      const bobJwt = signHs256(
        { sub: "bob", role: "member", iss: "zdb-qm", aud: "zdb", iat: now, exp: now + 3600 },
        jwtSecret,
      );

      // Register RLS policies
      for (const pattern of [
        "/orgs/$orgId/articles/$id",
        "/orgs/$orgId/orders/$id",
        "/orgs/$orgId/places/$id",
        "/orgs/$orgId/posts/$postId/comments/$id",
        "/orgs/$orgId/posts/$postId/threads/$threadId/comments/$id",
      ]) {
        const r = await adminPost(
          port,
          "/admin/rls",
          {
            pattern,
            can_get: 'record.owner == auth.uid || auth.uid == "admin"',
            can_list: 'record.owner == auth.uid || auth.uid == "admin"',
            can_create: 'newRecord.owner == auth.uid || auth.uid == "admin"',
            can_update: 'record.owner == auth.uid || auth.uid == "admin"',
            can_delete: 'record.owner == auth.uid || auth.uid == "admin"',
          },
          adminJwt,
        );
        assert.equal(r.status, 200, `RLS setup failed for ${pattern}: ${r.text}`);
      }

      const admin = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "qm-admin", autoReconnect: false });
      const alice = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "qm-alice", autoReconnect: false });
      const bob = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "qm-bob", autoReconnect: false });
      await Promise.all([admin.connect(), alice.connect(), bob.connect()]);
      await Promise.all([admin.authenticate(adminJwt), alice.authenticate(aliceJwt), bob.authenticate(bobJwt)]);

      try {
        // ------------------------------------------------------------------
        // MODE 1 (Hybrid RRF + BM25) & MODE 3 (DX Filter Operators)
        // ------------------------------------------------------------------
        await admin.ensureIndex({
          name: "idx_articles_ft",
          collectionPattern: "/orgs/$orgId/articles/$id",
          kind: IndexKind.FULLTEXT,
          fields: [{ name: "body" }],
        });
        await admin.ensureIndex({
          name: "idx_articles_vec",
          collectionPattern: "/orgs/$orgId/articles/$id",
          kind: IndexKind.VECTOR,
          dimensions: 4,
          metric: VectorMetric.COSINE,
          fields: [{ name: "emb" }],
        });
        await admin.ensureIndex({
          name: "idx_articles_slug",
          collectionPattern: "/orgs/$orgId/articles/$id",
          kind: IndexKind.SCALAR,
          fields: [{ name: "slug", direction: "asc" }],
        });
        await admin.ensureIndex({
          name: "idx_articles_tags",
          collectionPattern: "/orgs/$orgId/articles/$id",
          kind: IndexKind.ARRAY_CONTAINS,
          fields: [{ name: "tags" }],
        });
        await admin.ensureIndex({
          name: "idx_articles_status",
          collectionPattern: "/orgs/$orgId/articles/$id",
          kind: IndexKind.SCALAR,
          fields: [{ name: "status", direction: "asc" }],
        });

        await alice.doc("/orgs/acme/articles/a1").set({
          owner: "alice",
          slug: "zig-hybrid-search",
          status: "published",
          tags: ["zig", "search"],
          note: null,
          body: "zig database hybrid bm25 vector search engine",
          emb: [1, 0, 0, 0],
        });
        await alice.doc("/orgs/acme/articles/a2").set({
          owner: "alice",
          slug: "zig-storage-lsm",
          status: "draft",
          tags: ["zig", "storage"],
          body: "zig lsm tree wal storage durability",
          emb: [0.8, 0.6, 0, 0],
        });
        await alice.doc("/orgs/acme/articles/a3").set({
          owner: "alice",
          slug: "rust-cooking",
          status: "archived",
          tags: ["cooking", "recipes"],
          note: "keep",
          body: "italian pasta cooking recipes",
          emb: [0, 0, 0, 1],
        });
        await bob.doc("/orgs/acme/articles/b1").set({
          owner: "bob",
          slug: "zig-secret-bob",
          status: "published",
          tags: ["zig", "secret"],
          body: "zig database hybrid bm25 vector search secret bob",
          emb: [1, 0, 0, 0],
        });

        // Mode 1A: Hybrid RRF (BM25 + HNSW) with RLS isolation
        const hybEnv = await alice
          .collection<{ owner: string; slug: string }>("/orgs/acme/articles")
          .fulltext("body", "zig hybrid search")
          .nearVector("emb", [1, 0, 0, 0], { metric: "cosine" })
          .hybrid({ rrfK: 60, bm25Weight: 1.0, vectorWeight: 1.0, matchMode: "any" })
          .limit(5)
          .list();

        assert.ok(hybEnv.data.length >= 2);
        assert.equal(hybEnv.data[0].path, "/orgs/acme/articles/a1");
        assert.ok(hybEnv.data.every((r) => r.payload.owner === "alice"), "RLS must hide Bob's matching article");
        assert.ok(hybEnv.scores && hybEnv.scores.length === hybEnv.data.length);
        assert.ok(hybEnv.scores[0] > hybEnv.scores[1]);
        assert.equal(hybEnv.data[0].score, hybEnv.scores[0]);
        assert.ok(hybEnv.distances && hybEnv.distances.length === hybEnv.data.length);
        assert.equal(hybEnv.data[0].distance, hybEnv.distances[0]);
        assert.equal(
          hybEnv.bm25Scores,
          undefined,
          "RLS residual must redact raw bm25Scores to prevent corpus IDF oracle",
        );

        // Mode 1B: Pure BM25 (bm25Only: true) without vector leg
        const bm25Env = await alice
          .collection<{ slug: string }>("/orgs/acme/articles")
          .fulltext("body", "zig lsm storage")
          .hybrid({ bm25Only: true, matchMode: "any" })
          .limit(5)
          .list();
        assert.ok(bm25Env.data.length >= 1);
        assert.equal(bm25Env.data[0].path, "/orgs/acme/articles/a2");
        assert.ok(bm25Env.scores && bm25Env.scores[0] > 0);

        // Mode 1C: HTTP POST /admin/query hybrid parity
        const httpHyb = await adminPost(
          port,
          "/admin/query",
          {
            collection: "/orgs/acme/articles",
            fulltext: { field: "body", text: "zig hybrid search", match_mode: "any" },
            vector: { field: "emb", values: [1, 0, 0, 0], metric: "cosine" },
            hybrid: { rrf_k: 60, bm25_weight: 1.0, vector_weight: 1.0 },
            limit: 3,
          },
          aliceJwt,
        );
        assert.equal(httpHyb.status, 200, httpHyb.text);
        assert.equal(httpHyb.json.items[0].path, "/orgs/acme/articles/a1");
        assert.ok(typeof httpHyb.json.items[0].score === "number" && httpHyb.json.items[0].score > 0);

        // Mode 3: DX Filter Operators (startsWith, array-contains-any, not-in, exists) + RLS + Live Watch
        const sw = await alice
          .collection<{ slug: string }>("/orgs/acme/articles")
          .where("slug", "startsWith", "zig-")
          .orderBy("slug", "asc")
          .list();
        assert.deepEqual(
          sw.data.map((r) => r.path),
          ["/orgs/acme/articles/a1", "/orgs/acme/articles/a2"],
        );

        const aca = await alice
          .collection("/orgs/acme/articles")
          .where("tags", "array-contains-any", ["storage", "recipes"])
          .list();
        assert.deepEqual(
          aca.data.map((r) => r.path).sort(),
          ["/orgs/acme/articles/a2", "/orgs/acme/articles/a3"],
        );

        const notIn = await alice
          .collection("/orgs/acme/articles")
          .where("status", "not-in", ["archived", "draft"])
          .list();
        assert.deepEqual(
          notIn.data.map((r) => r.path),
          ["/orgs/acme/articles/a1"],
        );

        // exists: true matches note: null (a1) AND note: "keep" (a3), excludes absent (a2)
        await admin.ensureIndex({
          name: "idx_articles_note",
          collectionPattern: "/orgs/$orgId/articles/$id",
          kind: IndexKind.SCALAR,
          fields: [{ name: "note", direction: "asc" }],
        });
        const exTrue = await alice.collection("/orgs/acme/articles").where("note", "exists", true).list();
        assert.deepEqual(
          exTrue.data.map((r) => r.path).sort(),
          ["/orgs/acme/articles/a1", "/orgs/acme/articles/a3"],
        );
        const exFalse = await alice
          .collection("/orgs/acme/articles")
          .where("slug", "startsWith", "zig-")
          .where("note", "exists", false)
          .list();
        assert.deepEqual(
          exFalse.data.map((r) => r.path),
          ["/orgs/acme/articles/a2"],
        );

        // Mode 3 Live Watch with startsWith!
        const watchSnapshots: string[][] = [];
        const unsubWatch = await alice
          .collection<{ slug: string }>("/orgs/acme/articles")
          .where("slug", "startsWith", "zig-")
          .watch((ev) => {
            if (ev.snapshot) watchSnapshots.push(ev.snapshot.map((r) => r.path).sort());
          });
        await alice.doc("/orgs/acme/articles/a4").set({
          owner: "alice",
          slug: "zig-realtime-dx",
          status: "published",
          tags: ["zig"],
          body: "realtime",
          emb: [0, 1, 0, 0],
        });
        await alice.doc("/orgs/acme/articles/a5").set({
          owner: "alice",
          slug: "go-ignored",
          status: "published",
          tags: ["go"],
          body: "ignored",
          emb: [0, 1, 0, 0],
        });
        for (let i = 0; i < 30; i++) {
          if (watchSnapshots.some((s) => s.includes("/orgs/acme/articles/a4"))) break;
          await new Promise((r) => setTimeout(r, 20));
        }
        await unsubWatch();
        const latestWatch = watchSnapshots[watchSnapshots.length - 1];
        assert.ok(latestWatch.includes("/orgs/acme/articles/a4"));
        assert.equal(latestWatch.includes("/orgs/acme/articles/a5"), false);

        // Mode 3 HTTP parity
        const httpDx = await adminPost(
          port,
          "/admin/query",
          {
            collection: "/orgs/acme/articles",
            filters: [{ field: "slug", op: "startsWith", value: "zig-" }],
          },
          aliceJwt,
        );
        assert.equal(httpDx.status, 200, httpDx.text);
        assert.equal(httpDx.json.items.length, 3); // a1, a2, a4

        // ------------------------------------------------------------------
        // MODE 2 (Server-Side Aggregations + groupBy + Post-RLS)
        // ------------------------------------------------------------------
        await admin.ensureIndex({
          name: "idx_orders_dept",
          collectionPattern: "/orgs/$orgId/orders/$id",
          kind: IndexKind.SCALAR,
          fields: [{ name: "dept", direction: "asc" }],
        });
        await alice.doc("/orgs/acme/orders/o1").set({ owner: "alice", dept: "eng", amount: 100 });
        await alice.doc("/orgs/acme/orders/o2").set({ owner: "alice", dept: "eng", amount: 200 });
        await alice.doc("/orgs/acme/orders/o3").set({ owner: "alice", dept: "sales", amount: 50 });
        await alice.doc("/orgs/acme/orders/o4").set({ owner: "alice", dept: null, amount: 25 });
        await alice.doc("/orgs/acme/orders/o5").set({ owner: "alice", amount: 10 }); // dept absent!
        // Bob's hidden high-value orders MUST NOT leak into Alice's aggregates!
        await bob.doc("/orgs/acme/orders/b1").set({ owner: "bob", dept: "eng", amount: 999999 });
        await bob.doc("/orgs/acme/orders/b2").set({ owner: "bob", dept: "exec_secret", amount: 888888 });

        // Global aggregation (ungrouped)
        const globalAgg = await alice
          .collection("/orgs/acme/orders")
          .aggregate({
            cnt: agg.count(),
            total: agg.sum("amount"),
            avgAmt: agg.avg("amount"),
            minAmt: agg.min("amount"),
            maxAmt: agg.max("amount"),
          })
          .list();
        assert.ok(globalAgg.groups && globalAgg.groups.length === 1);
        assert.deepEqual(globalAgg.groups[0].key, {});
        assert.equal(globalAgg.groups[0].values.cnt, 5);
        assert.equal(globalAgg.groups[0].values.total, 385);
        assert.equal(globalAgg.groups[0].values.avgAmt, 77);
        assert.equal(globalAgg.groups[0].values.minAmt, 10);
        assert.equal(globalAgg.groups[0].values.maxAmt, 200);

        // Grouped aggregation with streaming index (where dept exists -> includes null, excludes absent) + groupOrderBy + groupLimit + RLS
        const groupedAgg = await alice
          .collection("/orgs/acme/orders")
          .where("dept", "exists", true)
          .groupBy("dept")
          .aggregate({
            cnt: agg.count(),
            total: agg.sum("amount"),
          })
          .groupOrderBy("total", "desc")
          .list();
        assert.ok(groupedAgg.groups && groupedAgg.groups.length === 3);
        assert.deepEqual(groupedAgg.groups[0], { key: { dept: "eng" }, values: { cnt: 2, total: 300 } });
        assert.deepEqual(groupedAgg.groups[1], { key: { dept: "sales" }, values: { cnt: 1, total: 50 } });
        assert.deepEqual(groupedAgg.groups[2], { key: { dept: null }, values: { cnt: 1, total: 25 } });
        assert.equal(
          groupedAgg.groups.some((g) => g.key.dept === "exec_secret"),
          false,
          "RLS must never reveal Bob's secret group",
        );

        const top2Agg = await alice
          .collection("/orgs/acme/orders")
          .where("dept", "exists", true)
          .groupBy("dept")
          .aggregate({ total: agg.sum("amount") })
          .groupOrderBy("total", "desc")
          .groupLimit(2)
          .list();
        assert.equal(top2Agg.groups?.length, 2);

        // Mode 2 HTTP parity
        const httpAgg = await adminPost(
          port,
          "/admin/query",
          {
            collection: "/orgs/acme/orders",
            filters: [{ field: "dept", op: "exists", value: true }],
            group_by: ["dept"],
            aggregations: [
              { alias: "cnt", op: "count" },
              { alias: "total", op: "sum", field: "amount" },
            ],
            group_order_by: [{ field: "total", direction: "desc" }],
            group_limit: 2,
          },
          aliceJwt,
        );
        assert.equal(httpAgg.status, 200, httpAgg.text);
        assert.equal(httpAgg.json.groups.length, 2);
        assert.equal(httpAgg.json.groups[0].key.dept, "eng");
        assert.equal(httpAgg.json.groups[0].values.total, 300);

        // ------------------------------------------------------------------
        // MODE 4 (Geo / Spatial: INDEX_REQUIRED -> ensureIndex -> nearGeo + withinBox + RLS)
        // ------------------------------------------------------------------
        await alice.doc("/orgs/acme/places/louvre").set({ owner: "alice", name: "Louvre", loc: { lat: 48.8606, lng: 2.3376 } });
        await alice.doc("/orgs/acme/places/notre_dame").set({ owner: "alice", name: "Notre Dame", loc: { lat: 48.853, lng: 2.3499 } });
        await alice.doc("/orgs/acme/places/london").set({ owner: "alice", name: "London", loc: { lat: 51.5074, lng: -0.1278 } });
        await bob.doc("/orgs/acme/places/bob_paris").set({ owner: "bob", name: "Bob Secret", loc: { lat: 48.8566, lng: 2.3522 } });

        // Prod mode requires Geo index first!
        let geoSuggested: any = null;
        try {
          await alice
            .collection("/orgs/acme/places")
            .nearGeo("loc", { lat: 48.8566, lng: 2.3522, radiusMeters: 5000 })
            .limit(10)
            .list();
          assert.fail("Expected INDEX_REQUIRED before Geo index exists");
        } catch (err) {
          assert.ok(err instanceof ZdbError);
          assert.equal(err.code, ErrorCode.INDEX_REQUIRED);
          assert.ok(err.suggestedIndex);
          assert.equal(err.suggestedIndex.kind, "geo");
          geoSuggested = err.suggestedIndex;
        }

        // Create Geo index directly from err.suggestedIndex via binary WS ensureIndex (v3 trailer!)
        await admin.ensureIndex(geoSuggested);

        const nearParis = await alice
          .collection<{ owner: string; name: string }>("/orgs/acme/places")
          .nearGeo("loc", { lat: 48.8566, lng: 2.3522, radiusMeters: 5000 })
          .limit(10)
          .list();
        assert.deepEqual(
          nearParis.data.map((r) => r.path),
          ["/orgs/acme/places/notre_dame", "/orgs/acme/places/louvre"],
        );
        assert.ok(nearParis.geoDistancesM && nearParis.geoDistancesM.length === 2);
        assert.ok(nearParis.geoDistancesM[0] < nearParis.geoDistancesM[1]);
        assert.equal(nearParis.data[0].geoDistanceM, nearParis.geoDistancesM[0]);
        assert.ok(nearParis.geoDistancesM[0] < 1000);

        const boxParis = await alice
          .collection<{ name: string }>("/orgs/acme/places")
          .withinBox("loc", { minLat: 48.8, minLng: 2.2, maxLat: 48.9, maxLng: 2.5 })
          .limit(10)
          .list();
        assert.deepEqual(
          boxParis.data.map((r) => r.path).sort(),
          ["/orgs/acme/places/louvre", "/orgs/acme/places/notre_dame"],
        );

        // Mode 4 HTTP parity
        const httpGeo = await adminPost(
          port,
          "/admin/query",
          {
            collection: "/orgs/acme/places",
            geo: { field: "loc", near: { lat: 48.8566, lng: 2.3522, radius_meters: 5000 } },
            limit: 10,
          },
          aliceJwt,
        );
        assert.equal(httpGeo.status, 200, httpGeo.text);
        assert.equal(httpGeo.json.items.length, 2);
        assert.ok(typeof httpGeo.json.items[0].distance_m === "number");

        // ------------------------------------------------------------------
        // MODE 5 (Collection Group: INDEX_REQUIRED -> ensureIndex -> scopePrefix + depth + pagination + RLS)
        // ------------------------------------------------------------------
        await alice.doc("/orgs/o1/posts/p1/comments/c1").set({ owner: "alice", status: "open", score: 10 });
        await alice.doc("/orgs/o1/posts/p2/comments/c2").set({ owner: "alice", status: "open", score: 20 });
        await alice.doc("/orgs/o2/posts/p3/comments/c3").set({ owner: "alice", status: "open", score: 30 });
        await alice.doc("/orgs/o1/posts/p1/threads/t1/comments/c4").set({ owner: "alice", status: "open", score: 40 });
        await bob.doc("/orgs/o1/posts/p1/comments/c_bob").set({ owner: "bob", status: "open", score: 99 });

        // Prod mode requires collection_group index!
        let cgSuggested: any = null;
        try {
          await alice
            .collectionGroup("comments")
            .where("status", "==", "open")
            .orderBy("score", "asc")
            .list();
          assert.fail("Expected INDEX_REQUIRED before collectionGroup index exists");
        } catch (err) {
          assert.ok(err instanceof ZdbError);
          assert.equal(err.code, ErrorCode.INDEX_REQUIRED);
          assert.ok(err.suggestedIndex);
          assert.equal(err.suggestedIndex.collection_group, true);
          assert.equal(err.suggestedIndex.collectionGroup, true);
          cgSuggested = err.suggestedIndex;
        }

        // Create collectionGroup index directly from err.suggestedIndex via binary WS ensureIndex!
        await admin.ensureIndex(cgSuggested);

        // Cross-org / cross-partition paginated collectionGroup query + RLS
        const cgPage1 = await alice
          .collectionGroup<{ owner: string; status: string; score: number }>("comments")
          .where("status", "==", "open")
          .orderBy("score", "asc")
          .limit(2)
          .list();
        assert.equal(cgPage1.data.length, 2);
        assert.deepEqual(
          cgPage1.data.map((r) => r.payload.score),
          [10, 20],
        );
        assert.ok(cgPage1.nextPageCursor, "Expected pagination cursor on page 1");

        const cgPage2 = await alice
          .collectionGroup<{ owner: string; status: string; score: number }>("comments")
          .where("status", "==", "open")
          .orderBy("score", "asc")
          .limit(2)
          .cursor(cgPage1.nextPageCursor!)
          .list();
        assert.equal(cgPage2.data.length, 2);
        assert.deepEqual(
          cgPage2.data.map((r) => r.payload.score),
          [30, 40],
        );
        assert.ok(cgPage2.data.every((r) => r.payload.owner === "alice"), "Bob's comment must stay hidden");

        // scopePrefix + maxDepth filtering
        const cgScoped = await alice
          .collectionGroup<{ score: number }>("comments", { scopePrefix: "/orgs/o1", maxDepth: 6 })
          .where("status", "==", "open")
          .orderBy("score", "asc")
          .list();
        assert.deepEqual(
          cgScoped.data.map((r) => r.path),
          ["/orgs/o1/posts/p1/comments/c1", "/orgs/o1/posts/p2/comments/c2"],
        );

        // CollectionGroup + Aggregate: sparse (status, score) index cannot satisfy COUNT(*) without proving `score` exists -> suggests (status) index!
        await admin.ensureIndex({
          name: "idx_cg_comments_status",
          collectionPattern: "**/comments/$docId",
          kind: IndexKind.SCALAR,
          fields: [{ name: "status", direction: "asc" }],
          collectionGroup: true,
        });
        const cgAgg = await alice
          .collectionGroup("comments")
          .where("status", "==", "open")
          .aggregate({ cnt: agg.count(), totalScore: agg.sum("score") })
          .list();
        assert.ok(cgAgg.groups && cgAgg.groups.length === 1);
        assert.equal(cgAgg.groups[0].values.cnt, 4);
        assert.equal(cgAgg.groups[0].values.totalScore, 100);

        // Mode 5 HTTP parity
        const httpCg = await adminPost(
          port,
          "/admin/query",
          {
            collection_group: { collection_id: "comments", scope_prefix: "/orgs/o1", max_depth: 6 },
            filters: [{ field: "status", op: "==", value: "open" }],
            order_by: [{ field: "score", direction: "asc" }],
          },
          aliceJwt,
        );
        assert.equal(httpCg.status, 200, httpCg.text);
        assert.equal(httpCg.json.items.length, 2);
      } finally {
        await Promise.all([admin.close(), alice.close(), bob.close()]);
      }
    } finally {
      srv.kill("SIGTERM");
      await new Promise((r) => srv.once("exit", r));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);

test(
  "E2E Live Server (Dev Mode): Hybrid exposes bm25Scores + zero-config Geo & Aggregate",
  { skip: !fs.existsSync(SERVER_BIN) },
  async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-qmodes-dev-"));
    const port = 20900 + Math.floor(Math.random() * 800);
    const srv = spawn(
      SERVER_BIN,
      [`--data-dir=${path.join(tmpDir, "data")}`, `--listen=127.0.0.1:${port}`, "--dev"],
      { stdio: "ignore" },
    );

    try {
      await waitReady(port);
      const client = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "qm-dev", autoReconnect: false });
      await client.connect();
      try {
        await client.doc("/docs/d1").set({ body: "zig database hybrid search", emb: [1, 0, 0], note: null });
        await client.doc("/docs/d2").set({ body: "zig storage engine", emb: [0.6, 0.8, 0] });

        const devHyb = await client
          .collection("/docs")
          .fulltext("body", "zig hybrid search")
          .nearVector("emb", [1, 0, 0], { metric: "cosine" })
          .hybrid({ rrfK: 60, matchMode: "any" })
          .limit(2)
          .list();
        assert.equal(devHyb.data.length, 2);
        assert.equal(devHyb.data[0].path, "/docs/d1");
        assert.ok(devHyb.scores && devHyb.scores[0] > devHyb.scores[1]);
        assert.ok(devHyb.bm25Scores && devHyb.bm25Scores[0] > 0);
        assert.equal(devHyb.data[0].bm25Score, devHyb.bm25Scores[0]);

        const devExFalse = await client.collection("/docs").where("note", "exists", false).list();
        assert.deepEqual(
          devExFalse.data.map((r) => r.path),
          ["/docs/d2"],
        );

        // Dev-mode grouped aggregate verifies absent ({}) vs null ({ note: null }) key distinction end-to-end
        const devAgg = await client
          .collection("/docs")
          .groupBy("note")
          .aggregate({ cnt: agg.count() })
          .list();
        assert.equal(devAgg.groups?.length, 2);
        const absentGrp = devAgg.groups!.find((g) => !("note" in g.key));
        const nullGrp = devAgg.groups!.find((g) => "note" in g.key && g.key.note === null);
        assert.ok(absentGrp && absentGrp.values.cnt === 1, "Expected absent group with omitted key");
        assert.ok(nullGrp && nullGrp.values.cnt === 1, "Expected null group with preserved null key");
      } finally {
        await client.close();
      }
    } finally {
      srv.kill("SIGTERM");
      await new Promise((r) => srv.once("exit", r));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  },
);

test("Tour 2 parity: H6 collectionGroup revision isolation, H7 mutation guards, Neon #7 count envelope, M9/M10 AdminIndex v3 + ensureIndex, M12/M13/M14/M17/L1/L3", async () => {
  // 1. H7 & Opus #6: Generic ZdbBuilder rejects every mutation in collectionGroup mode; ZdbCollectionGroupRef omits unsupported search modes
  const dummyCaptured: QueryRequest[] = [];
  const dummyTransport = makeDummyTransport(dummyCaptured);
  const cgBuilder = new ZdbBuilder(dummyTransport, "/").collectionGroup("comments");
  for (const fn of [
    () => cgBuilder.set({ a: 1 }),
    () => cgBuilder.patch({ a: 2 }),
    () => cgBuilder.update({ a: 3 }),
    () => cgBuilder.increment(1),
    () => cgBuilder.compareAndSet(1n, 1n, { a: 4 }),
    () => cgBuilder.delete(),
    () => cgBuilder.transaction("p1", { ops: [] }),
    () => cgBuilder.watch(() => {}),
  ]) {
    await assert.rejects(fn, (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT);
  }
  const cgRef = new ZdbCollectionGroupRef(dummyTransport, "comments");
  assert.equal("fulltext" in cgRef, false);
  assert.equal("nearVector" in cgRef, false);
  assert.equal("hybrid" in cgRef, false);

  // 2. L3: Geo index level validation (reject floats, out-of-range, inverted)
  for (const bad of [
    { geoMinLevel: 4.5, geoMaxLevel: 20 },
    { geoMinLevel: 0, geoMaxLevel: 20 },
    { geoMinLevel: 4, geoMaxLevel: 31 },
    { geoMinLevel: 4, geoMaxLevel: 260 },
    { geoMinLevel: 20, geoMaxLevel: 4 },
  ]) {
    assert.throws(
      () =>
        encodeAdminIndexReq(1, 0, {
          id: 0,
          name: "bad_geo",
          collectionPattern: "/places/$id",
          kind: IndexKind.GEO,
          fields: [{ name: "loc" }],
          ...bad,
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }

  // 3. M9: AdminIndexResp trailing v3 extension (ext_version == 0x01) decoding
  {
    const w = new ByteWriter(256);
    w.writeU8(1); // ok
    w.writeU32Le(3); // count = 3
    // Index 0: vector
    w.writeU32Le(10);
    w.writeString("idx_vec");
    w.writeString("/docs/$id");
    w.writeU8(IndexKind.VECTOR);
    w.writeU8(IndexState.READY);
    w.writeU32Le(1);
    w.writeString("emb");
    w.writeU8(SortDirection.ASC);
    // Index 1: geo + collectionGroup
    w.writeU32Le(11);
    w.writeString("idx_geo_cg");
    w.writeString("**/places/$id");
    w.writeU8(IndexKind.GEO);
    w.writeU8(IndexState.READY);
    w.writeU32Le(1);
    w.writeString("loc");
    w.writeU8(SortDirection.ASC);
    // Index 2: plain scalar
    w.writeU32Le(12);
    w.writeString("idx_scalar");
    w.writeString("/users/$id");
    w.writeU8(IndexKind.SCALAR);
    w.writeU8(IndexState.READY);
    w.writeU32Le(1);
    w.writeString("age");
    w.writeU8(SortDirection.DESC);
    // Trailing v3 extension
    w.writeU8(0x01);
    // i=0: vector (0x01)
    w.writeU8(0x01);
    w.writeU32Le(128);
    w.writeU8(VectorMetric.DOT);
    w.writeU16Le(24);
    w.writeU16Le(200);
    // i=1: geo + collectionGroup (0x02 | 0x04 = 0x06)
    w.writeU8(0x06);
    w.writeU8(GeoCurve.HILBERT64);
    w.writeU8(5);
    w.writeU8(18);
    // i=2: none (0x00)
    w.writeU8(0x00);

    const decoded = decodeAdminIndexResp(w.finish());
    assert.equal(decoded.length, 3);
    assert.equal(decoded[0].dimensions, 128);
    assert.equal(decoded[0].metric, VectorMetric.DOT);
    assert.equal(decoded[0].m, 24);
    assert.equal(decoded[0].efConstruction, 200);
    assert.equal(decoded[0].collectionGroup, false);
    assert.equal(decoded[1].geoCurve, GeoCurve.HILBERT64);
    assert.equal(decoded[1].geoMinLevel, 5);
    assert.equal(decoded[1].geoMaxLevel, 18);
    assert.equal(decoded[1].collectionGroup, true);
    assert.equal(decoded[2].collectionGroup, false);
  }

  // 4. M10: ensureIndex compares complete canonical definitions and never short-circuits on matching name alone
  {
    const existingList: IndexDef[] = [
      {
        id: 1,
        name: "idx_conflict",
        collectionPattern: "/docs/$id",
        kind: IndexKind.VECTOR,
        state: IndexState.READY,
        fields: [{ name: "emb", direction: SortDirection.ASC }],
        dimensions: 64,
        metric: VectorMetric.COSINE,
        m: 16,
        efConstruction: 100,
        collectionGroup: false,
      },
    ];
    const client = new ZdbClient({ url: "ws://127.0.0.1:1/v1/ws", autoReconnect: false });
    (client as unknown as { registerIndex: () => Promise<IndexDef[]> }).registerIndex = async () => {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "index already exists");
    };
    (client as unknown as { listIndexes: () => Promise<IndexDef[]> }).listIndexes = async () => existingList;

    // Same name, incompatible dimensions -> MUST rethrow conflict!
    await assert.rejects(
      () =>
        client.ensureIndex({
          name: "idx_conflict",
          collectionPattern: "/docs/$id",
          kind: IndexKind.VECTOR,
          fields: [{ name: "emb", direction: "asc" }],
          dimensions: 128,
          metric: "cosine",
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    // Same name, incompatible collectionGroup -> MUST rethrow conflict!
    await assert.rejects(
      () =>
        client.ensureIndex({
          name: "idx_conflict",
          collectionPattern: "/docs/$id",
          kind: IndexKind.VECTOR,
          fields: [{ name: "emb", direction: "asc" }],
          dimensions: 64,
          metric: "cosine",
          collectionGroup: true,
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    // Complete canonical match -> succeeds idempotently!
    const okList = await client.ensureIndex({
      name: "idx_conflict",
      collectionPattern: "/docs/$id",
      kind: IndexKind.VECTOR,
      fields: [{ name: "emb", direction: "asc" }],
      dimensions: 64,
      metric: "cosine",
      m: 16,
      efConstruction: 100,
      collectionGroup: false,
    });
    assert.equal(okList.length, 1);
  }

  // 5. M14 & L1: Exact Unicode fulltext token matching ("car" MUST NOT match "cart", empty query -> false)
  assert.equal(matchesFulltextQuery({ body: "red cart" }, { field: "body", query: "car" }), false);
  assert.equal(matchesFulltextQuery({ body: "red car" }, { field: "body", query: "car" }), true);
  assert.equal(matchesFulltextQuery({ body: "Café au lait" }, { field: "body", query: "café" }), true);
  assert.equal(matchesFulltextQuery({ body: "anything" }, { field: "body", query: "   " }), false);
  assert.equal(
    matchesFulltextQuery({ body: "alpha beta" }, { field: "body", query: "alpha gamma", matchMode: "all" }),
    false,
  );
  assert.equal(
    matchesFulltextQuery({ body: "alpha beta" }, { field: "body", query: "alpha gamma", matchMode: "any" }),
    true,
  );

  // 6. H6 + M17 + M12 + M13 + Neon #7: Offline cache revision isolation, metadata stripping, cursor pagination, countOnly, executeCountEnvelope
  {
    const storage = new MemoryStorage();
    const mutatedEnvs: MutationEnvelope[] = [];
    const onlineCountResp = 42n;
    const mockTransport: ZdbTransport = {
      defaultClientId: "t-tour2",
      nextMutationId: () => `m-${mutatedEnvs.length + 1}`,
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        if (req.countOnly) {
          return {
            snapshotRevision: 500n,
            databaseEpoch: 1n,
            count: onlineCountResp,
            items: [],
            nextPageCursor: null,
            includedRefs: [],
          };
        }
        if (req.collectionGroup) {
          return {
            snapshotRevision: 999n, // merged cross-partition max revision!
            databaseEpoch: 1n,
            count: 2n,
            items: [
              {
                partitionId: "orgsA",
                path: "/orgsA/p1/comments/c1",
                revision: 999n,
                generation: 1n,
                deleted: false,
                payload: { score: 10, body: "hello car", loc: { lat: 48.8566, lng: 2.3522 } },
                geoDistanceM: 12.5,
                score: 0.99,
                distance: 0.05,
                bm25Score: 4.2,
              },
              {
                partitionId: "orgsB",
                path: "/orgsB/p1/comments/c2",
                revision: 5n,
                generation: 1n,
                deleted: false,
                payload: { score: 20, body: "hello cart", loc: { lat: 48.8576, lng: 2.3522 } },
                geoDistanceM: 111.0,
              },
            ],
            nextPageCursor: null,
            includedRefs: [],
            geoDistancesM: [12.5, 111.0],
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
      async executeMutate(env: MutationEnvelope) {
        mutatedEnvs.push(env);
        return { revision: (env.baseRevision ?? 0n) + 1n, generation: 1n, status: ErrorCode.OK, result: ABSENT };
      },
      async executeTx() {
        throw new Error("unused");
      },
    };

    const offline = new OfflineZdbClient({ storage, transport: mockTransport, online: true });
    await offline.init();

    // H6: Apply cross-partition collectionGroup query response
    await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
    });
    assert.equal(offline.getCache().getPartitionRevision("orgsA"), 999n);
    assert.equal(offline.getCache().getPartitionRevision("orgsB"), 5n, "collectionGroup snapshotRevision MUST NOT pollute orgsB");

    // Mutate orgsB online -> baseRevision MUST be 5n, NOT 999n!
    await offline.executeMutate({
      clientId: "t-tour2",
      mutationId: "m-orgsB-1",
      op: 0,
      path: "/orgsB/p1/comments/c3",
      payload: { score: 30, body: "fast car", loc: { lat: 48.8586, lng: 2.3522 } },
    });
    assert.equal(mutatedEnvs[0].baseRevision, 5n);

    // M17: Unrelated offline query MUST NOT inherit stale geoDistanceM/score/distance/bm25Score from cache!
    await offline.simulateOffline();
    const plainList = await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
      orderBy: [{ field: "score", direction: SortDirection.ASC }],
    });
    assert.equal(plainList.items.length, 3);
    assert.equal(plainList.items[0].geoDistanceM, undefined);
    assert.equal(plainList.items[0].score, undefined);
    assert.equal(plainList.items[0].distance, undefined);
    assert.equal(plainList.items[0].bm25Score, undefined);

    // M13: Offline countOnly with limit=1 MUST return full count (3n), NOT 0n or 1n!
    const countResp = await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
      limit: 1,
      countOnly: true,
    });
    assert.equal(countResp.items.length, 0);
    assert.equal(countResp.count, 3n);

    // M12: Offline pageCursor pagination with orderBy AND with nearGeo f64 distance tuple!
    const page1 = await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
      orderBy: [{ field: "score", direction: SortDirection.ASC }],
      limit: 2,
    });
    assert.deepEqual(
      page1.items.map((r) => r.path),
      ["/orgsA/p1/comments/c1", "/orgsB/p1/comments/c2"],
    );
    assert.ok(page1.nextPageCursor !== null);
    const page2 = await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
      orderBy: [{ field: "score", direction: SortDirection.ASC }],
      limit: 2,
      pageCursor: page1.nextPageCursor!,
    });
    assert.deepEqual(
      page2.items.map((r) => r.path),
      ["/orgsB/p1/comments/c3"],
    );
    assert.equal(page2.nextPageCursor, null);

    // Geo near cursor pagination
    const geoP1 = await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
      geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 48.8566, lng: 2.3522, radiusMeters: 5000 } },
      limit: 1,
    });
    assert.equal(geoP1.items.length, 1);
    assert.equal(geoP1.items[0].path, "/orgsA/p1/comments/c1");
    assert.ok(geoP1.nextPageCursor !== null);
    const geoP2 = await offline.executeQuery({
      path: "/",
      collectionGroup: { collectionId: "comments" },
      geo: { field: "loc", kind: GeoQueryKind.NEAR, near: { lat: 48.8566, lng: 2.3522, radiusMeters: 5000 } },
      limit: 1,
      pageCursor: geoP1.nextPageCursor!,
    });
    assert.equal(geoP2.items.length, 1);
    assert.equal(geoP2.items[0].path, "/orgsB/p1/comments/c2");
    assert.ok(geoP2.nextPageCursor !== null);

    // Queue a pending offline write in /orgsB (NOT in /orgsA) to test Neon #7
    await offline.executeMutate({
      clientId: "t-tour2",
      mutationId: "m-pending-b",
      op: 0,
      path: "/orgsB/p1/comments/c4",
      payload: { score: 40, body: "pending car" },
    });
    await offline.connect();

    // Neon #7: collectionGroup scoped to /orgsA has NO pending writes -> MUST return authoritative server count (42n)
    const cgCountA = await offline.executeCountEnvelope({
      path: "/",
      collectionGroup: { collectionId: "comments", scopePrefix: "/orgsA" },
    });
    assert.equal(cgCountA.source, "server");
    assert.equal(cgCountA.data, 42n);
    assert.equal(cgCountA.pendingWrites, false);

    // Neon #7: Server-only mode (fulltext) on /orgsB with pending write MUST still preserve authoritative server count (42n)!
    const ftCountB = await offline.executeCountEnvelope({
      path: "/orgsB/p1/comments",
      fulltext: { field: "body", query: "car" },
    });
    assert.equal(ftCountB.source, "server");
    assert.equal(ftCountB.data, 42n);
    assert.equal(ftCountB.pendingWrites, true);

    // Verify direct NormalizedRecordCache.putRecord also strips metadata (M17)
    const directCache = new NormalizedRecordCache(new MemoryStorage());
    await directCache.putRecord({
      partitionId: "p1",
      path: "/p1/items/i1",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { name: "x" },
      distance: 0.1,
      score: 0.8,
      bm25Score: 2.5,
      geoDistanceM: 99.0,
    });
    const stored = directCache.getRecord("/p1/items/i1");
    assert.ok(stored);
    assert.equal(stored!.distance, undefined);
    assert.equal(stored!.score, undefined);
    assert.equal(stored!.bm25Score, undefined);
    assert.equal(stored!.geoDistanceM, undefined);
  }
});

test("Tour 3 Cross-SDK unit: online count() completeness check, Zig-identical fulltext tokenizer, and offline pageCursor guard", async () => {
  const enc = new TextEncoder();

  // --- 1. Astra M1 / Opus #5 + Tour 4 Complete-Coverage Check: TypeScript online count() ---
  {
    let serverCount = 42n;
    let serverRev = 50n;
    const transport: ZdbTransport = {
      defaultClientId: "t-tour3-count",
      nextMutationId: () => "m-t3",
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        if (req.countOnly) {
          return {
            snapshotRevision: serverRev,
            databaseEpoch: 1n,
            count: serverCount,
            items: [],
            nextPageCursor: null,
            includedRefs: [],
          };
        }
        return {
          snapshotRevision: serverRev,
          databaseEpoch: 1n,
          count: 1n,
          items: [
            {
              partitionId: "items",
              path: "/items/a",
              revision: 10n,
              generation: 1n,
              deleted: false,
              payload: { status: "active" },
            },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      },
      async executeExplain() {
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
      },
      async executeMutate() {
        throw new Error("unused");
      },
      async executeTx() {
        throw new Error("unused");
      },
    };

    const offline = new OfflineZdbClient({
      storage: new MemoryStorage(),
      transport,
    });
    await offline.init();
    // Seed 1 cached doc (/items/a) via a limited query (NOT complete coverage for filtered query)
    // + 1 pending offline write (/items/b).
    await offline.connect();
    await offline.executeQuery({ path: "/items", limit: 1 });
    await offline.simulateOffline();
    await offline.executeMutate({
      clientId: "t-tour3-count",
      mutationId: "m-pending-1",
      op: 0,
      path: "/items/b",
      payload: { status: "active" },
    });
    await offline.connect();

    const activeFilter = [{ field: "status", op: FilterOp.EQ, value: "active" }];

    // Astra M1: Server count = 42, local cache only has 1 base doc + 1 pending write
    // -> MUST preserve authoritative 42n with source: "server", complete: false, pendingWrites: true!
    const incompleteCount = await offline.executeCountEnvelope({
      path: "/items",
      filters: activeFilter,
    });
    assert.equal(incompleteCount.data, 42n);
    assert.equal(incompleteCount.source, "server");
    assert.equal(incompleteCount.complete, false);
    assert.equal(incompleteCount.pendingWrites, true);

    // Astra HIGH: Stale/uncovered cache contains doc A, server count is 1 (actually doc B),
    // pending SET B -> baseCount == serverCount (1 === 1) MUST NOT return 2n with complete: true!
    serverCount = 1n;
    const staleUncoveredCount = await offline.executeCountEnvelope({
      path: "/items",
      filters: activeFilter,
    });
    assert.equal(staleUncoveredCount.data, 1n);
    assert.equal(staleUncoveredCount.source, "server");
    assert.equal(staleUncoveredCount.complete, false);
    assert.equal(staleUncoveredCount.pendingWrites, true);

    // Complete baseline case: ordered unlimited list() + unordered count() MUST share coverage key!
    await offline.executeQuery({
      path: "/items",
      filters: activeFilter,
      orderBy: [{ field: "status", direction: SortDirection.ASC }],
    });
    const completeCount = await offline.executeCountEnvelope({
      path: "/items",
      filters: activeFilter,
    });
    assert.equal(completeCount.data, 2n);
    assert.equal(completeCount.source, "cache");
    assert.equal(completeCount.complete, true);
    assert.equal(completeCount.pendingWrites, true);

    // Projected read MUST NOT overwrite existing cached full records or mark coverage complete!
    const cache = (offline as unknown as { cache: NormalizedRecordCache }).cache;
    await cache.applyQueryResponse(
      { path: "/items", projection: ["onlyTitle"] },
      {
        snapshotRevision: 55n,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "items",
            path: "/items/a",
            revision: 55n,
            generation: 1n,
            deleted: false,
            payload: { onlyTitle: "partial" },
          },
        ],
        nextPageCursor: null,
        includedRefs: [],
      },
    );
    const cachedAfterProj = cache.getRecord("/items/a");
    assert.deepEqual(cachedAfterProj?.payload, { status: "active" });
    assert.equal(cache.checkQueryCoverage({ path: "/items" }).covered, false);

    // Unrelated watch delta in the same partition MUST NOT advance stale QueryCoverage revision!
    await cache.applyChangeEvent({
      partitionId: "items",
      revision: 60n,
      ordinal: 0,
      txId: 60n,
      mutationId: "m-unrelated-60",
      recordPath: "/items/unrelated",
      op: ChangeOp.UPDATE,
      changedFields: ["status"],
      beforeIndexedFields: ABSENT,
      afterOrDelta: { status: "archived" },
    });

    // Stale complete baseline case: server advances snapshotRevision (50n -> 60n, e.g. deleted A and inserted B, count still 1n)
    // Even after an unrelated rev-60 watch delta in the same partition, stale rev-50 baseline MUST NOT appear fresh at rev 60!
    serverRev = 60n;
    const staleRevCount = await offline.executeCountEnvelope({
      path: "/items",
      filters: activeFilter,
    });
    assert.equal(staleRevCount.data, 1n);
    assert.equal(staleRevCount.source, "server");
    assert.equal(staleRevCount.complete, false);
    assert.equal(staleRevCount.pendingWrites, true);
  }

  // --- 2. Opus #8 / Astra M6: Server-identical UTF-8 byte fulltext tokenizer ---
  {
    // "CAFÉ": ASCII 'C','A','F' fold to 'c','a','f'; non-ASCII 'É' (0xC3 0x89) stays untouched!
    const cafeUpper = tokenizeFulltext("CAFÉ");
    assert.equal(cafeUpper.length, 1);
    assert.deepEqual(cafeUpper[0], new Uint8Array([0x63, 0x61, 0x66, 0xc3, 0x89]));
    assert.equal(matchesFulltextQuery({ body: "CAFÉ" }, { field: "body", query: "cafÉ" }), true);
    assert.equal(matchesFulltextQuery({ body: "CAFÉ" }, { field: "body", query: "CAFÉ" }), true);
    assert.equal(matchesFulltextQuery({ body: "CAFÉ" }, { field: "body", query: "café" }), false);

    // Smart apostrophe U+2019 (0xE2 0x80 0x99 >= 0x80) stays 1 token; ASCII apostrophe splits into ["don", "t"]
    const smartApos = tokenizeFulltext("don\u2019t");
    assert.equal(smartApos.length, 1);
    assert.deepEqual(smartApos[0], enc.encode("don\u2019t"));
    assert.equal(matchesFulltextQuery({ body: "don\u2019t" }, { field: "body", query: "don\u2019t" }), true);
    assert.equal(matchesFulltextQuery({ body: "don\u2019t" }, { field: "body", query: "don" }), false);

    const asciiApos = tokenizeFulltext("don't");
    assert.equal(asciiApos.length, 2);
    assert.deepEqual(asciiApos[0], enc.encode("don"));
    assert.deepEqual(asciiApos[1], enc.encode("t"));
    assert.equal(matchesFulltextQuery({ body: "don't" }, { field: "body", query: "don t" }), true);

    // Exact token boundary: "car" vs "cart"
    assert.equal(matchesFulltextQuery({ body: "cart" }, { field: "body", query: "car" }), false);
    assert.equal(matchesFulltextQuery({ body: "car" }, { field: "body", query: "car" }), true);

    // 150-byte token truncated at exactly 128 UTF-8 bytes
    const long150 = "A".repeat(150);
    const longTokens = tokenizeFulltext(long150);
    assert.equal(longTokens.length, 1);
    assert.equal(longTokens[0].length, 128);
    assert.deepEqual(longTokens[0], enc.encode("a".repeat(128)));
    assert.equal(
      matchesFulltextQuery({ body: long150 }, { field: "body", query: "a".repeat(128) }),
      true,
    );
    assert.equal(
      matchesFulltextQuery({ body: long150 }, { field: "body", query: "a".repeat(140) }),
      true,
    );
  }

  // --- 3. Opus #9 / Astra M5 + Tour 4: Offline-generated pageCursor queryHash=0n & watch/refresh guards ---
  {
    let wireQueries = 0;
    let subscribeCalls = 0;
    let pushedWatchCb: WatchCallback | null = null;
    const transport: ZdbTransport = {
      defaultClientId: "t-tour3-cursor",
      nextMutationId: () => "m-c1",
      async executeQuery(req: QueryRequest): Promise<QueryResponse> {
        wireQueries++;
        return {
          snapshotRevision: 10n,
          databaseEpoch: 1n,
          count: 3n,
          items: [
            { partitionId: "notes", path: "/notes/n1", revision: 1n, generation: 1n, deleted: false, payload: { rank: 1 } },
            { partitionId: "notes", path: "/notes/n2", revision: 2n, generation: 1n, deleted: false, payload: { rank: 2 } },
            { partitionId: "notes", path: "/notes/n3", revision: 3n, generation: 1n, deleted: false, payload: { rank: 3 } },
          ],
          nextPageCursor: null,
          includedRefs: [],
        };
      },
      async executeExplain() {
        wireQueries++;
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
      },
      async executeMutate() {
        throw new Error("unused");
      },
      async executeTx() {
        throw new Error("unused");
      },
      async subscribe(_path, _kind, cb) {
        subscribeCalls++;
        pushedWatchCb = cb;
        return {
          ack: {
            subscriptionId: 1n,
            cursor: {
              databaseEpoch: 1n,
              partitionId: "notes",
              revision: 10n,
              queryHash: 0n,
              securityVersion: 1n,
              partitionCursors: [],
            },
            snapshot: [],
            deltas: [],
          },
          unsubscribe: async () => {},
        };
      },
    };

    const offline = new OfflineZdbClient({
      storage: new MemoryStorage(),
      transport,
    });
    await offline.init();
    await offline.connect();
    await offline.executeQuery({ path: "/notes" });
    await offline.simulateOffline();

    // Continuing pagination offline from a SERVER cursor with nonzero queryHash MUST emit queryHash === 0n!
    const serverIssuedCursor: PageCursor = {
      databaseEpoch: 1n,
      queryHash: 0xdeadbeefn,
      securityVersion: 1n,
      snapshotRevision: 10n,
      lastSortTuple: [1],
      lastPath: "/notes/n1",
    };
    const continuedOffline = await offline.executeQuery({
      path: "/notes",
      orderBy: [{ field: "rank", direction: SortDirection.ASC }],
      limit: 1,
      pageCursor: serverIssuedCursor,
    });
    assert.equal(continuedOffline.items.map((r) => r.path).join(","), "/notes/n2");
    assert.ok(continuedOffline.nextPageCursor !== null);
    assert.equal(continuedOffline.nextPageCursor!.queryHash, 0n);

    // Offline pagination produces queryHash === 0n cursor and works seamlessly offline
    const offPage1 = await offline.executeQuery({
      path: "/notes",
      orderBy: [{ field: "rank", direction: SortDirection.ASC }],
      limit: 1,
    });
    assert.equal(offPage1.items.map((r) => r.path).join(","), "/notes/n1");
    assert.ok(offPage1.nextPageCursor !== null);
    assert.equal(offPage1.nextPageCursor!.queryHash, 0n);

    const offPage2 = await offline.executeQuery({
      path: "/notes",
      orderBy: [{ field: "rank", direction: SortDirection.ASC }],
      limit: 1,
      pageCursor: offPage1.nextPageCursor!,
    });
    assert.equal(offPage2.items.map((r) => r.path).join(","), "/notes/n2");
    assert.ok(offPage2.nextPageCursor !== null);
    assert.equal(offPage2.nextPageCursor!.queryHash, 0n);

    // Offline watch registered with offline cursor works offline, and on reconnect MUST NOT dispatch to transport!
    const offlineCursor = offPage1.nextPageCursor!;
    const unsubOfflineWatch = await offline.watchRequest(
      { path: "/notes", orderBy: [{ field: "rank", direction: SortDirection.ASC }], limit: 1, pageCursor: offlineCursor },
      false,
      () => {},
    );

    // Reconnect: passing offline cursor to online query/envelope/count/explain/watch MUST throw INVALID_ARGUMENT without hitting transport!
    const wireBefore = wireQueries;
    const subBefore = subscribeCalls;
    await offline.connect();
    // Reattaching the offline-cursor watch MUST have skipped transport.subscribe!
    assert.equal(subscribeCalls, subBefore);
    await unsubOfflineWatch();

    const checkErr = (err: unknown): boolean =>
      err instanceof ZdbError &&
      err.code === ErrorCode.INVALID_ARGUMENT &&
      err.message.includes("offline-generated pageCursor cannot be resumed on server; restart pagination");

    await assert.rejects(
      () => offline.executeQuery({ path: "/notes", pageCursor: offlineCursor }),
      checkErr,
    );
    await assert.rejects(
      () => offline.executeQueryEnvelope({ path: "/notes", pageCursor: offlineCursor }),
      checkErr,
    );
    await assert.rejects(
      () => offline.executeCountEnvelope({ path: "/notes", pageCursor: offlineCursor }),
      checkErr,
    );
    await assert.rejects(
      () => offline.executeExplain({ path: "/notes", pageCursor: offlineCursor }),
      checkErr,
    );
    await assert.rejects(
      () => offline.watchRequest({ path: "/notes", pageCursor: offlineCursor }, false, () => {}),
      checkErr,
    );
    await assert.rejects(
      () => new ZdbBuilder(transport, "/notes").cursor(offlineCursor).watch(() => {}),
      checkErr,
    );
    assert.equal(wireQueries, wireBefore);
    assert.equal(subscribeCalls, subBefore);

    // Also verify requerySingleWatch rejects offline cursor without calling transport.executeQuery
    const validWatchUnsub = await offline.watchRequest(
      { path: "/notes", orderBy: [{ field: "rank", direction: SortDirection.ASC }], limit: 1, pageCursor: serverIssuedCursor },
      false,
      () => {},
    );
    const wireAfterValidWatch = wireQueries;
    // Mutate the watch handle's cursor to an offline cursor (queryHash = 0n) and trigger VIEW_INVALIDATE
    // to directly verify requerySingleWatch rejects before calling transport.executeQuery
    const activeWatches = (offline as unknown as { activeWatches: Map<number, { request: QueryRequest }> }).activeWatches;
    for (const h of activeWatches.values()) {
      h.request = { ...h.request, pageCursor: offlineCursor };
    }
    const fireWatch = pushedWatchCb as WatchCallback | null;
    assert.ok(fireWatch !== null);
    fireWatch({
      type: "delta",
      subscriptionId: 1n,
      deltas: [
        {
          partitionId: "notes",
          revision: 11n,
          ordinal: 0,
          txId: 11n,
          mutationId: "m-inv-11",
          op: ChangeOp.VIEW_INVALIDATE,
          recordPath: "/notes",
          changedFields: [],
          beforeIndexedFields: ABSENT,
          afterOrDelta: ABSENT,
        },
      ],
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(wireQueries, wireAfterValidWatch);
    await validWatchUnsub();
  }
});


test("Tour 6: TS projected watch emits server items, CURSOR_EXPIRED resync strips projection, and coverage is capped at 256", async () => {
  const seenProjections: Array<string[] | undefined> = [];
  let failSyncPull = false;
  const transport = {
    defaultClientId: "c-t6",
    nextMutationId: () => "m-t6",
    async executeQuery(req: QueryRequest): Promise<QueryResponse> {
      seenProjections.push(req.projection);
      const payload: Record<string, string> =
        req.projection && req.projection.length > 0
          ? { title: "ProjectedOnly" }
          : { title: "FullTitle", body: "FullBody" };
      return {
        snapshotRevision: 10n,
        databaseEpoch: 1n,
        count: 1n,
        items: [
          {
            partitionId: "notes",
            path: "/notes/n1",
            revision: 10n,
            generation: 1n,
            deleted: false,
            payload,
          },
        ],
        nextPageCursor: null,
        includedRefs: [],
      };
    },
    async executeMutate(): Promise<any> {
      throw new Error("not used");
    },
    async executeTx(): Promise<any> {
      throw new Error("not used");
    },
    async executeExplain(): Promise<any> {
      throw new Error("not used");
    },
    async pullChanges(): Promise<any> {
      if (failSyncPull) {
        throw new ZdbError(ErrorCode.CURSOR_EXPIRED, "cursor expired");
      }
      return {
        partitionId: "notes",
        lastRevision: 10n,
        lastOrdinal: 0,
        databaseEpoch: 1n,
        hasMore: false,
        events: [],
      };
    },
    async subscribe() {
      return {
        ack: {
          subscriptionId: 1n,
          snapshot: [],
          deltas: [],
          cursor: {
            partitionId: "notes",
            revision: 10n,
            databaseEpoch: 1n,
            securityVersion: 0n,
            queryHash: 0n,
            partitionCursors: [],
          },
        },
        unsubscribe: async () => {},
      };
    },
  };

  const client = new OfflineZdbClient({ storage: new MemoryStorage(), transport });
  await client.init();
  await client.connect();

  // 1. Projected watch MUST emit the server's projected record (NOT empty!)
  const watchEnvelopes: any[] = [];
  const unsub = await client.watchRequest(
    { path: "/notes", projection: ["title"] },
    false,
    (env) => watchEnvelopes.push(env),
  );
  const serverEnv = watchEnvelopes.find((e) => e.source === "server");
  assert.ok(serverEnv, "Expected initial server envelope for projected watch");
  assert.equal(Array.isArray(serverEnv.data) ? serverEnv.data.length : 0, 1);
  assert.equal(serverEnv.data[0].payload.title, "ProjectedOnly");

  // 2. Seed baseline revision then reconnect under CURSOR_EXPIRED -> resync strips projection so full record is durably cached
  await client.executeQuery({ path: "/notes" });
  seenProjections.length = 0;
  await client.simulateOffline();
  failSyncPull = true;
  const report = await client.reconnect();
  assert.equal(report.resynced, true);
  assert.ok(
    seenProjections.some((p) => p === undefined),
    "Expected CURSOR_EXPIRED resync query to strip projection for durable caching",
  );
  const cachedFull = client.getCache().getRecord("/notes/n1");
  assert.ok(cachedFull && (cachedFull.payload as any).body === "FullBody");

  await unsub();

  // 3. Coverage map is capped at 256 entries (LRU eviction)
  const cache = client.getCache();
  for (let i = 0; i < 270; i++) {
    await cache.applyQueryResponse(
      { path: `/cap_${i}` },
      {
        snapshotRevision: 1n,
        databaseEpoch: 1n,
        count: 0n,
        items: [],
        nextPageCursor: null,
        includedRefs: [],
      },
    );
  }
  assert.equal(cache.listCoveredQueries().length, 256);
  assert.equal(cache.checkQueryCoverage({ path: "/cap_0" }).covered, false);
  assert.equal(cache.checkQueryCoverage({ path: "/cap_269" }).covered, true);
});
