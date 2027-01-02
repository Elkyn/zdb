import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import * as nodeModule from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

import {
  ZdbClient,
  normalizeEnsureIndexInput,
} from "../../sdks/typescript/src/client.ts";
import {
  ZdbBuilder,
  ZdbCollectionRef,
  ZdbDocRef,
  type ZdbTransport,
} from "../../sdks/typescript/src/builder.ts";
import {
  ABSENT,
  ErrorCode,
  FilterOp,
  IndexKind,
  IndexState,
  MutationOp,
  RefStatus,
  SortDirection,
  ZdbError,
  isZdbRef,
  zdbRef,
  type ExplainReport,
  type IndexDef,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type SyncPullResp,
  type TxRequest,
  type ZdbRef,
  type ZdbValue,
} from "../../sdks/typescript/src/types.ts";
import {
  OfflineZdbClient,
  type ConflictContext,
  type OfflineTransport,
} from "../../sdks/typescript/src/offline/sync.ts";
import { MemoryPersistenceAdapter } from "../../sdks/typescript/src/offline/idb_opfs_adapter.ts";
import { ZdbReactiveStore } from "../../sdks/react/src/store.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");
const RLS_EXAMPLE_PATH = path.join(__dirname, "rls_example.json");

// ---------------------------------------------------------------------------
// Lightweight Mock Transport implementing ZdbTransport + OfflineTransport
// ---------------------------------------------------------------------------

interface PostDoc {
  title: string;
  status: "open" | "pending" | "closed";
  score: number;
  tags?: string[];
  authorRef?: ZdbRef;
  likes?: number;
}

class MockZdbTransport implements OfflineTransport {
  readonly defaultClientId = "docs-test-client";
  readonly url = "ws://127.0.0.1:7654/ws";
  private seq = 0;
  private rev = 10n;
  readonly records = new Map<string, RecordEnvelope>();
  readonly queryLog: QueryRequest[] = [];
  readonly mutationLog: MutationEnvelope[] = [];
  readonly txLog: TxRequest[] = [];
  conflictHandler?: (env: MutationEnvelope) => Error | null;

  nextMutationId(): string {
    return `${this.defaultClientId}-m${++this.seq}`;
  }

  at<T = ZdbValue>(p: string): ZdbBuilder<T> {
    return new ZdbBuilder<T>(this, p);
  }

  collection<T = Record<string, ZdbValue>>(p: string): ZdbCollectionRef<T> {
    return new ZdbCollectionRef<T>(this, p);
  }

  doc<T = Record<string, ZdbValue>>(p: string): ZdbDocRef<T> {
    return new ZdbDocRef<T>(this, p);
  }

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    this.queryLog.push(req);

    if (req.exactGet) {
      const rec = this.records.get(req.path);
      return {
        snapshotRevision: this.rev,
        databaseEpoch: 1n,
        count: rec ? 1n : 0n,
        items: rec && !rec.deleted ? [rec] : [],
        nextPageCursor: null,
        includedRefs: [],
      };
    }

    const prefix = req.path.endsWith("/") ? req.path : `${req.path}/`;
    let items = Array.from(this.records.values()).filter(
      (r) => !r.deleted && r.path.startsWith(prefix),
    );

    if (req.filters) {
      for (const f of req.filters) {
        items = items.filter((r) => {
          const obj = r.payload as Record<string, ZdbValue>;
          const val = obj?.[f.field];
          if (val === undefined || val === ABSENT) return false;
          if (f.op === FilterOp.EQ) return val === f.value;
          if (f.op === FilterOp.GE) return (val as number) >= (f.value as number);
          if (f.op === FilterOp.GT) return (val as number) > (f.value as number);
          if (f.op === FilterOp.IN && Array.isArray(f.value)) return f.value.includes(val);
          if (f.op === FilterOp.ARRAY_CONTAINS && Array.isArray(val)) return val.includes(f.value);
          return true;
        });
      }
    }

    if (req.orGroups && req.orGroups.length > 0) {
      items = items.filter((r) => {
        const obj = r.payload as Record<string, ZdbValue>;
        return req.orGroups!.some((branch) =>
          branch.every((f) => {
            const val = obj?.[f.field];
            if (f.op === FilterOp.EQ) return val === f.value;
            if (f.op === FilterOp.GE) return (val as number) >= (f.value as number);
            return false;
          }),
        );
      });
    }

    if (req.fulltext) {
      const needle = req.fulltext.query.toLowerCase();
      const field = req.fulltext.field;
      items = items.filter((r) => {
        const val = (r.payload as Record<string, ZdbValue>)?.[field];
        if (typeof val !== "string") return false;
        return needle.split(/\s+/).every((tok) => val.toLowerCase().includes(tok));
      });
    }

    if (req.orderBy && req.orderBy.length > 0) {
      items.sort((a, b) => {
        for (const ob of req.orderBy!) {
          const av = (a.payload as Record<string, ZdbValue>)?.[ob.field] as number | string;
          const bv = (b.payload as Record<string, ZdbValue>)?.[ob.field] as number | string;
          if (av === bv) continue;
          const cmp = av < bv ? -1 : 1;
          return ob.direction === SortDirection.DESC ? -cmp : cmp;
        }
        return a.path.localeCompare(b.path);
      });
    } else {
      items.sort((a, b) => a.path.localeCompare(b.path));
    }

    const totalCount = BigInt(items.length);
    if (req.countOnly) {
      return {
        snapshotRevision: this.rev,
        databaseEpoch: 1n,
        count: totalCount,
        items: [],
        nextPageCursor: null,
        includedRefs: [],
      };
    }

    if (req.pageCursor) {
      const lastIdx = items.findIndex((it) => it.path === req.pageCursor!.lastPath);
      if (lastIdx >= 0) {
        items = items.slice(lastIdx + 1);
      }
    }

    let nextPageCursor: PageCursor | null = null;
    if (req.limit !== undefined && items.length > req.limit) {
      const page = items.slice(0, req.limit);
      const last = page[page.length - 1];
      const sortTuple = (req.orderBy ?? []).map(
        (ob) => (last.payload as Record<string, ZdbValue>)?.[ob.field] ?? null,
      );
      nextPageCursor = {
        databaseEpoch: 1n,
        queryHash: 0x1234n,
        securityVersion: 1n,
        snapshotRevision: this.rev,
        lastSortTuple: sortTuple,
        lastPath: last.path,
      };
      items = page;
    }

    const includedRefs = [];
    if (req.includeRefs && req.includeRefs.length > 0) {
      for (const item of items) {
        const obj = item.payload as Record<string, ZdbValue>;
        for (const refField of req.includeRefs) {
          const refVal = obj?.[refField];
          if (isZdbRef(refVal)) {
            const target = this.records.get(refVal.path) ?? null;
            includedRefs.push({
              path: refVal.path,
              status: target ? RefStatus.OK : RefStatus.NOT_FOUND,
              record: target,
            });
          }
        }
      }
    }

    return {
      snapshotRevision: this.rev,
      databaseEpoch: 1n,
      count: BigInt(items.length),
      items,
      nextPageCursor,
      includedRefs,
    };
  }

  async executeExplain(_req: QueryRequest): Promise<ExplainReport> {
    return {
      planKind: 1,
      indexId: 1,
      indexName: "posts_status_score",
      recordsScanned: 2n,
      resultsReturned: 2n,
      rlsFiltered: 0n,
      elapsedUs: 42n,
      estimatedCost: 10n,
    };
  }

  async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    this.mutationLog.push(env);
    if (this.conflictHandler) {
      const maybeErr = this.conflictHandler(env);
      if (maybeErr) throw maybeErr;
    }

    this.rev += 1n;
    const prev = this.records.get(env.path);
    const generation = prev ? prev.generation : 1n;

    if (env.op === MutationOp.DELETE) {
      this.records.delete(env.path);
      return { revision: this.rev, generation, status: ErrorCode.OK, result: ABSENT };
    }

    if (env.op === MutationOp.INCREMENT) {
      const delta = typeof env.payload === "bigint" ? Number(env.payload) : Number(env.payload ?? 0);
      const nextVal = (typeof prev?.payload === "number" ? prev.payload : 0) + delta;
      this.records.set(env.path, {
        partitionId: "acme",
        path: env.path,
        revision: this.rev,
        generation,
        deleted: false,
        payload: nextVal,
      });
      return { revision: this.rev, generation, status: ErrorCode.OK, result: nextVal };
    }

    if (env.op === MutationOp.PATCH && prev && typeof prev.payload === "object" && prev.payload !== null) {
      const merged = {
        ...(prev.payload as Record<string, ZdbValue>),
        ...(env.payload as Record<string, ZdbValue>),
      };
      this.records.set(env.path, {
        partitionId: "acme",
        path: env.path,
        revision: this.rev,
        generation,
        deleted: false,
        payload: merged,
      });
      return { revision: this.rev, generation, status: ErrorCode.OK, result: merged };
    }

    this.records.set(env.path, {
      partitionId: "acme",
      path: env.path,
      revision: this.rev,
      generation,
      deleted: false,
      payload: env.payload ?? {},
    });
    return { revision: this.rev, generation, status: ErrorCode.OK, result: env.payload ?? {} };
  }

  async executeTx(tx: TxRequest): Promise<MutationReceipt> {
    this.txLog.push(tx);
    this.rev += 1n;
    return { revision: this.rev, generation: 1n, status: ErrorCode.OK, result: true };
  }

  async pullChanges(_partitionId: string, _afterRevision: bigint | number): Promise<SyncPullResp> {
    return {
      databaseEpoch: 1n,
      currentRevision: this.rev,
      gcFloorRevision: 0n,
      securityVersion: 1n,
      events: [],
      hasMore: false,
      lastOrdinal: 0,
    };
  }
}

// ---------------------------------------------------------------------------
// 1. Documented TypeScript SDK Patterns
// ---------------------------------------------------------------------------

test("Docs TS SDK: doc().set(), fresh collection() per query, include(), zdbRef(), pagination, count, fulltext, or, increment, tx, ensureIndex, ZdbError", async () => {
  const transport = new MockZdbTransport();

  // Seed author doc + posts via client.doc().set() with zdbRef(...)
  await transport.doc("/orgs/acme/users/u1").set({ name: "Alice", role: "admin" });
  const authorRef = zdbRef("/orgs/acme/users/u1");
  assert.equal(isZdbRef(authorRef), true);
  assert.equal(authorRef.path, "/orgs/acme/users/u1");

  await transport.doc<PostDoc>("/orgs/acme/posts/p1").set({
    title: "Document storage",
    status: "open",
    score: 95,
    tags: ["blood", "lsm"],
    authorRef,
  });
  await transport.doc<PostDoc>("/orgs/acme/posts/p2").set({
    title: "Real-Time Subscriptions",
    status: "open",
    score: 80,
    tags: ["realtime"],
    authorRef,
  });
  await transport.doc<PostDoc>("/orgs/acme/posts/p3").set({
    title: "Offline edits",
    status: "pending",
    score: 70,
    tags: ["blood", "offline"],
    authorRef,
  });

  // Fresh client.collection() per query -> page 1 with where, orderBy, include, limit, list()
  const page1 = await transport
    .collection<PostDoc>("/orgs/acme/posts")
    .where("status", "==", "open")
    .where("score", ">=", 10)
    .orderBy("score", "desc")
    .include("authorRef")
    .limit(1)
    .list();

  assert.equal(page1.source, "server");
  assert.equal(page1.data.length, 1);
  assert.equal(page1.data[0].path, "/orgs/acme/posts/p1");
  assert.ok(page1.nextPageCursor, "Expected nextPageCursor on paginated list()");
  assert.equal(page1.includedRefs?.length, 1);
  assert.equal(page1.includedRefs?.[0].status, RefStatus.OK);
  assert.equal(page1.includedRefs?.[0].path, "/orgs/acme/users/u1");

  // Page 2 using a FRESH client.collection() with identical query shape + .cursor(page1.nextPageCursor)
  const page2 = await transport
    .collection<PostDoc>("/orgs/acme/posts")
    .where("status", "==", "open")
    .where("score", ">=", 10)
    .orderBy("score", "desc")
    .include("authorRef")
    .limit(1)
    .cursor(page1.nextPageCursor!)
    .list();

  assert.equal(page2.data.length, 1);
  assert.equal(page2.data[0].path, "/orgs/acme/posts/p2");
  assert.equal(page2.nextPageCursor, undefined);

  // Verify both queries had identical filter/orderBy shapes (fresh collection per query)
  const req1 = transport.queryLog[0];
  const req2 = transport.queryLog[1];
  assert.deepEqual(req1.filters, req2.filters);
  assert.deepEqual(req1.orderBy, req2.orderBy);
  assert.equal(req1.pageCursor, undefined);
  assert.deepEqual(req2.pageCursor, page1.nextPageCursor);

  // .count() on fresh collection
  const countRes = await transport
    .collection<PostDoc>("/orgs/acme/posts")
    .where("status", "==", "open")
    .count();
  assert.equal(countRes.data, 2n);

  // .fulltext() on fresh collection
  const ftRes = await transport
    .collection<PostDoc>("/orgs/acme/posts")
    .fulltext("title", "document storage")
    .list();
  assert.equal(ftRes.data.length, 1);
  assert.equal(ftRes.data[0].path, "/orgs/acme/posts/p1");

  // .or() with branch builders on fresh collection
  const orRes = await transport
    .collection<PostDoc>("/orgs/acme/posts")
    .or(
      (b) => b.where("status", "==", "pending"),
      (b) => b.where("score", ">=", 90),
    )
    .list();
  assert.equal(orRes.data.length, 2);

  // client.at(path).increment(1)
  const incReceipt = await transport.at("/orgs/acme/posts/p1/likes").increment(1);
  assert.equal(incReceipt.status, ErrorCode.OK);
  assert.equal(incReceipt.result, 1);

  // client.at(path).transaction(partitionId, { readSet, ops })
  const txReceipt = await transport.at("/orgs/acme/posts").transaction("acme", {
    readSet: [{ path: "/orgs/acme/posts/p1", expectedRevision: 11n, expectedGeneration: 1n }],
    ops: [{ op: MutationOp.PATCH, path: "/orgs/acme/posts/p1", payload: { score: 100 } }],
  });
  assert.equal(txReceipt.status, ErrorCode.OK);
  assert.equal(transport.txLog.length, 1);
  assert.equal(transport.txLog[0].partitionId, "acme");

  // ZdbError with ErrorCode.INDEX_REQUIRED + suggestedIndex + client.ensureIndex()
  const errDetail = JSON.stringify({
    suggested_index: {
      name: "posts_status_score",
      collection_pattern: "/orgs/$orgId/posts/$postId",
      kind: "composite",
      fields: [
        { name: "status", direction: "asc" },
        { name: "score", direction: "desc" },
      ],
    },
  });
  const indexErr = new ZdbError(ErrorCode.INDEX_REQUIRED, "Index required for query", errDetail);
  assert.equal(indexErr.code, ErrorCode.INDEX_REQUIRED);
  assert.ok(indexErr.suggestedIndex, "Expected parsed suggestedIndex on ZdbError");
  assert.equal(indexErr.suggestedIndex?.name, "posts_status_score");

  const normalized = normalizeEnsureIndexInput(indexErr.suggestedIndex!);
  assert.equal(normalized.id, 0);
  assert.equal(normalized.collectionPattern, "/orgs/$orgId/posts/$postId");
  assert.equal(normalized.state, IndexState.READY);

  // Exercise ZdbClient.prototype.ensureIndex with explicit definition and err.suggestedIndex
  const client = new ZdbClient({ url: "ws://127.0.0.1:7654/ws" });
  const registered: IndexDef[] = [];
  client.registerIndex = async (def: IndexDef): Promise<IndexDef[]> => {
    const allocated: IndexDef = { ...def, id: def.id || registered.length + 1 };
    registered.push(allocated);
    return [...registered];
  };
  client.listIndexes = async (): Promise<IndexDef[]> => [...registered];

  const afterExplicit = await client.ensureIndex({
    name: "posts_status_score",
    collectionPattern: "/orgs/$orgId/posts/$postId",
    kind: IndexKind.COMPOSITE,
    fields: [
      { name: "status", direction: "asc" },
      { name: "score", direction: "desc" },
    ],
  });
  assert.equal(afterExplicit.length, 1);
  assert.equal(afterExplicit[0].name, "posts_status_score");

  const afterSuggested = await client.ensureIndex(indexErr.suggestedIndex!);
  assert.equal(afterSuggested.length, 2);
});

// ---------------------------------------------------------------------------
// 2. Documented OfflineZdbClient Patterns & Conflict Resolution
// ---------------------------------------------------------------------------

test("Docs Offline SDK: OfflineZdbClient init(), offline set(), getSync() pendingWrites, onConflict retryWith & discard", async () => {
  // 2a. retryWith(ctx.localValue) conflict resolution flow
  const transportRetry = new MockZdbTransport();
  let conflictSeen = false;
  let retryAttempted = false;

  transportRetry.conflictHandler = (env) => {
    if (env.path === "/tasks/t3" && !retryAttempted) {
      retryAttempted = true;
      return new ZdbError(ErrorCode.CAS_CONFLICT, "Simulated CAS conflict");
    }
    return null;
  };

  const offlineRetry = new OfflineZdbClient({
    transport: transportRetry,
    storage: new MemoryPersistenceAdapter(),
    warnOnMemoryFallback: false,
    online: false,
    onConflict: (ctx: ConflictContext) => {
      conflictSeen = true;
      assert.equal(ctx.code, ErrorCode.CAS_CONFLICT);
      assert.deepEqual(ctx.localValue, { title: "Ship Hemefox docs", done: true });
      return ctx.retryWith(ctx.localValue);
    },
  });

  await offlineRetry.init();

  // Offline write via .collection("/tasks").doc("t3").set(...)
  await offlineRetry.collection("/tasks").doc("t3").set({
    title: "Ship Hemefox docs",
    done: true,
  });

  // 0ms synchronous RAM read shows optimistic data & pendingWrites: true
  const syncBefore = offlineRetry.collection("/tasks").doc("t3").getSync();
  assert.equal(syncBefore.source, "cache");
  assert.equal(syncBefore.pendingWrites, true);
  assert.deepEqual(syncBefore.data, { title: "Ship Hemefox docs", done: true });

  // Reconnect triggers outbox drain -> conflict -> ctx.retryWith(ctx.localValue) -> commit!
  await offlineRetry.reconnect();
  assert.equal(conflictSeen, true, "Expected onConflict handler to be invoked");

  const syncAfter = offlineRetry.collection("/tasks").doc("t3").getSync();
  assert.equal(syncAfter.pendingWrites, false);
  assert.deepEqual(transportRetry.records.get("/tasks/t3")?.payload, {
    title: "Ship Hemefox docs",
    done: true,
  });
  await offlineRetry.close();

  // 2b. ctx.discard() conflict resolution flow
  const transportDiscard = new MockZdbTransport();
  let discarded = false;
  transportDiscard.conflictHandler = (env) => {
    if (env.path === "/tasks/t4") {
      return new ZdbError(ErrorCode.GENERATION_MISMATCH, "Record was recreated on server");
    }
    return null;
  };

  const offlineDiscard = new OfflineZdbClient({
    transport: transportDiscard,
    storage: new MemoryPersistenceAdapter(),
    warnOnMemoryFallback: false,
    online: false,
    onConflict: (ctx: ConflictContext) => {
      discarded = true;
      return ctx.discard();
    },
  });

  await offlineDiscard.init();
  await offlineDiscard.collection("/tasks").doc("t4").set({ title: "Stale write", done: false });
  assert.equal(offlineDiscard.doc("/tasks/t4").getSync().pendingWrites, true);

  await offlineDiscard.reconnect();
  assert.equal(discarded, true);
  assert.equal(offlineDiscard.getOutbox().hasPending(), false);
  await offlineDiscard.close();
});

// ---------------------------------------------------------------------------
// 3. React SDK Exports & Signatures (ZdbProvider, useZdbQuery, useZdbMutation)
// ---------------------------------------------------------------------------

test("Docs React SDK: ZdbProvider, useZdbQuery, useZdbMutation exports & ZdbReactiveStore behavior", async () => {
  // Register lightweight in-memory "react" module hook so sdks/react/src/index.ts can be
  // imported directly in zero-dependency Node.js CI environments without node_modules/react.
  const reactStubSource = `
    let currentCtxValue = null;
    export function createContext(defaultValue) {
      return {
        _value: defaultValue,
        Provider: ({ value, children }) => {
          currentCtxValue = value;
          return { type: "Context.Provider", props: { value, children } };
        },
      };
    }
    export function useContext() { return currentCtxValue; }
    export function useMemo(fn) { return fn(); }
    export function useCallback(fn) { return fn; }
    export function useEffect() {}
    export function useSyncExternalStore(_sub, getSnap) { return getSnap(); }
    export default {
      createElement(type, props, children) {
        return typeof type === "function" ? type({ ...props, children }) : { type, props: { ...props, children } };
      },
    };
  `;

  const reactStubUrl = `data:text/javascript;base64,${Buffer.from(reactStubSource).toString("base64")}`;
  if (typeof nodeModule.registerHooks === "function") {
    nodeModule.registerHooks({
      resolve(specifier, context, nextResolve) {
        if (specifier === "react") {
          return { url: reactStubUrl, shortCircuit: true };
        }
        return nextResolve(specifier, context);
      },
    });
  } else {
    const hookSource = `
      export async function resolve(specifier, context, nextResolve) {
        if (specifier === "react") {
          return { url: "${reactStubUrl}", shortCircuit: true };
        }
        return nextResolve(specifier, context);
      }
    `;
    nodeModule.register(`data:text/javascript;base64,${Buffer.from(hookSource).toString("base64")}`);
  }

  const reactSdk = await import("../../sdks/react/src/index.ts");

  assert.equal(typeof reactSdk.ZdbProvider, "function");
  assert.equal(typeof reactSdk.useZdbQuery, "function");
  assert.equal(typeof reactSdk.useZdbDoc, "function");
  assert.equal(typeof reactSdk.useZdbMutation, "function");
  assert.equal(typeof reactSdk.useZdbStore, "function");
  assert.equal(typeof reactSdk.useZdbConnectionState, "function");
  assert.equal(reactSdk.ZdbReactiveStore, ZdbReactiveStore);

  // Exercise documented React hook signatures via the stubbed React runtime
  const transport = new MockZdbTransport();
  await transport.doc("/orgs/acme/posts/p1").set({ title: "Hello React", status: "open", score: 10 });

  const element = reactSdk.ZdbProvider({ client: transport, children: null });
  assert.ok(element);

  const querySnap = reactSdk.useZdbQuery<PostDoc>("/orgs/acme/posts", {
    where: [{ field: "status", op: "==", value: "open" }],
    orderBy: [{ field: "score", direction: "desc" }],
    limit: 20,
  });
  assert.equal(Array.isArray(querySnap.items), true);
  assert.equal(typeof querySnap.loading, "boolean");
  assert.equal(typeof querySnap.pendingCount, "number");

  const mut = reactSdk.useZdbMutation();
  assert.equal(typeof mut.set, "function");
  assert.equal(typeof mut.patch, "function");
  assert.equal(typeof mut.remove, "function");

  const receipt = await mut.set("/orgs/acme/posts/p2", { title: "Optimistic", status: "open", score: 25 });
  assert.equal(receipt.status, ErrorCode.OK);
  assert.equal((transport.records.get("/orgs/acme/posts/p2")?.payload as Record<string, unknown>)?.title, "Optimistic");
});

// ---------------------------------------------------------------------------
// 4. Canonical RLS Example (`docs/snippets/rls_example.json`) Validation
// ---------------------------------------------------------------------------

const FORBIDDEN_RLS_KEYWORDS = new Set([
  "for",
  "while",
  "loop",
  "fn",
  "function",
  "return",
  "let",
  "var",
  "const",
  "get",
  "getAfter",
  "exists",
  "existsAfter",
  "ref",
  "deref",
  "map",
  "filter",
  "all",
]);

type RlsTokenKind =
  | "ident"
  | "path_var"
  | "string"
  | "number"
  | "lit"
  | "kw_in"
  | "."
  | ","
  | "("
  | ")"
  | "["
  | "]"
  | "!"
  | "=="
  | "!="
  | "<"
  | "<="
  | ">"
  | ">="
  | "&&"
  | "||"
  | "eof";

interface RlsToken {
  kind: RlsTokenKind;
  text: string;
}

type RlsExprKind =
  | "literal"
  | "auth_obj"
  | "auth_uid"
  | "auth_authenticated"
  | "auth_claim"
  | "path_var"
  | "record_self"
  | "record_field"
  | "new_record_self"
  | "new_record_field"
  | "list"
  | "is_member"
  | "not"
  | "binary";

/**
 * Mirrors `core/security/rls_parser.blood` V1 strict recursive-descent grammar in pure TS/JS
 * so malformed or unsupported expressions are rejected even without a compiled binary.
 */
function validateRlsV1Expression(src: string): void {
  const tokens: RlsToken[] = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "/" && src[i + 1] === "/") {
      i += 2;
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (two === "->") throw new Error(`Unsupported multi-hop arrow '->' in RLS: ${src}`);
    if (two === "==" || two === "!=" || two === "<=" || two === ">=" || two === "&&" || two === "||") {
      tokens.push({ kind: two, text: two });
      i += 2;
      continue;
    }
    if (
      ch === "." ||
      ch === "," ||
      ch === "(" ||
      ch === ")" ||
      ch === "[" ||
      ch === "]" ||
      ch === "!" ||
      ch === "<" ||
      ch === ">"
    ) {
      tokens.push({ kind: ch, text: ch });
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const q = ch;
      i++;
      let s = "";
      while (i < src.length && src[i] !== q) {
        if (src[i] === "\\") {
          i++;
          if (i >= src.length) throw new Error(`Unterminated string escape in RLS: ${src}`);
          if (!["n", "r", "t", "\\", '"', "'"].includes(src[i])) {
            throw new Error(`Unsupported escape '\\${src[i]}' in RLS: ${src}`);
          }
        }
        s += src[i++];
      }
      if (i >= src.length) throw new Error(`Unterminated string in RLS: ${src}`);
      i++;
      tokens.push({ kind: "string", text: s });
      continue;
    }
    if (ch === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)/.exec(src.slice(i));
      if (!m) throw new Error(`Invalid path variable in RLS: ${src}`);
      tokens.push({ kind: "path_var", text: m[1] });
      i += m[0].length;
      continue;
    }
    const numMatch = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(src.slice(i));
    if (numMatch) {
      tokens.push({ kind: "number", text: numMatch[0] });
      i += numMatch[0].length;
      continue;
    }
    const idMatch = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
    if (idMatch) {
      const w = idMatch[0];
      if (FORBIDDEN_RLS_KEYWORDS.has(w)) {
        throw new Error(`Forbidden RLS V1 keyword '${w}' in: ${src}`);
      }
      if (w === "true" || w === "false" || w === "null") {
        tokens.push({ kind: "lit", text: w });
      } else if (w === "in") {
        tokens.push({ kind: "kw_in", text: w });
      } else {
        tokens.push({ kind: "ident", text: w });
      }
      i += w.length;
      continue;
    }
    throw new Error(`Unsupported character '${ch}' in RLS: ${src}`);
  }
  tokens.push({ kind: "eof", text: "" });

  const MAX_AST_DEPTH = 32;
  const MAX_AST_NODES = 256;
  let pos = 0;
  let nodeCount = 0;

  const peek = (): RlsToken => tokens[pos];
  const advance = (): RlsToken => tokens[pos++];
  const bump = (depth: number): void => {
    if (depth > MAX_AST_DEPTH || ++nodeCount > MAX_AST_NODES) {
      throw new Error(`RLS expression exceeds V1 complexity bounds: ${src}`);
    }
  };

  function parseOr(depth: number): RlsExprKind {
    bump(depth);
    let lhs = parseAnd(depth + 1);
    while (peek().kind === "||") {
      advance();
      bump(depth);
      parseAnd(depth + 1);
      lhs = "binary";
    }
    return lhs;
  }

  function parseAnd(depth: number): RlsExprKind {
    bump(depth);
    let lhs = parseComparison(depth + 1);
    while (peek().kind === "&&") {
      advance();
      bump(depth);
      parseComparison(depth + 1);
      lhs = "binary";
    }
    return lhs;
  }

  function parseComparison(depth: number): RlsExprKind {
    bump(depth);
    let lhs = parseUnary(depth + 1);
    const k = peek().kind;
    if (k === "==" || k === "!=" || k === "<" || k === "<=" || k === ">" || k === ">=" || k === "kw_in") {
      advance();
      bump(depth);
      parseUnary(depth + 1);
      lhs = "binary";
    }
    return lhs;
  }

  function parseUnary(depth: number): RlsExprKind {
    bump(depth);
    if (peek().kind === "!") {
      advance();
      parseUnary(depth + 1);
      return "not";
    }
    return parsePrimary(depth + 1);
  }

  function parseIsMember(depth: number): RlsExprKind {
    if (peek().kind !== "(") {
      throw new Error(`Expected '(' after isMember in: ${src}`);
    }
    advance();

    const orgKind = parseUnary(depth + 1);
    if (
      orgKind !== "path_var" &&
      orgKind !== "literal" &&
      orgKind !== "auth_claim" &&
      orgKind !== "record_field" &&
      orgKind !== "new_record_field"
    ) {
      throw new Error(`Unsupported isMember org argument (${orgKind}) in: ${src}`);
    }

    if (peek().kind === ",") {
      advance();
      if (peek().kind === "string") {
        advance();
      } else if (peek().kind === "[") {
        advance();
        if (peek().kind !== "]") {
          while (true) {
            if (peek().kind !== "string") {
              throw new Error(`isMember role list entries must be string literals in: ${src}`);
            }
            advance();
            if (peek().kind === ",") {
              advance();
              continue;
            }
            break;
          }
        }
        if (peek().kind !== "]") {
          throw new Error(`Unterminated role list in isMember call: ${src}`);
        }
        advance();
      } else {
        throw new Error(`isMember second argument must be a string literal or string literal array in: ${src}`);
      }
    }

    if (peek().kind !== ")") {
      throw new Error(`Expected ')' to close isMember call in: ${src}`);
    }
    advance();
    return "is_member";
  }

  function parseMemberAccess(root: string): RlsExprKind {
    const segs: string[] = [];
    while (peek().kind === ".") {
      advance();
      if (peek().kind !== "ident") {
        throw new Error(`Expected field identifier after '.' in: ${src}`);
      }
      const seg = advance();
      if (peek().kind === "(") {
        throw new Error(`Method call '.${seg.text}(...)' is forbidden in V1 RLS: ${src}`);
      }
      if (FORBIDDEN_RLS_KEYWORDS.has(seg.text)) {
        throw new Error(`Forbidden RLS V1 keyword '${seg.text}' used as field name in: ${src}`);
      }
      segs.push(seg.text);
    }

    if (peek().kind === "[") {
      throw new Error(`Dynamic bracket indexing is forbidden in V1 RLS: ${src}`);
    }

    if (root === "auth") {
      if (segs.length === 0) return "auth_obj";
      if (segs.length === 1 && segs[0] === "uid") return "auth_uid";
      if (segs.length === 1 && segs[0] === "authenticated") return "auth_authenticated";
      if (segs[0] === "claims" && segs.length >= 2) return "auth_claim";
      throw new Error(`Unsupported auth member access 'auth.${segs.join(".")}' in V1 RLS: ${src}`);
    }
    if (root === "record") {
      return segs.length === 0 ? "record_self" : "record_field";
    }
    if (root === "newRecord") {
      return segs.length === 0 ? "new_record_self" : "new_record_field";
    }
    throw new Error(`Unsupported root identifier '${root}' in V1 RLS: ${src}`);
  }

  function parsePrimary(depth: number): RlsExprKind {
    bump(depth);
    const tok = peek();
    switch (tok.kind) {
      case "(": {
        advance();
        const inner = parseOr(depth + 1);
        if (peek().kind !== ")") {
          throw new Error(`Unbalanced parentheses in RLS: ${src}`);
        }
        advance();
        return inner;
      }
      case "[": {
        advance();
        if (peek().kind !== "]") {
          while (true) {
            parseUnary(depth + 1);
            if (peek().kind === ",") {
              advance();
              continue;
            }
            break;
          }
        }
        if (peek().kind !== "]") {
          throw new Error(`Unbalanced list literal brackets in RLS: ${src}`);
        }
        advance();
        return "list";
      }
      case "lit":
      case "number":
      case "string":
        advance();
        return "literal";
      case "path_var": {
        advance();
        if (peek().kind === "(" || peek().kind === "." || peek().kind === "[") {
          throw new Error(`Unsupported postfix operation on path variable '$${tok.text}' in: ${src}`);
        }
        return "path_var";
      }
      case "ident": {
        advance();
        if (tok.text === "isMember") {
          return parseIsMember(depth + 1);
        }
        if (peek().kind === "(") {
          throw new Error(`Unsupported function call '${tok.text}(...)' in V1 RLS: ${src}`);
        }
        return parseMemberAccess(tok.text);
      }
      default:
        throw new Error(`Unexpected token '${tok.text || tok.kind}' in RLS: ${src}`);
    }
  }

  parseOr(0);
  if (peek().kind !== "eof") {
    throw new Error(`Unexpected trailing token '${peek().text}' in RLS: ${src}`);
  }
}

async function waitForReady(port: number): Promise<void> {
  for (let i = 0; i < 120; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/readyz`);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("hemefox did not become ready in time");
}

test("Docs RLS Validator: rejects invalid/malformed V1 RLS expressions", () => {
  const invalidExprs = [
    "auth.uid ==",
    "&&",
    "||",
    "isMember(",
    "(((",
    "record[k]",
    "record['authorId'] == auth.uid",
    "auth.claims == null",
    "isMember($orgId, record.role)",
    "isMember($orgId, [record.role])",
    "isMember(isMember($orgId))",
    "request.auth.sub == 'x'",
    "existing.authorId == auth.uid",
    "record.tags.contains('admin')",
    "record.get == 'x'",
    "record.ref == 'x'",
    "record.map == 'x'",
    "record.filter == 'x'",
    "record.all == 'x'",
    "record.exists == 'x'",
  ];

  for (const expr of invalidExprs) {
    assert.throws(
      () => validateRlsV1Expression(expr),
      `Expected validateRlsV1Expression() to reject invalid expression: ${expr}`,
    );
  }
});

test("Docs RLS Example: valid 4-section hemefox.json schema + V1 compiler-valid RLS expressions", async () => {
  const cfg = JSON.parse(fs.readFileSync(RLS_EXAMPLE_PATH, "utf8")) as {
    boundaries: Array<{ pattern: string; partition_source: string; partition_is_literal: boolean }>;
    indexes: Array<{
      id: number;
      name: string;
      collection_pattern: string;
      kind: string;
      state: string;
      fields: Array<{ name: string; direction: string }>;
    }>;
    rls: Array<{
      pattern: string;
      can_get?: string;
      can_list?: string;
      can_create?: string;
      can_update?: string;
      can_delete?: string;
    }>;
    memberships: Array<{ org_id: string; uid: string; role: string }>;
  };

  assert.ok(Array.isArray(cfg.boundaries) && cfg.boundaries.length > 0);
  assert.ok(Array.isArray(cfg.indexes) && cfg.indexes.length > 0);
  assert.ok(Array.isArray(cfg.rls) && cfg.rls.length > 0);
  assert.ok(Array.isArray(cfg.memberships) && cfg.memberships.length > 0);

  // Verify all documented expressions appear and pass strict V1 grammar check
  const allExprs: string[] = [];
  for (const pol of cfg.rls) {
    assert.ok(pol.pattern.startsWith("/"));
    for (const key of ["can_get", "can_list", "can_create", "can_update", "can_delete"] as const) {
      const expr = pol[key];
      if (expr) {
        validateRlsV1Expression(expr);
        allExprs.push(expr);
      }
    }
  }
  const combined = allExprs.join("\n");
  for (const expectedSnippet of [
    "isMember($orgId)",
    "record.visibility == 'public'",
    "newRecord.authorId == auth.uid",
    "record.authorId == auth.uid",
    "auth.claims.role == 'admin'",
    "isMember($orgId, ['admin'])",
  ]) {
    assert.ok(
      combined.includes(expectedSnippet),
      `Expected rls_example.json to include canonical expression: ${expectedSnippet}`,
    );
  }

  // Verify live hemefox binary; NEVER silently skip in CI!
  const serverBin = path.join(REPO_ROOT, "build", "bin", "hemefox");
  if (!fs.existsSync(serverBin)) {
    if (process.env.CI === "true") {
      assert.fail(
        `hemefox binary missing at ${serverBin} in CI — build it with 'scripts/build.sh server' before running verify_docs.test.ts`,
      );
    }
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hemefox-docs-rls-"));
  const port = 18400 + Math.floor(Math.random() * 800);
  const proc = spawn(serverBin, [
    "--mode=single-node",
    `--listen=127.0.0.1:${port}`,
    `--data-dir=${tmpDir}`,
    "--allow-anonymous-dev",
  ]);

  try {
    await waitForReady(port);
    const base = `http://127.0.0.1:${port}`;
    const cliPath = path.join(REPO_ROOT, "cli", "hemefoxctl.mjs");

    // End-to-end declarative apply via CLI: boundaries + binary /v1/rpc indexes + Hemefox policy compiler + memberships
    const applyRes = await execFileAsync(process.execPath, [
      cliPath,
      "apply",
      "-f",
      RLS_EXAMPLE_PATH,
      "--url",
      base,
    ]);
    assert.match(applyRes.stdout, /\[boundary\]/);
    assert.match(applyRes.stdout, /\[index\]/);
    assert.match(applyRes.stdout, /\[rls\]/);
    assert.match(applyRes.stdout, /\[membership\]/);

    // Verify registered secondary indexes via binary /v1/rpc listing
    const listRes = await execFileAsync(process.execPath, [
      cliPath,
      "index",
      "list",
      "--json",
      "--url",
      base,
    ]);
    const listedIndexes = JSON.parse(listRes.stdout) as Array<{ id: number; name: string }>;
    assert.ok(
      listedIndexes.some((idx) => idx.id === cfg.indexes[0].id && idx.name === cfg.indexes[0].name),
      `Expected index ${cfg.indexes[0].name} (#${cfg.indexes[0].id}) in index list: ${listRes.stdout}`,
    );

    // Also verify direct HTTP admin endpoints accept valid payloads and reject invalid RLS syntax
    for (const b of cfg.boundaries) {
      const r = await fetch(`${base}/admin/boundaries`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(b),
      });
      assert.equal(r.status, 200, `Boundary rejected: ${await r.text()}`);
    }

    for (const pol of cfg.rls) {
      const r = await fetch(`${base}/admin/rls`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(pol),
      });
      assert.equal(r.status, 200, `Hemefox policy compiler rejected policy: ${await r.text()}`);
    }

    const badRls = await fetch(`${base}/admin/rls`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pattern: "/orgs/$orgId/bad/$id",
        can_get: "record[k] == auth.uid",
      }),
    });
    assert.equal(badRls.status, 400, `Expected Hemefox policy compiler to reject record[k], got ${badRls.status}`);

    for (const m of cfg.memberships) {
      const r = await fetch(`${base}/admin/memberships`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(m),
      });
      assert.equal(r.status, 200, `Membership rejected: ${await r.text()}`);
    }
  } finally {
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
