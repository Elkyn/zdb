import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  MutationOp,
  RefStatus,
  SubscriptionKind,
  ValueTag,
  ZdbError,
  isZdbRef,
  isZdbTimestamp,
  type AuthResp,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type ResultEnvelope,
  type SubscribeAck,
  type SyncPullResp,
  type ZdbValue,
} from "../src/types.ts";
import type { WatchCallback, WatchEvent } from "../src/builder.ts";
import {
  MAX_DECODE_NODES,
  MAX_DEPTH,
  MAX_FRAME_BYTES,
  MsgType,
  decodeFrame,
  decodeQueryResp,
  decodeSubscribeDelta,
  decodeSyncPullResp,
  decodeValue,
  encodeFrame,
  encodeValue,
} from "../src/wire.ts";
import { ZdbClient } from "../src/client.ts";
import {
  MemoryPersistenceAdapter,
  OfflineZdbClient,
  cloneValue,
  decodeJsonBytes,
  encodeJsonBytes,
  getFieldByPath,
  projectPayload,
  type OfflineTransport,
} from "../src/offline/index.ts";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function makeFakeJwt(claims: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${header}.${payload}.sig`;
}

class AuthAwareMockTransport implements OfflineTransport {
  readonly defaultClientId = "mock-auth";
  private nextMut = 1;
  currentSubject = "";
  readonly records = new Map<string, RecordEnvelope>();
  readonly sentMutations: Array<{ subject: string; env: MutationEnvelope }> = [];
  revision = 1n;
  subscribe?: OfflineTransport["subscribe"];

  nextMutationId(): string {
    return `m-${this.nextMut++}`;
  }

  async authenticate(token: string): Promise<AuthResp> {
    const parts = token.split(".");
    let sub = "unknown";
    if (parts.length === 3) {
      const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as { sub?: string };
      sub = parsed.sub ?? "unknown";
    } else if (token.startsWith("opaque-")) {
      sub = token.slice("opaque-".length);
    }
    this.currentSubject = sub;
    return { authenticated: true, subject: sub, securityVersion: 1n };
  }

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    if (req.exactGet) {
      const rec = this.records.get(req.path);
      return {
        snapshotRevision: this.revision,
        databaseEpoch: 1n,
        count: rec ? 1n : 0n,
        items: rec ? [rec] : [],
        nextPageCursor: null,
        includedRefs: [],
      };
    }
    const items = Array.from(this.records.values()).filter((r) => !r.deleted && r.path.startsWith(req.path + "/"));
    return {
      snapshotRevision: this.revision,
      databaseEpoch: 1n,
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
    this.sentMutations.push({ subject: this.currentSubject, env });
    this.revision += 1n;
    const rec: RecordEnvelope = {
      partitionId: "acme",
      path: env.path,
      revision: this.revision,
      generation: 1n,
      deleted: env.op === MutationOp.DELETE,
      payload: env.payload ?? {},
    };
    this.records.set(env.path, rec);
    return { revision: this.revision, generation: 1n, status: ErrorCode.OK, result: ABSENT };
  }

  async executeTx(): Promise<MutationReceipt> {
    throw new Error("not used");
  }

  async pullChanges(): Promise<SyncPullResp> {
    return {
      databaseEpoch: 1n,
      currentRevision: this.revision,
      gcFloorRevision: 0n,
      securityVersion: 1n,
      events: [],
      hasMore: false,
      lastOrdinal: 0xffffffff,
    };
  }
}

// --- Offline cache & outbox identity isolation ---

test("Offline cache & outbox enforce identity binding across accounts, endpoints, issuers, and tenants", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-sec-f11-"));
  const persistFile = path.join(tmpDir, "shared_offline.json");
  try {
    const server = new AuthAwareMockTransport();
    server.records.set("/orgs/acme/posts/secret-a", {
      partitionId: "acme",
      path: "/orgs/acme/posts/secret-a",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { title: "Alice Top Secret" },
    });

    const tokenA = makeFakeJwt({
      iss: "https://auth.example.com",
      aud: "zdb-api",
      tenant_id: "tenant-1",
      sub: "alice",
    });
    const tokenB = makeFakeJwt({
      iss: "https://auth.example.com",
      aud: "zdb-api",
      tenant_id: "tenant-1",
      sub: "bob",
    });

    // 1. Account A populates persistent cache and queues an offline mutation
    const storageA = new MemoryPersistenceAdapter({ filePath: persistFile });
    const clientA = new OfflineZdbClient({
      url: "ws://127.0.0.1:7654/v1/ws",
      database: "prod",
      token: tokenA,
      transport: server,
      storage: storageA,
      online: true,
    });
    await clientA.connect();
    const resA = await clientA.at("/orgs/acme/posts/secret-a").get();
    assert.deepEqual(resA.data, { title: "Alice Top Secret" });

    await clientA.simulateOffline();
    await clientA.at("/orgs/acme/posts/alice-draft").set({ title: "Alice Offline Draft" });
    assert.equal(clientA.getOutbox().pendingCount(), 1);
    await clientA.close();

    // 2. Unauthenticated caller opens the SAME persistent store -> MUST be locked!
    const storageAnon = new MemoryPersistenceAdapter({ filePath: persistFile });
    const clientAnon = new OfflineZdbClient({
      url: "ws://127.0.0.1:7654/v1/ws",
      database: "prod",
      transport: server,
      storage: storageAnon,
      online: false,
    });
    await clientAnon.init();
    assert.equal(clientAnon.isIdentityLocked(), true);

    assert.throws(
      () => clientAnon.at("/orgs/acme/posts/secret-a").getSync(),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
    );
    await assert.rejects(
      () => clientAnon.at("/orgs/acme/posts/secret-a").get(),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
    );

    // Watch must NOT emit Account A's cached record!
    const leakedWatchEvents: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
    const unwatchAnon = await clientAnon.at("/orgs/acme/posts/secret-a").watch((ev) => {
      leakedWatchEvents.push(ev);
    });
    assert.equal(leakedWatchEvents.length, 0, "Unauthenticated watch must not emit Account A's cached data");

    // Reconnect without authenticating must refuse outbox replay!
    await assert.rejects(
      () => clientAnon.reconnect(),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
    );
    assert.equal(server.sentMutations.length, 0, "Account A's outbox must not replay without auth");
    await unwatchAnon();
    await clientAnon.close();

    // 3. Account B opens the SAME persistent store with refreshToken (opaque until reconnect)
    const storageB = new MemoryPersistenceAdapter({ filePath: persistFile });
    const mismatches: number[] = [];
    const clientB = new OfflineZdbClient({
      url: "ws://127.0.0.1:7654/v1/ws",
      database: "prod",
      refreshToken: async () => tokenB,
      transport: server,
      storage: storageB,
      online: false,
      onIdentityMismatch: (ev) => mismatches.push(ev.quarantinedEntriesCount),
    });
    await clientB.init();
    assert.equal(clientB.isIdentityLocked(), true);

    const watchEventsB: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
    const unwatchB = await clientB.at("/orgs/acme/posts/secret-a").watch((ev) => {
      watchEventsB.push(ev);
    });
    assert.equal(watchEventsB.length, 0, "Account B must never receive Account A's initial cached watch");

    // Reconnect authenticates B -> MUST quarantine A's outbox, clear A's cache, and NEVER send A's mutations!
    const reportB = await clientB.reconnect();
    assert.equal(reportB.identityReset, true);
    assert.equal(reportB.drain.acked.length, 0);
    assert.equal(server.sentMutations.length, 0, "Account A's mutation must NEVER be sent with Account B's token");
    assert.deepEqual(mismatches, [1]);
    assert.equal(clientB.getOutbox().pendingCount(), 0);
    const quarantined = await clientB.getOutbox().getQuarantinedBatches();
    assert.equal(quarantined.length, 1);
    assert.equal(quarantined[0].previousIdentity?.subject, "alice");
    assert.equal(quarantined[0].newIdentity?.subject, "bob");
    assert.equal(quarantined[0].entries.length, 1);

    // Account A's cached record is gone from B's cache
    assert.equal(clientB.getCache().getRecord("/orgs/acme/posts/secret-a"), undefined);
    assert.equal(clientB.getBoundIdentity()?.subject, "bob");
    await unwatchB();

    // Cache a record as Bob, then reopen with SAME subject but different tenant_id / issuer / endpoint
    await clientB.simulateOffline();
    await clientB.at("/orgs/acme/posts/bob-draft").set({ title: "Bob Draft" });
    await clientB.close();

    // 4. Same subject ("bob") with DIFFERENT tenant_id isolates immediately on init!
    const tokenBOtherTenant = makeFakeJwt({
      iss: "https://auth.example.com",
      aud: "zdb-api",
      tenant_id: "tenant-2",
      sub: "bob",
    });
    const storageOtherTenant = new MemoryPersistenceAdapter({ filePath: persistFile });
    const clientOtherTenant = new OfflineZdbClient({
      url: "ws://127.0.0.1:7654/v1/ws",
      database: "prod",
      token: tokenBOtherTenant,
      transport: server,
      storage: storageOtherTenant,
      online: false,
    });
    await clientOtherTenant.init();
    assert.equal(clientOtherTenant.isIdentityLocked(), false);
    assert.equal(clientOtherTenant.getOutbox().pendingCount(), 0);
    assert.equal(clientOtherTenant.at("/orgs/acme/posts/bob-draft").getSync().data, ABSENT);
    assert.equal(clientOtherTenant.getBoundIdentity()?.tenantId, "tenant-2");

    // Queue a write for tenant-2 and reopen with DIFFERENT endpoint -> isolates!
    await clientOtherTenant.at("/orgs/acme/posts/t2-draft").set({ title: "Tenant 2 Draft" });
    await clientOtherTenant.close();

    const storageOtherEndpoint = new MemoryPersistenceAdapter({ filePath: persistFile });
    const clientOtherEndpoint = new OfflineZdbClient({
      url: "ws://other-cluster.example.com:7654/v1/ws",
      database: "prod",
      token: tokenBOtherTenant,
      transport: server,
      storage: storageOtherEndpoint,
      online: false,
    });
    await clientOtherEndpoint.init();
    assert.equal(clientOtherEndpoint.getOutbox().pendingCount(), 0);
    assert.equal(clientOtherEndpoint.at("/orgs/acme/posts/t2-draft").getSync().data, ABSENT);
    assert.equal(clientOtherEndpoint.getBoundIdentity()?.endpoint, "ws://other-cluster.example.com:7654/v1/ws");

    // 5. Same identity reopening offline works seamlessly!
    await clientOtherEndpoint.at("/orgs/acme/posts/same-id").set({ title: "Resume Offline OK" });
    await clientOtherEndpoint.close();

    const storageSameId = new MemoryPersistenceAdapter({ filePath: persistFile });
    const clientSameId = new OfflineZdbClient({
      url: "ws://other-cluster.example.com:7654/v1/ws",
      database: "prod",
      token: tokenBOtherTenant,
      transport: server,
      storage: storageSameId,
      online: false,
    });
    await clientSameId.init();
    assert.equal(clientSameId.isIdentityLocked(), false);
    assert.equal(clientSameId.getOutbox().pendingCount(), 1);
    assert.deepEqual(clientSameId.at("/orgs/acme/posts/same-id").getSync().data, { title: "Resume Offline OK" });
    await clientSameId.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

// --- SDK wire decoder limits & WebSocket onmessage boundary ---

test("Wire decoder rejects count=0xffffffff, truncation, depth 65, oversized frames, and dense node bombs", () => {
  // 1. Array count = 0xffffffff (5 bytes total) -> rejected immediately before allocation
  const hugeArray = new Uint8Array([ValueTag.ARRAY, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => decodeValue(hugeArray), (err: unknown) => err instanceof ZdbError);

  // 2. Object count = 0xffffffff (5 bytes total)
  const hugeObj = new Uint8Array([ValueTag.OBJECT, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => decodeValue(hugeObj), (err: unknown) => err instanceof ZdbError);

  // 3. QueryResp itemCount = 0xffffffff
  const hugeQueryResp = new Uint8Array(28);
  new DataView(hugeQueryResp.buffer).setUint32(24, 0xffffffff, true);
  assert.throws(() => decodeQueryResp(hugeQueryResp), (err: unknown) => err instanceof ZdbError);

  // 4. SubscribeDelta count = 0xffffffff
  const hugeDelta = new Uint8Array(28);
  new DataView(hugeDelta.buffer).setUint32(24, 0xffffffff, true);
  assert.throws(() => decodeSubscribeDelta(hugeDelta), (err: unknown) => err instanceof ZdbError);

  // 5. SyncPullResp count = 0xffffffff
  const hugePull = new Uint8Array(36);
  new DataView(hugePull.buffer).setUint32(32, 0xffffffff, true);
  assert.throws(() => decodeSyncPullResp(hugePull), (err: unknown) => err instanceof ZdbError);

  // 6. Truncated frame payload
  const truncFrame = encodeFrame(MsgType.QUERY_RESP, 1, new Uint8Array(10)).subarray(0, 20);
  assert.throws(() => decodeFrame(truncFrame), (err: unknown) => err instanceof ZdbError);

  // 7. Oversized frame payloadLen > MAX_FRAME_BYTES
  const oversizedHeader = encodeFrame(MsgType.QUERY_RESP, 1, new Uint8Array(0));
  new DataView(oversizedHeader.buffer).setUint32(12, MAX_FRAME_BYTES + 1, true);
  assert.throws(() => decodeFrame(oversizedHeader), (err: unknown) => err instanceof ZdbError);

  // 8. Nesting depth: depth 64 succeeds, depth 65 fails
  let okNested: ZdbValue = null;
  for (let i = 0; i < MAX_DEPTH; i++) okNested = [okNested];
  const decodedOk = decodeValue(encodeValue(okNested));
  assert.ok(Array.isArray(decodedOk));

  const depth65Bytes = new Uint8Array((MAX_DEPTH + 1) * 5 + 1);
  const dv = new DataView(depth65Bytes.buffer);
  for (let i = 0; i < MAX_DEPTH + 1; i++) {
    depth65Bytes[i * 5] = ValueTag.ARRAY;
    dv.setUint32(i * 5 + 1, 1, true);
  }
  depth65Bytes[(MAX_DEPTH + 1) * 5] = ValueTag.NULL;
  assert.throws(() => decodeValue(depth65Bytes), /nesting depth exceeded/i);

  // 9. Dense null array exceeding MAX_DECODE_NODES (100_001 null tags -> ~100 KB wire payload)
  const overNodes = MAX_DECODE_NODES + 1;
  const denseNulls = new Uint8Array(5 + overNodes);
  denseNulls[0] = ValueTag.ARRAY;
  new DataView(denseNulls.buffer).setUint32(1, overNodes, true);
  denseNulls.fill(ValueTag.NULL, 5);
  assert.throws(() => decodeValue(denseNulls), /MAX_DECODE_NODES|node budget/i);
});

function buildWsBinaryFrame(payload: Uint8Array): Buffer {
  const len = payload.length;
  let hdr: Buffer;
  if (len < 126) {
    hdr = Buffer.from([0x82, len]);
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x82;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x82;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, Buffer.from(payload)]);
}

test("ZdbClient WebSocket onmessage catches malformed frames without uncaught exception", async () => {
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let handshakeDone = false;
    socket.on("data", (chunk) => {
      if (!handshakeDone) {
        const reqText = chunk.toString("utf8");
        const keyMatch = reqText.match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
        if (!keyMatch) return;
        const accept = crypto
          .createHash("sha1")
          .update(keyMatch[1].trim() + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
          .digest("base64");
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        handshakeDone = true;
      } else {
        // Respond to any client RPC with a malformed ZDB frame (bad magic 0xDEAD)
        const hostile = new Uint8Array(20);
        hostile[0] = 0xad;
        hostile[1] = 0xde;
        socket.write(buildWsBinaryFrame(hostile));
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const addr = srv.address() as net.AddressInfo;

  const clientErrors: Error[] = [];
  const client = new ZdbClient({
    url: `ws://127.0.0.1:${addr.port}/v1/ws`,
    requestTimeoutMs: 2000,
    onError: (err) => clientErrors.push(err),
  });

  try {
    await client.connect();
    await assert.rejects(
      () => client.ping(),
      (err: unknown) => err instanceof ZdbError && /Invalid ZDB frame magic/i.test(err.message),
    );
    assert.equal(clientErrors.length, 1);
  } finally {
    await client.close();
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- TypeScript __proto__ / prototype safety ---

test("__proto__, constructor, and prototype round-trip as own fields without mutating prototypes", () => {
  const input: Record<string, ZdbValue> = {};
  Object.defineProperty(input, "__proto__", {
    value: { isAdmin: true },
    writable: true,
    enumerable: true,
    configurable: true,
  });
  Object.defineProperty(input, "constructor", {
    value: "custom-ctor",
    writable: true,
    enumerable: true,
    configurable: true,
  });
  Object.defineProperty(input, "prototype", {
    value: { level: 99n },
    writable: true,
    enumerable: true,
    configurable: true,
  });
  input.safe = "ok";

  const encoded1 = encodeValue(input);
  const decoded = decodeValue(encoded1) as Record<string, ZdbValue>;

  // Prototype must remain standard Object.prototype, NOT the attacker object
  assert.equal(Object.getPrototypeOf(decoded), Object.prototype);
  assert.equal((decoded as { isAdmin?: unknown }).isAdmin, undefined);
  assert.equal("isAdmin" in decoded, false);
  assert.equal(({} as { isAdmin?: unknown }).isAdmin, undefined);

  // All three keys must exist as own enumerable properties
  assert.equal(Object.prototype.hasOwnProperty.call(decoded, "__proto__"), true);
  assert.equal(Object.prototype.hasOwnProperty.call(decoded, "constructor"), true);
  assert.equal(Object.prototype.hasOwnProperty.call(decoded, "prototype"), true);
  assert.deepEqual(decoded["__proto__"], { isAdmin: true });
  assert.equal(decoded["constructor"], "custom-ctor");
  assert.deepEqual(decoded["prototype"], { level: 99 });

  // Lossless wire re-encoding
  const encoded2 = encodeValue(decoded);
  assert.deepEqual(encoded2, encoded1);

  // JSON persistence round-trip & cloneValue & projectPayload preserve own __proto__ safely
  const jsonDecoded = decodeJsonBytes<Record<string, ZdbValue>>(encodeJsonBytes(decoded));
  assert.equal(Object.getPrototypeOf(jsonDecoded), Object.prototype);
  assert.equal(Object.prototype.hasOwnProperty.call(jsonDecoded, "__proto__"), true);
  assert.equal((jsonDecoded as { isAdmin?: unknown }).isAdmin, undefined);

  const cloned = cloneValue(decoded) as Record<string, ZdbValue>;
  assert.equal(Object.getPrototypeOf(cloned), Object.prototype);
  assert.equal(Object.prototype.hasOwnProperty.call(cloned, "__proto__"), true);
  assert.equal((cloned as { isAdmin?: unknown }).isAdmin, undefined);

  const projected = projectPayload(decoded, ["__proto__", "safe"]) as Record<string, ZdbValue>;
  assert.equal(Object.getPrototypeOf(projected), Object.prototype);
  assert.equal(Object.prototype.hasOwnProperty.call(projected, "__proto__"), true);
  assert.equal((projected as { isAdmin?: unknown }).isAdmin, undefined);

  // Inherited fields and inherited __zdbType markers MUST be ignored!
  const withInherited = Object.create({
    isAdmin: true,
    __zdbType: "ref",
    path: "/secret/inherited",
    micros: 123n,
  }) as Record<string, ZdbValue>;
  withInherited.name = "normal";

  assert.equal(isZdbRef(withInherited), false);
  assert.equal(isZdbTimestamp(withInherited), false);
  assert.equal(getFieldByPath(withInherited, "isAdmin"), ABSENT);
  assert.equal(getFieldByPath(withInherited, "toString"), ABSENT);
  assert.equal(getFieldByPath(withInherited, "name"), "normal");
});

// --- Kanban stored XSS & CSP hardening ---

test("Kanban example removes inline handlers/innerHTML and enforces strict script-src CSP", async () => {
  const kanbanDir = path.join(repoRoot, "examples/kanban-realtime");
  const html = await fs.readFile(path.join(kanbanDir, "index.html"), "utf8");
  const appJs = await fs.readFile(path.join(kanbanDir, "app.js"), "utf8");
  const serverJs = await fs.readFile(path.join(kanbanDir, "server.mjs"), "utf8");

  // HTML has no inline event handlers and no inline script code
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "index.html must not contain inline event handlers");
  assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, "index.html must not contain inline <script> blocks");
  assert.match(html, /<script\s+src="\/app\.js"/i);
  assert.match(html, /http-equiv="Content-Security-Policy"[^>]*script-src 'self'/i);

  // app.js uses DOM APIs & dataset without innerHTML/eval
  assert.equal(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\beval\s*\(/.test(appJs), false);
  assert.match(appJs, /document\.createElement/);
  assert.match(appJs, /\.textContent\s*=/);
  assert.match(appJs, /\.dataset\.path\s*=/);
  assert.match(appJs, /addEventListener/);

  // server.mjs serves /app.js and sets strict CSP without unsafe-inline in script-src
  assert.match(serverJs, /Content-Security-Policy/);
  assert.match(serverJs, /script-src 'self'/);
  assert.equal(/script-src[^;]*unsafe-inline/.test(serverJs), false);
  assert.match(serverJs, /\/app\.js/);
  assert.match(serverJs, /isAllowedLoopbackHost/);
  assert.match(serverJs, /isAllowedLoopbackOrigin/);
  assert.match(serverJs, /Forbidden: non-loopback Host/);
  assert.match(serverJs, /Forbidden: non-loopback Origin/);
  assert.match(serverJs, /MAX_PROXY_BODY_BYTES\s*=\s*1024\s*\*\s*1024/);
  assert.match(serverJs, /Payload Too Large/);

  // Studio extracts /studio.js & /studio.css with zero inline handlers or inline script/style blocks
  const studioHtml = await fs.readFile(path.join(repoRoot, "server/studio.html"), "utf8");
  const studioJs = await fs.readFile(path.join(repoRoot, "server/studio.js"), "utf8");
  const studioCss = await fs.readFile(path.join(repoRoot, "server/studio.css"), "utf8");
  assert.equal(/\son(click|change|input|submit|keydown|keyup)\s*=/i.test(studioHtml), false);
  assert.equal(/\son(click|change|input|submit|keydown|keyup)\s*=/i.test(studioJs), false);
  assert.equal(/<script(?![^>]*\bsrc=)/i.test(studioHtml), false);
  assert.equal(/<style\b/i.test(studioHtml), false);
  assert.match(studioHtml, /<link\s+rel="stylesheet"\s+href="\/studio\.css"/i);
  assert.match(studioHtml, /<script\s+defer\s+src="\/studio\.js"/i);
  assert.ok(studioCss.length > 1000 && studioJs.length > 1000);
});

// --- CLI bearer token channel hardening ---

test("CLI hides --token from help, supports --token-file/--token-stdin, warns on --token, and redacts errors", async () => {
  const cliPath = path.join(repoRoot, "cli/hemefoxctl.mjs");

  // 1. Help text does not recommend --token and documents secure channels
  const { stdout: helpOut } = await execFileAsync(process.execPath, [cliPath, "--help"]);
  assert.equal(/--token(?:\s|<|=|$)/m.test(helpOut), false, "Help output must not recommend --token");
  assert.match(helpOut, /HEMEFOX_TOKEN/);
  assert.match(helpOut, /--token-file/);
  assert.match(helpOut, /--token-stdin/);

  // Spin up mock HTTP server to verify Authorization header & error redaction
  let lastAuthHeader = "";
  let failNext = false;
  const mockSrv = http.createServer((req, res) => {
    lastAuthHeader = String(req.headers.authorization || "");
    if (failNext) {
      res.writeHead(401, { "Content-Type": "text/plain" });
      res.end(`Rejected ${lastAuthHeader}`);
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise<void>((resolve) => mockSrv.listen(0, "127.0.0.1", () => resolve()));
  const port = (mockSrv.address() as net.AddressInfo).port;
  const url = `http://127.0.0.1:${port}`;

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "zdb-cli-tok-"));
  const tokenFile = path.join(tmpDir, "token.txt");
  const secretToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.supersecretvalue123";
  await fs.writeFile(tokenFile, `  ${secretToken}\n`, { mode: 0o600 });

  try {
    for (const [script, variable] of [
      [cliPath, "HEMEFOX_TOKEN"],
      [path.join(repoRoot, "cli/zdb.mjs"), "ZDB_TOKEN"],
    ]) {
      const env = { ...process.env };
      delete env.HEMEFOX_TOKEN;
      delete env.ZDB_TOKEN;
      env[variable] = secretToken;
      lastAuthHeader = "";
      const result = await execFileAsync(process.execPath, [script, "schema", "--url", url], { env });
      assert.equal(lastAuthHeader, `Bearer ${secretToken}`);
      assert.equal(result.stderr, "");
    }

    // 2. --token-file works cleanly with no stderr warning
    lastAuthHeader = "";
    const resFile = await execFileAsync(process.execPath, [
      cliPath,
      "schema",
      "--url",
      url,
      "--token-file",
      tokenFile,
    ]);
    assert.equal(lastAuthHeader, `Bearer ${secretToken}`);
    assert.equal(resFile.stderr, "");

    // 2b. --token-stdin reads bearer token from stdin cleanly with no stderr warning
    lastAuthHeader = "";
    const stdinResult = await new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
      const child = execFile(process.execPath, [cliPath, "schema", "--url", url, "--token-stdin"], (err, stdout, stderr) => {
        if (err) reject(err);
        else resolve({ stdout, stderr });
      });
      child.stdin?.end(`${secretToken}\n`);
    });
    assert.equal(lastAuthHeader, `Bearer ${secretToken}`);
    assert.equal(stdinResult.stderr, "");

    // 3. Legacy --token warns on stderr without leaking token, and redacts token from server errors
    failNext = true;
    let failedStderr = "";
    try {
      await execFileAsync(process.execPath, [cliPath, "schema", "--url", url, "--token", secretToken]);
      assert.fail("Expected CLI to exit non-zero on HTTP 401");
    } catch (err) {
      failedStderr = String((err as { stderr?: string }).stderr ?? "");
    }
    assert.match(failedStderr, /deprecated/i);
    assert.equal(failedStderr.includes(secretToken), false, "CLI stderr must never leak the bearer token");
    assert.match(failedStderr, /REDACTED/);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
    await new Promise<void>((resolve) => mockSrv.close(() => resolve()));
  }
});

// --- Previous-account responses & outbox drains after identity switch ---

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("Stale in-flight query, includedRefs, watch callbacks, and outbox drains cannot pollute new account", async () => {
  const tokenAlice = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "alice",
  });
  const tokenBob = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "bob",
  });

  const alicePrimaryRec: RecordEnvelope = {
    partitionId: "acme",
    path: "/orgs/acme/posts/alice-secret",
    revision: 10n,
    generation: 1n,
    deleted: false,
    payload: { title: "Alice Confidential", authorRef: { __zdbType: "ref", path: "/orgs/acme/users/alice-profile" } },
  };
  const aliceIncludedRec: RecordEnvelope = {
    partitionId: "acme",
    path: "/orgs/acme/users/alice-profile",
    revision: 10n,
    generation: 1n,
    deleted: false,
    payload: { ssn: "000-00-0000" },
  };

  let nextQueryDeferred: ReturnType<typeof createDeferred<QueryResponse>> | null = null;
  let nextMutateDeferred: ReturnType<typeof createDeferred<MutationReceipt>> | null = null;
  const watchCapture: { cb: WatchCallback | null } = { cb: null };
  let unsubscribedCount = 0;

  const transport = new AuthAwareMockTransport();
  const origQuery = transport.executeQuery.bind(transport);
  transport.executeQuery = async (req: QueryRequest): Promise<QueryResponse> => {
    if (nextQueryDeferred) {
      const d = nextQueryDeferred;
      nextQueryDeferred = null;
      return d.promise;
    }
    return origQuery(req);
  };
  const origMutate = transport.executeMutate.bind(transport);
  transport.executeMutate = async (env: MutationEnvelope): Promise<MutationReceipt> => {
    if (nextMutateDeferred) {
      const d = nextMutateDeferred;
      nextMutateDeferred = null;
      transport.sentMutations.push({ subject: transport.currentSubject, env });
      return d.promise;
    }
    return origMutate(env);
  };
  transport.subscribe = async (
    _path: string,
    _kind: SubscriptionKind,
    onEvent: WatchCallback,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }> => {
    watchCapture.cb = onEvent;
    return {
      ack: {
        subscriptionId: 1n,
        cursor: {
          databaseEpoch: 1n,
          partitionId: "acme",
          revision: 10n,
          queryHash: 0n,
          securityVersion: 1n,
          partitionCursors: [],
        },
        snapshot: [],
        deltas: [],
      },
      unsubscribe: async () => {
        unsubscribedCount += 1;
      },
    };
  };

  const client = new OfflineZdbClient({
    url: "ws://127.0.0.1:7654/v1/ws",
    database: "prod",
    transport,
    storage: new MemoryPersistenceAdapter(),
    online: true,
  });

  // 1. Authenticate Alice and attach a watch (captures remote WS callback)
  await client.authenticate(tokenAlice);
  const aliceGen = client.getAuthGeneration();
  const watchDeliveries: Array<ResultEnvelope<ZdbValue | RecordEnvelope[]>> = [];
  const unwatch = await client.at("/orgs/acme/posts/alice-secret").watch((env) => {
    watchDeliveries.push(env);
  });
  assert.ok(watchCapture.cb !== null, "Remote watch callback should be registered");

  // 2. Start Alice's executeQuery AND executeQueryEnvelope (with includedRefs) using deferred promises
  const deferredExec = createDeferred<QueryResponse>();
  nextQueryDeferred = deferredExec;
  const aliceRawQueryPromise = client.executeQuery({
    path: "/orgs/acme/posts/alice-secret",
    exactGet: true,
    includeRefs: ["authorRef"],
  });

  const deferredEnv = createDeferred<QueryResponse>();
  nextQueryDeferred = deferredEnv;
  const aliceEnvQueryPromise = client.at("/orgs/acme/posts/alice-secret").include("authorRef").get();

  // Also start an online Alice mutation that will fail transiently after Bob logs in
  const deferredTransientMut = createDeferred<MutationReceipt>();
  nextMutateDeferred = deferredTransientMut;
  const aliceTransientMutPromise = client
    .at("/orgs/acme/posts/alice-transient")
    .set({ title: "Should Not Enter Bob Outbox" });

  // 3. While Alice's requests are in flight, Bob authenticates on the SAME client!
  await client.authenticate(tokenBob);
  assert.equal(client.getBoundIdentity()?.subject, "bob");
  assert.ok(client.getAuthGeneration() > aliceGen);
  assert.ok(unsubscribedCount >= 1, "Alice remote watch should be detached on identity switch");

  const deliveriesBeforeStale = watchDeliveries.length;

  // 4. Release Alice's deferred responses + delayed WS delta + transient mutation failure
  const aliceResp: QueryResponse = {
    snapshotRevision: 10n,
    databaseEpoch: 1n,
    count: 1n,
    items: [alicePrimaryRec],
    nextPageCursor: null,
    includedRefs: [{ path: aliceIncludedRec.path, status: RefStatus.OK, record: aliceIncludedRec }],
  };
  deferredExec.resolve(aliceResp);
  deferredEnv.resolve(aliceResp);
  deferredTransientMut.reject(new Error("simulated network disconnect"));

  await assert.rejects(
    () => aliceRawQueryPromise,
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  await assert.rejects(
    () => aliceEnvQueryPromise,
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  await assert.rejects(
    () => aliceTransientMutPromise,
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );

  // Fire delayed remote watch delta from Alice's old subscription
  const delayedEvent: WatchEvent = {
    type: "delta",
    subscriptionId: 1n,
    deltas: [
      {
        partitionId: "acme",
        revision: 11n,
        ordinal: 0,
        txId: 1n,
        mutationId: "m-alice-delta",
        recordPath: "/orgs/acme/posts/alice-secret",
        op: ChangeOp.INSERT,
        changedFields: [],
        beforeIndexedFields: ABSENT,
        afterOrDelta: { title: "Alice Delayed Watch Delta" },
      },
    ],
  };
  assert.ok(watchCapture.cb !== null);
  watchCapture.cb(delayedEvent);
  await new Promise((r) => setTimeout(r, 15));

  // Verify direct store-boundary stale generation write is also rejected
  await assert.rejects(
    () => client.getCache().putRecord(alicePrimaryRec, aliceGen),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );

  // Bob's cache, mirror, outbox, watch callbacks, and offline reads must have ZERO Alice data!
  assert.equal(watchDeliveries.length, deliveriesBeforeStale, "Stale watch delta must not notify Bob");
  assert.equal(client.getCache().getRecord("/orgs/acme/posts/alice-secret"), undefined);
  assert.equal(client.getCache().getRecord("/orgs/acme/users/alice-profile"), undefined);
  assert.equal(client.getOutbox().pendingCount(), 0, "Transient Alice mutation must not enqueue into Bob outbox");

  await client.simulateOffline();
  const bobOfflinePrimary = await client.at("/orgs/acme/posts/alice-secret").get();
  assert.equal(bobOfflinePrimary.data, ABSENT);
  const bobOfflineIncluded = await client.at("/orgs/acme/users/alice-profile").get();
  assert.equal(bobOfflineIncluded.data, ABSENT);

  await unwatch();
  await client.close();
});

test("In-flight outbox drain stops immediately when identity switches mid-drain", async () => {
  const tokenAlice = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "alice",
  });
  const tokenBob = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "bob",
  });

  const m1Entered = createDeferred<void>();
  const m1Release = createDeferred<MutationReceipt>();
  const transport = new AuthAwareMockTransport();
  let mutateCalls = 0;
  transport.executeMutate = async (env: MutationEnvelope): Promise<MutationReceipt> => {
    mutateCalls += 1;
    transport.sentMutations.push({ subject: transport.currentSubject, env });
    if (mutateCalls === 1) {
      m1Entered.resolve();
      return m1Release.promise;
    }
    return { revision: 2n, generation: 1n, status: ErrorCode.OK, result: ABSENT };
  };

  const client = new OfflineZdbClient({
    url: "ws://127.0.0.1:7654/v1/ws",
    database: "prod",
    transport,
    storage: new MemoryPersistenceAdapter(),
    online: true,
  });

  await client.authenticate(tokenAlice);
  await client.simulateOffline();
  await client.at("/orgs/acme/posts/alice-m1").set({ title: "M1" });
  await client.at("/orgs/acme/posts/alice-m2").set({ title: "M2" });
  assert.equal(client.getOutbox().pendingCount(), 2);

  // Start Alice's reconnect/drain; wait until M1 is in flight
  const reconnectPromise = client.reconnect();
  await m1Entered.promise;

  // Switch identity to Bob while M1 is suspended!
  await client.authenticate(tokenBob);
  assert.equal(client.getBoundIdentity()?.subject, "bob");
  assert.equal(client.getOutbox().pendingCount(), 0);

  // Reject M1 with a transient error (also tests that M1 is NOT resurrected into Bob's outbox!)
  m1Release.reject(new Error("transient network error after switch"));

  await assert.rejects(
    () => reconnectPromise,
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );

  // M2 must NEVER have been sent (especially never under Bob's subject), and Bob's outbox stays empty!
  assert.equal(mutateCalls, 1, "Second Alice mutation must never be sent after identity switch");
  assert.equal(
    transport.sentMutations.filter((m) => m.subject === "bob").length,
    0,
    "No Alice mutation may ever be sent under Bob's session",
  );
  assert.equal(client.getOutbox().pendingCount(), 0, "Stale transient failure must not re-persist Alice outbox entry");
  assert.equal(client.getCache().getRecord("/orgs/acme/posts/alice-m1"), undefined);

  await client.close();
});

test("Cross-instance shared persistence isolates stale Alice client from Bob across cache, outbox, and reload", async () => {
  const tokenAlice = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "alice",
  });
  const tokenBob = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "bob",
  });

  // Shared persistence adapter (simulating same-origin IndexedDB or shared MemoryPersistenceAdapter across tabs)
  const sharedStorage = new MemoryPersistenceAdapter();

  // Separate transports for Alice and Bob
  const aliceTransport = new AuthAwareMockTransport();
  aliceTransport.records.set("/users/alice/secret", {
    partitionId: "users",
    path: "/users/alice/secret",
    revision: 1n,
    generation: 1n,
    deleted: false,
    payload: { secret: "alice-only-data" },
  });

  let lateAliceQueryDeferred: ReturnType<typeof createDeferred<QueryResponse>> | null = null;
  const origAliceQuery = aliceTransport.executeQuery.bind(aliceTransport);
  aliceTransport.executeQuery = async (req: QueryRequest): Promise<QueryResponse> => {
    if (lateAliceQueryDeferred) {
      const d = lateAliceQueryDeferred;
      lateAliceQueryDeferred = null;
      return d.promise;
    }
    return origAliceQuery(req);
  };

  const bobTransport = new AuthAwareMockTransport();

  // 1. Client A (Alice) initializes on shared storage and caches /users/alice/secret
  const clientA = new OfflineZdbClient({
    url: "ws://127.0.0.1:7654/v1/ws",
    database: "prod",
    token: tokenAlice,
    transport: aliceTransport,
    storage: sharedStorage,
    online: true,
  });
  await clientA.connect();
  const aliceRes = await clientA.at("/users/alice/secret").get();
  assert.deepEqual(aliceRes.data, { secret: "alice-only-data" });

  // Start an in-flight Alice query that will resolve AFTER Bob rebinds the shared adapter
  const lateDeferred = createDeferred<QueryResponse>();
  lateAliceQueryDeferred = lateDeferred;
  const lateAliceQueryPromise = clientA.executeQuery({
    path: "/users/alice/late-secret",
    exactGet: true,
  });

  // 2. Client B (Bob) initializes on the SAME shared adapter (re-binding it to Bob)
  const clientB = new OfflineZdbClient({
    url: "ws://127.0.0.1:7654/v1/ws",
    database: "prod",
    token: tokenBob,
    transport: bobTransport,
    storage: sharedStorage,
    online: true,
  });
  await clientB.connect();
  assert.equal(clientB.getBoundIdentity()?.subject, "bob");
  assert.equal(clientB.getCache().getRecord("/users/alice/secret"), undefined);

  // 3. Stale Client A (Alice) tries to:
  //    (a) apply a late query response / cache a private Alice record
  lateDeferred.resolve({
    snapshotRevision: 2n,
    databaseEpoch: 1n,
    count: 1n,
    items: [
      {
        partitionId: "users",
        path: "/users/alice/late-secret",
        revision: 2n,
        generation: 1n,
        deleted: false,
        payload: { secret: "late-alice-leak" },
      },
    ],
    nextPageCursor: null,
    includedRefs: [],
  });
  await assert.rejects(
    () => lateAliceQueryPromise,
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  assert.equal(clientA.isIdentityLocked(), true, "Stale Alice client must lock itself on ownership loss");

  // Direct stale cache write must also be rejected without touching shared storage
  await assert.rejects(
    () =>
      clientA.getCache().putRecord({
        partitionId: "users",
        path: "/users/alice/direct-leak",
        revision: 3n,
        generation: 1n,
        deleted: false,
        payload: { secret: "direct-alice-leak" },
      }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );

  //    (b) enqueue an offline mutation to /users/bob/hack (both via client API and direct outbox API)
  await clientA.simulateOffline();
  await assert.rejects(
    () => clientA.at("/users/bob/hack").set({ pwned: true }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  await assert.rejects(
    () =>
      clientA.getOutbox().enqueue({
        clientId: "stale-alice",
        mutationId: "m-alice-hack",
        baseRevision: 1n,
        recordGeneration: null,
        op: MutationOp.SET,
        path: "/users/bob/hack",
        payload: { pwned: true },
      }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );

  // 4. Defense-in-depth: even if raw untagged or Alice-owned records/outbox entries somehow exist in storage,
  //    Bob reload (Client B2) MUST ignore & purge them on load and NEVER expose or replay them!
  await sharedStorage.set(
    "records",
    "/users/alice/injected-unowned",
    encodeJsonBytes({
      partitionId: "users",
      path: "/users/alice/injected-unowned",
      revision: 99n,
      generation: 1n,
      deleted: false,
      payload: { secret: "unowned-record" },
    }),
  );
  await sharedStorage.set(
    "records",
    "/users/alice/injected-alice-owned",
    encodeJsonBytes({
      partitionId: "users",
      path: "/users/alice/injected-alice-owned",
      revision: 99n,
      generation: 1n,
      deleted: false,
      payload: { secret: "alice-tagged-record" },
      _ownerIdentityKey: JSON.stringify([
        "ws://127.0.0.1:7654/v1/ws",
        "prod",
        "https://auth.example.com",
        "zdb-api",
        "tenant-1",
        "alice",
      ]),
    }),
  );
  await sharedStorage.set(
    "outbox",
    "m-injected-unowned",
    encodeJsonBytes({
      seq: 1,
      clientId: "stale-alice",
      mutationId: "m-injected-unowned",
      baseRevision: 1n,
      recordGeneration: null,
      op: MutationOp.SET,
      path: "/users/bob/hack",
      payload: { pwned: "unowned" },
      status: "pending",
      attempts: 0,
      createdAtMs: Date.now(),
      updatedAtMs: Date.now(),
    }),
  );
  await sharedStorage.set(
    "outbox",
    "m-injected-alice-owned",
    encodeJsonBytes({
      seq: 2,
      clientId: "stale-alice",
      mutationId: "m-injected-alice-owned",
      baseRevision: 1n,
      recordGeneration: null,
      op: MutationOp.SET,
      path: "/users/bob/hack",
      payload: { pwned: "alice-owned" },
      status: "pending",
      attempts: 0,
      createdAtMs: Date.now(),
      updatedAtMs: Date.now(),
      ownerIdentityKey: JSON.stringify([
        "ws://127.0.0.1:7654/v1/ws",
        "prod",
        "https://auth.example.com",
        "zdb-api",
        "tenant-1",
        "alice",
      ]),
    }),
  );

  // 5. Client B2 (Bob reload on the SAME shared adapter) loads and drains outbox
  const bobTransport2 = new AuthAwareMockTransport();
  const clientB2 = new OfflineZdbClient({
    url: "ws://127.0.0.1:7654/v1/ws",
    database: "prod",
    token: tokenBob,
    transport: bobTransport2,
    storage: sharedStorage,
    online: false,
  });
  await clientB2.init();
  assert.equal(clientB2.isIdentityLocked(), false);
  assert.equal(clientB2.getBoundIdentity()?.subject, "bob");

  // Bob NEVER sees ANY of Alice's private records (cached, late, direct, unowned, or Alice-tagged)
  assert.equal(clientB2.getCache().getRecord("/users/alice/secret"), undefined);
  assert.equal(clientB2.getCache().getRecord("/users/alice/late-secret"), undefined);
  assert.equal(clientB2.getCache().getRecord("/users/alice/direct-leak"), undefined);
  assert.equal(clientB2.getCache().getRecord("/users/alice/injected-unowned"), undefined);
  assert.equal(clientB2.getCache().getRecord("/users/alice/injected-alice-owned"), undefined);
  assert.equal(clientB2.at("/users/alice/secret").getSync().data, ABSENT);
  assert.equal(clientB2.at("/users/alice/late-secret").getSync().data, ABSENT);
  assert.equal(clientB2.at("/users/alice/injected-unowned").getSync().data, ABSENT);
  assert.equal(clientB2.at("/users/alice/injected-alice-owned").getSync().data, ABSENT);

  // Foreign/unowned entries were purged from storage too
  assert.equal(await sharedStorage.get("records", "/users/alice/injected-unowned"), null);
  assert.equal(await sharedStorage.get("records", "/users/alice/injected-alice-owned"), null);
  assert.equal(await sharedStorage.get("outbox", "m-injected-unowned"), null);
  assert.equal(await sharedStorage.get("outbox", "m-injected-alice-owned"), null);

  // Bob reconnects and drains outbox -> ZERO Alice mutations replayed through Bob's transport!
  assert.equal(clientB2.getOutbox().pendingCount(), 0);
  const reportB2 = await clientB2.reconnect();
  assert.equal(reportB2.drain.acked.length, 0);
  assert.equal(bobTransport2.sentMutations.length, 0, "Alice's mutation must NEVER be replayed through Bob's transport");

  await clientB2.close();
  await clientB.close();
  await clientA.close();
});

test("Concurrent authenticate() locks OfflineZdbClient and blocks previous-user outbox replay as next user", async () => {
  const tokenAlice = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "alice",
  });
  const tokenBob = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "bob",
  });
  const tokenCharlie = makeFakeJwt({
    iss: "https://auth.example.com",
    aud: "zdb-api",
    tenant_id: "tenant-1",
    sub: "charlie",
  });

  const transport = new AuthAwareMockTransport();
  let authEntered: ReturnType<typeof createDeferred<void>> | null = null;
  let authRelease: ReturnType<typeof createDeferred<AuthResp>> | null = null;
  let failNextAuth = false;

  const origAuth = transport.authenticate.bind(transport);
  transport.authenticate = async (token: string): Promise<AuthResp> => {
    const parts = token.split(".");
    let sub = token;
    if (parts.length === 3) {
      const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as { sub?: string };
      sub = parsed.sub ?? token;
    }
    // Simulate server switching active principal to `sub` BEFORE AUTH_RESP returns
    transport.currentSubject = sub;
    if (failNextAuth) {
      failNextAuth = false;
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Simulated transport drop after AUTH_REQ(${sub})`);
    }
    if (authRelease) {
      const entered = authEntered;
      const release = authRelease;
      authEntered = null;
      authRelease = null;
      entered?.resolve();
      return release.promise;
    }
    return origAuth(token);
  };

  const client = new OfflineZdbClient({
    url: "ws://127.0.0.1:7654/v1/ws",
    database: "prod",
    transport,
    storage: new MemoryPersistenceAdapter(),
    online: true,
  });

  // 1. Alice authenticates, caches a secret, goes offline, and queues a planted write to a Bob-writable path
  await client.authenticate(tokenAlice);
  await client.getCache().putRecord({
    partitionId: "shared",
    path: "/shared/alice-secret",
    revision: 1n,
    generation: 1n,
    deleted: false,
    payload: { secret: "alice-only" },
  });
  await client.simulateOffline();
  await client.at("/shared/bob-only").set({ pwnedBy: "alice" });
  assert.equal(client.getOutbox().pendingCount(), 1);

  // 2. Start authenticate(Bob) which pauses mid-flight AFTER transport principal switched to Bob
  const enteredAuth = createDeferred<void>();
  const releaseAuth = createDeferred<AuthResp>();
  authEntered = enteredAuth;
  authRelease = releaseAuth;
  const authPromise = client.authenticate(tokenBob);
  await enteredAuth.promise;

  // 3. While authenticate(Bob) is in flight, store MUST be locked and concurrent reconnect()/set()/getSync()/get() MUST fail closed!
  assert.equal(client.isIdentityLocked(), true);
  assert.equal(client.isAuthTransitionInProgress(), true);

  await assert.rejects(
    () => client.reconnect(),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  await assert.rejects(
    () => client.at("/shared/x").set({ v: 1 }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  await assert.rejects(
    () => client.at("/shared/alice-secret").get(),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  assert.throws(
    () => client.at("/shared/alice-secret").getSync(),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  assert.equal(transport.sentMutations.length, 0, "ZERO mutations may be sent while authenticate(Bob) is in flight");

  // 4. Resume authenticate(Bob) -> completes cleanly, quarantines Alice's outbox, wipes Alice's cache
  releaseAuth.resolve({ authenticated: true, subject: "bob", securityVersion: 1n });
  const bobResp = await authPromise;
  assert.equal(bobResp.authenticated, true);
  assert.equal(bobResp.subject, "bob");
  assert.equal(client.isIdentityLocked(), false);
  assert.equal(client.isAuthTransitionInProgress(), false);
  assert.equal(client.getBoundIdentity()?.subject, "bob");
  assert.equal(client.getOutbox().pendingCount(), 0);
  assert.equal(client.getCache().getRecord("/shared/alice-secret"), undefined);
  assert.equal(transport.sentMutations.length, 0, "ZERO of Alice's queued mutations may ever be sent as Bob");

  // 5. Bob reconnects / writes cleanly as Bob
  await client.connect();
  await client.at("/shared/bob-own").set({ author: "bob" });
  assert.equal(transport.sentMutations.length, 1);
  assert.equal(transport.sentMutations[0].subject, "bob");
  assert.equal(transport.sentMutations[0].env.path, "/shared/bob-own");

  // 6. Failed transport.authenticate() MUST keep store locked (fail-closed) until subsequent valid authenticate()
  await client.simulateOffline();
  await client.at("/shared/bob-offline").set({ v: "bob-pending" });
  assert.equal(client.getOutbox().pendingCount(), 1);
  failNextAuth = true;
  await assert.rejects(
    () => client.authenticate(tokenCharlie),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.INTERNAL_ERROR,
  );
  assert.equal(client.isIdentityLocked(), true, "Store must remain locked after transport.authenticate() throws");
  assert.equal(client.isAuthTransitionInProgress(), false);
  await assert.rejects(
    () => client.at("/shared/after-fail").set({ v: 2 }),
    (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED,
  );
  assert.equal(transport.sentMutations.length, 1, "Bob's queued mutation must NOT replay after failed authenticate()");

  // 7. Subsequent valid authenticate(Charlie) succeeds, quarantines Bob's outbox, and unlocks cleanly for Charlie
  await client.authenticate(tokenCharlie);
  assert.equal(client.isIdentityLocked(), false);
  assert.equal(client.getBoundIdentity()?.subject, "charlie");
  assert.equal(client.getOutbox().pendingCount(), 0);
  await client.connect();
  await client.at("/shared/charlie-own").set({ author: "charlie" });
  assert.equal(transport.sentMutations.length, 2);
  assert.equal(transport.sentMutations[1].subject, "charlie");
  assert.equal(transport.sentMutations[1].env.path, "/shared/charlie-own");

  await client.close();
});

test("Kanban proxy enforces MAX_PROXY_BODY_BYTES and returns 413 on oversized POST bodies", async (t) => {
  const kanbanServerPath = path.join(repoRoot, "examples/kanban-realtime/server.mjs");
  const mod = (await import(pathToFileURL(kanbanServerPath).href)) as {
    MAX_PROXY_BODY_BYTES: number;
    proxyToUpstream: (
      req: http.IncomingMessage,
      res: http.ServerResponse,
      reqUrl: URL,
      targetOrigin: string,
      maxBytes?: number,
    ) => Promise<void>;
  };

  assert.equal(mod.MAX_PROXY_BODY_BYTES, 1024 * 1024);

  let upstreamHits = 0;
  let lastUpstreamBody = "";
  const upstreamSrv = http.createServer(async (req, res) => {
    upstreamHits += 1;
    const parts: Buffer[] = [];
    for await (const chunk of req) parts.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    lastUpstreamBody = Buffer.concat(parts).toString("utf8");
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, receivedBytes: lastUpstreamBody.length }));
  });
  await new Promise<void>((resolve) => upstreamSrv.listen(0, "127.0.0.1", () => resolve()));
  const upstreamPort = (upstreamSrv.address() as net.AddressInfo).port;
  const upstreamOrigin = `http://127.0.0.1:${upstreamPort}`;

  const proxySrv = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    await mod.proxyToUpstream(req, res, reqUrl, upstreamOrigin, mod.MAX_PROXY_BODY_BYTES);
  });
  await new Promise<void>((resolve) => proxySrv.listen(0, "127.0.0.1", () => resolve()));
  const proxyPort = (proxySrv.address() as net.AddressInfo).port;
  t.after(() => {
    for (const server of [proxySrv, upstreamSrv]) {
      server.close();
      server.closeAllConnections();
    }
  });

  {
    // 1. Oversized Content-Length (> MAX_PROXY_BODY_BYTES) -> rejected immediately with 413, never forwarded
    const clResp = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: proxyPort,
          method: "POST",
          path: "/admin/query",
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(mod.MAX_PROXY_BODY_BYTES + 1),
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("error", reject);
          res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
          res.on("end", () =>
            resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
          );
        },
      );
      req.on("error", reject);
      req.setTimeout(5000, () => req.destroy(new Error("413 response timed out")));
      req.end(Buffer.alloc(1024, 0x61));
    });
    assert.equal(clResp.status, 413);
    assert.match(clResp.body, /Payload Too Large/);
    assert.equal(upstreamHits, 0, "Oversized Content-Length must never reach upstream");

    // 2. Oversized chunked transfer (no Content-Length) exceeding MAX_PROXY_BODY_BYTES -> 413, never forwarded
    const chunkedResp = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: proxyPort,
          method: "POST",
          path: "/admin/query",
          headers: {
            "Content-Type": "application/json",
            "Transfer-Encoding": "chunked",
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("error", reject);
          res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
          res.on("end", () =>
            resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
          );
        },
      );
      req.on("error", reject);
      req.setTimeout(5000, () => req.destroy(new Error("413 response timed out")));
      const block = Buffer.alloc(64 * 1024, 0x62);
      // 17 * 64 KiB = 1 MiB + 64 KiB > MAX_PROXY_BODY_BYTES
      for (let i = 0; i < 17; i++) {
        if (req.destroyed) break;
        req.write(block);
      }
      if (!req.destroyed) req.end();
    });
    assert.equal(chunkedResp.status, 413);
    assert.match(chunkedResp.body, /Payload Too Large/);
    assert.equal(upstreamHits, 0, "Oversized chunked POST must never reach upstream");

    // 3. Valid POST body within MAX_PROXY_BODY_BYTES succeeds and forwards cleanly
    const validPayload = JSON.stringify({ collection: "/orgs/acme/posts", limit: 10 });
    const okResp = await fetch(`http://127.0.0.1:${proxyPort}/admin/query`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: validPayload,
    });
    assert.equal(okResp.status, 200);
    const okJson = (await okResp.json()) as { ok: boolean; receivedBytes: number };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.receivedBytes, validPayload.length);
    assert.equal(upstreamHits, 1);
    assert.equal(lastUpstreamBody, validPayload);
  }
});
