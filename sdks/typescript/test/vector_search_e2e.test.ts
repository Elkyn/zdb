import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { ZdbClient } from "../src/client.ts";
import { ErrorCode, IndexKind, VectorMetric, ZdbError } from "../src/types.ts";
import { encodeQueryReq, decodeFrame, encodeAdminIndexReq } from "../src/wire.ts";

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

function packF32(values: number[]): Uint8Array {
  const buf = new ArrayBuffer(values.length * 4);
  const view = new DataView(buf);
  for (let i = 0; i < values.length; i++) view.setFloat32(i * 4, values[i], true);
  return new Uint8Array(buf);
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

test("Vector wire encoding validates NaN/Inf/empty dims and encodes trailing extension", () => {
  const frame = encodeQueryReq(42, {
    path: "/orgs/acme/docs",
    vector: {
      field: "embedding",
      values: new Float32Array([1, 0, -0.5, 0.25]),
      metric: "cosine",
      efSearch: 64,
      maxDistance: 0.4,
    },
    limit: 5,
  });
  const decoded = decodeFrame(frame);
  assert.equal(decoded.header.requestId, 42);
  assert.ok(decoded.payload.length > 20);

  assert.throws(() =>
    encodeQueryReq(43, {
      path: "/orgs/acme/docs",
      vector: { field: "embedding", values: [Number.NaN, 1.0] },
    }),
  );
  assert.throws(() =>
    encodeQueryReq(44, {
      path: "/orgs/acme/docs",
      vector: { field: "embedding", values: [] },
    }),
  );

  const idxFrame = encodeAdminIndexReq(45, 0, {
    id: 0,
    name: "idx_vec",
    collectionPattern: "/orgs/$orgId/docs/$id",
    kind: IndexKind.VECTOR,
    dimensions: 8,
    metric: VectorMetric.COSINE,
    fields: [{ name: "embedding" }],
  });
  assert.ok(idxFrame.length > 30);
});

test("End-to-end live Vector Search: INDEX_REQUIRED -> ensureIndex -> HNSW + Hybrid + RLS + Packed f32 + HTTP", {
  skip: !fs.existsSync(SERVER_BIN),
}, async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-vec-e2e-"));
  const port = 19100 + Math.floor(Math.random() * 800);
  const jwtSecret = "zdb-vector-e2e-hs256-secret-key-32bytes!";
  const secretFile = path.join(tmpDir, "jwt.sec");
  fs.writeFileSync(secretFile, jwtSecret, { mode: 0o600 });

  const srv = spawn(SERVER_BIN, [
    `--data-dir=${path.join(tmpDir, "data")}`,
    `--listen=127.0.0.1:${port}`,
    `--jwt-hs256-secret-file=${secretFile}`,
    "--jwt-issuer=zdb-vec",
    "--jwt-audience=zdb",
  ], { stdio: "ignore" });

  try {
    await waitReady(port);
    const now = Math.floor(Date.now() / 1000);
    const adminJwt = signHs256({ sub: "admin", role: "admin", roles: ["admin"], iss: "zdb-vec", aud: "zdb", iat: now, exp: now + 3600 }, jwtSecret);
    const aliceJwt = signHs256({ sub: "alice", role: "member", iss: "zdb-vec", aud: "zdb", iat: now, exp: now + 3600 }, jwtSecret);
    const bobJwt = signHs256({ sub: "bob", role: "member", iss: "zdb-vec", aud: "zdb", iat: now, exp: now + 3600 }, jwtSecret);

    // Register per-owner RLS policy on /orgs/$orgId/notes/$id
    const rlsRes = await adminPost(port, "/admin/rls", {
      pattern: "/orgs/$orgId/notes/$id",
      can_get: 'record.owner == auth.uid || auth.uid == "admin"',
      can_list: 'record.owner == auth.uid || auth.uid == "admin"',
      can_create: 'newRecord.owner == auth.uid || auth.uid == "admin"',
      can_update: 'record.owner == auth.uid || auth.uid == "admin"',
      can_delete: 'record.owner == auth.uid || auth.uid == "admin"',
    }, adminJwt);
    assert.equal(rlsRes.status, 200, rlsRes.text);

    const admin = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "vec-admin", autoReconnect: false });
    const alice = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "vec-alice", autoReconnect: false });
    const bob = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "vec-bob", autoReconnect: false });
    await Promise.all([admin.connect(), alice.connect(), bob.connect()]);
    await Promise.all([admin.authenticate(adminJwt), alice.authenticate(aliceJwt), bob.authenticate(bobJwt)]);

    try {
      // Seed documents: Alice has vectors very close to [1,0,0,0]; Bob has vectors using BOTH JSON arrays and packed f32 bytes
      await alice.doc("/orgs/acme/notes/a_exact").set({ owner: "alice", tag: "secret", title: "zig database", embedding: [1, 0, 0, 0] });
      await alice.doc("/orgs/acme/notes/a_near").set({ owner: "alice", tag: "secret", title: "zig storage", embedding: [0.98, 0.2, 0, 0] });
      await bob.doc("/orgs/acme/notes/b_close").set({ owner: "bob", tag: "guide", title: "zig vector search", embedding: [0.9, 0.43, 0, 0] });
      await bob.doc("/orgs/acme/notes/b_packed").set({ owner: "bob", tag: "guide", title: "zig hnsw packed", embedding: packF32([0.8, 0.6, 0, 0]) });
      await bob.doc("/orgs/acme/notes/b_far").set({ owner: "bob", tag: "other", title: "cooking recipe", embedding: [0, 0, 0, 1] });

      // 1. In prod mode (unindexed_scan_threshold=0), unindexed nearVector MUST fail closed with INDEX_REQUIRED + SuggestedIndex
      let suggested: any = null;
      try {
        await bob.collection("/orgs/acme/notes").nearVector("embedding", [1, 0, 0, 0]).limit(3).list();
        assert.fail("Expected INDEX_REQUIRED in prod mode before vector index exists");
      } catch (err) {
        assert.ok(err instanceof ZdbError);
        assert.equal(err.code, ErrorCode.INDEX_REQUIRED);
        assert.ok(err.suggestedIndex, "Expected actionable suggestedIndex");
        assert.equal(err.suggestedIndex.kind, "vector");
        assert.equal(err.suggestedIndex.dimensions, 4);
        assert.equal(err.suggestedIndex.metric, "cosine");
        suggested = err.suggestedIndex;
      }

      // 2. One-liner: create vector index straight from err.suggestedIndex via binary WS ensureIndex!
      await admin.ensureIndex(suggested);

      // 3. Indexed HNSW + RLS isolation: Bob MUST NOT see Alice's closer vectors (a_exact, a_near), MUST see b_close < b_packed < b_far!
      const bobEnv = await bob
        .collection<{ owner: string; tag: string; title: string }>("/orgs/acme/notes")
        .nearVector("embedding", new Float32Array([1, 0, 0, 0]), { metric: "cosine", efSearch: 64 })
        .limit(3)
        .list();

      assert.equal(bobEnv.data.length, 3);
      assert.deepEqual(
        bobEnv.data.map((r) => r.path),
        ["/orgs/acme/notes/b_close", "/orgs/acme/notes/b_packed", "/orgs/acme/notes/b_far"],
      );
      assert.ok(bobEnv.distances && bobEnv.distances.length === 3);
      assert.ok(bobEnv.distances[0] < bobEnv.distances[1]);
      assert.ok(bobEnv.distances[1] < bobEnv.distances[2]);
      assert.equal(bobEnv.data[0].distance, bobEnv.distances[0]);
      assert.ok(bobEnv.distances[2] > 0.99);

      // 4. maxDistance threshold filter + hybrid scalar where() + fulltext() + nearVector()
      const hybrid = await bob
        .collection<{ owner: string; tag: string; title: string }>("/orgs/acme/notes")
        .where("tag", "==", "guide")
        .fulltext("title", "hnsw")
        .nearVector("embedding", [1, 0, 0, 0], { metric: "cosine", maxDistance: 0.5 })
        .limit(5)
        .list();
      assert.equal(hybrid.data.length, 1);
      assert.equal(hybrid.data[0].path, "/orgs/acme/notes/b_packed");

      // 5. Unauthorized / zero-result vector query on same indexed collection -> 0 results AND snapshot_revision === 0n (zero revision oracle!)
      const charlieJwt = signHs256({ sub: "charlie", role: "member", iss: "zdb-vec", aud: "zdb", iat: now, exp: now + 3600 }, jwtSecret);
      const charlie = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "vec-charlie", autoReconnect: false });
      await charlie.connect();
      await charlie.authenticate(charlieJwt);
      try {
        const charlieRes = await charlie.collection("/orgs/acme/notes").nearVector("embedding", [1, 0, 0, 0]).limit(5).list();
        assert.equal(charlieRes.data.length, 0);
        assert.equal(charlieRes.revision, 0n);
      } finally {
        await charlie.close();
      }

      // 6. HTTP POST /admin/query with vector returns distance on each item & vector_index_scan explain
      const httpQ = await adminPost(port, "/admin/query", {
        collection: "/orgs/acme/notes",
        vector: { field: "embedding", values: [1, 0, 0, 0], metric: "cosine", max_distance: 0.15 },
        limit: 5,
      }, adminJwt);
      assert.equal(httpQ.status, 200, httpQ.text);
      assert.equal(httpQ.json.explain.plan_kind, "vector_index_scan");
      assert.equal(httpQ.json.items.length, 3);
      assert.equal(httpQ.json.items[0].path, "/orgs/acme/notes/a_exact");
      assert.ok(typeof httpQ.json.items[0].distance === "number" && httpQ.json.items[0].distance < 1e-4);
    } finally {
      await Promise.all([admin.close(), alice.close(), bob.close()]);
    }
  } finally {
    srv.kill("SIGTERM");
    await new Promise((r) => srv.once("exit", r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Dev mode zero-config unindexed SIMD vector search works without creating an index", {
  skip: !fs.existsSync(SERVER_BIN),
}, async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-vec-dev-"));
  const port = 19900 + Math.floor(Math.random() * 800);
  const srv = spawn(SERVER_BIN, [
    `--data-dir=${path.join(tmpDir, "data")}`,
    `--listen=127.0.0.1:${port}`,
    "--dev",
  ], { stdio: "ignore" });

  try {
    await waitReady(port);
    const c = new ZdbClient({ url: `ws://127.0.0.1:${port}/v1/ws`, clientId: "vec-dev", autoReconnect: false });
    await c.connect();
    try {
      await c.doc("/items/i1").set({ name: "close", vec: [1, 0, 0] });
      await c.doc("/items/i2").set({ name: "far", vec: [0, 0, 1] });
      const res = await c.collection("/items").nearVector("vec", [0.99, 0.1, 0], { metric: "l2" }).limit(2).list();
      assert.equal(res.data.length, 2);
      assert.equal(res.data[0].path, "/items/i1");
      assert.equal(res.data[1].path, "/items/i2");
      assert.ok(res.distances && res.distances[0] < res.distances[1]);
    } finally {
      await c.close();
    }
  } finally {
    srv.kill("SIGTERM");
    await new Promise((r) => srv.once("exit", r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
