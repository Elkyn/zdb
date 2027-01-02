import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { ZdbClient } from "../../typescript/src/client.ts";
import { ZdbReactiveStore } from "../src/store.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const serverBin = process.env.HEMEFOX_SERVER_BIN ?? path.join(repoRoot, "build/bin/hemefox");

async function waitForReady(port: number): Promise<void> {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/readyz`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("Hemefox did not become ready");
}

test("ZdbReactiveStore: 0ms optimistic mutations + live multi-client WebSocket sync", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-react-test-"));
  const port = 17800 + Math.floor(Math.random() * 1000);
  const proc = spawn(serverBin, [
    "--mode=single-node",
    `--listen=127.0.0.1:${port}`,
    `--data-dir=${tmpDir}`,
    "--allow-anonymous-dev",
  ]);

  try {
    await waitForReady(port);

    const clientA = new ZdbClient({ url: `ws://127.0.0.1:${port}/ws`, clientId: "react-a" });
    const clientB = new ZdbClient({ url: `ws://127.0.0.1:${port}/ws`, clientId: "react-b" });
    await Promise.all([clientA.connect(), clientB.connect()]);

    const storeA = new ZdbReactiveStore(clientA);
    const storeB = new ZdbReactiveStore(clientB);

    let bUpdates = 0;
    const unsubA = storeA.subscribeQuery("/orgs/acme/posts", { realtime: true }, () => {});
    const unsubB = storeB.subscribeQuery("/orgs/acme/posts", { realtime: true }, () => {
      bUpdates++;
    });

    // Wait for initial query snapshots
    await new Promise((r) => setTimeout(r, 150));

    // Optimistic write on storeA appears synchronously (0ms!) BEFORE server ACK resolves
    const mutPromise = storeA.mutateOptimistic("set", "/orgs/acme/posts/card-1", {
      title: "Instant Optimistic Card",
      status: "todo",
    });

    const immediateSnap = storeA.getQuerySnapshot<{ title: string }>("/orgs/acme/posts", { realtime: true });
    assert.equal(immediateSnap.pendingCount, 1);
    assert.equal(immediateSnap.items.length, 1);
    assert.equal(immediateSnap.items[0].pending, true);
    assert.equal(immediateSnap.items[0].data.title, "Instant Optimistic Card");

    await mutPromise;

    const confirmedSnap = storeA.getQuerySnapshot<{ title: string }>("/orgs/acme/posts", { realtime: true });
    assert.equal(confirmedSnap.pendingCount, 0);
    assert.equal(confirmedSnap.items[0].pending, undefined);

    // Wait briefly for live WS delta to propagate to clientB's storeB
    for (let i = 0; i < 40; i++) {
      const snapB = storeB.getQuerySnapshot<{ title: string }>("/orgs/acme/posts", { realtime: true });
      if (snapB.items.some((it) => it.path === "/orgs/acme/posts/card-1")) break;
      await new Promise((r) => setTimeout(r, 25));
    }

    const snapB = storeB.getQuerySnapshot<{ title: string }>("/orgs/acme/posts", { realtime: true });
    assert.equal(snapB.items.length, 1);
    assert.equal(snapB.items[0].data.title, "Instant Optimistic Card");
    assert.ok(bUpdates > 0);

    unsubA();
    unsubB();
    clientA.close();
    clientB.close();
  } finally {
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ZdbReactiveStore filters optimistic records by where, supports multi-field orderBy and bigint queryKey", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-react-where-"));
  const port = 17900 + Math.floor(Math.random() * 1000);
  const proc = spawn(serverBin, [
    "--mode=single-node",
    `--listen=127.0.0.1:${port}`,
    `--data-dir=${tmpDir}`,
    "--allow-anonymous-dev",
  ]);

  try {
    await waitForReady(port);
    const client = new ZdbClient({ url: `ws://127.0.0.1:${port}/ws`, clientId: "react-where" });
    await client.connect();

    // Register the composite index required by ZDB's zero-unindexed-scan policy
    await client.registerIndex({
      id: 101,
      name: "idx_active_count_group_rank",
      collectionPattern: "/orgs/$orgId/posts/$postId",
      kind: 0,
      fields: [
        { name: "active", direction: "asc" },
        { name: "count", direction: "asc" },
        { name: "group", direction: "asc" },
        { name: "rank", direction: "asc" },
      ],
      state: 1,
    });

    // Seed initial doc before subscribing so refreshQuery exercises b.list() / res.data
    await client.at("/orgs/acme/posts/p1").set({ active: true, group: 1, rank: 20, count: 10n });
    await client.at("/orgs/acme/posts/p2").set({ active: true, group: 1, rank: 10, count: 10n });
    await client.at("/orgs/acme/posts/p3").set({ active: false, group: 1, rank: 1, count: 10n });

    const store = new ZdbReactiveStore(client);
    const opts = {
      where: [
        { field: "active", op: "==" as const, value: true },
        { field: "count", op: "==" as const, value: 10n },
      ],
      orderBy: [
        { field: "group", direction: "asc" as const },
        { field: "rank", direction: "asc" as const },
      ],
      realtime: false,
    };

    // queryKey must handle bigint without throwing TypeError and must not collide with raw string "10n"
    const qk = store.queryKey("/orgs/acme/posts", opts);
    assert.ok(qk.includes('"$t":"bigint"') && qk.includes('"10"'));
    const qkStr = store.queryKey("/orgs/acme/posts", {
      ...opts,
      where: [
        { field: "active", op: "==" as const, value: true },
        { field: "count", op: "==" as const, value: "10n" },
      ],
    });
    assert.notEqual(qk, qkStr);

    const unsub = store.subscribeQuery("/orgs/acme/posts", opts, () => {});
    for (let i = 0; i < 40; i++) {
      const s = store.getQuerySnapshot("/orgs/acme/posts", opts);
      if (!s.loading) break;
      await new Promise((r) => setTimeout(r, 25));
    }

    const loaded = store.getQuerySnapshot<{ rank: number }>("/orgs/acme/posts", opts);
    assert.equal(loaded.error, null);
    assert.equal(loaded.items.length, 2);
    assert.equal(loaded.items[0].path, "/orgs/acme/posts/p2");
    assert.equal(loaded.items[1].path, "/orgs/acme/posts/p1");

    // Optimistic mutation with active: false MUST NOT appear in active == true query!
    const mutP = store.mutateOptimistic("set", "/orgs/acme/posts/p4", {
      active: false,
      group: 1,
      rank: 5,
      count: 10n,
    });
    const afterOpt = store.getQuerySnapshot("/orgs/acme/posts", opts);
    assert.equal(afterOpt.items.length, 2);
    assert.ok(!afterOpt.items.some((it) => it.path === "/orgs/acme/posts/p4"));
    await mutP;

    unsub();
    client.close();
  } finally {
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ZdbReactiveStore purges previous account records immediately on client.authenticate() switch", async () => {
  const crypto = await import("node:crypto");
  const jwtSecret = "react-pass3-account-switch-hs256-secret!";

  const signJwt = (payload: Record<string, unknown>): string => {
    const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT", kid: "default" })).toString("base64url");
    const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const sig = crypto.createHmac("sha256", jwtSecret).update(`${h}.${p}`).digest("base64url");
    return `${h}.${p}.${sig}`;
  };

  const nowSec = Math.floor(Date.now() / 1000);
  const adminToken = signJwt({ sub: "ops", role: "admin", exp: nowSec + 3600 });
  const aliceToken = signJwt({ sub: "alice", exp: nowSec + 3600 });
  const bobToken = signJwt({ sub: "bob", exp: nowSec + 3600 });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-react-auth-switch-"));
  const port = 18100 + Math.floor(Math.random() * 800);
  const proc = spawn(serverBin, [
    "--mode=single-node",
    `--listen=127.0.0.1:${port}`,
    `--data-dir=${tmpDir}`,
    `--jwt-hs256-secret=${jwtSecret}`,
  ]);

  try {
    await waitForReady(port);

    // Register owner-only RLS policy on /orgs/$orgId/posts/$postId
    const rlsRes = await fetch(`http://127.0.0.1:${port}/admin/rls`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        pattern: "/orgs/$orgId/posts/$postId",
        can_get: "record.owner == auth.uid || record.public == true",
        can_list: "record.owner == auth.uid || record.public == true",
        can_create: "newRecord.owner == auth.uid",
        can_update: "record.owner == auth.uid",
      }),
    });
    assert.equal(rlsRes.status, 200);

    // Reuse a SINGLE ZdbClient + ZdbReactiveStore across Alice -> Bob account switch
    const client = new ZdbClient({ url: `ws://127.0.0.1:${port}/ws`, clientId: "shared-browser" });
    await client.connect();
    await client.authenticate(aliceToken);

    // Seed Alice's private note
    await client.at("/orgs/acme/posts/n1").set({ owner: "alice", public: false, secret: "ALICE_PRIVATE_NOTE" });

    const store = new ZdbReactiveStore(client);
    const unsub = store.subscribeQuery("/orgs/acme/posts", { realtime: true }, () => {});

    for (let i = 0; i < 40; i++) {
      const s = store.getQuerySnapshot<{ secret: string }>("/orgs/acme/posts", { realtime: true });
      if (!s.loading && s.items.length === 1) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    const aliceSnap = store.getQuerySnapshot<{ secret: string }>("/orgs/acme/posts", { realtime: true });
    assert.equal(aliceSnap.items.length, 1);
    assert.equal(aliceSnap.items[0].data.secret, "ALICE_PRIVATE_NOTE");

    // Switch identity to Bob on the SAME client while the React query listener remains active!
    const authPromise = client.authenticate(bobToken);

    // Synchronously BEFORE auth even finishes, Alice's protected records MUST already be purged!
    const midSwitchSnap = store.getQuerySnapshot<{ secret: string }>("/orgs/acme/posts", { realtime: true });
    assert.equal(midSwitchSnap.items.length, 0);
    assert.equal(midSwitchSnap.loading, true);

    await authPromise;

    // Wait for Bob's fresh query to finish -> MUST see 0 items (never Alice's note!)
    for (let i = 0; i < 40; i++) {
      const s = store.getQuerySnapshot<{ secret: string }>("/orgs/acme/posts", { realtime: true });
      if (!s.loading) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    const bobSnap = store.getQuerySnapshot<{ secret: string }>("/orgs/acme/posts", { realtime: true });
    assert.equal(bobSnap.error, null);
    assert.equal(bobSnap.items.length, 0);

    unsub();
    store.dispose();
    await client.close();
  } finally {
    proc.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
