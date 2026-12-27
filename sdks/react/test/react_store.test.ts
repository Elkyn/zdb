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
const serverBin = path.join(repoRoot, "zig-out/bin/zdb-server");

async function waitForReady(port: number): Promise<void> {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/readyz`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("zdb-server did not become ready");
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
