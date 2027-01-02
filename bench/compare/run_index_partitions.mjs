#!/usr/bin/env node
// Isolate the cost of idle partitions. The timed request always updates the same row.
import assert from "node:assert/strict";
import { barrierTotals, barrierWindow } from "./file_barriers.mjs";
import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { arch, cpus, platform, release } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { summarize } from "./check_gateway_load.mjs";
import { sourceId, binaryInfo, verifyBuild, verifySource } from "./source_id.mjs";
import { storageInfo } from "./host_info.mjs";
import { HemefoxClient } from "../../sdks/typescript/src/client.ts";

const root = fileURLToPath(new URL("../..", import.meta.url));
const bin = resolve(process.env.HEMEFOX_SERVER_BIN ?? join(root, "build/bin/hemefox"));
const small = process.argv.includes("--smoke");
const counts = small ? [1, 65] : [1, 32, 256, 1024, 1024, 256, 32, 1];
const warmup = small ? 4 : 32;
const rounds = small ? 16 : 256;
const now = () => process.hrtime.bigint();
const row = i => ({
  text: "fresh copper " + String(i).padStart(4, "0"),
  emb: Array.from({ length: 16 }, (_, j) => (i + j) % 9 + 1),
  owner: "alice",
});
const path = n => "/p" + String(n).padStart(4, "0") + "/item";
const body = (n, i) => JSON.stringify({
  clientId: "writer", mutationId: String(n).padStart(4, "0") + "-" + String(i).padStart(4, "0"),
  op: "set", path: path(n), value: row(i),
});
const size = Buffer.byteLength(body(0, 0));

function token(secret, role, sub) {
  const encode = x => Buffer.from(JSON.stringify(x)).toString("base64url");
  const iat = Math.floor(Date.now() / 1000);
  const header = encode({ alg: "HS256", typ: "JWT" });
  const payload = encode({ role, roles: [role], sub, iat, exp: iat + 3600, iss: "scale", aud: "local" });
  const value = header + "." + payload;
  return value + "." + createHmac("sha256", secret).update(value).digest("base64url");
}

const scopes = ["/p0000", "/$bucket/$id"];
const seedVisits = (scope, n) => scope === scopes[0] ? 1 : n;

async function run(dir, n, scope) {
  const socket = createServer();
  socket.listen(0, "127.0.0.1");
  await once(socket, "listening");
  const host = "127.0.0.1:" + socket.address().port;
  socket.close();
  await once(socket, "close");
  const secret = randomBytes(48).toString("base64url");
  await writeFile(join(dir, "key"), secret, { mode: 0o600 });
  const admin = token(secret, "admin", "admin");
  const member = token(secret, "member", "alice");
  const child = spawn(bin, ["--mode=single-node", "--listen=" + host, "--data-dir=" + join(dir, "db"),
    "--jwt-issuer=scale", "--jwt-audience=local", "--jwt-hs256-secret-file=" + join(dir, "key")],
    { cwd: dir, stdio: ["ignore", "ignore", "inherit"] });
  const stopped = once(child, "close");
  const send = async (route, text, jwt = admin, status = 200) => {
    const response = await fetch("http://" + host + route, {
      method: text ? "POST" : "GET", body: text, signal: AbortSignal.timeout(10000),
      headers: { authorization: "Bearer " + jwt, "content-type": "application/json" },
    });
    const result = await response.json();
    assert.equal(response.status, status, route + " " + JSON.stringify(result));
    return result;
  };
  const reader = new HemefoxClient({ url: "ws://" + host + "/ws", token: member,
    clientId: "reader", autoReconnect: false, requestTimeoutMs: 10000 });
  try {
    for (let i = 0; ; i++) {
      assert(child.exitCode == null && child.signalCode == null, "server exited");
      try { if ((await send("/readyz")).ready) break; } catch (e) { if (i >= 119) throw e; }
      assert(i < 120, "readiness timeout");
      await wait(50);
    }
    await send("/admin/rls", JSON.stringify({
      pattern: "/$bucket/$id", can_get: "record.owner == auth.uid", can_list: "record.owner == auth.uid",
      can_create: "newRecord.owner == auth.uid", can_update: "record.owner == auth.uid && newRecord.owner == auth.uid",
      can_delete: "false",
    }));
    for (const definition of [
      { name: "terms", id: 41, kind: "fulltext", fields: ["text"] },
      { name: "vectors", id: 42, kind: "vector", fields: ["emb"], dimensions: 16, m: 8,
        ef_construction: 32, metric: "cosine" },
    ]) {
      const result = await send("/admin/index", JSON.stringify({ collection_pattern: scope, ...definition }));
      assert.equal(result.id, definition.id);
      assert.equal(result.state, "ready");
    }
    const put = async (bucket, i) => {
      const text = body(bucket, i);
      assert.equal(Buffer.byteLength(text), size);
      const start = now();
      const response = await send("/v1/mutate", text, member);
      const us = Math.round(Number(now() - start) / 1000);
      assert(!response.replayed && response.ok);
      assert.equal(response.revision, i + 1);
      return us;
    };
    for (let bucket = 0; bucket < n; bucket++) await put(bucket, 0);
    await send("/v1/mutate", body(0, 1), token(secret, "member", "bob"), 403);
    await reader.connect();
    assert.equal((await reader.at(path(n - 1)).get()).data.text, row(0).text);
    for (let i = 1; i <= warmup; i++) await put(0, i);
    const before = await send("/metrics?format=json");
    const samples = [];
    for (let i = 1; i <= rounds; i++) samples.push(await put(0, i + warmup));
    const after = await send("/metrics?format=json");
    const replay = await send("/v1/mutate", body(0, rounds + warmup), member);
    const final = await send("/metrics?format=json");
    assert.equal(replay.replayed, true);
    assert.equal(replay.revision, rounds + warmup + 1);
    assert.equal((await reader.at(path(0)).get()).data.text, row(warmup + rounds).text);
    assert.equal(before.search_partitions_total, seedVisits(scope, n) + warmup);
    assert.equal(after.search_partitions_total - before.search_partitions_total, rounds);
    assert.equal(final.search_partitions_total, after.search_partitions_total);
    assert.equal(final.fulltext_catchup_errors_total, 0);
    assert.equal(final.vector_catchup_errors_total, 0);
    // These checks run outside the timed loop. Read the last update by
    // both indexes and, for a wildcard definition, an idle partition too.
    const checked = [];
    for (const bucket of new Set([0, seedVisits(scope, n) - 1])) {
      const expected = row(bucket ? 0 : rounds + warmup);
      const collection = reader.collection(path(bucket).split("/item")[0]);
      const textHits = await collection.fulltext("text", expected.text).get();
      const vectorHits = await collection.nearVector("emb", expected.emb, { metric: "cosine" }).get();
      for (const hits of [textHits, vectorHits]) {
        assert.deepEqual(hits.map(hit => hit.path), [path(bucket)]);
        assert.equal(hits[0].payload.text, expected.text);
        assert.deepEqual(hits[0].payload.emb, expected.emb);
      }
      checked.push(path(bucket));
    }
    return { partitions: n, scope, checked, file_barriers: barrierWindow(before, after),
      before: before.search_partitions_total,
      after: after.search_partitions_total, replay: final.search_partitions_total,
      visits: after.search_partitions_total - before.search_partitions_total,
      errors: [final.fulltext_catchup_errors_total, final.vector_catchup_errors_total],
      revision: replay.revision, us: summarize(samples), samples_us: samples };
  } finally {
    await reader.close().catch(() => {});
    if (child.exitCode == null && child.signalCode == null) {
      child.kill("SIGTERM");
      const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
      await stopped.finally(() => clearTimeout(timer));
    }
  }
}

function verify(report, smoke, historical = false) {
  assert.equal(report.rounds, smoke ? 16 : 256);
  assert.equal(report.warmup, smoke ? 4 : 32);
  assert.equal(report.request_bytes, size);
  const expected = smoke ? [1, 65] : [1, 32, 256, 1024, 1024, 256, 32, 1];
  assert.deepEqual(report.runs.map(r => [r.scope, r.partitions]),
    scopes.flatMap(scope => expected.map(n => [scope, n])));
  for (const item of report.runs) {
    if (!historical || report.format === 2 || item.file_barriers) {
      barrierTotals([item.file_barriers], report.platform[0], report.rounds);
    }
    const seeded = seedVisits(item.scope, item.partitions);
    assert.deepEqual(item.checked, [...new Set([path(0), path(seeded - 1)])]);
    assert.deepEqual(item.errors, [0, 0]);
    assert.equal(item.before, seeded + report.warmup);
    assert.equal(item.after - item.before, item.visits);
    assert.equal(item.replay, item.after);
    assert.equal(item.samples_us.length, report.rounds);
    assert.equal(item.visits, report.rounds);
    assert.equal(item.revision, report.rounds + report.warmup + 1);
    assert(item.samples_us.every(x => Number.isSafeInteger(x) && x > 0));
    assert.deepEqual(summarize(item.samples_us), item.us);
  }
}

if (process.argv[2] === "--verify") {
  const historical = process.argv[4] === "--historical";
  assert.equal(process.argv.length, historical ? 5 : 4, "usage: run_index_partitions.mjs --verify file.json [--historical]");
  const report = JSON.parse(await readFile(process.argv[3], "utf8"));
  assert.equal(report.source.dirty, false);
  assert.match(report.source.commit, /^[0-9a-f]{40}$/);
  assert.match(report.binary_sha256, /^[0-9a-f]{64}$/);
  verifyBuild(report, "hemefox");
  verifySource(report, { historical });
  verify(report, false, historical);
  console.log("Verified", report.runs.length * report.rounds, "measured writes");
} else {
  assert(process.argv.length === (small ? 3 : 2));
  await mkdir(join(root, "build"), { recursive: true });
  const source = sourceId();
  const binary = binaryInfo(bin, "hemefox", source);
  const report = { format: 2, source, ...binary,
    cpu: cpus()[0].model, platform: [platform(), arch(), release()], storage: storageInfo(join(root, "build")),
    transport: "loopback HTTP JSON, HS256, owner RLS", node: process.version,
    durability: platform() === "darwin" ? "F_FULLFSYNC" : "fdatasync", rounds, warmup, request_bytes: size, runs: [] };
  for (const scope of scopes) for (const n of counts) {
    const dir = await mkdtemp(join(root, "build/index-load-"));
    try { report.runs.push(await run(dir, n, scope)); } finally { await rm(dir, { recursive: true, force: true }); }
  }
  assert.deepEqual(binaryInfo(bin, "hemefox", sourceId()), binary);
  verify(report, small);
  console.log(JSON.stringify(report, null, 2));
}
