#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { cpus, arch, platform, release, totalmem } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { HemefoxClient } from "../../sdks/typescript/src/client.ts";
import { ErrorCode, MutationOp } from "../../sdks/typescript/src/types.ts";
import { MemoryStorage, OfflineZdbClient } from "../../sdks/typescript/src/offline/index.ts";
import { storageInfo } from "./host_info.mjs";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const sizes = [100, 1000, 10000];
const repeats = 5;
const diagnostic = process.argv[2] === "--diagnostic";
const verify = process.argv[2] === "--verify";
const spec = {
  name: "idle-reconnect-v1", transport: "WebSocket, IPv4 loopback, no TLS", client: "TypeScript",
  access: "HS256 JWT, owner get/list/create, default budgets", cache: "MemoryStorage",
  setup: "50 record commits, 128 ASCII bytes of data plus owner, warm journal bootstrap",
  scope: "fresh socket through atomic publication, no active watches, no writes in timed interval",
  warmups: 1, repeats, sizes,
};

function validate(report) {
  assert.deepEqual(report.spec, spec);
  assert.equal(report.samples.length, sizes.length * repeats);
  assert.match(report.node, /^v[0-9]+/);
  assert.ok(report.cpu && report.os && report.memory_bytes > 0 && report.storage.filesystem && report.storage.medium);
  for (const count of sizes) {
    const trials = report.samples.filter(s => s.cached === count);
    assert.deepEqual(trials.map(t => t.trial), [1, 2, 3, 4, 5]);
    for (const t of trials) {
      assert.equal(t.reads, count);
      assert.equal(t.high_water, 8);
      assert.equal(t.pulls, 1);
      assert.equal(t.checked, count);
      assert.equal(t.cursor, String(count / 50));
      assert.ok(t.ms > 0 && Number.isFinite(t.ms));
    }
    const median = trials.map(t => t.ms).sort((a, b) => a - b)[2];
    console.error(count + " records, median " + median.toFixed(3) + " ms");
  }
}

if (verify) {
  const historical = process.argv[4] === "--historical";
  assert.equal(process.argv.length, historical ? 5 : 4);
  const report = JSON.parse(await readFile(process.argv[3], "utf8"));
  verifyBuild(report, "hemefox");
  verifySource(report, { historical });
  validate(report);
  process.exit(0);
}
assert(process.argv.length === 2 || (diagnostic && process.argv.length === 3),
  "usage: run_idle_reconnect.mjs [--diagnostic | --verify report.json [--historical]]");
const started = new Date().toISOString();
const bin = resolve(process.env.HEMEFOX_SERVER_BIN ?? "build/bin/hemefox");
const source = sourceId();
const report = {
  spec, started, source, ...binaryInfo(bin, "hemefox", source), node: process.version,
  os: [platform(), release(), arch()].join(" "), cpu: cpus()[0].model, memory_bytes: totalmem(),
  samples: [],
};
if (!diagnostic) verifyBuild(report, "hemefox");
const key = randomBytes(48).toString("base64url");
function token(sub, role) {
  const iat = Math.floor(Date.now() / 1000);
  const part = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const body = part({ alg: "HS256", typ: "JWT" }) + "." +
    part({ sub, role, roles: [role], iss: "reconnect", aud: "local", iat, exp: iat + 1800 });
  return body + "." + createHmac("sha256", key).update(body).digest("base64url");
}

const listener = createServer().listen(0, "127.0.0.1");
await once(listener, "listening");
const endpoint = "127.0.0.1:" + listener.address().port;
listener.close();
await once(listener, "close");
const url = "ws://" + endpoint + "/ws";
const user = "reader";
const payload = { owner: user, data: "x".repeat(128) };
const errors = [];
const open = async (id, sub = user) => {
  const socket = new HemefoxClient({
    url, token: token(sub, "member"), autoReconnect: false, clientId: id,
    onError: err => errors.push(err),
  });
  try {
    await socket.connect();
    assert.equal(socket.getLastAuthResp()?.subject, sub);
    return socket;
  } catch (err) {
    await socket.close();
    throw err;
  }
};

async function run(cached) {
  const id = "n" + cached;
  const name = i => "/" + id + "/" + String(i).padStart(5, "0");
  const policy = await fetch("http://" + endpoint + "/admin/rls", {
    method: "POST", headers: { authorization: "Bearer " + token("operator", "admin"), "content-type": "application/json" },
    body: JSON.stringify({ pattern: "/" + id + "/$id", can_get: "record.owner == auth.uid",
      can_list: "record.owner == auth.uid", can_create: "newRecord.owner == auth.uid",
      can_update: "false", can_delete: "false" }), signal: AbortSignal.timeout(5000),
  });
  assert.equal(policy.status, 200, await policy.text());
  const writer = await open("seed");
  let revision;
  try {
    for (let start = 0; start < cached; start += 50) {
      const receipt = await writer.executeTx({
        partitionId: id, clientId: "seed", mutationId: id + "-" + start,
        ops: Array.from({ length: 50 }, (_, i) => ({ path: name(start + i), op: MutationOp.SET, payload })),
      });
      assert.equal(receipt.status, ErrorCode.OK);
      revision = receipt.revision;
    }
  } finally { await writer.close(); }
  assert.equal(revision, BigInt(cached / 50));
  const other = await open("control", "other");
  try {
    const denied = await other.executeQuery({ path: name(0), exactGet: true });
    assert.equal(denied.items.length, 0);
    assert.equal(denied.snapshotRevision, 0n);
  } finally { await other.close(); }

  let socket, active = 0, sample;
  const transport = {
    defaultClientId: "cache", url,
    async connect() { socket = await open("cache"); },
    getLastAuthResp() { return socket?.getLastAuthResp() ?? null; },
    async pullChanges(...args) {
      const result = await socket.pullChanges(...args);
      if (sample) {
        sample.pulls++;
        assert(result.snapshotRequired && !result.events.length && !result.hasMore);
        assert.equal(result.currentRevision, revision);
      }
      return result;
    },
    async executeQuery(req) {
      assert(req.exactGet);
      sample.reads++;
      sample.high_water = Math.max(sample.high_water, ++active);
      try { return await socket.executeQuery(req); }
      finally { active--; }
    },
  };
  const offline = new OfflineZdbClient({ transport, storage: new MemoryStorage(), clientId: "cache", online: false });
  try {
    await offline.reconnect();
    const cache = offline.getCache();
    let rev = 0n, ordinal;
    for (let pages = 0; ; pages++) {
      assert(pages < 32, "unexpected bootstrap pagination");
      const page = await socket.pullChanges(id, rev, undefined, ordinal);
      assert(page.events.length && !page.snapshotRequired && page.events.every(e => e.generation === 1n));
      const { nextCheckpoint } = await cache.applySyncPullPage(id, page);
      rev = nextCheckpoint.revision;
      ordinal = nextCheckpoint.ordinal ?? undefined;
      if (!page.hasMore) break;
    }
    assert.equal(rev, revision);
    assert.equal(cache.getAllRecords().length, cached);
    for (let trial = 0; trial <= repeats; trial++) {
      await socket.close();
      socket = undefined;
      sample = { cached, trial, reads: 0, high_water: 0, pulls: 0 };
      const start = performance.now();
      const outcome = await offline.reconnect();
      sample.ms = performance.now() - start;
      assert(!outcome.incomplete && !outcome.identityReset && !outcome.epochReset);
      assert.equal(active, 0);
      sample.cursor = String(cache.getPartitionCheckpoint(id).revision);
      sample.checked = 0;
      for (let i = 0; i < cached; i++) {
        const record = cache.getRecord(name(i));
        assert(record && !record.deleted && record.generation === 1n && record.revision === BigInt(1 + Math.floor(i / 50)));
        assert.deepEqual(record.payload, payload);
        sample.checked++;
      }
      if (trial) report.samples.push(sample);
    }
  } finally {
    await socket?.close();
    await offline.close();
  }
}

await mkdir(".hemefox-bench", { recursive: true });
const dir = await mkdtemp(resolve(".hemefox-bench/idle-"));
let server, exited, logs = "";
try {
  report.storage = storageInfo(dir);
  const file = join(dir, "key");
  await writeFile(file, key, { mode: 0o600 });
  server = spawn(bin, ["--mode=single-node", "--listen=" + endpoint, "--data-dir=" + join(dir, "data"),
    "--jwt-issuer=reconnect", "--jwt-audience=local", "--jwt-hs256-secret-file=" + file], { cwd: dir });
  exited = once(server, "exit");
  for (const stream of [server.stdout, server.stderr]) stream.on("data", b => { logs = (logs + b).slice(-2000); });
  for (let i = 0; ; i++) {
    const ready = await fetch("http://" + endpoint + "/healthz", { signal: AbortSignal.timeout(500) }).catch(() => null);
    if (ready) await ready.arrayBuffer();
    if (ready?.ok) break;
    assert(server.exitCode == null && i < 200, logs.replaceAll(key, "[key]"));
    await delay(25);
  }
  for (const cached of sizes) await run(cached);
  assert.equal(errors.length, 0, errors[0]?.message);
  validate(report);
} finally {
  if (server?.pid && server.exitCode == null && server.signalCode == null) {
    server.kill("SIGTERM");
    const deadline = setTimeout(() => server.kill("SIGKILL"), 5000);
    try { await exited; } finally { clearTimeout(deadline); }
  }
  await rm(dir, { recursive: true, force: true });
}
console.log(JSON.stringify(report, null, 2));
