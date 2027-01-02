#!/usr/bin/env node
// Two loopback gateways use encrypted core RPC. Add --raft for three core processes.
import assert from "node:assert/strict";
import { barrierWindow } from "./file_barriers.mjs";
import { execFile, spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { access, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { promisify } from "node:util";
import { once } from "node:events";
import { cpus, arch, release, platform } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { storageInfo } from "./host_info.mjs";
import { sourceId, binaryInfo } from "./source_id.mjs";
import { checkGatewayLoad, summarize } from "./check_gateway_load.mjs";
import { ErrorCode, SubscribeResyncReason, SubscriptionKind, HemefoxClient } from "../../sdks/typescript/src/client.ts";

const root = fileURLToPath(new URL("../..", import.meta.url));
const bin = resolve(process.env.HEMEFOX_SERVER_BIN ?? join(root, "build/bin/hemefox"));
const resyncTest = process.argv.includes("--check-resync");
const raft = process.argv.includes("--raft");
const maintenance = process.argv.includes("--maintenance");
const prebuilt = process.argv.includes("--prebuilt");
assert(!(maintenance && prebuilt), "Choose either --maintenance or --prebuilt");
const indexed = prebuilt || maintenance;
const sampleRss = indexed || process.argv.includes("--rss");
const seedCount = indexed ? Number(process.env.SEED_RECORDS ?? 512) : 0;
assert(!resyncTest || !(raft || maintenance || sampleRss), "Run --check-resync separately");
assert(!indexed || (Number.isSafeInteger(seedCount) && seedCount >= 1 && seedCount <= 4998),
  "SEED_RECORDS must fit in the 5,000-record collection count including both probes");
for (const flag of process.argv.slice(2)) assert(["--check-resync", "--raft", "--maintenance", "--prebuilt", "--rss"].includes(flag), "Unknown option " + flag);
const perGateway = Number(process.env.CLIENTS_PER_GATEWAY ?? 24);
const rounds = Number(process.env.ROUNDS ?? 100);
const warmup = Number(process.env.WARMUP ?? 10);
for (const n of [perGateway, rounds, warmup]) assert(Number.isSafeInteger(n) && n >= 1);
assert(perGateway <= 60, "Use at most 60 clients per gateway to leave authentication headroom");
await access(bin);
await mkdir(join(root, "build"), { recursive: true });
const dir = await mkdtemp(join(root, "build/gateway-load-"));
const storage = storageInfo(dir);
const source = sourceId();
const binary = binaryInfo(bin, "hemefox", source);
const processes = [];
const clients = [];
const watchers = [];
const logs = [];
const errors = [];
const metrics = Object.create(null);
const allSamples = [];
const now = () => Number(process.hrtime.bigint()) / 1000;
const endpoint = (port) => "127.0.0.1:" + port;
const jwtKey = randomBytes(48).toString("base64url");
const recordPath = "/items/main";
const probePath = "/items/probe";

function token(subject, role) {
  const iat = Math.floor(Date.now() / 1000);
  const part = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const base = part({ alg: "HS256", typ: "JWT" }) + "." +
    part({ sub: subject, role, roles: [role], iss: "load", aud: "local", iat, exp: iat + 3600 });
  return base + "." + createHmac("sha256", jwtKey).update(base).digest("base64url");
}

async function ports(n) {
  const listeners = [];
  try {
    for (let i = 0; i < n; i++) {
      const s = createServer();
      listeners.push(s);
      s.listen(0, "127.0.0.1");
      await once(s, "listening");
    }
    return listeners.map(s => s.address().port);
  } finally {
    for (const s of listeners) s.close();
  }
}

async function health(port, timeout = 3000) {
  const res = await fetch("http://" + endpoint(port) + "/healthz", { signal: AbortSignal.timeout(timeout) });
  await res.arrayBuffer();
  assert.equal(res.status, 200);
}

async function start(name, port, args) {
  const child = spawn(bin, [
    "--listen=" + endpoint(port), "--data-dir=" + join(dir, name),
    "--jwt-issuer=load", "--jwt-audience=local",
    "--jwt-hs256-secret-file=" + join(dir, "jwt"), "--cluster-secret-file=" + join(dir, "rpc"),
    ...args,
  ], { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  const stopped = new Promise(resolveStop => child.once("close", resolveStop));
  processes.push({ name, child, stopped });
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", bytes => {
      if (logs.length > 20) logs.shift();
      logs.push(name + " " + bytes.toString().slice(-512));
    });
  }
  for (let attempt = 0; attempt < 120; attempt++) {
    if (child.exitCode !== null || child.signalCode) throw new Error(name + " exited during startup");
    try { await health(port, 500); return; }
    catch { await delay(50); }
  }
  throw new Error(name + " readiness timeout");
}

async function cleanup() {
  await Promise.allSettled(clients.map(client => client.close()));
  for (const { child, stopped } of processes.reverse()) {
    if (child.exitCode !== null || child.signalCode) continue;
    child.kill("SIGTERM");
    const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
    await stopped;
    clearTimeout(timer);
  }
  await rm(dir, { recursive: true, force: true });
}

function observe(name, us) {
  (metrics[name] ??= []).push(Math.round(us));
}
async function timed(label, measured, op) {
  const t = now();
  const value = await op();
  if (measured) observe(label, now() - t);
  return value;
}
async function bounded(work, ms, message) {
  let timer;
  try {
    return await Promise.race([work, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message())), ms);
    })]);
  } finally { clearTimeout(timer); }
}

let current;
function receive(id, event) {
  if (event.type !== "delta") throw new Error("Unexpected watch event " + event.type);
  for (const change of event.deltas) {
    const elapsed = now() - current.sent;
    assert.equal(change.recordPath, recordPath);
    assert.equal(change.afterOrDelta?.marker, current.marker);
    assert(!current.received.has(id), "Duplicate delivery");
    current.received.add(id);
    if (current.measured) observe("individual_delivery", elapsed);
    if (current.received.size === clients.length) current.complete(Math.round(elapsed));
  }
}

async function checkResync(port, core, member, previousVersion) {
  const client = new HemefoxClient({
    url: "ws://" + endpoint(port) + "/ws", token: member, clientId: "resync",
    requestTimeoutMs: 5000, autoReconnect: false, onError: err => errors.push(err),
  });
  clients.push(client);
  await client.connect();
  const put = data => client.at(recordPath).set({ owner: "owner", text: data });
  assert.equal((await put("seed")).status, ErrorCode.OK);
  const events = [];
  const received = Promise.withResolvers();
  const first = await client.subscribe(recordPath, SubscriptionKind.EXACT_PATH, event => {
    events.push(event.type);
    received.resolve(event);
  });
  assert.equal(first.ack.snapshot[0].payload.text, "seed");
  // Only the core has a 1 KiB queue. The gateway can hold the whole
  // record and allows a single watch, so a replacement proves cleanup.
  const large = "x".repeat(24 * 1024);
  assert.equal((await put(large)).status, ErrorCode.OK);
  const event = await bounded(received.promise, 5000, () => "missing core resync " + String(errors[0] ?? ""));
  assert.equal(event.type, "resync");
  assert.equal(event.subscriptionId, first.ack.subscriptionId);
  assert.equal(event.resync.reason, SubscribeResyncReason.BACKPRESSURE);
  assert.match(event.resync.message, /outbound queue/);
  await client.ping();
  assert.equal((await client.at(recordPath).get()).data.text, large);
  // Core queue accounting includes the before-image. Reset it while
  // there is no active route so the next delta fits the same budget.
  assert.equal((await put("reset")).status, ErrorCode.OK);
  const delivered = Promise.withResolvers();
  const second = await client.subscribe(recordPath, SubscriptionKind.EXACT_PATH, e => delivered.resolve(e));
  assert.equal(second.ack.snapshot[0].payload.text, "reset");
  await first.unsubscribe();
  assert.equal((await put("after")).status, ErrorCode.OK);
  const delta = await bounded(delivered.promise, 5000, () => "replacement watch received no delta");
  assert.equal(delta.type, "delta");
  assert.equal(delta.deltas[0].afterOrDelta.text, "after");
  await second.unsubscribe();
  assert.deepEqual(events, ["resync"]);
  assert.deepEqual(errors, []);
  const adminHeaders = { "content-type": "application/json", authorization: "Bearer " + token("admin", "admin") };
  const bump = await fetch("http://" + endpoint(port) + "/admin/security", {
    method: "POST", headers: adminHeaders, body: JSON.stringify({ action: "bump_security_version" }),
    signal: AbortSignal.timeout(5000),
  });
  const body = await bump.json();
  assert.equal(bump.status, 200, JSON.stringify(body));
  assert.equal(body.security_version, previousVersion + 1);
  const stale = [];
  for (const [route, endpointPort] of [["gateway", port], ["direct", core]]) {
    const fresh = new HemefoxClient({
      url: "ws://" + endpoint(endpointPort) + "/ws", token: member, clientId: "resume-" + route,
      requestTimeoutMs: 5000, autoReconnect: false, onError: err => errors.push(err),
    });
    clients.push(fresh);
    await fresh.connect();
    await assert.rejects(fresh.subscribe(recordPath, SubscriptionKind.EXACT_PATH, () => {
      assert.fail("A rejected watch received an event");
    }, second.ack.cursor), err => err.code === ErrorCode.FORCE_RESYNC && /security_version/.test(err.message));
    const replacement = await fresh.subscribe(recordPath, SubscriptionKind.EXACT_PATH, () => {});
    assert.equal(replacement.ack.cursor.securityVersion, BigInt(body.security_version));
    assert.equal(replacement.ack.snapshot[0].payload.text, "after");
    await replacement.unsubscribe();
    stale.push(route);
  }
  assert.deepEqual(errors, []);
  const invalid = await fetch("http://" + endpoint(port) + "/admin/boundaries", {
    method: "POST", headers: adminHeaders, body: JSON.stringify({ pattern: "/orgs//items", partition_source: "id" }),
    signal: AbortSignal.timeout(5000),
  });
  assert.equal(invalid.status, 400, await invalid.text());
  return { resync: event.resync.reason, terminal_events: events.length, replacement_value: "after",
    stale_policy_resync: stale, security_version_delta: body.security_version - previousVersion, invalid_boundary_status: invalid.status };
}

async function admin(port, route, body, expected = [200]) {
  const res = await fetch("http://" + endpoint(port) + route, {
    method: body ? "POST" : "GET",
    headers: { "content-type": "application/json", authorization: "Bearer " + token("admin", "admin") },
    body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(10000),
  });
  const payload = await res.json();
  assert(expected.includes(res.status), route + " " + res.status + " " + JSON.stringify(payload));
  return payload;
}

async function waitCluster(cores) {
  let states;
  for (let i = 0; i < 300; i++) {
    states = await Promise.all(cores.map(port => admin(port, "/readyz", undefined, [200, 503])));
    if (states.every(s => s.ready && s.raft_groups?.length === 2 &&
        s.raft_groups.every(g => g.healthy && g.leader_id > 0 &&
          states.every(peer => peer.raft_groups?.some(p => p.group_id === g.group_id && p.leader_id === g.leader_id))))) {
      return states;
    }
    await delay(50);
  }
  throw new Error("Raft groups did not elect leaders " + JSON.stringify(states));
}

const rss = [];
let origin;
const sinceStart = () => Math.round(now() - origin);
async function sampleMemory() {
  if (!sampleRss) return;
  const ids = processes.map(p => p.child.pid);
  const { stdout } = await promisify(execFile)("ps", ["-o", "pid=,rss=", "-p", ids.join(",")]);
  const values = new Map(stdout.trim().split("\n").map(line => line.trim().split(/\s+/).map(Number)));
  assert.equal(values.size, ids.length);
  rss.push({ offset_us: sinceStart(), kib: processes.map(({ child }) => values.get(child.pid)) });
}

async function buildIndexes(port, cores) {
  const definitions = [
    { name: "words", id: 41, kind: "fulltext", fields: ["text"] },
    { name: "embedding", id: 42, kind: "vector", fields: ["emb"], dimensions: 16, m: 8, ef_construction: 32, metric: "cosine" },
  ];
  const progress = [];
  const results = [];
  for (const def of definitions) {
    const issued = sinceStart();
    const response = await admin(port, "/admin/index", { collection_pattern: "/items", online: true, ...def });
    assert.equal(response.id, def.id);
    assert(response.created);
    results.push({ name: def.name, id: def.id, issued, acknowledged: sinceStart(), state: response.state });
  }
  for (let i = 0; i < 600; i++) {
    const states = await Promise.all(cores.map(c => admin(c, "/admin/schema")));
    const jobs = states.map(s => s.index_jobs.filter(j => definitions.some(d => d.id === j.index_id)));
    const at = sinceStart();
    const ready = states.map(s => s.indexes.filter(d => d.state === "ready").map(d => d.id));
    progress.push({ at, jobs, ready });
    for (const group of jobs) for (const job of group) assert(!job.error_name, JSON.stringify(job));
    for (const entry of results) {
      if (ready.every(group => group.includes(entry.id))) entry.ready ??= at;
    }
    if (results.every(r => r.ready)) {
      for (const group of jobs) {
        for (const entry of results) {
          const job = group.find(j => j.partition_id === "items" && j.index_id === entry.id);
          assert.equal(job?.scanned_records, seedCount + 2, JSON.stringify(group));
          assert.equal(job?.indexed_entries, seedCount + 2, JSON.stringify(group));
        }
      }
      return { results, progress, origin: prebuilt ? "before warmup" : "measurement start" };
    }
    await delay(50);
  }
  throw new Error("Timed out waiting for online indexes " + JSON.stringify(progress.at(-1)));
}

async function run() {
  await writeFile(join(dir, "jwt"), jwtKey, { mode: 0o600 });
  await writeFile(join(dir, "rpc"), randomBytes(48).toString("base64url"), { mode: 0o600 });
  const size = raft ? 3 : 1;
  const allocated = await ports(2 + size * (raft ? 3 : 2));
  const [a, b] = allocated.splice(0, 2);
  const cores = allocated.splice(0, size);
  const rpc = allocated.splice(0, size);
  const peers = allocated.map((port, i) => (i + 1) + "=" + endpoint(port)).join(",");
  if (raft) await writeFile(join(dir, "raft"), randomBytes(48).toString("base64url"), { mode: 0o600 });
  await Promise.all(cores.map((port, i) => start("core-" + (i + 1), port,
    ["--mode=core", "--core-rpc-listen=" + endpoint(rpc[i]),
      ...(resyncTest ? ["--ws-max-pending-bytes=1024"] : []),
      ...(raft ? ["--node-id=" + (i + 1), "--raft-listen=" + endpoint(allocated[i]), "--peers=" + peers,
        "--raft-groups=2", "--raft-secret-file=" + join(dir, "raft")] : []),
    ])));
  const initial = raft ? await waitCluster(cores) : undefined;
  for (const [i, port] of (resyncTest ? [a] : [a, b]).entries()) {
    await start("gateway-" + (i + 1), port, [
      "--mode=gateway", "--node-id=gateway-" + (i + 1), "--core-endpoints=" + rpc.map(endpoint).join(","), "--unsafe-gateway-hs256",
      ...(resyncTest ? ["--ws-max-subs-per-conn=1"] : []),
    ]);
  }
  const member = token("owner", "member");
  const policyResponse = await admin(a, "/admin/rls", {
    pattern: "/items/$id", can_get: "record.owner == auth.uid", can_list: "record.owner == auth.uid",
    can_create: "newRecord.owner == auth.uid", can_update: "record.owner == auth.uid && newRecord.owner == auth.uid", can_delete: "false",
  });
  assert.ok(Number.isSafeInteger(policyResponse.security_version));
  if (raft) {
    for (let i = 0; ; i++) {
      // A follower applying the policy during this preflight read must
      // discard the old view. Retry that specific rejection before timing.
      const catalogs = await Promise.all(cores.map(c => admin(c, "/admin/schema", undefined, [200, 403])));
      for (const catalog of catalogs) {
        if (catalog.error) {
          assert.equal(catalog.error, "permission_denied");
          assert.equal(catalog.message, "authorization changed during request");
        }
      }
      if (catalogs.every(s => s.security_version === policyResponse.security_version)) break;
      assert(i < 200, "Raft policy did not reach all replicas");
      await delay(25);
    }
  }
  const core = cores[0];
  if (resyncTest) return checkResync(a, core, member, policyResponse.security_version);
  for (let id = 0; id < 2 * perGateway; id++) {
    clients.push(new HemefoxClient({
      url: "ws://" + endpoint(id % 2 ? a : b) + "/ws", token: member,
      clientId: "reader-" + id, requestTimeoutMs: 10000, autoReconnect: false,
      onError: err => errors.push(err),
    }));
  }
  await Promise.all(clients.map(c => c.connect()));
  const writer = clients[0];
  const row = (marker, i = 0) => ({
    owner: "owner", marker, text: "fox den ".repeat(30) + ("term" + i).padEnd(16, " "),
    ...(indexed ? { emb: Array.from({ length: 16 }, (_, d) => Math.sin(1 + d + i * (d + 1))) } : {}),
  });
  for (let i = 0; i < seedCount; i += 16) {
    await Promise.all(Array.from({ length: Math.min(16, seedCount - i) }, async (_, j) => {
      const receipt = await clients[j % clients.length].at("/items/r" + (i + j)).set(row("seed", i + j + 1));
      assert.equal(receipt.status, ErrorCode.OK);
    }));
  }
  for (const path of [recordPath, probePath]) {
    const receipt = await writer.at(path).set(row("seed"));
    assert.equal(receipt.status, ErrorCode.OK);
  }
  if (indexed) {
    // Group 0 can commit the definition before a data group applies its
    // last seed write. Start both variants with identical replica contents.
    for (let i = 0; ; i++) {
      const catalogs = await Promise.all(cores.map(c => admin(c, "/admin/schema")));
      const counts = catalogs.map(s => s.collections.find(c => c.path === "/items")?.count);
      if (counts.every(n => n === seedCount + 2)) break;
      assert(i < 100, "Seed counts did not converge " + JSON.stringify(catalogs.map(c => c.collections)));
      await delay(25);
    }
  }
  let builds;
  if (prebuilt) {
    origin = now();
    builds = await buildIndexes(a, cores);
  }
  await Promise.all(clients.map(async (client, i) => {
    const watch = await client.subscribe(recordPath, SubscriptionKind.EXACT_PATH, ev => receive(i, ev));
    assert.equal(watch.ack.snapshot.length, 1);
    assert.equal(watch.ack.snapshot[0].payload.marker, "seed");
    watchers.push(watch);
  }));
  const readCores = () => Promise.all(cores.map(port => admin(port, "/metrics?format=json")));
  let before;
  let sampleAt = 0;
  for (let round = -warmup; round < rounds; round++) {
    const measured = round >= 0;
    if (round === 0) {
      before = await readCores();
      origin = now();
      await sampleMemory();
      if (maintenance) builds = buildIndexes(a, cores).catch(err => errors.push(err));
      sampleAt = now() + 150000;
    }
    const marker = String(round);
    const delivery = new Promise(resolveDelivery => {
      current = { measured, marker, received: new Set(), complete: resolveDelivery, sent: 0 };
    });
    const reads = clients.map(c => timed("point_read", measured, async () => {
      const r = await c.at(probePath).get();
      assert.equal(r.data.marker, "seed");
    }));
    const storm = clients.map(async c => {
      const watch = await timed("subscribe_ack", measured, () =>
        c.subscribe(probePath, SubscriptionKind.EXACT_PATH, () => errors.push(new Error("Unexpected probe event"))));
      assert.equal(watch.ack.snapshot[0]?.payload.marker, "seed");
      await timed("unsubscribe", measured, () => watch.unsubscribe());
    });
    const checks = [a, b, ...cores].map(port => timed("health", measured, () => health(port)));
    const value = row(marker, seedCount + 1 + warmup + round);
    current.sent = now();
    const write = writer.at(recordPath).set(value).then(receipt => {
      const elapsed = now() - current.sent;
      assert.equal(receipt.status, ErrorCode.OK);
      return Math.round(elapsed);
    });
    const [commit, last] = await bounded(Promise.all([write, delivery, ...reads, ...storm, ...checks]), 12000,
      () => "Round " + round + " delivered " + current.received.size + " of " + clients.length + " " + String(errors[0] ?? ""));
    if (errors.length) throw errors[0];
    if (measured) {
      observe("durable_write", commit);
      observe("last_delivery", last);
      allSamples.push({ round, issued: Math.round(current.sent - origin), commit, last, recipients: current.received.size });
      if (sampleRss && now() >= sampleAt) {
        await sampleMemory();
        sampleAt = now() + 150000;
      }
    }
  }
  const measuredEnd = sinceStart();
  const after = await readCores();
  const indexes = await builds;
  await sampleMemory();
  if (errors.length) throw errors[0];
  if (maintenance) {
    for (const idx of indexes.results) {
      idx.overlap_rounds = allSamples.filter(w => w.issued < idx.ready && w.issued + Math.max(w.commit, w.last) > idx.issued).length;
      assert(idx.overlap_rounds > 0, "Increase ROUNDS so both index builds overlap the measurement");
    }
  }
  const final = raft ? await waitCluster(cores) : undefined;
  await Promise.all(watchers.map(w => w.unsubscribe()));
  await Promise.all(clients.map(c => c.ping()));
  if (errors.length) throw errors[0];
  assert.equal(metrics.individual_delivery.length, clients.length * rounds);
  const result = {
    format: 2, storage, source,
    file_barriers: before.map((start, i) => barrierWindow(start, after[i])),
    node: process.version, os: platform() + " " + release(), cpu: cpus()[0]?.model, arch: arch(),
    ...binary,
    configuration: {
      gateways: 2, cores: size, groups: raft ? 2 : 0, perGateway, rounds, warmup, seedCount,
      indexes: prebuilt ? "prebuilt" : maintenance ? "online" : "none",
      vector_dimensions: indexed ? 16 : 0,
      transport: "loopback WS, encrypted core RPC", auth: "local HS256, owner RLS",
      durability: "server default, WAL sync, no separate watermark",
      text_bytes: 256, latency_unit: "microseconds", origin: "operation issue on client",
    },
    latency: Object.fromEntries(Object.entries(metrics).map(([k, v]) => [k, summarize(v)])),
    measured_us: measuredEnd,
    raft: raft ? { initial, final } : undefined,
    indexes,
    memory: sampleRss ? { processes: processes.map(p => p.name), rss } : undefined,
    writes: allSamples,
    samples_us: metrics,
  };
  assert.deepEqual(binaryInfo(bin, "hemefox", sourceId()), binary);
  checkGatewayLoad(result);
  return result;
}
for (const name of ["SIGINT", "SIGTERM"]) {
  process.once(name, () => { for (const p of processes) p.child.kill("SIGTERM"); });
}
try {
  const result = await run();
  // Keep the raw latency series compact while making the run metadata readable.
  console.log(JSON.stringify(result, null, 2).replace(/\[\s*\d+(?:,\s*\d+)+\s*\]/g, a => a.replace(/\s+/g, "")));
} catch (err) {
  for (const line of logs) console.error(line.replaceAll(jwtKey, "[local key]"));
  throw err;
} finally {
  await cleanup();
}
