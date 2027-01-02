import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { HemefoxClient } from "../../sdks/typescript/src/client.ts";
import { ABSENT, ErrorCode } from "../../sdks/typescript/src/types.ts";
import { storageInfo } from "./host_info.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const output = join(root, "build");
const word = { type: "string" };
const flag = { type: "boolean" };
const active = new Set();

export const runId = () => randomUUID().replaceAll("-", "");
export const now = () => process.hrtime.bigint();
export const digest = bytes => createHash("sha256").update(bytes).digest("hex");
export const fileHash = name => digest(readFileSync(name));

function positive(raw, key) {
  assert(/^[1-9]\d*$/.test(raw) && Number.isSafeInteger(+raw), "Invalid --" + key);
  return +raw;
}

export function options(args, cold = false) {
  const { values: v } = parseArgs({ args, options: {
    help: { ...flag, short: "h" }, smoke: flag, records: word, clients: word, engines: word,
    "server-bin": word, "zig-bin": word, url: word, token: word, json: flag, "json-only": flag,
    ...cold ? { phase: word, "data-dir": word, reads: word, queries: word, "block-cache-mb": word }
      : { subscribers: word, "pg-url": word, "redis-url": word, "sqlite-sync": word },
  } });
  const number = (k, fallback) => positive(v[k] ?? String(fallback), k);
  const engines = (v.engines ?? "hemefox").split(",").map(x => x.trim().toLowerCase());
  const choices = cold ? ["hemefox", "zig"] : ["hemefox", "zig", "sqlite", "pg", "redis", "rocksdb"];
  assert(engines.every(e => choices.includes(e)), "Choose engines from " + choices.join(","));
  assert(new Set(engines).size === engines.length, "Duplicate engine");
  const smoke = Boolean(v.smoke);
  const phase = v.phase ?? "all";
  assert(["all", "read", "seed"].includes(phase), "Invalid phase");
  if (v.url || v["data-dir"]) assert(engines.length === 1, "An external target requires one engine");
  if (v.url) assert(["hemefox", "zig"].includes(engines[0]) && !v["data-dir"], "Invalid external target");
  if (phase !== "all") assert(v["data-dir"] || v.url, "Provide --data-dir for a two-phase run");
  const sqliteSync = (v["sqlite-sync"] ?? "FULL").toUpperCase();
  assert(["FULL", "NORMAL"].includes(sqliteSync), "Invalid SQLite sync mode");
  const records = number("records", smoke ? 1000 : cold ? 100000 : 10000);
  const clients = number("clients", 16);
  assert(records >= 60, "Use at least 60 rows for a top-20 query");
  return {
    help: v.help, smoke, records, clients, engines, phase, sqliteSync,
    hemefox: resolve(v["server-bin"] ?? join(output, "bin/hemefox")),
    zig: resolve(v["zig-bin"] ?? join(output, "reference/zdb-server")),
    subscribers: number("subscribers", 16), reads: number("reads", smoke ? 500 : 5000),
    queries: number("queries", smoke ? 100 : 500), cache: number("block-cache-mb", 32),
    directory: v["data-dir"] && resolve(v["data-dir"]), url: v.url,
    token: v.token ?? process.env.HEMEFOX_TOKEN, pg: v["pg-url"] ?? process.env.PG_URL,
    redis: v["redis-url"] ?? process.env.REDIS_URL,
    json: v.json || v["json-only"], jsonOnly: v["json-only"],
  };
}

export function hostDetails() {
  mkdirSync(output, { recursive: true });
  return { node: process.version, platform: platform(), release: release(), arch: arch(),
    cpu: cpus()[0].model, logical_cpus: cpus().length, memory_bytes: totalmem(), storage: storageInfo(output) };
}

// Execute resource destructors in reverse order, including on a failed run.
// Never remove a directory supplied by the caller.
export async function scoped(task, directory) {
  const callbacks = [];
  if (!directory) {
    mkdirSync(output, { recursive: true });
    directory = mkdtempSync(join(output, "comparison-"));
    callbacks.push(() => rmSync(directory, { recursive: true, force: true }));
  }
  let closing;
  const close = () => closing ??= (async () => {
    const errors = [];
    while (callbacks.length) {
      try { await callbacks.pop()(); } catch (e) { errors.push(e); }
    }
    if (errors.length) throw new AggregateError(errors, errors.map(String).join("\n"));
  })();
  active.add(close);
  try {
    return await task(directory, fn => callbacks.push(fn));
  } finally {
    try { await close(); } finally { active.delete(close); }
  }
}

export async function launch(main) {
  for (const signal of ["SIGTERM", "SIGINT"]) process.once(signal, async () => {
    try { for (const close of [...active].reverse()) await close(); }
    finally { process.exit(130); }
  });
  try { await main(); }
  catch (e) { console.error(e); process.exitCode = 1; }
}

export function port() {
  return new Promise((ok, fail) => {
    const s = createServer();
    s.once("error", fail);
    s.listen(0, "127.0.0.1", () => {
      const n = s.address().port;
      s.close(e => e ? fail(e) : ok(n));
    });
  });
}

export async function processServer(exe, args, cwd, defer, ready, signal = "SIGTERM") {
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (/^(HEMEFOX_|ZDB_|PG[A-Z]|PORT$)/.test(name)) delete env[name];
  }
  const child = spawn(exe, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
  let tail = "", stopped = false, closing;
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", bytes => { tail = (tail + bytes.toString()).slice(-2000); });
  }
  const closed = new Promise(resolve => {
    child.once("error", err => { tail += String(err); });
    child.once("close", () => { stopped = true; resolve(); });
  });
  const stop = () => closing ??= (async () => {
    if (stopped) return;
    child.kill(signal);
    const timer = setTimeout(() => child.kill("SIGKILL"), 15000);
    try { await closed; } finally { clearTimeout(timer); }
    assert.notEqual(child.signalCode, "SIGKILL", "Server did not shut down cleanly");
  })();
  defer(stop);
  let last;
  for (let n = 0; n < 300 && !stopped; n++) {
    try {
      if (await ready() && !stopped) return stop;
    } catch (e) { last = e; }
    await delay(75);
  }
  throw new Error(`Could not start ${exe} (${last ?? "no ready response"})\n${tail}`);
}

export async function wireDatabase(opts, engine, dir, defer, base, cache = 32) {
  const token = opts.url ? opts.token : undefined;
  const index = base + "_status_score";
  let url = opts.url;
  if (!url) {
    const address = "127.0.0.1:" + await port();
    const args = ["--dev", "--listen", address, "--data-dir", dir, "--block-cache-mb", String(cache),
      "--unindexed-scan-threshold", "0"];
    await processServer(opts[engine], args, dir, defer, async () => {
      const r = await fetch("http://" + address + "/healthz", { signal: AbortSignal.timeout(1000) });
      await r.arrayBuffer();
      return r.ok;
    });
    url = "ws://" + address + "/ws";
  }
  const connect = async tag => {
    const client = new HemefoxClient({ url, token, clientId: base + "-" + tag, requestTimeoutMs: 60000 });
    try { await client.connect(); }
    catch (e) { await client.close(); throw e; }
    const query = (lo, hi) => client.collection("/" + base).where("status", "==", "open")
      .where("score", ">=", lo).where("score", "<=", hi).orderBy("score", "desc").limit(20);
    const doc = id => client.doc("/" + base + "/" + id);
    return {
      close: () => client.close(),
      index: () => client.ensureIndex({
        name: index, collectionPattern: "/" + base + "/$docId", kind: "composite", state: "ready",
        fields: [{ name: "status", direction: "asc" }, { name: "score", direction: "desc" }],
      }),
      async plan(hi) {
        const exp = await query(0, hi).explain();
        assert.equal(exp.indexName, index, "The named composite index must be selected");
        return index;
      },
      async get(id) {
        const value = await doc(id).get();
        assert(value !== ABSENT, "Missing " + id);
        return value;
      },
      async range(lo, hi) { return (await query(lo, hi).get()).map(row => row.payload); },
      async put(d) {
        const receipt = await doc(d.doc_id).set(d, { mutationId: d.doc_id + "-" + (d.seq ?? "insert") });
        assert(receipt.status === ErrorCode.OK && receipt.revision > 0n, "Unconfirmed write");
      },
      watch(deliver) {
        return doc("hot").watch(ev => {
          if (ev.type === "delta") for (const d of ev.deltas) deliver(d.afterOrDelta);
          if (ev.type === "resync") deliver(null);
        });
      },
    };
  };
  const sync = platform() === "darwin" ? "F_FULLFSYNC" : "fdatasync";
  return { connect, realtime: true, info: {
    engine, driver: "@hemefox/sdk", transport: "WebSocket",
    label: engine === "hemefox" ? "Hemefox" : "Zig 8d57d98",
    durability: opts.url ? "external, unverified" : "WAL group commit, " + sync + " requested",
    server_sha256: opts.url ? null : fileHash(opts[engine]),
    access: opts.url ? "external" : "loopback dev, unindexed scan threshold 0",
  } };
}

export async function connected(db, n, tag, fn) {
  const clients = [];
  try {
    for (let i = 0; i < n; i++) clients.push(await db.connect(tag + "-" + i));
    return await fn(clients);
  } finally {
    await Promise.all(clients.map(client => client.close()));
  }
}

export function summary(lats, elapsed) {
  assert(lats.length && elapsed > 0n);
  lats.sort((a, b) => a - b);
  const percentile = p => lats[Math.ceil(p * lats.length) - 1] / 1e6;
  return { ops: lats.length, errors: 0, elapsed_ns: Number(elapsed),
    ops_per_sec: 1e9 * lats.length / Number(elapsed),
    p50_ms: percentile(0.50), p95_ms: percentile(0.95), p99_ms: percentile(0.99) };
}

// Closed loop. One outstanding operation per client. The wall timer
// includes result checks. Each operation timer ends after decoding.
export async function measure(clients, total, run, check) {
  const lats = new Array(total);
  const start = now();
  const jobs = await Promise.allSettled(clients.map(async (client, tid) => {
    for (let i = tid, j = 0; i < total; i += clients.length, j++) {
      const t = now();
      const result = await run(client, i, tid, j);
      lats[i] = Number(now() - t);
      if (check) check(result, i, tid, j);
    }
  }));
  const elapsed = now() - start;
  for (const job of jobs) if (job.status === "rejected") throw job.reason;
  assert.equal(lats.filter(Number.isFinite).length, total);
  return summary(lats, elapsed);
}

export function printReport(opts, payload) {
  if (!opts.jsonOnly) {
    console.log("| Engine | Workload | Ops | Ops/s | p50 ms | p95 ms | p99 ms |");
    console.log("| --- | --- | ---: | ---: | ---: | ---: | ---: |");
    for (const { info, workloads } of payload.results) {
      for (const [key, r] of Object.entries(workloads)) console.log("| " + [info.label, key, r.ops,
        r.ops_per_sec.toFixed(1), ...[r.p50_ms, r.p95_ms, r.p99_ms].map(x => x.toFixed(3))].join(" | ") + " |");
    }
  }
  if (opts.json) {
    if (!opts.jsonOnly) console.log("\n=== JSON SUMMARY ===");
    console.log(JSON.stringify(payload, null, 2));
  }
}
