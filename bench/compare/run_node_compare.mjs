#!/usr/bin/env node
/**
 * ZDB Node.js SDK Comparative Benchmark Runner
 *
 * Zero external dependencies for ZDB (uses real `@zdb/sdk` directly via Node 22+ native TS support).
 * Optional dynamic imports for competitors (`node:sqlite`, `pg`, `ioredis`) only when requested via `--engines`.
 *
 * Usage:
 *   node bench/compare/run_node_compare.mjs --smoke
 *   node bench/compare/run_node_compare.mjs --records 10000
 *   node bench/compare/run_node_compare.mjs --url ws://127.0.0.1:7654/ws
 *   node bench/compare/run_node_compare.mjs --engines zdb,sqlite,pg,redis --records 10000 --json
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ZdbClient } from "../../sdks/typescript/src/client.ts";
import { ABSENT } from "../../sdks/typescript/src/types.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");

const STATUSES = ["open", "pending", "closed"];
const ACTIVE_CLEANUPS = new Set();

function registerCleanup(fn) {
  ACTIVE_CLEANUPS.add(fn);
  return () => ACTIVE_CLEANUPS.delete(fn);
}

async function runAllCleanups() {
  const fns = [...ACTIVE_CLEANUPS];
  ACTIVE_CLEANUPS.clear();
  for (const fn of fns) {
    try {
      await fn();
    } catch {
      // best-effort cleanup
    }
  }
}

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    void runAllCleanups().finally(() => process.exit(130));
  });
}

function parseArgs(argv) {
  const opts = {
    engines: ["zdb"],
    url: "",
    serverBin: path.resolve(REPO_ROOT, "zig-out", "bin", "zdb-server"),
    token: process.env.ZDB_TOKEN || "",
    records: null,
    clients: 16,
    subscribers: 16,
    smoke: false,
    json: false,
    jsonOnly: false,
    pgUrl: process.env.PG_URL || "postgres://postgres:postgres@127.0.0.1:5432/postgres",
    redisUrl: process.env.REDIS_URL || "redis://127.0.0.1:6379",
    sqliteSync: "FULL",
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Flag ${a} requires a value`);
      return argv[++i];
    };
    const [flag, eqVal] = a.includes("=") ? [a.slice(0, a.indexOf("=")), a.slice(a.indexOf("=") + 1)] : [a, null];
    const val = () => (eqVal !== null ? eqVal : next());

    if (flag === "-h" || flag === "--help") {
      opts.help = true;
    } else if (flag === "--smoke") {
      opts.smoke = true;
    } else if (flag === "--json") {
      opts.json = true;
    } else if (flag === "--json-only") {
      opts.json = true;
      opts.jsonOnly = true;
    } else if (flag === "--url") {
      opts.url = val();
    } else if (flag === "--server-bin") {
      opts.serverBin = path.resolve(val());
    } else if (flag === "--token") {
      opts.token = val();
    } else if (flag === "--records") {
      opts.records = parsePositiveInt(val(), "--records");
    } else if (flag === "--clients") {
      opts.clients = parsePositiveInt(val(), "--clients");
    } else if (flag === "--subscribers") {
      opts.subscribers = parsePositiveInt(val(), "--subscribers");
    } else if (flag === "--engines") {
      opts.engines = val()
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
    } else if (flag === "--pg-url") {
      opts.pgUrl = val();
    } else if (flag === "--redis-url") {
      opts.redisUrl = val();
    } else if (flag === "--sqlite-sync") {
      const mode = val().toUpperCase();
      if (mode !== "FULL" && mode !== "NORMAL") {
        throw new Error(`Invalid --sqlite-sync "${mode}" (expected FULL or NORMAL)`);
      }
      opts.sqliteSync = mode;
    } else {
      throw new Error(`Unknown flag: ${a} (run with --help for usage)`);
    }
  }

  if (opts.records === null) {
    opts.records = opts.smoke ? 1000 : 10000;
  }

  const validEngines = new Set(["zdb", "sqlite", "pg", "redis"]);
  for (const e of opts.engines) {
    if (!validEngines.has(e)) {
      throw new Error(`Unknown engine "${e}". Supported: zdb, sqlite, pg, redis`);
    }
  }
  if (opts.engines.length === 0) {
    opts.engines = ["zdb"];
  }

  return opts;
}

function parsePositiveInt(raw, flagName) {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`Invalid integer for ${flagName}: "${raw}"`);
  }
  return n;
}

function printHelp() {
  console.log(`ZDB Node.js SDK Comparative Benchmark (Node.js 22+)

Usage:
  node bench/compare/run_node_compare.mjs [OPTIONS]

Options:
  --smoke                      Fast smoke preset (1,000 records, reduced op counts)
  --records <N>                Number of seeded documents (default: 10000; 1000 in --smoke)
  --clients <N>                Concurrent clients for parallel benchmarks (default: 16)
  --subscribers <N>            Subscribers for realtime fan-out benchmark (default: 16)
  --engines <csv>              Comma-separated engines: zdb,sqlite,pg,redis (default: zdb)
  --url <ws://...>             Connect to existing zdb-server instead of auto-spawning
  --server-bin <path>          Path to zdb-server binary (default: ./zig-out/bin/zdb-server)
  --token <jwt>                Bearer JWT for authenticated zdb-server (or ZDB_TOKEN env)
  --pg-url <postgres://...>    PostgreSQL URL when 'pg' is selected (or PG_URL env)
  --redis-url <redis://...>    Redis URL when 'redis' is selected (or REDIS_URL env)
  --sqlite-sync <FULL|NORMAL>  SQLite PRAGMA synchronous mode (default: FULL for parity)
  --json                       Append a machine-readable JSON summary block
  --json-only                  Emit only JSON to stdout (logs go to stderr)
  -h, --help                   Show this help message

Examples:
  node bench/compare/run_node_compare.mjs --smoke
  node bench/compare/run_node_compare.mjs --records 10000 --json
  node bench/compare/run_node_compare.mjs --engines zdb,sqlite
  node bench/compare/run_node_compare.mjs --engines zdb,sqlite,pg,redis --pg-url postgres://postgres:postgres@127.0.0.1:5432/postgres`);
}

function makeDoc(i) {
  return {
    doc_id: `d_${String(i).padStart(5, "0")}`,
    status: STATUSES[i % 3],
    score: (i * 7919) % 10000,
    owner: `u_${String(i % 100).padStart(2, "0")}`,
    title: `Benchmark document item #${String(i).padStart(5, "0")} with realistic payload text for indexing`,
  };
}

function rangeWindowForRecords(records) {
  // At 10,000 records, 500-wide window has ~167 "open" docs (matches the 10k-record benchmark preset).
  // At 1,000 records (--smoke), widen to 2500 (~83 "open" docs) so LIMIT 20 always fills 20 rows.
  if (records >= 5000) return 500;
  return Math.min(9000, Math.max(500, Math.ceil(2_500_000 / Math.max(records, 100))));
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((sorted.length * p) / 100)));
  return Number(sorted[idx].toFixed(3));
}

function summarize(latenciesMs, elapsedNs, errors = 0, opsOverride = null) {
  const sorted = [...latenciesMs].sort((a, b) => a - b);
  const elapsedS = Number(elapsedNs) / 1e9;
  const ops = opsOverride ?? sorted.length;
  return {
    ops,
    errors,
    elapsed_s: Number(elapsedS.toFixed(3)),
    ops_per_sec: Number((ops / Math.max(elapsedS, 1e-9)).toFixed(1)),
    p50_ms: percentile(sorted, 50),
    p95_ms: percentile(sorted, 95),
    p99_ms: percentile(sorted, 99),
  };
}

async function runConcurrent(nClients, perClient, makeConn, closeConn, opFn) {
  const conns = await Promise.all(Array.from({ length: nClients }, (_, tid) => makeConn(tid)));
  const allLats = [];
  let errors = 0;

  const tStart = process.hrtime.bigint();
  try {
    await Promise.all(
      conns.map(async (conn, tid) => {
        const localLats = new Array(perClient);
        let okCount = 0;
        for (let j = 0; j < perClient; j++) {
          const t0 = process.hrtime.bigint();
          try {
            await opFn(conn, tid, j);
            localLats[okCount++] = Number(process.hrtime.bigint() - t0) / 1e6;
          } catch (err) {
            errors += 1;
            if (errors <= 3) {
              process.stderr.write(`  [worker ${tid} op ${j}] error: ${err?.message || err}\n`);
            }
          }
        }
        for (let k = 0; k < okCount; k++) allLats.push(localLats[k]);
      }),
    );
  } finally {
    const elapsedNs = process.hrtime.bigint() - tStart;
    await Promise.all(conns.map((c) => Promise.resolve(closeConn(c)).catch(() => {})));
    return summarize(allLats, elapsedNs, errors);
  }
}

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHealthz(httpBase, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${httpBase}/healthz`);
      if (res.ok) return;
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`zdb-server did not become healthy at ${httpBase}/healthz within ${timeoutMs}ms: ${lastErr?.message || lastErr}`);
}

async function startManagedZdbServer(serverBin) {
  if (!fs.existsSync(serverBin)) {
    throw new Error(
      `zdb-server binary not found at "${serverBin}". Build it first with:\n  zig build -Doptimize=ReleaseFast server`,
    );
  }
  const port = await pickFreePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-node-compare-"));
  const listen = `127.0.0.1:${port}`;
  const child = spawn(serverBin, ["--dev", "--listen", listen, "--data-dir", dataDir], {
    stdio: ["ignore", "ignore", "pipe"],
  });

  let stderrTail = "";
  child.stderr?.on("data", (chunk) => {
    stderrTail = (stderrTail + chunk.toString("utf8")).slice(-2048);
  });

  let exited = false;
  child.once("exit", () => {
    exited = true;
  });

  const cleanup = async () => {
    if (!exited && !child.killed) {
      child.kill("SIGTERM");
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (!exited) {
            try {
              child.kill("SIGKILL");
            } catch {
              // ignore
            }
          }
          resolve();
        }, 3000);
        timer.unref?.();
        child.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    fs.rmSync(dataDir, { recursive: true, force: true });
  };
  const unregister = registerCleanup(cleanup);

  try {
    await waitForHealthz(`http://${listen}`, 15000);
  } catch (err) {
    await cleanup();
    unregister();
    throw new Error(`${err.message}${stderrTail ? `\nServer stderr:\n${stderrTail}` : ""}`);
  }

  return {
    wsUrl: `ws://${listen}/ws`,
    dataDir,
    stop: async () => {
      unregister();
      await cleanup();
    },
  };
}

function getWorkloadCounts(opts) {
  const c = opts.clients;
  if (opts.smoke) {
    return {
      warmupGets: 50,
      warmupQueries: 10,
      gets1c: 200,
      getsNcPerClient: 50,
      writes1c: 30,
      writesNcPerClient: 10,
      queries1c: 50,
      queriesNcPerClient: 20,
      rtWrites: 25,
      clients: c,
      subscribers: opts.subscribers,
    };
  }
  return {
    warmupGets: 200,
    warmupQueries: 30,
    gets1c: 1000,
    getsNcPerClient: 500,
    writes1c: 200,
    writesNcPerClient: 100,
    queries1c: 300,
    queriesNcPerClient: 150,
    rtWrites: 100,
    clients: c,
    subscribers: opts.subscribers,
  };
}

// ---------------------------------------------------------------------------
// Engine 1: ZDB (@zdb/sdk over live zdb-server Binary WebSocket)
// ---------------------------------------------------------------------------
async function runZdb(opts, counts, log) {
  let managed = null;
  let wsUrl = opts.url;
  if (!wsUrl) {
    log(`  [zdb] Auto-spawning ${opts.serverBin} --dev ...`);
    managed = await startManagedZdbServer(opts.serverBin);
    wsUrl = managed.wsUrl;
  }

  const mkClient = async (tag) => {
    const c = new ZdbClient({
      url: wsUrl,
      token: opts.token || undefined,
      clientId: `cmp-${tag}`,
      requestTimeoutMs: 30_000,
    });
    await c.connect();
    return c;
  };
  const closeClient = async (c) => c.close();

  try {
    // 1. Ensure composite index (status ASC, score DESC) before seeding
    const admin = await mkClient("setup");
    try {
      await admin.ensureIndex({
        name: "bench_status_score",
        collectionPattern: "/bench/$docId",
        kind: "composite",
        state: "ready",
        fields: [
          { name: "status", direction: "asc" },
          { name: "score", direction: "desc" },
        ],
      });
    } finally {
      await admin.close();
    }

    // 2. Seed N records concurrently
    const seedClients = Math.min(counts.clients, Math.max(1, opts.records));
    const basePerWorker = Math.floor(opts.records / seedClients);
    const remainder = opts.records % seedClients;
    const seedWorkers = await Promise.all(Array.from({ length: seedClients }, (_, i) => mkClient(`seed-${i}`)));
    const tSeed0 = process.hrtime.bigint();
    let seedErrors = 0;
    try {
      await Promise.all(
        seedWorkers.map(async (c, tid) => {
          const startIdx = tid * basePerWorker + Math.min(tid, remainder);
          const count = basePerWorker + (tid < remainder ? 1 : 0);
          for (let j = 0; j < count; j++) {
            const idx = startIdx + j;
            try {
              await c.doc(`/bench/d_${String(idx).padStart(5, "0")}`).set(makeDoc(idx), {
                mutationId: `seed-${idx}`,
              });
            } catch (err) {
              seedErrors += 1;
              if (seedErrors <= 3) process.stderr.write(`  [zdb seed] error: ${err?.message || err}\n`);
            }
          }
        }),
      );
    } finally {
      await Promise.all(seedWorkers.map((c) => c.close().catch(() => {})));
    }
    if (seedErrors > 0) throw new Error(`ZDB seed failed with ${seedErrors} errors`);
    const seedS = Number((Number(process.hrtime.bigint() - tSeed0) / 1e9).toFixed(2));
    log(`  [zdb] Seeded ${opts.records} records + composite index (status ASC, score DESC) in ${seedS}s`);

    // 3. Warm-up & verify index plan via explain()
    const windowSize = rangeWindowForRecords(opts.records);
    const maxLo = Math.max(1, 10000 - windowSize);
    const warmClient = await mkClient("warmup");
    let indexUsed = "";
    try {
      for (let i = 0; i < counts.warmupGets; i++) {
        await warmClient.doc(`/bench/d_${String((i * 131) % opts.records).padStart(5, "0")}`).get();
      }
      for (let i = 0; i < counts.warmupQueries; i++) {
        const lo = (i * 53) % maxLo;
        await warmClient
          .collection("/bench")
          .where("status", "==", "open")
          .where("score", ">=", lo)
          .where("score", "<=", lo + windowSize)
          .orderBy("score", "desc")
          .limit(20)
          .get();
      }
      const exp = await warmClient
        .collection("/bench")
        .where("status", "==", "open")
        .where("score", ">=", 0)
        .where("score", "<=", windowSize)
        .orderBy("score", "desc")
        .limit(20)
        .explain();
      indexUsed = exp.indexName || `planKind=${exp.planKind}`;
    } finally {
      await warmClient.close();
    }

    // 4. Point-Get (1c & Nc)
    const pointGet1c = await runConcurrent(1, counts.gets1c, (t) => mkClient(`g1-${t}`), closeClient, async (c, _tid, j) => {
      const idx = (j * 131) % opts.records;
      const v = await c.doc(`/bench/d_${String(idx).padStart(5, "0")}`).get();
      if (v === ABSENT) throw new Error(`missing record d_${idx}`);
    });

    const pointGetNc = await runConcurrent(
      counts.clients,
      counts.getsNcPerClient,
      (t) => mkClient(`gn-${t}`),
      closeClient,
      async (c, tid, j) => {
        const idx = (tid * 997 + j * 131) % opts.records;
        const v = await c.doc(`/bench/d_${String(idx).padStart(5, "0")}`).get();
        if (v === ABSENT) throw new Error(`missing record d_${idx}`);
      },
    );

    // 5. Durable Writes (1c & Nc)
    const write1c = await runConcurrent(1, counts.writes1c, (t) => mkClient(`w1-${t}`), closeClient, async (c, _tid, j) => {
      await c.doc(`/bench/w1_${String(j).padStart(5, "0")}`).set(makeDoc(opts.records + j), {
        mutationId: `w1-${j}`,
      });
    });

    const writeNc = await runConcurrent(
      counts.clients,
      counts.writesNcPerClient,
      (t) => mkClient(`wn-${t}`),
      closeClient,
      async (c, tid, j) => {
        const idx = opts.records + 10_000 + tid * 1000 + j;
        await c.doc(`/bench/wn_${tid}_${j}`).set(makeDoc(idx), {
          mutationId: `wn-${tid}-${j}`,
        });
      },
    );

    // 6. Indexed Range + Sort LIMIT 20 (1c & Nc)
    const range1c = await runConcurrent(1, counts.queries1c, (t) => mkClient(`q1-${t}`), closeClient, async (c, _tid, j) => {
      const lo = (j * 53) % maxLo;
      const rows = await c
        .collection("/bench")
        .where("status", "==", "open")
        .where("score", ">=", lo)
        .where("score", "<=", lo + windowSize)
        .orderBy("score", "desc")
        .limit(20)
        .get();
      if (rows.length === 0) throw new Error("range query returned 0 rows");
    });

    const rangeNc = await runConcurrent(
      counts.clients,
      counts.queriesNcPerClient,
      (t) => mkClient(`qn-${t}`),
      closeClient,
      async (c, tid, j) => {
        const lo = (tid * 137 + j * 53) % maxLo;
        const rows = await c
          .collection("/bench")
          .where("status", "==", "open")
          .where("score", ">=", lo)
          .where("score", "<=", lo + windowSize)
          .orderBy("score", "desc")
          .limit(20)
          .get();
        if (rows.length === 0) throw new Error("range query returned 0 rows");
      },
    );

    // 7. Realtime Fan-Out (N subscribers + 1 writer)
    const realtime = await runZdbRealtimeFanout(mkClient, counts.subscribers, counts.rtWrites);

    return {
      engine: "zdb",
      label: "@zdb/sdk (Binary WS)",
      durability: "WAL fdatasync + Group Commit",
      index_used: indexUsed,
      seed_s: seedS,
      workloads: {
        point_get_1c: pointGet1c,
        point_get_nc: pointGetNc,
        write_1c: write1c,
        write_nc: writeNc,
        range_1c: range1c,
        range_nc: rangeNc,
        realtime_fanout: realtime,
      },
    };
  } finally {
    if (managed) await managed.stop();
  }
}

async function runZdbRealtimeFanout(mkClient, nSubscribers, nWrites) {
  const hotPath = "/bench/rt_hot";
  const writer = await mkClient("rt-writer");
  const subClients = await Promise.all(Array.from({ length: nSubscribers }, (_, i) => mkClient(`rt-sub-${i}`)));
  const unsubs = [];

  try {
    await writer.doc(hotPath).set({ seq: -1, status: "open", score: 5000, title: "rt-init" });

    let expectedSeq = -1;
    let writeStartNs = 0n;
    let remainingForSeq = 0;
    let resolveCurrent = null;
    const deliveryLatsMs = [];

    for (let i = 0; i < subClients.length; i++) {
      const unsub = await subClients[i].doc(hotPath).watch((ev) => {
        if (ev.type !== "delta" || !ev.deltas) return;
        const nowNs = process.hrtime.bigint();
        for (const d of ev.deltas) {
          const payload = d.afterOrDelta;
          if (payload && typeof payload === "object" && Number(payload.seq) === expectedSeq) {
            deliveryLatsMs.push(Number(nowNs - writeStartNs) / 1e6);
            remainingForSeq -= 1;
            if (remainingForSeq === 0 && resolveCurrent) {
              const fn = resolveCurrent;
              resolveCurrent = null;
              fn();
            }
          }
        }
      });
      unsubs.push(unsub);
    }

    const tStart = process.hrtime.bigint();
    let errors = 0;
    for (let seq = 0; seq < nWrites; seq++) {
      expectedSeq = seq;
      remainingForSeq = nSubscribers;
      const allDelivered = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          resolveCurrent = null;
          reject(new Error(`Realtime fan-out timeout on seq=${seq} (${remainingForSeq} subs pending)`));
        }, 10_000);
        timer.unref?.();
        resolveCurrent = () => {
          clearTimeout(timer);
          resolve();
        };
      });

      writeStartNs = process.hrtime.bigint();
      try {
        await writer.doc(hotPath).set(
          { seq, status: "open", score: (seq * 97) % 10000, title: `rt-event-${seq}` },
          { mutationId: `rt-${seq}` },
        );
        await allDelivered;
      } catch (err) {
        errors += 1;
        if (errors <= 3) process.stderr.write(`  [zdb realtime] error: ${err?.message || err}\n`);
      }
    }
    const elapsedNs = process.hrtime.bigint() - tStart;
    return {
      ...summarize(deliveryLatsMs, elapsedNs, errors, deliveryLatsMs.length),
      subscribers: nSubscribers,
      writes: nWrites,
      metric_unit: "deliveries/s",
    };
  } finally {
    for (const u of unsubs) {
      await u().catch(() => {});
    }
    await Promise.all([writer.close().catch(() => {}), ...subClients.map((c) => c.close().catch(() => {}))]);
  }
}

// ---------------------------------------------------------------------------
// Engine 2: SQLite (`node:sqlite`, zero npm deps on Node 22.5+)
// ---------------------------------------------------------------------------
async function runSqlite(opts, counts, log) {
  let sqliteMod;
  try {
    sqliteMod = await import("node:sqlite");
  } catch {
    return {
      engine: "sqlite",
      skipped: true,
      reason: "Built-in `node:sqlite` requires Node.js >= 22.5.0.",
    };
  }
  const { DatabaseSync } = sqliteMod;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-sqlite-compare-"));
  const dbPath = path.join(tmpDir, "bench.db");
  const cleanup = () => fs.rmSync(tmpDir, { recursive: true, force: true });
  const unregister = registerCleanup(cleanup);

  try {
    const db = new DatabaseSync(dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = ${opts.sqliteSync};
      PRAGMA cache_size = -32768;
      CREATE TABLE bench (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        score INTEGER NOT NULL,
        doc TEXT NOT NULL
      );
      CREATE INDEX idx_bench_status_score ON bench (status ASC, score DESC);
    `);

    const insertStmt = db.prepare(
      "INSERT OR REPLACE INTO bench (id, status, score, doc) VALUES (?, ?, ?, ?)",
    );
    const getStmt = db.prepare("SELECT doc FROM bench WHERE id = ?");
    const rangeStmt = db.prepare(
      "SELECT id, doc FROM bench WHERE status = 'open' AND score >= ? AND score <= ? ORDER BY score DESC LIMIT 20",
    );

    const tSeed0 = process.hrtime.bigint();
    db.exec("BEGIN");
    for (let i = 0; i < opts.records; i++) {
      const d = makeDoc(i);
      insertStmt.run(d.doc_id, d.status, d.score, JSON.stringify(d));
    }
    db.exec("COMMIT");
    const seedS = Number((Number(process.hrtime.bigint() - tSeed0) / 1e9).toFixed(2));
    log(`  [sqlite] Seeded ${opts.records} records (WAL, synchronous=${opts.sqliteSync}) in ${seedS}s`);

    const windowSize = rangeWindowForRecords(opts.records);
    const maxLo = Math.max(1, 10000 - windowSize);
    for (let i = 0; i < counts.warmupGets; i++) {
      getStmt.get(`d_${String((i * 131) % opts.records).padStart(5, "0")}`);
    }
    for (let i = 0; i < counts.warmupQueries; i++) {
      const lo = (i * 53) % maxLo;
      rangeStmt.all(lo, lo + windowSize);
    }

    const measureSync = (totalOps, fn) => {
      const lats = new Array(totalOps);
      const tStart = process.hrtime.bigint();
      for (let i = 0; i < totalOps; i++) {
        const t0 = process.hrtime.bigint();
        fn(i);
        lats[i] = Number(process.hrtime.bigint() - t0) / 1e6;
      }
      return summarize(lats, process.hrtime.bigint() - tStart, 0);
    };

    const pointGet1c = measureSync(counts.gets1c, (j) => {
      const idx = (j * 131) % opts.records;
      const row = getStmt.get(`d_${String(idx).padStart(5, "0")}`);
      if (!row) throw new Error("missing");
      JSON.parse(row.doc);
    });

    // SQLite `node:sqlite` is synchronous in-process (single JS thread); simulate Nc total ops for parity
    const pointGetNc = measureSync(counts.clients * counts.getsNcPerClient, (k) => {
      const idx = (k * 131) % opts.records;
      const row = getStmt.get(`d_${String(idx).padStart(5, "0")}`);
      if (!row) throw new Error("missing");
      JSON.parse(row.doc);
    });

    const write1c = measureSync(counts.writes1c, (j) => {
      const d = makeDoc(opts.records + j);
      insertStmt.run(`w1_${j}`, d.status, d.score, JSON.stringify(d));
    });

    const writeNc = measureSync(counts.clients * counts.writesNcPerClient, (k) => {
      const d = makeDoc(opts.records + 10_000 + k);
      insertStmt.run(`wn_${k}`, d.status, d.score, JSON.stringify(d));
    });

    const range1c = measureSync(counts.queries1c, (j) => {
      const lo = (j * 53) % maxLo;
      const rows = rangeStmt.all(lo, lo + windowSize);
      if (rows.length === 0) throw new Error("empty range");
    });

    const rangeNc = measureSync(counts.clients * counts.queriesNcPerClient, (k) => {
      const lo = (k * 53) % maxLo;
      const rows = rangeStmt.all(lo, lo + windowSize);
      if (rows.length === 0) throw new Error("empty range");
    });

    db.close();
    return {
      engine: "sqlite",
      label: `node:sqlite (embedded, 1t)`,
      durability: `WAL + synchronous=${opts.sqliteSync}`,
      seed_s: seedS,
      workloads: {
        point_get_1c: pointGet1c,
        point_get_nc: pointGetNc,
        write_1c: write1c,
        write_nc: writeNc,
        range_1c: range1c,
        range_nc: rangeNc,
        realtime_fanout: null,
      },
    };
  } finally {
    unregister();
    cleanup();
  }
}

// ---------------------------------------------------------------------------
// Engine 3: PostgreSQL (`pg`, optional dynamic import)
// ---------------------------------------------------------------------------
async function runPg(opts, counts, log) {
  let pgMod;
  try {
    pgMod = await import("pg");
  } catch {
    return {
      engine: "pg",
      skipped: true,
      reason: "Optional dependency `pg` is not installed. Install with: npm install --no-save pg",
    };
  }
  const pg = pgMod.default ?? pgMod;
  const mkClient = async () => {
    const c = new pg.Client({ connectionString: opts.pgUrl });
    await c.connect();
    await c.query("SET synchronous_commit = on");
    return c;
  };
  const closeClient = async (c) => c.end();

  const setup = await mkClient();
  const table = "zdb_bench_items";
  try {
    await setup.query(`DROP TABLE IF EXISTS ${table}`);
    await setup.query(`
      CREATE TABLE ${table} (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        score INTEGER NOT NULL,
        doc JSONB NOT NULL
      );
      CREATE INDEX idx_${table}_status_score ON ${table} (status ASC, score DESC);
    `);

    const tSeed0 = process.hrtime.bigint();
    await setup.query("BEGIN");
    const batchSize = 500;
    for (let offset = 0; offset < opts.records; offset += batchSize) {
      const end = Math.min(opts.records, offset + batchSize);
      const values = [];
      const placeholders = [];
      for (let i = offset; i < end; i++) {
        const d = makeDoc(i);
        const base = (i - offset) * 4;
        placeholders.push(`($${base + 1}, $${base + 2}, $${base + 3}, $${base + 4}::jsonb)`);
        values.push(d.doc_id, d.status, d.score, JSON.stringify(d));
      }
      await setup.query(`INSERT INTO ${table} (id, status, score, doc) VALUES ${placeholders.join(",")}`, values);
    }
    await setup.query("COMMIT");
    await setup.query(`ANALYZE ${table}`);
    const seedS = Number((Number(process.hrtime.bigint() - tSeed0) / 1e9).toFixed(2));
    log(`  [pg] Seeded ${opts.records} records (synchronous_commit=on, composite B-Tree) in ${seedS}s`);

    const windowSize = rangeWindowForRecords(opts.records);
    const maxLo = Math.max(1, 10000 - windowSize);

    const pointGet1c = await runConcurrent(1, counts.gets1c, mkClient, closeClient, async (c, _tid, j) => {
      const idx = (j * 131) % opts.records;
      const r = await c.query({
        name: "bench_point_get",
        text: `SELECT doc FROM ${table} WHERE id = $1`,
        values: [`d_${String(idx).padStart(5, "0")}`],
      });
      if (r.rows.length !== 1) throw new Error("missing");
    });

    const pointGetNc = await runConcurrent(counts.clients, counts.getsNcPerClient, mkClient, closeClient, async (c, tid, j) => {
      const idx = (tid * 997 + j * 131) % opts.records;
      const r = await c.query({
        name: "bench_point_get",
        text: `SELECT doc FROM ${table} WHERE id = $1`,
        values: [`d_${String(idx).padStart(5, "0")}`],
      });
      if (r.rows.length !== 1) throw new Error("missing");
    });

    const upsertSql = `INSERT INTO ${table} (id, status, score, doc) VALUES ($1, $2, $3, $4::jsonb)
      ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, score = EXCLUDED.score, doc = EXCLUDED.doc`;

    const write1c = await runConcurrent(1, counts.writes1c, mkClient, closeClient, async (c, _tid, j) => {
      const d = makeDoc(opts.records + j);
      await c.query({ name: "bench_upsert", text: upsertSql, values: [`w1_${j}`, d.status, d.score, JSON.stringify(d)] });
    });

    const writeNc = await runConcurrent(counts.clients, counts.writesNcPerClient, mkClient, closeClient, async (c, tid, j) => {
      const d = makeDoc(opts.records + 10_000 + tid * 1000 + j);
      await c.query({ name: "bench_upsert", text: upsertSql, values: [`wn_${tid}_${j}`, d.status, d.score, JSON.stringify(d)] });
    });

    const rangeSql = `SELECT id, doc FROM ${table} WHERE status = 'open' AND score >= $1 AND score <= $2 ORDER BY score DESC LIMIT 20`;
    const range1c = await runConcurrent(1, counts.queries1c, mkClient, closeClient, async (c, _tid, j) => {
      const lo = (j * 53) % maxLo;
      const r = await c.query({ name: "bench_range", text: rangeSql, values: [lo, lo + windowSize] });
      if (r.rows.length === 0) throw new Error("empty range");
    });

    const rangeNc = await runConcurrent(counts.clients, counts.queriesNcPerClient, mkClient, closeClient, async (c, tid, j) => {
      const lo = (tid * 137 + j * 53) % maxLo;
      const r = await c.query({ name: "bench_range", text: rangeSql, values: [lo, lo + windowSize] });
      if (r.rows.length === 0) throw new Error("empty range");
    });

    // Realtime Fan-Out via LISTEN / NOTIFY
    const realtime = await runPgRealtimeFanout(mkClient, table, counts.subscribers, counts.rtWrites);

    return {
      engine: "pg",
      label: "pg (Prepared Stmts)",
      durability: "synchronous_commit=on",
      seed_s: seedS,
      workloads: {
        point_get_1c: pointGet1c,
        point_get_nc: pointGetNc,
        write_1c: write1c,
        write_nc: writeNc,
        range_1c: range1c,
        range_nc: rangeNc,
        realtime_fanout: realtime,
      },
    };
  } finally {
    await setup.query(`DROP TABLE IF EXISTS ${table}`).catch(() => {});
    await setup.end().catch(() => {});
  }
}

async function runPgRealtimeFanout(mkClient, table, nSubscribers, nWrites) {
  const writer = await mkClient();
  const subs = await Promise.all(Array.from({ length: nSubscribers }, () => mkClient()));
  const lats = [];
  let expectedSeq = -1;
  let writeStartNs = 0n;
  let remaining = 0;
  let resolveCurrent = null;

  try {
    for (const s of subs) {
      s.on("notification", (msg) => {
        const nowNs = process.hrtime.bigint();
        if (Number(msg.payload) === expectedSeq) {
          lats.push(Number(nowNs - writeStartNs) / 1e6);
          remaining -= 1;
          if (remaining === 0 && resolveCurrent) {
            const fn = resolveCurrent;
            resolveCurrent = null;
            fn();
          }
        }
      });
      await s.query("LISTEN zdb_bench_rt");
    }

    const tStart = process.hrtime.bigint();
    let errors = 0;
    for (let seq = 0; seq < nWrites; seq++) {
      expectedSeq = seq;
      remaining = nSubscribers;
      const done = new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`PG NOTIFY timeout seq=${seq}`)), 10_000);
        t.unref?.();
        resolveCurrent = () => {
          clearTimeout(t);
          resolve();
        };
      });
      writeStartNs = process.hrtime.bigint();
      try {
        await writer.query("BEGIN");
        await writer.query(
          `INSERT INTO ${table} (id, status, score, doc) VALUES ('rt_hot', 'open', $1, $2::jsonb)
           ON CONFLICT (id) DO UPDATE SET score = EXCLUDED.score, doc = EXCLUDED.doc`,
          [seq, JSON.stringify({ seq })],
        );
        await writer.query("SELECT pg_notify('zdb_bench_rt', $1)", [String(seq)]);
        await writer.query("COMMIT");
        await done;
      } catch (err) {
        errors += 1;
        await writer.query("ROLLBACK").catch(() => {});
        if (errors <= 3) process.stderr.write(`  [pg realtime] error: ${err?.message || err}\n`);
      }
    }
    return {
      ...summarize(lats, process.hrtime.bigint() - tStart, errors, lats.length),
      subscribers: nSubscribers,
      writes: nWrites,
      metric_unit: "deliveries/s",
    };
  } finally {
    await Promise.all([writer.end().catch(() => {}), ...subs.map((s) => s.end().catch(() => {}))]);
  }
}

// ---------------------------------------------------------------------------
// Engine 4: Redis (`ioredis`, optional dynamic import)
// ---------------------------------------------------------------------------
async function runRedis(opts, counts, log) {
  let redisMod;
  try {
    redisMod = await import("ioredis");
  } catch {
    return {
      engine: "redis",
      skipped: true,
      reason: "Optional dependency `ioredis` is not installed. Install with: npm install --no-save ioredis",
    };
  }
  const Redis = redisMod.default ?? redisMod;
  const mkClient = async () => {
    const r = new Redis(opts.redisUrl, { enableAutoPipelining: false });
    await r.ping();
    return r;
  };
  const closeClient = async (r) => r.quit();

  const prefix = `zdbbench:${process.pid}:`;
  const zsetKey = `${prefix}idx:open`;
  const setup = await mkClient();

  let durabilityLabel = "AOF/RDB (server config)";
  try {
    try {
      const aof = await setup.config("GET", "appendonly");
      const fsyncMode = await setup.config("GET", "appendfsync");
      const aofVal = Array.isArray(aof) ? aof[1] : "unknown";
      const fsyncVal = Array.isArray(fsyncMode) ? fsyncMode[1] : "unknown";
      durabilityLabel = `appendonly=${aofVal}, appendfsync=${fsyncVal}`;
      if (aofVal !== "yes" || fsyncVal !== "always") {
        log(`  [redis] Note: server has ${durabilityLabel}; set appendonly=yes & appendfsync=always for fsync parity.`);
      }
    } catch {
      // CONFIG GET may be disabled on managed Redis
    }

    const tSeed0 = process.hrtime.bigint();
    const batchSize = 500;
    for (let offset = 0; offset < opts.records; offset += batchSize) {
      const pipe = setup.pipeline();
      const end = Math.min(opts.records, offset + batchSize);
      for (let i = offset; i < end; i++) {
        const d = makeDoc(i);
        const key = `${prefix}${d.doc_id}`;
        pipe.set(key, JSON.stringify(d));
        if (d.status === "open") pipe.zadd(zsetKey, d.score, key);
      }
      await pipe.exec();
    }
    const seedS = Number((Number(process.hrtime.bigint() - tSeed0) / 1e9).toFixed(2));
    log(`  [redis] Seeded ${opts.records} records + manual ZSET in ${seedS}s`);

    const windowSize = rangeWindowForRecords(opts.records);
    const maxLo = Math.max(1, 10000 - windowSize);

    const pointGet1c = await runConcurrent(1, counts.gets1c, mkClient, closeClient, async (r, _tid, j) => {
      const idx = (j * 131) % opts.records;
      const v = await r.get(`${prefix}d_${String(idx).padStart(5, "0")}`);
      if (!v) throw new Error("missing");
      JSON.parse(v);
    });

    const pointGetNc = await runConcurrent(counts.clients, counts.getsNcPerClient, mkClient, closeClient, async (r, tid, j) => {
      const idx = (tid * 997 + j * 131) % opts.records;
      const v = await r.get(`${prefix}d_${String(idx).padStart(5, "0")}`);
      if (!v) throw new Error("missing");
      JSON.parse(v);
    });

    const write1c = await runConcurrent(1, counts.writes1c, mkClient, closeClient, async (r, _tid, j) => {
      const d = makeDoc(opts.records + j);
      const k = `${prefix}w1_${j}`;
      const tx = r.multi().set(k, JSON.stringify(d));
      if (d.status === "open") tx.zadd(zsetKey, d.score, k);
      await tx.exec();
    });

    const writeNc = await runConcurrent(counts.clients, counts.writesNcPerClient, mkClient, closeClient, async (r, tid, j) => {
      const d = makeDoc(opts.records + 10_000 + tid * 1000 + j);
      const k = `${prefix}wn_${tid}_${j}`;
      const tx = r.multi().set(k, JSON.stringify(d));
      if (d.status === "open") tx.zadd(zsetKey, d.score, k);
      await tx.exec();
    });

    const range1c = await runConcurrent(1, counts.queries1c, mkClient, closeClient, async (r, _tid, j) => {
      const lo = (j * 53) % maxLo;
      const keys = await r.zrevrangebyscore(zsetKey, lo + windowSize, lo, "LIMIT", 0, 20);
      if (keys.length === 0) throw new Error("empty range");
      await r.mget(...keys);
    });

    const rangeNc = await runConcurrent(counts.clients, counts.queriesNcPerClient, mkClient, closeClient, async (r, tid, j) => {
      const lo = (tid * 137 + j * 53) % maxLo;
      const keys = await r.zrevrangebyscore(zsetKey, lo + windowSize, lo, "LIMIT", 0, 20);
      if (keys.length === 0) throw new Error("empty range");
      await r.mget(...keys);
    });

    const realtime = await runRedisRealtimeFanout(mkClient, prefix, counts.subscribers, counts.rtWrites);

    return {
      engine: "redis",
      label: "ioredis (manual ZSET)",
      durability: durabilityLabel,
      seed_s: seedS,
      workloads: {
        point_get_1c: pointGet1c,
        point_get_nc: pointGetNc,
        write_1c: write1c,
        write_nc: writeNc,
        range_1c: range1c,
        range_nc: rangeNc,
        realtime_fanout: realtime,
      },
    };
  } finally {
    // Best-effort key cleanup
    try {
      let cursor = "0";
      do {
        const [nextCursor, keys] = await setup.scan(cursor, "MATCH", `${prefix}*`, "COUNT", 1000);
        cursor = nextCursor;
        if (keys.length > 0) await setup.del(...keys);
      } while (cursor !== "0");
    } catch {
      // ignore cleanup errors
    }
    await setup.quit().catch(() => {});
  }
}

async function runRedisRealtimeFanout(mkClient, prefix, nSubscribers, nWrites) {
  const channel = `${prefix}rt_hot`;
  const writer = await mkClient();
  const subs = await Promise.all(Array.from({ length: nSubscribers }, () => mkClient()));
  const lats = [];
  let expectedSeq = -1;
  let writeStartNs = 0n;
  let remaining = 0;
  let resolveCurrent = null;

  try {
    for (const s of subs) {
      s.on("message", (_ch, msg) => {
        const nowNs = process.hrtime.bigint();
        if (Number(msg) === expectedSeq) {
          lats.push(Number(nowNs - writeStartNs) / 1e6);
          remaining -= 1;
          if (remaining === 0 && resolveCurrent) {
            const fn = resolveCurrent;
            resolveCurrent = null;
            fn();
          }
        }
      });
      await s.subscribe(channel);
    }

    const tStart = process.hrtime.bigint();
    let errors = 0;
    for (let seq = 0; seq < nWrites; seq++) {
      expectedSeq = seq;
      remaining = nSubscribers;
      const done = new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`Redis PubSub timeout seq=${seq}`)), 10_000);
        t.unref?.();
        resolveCurrent = () => {
          clearTimeout(t);
          resolve();
        };
      });
      writeStartNs = process.hrtime.bigint();
      try {
        await writer.multi().set(channel, JSON.stringify({ seq })).publish(channel, String(seq)).exec();
        await done;
      } catch (err) {
        errors += 1;
        if (errors <= 3) process.stderr.write(`  [redis realtime] error: ${err?.message || err}\n`);
      }
    }
    return {
      ...summarize(lats, process.hrtime.bigint() - tStart, errors, lats.length),
      subscribers: nSubscribers,
      writes: nWrites,
      metric_unit: "deliveries/s",
    };
  } finally {
    await Promise.all([writer.quit().catch(() => {}), ...subs.map((s) => s.quit().catch(() => {}))]);
  }
}

function fmtNum(n) {
  return Number(n).toLocaleString("en-US", { maximumFractionDigits: 1 });
}

function renderMarkdown(opts, counts, results) {
  const c = counts.clients;
  const rows = [
    ["point_get_1c", "Point-Get (1c)"],
    ["point_get_nc", `Point-Get (${c}c)`],
    ["write_1c", "Durable Writes (1c)"],
    ["write_nc", `Durable Writes (${c}c)`],
    ["range_1c", "Indexed Range+Sort LIMIT 20 (1c)"],
    ["range_nc", `Indexed Range+Sort LIMIT 20 (${c}c)`],
    ["realtime_fanout", `Realtime Fan-Out (${counts.subscribers} subs + 1 writer)`],
  ];

  const lines = [];
  lines.push("");
  lines.push(`### Node.js Comparative Benchmark Results (Node ${process.version}, ${opts.records.toLocaleString("en-US")} records${opts.smoke ? ", --smoke" : ""})`);
  lines.push("");
  lines.push("| Engine | Durability | Workload | Ops | Ops/s | p50 (ms) | p95 (ms) | p99 (ms) | Errors |");
  lines.push("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |");

  for (const res of results) {
    if (res.skipped) {
      lines.push(`| **${res.engine}** | *(skipped)* | ${res.reason} | — | — | — | — | — | — |`);
      continue;
    }
    for (const [key, label] of rows) {
      const m = res.workloads[key];
      if (!m) {
        lines.push(`| **${res.label}** | ${res.durability} | ${label} | — | N/A | — | — | — | — |`);
        continue;
      }
      const unitSuffix = m.metric_unit === "deliveries/s" ? " del/s" : "";
      lines.push(
        `| **${res.label}** | ${res.durability} | ${label} | ${fmtNum(m.ops)} | **${fmtNum(m.ops_per_sec)}${unitSuffix}** | ${m.p50_ms.toFixed(3)} | ${m.p95_ms.toFixed(3)} | ${m.p99_ms.toFixed(3)} | ${m.errors} |`,
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const log = (msg) => {
    if (opts.jsonOnly) {
      process.stderr.write(`${msg}\n`);
    } else {
      console.log(msg);
    }
  };

  const counts = getWorkloadCounts(opts);
  log(
    `ZDB Node.js SDK Comparative Benchmark — Node ${process.version} | engines=[${opts.engines.join(",")}] | records=${opts.records} | clients=${counts.clients} | subscribers=${counts.subscribers}${opts.smoke ? " (--smoke)" : ""}`,
  );

  const results = [];
  for (const eng of opts.engines) {
    if (eng === "zdb") {
      results.push(await runZdb(opts, counts, log));
    } else if (eng === "sqlite") {
      results.push(await runSqlite(opts, counts, log));
    } else if (eng === "pg") {
      results.push(await runPg(opts, counts, log));
    } else if (eng === "redis") {
      results.push(await runRedis(opts, counts, log));
    }
  }

  const summaryPayload = {
    suite: "node-compare",
    node_version: process.version,
    platform: `${os.platform()}/${os.arch()}`,
    cpu_count: os.cpus().length,
    smoke: opts.smoke,
    records: opts.records,
    clients: counts.clients,
    subscribers: counts.subscribers,
    results,
  };

  if (opts.jsonOnly) {
    console.log(JSON.stringify(summaryPayload, null, 2));
    return;
  }

  console.log(renderMarkdown(opts, counts, results));
  if (opts.json) {
    console.log("=== JSON SUMMARY ===");
    console.log(JSON.stringify(summaryPayload, null, 2));
  }
}

main()
  .catch((err) => {
    process.stderr.write(`Error: ${err?.message || err}\n`);
    process.exitCode = 1;
  })
  .finally(() => runAllCleanups());
